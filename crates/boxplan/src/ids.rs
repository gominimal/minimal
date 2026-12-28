//! Who a box is in kernel terms.
//!
//! A box runs in a user namespace. Inside it, the box user has a fixed uid and
//! gid; outside, the kernel knows those processes by the ids the namespace's
//! map sends them to. The kernel's own permission checks that compare a
//! caller with root (the mode-bit checks on non-namespaced files, for one) use
//! the outside ids, so the outside ids are what this module plans.
//!
//! The outside ids are written in the daemon's own user namespace. For a
//! daemon in the first namespace they are the kernel's ids. A daemon in a
//! namespace of its own names its ids as that namespace's map shows them,
//! and [`Authority`] says which of them, if any, is the kernel's id 0.
//!
//! Which maps the kernel lets a daemon write does not follow from its uid.
//! The maker of a namespace may write one line onto its own id, onto uid 0
//! only with `CAP_SETFCAP`. Anything else needs
//! `CAP_SETUID` and `CAP_SETGID` in the daemon's namespace, and every id
//! mapped onto must lie inside one extent of the daemon's own map. An
//! [`Authority`] is those facts, read from the kernel.

// The contracts below are checked by Verus against this file as it is
// compiled: `verus --crate-type=lib crates/boxplan/src/lib.rs`. Under plain
// rustc the `verus_keep_ghost` cfg is off, so the specifications and the
// attributes that carry them vanish and the crate keeps no dependency.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Whether kernel id `id` is one of the ids `line` maps onto.
pub open spec fn line_maps_onto(line: MapLine, id: int) -> bool {
    line.outside <= id < line.outside + line.count
}

/// The kernel id `inside` maps onto through `line`, when it covers it.
pub open spec fn line_kernel_id_of(line: MapLine, inside: int) -> Option<int> {
    if line.inside <= inside < line.inside + line.count {
        Some(line.outside + (inside - line.inside))
    } else {
        None
    }
}

/// I3 for one line: it covers at least one id, and on neither side does it
/// reach 4294967295, which the kernel reads as no id.
pub open spec fn line_well_formed(line: MapLine) -> bool {
    &&& line.count > 0
    &&& line.outside + line.count <= 0xFFFF_FFFF
    &&& line.inside + line.count <= 0xFFFF_FFFF
}

/// The one line of both maps that `identity` asks for: a self-mapped box's
/// single id, or the whole of a range and nothing beside it.
pub open spec fn identity_uid_line(identity: Identity) -> MapLine {
    match identity {
        Identity::SelfMapped { box_uid, daemon_uid, .. } => MapLine {
            inside: box_uid,
            outside: daemon_uid,
            count: 1,
        },
        Identity::Range { base, len, .. } => MapLine { inside: 0, outside: base, count: len },
    }
}

/// [`identity_uid_line`], for the gid map.
pub open spec fn identity_gid_line(identity: Identity) -> MapLine {
    match identity {
        Identity::SelfMapped { box_gid, daemon_gid, .. } => MapLine {
            inside: box_gid,
            outside: daemon_gid,
            count: 1,
        },
        Identity::Range { base, len, .. } => MapLine { inside: 0, outside: base, count: len },
    }
}

pub open spec fn identity_box_uid(identity: Identity) -> int {
    match identity {
        Identity::SelfMapped { box_uid, .. } => box_uid as int,
        Identity::Range { box_uid, .. } => box_uid as int,
    }
}

/// The daemon's own uid, which either identity names.
pub open spec fn identity_daemon_uid(identity: Identity) -> u32 {
    match identity {
        Identity::SelfMapped { daemon_uid, .. } => daemon_uid,
        Identity::Range { daemon_uid, .. } => daemon_uid,
    }
}

/// [`identity_daemon_uid`], for the gid.
pub open spec fn identity_daemon_gid(identity: Identity) -> u32 {
    match identity {
        Identity::SelfMapped { daemon_gid, .. } => daemon_gid,
        Identity::Range { daemon_gid, .. } => daemon_gid,
    }
}

pub open spec fn identity_box_gid(identity: Identity) -> int {
    match identity {
        Identity::SelfMapped { box_gid, .. } => box_gid as int,
        Identity::Range { box_gid, .. } => box_gid as int,
    }
}

/// Whether the ids `base..base + len` all lie in `extent`.
pub open spec fn extent_holds(extent: Extent, base: int, len: int) -> bool {
    extent.first <= base && base + len <= extent.first + extent.count
}

/// Whether the ids `base..base + len` all lie in one of `extents`.
pub open spec fn one_extent_holds(extents: Seq<Extent>, base: int, len: int) -> bool {
    exists|i: int| 0 <= i < extents.len() && extent_holds(#[trigger] extents[i], base, len)
}

/// I5: what the kernel asks of the writer of a range's maps, and of a box
/// that is to clear its groups.
pub open spec fn may_write_range(authority: Authority, base: int, len: int) -> bool {
    &&& authority.may_set_uids
    &&& authority.may_set_gids
    &&& one_extent_holds(authority.uid_extents@, base, len)
    &&& one_extent_holds(authority.gid_extents@, base, len)
    &&& authority.groups_may_be_cleared
}

/// Whether `line` maps onto the id `root` names, where it names one.
pub open spec fn line_maps_onto_root(line: MapLine, root: Option<u32>) -> bool {
    match root {
        Some(id) => line_maps_onto(line, id as int),
        None => false,
    }
}

/// Theorems I1 to I6 as one predicate over a plan, its identity and the
/// daemon's authority.
pub open spec fn plan_sound(plan: IdPlan, identity: Identity, authority: Authority) -> bool {
    // I1: nothing maps onto the id that is kernel id 0, and the box user is
    // not that id. A range never holds the daemon's id 0 either.
    &&& !line_maps_onto_root(plan.uid_map, authority.kernel_root_uid)
    &&& !line_maps_onto_root(plan.gid_map, authority.kernel_root_gid)
    &&& authority.kernel_root_uid != Some(plan.box_kernel_uid)
    &&& authority.kernel_root_gid != Some(plan.box_kernel_gid)
    &&& (identity is Range ==> !line_maps_onto(plan.uid_map, 0) && !line_maps_onto(plan.gid_map, 0))
    // I2: the box user maps onto exactly the ids the plan names.
    &&& line_kernel_id_of(plan.uid_map, identity_box_uid(identity)) == Some(
        plan.box_kernel_uid as int,
    )
    &&& line_kernel_id_of(plan.gid_map, identity_box_gid(identity)) == Some(
        plan.box_kernel_gid as int,
    )
    // I2: each map is the identity's one line, no wider and no narrower.
    &&& plan.uid_map == identity_uid_line(identity)
    &&& plan.gid_map == identity_gid_line(identity)
    // I3: every line is well formed.
    &&& line_well_formed(plan.uid_map)
    &&& line_well_formed(plan.gid_map)
    // I4: a mount map is the one line `daemon's id -> box kernel id`, and
    // only a self-mapped box has none.
    &&& match plan.mount_uid_map {
        Some(line) => identity is Range && line == (MapLine {
            inside: identity_daemon_uid(identity),
            outside: plan.box_kernel_uid,
            count: 1,
        }) && line_well_formed(line),
        None => identity is SelfMapped,
    }
    &&& match plan.mount_gid_map {
        Some(line) => identity is Range && line == (MapLine {
            inside: identity_daemon_gid(identity),
            outside: plan.box_kernel_gid,
            count: 1,
        }) && line_well_formed(line),
        None => identity is SelfMapped,
    }
    // I5: a range is planned only for a daemon the kernel lets write it,
    // and holds neither of that daemon's own ids.
    &&& match identity {
        Identity::Range { base, len, daemon_uid, daemon_gid, .. } => {
            &&& may_write_range(authority, base as int, len as int)
            &&& !line_maps_onto(plan.uid_map, daemon_uid as int)
            &&& !line_maps_onto(plan.gid_map, daemon_gid as int)
        },
        Identity::SelfMapped { .. } => true,
    }
    // I6: a line onto the daemon's uid 0 is planned only for a daemon the
    // kernel lets write it.
    &&& (line_maps_onto(plan.uid_map, 0) ==> authority.may_set_file_capabilities)
}

/// The first id of the range of the box in `slot`.
pub open spec fn slot_range_base(slot: int) -> int {
    (slot + 1) * 65536
}

/// I7: the ranges of two slots share no id.
pub proof fn lemma_the_ranges_of_two_slots_share_no_id(a: int, b: int)
    requires
        a != b,
    ensures
        slot_range_base(a) + 65536 <= slot_range_base(b) || slot_range_base(b) + 65536
            <= slot_range_base(a),
{
}

} // verus!

/// One line of a `uid_map` or `gid_map`: `count` ids starting at `inside`
/// map onto `count` ids starting at `outside`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct MapLine {
    /// The first id inside the namespace (or, for a mount's id map, on disk).
    pub inside: u32,
    /// The first kernel id it maps onto.
    pub outside: u32,
    /// How many consecutive ids the line covers. Never zero in a plan.
    pub count: u32,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl MapLine {
    /// Whether kernel id `id` is one of the ids this line maps onto.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == line_maps_onto(*self, id as int),
    ))]
    pub fn maps_onto(&self, id: u32) -> bool {
        // `id - outside < count`, without the subtraction underflowing.
        id >= self.outside && id - self.outside < self.count
    }

    /// The kernel id `inside` maps onto through this line, if it covers it.
    /// A line built by hand may run past the id space; the answer is then
    /// `None`, never a wrapped id.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            match result {
                Some(id) => line_kernel_id_of(*self, inside as int) == Some(id as int),
                None => line_kernel_id_of(*self, inside as int) is None
                    || !line_well_formed(*self),
            },
    ))]
    pub fn kernel_id_of(&self, inside: u32) -> Option<u32> {
        if inside >= self.inside && inside - self.inside < self.count {
            // In a planned line `outside + count` does not overflow (I3), so
            // neither does this; `checked_add` keeps the function total for a
            // line built by hand.
            self.outside.checked_add(inside - self.inside)
        } else {
            None
        }
    }
}

/// One extent of a process's own id map: `count` ids starting at `first`,
/// in that process's own namespace. The first and third fields of a line of
/// `/proc/self/uid_map` or `gid_map`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Extent {
    /// The first id of the extent.
    pub first: u32,
    /// How many consecutive ids it holds.
    pub count: u32,
}

/// What the kernel lets the daemon write into a box's id maps. Each field is
/// a reading of the kernel, taken by the shell; none follows from the
/// daemon's uid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Authority<'a> {
    /// The daemon holds `CAP_SETUID` in its own user namespace.
    pub may_set_uids: bool,
    /// The daemon holds `CAP_SETGID` in its own user namespace.
    pub may_set_gids: bool,
    /// The daemon holds `CAP_SETFCAP` in its own user namespace.
    pub may_set_file_capabilities: bool,
    /// The extents of the daemon's own uid map.
    pub uid_extents: &'a [Extent],
    /// The extents of the daemon's own gid map.
    pub gid_extents: &'a [Extent],
    /// `setgroups` is allowed in the daemon's user namespace. A denial is
    /// inherited by every namespace made below it, for good.
    pub groups_may_be_cleared: bool,
    /// The id of the daemon's namespace that is kernel uid 0, where it has
    /// one: `Some(0)` for a daemon in the first namespace.
    pub kernel_root_uid: Option<u32>,
    /// The id of the daemon's namespace that is kernel gid 0, as
    /// [`Self::kernel_root_uid`].
    pub kernel_root_gid: Option<u32>,
}

/// How the launcher is asked to give a box its kernel identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Identity {
    /// The box user maps onto the daemon's own ids: the one map the kernel
    /// lets a daemon without `CAP_SETUID` and `CAP_SETGID` write.
    SelfMapped {
        /// The box user's uid inside the box.
        box_uid: u32,
        /// The box user's gid inside the box.
        box_gid: u32,
        /// The daemon's own effective uid, in its own namespace.
        daemon_uid: u32,
        /// The daemon's own effective gid, in its own namespace.
        daemon_gid: u32,
    },
    /// The box has a range of ids of its own: inside ids `0..len` map onto
    /// the daemon's ids `base..base + len`. Needs the authority I5 names.
    Range {
        /// The box user's uid inside the box.
        box_uid: u32,
        /// The box user's gid inside the box.
        box_gid: u32,
        /// The first id of the box's range, in the daemon's namespace.
        base: u32,
        /// How many ids the range holds.
        len: u32,
        /// The daemon's own effective uid, in its own namespace.
        daemon_uid: u32,
        /// The daemon's own effective gid, in its own namespace.
        daemon_gid: u32,
    },
}

impl Identity {
    /// Whether `setgroups` is denied in the box's user namespace, for good.
    ///
    /// A self-mapped box: yes. The kernel accepts a one-line gid map from a
    /// writer without `CAP_SETGID` only after the denial, and a process that
    /// could drop a group could step past a file that denies that group. A
    /// box with a range of ids: no. Its launch is born with the daemon's
    /// groups and clears them, which [`plan_ids`] has seen it can (I5), and
    /// it holds no group that is not its own afterwards.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == (self is SelfMapped),
    ))]
    pub fn denies_setgroups(self) -> bool {
        match self {
            Identity::SelfMapped { .. } => true,
            Identity::Range { .. } => false,
        }
    }
}

/// Why an [`Identity`] cannot be planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum IdError {
    /// A self-mapped box would run as kernel uid 0: the daemon's uid is the
    /// id that is the kernel's uid 0.
    SelfMappedUidIsRoot,
    /// A self-mapped box would run as kernel gid 0.
    SelfMappedGidIsRoot,
    /// The range starts at the daemon's id 0. In the first namespace the
    /// box's root would be kernel root.
    RangeStartsAtRoot,
    /// An id of a self-mapped identity is 4294967295, which the kernel reads
    /// as no id and refuses in a map.
    SelfMappedIdIsNoId,
    /// The daemon's uid is 0 and it does not hold `CAP_SETFCAP` in its own
    /// namespace: the kernel refuses a map line onto that uid.
    SelfMappedRootNeedsSetFcap,
    /// The range holds no ids.
    RangeIsEmpty,
    /// `base + len` exceeds 4294967295: the range would run past the id
    /// space or hold the id the kernel reads as no id.
    RangeOverflows,
    /// The box uid is not one of the range's inside ids.
    BoxUidOutsideRange,
    /// The box gid is not one of the range's inside ids.
    BoxGidOutsideRange,
    /// The daemon does not hold `CAP_SETUID` in its own namespace: the
    /// kernel lets it write one line onto its own uid and nothing else.
    RangeNeedsSetUid,
    /// The daemon does not hold `CAP_SETGID` in its own namespace.
    RangeNeedsSetGid,
    /// The range does not lie inside one extent of the daemon's own uid map.
    RangeOutsideUidMap,
    /// The range does not lie inside one extent of the daemon's own gid map.
    RangeOutsideGidMap,
    /// The range holds the id that is kernel uid 0.
    RangeHoldsRootUid,
    /// The range holds the id that is kernel gid 0.
    RangeHoldsRootGid,
    /// `setgroups` is denied in the daemon's namespace, so in the box's too:
    /// a box with a range there would keep its daemon's groups.
    RangeCannotClearGroups,
    /// The range holds the daemon's own uid: a process of the box would run
    /// as the daemon.
    RangeHoldsDaemonUid,
    /// The range holds the daemon's own gid.
    RangeHoldsDaemonGid,
    /// An id of the daemon's, given with a range, is 4294967295, which the
    /// kernel reads as no id and refuses in a map.
    RangeDaemonIdIsNoId,
}

/// What the shell writes and what the rest of the launch relies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct IdPlan {
    /// The namespace's `uid_map`, one line.
    pub uid_map: MapLine,
    /// The namespace's `gid_map`, one line.
    pub gid_map: MapLine,
    /// The uid every box process runs as, in the daemon's namespace.
    pub box_kernel_uid: u32,
    /// The gid every box process runs as, in the daemon's namespace.
    pub box_kernel_gid: u32,
    /// The uid map of the box's idmapped mounts, when it has them: the
    /// daemon's own uid on disk (what the daemon creates) shows as the box
    /// user's kernel uid.
    /// `None` for a self-mapped box, whose files are the daemon's own already.
    pub mount_uid_map: Option<MapLine>,
    /// The gid map of the box's idmapped mounts, as [`Self::mount_uid_map`].
    pub mount_gid_map: Option<MapLine>,
}

/// Whether the ids `base..base + len` all lie in one of `extents`.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result == one_extent_holds(extents@, base as int, len as int),
))]
fn lies_in_one_extent(extents: &[Extent], base: u32, len: u32) -> bool {
    let mut index = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= extents.len(),
            forall|i: int| 0 <= i < index
                ==> !extent_holds(#[trigger] extents@[i], base as int, len as int),
        decreases
            extents.len() - index,
    ))]
    while index < extents.len() {
        let extent = extents[index];
        // `base + len <= first + count`, without either sum.
        if extent.first <= base && len <= extent.count && base - extent.first <= extent.count - len
        {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(extent_holds(extents@[index as int], base as int, len as int));
            }
            return true;
        }
        index += 1;
    }
    false
}

/// Whether the ids `base..base + len` hold the id `root` names.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result == match root {
            Some(id) => base <= id < base + len,
            None => false,
        },
))]
fn holds_root(root: Option<u32>, base: u32, len: u32) -> bool {
    match root {
        Some(id) => base <= id && id - base < len,
        None => false,
    }
}

/// Plans the kernel identity of a box.
///
/// THEOREM I1: in every plan, no map line maps onto kernel id 0: where
/// `authority` names the id of the daemon's namespace that is the kernel's
/// uid 0, `!plan.uid_map.maps_onto(id)`, the same for the gid map, and for
/// both mount maps when present. A range does not hold the daemon's id 0
/// either, whosever it is. So no process of the box, its root included, is
/// kernel root, and no on-disk id shows as kernel root through a box's
/// mount.
///
/// THEOREM I2: the box user is mapped, onto exactly the ids the
/// plan names: `plan.uid_map.kernel_id_of(box_uid) == Some(plan.box_kernel_uid)`
/// and the same for the gid. Each map is the one line the identity asks for
/// and nothing beside it: a self-mapped box's single id onto the daemon's,
/// or inside ids `0..len` onto kernel ids `base..base + len`.
///
/// THEOREM I3: for every line of the namespace's maps, `count > 0`, and
/// neither `inside + count` nor `outside + count` exceeds 4294967295: no
/// arithmetic in a plan overflows, and no line names 4294967295, which the
/// kernel reads as no id.
///
/// THEOREM I4: a mount map, when present, is the one line
/// `daemon's own id -> box_kernel_id, count 1`: what the daemon makes on
/// disk shows as the box user's, and no other owner's files do.
///
/// THEOREM I5: a range is planned only where the kernel lets the daemon
/// write it and the box can clear its groups: the daemon holds `CAP_SETUID`
/// and `CAP_SETGID`, the range lies inside one extent of its uid map and one
/// of its gid map, and `setgroups` is allowed. The range holds neither of
/// the daemon's own ids, so no process of the box runs as its daemon. A
/// range that breaks no rule is not refused.
///
/// THEOREM I6: a map line onto the daemon's uid 0 is planned only where the
/// daemon holds `CAP_SETFCAP`. The kernel asks that of a line onto uid 0 of
/// the writer's namespace, the writer's own uid included, and nothing like
/// it of a gid.
///
/// # Errors
///
/// Returns the [`IdError`] naming the first rule the identity breaks.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(plan) => plan_sound(plan, identity, authority),
            Err(_) => true,
        },
        // An identity is planned exactly when it breaks no rule: one that
        // breaks none is not refused.
        result is Ok <==> match identity {
            Identity::SelfMapped { box_uid, box_gid, daemon_uid, daemon_gid } => {
                &&& authority.kernel_root_uid != Some(daemon_uid)
                &&& authority.kernel_root_gid != Some(daemon_gid)
                &&& box_uid != u32::MAX
                &&& box_gid != u32::MAX
                &&& daemon_uid != u32::MAX
                &&& daemon_gid != u32::MAX
                &&& (daemon_uid == 0 ==> authority.may_set_file_capabilities)
            },
            Identity::Range { box_uid, box_gid, base, len, daemon_uid, daemon_gid } => {
                &&& daemon_uid != u32::MAX
                &&& daemon_gid != u32::MAX
                &&& !(base <= daemon_uid < base + len)
                &&& !(base <= daemon_gid < base + len)
                &&& base != 0
                &&& len != 0
                &&& base + len <= u32::MAX
                &&& box_uid < len
                &&& box_gid < len
                &&& !line_maps_onto_root(identity_uid_line(identity), authority.kernel_root_uid)
                &&& !line_maps_onto_root(identity_gid_line(identity), authority.kernel_root_gid)
                &&& may_write_range(authority, base as int, len as int)
            },
        },
))]
pub fn plan_ids(identity: Identity, authority: Authority<'_>) -> Result<IdPlan, IdError> {
    match identity {
        Identity::SelfMapped {
            box_uid,
            box_gid,
            daemon_uid,
            daemon_gid,
        } => {
            if holds_root(authority.kernel_root_uid, daemon_uid, 1) {
                return Err(IdError::SelfMappedUidIsRoot);
            }
            if holds_root(authority.kernel_root_gid, daemon_gid, 1) {
                return Err(IdError::SelfMappedGidIsRoot);
            }
            if box_uid == u32::MAX
                || box_gid == u32::MAX
                || daemon_uid == u32::MAX
                || daemon_gid == u32::MAX
            {
                return Err(IdError::SelfMappedIdIsNoId);
            }
            if daemon_uid == 0 && !authority.may_set_file_capabilities {
                return Err(IdError::SelfMappedRootNeedsSetFcap);
            }
            Ok(IdPlan {
                uid_map: MapLine {
                    inside: box_uid,
                    outside: daemon_uid,
                    count: 1,
                },
                gid_map: MapLine {
                    inside: box_gid,
                    outside: daemon_gid,
                    count: 1,
                },
                box_kernel_uid: daemon_uid,
                box_kernel_gid: daemon_gid,
                mount_uid_map: None,
                mount_gid_map: None,
            })
        }
        Identity::Range {
            box_uid,
            box_gid,
            base,
            len,
            daemon_uid,
            daemon_gid,
        } => {
            if base == 0 {
                return Err(IdError::RangeStartsAtRoot);
            }
            if len == 0 {
                return Err(IdError::RangeIsEmpty);
            }
            // The last id of the range is `base + len - 1`. It must exist and
            // must not be 4294967295, so `base + len` is at most that.
            if base.checked_add(len).is_none() {
                return Err(IdError::RangeOverflows);
            }
            if box_uid >= len {
                return Err(IdError::BoxUidOutsideRange);
            }
            if box_gid >= len {
                return Err(IdError::BoxGidOutsideRange);
            }
            if holds_root(authority.kernel_root_uid, base, len) {
                return Err(IdError::RangeHoldsRootUid);
            }
            if holds_root(authority.kernel_root_gid, base, len) {
                return Err(IdError::RangeHoldsRootGid);
            }
            if holds_root(Some(daemon_uid), base, len) {
                return Err(IdError::RangeHoldsDaemonUid);
            }
            if holds_root(Some(daemon_gid), base, len) {
                return Err(IdError::RangeHoldsDaemonGid);
            }
            if daemon_uid == u32::MAX || daemon_gid == u32::MAX {
                return Err(IdError::RangeDaemonIdIsNoId);
            }
            if !authority.may_set_uids {
                return Err(IdError::RangeNeedsSetUid);
            }
            if !authority.may_set_gids {
                return Err(IdError::RangeNeedsSetGid);
            }
            if !lies_in_one_extent(authority.uid_extents, base, len) {
                return Err(IdError::RangeOutsideUidMap);
            }
            if !lies_in_one_extent(authority.gid_extents, base, len) {
                return Err(IdError::RangeOutsideGidMap);
            }
            if !authority.groups_may_be_cleared {
                return Err(IdError::RangeCannotClearGroups);
            }
            // `box_uid < len`, and `base + len` was checked above.
            let Some(box_kernel_uid) = base.checked_add(box_uid) else {
                return Err(IdError::RangeOverflows);
            };
            let Some(box_kernel_gid) = base.checked_add(box_gid) else {
                return Err(IdError::RangeOverflows);
            };
            let whole = MapLine {
                inside: 0,
                outside: base,
                count: len,
            };
            Ok(IdPlan {
                uid_map: whole,
                gid_map: whole,
                box_kernel_uid,
                box_kernel_gid,
                mount_uid_map: Some(MapLine {
                    inside: daemon_uid,
                    outside: box_kernel_uid,
                    count: 1,
                }),
                mount_gid_map: Some(MapLine {
                    inside: daemon_gid,
                    outside: box_kernel_gid,
                    count: 1,
                }),
            })
        }
    }
}

/// How many ids a box's range of its own holds: its root, the box user and
/// the overflow ids are among inside ids `0..65536`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RANGE_LEN: u32 = 65_536;

/// How many slots have a range: the last one's ends below 4294967295.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RANGE_SLOTS: u32 = 65_534;

/// The range of ids a daemon gives the box in `slot`, as the `base` and
/// `len` of an [`Identity::Range`]. A daemon that keeps each live box in a
/// slot of its own gives no two of them an id in common.
///
/// THEOREM I7: the ranges of two slots share no id, no range holds id 0,
/// and none reaches 4294967295. A slot has a range exactly when it is below
/// [`RANGE_SLOTS`]. Whether the daemon may write a range is [`plan_ids`]'s
/// to say (I5), and that no two live boxes share a slot is the daemon's.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result is Some <==> slot < RANGE_SLOTS,
        match result {
            Some((base, len)) => {
                &&& base == slot_range_base(slot as int)
                &&& len == RANGE_LEN
                &&& base != 0
                &&& base + len <= u32::MAX
            },
            None => true,
        },
))]
#[must_use]
pub fn range_of_slot(slot: u32) -> Option<(u32, u32)> {
    if slot >= RANGE_SLOTS {
        return None;
    }
    Some(((slot + 1) * RANGE_LEN, RANGE_LEN))
}

/// Whether `slot` is one of `taken`.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result == taken@.contains(slot),
))]
fn is_taken(taken: &[u32], slot: u32) -> bool {
    let mut at = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            at <= taken.len(),
            forall|i: int| 0 <= i < at ==> #[trigger] taken@[i] != slot,
        decreases
            taken.len() - at,
    ))]
    while at < taken.len() {
        if taken[at] == slot {
            return true;
        }
        at += 1;
    }
    false
}

/// The lowest slot that is none of `taken`, the slots of a daemon's live
/// boxes; `None` when every slot is taken.
///
/// THEOREM I8: the slot given is below [`RANGE_SLOTS`] and is none of
/// `taken`, every slot below it is one of them, and none is given only
/// when every slot is taken. So a daemon that gives each new box the slot
/// this names, over the slots of its live boxes, keeps each live box in a
/// slot of its own, which is what I7 asks of it.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Some(slot) => {
                &&& slot < RANGE_SLOTS
                &&& !taken@.contains(slot)
                &&& forall|lower: u32| lower < slot ==> #[trigger] taken@.contains(lower)
            },
            None => forall|slot: u32| slot < RANGE_SLOTS ==> #[trigger] taken@.contains(slot),
        },
))]
#[must_use]
pub fn free_slot(taken: &[u32]) -> Option<u32> {
    let mut slot = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            slot <= RANGE_SLOTS,
            forall|lower: u32| lower < slot ==> #[trigger] taken@.contains(lower),
        decreases
            RANGE_SLOTS - slot,
    ))]
    while slot < RANGE_SLOTS {
        if !is_taken(taken, slot) {
            return Some(slot);
        }
        slot += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        Authority, Extent, IdError, Identity, MapLine, RANGE_LEN, RANGE_SLOTS, free_slot, plan_ids,
        range_of_slot,
    };

    /// Every id but the one the kernel reads as no id.
    const EVERY_ID: [Extent; 1] = [Extent {
        first: 0,
        count: u32::MAX,
    }];

    /// Root of the first namespace with every capability.
    const ROOT: Authority<'static> = Authority {
        may_set_uids: true,
        may_set_gids: true,
        uid_extents: &EVERY_ID,
        gid_extents: &EVERY_ID,
        groups_may_be_cleared: true,
        kernel_root_uid: Some(0),
        kernel_root_gid: Some(0),
        may_set_file_capabilities: true,
    };

    /// A user of the first namespace with no capability.
    const USER: Authority<'static> = Authority {
        may_set_uids: false,
        may_set_gids: false,
        may_set_file_capabilities: false,
        ..ROOT
    };

    const RANGE: Identity = Identity::Range {
        box_uid: 1000,
        box_gid: 1000,
        base: 100_000,
        len: 65_536,
        daemon_uid: 0,
        daemon_gid: 0,
    };

    /// A self-mapped box can never set its groups; a box with a range can,
    /// so that its launch clears the ones it was born with.
    #[test]
    fn only_a_self_mapped_box_is_denied_setgroups() {
        let own = Identity::SelfMapped {
            box_uid: 1000,
            box_gid: 1000,
            daemon_uid: 1000,
            daemon_gid: 1000,
        };
        assert!(own.denies_setgroups());
        assert!(!RANGE.denies_setgroups());
    }

    #[test]
    fn a_daemon_that_is_kernel_root_cannot_self_map_a_box() {
        let identity = Identity::SelfMapped {
            box_uid: 1000,
            box_gid: 1000,
            daemon_uid: 0,
            daemon_gid: 0,
        };
        assert_eq!(plan_ids(identity, ROOT), Err(IdError::SelfMappedUidIsRoot));
        // The uid is judged by the uid's reading and the gid by the gid's.
        let gid_only = Authority {
            kernel_root_uid: None,
            ..ROOT
        };
        assert_eq!(
            plan_ids(identity, gid_only),
            Err(IdError::SelfMappedGidIsRoot)
        );
    }

    /// In a namespace whose map sends another id than 0 onto the kernel's
    /// id 0, that id is the one no box is given.
    #[test]
    fn the_id_that_is_kernel_root_is_refused_whatever_its_number() {
        let own = [
            Extent { first: 0, count: 5 },
            Extent { first: 5, count: 1 },
            Extent {
                first: 6,
                count: 65_530,
            },
        ];
        let authority = Authority {
            uid_extents: &own,
            gid_extents: &own,
            kernel_root_uid: Some(5),
            kernel_root_gid: None,
            ..ROOT
        };
        let own_id = |uid: u32, gid: u32| Identity::SelfMapped {
            box_uid: 1000,
            box_gid: 1000,
            daemon_uid: uid,
            daemon_gid: gid,
        };
        assert_eq!(
            plan_ids(own_id(5, 5), authority),
            Err(IdError::SelfMappedUidIsRoot)
        );
        assert!(plan_ids(own_id(0, 5), authority).is_ok());
        let range = |base: u32, len: u32| Identity::Range {
            box_uid: 0,
            box_gid: 0,
            base,
            len,
            daemon_uid: 0,
            daemon_gid: 0,
        };
        assert_eq!(
            plan_ids(range(5, 1), authority),
            Err(IdError::RangeHoldsRootUid)
        );
        assert!(plan_ids(range(6, 1000), authority).is_ok());
        let gids = Authority {
            kernel_root_uid: None,
            kernel_root_gid: Some(5),
            ..authority
        };
        assert_eq!(plan_ids(range(5, 1), gids), Err(IdError::RangeHoldsRootGid));
        // CAP_SETFCAP is asked of a line onto uid 0 and of no gid.
        let no_fcap = Authority {
            may_set_file_capabilities: false,
            ..authority
        };
        assert!(plan_ids(own_id(7, 0), no_fcap).is_ok());
    }

    /// The root of a namespace with one id: its id 0 is not the kernel's, it
    /// holds no range to give, and the one line onto itself is what the
    /// kernel lets it write.
    #[test]
    fn the_root_of_a_one_id_namespace_self_maps_a_box() {
        let own = [Extent { first: 0, count: 1 }];
        let authority = Authority {
            may_set_uids: true,
            may_set_gids: true,
            uid_extents: &own,
            gid_extents: &own,
            groups_may_be_cleared: false,
            kernel_root_uid: None,
            kernel_root_gid: None,
            may_set_file_capabilities: true,
        };
        let identity = Identity::SelfMapped {
            box_uid: 0,
            box_gid: 0,
            daemon_uid: 0,
            daemon_gid: 0,
        };
        let plan = plan_ids(identity, authority).unwrap();
        let line = MapLine {
            inside: 0,
            outside: 0,
            count: 1,
        };
        assert_eq!(plan.uid_map, line);
        assert_eq!(plan.gid_map, line);
        assert_eq!(plan.mount_uid_map, None);
        // The kernel writes a line onto uid 0 of the writer's namespace only
        // for a holder of CAP_SETFCAP.
        let without = Authority {
            may_set_file_capabilities: false,
            ..authority
        };
        assert_eq!(
            plan_ids(identity, without),
            Err(IdError::SelfMappedRootNeedsSetFcap)
        );
        // It has one id and a range needs more.
        let range = Identity::Range {
            box_uid: 0,
            box_gid: 0,
            base: 1,
            len: 1,
            daemon_uid: 0,
            daemon_gid: 0,
        };
        assert_eq!(plan_ids(range, authority), Err(IdError::RangeOutsideUidMap));
    }

    #[test]
    fn a_range_gives_the_box_user_a_kernel_id_of_its_own() {
        let identity = Identity::Range {
            box_uid: 1000,
            box_gid: 1000,
            base: 65536,
            len: 65536,
            daemon_uid: 0,
            daemon_gid: 0,
        };
        let plan = plan_ids(identity, ROOT).unwrap();
        assert_eq!(plan.box_kernel_uid, 66536);
        let whole = MapLine {
            inside: 0,
            outside: 65536,
            count: 65536,
        };
        assert_eq!(plan.uid_map, whole);
        assert_eq!(plan.gid_map, whole);
        assert_eq!(plan.uid_map.kernel_id_of(0), Some(65536));
        assert!(!plan.uid_map.maps_onto(0));
        assert_eq!(
            plan.mount_uid_map,
            Some(MapLine {
                inside: 0,
                outside: 66536,
                count: 1
            })
        );
    }

    /// A range that holds the daemon's own uid or gid is refused, and the
    /// mount map shows the daemon's own files as the box user's.
    #[test]
    fn a_range_holds_neither_of_its_daemons_ids() {
        let holder = Authority {
            may_set_uids: true,
            may_set_gids: true,
            uid_extents: &[Extent {
                first: 0,
                count: u32::MAX,
            }],
            gid_extents: &[Extent {
                first: 0,
                count: u32::MAX,
            }],
            ..USER
        };
        let range = |base: u32, daemon_uid: u32, daemon_gid: u32| Identity::Range {
            box_uid: 999,
            box_gid: 999,
            base,
            len: 65_536,
            daemon_uid,
            daemon_gid,
        };
        assert_eq!(
            plan_ids(range(1, 1000, 100_000), holder),
            Err(IdError::RangeHoldsDaemonUid)
        );
        assert_eq!(
            plan_ids(range(1, 100_000, 65_536), holder),
            Err(IdError::RangeHoldsDaemonGid)
        );
        assert_eq!(
            plan_ids(range(65_536, 65_536, 1000), holder),
            Err(IdError::RangeHoldsDaemonUid)
        );
        assert_eq!(
            plan_ids(range(65_536, 1000, u32::MAX), holder),
            Err(IdError::RangeDaemonIdIsNoId)
        );
        let plan = plan_ids(range(65_536, 1000, 1001), holder).unwrap();
        let line = |inside: u32| {
            Some(MapLine {
                inside,
                outside: 66_535,
                count: 1,
            })
        };
        assert_eq!(
            (plan.mount_uid_map, plan.mount_gid_map),
            (line(1000), line(1001))
        );
    }

    /// The uid decides neither way: root without the capabilities is refused
    /// a range, and a user holding them is given one.
    #[test]
    fn a_range_needs_both_capabilities_and_not_a_uid() {
        assert_eq!(plan_ids(RANGE, USER), Err(IdError::RangeNeedsSetUid));
        let uids_only = Authority {
            may_set_uids: true,
            ..USER
        };
        assert_eq!(plan_ids(RANGE, uids_only), Err(IdError::RangeNeedsSetGid));
        let holder = Authority {
            may_set_uids: true,
            may_set_gids: true,
            ..USER
        };
        assert!(plan_ids(RANGE, holder).is_ok());
    }

    #[test]
    fn a_range_lies_inside_one_extent_of_each_of_the_daemons_maps() {
        // Two extents that touch: 100000..165536 and 165536..231072.
        let two = [
            Extent {
                first: 100_000,
                count: 65_536,
            },
            Extent {
                first: 165_536,
                count: 65_536,
            },
        ];
        let authority = Authority {
            uid_extents: &two,
            gid_extents: &two,
            ..ROOT
        };
        let range = |base: u32, len: u32| Identity::Range {
            box_uid: 0,
            box_gid: 0,
            base,
            len,
            daemon_uid: 0,
            daemon_gid: 0,
        };
        // The whole of either extent, and the last id of the second.
        assert!(plan_ids(range(100_000, 65_536), authority).is_ok());
        assert!(plan_ids(range(165_536, 65_536), authority).is_ok());
        assert!(plan_ids(range(231_071, 1), authority).is_ok());
        // One id before the first, one past the second, and a range that
        // every id of is mapped but that spans the two.
        for (base, len) in [(99_999, 2), (231_071, 2), (165_535, 2)] {
            assert_eq!(
                plan_ids(range(base, len), authority),
                Err(IdError::RangeOutsideUidMap)
            );
        }
        // The gid map is judged by itself.
        let uids_only = Authority {
            uid_extents: &EVERY_ID,
            ..authority
        };
        assert_eq!(
            plan_ids(range(99_999, 2), uids_only),
            Err(IdError::RangeOutsideGidMap)
        );
        let none = Authority {
            uid_extents: &[],
            ..ROOT
        };
        assert_eq!(plan_ids(RANGE, none), Err(IdError::RangeOutsideUidMap));
    }

    #[test]
    fn a_range_is_refused_where_the_box_could_not_clear_its_groups() {
        let denied = Authority {
            groups_may_be_cleared: false,
            ..ROOT
        };
        assert_eq!(
            plan_ids(RANGE, denied),
            Err(IdError::RangeCannotClearGroups)
        );
    }

    /// The root of a namespace that holds a range gives a box a range from
    /// inside its own, and never its own id 0.
    #[test]
    fn a_namespace_root_gives_a_range_from_inside_its_own() {
        let own = [Extent {
            first: 0,
            count: 65_536,
        }];
        let authority = Authority {
            uid_extents: &own,
            gid_extents: &own,
            kernel_root_uid: None,
            kernel_root_gid: None,
            may_set_file_capabilities: true,
            ..ROOT
        };
        let range = |base: u32, len: u32| Identity::Range {
            box_uid: 0,
            box_gid: 0,
            base,
            len,
            daemon_uid: 0,
            daemon_gid: 0,
        };
        assert!(plan_ids(range(1000, 1000), authority).is_ok());
        assert_eq!(
            plan_ids(range(0, 1000), authority),
            Err(IdError::RangeStartsAtRoot)
        );
        assert_eq!(
            plan_ids(range(65_000, 1000), authority),
            Err(IdError::RangeOutsideUidMap)
        );
    }

    #[test]
    fn a_range_at_the_top_of_the_id_space_is_planned_or_refused_never_wrapped() {
        let range = |base: u32, len: u32| Identity::Range {
            box_uid: 0,
            box_gid: 0,
            base,
            len,
            daemon_uid: 0,
            daemon_gid: 0,
        };
        // The last id a map may hold is 4294967294.
        let fits = plan_ids(range(u32::MAX - 1, 1), ROOT).unwrap();
        assert_eq!(fits.box_kernel_uid, u32::MAX - 1);
        assert_eq!(fits.uid_map.kernel_id_of(0), Some(u32::MAX - 1));
        // 4294967295 is no id to the kernel, as a range's first id or its last.
        assert_eq!(
            plan_ids(range(u32::MAX, 1), ROOT),
            Err(IdError::RangeOverflows)
        );
        assert_eq!(
            plan_ids(range(u32::MAX - 1, 2), ROOT),
            Err(IdError::RangeOverflows)
        );
        assert_eq!(
            plan_ids(range(u32::MAX, 2), ROOT),
            Err(IdError::RangeOverflows)
        );
    }

    #[test]
    fn a_self_mapped_id_the_kernel_reads_as_no_id_is_refused() {
        let own =
            |box_uid: u32, box_gid: u32, daemon_uid: u32, daemon_gid: u32| Identity::SelfMapped {
                box_uid,
                box_gid,
                daemon_uid,
                daemon_gid,
            };
        for identity in [
            own(u32::MAX, 1000, 1000, 1000),
            own(1000, u32::MAX, 1000, 1000),
            own(1000, 1000, u32::MAX, 1000),
            own(1000, 1000, 1000, u32::MAX),
        ] {
            assert_eq!(plan_ids(identity, USER), Err(IdError::SelfMappedIdIsNoId));
        }
        let plan = plan_ids(own(u32::MAX - 1, 1000, 1000, 1000), USER).unwrap();
        assert_eq!(
            plan.uid_map,
            MapLine {
                inside: u32::MAX - 1,
                outside: 1000,
                count: 1
            }
        );
    }

    /// I7: the ranges of neighbouring slots meet and do not overlap, the
    /// first starts past id 0, the last ends below the id that is no id, a
    /// slot past the last has none, and root of the first namespace is
    /// planned each.
    #[test]
    fn each_slot_has_a_range_of_its_own() {
        assert_eq!(range_of_slot(0), Some((65_536, RANGE_LEN)));
        assert_eq!(range_of_slot(1), Some((131_072, RANGE_LEN)));
        let (last, len) = range_of_slot(RANGE_SLOTS - 1).unwrap();
        assert_eq!(
            u64::from(last) + u64::from(len),
            u64::from(u32::MAX) - 65_535
        );
        assert_eq!(range_of_slot(RANGE_SLOTS), None);
        assert_eq!(range_of_slot(u32::MAX), None);
        for slot in [0, 1, 1000, RANGE_SLOTS - 1] {
            let (base, len) = range_of_slot(slot).unwrap();
            let range = Identity::Range {
                box_uid: 1000,
                box_gid: 1000,
                base,
                len,
                daemon_uid: 0,
                daemon_gid: 0,
            };
            assert_eq!(plan_ids(range, ROOT).unwrap().box_kernel_uid, base + 1000);
        }
    }

    /// I8: the lowest slot no live box holds is given, in whatever order
    /// the held ones are named, and a slot that was freed is given again.
    #[test]
    fn the_lowest_free_slot_is_given() {
        assert_eq!(free_slot(&[]), Some(0));
        assert_eq!(free_slot(&[0, 1, 3]), Some(2));
        assert_eq!(free_slot(&[3, 1, 0, 2]), Some(4));
        assert_eq!(free_slot(&[1, 2]), Some(0));
        assert_eq!(free_slot(&[0, 0, RANGE_SLOTS, u32::MAX]), Some(1));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        Authority, Extent, Identity, MapLine, RANGE_LEN, RANGE_SLOTS, free_slot, plan_ids,
        range_of_slot,
    };

    /// I3 for one line: it covers at least one id, and on neither side does
    /// it reach 4294967295.
    fn assert_well_formed(line: MapLine) {
        assert!(line.count > 0);
        assert!(line.outside.checked_add(line.count).is_some());
        assert!(line.inside.checked_add(line.count).is_some());
    }

    /// Two extents of any place and size.
    fn any_extents() -> [Extent; 2] {
        [
            Extent {
                first: kani::any(),
                count: kani::any(),
            },
            Extent {
                first: kani::any(),
                count: kani::any(),
            },
        ]
    }

    /// Whether `base..base + len` lies in `extent`, in 64 bits.
    fn holds(extent: Extent, base: u32, len: u32) -> bool {
        u64::from(extent.first) <= u64::from(base)
            && u64::from(base) + u64::from(len) <= u64::from(extent.first) + u64::from(extent.count)
    }

    /// I1 to I4 for every self-mapped identity, whatever the daemon's
    /// authority.
    #[kani::proof]
    #[kani::unwind(3)]
    fn a_self_mapped_plan_never_reaches_kernel_root() {
        let box_uid: u32 = kani::any();
        let box_gid: u32 = kani::any();
        let daemon_uid: u32 = kani::any();
        let daemon_gid: u32 = kani::any();
        let identity = Identity::SelfMapped {
            box_uid,
            box_gid,
            daemon_uid,
            daemon_gid,
        };
        let (uids, gids) = (any_extents(), any_extents());
        let authority = Authority {
            may_set_uids: kani::any(),
            may_set_gids: kani::any(),
            uid_extents: &uids,
            gid_extents: &gids,
            groups_may_be_cleared: kani::any(),
            kernel_root_uid: kani::any(),
            kernel_root_gid: kani::any(),
            may_set_file_capabilities: kani::any(),
        };
        if let Ok(plan) = plan_ids(identity, authority) {
            // The id that is the kernel's id 0 is not mapped onto.
            if let Some(root) = authority.kernel_root_uid {
                assert!(!plan.uid_map.maps_onto(root));
                assert!(plan.box_kernel_uid != root);
            }
            if let Some(root) = authority.kernel_root_gid {
                assert!(!plan.gid_map.maps_onto(root));
                assert!(plan.box_kernel_gid != root);
            }
            if plan.uid_map.maps_onto(0) {
                assert!(authority.may_set_file_capabilities);
            }
            assert_well_formed(plan.uid_map);
            assert_well_formed(plan.gid_map);
            // Each map is the box's one id onto the daemon's.
            assert!(
                plan.uid_map
                    == MapLine {
                        inside: box_uid,
                        outside: daemon_uid,
                        count: 1,
                    }
            );
            assert!(
                plan.gid_map
                    == MapLine {
                        inside: box_gid,
                        outside: daemon_gid,
                        count: 1,
                    }
            );
            assert!(plan.uid_map.kernel_id_of(box_uid) == Some(plan.box_kernel_uid));
            assert!(plan.gid_map.kernel_id_of(box_gid) == Some(plan.box_kernel_gid));
            assert!(plan.mount_uid_map.is_none());
            assert!(plan.mount_gid_map.is_none());
            kani::cover!(
                daemon_uid == u32::MAX - 1 && box_uid == 0,
                "the highest daemon id is planned, for a box user that is id 0 inside"
            );
            kani::cover!(
                daemon_uid == 0 && daemon_gid == 0,
                "a daemon whose id 0 is not the kernel's maps a box onto it"
            );
        }
    }

    /// I1 to I6 for every range identity, whatever the daemon's authority.
    #[kani::proof]
    #[kani::unwind(3)]
    fn a_range_plan_never_reaches_kernel_root() {
        let box_uid: u32 = kani::any();
        let box_gid: u32 = kani::any();
        let base: u32 = kani::any();
        let len: u32 = kani::any();
        let daemon_uid: u32 = kani::any();
        let daemon_gid: u32 = kani::any();
        let identity = Identity::Range {
            box_uid,
            box_gid,
            base,
            len,
            daemon_uid,
            daemon_gid,
        };
        let (uids, gids) = (any_extents(), any_extents());
        let authority = Authority {
            may_set_uids: kani::any(),
            may_set_gids: kani::any(),
            uid_extents: &uids,
            gid_extents: &gids,
            groups_may_be_cleared: kani::any(),
            kernel_root_uid: kani::any(),
            kernel_root_gid: kani::any(),
            may_set_file_capabilities: kani::any(),
        };
        if let Ok(plan) = plan_ids(identity, authority) {
            assert!(!plan.uid_map.maps_onto(0));
            assert!(!plan.gid_map.maps_onto(0));
            assert_well_formed(plan.uid_map);
            assert_well_formed(plan.gid_map);
            // Each map is the whole range and nothing beside it.
            let whole = MapLine {
                inside: 0,
                outside: base,
                count: len,
            };
            assert!(plan.uid_map == whole);
            assert!(plan.gid_map == whole);
            assert!(plan.uid_map.kernel_id_of(box_uid) == Some(plan.box_kernel_uid));
            assert!(plan.gid_map.kernel_id_of(box_gid) == Some(plan.box_kernel_gid));
            assert!(plan.box_kernel_uid != 0);
            assert!(plan.box_kernel_gid != 0);
            // The namespace's own root is not kernel root either.
            assert!(plan.uid_map.kernel_id_of(0) != Some(0));
            if let Some(root) = authority.kernel_root_uid {
                assert!(!plan.uid_map.maps_onto(root));
                assert!(plan.box_kernel_uid != root);
            }
            if let Some(root) = authority.kernel_root_gid {
                assert!(!plan.gid_map.maps_onto(root));
                assert!(plan.box_kernel_gid != root);
            }
            // No process of the box runs as its daemon.
            assert!(!plan.uid_map.maps_onto(daemon_uid));
            assert!(!plan.gid_map.maps_onto(daemon_gid));
            let expected_uid = MapLine {
                inside: daemon_uid,
                outside: plan.box_kernel_uid,
                count: 1,
            };
            let expected_gid = MapLine {
                inside: daemon_gid,
                outside: plan.box_kernel_gid,
                count: 1,
            };
            assert_well_formed(expected_uid);
            assert_well_formed(expected_gid);
            assert!(plan.mount_uid_map == Some(expected_uid));
            assert!(plan.mount_gid_map == Some(expected_gid));
            assert!(!expected_uid.maps_onto(0));
            assert!(!expected_gid.maps_onto(0));
            // I5: the kernel lets this daemon write the range, and the box
            // can clear its groups.
            assert!(authority.may_set_uids);
            assert!(authority.may_set_gids);
            assert!(holds(uids[0], base, len) || holds(uids[1], base, len));
            assert!(holds(gids[0], base, len) || holds(gids[1], base, len));
            assert!(authority.groups_may_be_cleared);
            kani::cover!(
                base.checked_add(len) == Some(u32::MAX),
                "a range that ends at the highest id is planned"
            );
            kani::cover!(
                !holds(uids[0], base, len) && authority.kernel_root_uid.is_none(),
                "a range in the second extent of a namespace's root is planned"
            );
        }
    }

    /// I7 for every two slots: each has a range exactly when it is below
    /// the count of slots, and two ranges share no id, hold no id 0 and end
    /// below 4294967295.
    #[kani::proof]
    fn the_ranges_of_two_slots_share_no_id() {
        let (a, b): (u32, u32) = (kani::any(), kani::any());
        kani::assume(a != b);
        assert!(range_of_slot(a).is_some() == (a < RANGE_SLOTS));
        if let (Some((first, len)), Some((second, other))) = (range_of_slot(a), range_of_slot(b)) {
            let (first, second) = (u64::from(first), u64::from(second));
            assert!(len == RANGE_LEN && other == RANGE_LEN);
            assert!(first != 0 && second != 0);
            assert!(first + u64::from(len) <= u64::from(u32::MAX));
            assert!(first + u64::from(len) <= second || second + u64::from(other) <= first);
        }
        kani::cover!(
            a == RANGE_SLOTS - 1 && range_of_slot(a).is_some(),
            "the last slot has a range"
        );
    }

    /// I8 for any three live boxes: a slot is given, it is none of theirs
    /// and has a range, and every slot below it is one of theirs.
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_slot_given_is_no_live_boxs() {
        let taken: [u32; 3] = kani::any();
        let Some(slot) = free_slot(&taken) else {
            panic!("three boxes hold every slot");
        };
        assert!(range_of_slot(slot).is_some());
        assert!(taken[0] != slot && taken[1] != slot && taken[2] != slot);
        let mut lower = 0;
        while lower < slot {
            assert!(taken[0] == lower || taken[1] == lower || taken[2] == lower);
            lower += 1;
        }
        kani::cover!(slot == 3, "the slot past three live boxes is given");
    }
}
