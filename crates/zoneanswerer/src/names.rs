//! The spellings a box's name takes in the box zone, and which addresses a zone answer may carry.

use std::net::Ipv4Addr;

use boxes::core::zone_answer;

/// The node namespace's row name under the zone: `minimald.min.internal`. The row never travels
/// the answerer channel, because every VM's table holds the same name and a second VM's
/// registration would clash with the first writer's. The holder's own node row answers host-side.
#[must_use]
pub fn node_zone_name() -> String {
    zone_name(zone_answer::NODE_ROW_LABEL)
}

/// A namespace's name under the zone apex, as the zone view holds it: `<name>.min.internal`. The
/// name passes through as declared, because the view normalizes what it is given.
#[must_use]
pub fn zone_name(name: &str) -> String {
    format!("{name}.{}", zone_answer::ZONE_APEX)
}

/// The one form a box's registry name is compared in wherever it keys the box's published address:
/// the answerer's allocations and releases, in-flight registrations, row name lookups,
/// name-collision refusals and withdrawal name proofs. Names are DNS labels, so the fold is ASCII
/// lower-case: "Web" and "web" are one box to the answerer, and must be one to everything its hold
/// is checked against.
#[must_use]
pub fn canonical_box_name(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// Whether `addr` is one an A answer in the box zone may carry: the host's shared loopback address,
/// or an address from the reserved local range boxes are published at. Anything else, a box's
/// switch lease inside the guest's fabric or an address another host holds, is not reachable from
/// the host OS, so a name held only there answers NODATA. The same gate the native daemon's
/// registry applies (`minimald::net::dns::is_host_answerable`), restated against the range's one
/// definition in the switch crate so the two cannot drift.
#[must_use]
pub fn is_host_answerable(addr: Ipv4Addr) -> bool {
    addr == Ipv4Addr::LOCALHOST || in_reserved_local_range(addr)
}

/// Whether `addr` falls in the reserved local range the address plan publishes boxes at.
#[must_use]
pub fn in_reserved_local_range(addr: Ipv4Addr) -> bool {
    let (network, prefix) = switch::RESERVED_LOCAL_RANGE;
    let host_bits = 32 - u32::from(prefix);
    // A /0 range would mean "every address"; the shift below needs a
    // network part to keep.
    if host_bits >= 32 {
        return true;
    }
    let mask = u32::MAX << host_bits;
    u32::from(network) & mask == u32::from(addr) & mask
}
