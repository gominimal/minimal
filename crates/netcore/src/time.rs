//! Points in time and lengths of time, in milliseconds.
//!
//! Layer 0 of the crate, a leaf: a value with one meaning. It uses no other
//! module ([`crate`] lists the layers).
//!
//! Every public function of the crate that is told the time takes an
//! [`Instant`], and the constructors that take a length of time take a
//! [`Span`]. The two cannot be passed for each other, and neither can be
//! passed as a bare number, so a caller says which it means and in which
//! unit where it makes the value.
//!
//! The crate reads no clock. An `Instant` counts milliseconds from an origin
//! the caller fixes, the same origin for every call about one box. The
//! specifications are written in milliseconds and read the `ms` field.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// A point in time: milliseconds since the caller's origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Instant {
    pub ms: u64,
}

/// A length of time, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Span {
    pub ms: u64,
}
