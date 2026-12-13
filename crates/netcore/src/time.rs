//! Points in time and lengths of time, in milliseconds.
//!
//! The crate reads no clock. An `Instant` counts milliseconds from an origin the caller fixes,
//! the same origin for every call about one box.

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
