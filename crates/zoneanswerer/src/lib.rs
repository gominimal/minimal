//! The host's box-name service for `*.min.internal`: the answerer that serves the zone on the
//! host loopback, the channel nodes publish their rows on, and the host-global address book.
//!
//! The VM host daemon (`minvmd`) and the installed service (`minzoned`) both run it, so it links
//! nothing of the VM program.

pub mod answerer;
pub mod names;
pub mod sock;
