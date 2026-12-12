//! A bind probe over the reserved local range: one TCP `bind` with port 0 per address of
//! [`RESERVED_LOCAL_RANGE`], answering whether this host's loopback carries the range.
//!
//! Port 0 cannot collide with a live listener. A missing address fails with `EADDRNOTAVAIL`,
//! where a *connect* to it would hang until timeout. A partly aliased range reads as absent,
//! since the allocator could hand out a missing address. Linux carries all of `127/8` on `lo`,
//! so there the range always reads present.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};

use crate::RESERVED_LOCAL_RANGE;

/// What the probe found, over the whole reserved local range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeProbe {
    /// How many addresses bound.
    pub bound: usize,
    /// How many addresses the probe covered.
    pub probed: usize,
    /// The first address that refused the bind, and the refusal. `None` when every address bound.
    pub first_failure: Option<(Ipv4Addr, io::ErrorKind)>,
}

impl RangeProbe {
    /// The verdict for a probe that never ran. Reads as absent, so a lost probe cannot report the
    /// range present.
    pub fn failed_to_run() -> Self {
        RangeProbe {
            bound: 0,
            probed: 0,
            first_failure: None,
        }
    }

    /// Whether every probed address bound, and at least one was probed.
    pub fn present(&self) -> bool {
        self.bound == self.probed && self.probed > 0
    }

    /// Whether the range reads absent, wholly or partly.
    pub fn interim(&self) -> bool {
        !self.present()
    }

    /// The publish surface the verdict picks, for a log line.
    pub fn surface(&self) -> &'static str {
        if self.interim() {
            "127.0.0.1-interim"
        } else {
            "reserved-range"
        }
    }

    /// One line for a log and the diagnostics bundle.
    pub fn summary(&self) -> String {
        let (base, prefix_bits) = RESERVED_LOCAL_RANGE;
        match self.first_failure {
            None => format!("{base}/{prefix_bits} {}/{} bound", self.bound, self.probed),
            Some((addr, kind)) => format!(
                "{base}/{prefix_bits} {}/{} bound; first refusal {addr} ({kind:?})",
                self.bound, self.probed
            ),
        }
    }
}

/// The host port the forwarder-conducted range probe binds at each address of the reserved
/// local range. It is fixed and obscure so that no box's declaration is likely to name it.
pub const RANGE_PROBE_PORT: u16 = 21064;

/// The `remote` every round of the forwarder-conducted range probe names. Never dialed. The
/// host-side egress gate admits a round by this exact spelling.
pub const RANGE_PROBE_REMOTE: &str = "127.0.0.1:1";

/// Every usable address in the reserved local range: host part 1..=254, without the network
/// and broadcast forms. These are exactly the aliases the range install step creates.
pub fn range_hosts() -> impl Iterator<Item = Ipv4Addr> {
    let (base, prefix_bits) = RESERVED_LOCAL_RANGE;
    let hosts = 1u32 << (32 - u32::from(prefix_bits));
    let base = u32::from(base);
    (1..hosts - 1).map(move |host| Ipv4Addr::from(base + host))
}

/// The real probe: one `bind((addr, 0))` per address in the reserved local range.
/// Blocking, so an async caller runs it on a blocking thread.
pub fn probe() -> RangeProbe {
    probe_over(range_hosts(), |addr| {
        TcpListener::bind(SocketAddrV4::new(addr, 0)).map(|_| ())
    })
}

/// The probe over an injected bind. Linux carries all of `127/8` on `lo`, so only injection
/// can produce the absent arm there.
pub fn probe_over(
    hosts: impl Iterator<Item = Ipv4Addr>,
    bind: impl Fn(Ipv4Addr) -> io::Result<()>,
) -> RangeProbe {
    let mut probe = RangeProbe::failed_to_run();
    for addr in hosts {
        probe.probed += 1;
        match bind(addr) {
            Ok(()) => probe.bound += 1,
            Err(e) => {
                probe.first_failure.get_or_insert((addr, e.kind()));
            }
        }
    }
    probe
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A binder that always refuses, like a host whose `lo0` has no range alias.
    fn absent(_: Ipv4Addr) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::AddrNotAvailable))
    }

    /// A binder that always succeeds: the whole range binds.
    fn present(_: Ipv4Addr) -> io::Result<()> {
        Ok(())
    }

    #[test]
    fn a_whole_range_of_refusals_reads_absent_and_interim() {
        let probe = probe_over(range_hosts(), absent);
        assert_eq!(probe.probed, 254, "the probe covers every usable host");
        assert_eq!(probe.bound, 0);
        assert!(!probe.present());
        assert!(probe.interim(), "an absent range reads as the interim");
        assert_eq!(probe.surface(), "127.0.0.1-interim");
        assert_eq!(
            probe.first_failure,
            Some((
                Ipv4Addr::new(127, 0, 64, 1),
                io::ErrorKind::AddrNotAvailable
            )),
            "the first missing alias is the one the summary names"
        );
        assert!(
            probe.summary().contains("first refusal 127.0.64.1"),
            "{}",
            probe.summary()
        );
    }

    #[test]
    fn a_whole_range_of_binds_reads_present() {
        let probe = probe_over(range_hosts(), present);
        assert!(probe.present());
        assert!(!probe.interim());
        assert_eq!(probe.surface(), "reserved-range");
        assert_eq!(probe.first_failure, None);
    }

    /// One missing alias fails the whole range: a connect to it would hang, not refuse.
    #[test]
    fn a_partial_alias_set_reads_absent() {
        let probe = probe_over(range_hosts(), |addr| {
            if addr.octets()[3] == 100 {
                absent(addr)
            } else {
                Ok(())
            }
        });
        assert_eq!(probe.probed, 254);
        assert_eq!(probe.bound, 253);
        assert!(
            !probe.present(),
            "the one missing alias fails the whole range"
        );
        assert!(probe.interim());
        assert_eq!(
            probe.first_failure.map(|(a, _)| a),
            Some(Ipv4Addr::new(127, 0, 64, 100))
        );
    }

    /// A probe that never ran reads as absent, never as present.
    #[test]
    fn a_probe_that_never_ran_reads_absent() {
        let probe = RangeProbe::failed_to_run();
        assert!(!probe.present());
        assert!(probe.interim());
    }

    /// Whether the range reads present depends on the host, so only coverage and consistency are
    /// pinned.
    // Binds real TCP sockets, which Miri's isolation refuses.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn the_real_probe_covers_the_whole_range() {
        let probe = probe();
        assert_eq!(probe.probed, 254, "every usable host in the /24");
        assert!(probe.bound <= probe.probed);
        assert_eq!(probe.interim(), !probe.present());
        assert_eq!(
            probe.first_failure.is_none(),
            probe.present(),
            "a present range records no refusal: {probe:?}"
        );
        #[cfg(target_os = "linux")]
        assert!(
            probe.present(),
            "on Linux 127/8 is local to lo, so the range binds: {}",
            probe.summary()
        );
    }
}
