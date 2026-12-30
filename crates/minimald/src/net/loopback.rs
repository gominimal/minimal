//! Session-start loopback probe: re-exports `switch::loopback` and holds the test stand-in
//! the `CreateSession` handler reads.
//!
//! The probe measures the daemon's own host. The daemon is a Linux process, native or a libkrun
//! guest, and on Linux all of `127/8` is local to `lo`, so the probe always reads the range
//! present. A VM-backed daemon takes the host's verdict from the forwarder's walk instead.

pub use ::switch::loopback::{RangeProbe, probe};

/// Process-global, so a test that installs one holds `box_runtime::PROBE_TEST_MUTEX` against
/// every other test that drives a create.
#[cfg(any(test, feature = "test-support"))]
static PROBE_STANDIN: std::sync::Mutex<Option<fn() -> RangeProbe>> = std::sync::Mutex::new(None);

/// Installs the probe the session-start path will see.
#[cfg(any(test, feature = "test-support"))]
pub fn install_probe_standin(probe: fn() -> RangeProbe) {
    *PROBE_STANDIN.lock().unwrap() = Some(probe);
}

/// Clears the test stand-in, restoring the real bind probe.
#[cfg(any(test, feature = "test-support"))]
pub fn clear_probe_standin() {
    *PROBE_STANDIN.lock().unwrap() = None;
}

/// The installed stand-in, else the real [`probe`].
#[cfg(any(test, feature = "test-support"))]
pub fn session_start_probe() -> RangeProbe {
    let standin = *PROBE_STANDIN.lock().unwrap();
    (standin.unwrap_or(probe))()
}
