//! Socket paths and the vsock port for the per-PTask gvproxy shuttle.
//!
//! `minvmd` registers [`VSOCK_GVPROXY_SHUTTLE_PORT`] with libkrun with `listen = false`, so the
//! guest initiates the connection and libkrun dials the egress gate's UNIX socket
//! ([`crate::net::egress_gate`]), which relays admitted frames to the gvproxy switch socket.

use std::io;
use std::path::PathBuf;

/// The vsock port the guest shuttle connects to (CID 2, the host) to reach the egress gate. It
/// must differ from [`crate::cmd::VSOCK_MARKER_PORT`] and [`crate::sock::VSOCK_BRIDGE_PORT`].
pub use switch::VSOCK_GVPROXY_SHUTTLE_PORT;

/// The host UNIX socket path the gvproxy switch listens on, beside the minimald bridge socket in
/// the mode 0700 directory [`crate::sock::prepare_socket_dir`] creates.
///
/// # Errors
///
/// Propagates [`crate::sock::resolve_uds_path`]'s error.
pub fn resolve_switch_sock() -> io::Result<PathBuf> {
    Ok(switch_sock_beside(&crate::sock::resolve_uds_path()?))
}

/// The host UNIX socket path the egress gate listens on, beside the switch socket
/// [`resolve_switch_sock`] names. Its name differs from every other socket the daemon owns.
///
/// # Errors
///
/// Propagates [`crate::sock::resolve_uds_path`]'s error.
pub fn resolve_gate_sock() -> io::Result<PathBuf> {
    Ok(gate_sock_beside(&crate::sock::resolve_uds_path()?))
}

/// Pure, so it is testable without mutating the process environment.
fn switch_sock_beside(uds: &std::path::Path) -> PathBuf {
    uds.parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("gvproxy-switch.sock")
}

/// The egress gate's socket path beside `uds`. `gate_sock_beside(switch_sock_beside(uds))` equals
/// `gate_sock_beside(uds)`, so it can be derived from the switch socket.
pub(crate) fn gate_sock_beside(uds: &std::path::Path) -> PathBuf {
    uds.parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("gvproxy-gate.sock")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shuttle_port_is_distinct_from_other_vsock_ports() {
        assert_ne!(VSOCK_GVPROXY_SHUTTLE_PORT, crate::cmd::VSOCK_MARKER_PORT);
        assert_ne!(VSOCK_GVPROXY_SHUTTLE_PORT, crate::sock::VSOCK_BRIDGE_PORT);
    }

    #[test]
    fn switch_sock_sits_beside_the_bridge_socket() {
        let uds = std::path::Path::new("/run/user/1000/minimal/bridge.sock");
        assert_eq!(
            switch_sock_beside(uds),
            PathBuf::from("/run/user/1000/minimal/gvproxy-switch.sock")
        );
    }

    #[test]
    fn gate_sock_sits_beside_the_bridge_socket() {
        let uds = std::path::Path::new("/run/user/1000/minimal/bridge.sock");
        assert_eq!(
            gate_sock_beside(uds),
            PathBuf::from("/run/user/1000/minimal/gvproxy-gate.sock")
        );
    }

    #[test]
    fn gate_sock_from_the_switch_sock_is_the_gate_sock() {
        let uds = std::path::Path::new("/run/user/1000/minimal/bridge.sock");
        assert_eq!(
            gate_sock_beside(&switch_sock_beside(uds)),
            gate_sock_beside(uds),
            "deriving the gate socket from the switch socket keeps it beside the bridge"
        );
    }
}
