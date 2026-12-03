//! AF_VSOCK streams and listeners for the in-VM daemon, every descriptor
//! close-on-exec from the call that creates it (inbox#1341).
//!
//! tokio-vsock 0.7's `VsockStream::connect` creates its socket without
//! `SOCK_CLOEXEC` and then passes `O_CLOEXEC` to `fcntl(F_SETFL)`, which
//! ignores it: `F_SETFL` sets file status flags, and close-on-exec is a
//! descriptor flag (`F_SETFD`). Every stream it connects therefore stays open
//! across `execve`, and every process the daemon starts afterwards holds a
//! copy — the host switch's shuttle connections among them. Its listener's
//! accept sets the flag in a second call after `accept(2)`, so a fork on
//! another thread between the two calls takes the accepted stream with it.
//!
//! This module makes each socket with the flag in the call that creates it —
//! `socket(2)` with `SOCK_CLOEXEC`, `accept4(2)` with `SOCK_CLOEXEC` — and
//! hands back tokio-vsock's own [`VsockStream`], so the callers keep the type
//! they read and write through. `crates/minimald/clippy.toml` refuses the two
//! tokio-vsock calls this replaces.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};

use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, accept4, connect as nix_connect, getpeername, getsockopt,
    socket, sockopt,
};
use tokio::io::unix::AsyncFd;
pub use tokio_vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockAddr, VsockStream};

/// Connects an AF_VSOCK stream to `addr`, close-on-exec from creation.
///
/// The connect is non-blocking and awaited the way tokio-vsock awaits its
/// own: the socket turns writable once the handshake settles, and
/// `SO_ERROR` then says which way it went.
///
/// # Errors
///
/// The socket could not be created, the connect failed, or the stream could
/// not be registered with the runtime.
pub async fn connect(addr: VsockAddr) -> io::Result<VsockStream> {
    let fd = stream_socket()?;
    match nix_connect(fd.as_raw_fd(), &addr) {
        Ok(()) => {}
        Err(nix::errno::Errno::EINPROGRESS) => {
            // SAFETY: the `AsyncFd` owns the `OwnedFd` until `into_inner`
            // below, and nothing closes or replaces its descriptor meanwhile.
            let pending = unsafe { AsyncFd::register(fd) }?;
            // Readiness is all the wait is for; `SO_ERROR` below says what
            // the handshake came to.
            pending.writable().await?.retain_ready();
            let failed = getsockopt(pending.get_ref(), sockopt::SocketError)?;
            if failed != 0 {
                return Err(io::Error::from_raw_os_error(failed));
            }
            return stream_of(pending.into_inner());
        }
        Err(errno) => return Err(errno.into()),
    }
    stream_of(fd)
}

/// A new AF_VSOCK stream socket, close-on-exec and non-blocking.
fn stream_socket() -> io::Result<OwnedFd> {
    Ok(socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )?)
}

/// A connected socket as tokio-vsock's stream type.
fn stream_of(fd: OwnedFd) -> io::Result<VsockStream> {
    VsockStream::new(vsock::VsockStream::from(fd))
}

/// An AF_VSOCK listener whose accepted streams are close-on-exec from the
/// `accept4(2)` that creates them.
#[derive(Debug)]
pub struct VsockListener {
    inner: AsyncFd<OwnedFd>,
}

impl VsockListener {
    /// Binds and listens on `addr`. The vsock crate creates the listening
    /// socket with `SOCK_CLOEXEC` already; only its accept is replaced.
    ///
    /// # Errors
    ///
    /// The socket could not be created, bound or put into listening mode,
    /// or could not be registered with the runtime.
    pub fn bind(addr: VsockAddr) -> io::Result<Self> {
        let listener = vsock::VsockListener::bind(&addr)?;
        listener.set_nonblocking(true)?;
        // SAFETY: the `AsyncFd` owns the listener's `OwnedFd` for the
        // listener's whole life and hands out only borrows of it, so the
        // descriptor stays open and names the same socket throughout.
        let inner = unsafe { AsyncFd::register(OwnedFd::from(listener)) }?;
        Ok(Self { inner })
    }

    /// Accepts one connection, returning its stream and its peer's address.
    ///
    /// # Errors
    ///
    /// The accept failed, the peer's address could not be read, or the
    /// stream could not be registered with the runtime.
    pub async fn accept(&self) -> io::Result<(VsockStream, VsockAddr)> {
        loop {
            let mut guard = self.inner.readable().await?;
            let accepted = guard.try_io(|listener| {
                accept4(
                    listener.as_raw_fd(),
                    SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
                )
                .map_err(io::Error::from)
            });
            match accepted {
                Ok(Ok(raw)) => {
                    // SAFETY: `accept4` returned a new descriptor nothing else owns.
                    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                    let peer = getpeername::<VsockAddr>(fd.as_raw_fd())?;
                    return Ok((stream_of(fd)?, peer));
                }
                Ok(Err(error)) => return Err(error),
                Err(_would_block) => {}
            }
        }
    }
}

impl AsRawFd for VsockListener {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.get_ref().as_raw_fd()
    }
}

impl AsFd for VsockListener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.get_ref().as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether `fd` carries `FD_CLOEXEC`.
    fn cloexec(fd: RawFd) -> bool {
        // SAFETY: `fcntl(F_GETFD)` only reads the descriptor's flags.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(
            flags >= 0,
            "F_GETFD on {fd}: {}",
            io::Error::last_os_error()
        );
        flags & libc::FD_CLOEXEC != 0
    }

    /// Whether this host can make AF_VSOCK sockets at all; a kernel without
    /// the vsock core answers `EAFNOSUPPORT`, and the tests say so and stop.
    fn vsock_here(what: &str) -> Option<OwnedFd> {
        match stream_socket() {
            Ok(fd) => Some(fd),
            Err(error) => {
                eprintln!("skipping {what}: no AF_VSOCK socket on this host ({error})");
                None
            }
        }
    }

    #[test]
    fn a_new_stream_socket_is_close_on_exec() {
        let Some(fd) = vsock_here("a_new_stream_socket_is_close_on_exec") else {
            return;
        };
        assert!(
            cloexec(fd.as_raw_fd()),
            "the shuttle's socket must be close-on-exec"
        );
    }

    /// The listener, and both ends of a connection over the loopback
    /// transport where the host has one (`vsock_loopback`): each end is
    /// close-on-exec. A host without the loopback transport checks the
    /// listener alone.
    #[tokio::test]
    async fn a_listener_and_both_ends_of_a_connection_are_close_on_exec() {
        if vsock_here("a_listener_and_both_ends_of_a_connection_are_close_on_exec").is_none() {
            return;
        }
        let listener =
            match VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, libc::VMADDR_PORT_ANY)) {
                Ok(listener) => listener,
                Err(error) => {
                    eprintln!("skipping: no AF_VSOCK listener on this host ({error})");
                    return;
                }
            };
        assert!(
            cloexec(listener.as_raw_fd()),
            "the listener must be close-on-exec"
        );
        let port = match nix::sys::socket::getsockname::<VsockAddr>(listener.as_raw_fd()) {
            Ok(addr) => addr.port(),
            Err(error) => panic!("reading the listener's port: {error}"),
        };
        let bound = std::time::Duration::from_secs(10);
        // The kernel completes the handshake from the listener's backlog, so
        // the connect settles before anything accepts.
        let dialed = match tokio::time::timeout(
            bound,
            connect(VsockAddr::new(libc::VMADDR_CID_LOCAL, port)),
        )
        .await
        {
            Ok(Ok(dialed)) => dialed,
            Ok(Err(error)) => {
                eprintln!("skipping the connection half: no vsock loopback here ({error})");
                return;
            }
            Err(_) => {
                eprintln!("skipping the connection half: the loopback connect did not settle");
                return;
            }
        };
        let (accepted, _peer) = tokio::time::timeout(bound, listener.accept())
            .await
            .expect("the connected stream is accepted within the bound")
            .expect("accepting the connected stream");
        assert!(
            cloexec(dialed.as_raw_fd()),
            "a connected stream must be close-on-exec"
        );
        assert!(
            cloexec(accepted.as_raw_fd()),
            "an accepted stream must be close-on-exec"
        );
    }
}
