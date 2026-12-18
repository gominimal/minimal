//! AF_VSOCK streams and listeners for the in-VM daemon, every descriptor close-on-exec from the
//! call that creates it.
//!
//! tokio-vsock before 0.7.3 creates the socket for `VsockStream::connect` without `SOCK_CLOEXEC`
//! and then passes `O_CLOEXEC` to `fcntl(F_SETFL)`, which ignores it because close-on-exec is a
//! descriptor flag (`F_SETFD`). Every stream it connects stays open across `execve`, so every
//! process the daemon starts holds a copy. The accept in vsock before 0.5.5 sets the flag in a
//! second call after `accept(2)`, so a fork on another thread between the two calls takes the
//! accepted stream with it.
//!
//! This module uses `socket(2)` and `accept4(2)` with `SOCK_CLOEXEC` and returns tokio-vsock's own
//! [`VsockStream`]. It can give way to the upstream calls once the workspace `Cargo.toml`
//! requires tokio-vsock `0.7.3` and vsock `0.5.5`, because the requirements `0.7` and `0.5` still
//! admit releases without the fix. `crates/minimald/clippy.toml` refuses the two tokio-vsock calls
//! this replaces.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};

use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, connect as nix_connect, getsockopt, socket, sockopt,
};
use tokio::io::unix::AsyncFd;
pub use tokio_vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockAddr, VsockStream};

/// Connects an AF_VSOCK stream to `addr`, close-on-exec from creation.
///
/// The socket turns writable once the handshake settles, and `SO_ERROR` then says which way it
/// went.
///
/// # Errors
///
/// The socket could not be created, the connect failed, or the stream could
/// not be registered with the runtime.
pub async fn connect(addr: VsockAddr) -> io::Result<VsockStream> {
    let fd = stream_socket()?;
    // tokio-vsock's `VsockAddr` is the type of the nix version the vsock crate links, which need
    // not be the version this crate calls.
    let addr = nix::sys::socket::VsockAddr::new(addr.cid(), addr.port());
    match nix_connect(fd.as_raw_fd(), &addr) {
        Ok(()) => {}
        Err(nix::errno::Errno::EINPROGRESS) => {
            // SAFETY: the `AsyncFd` owns the `OwnedFd` until `into_inner`
            // below, and nothing closes or replaces its descriptor meanwhile.
            let pending = unsafe { AsyncFd::register(fd) }?;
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

fn stream_socket() -> io::Result<OwnedFd> {
    Ok(socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )?)
}

fn stream_of(fd: OwnedFd) -> io::Result<VsockStream> {
    VsockStream::new(vsock::VsockStream::from(fd))
}

/// An AF_VSOCK listener whose accepted streams are close-on-exec from `accept4(2)`.
#[derive(Debug)]
pub struct VsockListener {
    inner: AsyncFd<OwnedFd>,
}

impl VsockListener {
    /// Binds and listens on `addr`. The vsock crate creates the listening socket with
    /// `SOCK_CLOEXEC` already.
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
    /// The accept failed with anything but `EINTR` or `EAGAIN`, which it
    /// retries, or the stream could not be registered with the runtime.
    pub async fn accept(&self) -> io::Result<(VsockStream, VsockAddr)> {
        let (fd, peer) = accept_with(&self.inner, accept4_vsock).await?;
        Ok((stream_of(fd)?, peer))
    }
}

/// Waits for `listener` to turn readable and accepts with `accept`, retrying `EINTR` and
/// `EAGAIN` as tokio-vsock's own accept loop does. The server's accept loop stops on an error
/// this returns.
async fn accept_with(
    listener: &AsyncFd<OwnedFd>,
    mut accept: impl FnMut(BorrowedFd<'_>) -> io::Result<(OwnedFd, VsockAddr)>,
) -> io::Result<(OwnedFd, VsockAddr)> {
    loop {
        let mut guard = listener.readable().await?;
        match guard.try_io(|listener| accept(listener.get_ref().as_fd())) {
            Ok(Ok(accepted)) => return Ok(accepted),
            Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
            Ok(Err(error)) => return Err(error),
            Err(_would_block) => {}
        }
    }
}

/// The peer's address comes from the same call, so no second call can fail on a peer that has
/// gone since.
fn accept4_vsock(listener: BorrowedFd<'_>) -> io::Result<(OwnedFd, VsockAddr)> {
    // SAFETY: `sockaddr_vm` is plain integers, for which all zeroes is valid.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
    // SAFETY: `accept4(2)` writes at most `len` bytes of the peer's address
    // into `addr`, which outlives the call.
    let raw = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            (&raw mut addr).cast(),
            &raw mut len,
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        )
    };
    if raw == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `accept4` returned a new descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    Ok((fd, VsockAddr::new(addr.svm_cid, addr.svm_port)))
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

    /// A kernel without the vsock core answers `EAFNOSUPPORT`, and the tests skip.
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

    /// A host without the `vsock_loopback` transport checks the listener alone.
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
        let port = match nix::sys::socket::getsockname::<nix::sys::socket::VsockAddr>(
            listener.as_raw_fd(),
        ) {
            Ok(addr) => addr.port(),
            Err(error) => panic!("reading the listener's port: {error}"),
        };
        let bound = std::time::Duration::from_secs(10);
        // The kernel completes the handshake from the backlog, so the connect settles before
        // anything accepts.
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

    /// A Unix socket stands in for the vsock listener, so the loop runs on any host.
    #[tokio::test]
    async fn an_interrupted_accept_is_retried() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("listener.sock");
        let std_listener =
            std::os::unix::net::UnixListener::bind(&path).expect("binding the listener");
        std_listener
            .set_nonblocking(true)
            .expect("making the listener non-blocking");
        // SAFETY: the `AsyncFd` owns the listener's descriptor for the test.
        let listener = unsafe { AsyncFd::register(OwnedFd::from(std_listener)) }
            .expect("registering the listener");
        let _client = std::os::unix::net::UnixStream::connect(&path).expect("connecting");

        let mut calls = 0;
        let (accepted, peer) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            accept_with(&listener, |fd| {
                calls += 1;
                if calls == 1 {
                    return Err(io::Error::from_raw_os_error(libc::EINTR));
                }
                // SAFETY: `accept4` on the test's own listener; no address.
                let raw = unsafe {
                    libc::accept4(
                        fd.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_CLOEXEC,
                    )
                };
                if raw == -1 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: a new descriptor nothing else owns.
                Ok((unsafe { OwnedFd::from_raw_fd(raw) }, VsockAddr::new(7, 9)))
            }),
        )
        .await
        .expect("the accept settles within the bound")
        .expect("an interrupted accept is retried, not returned");
        assert_eq!(calls, 2, "one interrupted call, then the accept");
        assert_eq!((peer.cid(), peer.port()), (7, 9));
        assert!(cloexec(accepted.as_raw_fd()));
    }
}
