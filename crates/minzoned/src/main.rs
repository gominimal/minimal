//! `minzoned`: the host's box-zone answerer service. The service manager runs it as the operator,
//! never root, and hands it the hook port's listener and the machine-global channel. It reads no
//! configuration beyond what its unit passes it.
//!
//! It also carries the `release` and `release-cancel` verbs, which talk to the operator's VM host
//! daemons over control sockets, and on macOS the `reserve-local-range` verb, which runs as root
//! at boot. That one is a verb here because macOS lists a launchd job under an app's name only
//! when the job's program is signed code inside that app's bundle.
//!
//! The service manager hands the service two sockets, classified by kind and not by order. A
//! datagram socket on an internet address is the listener and a stream socket on a unix address
//! is the channel. Any other socket is closed. The stop flag is never set, because SIGTERM's
//! default is the whole stop.

use std::net::UdpSocket;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand};
use tracing_subscriber::{EnvFilter, fmt, prelude::*};
use zoneanswerer::answerer;

#[derive(Parser)]
#[command(name = "minzoned", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(
    about = "The Minimal box-name service (DNS and addresses for boxes), run by the service manager"
)]
struct Cli {
    /// Print the answerer channel protocol version this copy speaks and exit.
    #[arg(long)]
    protocol_version: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Ask each VM host daemon to release its interim answerer, then wait
    /// for the hook port to be free.
    Release {
        /// A VM host daemon's control socket (repeatable); an absent one is
        /// a daemon that is not running.
        #[arg(long = "control", value_name = "SOCK", required = true)]
        controls: Vec<PathBuf>,
        /// The hook port the answerer service takes.
        #[arg(long, default_value_t = answerer::DEFAULT_ANSWERER_PORT)]
        port: u16,
    },
    /// Ask each VM host daemon to re-bind its interim answerer at once.
    ReleaseCancel {
        /// A VM host daemon's control socket (repeatable).
        #[arg(long = "control", value_name = "SOCK", required = true)]
        controls: Vec<PathBuf>,
    },
    /// Add the loopback IPs boxes use to lo0, skipping the ones it already
    /// carries.
    #[cfg(target_os = "macos")]
    ReserveLocalRange,
}

/// The mask `ifconfig` prints for a `/32` alias.
#[cfg(any(test, target_os = "macos"))]
const HOST_MASK: &str = "0xffffffff";

/// The reserved range's addresses that `ifconfig lo0 inet` output does not list with the `/32`
/// mask. An address is carried only when a line reads `inet <address> netmask 0xffffffff`, so
/// `127.0.64.1` is not found in `127.0.64.10`, and one carried with another mask is applied again.
#[cfg(any(test, target_os = "macos"))]
fn missing_range_addresses(present: &str) -> Vec<std::net::Ipv4Addr> {
    let carried: std::collections::HashSet<&str> = present
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            match (words.next(), words.next(), words.next(), words.next()) {
                (Some("inet"), Some(addr), Some("netmask"), Some(HOST_MASK)) => Some(addr),
                _ => None,
            }
        })
        .collect();
    switch::loopback::range_hosts()
        .filter(|addr| !carried.contains(addr.to_string().as_str()))
        .collect()
}

/// The `reserve-local-range` verb: add a `/32` alias on lo0 for each address of the reserved
/// range it does not carry yet, and fail on the first one that cannot be added. The mask is given
/// with `netmask` because without the keyword `ifconfig` reads it as a destination address and the
/// alias takes the `/8` of its class. The verb runs as root, so the range is compiled in and its
/// only input is the interface state read from an absolute-path tool with an empty environment.
#[cfg(target_os = "macos")]
fn reserve_local_range() -> Result<()> {
    use anyhow::{Context as _, ensure};
    const IFCONFIG: &str = "/sbin/ifconfig";
    let present = std::process::Command::new(IFCONFIG)
        .args(["lo0", "inet"])
        .env_clear()
        .output()
        .with_context(|| format!("{IFCONFIG} did not run"))?;
    ensure!(
        present.status.success(),
        "{IFCONFIG} lo0 inet exited with {}",
        present.status
    );
    for addr in missing_range_addresses(&String::from_utf8_lossy(&present.stdout)) {
        let status = std::process::Command::new(IFCONFIG)
            .args([
                "lo0",
                "alias",
                &addr.to_string(),
                "netmask",
                "255.255.255.255",
            ])
            .env_clear()
            .status()
            .with_context(|| format!("{IFCONFIG} did not run"))?;
        ensure!(
            status.success(),
            "{IFCONFIG} lo0 alias {addr} exited with {status}"
        );
    }
    Ok(())
}

/// A larger `LISTEN_FDS` is refused rather than allocated for.
#[cfg(any(test, not(target_os = "macos")))]
const HANDED_SOCKET_LIMIT: usize = 1024;

/// `--protocol-version` prints the channel protocol version this copy speaks and does not serve.
/// The CLI's hook probe compares it with the daemon's and re-runs the privileged step on a
/// mismatch.
pub fn run(protocol_version: bool) -> Result<()> {
    if protocol_version {
        println!("{}", answerer::CHANNEL_PROTOCOL_VERSION);
        return Ok(());
    }
    let (listener, channel) = activated_sockets().context(
        "the answerer service starts only by socket activation, its two sockets \
         held by the service manager",
    )?;
    // The unit runs this service as the operator's uid, never root. The channel's gate refuses
    // every other uid before reading its payload, so only the operator's daemons publish rows.
    // SAFETY: geteuid only reads the process's own uid.
    let expected_uid = unsafe { libc::geteuid() };
    answerer::serve_service(
        listener,
        channel,
        expected_uid,
        None,
        Arc::new(AtomicBool::new(false)),
    );
    Ok(())
}

/// A released daemon frees the port before it answers, so this only has to outlast a slow close.
const PORT_FREE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

const CONTROL_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12);

/// Asks each daemon whose control socket is in `controls` to release its interim answerer, then
/// waits up to `PORT_FREE_WAIT` for the hook port. A control socket that is absent or that nothing
/// listens behind is a daemon that is not running. A port still held is another process's.
pub fn release(controls: &[std::path::PathBuf], port: u16) -> Result<()> {
    for control in controls {
        if let Some(reply) = ask(control, &minimald_rpc::BoxControlRequest::ReleaseAnswerer)? {
            echo(controls, control, &reply);
        }
    }
    let deadline = std::time::Instant::now() + PORT_FREE_WAIT;
    loop {
        if UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_ok() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "port 127.0.0.1:{port} is still in use by another process, so Minimal's DNS \
                 service cannot take it; stop that process and run `min finalize-install` again"
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Best effort per daemon, so one that cannot answer does not keep the others from re-binding.
pub fn release_cancel(controls: &[std::path::PathBuf]) {
    for control in controls {
        match ask(
            control,
            &minimald_rpc::BoxControlRequest::ReleaseAnswererCancel,
        ) {
            Ok(Some(reply)) => echo(controls, control, &reply),
            Ok(None) => {}
            Err(error) => eprintln!("minzoned: {}: {error:#}", control.display()),
        }
    }
}

fn echo(controls: &[std::path::PathBuf], control: &std::path::Path, reply: &str) {
    if controls.len() > 1 {
        eprintln!("minzoned: {}: {reply}", control.display());
    } else {
        eprintln!("minzoned: {reply}");
    }
}

/// `None` when the socket is absent or nothing listens behind it.
fn ask(
    control: &std::path::Path,
    request: &minimald_rpc::BoxControlRequest,
) -> Result<Option<String>> {
    use minimald_rpc::lines;
    let mut stream = match std::os::unix::net::UnixStream::connect(control) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Err(error) => {
            return Err(error).with_context(|| format!("connecting to {}", control.display()));
        }
    };
    stream.set_read_timeout(Some(CONTROL_REPLY_TIMEOUT))?;
    lines::write_json_line(&mut stream, request)?;
    let reply = match lines::read_line(
        &mut std::io::BufReader::new(&stream),
        lines::MAX_REPLY_LINE_BYTES,
    ) {
        Ok(reply) => reply.unwrap_or_default(),
        // A reply cut short reads as one this program does not understand.
        Err(lines::LineError::Cut { partial }) => String::from_utf8_lossy(&partial).into_owned(),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}'s answer", control.display()));
        }
    };
    match serde_json_lenient::from_str::<minimald_rpc::BoxControlReply>(reply.trim()) {
        Ok(minimald_rpc::BoxControlReply::AnswererRelease { acted, detail }) => {
            Ok(Some(if acted {
                detail
            } else {
                format!("nothing to do: {detail}")
            }))
        }
        Ok(minimald_rpc::BoxControlReply::Error { error }) => {
            bail!(
                "the Minimal daemon at {} refused the request: {error}",
                control.display()
            )
        }
        Ok(other) => bail!("{} answered {other:?}", control.display()),
        Err(error) => bail!(
            "the Minimal daemon at {} sent a reply this minzoned does not understand \
             ({error}); it may be an older version: run `min host stop <host>`, then \
             `min finalize-install` again",
            control.display()
        ),
    }
}

fn activated_sockets() -> Result<(UdpSocket, UnixListener)> {
    let mut listener = None;
    let mut channel = None;
    for fd in handed_over()? {
        mark_cloexec(fd.as_fd())?;
        match socket_kind(fd.as_fd())? {
            SocketKind::Datagram => listener = Some(fd),
            SocketKind::UnixStream => channel = Some(fd),
            // Dropped here, which closes it, so a socket this service has no use for is not left
            // open for children to inherit.
            SocketKind::Other => {}
        }
    }
    match (listener, channel) {
        (Some(listener), Some(channel)) => {
            Ok((UdpSocket::from(listener), UnixListener::from(channel)))
        }
        (None, _) => bail!(
            "the unit hands the answerer no datagram listener at the hook port; \
             its socket must ListenDatagram= the host loopback"
        ),
        (Some(_), None) => bail!(
            "the unit hands the answerer no unix stream channel socket; its \
             socket must ListenStream= the channel's path"
        ),
    }
}

#[cfg(target_os = "macos")]
fn handed_over() -> Result<Vec<OwnedFd>> {
    Ok(vec![
        activate(answerer::LISTENER_SOCKET_NAME)?,
        activate(answerer::CHANNEL_SOCKET_NAME)?,
    ])
}

#[cfg(not(target_os = "macos"))]
fn handed_over() -> Result<Vec<OwnedFd>> {
    let count = activated_count(
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::process::id(),
    )?;
    let mut fds = Vec::with_capacity(count);
    for offset in 0..count {
        // Fds start at 3, past the std streams.
        let fd = 3 + i32::try_from(offset)
            .map_err(|_| anyhow::anyhow!("the manager handed more fds than a process can hold"))?;
        // SAFETY: the manager hands the fd over for this service to own;
        // from this take on, the OwnedFd owns and closes it.
        fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    Ok(fds)
}

#[cfg(target_os = "macos")]
fn activate(name: &str) -> Result<OwnedFd> {
    // launch_activate_socket writes an array of fds into `fds` and its length into `count`. The
    // caller frees the array with free(3).
    unsafe extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut libc::c_int,
            count: *mut usize,
        ) -> libc::c_int;
    }
    let cname = std::ffi::CString::new(name).context("the socket name is a plain word")?;
    let mut fds: *mut libc::c_int = std::ptr::null_mut();
    let mut count = 0usize;
    // SAFETY: launch_activate_socket writes the array's pointer into `fds`
    // and its length into `count`, both ours to read after the call; the
    // name pointer is live for the call's life.
    let rc = unsafe { launch_activate_socket(cname.as_ptr(), &mut fds, &mut count) };
    if rc != 0 {
        bail!(
            "launchd did not hand the answerer its {name} socket (launch_activate_socket \
             said {rc}); the plist's Sockets entry must activate this service"
        );
    }
    if fds.is_null() || count == 0 {
        bail!("launchd handed the answerer no {name} socket");
    }
    // SAFETY: the array launch_activate_socket returned holds `count` fds;
    // the first is taken (the OwnedFd owns and closes it), the rest are
    // closed, and the array itself is freed — the API's one contract is a
    // free(3) array.
    let fd = unsafe { OwnedFd::from_raw_fd(*fds) };
    unsafe {
        for extra in 1..count {
            libc::close(*fds.add(extra));
        }
        libc::free(fds.cast());
    }
    Ok(fd)
}

/// `LISTEN_PID` must be this process, so a stale activation from a re-exec'd parent is refused.
#[cfg(any(test, not(target_os = "macos")))]
fn activated_count(
    listen_fds: Option<&str>,
    listen_pid: Option<&str>,
    our_pid: u32,
) -> Result<usize> {
    let Some(count) = listen_fds else {
        bail!(
            "the service manager did not hand the answerer its sockets (LISTEN_FDS \
             is unset): this service starts only by socket activation"
        );
    };
    let count: usize = count
        .trim()
        .parse()
        .with_context(|| format!("LISTEN_FDS ({count}) is not a socket count"))?;
    if let Some(pid) = listen_pid
        && pid.trim() != our_pid.to_string()
    {
        bail!(
            "LISTEN_PID ({pid}) is not this process ({our_pid}); the activation is \
             not the answerer's"
        );
    }
    if count > HANDED_SOCKET_LIMIT {
        bail!("LISTEN_FDS ({count}) is past any unit's socket count; refusing it");
    }
    if count < 2 {
        bail!(
            "the unit hands the answerer {count} socket(s); it needs its two — the \
             listener at the hook port and the channel"
        );
    }
    Ok(count)
}

#[derive(Debug, PartialEq, Eq)]
enum SocketKind {
    Datagram,
    UnixStream,
    Other,
}

fn socket_kind(fd: BorrowedFd<'_>) -> std::io::Result<SocketKind> {
    let mut ty: libc::c_int = 0;
    let mut ty_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt writes one int into `ty`, whose size is passed
    // alongside it; the fd is borrowed for the call's life.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            std::ptr::addr_of_mut!(ty).cast(),
            &mut ty_len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: sockaddr_storage is plain old data; zeroed is a valid value,
    // and getsockname writes at most the size passed alongside it into the
    // fd's own address.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: as above; the fd is borrowed for the call's life.
    let rc = unsafe {
        libc::getsockname(
            fd.as_raw_fd(),
            std::ptr::addr_of_mut!(addr).cast(),
            &mut addr_len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(match (ty, i32::from(addr.ss_family)) {
        (libc::SOCK_DGRAM, libc::AF_INET) => SocketKind::Datagram,
        (libc::SOCK_STREAM, libc::AF_UNIX) => SocketKind::UnixStream,
        _ => SocketKind::Other,
    })
}

/// The fds arrive without close-on-exec, and no child may inherit the answerer's sockets.
fn mark_cloexec(fd: BorrowedFd<'_>) -> std::io::Result<()> {
    // SAFETY: fcntl on the fd borrowed for the call's life; F_GETFD reads
    // the descriptor's flags, F_SETFD writes them — never the socket's.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: as above; the new flags are the old ones plus CLOEXEC.
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // Before the log setup, which reads its filter from the environment:
    // this verb runs as root and reads no environment variable.
    #[cfg(target_os = "macos")]
    if matches!(cli.command, Some(Command::ReserveLocalRange)) {
        return reserve_local_range();
    }
    // The service's lines go to stderr, which the service manager's journal
    // reads; the verbs print their own sentences there too.
    tracing_subscriber::registry()
        .with(fmt::layer().with_writer(std::io::stderr).with_ansi(false))
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    match cli.command {
        Some(Command::Release { controls, port }) => release(&controls, port),
        Some(Command::ReleaseCancel { controls }) => {
            release_cancel(&controls);
            Ok(())
        }
        #[cfg(target_os = "macos")]
        Some(Command::ReserveLocalRange) => reserve_local_range(),
        None => run(cli.protocol_version),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserve_local_range_adds_only_missing_addresses() {
        let bare = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\
                    \tinet 127.0.0.1 netmask 0xff000000\n";
        let all: Vec<_> = switch::loopback::range_hosts().collect();
        assert_eq!(all.len(), 254);
        assert_eq!(missing_range_addresses(bare), all);

        let complete: String = all
            .iter()
            .map(|addr| format!("\tinet {addr} netmask 0xffffffff\n"))
            .collect();
        assert!(missing_range_addresses(&complete).is_empty());

        let partial = "\tinet 127.0.64.10 netmask 0xffffffff\n";
        let missing = missing_range_addresses(partial);
        assert_eq!(missing.len(), 253);
        assert!(missing.contains(&std::net::Ipv4Addr::new(127, 0, 64, 1)));
        assert!(!missing.contains(&std::net::Ipv4Addr::new(127, 0, 64, 10)));

        let wide: String = all
            .iter()
            .map(|addr| format!("\tinet {addr} netmask 0xff000000\n"))
            .collect();
        assert_eq!(missing_range_addresses(&wide), all);
    }

    #[test]
    fn activation_refuses_without_listen_fds() {
        let error = activated_count(None, None, 1234).expect_err("no LISTEN_FDS is refused");
        assert!(
            error.to_string().contains("LISTEN_FDS"),
            "the error names the missing fact: {error}"
        );
        assert!(
            error.to_string().contains("socket activation"),
            "the error says the service starts only by activation: {error}"
        );
    }

    #[test]
    fn activation_reads_the_count_and_the_pid() {
        assert_eq!(
            activated_count(Some("2"), None, 1234).expect("two sockets is a unit's"),
            2,
            "the count is read from LISTEN_FDS"
        );
        assert_eq!(
            activated_count(Some(" 2\n"), Some("1234"), 1234)
                .expect("the service's own pid is accepted"),
            2,
            "the count and pid are read as trimmed numbers"
        );
    }

    #[test]
    fn activation_refuses_a_count_that_is_not_one() {
        let error = activated_count(Some("two"), None, 1234).expect_err("a non-number is refused");
        assert!(
            error.to_string().contains("LISTEN_FDS"),
            "the error names the variable: {error}"
        );
        assert!(
            error.to_string().contains("two"),
            "the error names the value: {error}"
        );
    }

    #[test]
    fn activation_refuses_a_foreign_pid() {
        let error =
            activated_count(Some("2"), Some("4321"), 1234).expect_err("a foreign pid is refused");
        assert!(
            error.to_string().contains("LISTEN_PID"),
            "the error names the stale fact: {error}"
        );
    }

    #[test]
    fn activation_bounds_the_count() {
        let short = activated_count(Some("1"), None, 1234).expect_err("one socket is refused");
        assert!(
            short.to_string().contains("needs its two"),
            "the error names what is missing: {short}"
        );
        let huge = activated_count(Some(&(HANDED_SOCKET_LIMIT + 1).to_string()), None, 1234)
            .expect_err("an implausible count is refused");
        assert!(
            huge.to_string().contains("past any unit's"),
            "the error refuses the implausible count: {huge}"
        );
    }

    #[test]
    fn the_listener_socket_classifies_as_the_datagram() {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("the listener binds the host loopback");
        // SAFETY: the fd is the socket's own and stays valid for the
        // borrow's life.
        let fd = unsafe { BorrowedFd::borrow_raw(socket.as_raw_fd()) };
        assert_eq!(
            socket_kind(fd).expect("the kernel answers for its own socket"),
            SocketKind::Datagram,
            "a datagram socket on the host loopback is the listener"
        );
    }

    #[test]
    fn the_channel_socket_classifies_as_the_unix_stream() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let listener = UnixListener::bind(dir.path().join("channel.sock"))
            .expect("the channel binds its path");
        // SAFETY: the fd is the listener's own and stays valid for the
        // borrow's life.
        let fd = unsafe { BorrowedFd::borrow_raw(listener.as_raw_fd()) };
        assert_eq!(
            socket_kind(fd).expect("the kernel answers for its own socket"),
            SocketKind::UnixStream,
            "a stream socket on a unix address is the channel"
        );
    }

    #[test]
    fn a_foreign_socket_classifies_as_other() {
        let tcp = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("the foreign socket binds the host loopback");
        // SAFETY: the fd is the listener's own and stays valid for the
        // borrow's life.
        let fd = unsafe { BorrowedFd::borrow_raw(tcp.as_raw_fd()) };
        assert_eq!(
            socket_kind(fd).expect("the kernel answers for its own socket"),
            SocketKind::Other,
            "a stream socket on an internet address is neither the answerer's listener \
             nor its channel"
        );
    }

    /// A release whose hook port another process keeps bound fails, and the error names the port
    /// and the command to run once that process is stopped.
    #[test]
    fn installed_service_refuses_a_taken_port() {
        let held = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("the other process's socket binds the host loopback");
        let port = held.local_addr().expect("the socket names its port").port();
        let dir = tempfile::TempDir::new().expect("a temp dir for the control socket");
        let absent = dir.path().join("control.sock");

        let error = release(&[absent], port).expect_err("a port still held is refused");
        let message = error.to_string();
        assert!(
            message.contains(&format!("127.0.0.1:{port} is still in use")),
            "the refusal names the port: {message}"
        );
        assert!(
            message.contains("min finalize-install"),
            "the refusal names the command to run again: {message}"
        );
        drop(held);
    }
}
