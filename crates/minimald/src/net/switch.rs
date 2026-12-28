//! Bridges an `OwnIp` PTask's tap device onto the gvproxy switch.
//!
//! Opens the tap and moves it into the PTask's namespace ([`open_tap`], [`move_tap_into_netns`]),
//! then relays its frames to gvproxy's control socket with a 2-byte little-endian length prefix
//! ([`attach_to_switch`]). A gated relay applies the session's network policy to every frame in
//! both directions, because gvproxy enforces nothing per client. Every relay rejects a frame whose
//! source is not its lease.
//!
//! A refused TCP SYN to an unpublished or revoked port is answered with a reset. UDP is dropped,
//! because a datagram has no connection to refuse. Resets travel on a channel bounded by
//! [`RESET_CHANNEL_CAPACITY`] that drops the excess, and each refusal goes through the shared
//! rate-limited audit ([`switch::refusal::RefusalEmitter`]). The resets are built by
//! [`switch::refusal`] ([`BoxGate::refuse_tcp_segment`]). The reset of an established flow uses the
//! sequence pair the gate tracked, never the numbers an arriving segment claims. The reset of a
//! bare SYN acknowledges that SYN's own sequence number.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use client_config::host_exposures::HostExposuresFile;

use super::dns_gate::DnsGate;
use super::policy::{Direction, PolicyWarnLimiter, Proto};
use super::shared_decision::{SharedRefusal, SharedRules, shared_refusal};
use super::{DEFAULT_MTU, PtaskLease, SwitchSubnet};
#[cfg(test)]
use boxes::core::bep::Quic443;
use boxes::core::bep::{SecretGrant, Steering};
use boxes::core::egress::{self, DropReason, FrameSummary, IngressRules, ListenVerdict};
use boxes::core::zone_answer;
use netcore::flow::{Conversation, Flows, Inbound, Windows};
use netcore::time::Span;
use switch::refusal;

/// `ioctl` request number for `TUNSETIFF`, typed as [`libc::Ioctl`] because the request argument is
/// `c_ulong` on glibc and `c_int` on musl.
const TUNSETIFF: libc::Ioctl = 0x4004_54ca;
const IFF_TAP: libc::c_short = 0x0002;
/// `IFF_NO_PI`: do not prepend the 4-byte packet-info header to frames.
const IFF_NO_PI: libc::c_short = 0x1000;
const IFNAMSIZ: usize = 16;

/// Upgrades a control-socket connection to a raw frame stream. gvproxy writes no response.
const CONNECT_REQUEST: &[u8] = b"POST /connect HTTP/1.0\r\nHost: localhost\r\n\r\n";

/// Bounds the vsock connect and `/connect` upgrade so an absent host gvproxy fails the attach
/// instead of stalling it.
const VSOCK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a gated vsock attach waits before the lease announcement, its first frame, leaves.
/// gvproxy's `/connect` handler discards the bytes already in its read buffer when it hijacks the
/// stream, so the announcement must not be written before the hijack.
const ATTACH_ANNOUNCE_DELAY: Duration = Duration::from_millis(100);

/// How much of the switch's stream a relay takes in one read. A frame is two reads without it, its
/// length and its bytes, and over vsock each read costs far more than the copy it saves.
const SWITCH_READ_BUFFER: usize = 256 * 1024;

/// `struct ifreq` reduced to the fields `TUNSETIFF` reads, padded to the kernel's 40-byte size so
/// `copy_from_user` never reads past the allocation.
#[repr(C)]
struct TunSetIfReq {
    name: [libc::c_char; IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

/// Largest frame the relay buffers: the MTU, the 14-byte Ethernet header and a 4-byte 802.1Q tag.
const fn max_frame() -> usize {
    DEFAULT_MTU as usize + 14 + 4
}

/// Opens a tap device named `name` in the calling process's network namespace.
///
/// # Errors
///
/// Returns the I/O error if `/dev/net/tun` cannot be opened or `TUNSETIFF` fails (`EPERM` without
/// `CAP_NET_ADMIN`).
pub fn open_tap(name: &str) -> io::Result<OwnedFd> {
    if name.len() >= IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("tap name {name:?} is too long (max {} chars)", IFNAMSIZ - 1),
        ));
    }

    // SAFETY: open() with a valid NUL-terminated path and flags returns a new
    // fd or -1; we check for -1 below and take ownership of the fd otherwise.
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, valid, owned fd just returned by open().
    let tap = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut req = TunSetIfReq {
        name: [0; IFNAMSIZ],
        flags: IFF_TAP | IFF_NO_PI,
        _pad: [0; 22],
    };
    for (dst, src) in req.name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }

    // SAFETY: `fd` is open; `&mut req` points to a correctly-sized `ifreq`
    // (40 bytes) the kernel reads and writes for TUNSETIFF.
    let rc = unsafe {
        libc::ioctl(
            fd,
            TUNSETIFF,
            std::ptr::from_mut(&mut req).cast::<libc::c_void>(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(tap)
}

/// The `ip`/`nsenter` command lines that move a tap into the network namespace of `netns_pid` and
/// configure it as an `OwnIp` PTask's switch interface.
///
/// Returned as argv vectors so the daemon ([`move_tap_into_netns`]) can exec them with
/// `CAP_NET_ADMIN` and the netns proof can wrap each in `sudo`.
#[must_use]
pub fn tap_netns_commands(
    tap: &str,
    netns_pid: u32,
    lease: PtaskLease,
    subnet: SwitchSubnet,
) -> Vec<Vec<String>> {
    let pid = netns_pid.to_string();
    let mac = lease.mac.to_string();
    let cidr = format!("{}/{}", lease.ip, subnet.prefix());
    let gw = subnet.gateway().to_string();

    let nsenter = |args: &[&str]| -> Vec<String> {
        ["nsenter", "-t", &pid, "-n"]
            .into_iter()
            .chain(args.iter().copied())
            .map(str::to_string)
            .collect()
    };

    vec![
        // Runs in the host namespace.
        ["ip", "link", "set", tap, "netns", &pid]
            .into_iter()
            .map(str::to_string)
            .collect(),
        nsenter(&["ip", "link", "set", tap, "address", &mac]),
        nsenter(&["ip", "addr", "add", &cidr, "dev", tap]),
        nsenter(&["ip", "link", "set", tap, "up"]),
        nsenter(&["ip", "link", "set", "lo", "up"]),
        nsenter(&["ip", "route", "add", "default", "via", &gw]),
    ]
}

/// The directories searched for `ip` and `nsenter`, and the `PATH` the children get. A fixed list
/// keeps a tampered `PATH` from shadowing them when they exec with `CAP_NET_ADMIN`.
const TRUSTED_EXEC_PATH: &str = "/usr/sbin:/sbin:/usr/bin:/bin";

/// Resolves `program` to an absolute path under [`TRUSTED_EXEC_PATH`], or returns the bare name if
/// it is in none of them.
fn trusted_program(program: &str) -> String {
    for dir in TRUSTED_EXEC_PATH.split(':') {
        let candidate = std::path::Path::new(dir).join(program);
        if candidate.exists() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    program.to_string()
}

/// Moves the tap `tap` into the network namespace of `netns_pid` and configures its switch address
/// by execing [`tap_netns_commands`]. The host-side tap fd keeps working after the move, which is
/// what [`attach_to_switch`] relays on.
///
/// Requires `CAP_NET_ADMIN` in the host namespace.
///
/// # Errors
///
/// Returns an error if `ip`/`nsenter` cannot be spawned or any command exits
/// non-zero, naming the failing command line.
pub async fn move_tap_into_netns(
    tap: &str,
    netns_pid: u32,
    lease: PtaskLease,
    subnet: SwitchSubnet,
) -> io::Result<()> {
    for (index, argv) in tap_netns_commands(tap, netns_pid, lease, subnet)
        .into_iter()
        .enumerate()
    {
        let (program, rest) = argv
            .split_first()
            .expect("tap_netns_commands never yields an empty argv");
        // Resolve against a fixed directory list, not an inherited `PATH`: a shadow `ip` or
        // `nsenter` would run with `CAP_NET_ADMIN`. The pinned `PATH` also covers the `ip` that
        // `nsenter -n` execs inside the namespace.
        // `output()` rather than `status()`: `ip` and `nsenter` distinguish failures only on
        // stderr ("Cannot open network namespace" and "Cannot find device" both exit 255).
        let out = tokio::process::Command::new(trusted_program(program))
            .args(rest)
            .env("PATH", TRUSTED_EXEC_PATH)
            .output()
            .await?;
        if !out.status.success() {
            let phase = if index == 0 {
                "moving PTask tap into its namespace"
            } else {
                "configuring PTask tap"
            };
            let said = String::from_utf8_lossy(&out.stderr);
            let said = said.trim();
            let said = if said.is_empty() {
                "no stderr".to_string()
            } else {
                format!("said {said:?}")
            };
            // A vanished namespace and a misplaced tap both exit 255. Whether the namespace exists
            // tells them apart.
            let ns = std::path::Path::new(&format!("/proc/{netns_pid}/ns/net")).exists();
            return Err(io::Error::other(format!(
                "{phase} failed (`{}` exited with {}, {said}; /proc/{netns_pid}/ns/net present: {ns})",
                argv.join(" "),
                out.status
            )));
        }
    }
    Ok(())
}

/// Sets `O_NONBLOCK` on `fd` so [`AsyncFd`] can poll it.
pub(crate) fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: F_GETFL/F_SETFL on a valid, open fd reads/writes its status
    // flags; neither has any effect beyond that and cannot break memory safety.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A running switch relay. Dropping it aborts both relay directions and both reset writers, which
/// detaches the PTask from the switch.
#[must_use = "dropping the relay immediately detaches the PTask from the switch"]
pub struct SwitchRelay {
    tap_to_switch: JoinHandle<io::Result<()>>,
    switch_to_tap: JoinHandle<io::Result<()>>,
    reset_writer: Option<JoinHandle<io::Result<()>>>,
    box_reset_writer: Option<JoinHandle<io::Result<()>>>,
    /// The session gate whose reply-flow records `Drop` ends, so an admission the box's ingress
    /// earned does not outlive the relay. Other holders such as [`LIVE_GATES`] outlive the relay.
    gate: Option<Arc<BoxGate>>,
    /// The box's zone name, published under its lease in [`LIVE_NAMES`] while the relay lives.
    /// `None` for the daemon's own relay and for a task launch.
    _zone_name: Option<Arc<str>>,
}

// Not derived: [`BoxGate`] has no `Debug`.
impl std::fmt::Debug for SwitchRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwitchRelay")
            .field("tap_to_switch", &self.tap_to_switch)
            .field("switch_to_tap", &self.switch_to_tap)
            .field("reset_writer", &self.reset_writer)
            .field("box_reset_writer", &self.box_reset_writer)
            .finish_non_exhaustive()
    }
}

impl Drop for SwitchRelay {
    fn drop(&mut self) {
        // End the box's inbound-flow records before the legs come down, so a stopped box's
        // published port cannot keep admitting answers ([`BoxGate::end_inbound_flows`]).
        if let Some(gate) = &self.gate {
            gate.end_inbound_flows();
        }
        self.tap_to_switch.abort();
        self.switch_to_tap.abort();
        if let Some(reset_writer) = &self.reset_writer {
            reset_writer.abort();
        }
        if let Some(box_reset_writer) = &self.box_reset_writer {
            box_reset_writer.abort();
        }
    }
}

/// Attaches `tap_fd` to the gvproxy switch listening on `api_sock` (native Linux) and starts
/// relaying frames.
///
/// `gate` is the session's compiled network policy. `None` attaches ungated, for the daemon's own
/// relay and the netns proof's harness PTasks. `lease` is the only source address the relay
/// forwards: a frame whose IPv4 source or ARP sender is anything else is rejected, whatever the
/// gate says. `subnet` is the switch's subnet, from which a gated relay derives its resolver
/// address and host alias.
///
/// This attach never announces the lease ([`announce_lease`]). The sandbox builds the box tap with
/// a kernel-chosen MAC, not the lease's derived one, and gvproxy learns the sender of a gratuitous
/// ARP. An announcement would point the gateway's neighbour entry at a MAC the box does not wear,
/// and the box's kernel would drop the gateway's replies.
///
/// # Errors
///
/// Returns an error if the control socket cannot be connected, the connect request cannot be
/// written, or the tap fd cannot be made non-blocking.
pub async fn attach_to_switch(
    tap_fd: OwnedFd,
    api_sock: &Path,
    gate: Option<Arc<BoxGate>>,
    box_name: Option<&str>,
    lease: Ipv4Addr,
    subnet: SwitchSubnet,
) -> io::Result<SwitchRelay> {
    let mut sock = UnixStream::connect(api_sock).await?;
    sock.write_all(CONNECT_REQUEST).await?;
    let (sock_rx, sock_tx) = sock.into_split();
    // A local-socket attach is the native host's own-address box. Its relay is the only leg between
    // the box and the host alias, so it decides the alias by the user's `[host-exposures]` table. A
    // vsock attach runs in a VM guest, where the VM host daemon applies the host's table.
    if let Some(gate) = &gate {
        gate.use_host_exposures(Arc::clone(&NATIVE_HOST_EXPOSURES));
    }
    spawn_relay(
        tap_fd, sock_rx, sock_tx, gate, box_name, false, lease, subnet,
    )
}

/// The native host's `[host-exposures]` table, read from the client's `config.toml` and reloaded
/// when the file changes.
static NATIVE_HOST_EXPOSURES: LazyLock<Arc<HostExposuresFile>> = LazyLock::new(|| {
    Arc::new(HostExposuresFile::new(
        paths::minimal_config_dir_with_override(None).join("config.toml"),
    ))
});

/// Attaches `tap_fd` to the host gvproxy switch over AF_VSOCK and starts relaying frames.
///
/// The guest connects to `cid` (2 is the host) on `port`, which libkrun bridges to the host
/// gvproxy's `-listen` socket. A gated attach announces the lease as the relay's first frame
/// ([`announce_lease`]), because the daemon configures this box tap itself ([`tap_netns_commands`])
/// and it wears the lease's derived MAC.
///
/// # Errors
///
/// Returns an error if the vsock connection cannot be established, the connect
/// request cannot be written, or the tap fd cannot be put into non-blocking
/// mode for epoll-driven I/O.
pub async fn attach_to_switch_vsock(
    tap_fd: OwnedFd,
    cid: u32,
    port: u32,
    gate: Option<Arc<BoxGate>>,
    box_name: Option<&str>,
    lease: Ipv4Addr,
    subnet: SwitchSubnet,
) -> io::Result<SwitchRelay> {
    let sock = connect_switch_vsock(cid, port).await?;
    let announce = gate.is_some();
    // The VM host daemon's gate decides this box's frames past the relay, against the current
    // `[host-exposures]` table.
    if let Some(gate) = &gate {
        gate.mark_host_gated();
    }
    let (sock_rx, sock_tx) = tokio::io::split(sock);
    spawn_relay(
        tap_fd, sock_rx, sock_tx, gate, box_name, announce, lease, subnet,
    )
}

/// A gratuitous ARP announcing `lease` from its own MAC ([`super::MacAddr::for_switch_ip`]), padded
/// to Ethernet's 60-byte minimum. It passes the relay's lease check.
fn gratuitous_arp(lease: Ipv4Addr) -> Vec<u8> {
    const ETHERTYPE_ARP: u16 = 0x0806;
    let mac = super::MacAddr::for_switch_ip(lease).0;
    let ip = lease.octets();
    let mut frame = Vec::with_capacity(60);
    frame.extend_from_slice(&[0xff; 6]); // destination MAC: broadcast
    frame.extend_from_slice(&mac); // source MAC
    frame.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // ptype: IPv4
    frame.extend_from_slice(&[6, 4]); // hlen, plen
    frame.extend_from_slice(&1u16.to_be_bytes()); // oper: request
    frame.extend_from_slice(&mac); // sender MAC
    frame.extend_from_slice(&ip); // sender protocol address
    frame.extend_from_slice(&[0; 6]); // target MAC
    frame.extend_from_slice(&ip); // target protocol address
    frame.resize(60, 0);
    frame
}

/// Sends one gratuitous ARP for `lease` onto the relay's shared switch write half,
/// [`ATTACH_ANNOUNCE_DELAY`] after the relay starts.
///
/// The host-side gate counts a box's row as carried only once a frame from the box's address
/// crosses it, and the tap's static configuration sends none. On an idle host a reloaded row would
/// wait for its first frame until its resume bound withdrew it. The delay keeps the frame past
/// gvproxy's hijack of the `/connect` stream, which discards the bytes already in its read buffer.
///
/// Runs as its own task and holds the lock only for its one write.
async fn announce_lease<W>(sock: Arc<AsyncMutex<W>>, lease: Ipv4Addr) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    tokio::time::sleep(ATTACH_ANNOUNCE_DELAY).await;
    let frame = gratuitous_arp(lease);
    let mut framed = Vec::with_capacity(2 + frame.len());
    framed.extend_from_slice(&(frame.len() as u16).to_le_bytes());
    framed.extend_from_slice(&frame);
    sock.lock().await.write_all(&framed).await
}

/// Attaches the guest's root namespace tap, shared by the daemon and every host-address box on the
/// guest, to the host gvproxy switch over AF_VSOCK. The relay has no session gate and carries the
/// node's DNS layer ([`spawn_node_relay`]).
///
/// # Errors
///
/// As [`attach_to_switch_vsock`].
pub async fn attach_node_to_switch_vsock(
    tap_fd: OwnedFd,
    cid: u32,
    port: u32,
    lease: Ipv4Addr,
    subnet: SwitchSubnet,
) -> io::Result<SwitchRelay> {
    let sock = connect_switch_vsock(cid, port).await?;
    let (sock_rx, sock_tx) = tokio::io::split(sock);
    spawn_node_relay(tap_fd, sock_rx, sock_tx, lease, subnet)
}

/// Connects to the host gvproxy switch over AF_VSOCK and upgrades the stream
/// with the `/connect` request, bounded by [`VSOCK_CONNECT_TIMEOUT`].
async fn connect_switch_vsock(cid: u32, port: u32) -> io::Result<tokio_vsock::VsockStream> {
    tokio::time::timeout(VSOCK_CONNECT_TIMEOUT, async {
        let mut sock =
            crate::cloexec_vsock::connect(tokio_vsock::VsockAddr::new(cid, port)).await?;
        // `VsockStream` has an inherent blocking `write_all` that shadows the async trait method.
        AsyncWriteExt::write_all(&mut sock, CONNECT_REQUEST).await?;
        Ok::<_, io::Error>(sock)
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "vsock connect/upgrade to host gvproxy (cid {cid} port {port}) \
                 timed out after {VSOCK_CONNECT_TIMEOUT:?}"
            ),
        )
    })?
}

/// The DNS gate for the daemon's own relay. It has no box policy and is keyed to the switch's
/// resolver and the daemon's address. It answers AAAA, HTTPS and SVCB lookups to the resolver with
/// NODATA and forwards every other lookup. It serves every host-address box on the guest as well,
/// because a frame cannot tell them apart. The guest runs without IPv6, so the AAAA answer loses
/// nothing.
fn node_dns_layer(subnet: SwitchSubnet, lease: Ipv4Addr) -> DnsGate {
    DnsGate::new(
        "node",
        None,
        compiled_egress(None, subnet, lease, None),
        infrastructure_deny_set(subnet),
        subnet.host_alias().octets(),
        Arc::new(PolicyWarnLimiter::new()),
    )
}

/// The rebinding deny set for one switch: its resolver, its host alias and, on a carved switch, the
/// documented host literal, which that switch maps to the host loopback.
fn infrastructure_deny_set(subnet: SwitchSubnet) -> egress::InfrastructureDenySet {
    let set = egress::InfrastructureDenySet::new(
        subnet.dns_server().octets(),
        subnet.host_alias().octets(),
    );
    match subnet.documented_host_literal() {
        Some(literal) => set.with_host_literal(literal.octets()),
        None => set,
    }
}

/// The daemon's own relay with the node's DNS layer ([`node_dns_layer`]), used for the guest's root
/// egress ([`attach_node_to_switch_vsock`]). It is ungated: the guest's table and the host-side
/// gate decide the frames of the daemon and of the host-address boxes sharing its namespace.
pub(crate) fn spawn_node_relay<R, W>(
    tap_fd: OwnedFd,
    sock_rx: R,
    sock_tx: W,
    lease: Ipv4Addr,
    subnet: SwitchSubnet,
) -> io::Result<SwitchRelay>
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    let node_dns = node_dns_layer(subnet, lease);
    spawn_relay_with(
        tap_fd,
        sock_rx,
        sock_tx,
        None,
        None,
        false,
        Some(node_dns),
        lease,
        subnet,
    )
}

/// Wires `tap_fd` into the frame relay against an already-upgraded switch stream split into
/// `sock_rx` and `sock_tx`.
///
/// `subnet` is the switch's subnet. A gated relay decides the deprecated literal as that switch's
/// host alias when the switch maps it so, while the notice watches the literal alone. `lease` is
/// the only source the relay's frames may carry. `announce` says whether the relay's first frame is
/// the lease announcement ([`announce_lease`]). `box_name` names an ungated box that other boxes
/// can name. A gated relay takes its name from its gate.
#[allow(clippy::too_many_arguments)]
fn spawn_relay<R, W>(
    tap_fd: OwnedFd,
    sock_rx: R,
    sock_tx: W,
    gate: Option<Arc<BoxGate>>,
    box_name: Option<&str>,
    announce: bool,
    lease: Ipv4Addr,
    subnet: SwitchSubnet,
) -> io::Result<SwitchRelay>
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    spawn_relay_with(
        tap_fd, sock_rx, sock_tx, gate, box_name, announce, None, lease, subnet,
    )
}

/// [`spawn_relay`] with the node's DNS layer, which only the daemon's own relay carries
/// ([`spawn_node_relay`]).
#[allow(clippy::too_many_arguments)]
fn spawn_relay_with<R, W>(
    tap_fd: OwnedFd,
    sock_rx: R,
    sock_tx: W,
    gate: Option<Arc<BoxGate>>,
    box_name: Option<&str>,
    announce: bool,
    node_dns: Option<DnsGate>,
    lease: Ipv4Addr,
    subnet: SwitchSubnet,
) -> io::Result<SwitchRelay>
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    // A tap character device does not support pread/pwrite, so `tokio::fs::File` cannot drive it.
    // Use non-blocking read/write with `AsyncFd` readiness.
    // SAFETY: `tap_fd.into_raw_fd()` yields a valid, open, owned fd; `File`
    // takes exclusive ownership and closes it on drop.
    let tap_file = unsafe { std::fs::File::from_raw_fd(tap_fd.into_raw_fd()) };
    set_nonblocking(tap_file.as_raw_fd())?;
    // SAFETY: the `AsyncFd` owns `tap_file` for its whole life, and nothing
    // reaches the `File` through it to close or replace its fd, so the fd stays
    // open and names the same tap device until the last `Arc` is dropped.
    let tap = Arc::new(unsafe { AsyncFd::register(tap_file) }?);

    // The reset channels' receiving halves leave the gate here, once: one toward the switch, one
    // toward the box.
    let resets_rx = gate.as_ref().and_then(|gate| gate.take_resets());
    let box_resets_rx = gate.as_ref().and_then(|gate| gate.take_box_resets());
    // A box relay publishes its gate under its lease so a sibling's relay can consult its
    // egress rules at connect time. The daemon's own relay publishes nothing.
    if let Some(gate) = &gate {
        register_live_gate(lease, gate);
    }
    // Every box relay, gated or not, publishes its zone name under its lease, so `allow_dns_hosts`
    // can name an ungated box.
    let zone_name: Option<Arc<str>> = gate
        .as_deref()
        .and_then(|gate| gate.zone_name.clone())
        .or_else(|| box_name.map(box_zone_name))
        .map(Arc::from);
    if let Some(name) = &zone_name {
        register_live_name(lease, name);
    }
    // A session relay notifies its box, rate-limited, that frames to the literal host-alias address
    // are deprecated.
    let legacy_notice = gate
        .as_deref()
        .map(|gate| LegacyHostNotice::for_gate(gate, subnet));
    let reject = ForeignSourceReject::for_relay(gate.as_deref(), lease);
    // The egress leg and the reset writer share the switch's write half, one brief lock per write.
    let sock_tx = Arc::new(tokio::sync::Mutex::new(sock_tx));
    // The relay tasks run under a root span of their own, so the request that brought the box up
    // does not hold its span open for the box's life.
    let root = crate::traced::detach(tracing::info_span!(parent: None, "net.relay", %lease));
    let _in_root = root.enter();
    let tap_to_switch = crate::traced::spawn(relay_tap_to_switch(
        Arc::clone(&tap),
        Arc::clone(&sock_tx),
        gate.clone(),
        node_dns,
        legacy_notice,
        reject,
    ));
    // The task ends when the gate's last holder drops.
    let reset_writer = resets_rx
        .map(|resets_rx| crate::traced::spawn(write_resets(resets_rx, Arc::clone(&sock_tx))));
    // Box-directed resets are written into the tap raw, as the ingress leg delivers frames to the
    // box. A frame-sized `write` needs no lock against the legs.
    let box_reset_writer = box_resets_rx.map(|box_resets_rx| {
        crate::traced::spawn(write_box_resets(box_resets_rx, Arc::clone(&tap)))
    });
    let switch_to_tap = crate::traced::spawn(relay_switch_to_tap(sock_rx, tap, gate.clone()));
    // A gated vsock attach announces its lease as the relay's first frame. The task ends with its
    // one write.
    if announce {
        crate::traced::spawn(announce_lease(Arc::clone(&sock_tx), lease));
    }
    Ok(SwitchRelay {
        tap_to_switch,
        switch_to_tap,
        reset_writer,
        box_reset_writer,
        gate,
        _zone_name: zone_name,
    })
}

/// Writes the gate's resets to the switch with the relay's length framing. Ends when the gate's
/// last holder drops its sender.
async fn write_resets<W>(
    mut resets: tokio::sync::mpsc::Receiver<Vec<u8>>,
    sock: Arc<tokio::sync::Mutex<W>>,
) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    while let Some(frame) = resets.recv().await {
        let mut framed = Vec::with_capacity(2 + frame.len());
        framed.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        framed.extend_from_slice(&frame);
        sock.lock().await.write_all(&framed).await?;
    }
    Ok(())
}

/// Writes the gate's box-directed resets into the tap raw, because only the switch side is
/// length-framed. Ends when the gate's last holder drops its sender.
async fn write_box_resets(
    mut resets: tokio::sync::mpsc::Receiver<Vec<u8>>,
    tap: Arc<AsyncFd<std::fs::File>>,
) -> io::Result<()> {
    while let Some(frame) = resets.recv().await {
        write_tap_frame(&tap, &frame).await?;
    }
    Ok(())
}

/// Relays frames from the tap to the switch. Each frame is checked in order: lease source,
/// deprecated-literal notice, QUIC refusal, host-alias and egress verdicts, then the DNS gate's
/// NODATA interception and the UDP conntrack record. A frame that passes is written with a 2-byte
/// little-endian length prefix. A dropped frame is not answered. `gate` is `None` for the daemon
/// relay, which forwards unchecked except for the lookups `node_dns` answers.
#[expect(
    clippy::indexing_slicing,
    reason = "every `buf[..n]` is bounded by `n`, the count this loop's own read of `buf` returned"
)]
async fn relay_tap_to_switch<W>(
    tap: Arc<AsyncFd<std::fs::File>>,
    sock: Arc<AsyncMutex<W>>,
    gate: Option<Arc<BoxGate>>,
    node_dns: Option<DnsGate>,
    notice: Option<LegacyHostNotice>,
    reject: ForeignSourceReject,
) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    // One byte larger than `max_frame()` so a full-size VLAN-tagged frame gives `n < buf.len()` and
    // is not mistaken for a truncated one.
    let mut buf = vec![0u8; max_frame() + 1];
    loop {
        let n = loop {
            let mut guard = tap.readable().await?;
            match guard.try_io(|inner| inner.get_ref().read(&mut buf)) {
                Ok(result) => break result?,
                Err(_would_block) => continue,
            }
        };
        if n == 0 {
            return Ok(());
        }
        // The kernel silently truncates a frame larger than the buffer. Forwarding it would put
        // corrupt bytes under a correct length prefix, so drop it and log.
        if n == buf.len() {
            tracing::warn!(
                n,
                "tap frame filled the buffer; dropping possibly-truncated jumbo frame"
            );
            continue;
        }
        // A frame whose source is not the relay's lease never reaches the switch, the daemon's
        // relay included. An IPv4 frame's source is its IPv4 source address. An ARP frame's is its
        // sender protocol address, read whatever protocol type the frame claims, so a foreign
        // address cannot be announced by address resolution. A rejected frame is dropped without a
        // reset and opens no conntrack window.
        let summary = egress::summarize(&buf[..n]);
        if let Some(reason) = egress::foreign_source(&summary, reject.lease.octets()) {
            reject.emit(&reason);
            continue;
        }
        // On a box relay the literal host address is default-deny, and the relay notices frames to
        // it, rate-limited. The notice reports the address only, because a frame does not carry the
        // name it was resolved from. It runs ahead of the egress verdict so a dropped frame still
        // produces it.
        if let Some(notice) = &notice
            && is_legacy_host_literal(&buf[..n], notice.literal)
        {
            notice.emit();
        }
        // On a switch carved from the default block the literal is a second spelling of the
        // switch's own alias, so the verdict decides the literal as the alias.
        let alias_frame = notice
            .as_ref()
            .and_then(|notice| notice.as_switch_alias(&buf[..n]));
        let alias_summary = alias_frame.as_deref().map(egress::summarize);
        let verdict_summary = alias_summary.as_ref().unwrap_or(&summary);
        let verdict_frame = alias_frame.as_deref().unwrap_or(&buf[..n]);
        // UDP to port 443 that the box may not send is answered with an ICMP port unreachable
        // written into the box, so a QUIC client falls back to TCP at once. It runs ahead of the
        // egress verdict, whatever the box's rules say about the destination.
        if let Some(gate) = &gate
            && let Some(reply) = gate.refuse_udp_443(&buf[..n])
        {
            write_tap_frame(&tap, &reply).await?;
            continue;
        }
        // A frame whose five-tuple exactly reverses a live inbound flow the ingress leg recorded
        // passes without the rules, `deny_subnets` included, because a reply to a published port
        // goes to a destination the box's rules refuse. Nothing else is lifted, and no frame the
        // box sends can open a record. On a native host the host alias is decided by the current
        // `[host-exposures]` table and the box's own rules, ahead of the egress rules, which open
        // no port there.
        let host_alias = match &gate {
            Some(gate) if !gate.reply_admits_frame(&buf[..n]) => {
                gate.host_alias_egress(verdict_summary, &buf[..n])
            }
            Some(_) => HostAliasVerdict::Admit,
            None => HostAliasVerdict::NotHostAlias,
        };
        if host_alias == HostAliasVerdict::Refuse {
            continue;
        }
        if let Some(gate) = &gate
            && host_alias == HostAliasVerdict::NotHostAlias
            && let Some(refusal) = shared_refusal(gate.relay_rules(), verdict_frame)
        {
            let reason = refusal.reason;
            // An address the box resolved from a name its policy allowed is admitted for the DNS
            // gate's window, and a flow that pin established keeps its destination until the flow
            // ends. That is the one drop a pin lifts. Resolution already subtracted the box's
            // denies and the infrastructure deny set, so a pin cannot smuggle a refused range past
            // this drop.
            let pinned = matches!(reason, DropReason::UndeclaredSubnet { .. })
                && reason.destination().is_some_and(|dst| {
                    // The flow identity is the frame's own ports. A frame with no L4 header has no
                    // flow to retain, and only the window can admit it.
                    let pkt = parse_ipv4_l4(&buf[..n]);
                    gate.dns.admits_flow(dst, pkt.as_ref(), Instant::now())
                });
            // A flow to another box's lease that the declared subnets leave undeclared is decided
            // by the box's name rules. A listed name admits it and the target's relay decides by
            // its ingress. Any other flow to a box is refused under the name rule.
            let by_name = if !pinned && matches!(reason, DropReason::UndeclaredSubnet { .. }) {
                reason
                    .destination()
                    .and_then(|dst| gate.box_name_verdict(Ipv4Addr::from(dst)))
            } else {
                None
            };
            if let Some(Err(target_name)) = &by_name {
                if let Some(SocketAddr::V4(destination)) = drop_remote(&summary) {
                    let transport = drop_transport(&reason);
                    if gate.warn_box_name(destination, transport, target_name) {
                        crate::net::listeners::report_refused_egress(
                            reject.lease,
                            Some(destination),
                            &transport.to_string(),
                            BOX_NAME_RULE,
                        );
                    }
                }
                continue;
            }
            if !pinned && by_name.is_none() {
                let remote = drop_remote(&summary);
                let transport = drop_transport(&reason);
                let rule = refusal.rule;
                // The VM host daemon keeps its own record of the refused flow, reported only when
                // the drop line fires so it shares the rate limit.
                if gate.limiter.warn(
                    gate.offender(),
                    Direction::Egress,
                    remote,
                    transport,
                    None,
                    rule,
                ) {
                    let destination = match remote {
                        Some(SocketAddr::V4(destination)) => Some(destination),
                        _ => None,
                    };
                    crate::net::listeners::report_refused_egress(
                        reject.lease,
                        destination,
                        &transport.to_string(),
                        rule,
                    );
                }
                continue;
            }
        }
        // The frame's UDP addressing, parsed once for the NODATA interception and the conntrack
        // window.
        if let Some(gate) = &gate {
            let l4 = parse_ipv4_l4(&buf[..n]);
            // A TCP conversation the box is in with another switch address holds that address
            // against reuse ([`address_referenced`]), whichever side opened it.
            if let Some(pkt) = l4.as_ref().filter(|pkt| pkt.proto == IPPROTO_TCP) {
                gate.peer_conversations.record_egress(pkt, Instant::now());
            }
            let udp = l4.filter(|pkt| pkt.proto == IPPROTO_UDP);
            // AAAA, HTTPS and SVCB lookups to this switch's resolver, and any non-A lookup for a
            // `*.min.internal` name, are answered NODATA here and never reach the switch. The reply
            // carries the box's own query id.
            if let Some(pkt) = &udp
                && let Some(payload) = udp_payload(&buf[..n], pkt)
                && let Some(reply) = gate.dns.intercept_query(&pkt.dst, payload)
            {
                let frame = udp_reply_frame(&buf[..n], pkt, &reply);
                write_tap_frame(&tap, &frame).await?;
                continue;
            }
            // Track outbound UDP so the inbound gate recognizes the reply as solicited. This runs
            // after the interception, because a datagram answered here gets no reply and its window
            // would let an unsolicited datagram pass for the TTL. A frame the verdict did not admit
            // never gets here, so an undeclared datagram cannot punch a hole in the inbound gate.
            if let Some(pkt) = &udp {
                gate.conntrack.record_egress(pkt);
            }
            // A query that leaves for the resolver records its question, and only the answer that
            // carries that question's name, id and port admits addresses.
            if let Some(pkt) = &udp
                && let Some(payload) = udp_payload(&buf[..n], pkt)
            {
                gate.dns
                    .record_question(&pkt.dst, pkt.src.port(), payload, Instant::now());
            }
        }
        // The guest's root namespace, shared by the daemon and every host-address box, sends its
        // lookups to the switch's resolver through here. The node's DNS layer answers AAAA, HTTPS
        // and SVCB and forwards the rest.
        if let Some(node_dns) = &node_dns
            && let Some(pkt) = parse_ipv4_l4(&buf[..n]).filter(|pkt| pkt.proto == IPPROTO_UDP)
            && let Some(payload) = udp_payload(&buf[..n], &pkt)
            && let Some(reply) = node_dns.intercept_query(&pkt.dst, payload)
        {
            let frame = udp_reply_frame(&buf[..n], &pkt, &reply);
            write_tap_frame(&tap, &frame).await?;
            continue;
        }
        // One combined write keeps the length prefix and frame atomic even if
        // the socket closes between writes.
        let mut framed = Vec::with_capacity(2 + n);
        framed.extend_from_slice(&(n as u16).to_le_bytes());
        framed.extend_from_slice(&buf[..n]);
        sock.lock().await.write_all(&framed).await?;
    }
}

/// The remote address of a dropped egress frame: its IPv4 destination with the L4 destination port
/// (`0` when unreadable). `None` when the drop has no IPv4 destination to name, as for IPv6, an
/// undeclared family or a truncated frame.
fn drop_remote(summary: &FrameSummary) -> Option<SocketAddr> {
    let dst = summary.destination()?;
    Some(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(dst),
        summary.destination_port(),
    )))
}

/// The transport of a dropped egress frame, from why the verdict dropped it: `ipv6` for the family
/// drop, `none` for a frame with no L4 header to name, otherwise the IPv4 protocol (`tcp`, `udp`
/// and `icmp` by name, anything else by number).
fn drop_transport(reason: &DropReason) -> Proto {
    match reason {
        // Unreachable here, because the lease check rejects a foreign source before the verdict.
        DropReason::ForeignSource { .. } => Proto::None,
        DropReason::Ipv6 => Proto::Ipv6,
        DropReason::UndeclaredFamily(_) | DropReason::Truncated => Proto::None,
        DropReason::UndeclaredProtocol { proto }
        | DropReason::DeniedSubnet { proto, .. }
        | DropReason::UncredentialedProxyDestination { proto, .. }
        | DropReason::UndeclaredSubnet { proto, .. }
        | DropReason::InfrastructureDestination { proto, .. } => Proto::from_ipv4_number(*proto),
    }
}

/// Ethernet II header length: destination MAC (6) + source MAC (6) + EtherType (2).
const ETH_HDR: usize = 14;
/// EtherType for IPv4. Frames carrying anything else (ARP `0x0806`, IPv6
/// `0x86DD`, VLAN-tagged `0x8100`) are outside the gate's scope and pass through.
const ETHERTYPE_IPV4: u16 = 0x0800;
/// IPv4 protocol number for TCP.
pub(crate) const IPPROTO_TCP: u8 = 6;
/// IPv4 protocol number for UDP.
pub(crate) const IPPROTO_UDP: u8 = 17;

/// The zone record name a box resolves the host by, which the deprecation notice tells a box to
/// use. The DNS gate reads it here for the same row.
pub(crate) const HOST_MIN_INTERNAL: &str = zone_answer::HOST_ROW_NAME;

/// The rule a refused flow to another box's lease carries when the source box's
/// `egress.allow_dns_hosts` names boxes and none is the target's. It is its own rule so the log
/// tells a name that did not match from a box that named no box.
pub(crate) const BOX_NAME_RULE: &str = "box-name";

/// A zone name in the form the gate compares it in: ASCII lower-case, with
/// no trailing dot.
fn normalized_zone_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Whether `name`, normalized, is a box's zone name: a name under the box
/// zone that is neither the apex nor the host's row.
fn is_box_zone_name(name: &str) -> bool {
    name != super::dns::HOSTNAME_SUFFIX
        && name != HOST_MIN_INTERNAL
        && super::dns::is_zone_name(name)
}

/// The zone name a box named `name` holds: `<name>.min.internal`,
/// normalized.
fn box_zone_name(name: &str) -> String {
    normalized_zone_name(&format!("{name}.{}", super::dns::HOSTNAME_SUFFIX))
}

/// The box-zone names `egress.allow_dns_hosts` lists, normalized.
/// Each one admits the box's flows to the box that holds the name, and
/// only that box: the match is exact, so `web` never covers `web-2`.
fn named_boxes(policy: &boxes::BoxPolicy) -> Vec<String> {
    policy
        .egress
        .as_ref()
        .and_then(|egress| egress.allow_dns_hosts.as_ref())
        .into_iter()
        .flatten()
        .map(|host| normalized_zone_name(host))
        .filter(|host| is_box_zone_name(host))
        .collect()
}

/// The limiter key the deprecation notice logs under, so a policy warning on the same relay never
/// consumes the notice's interval.
const LEGACY_HOST_RULE: &str = "legacy-host-literal";

/// True when an Ethernet II frame is an IPv4 packet addressed to `alias`, the deprecated literal
/// host address. Any protocol counts.
fn is_legacy_host_literal(frame: &[u8], alias: Ipv4Addr) -> bool {
    // EtherType at 12..14; the IPv4 destination address at 14+16..14+20.
    frame.len() >= ETH_HDR + 20
        && frame[12..14] == ETHERTYPE_IPV4.to_be_bytes()
        && frame[30..34] == alias.octets()
}

/// The deprecation notice on the egress leg for frames sent to the documented literal host address,
/// rate-limited, naming the box and [`HOST_MIN_INTERNAL`].
struct LegacyHostNotice {
    /// The box's switch IP, the relay gate's label. Logged as `switch_addr`.
    label: String,
    /// The literal address the notice watches: the default subnet's host alias, whatever switch the
    /// relay is attached to.
    literal: Ipv4Addr,
    /// The attached switch's own host alias, when the switch maps the literal as a second spelling
    /// of it ([`SwitchSubnet::documented_host_literal`]). `None` otherwise.
    switch_alias: Option<Ipv4Addr>,
    /// The box gate's limiter, shared so one relay keeps one clock. The notice logs under its
    /// own rule key.
    limiter: Arc<PolicyWarnLimiter>,
}

impl LegacyHostNotice {
    /// Builds the notice from the relay's session gate and the subnet of the switch the relay is
    /// attached to. It watches the documented literal, never the switch's own alias, which is what
    /// `host.min.internal` resolves to on a carved `/24`. Only the gate's limiter is shared.
    fn for_gate(gate: &BoxGate, subnet: SwitchSubnet) -> Self {
        let literal = super::DEFAULT_SUBNET.host_alias();
        Self {
            label: gate.label.clone(),
            literal,
            switch_alias: subnet
                .documented_host_literal()
                .map(|_| subnet.host_alias()),
            limiter: Arc::clone(&gate.limiter),
        }
    }

    /// A copy of `frame` addressed to the switch's own host alias, when the frame goes to the
    /// literal and the switch maps the literal to that alias. `None` otherwise. Only the verdict
    /// reads the copy, so its IPv4 checksum is left as it was.
    fn as_switch_alias(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let alias = self.switch_alias?;
        if !is_legacy_host_literal(frame, self.literal) {
            return None;
        }
        let mut copy = frame.to_vec();
        copy.get_mut(ETH_HDR + 16..ETH_HDR + 20)?
            .copy_from_slice(&alias.octets());
        Some(copy)
    }

    /// Logs the notice if the rate limiter allows. Returns whether it fired.
    fn emit(&self) -> bool {
        if !self
            .limiter
            .should_warn_at(&self.label, LEGACY_HOST_RULE, Instant::now())
        {
            return false;
        }
        tracing::warn!(
            switch_addr = %self.label,
            deprecated = %self.literal,
            replacement = HOST_MIN_INTERNAL,
            "connection to the deprecated literal host address; \
             use host.min.internal instead"
        );
        true
    }
}

/// The rejection notice for a frame whose source is not the relay's lease, rate-limited per lease,
/// naming the box, the lease and the source.
struct ForeignSourceReject {
    /// The lease the relay was attached with, the one source address its frames may carry.
    lease: Ipv4Addr,
    /// The relay's identity in the log: the gate's label, or the lease for the daemon's own relay.
    label: String,
    /// The limiter shared with the relay's other warns: the gate's when there is one, a fresh one
    /// for the daemon's own relay.
    limiter: Arc<PolicyWarnLimiter>,
}

impl ForeignSourceReject {
    /// Builds the notice for a relay attached with `lease`, taking its log
    /// identity and limiter from the gate when it carries one.
    fn for_relay(gate: Option<&BoxGate>, lease: Ipv4Addr) -> Self {
        Self {
            label: gate.map_or_else(|| lease.to_string(), |gate| gate.label.clone()),
            lease,
            limiter: gate.map_or_else(
                || Arc::new(PolicyWarnLimiter::new()),
                |gate| Arc::clone(&gate.limiter),
            ),
        }
    }

    /// Logs the rejection if the rate limiter allows. Returns whether it fired.
    fn emit(&self, reason: &egress::DropReason) -> bool {
        let DropReason::ForeignSource { src, .. } = reason else {
            return false;
        };
        let source = Ipv4Addr::from(*src);
        if !self
            .limiter
            .should_warn_at(&self.label, reason.rule(), Instant::now())
        {
            return false;
        }
        tracing::warn!(
            // A `&str` field renders quoted, like `PolicyWarnLimiter`'s `box_id`.
            session_id = self.label.as_str(),
            lease = %self.lease,
            source = %source,
            rule_matched = reason.rule(),
            "rejected egress frame whose source is not the lease"
        );
        true
    }
}

/// The live gate of every session relay this daemon runs, keyed by lease. A target's relay looks a
/// source up through [`live_gate`] to read the source's own egress rules, which only the source's
/// relay knows. The daemon's relay, the resolver and boxes behind a different daemon are never
/// found, so their connections decide on the target's ingress alone.
///
/// Values are [`Weak`], so a dead relay's entry answers nothing. A drawn lease is handed again only
/// once no live entry and no flow any live gate records names it ([`address_referenced`]), and the
/// new holder's relay overwrites a dead entry. The table sweeps dead entries past a threshold so it
/// never grows without bound.
static LIVE_GATES: LazyLock<Mutex<HashMap<Ipv4Addr, Weak<BoxGate>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
/// Sweep dead entries once the table crosses this many leases.
const LIVE_GATES_SWEEP_AT: usize = 4096;

/// Publishes a box relay's gate under its lease in [`LIVE_GATES`], sweeping
/// dead entries first when the table is at its threshold.
fn register_live_gate(lease: Ipv4Addr, gate: &Arc<BoxGate>) {
    let mut gates = LIVE_GATES.lock().expect("live gate table poisoned");
    if gates.len() >= LIVE_GATES_SWEEP_AT {
        gates.retain(|_, weak| weak.strong_count() > 0);
    }
    gates.insert(lease, Arc::downgrade(gate));
}

/// Publishes `gate` under `lease` for tests that drive a box with no relay behind it.
#[cfg(test)]
pub(crate) fn register_live_gate_for_test(lease: Ipv4Addr, gate: &Arc<BoxGate>) {
    register_live_gate(lease, gate);
}

/// The zone name of every box relay this daemon runs, gated or not, keyed by lease. A box's name
/// rule reads it for a target with no gate, which [`LIVE_GATES`] does not hold. Values are
/// [`Weak`], as there.
static LIVE_NAMES: LazyLock<Mutex<HashMap<Ipv4Addr, Weak<str>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Publishes a box relay's zone name under its lease in [`LIVE_NAMES`],
/// sweeping dead entries first when the table is at its threshold.
fn register_live_name(lease: Ipv4Addr, name: &Arc<str>) {
    let mut names = LIVE_NAMES.lock().expect("live name table poisoned");
    if names.len() >= LIVE_GATES_SWEEP_AT {
        names.retain(|_, weak| weak.strong_count() > 0);
    }
    names.insert(lease, Arc::downgrade(name));
}

/// The zone name of the box `addr` belongs to, while its relay lives.
fn live_name(addr: Ipv4Addr) -> Option<Arc<str>> {
    LIVE_NAMES
        .lock()
        .expect("live name table poisoned")
        .get(&addr)
        .and_then(Weak::upgrade)
}

/// The live gate of the box `addr` belongs to, while its relay lives. `None` for every other
/// source. Read by the listener watcher's launch path.
pub(crate) fn live_gate(addr: Ipv4Addr) -> Option<Arc<BoxGate>> {
    LIVE_GATES
        .lock()
        .expect("live gate table poisoned")
        .get(&addr)
        .and_then(Weak::upgrade)
}

/// Whether anything this daemon's relays hold still names `addr`: a live gate published under it,
/// or a flow some live gate tracks with it as the peer. Those are outbound UDP flows, inbound and
/// terminated TCP tails inside their TTL, reply-flow records neither side has ended, and TCP
/// connections the gate's box opened that it has not closed and has sent on inside the idle cap.
/// The allocator hands a released draw again only when this is false, so no state from the
/// address's last holder can admit traffic for its next one. DNS admission windows are not
/// consulted: a box-zone answer pins nothing, and the rebinding check refuses an ordinary name's
/// answer inside the switch plane, so a pin never holds a switch address.
pub(super) fn address_referenced(addr: Ipv4Addr) -> bool {
    let gates: Vec<Arc<BoxGate>> = {
        let table = LIVE_GATES.lock().expect("live gate table poisoned");
        if table.get(&addr).is_some_and(|weak| weak.strong_count() > 0) {
            return true;
        }
        table.values().filter_map(Weak::upgrade).collect()
    };
    let now = Instant::now();
    gates.iter().any(|gate| gate.references_peer(addr, now))
}

/// A PTask's compiled network policy, applied at the relay bridge because gvproxy enforces nothing
/// per client.
///
/// Egress (`tap → switch`): the pure verdict in `boxes::core::egress` drops what the box did not
/// declare, without answering, and a frame whose source is not the box's lease is rejected before
/// the rules. The one exception is an address the box resolved from a name its `allow_dns_hosts`
/// declared, held in the DNS gate's admission table for its window. The box's AAAA, HTTPS and SVCB
/// lookups to the switch's resolver are answered NODATA here.
///
/// Ingress (`switch → tap`): traffic between sessions, and from the daemon to a session, is subject
/// to the target's ingress policy. TCP is a stateless SYN gate: a bare SYN to an undeclared port is
/// refused, and established traffic and declared ports pass. UDP is conntracked ([`UdpConntrack`]):
/// a reply to an admitted outbound datagram passes and unsolicited datagrams to undeclared ports
/// are dropped. ICMP and non-IPv4 traffic pass inbound. A DNS reply from this switch's resolver is
/// also observed on this leg, because it is the one traffic class that can grow what the box may
/// reach ([`DnsGate`]).
pub struct BoxGate {
    /// TCP internal ports the target accepts new inbound connections on, from its TCP
    /// `port_mappings`. Empty denies every inbound SYN.
    allowed: HashSet<u16>,
    /// TCP ports the box's processes published by listening. Admitted beside the declared ones
    /// while a listener holds the port, and withdrawn, connections and all, when it closes. Kept
    /// apart from `allowed` because a declared port's admission is held until the box stops and a
    /// withdrawal never touches it. Interior-mutable because the listener watcher publishes while
    /// the gate is shared.
    listen_published: Mutex<HashSet<u16>>,
    /// TCP ports published at runtime by `min net expose` (decided `allow`, or an `ask` answered
    /// yes). Admitted once the publish's forward stands and held until the expose is revoked,
    /// whether or not anything listens. Kept apart from `listen_published` so a listener closing
    /// never withdraws it.
    exposed: Mutex<HashSet<u16>>,
    /// UDP internal ports the target accepts new inbound datagrams on. Inbound UDP to any other
    /// port passes only if it matches a live outbound flow in `conntrack`.
    udp_allowed: HashSet<u16>,
    /// TCP internal ports whose ingress was revoked after publish. Every packet touching one is
    /// refused ([`Self::refuse_tcp_segment`]), so the connections the revoked forwarder held end at
    /// the gate. Interior-mutable because revocation arrives after the gate is shared.
    revoked: Mutex<HashSet<u16>>,
    /// The last client→box TCP packet of every admitted inbound flow, keyed by `(source ip, source
    /// port, destination port)`. A revocation resets the flow from it, because its ack/seq pair is
    /// in window for the connection. Swept like [`UdpConntrack`].
    inbound_flows: Mutex<HashMap<InboundFlowKey, (Instant, InboundFlowTail)>>,
    /// The flows a revocation has terminated, each with the tail it was reset from, kept for
    /// [`TERMINATED_FLOW_TTL`]. A segment the ended connection still sends is answered from this
    /// tracked state and never from numbers the segment carries, which a spoofing peer chooses
    /// ([`BoxGate::refuse_tcp_segment`]). Swept like [`UdpConntrack`].
    terminated_flows: Mutex<HashMap<InboundFlowKey, (Instant, InboundFlowTail)>>,
    /// The shared rate-limited refusal audit ([`refusal::RefusalEmitter`]). A reply is written for
    /// a source only while it has window quota left, so a box flooding SYNs cannot spend the
    /// daemon's memory or the reset channel.
    refusals: refusal::RefusalEmitter,
    /// The resets this gate's legs synthesize, written to the switch by the egress leg, the only
    /// leg that holds the switch's write half. Bounded ([`RESET_CHANNEL_CAPACITY`]) because other
    /// boxes' frames feed it, and a send past the bound is dropped.
    resets: mpsc::Sender<Vec<u8>>,
    /// The receiving half of [`Self::resets`], taken once by the relay's spawn. A clone that spawns
    /// a second relay on this gate finds it empty.
    resets_rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    /// The resets a revocation sends into the box, at the peer's address from the peer's next
    /// sequence, so the box's half of a revoked connection ends too. Bounded like [`Self::resets`].
    box_resets: mpsc::Sender<Vec<u8>>,
    /// The receiving half of [`Self::box_resets`], taken by the relay's spawn.
    box_resets_rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    /// Outbound-UDP flow tracker shared by the relay legs, so a reply to the box's own UDP egress
    /// is allowed back in. An undeclared datagram, or one the relay answered itself, opens no
    /// window.
    conntrack: Arc<UdpConntrack>,
    /// The target's switch IP, carried as the warning's `box_id` and as `switch_addr` on the
    /// relay's other log lines.
    label: String,
    /// Rate-limited emitter for dropped-frame warnings, keyed by box and rule, shared by both legs
    /// and the deprecation notice.
    limiter: Arc<PolicyWarnLimiter>,
    /// The box's rules in the shared kernel's terms, which decide its own connections.
    shared: SharedRules,
    /// The same rules with the host alias passed on to the VM host daemon's gate, for a box that
    /// names `host.min.internal` or whose `allow_subnets` covers the alias. `None` for every other
    /// box. The relay decides by these only once the box attaches over the host's vsock
    /// ([`Self::host_gated`]), where that gate reads the current `[host-exposures]` table.
    shared_host_gated: Option<SharedRules>,
    /// Whether this box's relay attached over the host's vsock, so a gate on the VM host decides
    /// its frames past the relay. Set once at the attach ([`attach_to_switch_vsock`]).
    host_gated: AtomicBool,
    /// The box's compiled ingress rules, the shared decision a listen-published port is published
    /// by ([`Self::listen_verdict`]).
    ingress: IngressRules,
    /// The DNS gate: the table of addresses the box's allowed names resolved to, each held for its
    /// admission window, which is the one thing that can lift an undeclared-destination drop on the
    /// egress leg. It also supplies the NODATA interception for AAAA, HTTPS and SVCB queries and
    /// for non-A queries for a `*.min.internal` name.
    dns: DnsGate,
    /// The reply-flow gate: the inbound flows the ingress leg delivered to the box's published
    /// ports, whose exact reverse the egress leg admits ahead of the verdict, so a deny-all box can
    /// answer them. Ended with the relay.
    flows: ReplyFlowGate,
    /// The TCP conversations the box opened toward other addresses on its
    /// switch, read only by the address-reuse question
    /// ([`Self::references_peer`]).
    peer_conversations: PeerConversations,
    /// Whether the box's resolved `quic443` stance blocks UDP to port 443 (`auto` when the policy
    /// declares none, resolved on the lane's grants and steering).
    quic443_blocked: bool,
    /// The switch's Box Egress Proxy address. UDP to port 443 there is
    /// rejected in every stance: the proxy has no QUIC listener.
    proxy: Ipv4Addr,
    /// The rate limit on the debug line each rejected UDP 443 datagram
    /// writes.
    quic443_log: Quic443RejectLog,
    /// The switch's host alias, the address `host.min.internal` answers.
    host_alias: Ipv4Addr,
    /// The documented host literal, when this switch maps it to the same host loopback as its
    /// alias, so a host segment can come from either address.
    host_literal: Option<Ipv4Addr>,
    /// Minimal's own listeners at the host alias, the daemon-wide registry. A port one of them
    /// holds is never an exposure. Each flow reads the current registry ahead of the table's
    /// openings, so a listener that binds later shadows an entry from the moment it binds.
    minimal_listeners: Arc<MinimalListeners>,
    /// The hostname proxy's port this box's rules are compiled with, so the gate never opens the
    /// port its own interim opening names.
    compiled_proxy_port: Option<u16>,
    /// The `(protocol, port, listener)` triples the log already named as
    /// shadowing an entry of the table, so each is said once.
    shadow_reported: Mutex<HashSet<(u8, u16, &'static str)>>,
    /// The host's `[host-exposures]` table, set on a native attach alone. Unset, the egress rules
    /// decide the alias and open no port there.
    host_exposures: std::sync::OnceLock<Arc<HostExposuresFile>>,
    /// The box's half of a host exposure: its
    /// `egress.allow_dns_hosts` names `host.min.internal`, or its
    /// `egress.allow_subnets` covers the alias, and its `deny_subnets` does
    /// not.
    names_host: bool,
    /// The protocols the box's `egress.allow_protocols` declares, by wire
    /// number. `None` declares every protocol. A host exposure is reached
    /// only over a declared protocol, as every other destination is.
    host_protocols: Option<Vec<u8>>,
    /// The flows this box opened to a host exposure, so a segment of one
    /// whose exposure was removed ends the flow.
    host_flows: Mutex<HashMap<HostFlowKey, HostFlow>>,
    /// The box-zone names the box's `egress.allow_dns_hosts` lists.
    /// Empty for a box that names no other box.
    box_names: Vec<String>,
    /// The box's own zone name, `<name>.min.internal` in ASCII lower-case. Another box's
    /// [`Self::box_names`] entry is matched against it. `None` for a gate built with no name.
    zone_name: Option<String>,
    /// The box's name as it was given, for the lines that name the box.
    /// `None` for a gate built with no name.
    name: Option<String>,
}

/// What the gate holds for one flow to a host exposure.
#[derive(Debug, Clone, Copy)]
struct HostFlow {
    /// When a frame of the flow was last admitted.
    seen: Instant,
    /// Whether a FIN went either way. A closing flow stays tracked, so a
    /// removal still ends it, but the sweep at the bound drops it first.
    closing: bool,
}

/// One flow from a box to a host exposure: the protocol, the box's port and
/// the exposure's port.
type HostFlowKey = (u8, u16, u16);

/// The most host-exposure flows one gate tracks. A new flow past the bound
/// is refused, so every admitted flow is one that a removal can end.
const HOST_FLOWS_PER_BOX: usize = 1024;

/// The rule a host-alias refusal names in its log line.
pub(crate) const HOST_ALIAS_RULE: &str = "host-alias";

/// The hostname proxy, as the daemon log names it.
pub(crate) const HOSTNAME_PROXY_LISTENER: &str = "the hostname proxy";
/// The box-name answerer, as the daemon log names it.
pub(crate) const ANSWERER_LISTENER: &str = "the box-name answerer";
/// A forwarder that publishes a box port on the host's loopback, as the
/// daemon log names it.
pub(crate) const PUBLISHED_BOX_PORT_LISTENER: &str = "a published box port";

/// One of Minimal's own listeners on the host's loopback, which the native
/// host alias reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MinimalListener {
    /// The port it holds.
    pub(crate) port: u16,
    /// The IP protocol it holds the port for, `None` for both.
    pub(crate) protocol: Option<u8>,
    /// The listener as the daemon log names it.
    pub(crate) name: &'static str,
}

impl MinimalListener {
    fn holds(self, protocol: u8, port: u16) -> bool {
        self.port == port && self.protocol.is_none_or(|held| held == protocol)
    }
}

/// The daemon's registry of Minimal's own listeners on the host's loopback,
/// which the native host alias reaches. Every gate reads the one
/// registry at each flow, and each listener writes it when it binds.
#[derive(Debug)]
pub(crate) struct MinimalListeners {
    held: Mutex<Vec<MinimalListener>>,
}

/// The registry every gate of this daemon reads.
static DAEMON_MINIMAL_LISTENERS: LazyLock<Arc<MinimalListeners>> =
    LazyLock::new(|| Arc::new(MinimalListeners::seeded()));

impl MinimalListeners {
    /// A registry that holds the box-name answerer's default port. The
    /// answerer binds that port unless it is told another one, and the
    /// daemon adds the port it records ([`Self::hold`]).
    pub(crate) fn seeded() -> Self {
        Self {
            held: Mutex::new(vec![MinimalListener {
                port: super::answerer::ANSWERER_PORT,
                protocol: None,
                name: ANSWERER_LISTENER,
            }]),
        }
    }

    /// The registry of this daemon.
    pub(crate) fn daemon() -> Arc<Self> {
        Arc::clone(&DAEMON_MINIMAL_LISTENERS)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<MinimalListener>> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records that `listener` holds its port from now on, for the life of
    /// the daemon. Each later flow to that port at the alias is refused,
    /// whatever the table says.
    pub(crate) fn hold(&self, listener: MinimalListener) {
        let mut held = self.lock();
        if !held.contains(&listener) {
            held.push(listener);
        }
    }

    /// Records that `listener` holds its port until the returned hold is
    /// dropped: a forwarder holds its port from the bind until it unbinds.
    pub(crate) fn hold_while(self: &Arc<Self>, listener: MinimalListener) -> MinimalListenerHold {
        self.lock().push(listener);
        MinimalListenerHold {
            registry: Arc::clone(self),
            listener,
        }
    }

    /// The name of the listener that holds `port` for `protocol`, when one
    /// does.
    pub(crate) fn holder(&self, protocol: u8, port: u16) -> Option<&'static str> {
        self.lock()
            .iter()
            .find(|listener| listener.holds(protocol, port))
            .map(|listener| listener.name)
    }
}

/// One listener's place in a [`MinimalListeners`] registry. Dropping it
/// removes the listener from the registry.
#[derive(Debug)]
pub(crate) struct MinimalListenerHold {
    registry: Arc<MinimalListeners>,
    listener: MinimalListener,
}

impl Drop for MinimalListenerHold {
    fn drop(&mut self) {
        let mut held = self.registry.lock();
        if let Some(at) = held.iter().position(|listener| *listener == self.listener) {
            held.swap_remove(at);
        }
    }
}

/// What the host's table says about one frame to or from the host alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostAliasVerdict {
    /// The frame does not concern a host exposure: the other checks decide.
    NotHostAlias,
    /// The frame is admitted: the table opens its port and the box names the
    /// host.
    Admit,
    /// The frame is refused.
    Refuse,
}

/// A reset that ends one host-exposure flow, from `src` to `dst`
/// at sequence number `seq`. `along` is whether the reset travels the way
/// `frame` did, which decides the order of the link addresses.
#[expect(
    clippy::indexing_slicing,
    reason = "`frame` parsed as IPv4 TCP, so it carries its 14-byte Ethernet header"
)]
fn host_flow_reset(
    frame: &[u8],
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    along: bool,
) -> Vec<u8> {
    let mut first = [0u8; 6];
    let mut second = [0u8; 6];
    first.copy_from_slice(&frame[0..6]);
    second.copy_from_slice(&frame[6..12]);
    let (eth_dst, eth_src) = if along {
        (first, second)
    } else {
        (second, first)
    };
    refusal::tcp_reset_frame(eth_dst, eth_src, src, dst, seq, 0, false)
}

/// Whether `policy` holds the box's half of a host exposure.
fn names_host_alias(
    policy: &boxes::BoxPolicy,
    rules: &egress::EgressRules,
    alias: Ipv4Addr,
) -> bool {
    let alias = alias.octets();
    if rules
        .deny_subnets()
        .is_some_and(|deny| deny.iter().any(|cidr| cidr.contains(alias)))
    {
        return false;
    }
    let named = policy
        .egress
        .as_ref()
        .and_then(|egress| egress.allow_dns_hosts.as_ref())
        .is_some_and(|hosts| {
            hosts.iter().any(|host| {
                host.trim_end_matches('.')
                    .eq_ignore_ascii_case(HOST_MIN_INTERNAL)
            })
        });
    // A compiled `allow_subnets` of `None` is the allow-all dimension: a box with no egress rules,
    // or an absent list under the opt-out. Under the default an absent list arrives here as an
    // empty one. An allow-all box reaches an exposure as it reaches a sibling box, the same rule
    // the VM host's gate applies.
    let covered = rules
        .allow_subnets()
        .is_none_or(|allow| allow.iter().any(|cidr| cidr.contains(alias)));
    named || covered
}

/// The wire numbers of the protocols the box's `egress.allow_protocols`
/// declares. `None` is a box that declares no list, so every protocol.
fn declared_protocols(policy: &boxes::BoxPolicy) -> Option<Vec<u8>> {
    let list = policy.egress.as_ref()?.allow_protocols.as_ref()?;
    // A host exposure is TCP or UDP, so no other protocol is kept.
    Some(
        list.iter()
            .filter_map(|proto| match proto {
                boxes::IpProto::Tcp => Some(6),
                boxes::IpProto::Udp => Some(IPPROTO_UDP),
                _ => None,
            })
            .collect(),
    )
}

/// The names a credentialed box's lookups are steered for: the GitHub
/// module's host set, the one credential module.
fn credential_module_hosts() -> Vec<&'static str> {
    bep::module::GITHUB
        .hosts
        .iter()
        .map(|authority| authority.host)
        .collect()
}

/// The names a `dns` or `both` box's lookups are steered for: the GitHub
/// module's hosts, and the host of each store-rule upstream the box's
/// policy carries.
fn steered_hosts(policy: &boxes::BoxPolicy) -> Vec<&str> {
    let mut hosts = credential_module_hosts();
    if let Some(declaration) = policy.credentialed_upstream.as_ref() {
        hosts.extend(declaration.store_upstream_hosts());
    }
    hosts
}

impl BoxGate {
    /// Builds a gate from a session's whole policy: its declared internal ports drive the inbound
    /// half and its compiled egress rules the outbound half. `subnet` is the switch the relay is
    /// attached to, whose gateway is the resolver the egress carve-out is keyed to. `lease` is the
    /// box's address on it, compiled into the egress rules as the one source its frames may carry.
    /// `hostname_proxy_port` is the node address's interim opening ([`compiled_egress`]). A session
    /// with no declared ingress denies every new inbound connection and datagram but still receives
    /// replies to its own egress. One with no declared egress allows all.
    #[must_use]
    pub fn for_box(
        label: String,
        lease: Ipv4Addr,
        policy: &boxes::BoxPolicy,
        subnet: SwitchSubnet,
        hostname_proxy_port: Option<u16>,
    ) -> Self {
        // With no listener state from the switch, steer with one that stays down, so a steered name
        // fails closed.
        Self::for_box_steered(
            label,
            None,
            lease,
            policy,
            subnet,
            hostname_proxy_port,
            super::dns::ProxyListenerState::down(),
        )
    }

    /// Keeps every name this gate's DNS gate refuses in `log`, the record `min box show <box>
    /// --network` reads.
    #[must_use]
    pub(crate) fn with_refused_name_log(
        mut self,
        log: Arc<super::refused_names::RefusedNameLog>,
    ) -> Self {
        self.dns.set_refused_name_log(log);
        self
    }

    /// [`Self::for_box`] with the switch's shared state of the Box Egress Proxy's listener.
    /// When the box's steering resolves to `dns` or `both`, its DNS gate answers the credential
    /// module's names itself, with the proxy's address on this switch while `listener` reads live
    /// and SERVFAIL while it reads down.
    ///
    /// `box_name` is the box's own name. Another box whose `allow_dns_hosts` lists
    /// `<box_name>.min.internal` reaches this box's lease by it.
    #[must_use]
    pub(crate) fn for_box_steered(
        label: String,
        box_name: Option<&str>,
        lease: Ipv4Addr,
        policy: &boxes::BoxPolicy,
        subnet: SwitchSubnet,
        hostname_proxy_port: Option<u16>,
        listener: super::dns::ProxyListenerState,
    ) -> Self {
        // The one egress compilation, shared with the DNS gate, so a name's admission and a frame's
        // verdict cannot disagree.
        let rules = compiled_egress(Some(policy), subnet, lease, hostname_proxy_port);
        let shared = shared_rules(policy, subnet, lease, hostname_proxy_port);
        let shared_host_gated = names_host(policy.egress.as_ref(), subnet).then(|| {
            shared_rules(policy, subnet, lease, hostname_proxy_port).with_host_alias_passed_on()
        });
        let names_host = names_host_alias(policy, &rules, subnet.host_alias());
        let infrastructure = infrastructure_deny_set(subnet);
        let limiter = Arc::new(PolicyWarnLimiter::new());
        // One DNS gate per box, sharing the limiter, the resolver address the egress rules resolved
        // from `subnet`, and the subnet's host alias, which the zone's host row carries and the
        // gate passes without a refusal.
        let dns = DnsGate::new(
            &label,
            policy.egress.as_ref(),
            rules.clone(),
            infrastructure,
            subnet.host_alias().octets(),
            Arc::clone(&limiter),
        )
        .with_steering(
            policy,
            &steered_hosts(policy),
            subnet.box_egress_proxy_address(),
            listener,
        )
        .with_shared_rules(shared_rules(policy, subnet, lease, hostname_proxy_port));
        // The receiving halves leave the gate when the relay's spawn takes them. Both channels are
        // bounded (see the field docs).
        let (resets, resets_rx) = mpsc::channel(RESET_CHANNEL_CAPACITY);
        let (box_resets, box_resets_rx) = mpsc::channel(RESET_CHANNEL_CAPACITY);
        // The declared stance wins, so `block` and `allow` override `auto`. `auto` resolves on the
        // declared lane's grants and steering, and a policy with no lane has no credentialed
        // upstream.
        let quic443_facts = policy.credentialed_upstream.as_ref().map_or(
            (false, Steering::default()),
            |upstream| {
                (
                    upstream.secrets.values().any(SecretGrant::is_credentialed),
                    upstream.bep.resolved_steering(),
                )
            },
        );
        let quic443_blocked = policy
            .quic443
            .unwrap_or_default()
            .blocks(quic443_facts.0, quic443_facts.1);
        Self {
            allowed: declared_ingress_ports(Some(policy), boxes::IpProto::Tcp),
            // Nothing a box's processes listen on is published until the watcher sees it.
            listen_published: Mutex::new(HashSet::new()),
            // Nothing is exposed until a runtime publish is decided and its
            // forward stands.
            exposed: Mutex::new(HashSet::new()),
            udp_allowed: declared_ingress_ports(Some(policy), boxes::IpProto::Udp),
            revoked: Mutex::new(HashSet::new()),
            inbound_flows: Mutex::new(HashMap::new()),
            terminated_flows: Mutex::new(HashMap::new()),
            refusals: refusal::RefusalEmitter::default(),
            resets,
            resets_rx: Mutex::new(Some(resets_rx)),
            box_resets,
            box_resets_rx: Mutex::new(Some(box_resets_rx)),
            conntrack: Arc::new(UdpConntrack::default()),
            label,
            limiter,
            shared,
            shared_host_gated,
            host_gated: AtomicBool::new(false),
            // The listener watcher asks this gate, so it and the inbound leg read one decision.
            ingress: IngressRules::from_policy(policy.ingress.as_ref()),
            dns,
            flows: ReplyFlowGate::new(lease),
            peer_conversations: PeerConversations::new(subnet),
            quic443_blocked,
            proxy: subnet.box_egress_proxy_address(),
            quic443_log: Quic443RejectLog::default(),
            host_alias: subnet.host_alias(),
            host_literal: subnet.documented_host_literal(),
            minimal_listeners: MinimalListeners::daemon(),
            compiled_proxy_port: hostname_proxy_port,
            shadow_reported: Mutex::new(HashSet::new()),
            host_exposures: std::sync::OnceLock::new(),
            names_host,
            host_protocols: declared_protocols(policy),
            host_flows: Mutex::new(HashMap::new()),
            box_names: named_boxes(policy),
            zone_name: box_name.map(box_zone_name),
            name: box_name.map(str::to_owned),
        }
    }

    /// How the box's name rules decide a flow to `dst` that its declared subnets left undeclared.
    /// `None` when `dst` is no other box's lease on this switch or the box names no box, so the
    /// rules decide alone. `Some(Ok(()))` admits the flow because `allow_dns_hosts` names the box
    /// at `dst`, and the target's relay still decides by its ingress. `Some(Err(name))` refuses it
    /// under [`BOX_NAME_RULE`] with the zone name the target holds. A target with no gate is read
    /// from [`LIVE_NAMES`]. A relay with no name, such as a task launch, is no box the rule can
    /// name.
    fn box_name_verdict(&self, dst: Ipv4Addr) -> Option<Result<(), String>> {
        if self.box_names.is_empty() {
            return None;
        }
        let Some(target) = live_gate(dst) else {
            let name = live_name(dst)?;
            return Some(if self.box_names.iter().any(|n| **n == *name) {
                Ok(())
            } else {
                Err(name.to_string())
            });
        };
        if std::ptr::eq(Arc::as_ptr(&target), self) {
            return None;
        }
        self.names_box(&target)
    }

    /// The box's own name for a log line as it was given, which is what `min box list` shows (the
    /// zone name folds case). `None` for a gate built with no name.
    fn box_name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The box as a violation line names it ([`super::policy::Offender`]):
    /// its switch address and its own name.
    fn offender(&self) -> super::policy::Offender<'_> {
        super::policy::Offender {
            box_id: &self.label,
            box_name: self.box_name(),
        }
    }

    /// The name rule's verdict on `target` for a box that names boxes: `Some(Ok(()))` when
    /// [`Self::box_names`] lists the target's zone name, `Some(Err(name))` otherwise, `None` for a
    /// box that names no box. A target built with no name is named by its label.
    fn names_box(&self, target: &BoxGate) -> Option<Result<(), String>> {
        if self.box_names.is_empty() {
            return None;
        }
        match &target.zone_name {
            Some(name) if self.box_names.contains(name) => Some(Ok(())),
            Some(name) => Some(Err(name.clone())),
            None => Some(Err(target.label.clone())),
        }
    }

    /// Says one refusal under [`BOX_NAME_RULE`], rate-limited through the box's limiter. Returns
    /// whether a line was written.
    fn warn_box_name(&self, destination: SocketAddrV4, proto: Proto, target_name: &str) -> bool {
        if !self
            .limiter
            .should_warn_at(&self.label, BOX_NAME_RULE, Instant::now())
        {
            return false;
        }
        tracing::warn!(
            session_id = %self.label,
            box = self.box_name(),
            direction = %Direction::Egress,
            remote_addr = %destination,
            %proto,
            dst_port = destination.port(),
            target = target_name,
            rule_matched = BOX_NAME_RULE,
            "network policy violation"
        );
        true
    }

    /// Decides the host alias by `table` from now on. The first
    /// table set wins.
    pub(crate) fn use_host_exposures(&self, table: Arc<HostExposuresFile>) {
        let _ = self.host_exposures.set(table);
    }

    /// The name of Minimal's own listener that holds `port` for `protocol`
    /// at the alias, when one does: one in the daemon's registry,
    /// or the hostname proxy at the port this gate's rules are compiled
    /// with.
    fn minimal_listener_at(&self, protocol: u8, port: u16) -> Option<&'static str> {
        self.minimal_listeners
            .holder(protocol, port)
            .or_else(|| (self.compiled_proxy_port == Some(port)).then_some(HOSTNAME_PROXY_LISTENER))
    }

    /// Says once, for each listener and port, that one of Minimal's own
    /// listeners holds the port of an entry in `table`, so boxes do not
    /// reach that entry.
    fn report_shadowed(
        &self,
        table: &client_config::host_exposures::HostExposures,
        protocol: u8,
        port: u16,
        holder: &'static str,
    ) {
        let fresh = self
            .shadow_reported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((protocol, port, holder));
        if !fresh {
            return;
        }
        let entries: Vec<&str> = table
            .iter()
            .filter(|(_, entry)| entry.port == port && entry.proto.ip_protocol() == protocol)
            .map(|(name, _)| name)
            .collect();
        tracing::warn!(
            table = client_config::host_exposures::HOST_EXPOSURES_TABLE,
            entry = %entries.join(","),
            port,
            holder,
            "a Minimal listener holds the port of a host exposure, so boxes do not reach it \
             at host.min.internal"
        );
    }

    /// Whether `addr` is the host's side of the alias: the alias, or the
    /// documented literal this switch maps to the same host loopback.
    fn is_host_alias(&self, addr: Ipv4Addr) -> bool {
        addr == self.host_alias || self.host_literal == Some(addr)
    }

    /// The egress leg's decision on a frame to the host alias. A frame is admitted when the current
    /// table opens its port and protocol and the box names the host. A refused segment of a flow
    /// the gate admitted before ends that flow, with a reset each way.
    fn host_alias_egress(&self, summary: &FrameSummary, frame: &[u8]) -> HostAliasVerdict {
        let Some(table) = self.host_exposures.get() else {
            return HostAliasVerdict::NotHostAlias;
        };
        if summary.destination() != Some(self.host_alias.octets()) {
            return HostAliasVerdict::NotHostAlias;
        }
        let Some(pkt) = parse_ipv4_l4(frame).filter(|pkt| pkt.is_tcp() || pkt.is_udp()) else {
            return HostAliasVerdict::NotHostAlias;
        };
        let port = pkt.dst.port();
        let key = (pkt.proto, pkt.src.port(), port);
        let current = table.current();
        let listed = current.opens(pkt.proto, port);
        // Minimal's own listeners are never exposures, decided at each flow ahead of the table's
        // openings.
        let holder = self.minimal_listener_at(pkt.proto, port);
        if let (true, Some(holder)) = (listed, holder) {
            self.report_shadowed(&current, pkt.proto, port, holder);
        }
        let opens = listed && holder.is_none();
        let declared = self
            .host_protocols
            .as_ref()
            .is_none_or(|list| list.contains(&pkt.proto));
        if opens && self.names_host && declared {
            if self.record_host_flow(key) {
                self.observe_host_flow_flags(key, &pkt);
                return HostAliasVerdict::Admit;
            }
            // An untracked flow gets no reset on removal, so the gate does not admit it.
            self.refuse_host_alias(Direction::Egress, pkt.proto, port, "host flow limit");
            return HostAliasVerdict::Refuse;
        }
        // The flow stays tracked, so each later frame of it either way is
        // refused too, and is not taken for a reply on the ingress leg.
        if self.tracks_host_flow(key) && pkt.is_tcp() && pkt.carries_ack() && !pkt.carries_reset() {
            // The box's segment did not reach the host: the host expects
            // its sequence number, and the box expects the host's next
            // segment at its acknowledgement number.
            self.send_reset(host_flow_reset(frame, pkt.src, pkt.dst, pkt.seq, true));
            self.send_box_reset(host_flow_reset(frame, pkt.dst, pkt.src, pkt.ack, false));
        }
        let refused_by = match holder {
            Some(holder) => holder,
            None if listed => "box egress rules",
            None => "host-exposures table",
        };
        self.refuse_host_alias(Direction::Egress, pkt.proto, port, refused_by);
        HostAliasVerdict::Refuse
    }

    /// The ingress leg's decision on a frame from the host alias. Only a flow the box opened to an
    /// exposure is decided here. When its exposure is gone, the frame is refused and the flow ends.
    fn host_alias_ingress(&self, frame: &[u8]) -> HostAliasVerdict {
        let Some(table) = self.host_exposures.get() else {
            return HostAliasVerdict::NotHostAlias;
        };
        let Some(pkt) = parse_ipv4_l4(frame).filter(|pkt| self.is_host_alias(*pkt.src.ip())) else {
            return HostAliasVerdict::NotHostAlias;
        };
        let port = pkt.src.port();
        let key = (pkt.proto, pkt.dst.port(), port);
        if !self.tracks_host_flow(key) {
            return HostAliasVerdict::NotHostAlias;
        }
        let holder = self.minimal_listener_at(pkt.proto, port);
        if holder.is_none() && table.current().opens(pkt.proto, port) {
            self.observe_host_flow_flags(key, &pkt);
            return HostAliasVerdict::Admit;
        }
        if pkt.is_tcp() && pkt.carries_ack() && !pkt.carries_reset() {
            // The host's segment did not reach the box: the box expects its
            // sequence number, and the host expects the box's next segment
            // at its acknowledgement number.
            self.send_box_reset(host_flow_reset(frame, pkt.src, pkt.dst, pkt.seq, true));
            self.send_reset(host_flow_reset(frame, pkt.dst, pkt.src, pkt.ack, false));
        }
        let refused_by = holder.unwrap_or("host-exposures table");
        self.refuse_host_alias(Direction::Ingress, pkt.proto, port, refused_by);
        HostAliasVerdict::Refuse
    }

    /// Says a host-alias refusal, once per box per interval: the box, the
    /// exposure's port, and what refused it: the table, the box's rules or
    /// the gate's flow limit.
    fn refuse_host_alias(
        &self,
        direction: Direction,
        proto: u8,
        port: u16,
        refused_by: &'static str,
    ) {
        if self
            .limiter
            .should_warn_at(&self.label, HOST_ALIAS_RULE, Instant::now())
        {
            tracing::warn!(
                session_id = %self.label,
                box = self.box_name(),
                %direction,
                remote_addr = %SocketAddrV4::new(self.host_alias, port),
                proto = %Proto::from_ipproto(match proto {
                    IPPROTO_UDP => boxes::IpProto::Udp,
                    _ => boxes::IpProto::Tcp,
                }),
                dst_port = port,
                rule_matched = HOST_ALIAS_RULE,
                refused_by,
                "network policy violation"
            );
        }
    }

    /// Tracks `key` and says whether it is tracked. A new flow past
    /// [`HOST_FLOWS_PER_BOX`] is not, once closing and idle flows are
    /// dropped.
    fn record_host_flow(&self, key: HostFlowKey) -> bool {
        let now = Instant::now();
        let mut flows = self
            .host_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(flow) = flows.get_mut(&key) {
            flow.seen = now;
            return true;
        }
        if flows.len() >= HOST_FLOWS_PER_BOX {
            // A closed flow holds no place, so short connections never fill the bound while the
            // table opens the port.
            flows.retain(|_, flow| {
                !flow.closing
                    && now.saturating_duration_since(flow.seen) < egress::REPLY_TCP_IDLE_CAP
            });
            if flows.len() >= HOST_FLOWS_PER_BOX {
                return false;
            }
        }
        flows.insert(
            key,
            HostFlow {
                seen: now,
                closing: false,
            },
        );
        true
    }

    /// Follows an admitted TCP segment of the tracked flow `key`, either
    /// way. A reset ends the flow, so its entry goes. A FIN marks the flow
    /// closing: the last ACK still finds it, and the sweep at the bound
    /// drops it. A bare SYN on the same ports is a new flow, which is open.
    fn observe_host_flow_flags(&self, key: HostFlowKey, pkt: &L4Packet) {
        if !pkt.is_tcp() {
            return;
        }
        let mut flows = self
            .host_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pkt.carries_reset() {
            flows.remove(&key);
        } else if let Some(flow) = flows.get_mut(&key) {
            if pkt.tcp_flags & refusal::TCP_FIN != 0 {
                flow.closing = true;
            } else if pkt.is_bare_syn() {
                flow.closing = false;
            }
        }
    }

    fn tracks_host_flow(&self, key: HostFlowKey) -> bool {
        self.host_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&key)
    }

    /// Marks this gate's relay as attached over the host's vsock, so the VM host daemon's gate
    /// decides its frames past the relay.
    pub(crate) fn mark_host_gated(&self) {
        self.host_gated.store(true, Ordering::Relaxed);
    }

    /// The rules the relay decides this box's frames by: the ones that pass
    /// the host alias on, when the box names the host and its relay crosses
    /// the VM host daemon's gate, and the box's own rules otherwise.
    fn relay_rules(&self) -> &SharedRules {
        match &self.shared_host_gated {
            Some(rules) if self.host_gated.load(Ordering::Relaxed) => rules,
            _ => &self.shared,
        }
    }

    /// Whether the box's resolved `quic443` stance blocks UDP to port 443.
    #[must_use]
    pub fn quic443_blocked(&self) -> bool {
        self.quic443_blocked
    }

    /// The ICMP port unreachable that rejects `frame`, when it is UDP to port 443 that this box may
    /// not send: any such datagram while the stance blocks, and one to the Box Egress Proxy's
    /// address in every stance. `None` passes the frame on to the egress verdict. A datagram to a
    /// multicast or broadcast address, or in a link-layer multicast or broadcast frame, gets no
    /// answer, because RFC 1122 §3.2.2 forbids an ICMP error for it.
    fn refuse_udp_443(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let pkt = parse_ipv4_l4(frame)?;
        if pkt.proto != IPPROTO_UDP || pkt.dst.port() != QUIC_PORT {
            return None;
        }
        // The group bit of the destination MAC is set for link-layer
        // multicast and broadcast alike.
        let link_group = frame.first().is_some_and(|b| b & 0x01 != 0);
        let ip = pkt.dst.ip();
        if link_group || ip.is_multicast() || ip.is_broadcast() {
            return None;
        }
        let to_proxy = *pkt.dst.ip() == self.proxy;
        if !to_proxy && !self.quic443_blocked {
            return None;
        }
        let reply = icmp_port_unreachable(frame)?;
        self.quic443_log.record(&self.label, pkt.dst, to_proxy);
        Some(reply)
    }

    /// Shrinks the DNS gate's admission window, for the relay-level proof that an established flow
    /// outlives it.
    #[cfg(test)]
    pub(crate) fn shrink_admission_window(&mut self, window: Duration) {
        self.dns.shrink_window(window);
    }

    /// Shrinks the DNS gate's flow idle cap, for the relay-level proofs that idleness releases an
    /// established flow.
    #[cfg(test)]
    pub(crate) fn shrink_flow_idle_cap(&mut self, cap: Duration) {
        self.dns.shrink_flow_idle_cap(cap);
    }

    /// Takes the receiving half of the reset channel, once, so the leg that writes to the switch
    /// owns it alone.
    fn take_resets(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.resets_rx
            .lock()
            .expect("gate reset-receiver lock poisoned")
            .take()
    }

    /// Takes the receiving half of the box-directed reset channel, once, so the leg that writes to
    /// the tap owns it alone.
    fn take_box_resets(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.box_resets_rx
            .lock()
            .expect("gate box-reset-receiver lock poisoned")
            .take()
    }

    /// Whether `port`'s ingress has been revoked.
    fn port_revoked(&self, port: u16) -> bool {
        self.revoked
            .lock()
            .expect("gate revoked-port lock poisoned")
            .contains(&port)
    }

    /// Records the tail of an admitted inbound TCP flow: addressing, sequence and acknowledgement
    /// pair, Ethernet addresses and length, which a later withdrawal of its port builds the flow's
    /// terminating reset from. Only packets to admitted ports are recorded, because a return
    /// segment of the box's own egress is no ingress flow. Swept past [`INBOUND_FLOW_SWEEP_AT`]
    /// entries.
    fn record_inbound(&self, pkt: &L4Packet, frame: &[u8]) {
        if !self.admits_tcp(pkt.dst.port()) {
            return;
        }
        let tail = InboundFlowTail {
            src_mac: frame
                .get(6..12)
                .and_then(|mac| mac.try_into().ok())
                .unwrap_or([0; 6]),
            dst_mac: frame
                .get(0..6)
                .and_then(|mac| mac.try_into().ok())
                .unwrap_or([0; 6]),
            src: pkt.src,
            dst: pkt.dst,
            seq: pkt.seq,
            ack: pkt.ack,
            flags: pkt.tcp_flags,
            payload_len: tcp_payload_len(frame),
        };
        let key: InboundFlowKey = (*pkt.src.ip(), pkt.src.port(), pkt.dst.port());
        let now = Instant::now();
        let mut flows = self
            .inbound_flows
            .lock()
            .expect("gate inbound-flow lock poisoned");
        flows.insert(key, (now, tail));
        if flows.len() > INBOUND_FLOW_SWEEP_AT {
            flows.retain(|_, (seen, _)| now.duration_since(*seen) < INBOUND_FLOW_TTL);
        }
    }

    /// Whether any flow this gate tracks names `peer` as its remote end and is still inside its TTL
    /// at `now`, or a TCP conversation the box is in with the peer is still live (see
    /// [`address_referenced`]).
    fn references_peer(&self, peer: Ipv4Addr, now: Instant) -> bool {
        let live = |seen: &Instant, ttl: Duration| now.duration_since(*seen) < ttl;
        self.flows.names_peer(peer, now)
            || self.peer_conversations.names_peer(peer, now)
            || self
                .conntrack
                .flows
                .lock()
                .expect("UdpConntrack mutex poisoned")
                .iter()
                .any(|(key, seen)| key.0 == peer && live(seen, UDP_FLOW_TTL))
            || self
                .inbound_flows
                .lock()
                .expect("gate inbound-flow lock poisoned")
                .iter()
                .any(|(key, (seen, _))| key.0 == peer && live(seen, INBOUND_FLOW_TTL))
            || self
                .terminated_flows
                .lock()
                .expect("gate terminated-flow lock poisoned")
                .iter()
                .any(|(key, (seen, _))| key.0 == peer && live(seen, TERMINATED_FLOW_TTL))
    }

    /// Revokes `port`'s ingress: the gate admits it no longer, every connection it held is
    /// terminated at both ends (see [`Self::terminate_port`]), and every packet still arriving for
    /// the port is refused instead of being forwarded. Returns the number of held connections
    /// terminated.
    pub(crate) fn revoke_port(&self, port: u16) -> usize {
        if !self
            .revoked
            .lock()
            .expect("gate revoked-port lock poisoned")
            .insert(port)
        {
            // Already revoked, so there is nothing left to terminate.
            return 0;
        }
        self.terminate_port(port)
    }

    /// Ends every connection the gate holds on `port`, at both ends. Each recorded flow is answered
    /// with a reset built from the last packet the gate saw of it, the box's half is ended by a
    /// reset written into the tap, and each flow's tail is kept for [`TERMINATED_FLOW_TTL`] so a
    /// segment the ended connection still sends is answered from tracked state. Runs when a forward
    /// disappears: a revoked declaration ([`Self::revoke_port`]) or a listen-published port whose
    /// listener closed ([`Self::withdraw_published`]). Returns the number of connections
    /// terminated.
    fn terminate_port(&self, port: u16) -> usize {
        let now = Instant::now();
        let drained: Vec<(InboundFlowKey, InboundFlowTail)> = {
            let mut flows = self
                .inbound_flows
                .lock()
                .expect("gate inbound-flow lock poisoned");
            let drained = flows
                .extract_if(|key, _| key.2 == port)
                .map(|(key, (_, tail))| (key, tail))
                .collect();
            flows.retain(|_, (seen, _)| now.duration_since(*seen) < INBOUND_FLOW_TTL);
            drained
        };
        let terminated = drained.len();
        // The revocation's resets are the gate's own doing, so they draw no per-source budget, and
        // a full channel drops them like any other. Each ended flow keeps its tail in the
        // terminated table (see [`Self::refuse_tcp_segment`]).
        {
            let mut ended = self
                .terminated_flows
                .lock()
                .expect("gate terminated-flow lock poisoned");
            for (key, tail) in &drained {
                ended.insert(*key, (now, *tail));
            }
            if ended.len() > TERMINATED_FLOW_SWEEP_AT {
                ended.retain(|_, (seen, _)| now.duration_since(*seen) < TERMINATED_FLOW_TTL);
            }
        }
        for (_, tail) in &drained {
            self.send_reset(rst_from_flow(tail));
            self.send_box_reset(rst_toward_box_from_flow(tail));
        }
        terminated
    }

    /// Answers one inbound TCP segment the gate refuses, a SYN to an unpublished port or any
    /// segment to a revoked port, with a reset on the switch side. Returns whether a reset was
    /// queued.
    ///
    /// The per-source quota of the shared audit ([`refusal::RefusalEmitter`]) stops one box's flood
    /// from spending the gate's resets on itself, and a send past [`RESET_CHANNEL_CAPACITY`] is
    /// dropped.
    ///
    /// The reset is built by [`refusal::refused_tcp_reset`] and [`rst_from_flow`] and is always
    /// addressed to the frame's source (RFC 793). Only a bare SYN's reset uses a number the
    /// arriving segment carries:
    ///
    /// - A bare SYN gets RST|ACK from sequence zero acknowledging `SYN.seq + data + 1`, the
    ///   kernel's connection-refused shape.
    /// - A segment of an established connection gets a reset only when the terminated table holds
    ///   its tail, from the sequence pair the gate tracked. For a flow the gate holds nothing for,
    ///   the segment's sequence numbers are its sender's claim, and a spoofed one would let any box
    ///   make this box emit a reset with an attacker-chosen sequence. No reset is written and no
    ///   quota is spent, but the refusal is still audited.
    /// - A segment that is itself a reset gets nothing, before the audit, because RFC 793 forbids
    ///   answering a reset with a reset and the stragglers of an ended connection would otherwise
    ///   spend the source's quota.
    fn refuse_tcp_segment(&self, frame: &[u8], pkt: &L4Packet, class: refusal::Class) -> bool {
        // Never answer a reset with a reset, and never let one spend the source's refusal quota.
        if pkt.carries_reset() {
            return false;
        }
        // A direct connection to a port the box did not publish is the same ingress violation as a
        // hostname-proxy request to it, so it says the same `network policy violation` line through
        // the gate's limiter, once per box, rule and window. The refusal audit's line below stays
        // the reset channel's account.
        if class == refusal::UNPUBLISHED_PORT {
            self.limiter.warn(
                self.offender(),
                Direction::Ingress,
                Some(SocketAddr::V4(pkt.src)),
                Proto::Tcp,
                Some(pkt.dst.port()),
                class.rule,
            );
        }
        // Build before charging: a segment the gate can build nothing for is answered with nothing
        // on the wire, but its refusal is still audited below.
        let reset = if pkt.is_bare_syn() {
            refusal::refused_tcp_reset(frame, pkt)
        } else {
            // The gate's own record of a connection it admitted and then ended. `None` is answered
            // with nothing.
            let key: InboundFlowKey = (*pkt.src.ip(), pkt.src.port(), pkt.dst.port());
            self.terminated_flows
                .lock()
                .expect("gate terminated-flow lock poisoned")
                .get(&key)
                .filter(|(seen, _)| Instant::now().duration_since(*seen) < TERMINATED_FLOW_TTL)
                .map(|(_, tail)| rst_from_flow(tail))
        };
        // Sweep ahead of the charge, so a window that ended between refusals says its own count and
        // does not fold into the next window's opening line. It runs on every refusal, built reset
        // or not, so a source sending only spoofed segments to a revoked port still closes its
        // windows. The stack peer's leg drives the same sweep
        // ([`switch::refusal::RefusalEmitter::flush_expired`]).
        for line in self.refusals.flush_expired(Instant::now()) {
            tracing::warn!("{line}");
        }
        // The audit says its window's one line whether or not there is a reply. The reply is
        // written only when one was built and the source's quota owes it.
        let outcome = self.refusals.refuse(
            &refusal::Refusal {
                class,
                source: *pkt.src.ip(),
                address: *pkt.dst.ip(),
                about: refusal::About::Port(pkt.dst.port()),
            },
            reset.is_some(),
            Instant::now(),
        );
        if let refusal::Outcome::Emit(line) = &outcome {
            tracing::warn!("{line}");
        }
        match outcome {
            refusal::Outcome::Suppressed => false,
            refusal::Outcome::Quiet | refusal::Outcome::Emit(_) => match reset {
                Some(reset) => {
                    self.send_reset(reset);
                    true
                }
                None => false,
            },
        }
    }

    /// Hands a synthesized reset to the leg that writes to the switch. A send fails only on the
    /// channel's bound, and the excess reset is dropped, never queued or retried.
    fn send_reset(&self, frame: Vec<u8>) {
        let _ = self.resets.try_send(frame);
    }

    /// Hands a revocation's box-directed reset to the leg that writes to the tap, dropped at the
    /// channel's bound like [`Self::send_reset`].
    fn send_box_reset(&self, frame: Vec<u8>) {
        let _ = self.box_resets.try_send(frame);
    }

    /// The inbound-gate decision for one Ethernet frame: `Some((proto, dst_port,
    /// src))` when it must be dropped — a new TCP connection or an unsolicited UDP
    /// datagram to a port the target did not declare — else `None` (pass).
    fn inbound_drop(&self, frame: &[u8]) -> Option<(boxes::IpProto, u16, SocketAddrV4)> {
        // The declared, listen-published and runtime-exposed ports are one admission set for a new
        // inbound connection. The runtime halves are read under their locks per SYN rather than
        // snapshotted, so a frame never decides on a set that has moved on.
        if let Some((dst_port, src)) = blocked_syn(frame, |port| self.admits_tcp(port)) {
            return Some((boxes::IpProto::Tcp, dst_port, src));
        }
        if let Some((dst_port, src)) = blocked_udp(frame, &self.udp_allowed, &self.conntrack) {
            return Some((boxes::IpProto::Udp, dst_port, src));
        }
        None
    }

    /// The connect-time half of the box-zone conjunction: whether a new inbound TCP connection (a
    /// bare SYN) to this box must be dropped because the source box's own egress rules refuse it.
    /// Only the source's relay holds those rules, so this asks the source's live gate
    /// ([`LIVE_GATES`]) and applies the decision function the proxy's caller check uses
    /// ([`direct_connection_refusal`]), so a hostname-routing surface buys no reach a direct
    /// connection would not have.
    ///
    /// The source's half is its declared `allow_subnets` and `deny_subnets` and the boxes its
    /// `allow_dns_hosts` names, and nothing else. No pin lifts it, because a box-zone answer
    /// creates no pin ([`DnsGate`]) and a pin only lifts the source's own undeclared-destination
    /// drop. A sibling is reached by a CIDR entry or by its exact box-zone name, matched against
    /// the name the target holds ([`BoxGate::box_name_verdict`]).
    ///
    /// Returns `true` to drop. `false` leaves the decision to [`inbound_drop`], so this check
    /// narrows the target's ingress rules and never widens them. A source that is not a live box on
    /// this daemon's switch finds no gate. A box behind another daemon never arrives here, because
    /// each daemon's gvproxy is its own L2 segment and its host-address reach is decided by the
    /// host-side classifier.
    ///
    /// One debug line per connection names both boxes and each side's verdict. A source refusal is
    /// also said through the source's own limiter, the one its egress leg uses, so one refusal is
    /// one line whichever leg said it. On traffic the source's relay carried, that leg has already
    /// dropped the frame, so this half is the backstop for a frame that reached the switch without
    /// the source relay's verdict.
    fn refuse_zone_connect(&self, frame: &[u8]) -> bool {
        let Some(pkt) = parse_ipv4_l4(frame) else {
            return false;
        };
        if pkt.proto != IPPROTO_TCP {
            return false;
        }
        let (syn, ack) = (pkt.tcp_flags & 0x02 != 0, pkt.tcp_flags & 0x10 != 0);
        if !syn || ack {
            return false;
        }
        let Some(peer) = live_gate(*pkt.src.ip()) else {
            return false;
        };
        let (dst, dst_port) = (pkt.dst.ip(), pkt.dst.port());
        // The source's half: the verdict its declared rules give this connection. No pin lifts a
        // refusal here (see the method doc).
        let refusal = direct_connection_refusal(&peer.shared, *dst, dst_port);
        let source_pass = refusal.is_none();
        // A source whose `allow_dns_hosts` names this box passes its half by the name, as its own
        // egress leg admits the flow. A source that names boxes but not this one is refused under
        // the name rule.
        let by_name = match refusal.map(|refusal| refusal.reason) {
            Some(DropReason::UndeclaredSubnet { .. }) => peer.box_name_verdict(*dst),
            _ => None,
        };
        let source_pass = source_pass || matches!(by_name, Some(Ok(())));
        // The target's half, which `inbound_drop` decides the same way if the source's half passes.
        let target_pass = self.admits_tcp(dst_port);
        tracing::debug!(
            source = %peer.label,
            target = %self.label,
            source_pass,
            target_pass,
            port = dst_port,
            "box-zone connection decided at connect"
        );
        if source_pass {
            return false;
        }
        if let Some(Err(target_name)) = &by_name {
            peer.warn_box_name(pkt.dst, Proto::Tcp, target_name);
            return true;
        }
        let refusal = refusal.expect("refusal known when the source half fails");
        // The source's own limiter, so the refusal is the line the source's egress leg would have
        // said: one refusal is one line per source box and rule per window, whichever leg said it.
        peer.limiter.warn(
            peer.offender(),
            Direction::Egress,
            Some(SocketAddr::V4(pkt.dst)),
            Proto::Tcp,
            Some(dst_port),
            refusal.rule,
        );
        true
    }

    /// Whether the target's own gate admits a direct inbound TCP connection to `port`, the port on
    /// the box the connection terminates on (the mapping's internal port for a proxied request). It
    /// is the port predicate [`proxied_request_verdict`] composes and `blocked_syn` applies,
    /// exposed so the hostname proxy forwards a request only to a port this admits.
    #[must_use]
    pub fn admits_direct_tcp(&self, port: u16) -> bool {
        self.allowed.contains(&port)
    }

    /// The shared verdict for one port a process in the box listens on, asked of the rules this
    /// gate was compiled with, so the listener watcher and the relay cannot derive the declaration
    /// differently. The watcher asks with the transport it publishes on, because a mapping's
    /// forward answers only the protocol it was exposed with. It calls this before it publishes
    /// anything.
    #[must_use]
    pub fn listen_verdict(&self, proto: boxes::IpProto, port: u16) -> ListenVerdict {
        self.ingress.listen_verdict(proto, port)
    }

    /// What the box's dynamic stance and permit range say about `port`, for the watcher's line
    /// naming why a listen it saw was left unpublished: the stance, no range, or out of range.
    #[must_use]
    pub(crate) fn dynamic_verdict(&self, port: u16) -> boxes::core::egress::DynamicPortVerdict {
        self.ingress.dynamic_verdict(port)
    }

    /// Admits one listen-published port into the inbound gate's TCP set, so the connections its
    /// forwarder dials through the relay reach the box. The watcher calls this only after
    /// [`super::policy::expose_mapping`] bound the forward, so a port is never admitted while
    /// nothing answers for it.
    pub(crate) fn admit_published(&self, port: u16) {
        self.listen_published
            .lock()
            .expect("gate listen-published lock poisoned")
            .insert(port);
    }

    /// Admits one explicitly exposed port (a runtime publish decided `allow`, or an `ask` answered
    /// yes). Called once the forward stands. A later listen on the port changes nothing about its
    /// admission, and a listener closing never withdraws it.
    pub(crate) fn admit_exposed(&self, port: u16) {
        self.exposed
            .lock()
            .expect("gate exposed lock poisoned")
            .insert(port);
    }

    /// Withdraws one explicitly exposed port's admission at the expose's revocation. Connections it
    /// held are terminated at both ends, unless the port is still admitted another way (declared or
    /// listen-published). Returns the number of connections terminated.
    pub(crate) fn withdraw_exposed(&self, port: u16) -> usize {
        if !self
            .exposed
            .lock()
            .expect("gate exposed lock poisoned")
            .remove(&port)
        {
            return 0;
        }
        if self.admits_tcp(port) {
            return 0;
        }
        self.flows.end_tcp_port(port);
        self.terminate_port(port)
    }

    /// The TCP ports this gate admits because the box published them at runtime, listen-published
    /// and explicitly exposed, without the declared set. The hostname registry reads it so the
    /// proxy forwards exactly the runtime ports a direct connection reaches. A runtime port is the
    /// same number outside and inside the box.
    pub(crate) fn runtime_published_tcp(&self) -> BTreeSet<u16> {
        let mut ports: BTreeSet<u16> = self
            .listen_published
            .lock()
            .expect("gate listen-published lock poisoned")
            .iter()
            .copied()
            .collect();
        ports.extend(
            self.exposed
                .lock()
                .expect("gate exposed lock poisoned")
                .iter()
                .copied(),
        );
        ports
    }

    /// Whether this gate admits a new inbound TCP connection to `port`: the declared,
    /// listen-published and explicitly exposed ports together.
    pub(crate) fn admits_tcp(&self, port: u16) -> bool {
        self.allowed.contains(&port)
            || self
                .listen_published
                .lock()
                .expect("gate listen-published lock poisoned")
                .contains(&port)
            || self
                .exposed
                .lock()
                .expect("gate exposed lock poisoned")
                .contains(&port)
    }

    /// Withdraws one listen-published port: its admission goes and the connections it held are
    /// terminated at both ends, so a forward whose listener is gone leaves none hanging. The
    /// declared set is never touched, because a declaration's port is held until the box stops.
    /// Returns the number of connections terminated.
    pub(crate) fn withdraw_published(&self, port: u16) -> usize {
        if !self
            .listen_published
            .lock()
            .expect("gate listen-published lock poisoned")
            .remove(&port)
        {
            // Never published through this gate, so there is nothing to withdraw.
            return 0;
        }
        // The publication's reply-flow records go with it: a reply on a withdrawn port is new
        // traffic the box's own rules decide.
        self.flows.end_tcp_port(port);
        self.terminate_port(port)
    }

    /// The egress leg's half of the reply-flow record: whether one frame the box sent reverses a
    /// live inbound flow the ingress leg recorded. It is decided ahead of the verdict so a deny-all
    /// box can answer the connections its published port receives. `false` leaves the frame to the
    /// egress rules. A frame with no L4 header to read has no flow to reverse and costs one parse.
    fn reply_admits_frame(&self, frame: &[u8]) -> bool {
        let Some(pkt) = parse_ipv4_l4(frame) else {
            return false;
        };
        self.flows
            .reply_admits(reply_conversation(&pkt), pkt.tcp_flags, Instant::now())
    }

    /// The ingress leg's half of the reply-flow record: what one frame the leg is about to deliver
    /// did to the box's table. The frame has already passed the ingress gate
    /// ([`refuse_zone_connect`], [`inbound_drop`]), so its port is one the declaration published,
    /// and only an opening packet delivered to a published port opens a record.
    ///
    /// `None` means no record applies (no L4 header, or return traffic on a port the box did not
    /// publish) and the leg delivers the frame silently. `Some(Inbound::TableFull)` means
    /// the table is at its cap: the leg delivers nothing and the client's connect fails. Every
    /// other `Some` is a delivered frame.
    fn record_delivered_inbound(&self, frame: &[u8]) -> Option<Inbound> {
        let pkt = parse_ipv4_l4(frame)?;
        // Only a port the declaration published is recorded. The check is repeated here so the
        // invariant holds at the recording call and not by the caller's position in the leg. TCP
        // reads declared and listen-published ports, so a deny-all box can answer a connection to a
        // listener-published port.
        let published = match pkt.proto {
            IPPROTO_TCP => self.admits_tcp(pkt.dst.port()),
            IPPROTO_UDP => self.udp_allowed.contains(&pkt.dst.port()),
            _ => false,
        };
        if !published {
            return None;
        }
        let outcome =
            self.flows
                .observe_inbound(inbound_conversation(&pkt), pkt.tcp_flags, Instant::now());
        match outcome {
            Inbound::Opened => {
                // One line per box at its first record, naming the published port the flow arrived
                // at.
                if self.flows.claim_first_record() {
                    tracing::info!(
                        switch_addr = %self.label,
                        port = pkt.dst.port(),
                        client = %pkt.src,
                        "recorded the box's first inbound flow at its published port"
                    );
                }
                // One line when the table first fills: new inbound flows are then refused at the
                // cap until the sweep reclaims one.
                if self.flows.has_no_room() && self.flows.claim_table_filled() {
                    tracing::info!(
                        switch_addr = %self.label,
                        cap = self.flows.cap(),
                        "the box's inbound-flow table has filled; new inbound flows are refused at the cap"
                    );
                }
            }
            Inbound::TableFull => {
                // Rate-limited per flow: one refused flow is one line, naming the client whose
                // connect was refused.
                self.limiter.warn(
                    self.offender(),
                    Direction::Ingress,
                    Some(SocketAddr::V4(pkt.src)),
                    Proto::from_ipv4_number(pkt.proto),
                    Some(pkt.dst.port()),
                    INBOUND_FLOW_CAP_RULE,
                );
            }
            // A frame to another address, such as a broadcast, is delivered, and the box has no
            // reply to it that a record would admit.
            Inbound::Refreshed { .. }
            | Inbound::Ended
            | Inbound::Untracked
            | Inbound::NotThisBox => {}
        }
        Some(outcome)
    }

    /// Ends the box's inbound-flow records, on ingress revocation and on box stop. A record is
    /// an admission the box's own ingress earned, so it goes with that ingress and box. The
    /// at-cap counter stays.
    pub fn end_inbound_flows(&self) {
        self.flows.clear();
    }

    /// How many of the box's inbound flows have been refused at the per-box cap, for a status
    /// surface to read.
    #[must_use]
    pub fn inbound_flows_refused_at_cap(&self) -> u64 {
        self.flows.refused_at_cap()
    }

    /// How many inbound flows the box currently holds records for.
    #[cfg(test)]
    pub(crate) fn inbound_flow_records(&self) -> usize {
        self.flows.record_count()
    }

    /// Shrinks the reply-flow record's timers, for the relay-level proofs that drive a record open,
    /// answered and expired.
    #[cfg(test)]
    pub(crate) fn shrink_reply_windows(
        &self,
        unreplied: Duration,
        replied: Duration,
        tcp_idle: Duration,
    ) {
        self.flows.shrink_windows(unreplied, replied, tcp_idle);
    }

    /// Shrinks the reply-flow record's per-box cap, for the proof that a flood of inbound flows
    /// stops at the cap.
    #[cfg(test)]
    pub(crate) fn shrink_reply_cap(&self, cap: usize) {
        self.flows.shrink_cap(cap);
    }
}

/// The conversation a frame toward the box belongs to: its source is the client.
fn inbound_conversation(pkt: &L4Packet) -> Conversation {
    conversation(pkt.proto, pkt.src, pkt.dst)
}

/// The conversation a frame from the box belongs to when it is a reply: its destination is the
/// client.
fn reply_conversation(pkt: &L4Packet) -> Conversation {
    conversation(pkt.proto, pkt.dst, pkt.src)
}

fn conversation(proto: u8, client: SocketAddrV4, at_box: SocketAddrV4) -> Conversation {
    Conversation {
        proto,
        client: u32::from(*client.ip()),
        client_port: client.port(),
        box_addr: u32::from(*at_box.ip()),
        box_port: at_box.port(),
    }
}

/// One box's inbound flows: the table the host's gate holds too, with the same windows and cap,
/// and the clients it can name.
struct ReplyTable {
    /// The one thing that decides. Every other field only says what to ask it.
    flows: Flows,
    /// The client, protocol, client port and box port of every flow `flows` opened. A flow that is
    /// over may stay here until the next prune, so an answer read from here is asked of `flows`.
    opened: BTreeSet<(u32, u8, u16, u16)>,
    /// The box's address, the only one `flows` records a flow to.
    box_addr: u32,
    windows: Windows,
    cap: usize,
    /// The instant the table's milliseconds count from.
    origin: Instant,
}

impl ReplyTable {
    fn new(box_addr: u32, windows: Windows, cap: usize) -> Self {
        let sweep = Span {
            ms: millis(egress::REPLY_FLOW_SWEEP_INTERVAL),
        };
        Self {
            flows: Flows::new(box_addr, cap, windows, sweep)
                .expect("the reply windows are ordered and the cap is one the table can number"),
            opened: BTreeSet::new(),
            box_addr,
            windows,
            cap,
            origin: Instant::now(),
        }
    }

    fn at(&self, now: Instant) -> netcore::time::Instant {
        netcore::time::Instant {
            ms: millis(now.saturating_duration_since(self.origin)),
        }
    }

    fn observe_inbound(&mut self, flow: Conversation, flags: u8, now: Instant) -> Inbound {
        let now = self.at(now);
        let outcome = self.flows.inbound(flow, flags, now);
        if outcome == Inbound::Opened {
            // A prune leaves at most `cap`, so the next one is at least `cap` new flows away.
            if self.opened.len() >= self.cap.saturating_mul(2) {
                let (flows, box_addr) = (&self.flows, self.box_addr);
                self.opened
                    .retain(|key| flows.has_live(opened_conversation(*key, box_addr), now));
            }
            self.opened
                .insert((flow.client, flow.proto, flow.client_port, flow.box_port));
        }
        outcome
    }

    fn names_peer(&self, peer: Ipv4Addr, now: Instant) -> bool {
        let (peer, now) = (u32::from(peer), self.at(now));
        self.opened
            .range((peer, 0, 0, 0)..=(peer, u8::MAX, u16::MAX, u16::MAX))
            .any(|key| {
                self.flows
                    .has_live(opened_conversation(*key, self.box_addr), now)
            })
    }
}

/// The conversation a key of [`ReplyTable::opened`] stands for.
fn opened_conversation(
    (client, proto, client_port, box_port): (u32, u8, u16, u16),
    box_addr: u32,
) -> Conversation {
    Conversation {
        proto,
        client,
        client_port,
        box_addr,
        box_port,
    }
}

fn millis(length: Duration) -> u64 {
    u64::try_from(length.as_millis()).unwrap_or(u64::MAX)
}

/// The windows both gates hold a flow's record for. No record that is still live is given up at the
/// cap but one both sides have closed, as on the host's gate.
fn reply_windows() -> Windows {
    Windows {
        tcp_idle_ms: millis(egress::REPLY_TCP_IDLE_CAP),
        tcp_closing_ms: millis(egress::REPLY_TCP_CLOSING_WINDOW),
        tcp_closed_ms: millis(egress::REPLY_TCP_CLOSED_WINDOW),
        udp_unreplied_ms: millis(egress::REPLY_UDP_UNREPLIED_WINDOW),
        udp_replied_ms: millis(egress::REPLY_UDP_REPLIED_WINDOW),
        evict_after_ms: None,
    }
}

/// The box's reply-flow record: the table of inbound flows the ingress leg delivered, behind
/// one mutex both legs share, with the counter and the two one-shot flags the log lines read.
struct ReplyFlowGate {
    /// The per-box table, behind the mutex the two relay legs share.
    flows: Mutex<ReplyTable>,
    /// How many inbound flows the table refused at its cap. It outlives the records.
    refused_at_cap: AtomicU64,
    /// Whether the box's first-record line has been said.
    first_record: AtomicBool,
    /// Whether the table-first-filled line has been said, once per box and not once per re-fill.
    table_filled: AtomicBool,
}

impl ReplyFlowGate {
    fn new(box_addr: Ipv4Addr) -> Self {
        Self {
            flows: Mutex::new(ReplyTable::new(
                u32::from(box_addr),
                reply_windows(),
                egress::REPLY_MAX_FLOWS_PER_BOX,
            )),
            refused_at_cap: AtomicU64::new(0),
            first_record: AtomicBool::new(false),
            table_filled: AtomicBool::new(false),
        }
    }

    fn table(&self) -> std::sync::MutexGuard<'_, ReplyTable> {
        self.flows
            .lock()
            .expect("the reply-flow lock is held only across one decision")
    }

    /// Whether a frame the box sent answers a live inbound flow. An admitted frame passes without
    /// the egress rules, because a destination they refuse is what a reply to a client is.
    fn reply_admits(&self, flow: Conversation, flags: u8, now: Instant) -> bool {
        let mut table = self.table();
        let now = table.at(now);
        table.flows.reply(flow, flags, now)
    }

    fn observe_inbound(&self, flow: Conversation, flags: u8, now: Instant) -> Inbound {
        let outcome = self.table().observe_inbound(flow, flags, now);
        if outcome == Inbound::TableFull {
            self.refused_at_cap.fetch_add(1, Ordering::Relaxed);
        }
        outcome
    }

    /// Whether a record live at `now` names `peer` as its client ([`BoxGate::references_peer`]).
    fn names_peer(&self, peer: Ipv4Addr, now: Instant) -> bool {
        self.table().names_peer(peer, now)
    }

    /// Ends every record. The at-cap counter stays.
    fn clear(&self) {
        let mut table = self.table();
        *table = ReplyTable::new(table.box_addr, table.windows, table.cap);
    }

    fn end_tcp_port(&self, port: u16) {
        self.table().flows.end_port(IPPROTO_TCP, port);
    }

    /// Whether the table is at its cap with no flow in it that both sides have closed, so that a
    /// new flow finds room only when a record expires.
    fn has_no_room(&self) -> bool {
        let table = self.table();
        table.flows.is_full() && !table.flows.may_hold_closed()
    }

    /// The per-box cap, read from the table so a shrunk cap is the one the filled line names.
    fn cap(&self) -> usize {
        self.table().flows.capacity()
    }

    fn refused_at_cap(&self) -> u64 {
        self.refused_at_cap.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn record_count(&self) -> usize {
        self.table().flows.len()
    }

    /// Replaces the empty table by one with shorter windows. The closing windows never outlast
    /// `tcp_idle`.
    #[cfg(test)]
    fn shrink_windows(&self, unreplied: Duration, replied: Duration, tcp_idle: Duration) {
        let mut table = self.table();
        let idle = millis(tcp_idle);
        let windows = Windows {
            tcp_idle_ms: idle,
            tcp_closing_ms: table.windows.tcp_closing_ms.min(idle),
            tcp_closed_ms: table.windows.tcp_closed_ms.min(idle),
            udp_unreplied_ms: millis(unreplied),
            udp_replied_ms: millis(replied),
            evict_after_ms: None,
        };
        *table = ReplyTable::new(table.box_addr, windows, table.cap);
    }

    /// Replaces the empty table by one with a smaller cap.
    #[cfg(test)]
    fn shrink_cap(&self, cap: usize) {
        let mut table = self.table();
        *table = ReplyTable::new(table.box_addr, table.windows, cap);
    }

    /// Claims the first-record line: `true` exactly once per gate.
    fn claim_first_record(&self) -> bool {
        !self.first_record.swap(true, Ordering::Relaxed)
    }

    /// Claims the table-filled line: `true` exactly once per gate, when an insert first takes the
    /// table to its cap.
    fn claim_table_filled(&self) -> bool {
        !self.table_filled.swap(true, Ordering::Relaxed)
    }
}

impl Drop for BoxGate {
    /// Says every count the audit still holds unsaid, in the audit's format, because nothing after
    /// the gate exists to carry one.
    fn drop(&mut self) {
        for line in self.refusals.flush_pending() {
            tracing::warn!("{line}");
        }
    }
}

/// The rule name for an ingress refusal. The hostname proxy and the shared refusal audit log the
/// same name, so one violation shows one rule whichever route it took.
pub use switch::refusal::NO_INGRESS_MAPPING_RULE;

/// The rule name the relay logs when it refuses a new inbound flow at the box's reply-flow cap.
/// Logging is rate-limited per flow through the limiter the ingress gate's other refusals use.
pub const INBOUND_FLOW_CAP_RULE: &str = "inbound flow cap";

/// The rule name for a refusal of a revoked ingress port, carried by the gate's reset audit.
pub use switch::refusal::REVOKED_INGRESS_PORT_RULE;

/// The internal ports a target's ingress declaration admits on `proto`. An absent ingress policy
/// admits nothing.
#[must_use]
pub fn declared_ingress_ports(
    policy: Option<&boxes::BoxPolicy>,
    proto: boxes::IpProto,
) -> HashSet<u16> {
    IngressRules::from_policy(policy.and_then(|policy| policy.ingress.as_ref()))
        .declared(proto)
        .collect()
}

/// The external ports a request to an own-address target may name: the ports its ingress
/// declaration publishes. An own-address box with no ingress declaration yields an empty set.
/// `None` on a route means a host-address box, which no surface gates. Collapsing the two would let
/// a proxied request dial an undeclared port on a native host while a VM host refuses it.
#[must_use]
pub fn declared_request_ports(policy: Option<&boxes::BoxPolicy>) -> BTreeSet<u16> {
    policy
        .and_then(|policy| policy.ingress.as_ref())
        .map(|ingress| {
            ingress
                .port_mappings
                .iter()
                .map(|m| m.external_port)
                .collect()
        })
        .unwrap_or_default()
}

/// The compiled egress rules the relay decides a box's own outbound frames by, keyed to
/// `subnet`'s resolver. `lease` is the one source address the box's frames may carry. The hostname
/// proxy's caller check uses the same compilation.
///
/// The Box Egress Proxy's address on `subnet` is compiled in for every box. A box with a
/// credentialed upstream has its lane admitted, the listener's address, port and protocol included.
/// For any other box the relay drops every frame to that address ahead of the rules.
///
/// The switch's own addresses (gateway, host alias, node address, BEP peer) are subtracted from
/// whatever the box's `egress.allow_subnets` admits, except the port-scoped openings: the
/// resolver's port on the gateway and the proxy's listener on a credentialed lane. The host alias
/// has no opening in these rules. A host exposure is decided ahead of them, by the native gate's
/// `[host-exposures]` table or by the VM host daemon's gate. `hostname_proxy_port` is the node
/// address's one opening (TCP only, falling through to the box's rules) while the Host-header proxy
/// is served. That opening exposes the proxy's request parser to any box whose rules admit the node
/// address, and the proxy grants no reach the caller's own direct connection lacks. `None` leaves
/// the node with no opening.
#[must_use]
pub fn compiled_egress(
    policy: Option<&boxes::BoxPolicy>,
    subnet: SwitchSubnet,
    lease: Ipv4Addr,
    hostname_proxy_port: Option<u16>,
) -> egress::EgressRules {
    let rules = egress::EgressRules::from_policy(
        policy.and_then(|policy| policy.egress.as_ref()),
        subnet.dns_server().octets(),
        lease.octets(),
    );
    let proxy = subnet.box_egress_proxy_address().octets();
    let rules = match policy.is_some_and(|policy| policy.credentialed_upstream.is_some()) {
        true => rules.with_credentialed_upstream(proxy),
        false => rules.with_box_egress_proxy(proxy),
    };
    let own = egress::SwitchOwnAddresses::new(
        subnet.gateway().octets(),
        subnet.host_alias().octets(),
        subnet.daemon_ip().octets(),
        proxy,
    );
    let own = match hostname_proxy_port {
        Some(port) => own.with_hostname_proxy_port(port),
        None => own,
    };
    rules.with_switch_own_addresses(own)
}

/// The box's rules in the shared kernel's terms, for a box at `lease` on `subnet`, with the node
/// address open at `hostname_proxy_port` while the hostname proxy is served there.
fn shared_rules(
    policy: &boxes::BoxPolicy,
    subnet: SwitchSubnet,
    lease: Ipv4Addr,
    hostname_proxy_port: Option<u16>,
) -> SharedRules {
    SharedRules::new(Some(policy), subnet, lease, false)
        .expect("a switch subnet is an aligned block from /8 to /29, which the kernel's plan holds")
        .with_hostname_proxy_port(hostname_proxy_port)
}

/// Whether a box's egress names the host: `host.min.internal` in `allow_dns_hosts`, or an
/// `allow_subnets` that covers `subnet`'s host alias. No egress declaration admits every address,
/// the alias included. The VM host daemon's gate uses the same predicate.
fn names_host(policy: Option<&boxes::EgressPolicy>, subnet: SwitchSubnet) -> bool {
    let Some(policy) = policy else {
        return true;
    };
    let by_name = policy.allow_dns_hosts.iter().flatten().any(|host| {
        host.trim_end_matches('.')
            .eq_ignore_ascii_case(zone_answer::HOST_ROW_NAME)
    });
    let alias = subnet.host_alias().octets();
    let by_subnet = policy.allow_subnets.as_ref().is_none_or(|list| {
        list.iter()
            .filter_map(|cidr| egress::Ipv4Cidr::parse(cidr))
            .any(|cidr| cidr.contains(alias))
    });
    by_name || by_subnet
}

/// The shared decision's refusal of a direct TCP connection to `dst:port` from the box `rules`
/// belong to, or `None` when it would be admitted. It asks the relay's own decision about a
/// synthesized TCP SYN, so the hostname proxy and the relay share one admit-or-refuse function.
///
/// The frame's source is the rules' own lease. Any other source would make the lease check refuse
/// every request.
#[must_use]
pub fn direct_connection_refusal(
    rules: &SharedRules,
    dst: Ipv4Addr,
    dst_port: u16,
) -> Option<SharedRefusal> {
    shared_refusal(rules, &tcp_syn_frame(rules.lease(), dst, dst_port))
}

/// The shared rules for a caller with no relay of its own: a host-address box, decided at the
/// address its connections come from.
#[must_use]
pub fn host_address_rules(caller: &crate::net::dns::Caller) -> SharedRules {
    SharedRules::for_host_address(Some(caller.policy()), caller.subnet(), caller.lease())
        .expect("a switch subnet is an aligned block from /8 to /29, which the kernel's plan holds")
        .with_hostname_proxy_port(caller.hostname_proxy_port())
}

/// The refusal a host-address box's direct TCP connection to `dst:port` meets in the shared
/// decision, named by the relay's drop reason as the daemon logs it for this box.
pub(crate) fn host_address_refusal(
    caller: &crate::net::dns::Caller,
    dst: Ipv4Addr,
    dst_port: u16,
) -> Option<SharedRefusal> {
    direct_connection_refusal(&host_address_rules(caller), dst, dst_port).map(|refusal| {
        SharedRefusal {
            reason: refusal.reason,
            rule: refusal.reason.rule(),
        }
    })
}

const SYNTH_TCP_HDR: usize = 20;

/// A whole Ethernet II + IPv4 + TCP SYN from `src` to `dst:port`, as the shared decision reads a
/// frame. The checksums are left zero, because no decision reads them.
#[must_use]
#[expect(
    clippy::indexing_slicing,
    reason = "constant offsets into a fixed-size array sized for exactly these headers"
)]
fn tcp_syn_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    dst_port: u16,
) -> [u8; SYNTH_ETH_HDR + SYNTH_IPV4_HDR + SYNTH_TCP_HDR] {
    let mut frame = [0u8; SYNTH_ETH_HDR + SYNTH_IPV4_HDR + SYNTH_TCP_HDR];
    frame[12..14].copy_from_slice(&[0x08, 0x00]);
    let ip = &mut frame[SYNTH_ETH_HDR..];
    ip[0] = 0x45; // IPv4, IHL 5 (the 20-byte header below).
    ip[2..4].copy_from_slice(&((SYNTH_IPV4_HDR + SYNTH_TCP_HDR) as u16).to_be_bytes());
    ip[8] = 64; // TTL
    ip[9] = IPPROTO_TCP;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let tcp = &mut ip[SYNTH_IPV4_HDR..];
    tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x50; // data offset 5
    tcp[13] = 0x02; // SYN
    frame
}

const SYNTH_ETH_HDR: usize = 14;
const SYNTH_IPV4_HDR: usize = 20;
/// The decision for one proxied request: the caller's egress rules for the target first, then the
/// target's declared ingress ports, as a direct connection would meet them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxiedRequest {
    Forward(SocketAddr),
    Refused(Refusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// An `egress::DropReason` rule for an egress refusal, [`NO_INGRESS_MAPPING_RULE`] for an
    /// ingress one.
    pub rule: &'static str,
    pub direction: Direction,
    /// The target for an egress refusal, the caller for an ingress one. `None` for a host-side
    /// caller, which is no box.
    pub other: Option<SocketAddr>,
}

/// Decides one proxied request. `caller` is `None` when the request's peer address names no live
/// box (a host-side client), so only the target's ingress decides. The caller's egress declaration
/// comes first, as a direct connection meets it.
///
/// The target's half is the port gate [`Route::upstream`](crate::net::dns::Route::upstream) applies
/// over the declared ports and the ports published at runtime ([`BoxGate::runtime_published_tcp`],
/// read into the route when its name resolved). A port in neither is refused with
/// [`NO_INGRESS_MAPPING_RULE`].
#[must_use]
pub fn proxied_request_verdict(
    caller: Option<&crate::net::dns::Caller>,
    route: &crate::net::dns::Route,
    port: u16,
) -> ProxiedRequest {
    let target = route.address();
    // A caller with its own address is decided by the shared decision its relay uses. A
    // host-address caller has no relay, so the shared decision is asked with its own rules.
    let refusal = caller.and_then(|caller| match live_gate(caller.lease()) {
        Some(gate) => direct_connection_refusal(&gate.shared, target, port),
        None => host_address_refusal(caller, target, port),
    });
    if let Some(caller) = caller
        && let Some(SharedRefusal { reason, rule }) = refusal
    {
        // A caller whose `allow_dns_hosts` lists the target's zone name passes, and the target's
        // ingress decides below. A caller that names boxes but not this one is refused under the
        // name rule.
        let by_name = match reason {
            DropReason::UndeclaredSubnet { .. } => live_gate(caller.lease())
                .filter(|gate| !gate.box_names.is_empty())
                .map(|gate| gate.box_names.contains(&box_zone_name(route.box_name()))),
            _ => None,
        };
        match by_name {
            Some(true) => {}
            Some(false) => {
                return ProxiedRequest::Refused(Refusal {
                    rule: BOX_NAME_RULE,
                    direction: Direction::Egress,
                    other: Some(SocketAddr::V4(SocketAddrV4::new(target, port))),
                });
            }
            None => {
                return ProxiedRequest::Refused(Refusal {
                    rule,
                    direction: Direction::Egress,
                    other: Some(SocketAddr::V4(SocketAddrV4::new(target, port))),
                });
            }
        }
    }
    match route.upstream(port) {
        Some(upstream) => ProxiedRequest::Forward(upstream),
        None => ProxiedRequest::Refused(Refusal {
            rule: NO_INGRESS_MAPPING_RULE,
            direction: Direction::Ingress,
            other: caller.map(|caller| SocketAddr::V4(SocketAddrV4::new(caller.lease(), port))),
        }),
    }
}

/// The shared crate's [`switch::refusal::Segment`]. `tcp_flags` is meaningful only when `proto ==
/// IPPROTO_TCP`.
pub(crate) use switch::refusal::Segment as L4Packet;

/// Parses an Ethernet II + IPv4 + TCP/UDP frame into its L4 addressing, or `None` for non-IPv4
/// (ARP/IPv6/VLAN), non-TCP/UDP, IP fragments, and short or malformed frames.
fn parse_ipv4_l4(frame: &[u8]) -> Option<L4Packet> {
    refusal::classify(frame)
}

/// Returns `Some((dst_port, src))` iff `frame` is a bare TCP SYN (SYN set, ACK clear) to a port
/// `admits` does not hold. This is the one TCP case the ingress gate drops. `None` for non-TCP,
/// admitted ports, and any ACK-set segment.
fn blocked_syn(frame: &[u8], admits: impl Fn(u16) -> bool) -> Option<(u16, SocketAddrV4)> {
    let pkt = parse_ipv4_l4(frame)?;
    if pkt.proto != IPPROTO_TCP {
        return None;
    }
    let (syn, ack) = (pkt.tcp_flags & 0x02 != 0, pkt.tcp_flags & 0x10 != 0);
    if !syn || ack || admits(pkt.dst.port()) {
        return None;
    }
    Some((pkt.dst.port(), pkt.src))
}

/// TTL for a tracked outbound UDP flow: the window in which the matching reply is allowed back in.
pub(super) const UDP_FLOW_TTL: Duration = Duration::from_secs(120);
/// Expired flows are swept once the table crosses this many entries, with no background timer.
const UDP_FLOW_SWEEP_AT: usize = 4096;

/// TTL for a tracked inbound TCP flow's tail, the state a revocation resets the flow from. A flow
/// whose tail expired is still refused on its next packet, so expiry only loses the first reset.
const INBOUND_FLOW_TTL: Duration = Duration::from_secs(300);
/// Expired tails are swept once the table crosses this many entries.
const INBOUND_FLOW_SWEEP_AT: usize = 4096;

/// TTL for the tail of a flow a revocation terminated, which answers the ended connection's
/// stragglers (see [`BoxGate::refuse_tcp_segment`]). It only has to outlive the peer's retransmits
/// and keepalives after the reset.
const TERMINATED_FLOW_TTL: Duration = Duration::from_secs(60);
/// Expired terminated tails are swept once the table crosses this many entries.
const TERMINATED_FLOW_SWEEP_AT: usize = 4096;

/// Capacity of the channel the gate hands resets to the switch-side writer on. It is bounded
/// because other boxes' packets feed it. Past the bound a reset is dropped, so a flooder degrades
/// to a timeout and nobody else does.
const RESET_CHANNEL_CAPACITY: usize = 256;

/// The destination address is omitted because it is always the relay's own lease.
type InboundFlowKey = (Ipv4Addr, u16, u16);

/// What the gate last saw of a tracked inbound TCP flow. A revocation builds the flow's terminating
/// reset from these numbers so a quiet peer reads it in-window.
#[derive(Clone, Copy)]
struct InboundFlowTail {
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    payload_len: u16,
}

/// The TCP payload length `frame` actually carries, bounded by the frame's own length rather than
/// the IP header's claimed total, so a lying header reads only the bytes that exist.
fn tcp_payload_len(frame: &[u8]) -> u16 {
    let ihl = usize::from(frame.get(ETH_HDR).copied().unwrap_or(0x45) & 0x0f) * 4;
    let tcp_hdr = usize::from(frame.get(ETH_HDR + ihl + 12).copied().unwrap_or(0x50) >> 4) * 4;
    (frame.len().saturating_sub(ETH_HDR + ihl + tcp_hdr)) as u16
}

/// Per-PTask UDP flow tracker shared between the egress and ingress relay legs.
///
/// UDP has no connection-establishment signal, so each outbound datagram's reverse key `(remote_ip,
/// remote_port, local_port)` is recorded, and a matching inbound datagram is a reply. Genuinely new
/// inbound UDP to an undeclared port is dropped. The PTask's own address is its lease, so the
/// reverse tuple alone identifies a flow.
#[derive(Debug, Default)]
struct UdpConntrack {
    flows: Mutex<HashMap<(Ipv4Addr, u16, u16), Instant>>,
}

impl UdpConntrack {
    /// Records an outbound UDP datagram (`pkt.src` = local lease, `pkt.dst` = remote) so its reply
    /// may return. The caller passes only a datagram it forwards. One the relay answered itself
    /// gets no reply, and a window keyed to it would admit unsolicited inbound traffic for the TTL.
    fn record_egress(&self, pkt: &L4Packet) {
        let key = (*pkt.dst.ip(), pkt.dst.port(), pkt.src.port());
        let now = Instant::now();
        let mut flows = self.flows.lock().expect("UdpConntrack mutex poisoned");
        flows.insert(key, now);
        if flows.len() > UDP_FLOW_SWEEP_AT {
            flows.retain(|_, seen| now.duration_since(*seen) < UDP_FLOW_TTL);
        }
    }

    /// Whether an inbound UDP datagram (`pkt.src` = remote, `pkt.dst` = local lease) matches a live
    /// outbound flow.
    fn allows_ingress(&self, pkt: &L4Packet) -> bool {
        let key = (*pkt.src.ip(), pkt.src.port(), pkt.dst.port());
        let flows = self.flows.lock().expect("UdpConntrack mutex poisoned");
        flows
            .get(&key)
            .is_some_and(|seen| Instant::now().duration_since(*seen) < UDP_FLOW_TTL)
    }
}

/// Per-box record of the TCP connections the box opened toward other addresses on its own switch.
/// It is the outbound half of the address-reuse question ([`address_referenced`]). Without it, an
/// address its holder released while still talking could be handed to a new box under the same
/// derived MAC, and the old conversation's segments would reach the new holder.
///
/// Keyed by the reverse tuple `(peer_ip, peer_port, local_port)`, like [`UdpConntrack`]. A FIN or
/// RST the box sends ends an entry, and an entry the box has not refreshed for
/// [`egress::REPLY_TCP_IDLE_CAP`] holds nothing. Destinations off the switch are not recorded.
#[derive(Debug)]
struct PeerConversations {
    plane: SwitchSubnet,
    flows: Mutex<HashMap<(Ipv4Addr, u16, u16), Instant>>,
}

impl PeerConversations {
    fn new(plane: SwitchSubnet) -> Self {
        Self {
            plane,
            flows: Mutex::new(HashMap::new()),
        }
    }

    /// Records one TCP segment the box is sending (`pkt.src` = its lease, `pkt.dst` = the peer).
    fn record_egress(&self, pkt: &L4Packet, now: Instant) {
        let mask = u32::from(self.plane.netmask());
        if u32::from(*pkt.dst.ip()) & mask != u32::from(self.plane.network()) {
            return;
        }
        let key = (*pkt.dst.ip(), pkt.dst.port(), pkt.src.port());
        let mut flows = self.flows.lock().expect("peer-conversation lock poisoned");
        if pkt.tcp_flags & (egress::TCP_FIN | egress::TCP_RST) != 0 {
            flows.remove(&key);
            return;
        }
        flows.insert(key, now);
        if flows.len() > UDP_FLOW_SWEEP_AT {
            flows.retain(|_, seen| now.duration_since(*seen) < egress::REPLY_TCP_IDLE_CAP);
        }
    }

    fn names_peer(&self, peer: Ipv4Addr, now: Instant) -> bool {
        self.flows
            .lock()
            .expect("peer-conversation lock poisoned")
            .iter()
            .any(|(key, seen)| {
                key.0 == peer && now.duration_since(*seen) < egress::REPLY_TCP_IDLE_CAP
            })
    }
}

/// Returns `Some((dst_port, src))` iff `frame` is an inbound UDP datagram to a port not in
/// `udp_allowed` that matches no live outbound flow in `conntrack`, so it is unsolicited and not a
/// reply. `None` otherwise.
fn blocked_udp(
    frame: &[u8],
    udp_allowed: &HashSet<u16>,
    conntrack: &UdpConntrack,
) -> Option<(u16, SocketAddrV4)> {
    let pkt = parse_ipv4_l4(frame)?;
    if pkt.proto != IPPROTO_UDP {
        return None;
    }
    let dst_port = pkt.dst.port();
    if udp_allowed.contains(&dst_port) || conntrack.allows_ingress(&pkt) {
        return None;
    }
    Some((dst_port, pkt.src))
}

/// The UDP datagram one Ethernet frame carries, its L4 addressing plus payload, or `None` for
/// anything that is not an IPv4+UDP frame or whose claimed lengths do not bound its payload. The
/// datagram is `total` bytes whatever the frame around it claims, so a hostile frame never yields
/// an out-of-bounds or padded slice.
pub(crate) fn udp_datagram(frame: &[u8]) -> Option<(L4Packet, &[u8])> {
    let pkt = parse_ipv4_l4(frame).filter(|pkt| pkt.proto == IPPROTO_UDP)?;
    let payload = udp_payload(frame, &pkt)?;
    Some((pkt, payload))
}

/// The payload of the UDP datagram one frame carries, for a caller that already holds the frame's
/// [`parse_ipv4_l4`] result, so the egress leg parses once. The length contract is
/// [`udp_datagram`]'s, so a mismatched `pkt` can cost a parse but never panics.
fn udp_payload<'a>(frame: &'a [u8], pkt: &L4Packet) -> Option<&'a [u8]> {
    if pkt.proto != IPPROTO_UDP {
        return None;
    }
    let ip = frame.get(ETH_HDR..)?;
    let ihl = ((ip.first()? & 0x0f) as usize) * 4;
    // The IPv4 total length bounds the datagram. A total shorter than its own headers (including
    // the `0` an offloaded frame carries) is not read.
    let total = u16::from_be_bytes([*ip.get(2)?, *ip.get(3)?]) as usize;
    if total < ihl + 8 {
        return None;
    }
    let udp = ip.get(ihl..)?;
    // A UDP length shorter than its own header is malformed. A longer one is trimmed to the IP
    // total, the datagram's real bound.
    let udp_len = u16::from_be_bytes([*udp.get(4)?, *udp.get(5)?]) as usize;
    if udp_len < 8 {
        return None;
    }
    let end = total.min(ip.len());
    let payload_end = (ihl + udp_len).min(end);
    udp.get(8..payload_end - ihl)
}

/// Whether an Ethernet frame's IPv4 protocol byte says UDP. This is a pre-check, not a parse: it
/// reads only the EtherType and the protocol byte, so the inbound hot path, mostly TCP frames the
/// DNS gate never observes, skips the full [`udp_datagram`] parse. A frame that passes is still
/// parsed and length-checked before the gate reads it. Both reads use `get`, so a short frame is
/// "not UDP" rather than a panic.
fn is_ipv4_udp(frame: &[u8]) -> bool {
    frame
        .get(12..14)
        .is_some_and(|ether| *ether == ETHERTYPE_IPV4.to_be_bytes())
        && frame
            .get(ETH_HDR + 9)
            .is_some_and(|proto| *proto == IPPROTO_UDP)
}

/// The reset that terminates a revoked port's connection, built from the last packet the gate saw
/// of the flow so it rides that packet's ack/seq pair. The Ethernet addresses are the observed
/// packet's, swapped, and the box's address is the flow's destination.
fn rst_from_flow(tail: &InboundFlowTail) -> Vec<u8> {
    let (seq, ack) = if tail.flags & refusal::TCP_ACK != 0 {
        (
            tail.ack,
            refusal::seq_acknowledging(tail.seq, tail.payload_len, tail.flags),
        )
    } else {
        (
            0,
            refusal::seq_acknowledging(tail.seq, tail.payload_len, tail.flags),
        )
    };
    refusal::tcp_reset_frame(
        tail.src_mac,
        tail.dst_mac,
        tail.dst,
        tail.src,
        seq,
        ack,
        true,
    )
}

/// The reset written the other way, into the tap toward the box. It arrives from the peer's address
/// at the peer's next sequence, which the box's socket is windowed to receive. The Ethernet
/// addresses stay as observed and the acknowledgement is the peer's own latest one.
fn rst_toward_box_from_flow(tail: &InboundFlowTail) -> Vec<u8> {
    let seq = refusal::seq_acknowledging(tail.seq, tail.payload_len, tail.flags);
    let ack = if tail.flags & refusal::TCP_ACK != 0 {
        tail.ack
    } else {
        0
    };
    refusal::tcp_reset_frame(
        tail.dst_mac,
        tail.src_mac,
        tail.src,
        tail.dst,
        seq,
        ack,
        true,
    )
}

/// The UDP port QUIC (HTTP/3) runs on, the one the `quic443` stance governs.
const QUIC_PORT: u16 = 443;

/// One rejected-UDP-443 debug line covers a window. Rejections after the first are counted into the
/// next line.
const QUIC443_LOG_WINDOW: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Quic443RejectLog {
    /// The start of the current window and the rejections it has not yet written a line for.
    window: Mutex<Option<(Instant, u64)>>,
}

impl Quic443RejectLog {
    /// Records one rejection toward `destination` and writes the debug line when it opens a new
    /// window. `to_proxy` says the datagram went to the Box Egress Proxy's address, which the
    /// stance does not decide.
    fn record(&self, switch_addr: &str, destination: SocketAddrV4, to_proxy: bool) {
        let now = Instant::now();
        let suppressed = {
            let mut window = self
                .window
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match window.as_mut() {
                Some((start, count))
                    if now.saturating_duration_since(*start) < QUIC443_LOG_WINDOW =>
                {
                    *count += 1;
                    return;
                }
                _ => {}
            }
            let suppressed = window.map_or(0, |(_, count)| count);
            *window = Some((now, 0));
            suppressed
        };
        let reason = if to_proxy {
            "box egress proxy address"
        } else {
            "quic443 stance blocked"
        };
        tracing::debug!(
            switch_addr,
            %destination,
            reason,
            suppressed,
            "rejected UDP to port 443 with ICMP port unreachable"
        );
    }
}

/// The ICMP port unreachable that answers the IPv4 datagram in `request`, sent back to its sender
/// from the address it was sent to. It quotes the IPv4 header and the first 8 bytes (RFC 792) so
/// the box's kernel matches it to the sending socket. `None` for a frame too short to quote.
fn icmp_port_unreachable(request: &[u8]) -> Option<Vec<u8>> {
    const IPPROTO_ICMP: u8 = 1;
    const ICMP_DEST_UNREACH: u8 = 3;
    const ICMP_PORT_UNREACH: u8 = 3;
    let (requested_dst, rest) = request.split_first_chunk::<6>()?;
    let (requested_src, _) = rest.split_first_chunk::<6>()?;
    let ip = request.get(ETH_HDR..)?;
    let ihl = usize::from(ip.first()? & 0x0f) * 4;
    let quoted = ip.get(..ihl.checked_add(8)?)?;
    let sender = ip.get(12..16)?;
    let receiver = ip.get(16..20)?;
    let mut icmp = Vec::with_capacity(8 + quoted.len());
    icmp.extend_from_slice(&[ICMP_DEST_UNREACH, ICMP_PORT_UNREACH, 0, 0, 0, 0, 0, 0]);
    icmp.extend_from_slice(quoted);
    let checksum = refusal::ones_complement(refusal::ones_sum(&icmp));
    icmp.get_mut(2..4)?.copy_from_slice(&checksum.to_be_bytes());
    let total = 20 + icmp.len();
    let mut header = [0u8; 20];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&u16::try_from(total).ok()?.to_be_bytes());
    header[8] = 64;
    header[9] = IPPROTO_ICMP;
    header[12..16].copy_from_slice(receiver);
    header[16..20].copy_from_slice(sender);
    let checksum = refusal::ipv4_checksum(&header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    let mut frame = Vec::with_capacity(ETH_HDR + total);
    frame.extend_from_slice(requested_src);
    frame.extend_from_slice(requested_dst);
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&icmp);
    Some(frame)
}

/// Builds the Ethernet + IPv4 + UDP frame the relay writes toward the box, answering the DNS
/// `request` frame (L4 addressing `pkt`) with `payload` from the resolver the box asked, back to
/// the request's source, port for port. The UDP checksum is left zero, which IPv4 allows.
fn udp_reply_frame(request: &[u8], pkt: &L4Packet, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut frame = Vec::with_capacity(ETH_HDR + total);
    // The reply's destination is the request's source and vice versa. A request that parsed far
    // enough to yield `pkt` carries the whole header, so both MACs are here.
    let (requested_dst, rest) = request
        .split_first_chunk::<6>()
        .expect("a parsed datagram carries an Ethernet header");
    let (requested_src, _) = rest
        .split_first_chunk::<6>()
        .expect("an Ethernet header carries a source MAC too");
    frame.extend_from_slice(requested_src);
    frame.extend_from_slice(requested_dst);
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    // IPv4, IHL 5. The checksum covers the header the box's kernel verifies.
    let mut header = [0u8; 20];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    header[8] = 64;
    header[9] = IPPROTO_UDP;
    header[12..16].copy_from_slice(&pkt.dst.ip().octets());
    header[16..20].copy_from_slice(&pkt.src.ip().octets());
    let checksum = refusal::ipv4_checksum(&header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    frame.extend_from_slice(&header);
    let udp_len = 8 + payload.len();
    frame.extend_from_slice(&pkt.dst.port().to_be_bytes());
    frame.extend_from_slice(&pkt.src.port().to_be_bytes());
    frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// switch → tap: read a 2-byte LE length, then that many bytes of Ethernet frame, apply the inbound
/// ingress gate, and write the frame to the tap device. The stream is read through a buffer
/// ([`SWITCH_READ_BUFFER`]). Each frame is gated on its own, when it is delivered.
#[expect(
    clippy::indexing_slicing,
    reason = "every `frame[..n]` is bounded by the explicit `n > frame.len()` rejection above"
)]
async fn relay_switch_to_tap<R>(
    sock: R,
    tap: Arc<AsyncFd<std::fs::File>>,
    gate: Option<Arc<BoxGate>>,
) -> io::Result<()>
where
    R: AsyncReadExt + Unpin,
{
    let mut sock = BufReader::with_capacity(SWITCH_READ_BUFFER, sock);
    let mut len_buf = [0u8; 2];
    let mut frame = vec![0u8; max_frame()];
    loop {
        match sock.read_exact(&mut len_buf).await {
            Ok(_) => {}
            // A clean close of the switch side ends the relay without error.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let n = u16::from_le_bytes(len_buf) as usize;
        if n == 0 {
            tracing::warn!("switch sent zero-length frame claim; skipping");
            continue;
        }
        // A frame larger than the MTU-derived maximum would overrun the tap and means a malformed
        // or hostile peer, so reject it rather than size an allocation to it.
        if n > frame.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("switch frame length {n} exceeds max {}", frame.len()),
            ));
        }
        sock.read_exact(&mut frame[..n]).await?;
        // The frame's TCP addressing, parsed once for the refusal checks and the inbound-flow
        // record below.
        let tcp = parse_ipv4_l4(&frame[..n]).filter(|pkt| pkt.proto == IPPROTO_TCP);
        // A revoked ingress port is refused on the spot with a reset, whether or not the
        // forwarder's listener still stands. A segment of a flow the gate holds nothing for (a
        // spoofed one) gets no reset ([`BoxGate::refuse_tcp_segment`]). An out-of-window reset
        // draws a challenge ACK and the connection's next segment yields an in-window reset, so the
        // termination is self-healing.
        if let Some(gate) = &gate
            && let Some(pkt) = &tcp
            && gate.port_revoked(pkt.dst.port())
        {
            // `refuse_tcp_segment` logs the refusal itself, whether or not it built a reset, so a
            // revoked port's refusals never go quiet.
            gate.refuse_tcp_segment(&frame[..n], pkt, refusal::REVOKED_PORT);
            continue;
        }
        // Inbound ingress gate. A bare SYN from another box is first judged by the source box's own
        // egress rules beside this target's ingress ones, and a refused connection goes no further.
        // A new TCP connection or unsolicited UDP datagram to a port the target did not declare is
        // dropped, so a peer box or the daemon tap cannot reach undeclared listeners. A refused
        // SYN gets a reset so the peer's connect fails at once, and a UDP datagram stays a drop.
        // Replies to the box's own egress pass (TCP: ACK set, UDP: matched by the conntrack).
        if let Some(gate) = &gate
            && gate.refuse_zone_connect(&frame[..n])
        {
            continue;
        }
        // A frame of a flow the box opened to a host exposure is refused once the exposure is gone
        // from the table, and the flow ends.
        if let Some(gate) = &gate
            && gate.host_alias_ingress(&frame[..n]) == HostAliasVerdict::Refuse
        {
            continue;
        }
        if let Some(gate) = &gate
            && let Some((proto, dst_port, src)) = gate.inbound_drop(&frame[..n])
        {
            if proto == boxes::IpProto::Tcp
                && let Some(pkt) = &tcp
            {
                gate.refuse_tcp_segment(&frame[..n], pkt, refusal::UNPUBLISHED_PORT);
            } else {
                // A UDP datagram writes nothing back, so its audit line comes from the drop
                // limiter, in the drop's own vocabulary.
                gate.limiter.warn(
                    gate.offender(),
                    Direction::Ingress,
                    Some(SocketAddr::V4(src)),
                    Proto::from_ipproto(proto),
                    Some(dst_port),
                    NO_INGRESS_MAPPING_RULE,
                );
            }
            continue;
        }
        // A DNS reply from this switch's own resolver admits the addresses the box's allowed names
        // resolved to, each intersected with the box's denies and the infrastructure deny set. The
        // reply itself always passes on to the box. The cheap `is_ipv4_udp` check comes first so
        // the full parse is spent on UDP frames alone.
        if let Some(gate) = &gate
            && is_ipv4_udp(&frame[..n])
            && let Some((pkt, payload)) = udp_datagram(&frame[..n])
        {
            gate.dns
                .observe_response(&pkt.src, pkt.dst.port(), payload, Instant::now());
        }
        // Records the inbound flow the frame belongs to before delivering it, which is what lets
        // the box answer it. A record is opened only by an opening packet (a bare SYN or a
        // datagram) to a port the box published. At the per-box cap the new flow is refused at
        // ingress and the frame is never written.
        if let Some(gate) = &gate
            && matches!(
                gate.record_delivered_inbound(&frame[..n]),
                Some(Inbound::TableFull)
            )
        {
            continue;
        }
        // An admitted TCP segment is recorded as its flow's tail, the state a later revocation
        // builds the terminating reset from.
        if let Some(gate) = &gate
            && let Some(pkt) = &tcp
        {
            gate.record_inbound(pkt, &frame[..n]);
        }
        write_tap_frame(&tap, &frame[..n]).await?;
    }
}

/// Writes one Ethernet frame to the tap, one non-blocking write per `try_io` call. `write_all`
/// could issue several syscalls and, on a partial write then EAGAIN, restart the frame from byte 0
/// and re-emit the written prefix. A tap write is frame-atomic, so a short count means a malformed
/// write, which is surfaced.
async fn write_tap_frame(tap: &Arc<AsyncFd<std::fs::File>>, frame: &[u8]) -> io::Result<()> {
    loop {
        let mut guard = tap.writable().await?;
        match guard.try_io(|inner| inner.get_ref().write(frame)) {
            Ok(result) => {
                let written = result?;
                if written != frame.len() {
                    tracing::warn!(
                        written,
                        n = frame.len(),
                        "short tap write; frame may be truncated"
                    );
                }
                return Ok(());
            }
            Err(_would_block) => continue,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    // `net::dns_gate`'s tests share the harness items below.
    use super::*;

    /// Builds an Ethernet II + IPv4 + TCP frame for the ingress-gate tests.
    /// `flags` is the raw TCP flags byte (SYN = 0x02, ACK = 0x10).
    fn tcp_frame(ethertype: u16, proto: u8, flags: u8, src: Ipv4Addr, dst_port: u16) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x01]); // dst MAC
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        f.extend_from_slice(&ethertype.to_be_bytes());
        // IPv4 header, IHL = 5 (20 bytes), fragment offset 0.
        f.push(0x45);
        f.push(0x00);
        f.extend_from_slice(&40u16.to_be_bytes()); // total length (unread)
        f.extend_from_slice(&0u16.to_be_bytes()); // identification
        f.extend_from_slice(&0u16.to_be_bytes()); // flags + fragment offset
        f.push(64); // TTL
        f.push(proto);
        f.extend_from_slice(&0u16.to_be_bytes()); // header checksum (unread)
        f.extend_from_slice(&src.octets());
        f.extend_from_slice(&Ipv4Addr::new(100, 64, 0, 9).octets()); // dst IP
        // TCP header, data offset 5.
        f.extend_from_slice(&40000u16.to_be_bytes()); // src port
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes()); // seq
        f.extend_from_slice(&0u32.to_be_bytes()); // ack
        f.push(0x50); // data offset 5, reserved
        f.push(flags);
        f.extend_from_slice(&0u16.to_be_bytes()); // window
        f.extend_from_slice(&0u16.to_be_bytes()); // checksum
        f.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
        f
    }

    pub(crate) const SYN: u8 = 0x02;
    pub(crate) const ACK: u8 = 0x10;
    const RST: u8 = 0x04;
    const SRC: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 5);

    #[test]
    fn gate_drops_syn_to_undeclared_port() {
        let allowed = HashSet::from([80]);
        let frame = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, SRC, 9999);
        let hit = blocked_syn(&frame, |port| allowed.contains(&port))
            .expect("a SYN to :9999 must be blocked");
        assert_eq!(hit.0, 9999);
        assert_eq!(*hit.1.ip(), SRC);
        assert_eq!(hit.1.port(), 40000);
    }

    #[test]
    fn gate_passes_syn_to_declared_port() {
        let allowed = HashSet::from([80]);
        let frame = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, SRC, 80);
        assert!(blocked_syn(&frame, |port| allowed.contains(&port)).is_none());
    }

    #[test]
    fn gate_passes_established_and_return_traffic() {
        let allowed: HashSet<u16> = HashSet::new();
        // Return and established traffic must never be dropped.
        for flags in [SYN | ACK, ACK] {
            let frame = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, flags, SRC, 9999);
            assert!(
                blocked_syn(&frame, |port| allowed.contains(&port)).is_none(),
                "flags {flags:#x} must pass"
            );
        }
    }

    #[test]
    fn gate_passes_non_tcp_and_non_ipv4() {
        let allowed: HashSet<u16> = HashSet::new();
        for et in [0x0806u16, 0x86DD] {
            assert!(
                blocked_syn(&tcp_frame(et, IPPROTO_TCP, SYN, SRC, 9999), |port| allowed
                    .contains(&port))
                .is_none()
            );
        }
        for proto in [17u8, 1] {
            assert!(
                blocked_syn(&tcp_frame(ETHERTYPE_IPV4, proto, SYN, SRC, 9999), |port| {
                    allowed.contains(&port)
                })
                .is_none()
            )
        }
    }

    #[test]
    fn gate_passes_truncated_frames() {
        let allowed: HashSet<u16> = HashSet::new();
        let full = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, SRC, 9999);
        // A prefix shorter than eth(14) + ip(20) + tcp-through-flags(14) = 48
        // bytes cannot yield the TCP flags/port and must pass rather than misread.
        for cut in [0, 14, 20, 33, 40, 47] {
            assert!(
                blocked_syn(&full[..cut], |port| allowed.contains(&port)).is_none(),
                "len {cut}"
            );
        }
        // A frame truncated by one byte still carries a full TCP header through the flags and port.
        assert!(blocked_syn(&full[..full.len() - 1], |port| allowed.contains(&port)).is_some());
    }

    /// A port a box's process published by listening is admitted for its listener's lifetime and
    /// withdrawn, connections and all, when the listener closes. A declared port's admission never
    /// moves.
    #[test]
    fn gate_admits_and_withdraws_a_listen_published_port() {
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: 18080,
                    internal_port: 80,
                    proto: boxes::IpProto::Tcp,
                }],
                // A permit range with no stance permits nothing, so the gate's own rules would
                // refuse 9999. Publishing is the watcher's decision.
                dynamic_allowed_range: Some((3000, 3010)),
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let gate = BoxGate::for_box(
            "100.64.0.9".into(),
            Ipv4Addr::new(100, 64, 0, 9),
            &policy,
            SwitchSubnet::default(),
            None,
        );
        assert!(!gate.admits_tcp(9999), "nothing is published yet");
        assert!(gate.admits_tcp(80));
        assert_eq!(
            gate.listen_verdict(boxes::IpProto::Tcp, 9999),
            ListenVerdict::Deny
        );
        assert_eq!(
            gate.listen_verdict(boxes::IpProto::Tcp, 80),
            ListenVerdict::Declared
        );
        assert_eq!(
            gate.listen_verdict(boxes::IpProto::Tcp, 3005),
            ListenVerdict::Deny,
            "no stance: the range alone publishes nothing"
        );

        assert!(
            gate.record_delivered_inbound(&tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, SRC, 9999))
                .is_none(),
            "no reply-flow record opens for an unpublished port"
        );

        gate.admit_published(9999);
        assert!(gate.admits_tcp(9999));
        assert!(
            matches!(
                gate.record_delivered_inbound(&tcp_frame(
                    ETHERTYPE_IPV4,
                    IPPROTO_TCP,
                    SYN,
                    SRC,
                    9999
                )),
                Some(Inbound::Opened)
            ),
            "a connection to a listen-published port opens a reply-flow record, so the box can answer it"
        );
        assert_eq!(gate.inbound_flow_records(), 1);
        assert!(
            blocked_syn(
                &tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, SRC, 9999),
                |port| gate.admits_tcp(port),
            )
            .is_none(),
            "a new inbound connection to a published port passes the SYN gate"
        );
        assert!(
            !gate.admits_direct_tcp(9999),
            "the proxy's declared-port gate is untouched by a publication"
        );

        let reply = egress_tcp_segment(Ipv4Addr::new(100, 64, 0, 9), 9999, SRC, 40000, SYN | ACK);
        assert!(
            gate.reply_admits_frame(&reply),
            "the box's answer on the recorded flow passes"
        );
        assert_eq!(gate.withdraw_published(9999), 0, "no connection was held");
        assert!(!gate.admits_tcp(9999));
        assert_eq!(
            gate.inbound_flow_records(),
            0,
            "the withdrawal ends the port's reply-flow records"
        );
        assert!(
            !gate.reply_admits_frame(&reply),
            "a reply on a withdrawn port is no longer admitted as one"
        );
        assert!(gate.admits_tcp(80), "the declaration's port is still held");
        assert_eq!(gate.withdraw_published(1234), 0);
        assert_eq!(gate.withdraw_published(80), 0);
        assert!(gate.admits_tcp(80));
    }

    /// A port the box exposed explicitly at runtime is admitted from publication, with nothing
    /// listening yet. A listener closing on it never withdraws that admission, and the expose's own
    /// revocation does. A port nobody declared, listened on or exposed stays refused.
    #[test]
    fn gate_admits_an_exposed_port_until_the_expose_is_revoked() {
        let gate = BoxGate::for_box(
            LEASE.to_string(),
            LEASE,
            &boxes::BoxPolicy::default(),
            SwitchSubnet::default(),
            None,
        );
        let syn = |port| tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, SRC, port);
        assert!(!gate.admits_tcp(3000), "nothing is exposed yet");
        assert!(blocked_syn(&syn(3000), |port| gate.admits_tcp(port)).is_some());

        gate.admit_exposed(3000);
        assert!(gate.admits_tcp(3000));
        assert!(
            blocked_syn(&syn(3000), |port| gate.admits_tcp(port)).is_none(),
            "a SYN to an exposed port reaches the box"
        );
        assert!(
            matches!(
                gate.record_delivered_inbound(&syn(3000)),
                Some(Inbound::Opened)
            ),
            "a connection to an exposed port opens a reply-flow record"
        );

        assert!(!gate.admits_tcp(3001));
        assert!(blocked_syn(&syn(3001), |port| gate.admits_tcp(port)).is_some());

        // The listen-published set never held the port, so a listener closing withdraws nothing.
        assert_eq!(gate.withdraw_published(3000), 0);
        assert!(
            gate.admits_tcp(3000),
            "a listener closing leaves an exposed port admitted"
        );
        assert_eq!(
            gate.inbound_flow_records(),
            1,
            "its connection is untouched"
        );

        assert_eq!(gate.withdraw_exposed(3000), 0, "no connection was held");
        assert_eq!(gate.inbound_flow_records(), 0);
        assert!(!gate.admits_tcp(3000));
        assert!(blocked_syn(&syn(3000), |port| gate.admits_tcp(port)).is_some());
        assert_eq!(
            gate.withdraw_exposed(3000),
            0,
            "a second revocation is a no-op"
        );
    }

    /// Revoking an expose on a port a declared mapping also publishes withdraws only the expose's
    /// admission. The declaration still admits the port, so its connection is not terminated.
    #[test]
    fn withdrawing_an_exposed_port_a_declaration_holds_keeps_its_connections() {
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: 18080,
                    internal_port: 80,
                    proto: boxes::IpProto::Tcp,
                }],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let gate = BoxGate::for_box(
            "100.64.0.9".into(),
            Ipv4Addr::new(100, 64, 0, 9),
            &policy,
            SwitchSubnet::default(),
            None,
        );
        gate.admit_exposed(80);
        assert!(
            matches!(
                gate.record_delivered_inbound(&tcp_frame(
                    ETHERTYPE_IPV4,
                    IPPROTO_TCP,
                    SYN,
                    SRC,
                    80
                )),
                Some(Inbound::Opened)
            ),
            "a connection to the declared port opens a reply-flow record"
        );
        let reply = egress_tcp_segment(Ipv4Addr::new(100, 64, 0, 9), 80, SRC, 40000, SYN | ACK);
        assert!(gate.reply_admits_frame(&reply));

        assert_eq!(
            gate.withdraw_exposed(80),
            0,
            "the declaration still admits the port, so no connection is terminated"
        );
        assert!(gate.admits_tcp(80), "the declaration's admission stands");
        assert_eq!(
            gate.inbound_flow_records(),
            1,
            "the declared mapping's connection survives the revocation"
        );
        assert!(
            gate.reply_admits_frame(&reply),
            "the box's answer on the surviving connection still passes"
        );
    }

    #[test]
    fn for_box_collects_tcp_internal_ports_only() {
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![
                    boxes::PortMapping {
                        external_port: 18080,
                        internal_port: 80,
                        proto: boxes::IpProto::Tcp,
                    },
                    boxes::PortMapping {
                        external_port: 19999,
                        internal_port: 53,
                        proto: boxes::IpProto::Udp,
                    },
                ],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let gate = BoxGate::for_box(
            "100.64.0.9".into(),
            Ipv4Addr::new(100, 64, 0, 9),
            &policy,
            SwitchSubnet::default(),
            None,
        );
        assert!(gate.allowed.contains(&80)); // TCP internal port
        assert!(!gate.allowed.contains(&53)); // the UDP mapping is not a TCP port
        assert!(!gate.allowed.contains(&18080)); // external port is not the listener
        assert!(gate.udp_allowed.contains(&53)); // UDP internal port
        assert!(!gate.udp_allowed.contains(&80)); // the TCP mapping is not a UDP port
        // A no-ingress own-IP box denies every new inbound connection/datagram.
        let empty = BoxGate::for_box(
            "x".into(),
            Ipv4Addr::new(100, 64, 0, 9),
            &boxes::BoxPolicy::default(),
            SwitchSubnet::default(),
            None,
        );
        assert!(empty.allowed.is_empty() && empty.udp_allowed.is_empty());
    }

    /// Builds an Ethernet II + IPv4 + UDP frame for the conntrack tests.
    fn udp_frame(src_ip: Ipv4Addr, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x01]); // dst MAC
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        f.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        f.push(0x45); // IPv4, IHL 5
        f.push(0x00);
        f.extend_from_slice(&28u16.to_be_bytes()); // total length
        f.extend_from_slice(&0u16.to_be_bytes()); // identification
        f.extend_from_slice(&0u16.to_be_bytes()); // flags + fragment offset
        f.push(64); // TTL
        f.push(IPPROTO_UDP);
        f.extend_from_slice(&0u16.to_be_bytes()); // header checksum
        f.extend_from_slice(&src_ip.octets());
        f.extend_from_slice(&dst_ip.octets());
        f.extend_from_slice(&src_port.to_be_bytes());
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&8u16.to_be_bytes()); // UDP length
        f.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum
        f
    }

    /// The box's own switch IP, shared with the DNS gate's tests.
    pub(crate) const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 5);
    /// The second peer of the per-source-budget proofs, a source the flooding peer must not
    /// silence.
    const OTHER_PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 6);

    #[test]
    fn gate_drops_unsolicited_udp_to_undeclared_port() {
        let ct = UdpConntrack::default();
        let frame = udp_frame(PEER, 33333, LEASE, 9999);
        let hit = blocked_udp(&frame, &HashSet::new(), &ct).expect("unsolicited UDP must drop");
        assert_eq!(hit.0, 9999);
        assert_eq!(*hit.1.ip(), PEER);
    }

    #[test]
    fn gate_passes_udp_to_declared_port() {
        let ct = UdpConntrack::default();
        let frame = udp_frame(PEER, 33333, LEASE, 53);
        assert!(blocked_udp(&frame, &HashSet::from([53]), &ct).is_none());
    }

    #[test]
    fn conntrack_allows_only_the_matching_reply() {
        let ct = UdpConntrack::default();
        let egress =
            parse_ipv4_l4(&udp_frame(LEASE, 40000, Ipv4Addr::new(1, 1, 1, 1), 53)).unwrap();
        ct.record_egress(&egress);
        let reply = udp_frame(Ipv4Addr::new(1, 1, 1, 1), 53, LEASE, 40000);
        assert!(blocked_udp(&reply, &HashSet::new(), &ct).is_none());
        let other = udp_frame(Ipv4Addr::new(1, 1, 1, 1), 53, LEASE, 40001);
        assert!(blocked_udp(&other, &HashSet::new(), &ct).is_some());
        let spoof = udp_frame(PEER, 53, LEASE, 40000);
        assert!(blocked_udp(&spoof, &HashSet::new(), &ct).is_some());
    }

    /// The DNS gate's inbound pre-check reads only the EtherType and the IPv4 protocol byte. It
    /// only narrows: every frame it rejects is one `udp_datagram` could not have read, and every
    /// frame it admits is still parsed and length-checked.
    #[test]
    fn udp_precheck_narrows_without_losing_datagrams() {
        let udp = udp_frame(PEER, 33333, LEASE, 53);
        assert!(is_ipv4_udp(&udp));
        assert!(udp_datagram(&udp).is_some());

        for frame in [
            &tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, SRC, 9999)[..],
            &arp_frame(LEASE)[..],
            &ipv6_frame()[..],
        ] {
            assert!(!is_ipv4_udp(frame), "rejected: {frame:02x?}");
            assert!(udp_datagram(frame).is_none());
        }

        // A frame too short for the pre-check gives the same `None` the parse would.
        for cut in [0, 14, 20, 23] {
            assert!(!is_ipv4_udp(&udp[..cut]), "len {cut}");
            assert!(udp_datagram(&udp[..cut]).is_none(), "len {cut}");
        }
    }

    #[test]
    fn inbound_drop_tags_the_transport() {
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: 18080,
                    internal_port: 80,
                    proto: boxes::IpProto::Tcp,
                }],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let gate = BoxGate::for_box(
            LEASE.to_string(),
            LEASE,
            &policy,
            SwitchSubnet::default(),
            None,
        );
        let tcp = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 9999);
        assert_eq!(
            gate.inbound_drop(&tcp).map(|d| d.0),
            Some(boxes::IpProto::Tcp)
        );
        let udp = udp_frame(PEER, 33333, LEASE, 9999);
        assert_eq!(
            gate.inbound_drop(&udp).map(|d| d.0),
            Some(boxes::IpProto::Udp)
        );
        let ok = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 80);
        assert!(gate.inbound_drop(&ok).is_none());
    }

    /// Drives a real [`spawn_relay`] without a tap device or gvproxy. A `SOCK_DGRAM` socketpair
    /// stands in for the tap, so reads stay frame-atomic, and a tokio duplex stands in for
    /// gvproxy's control socket.
    pub(crate) struct RelayHarness {
        /// The box end of the socketpair: frames written here are the box's egress.
        pub(crate) box_end: std::fs::File,
        /// The gvproxy side of the duplex: the relay's framed output.
        pub(crate) switch: tokio::io::DuplexStream,
        /// The relay's own gate, not a copy, so the reply-flow proofs read the records and counter
        /// the legs decide by.
        pub(crate) gate: Option<Arc<BoxGate>>,
        _relay: SwitchRelay,
    }

    /// Spawns a gated relay for a box at [`LEASE`] on the default switch subnet under `policy`.
    pub(crate) fn spawn_test_relay(policy: &boxes::BoxPolicy) -> RelayHarness {
        spawn_test_relay_with(policy, |_| {})
    }

    /// [`spawn_test_relay`] with the session gate handed to `configure` before the relay takes it,
    /// for what a policy cannot say, such as the admission window and flow idle cap shrunk so their
    /// expiry is observable.
    pub(crate) fn spawn_test_relay_with(
        policy: &boxes::BoxPolicy,
        configure: impl FnOnce(&mut BoxGate),
    ) -> RelayHarness {
        spawn_relay_for(LEASE, Some(policy), configure)
    }

    /// Spawns the daemon's own relay shape: no gate, the node's DNS layer, the daemon's address as
    /// its lease (see [`spawn_node_relay`]).
    pub(crate) fn spawn_daemon_relay(lease: Ipv4Addr) -> RelayHarness {
        spawn_relay_for(lease, None, |_| {})
    }

    /// The relay both harnesses share: a box's gated relay under `policy`, or the daemon's ungated
    /// one with the node's DNS layer when `policy` is `None`, attached with `lease` on the default
    /// switch subnet. `configure` gets the gate before the relay takes it.
    fn spawn_relay_for(
        lease: Ipv4Addr,
        policy: Option<&boxes::BoxPolicy>,
        configure: impl FnOnce(&mut BoxGate),
    ) -> RelayHarness {
        spawn_named_relay_for(lease, None, policy, configure)
    }

    /// [`spawn_relay_for`] for a box named `name`, the name its gate
    /// carries as `<name>.min.internal`.
    fn spawn_named_relay_for(
        lease: Ipv4Addr,
        name: Option<&str>,
        policy: Option<&boxes::BoxPolicy>,
        configure: impl FnOnce(&mut BoxGate),
    ) -> RelayHarness {
        spawn_relay_on(lease, name, policy, SwitchSubnet::default(), configure)
    }

    /// A native daemon's relay shape: a box named `name` with `lease` on `subnet`, the per-daemon
    /// /24. The gate and the relay are both keyed to it, so the resolver is the /24's gateway.
    pub(crate) fn spawn_native_relay_with(
        lease: Ipv4Addr,
        name: &str,
        policy: &boxes::BoxPolicy,
        subnet: SwitchSubnet,
        configure: impl FnOnce(&mut BoxGate),
    ) -> RelayHarness {
        spawn_relay_on(lease, Some(name), Some(policy), subnet, configure)
    }

    /// [`spawn_named_relay_for`] on `subnet`: the gate and the relay share it.
    fn spawn_relay_on(
        lease: Ipv4Addr,
        name: Option<&str>,
        policy: Option<&boxes::BoxPolicy>,
        subnet: SwitchSubnet,
        configure: impl FnOnce(&mut BoxGate),
    ) -> RelayHarness {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `socketpair` with a valid domain/type either returns -1
        // (checked) or fills `fds` with two fresh descriptors.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", io::Error::last_os_error());
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let tap_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let box_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };

        let (switch, relay_side) = tokio::io::duplex(64 * 1024);
        let (sock_rx, sock_tx) = tokio::io::split(relay_side);
        let gate = policy
            .map(|policy| {
                BoxGate::for_box_steered(
                    lease.to_string(),
                    name,
                    lease,
                    policy,
                    subnet,
                    None,
                    crate::net::dns::ProxyListenerState::down(),
                )
            })
            .map(|mut gate| {
                configure(&mut gate);
                Arc::new(gate)
            });
        // The daemon's own relay is ungated and carries the node's DNS layer. A named box with no
        // policy gets an ungated box relay that carries its name.
        let relay = match (gate.clone(), name) {
            (Some(gate), _) => spawn_relay(
                tap_fd,
                sock_rx,
                sock_tx,
                Some(gate),
                None,
                false,
                lease,
                subnet,
            ),
            (None, Some(name)) => spawn_relay(
                tap_fd,
                sock_rx,
                sock_tx,
                None,
                Some(name),
                false,
                lease,
                subnet,
            ),
            (None, None) => spawn_node_relay(tap_fd, sock_rx, sock_tx, lease, subnet),
        }
        .expect("the harness relay spawns");
        RelayHarness {
            box_end,
            switch,
            gate,
            _relay: relay,
        }
    }

    /// Reads one 2-byte-LE-framed frame off the relay's switch side.
    pub(crate) async fn read_framed(switch: &mut tokio::io::DuplexStream) -> io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 2];
        switch.read_exact(&mut len_buf).await?;
        let n = u16::from_le_bytes(len_buf) as usize;
        let mut frame = vec![0u8; n];
        switch.read_exact(&mut frame).await?;
        Ok(frame)
    }

    /// An ARP frame from `spa`: a declared path for every box, used as the sentinel that says
    /// everything before it has been decided. The sender protocol address is the source the lease
    /// check reads.
    pub(crate) fn arp_frame(spa: Ipv4Addr) -> Vec<u8> {
        arp_frame_of_ptype(spa, 0x0800)
    }

    /// An ARP frame from `spa` claiming `ptype` as its protocol type. The lease check reads the
    /// sender protocol address whatever the frame claims, so a foreign protocol type cannot
    /// announce an address unchecked.
    fn arp_frame_of_ptype(spa: Ipv4Addr, ptype: u16) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0xff; 6]); // dst MAC: broadcast
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        f.extend_from_slice(&0x0806u16.to_be_bytes()); // EtherType: ARP
        f.extend_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
        f.extend_from_slice(&ptype.to_be_bytes()); // ptype: as claimed
        f.push(6); // hlen
        f.push(4); // plen
        f.extend_from_slice(&1u16.to_be_bytes()); // oper: request
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x40, 0x00, 0x09]); // sender MAC
        f.extend_from_slice(&spa.octets()); // sender protocol address
        f.extend_from_slice(&[0; 6]); // target MAC (unread in a request)
        f.extend_from_slice(&Ipv4Addr::new(100, 64, 0, 1).octets()); // target protocol address
        f
    }

    /// An IPv6 frame: dropped as a family, payload unread.
    fn ipv6_frame() -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x33, 0x33, 0x00, 0x00, 0x00, 0x01]); // dst MAC
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        f.extend_from_slice(&0x86DDu16.to_be_bytes()); // EtherType: IPv6
        f.extend_from_slice(&[0u8; 40]); // payload is outside the verdict's scope
        f
    }

    /// An Ethernet II + IPv4 + TCP frame the box sends to `dst`:`dst_port`
    /// from a fixed ephemeral source port: a new connection (SYN).
    pub(crate) fn egress_tcp_frame(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Vec<u8> {
        egress_tcp_segment(src, 40000, dst, dst_port, SYN)
    }

    /// An Ethernet II + IPv4 + TCP segment the box sends to `dst`:`dst_port` from `src_port` with
    /// `flags`. The DNS gate's retention proof varies both to open, ride and end a flow.
    pub(crate) fn egress_tcp_segment(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        flags: u8,
    ) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x01]); // dst MAC
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        f.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        f.push(0x45); // IPv4, IHL 5 (20 bytes), fragment offset 0
        f.push(0x00);
        f.extend_from_slice(&40u16.to_be_bytes()); // total length (unread)
        f.extend_from_slice(&0u16.to_be_bytes()); // identification
        f.extend_from_slice(&0u16.to_be_bytes()); // flags + fragment offset
        f.push(64); // TTL
        f.push(IPPROTO_TCP);
        f.extend_from_slice(&0u16.to_be_bytes()); // header checksum (unread)
        f.extend_from_slice(&src.octets());
        f.extend_from_slice(&dst.octets());
        f.extend_from_slice(&src_port.to_be_bytes());
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes()); // seq
        f.extend_from_slice(&0u32.to_be_bytes()); // ack
        f.push(0x50); // data offset 5, reserved
        f.push(flags);
        f.extend_from_slice(&0u16.to_be_bytes()); // window
        f.extend_from_slice(&0u16.to_be_bytes()); // checksum
        f.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
        f
    }

    /// An egress declaration with `allow_subnets` empty and every other dimension open, so the
    /// address is the only thing undeclared. A deny-all on every dimension would fire the protocol
    /// rule first.
    fn undeclared_destination_egress() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// A frame to an undeclared destination is dropped at the relay and never reaches the switch.
    /// Nothing is written back, because a drop is not a reset.
    #[tokio::test]
    async fn disallowed_egress_dropped_not_reset() {
        let mut harness = spawn_test_relay(&undeclared_destination_egress());

        // ARP, declared for every box, is the sentinel. Frames are decided in order on one leg, so
        // everything the relay forwarded is on the wire when it arrives.
        let denied = egress_tcp_frame(LEASE, Ipv4Addr::new(203, 0, 113, 7), 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&denied).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();

        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            first, sentinel,
            "the undeclared frame never reached the switch"
        );

        // A reset would be written back toward the box. A drop writes nothing.
        tokio::time::sleep(Duration::from_millis(100)).await;
        set_nonblocking(harness.box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        let read = harness.box_end.read(&mut probe);
        assert!(
            matches!(read, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "a drop must not be answered: got {read:?}"
        );

        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay survives a dropped frame")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel);
    }

    /// On a VM host the relay cannot read the host's `[host-exposures]` table, so an own-address
    /// box that names `host.min.internal` has its frame to the host alias passed on to the VM host
    /// daemon's gate. A box that does not name the host stays refused on this leg, under the
    /// `host-alias` rule. The naming box on a native relay, with no gate past it, stays refused
    /// too.
    #[tokio::test]
    async fn own_ip_box_exposure_passes_the_guest_relay() {
        let capture = crate::test_harness::captured_log();
        let alias = SwitchSubnet::default().host_alias();
        let policy = |hosts: Option<Vec<String>>| boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                allow_dns_hosts: hosts,
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let naming = policy(Some(vec!["host.min.internal".to_string()]));
        let silent = policy(Some(vec!["github.com".to_string()]));
        let to_alias = egress_tcp_frame(LEASE, alias, 18081);
        let sentinel = arp_frame(LEASE);

        let mut vm_naming = spawn_test_relay_with(&naming, |gate| gate.mark_host_gated());
        vm_naming.box_end.write_all(&to_alias).unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut vm_naming.switch))
            .await
            .expect("the frame to the alias is passed on")
            .expect("the switch side stays open");
        assert_eq!(
            seen, to_alias,
            "a box that names the host passes the guest relay"
        );
        let udp_to_alias = udp_frame(LEASE, 40000, alias, 18082);
        vm_naming.box_end.write_all(&udp_to_alias).unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut vm_naming.switch))
            .await
            .expect("the datagram to the alias is passed on")
            .expect("the switch side stays open");
        assert_eq!(seen, udp_to_alias);

        let mut vm_silent = spawn_test_relay_with(&silent, |gate| gate.mark_host_gated());
        vm_silent.box_end.write_all(&to_alias).unwrap();
        vm_silent.box_end.write_all(&sentinel).unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut vm_silent.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            seen, sentinel,
            "a box that does not name the host stays refused"
        );

        let mut native = spawn_test_relay_with(&naming, |_| {});
        native.box_end.write_all(&to_alias).unwrap();
        native.box_end.write_all(&sentinel).unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut native.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(seen, sentinel, "a native relay passes nothing on");

        let logged = capture.contents();
        assert!(
            logged.contains("rule_matched=\"host-alias\""),
            "the refusal names the host-alias rule: {logged}"
        );
        assert!(
            logged.contains("remote_addr=100.64.255.254:18081"),
            "the refusal names the alias and the port: {logged}"
        );
    }

    /// On the native relay, which has no minvmd gate beside it, a box whose `allow_subnets` cover
    /// the whole switch subnet still cannot open a flow to the switch's own addresses outside the
    /// port-scoped openings. Those frames are dropped silently (no reset) and named by the
    /// rate-limited warn line under the infrastructure deny set's rule. The host alias has no
    /// configured exposure, so it drops too. The resolver's port on the gateway and the hostname
    /// proxy's TCP port on the node address still forward.
    #[tokio::test]
    async fn native_relay_drops_flows_to_switch_addresses() {
        let capture = crate::test_harness::captured_log();
        let subnet = SwitchSubnet::default();
        let gateway = subnet.gateway();
        let node = subnet.daemon_ip();
        let alias = subnet.host_alias();
        // Read from the subnet and pinned, so a renumbered subnet cannot quietly change what this
        // proof says.
        assert_eq!(gateway, Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(node, Ipv4Addr::new(100, 64, 255, 253));
        assert_eq!(alias, Ipv4Addr::new(100, 64, 255, 254));
        // The box's declaration covers the whole switch subnet, so its rules alone would admit
        // every frame below and the drops are the own-address set's.
        let covering = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(vec!["100.64.0.0/16".to_string()]),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        // The hostname proxy's port the daemon asks for when none is pinned.
        let proxy_port = crate::net::proxy::DEFAULT_EGRESS_PROXY_PORT;
        let mut harness = spawn_test_relay_with(&covering, |gate| {
            *gate = BoxGate::for_box(
                LEASE.to_string(),
                LEASE,
                &covering,
                subnet,
                Some(proxy_port),
            );
        });

        let openings = [
            udp_frame(LEASE, 40000, gateway, 53),
            egress_tcp_frame(LEASE, gateway, 53),
            egress_tcp_frame(LEASE, node, proxy_port),
        ];
        for frame in &openings {
            harness.box_end.write_all(frame).unwrap();
            let seen =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("an opening's frame is forwarded")
                    .expect("the switch side stays open");
            assert_eq!(
                &seen, frame,
                "the openings forward verbatim under rules that admit them"
            );
        }

        let api = egress_tcp_frame(LEASE, gateway, 443);
        let node_ssh = egress_tcp_frame(LEASE, node, 22);
        let to_alias = egress_tcp_frame(LEASE, alias, 18081);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&api).unwrap();
        harness.box_end.write_all(&node_ssh).unwrap();
        harness.box_end.write_all(&to_alias).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            seen, sentinel,
            "neither the gateway, the node address nor the alias reached the switch"
        );

        // The drop is logged once per box per rule per interval. The three drops share the set's
        // one rule, so the first is the line a bundle reads.
        let logged = capture.contents();
        assert_eq!(
            logged
                .matches("rule_matched=\"egress-infrastructure-destination\"")
                .count(),
            1,
            "the set's drop says one line: {logged}"
        );
        for expected in [
            "network policy violation",
            "session_id=\"100.64.0.9\"",
            "direction=egress",
            "remote_addr=100.64.0.1:443",
            "proto=tcp",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }

        // A drop is not a reset.
        tokio::time::sleep(Duration::from_millis(100)).await;
        set_nonblocking(harness.box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        let read = harness.box_end.read(&mut probe);
        assert!(
            matches!(read, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "the switch's own addresses are dropped, not reset: got {read:?}"
        );

        let sibling = egress_tcp_frame(LEASE, Ipv4Addr::new(100, 64, 0, 10), 80);
        harness.box_end.write_all(&sibling).unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay still forwards declared reach")
            .expect("the switch side stays open");
        assert_eq!(seen, sibling);
    }

    /// A `[host-exposures]` table read from a `config.toml` in `dir`, which
    /// holds `body`.
    fn host_exposures_in(dir: &Path, body: &str) -> Arc<HostExposuresFile> {
        let path = dir.join("config.toml");
        std::fs::write(&path, body).unwrap();
        Arc::new(HostExposuresFile::new(path))
    }

    /// A deny-all box (`allow_subnets` empty) that names `hosts` in its
    /// `egress.allow_dns_hosts`, or that declares `subnets` in place of the
    /// empty list.
    fn host_exposure_policy(hosts: Option<Vec<&str>>, subnets: Vec<&str>) -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(subnets.into_iter().map(str::to_string).collect()),
                allow_dns_hosts: hosts.map(|hosts| hosts.into_iter().map(str::to_string).collect()),
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// The box `policy` describes on a native relay that decides the host
    /// alias by `table`.
    fn native_relay_with_table(
        policy: &boxes::BoxPolicy,
        table: &Arc<HostExposuresFile>,
    ) -> RelayHarness {
        let table = Arc::clone(table);
        spawn_test_relay_with(policy, move |gate| gate.use_host_exposures(table))
    }

    /// Writes `frame` and then an ARP sentinel at the box end, and says
    /// whether `frame` reached the switch ahead of the sentinel.
    async fn reaches_switch(harness: &mut RelayHarness, frame: &[u8]) -> bool {
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(frame).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        if first == sentinel {
            return false;
        }
        assert_eq!(first, frame, "a forwarded frame is forwarded verbatim");
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel);
        true
    }

    /// A TCP segment between `src` and `dst` with `flags` and the sequence
    /// pair `seq`, `ack`.
    fn host_flow_segment(
        src: SocketAddrV4,
        dst: SocketAddrV4,
        flags: u8,
        seq: u32,
        ack: u32,
    ) -> Vec<u8> {
        let mut frame = egress_tcp_segment(*src.ip(), src.port(), *dst.ip(), dst.port(), flags);
        frame[38..42].copy_from_slice(&seq.to_be_bytes());
        frame[42..46].copy_from_slice(&ack.to_be_bytes());
        frame
    }

    /// Asserts `frame` is a bare reset from `src` to `dst` at `seq`.
    fn assert_host_flow_reset(frame: &[u8], src: SocketAddrV4, dst: SocketAddrV4, seq: u32) {
        let reset = refusal::classify(frame).expect("the reset parses as TCP");
        assert_eq!((reset.src, reset.dst), (src, dst), "the reset's addressing");
        assert!(reset.carries_reset(), "the frame is a reset");
        assert_eq!(
            reset.seq, seq,
            "the reset lands at the peer's expected sequence"
        );
    }

    /// A port the table opens is reached only by a box whose rules name the host, by
    /// `allow_dns_hosts` or an `allow_subnets` that covers the alias. Other boxes are refused at
    /// that port, and every box is refused at a port the table does not open. Each refusal logs the
    /// rule, the box, the port and what refused it.
    #[tokio::test]
    async fn native_own_ip_host_exposure_needs_the_box_to_name_the_host() {
        let capture = crate::test_harness::captured_log();
        let dir = tempfile::tempdir().unwrap();
        let table = host_exposures_in(dir.path(), "[host-exposures.db]\nport = 5432\n");
        let alias = SwitchSubnet::default().host_alias();

        let named = host_exposure_policy(Some(vec!["host.min.internal"]), Vec::new());
        let mut harness = native_relay_with_table(&named, &table);
        assert!(
            reaches_switch(&mut harness, &egress_tcp_frame(LEASE, alias, 5432)).await,
            "a box that names the host reaches the exposed port"
        );
        assert!(
            !reaches_switch(&mut harness, &egress_tcp_frame(LEASE, alias, 5433)).await,
            "the alias is closed at a port the table does not open"
        );
        let udp = udp_frame(LEASE, 40000, alias, 5432);
        assert!(
            !reaches_switch(&mut harness, &udp).await,
            "an entry with no proto opens TCP alone"
        );
        let logged = capture.contents();
        assert!(
            logged.contains("refused_by=\"host-exposures table\""),
            "the refusal names the table: {logged}"
        );
        drop(harness);

        let covering = host_exposure_policy(None, vec!["100.64.255.254/32"]);
        let mut harness = native_relay_with_table(&covering, &table);
        assert!(
            reaches_switch(&mut harness, &egress_tcp_frame(LEASE, alias, 5432)).await,
            "an allow_subnets that covers the alias names the host"
        );
        drop(harness);

        // A box with no egress rules or no `allow_subnets` has an allow-all dimension covering the
        // alias, so it reaches an exposure as it reaches a sibling box.
        let no_egress = boxes::BoxPolicy {
            egress: None,
            ..host_exposure_policy(None, Vec::new())
        };
        let mut harness = native_relay_with_table(&no_egress, &table);
        assert!(
            reaches_switch(&mut harness, &egress_tcp_frame(LEASE, alias, 5432)).await,
            "a box with no egress rules is allow-all and reaches the exposure"
        );
        drop(harness);
        let mut no_subnets = host_exposure_policy(None, Vec::new());
        if let Some(egress) = no_subnets.egress.as_mut() {
            egress.allow_subnets = None;
        }
        let mut harness = native_relay_with_table(&no_subnets, &table);
        assert!(
            reaches_switch(&mut harness, &egress_tcp_frame(LEASE, alias, 5432)).await,
            "a box with no allow_subnets is allow-all there and reaches the exposure"
        );
        drop(harness);
        let deny_all = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy::deny_all()),
            ..host_exposure_policy(None, Vec::new())
        };
        let mut harness = native_relay_with_table(&deny_all, &table);
        assert!(
            !reaches_switch(&mut harness, &egress_tcp_frame(LEASE, alias, 5432)).await,
            "a deny-all box never reaches the exposure"
        );
        drop(harness);
        let allow_all = host_exposure_policy(None, vec!["0.0.0.0/0"]);
        let mut harness = native_relay_with_table(&allow_all, &table);
        assert!(
            reaches_switch(&mut harness, &egress_tcp_frame(LEASE, alias, 5432)).await,
            "an allow-all box written out reaches the exposure"
        );
        drop(harness);

        let silent = host_exposure_policy(Some(vec!["example.com"]), Vec::new());
        let mut harness = native_relay_with_table(&silent, &table);
        assert!(
            !reaches_switch(&mut harness, &egress_tcp_frame(LEASE, alias, 5432)).await,
            "a box that does not name the host never reaches the exposure"
        );
        let logged = capture.contents();
        for expected in [
            "rule_matched=\"host-alias\"",
            "refused_by=\"box egress rules\"",
            "session_id=100.64.0.9",
            "remote_addr=100.64.255.254:5432",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }
        drop(harness);

        // `allow_protocols` holds at the alias too: a box that names the host but declares TCP
        // alone does not reach a UDP exposure.
        let udp_dir = tempfile::tempdir().unwrap();
        let udp_table = host_exposures_in(
            udp_dir.path(),
            "[host-exposures.dns]\nport = 5353\nproto = \"udp\"\n",
        );
        let mut tcp_only = host_exposure_policy(Some(vec!["host.min.internal"]), Vec::new());
        if let Some(egress) = tcp_only.egress.as_mut() {
            egress.allow_protocols = Some(vec![boxes::IpProto::Tcp]);
        }
        let mut harness = native_relay_with_table(&tcp_only, &udp_table);
        assert!(
            !reaches_switch(&mut harness, &udp_frame(LEASE, 40000, alias, 5353)).await,
            "a box that declares TCP alone does not reach a UDP exposure"
        );
        drop(harness);
        let named = host_exposure_policy(Some(vec!["host.min.internal"]), Vec::new());
        let mut harness = native_relay_with_table(&named, &udp_table);
        assert!(
            reaches_switch(&mut harness, &udp_frame(LEASE, 40000, alias, 5353)).await,
            "a box that declares every protocol reaches the UDP exposure"
        );
    }

    /// Each flow to the alias is decided by the table as the file holds it at that moment: closed
    /// before its entry exists, open once it is added, closed again once it is removed.
    #[tokio::test]
    async fn native_own_ip_follows_the_current_host_exposures_table() {
        let dir = tempfile::tempdir().unwrap();
        let table = host_exposures_in(dir.path(), "# no host exposures\n");
        let alias = SwitchSubnet::default().host_alias();
        let named = host_exposure_policy(Some(vec!["HOST.MIN.INTERNAL."]), Vec::new());
        let mut harness = native_relay_with_table(&named, &table);
        let connect = |src_port| egress_tcp_segment(LEASE, src_port, alias, 8080, SYN);

        assert!(
            !reaches_switch(&mut harness, &connect(41000)).await,
            "no entry, no reach"
        );
        std::fs::write(
            table.path(),
            "[host-exposures.web]\nport = 8080\nproto = \"tcp\"\n",
        )
        .unwrap();
        assert!(
            reaches_switch(&mut harness, &connect(41001)).await,
            "an added entry opens the port to the next flow"
        );
        std::fs::write(table.path(), "# the web exposure is gone\n").unwrap();
        assert!(
            !reaches_switch(&mut harness, &connect(41002)).await,
            "a removed entry closes the port to the next flow"
        );
    }

    /// Once an exposure leaves the table, a flow the box established to it ends. The next segment
    /// either way is not delivered, and a reset goes to each end at the sequence number that end
    /// expects.
    #[tokio::test]
    async fn native_own_ip_exposure_removal_ends_established_flows() {
        let dir = tempfile::tempdir().unwrap();
        let table = host_exposures_in(dir.path(), "[host-exposures.web]\nport = 8080\n");
        let alias = SwitchSubnet::default().host_alias();
        let named = host_exposure_policy(Some(vec!["host.min.internal"]), Vec::new());
        let mut harness = native_relay_with_table(&named, &table);
        let host = SocketAddrV4::new(alias, 8080);
        let first = SocketAddrV4::new(LEASE, 41000);
        let second = SocketAddrV4::new(LEASE, 41001);

        for (port, client) in [(1000, first), (3000, second)] {
            let syn = host_flow_segment(client, host, SYN, port, 0);
            assert!(reaches_switch(&mut harness, &syn).await);
            let syn_ack = host_flow_segment(host, client, SYN | ACK, 5000, port + 1);
            deliver_inbound(&mut harness, &syn_ack).await;
            assert_delivered(&mut harness, &syn_ack).await;
            let ack = host_flow_segment(client, host, ACK, port + 1, 5001);
            assert!(reaches_switch(&mut harness, &ack).await);
        }

        std::fs::write(table.path(), "# the web exposure is gone\n").unwrap();

        let data = host_flow_segment(first, host, ACK | 0x08, 1001, 5001);
        harness.box_end.write_all(&data).unwrap();
        let to_host =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the host is sent a reset")
                .unwrap();
        assert_host_flow_reset(&to_host, first, host, 1001);
        let to_box = crate::net::dns_gate::tests::read_box_frame(&harness)
            .await
            .expect("the box is sent a reset");
        assert_host_flow_reset(&to_box, host, first, 5001);

        let reply = host_flow_segment(host, second, ACK | 0x08, 5001, 3001);
        deliver_inbound(&mut harness, &reply).await;
        let to_box = crate::net::dns_gate::tests::read_box_frame(&harness)
            .await
            .expect("the box is sent a reset");
        assert_host_flow_reset(&to_box, host, second, 5001);
        let to_host =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the host is sent a reset")
                .unwrap();
        assert_host_flow_reset(&to_host, second, host, 3001);
        assert_not_delivered(&mut harness).await;

        // A new flow past the bound is refused, since a removal could not end a flow the gate does
        // not track.
        std::fs::write(table.path(), "[host-exposures.web]\nport = 8080\n").unwrap();
        let gate = harness.gate.clone().expect("the native relay holds a gate");
        // The two flows above already hold two places.
        for port in 0..HOST_FLOWS_PER_BOX - 2 {
            let port = u16::try_from(port).unwrap() + 10000;
            assert!(gate.record_host_flow((IPPROTO_TCP, port, 8080)));
        }
        let tracked = host_flow_segment(SocketAddrV4::new(LEASE, 10000), host, SYN, 7000, 0);
        assert!(reaches_switch(&mut harness, &tracked).await);
        let late = host_flow_segment(SocketAddrV4::new(LEASE, 42000), host, SYN, 7000, 0);
        assert!(!reaches_switch(&mut harness, &late).await);
    }

    /// The flow bound counts only flows that are still open. A box that opens and closes more short
    /// connections than the bound, by FIN or by reset, still opens the next flow to a port the
    /// table opens.
    #[test]
    fn native_own_ip_closed_host_flows_do_not_fill_the_flow_bound() {
        const FIN: u8 = refusal::TCP_FIN;
        let dir = tempfile::tempdir().unwrap();
        let table = host_exposures_in(dir.path(), "[host-exposures.web]\nport = 8080\n");
        let named = host_exposure_policy(Some(vec!["host.min.internal"]), Vec::new());
        let subnet = SwitchSubnet::default();
        let gate = BoxGate::for_box(LEASE.to_string(), LEASE, &named, subnet, None);
        gate.use_host_exposures(table);
        let host = SocketAddrV4::new(subnet.host_alias(), 8080);
        let egress = |frame: &[u8]| gate.host_alias_egress(&egress::summarize(frame), frame);

        for n in 0..=HOST_FLOWS_PER_BOX {
            let client = SocketAddrV4::new(LEASE, 10000 + u16::try_from(n).unwrap());
            let syn = host_flow_segment(client, host, SYN, 1000, 0);
            assert_eq!(egress(&syn), HostAliasVerdict::Admit, "flow {n} opens");
            if n % 2 == 0 {
                let fin = host_flow_segment(client, host, FIN | ACK, 1001, 5001);
                assert_eq!(egress(&fin), HostAliasVerdict::Admit);
                let host_fin = host_flow_segment(host, client, FIN | ACK, 5001, 1002);
                assert_eq!(gate.host_alias_ingress(&host_fin), HostAliasVerdict::Admit);
                let last = host_flow_segment(client, host, ACK, 1002, 5002);
                assert_eq!(egress(&last), HostAliasVerdict::Admit);
            } else {
                let reset = host_flow_segment(host, client, RST | ACK, 0, 1001);
                assert_eq!(gate.host_alias_ingress(&reset), HostAliasVerdict::Admit);
                assert!(!gate.tracks_host_flow((IPPROTO_TCP, client.port(), 8080)));
            }
        }

        let next = host_flow_segment(SocketAddrV4::new(LEASE, 42000), host, SYN, 7000, 0);
        assert_eq!(
            egress(&next),
            HostAliasVerdict::Admit,
            "closed flows hold no place under the bound"
        );
    }

    /// The switch maps the documented literal to the same host loopback as its alias, so on a
    /// switch carved from the default block a host segment from the literal of a removed exposure
    /// is refused and does not reach the box.
    #[test]
    fn native_own_ip_exposure_removal_ends_established_flows_from_the_literal() {
        let dir = tempfile::tempdir().unwrap();
        let table = host_exposures_in(dir.path(), "[host-exposures.web]\nport = 8080\n");
        let carved = SwitchSubnet::new(Ipv4Addr::new(100, 64, 3, 0), 24).unwrap();
        let literal = carved
            .documented_host_literal()
            .expect("a carved switch maps the literal");
        let lease = Ipv4Addr::new(100, 64, 3, 9);
        let named = host_exposure_policy(Some(vec!["host.min.internal"]), Vec::new());
        let gate = BoxGate::for_box(lease.to_string(), lease, &named, carved, None);
        gate.use_host_exposures(Arc::clone(&table));
        assert!(gate.record_host_flow((IPPROTO_TCP, 41000, 8080)));
        let from_host = host_flow_segment(
            SocketAddrV4::new(literal, 8080),
            SocketAddrV4::new(lease, 41000),
            ACK | 0x08,
            5001,
            1001,
        );
        assert_eq!(
            gate.host_alias_ingress(&from_host),
            HostAliasVerdict::Admit,
            "the literal's segment of a standing exposure is admitted"
        );
        std::fs::write(table.path(), "# the web exposure is gone\n").unwrap();
        assert_eq!(
            gate.host_alias_ingress(&from_host),
            HostAliasVerdict::Refuse,
            "the literal's segment of a removed exposure is refused"
        );
    }

    /// An entry at a port one of Minimal's own listeners holds at the alias (the box-name answerer,
    /// the hostname proxy) opens nothing, even for a box that names the host. The refusal names the
    /// listener, and the log says once that the listener shadows the entry.
    #[tokio::test]
    async fn native_own_ip_exposure_on_minimal_listener_refused() {
        let capture = crate::test_harness::captured_log();
        let answerer = crate::net::answerer::ANSWERER_PORT;
        let dir = tempfile::tempdir().unwrap();
        let table = host_exposures_in(
            dir.path(),
            &format!(
                "[host-exposures]\nzone = {{ port = {answerer} }}\n\
                 proxy = {{ port = 9000 }}\ndb = {{ port = 5432 }}\n\
                 moved = {{ port = 47053 }}\n"
            ),
        );
        let alias = SwitchSubnet::default().host_alias();
        let named = host_exposure_policy(Some(vec!["host.min.internal"]), Vec::new());

        let mut harness = native_relay_with_table(&named, &table);
        assert!(
            !reaches_switch(&mut harness, &egress_tcp_frame(LEASE, alias, answerer)).await,
            "an entry at the answerer's port opens nothing"
        );
        assert!(
            !reaches_switch(&mut harness, &udp_frame(LEASE, 40000, alias, answerer)).await,
            "the answerer holds its port for UDP too"
        );
        assert!(
            reaches_switch(&mut harness, &egress_tcp_frame(LEASE, alias, 5432)).await,
            "an entry no listener holds still opens its port"
        );
        // The answerer can bind a port other than its default. The daemon records the port it
        // binds, and the default stays held too.
        let _moved = MinimalListeners::daemon().hold_while(MinimalListener {
            port: 47053,
            protocol: None,
            name: ANSWERER_LISTENER,
        });
        assert!(
            !reaches_switch(&mut harness, &udp_frame(LEASE, 40001, alias, 47053)).await,
            "an entry at the port the answerer recorded opens nothing"
        );
        let logged = capture.contents();
        for expected in [
            "refused_by=\"the box-name answerer\"",
            "holder=\"the box-name answerer\"",
            "entry=zone",
            "a Minimal listener holds the port of a host exposure",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }
        drop(harness);

        // The hostname proxy holds the port the box's rules are compiled with.
        let gate = BoxGate::for_box(
            LEASE.to_string(),
            LEASE,
            &named,
            SwitchSubnet::default(),
            Some(9000),
        );
        gate.use_host_exposures(Arc::clone(&table));
        let to_proxy = egress_tcp_frame(LEASE, alias, 9000);
        assert_eq!(
            gate.host_alias_egress(&egress::summarize(&to_proxy), &to_proxy),
            HostAliasVerdict::Refuse,
            "an entry at the hostname proxy's port opens nothing"
        );
        let to_db = egress_tcp_frame(LEASE, alias, 5432);
        assert_eq!(
            gate.host_alias_egress(&egress::summarize(&to_db), &to_db),
            HostAliasVerdict::Admit
        );
        let logged = capture.contents();
        assert!(
            logged.contains("refused_by=\"the hostname proxy\""),
            "the refusal names the hostname proxy: {logged}"
        );
    }

    /// Once one of Minimal's own listeners holds the port of an entry, each later flow to it is
    /// refused, an established flow to it ends, and the log says the listener shadows the entry.
    #[tokio::test]
    async fn native_own_ip_exposure_shadowed_by_a_later_minimal_listener() {
        let capture = crate::test_harness::captured_log();
        let dir = tempfile::tempdir().unwrap();
        let table = host_exposures_in(dir.path(), "[host-exposures.web]\nport = 47080\n");
        let alias = SwitchSubnet::default().host_alias();
        let named = host_exposure_policy(Some(vec!["host.min.internal"]), Vec::new());
        let mut harness = native_relay_with_table(&named, &table);
        let host = SocketAddrV4::new(alias, 47080);
        let client = SocketAddrV4::new(LEASE, 41000);

        let syn = host_flow_segment(client, host, SYN, 1000, 0);
        assert!(
            reaches_switch(&mut harness, &syn).await,
            "the entry opens the port"
        );
        let syn_ack = host_flow_segment(host, client, SYN | ACK, 5000, 1001);
        deliver_inbound(&mut harness, &syn_ack).await;
        assert_delivered(&mut harness, &syn_ack).await;

        // The hostname proxy binds the entry's port after the gate is built, and the daemon records
        // it in the registry every gate reads. No other test holds this port, since the registry is
        // the daemon's.
        let hold = MinimalListeners::daemon().hold_while(MinimalListener {
            port: 47080,
            protocol: None,
            name: HOSTNAME_PROXY_LISTENER,
        });

        let data = host_flow_segment(client, host, ACK | 0x08, 1001, 5001);
        harness.box_end.write_all(&data).unwrap();
        let to_host =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the host is sent a reset")
                .unwrap();
        assert_host_flow_reset(&to_host, client, host, 1001);
        let to_box = crate::net::dns_gate::tests::read_box_frame(&harness)
            .await
            .expect("the box is sent a reset");
        assert_host_flow_reset(&to_box, host, client, 5001);

        let later = host_flow_segment(SocketAddrV4::new(LEASE, 41001), host, SYN, 2000, 0);
        assert!(
            !reaches_switch(&mut harness, &later).await,
            "a later flow to the shadowed entry is refused"
        );
        let logged = capture.contents();
        for expected in [
            "refused_by=\"the hostname proxy\"",
            "holder=\"the hostname proxy\"",
            "entry=web",
            "port=47080",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }
        drop(hold);
        let after = host_flow_segment(SocketAddrV4::new(LEASE, 41002), host, SYN, 3000, 0);
        assert!(
            reaches_switch(&mut harness, &after).await,
            "the entry opens its port again once the listener lets it go"
        );
    }

    /// A deny-all box that declared a credentialed upstream has its frame to the Box Egress Proxy's
    /// listener forwarded to the switch, where the host-side gate's lane arm decides it. The same
    /// rules drop every other destination unanswered, including other ports and protocols at the
    /// proxy's address and the host alias. Without the declaration the same rules hold the listener
    /// too, because the declaration alone grants the lane. That refusal is this leg's own drop, on
    /// a native host as on a VM-backed one.
    #[tokio::test]
    async fn compiled_egress_carries_the_credentialed_lane() {
        // The address the lane admits is the switch's Box Egress Proxy address, read from the
        // subnet.
        let proxy = SwitchSubnet::default().box_egress_proxy_address();
        assert_eq!(proxy, Ipv4Addr::new(100, 64, 255, 252));
        // Deny-all as `--deny-subnets 0.0.0.0/0` compiles it: one declared dimension that denies
        // every IPv4 destination.
        let deny_all = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: None,
                allow_subnets: None,
                allow_dns_hosts: None,
                deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            }),
            ingress: None,
            credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
            quic443: None,
        };
        let mut harness = spawn_test_relay(&deny_all);

        // The frame to the proxy's listener is forwarded verbatim, whatever the deny-all says about
        // the address. `PROXY_LISTENER_PORT` is the relay's own pin of the port the host-side
        // listener listens on, and the e2e case proves the two agree.
        let listener = egress::PROXY_LISTENER_PORT;
        let to_proxy = egress_tcp_frame(LEASE, proxy, listener);
        harness.box_end.write_all(&to_proxy).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the lane's frame is forwarded")
            .expect("the switch side stays open");
        assert_eq!(
            first, to_proxy,
            "a frame to the proxy's listener is forwarded beside the deny-all"
        );

        // The lane admits the listener, not the address. TCP to another port and UDP to the
        // listener's port are the address's own drop ahead of the rules, so only the ARP sentinel
        // comes through.
        let other_port = egress_tcp_frame(LEASE, proxy, 444);
        let other_proto = udp_frame(LEASE, 40000, proxy, listener);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&other_port).unwrap();
        harness.box_end.write_all(&other_proto).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "the lane holds everything at the proxy's address but the listener"
        );

        // The host alias drops without an answer, so only the ARP sentinel comes through.
        let refused = egress_tcp_frame(LEASE, SwitchSubnet::default().host_alias(), listener);
        harness.box_end.write_all(&refused).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "the deny-all holds everywhere but the proxy's listener"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        set_nonblocking(harness.box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        let read = harness.box_end.read(&mut probe);
        assert!(
            matches!(read, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "a frame the rules refuse is dropped, not reset: got {read:?}"
        );

        // The declaration alone opens the listener. The same deny-all without a lane drops the
        // listener's frame, because the address is held ahead of the rules and the frame never
        // reaches the host gate.
        let unlaned = boxes::BoxPolicy {
            credentialed_upstream: None,
            ..deny_all.clone()
        };
        let mut harness = spawn_test_relay(&unlaned);
        harness.box_end.write_all(&to_proxy).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            first, sentinel,
            "without the declaration the proxy's listener is any other destination"
        );

        // The address is carried for a lane-less box too, so the relay drops at it ahead of the
        // rules: an allow-all box has its frame to another port at the proxy's address dropped, its
        // listener triple included. The two tests that follow cover the counted warning line and
        // the laned pass.
        let allow_all = boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let mut harness = spawn_test_relay(&allow_all);
        harness.box_end.write_all(&other_port).unwrap();
        harness.box_end.write_all(&to_proxy).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "an allow-all box without a lane reaches nothing at the proxy's address, its listener included"
        );
    }

    /// A lane-less allow-all box sending TCP to the proxy's listener port is dropped by the relay
    /// under the lane's rule, named as the host-side gate names it
    /// (`egress-uncredentialed-proxy-destination`). It is counted in one rate-limited warn line per
    /// box per rule per interval, naming the box, the direction, the destination and the protocol.
    /// This leg runs alone on a native host, with no minvmd gate beside it.
    #[tokio::test]
    async fn a_laneless_box_frame_to_the_proxy_listener_is_dropped_and_counted() {
        let capture = crate::test_harness::captured_log();
        let proxy = SwitchSubnet::default().box_egress_proxy_address();
        let listener_port = egress::PROXY_LISTENER_PORT;
        let allow_all = boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let mut harness = spawn_test_relay(&allow_all);

        let to_listener = egress_tcp_frame(LEASE, proxy, listener_port);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&to_listener).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            first, sentinel,
            "a lane-less box's frame to the proxy's listener never reaches the switch"
        );

        // One line under the lane's own rule. On a VM host this is the line the guest-side relay
        // writes, so the host gate beyond the switch has nothing to log: the frame is refused once,
        // at the first gate it meets.
        let logged = capture.contents();
        assert_eq!(
            logged
                .matches("rule_matched=\"egress-uncredentialed-proxy-destination\"")
                .count(),
            1,
            "the lane-less listener drop says one line: {logged}"
        );
        for expected in [
            "network policy violation",
            "session_id=\"100.64.0.9\"",
            "direction=egress",
            &format!("remote_addr={proxy}:{listener_port}"),
            "proto=tcp",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }

        // The drop is silent, not a reset.
        tokio::time::sleep(Duration::from_millis(100)).await;
        set_nonblocking(harness.box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        let read = harness.box_end.read(&mut probe);
        assert!(
            matches!(read, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "a refused frame is dropped, not reset: got {read:?}"
        );
    }

    /// A box that declared the upstream is admitted: the relay forwards the frame verbatim toward
    /// the switch, where a VM host's gate decides it in turn, and nothing is logged against it.
    #[tokio::test]
    async fn a_laned_box_frame_to_the_proxy_listener_passes() {
        let capture = crate::test_harness::captured_log();
        let proxy = SwitchSubnet::default().box_egress_proxy_address();
        let laned = boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
            quic443: None,
        };
        let mut harness = spawn_test_relay(&laned);

        let to_listener = egress_tcp_frame(LEASE, proxy, egress::PROXY_LISTENER_PORT);
        harness.box_end.write_all(&to_listener).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the lane's frame is forwarded")
            .expect("the switch side stays open");
        assert_eq!(
            first, to_listener,
            "a laned box's frame to the proxy's listener is forwarded verbatim"
        );
        assert!(
            !capture.contents().contains("network policy violation"),
            "the lane's own frame is not a violation"
        );
    }

    /// Every drop is logged once per box per rule per minute, so a flood of identical drops says
    /// one line and a different rule is still heard. The line carries the box's address and name,
    /// the direction, the destination and the protocol.
    #[tokio::test]
    async fn egress_drop_logged_rate_limited() {
        let capture = crate::test_harness::captured_log();
        let mut harness = spawn_named_relay_for(
            LEASE,
            Some("drop-1228"),
            Some(&undeclared_destination_egress()),
            |_| {},
        );

        let denied = egress_tcp_frame(LEASE, Ipv4Addr::new(203, 0, 113, 7), 443);
        let sentinel = arp_frame(LEASE);
        for _ in 0..3 {
            harness.box_end.write_all(&denied).unwrap();
        }
        harness.box_end.write_all(&sentinel).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(first, sentinel);

        // `box_id`/`rule_matched` are string fields (rendered quoted),
        // the rest render through `Display`.
        let logged = capture.contents();
        assert_eq!(
            logged
                .matches("rule_matched=\"egress-undeclared-subnet\"")
                .count(),
            1,
            "three identical drops say one line: {logged}"
        );
        for expected in [
            "network policy violation",
            "session_id=\"100.64.0.9\"",
            "box=\"drop-1228\"",
            "direction=egress",
            "remote_addr=203.0.113.7:443",
            "proto=tcp",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }

        // A drop under a different rule is not silenced by the first rule's line. IPv6 has no
        // destination to name and no L4 protocol.
        harness.box_end.write_all(&ipv6_frame()).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel);

        let logged = capture.contents();
        assert_eq!(
            logged.matches("network policy violation").count(),
            2,
            "per-rule keys keep a second rule audible: {logged}"
        );
        for expected in [
            "rule_matched=\"egress-ipv6\"",
            "remote_addr=none",
            "proto=ipv6",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }
    }

    /// A connection the policy declares completes: the frame reaches the switch exactly as sent,
    /// and nothing is logged against it.
    #[tokio::test]
    async fn allowed_egress_succeeds() {
        let capture = crate::test_harness::captured_log();
        let policy = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let mut harness = spawn_test_relay(&policy);

        let allowed = egress_tcp_frame(LEASE, Ipv4Addr::new(10, 1, 2, 3), 80);
        harness.box_end.write_all(&allowed).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the declared frame is forwarded")
            .expect("the switch side stays open");
        assert_eq!(first, allowed, "an allowed frame is forwarded verbatim");
        assert!(
            !capture.contents().contains("network policy violation"),
            "an allowed connection is not a violation"
        );
    }

    /// With only TCP allowed, a UDP datagram is dropped even to a declared subnet and opens no
    /// conntrack window, so its would-be reply is refused inbound too.
    #[tokio::test]
    async fn udp_dropped_when_only_tcp_allowed() {
        let policy = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let mut harness = spawn_test_relay(&policy);
        let peer = Ipv4Addr::new(10, 1, 2, 3);

        // Dropped because only TCP is allowed, though the subnet is declared.
        let udp = udp_frame(LEASE, 40000, peer, 53);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&udp).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(first, sentinel, "the UDP datagram never reached the switch");

        // The dropped datagram opened no conntrack window, so its reply is unsolicited inbound UDP
        // to an undeclared port.
        let reply = udp_frame(peer, 53, LEASE, 40000);
        let mut framed = Vec::with_capacity(2 + reply.len());
        framed.extend_from_slice(&(reply.len() as u16).to_le_bytes());
        framed.extend_from_slice(&reply);
        harness.switch.write_all(&framed).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        set_nonblocking(harness.box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        let read = harness.box_end.read(&mut probe);
        assert!(
            matches!(read, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "a dropped datagram must not open a reply window: got {read:?}"
        );

        let allowed = egress_tcp_frame(LEASE, peer, 80);
        harness.box_end.write_all(&allowed).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the declared TCP frame")
            .expect("the switch side stays open");
        assert_eq!(next, allowed, "TCP to the declared subnet completes");
    }

    /// A SYN to a port the box's ingress declaration does not name is answered with a reset on the
    /// switch side instead of a silent drop, so the peer's `connect` fails at once. The box end
    /// stays silent. A port the declaration names is forwarded.
    #[tokio::test]
    async fn unpublished_port_connection_refused() {
        use crate::net::dns_gate::tests::read_box_frame;

        let capture = crate::test_harness::captured_log();
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: 8080,
                    internal_port: 80,
                    proto: boxes::IpProto::Tcp,
                }],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let mut harness = spawn_test_relay(&policy);

        let syn = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 9999);
        let mut framed = Vec::with_capacity(2 + syn.len());
        framed.extend_from_slice(&(syn.len() as u16).to_le_bytes());
        framed.extend_from_slice(&syn);
        harness.switch.write_all(&framed).await.unwrap();

        // The reset is built from the SYN: tuple swapped, RST|ACK set, and the acknowledgement the
        // kernel's own refusal carries (the SYN's sequence plus one), under a checksum the box's
        // kernel verifies.
        let reset = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("an unpublished port is refused, not timed out")
            .expect("the switch side stays open");
        assert_reset_refuses(&reset, &syn);

        // The box end stays silent: the box's kernel never sees the connection.
        set_nonblocking(harness.box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        let read = harness.box_end.read(&mut probe);
        assert!(
            matches!(read, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "nothing is forwarded to the box: got {read:?}"
        );

        let declared = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 80);
        let mut framed = Vec::with_capacity(2 + declared.len());
        framed.extend_from_slice(&(declared.len() as u16).to_le_bytes());
        framed.extend_from_slice(&declared);
        harness.switch.write_all(&framed).await.unwrap();
        let forwarded = read_box_frame(&harness)
            .await
            .expect("the relay keeps forwarding what it admits");
        assert_eq!(
            forwarded, declared,
            "a declared port is forwarded, refusal or no refusal"
        );

        // The refusal line is the shared format: the rule, the refusing address, the port, the
        // reason, the peer, and the refusals that source's window has seen.
        let logged = capture.contents();
        assert!(
            logged.contains(
                "rule_matched=\"no ingress mapping\" address=100.64.0.9 port=9999 \
                 reason=\"no listener is published for the port\" source=100.64.0.5 refusals=1"
            ),
            "the refusal's audit line, in the one shared format: {logged}"
        );
        // Beside the audit line, the refusal is the ingress violation a proxied request to the same
        // port says.
        assert_eq!(
            logged
                .lines()
                .filter(|line| line.contains("network policy violation")
                    && line.contains("direction=ingress")
                    && line.contains("dst_port=9999"))
                .count(),
            1,
            "a refused connection says one ingress violation line: {logged}"
        );
    }

    /// A revoked ingress port's refusal is logged through the shared emitter on both halves: a
    /// peer's SYN to the revoked port, answered with a reset, and a segment of a flow the gate
    /// holds no tail for (a spoofed one), which writes no reset and must not go quiet either. The
    /// line is written whether or not a reset is.
    #[tokio::test]
    async fn revoked_port_refusal_is_logged() {
        let capture = crate::test_harness::captured_log();
        let policy = declared_ingress_80();
        let mut harness = spawn_test_relay_with(&policy, |gate| {
            gate.revoke_port(80);
        });

        let syn = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 80);
        let mut framed = Vec::with_capacity(2 + syn.len());
        framed.extend_from_slice(&(syn.len() as u16).to_le_bytes());
        framed.extend_from_slice(&syn);
        harness.switch.write_all(&framed).await.unwrap();

        let reset = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("a revoked port is refused at once")
            .expect("the switch side stays open");
        let answered = parse_ipv4_l4(&reset).expect("the reset parses");
        assert_eq!(*answered.src.ip(), LEASE, "the reset speaks for the box");
        assert_eq!(
            answered.src.port(),
            80,
            "for the port whose published ingress was revoked"
        );
        assert_eq!(*answered.dst.ip(), PEER, "addressed to the connecting peer");
        assert_eq!(answered.dst.port(), 40000, "at the port the SYN came from");
        assert_eq!(
            answered.tcp_flags,
            refusal::TCP_RST | refusal::TCP_ACK,
            "RST|ACK: a refusal, not an acceptance"
        );
        assert_eq!(answered.seq, 0, "a refusal to a bare SYN resets from zero");
        assert_eq!(answered.ack, 1, "acknowledging the SYN and its weight");
        assert_tcp_checksum_verifies_on_the_wire(&reset);

        let logged = capture.contents();
        assert!(
            logged.contains(
                "rule_matched=\"revoked ingress port\" address=100.64.0.9 port=80 \
                 reason=\"the port's published ingress was revoked\" source=100.64.0.5 refusals=1"
            ),
            "the answered refusal's audit line, in the one shared format: {logged}"
        );

        // A segment of a flow the gate holds nothing for writes no reset and forwards nothing, and
        // still says its line.
        let spoofed = tcp_segment_with_numbers(ACK, OTHER_PEER, 80, 0xdead_beef, 0xfeed_face);
        let mut framed = Vec::with_capacity(2 + spoofed.len());
        framed.extend_from_slice(&(spoofed.len() as u16).to_le_bytes());
        framed.extend_from_slice(&spoofed);
        harness.switch.write_all(&framed).await.unwrap();
        // Both ends must be silent.
        tokio::time::sleep(Duration::from_millis(100)).await;
        set_nonblocking(harness.box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        let read = harness.box_end.read(&mut probe);
        assert!(
            matches!(read, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "nothing is forwarded to the box: got {read:?}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), read_framed(&mut harness.switch))
                .await
                .is_err(),
            "no reset is built for a flow the gate holds nothing for"
        );
        let logged = capture.contents();
        assert!(
            logged.contains(
                "rule_matched=\"revoked ingress port\" address=100.64.0.9 port=80 \
                 reason=\"the port's published ingress was revoked\" source=100.64.0.6 refusals=1"
            ),
            "a refusal that writes no reset is still the shared audit's — its \
             line is said: {logged}"
        );

        // Four more spoofed segments count silently through the same window, then the window ends
        // in the silence of a source that stopped. The next refusal is spoofed too and writes no
        // reset, so the sweep ahead of its charge says the closed window's count. The path that
        // builds no reset must reach it as much as the one that does.
        let spoofed = tcp_segment_with_numbers(ACK, OTHER_PEER, 80, 0xdead_beef, 0xfeed_face);
        for _ in 0..4 {
            let mut framed = Vec::with_capacity(2 + spoofed.len());
            framed.extend_from_slice(&(spoofed.len() as u16).to_le_bytes());
            framed.extend_from_slice(&spoofed);
            harness.switch.write_all(&framed).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            capture
                .contents()
                .matches("source=100.64.0.6 refusals=")
                .count(),
            1,
            "the window's refusals after its opening line say nothing yet: {}",
            capture.contents()
        );
        tokio::time::sleep(refusal::REFUSAL_WINDOW + Duration::from_millis(100)).await;
        let mut framed = Vec::with_capacity(2 + spoofed.len());
        framed.extend_from_slice(&(spoofed.len() as u16).to_le_bytes());
        framed.extend_from_slice(&spoofed);
        harness.switch.write_all(&framed).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let logged = capture.contents();
        assert!(
            logged.contains(
                "rule_matched=\"revoked ingress port\" address=100.64.0.9 port=80 \
                 reason=\"the port's published ingress was revoked\" source=100.64.0.6 refusals=5"
            ),
            "the window that ended in a spoofed-only silence says its true \
             count, at a refusal that writes no reset: {logged}"
        );
        assert_eq!(
            logged.matches("source=100.64.0.6 refusals=").count(),
            3,
            "the closed window's count, the window's opening line, and the \
             next window's own opening line — one per window, never per \
             refusal: {logged}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), read_framed(&mut harness.switch))
                .await
                .is_err(),
            "no reset is built for a flow the gate holds nothing for"
        );
    }

    /// The native relay leg answers through the shared builder. A refused SYN rides the whole relay
    /// ([`spawn_relay`]), and the reset is read back from the wire and asserted byte-for-byte
    /// against the frame `switch::refusal` assembles and against the independent oracle
    /// [`assert_reset_refuses`], so the leg is proved on the bytes it writes. Both attachment paths
    /// funnel into [`spawn_relay`], so this covers the in-VM loop too. The box end stays silent,
    /// because the gate answers for the box.
    #[tokio::test]
    async fn native_relay_refusal_matches_the_shared_builder() {
        let policy = declared_ingress_80();
        let mut harness = spawn_test_relay(&policy);

        let syn = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 9999);
        let mut framed = Vec::with_capacity(2 + syn.len());
        framed.extend_from_slice(&(syn.len() as u16).to_le_bytes());
        framed.extend_from_slice(&syn);
        harness.switch.write_all(&framed).await.unwrap();

        let reset = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("an unpublished port is refused at once")
            .expect("the switch side stays open");
        let segment = parse_ipv4_l4(&syn).expect("the SYN parses");
        let shared = refusal::refused_tcp_reset(&syn, &segment)
            .expect("the shared builder refuses a bare SYN");
        assert_eq!(
            reset, shared,
            "the relay's reset is the shared builder's, byte for byte"
        );
        assert_reset_refuses(&reset, &syn);
        // The reset is the leg's whole answer.
        set_nonblocking(harness.box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        let read = harness.box_end.read(&mut probe);
        assert!(
            matches!(read, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "nothing is forwarded to the box: got {read:?}"
        );
    }

    /// The in-VM leg's reset for a refused SYN equals the shared builder's frame and is the only
    /// frame the leg writes.
    #[test]
    fn in_vm_gate_refusal_matches_the_shared_builder() {
        let gate = BoxGate::for_box(
            LEASE.to_string(),
            LEASE,
            &declared_ingress_80(),
            SwitchSubnet::default(),
            None,
        );
        let mut resets = gate
            .take_resets()
            .expect("a gate's reset channel is taken exactly once");

        let syn = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 9999);
        let segment = parse_ipv4_l4(&syn).expect("the SYN parses");
        assert!(
            gate.refuse_tcp_segment(&syn, &segment, refusal::UNPUBLISHED_PORT),
            "the gate leg refuses the SYN to the unpublished port"
        );
        let reset = resets
            .try_recv()
            .expect("the gate answers the refused SYN at once");
        assert!(
            resets.try_recv().is_err(),
            "the leg writes exactly one frame for one refused SYN"
        );
        let shared = refusal::refused_tcp_reset(&syn, &segment)
            .expect("the shared builder refuses a bare SYN");
        assert_eq!(
            reset, shared,
            "the gate's reset is the shared builder's, byte for byte"
        );
        assert_reset_refuses(&reset, &syn);
    }

    /// Verifies `frame`'s TCP checksum as the receiving kernel does: the pseudo-header built as
    /// bytes (RFC 793 §3.1) and summed with the segment must fold to `0xffff` (RFC 1071).
    ///
    /// Does not call [`refusal::tcp_checksum`], because a check built on the builder's function
    /// would pass the builder's own byte-order mistake.
    pub(crate) fn assert_tcp_checksum_verifies_on_the_wire(frame: &[u8]) {
        assert_eq!(frame.len(), 14 + 20 + 20, "an Ethernet + IPv4 + TCP frame");
        let mut summed: Vec<u8> = Vec::with_capacity(12 + 20);
        summed.extend_from_slice(&frame[26..30]); // source
        summed.extend_from_slice(&frame[30..34]); // destination
        summed.push(0); // the pseudo-header's reserved byte
        summed.push(frame[23]); // the transport — TCP
        summed.extend_from_slice(&20u16.to_be_bytes()); // the TCP length
        summed.extend_from_slice(&frame[34..54]); // the segment, checksum in place
        let mut sum: u32 = 0;
        for word in summed.as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes(*word));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(
            sum, 0xffff,
            "the checksum folds to 0xffff on the wire — one a receiving kernel \
             verifies, not a reset the peer silently drops: frame {frame:02x?}"
        );
    }

    /// [`refusal::tcp_checksum`] matches the wire definition on a fixed vector. The reset
    /// `100.64.0.9:9999 → 100.64.0.5:40000`, sequence zero, acknowledging a bare SYN, RST|ACK, has
    /// checksum `0x23f2`, computed off-tree from an RFC 1071 sum over the RFC 793 pseudo-header. An
    /// expectation recomputed by the builder would repeat its byte-order mistake.
    #[test]
    fn tcp_checksum_matches_the_wire_definition() {
        let mut segment = [0u8; 20];
        segment[0..2].copy_from_slice(&9999u16.to_be_bytes());
        segment[2..4].copy_from_slice(&40000u16.to_be_bytes());
        segment[4..8].copy_from_slice(&0u32.to_be_bytes()); // sequence zero
        segment[8..12].copy_from_slice(&1u32.to_be_bytes()); // ack: SYN + its weight
        segment[12] = 0x50; // data offset 5
        segment[13] = 0x14; // RST|ACK
        assert_eq!(
            refusal::tcp_checksum(&segment, LEASE, PEER),
            0x23f2,
            "the wire's checksum for this reset, per RFC 793's pseudo-header"
        );
    }

    /// Asserts `reset` refuses `syn`: tuples swapped, RST|ACK, sequence zero, acknowledgement one
    /// (the SYN's sequence plus its flag), and a checksum that verifies on the wire.
    fn assert_reset_refuses(reset: &[u8], syn: &[u8]) {
        assert_eq!(reset.len(), 14 + 20 + 20, "an Ethernet + IPv4 + TCP reset");
        assert_eq!(
            &reset[..6],
            &syn[6..12],
            "the reset goes back to the peer that connected"
        );
        assert_eq!(
            &reset[6..12],
            &syn[..6],
            "from the box's own Ethernet identity"
        );
        assert_eq!(&reset[12..14], &syn[12..14], "EtherType IPv4");
        assert_eq!(reset[14] & 0x0f, 5, "IPv4 IHL 5");
        assert_eq!(reset[23], IPPROTO_TCP, "the refused transport");
        let (src, dst) = (
            Ipv4Addr::new(reset[26], reset[27], reset[28], reset[29]),
            Ipv4Addr::new(reset[30], reset[31], reset[32], reset[33]),
        );
        assert_eq!(src, LEASE, "the box's own address as the source");
        assert_eq!(dst, PEER, "the peer as the destination");
        let (sport, dport) = (
            u16::from_be_bytes([reset[34], reset[35]]),
            u16::from_be_bytes([reset[36], reset[37]]),
        );
        assert_eq!(sport, 9999, "the refused port as the reset's source");
        assert_eq!(dport, 40000, "the peer's port as the reset's destination");
        let (seq, ack) = (
            u32::from_be_bytes([reset[38], reset[39], reset[40], reset[41]]),
            u32::from_be_bytes([reset[42], reset[43], reset[44], reset[45]]),
        );
        assert_eq!(seq, 0, "a refusal to a bare SYN resets from zero");
        assert_eq!(
            ack, 1,
            "the acknowledgement rides the SYN: its sequence plus the SYN flag"
        );
        assert_eq!(reset[46], 0x50, "TCP data offset 5");
        assert_eq!(reset[47], 0x14, "RST|ACK: a refusal, not an acceptance");
        assert_tcp_checksum_verifies_on_the_wire(reset);
    }

    /// [`tcp_frame`] with explicit sequence and acknowledgement numbers.
    fn tcp_segment_with_numbers(
        flags: u8,
        src: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
    ) -> Vec<u8> {
        let mut frame = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, flags, src, dst_port);
        frame[38..42].copy_from_slice(&seq.to_be_bytes());
        frame[42..46].copy_from_slice(&ack.to_be_bytes());
        frame
    }

    /// Ingress mapping host `:8080` to the box's `:80`.
    fn declared_ingress_80() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: 8080,
                    internal_port: 80,
                    proto: boxes::IpProto::Tcp,
                }],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// Asserts `reset` terminates the flow `(PEER, 40000) → (LEASE, 80)` with the gate's tracked
    /// sequence pair (`seq`, `ack`), addressed to the segment's source.
    fn assert_reset_terminates_flow(reset: &[u8], seq: u32, ack: u32) {
        assert_eq!(reset.len(), 14 + 20 + 20, "an Ethernet + IPv4 + TCP reset");
        assert_eq!(
            &reset[12..14],
            &ETHERTYPE_IPV4.to_be_bytes(),
            "EtherType IPv4"
        );
        assert_eq!(reset[23], IPPROTO_TCP, "the refused transport");
        let source = (
            Ipv4Addr::new(reset[26], reset[27], reset[28], reset[29]),
            u16::from_be_bytes([reset[34], reset[35]]),
        );
        let destination = (
            Ipv4Addr::new(reset[30], reset[31], reset[32], reset[33]),
            u16::from_be_bytes([reset[36], reset[37]]),
        );
        assert_eq!(source, (LEASE, 80), "the reset speaks for the box's port");
        assert_eq!(
            destination,
            (PEER, 40000),
            "the reset is addressed to the segment's source"
        );
        assert_eq!(
            u32::from_be_bytes([reset[38], reset[39], reset[40], reset[41]]),
            seq,
            "the reset rides the sequence pair the gate tracked"
        );
        assert_eq!(
            u32::from_be_bytes([reset[42], reset[43], reset[44], reset[45]]),
            ack,
            "the reset acknowledges what the gate tracked"
        );
        assert_eq!(reset[47], 0x14, "RST|ACK: a termination");
        assert_tcp_checksum_verifies_on_the_wire(reset);
    }

    /// Asserts `reset` is the revocation's reset written into the tap toward the box: the tuples
    /// stay as `observed`'s, and it carries the peer's next sequence `seq` and acknowledgement
    /// `ack`.
    fn assert_reset_toward_box_terminates_flow(reset: &[u8], observed: &[u8], seq: u32, ack: u32) {
        assert_eq!(reset.len(), 14 + 20 + 20, "an Ethernet + IPv4 + TCP reset");
        assert_eq!(&reset[..6], &observed[..6], "still to the box's own MAC");
        assert_eq!(&reset[6..12], &observed[6..12], "still from the peer's MAC");
        assert_eq!(
            &reset[12..14],
            &ETHERTYPE_IPV4.to_be_bytes(),
            "EtherType IPv4"
        );
        assert_eq!(reset[23], IPPROTO_TCP, "the refused transport");
        let source = (
            Ipv4Addr::new(reset[26], reset[27], reset[28], reset[29]),
            u16::from_be_bytes([reset[34], reset[35]]),
        );
        let destination = (
            Ipv4Addr::new(reset[30], reset[31], reset[32], reset[33]),
            u16::from_be_bytes([reset[36], reset[37]]),
        );
        assert_eq!(
            source,
            (PEER, 40000),
            "the reset arrives speaking for the peer"
        );
        assert_eq!(
            destination,
            (LEASE, 80),
            "addressed to the box's own port, into the tap"
        );
        assert_eq!(
            u32::from_be_bytes([reset[38], reset[39], reset[40], reset[41]]),
            seq,
            "at the peer's next sequence, the one the box is windowed to receive"
        );
        assert_eq!(
            u32::from_be_bytes([reset[42], reset[43], reset[44], reset[45]]),
            ack,
            "acknowledging what the peer last acknowledged"
        );
        assert_eq!(reset[47], 0x14, "RST|ACK: a termination");
        assert_tcp_checksum_verifies_on_the_wire(reset);
    }

    /// A refused SYN to an unpublished port logs one `network policy violation` line per box, rule
    /// and window, beside the refusal audit's line. A revoked port's refusal logs none.
    #[test]
    fn direct_unpublished_port_logs_policy_violation() {
        let capture = crate::test_harness::CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let gate = BoxGate::for_box(
            LEASE.to_string(),
            LEASE,
            &declared_ingress_80(),
            SwitchSubnet::default(),
            None,
        );
        let _resets = gate.take_resets().expect("the reset channel is taken once");

        let syn = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 9999);
        let syn_pkt = parse_ipv4_l4(&syn).expect("the SYN parses");
        assert!(gate.refuse_tcp_segment(&syn, &syn_pkt, refusal::UNPUBLISHED_PORT));

        let logged = capture.contents();
        let violations: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("network policy violation"))
            .collect();
        assert_eq!(violations.len(), 1, "one violation line: {logged}");
        for expected in [
            "session_id=\"100.64.0.9\"",
            "direction=ingress",
            "remote_addr=100.64.0.5:",
            "proto=tcp",
            "dst_port=9999",
            "rule_matched=\"no ingress mapping\"",
        ] {
            assert!(
                violations[0].contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }
        assert!(
            logged.contains("reason=\"no listener is published for the port\""),
            "the refusal audit's line still stands beside it: {logged}"
        );

        let again = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 9998);
        let again_pkt = parse_ipv4_l4(&again).expect("the SYN parses");
        gate.refuse_tcp_segment(&again, &again_pkt, refusal::UNPUBLISHED_PORT);
        assert_eq!(
            capture
                .contents()
                .matches("network policy violation")
                .count(),
            1,
            "one line per box, rule and window: {}",
            capture.contents()
        );

        gate.revoke_port(80);
        let revoked = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 80);
        let revoked_pkt = parse_ipv4_l4(&revoked).expect("the SYN parses");
        gate.refuse_tcp_segment(&revoked, &revoked_pkt, refusal::REVOKED_PORT);
        assert_eq!(
            capture
                .contents()
                .matches("network policy violation")
                .count(),
            1,
            "a revoked port's refusal says no violation line: {}",
            capture.contents()
        );
    }

    /// A bare SYN is refused with RST|ACK from sequence zero. A flow the gate ended is reset from
    /// the sequence pair it tracked. A segment of a flow the gate holds nothing for gets no reset,
    /// because its numbers are only the sender's claim.
    #[test]
    fn refused_resets_carry_the_two_shapes_and_only_held_flows() {
        let gate = BoxGate::for_box(
            LEASE.to_string(),
            LEASE,
            &declared_ingress_80(),
            SwitchSubnet::default(),
            None,
        );
        let mut resets = gate
            .take_resets()
            .expect("a gate's reset channel is taken exactly once");
        let mut box_resets = gate
            .take_box_resets()
            .expect("a gate's box-directed reset channel is taken exactly once");

        let syn = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 9999);
        let syn_pkt = parse_ipv4_l4(&syn).expect("the SYN parses");
        assert!(gate.refuse_tcp_segment(&syn, &syn_pkt, refusal::UNPUBLISHED_PORT));
        let refused = resets
            .try_recv()
            .expect("the refused SYN is answered at once");
        assert_reset_refuses(&refused, &syn);

        let established = tcp_segment_with_numbers(ACK, PEER, 80, 1001, 5001);
        let established_pkt = parse_ipv4_l4(&established).expect("the segment parses");
        gate.record_inbound(&established_pkt, &established);

        assert_eq!(gate.revoke_port(80), 1, "the recorded flow is terminated");
        let terminated = resets
            .try_recv()
            .expect("the revocation answers the flow it held");
        assert_reset_terminates_flow(&terminated, 5001, 1001);
        let toward_box = box_resets
            .try_recv()
            .expect("the revocation ends the box's half too");
        assert_reset_toward_box_terminates_flow(&toward_box, &established, 1001, 5001);

        let straggler = tcp_segment_with_numbers(ACK, PEER, 80, 2001, 6001);
        let straggler_pkt = parse_ipv4_l4(&straggler).expect("the straggler parses");
        assert!(gate.refuse_tcp_segment(&straggler, &straggler_pkt, refusal::REVOKED_PORT));
        let healed = resets
            .try_recv()
            .expect("the ended connection's straggler is answered");
        assert_eq!(
            healed, terminated,
            "the self-healing reset rides the tracked tail, never the straggler's numbers"
        );
        assert!(
            box_resets.try_recv().is_err(),
            "the box's half was ended once, by the revocation: a straggler heals \
             toward the peer only"
        );

        let spoofed = tcp_segment_with_numbers(ACK, OTHER_PEER, 80, 0xdead_beef, 0xfeed_face);
        let spoofed_pkt = parse_ipv4_l4(&spoofed).expect("the segment parses");
        assert!(!gate.refuse_tcp_segment(&spoofed, &spoofed_pkt, refusal::REVOKED_PORT));
        assert!(
            resets.try_recv().is_err(),
            "no reset is built for a flow the gate holds nothing for"
        );
    }

    /// A reset is never answered with a reset (RFC 793), and such stragglers charge no refusal
    /// budget.
    #[test]
    fn a_reset_is_never_answered_with_a_reset_and_spends_no_budget() {
        let capture = crate::test_harness::captured_log();
        let gate = BoxGate::for_box(
            LEASE.to_string(),
            LEASE,
            &declared_ingress_80(),
            SwitchSubnet::default(),
            None,
        );
        let mut resets = gate
            .take_resets()
            .expect("a gate's reset channel is taken exactly once");
        let mut box_resets = gate
            .take_box_resets()
            .expect("a gate's box-directed reset channel is taken exactly once");

        let established = tcp_segment_with_numbers(ACK, PEER, 80, 1001, 5001);
        let established_pkt = parse_ipv4_l4(&established).expect("the segment parses");
        gate.record_inbound(&established_pkt, &established);
        assert_eq!(gate.revoke_port(80), 1, "the recorded flow is terminated");
        let _ = resets.try_recv();
        let _ = box_resets.try_recv();

        let straggler = tcp_segment_with_numbers(RST | ACK, PEER, 80, 1001, 5001);
        let straggler_pkt = parse_ipv4_l4(&straggler).expect("the reset parses");
        assert!(
            !gate.refuse_tcp_segment(&straggler, &straggler_pkt, refusal::REVOKED_PORT),
            "a reset is never answered with a reset"
        );
        assert!(
            resets.try_recv().is_err(),
            "the reset gets no reply on the switch side"
        );
        assert!(box_resets.try_recv().is_err(), "and none toward the box");

        for seq in 0..refusal::REFUSALS_PER_WINDOW + 8 {
            let flood = tcp_segment_with_numbers(RST | ACK, PEER, 80, 1001 + seq, 5001);
            let flood_pkt = parse_ipv4_l4(&flood).expect("the reset parses");
            assert!(!gate.refuse_tcp_segment(&flood, &flood_pkt, refusal::REVOKED_PORT));
        }
        assert!(
            resets.try_recv().is_err(),
            "not one of the resets was answered"
        );
        let syn = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 9999);
        let syn_pkt = parse_ipv4_l4(&syn).expect("the SYN parses");
        assert!(
            gate.refuse_tcp_segment(&syn, &syn_pkt, refusal::UNPUBLISHED_PORT),
            "the resets charged no quota: the source is still answered"
        );
        assert!(
            resets.try_recv().is_ok(),
            "the SYN's refusal is the reset it was owed"
        );
        assert!(
            !capture
                .contents()
                .contains(&format!("refusals={}", refusal::REFUSALS_PER_WINDOW)),
            "no refusals of the resets were ever counted against the source: {}",
            capture.contents()
        );
    }

    /// A gate whose reset writer is not draining drops sends past the channel's capacity instead of
    /// queueing or blocking.
    #[test]
    fn the_reset_channel_is_bounded_and_the_excess_is_dropped() {
        let gate = BoxGate::for_box(
            LEASE.to_string(),
            LEASE,
            &declared_ingress_80(),
            SwitchSubnet::default(),
            None,
        );
        let mut resets = gate
            .take_resets()
            .expect("a gate's reset channel is taken exactly once");

        for _ in 0..RESET_CHANNEL_CAPACITY + 32 {
            gate.send_reset(vec![0u8; 54]);
        }
        let mut held = 0;
        while resets.try_recv().is_ok() {
            held += 1;
        }
        assert_eq!(
            held, RESET_CHANNEL_CAPACITY,
            "the channel holds its bound and drops the rest"
        );
    }

    /// The gate's refusal audit gives each source its own window quota. A flooder past its quota is
    /// suppressed while a second source is still answered, and each window logs one line carrying
    /// its refusal count.
    #[test]
    fn the_shared_quota_spends_per_source_and_says_the_windows_count() {
        let capture = crate::test_harness::captured_log();
        let mut gate = BoxGate::for_box(
            LEASE.to_string(),
            LEASE,
            &declared_ingress_80(),
            SwitchSubnet::default(),
            None,
        );
        gate.refusals =
            refusal::RefusalEmitter::new(refusal::REFUSAL_ROWS, 4, Duration::from_millis(50));
        let mut resets = gate
            .take_resets()
            .expect("a gate's reset channel is taken exactly once");

        let refused_syn = |gate: &BoxGate, src: Ipv4Addr| {
            let frame = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, src, 9999);
            let pkt = parse_ipv4_l4(&frame).expect("the SYN parses");
            gate.refuse_tcp_segment(&frame, &pkt, refusal::UNPUBLISHED_PORT)
        };

        let mut answered = 0;
        for _ in 0..4 {
            if refused_syn(&gate, PEER) {
                answered += 1;
                assert!(resets.try_recv().is_ok(), "an answered refusal is queued");
            }
        }
        assert_eq!(answered, 4, "the window opens with its whole quota");
        for _ in 0..4 {
            assert!(
                !refused_syn(&gate, PEER),
                "the flooder has spent its window's quota"
            );
            assert!(
                resets.try_recv().is_err(),
                "a suppressed refusal writes nothing"
            );
        }
        assert_eq!(
            capture
                .contents()
                .matches("source=100.64.0.5 refusals=")
                .count(),
            1,
            "the window's one line so far, at its first refusal: {}",
            capture.contents()
        );
        assert_eq!(
            capture
                .contents()
                .matches("source=100.64.0.5 refusals=1")
                .count(),
            1,
            "the opening refusal's line: {}",
            capture.contents()
        );

        assert!(refused_syn(&gate, OTHER_PEER), "the flooder degrades alone");
        assert!(resets.try_recv().is_ok(), "the sibling's refusal is queued");
        assert_eq!(
            capture
                .contents()
                .matches("source=100.64.0.6 refusals=1")
                .count(),
            1,
            "the sibling's own line, in the same window: {}",
            capture.contents()
        );

        std::thread::sleep(Duration::from_millis(60));
        assert!(
            refused_syn(&gate, PEER),
            "a new window opens the flooder's quota again"
        );
        assert!(resets.try_recv().is_ok());
        assert_eq!(
            capture
                .contents()
                .matches("source=100.64.0.5 refusals=8")
                .count(),
            1,
            "the rolled window's line carries the refusals it saw: {}",
            capture.contents()
        );
        assert_eq!(
            capture
                .contents()
                .matches("source=100.64.0.5 refusals=1")
                .count(),
            2,
            "each of the two windows opens with its own count, never the \
             closed one's: {}",
            capture.contents()
        );
        assert_eq!(
            capture
                .contents()
                .matches("source=100.64.0.5 refusals=")
                .count(),
            3,
            "the flooder's lines are the window's, not the refusals': {}",
            capture.contents()
        );
    }

    /// A peer flooding unpublished ports is answered until its window's quota is spent, while
    /// another peer is still refused at once. The flood's window logs one line.
    #[tokio::test]
    async fn refused_resets_are_budgeted_per_source() {
        let capture = crate::test_harness::captured_log();
        let mut harness = spawn_test_relay(&declared_ingress_80());

        let flood = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, PEER, 9999);
        let other = tcp_frame(ETHERTYPE_IPV4, IPPROTO_TCP, SYN, OTHER_PEER, 9999);
        let mut framed =
            Vec::with_capacity((2 + flood.len()) * (refusal::REFUSALS_PER_WINDOW as usize + 4));
        for _ in 0..refusal::REFUSALS_PER_WINDOW + 3 {
            framed.extend_from_slice(&(flood.len() as u16).to_le_bytes());
            framed.extend_from_slice(&flood);
        }
        framed.extend_from_slice(&(other.len() as u16).to_le_bytes());
        framed.extend_from_slice(&other);
        harness.switch.write_all(&framed).await.unwrap();

        // The flood's answers precede the second peer's reset on the wire.
        let mut flood_resets = 0usize;
        let mut other_reset = None;
        for _ in 0..refusal::REFUSALS_PER_WINDOW + 8 {
            let frame =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("the relay answers within the test's bound")
                    .expect("the switch side stays open");
            let destination = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
            if destination == PEER {
                flood_resets += 1;
            } else if destination == OTHER_PEER {
                other_reset = Some(frame);
                break;
            }
        }
        assert!(
            other_reset.is_some(),
            "another peer's refused connection is still answered behind the flood"
        );
        assert_eq!(
            flood_resets,
            refusal::REFUSALS_PER_WINDOW as usize,
            "the flooder spent exactly its window's quota, then degraded to a timeout"
        );
        assert_eq!(
            capture
                .contents()
                .matches("source=100.64.0.5 refusals=1\n")
                .count(),
            1,
            "the flood's window says its one line, at the first refusal: {}",
            capture.contents()
        );
        assert_eq!(
            capture
                .contents()
                .matches("source=100.64.0.5 refusals=")
                .count(),
            1,
            "and no second one while the window stands — the flood's \
             refusals count, they do not speak: {}",
            capture.contents()
        );
    }

    /// Source box that is denied: TCP declared, no subnets. Resolving a zone name grants it no
    /// reach.
    fn zone_source_egress() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// Source box whose `allow_subnets` names the target's lease as a CIDR entry.
    fn zone_declared_egress() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(vec![format!("{ZONE_TARGET}/32")]),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// Target box publishing one TCP port, so its ingress gate refuses every other port.
    fn zone_target_policy() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: None,
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: ZONE_TARGET_PORT,
                    internal_port: ZONE_TARGET_PORT,
                    proto: boxes::IpProto::Tcp,
                }],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// Leases for the box-zone proofs, used by no other proof because [`LIVE_GATES`] is
    /// process-wide.
    const ZONE_SOURCE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
    const ZONE_DECLARED: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 12);
    const ZONE_TARGET: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 11);
    const ZONE_TARGET_PORT: u16 = 8080;

    /// A box-zone connection is decided at the target's relay on the SYN, against the target's
    /// ingress gate and the source's egress verdict. The source's half is its declared subnets
    /// alone, so a CIDR entry for the target's lease allows it and a zone-name resolution does not.
    /// Each decision logs one debug line, and each refusal also logs a warn line through the shared
    /// limiter.
    #[tokio::test]
    async fn box_zone_connection_enforced_at_connect() {
        use crate::net::dns_gate::tests::{
            RESOLVER, dns_query, dns_response, read_box_frame, udp_payload_frame, wire_frame,
        };
        use hickory_proto::rr::RecordType;

        // Read at DEBUG: the harness's global capture reads at INFO and would not see the decision
        // line.
        let capture = crate::test_harness::CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        // Both relays must be live, because each caller's gate is looked up by lease in
        // [`LIVE_GATES`].
        let mut declared = spawn_relay_for(ZONE_DECLARED, Some(&zone_declared_egress()), |_| {});
        let mut source = spawn_relay_for(ZONE_SOURCE, Some(&zone_source_egress()), |_| {});
        let mut target = spawn_relay_for(ZONE_TARGET, Some(&zone_target_policy()), |_| {});
        // Whatever reaches the target's box end before the ARP sentinel is everything the relay
        // admitted.
        let connect =
            |src: Ipv4Addr, port: u16| egress_tcp_segment(src, 40000, ZONE_TARGET, port, SYN);
        let sentinel = arp_frame(ZONE_SOURCE);

        let allowed = connect(ZONE_DECLARED, ZONE_TARGET_PORT);
        declared.box_end.write_all(&allowed).unwrap();
        let forwarded =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut declared.switch))
                .await
                .expect("the declared caller's own leg forwards the SYN")
                .expect("the switch side stays open");
        assert_eq!(
            forwarded, allowed,
            "the CIDR entry carries the connection out of the caller's own box"
        );
        target
            .switch
            .write_all(&wire_frame(&allowed))
            .await
            .unwrap();
        let reached = read_box_frame(&target)
            .await
            .expect("both halves allow: the SYN reaches the target box");
        assert_eq!(
            reached, allowed,
            "a connection both boxes' rules allow reaches the target box"
        );
        let logged = capture.contents();
        for expected in [
            "box-zone connection decided at connect",
            "source=100.64.0.12",
            "target=100.64.0.11",
            "source_pass=true",
            "target_pass=true",
            "port=8080",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }
        assert_eq!(
            logged.matches("network policy violation").count(),
            0,
            "an allowed box-zone connection is not a violation: {logged}"
        );

        let query = udp_payload_frame(
            ZONE_SOURCE,
            40000,
            RESOLVER,
            53,
            &dns_query("box-b.min.internal.", RecordType::A),
        );
        source.box_end.write_all(&query).unwrap();
        let forwarded_query =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut source.switch))
                .await
                .expect("the query is forwarded")
                .expect("the switch side stays open");
        assert_eq!(
            forwarded_query, query,
            "a zone name needs no allowlist entry"
        );
        let response = udp_payload_frame(
            RESOLVER,
            53,
            ZONE_SOURCE,
            40000,
            &dns_response("box-b.min.internal.", &[ZONE_TARGET]),
        );
        source
            .switch
            .write_all(&wire_frame(&response))
            .await
            .unwrap();
        let passed = read_box_frame(&source)
            .await
            .expect("the reply itself passes through");
        assert_eq!(passed, response, "resolution is honest, reach is governed");

        // The source's half is decided first, so a refused connection never reaches the target's
        // ingress gate.
        let refused = connect(ZONE_SOURCE, ZONE_TARGET_PORT);
        target
            .switch
            .write_all(&wire_frame(&refused))
            .await
            .unwrap();
        target
            .switch
            .write_all(&wire_frame(&sentinel))
            .await
            .unwrap();
        let reached = read_box_frame(&target)
            .await
            .expect("the relay keeps admitting what its rules allow");
        assert_eq!(
            reached, sentinel,
            "a connection the source's rules refuse never reaches the target box"
        );
        // One refusal is one line through the source's limiter, whichever leg says it.
        let logged = capture.contents();
        for expected in [
            "source=100.64.0.10",
            "target=100.64.0.11",
            "source_pass=false",
            "target_pass=true",
            "port=8080",
            "network policy violation",
            "session_id=\"100.64.0.10\"",
            "direction=egress",
            "remote_addr=100.64.0.11:8080",
            "rule_matched=\"egress-undeclared-subnet\"",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }

        source.box_end.write_all(&refused).unwrap();
        source.box_end.write_all(&sentinel).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut source.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(
            out, sentinel,
            "the source's own leg refuses the connection its rules deny"
        );
        assert_eq!(
            capture
                .contents()
                .matches("network policy violation")
                .count(),
            1,
            "one refusal is one line, whichever leg said it: {}",
            capture.contents()
        );

        let undeclared = connect(ZONE_DECLARED, 9999);
        target
            .switch
            .write_all(&wire_frame(&undeclared))
            .await
            .unwrap();
        target
            .switch
            .write_all(&wire_frame(&sentinel))
            .await
            .unwrap();
        let next = read_box_frame(&target)
            .await
            .expect("the relay keeps admitting what its rules allow");
        assert_eq!(
            next, sentinel,
            "an undeclared port is refused, source's half or no source's half"
        );
        let logged = capture.contents();
        for expected in [
            "source_pass=true",
            "target_pass=false",
            "port=9999",
            "rule_matched=\"no ingress mapping\" address=100.64.0.11 port=9999",
            "reason=\"no listener is published for the port\"",
            "source=100.64.0.12 refusals=1",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }

        // A source that is not a live box has no gate, so only the target's ingress decides.
        let fabric = egress_tcp_segment(RESOLVER, 53, ZONE_TARGET, ZONE_TARGET_PORT, SYN);
        target.switch.write_all(&wire_frame(&fabric)).await.unwrap();
        let last = read_box_frame(&target)
            .await
            .expect("the target's own ingress decides fabric traffic");
        assert_eq!(last, fabric);
        let logged = capture.contents();
        assert_eq!(
            logged
                .matches("box-zone connection decided at connect")
                .count(),
            3,
            "one debug line per box-zone connection, and none for the fabric's: {logged}"
        );
        assert_eq!(
            logged.matches("network policy violation").count(),
            2,
            "the connect-time refusal and the ingress refusal each say one: {logged}"
        );
        assert_eq!(
            logged
                .lines()
                .filter(|line| line.contains("network policy violation")
                    && line.contains("direction=ingress")
                    && line.contains("dst_port=9999"))
                .count(),
            1,
            "the unpublished port's refusal is an ingress violation: {logged}"
        );
        assert_eq!(
            logged.matches("address=100.64.0.11 port=9999").count(),
            1,
            "the target's ingress refusal says the shared audit's line: {logged}"
        );
    }

    /// A source box with TCP declared, no subnet, and `allow_dns_hosts` naming `names`, plus
    /// `subnets` when a proof needs the CIDR fall-through.
    fn zone_named_egress(names: &[&str], subnets: Vec<String>) -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(subnets),
                allow_dns_hosts: Some(names.iter().map(|name| (*name).to_string()).collect()),
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// Sends a bare SYN from the box behind `source` and returns the frame
    /// its own leg forwards to the switch, or the sentinel when the leg
    /// refuses the SYN.
    async fn source_leg_out(source: &mut RelayHarness, syn: &[u8], sentinel: &[u8]) -> Vec<u8> {
        source.box_end.write_all(syn).unwrap();
        source.box_end.write_all(sentinel).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut source.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        if out != sentinel {
            // Drain the sentinel behind a forwarded SYN.
            let _ =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut source.switch)).await;
        }
        out
    }

    /// A box whose `allow_dns_hosts` names another box's zone name reaches that box's lease with no
    /// lookup first, and the target's ingress still refuses unpublished ports. A restarted target
    /// under the same name is still reached.
    #[tokio::test]
    async fn zone_name_in_allow_dns_hosts_admits_the_named_box() {
        use crate::net::dns_gate::tests::{read_box_frame, wire_frame};
        const SOURCE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 40);
        const TARGET: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 41);
        let mut source = spawn_named_relay_for(
            SOURCE,
            Some("box-a"),
            Some(&zone_named_egress(&["Box-B.min.internal."], Vec::new())),
            |_| {},
        );
        let mut target =
            spawn_named_relay_for(TARGET, Some("Box-B"), Some(&zone_target_policy()), |_| {});
        let sentinel = arp_frame(SOURCE);

        let syn = egress_tcp_segment(SOURCE, 40001, TARGET, ZONE_TARGET_PORT, SYN);
        let forwarded = source_leg_out(&mut source, &syn, &sentinel).await;
        assert_eq!(
            forwarded, syn,
            "the listed name carries the flow out of the source box"
        );

        target.switch.write_all(&wire_frame(&syn)).await.unwrap();
        let reached = read_box_frame(&target)
            .await
            .expect("the SYN reaches the target box");
        assert_eq!(reached, syn, "the named box is reached under its ingress");

        let unpublished = egress_tcp_segment(SOURCE, 40002, TARGET, 9999, SYN);
        let forwarded = source_leg_out(&mut source, &unpublished, &sentinel).await;
        assert_eq!(
            forwarded, unpublished,
            "the name admits the source's half at any port"
        );
        target
            .switch
            .write_all(&wire_frame(&unpublished))
            .await
            .unwrap();
        target
            .switch
            .write_all(&wire_frame(&sentinel))
            .await
            .unwrap();
        let next = read_box_frame(&target)
            .await
            .expect("the relay keeps deciding");
        assert_eq!(
            next, sentinel,
            "the target's ingress still refuses an unpublished port"
        );

        drop(target);
        let target =
            spawn_named_relay_for(TARGET, Some("box-b"), Some(&zone_target_policy()), |_| {});
        let again = egress_tcp_segment(SOURCE, 40003, TARGET, ZONE_TARGET_PORT, SYN);
        let forwarded = source_leg_out(&mut source, &again, &sentinel).await;
        assert_eq!(
            forwarded, again,
            "the name still admits the box after its relay starts again"
        );
        let mut target = target;
        target.switch.write_all(&wire_frame(&again)).await.unwrap();
        let reached = read_box_frame(&target)
            .await
            .expect("the SYN reaches the restarted box");
        assert_eq!(reached, again, "the restarted box is reached by its name");
    }

    /// A box whose `allow_dns_hosts` names an ungated target reaches its lease. A relay with no
    /// name, a task launch's, cannot be named, so a SYN to it is still dropped. A dead relay's
    /// lease answers no name.
    #[tokio::test]
    async fn zone_name_in_allow_dns_hosts_admits_an_ungated_named_box() {
        use crate::net::dns_gate::tests::{read_box_frame, wire_frame};
        const SOURCE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 48);
        const TARGET: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 49);
        const TASK: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 50);
        let mut source = spawn_named_relay_for(
            SOURCE,
            Some("box-a4"),
            Some(&zone_named_egress(&["Box-U.min.internal."], Vec::new())),
            |_| {},
        );
        let mut target = spawn_named_relay_for(TARGET, Some("box-u"), None, |_| {});
        assert!(target.gate.is_none(), "the target box has no policy");
        let gate = source.gate.clone().expect("the source relay is gated");
        let sentinel = arp_frame(SOURCE);

        assert_eq!(gate.box_name_verdict(TARGET), Some(Ok(())));
        let syn = egress_tcp_segment(SOURCE, 40011, TARGET, ZONE_TARGET_PORT, SYN);
        let forwarded = source_leg_out(&mut source, &syn, &sentinel).await;
        assert_eq!(
            forwarded, syn,
            "the listed name carries the flow out of the source box"
        );
        target.switch.write_all(&wire_frame(&syn)).await.unwrap();
        let reached = read_box_frame(&target)
            .await
            .expect("the SYN reaches the ungated target box");
        assert_eq!(reached, syn, "the named ungated box is reached");

        let _task = spawn_relay_for(TASK, None, |_| {});
        assert_eq!(gate.box_name_verdict(TASK), None);
        let to_task = egress_tcp_segment(SOURCE, 40012, TASK, ZONE_TARGET_PORT, SYN);
        let forwarded = source_leg_out(&mut source, &to_task, &sentinel).await;
        assert_eq!(forwarded, sentinel, "a box with no name is not reached");

        drop(target);
        assert_eq!(
            gate.box_name_verdict(TARGET),
            None,
            "a dead relay's lease answers no name"
        );
    }

    /// The hostname proxy applies the caller's name rule as the relay does for direct connections.
    /// `box-n` is reached under its ingress, and `box-n-2`, which the list does not name, is
    /// refused under `box-name`.
    #[tokio::test]
    async fn proxied_request_admits_a_box_named_in_allow_dns_hosts() {
        const CALLER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 45);
        const NAMED: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 46);
        const INSTANCE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 47);
        let caller_policy = zone_named_egress(&["box-n.min.internal"], Vec::new());
        let caller_relay =
            spawn_named_relay_for(CALLER, Some("box-p"), Some(&caller_policy), |_| {});
        let _named =
            spawn_named_relay_for(NAMED, Some("box-n"), Some(&zone_target_policy()), |_| {});
        let _instance = spawn_named_relay_for(
            INSTANCE,
            Some("box-n-2"),
            Some(&zone_target_policy()),
            |_| {},
        );

        let id = boxes::BoxId::parse_str("00000000-0000-0000-0000-000000000163").unwrap();
        let mut registry = crate::net::dns::HostnameRegistry::new("dev", true);
        registry.register_caller(id, "box-p", &caller_policy, SwitchSubnet::default(), None);
        registry.report_own_address(id, "box-p", CALLER, std::collections::BTreeMap::new());
        let caller = registry
            .caller_at(CALLER)
            .expect("the caller holds its lease");
        let ports = std::collections::BTreeMap::from([(ZONE_TARGET_PORT, ZONE_TARGET_PORT)]);
        let gate = caller_relay
            .gate
            .as_ref()
            .expect("the caller's relay is gated");

        assert!(matches!(
            direct_connection_refusal(&gate.shared, NAMED, ZONE_TARGET_PORT),
            Some(SharedRefusal {
                reason: DropReason::UndeclaredSubnet { .. },
                ..
            })
        ));
        assert_eq!(gate.box_name_verdict(NAMED), Some(Ok(())));
        let named = crate::net::dns::Route::lease("box-n", NAMED, ports.clone());
        assert_eq!(
            proxied_request_verdict(Some(&caller), &named, ZONE_TARGET_PORT),
            ProxiedRequest::Forward(SocketAddr::new(NAMED.into(), ZONE_TARGET_PORT)),
            "the proxy admits the named box as the relay does"
        );
        assert!(matches!(
            proxied_request_verdict(Some(&caller), &named, 9999),
            ProxiedRequest::Refused(Refusal {
                rule: NO_INGRESS_MAPPING_RULE,
                ..
            })
        ));

        assert_eq!(
            gate.box_name_verdict(INSTANCE),
            Some(Err("box-n-2.min.internal".to_string()))
        );
        let instance = crate::net::dns::Route::lease("box-n-2", INSTANCE, ports);
        assert_eq!(
            proxied_request_verdict(Some(&caller), &instance, ZONE_TARGET_PORT),
            ProxiedRequest::Refused(Refusal {
                rule: BOX_NAME_RULE,
                direction: Direction::Egress,
                other: Some(SocketAddr::V4(SocketAddrV4::new(
                    INSTANCE,
                    ZONE_TARGET_PORT
                ))),
            }),
            "the proxy refuses the parallel instance as the relay does"
        );
    }

    /// A box that names `box-c` does not reach the parallel instance `box-c-2`: its own leg and the
    /// instance's relay both refuse, naming the rule `box-name`. A box whose `allow_subnets` covers
    /// the instance's lease still reaches it.
    #[tokio::test]
    async fn zone_name_rule_does_not_cover_a_parallel_instance() {
        use crate::net::dns_gate::tests::{read_box_frame, wire_frame};
        const SOURCE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 42);
        const COVERED: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 43);
        const INSTANCE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 44);
        let capture = crate::test_harness::CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let mut source = spawn_named_relay_for(
            SOURCE,
            Some("box-a2"),
            Some(&zone_named_egress(&["box-c.min.internal"], Vec::new())),
            |_| {},
        );
        let mut covered = spawn_named_relay_for(
            COVERED,
            Some("box-a3"),
            Some(&zone_named_egress(
                &["box-c.min.internal"],
                vec![format!("{INSTANCE}/32")],
            )),
            |_| {},
        );
        let mut instance = spawn_named_relay_for(
            INSTANCE,
            Some("box-c-2"),
            Some(&zone_target_policy()),
            |_| {},
        );
        let sentinel = arp_frame(SOURCE);

        let syn = egress_tcp_segment(SOURCE, 40000, INSTANCE, ZONE_TARGET_PORT, SYN);
        source.box_end.write_all(&syn).unwrap();
        source.box_end.write_all(&sentinel).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut source.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(
            out, sentinel,
            "a parallel instance the list does not name is refused"
        );
        let logged = capture.contents();
        for expected in [
            "network policy violation",
            "session_id=100.64.0.42",
            "remote_addr=100.64.0.44:8080",
            "target=\"box-c-2.min.internal\"",
            "rule_matched=\"box-name\"",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }

        instance.switch.write_all(&wire_frame(&syn)).await.unwrap();
        instance
            .switch
            .write_all(&wire_frame(&sentinel))
            .await
            .unwrap();
        let reached = read_box_frame(&instance)
            .await
            .expect("the relay keeps deciding");
        assert_eq!(
            reached, sentinel,
            "the instance's relay refuses the source's half"
        );

        let allowed = egress_tcp_segment(COVERED, 40000, INSTANCE, ZONE_TARGET_PORT, SYN);
        covered.box_end.write_all(&allowed).unwrap();
        let forwarded =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut covered.switch))
                .await
                .expect("the covered box's leg forwards the SYN")
                .expect("the switch side stays open");
        assert_eq!(
            forwarded, allowed,
            "allow_subnets covers the instance's lease"
        );
        instance
            .switch
            .write_all(&wire_frame(&allowed))
            .await
            .unwrap();
        let reached = read_box_frame(&instance)
            .await
            .expect("the SYN reaches the instance");
        assert_eq!(
            reached, allowed,
            "the covered box reaches the instance under its ingress"
        );
    }

    #[test]
    fn frame_header_is_little_endian_length() {
        // The HyperKit framing the relay emits: a 2-byte LE length prefix.
        assert_eq!((1u16).to_le_bytes(), [0x01, 0x00]);
        assert_eq!((1514u16).to_le_bytes(), [0xea, 0x05]);
        assert_eq!(u16::from_le_bytes([0xea, 0x05]) as usize, 1514);
    }

    #[test]
    fn max_frame_covers_mtu_header_and_vlan_tag() {
        assert_eq!(max_frame(), 1500 + 14 + 4);
    }

    #[test]
    fn open_tap_rejects_an_overlong_name() {
        let err = open_tap("this-name-is-way-too-long").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// A local-socket attach sends only the `/connect` upgrade and never announces the lease, gated
    /// or not. gvproxy discards what sits in its read buffer after the hijack, and an announcement
    /// at the lease's derived MAC would teach its gateway a MAC the box does not wear, so the
    /// gateway's replies would never reach the box. The read runs past the announcement delay so a
    /// late announcement fails.
    #[tokio::test]
    async fn a_local_socket_attach_speaks_only_the_upgrade_and_never_announces() {
        let lease = Ipv4Addr::new(100, 64, 0, 9);
        let dir = tempfile::TempDir::new().expect("a temp dir");
        let api_sock = dir.path().join("gvproxy.sock");
        let listener = tokio::net::UnixListener::bind(&api_sock).expect("binding the stand-in");

        for gated in [true, false] {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `socketpair` with a valid domain/type either returns -1
            // (checked) or fills `fds` with two fresh descriptors.
            let rc =
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
            assert_eq!(rc, 0, "socketpair: {}", io::Error::last_os_error());
            // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor
            // just returned by socketpair.
            let tap_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            // SAFETY: as above; held so the tap side stays open and idle.
            let _box_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };
            let gate = gated.then(|| {
                Arc::new(BoxGate::for_box(
                    lease.to_string(),
                    lease,
                    &boxes::BoxPolicy::default(),
                    SwitchSubnet::default(),
                    None,
                ))
            });
            let (relay, accepted) = tokio::join!(
                attach_to_switch(
                    tap_fd,
                    &api_sock,
                    gate,
                    None,
                    lease,
                    SwitchSubnet::default()
                ),
                listener.accept(),
            );
            let _relay = relay.expect("the attach completes against the stand-in");
            let (mut switch, _) = accepted.expect("the attach dials the stand-in");

            let mut head = vec![0u8; CONNECT_REQUEST.len()];
            switch.read_exact(&mut head).await.expect("the upgrade");
            assert_eq!(head, CONNECT_REQUEST, "the upgrade comes first");
            let mut byte = [0u8; 1];
            let after = tokio::time::timeout(
                ATTACH_ANNOUNCE_DELAY + Duration::from_millis(300),
                switch.read_exact(&mut byte),
            )
            .await;
            assert!(
                after.is_err(),
                "nothing follows the upgrade on a local-socket attach (gated: {gated})"
            );
        }
    }

    /// Hands out all the bytes it holds and counts how often it is asked.
    struct CountedReads {
        bytes: io::Cursor<Vec<u8>>,
        reads: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl tokio::io::AsyncRead for CountedReads {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            std::pin::Pin::new(&mut self.bytes).poll_read(cx, buf)
        }
    }

    /// Frames that wait in the switch's stream together are taken in one read, and each reaches
    /// the box whole, alone and in order. Two reads a frame slow every direction of a VM
    /// box's traffic.
    #[tokio::test]
    async fn frames_waiting_together_are_taken_in_one_read() {
        // Fewer than a datagram socket queues, so the relay ends before anything is read here.
        let frames: Vec<Vec<u8>> = (1..=8u8).map(|i| vec![i; 60 + usize::from(i)]).collect();
        let mut stream = Vec::new();
        for frame in &frames {
            stream.extend_from_slice(&(frame.len() as u16).to_le_bytes());
            stream.extend_from_slice(frame);
        }
        let (tap, box_end) = std::os::unix::net::UnixDatagram::pair().expect("a datagram pair");
        let tap = std::fs::File::from(OwnedFd::from(tap));
        set_nonblocking(tap.as_raw_fd()).expect("a non-blocking tap");
        // SAFETY: the `AsyncFd` owns the `File` for its whole life and nothing replaces its fd.
        let tap = Arc::new(unsafe { AsyncFd::register(tap) }.expect("the tap registers"));
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sock = CountedReads {
            bytes: io::Cursor::new(stream),
            reads: Arc::clone(&reads),
        };

        relay_switch_to_tap(sock, tap, None)
            .await
            .expect("the relay ends with its stream");

        box_end
            .set_nonblocking(true)
            .expect("a non-blocking box end");
        let mut buf = [0u8; 256];
        for frame in &frames {
            let n = box_end.recv(&mut buf).expect("the next frame");
            assert_eq!(&buf[..n], &frame[..], "whole, alone and in order");
        }
        assert!(box_end.recv(&mut buf).is_err(), "nothing else is delivered");
        // One read for the eight frames and one that finds the end.
        assert_eq!(reads.load(Ordering::Relaxed), 2);
    }

    /// A relay told to announce sends nothing inside its start delay, which carries it past
    /// gvproxy's `/connect` hijack. Its first frame is then a gratuitous ARP from the lease at the
    /// lease's own MAC, so an idle box still reaches the host-side gate with a frame from its
    /// address. A relay not told to announce sends nothing.
    #[tokio::test]
    async fn an_announcing_relay_s_first_frame_is_the_lease_announcement() {
        let lease = Ipv4Addr::new(100, 64, 0, 9);
        for announce in [true, false] {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `socketpair` with a valid domain/type either returns -1
            // (checked) or fills `fds` with two fresh descriptors.
            let rc =
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
            assert_eq!(rc, 0, "socketpair: {}", io::Error::last_os_error());
            // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor
            // just returned by socketpair.
            let tap_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            // SAFETY: as above; held so the tap side stays open and idle.
            let _box_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };
            let (relay_end, mut switch) = UnixStream::pair().expect("a stream pair");
            let (sock_rx, sock_tx) = relay_end.into_split();
            let gate = Arc::new(BoxGate::for_box(
                lease.to_string(),
                lease,
                &boxes::BoxPolicy::default(),
                SwitchSubnet::default(),
                None,
            ));
            let _relay = spawn_relay(
                tap_fd,
                sock_rx,
                sock_tx,
                Some(gate),
                None,
                announce,
                lease,
                SwitchSubnet::default(),
            )
            .expect("the relay starts");

            let mut len_buf = [0u8; 2];
            let early =
                tokio::time::timeout(Duration::from_millis(50), switch.read_exact(&mut len_buf))
                    .await;
            assert!(early.is_err(), "nothing leaves inside the start delay");
            let read = tokio::time::timeout(
                ATTACH_ANNOUNCE_DELAY + Duration::from_millis(900),
                switch.read_exact(&mut len_buf),
            )
            .await;
            if !announce {
                assert!(read.is_err(), "a relay not told to announce sends nothing");
                continue;
            }
            read.expect("the relay's first frame")
                .expect("the announcement's length");
            let mut frame = vec![0u8; u16::from_le_bytes(len_buf) as usize];
            switch
                .read_exact(&mut frame)
                .await
                .expect("the announcement");
            let summary = egress::summarize(&frame);
            assert_eq!(summary.family(), egress::FrameFamily::Arp, "an ARP frame");
            assert_eq!(summary.source(), Some(lease.octets()), "from the lease");
            assert!(
                egress::foreign_source(&summary, lease.octets()).is_none(),
                "the lease check admits it"
            );
            assert_eq!(
                &frame[6..12],
                &super::super::MacAddr::for_switch_ip(lease).0[..],
                "sent at the lease's own MAC"
            );
            assert_eq!(frame.len(), 60, "padded to Ethernet's minimum");
        }
    }

    #[test]
    fn tap_netns_commands_move_then_configure_by_pid() {
        use std::net::Ipv4Addr;

        let lease = PtaskLease {
            ip: Ipv4Addr::new(100, 64, 0, 2),
            mac: super::super::MacAddr::for_switch_ip(Ipv4Addr::new(100, 64, 0, 2)),
            epoch: 1,
        };
        let cmds = tap_netns_commands("mtap0_2", 4321, lease, SwitchSubnet::default());

        assert_eq!(cmds[0], ["ip", "link", "set", "mtap0_2", "netns", "4321"]);
        assert!(
            cmds[1..]
                .iter()
                .all(|c| c[..4] == ["nsenter", "-t", "4321", "-n"])
        );

        let joined: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert!(
            joined
                .iter()
                .any(|c| c.ends_with("ip addr add 100.64.0.2/16 dev mtap0_2"))
        );
        assert!(
            joined
                .iter()
                .any(|c| c.ends_with("ip route add default via 100.64.0.1"))
        );
        assert!(
            joined
                .iter()
                .any(|c| c.contains(&format!("address {}", lease.mac)))
        );
    }

    /// A frame to the legacy host literal logs one rate-limited line naming the box and the
    /// replacement name. Frames to other destinations, or to the literal from a relay without a
    /// gate, log nothing.
    #[test]
    fn legacy_host_literal_routes_with_deprecation() {
        // The literal is the default subnet's host alias, which the default switch's NAT routes to
        // the host's loopback.
        let alias = SwitchSubnet::default().host_alias();
        assert_eq!(alias, Ipv4Addr::new(100, 64, 255, 254));

        let gate = BoxGate::for_box(
            "100.64.0.9".into(),
            Ipv4Addr::new(100, 64, 0, 9),
            &boxes::BoxPolicy::default(),
            SwitchSubnet::default(),
            None,
        );
        let notice = LegacyHostNotice::for_gate(&gate, SwitchSubnet::default());
        assert_eq!(notice.literal, alias, "the notice watches the literal");
        assert_eq!(
            notice.as_switch_alias(&udp_frame(SRC, 40000, alias, 53)),
            None
        );

        assert!(is_legacy_host_literal(
            &udp_frame(SRC, 40000, alias, 53),
            alias
        ));
        assert!(!is_legacy_host_literal(
            &udp_frame(SRC, 40000, Ipv4Addr::new(100, 64, 0, 1), 53),
            alias
        ));
        assert!(!is_legacy_host_literal(
            &udp_frame(SRC, 40000, alias, 53)[..14],
            alias
        ));
        assert!(!is_legacy_host_literal(
            &tcp_frame(0x0806, IPPROTO_TCP, SYN, SRC, 53),
            alias
        ));

        assert!(
            notice.emit(),
            "the first frames to the literal emit a notice"
        );
        assert!(
            !notice.emit(),
            "the notice is rate-limited within the interval"
        );

        let gate = BoxGate::for_box(
            "100.64.0.10".into(),
            Ipv4Addr::new(100, 64, 0, 10),
            &boxes::BoxPolicy::default(),
            SwitchSubnet::default(),
            None,
        );
        assert!(gate.limiter.should_warn_at(
            "100.64.0.10",
            "egress-undeclared-subnet",
            Instant::now()
        ));
        let notice = LegacyHostNotice::for_gate(&gate, SwitchSubnet::default());
        assert!(
            notice.emit(),
            "a policy warning must not suppress the deprecation notice"
        );
    }

    /// On a carved `/24` the legacy literal is one of the switch's own addresses, so the rebinding
    /// deny set refuses it, a box-zone answer included. The default subnet's set is unchanged.
    #[test]
    fn rebinding_refuses_documented_literal_on_a_carved_switch() {
        let literal = [100, 64, 255, 254];
        let carved = SwitchSubnet::new(Ipv4Addr::new(100, 64, 3, 0), 24).unwrap();
        let set = infrastructure_deny_set(carved);
        assert_eq!(
            egress::rebinding_admits(literal, true, None, None, &set),
            Err(egress::RebindingRefusal::Infrastructure),
            "a box-zone answer of the literal is refused on a carved switch"
        );
        egress::rebinding_admits([100, 64, 3, 9], true, None, None, &set).unwrap();
        assert_eq!(
            infrastructure_deny_set(SwitchSubnet::default()),
            egress::InfrastructureDenySet::new(
                SwitchSubnet::default().dns_server().octets(),
                SwitchSubnet::default().host_alias().octets(),
            ),
        );
    }

    /// On a `/24` switch carved from the default block the notice watches the legacy literal, never
    /// the switch's own alias, and a frame to the literal is decided as a frame to that alias. A
    /// switch outside the default block notices the literal and does not decide it as its alias.
    #[test]
    fn relay_notices_documented_literal_not_the_switch_alias() {
        let literal = Ipv4Addr::new(100, 64, 255, 254);
        let carved = SwitchSubnet::new(Ipv4Addr::new(100, 64, 3, 0), 24).unwrap();
        let switch_alias = carved.host_alias();
        assert_eq!(switch_alias, Ipv4Addr::new(100, 64, 3, 254));
        let lease = Ipv4Addr::new(100, 64, 3, 9);
        let src = lease;

        for policy in [
            // Allow-all: box-to-host reach is still default-deny.
            boxes::BoxPolicy::default(),
            boxes::BoxPolicy {
                egress: Some(boxes::EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: None,
                    allow_dns_hosts: None,
                    deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                }),
                ingress: None,
                credentialed_upstream: None,
                quic443: None,
            },
        ] {
            let gate = BoxGate::for_box(lease.to_string(), lease, &policy, carved, None);
            let notice = LegacyHostNotice::for_gate(&gate, carved);
            assert_eq!(notice.literal, literal);

            assert!(!is_legacy_host_literal(
                &udp_frame(src, 40000, switch_alias, 53),
                notice.literal
            ));
            assert!(is_legacy_host_literal(
                &udp_frame(src, 40000, literal, 53),
                notice.literal
            ));

            for port in [22, 80, 8080] {
                let to_literal = egress_tcp_frame(src, literal, port);
                let to_alias = egress_tcp_frame(src, switch_alias, port);
                let decided = notice
                    .as_switch_alias(&to_literal)
                    .expect("a carved switch decides the literal as its alias");
                assert_eq!(&decided[30..34], &switch_alias.octets());
                assert_eq!(
                    shared_refusal(&gate.shared, &decided),
                    shared_refusal(&gate.shared, &to_alias),
                    "port {port}"
                );
                assert_eq!(notice.as_switch_alias(&to_alias), None);
            }
        }

        let custom = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap();
        let notice = LegacyHostNotice::for_gate(
            &BoxGate::for_box(
                "10.0.0.9".into(),
                Ipv4Addr::new(10, 0, 0, 9),
                &boxes::BoxPolicy::default(),
                custom,
                None,
            ),
            custom,
        );
        assert_eq!(notice.literal, literal);
        assert!(!is_legacy_host_literal(
            &udp_frame(Ipv4Addr::new(10, 0, 0, 9), 40000, custom.host_alias(), 53),
            notice.literal
        ));
        assert_eq!(
            notice.as_switch_alias(&egress_tcp_frame(Ipv4Addr::new(10, 0, 0, 9), literal, 80)),
            None
        );
    }

    /// The legacy-literal notice fires ahead of the egress verdict: a frame the box's policy drops
    /// still logs it, and never reaches the switch.
    #[tokio::test]
    async fn dropped_frame_to_the_literal_still_notices() {
        let capture = crate::test_harness::captured_log();
        let alias = SwitchSubnet::default().host_alias();
        // A lease no other test uses: tests share the captured log, and other relays at [`LEASE`]
        // also reach for the literal.
        let lease = Ipv4Addr::new(100, 64, 0, 77);
        let deny_all = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: None,
                allow_subnets: None,
                allow_dns_hosts: None,
                deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let mut harness = spawn_relay_for(lease, Some(&deny_all), |_| {});

        let to_literal = egress_tcp_frame(lease, alias, 80);
        let sentinel = arp_frame(lease);
        harness.box_end.write_all(&to_literal).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            first, sentinel,
            "a deny-all box's frame to the literal never reaches the switch"
        );

        let logged = capture.contents();
        assert!(
            logged.contains("connection to the deprecated literal host address"),
            "a dropped frame to the literal still notices: {logged}"
        );
        for expected in [
            "switch_addr=100.64.0.77",
            "deprecated=100.64.255.254",
            "replacement=\"host.min.internal\"",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }
        assert!(
            !logged.contains("session=100.64.0.77"),
            "the box's address is not named as a session: {logged}"
        );
    }

    /// A frame whose source is not the relay's lease never reaches the switch: an IPv4 frame from
    /// another address, or an ARP frame announcing one as its sender protocol address. The
    /// rejection logs once per lease per minute, and a rejected frame opens no conntrack window.
    #[tokio::test]
    async fn relay_rejects_non_lease_source() {
        let capture = crate::test_harness::captured_log();
        // No egress declared, so the source check is the only rule that can drop a frame below.
        let mut harness = spawn_test_relay(&boxes::BoxPolicy::default());

        let spoofed = egress_tcp_frame(PEER, Ipv4Addr::new(203, 0, 113, 7), 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&spoofed).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            first, sentinel,
            "the frame from a foreign source never reached the switch"
        );

        harness.box_end.write_all(&arp_frame(PEER)).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "the foreign ARP sender never reached the switch"
        );

        // The sender protocol address slot is the source whatever protocol type the ARP claims.
        harness
            .box_end
            .write_all(&arp_frame_of_ptype(PEER, 0x1234))
            .unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "the foreign ARP sender under another protocol type never \
             reached the switch"
        );

        for _ in 0..3 {
            harness.box_end.write_all(&spoofed).unwrap();
        }
        harness.box_end.write_all(&sentinel).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        let logged = capture.contents();
        assert_eq!(
            logged
                .matches("rule_matched=\"egress-foreign-source\"")
                .count(),
            1,
            "a flood of foreign-source rejections says one line: {logged}"
        );
        for expected in [
            "session_id=\"100.64.0.9\"",
            "lease=100.64.0.9",
            "source=100.64.0.5",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }

        // The spoofed datagram is refused before conntrack records it, so its reply is unsolicited
        // inbound UDP and must not reach the box.
        let own = egress_tcp_frame(LEASE, Ipv4Addr::new(10, 1, 2, 3), 80);
        harness.box_end.write_all(&own).unwrap();
        let own_frame =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the relay forwards the lease's own frame")
                .expect("the switch side stays open");
        assert_eq!(own_frame, own, "the lease's own frames are untouched");

        let spoofed_udp = udp_frame(PEER, 40000, Ipv4Addr::new(1, 1, 1, 1), 53);
        harness.box_end.write_all(&spoofed_udp).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let after = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            after, sentinel,
            "the spoofed datagram never reached the switch"
        );

        let reply = udp_frame(Ipv4Addr::new(1, 1, 1, 1), 53, LEASE, 40000);
        let mut framed = Vec::with_capacity(2 + reply.len());
        framed.extend_from_slice(&(reply.len() as u16).to_le_bytes());
        framed.extend_from_slice(&reply);
        harness.switch.write_all(&framed).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        set_nonblocking(harness.box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        let read = harness.box_end.read(&mut probe);
        assert!(
            matches!(read, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "a rejected frame must not open a reply window: got {read:?}"
        );
    }

    /// The daemon's ungated relay still rejects a frame whose source is not its own attached
    /// address, and forwards its own frames.
    #[tokio::test]
    async fn daemon_relay_rejects_foreign_source_too() {
        // The lease the daemon's own relay attaches with (`guest.rs`).
        const DAEMON_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 255, 253);
        let mut harness = spawn_daemon_relay(DAEMON_IP);

        let spoofed = egress_tcp_frame(PEER, Ipv4Addr::new(203, 0, 113, 7), 443);
        let odd_arp = arp_frame_of_ptype(PEER, 0x1234);
        let own = egress_tcp_frame(DAEMON_IP, Ipv4Addr::new(10, 1, 2, 3), 80);
        harness.box_end.write_all(&spoofed).unwrap();
        harness.box_end.write_all(&odd_arp).unwrap();
        harness.box_end.write_all(&own).unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the daemon's own frame")
            .expect("the switch side stays open");
        assert_eq!(
            first, own,
            "the ungated daemon relay still rejects a foreign source — \
             an IPv4 header source and an ARP sender address alike, \
             whatever protocol the ARP claims — and forwards its own frames"
        );
    }

    /// A released address is handed out again only when no live gate row and no live gate's flow
    /// names it.
    #[test]
    fn address_referenced_follows_live_rows_and_peer_flows() {
        // Addresses no other test publishes in the process-wide table.
        let holder = Ipv4Addr::new(100, 64, 77, 2);
        let peer = Ipv4Addr::new(100, 64, 77, 3);
        let policy = boxes::BoxPolicy::default();
        let gate = Arc::new(BoxGate::for_box(
            holder.to_string(),
            holder,
            &policy,
            SwitchSubnet::default(),
            None,
        ));
        register_live_gate(holder, &gate);
        assert!(address_referenced(holder), "a live row names its address");
        drop(gate);
        assert!(live_gate(holder).is_none(), "a dead row answers nothing");
        assert!(!address_referenced(holder), "a dead row holds nothing");

        let peer_gate = Arc::new(BoxGate::for_box(
            peer.to_string(),
            peer,
            &policy,
            SwitchSubnet::default(),
            None,
        ));
        register_live_gate(peer, &peer_gate);
        let datagram = udp_frame(peer, 40000, holder, 53);
        peer_gate
            .conntrack
            .record_egress(&parse_ipv4_l4(&datagram).expect("the datagram parses"));
        assert!(
            address_referenced(holder),
            "a live peer's UDP flow names the address"
        );
        drop(peer_gate);
        assert!(!address_referenced(holder), "nothing names it any more");
    }

    /// A TCP conversation a live box is in with the address holds it past any tail's TTL, until the
    /// window its record is on passes: the idle one, or the shorter ones behind a FIN or an RST.
    #[test]
    fn address_referenced_follows_live_tcp_conversations() {
        // Addresses no other test publishes in the process-wide table.
        let holder = Ipv4Addr::new(100, 64, 78, 2);
        let peer = Ipv4Addr::new(100, 64, 78, 3);
        let policy = boxes::BoxPolicy::default();
        let peer_gate = Arc::new(BoxGate::for_box(
            peer.to_string(),
            peer,
            &policy,
            SwitchSubnet::default(),
            None,
        ));
        register_live_gate(peer, &peer_gate);
        assert!(!address_referenced(holder), "no conversation yet");

        let open = parse_ipv4_l4(&egress_tcp_segment(holder, 40000, peer, 8080, SYN))
            .expect("the SYN parses");
        let now = Instant::now();
        assert_eq!(
            peer_gate
                .flows
                .observe_inbound(inbound_conversation(&open), SYN, now),
            Inbound::Opened
        );
        assert!(
            address_referenced(holder),
            "a live record of the holder's connection names it"
        );
        let answer = parse_ipv4_l4(&egress_tcp_segment(peer, 8080, holder, 40000, ACK))
            .expect("the reply parses");
        assert!(
            peer_gate
                .flows
                .reply_admits(reply_conversation(&answer), ACK, now)
        );
        assert!(address_referenced(holder), "the box's reply refreshes it");
        assert!(
            peer_gate
                .flows
                .reply_admits(reply_conversation(&answer), FIN | ACK, now)
        );
        assert!(
            peer_gate.references_peer(holder, now),
            "a closing conversation still admits the box's segments toward the address"
        );
        assert!(
            !peer_gate.references_peer(holder, now + egress::REPLY_TCP_CLOSING_WINDOW),
            "the record the box closed holds nothing past its window"
        );

        assert_eq!(
            peer_gate
                .flows
                .observe_inbound(inbound_conversation(&open), SYN, now),
            Inbound::Refreshed { replied: false }
        );
        assert!(address_referenced(holder));
        assert_eq!(
            peer_gate
                .flows
                .observe_inbound(inbound_conversation(&open), RST | ACK, now),
            Inbound::Ended
        );
        assert!(
            peer_gate.references_peer(holder, now),
            "a reset conversation still admits the box's segments toward the address"
        );
        assert!(
            !peer_gate.references_peer(holder, now + egress::REPLY_TCP_CLOSED_WINDOW),
            "the record the holder's RST closed holds nothing past its window"
        );

        assert_eq!(
            peer_gate
                .flows
                .observe_inbound(inbound_conversation(&open), SYN, now),
            Inbound::Refreshed { replied: false }
        );
        assert!(peer_gate.references_peer(holder, now));
        assert!(
            !peer_gate.references_peer(holder, now + egress::REPLY_TCP_IDLE_CAP),
            "an expired record holds nothing"
        );
    }

    /// A connection a live box opened toward the address holds it until the box's FIN or RST or the
    /// idle cap, though no reply-flow record names it. Off-switch destinations are never recorded.
    #[test]
    fn address_referenced_follows_connections_a_live_box_opened() {
        // Addresses no other test publishes in the process-wide table.
        let holder = Ipv4Addr::new(100, 64, 79, 2);
        let peer = Ipv4Addr::new(100, 64, 79, 3);
        let policy = boxes::BoxPolicy::default();
        let peer_gate = Arc::new(BoxGate::for_box(
            peer.to_string(),
            peer,
            &policy,
            SwitchSubnet::default(),
            None,
        ));
        register_live_gate(peer, &peer_gate);
        let sent = |dst: Ipv4Addr, flags: u8| {
            parse_ipv4_l4(&egress_tcp_segment(peer, 40000, dst, 8080, flags))
                .expect("the segment parses")
        };
        let now = Instant::now();
        assert!(!address_referenced(holder), "no conversation yet");

        peer_gate
            .peer_conversations
            .record_egress(&sent(holder, SYN), now);
        assert!(
            address_referenced(holder),
            "the box's connection toward the address names it"
        );
        let later = now + egress::REPLY_TCP_IDLE_CAP / 2;
        peer_gate
            .peer_conversations
            .record_egress(&sent(holder, ACK), later);
        assert!(peer_gate.references_peer(holder, now + egress::REPLY_TCP_IDLE_CAP));
        assert!(
            !peer_gate.references_peer(holder, later + egress::REPLY_TCP_IDLE_CAP),
            "a connection idle past the cap holds nothing"
        );
        peer_gate
            .peer_conversations
            .record_egress(&sent(holder, FIN | ACK), later);
        assert!(!address_referenced(holder), "the FIN ended the connection");
        peer_gate
            .peer_conversations
            .record_egress(&sent(holder, SYN), now);
        peer_gate
            .peer_conversations
            .record_egress(&sent(holder, RST | ACK), now);
        assert!(!address_referenced(holder), "the RST ended the connection");

        let outside = Ipv4Addr::new(203, 0, 113, 7);
        peer_gate
            .peer_conversations
            .record_egress(&sent(outside, SYN), now);
        assert!(!peer_gate.references_peer(outside, now));
    }

    /// TCP FIN flag.
    const FIN: u8 = 0x01;

    /// A box whose egress rules refuse every destination (`allow_subnets` empty, so replies drop as
    /// [`DropReason::UndeclaredSubnet`]) and that publishes one TCP port and one UDP port.
    fn deny_all_with_published_ports() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![
                    boxes::PortMapping {
                        external_port: 18080,
                        internal_port: 8080,
                        proto: boxes::IpProto::Tcp,
                    },
                    boxes::PortMapping {
                        external_port: 18081,
                        internal_port: 8081,
                        proto: boxes::IpProto::Udp,
                    },
                ],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// Reads the one frame the harness's box end holds and asserts it equals `want`.
    async fn assert_delivered(harness: &mut RelayHarness, want: &[u8]) {
        let frame = crate::net::dns_gate::tests::read_box_frame(harness)
            .await
            .expect("a frame arrived for the box");
        assert_eq!(frame, want, "the delivered frame, as the gate wrote it");
    }

    /// Asserts the box's end is silent.
    async fn assert_not_delivered(harness: &mut RelayHarness) {
        tokio::time::sleep(Duration::from_millis(150)).await;
        set_nonblocking(harness.box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        let read = harness.box_end.read(&mut probe);
        assert!(
            matches!(read, Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "nothing may be delivered for a refused flow: got {read:?}"
        );
    }

    /// Writes one frame into the harness's switch end.
    async fn deliver_inbound(harness: &mut RelayHarness, frame: &[u8]) {
        harness
            .switch
            .write_all(&crate::net::dns_gate::tests::wire_frame(frame))
            .await
            .unwrap();
    }

    /// A box that refuses every destination its rules name still answers connections to its
    /// published port, because the reply passes ahead of the verdict. Its own outbound connect to
    /// the same client is still dropped.
    #[tokio::test]
    async fn deny_all_box_answers_its_published_port() {
        let capture = crate::test_harness::captured_log();
        let mut harness = spawn_test_relay(&deny_all_with_published_ports());
        let client = Ipv4Addr::new(203, 0, 113, 7);

        let syn = egress_tcp_segment(client, 51000, LEASE, 8080, SYN);
        deliver_inbound(&mut harness, &syn).await;
        assert_delivered(&mut harness, &syn).await;

        let handshake = egress_tcp_segment(LEASE, 8080, client, 51000, SYN | ACK);
        harness.box_end.write_all(&handshake).unwrap();
        let sent = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the reply reached the switch")
            .expect("the switch side stays open");
        assert_eq!(sent, handshake, "the box's answer passed on the record");
        let payload = egress_tcp_segment(LEASE, 8080, client, 51000, ACK);
        harness.box_end.write_all(&payload).unwrap();
        let sent = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the reply's payload reached the switch")
            .expect("the switch side stays open");
        assert_eq!(sent, payload, "an established conversation keeps answering");

        let second_syn = egress_tcp_segment(PEER, 41000, LEASE, 8080, SYN);
        deliver_inbound(&mut harness, &second_syn).await;
        assert_delivered(&mut harness, &second_syn).await;
        let second_answer = egress_tcp_segment(LEASE, 8080, PEER, 41000, SYN | ACK);
        harness.box_end.write_all(&second_answer).unwrap();
        let sent = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the second conversation's reply reached the switch")
            .expect("the switch side stays open");
        assert_eq!(sent, second_answer, "one record per conversation");

        let own = egress_tcp_frame(LEASE, client, 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&own).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "the box's own connect is still dropped");

        let logged = capture.contents();
        assert!(
            logged.contains("recorded the box's first inbound flow at its published port"),
            "the first-record line: {logged}"
        );
        assert!(
            logged.contains("switch_addr=100.64.0.9") && logged.contains("port=8080"),
            "the line names the box and the published port: {logged}"
        );
        assert!(
            !logged.contains("session_id=100.64."),
            "the box's address is not named as a session id: {logged}"
        );
    }

    /// Only a delivered opening packet toward a published port (a bare TCP SYN, a UDP datagram)
    /// opens a reply-flow record. A mid-stream ACK, a reply to the box's own egress and anything
    /// the box sent do not.
    #[tokio::test]
    async fn inbound_record_created_only_by_a_delivered_opening_packet() {
        use crate::net::dns_gate::tests::RESOLVER;
        let mut harness = spawn_test_relay(&deny_all_with_published_ports());
        let client = Ipv4Addr::new(203, 0, 113, 7);
        let records =
            |harness: &RelayHarness| harness.gate.as_ref().expect("gated").inbound_flow_records();

        let syn = egress_tcp_segment(client, 51000, LEASE, 8080, SYN);
        deliver_inbound(&mut harness, &syn).await;
        assert_delivered(&mut harness, &syn).await;
        assert_eq!(records(&harness), 1, "the delivered SYN opened the flow");

        let segment = egress_tcp_segment(client, 51000, LEASE, 8080, ACK);
        deliver_inbound(&mut harness, &segment).await;
        assert_delivered(&mut harness, &segment).await;
        assert_eq!(records(&harness), 1, "a mid-stream segment opened nothing");

        let refused = egress_tcp_segment(client, 51001, LEASE, 9999, SYN);
        deliver_inbound(&mut harness, &refused).await;
        assert_not_delivered(&mut harness).await;
        // Drain the refusal's reset so the switch side holds only later frames.
        let reset = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the refused connect is answered, not timed out")
            .expect("the switch side stays open");
        assert_eq!(reset[47], 0x14, "RST|ACK: the client's refusal");
        assert_eq!(records(&harness), 1, "a refused connect recorded nothing");

        let datagram = udp_frame(client, 53000, LEASE, 8081);
        deliver_inbound(&mut harness, &datagram).await;
        assert_delivered(&mut harness, &datagram).await;
        assert_eq!(records(&harness), 2, "the delivered datagram opened a flow");

        let query = udp_frame(LEASE, 40000, RESOLVER, 53);
        harness.box_end.write_all(&query).unwrap();
        let forwarded =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the resolver carve-out admits the query")
                .expect("the switch side stays open");
        assert_eq!(forwarded, query, "the carve-out forwarded the query itself");
        let reply = udp_frame(RESOLVER, 53, LEASE, 40000);
        deliver_inbound(&mut harness, &reply).await;
        assert_delivered(&mut harness, &reply).await;
        assert_eq!(
            records(&harness),
            2,
            "a reply to the box's own egress opens no record"
        );

        let own = egress_tcp_frame(LEASE, client, 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&own).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let forwarded =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the relay forwards the sentinel")
                .expect("the switch side stays open");
        assert_eq!(forwarded, sentinel, "the deny-all box's connect is dropped");
        assert_eq!(
            records(&harness),
            2,
            "no frame the box sent opened a record"
        );
    }

    /// A reply-flow record ends at its window's edge, an RST's shorter one included, and at
    /// revocation or box stop. No segment ends it at once.
    #[tokio::test]
    async fn reply_records_end_on_timeout_and_revocation() {
        let mut harness = spawn_test_relay_with(&deny_all_with_published_ports(), |gate| {
            gate.shrink_reply_windows(
                Duration::from_millis(150),
                Duration::from_millis(150),
                Duration::from_millis(150),
            )
        });
        let client = Ipv4Addr::new(203, 0, 113, 7);

        let syn = egress_tcp_segment(client, 51000, LEASE, 8080, SYN);
        deliver_inbound(&mut harness, &syn).await;
        assert_delivered(&mut harness, &syn).await;

        let close = egress_tcp_segment(LEASE, 8080, client, 51000, FIN | ACK);
        harness.box_end.write_all(&close).unwrap();
        let sent = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the close passed")
            .expect("the switch side stays open");
        assert_eq!(sent, close, "the box's close is part of the conversation");
        let sentinel = arp_frame(LEASE);

        deliver_inbound(&mut harness, &syn).await;
        assert_delivered(&mut harness, &syn).await;
        let abort = egress_tcp_segment(client, 51000, LEASE, 8080, RST | ACK);
        deliver_inbound(&mut harness, &abort).await;
        assert_delivered(&mut harness, &abort).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        let answer = egress_tcp_segment(LEASE, 8080, client, 51000, ACK);
        harness.box_end.write_all(&answer).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "a record the client's RST closed admits nothing past its window"
        );

        deliver_inbound(&mut harness, &syn).await;
        assert_delivered(&mut harness, &syn).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        harness.box_end.write_all(&answer).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "an expired record admits nothing");

        deliver_inbound(&mut harness, &syn).await;
        assert_delivered(&mut harness, &syn).await;
        harness.gate.as_ref().expect("gated").end_inbound_flows();
        harness.box_end.write_all(&answer).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay forwards the sentinel")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "a revoked ingress admits no reply");

        // The harness holds the gate, so it outlives the relay while the records do not.
        deliver_inbound(&mut harness, &syn).await;
        assert_delivered(&mut harness, &syn).await;
        let gate = harness.gate.clone().expect("gated");
        drop(harness);
        assert_eq!(
            gate.inbound_flow_records(),
            0,
            "session stop ended the box's records with the relay"
        );
    }

    /// The rules the box's gate shares with the host's: the first FIN from either side starts the
    /// closing window, an RST or the second FIN the closed one, which nothing extends, and a SYN on
    /// the same ports makes the flow an open one again.
    #[test]
    fn a_closing_flow_keeps_its_record_for_the_shared_windows() {
        let client = Ipv4Addr::new(203, 0, 113, 7);
        let toward_box = parse_ipv4_l4(&egress_tcp_segment(client, 51000, LEASE, 8080, SYN))
            .map(|pkt| inbound_conversation(&pkt))
            .expect("the segment parses");
        let from_box = parse_ipv4_l4(&egress_tcp_segment(LEASE, 8080, client, 51000, ACK))
            .map(|pkt| reply_conversation(&pkt))
            .expect("the segment parses");
        assert_eq!(toward_box, from_box, "both directions name one flow");

        let step = Duration::from_millis(1);
        for (first, second, window) in [
            (FIN | ACK, None, egress::REPLY_TCP_CLOSING_WINDOW),
            (FIN | ACK, Some(FIN | ACK), egress::REPLY_TCP_CLOSED_WINDOW),
            (RST | ACK, None, egress::REPLY_TCP_CLOSED_WINDOW),
        ] {
            let gate = ReplyFlowGate::new(LEASE);
            let now = Instant::now();
            assert!(!gate.reply_admits(from_box, SYN, now));
            assert_eq!(gate.observe_inbound(toward_box, SYN, now), Inbound::Opened);
            let _ = gate.observe_inbound(toward_box, first, now);
            if let Some(flags) = second {
                assert!(gate.reply_admits(from_box, flags, now));
            }
            let last = now + window.saturating_sub(step);
            assert!(gate.names_peer(client, last), "{first:#x} {second:?}");
            assert!(!gate.names_peer(client, now + window));
            assert!(gate.reply_admits(from_box, ACK, last));
            let extended = window == egress::REPLY_TCP_CLOSING_WINDOW;
            assert_eq!(
                gate.reply_admits(from_box, ACK, now + window),
                extended,
                "only a flow one side still has open is extended: {first:#x} {second:?}"
            );
        }

        let gate = ReplyFlowGate::new(LEASE);
        let now = Instant::now();
        let _ = gate.observe_inbound(toward_box, SYN, now);
        let _ = gate.observe_inbound(toward_box, RST | ACK, now);
        assert_eq!(
            gate.observe_inbound(toward_box, SYN, now),
            Inbound::Refreshed { replied: false }
        );
        assert!(gate.reply_admits(from_box, ACK, now + egress::REPLY_TCP_CLOSED_WINDOW));
    }

    /// Flows both sides closed give their places to new ones, every client of a live flow stays
    /// named however many flows came before, and the clients of flows that are over are forgotten.
    #[test]
    fn a_full_table_names_its_live_clients_and_forgets_the_rest() {
        let gate = ReplyFlowGate::new(LEASE);
        gate.shrink_cap(4);
        let client = |last: u8| Ipv4Addr::new(203, 0, 113, last);
        let flow = |last: u8| {
            conversation(
                IPPROTO_TCP,
                SocketAddrV4::new(client(last), 51000),
                SocketAddrV4::new(LEASE, 8080),
            )
        };
        let now = Instant::now();
        assert_eq!(gate.observe_inbound(flow(1), SYN, now), Inbound::Opened);
        for last in 2..=100 {
            assert_eq!(gate.observe_inbound(flow(last), SYN, now), Inbound::Opened);
            assert!(gate.names_peer(client(1), now), "after {last} clients");
            assert!(gate.names_peer(client(last), now));
            let _ = gate.observe_inbound(flow(last), FIN | ACK, now);
            assert!(gate.reply_admits(flow(last), FIN | ACK, now));
        }
        assert!(
            !gate.names_peer(client(2), now),
            "its record gave its place"
        );
        assert!(!gate.names_peer(client(200), now), "it never connected");

        // A broadcast or any other frame not addressed to the box opens nothing.
        let elsewhere = conversation(
            IPPROTO_UDP,
            SocketAddrV4::new(client(200), 51000),
            SocketAddrV4::new(Ipv4Addr::BROADCAST, 8080),
        );
        assert_eq!(gate.observe_inbound(elsewhere, 0, now), Inbound::NotThisBox);
        assert!(!gate.reply_admits(elsewhere, 0, now));
        assert!(!gate.names_peer(client(200), now));
        assert!(gate.table().opened.len() <= 8, "the names are bounded too");

        // A flow only the box closed keeps its place, as on the host's gate.
        let full = ReplyFlowGate::new(LEASE);
        full.shrink_cap(1);
        assert_eq!(full.observe_inbound(flow(1), SYN, now), Inbound::Opened);
        assert!(full.has_no_room());
        assert!(full.reply_admits(flow(1), FIN | ACK, now));
        assert_eq!(full.observe_inbound(flow(2), SYN, now), Inbound::TableFull);
        assert_eq!(full.refused_at_cap(), 1);
        full.clear();
        assert_eq!((full.record_count(), full.refused_at_cap()), (0, 1));
        assert!(!full.names_peer(client(1), now));
        assert_eq!(full.observe_inbound(flow(2), SYN, now), Inbound::Opened);
    }

    /// A client's FIN is a half-close: a client that shuts down its sending side after its request
    /// (as `printf req | socat - TCP:box:port` does) is still reading, so the box's answer behind
    /// the FIN is admitted by the record, and so is what the box sends behind its own FIN.
    #[tokio::test]
    async fn reply_record_survives_the_client_half_close() {
        let mut harness = spawn_test_relay(&deny_all_with_published_ports());
        let client = Ipv4Addr::new(203, 0, 113, 7);

        for flags in [SYN, ACK, FIN | ACK] {
            let segment = egress_tcp_segment(client, 51000, LEASE, 8080, flags);
            deliver_inbound(&mut harness, &segment).await;
            assert_delivered(&mut harness, &segment).await;
        }

        let answer = egress_tcp_segment(LEASE, 8080, client, 51000, ACK);
        let close = egress_tcp_segment(LEASE, 8080, client, 51000, FIN | ACK);
        for frame in [&answer, &close, &answer] {
            harness.box_end.write_all(frame).unwrap();
            let read = read_framed(&mut harness.switch);
            let sent = tokio::time::timeout(Duration::from_secs(5), read)
                .await
                .expect("the box's answer to a half-closed client passed")
                .expect("the switch side stays open");
            assert_eq!(
                &sent, frame,
                "the box answers a client that half-closed after its request"
            );
        }
    }

    /// A flood of inbound flows stops at the per-box cap: the opening packet is refused at ingress,
    /// counted and logged once per flow, while recorded flows keep refreshing and keep their
    /// replies admitted.
    #[tokio::test]
    async fn inbound_flows_refused_at_the_per_box_cap() {
        let capture = crate::test_harness::captured_log();
        let mut harness = spawn_test_relay_with(&deny_all_with_published_ports(), |gate| {
            gate.shrink_reply_cap(2);
        });
        let client = Ipv4Addr::new(203, 0, 113, 7);
        let gate = harness.gate.clone().expect("gated");

        for port in [51000, 51001] {
            let syn = egress_tcp_segment(client, port, LEASE, 8080, SYN);
            deliver_inbound(&mut harness, &syn).await;
            assert_delivered(&mut harness, &syn).await;
        }
        assert_eq!(
            gate.inbound_flow_records(),
            2,
            "the table holds its cap of flows"
        );
        assert!(
            capture
                .contents()
                .contains("the box's inbound-flow table has filled"),
            "the once-per-box fill line: {}",
            capture.contents()
        );

        let refused = egress_tcp_segment(client, 51002, LEASE, 8080, SYN);
        deliver_inbound(&mut harness, &refused).await;
        assert_not_delivered(&mut harness).await;
        assert_eq!(
            gate.inbound_flows_refused_at_cap(),
            1,
            "the refused flow is counted"
        );
        assert!(
            capture.contents().contains("inbound flow cap"),
            "the refusal is said with its rule name: {}",
            capture.contents()
        );

        let segment = egress_tcp_segment(client, 51000, LEASE, 8080, ACK);
        deliver_inbound(&mut harness, &segment).await;
        assert_delivered(&mut harness, &segment).await;
        let answer = egress_tcp_segment(LEASE, 8080, client, 51000, ACK);
        harness.box_end.write_all(&answer).unwrap();
        let sent = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the recorded flow's reply still passes")
            .expect("the switch side stays open");
        assert_eq!(sent, answer, "the cap refuses new flows, not live ones");

        let refused_too = egress_tcp_segment(client, 51003, LEASE, 8080, SYN);
        deliver_inbound(&mut harness, &refused_too).await;
        assert_not_delivered(&mut harness).await;
        assert_eq!(gate.inbound_flows_refused_at_cap(), 2);
    }

    /// A public address a box's QUIC client dials.
    const QUIC_PEER: Ipv4Addr = Ipv4Addr::new(140, 82, 112, 3);

    /// A policy that allows every destination and declares no `quic443`
    /// stance, with a credentialed lane of one broker grant under
    /// `steering`, or no lane when `steering` is `None`.
    fn quic_policy(steering: Option<Option<Steering>>) -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: steering.map(|steering| boxes::CredentialedUpstream {
                bep: boxes::core::bep::BepSettings {
                    steering,
                    ..Default::default()
                },
                secrets: std::collections::BTreeMap::from([(
                    "GH_TOKEN".to_string(),
                    SecretGrant {
                        source: boxes::core::bep::GrantSource::Broker,
                        scopes: vec!["github:user-token".to_string()],
                        mode: None,
                    },
                )]),
                store_upstreams: Vec::new(),
            }),
            quic443: None,
        }
    }

    /// [`quic_policy`] with the box declaring `stance`, as the client
    /// registers it from `[session.network] quic443`, lane or not.
    fn quic_policy_declaring(
        steering: Option<Option<Steering>>,
        stance: Option<Quic443>,
    ) -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            quic443: stance,
            ..quic_policy(steering)
        }
    }

    /// Asserts that `reply` is the ICMP port unreachable that answers the
    /// UDP `request`: from the address the box sent to, back to the box,
    /// with honest checksums, quoting the request's IPv4 header and UDP
    /// header.
    fn assert_port_unreachable(reply: &[u8], request: &[u8]) {
        assert_eq!(&reply[..6], &request[6..12], "back to the box's MAC");
        assert_eq!(&reply[6..12], &request[..6], "from the MAC it sent to");
        assert_eq!(&reply[12..14], &ETHERTYPE_IPV4.to_be_bytes());
        let ip = &reply[ETH_HDR..];
        assert_eq!(ip[9], 1, "an ICMP datagram: {reply:?}");
        assert_eq!(&ip[12..16], &request[ETH_HDR + 16..ETH_HDR + 20]);
        assert_eq!(&ip[16..20], &request[ETH_HDR + 12..ETH_HDR + 16]);
        assert_eq!(refusal::ipv4_checksum(&ip[..20]), 0, "IPv4 checksum");
        let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        assert_eq!(total, ip.len());
        let icmp = &ip[20..];
        assert_eq!((icmp[0], icmp[1]), (3, 3), "destination unreachable, port");
        assert_eq!(
            refusal::ones_complement(refusal::ones_sum(icmp)),
            0,
            "ICMP checksum"
        );
        assert_eq!(
            &icmp[8..],
            &request[ETH_HDR..ETH_HDR + 28],
            "quotes header + 8"
        );
    }

    /// Writes `frame` as the box, then a sentinel, and returns what the
    /// switch received first. The sentinel is read off in either case, so
    /// the next call starts clean.
    async fn first_forwarded(harness: &mut RelayHarness, frame: &[u8]) -> Vec<u8> {
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(frame).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let mut next = async || {
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the relay forwards the sentinel")
                .expect("the switch side stays open")
        };
        let first = next().await;
        if first != sentinel {
            assert_eq!(next().await, sentinel, "the sentinel follows the frame");
        }
        first
    }

    /// While a box's resolved `quic443` stance is blocked, UDP to port 443 is rejected with ICMP
    /// port unreachable written back into the box and never forwarded. `auto` resolves to blocked
    /// for a `dns`-steered grant box, and a declared `block` blocks on any box. Other UDP ports and
    /// TCP to 443 pass, and so does UDP 443 when the stance resolves to allowed.
    #[tokio::test]
    async fn quic443_blocked_rejects_udp_443() {
        let quic = udp_frame(LEASE, 40000, QUIC_PEER, 443);
        let sentinel = arp_frame(LEASE);

        for steering in [None, Some(Steering::Dns), Some(Steering::Both)] {
            let mut harness = spawn_test_relay(&quic_policy(Some(steering)));
            assert!(harness.gate.as_ref().unwrap().quic443_blocked());
            let first = first_forwarded(&mut harness, &quic).await;
            assert_eq!(
                first, sentinel,
                "UDP 443 never reaches the switch: {steering:?}"
            );
            let reply = crate::net::dns_gate::tests::read_box_frame(&harness)
                .await
                .expect("the box gets an answer");
            assert_port_unreachable(&reply, &quic);

            let dns = udp_frame(LEASE, 40001, QUIC_PEER, 53);
            assert_eq!(first_forwarded(&mut harness, &dns).await, dns);
            let tcp = egress_tcp_frame(LEASE, QUIC_PEER, 443);
            assert_eq!(first_forwarded(&mut harness, &tcp).await, tcp);
        }

        // No ICMP error answers a multicast or broadcast datagram
        // (RFC 1122 §3.2.2), at the IP layer or the link layer.
        let harness = spawn_test_relay(&quic_policy(Some(None)));
        let gate = harness.gate.as_ref().unwrap();
        assert!(gate.quic443_blocked());
        for group in [Ipv4Addr::new(239, 255, 255, 250), Ipv4Addr::BROADCAST] {
            let frame = udp_frame(LEASE, 40000, group, 443);
            assert_eq!(gate.refuse_udp_443(&frame), None, "{group}");
        }
        let mut link_broadcast = quic.clone();
        link_broadcast[..6].fill(0xff);
        assert_eq!(gate.refuse_udp_443(&link_broadcast), None);
        assert!(gate.refuse_udp_443(&quic).is_some());
        drop(harness);

        let policy = boxes::BoxPolicy {
            credentialed_upstream: None,
            quic443: Some(Quic443::Block),
            ..quic_policy(None)
        };
        let mut harness = spawn_test_relay(&policy);
        assert!(harness.gate.as_ref().unwrap().quic443_blocked());
        assert_eq!(first_forwarded(&mut harness, &quic).await, sentinel);
        let reply = crate::net::dns_gate::tests::read_box_frame(&harness)
            .await
            .expect("the box gets an answer");
        assert_port_unreachable(&reply, &quic);

        let allowed: [(Option<Option<Steering>>, Option<Quic443>); 4] = [
            (None, None),
            (Some(Some(Steering::ProxyEnv)), None),
            (Some(Some(Steering::Off)), None),
            (Some(None), Some(Quic443::Allow)),
        ];
        for (lane, stance) in allowed {
            let mut harness = spawn_test_relay(&quic_policy_declaring(lane, stance));
            assert!(!harness.gate.as_ref().unwrap().quic443_blocked());
            assert_eq!(
                first_forwarded(&mut harness, &quic).await,
                quic,
                "allowed stance forwards UDP 443: {lane:?} {stance:?}"
            );
        }
    }

    /// UDP to port 443 at the steered proxy address is rejected with ICMP port unreachable in every
    /// stance, `allow` included, with or without a credentialed lane, because the proxy has no QUIC
    /// listener.
    #[tokio::test]
    async fn udp_443_to_steered_proxy_rejected_in_every_stance() {
        let proxy = SwitchSubnet::default().box_egress_proxy_address();
        let quic = udp_frame(LEASE, 40000, proxy, 443);
        let sentinel = arp_frame(LEASE);
        let lanes = [None, Some(None), Some(Some(Steering::ProxyEnv))];
        let stances = [
            None,
            Some(Quic443::Auto),
            Some(Quic443::Block),
            Some(Quic443::Allow),
        ];
        for lane in lanes {
            for stance in stances {
                let mut harness = spawn_test_relay(&quic_policy_declaring(lane, stance));
                assert_eq!(
                    first_forwarded(&mut harness, &quic).await,
                    sentinel,
                    "UDP 443 to the proxy never reaches the switch: {lane:?} {stance:?}"
                );
                let reply = crate::net::dns_gate::tests::read_box_frame(&harness)
                    .await
                    .expect("the box gets an answer");
                assert_port_unreachable(&reply, &quic);
            }
        }
    }

    /// A declared `block` or `allow` overrides `auto`, taken from the box's policy. A box with no
    /// credentialed upstream that declares `block` rejects UDP 443, as does a `proxy_env` grant
    /// box. A `dns` grant box that declares `allow` sends it.
    #[tokio::test]
    async fn declared_quic443_block_rejects_without_test_hook() {
        let quic = udp_frame(LEASE, 40000, QUIC_PEER, 443);
        let sentinel = arp_frame(LEASE);

        let no_lane = boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: Some(Quic443::Block),
        };
        let lanes = [
            None,
            Some(Some(Steering::ProxyEnv)),
            Some(Some(Steering::Off)),
            Some(None),
        ];
        for steering in lanes {
            let policy = match steering {
                None => no_lane.clone(),
                lane => quic_policy_declaring(lane, Some(Quic443::Block)),
            };
            let mut harness = spawn_test_relay(&policy);
            assert!(harness.gate.as_ref().unwrap().quic443_blocked());
            assert_eq!(
                first_forwarded(&mut harness, &quic).await,
                sentinel,
                "a declared block keeps UDP 443 off the switch: {steering:?}"
            );
            let reply = crate::net::dns_gate::tests::read_box_frame(&harness)
                .await
                .expect("the box gets an answer");
            assert_port_unreachable(&reply, &quic);
        }

        let policy = quic_policy_declaring(Some(Some(Steering::Dns)), Some(Quic443::Allow));
        let mut harness = spawn_test_relay(&policy);
        assert!(!harness.gate.as_ref().unwrap().quic443_blocked());
        assert_eq!(first_forwarded(&mut harness, &quic).await, quic);
    }

    /// Steered-lookup proofs over a gate built as the attach builds it, on a switch whose report
    /// door is a stand-in answering the proxy-listening read from a flag.
    mod steered_lookups {
        use super::*;
        use crate::net::dns::ProxyListenerState;
        use crate::net::policy::ControlChannel;
        use hickory_proto::op::{Message, ResponseCode};
        use hickory_proto::rr::{RData, RecordType};
        use std::net::SocketAddrV4;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        /// A `dns`-steered box (no steering declared resolves to `dns`) that
        /// allows the GitHub module's names.
        fn steered_policy() -> boxes::BoxPolicy {
            boxes::BoxPolicy {
                egress: Some(boxes::EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(Vec::new()),
                    allow_dns_hosts: Some(
                        credential_module_hosts()
                            .iter()
                            .map(|host| (*host).to_string())
                            .collect(),
                    ),
                    deny_subnets: None,
                }),
                ingress: None,
                credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
                quic443: None,
            }
        }

        /// The box's gate, steered with `listener`, at the default subnet.
        fn steered_box_gate(listener: ProxyListenerState) -> BoxGate {
            BoxGate::for_box_steered(
                "100.64.0.20".to_string(),
                None,
                Ipv4Addr::new(100, 64, 0, 20),
                &steered_policy(),
                SwitchSubnet::default(),
                None,
                listener,
            )
        }

        /// The gate's answer to the box's A lookup of `name`, parsed: the
        /// relay answers a steered name itself and never forwards it.
        fn lookup(gate: &BoxGate, name: &str) -> Message {
            let query = crate::net::dns_gate::tests::dns_query(name, RecordType::A);
            let resolver = SocketAddrV4::new(SwitchSubnet::default().dns_server(), 53);
            let reply = gate
                .dns
                .intercept_query(&resolver, &query)
                .unwrap_or_else(|| panic!("{name} is answered at the relay, never forwarded"));
            Message::from_vec(&reply).expect("the relay's reply parses")
        }

        /// The A addresses in `reply`.
        fn addresses(reply: &Message) -> Vec<Ipv4Addr> {
            reply
                .answers
                .iter()
                .filter_map(|record| match &record.data {
                    RData::A(address) => Some(address.0),
                    _ => None,
                })
                .collect()
        }

        /// A stand-in for the VM host daemon's report door at `door`: it
        /// answers the proxy-listening read from `listening`.
        fn proxy_door(
            door: &std::path::Path,
            listening: Arc<AtomicBool>,
        ) -> tokio::task::JoinHandle<()> {
            counting_proxy_door(door, listening, Arc::default())
        }

        /// [`proxy_door`], counting each read it answers in `asks`.
        fn counting_proxy_door(
            door: &std::path::Path,
            listening: Arc<AtomicBool>,
            asks: Arc<AtomicUsize>,
        ) -> tokio::task::JoinHandle<()> {
            use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
            let listener =
                tokio::net::UnixListener::bind(door).expect("bind the report door stand-in");
            crate::traced::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (read, mut write) = stream.into_split();
                    let mut line = String::new();
                    if tokio::io::BufReader::new(read)
                        .read_line(&mut line)
                        .await
                        .is_err()
                    {
                        continue;
                    }
                    let request = serde_json_lenient::from_str::<minimald_rpc::BoxControlRequest>(
                        line.trim(),
                    )
                    .expect("the report door's request line parses");
                    assert_eq!(request, minimald_rpc::BoxControlRequest::ProxyListening);
                    asks.fetch_add(1, Ordering::AcqRel);
                    let mut reply = serde_json_lenient::to_string(
                        &minimald_rpc::BoxControlReply::ProxyListening {
                            listening: listening.load(Ordering::Acquire),
                        },
                    )
                    .expect("the reply serialises");
                    reply.push('\n');
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the client may already have given up on the reply"
                    )]
                    let _ = write.write_all(reply.as_bytes()).await;
                }
            })
        }

        /// Looks `name` up until the relay answers it with `rcode`, past the
        /// listener state's cache, and answers that reply.
        async fn lookup_until(gate: &BoxGate, name: &str, rcode: ResponseCode) -> Message {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                let reply = lookup(gate, name);
                if reply.metadata.response_code == rcode {
                    return reply;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{name} never answered {rcode:?}: last {:?}",
                    reply.metadata.response_code
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        /// With the proxy stopped, a `dns`-steered box's lookup of github.com is SERVFAIL and never
        /// a real address, and the daemon log names the box and the name.
        #[tokio::test]
        async fn a_dns_steered_box_gets_servfail_while_the_proxy_is_down() {
            let capture = crate::test_harness::captured_log();
            let dir = tempfile::tempdir().expect("temp dir");
            let control_sock = dir.path().join("gvproxy.sock");
            let door = dir.path().join("guest-control.sock");
            let listening = Arc::new(AtomicBool::new(false));
            let door_task = proxy_door(&door, Arc::clone(&listening));
            crate::net::listeners::seed_vm_report_door_for_tests(&control_sock, &door);

            let listener =
                ProxyListenerState::for_switch(&ControlChannel::Unix(control_sock.clone()));
            assert!(!listener.refresh().await, "the host says the proxy is down");
            let gate = steered_box_gate(listener);
            for name in ["github.com.", "api.github.com."] {
                let reply = lookup(&gate, name);
                assert_eq!(
                    reply.metadata.response_code,
                    ResponseCode::ServFail,
                    "{name}"
                );
                assert!(
                    addresses(&reply).is_empty(),
                    "{name}: SERVFAIL carries no address"
                );
            }
            let logged = capture.contents();
            for expected in [
                "answered SERVFAIL for a steered name",
                "name=github.com",
                "session_id=100.64.0.20",
            ] {
                assert!(
                    logged.contains(expected),
                    "the log carries {expected:?}: {logged}"
                );
            }

            crate::net::listeners::clear_vm_report_door_for_tests(&control_sock);
            door_task.abort();
        }

        /// Once the host reports the proxy's listener live, the lookup resolves to the proxy's
        /// address on the switch with one info line. When it stops again, the lookup fails closed.
        #[tokio::test]
        async fn a_steered_name_resolves_to_the_proxy_once_its_listener_is_live() {
            let capture = crate::test_harness::captured_log();
            let dir = tempfile::tempdir().expect("temp dir");
            let control_sock = dir.path().join("gvproxy.sock");
            let door = dir.path().join("guest-control.sock");
            let listening = Arc::new(AtomicBool::new(false));
            let door_task = proxy_door(&door, Arc::clone(&listening));
            crate::net::listeners::seed_vm_report_door_for_tests(&control_sock, &door);

            let gate = steered_box_gate(ProxyListenerState::for_switch(&ControlChannel::Unix(
                control_sock.clone(),
            )));
            lookup_until(&gate, "github.com.", ResponseCode::ServFail).await;

            // The state asks the host again on its own, so only the proxy's flag changes here.
            listening.store(true, Ordering::Release);
            let reply = lookup_until(&gate, "github.com.", ResponseCode::NoError).await;
            assert_eq!(
                addresses(&reply),
                vec![SwitchSubnet::default().box_egress_proxy_address()],
                "the steered name resolves to the proxy, never a real address"
            );
            assert!(
                capture
                    .contents()
                    .contains("the Box Egress Proxy's listener is live"),
                "the listener's return writes one info line"
            );

            listening.store(false, Ordering::Release);
            lookup_until(&gate, "github.com.", ResponseCode::ServFail).await;

            crate::net::listeners::clear_vm_report_door_for_tests(&control_sock);
            door_task.abort();
        }

        /// A proxy that stops while no box looks anything up is already down at the next lookup, so
        /// that lookup fails closed.
        #[tokio::test]
        async fn the_first_lookup_after_an_idle_stop_fails_closed() {
            let dir = tempfile::tempdir().expect("temp dir");
            let control_sock = dir.path().join("gvproxy.sock");
            let door = dir.path().join("guest-control.sock");
            let listening = Arc::new(AtomicBool::new(true));
            let asks = Arc::new(AtomicUsize::new(0));
            let door_task = counting_proxy_door(&door, Arc::clone(&listening), Arc::clone(&asks));
            crate::net::listeners::seed_vm_report_door_for_tests(&control_sock, &door);

            let listener =
                ProxyListenerState::for_switch(&ControlChannel::Unix(control_sock.clone()));
            let gate = steered_box_gate(listener.clone());
            lookup_until(&gate, "github.com.", ResponseCode::NoError).await;

            // The last lookup can leave one ask behind, and that ask alone
            // would see the stop. Two more can only be the state's own.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let seen = asks.load(Ordering::Acquire);
            while asks.load(Ordering::Acquire) < seen + 2 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the state did not keep asking with no lookups"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            listening.store(false, Ordering::Release);
            // Wait on the state's own asks: a lookup here would start one,
            // and the lookup below would no longer be the first.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while listener.last_answer() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the state did not learn of the stop on its own"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                lookup(&gate, "github.com.").metadata.response_code,
                ResponseCode::ServFail,
                "the first lookup after the idle stop"
            );

            crate::net::listeners::clear_vm_report_door_for_tests(&control_sock);
            door_task.abort();
        }

        /// The asks end with the switch's last gate, and the next box on the
        /// switch starts them again.
        #[tokio::test]
        async fn the_listener_asks_end_with_the_switchs_last_gate() {
            let dir = tempfile::tempdir().expect("temp dir");
            let control_sock = dir.path().join("gvproxy.sock");
            let door = dir.path().join("guest-control.sock");
            let asks = Arc::new(AtomicUsize::new(0));
            let door_task =
                counting_proxy_door(&door, Arc::new(AtomicBool::new(true)), Arc::clone(&asks));
            crate::net::listeners::seed_vm_report_door_for_tests(&control_sock, &door);
            let control = ControlChannel::Unix(control_sock.clone());

            let gate = steered_box_gate(ProxyListenerState::for_switch(&control));
            lookup_until(&gate, "github.com.", ResponseCode::NoError).await;
            drop(gate);

            // An ask in flight may land after the drop, so wait for a quiet
            // spell long enough to hold several asks.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                let before = asks.load(Ordering::Acquire);
                tokio::time::sleep(crate::net::dns::PROXY_LISTENER_CACHE * 4).await;
                if asks.load(Ordering::Acquire) == before {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the state still asks with no gate on the switch"
                );
            }

            let gate = steered_box_gate(ProxyListenerState::for_switch(&control));
            lookup_until(&gate, "github.com.", ResponseCode::NoError).await;

            crate::net::listeners::clear_vm_report_door_for_tests(&control_sock);
            door_task.abort();
        }

        /// A `dns`-steered box with a store reference, whose policy carries its accepted rule's
        /// upstream, resolves that upstream to the proxy's address while the proxy listens, and
        /// gets SERVFAIL while it does not. A name no rule names is not steered.
        #[tokio::test]
        async fn store_authority_of_a_dns_box_resolves_to_the_proxy() {
            let capture = crate::test_harness::captured_log();
            let dir = tempfile::tempdir().expect("temp dir");
            let control_sock = dir.path().join("gvproxy.sock");
            let door = dir.path().join("guest-control.sock");
            let listening = Arc::new(AtomicBool::new(false));
            let door_task = proxy_door(&door, Arc::clone(&listening));
            crate::net::listeners::seed_vm_report_door_for_tests(&control_sock, &door);

            // The policy the create request carries for a box whose store
            // reference a rule for `api.openai.com:443` accepted.
            let mut policy = steered_policy();
            if let Some(egress) = policy.egress.as_mut() {
                egress
                    .allow_dns_hosts
                    .get_or_insert_with(Vec::new)
                    .extend(["api.openai.com".to_string(), "example.com".to_string()]);
            }
            policy.credentialed_upstream = Some(boxes::CredentialedUpstream {
                store_upstreams: vec!["api.openai.com:443".to_string()],
                ..boxes::CredentialedUpstream::default()
            });
            let lease = Ipv4Addr::new(100, 64, 0, 21);
            let gate = BoxGate::for_box_steered(
                lease.to_string(),
                None,
                lease,
                &policy,
                SwitchSubnet::default(),
                None,
                ProxyListenerState::for_switch(&ControlChannel::Unix(control_sock.clone())),
            );

            let reply = lookup_until(&gate, "api.openai.com.", ResponseCode::ServFail).await;
            assert!(
                addresses(&reply).is_empty(),
                "SERVFAIL carries no address while the proxy is down"
            );

            listening.store(true, Ordering::Release);
            let reply = lookup_until(&gate, "api.openai.com.", ResponseCode::NoError).await;
            assert_eq!(
                addresses(&reply),
                vec![SwitchSubnet::default().box_egress_proxy_address()],
                "the rule's upstream resolves to the proxy, never a real address"
            );
            let reply = lookup(&gate, "github.com.");
            assert_eq!(
                addresses(&reply),
                vec![SwitchSubnet::default().box_egress_proxy_address()],
                "the GitHub module's hosts stay steered beside the store upstream"
            );
            let query = crate::net::dns_gate::tests::dns_query("example.com.", RecordType::A);
            let resolver = SocketAddrV4::new(SwitchSubnet::default().dns_server(), 53);
            assert!(
                gate.dns.intercept_query(&resolver, &query).is_none(),
                "a name no rule names is forwarded, not steered"
            );
            let logged = capture.contents();
            for expected in ["name=api.openai.com", "session_id=100.64.0.21"] {
                assert!(
                    logged.contains(expected),
                    "the log carries {expected:?}: {logged}"
                );
            }

            listening.store(false, Ordering::Release);
            lookup_until(&gate, "api.openai.com.", ResponseCode::ServFail).await;

            crate::net::listeners::clear_vm_report_door_for_tests(&control_sock);
            door_task.abort();
        }

        /// A GitHub grant box with `steering = "dns"` or `"both"`, its gate built as the VM host's
        /// attach builds it. While the host reports the proxy's listener live, github.com resolves
        /// to the proxy's address on the switch. While it is down, the lookup is SERVFAIL and never
        /// carries a real address.
        #[tokio::test]
        async fn a_dns_steered_grant_box_resolves_the_module_through_the_switch() {
            use boxes::core::bep::{BepSettings, GrantSource};
            for (index, steering) in [Steering::Dns, Steering::Both].into_iter().enumerate() {
                let dir = tempfile::tempdir().expect("temp dir");
                let control_sock = dir.path().join("gvproxy.sock");
                let door = dir.path().join("guest-control.sock");
                let listening = Arc::new(AtomicBool::new(false));
                let door_task = proxy_door(&door, Arc::clone(&listening));
                crate::net::listeners::seed_vm_report_door_for_tests(&control_sock, &door);

                // The policy the create request carries for a box whose
                // `minimal.toml` declares a broker GitHub grant.
                let mut policy = steered_policy();
                policy.credentialed_upstream = Some(boxes::CredentialedUpstream {
                    bep: BepSettings {
                        steering: Some(steering),
                        ..BepSettings::default()
                    },
                    secrets: [(
                        "GH_TOKEN".to_string(),
                        SecretGrant {
                            source: GrantSource::Broker,
                            scopes: vec!["github:user-token".to_string()],
                            mode: None,
                        },
                    )]
                    .into_iter()
                    .collect(),
                    store_upstreams: Vec::new(),
                });
                let lease = Ipv4Addr::new(100, 64, 0, 30 + u8::try_from(index).expect("small"));
                let gate = BoxGate::for_box_steered(
                    lease.to_string(),
                    None,
                    lease,
                    &policy,
                    SwitchSubnet::default(),
                    None,
                    ProxyListenerState::for_switch(&ControlChannel::Unix(control_sock.clone())),
                );
                let proxy = SwitchSubnet::default().box_egress_proxy_address();

                let down = lookup_until(&gate, "github.com.", ResponseCode::ServFail).await;
                assert!(
                    addresses(&down).is_empty(),
                    "{steering:?}: no address while down"
                );

                listening.store(true, Ordering::Release);
                for name in ["github.com.", "api.github.com."] {
                    let live = lookup_until(&gate, name, ResponseCode::NoError).await;
                    assert_eq!(
                        addresses(&live),
                        vec![proxy],
                        "{steering:?}: {name} resolves to the proxy, never a real address"
                    );
                }

                listening.store(false, Ordering::Release);
                let down = lookup_until(&gate, "github.com.", ResponseCode::ServFail).await;
                assert!(
                    addresses(&down).is_empty(),
                    "{steering:?}: fails closed again"
                );

                crate::net::listeners::clear_vm_report_door_for_tests(&control_sock);
                door_task.abort();
            }
        }

        /// A native host runs no proxy and has no VM host daemon to ask, so a steered name always
        /// gets SERVFAIL.
        #[tokio::test]
        async fn a_native_host_steered_name_gets_servfail() {
            let dir = tempfile::tempdir().expect("temp dir");
            let control = ControlChannel::Unix(dir.path().join("gvproxy.sock"));
            let listener = ProxyListenerState::for_switch(&control);
            assert!(!listener.refresh().await, "a native host has no one to ask");
            for gate in [
                steered_box_gate(listener),
                // A gate built without the switch's state steers too.
                BoxGate::for_box(
                    "100.64.0.21".to_string(),
                    Ipv4Addr::new(100, 64, 0, 21),
                    &steered_policy(),
                    SwitchSubnet::default(),
                    None,
                ),
            ] {
                for _ in 0..3 {
                    let reply = lookup(&gate, "github.com.");
                    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
                    assert!(addresses(&reply).is_empty());
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }

    /// The name the kernel's table of refusal reasons gives `rule`.
    fn table_name(rule: u8) -> &'static str {
        netcore::report::NAMES[usize::from(rule)]
    }

    /// A box policy whose egress allows `subnets` and every protocol.
    fn subnets_policy(subnets: &[&str]) -> boxes::BoxPolicy {
        host_exposure_policy(None, subnets.to_vec())
    }

    /// IPv4 destinations a box with an address of its own never reaches: link-local, loopback,
    /// and the shared range `100.64.0.0/10` outside the default switch's /16, at both ends of each
    /// range.
    fn always_refused() -> [Ipv4Addr; 8] {
        [
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(169, 254, 0, 1),
            Ipv4Addr::new(169, 254, 255, 254),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 255, 255, 254),
            Ipv4Addr::new(100, 65, 0, 1),
            Ipv4Addr::new(100, 100, 0, 1),
            Ipv4Addr::new(100, 127, 255, 254),
        ]
    }

    /// An Ethernet II + IPv6 + TCP SYN from the documentation prefix to `dst`:443.
    fn ipv6_tcp_frame(dst: std::net::Ipv6Addr) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x33, 0x33, 0x00, 0x00, 0x00, 0x01]); // dst MAC
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        f.extend_from_slice(&0x86DDu16.to_be_bytes()); // EtherType: IPv6
        f.extend_from_slice(&[0x60, 0, 0, 0]); // version 6
        f.extend_from_slice(&20u16.to_be_bytes()); // payload length
        f.push(IPPROTO_TCP); // next header
        f.push(64); // hop limit
        f.extend_from_slice(&std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9).octets());
        f.extend_from_slice(&dst.octets());
        f.extend_from_slice(&40000u16.to_be_bytes());
        f.extend_from_slice(&443u16.to_be_bytes());
        f.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, SYN, 0xff, 0xff, 0, 0, 0, 0]);
        f
    }

    /// The gate's rules refuse `frame` under the table's `rule`, and the relay does not forward it.
    async fn refused_under(harness: &mut RelayHarness, frame: &[u8], rule: u8, what: &str) {
        let gate = harness.gate.as_ref().expect("the harness relay is gated");
        assert_eq!(
            shared_refusal(gate.relay_rules(), frame).map(|refusal| refusal.rule),
            Some(table_name(rule)),
            "{what}"
        );
        assert!(!reaches_switch(harness, frame).await, "{what}");
    }

    /// A box that allows every address, or that declares no egress at all, is refused at
    /// link-local, loopback and the shared range outside its switch, over TCP and UDP. The daemon
    /// log names the first refusal, at the metadata address, by the table's name. The log is
    /// rate-limited per box and rule, so the later refusals add no line.
    #[tokio::test]
    async fn own_address_box_never_reaches_always_refused_ranges() {
        let capture = crate::test_harness::captured_log();
        let no_egress = boxes::BoxPolicy::new(None, None);
        for policy in [subnets_policy(&["0.0.0.0/0"]), no_egress] {
            let mut harness = spawn_named_relay_for(LEASE, Some("open"), Some(&policy), |_| {});
            for dst in always_refused() {
                refused_under(
                    &mut harness,
                    &egress_tcp_frame(LEASE, dst, 443),
                    netcore::report::INFRASTRUCTURE,
                    &format!("tcp {dst}:443 is refused whatever the allow list says"),
                )
                .await;
                refused_under(
                    &mut harness,
                    &udp_frame(LEASE, 40000, dst, 53),
                    netcore::report::INFRASTRUCTURE,
                    &format!("udp {dst}:53 is refused whatever the allow list says"),
                )
                .await;
            }
            let public = egress_tcp_frame(LEASE, Ipv4Addr::new(203, 0, 113, 7), 443);
            assert!(
                reaches_switch(&mut harness, &public).await,
                "the same box still reaches a public address"
            );
        }
        let logged = capture.contents();
        for expected in [
            "box=\"open\"",
            "remote_addr=169.254.169.254:443",
            &format!(
                "rule_matched=\"{}\"",
                table_name(netcore::report::INFRASTRUCTURE)
            ),
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }
    }

    /// Every IPv6 frame a box sends is refused, even when its allow list holds `::/0`, and the
    /// daemon log names the refusal by the table's name.
    #[tokio::test]
    async fn own_address_box_sends_no_ipv6() {
        let capture = crate::test_harness::captured_log();
        let mut harness = spawn_test_relay(&subnets_policy(&["0.0.0.0/0", "::/0"]));
        for dst in [
            std::net::Ipv6Addr::LOCALHOST,
            std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
        ] {
            refused_under(
                &mut harness,
                &ipv6_tcp_frame(dst),
                netcore::report::IPV6,
                &format!("an IPv6 frame to {dst} is refused"),
            )
            .await;
        }
        refused_under(
            &mut harness,
            &ipv6_frame(),
            netcore::report::IPV6,
            "an IPv6 frame with no transport is refused",
        )
        .await;
        let logged = capture.contents();
        let expected = format!("rule_matched=\"{}\"", table_name(netcore::report::IPV6));
        assert!(
            logged.contains(&expected),
            "missing {expected:?} in: {logged}"
        );
    }

    /// A box that allows no address still reaches its DNS resolver and, when the host exposes a
    /// port, that port at `host.min.internal`. A box that declares a credentialed upstream and
    /// allows no address still reaches the credential proxy. The node address opens at the hostname
    /// proxy's port alone.
    #[tokio::test]
    async fn declared_openings_stay_reachable() {
        let subnet = SwitchSubnet::default();

        let mut nothing = spawn_test_relay(&undeclared_destination_egress());
        let resolver = udp_frame(LEASE, 40000, subnet.gateway(), 53);
        assert!(
            reaches_switch(&mut nothing, &resolver).await,
            "the DNS resolver is reached by a box that allows no address"
        );
        let elsewhere = egress_tcp_frame(LEASE, Ipv4Addr::new(203, 0, 113, 7), 443);
        assert!(
            !reaches_switch(&mut nothing, &elsewhere).await,
            "the same box is refused anywhere else"
        );

        let mut laned_policy = undeclared_destination_egress();
        laned_policy.credentialed_upstream = Some(boxes::CredentialedUpstream::default());
        let mut laned = spawn_test_relay(&laned_policy);
        let to_proxy = egress_tcp_frame(
            LEASE,
            subnet.box_egress_proxy_address(),
            egress::PROXY_LISTENER_PORT,
        );
        assert!(
            reaches_switch(&mut laned, &to_proxy).await,
            "the credential proxy is reached by a box that declares an upstream and allows no address"
        );

        let dir = tempfile::tempdir().unwrap();
        let table = host_exposures_in(dir.path(), "[host-exposures.db]\nport = 5432\n");
        let host_policy = host_exposure_policy(Some(vec!["host.min.internal"]), Vec::new());
        let mut host = native_relay_with_table(&host_policy, &table);
        let exposed = egress_tcp_frame(LEASE, subnet.host_alias(), 5432);
        assert!(
            reaches_switch(&mut host, &exposed).await,
            "the port the host exposes is reached by a box that names only the host"
        );

        const PROXY_PORT: u16 = 8053;
        let rules = shared_rules(
            &undeclared_destination_egress(),
            subnet,
            LEASE,
            Some(PROXY_PORT),
        );
        let node = subnet.daemon_ip();
        assert_eq!(
            shared_refusal(&rules, &tcp_syn_frame(LEASE, node, PROXY_PORT))
                .map(|refusal| refusal.reason),
            Some(DropReason::UndeclaredSubnet {
                dst: node.octets(),
                proto: IPPROTO_TCP,
            }),
            "the hostname proxy's port on the node address is decided by the box's rules"
        );
        let open = shared_rules(
            &subnets_policy(&["0.0.0.0/0"]),
            subnet,
            LEASE,
            Some(PROXY_PORT),
        );
        assert_eq!(
            shared_refusal(&open, &tcp_syn_frame(LEASE, node, PROXY_PORT)),
            None,
            "a box whose rules admit the node address reaches the hostname proxy"
        );
        assert_eq!(
            shared_refusal(&open, &tcp_syn_frame(LEASE, node, 22)).map(|refusal| refusal.rule),
            Some(table_name(netcore::report::INFRASTRUCTURE)),
            "every other port on the node address is refused"
        );
    }

    /// A box whose allow list names only `10.0.0.0/8` reaches that block and is refused at every
    /// other private block. The daemon log names the first refusal as an infrastructure
    /// destination.
    #[tokio::test]
    async fn private_address_needs_a_covering_subnet() {
        let capture = crate::test_harness::captured_log();
        let mut harness = spawn_named_relay_for(
            LEASE,
            Some("lan"),
            Some(&subnets_policy(&["10.0.0.0/8"])),
            |_| {},
        );
        let covered = egress_tcp_frame(LEASE, Ipv4Addr::new(10, 1, 2, 3), 443);
        assert!(
            reaches_switch(&mut harness, &covered).await,
            "a private address a listed subnet covers is reached"
        );
        for dst in [Ipv4Addr::new(172, 16, 0, 1), Ipv4Addr::new(192, 168, 1, 1)] {
            refused_under(
                &mut harness,
                &egress_tcp_frame(LEASE, dst, 443),
                netcore::report::INFRASTRUCTURE,
                &format!("{dst} is private and no listed subnet covers it"),
            )
            .await;
        }
        let logged = capture.contents();
        for expected in [
            "box=\"lan\"",
            "remote_addr=172.16.0.1:443",
            &format!(
                "rule_matched=\"{}\"",
                table_name(netcore::report::INFRASTRUCTURE)
            ),
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }
    }

    /// Each refusal the relay makes is logged under the name the kernel's table of refusal reasons
    /// gives it, the name the VM host daemon's gate logs for the same refusal.
    #[tokio::test]
    async fn refusal_reason_names_match_the_table() {
        use netcore::report;

        let capture = crate::test_harness::captured_log();
        let subnet = SwitchSubnet::default();
        let public = Ipv4Addr::new(203, 0, 113, 7);
        let mut vlan = vec![
            0x52, 0x54, 0, 0, 0, 1, 0x52, 0x54, 0, 0, 0, 2, 0x81, 0x00, 0, 1, 0x08, 0x00,
        ];
        vlan.extend_from_slice(&egress_tcp_frame(LEASE, public, 443)[14..]);
        let mut short = egress_tcp_frame(LEASE, public, 443);
        short.truncate(24);
        let tcp_only = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(vec!["10.0.0.0/8".to_owned()]),
                allow_dns_hosts: None,
                deny_subnets: Some(vec!["10.9.0.0/16".to_owned()]),
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let cases = [
            (
                "IPv6 from an allow-everything box",
                ipv6_frame(),
                report::IPV6,
            ),
            ("a VLAN-tagged frame", vlan, report::UNDECLARED_ETHERTYPE),
            (
                "an IPv4 frame cut before its addresses",
                short,
                report::TRUNCATED_IPV4,
            ),
            (
                "UDP from a TCP-only box",
                udp_frame(LEASE, 40000, Ipv4Addr::new(10, 1, 2, 3), 123),
                report::UNDECLARED_PROTOCOL,
            ),
            (
                "a denied subnet inside the allow list",
                egress_tcp_frame(LEASE, Ipv4Addr::new(10, 9, 0, 1), 443),
                report::DENIED_SUBNET,
            ),
            (
                "a public address outside the allow list",
                egress_tcp_frame(LEASE, public, 443),
                report::UNDECLARED_SUBNET,
            ),
            (
                "the credential proxy from a box with no upstream",
                egress_tcp_frame(
                    LEASE,
                    subnet.box_egress_proxy_address(),
                    egress::PROXY_LISTENER_PORT,
                ),
                report::PROXY_LANE,
            ),
            (
                "a host port on a switch that exposes none",
                egress_tcp_frame(LEASE, subnet.host_alias(), 5432),
                report::HOST_ALIAS,
            ),
            (
                "the gateway off the DNS port",
                egress_tcp_frame(LEASE, subnet.gateway(), 443),
                report::SWITCH_CONTROL,
            ),
            (
                "the metadata address",
                egress_tcp_frame(LEASE, Ipv4Addr::new(169, 254, 169, 254), 80),
                report::INFRASTRUCTURE,
            ),
        ];
        let mut harness = spawn_test_relay(&tcp_only);
        for (what, frame, rule) in &cases {
            refused_under(&mut harness, frame, *rule, what).await;
        }
        let logged = capture.contents();
        for (what, _, rule) in &cases {
            let expected = format!("rule_matched=\"{}\"", table_name(*rule));
            assert!(
                logged.contains(&expected),
                "{what}: missing {expected:?} in: {logged}"
            );
        }
    }
}
