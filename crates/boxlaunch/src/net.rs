//! The box's network: what the daemon asks for ([`Network`]), the launch's
//! side of building it, and the hand-over of a tap's descriptor.
//!
//! The order is the kernel's ([`boxplan::net::net_plan`]): the launch walks
//! that plan one step at a time, as it walks the credential drop, so nothing
//! here decides what comes before what. It runs as the launch's first stage
//! after its id maps, while the launch still sees the daemon's `/dev` and
//! `/proc`: the device a tap is made from and the setting that turns IPv6
//! off never have to exist inside the box.
//!
//! For a box with an address of its own the launch makes a tap inside the
//! box's network namespace, gives it its address and route, and sends the
//! tap's descriptor to the daemon over the control socket. It then closes
//! its own copy, so the daemon holds the only way out of the box before the
//! box's program exists. A box with no network gets loopback, brought up. A
//! box on the host's network gets nothing done to it at all.
//!
//! Everything the launch does here is a raw system call on plain data built
//! before the clone: `open`, `write`, `close`, `socket`, `ioctl`, `sendmsg`.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

use boxplan::net::{Ipv6, Mode, NetStep, net_plan};
use boxplan::status::Stage;

use crate::child::{ChildPlan, close, errno};

/// The length of an interface name's buffer, its terminating NUL included
/// (the kernel's `IFNAMSIZ`).
const NAME_BUFFER: usize = 16;

/// The longest interface name.
const NAME_MAX: usize = NAME_BUFFER - 1;

/// An interface name as the kernel reads it.
type Name = [libc::c_char; NAME_BUFFER];

/// The byte that travels with the tap's descriptor.
const TAP_BYTE: u8 = b't';

// The ioctl requests, as the `long` a raw system call takes. `TUNSETIFF` is
// `_IOW('T', 202, int)` in the generic encoding, which x86_64 and aarch64
// share; the rest are plain numbers on every architecture.
const TUNSETIFF: libc::c_long = 0x4004_54CA;
const SIOCADDRT: libc::c_long = 0x890B;
const SIOCGIFFLAGS: libc::c_long = 0x8913;
const SIOCSIFFLAGS: libc::c_long = 0x8914;
const SIOCSIFADDR: libc::c_long = 0x8916;
const SIOCSIFNETMASK: libc::c_long = 0x891C;
const SIOCSIFMTU: libc::c_long = 0x8922;

/// `IFF_UP`: the interface is up.
const IFF_UP: libc::c_short = 0x1;
/// `IFF_TAP | IFF_NO_PI`: an Ethernet-level device whose frames carry no
/// extra header.
const TAP_FLAGS: libc::c_short = 0x1002;
/// `RTF_UP | RTF_GATEWAY`: a usable route through a gateway.
const ROUTE_FLAGS: libc::c_ushort = 0x3;
/// `AF_INET`, as an address's family field holds it.
const INET: libc::sa_family_t = 2;

/// `struct ifreq` for the flags requests and `TUNSETIFF`.
#[repr(C)]
struct IfFlags {
    name: Name,
    flags: libc::c_short,
    rest: [u8; 22],
}

/// `struct ifreq` for the address requests.
#[repr(C)]
struct IfAddress {
    name: Name,
    address: libc::sockaddr_in,
    rest: [u8; 8],
}

/// `struct ifreq` for the MTU request.
#[repr(C)]
struct IfMtu {
    name: Name,
    mtu: libc::c_int,
    rest: [u8; 20],
}

/// `struct rtentry`, as the kernel's `linux/route.h` lays it out.
#[repr(C)]
struct RouteEntry {
    pad1: libc::c_ulong,
    destination: libc::sockaddr_in,
    gateway: libc::sockaddr_in,
    mask: libc::sockaddr_in,
    flags: libc::c_ushort,
    pad2: libc::c_short,
    pad3: libc::c_ulong,
    pad4: *mut libc::c_void,
    metric: libc::c_short,
    device: *mut libc::c_char,
    mtu: libc::c_ulong,
    window: libc::c_ulong,
    irtt: libc::c_ushort,
}

/// The kernel's `struct user_msghdr`: what `sendmsg` and `recvmsg` take.
/// Spelled out here because the C library's own structure differs between
/// C libraries, and the launch calls the kernel directly.
#[repr(C)]
pub(crate) struct Message {
    pub(crate) name: *mut libc::c_void,
    pub(crate) name_len: libc::c_int,
    pub(crate) parts: *mut libc::iovec,
    pub(crate) parts_len: usize,
    pub(crate) control: *mut libc::c_void,
    pub(crate) control_len: usize,
    pub(crate) flags: libc::c_int,
}

/// One control message that carries one descriptor: the kernel's `struct
/// cmsghdr` and its payload.
#[repr(C)]
pub(crate) struct Rights {
    pub(crate) len: usize,
    pub(crate) level: libc::c_int,
    pub(crate) kind: libc::c_int,
    pub(crate) fd: libc::c_int,
}

/// The length a [`Rights`] message declares: its header and one descriptor,
/// without the padding after it (`CMSG_LEN(sizeof(int))`).
pub(crate) const RIGHTS_LEN: usize = 20;

/// The length of a control message's header alone (`CMSG_LEN(0)`).
const HEADER_LEN: usize = 16;

/// How many descriptors one received message is given room for.
const RECEIVED_ROOM: usize = 4;

/// Room for one control message of up to [`RECEIVED_ROOM`] descriptors: the
/// kernel's `struct cmsghdr` and its payload. A message is received into
/// this and not into a [`Rights`], whose padding holds a second descriptor
/// without a word: every descriptor a message brings is then installed
/// where [`Self::descriptors`] names it, and can be closed. The kernel
/// installs none beyond the room, and says so with `MSG_CTRUNC`.
#[repr(C)]
pub(crate) struct ReceivedRights {
    pub(crate) len: usize,
    pub(crate) level: libc::c_int,
    pub(crate) kind: libc::c_int,
    pub(crate) fds: [libc::c_int; RECEIVED_ROOM],
}

impl ReceivedRights {
    /// Nothing received yet.
    pub(crate) const fn empty() -> Self {
        Self {
            len: 0,
            level: 0,
            kind: 0,
            fds: [-1; RECEIVED_ROOM],
        }
    }

    /// The descriptors the message brought, which the receiver now holds:
    /// as many as its length says when it carries rights, and none
    /// otherwise. Allocates nothing and cannot panic.
    pub(crate) fn descriptors(&self) -> &[libc::c_int] {
        if self.level != libc::SOL_SOCKET || self.kind != libc::SCM_RIGHTS {
            return &[];
        }
        let count = self.len.saturating_sub(HEADER_LEN) / size_of::<libc::c_int>();
        self.fds.get(..count.min(RECEIVED_ROOM)).unwrap_or(&[])
    }
}

// The layouts above are the kernel's on a 64-bit machine. A build for
// anything else stops here.
const _: () = assert!(size_of::<IfFlags>() == 40);
const _: () = assert!(size_of::<IfAddress>() == 40);
const _: () = assert!(size_of::<IfMtu>() == 40);
const _: () = assert!(size_of::<RouteEntry>() == 120);
const _: () = assert!(size_of::<Message>() == 56);
const _: () = assert!(size_of::<Rights>() == 24);
const _: () = assert!(size_of::<ReceivedRights>() == HEADER_LEN + 4 * RECEIVED_ROOM);

/// A tap for a box with an address of its own: the interface's name inside
/// the box, its address and netmask, the gateway its default route goes
/// through, and whether it carries IPv6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tap {
    name: Name,
    address: Ipv4Addr,
    netmask: Ipv4Addr,
    gateway: Ipv4Addr,
    mtu: Option<u16>,
    ipv6: Ipv6,
}

impl Tap {
    /// A tap named `name` with `address` under `netmask`, routing everything
    /// else through `gateway`, which must be an address on that network (the
    /// kernel refuses a route through a gateway it cannot reach, and the
    /// launch then fails at its network stage).
    ///
    /// With [`Ipv6::Off`] the interface is born without an IPv6 address and
    /// sends no IPv6 frame; loopback keeps `::1`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when `name` is not an interface name: empty, longer
    /// than fifteen bytes, `lo`, or holding anything but ASCII letters,
    /// digits, `-` and `_`.
    pub fn new(
        name: &str,
        address: Ipv4Addr,
        netmask: Ipv4Addr,
        gateway: Ipv4Addr,
        ipv6: Ipv6,
    ) -> io::Result<Self> {
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
        if name.is_empty() || name.len() > NAME_MAX || name == "lo" || !name.bytes().all(plain) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name:?} is not a name a box's interface can have"),
            ));
        }
        Ok(Self {
            name: name_of(name.as_bytes()),
            address,
            netmask,
            gateway,
            mtu: None,
            ipv6,
        })
    }

    /// The same tap with its MTU set; without this the kernel's default
    /// stands.
    #[must_use]
    pub fn with_mtu(mut self, mtu: u16) -> Self {
        self.mtu = Some(mtu);
        self
    }
}

/// `bytes` as an interface name: at most fifteen of them, then NULs.
const fn name_of(bytes: &[u8]) -> Name {
    let mut name: Name = [0; NAME_BUFFER];
    let mut index = 0;
    while index < bytes.len() && index < NAME_MAX {
        name[index] = libc::c_char::from_ne_bytes([bytes[index]]);
        index += 1;
    }
    name
}

/// Loopback's name.
const LOOPBACK: Name = name_of(b"lo");

/// How a box is connected. The three ways are the architecture's.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Network {
    /// The daemon's own network namespace: the launch makes no namespace and
    /// touches nothing.
    #[default]
    Host,
    /// A network namespace of its own holding loopback, brought up, and
    /// nothing else.
    None,
    /// A network namespace of its own with loopback and one tap, whose
    /// descriptor the launch hands to the daemon.
    OwnIp(Tap),
}

impl Network {
    /// The kernel's name for this way of connecting a box.
    fn mode(&self) -> Mode {
        match self {
            Network::Host => Mode::HostIp,
            Network::None => Mode::None,
            Network::OwnIp(_) => Mode::OwnIp,
        }
    }

    /// Whether the box gets a network namespace of its own.
    pub(crate) fn own_namespace(&self) -> bool {
        !matches!(self, Network::Host)
    }

    /// Whether the launch hands a tap's descriptor to the daemon.
    pub(crate) fn hands_over_a_tap(&self) -> bool {
        matches!(self, Network::OwnIp(_))
    }

    /// What the launch reads: the kernel's plan for this mode, and the
    /// tap's parameters as plain data.
    pub(crate) fn raw(&self) -> RawNet {
        let unset = Ipv4Addr::UNSPECIFIED;
        let (name, address, netmask, gateway, mtu, ipv6) = match self {
            Network::Host | Network::None => {
                ([0; NAME_BUFFER], unset, unset, unset, None, Ipv6::On)
            }
            Network::OwnIp(tap) => (
                tap.name,
                tap.address,
                tap.netmask,
                tap.gateway,
                tap.mtu,
                tap.ipv6,
            ),
        };
        RawNet {
            steps: net_plan(self.mode(), ipv6),
            name,
            address: inet(address),
            netmask: inet(netmask),
            gateway: inet(gateway),
            mtu: mtu.map_or(0, libc::c_int::from),
        }
    }
}

/// `address` as a socket address of the kernel's.
fn inet(address: Ipv4Addr) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: INET,
        sin_port: 0,
        sin_addr: libc::in_addr {
            // The octets in the order they travel, which is the field's.
            s_addr: u32::from_ne_bytes(address.octets()),
        },
        sin_zero: [0; 8],
    }
}

/// A box's network as the launch reads it. Plain data: the launch owns a
/// copy after the clone.
#[derive(Clone, Copy)]
pub(crate) struct RawNet {
    /// The steps, in the kernel's order. The last is the report.
    steps: &'static [NetStep],
    /// The tap's name; all NULs when there is none.
    name: Name,
    /// The tap's address.
    address: libc::sockaddr_in,
    /// Its netmask.
    netmask: libc::sockaddr_in,
    /// The gateway of the default route.
    gateway: libc::sockaddr_in,
    /// The tap's MTU, or zero to leave the kernel's.
    mtu: libc::c_int,
}

/// One `ioctl` on `fd`, with `request` and a pointer to its argument.
///
/// # Safety
///
/// `argument` must point to the structure `request` reads and writes, live
/// for the call.
pub(crate) unsafe fn ioctl<T>(fd: libc::c_int, request: libc::c_long, argument: *mut T) -> bool {
    // SAFETY: the caller's contract; a raw system call, async-signal-safe.
    unsafe { libc::syscall(libc::SYS_ioctl, fd, request, argument) != -1 }
}

impl ChildPlan {
    /// Builds the box's network: every step of the kernel's plan but the
    /// report, which the caller writes as the stage's record. A step that
    /// fails reports the network stage as failed with its error number and
    /// ends the launch; a tap that exists then goes with the launch, because
    /// nothing else holds it.
    ///
    /// Calls: `open`, `write`, `close`, `socket`, `ioctl`, `sendmsg`.
    pub(crate) fn build_network(&self) {
        let mut tap: libc::c_int = -1;
        let mut socket: libc::c_int = -1;
        for step in self.net.steps {
            match step {
                NetStep::DisableIpv6ForNewDevices => self.ipv6_off_for_new_devices(),
                NetStep::CreateTap => tap = self.create_tap(),
                NetStep::SetAddress => {
                    socket = self.control_socket(socket);
                    self.set_address(socket);
                }
                NetStep::LoopbackUp => {
                    socket = self.control_socket(socket);
                    self.link_up(socket, LOOPBACK);
                }
                NetStep::TapUp => {
                    socket = self.control_socket(socket);
                    self.link_up(socket, self.net.name);
                }
                NetStep::AddDefaultRoute => {
                    socket = self.control_socket(socket);
                    self.add_default_route(socket);
                }
                NetStep::HandOver => self.hand_over(tap),
                NetStep::CloseOwnCopy => close(tap),
                // The caller's: the stage's record.
                NetStep::Report => {}
            }
        }
        if socket != -1 {
            close(socket);
        }
    }

    /// The network stage failed with the error the last call left.
    fn network_failed(&self) -> ! {
        self.fail(Stage::NetworkReady, errno())
    }

    /// Turns IPv6 off for devices not yet made, in this network namespace:
    /// one write. Devices that exist keep what they have, loopback's `::1`
    /// included. A kernel with no such setting has no IPv6 to turn off.
    fn ipv6_off_for_new_devices(&self) {
        // SAFETY: open with a static NUL-terminated path; async-signal-safe.
        let setting = unsafe {
            libc::open(
                c"/proc/sys/net/ipv6/conf/default/disable_ipv6".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            )
        };
        if setting == -1 {
            if errno() == libc::ENOENT {
                return;
            }
            self.network_failed();
        }
        // SAFETY: write of one byte from a static; async-signal-safe.
        if unsafe { libc::write(setting, c"1".as_ptr().cast(), 1) } != 1 {
            self.network_failed();
        }
        close(setting);
    }

    /// Makes the tap and returns its descriptor. It is born down and sends
    /// nothing.
    fn create_tap(&self) -> libc::c_int {
        // SAFETY: open with a static NUL-terminated path; async-signal-safe.
        let tap = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if tap == -1 {
            self.network_failed();
        }
        let mut request = IfFlags {
            name: self.net.name,
            flags: TAP_FLAGS,
            rest: [0; 22],
        };
        // SAFETY: TUNSETIFF reads a `struct ifreq`, which `request` is.
        if !unsafe { ioctl(tap, TUNSETIFF, &raw mut request) } {
            self.network_failed();
        }
        tap
    }

    /// The socket the interface requests go through: `socket` when it is
    /// open already, else a new one.
    fn control_socket(&self, socket: libc::c_int) -> libc::c_int {
        if socket != -1 {
            return socket;
        }
        // SAFETY: socket takes no pointers; async-signal-safe.
        let made = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if made == -1 {
            self.network_failed();
        }
        made
    }

    /// Sets the tap's address, netmask and, when the plan names one, MTU.
    fn set_address(&self, socket: libc::c_int) {
        let mut address = IfAddress {
            name: self.net.name,
            address: self.net.address,
            rest: [0; 8],
        };
        let mut netmask = IfAddress {
            name: self.net.name,
            address: self.net.netmask,
            rest: [0; 8],
        };
        // SAFETY: both requests read a `struct ifreq`, which these are.
        let set = unsafe {
            ioctl(socket, SIOCSIFADDR, &raw mut address)
                && ioctl(socket, SIOCSIFNETMASK, &raw mut netmask)
        };
        if !set {
            self.network_failed();
        }
        if self.net.mtu != 0 {
            let mut mtu = IfMtu {
                name: self.net.name,
                mtu: self.net.mtu,
                rest: [0; 20],
            };
            // SAFETY: SIOCSIFMTU reads a `struct ifreq`, which `mtu` is.
            if !unsafe { ioctl(socket, SIOCSIFMTU, &raw mut mtu) } {
                self.network_failed();
            }
        }
    }

    /// Brings the interface `name` up.
    fn link_up(&self, socket: libc::c_int, name: Name) {
        let mut request = IfFlags {
            name,
            flags: 0,
            rest: [0; 22],
        };
        // SAFETY: SIOCGIFFLAGS writes into a `struct ifreq`, which `request`
        // is.
        if !unsafe { ioctl(socket, SIOCGIFFLAGS, &raw mut request) } {
            self.network_failed();
        }
        request.flags |= IFF_UP;
        // SAFETY: SIOCSIFFLAGS reads the same structure.
        if !unsafe { ioctl(socket, SIOCSIFFLAGS, &raw mut request) } {
            self.network_failed();
        }
    }

    /// Adds the default route: everything through the plan's gateway, by way
    /// of the tap.
    fn add_default_route(&self, socket: libc::c_int) {
        let anywhere = inet_any();
        let mut device = self.net.name;
        let mut route = RouteEntry {
            pad1: 0,
            destination: anywhere,
            gateway: self.net.gateway,
            mask: anywhere,
            flags: ROUTE_FLAGS,
            pad2: 0,
            pad3: 0,
            pad4: std::ptr::null_mut(),
            metric: 0,
            device: device.as_mut_ptr(),
            mtu: 0,
            window: 0,
            irtt: 0,
        };
        // SAFETY: SIOCADDRT reads a `struct rtentry`, which `route` is, and
        // the name `route.device` points to, which outlives the call.
        if !unsafe { ioctl(socket, SIOCADDRT, &raw mut route) } {
            self.network_failed();
        }
    }

    /// Sends the tap's descriptor to the daemon over the control socket.
    fn hand_over(&self, tap: libc::c_int) {
        if !self.faults.keep_tap && !self.send_descriptor(tap, TAP_BYTE) {
            self.network_failed();
        }
    }

    /// Sends `descriptor` to the daemon over the control socket, with one
    /// `byte` for it to travel with, which says what it is. Whether it was
    /// sent: when not, the error number is the call's.
    ///
    /// Async-signal-safe. Calls: `sendmsg`.
    pub(crate) fn send_descriptor(&self, descriptor: libc::c_int, byte: u8) -> bool {
        let mut byte = byte;
        let mut part = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        let mut rights = Rights {
            len: RIGHTS_LEN,
            level: libc::SOL_SOCKET,
            kind: libc::SCM_RIGHTS,
            fd: descriptor,
        };
        let message = Message {
            name: std::ptr::null_mut(),
            name_len: 0,
            parts: &raw mut part,
            parts_len: 1,
            control: (&raw mut rights).cast(),
            control_len: size_of::<Rights>(),
            flags: 0,
        };
        loop {
            // SAFETY: sendmsg reads `message` and what it points to, all
            // locals that outlive the call; async-signal-safe.
            let sent = unsafe {
                libc::syscall(
                    libc::SYS_sendmsg,
                    self.control_r,
                    &raw const message,
                    libc::MSG_NOSIGNAL,
                )
            };
            if sent == 1 {
                return true;
            }
            if sent == -1 && errno() == libc::EINTR {
                continue;
            }
            return false;
        }
    }
}

/// The address that stands for every address.
fn inet_any() -> libc::sockaddr_in {
    inet(Ipv4Addr::UNSPECIFIED)
}

/// Takes the tap's descriptor the launch sent over `control`, close-on-exec.
/// The launch sends it before it reports its network stage, so once that
/// record is read the descriptor is there: this does not wait.
///
/// # Errors
///
/// `WouldBlock` when nothing was sent; `InvalidData` when what was sent is
/// not one byte with one descriptor; otherwise the error of `recvmsg`.
pub(crate) fn receive_tap(control: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    receive_descriptor(
        control,
        TAP_BYTE,
        "the launch reported its network without handing over one tap",
    )
}

/// Takes the one descriptor the launch sent over `control` with the byte
/// `wanted`,
/// close-on-exec. The launch sends it before the record that says so, so
/// once that record is read the descriptor is there: this does not wait.
///
/// # Errors
///
/// `WouldBlock` when nothing was sent; `InvalidData`, saying `otherwise`,
/// when what was sent is not that byte with one descriptor.
pub(crate) fn receive_descriptor(
    control: BorrowedFd<'_>,
    wanted: u8,
    otherwise: &'static str,
) -> io::Result<OwnedFd> {
    let mut byte = 0_u8;
    let mut part = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    let mut rights = ReceivedRights::empty();
    let mut message = Message {
        name: std::ptr::null_mut(),
        name_len: 0,
        parts: &raw mut part,
        parts_len: 1,
        control: (&raw mut rights).cast(),
        control_len: size_of::<ReceivedRights>(),
        flags: 0,
    };
    let received = loop {
        // SAFETY: recvmsg writes into `message` and what it points to, all
        // locals that outlive the call.
        let received = unsafe {
            libc::syscall(
                libc::SYS_recvmsg,
                control.as_raw_fd(),
                &raw mut message,
                libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT,
            )
        };
        if received != -1 {
            break received;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    // Every descriptor the message brought is taken before anything can
    // return, so that a refused message leaves none of them open here.
    let mut brought: Vec<OwnedFd> = rights
        .descriptors()
        .iter()
        .filter(|fd| **fd >= 0)
        // SAFETY: the kernel installed each of these in this process for
        // this message, and nothing else owns it.
        .map(|fd| unsafe { OwnedFd::from_raw_fd(*fd) })
        .collect();
    let truncated = message.flags & libc::MSG_CTRUNC != 0;
    if brought.len() == 1
        && received == 1
        && byte == wanted
        && !truncated
        && let Some(sent) = brought.pop()
    {
        return Ok(sent);
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, otherwise))
}

#[cfg(test)]
mod tests {
    use boxplan::net::{NetState, run};

    use super::*;

    fn tap(name: &str, ipv6: Ipv6) -> io::Result<Tap> {
        Tap::new(
            name,
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(100, 64, 0, 1),
            ipv6,
        )
    }

    /// A tap's name is one the kernel takes as an interface name, and never
    /// loopback's.
    #[test]
    fn a_tap_has_an_interface_name() {
        for good in ["tap0", "box-tap_1", "a", "fifteen-bytes-x"] {
            assert!(tap(good, Ipv6::Off).is_ok(), "{good}");
        }
        for bad in [
            "",
            "lo",
            "sixteen-bytes-xx",
            "a/b",
            "a b",
            "a:1",
            "..",
            "t\u{e4}p",
            "a\0b",
        ] {
            let refused = tap(bad, Ipv6::Off).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        }
    }

    /// What the launch walks is the kernel's plan for the mode, and the
    /// kernel's own model accepts every step of it and ends as planned.
    #[test]
    fn the_launch_walks_the_kernels_plan_for_each_mode() {
        let cases = [
            (Network::Host, Mode::HostIp, Ipv6::On),
            (Network::None, Mode::None, Ipv6::On),
            (
                Network::OwnIp(tap("tap0", Ipv6::Off).unwrap()),
                Mode::OwnIp,
                Ipv6::Off,
            ),
            (
                Network::OwnIp(tap("tap0", Ipv6::On).unwrap()),
                Mode::OwnIp,
                Ipv6::On,
            ),
        ];
        for (network, mode, ipv6) in cases {
            let raw = network.raw();
            assert_eq!(raw.steps, net_plan(mode, ipv6), "{network:?}");
            assert_eq!(raw.steps.last(), Some(&NetStep::Report), "{network:?}");
            let end = run(NetState::initial(mode, ipv6), raw.steps).unwrap();
            assert!(end.reported && end.as_planned(), "{network:?}: {end:?}");
            assert_eq!(network.own_namespace(), mode != Mode::HostIp);
            assert_eq!(network.hands_over_a_tap(), mode == Mode::OwnIp);
        }
    }

    /// The tap's parameters reach the launch as the kernel reads them: the
    /// name NUL-terminated, each address in the order its bytes travel.
    #[test]
    fn a_taps_parameters_are_laid_out_for_the_kernel() {
        let raw = Network::OwnIp(tap("tap0", Ipv6::Off).unwrap().with_mtu(1400)).raw();
        let name: Vec<u8> = raw.name.iter().map(|c| c.to_ne_bytes()[0]).collect();
        assert_eq!(name, b"tap0\0\0\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(raw.address.sin_family, 2);
        assert_eq!(raw.address.sin_addr.s_addr.to_ne_bytes(), [100, 64, 0, 2]);
        assert_eq!(
            raw.netmask.sin_addr.s_addr.to_ne_bytes(),
            [255, 255, 255, 0]
        );
        assert_eq!(raw.gateway.sin_addr.s_addr.to_ne_bytes(), [100, 64, 0, 1]);
        assert_eq!(raw.mtu, 1400);
        assert_eq!(Network::None.raw().mtu, 0);
        assert_eq!(Network::default(), Network::Host);
    }

    /// A descriptor sent as the launch sends it arrives as the daemon takes
    /// it: the same open file, close-on-exec. Nothing sent is `WouldBlock`,
    /// and a byte without a descriptor is refused.
    #[test]
    fn a_descriptor_handed_over_is_the_one_received() {
        let mut ends: [libc::c_int; 2] = [-1, -1];
        // SAFETY: socketpair writes two descriptors into the array.
        let made = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                ends.as_mut_ptr(),
            )
        };
        assert_eq!(made, 0, "{}", io::Error::last_os_error());
        // SAFETY: socketpair succeeded, so both are open and unowned.
        let (ours, theirs) =
            unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };

        let nothing = receive_tap(std::os::fd::AsFd::as_fd(&ours)).unwrap_err();
        assert_eq!(nothing.kind(), io::ErrorKind::WouldBlock);

        let file = std::fs::File::open("/proc/self/stat").unwrap();
        let mut byte = TAP_BYTE;
        let mut part = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        let mut rights = Rights {
            len: RIGHTS_LEN,
            level: libc::SOL_SOCKET,
            kind: libc::SCM_RIGHTS,
            fd: file.as_raw_fd(),
        };
        let message = Message {
            name: std::ptr::null_mut(),
            name_len: 0,
            parts: &raw mut part,
            parts_len: 1,
            control: (&raw mut rights).cast(),
            control_len: size_of::<Rights>(),
            flags: 0,
        };
        // SAFETY: sendmsg reads `message` and the locals it points to.
        let sent = unsafe {
            libc::syscall(
                libc::SYS_sendmsg,
                theirs.as_raw_fd(),
                &raw const message,
                libc::MSG_NOSIGNAL,
            )
        };
        assert_eq!(sent, 1, "{}", io::Error::last_os_error());
        let got = receive_tap(std::os::fd::AsFd::as_fd(&ours)).unwrap();
        let same = |fd: libc::c_int| {
            // SAFETY: fstat writes into a zeroed structure that outlives it.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: as above.
            assert_eq!(unsafe { libc::fstat(fd, &raw mut stat) }, 0);
            (stat.st_dev, stat.st_ino)
        };
        assert_eq!(same(got.as_raw_fd()), same(file.as_raw_fd()));
        // SAFETY: fcntl with F_GETFD takes no pointer.
        let flags = unsafe { libc::fcntl(got.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);

        // SAFETY: write of one byte from a local.
        let wrote = unsafe { libc::write(theirs.as_raw_fd(), (&raw const byte).cast(), 1) };
        assert_eq!(wrote, 1);
        let bare = receive_tap(std::os::fd::AsFd::as_fd(&ours)).unwrap_err();
        assert_eq!(bare.kind(), io::ErrorKind::InvalidData);
    }

    /// Only one descriptor, with the byte asked for, is taken; and nothing a
    /// refused message brought stays open here. Two descriptors at once, or
    /// one with another byte, are refused, and each descriptor they brought
    /// is closed: the far end of each pipe sent reads as hung up once the
    /// sender's own copies are closed too. One with the byte is taken, and
    /// is the pipe's write end.
    #[test]
    fn only_one_descriptor_with_its_byte_is_taken_and_a_refused_one_is_closed() {
        use std::os::fd::AsFd as _;

        let mut ends: [libc::c_int; 2] = [-1, -1];
        // SAFETY: socketpair writes two descriptors into the array.
        let made = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                ends.as_mut_ptr(),
            )
        };
        assert_eq!(made, 0, "{}", io::Error::last_os_error());
        // SAFETY: socketpair succeeded, so both are open and unowned.
        let (ours, theirs) =
            unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        let send = |byte: u8, descriptors: &[&OwnedFd]| {
            let mut byte = byte;
            let mut part = libc::iovec {
                iov_base: (&raw mut byte).cast(),
                iov_len: 1,
            };
            let mut rights = ReceivedRights::empty();
            rights.level = libc::SOL_SOCKET;
            rights.kind = libc::SCM_RIGHTS;
            rights.len = HEADER_LEN + size_of::<libc::c_int>() * descriptors.len();
            for (slot, descriptor) in rights.fds.iter_mut().zip(descriptors) {
                *slot = descriptor.as_raw_fd();
            }
            let message = Message {
                name: std::ptr::null_mut(),
                name_len: 0,
                parts: &raw mut part,
                parts_len: 1,
                control: (&raw mut rights).cast(),
                control_len: size_of::<ReceivedRights>(),
                flags: 0,
            };
            // SAFETY: sendmsg reads `message` and the locals it points to.
            let sent = unsafe {
                libc::syscall(
                    libc::SYS_sendmsg,
                    theirs.as_raw_fd(),
                    &raw const message,
                    libc::MSG_NOSIGNAL,
                )
            };
            assert_eq!(sent, 1, "{}", io::Error::last_os_error());
        };
        let pipe = || crate::launch::pipe().unwrap();
        // Whether every write end of the pipe whose read end is `read` is
        // closed, in this process and everywhere. A child another test of
        // this process forked holds a copy until it closes its descriptors
        // or ends, so the answer is waited for.
        let hung_up = |read: &OwnedFd| {
            let mut watched = libc::pollfd {
                fd: read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll reads and writes one pollfd on the stack, and
            // returns within its timeout.
            let ready = unsafe { libc::poll(&raw mut watched, 1, 5_000) };
            ready == 1 && watched.revents & libc::POLLHUP != 0
        };

        let (first_read, first_write) = pipe();
        let (second_read, second_write) = pipe();
        send(TAP_BYTE, &[&first_write, &second_write]);
        drop((first_write, second_write));
        let refused = receive_tap(ours.as_fd()).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        assert!(
            hung_up(&first_read) && hung_up(&second_read),
            "two descriptors"
        );

        let (read, write) = pipe();
        send(b'x', &[&write]);
        drop(write);
        let refused = receive_tap(ours.as_fd()).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        assert!(hung_up(&read), "another byte");

        let (far_end, sent_end) = pipe();
        send(TAP_BYTE, &[&sent_end]);
        drop(sent_end);
        let taken = receive_tap(ours.as_fd()).unwrap();
        // SAFETY: write of one byte from a static to a descriptor this test
        // owns.
        let put = unsafe { libc::write(taken.as_raw_fd(), c"t".as_ptr().cast(), 1) };
        assert_eq!(put, 1, "what was taken is not the pipe's write end");
        drop(taken);
        let mut said = [0_u8; 1];
        // SAFETY: read of one byte into a local array.
        let got = unsafe { libc::read(far_end.as_raw_fd(), said.as_mut_ptr().cast(), 1) };
        assert_eq!((got, said), (1, *b"t"));
        assert!(hung_up(&far_end), "the one taken is closed with its handle");
    }
}
