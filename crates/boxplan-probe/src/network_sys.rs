//! The system calls the network and bind probes make that `sys.rs` does not
//! have, each returning the kernel's own answer: a value, or the error
//! number it refused with.
//!
//! Every `unsafe` block here is one call with arguments this file built.
//! The layouts are those of the 64-bit kernels the probes run on.

use crate::sys::{Answer, Errno, c_string, checked, last};
use std::ffi::CString;
use std::os::fd::RawFd;

const TUNSETIFF: libc::Ioctl = 0x4004_54CA;
const SIOCGIFFLAGS: libc::Ioctl = 0x8913;
const SIOCSIFFLAGS: libc::Ioctl = 0x8914;
const SIOCSIFADDR: libc::Ioctl = 0x8916;
const SIOCSIFNETMASK: libc::Ioctl = 0x891C;
const SIOCADDRT: libc::Ioctl = 0x890B;
const IFF_TAP: u16 = 0x0002;
const IFF_NO_PI: u16 = 0x1000;
const RTF_UP: u16 = 1;
const RTF_GATEWAY: u16 = 2;

const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
const AT_EMPTY_PATH_LONG: libc::c_long = 0x1000;

/// A device's name as the kernel's requests carry it: 16 bytes, the last 0.
fn device_name(name: &str) -> Answer<[u8; 16]> {
    let mut bytes = [0_u8; 16];
    if name.len() >= bytes.len() || name.contains('\0') {
        return Err(Errno(libc::EINVAL));
    }
    for (slot, byte) in bytes.iter_mut().zip(name.bytes()) {
        *slot = byte;
    }
    Ok(bytes)
}

/// setuid(2).
pub fn setuid(id: u32) -> Answer<()> {
    // SAFETY: one integer.
    checked(libc::c_long::from(unsafe { libc::setuid(id) })).map(|_| ())
}

/// setgid(2).
pub fn setgid(id: u32) -> Answer<()> {
    // SAFETY: one integer.
    checked(libc::c_long::from(unsafe { libc::setgid(id) })).map(|_| ())
}

/// The device and inode a descriptor names.
pub fn device_and_inode(fd: RawFd) -> Answer<(libc::dev_t, libc::ino_t)> {
    // SAFETY: an all-zero stat is a valid one to hand to fstat.
    let mut found: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat writes one stat through the pointer given.
    let result = unsafe { libc::fstat(fd, &raw mut found) };
    checked(libc::c_long::from(result))?;
    Ok((found.st_dev, found.st_ino))
}

/// mkdirat(2).
pub fn mkdirat(directory: RawFd, name: &str, mode: libc::mode_t) -> Answer<()> {
    let name = c_string(name)?;
    // SAFETY: the name is a live C string.
    let result = unsafe { libc::mkdirat(directory, name.as_ptr(), mode) };
    checked(libc::c_long::from(result)).map(|_| ())
}

/// mkdtemp(3): a new directory, the owner's alone, named by the template
/// with its six X replaced; its path.
pub fn mkdtemp(template: &str) -> Answer<String> {
    let mut path = c_string(template)?.into_bytes_with_nul();
    // SAFETY: the template is a live, writable C string, and mkdtemp writes
    // only within it.
    let made = unsafe { libc::mkdtemp(path.as_mut_ptr().cast()) };
    if made.is_null() {
        return Err(last());
    }
    path.pop();
    String::from_utf8(path).map_err(|_| Errno(libc::EINVAL))
}

/// A connected pair of local sockets that keep each message whole, both
/// close-on-exec.
pub fn seqpacket_pair() -> Answer<(RawFd, RawFd)> {
    let mut ends: [libc::c_int; 2] = [-1; 2];
    // SAFETY: socketpair writes two descriptors into the array given.
    let result = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            ends.as_mut_ptr(),
        )
    };
    checked(libc::c_long::from(result))?;
    Ok((ends[0], ends[1]))
}

/// `struct ifreq` where it carries flags.
#[repr(C)]
struct FlagsRequest {
    name: [u8; 16],
    flags: u16,
    rest: [u8; 22],
}

/// `struct sockaddr_in`.
#[repr(C)]
struct Inet {
    family: u16,
    port: [u8; 2],
    address: [u8; 4],
    zero: [u8; 8],
}

impl Inet {
    fn of(address: [u8; 4], port: u16) -> Self {
        Inet {
            family: libc::AF_INET as u16,
            port: port.to_be_bytes(),
            address,
            zero: [0; 8],
        }
    }
}

/// `struct ifreq` where it carries an address.
#[repr(C)]
struct AddressRequest {
    name: [u8; 16],
    address: Inet,
    rest: [u8; 8],
}

/// Attaches the open `/dev/net/tun` descriptor to a new tap of this name,
/// in the caller's network namespace, with no packet-information header.
pub fn name_tap(tun: RawFd, name: &str) -> Answer<()> {
    let mut request = FlagsRequest {
        name: device_name(name)?,
        flags: IFF_TAP | IFF_NO_PI,
        rest: [0; 22],
    };
    // SAFETY: TUNSETIFF reads one ifreq, and may write the name back into
    // it; the request is a whole live one, and this function's to write.
    let result = unsafe { libc::ioctl(tun, TUNSETIFF, &raw mut request) };
    checked(libc::c_long::from(result)).map(|_| ())
}

/// A device's flags.
pub fn link_flags(control: RawFd, name: &str) -> Answer<u16> {
    let mut request = FlagsRequest {
        name: device_name(name)?,
        flags: 0,
        rest: [0; 22],
    };
    // SAFETY: SIOCGIFFLAGS reads the name from, and writes the flags into,
    // the one live ifreq given.
    let result = unsafe { libc::ioctl(control, SIOCGIFFLAGS, &raw mut request) };
    checked(libc::c_long::from(result)).map(|_| request.flags)
}

/// Sets a device's flags.
pub fn set_link_flags(control: RawFd, name: &str, flags: u16) -> Answer<()> {
    let request = FlagsRequest {
        name: device_name(name)?,
        flags,
        rest: [0; 22],
    };
    // SAFETY: SIOCSIFFLAGS reads the one live ifreq given.
    let result = unsafe { libc::ioctl(control, SIOCSIFFLAGS, &raw const request) };
    checked(libc::c_long::from(result)).map(|_| ())
}

fn set_inet(control: RawFd, request: libc::Ioctl, name: &str, address: [u8; 4]) -> Answer<()> {
    let body = AddressRequest {
        name: device_name(name)?,
        address: Inet::of(address, 0),
        rest: [0; 8],
    };
    // SAFETY: both requests this is called with read the one live ifreq
    // given.
    let result = unsafe { libc::ioctl(control, request, &raw const body) };
    checked(libc::c_long::from(result)).map(|_| ())
}

/// Sets a device's IPv4 address.
pub fn set_device_address(control: RawFd, name: &str, address: [u8; 4]) -> Answer<()> {
    set_inet(control, SIOCSIFADDR, name, address)
}

/// Sets a device's IPv4 netmask.
pub fn set_device_netmask(control: RawFd, name: &str, netmask: [u8; 4]) -> Answer<()> {
    set_inet(control, SIOCSIFNETMASK, name, netmask)
}

/// `struct rtentry`.
#[repr(C)]
struct Route {
    pad1: libc::c_ulong,
    destination: Inet,
    gateway: Inet,
    mask: Inet,
    flags: u16,
    pad2: i16,
    pad3: libc::c_ulong,
    pad4: *const libc::c_void,
    metric: i16,
    device: *const libc::c_char,
    mtu: libc::c_ulong,
    window: libc::c_ulong,
    initial_round_trip: u16,
}

/// Adds a default route by way of `gateway` through the device, in the
/// caller's network namespace.
pub fn add_default_route(control: RawFd, gateway: [u8; 4], device: &str) -> Answer<()> {
    let device = c_string(device)?;
    let route = Route {
        pad1: 0,
        destination: Inet::of([0; 4], 0),
        gateway: Inet::of(gateway, 0),
        mask: Inet::of([0; 4], 0),
        flags: RTF_UP | RTF_GATEWAY,
        pad2: 0,
        pad3: 0,
        pad4: std::ptr::null(),
        metric: 0,
        device: device.as_ptr(),
        mtu: 0,
        window: 0,
        initial_round_trip: 0,
    };
    // SAFETY: SIOCADDRT reads one rtentry and the device name it points at,
    // a C string that lives across the call.
    let result = unsafe { libc::ioctl(control, SIOCADDRT, &raw const route) };
    checked(libc::c_long::from(result)).map(|_| ())
}

/// Whether a device of this name is in the caller's network namespace.
pub fn interface_exists(name: &str) -> bool {
    let Ok(name) = CString::new(name) else {
        return false;
    };
    // SAFETY: the name is a live C string.
    unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
}

/// Sends one datagram to an IPv4 address and port.
pub fn send_to(socket: RawFd, bytes: &[u8], address: [u8; 4], port: u16) -> Answer<()> {
    let to = Inet::of(address, port);
    // SAFETY: the bytes are one live slice, and the address is a live
    // sockaddr_in of the length given.
    let sent = unsafe {
        libc::sendto(
            socket,
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
            (&raw const to).cast(),
            size_of::<Inet>() as libc::socklen_t,
        )
    };
    checked(sent as libc::c_long).map(|_| ())
}

/// `struct mount_attr`.
#[repr(C)]
struct MountAttr {
    set: u64,
    clear: u64,
    propagation: u64,
    user_namespace: u64,
}

/// mount_setattr(2) on a detached mount itself: its ids are mapped as the
/// user namespace maps them.
pub fn idmap_mount(tree: RawFd, user_namespace: RawFd) -> Answer<()> {
    let user_namespace = u64::try_from(user_namespace).map_err(|_| Errno(libc::EBADF))?;
    let attr = MountAttr {
        set: MOUNT_ATTR_IDMAP,
        clear: 0,
        propagation: 0,
        user_namespace,
    };
    // SAFETY: the path is a C string that lives across the call, and the
    // attributes are one live struct of the size given; the others are
    // integers passed at full width.
    checked(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::c_long::from(tree),
            c"".as_ptr(),
            AT_EMPTY_PATH_LONG,
            &raw const attr,
            size_of::<MountAttr>() as libc::c_long,
        )
    })
    .map(|_| ())
}
