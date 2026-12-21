//! The kernel's tables of open sockets (`/proc/net/tcp`, `tcp6`, `udp` and `udp6`) and the
//! processes that hold each socket, read through `/proc/<pid>/fd`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::Path;

/// The `st` column of a TCP socket in `TCP_LISTEN`.
pub const TCP_LISTEN: u8 = 0x0A;

/// One row of a socket table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketRow {
    /// The `local_address` column.
    pub local: SocketAddr,
    /// The `rem_address` column.
    pub remote: SocketAddr,
    /// The `st` column: the kernel's TCP state number, or the UDP socket's state.
    pub state: u8,
    /// The `inode` column. `0` is a socket that no process holds, such as a time-wait row.
    pub inode: u64,
}

impl SocketRow {
    /// Parses one line of a socket table. `v6` says the line is from a `tcp6` or `udp6` table,
    /// whose addresses are 32 hex digits where the IPv4 tables print 8.
    ///
    /// `None` for the header, a truncated row, or an address that is not the table's width.
    #[must_use]
    pub fn parse(line: &str, v6: bool) -> Option<Self> {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (local, remote, state, inode) = (
            fields.get(1)?,
            fields.get(2)?,
            fields.get(3)?,
            fields.get(9)?,
        );
        if state.len() != 2 {
            return None;
        }
        Some(Self {
            local: socket_address(local, v6)?,
            remote: socket_address(remote, v6)?,
            state: u8::from_str_radix(state, 16).ok()?,
            inode: inode.parse().ok()?,
        })
    }

    /// Whether the row is a TCP socket in `TCP_LISTEN`.
    #[must_use]
    pub fn is_listening(&self) -> bool {
        self.state == TCP_LISTEN
    }
}

/// Every row of one socket table's text after its header line. A line that does not parse is
/// skipped. `v6` is as [`SocketRow::parse`] takes it.
pub fn rows(table: &str, v6: bool) -> impl Iterator<Item = SocketRow> + '_ {
    table
        .lines()
        .skip(1)
        .filter_map(move |line| SocketRow::parse(line, v6))
}

/// The IPv4 socket address `address` names: itself, or the IPv4 address inside a v4-mapped
/// (`::ffff:a.b.c.d`) IPv6 address. `None` for any other IPv6 address.
#[must_use]
pub fn ipv4_of(address: SocketAddr) -> Option<SocketAddrV4> {
    match address {
        SocketAddr::V4(v4) => Some(v4),
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddrV4::new(ip, v6.port())),
    }
}

/// One address column: the address in hex, then `:` and the port in hex. The kernel prints each
/// 32-bit word of the address little-endian, so `127.0.0.1:8080` reads `0100007F:1F90`.
fn socket_address(column: &str, v6: bool) -> Option<SocketAddr> {
    let (address, port) = column.split_once(':')?;
    if port.len() != 4 || !port.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    let words = if v6 { 4 } else { 1 };
    if address.len() != words * 8 || !address.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut octets = [0u8; 16];
    for (index, chunk) in octets.chunks_mut(4).take(words).enumerate() {
        let word = u32::from_str_radix(address.get(index * 8..index * 8 + 8)?, 16).ok()?;
        chunk.copy_from_slice(&word.swap_bytes().to_be_bytes());
    }
    let ip = if v6 {
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
    };
    Some(SocketAddr::new(ip, port))
}

/// The socket inode a `/proc/<pid>/fd/<n>` link target names (`socket:[<inode>]`), or `None`
/// for a link to anything else.
#[must_use]
pub fn socket_inode(target: &Path) -> Option<u64> {
    target
        .to_str()?
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The inodes of the sockets a process holds a descriptor for, read from its `fd` directory.
///
/// # Errors
///
/// Fails only when `fd_dir` cannot be read. A link that cannot be read is skipped.
pub fn socket_inodes(fd_dir: &Path) -> io::Result<Vec<u64>> {
    Ok(std::fs::read_dir(fd_dir)?
        .flatten()
        .filter_map(|fd| std::fs::read_link(fd.path()).ok())
        .filter_map(|target| socket_inode(&target))
        .collect())
}

/// Whether the process whose `fd` directory is `fd_dir` holds a descriptor for socket `inode`
/// now. `false` when the directory cannot be read.
#[must_use]
pub fn holds_socket(fd_dir: &Path, inode: u64) -> bool {
    socket_inodes(fd_dir).is_ok_and(|inodes| inodes.contains(&inode))
}

/// The pids under `proc_root`, in directory order.
///
/// # Errors
///
/// Fails when `proc_root` cannot be read.
pub fn pids(proc_root: &Path) -> io::Result<impl Iterator<Item = u32>> {
    Ok(std::fs::read_dir(proc_root)?
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok()))
}

/// Every process under `proc_root` that holds a descriptor for socket `inode`, in directory
/// order. A socket can have several holders: a forked child keeps its parent's descriptors, and
/// a descriptor can be passed over a Unix socket. `None` when `proc_root` cannot be read.
#[must_use]
pub fn socket_holders(proc_root: &Path, inode: u64) -> Option<Vec<u32>> {
    Some(
        pids(proc_root)
            .ok()?
            .filter(|pid| holds_socket(&proc_root.join(pid.to_string()).join("fd"), inode))
            .collect(),
    )
}

/// The pid and executable of the first process that holds the UDP socket bound to `127.0.0.1` or
/// `0.0.0.0` at `port`, read from `/proc/net/udp` and `/proc/<pid>`. The executable is
/// `an unreadable executable` when its link cannot be read. `None` when no such socket is in the
/// table or no visible process holds it, as for another user's process.
#[must_use]
pub fn udp_loopback_port_holder(port: u16) -> Option<(u32, String)> {
    let proc_root = Path::new("/proc");
    let table = std::fs::read_to_string(proc_root.join("net/udp")).ok()?;
    let inode = rows(&table, false)
        .find(|row| {
            [Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED]
                .iter()
                .any(|ip| row.local == SocketAddr::from((*ip, port)))
        })?
        .inode;
    let pid = socket_holders(proc_root, inode)?.into_iter().next()?;
    let exe = std::fs::read_link(proc_root.join(pid.to_string()).join("exe")).map_or_else(
        |_| "an unreadable executable".to_string(),
        |exe| exe.display().to_string(),
    );
    Some((pid, exe))
}

/// Whether a socket bound to `local` refuses a bind of `127.0.0.1` at the same port: it is bound
/// to loopback or to the wildcard, in IPv4 or IPv6.
fn holds_loopback(local: SocketAddr) -> bool {
    match local.ip() {
        IpAddr::V4(ip) => ip == Ipv4Addr::LOCALHOST || ip.is_unspecified(),
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip == Ipv6Addr::LOCALHOST
                || ip.to_ipv4_mapped() == Some(Ipv4Addr::LOCALHOST)
        }
    }
}

/// The pid of the first process under `proc_root`, in directory order, that holds a TCP socket
/// listening at `port` on loopback or the wildcard, read from `<proc_root>/net/tcp`, `tcp6` and
/// `<proc_root>/<pid>/fd`. A table that cannot be read is skipped. `None` when no such socket is
/// in the tables, `proc_root` cannot be read, or no visible process holds the socket, as for
/// another user's process.
#[must_use]
pub fn tcp_loopback_listener_holder(proc_root: &Path, port: u16) -> Option<u32> {
    let mut inodes = Vec::new();
    for (table, v6) in [("net/tcp", false), ("net/tcp6", true)] {
        let Ok(text) = std::fs::read_to_string(proc_root.join(table)) else {
            continue;
        };
        inodes.extend(
            rows(&text, v6)
                .filter(|row| {
                    row.is_listening() && row.local.port() == port && holds_loopback(row.local)
                })
                .map(|row| row.inode),
        );
    }
    if inodes.is_empty() {
        return None;
    }
    pids(proc_root).ok()?.find(|pid| {
        socket_inodes(&proc_root.join(pid.to_string()).join("fd"))
            .is_ok_and(|held| held.iter().any(|inode| inodes.contains(inode)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when \
                          retrnsmt   uid  timeout inode";

    #[test]
    fn socket_table_rows_parse() {
        let v4 = format!(
            "{HEADER}\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1\n   1: 0400007F:9C40 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 222 1\n   2: 0100007F\n"
        );
        let parsed: Vec<SocketRow> = rows(&v4, false).collect();
        assert_eq!(
            parsed,
            vec![
                SocketRow {
                    local: "127.0.0.1:8080".parse().unwrap(),
                    remote: "0.0.0.0:0".parse().unwrap(),
                    state: TCP_LISTEN,
                    inode: 111,
                },
                SocketRow {
                    local: "127.0.0.4:40000".parse().unwrap(),
                    remote: "127.0.0.1:8080".parse().unwrap(),
                    state: 1,
                    inode: 222,
                },
            ],
            "the header and the truncated row are skipped"
        );
        assert!(parsed[0].is_listening());
        assert!(!parsed[1].is_listening());

        let v6 = format!(
            "{HEADER}\n   0: 0000000000000000FFFF00000400007F:9C40 0000000000000000FFFF00000100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 333 1\n   1: 00000000000000000000000001000000:13BA 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 444 1\n"
        );
        let parsed: Vec<SocketRow> = rows(&v6, true).collect();
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            ipv4_of(parsed[0].local),
            Some("127.0.0.4:40000".parse().unwrap()),
            "a v4-mapped address names its IPv4 address"
        );
        assert_eq!(parsed[1].local, "[::1]:5050".parse().unwrap());
        assert_eq!(ipv4_of(parsed[1].local), None, "::1 names no IPv4 address");
        assert_eq!(parsed[1].inode, 444);

        assert_eq!(rows(&v4, true).count(), 0, "a v4 row is not a v6 row");
        assert_eq!(rows(&v6, false).count(), 0, "a v6 row is not a v4 row");

        assert_eq!(socket_inode(Path::new("socket:[12345]")), Some(12345));
        assert_eq!(socket_inode(Path::new("pipe:[12345]")), None);
        assert_eq!(socket_inode(Path::new("/dev/null")), None);
    }

    // Miri's isolation refuses socket calls and has no `/proc`.
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn socket_table_rows_parse_this_process_udp_socket() {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        let (pid, exe) = udp_loopback_port_holder(port).expect("this process holds the port");
        assert_eq!(pid, std::process::id());
        assert_eq!(
            exe,
            std::fs::read_link("/proc/self/exe")
                .unwrap()
                .display()
                .to_string()
        );
    }

    #[test]
    fn sockets_loopback_addresses_are_the_ones_that_hold_the_port() {
        for held in [
            "127.0.0.1:80",
            "0.0.0.0:80",
            "[::]:80",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
        ] {
            assert!(holds_loopback(held.parse().unwrap()), "{held}");
        }
        for free in [
            "127.0.0.2:80",
            "10.0.0.1:80",
            "[::ffff:10.0.0.1]:80",
            "[fe80::1]:80",
        ] {
            assert!(!holds_loopback(free.parse().unwrap()), "{free}");
        }
    }

    // Miri's isolation refuses socket calls and has no `/proc`.
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn sockets_tcp_listener_holder_is_this_process() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(
            tcp_loopback_listener_holder(Path::new("/proc"), port),
            Some(std::process::id())
        );
        assert_eq!(
            tcp_loopback_listener_holder(Path::new("/nonexistent/proc"), port),
            None,
            "a procfs that cannot be read names no holder"
        );
    }
}
