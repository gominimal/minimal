//! Can the supervisor build the box's tap itself and hand the descriptor to
//! the daemon?
//!
//! Run as an ordinary user. A child plays the supervisor: it enters a new
//! user and network namespace, optionally turns IPv6 off for devices not yet
//! made, makes a tap, configures it, sends the tap's descriptor to the
//! parent over a socket and closes its own copy. The parent plays the
//! daemon: it reads what the box's network sends. Two runs, with and without
//! the IPv6 step, so the difference is measured and not assumed. Nothing
//! outside the new namespaces is changed.

use crate::network::link_up;
use crate::shared::{errno_name, write_file};
use crate::sys::{self, Answer, Errno};
use crate::{groups_sys, network_sys};
use std::os::fd::RawFd;
use std::time::Duration;

const IPV6_OFF_FOR_NEW_DEVICES: &str = "/proc/sys/net/ipv6/conf/default/disable_ipv6";
const TAP: &str = "mtap0";
const OFF_BEFORE_THE_MAPS: &str = "disable_ipv6 for new devices, before the maps";
const OFF_AFTER_THE_MAPS: &str = "disable_ipv6 for new devices, after the maps";
/// What the supervisor sends first when it has no descriptor to send.
const STOPPED: &[u8] = b"stopped";

/// What the supervisor did, in order: each step and how it was answered.
type Report = Vec<(String, String)>;

/// How many frames of each kind were read, in the order first seen.
type Kinds = Vec<(String, u32)>;

/// `ok`, or the name of the error a call failed with.
fn word<T>(answer: Answer<T>) -> String {
    match answer {
        Ok(_) => "ok".to_owned(),
        Err(Errno(code)) => errno_name(code),
    }
}

fn note(report: &mut Report, step: &str, answer: String) {
    report.push((step.to_owned(), answer));
}

fn send_report(channel: RawFd, report: &Report) {
    let text: String = report
        .iter()
        .map(|(step, answer)| format!("{step}\t{answer}\n"))
        .collect();
    let _ = groups_sys::send(channel, text.as_bytes(), 0);
}

/// The supervisor could not get as far as a tap: it says so, reports and
/// ends.
fn stop_early(channel: RawFd, report: &Report) -> ! {
    let _ = groups_sys::send(channel, STOPPED, 0);
    send_report(channel, report);
    sys::exit_now(0)
}

/// Each device's IPv6 addresses in this process's network namespace, in the
/// kernel's order; `None` if the kernel has no IPv6 at all.
fn inet6_addresses() -> String {
    let listed = match std::fs::read_to_string("/proc/net/if_inet6") {
        Ok(listed) => listed,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return "None".to_owned(),
        Err(error) => return errno_name(sys::number(&error).0),
    };
    let mut found: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in listed.lines() {
        let mut fields = line.split_whitespace();
        let (Some(address), Some(device)) = (fields.next(), fields.nth(4)) else {
            continue;
        };
        match found.iter_mut().find(|(name, _)| *name == device) {
            Some((_, addresses)) => addresses.push(address),
            None => found.push((device, vec![address])),
        }
    }
    let shown: Vec<String> = found
        .iter()
        .map(|(device, addresses)| {
            let quoted: Vec<String> = addresses.iter().map(|a| format!("'{a}'")).collect();
            format!("'{device}': [{}]", quoted.join(", "))
        })
        .collect();
    format!("{{{}}}", shown.join(", "))
}

fn write_id_maps(uid: u32, gid: u32) -> Answer<()> {
    write_file("/proc/self/setgroups", "deny")?;
    write_file("/proc/self/uid_map", &format!("0 {uid} 1"))?;
    write_file("/proc/self/gid_map", &format!("0 {gid} 1"))
}

fn supervisor(channel: RawFd, turn_ipv6_off: bool) -> ! {
    let mut report = Report::new();
    let (uid, gid) = (sys::euid(), sys::egid());
    if let Err(Errno(code)) = sys::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) {
        note(&mut report, "unshare", errno_name(code));
        stop_early(channel, &report);
    }
    // From here on this process is in a network namespace it has just made
    // for itself, and the one setting written below is that namespace's.
    let mut off = true;
    if turn_ipv6_off {
        // Before the id maps exist: the capability over the namespace is
        // all that is needed.
        let answer = write_file(IPV6_OFF_FOR_NEW_DEVICES, "1");
        off = answer.is_ok();
        note(&mut report, OFF_BEFORE_THE_MAPS, word(answer));
    }
    if let Err(Errno(code)) = write_id_maps(uid, gid) {
        note(&mut report, "id maps", errno_name(code));
        stop_early(channel, &report);
    }
    if !off {
        let answer = write_file(IPV6_OFF_FOR_NEW_DEVICES, "1");
        note(&mut report, OFF_AFTER_THE_MAPS, word(answer));
    }
    let tap = match sys::open("/dev/net/tun", libc::O_RDWR) {
        Ok(tap) => tap,
        Err(Errno(code)) => {
            note(&mut report, "open /dev/net/tun", errno_name(code));
            stop_early(channel, &report);
        }
    };
    note(&mut report, "open /dev/net/tun", "ok".to_owned());
    let named = network_sys::name_tap(tap, TAP);
    note(&mut report, "TUNSETIFF tap", word(named));
    let control = match sys::datagram_socket() {
        Ok(control) => control,
        Err(Errno(code)) => {
            note(&mut report, "socket", errno_name(code));
            stop_early(channel, &report);
        }
    };
    let address = network_sys::set_device_address(control, TAP, [10, 99, 0, 2]);
    note(&mut report, "address", word(address));
    let netmask = network_sys::set_device_netmask(control, TAP, [255, 255, 255, 0]);
    note(&mut report, "netmask", word(netmask));
    note(&mut report, "lo up", word(link_up(control, "lo")));
    note(&mut report, "tap up, last", word(link_up(control, TAP)));
    // Hand the descriptor to the daemon and keep none.
    if let Err(Errno(code)) = sys::send_descriptor(channel, b"tap", tap) {
        note(&mut report, "hand the descriptor over", errno_name(code));
        stop_early(channel, &report);
    }
    sys::close(tap);
    // Long enough for duplicate-address detection and the first router
    // solicitation.
    sys::sleep(Duration::from_millis(1500));
    let exists = if network_sys::interface_exists(TAP) {
        "ok".to_owned()
    } else {
        errno_name(libc::ENODEV)
    };
    note(
        &mut report,
        "the tap exists after the supervisor closed its copy",
        exists,
    );
    note(&mut report, "inet6 addresses", inet6_addresses());
    // Something for the box to send: a datagram to a neighbour makes an ARP
    // request.
    let sent = network_sys::send_to(control, b"x", [10, 99, 0, 1], 9);
    note(&mut report, "send to a neighbour", word(sent));
    sys::sleep(Duration::from_millis(300));
    send_report(channel, &report);
    sys::exit_now(0)
}

/// A frame's kind, from its EtherType.
fn kind(ethertype: u16) -> String {
    match ethertype {
        0x0806 => "ARP".to_owned(),
        0x86DD => "IPv6".to_owned(),
        0x0800 => "IPv4".to_owned(),
        other => format!("{other:#x}"),
    }
}

/// One run: the supervisor's report, and what the daemon then read from the
/// descriptor it was handed.
fn run_once(turn_ipv6_off: bool) -> Answer<(Report, Kinds)> {
    let (daemon_end, supervisor_end) = network_sys::seqpacket_pair()?;
    let child = sys::fork()?;
    if child == 0 {
        sys::close(daemon_end);
        supervisor(supervisor_end, turn_ipv6_off);
    }
    sys::close(supervisor_end);
    let tap = sys::receive_descriptor(daemon_end, 65536, true)?;
    let text = groups_sys::receive(daemon_end, 65536, 0)?;
    sys::close(daemon_end);
    sys::wait(child);
    let report: Report = String::from_utf8_lossy(&text)
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(step, answer)| (step.to_owned(), answer.to_owned()))
        .collect();
    let mut kinds = Kinds::new();
    let Some(tap) = tap else {
        return Ok((report, kinds));
    };
    // The daemon reads only now, after the box has sent: what was queued?
    while sys::readable(tap, Duration::from_millis(200)) {
        let Ok(frame) = sys::read_answer(tap, 4096) else {
            break;
        };
        let Some(&[high, low]) = frame.get(12..14) else {
            break;
        };
        let name = kind(u16::from_be_bytes([high, low]));
        match kinds.iter_mut().find(|(seen, _)| *seen == name) {
            Some((_, count)) => *count += 1,
            None => kinds.push((name, 1)),
        }
    }
    sys::close(tap);
    Ok((report, kinds))
}

/// Both runs, the one that writes the setting first.
pub fn run() -> std::process::ExitCode {
    use std::io::Write as _;
    let mut out = std::io::stdout();
    let (release, _) = sys::kernel();
    let _ = writeln!(out, "KERNEL {release} euid={}", sys::euid());
    for turn_ipv6_off in [true, false] {
        let (report, kinds) = match run_once(turn_ipv6_off) {
            Ok(found) => found,
            Err(why) => {
                let _ = writeln!(std::io::stderr(), "the run could not be made: {why}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let _ = writeln!(
            out,
            "== {}",
            if turn_ipv6_off {
                "IPv6 turned off for new devices before the tap is made"
            } else {
                "control: nothing written"
            }
        );
        for (step, answer) in &report {
            let _ = writeln!(out, "   {step}: {answer}");
        }
        let shown: Vec<String> = kinds
            .iter()
            .map(|(name, count)| format!("'{name}': {count}"))
            .collect();
        let frames = if shown.is_empty() {
            "none".to_owned()
        } else {
            format!("{{{}}}", shown.join(", "))
        };
        let _ = writeln!(
            out,
            "   frames the daemon read from the descriptor, queued before it read: {frames}"
        );
        let _ = out.flush();
    }
    std::process::ExitCode::SUCCESS
}
