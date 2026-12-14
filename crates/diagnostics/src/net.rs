//! Network-state capture for diagnostic bundles: listening sockets, host interfaces (MACs masked
//! to their vendor OUI), and routes. Each capture tries the platform's tools in order and, on
//! Linux, falls back to the raw `/proc/net` tables.

use std::time::Duration;

use crate::bundle::{BundleSink, BundleWriter, scoped};
use crate::capture::{CaptureError, command_stdout};
use crate::manifest::Redaction;

/// Per-command deadline: a wedged `ss`/`ifconfig` must not eat the collector
/// budget on its own.
const NET_TIMEOUT: Duration = Duration::from_secs(5);

/// Runs the first of `attempts` that yields usable output and returns its echoed command banner
/// and stdout. If every attempt fails, returns the last error.
async fn first_available(attempts: &[(&str, &[&str])]) -> Result<(String, String), CaptureError> {
    let mut last_err = None;
    for (cmd, args) in attempts {
        match command_stdout(cmd, args, NET_TIMEOUT).await {
            Ok(text) => return Ok((format!("$ {cmd} {}", args.join(" ")), text)),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.expect("attempts is never empty"))
}

/// `<dest>/net/listening.txt`: listening TCP/UDP sockets with owning pids.
pub async fn listening_sockets<W: BundleSink>(
    w: &mut BundleWriter<W>,
    dest: &str,
) -> Result<(), anyhow::Error> {
    let attempts: &[(&str, &[&str])] = if cfg!(target_os = "linux") {
        &[("ss", &["-ltnup"]), ("netstat", &["-ltnp"])]
    } else {
        &[("netstat", &["-anv", "-p", "tcp"])]
    };
    let text = match first_available(attempts).await {
        Ok((banner, out)) => format!("{banner}\n{out}"),
        #[cfg(target_os = "linux")]
        Err(cmd_err) => format!(
            "(commands unavailable: {cmd_err})\n{}",
            proc_net_text(PROC_NET_SOCKET_TABLES).await
        ),
        #[cfg(not(target_os = "linux"))]
        Err(cmd_err) => return Err(cmd_err.into()),
    };
    w.add_bytes(
        &format!("{dest}/net/listening.txt"),
        text.as_bytes(),
        Redaction::None,
    )
    .await
}

pub const PROC_NET_SOCKET_TABLES: &[&str] = &["tcp", "tcp6", "udp", "udp6", "unix"];

/// The `/proc/net` table that stands in for `ip addr` and `ifconfig` on a host with no net
/// tools. It has interface names and stats but no addresses or MACs.
pub const PROC_NET_INTERFACE_TABLES: &[&str] = &["dev"];

/// The `/proc/net` tables that stand in for `ip route` and `netstat -rn` on a stripped host.
/// `fib_trie` also carries the local addresses. Both are hex-encoded.
pub const PROC_NET_ROUTE_TABLES: &[&str] = &["route", "fib_trie"];

/// `<dest>/net/<name>.txt`: the named raw `/proc/net` tables, concatenated verbatim behind a
/// `=== /proc/net/<table> ===` banner each. An unreadable table is recorded inline instead of
/// failing the run.
pub async fn proc_net_tables<W: BundleSink>(
    w: &mut BundleWriter<W>,
    dest: &str,
    name: &str,
    tables: &[&str],
) -> Result<(), anyhow::Error> {
    let text = proc_net_text(tables).await;
    w.add_bytes(
        &scoped(dest, &format!("net/{name}.txt")),
        text.as_bytes(),
        Redaction::None,
    )
    .await
}

/// `<dest>/net/interfaces.txt`: interface addresses, MACs masked to OUI. IPs and subnets stay
/// visible so that a collision with the 100.64/16 CGNAT block, which VPNs also use, shows.
pub async fn interfaces<W: BundleSink>(
    w: &mut BundleWriter<W>,
    dest: &str,
) -> Result<(), anyhow::Error> {
    let attempts: &[(&str, &[&str])] = if cfg!(target_os = "linux") {
        &[("ip", &["addr"]), ("ifconfig", &["-a"])]
    } else {
        &[("ifconfig", &["-a"])]
    };
    let text = match first_available(attempts).await {
        Ok((banner, out)) => format!("{banner}\n{}", mask_macs(&out)),
        // `/proc/net/dev` has no MACs, so masking is a no-op here. It keeps the `Redaction::Keys`
        // label true of both paths.
        #[cfg(target_os = "linux")]
        Err(cmd_err) => format!(
            "(commands unavailable: {cmd_err})\n{}",
            mask_macs(&proc_net_text(PROC_NET_INTERFACE_TABLES).await)
        ),
        #[cfg(not(target_os = "linux"))]
        Err(cmd_err) => return Err(cmd_err.into()),
    };
    w.add_bytes(
        &format!("{dest}/net/interfaces.txt"),
        text.as_bytes(),
        Redaction::Keys,
    )
    .await
}

/// `<dest>/net/routes.txt`: the host routing table.
pub async fn routes<W: BundleSink>(
    w: &mut BundleWriter<W>,
    dest: &str,
) -> Result<(), anyhow::Error> {
    let attempts: &[(&str, &[&str])] = if cfg!(target_os = "linux") {
        &[("ip", &["route", "show"]), ("netstat", &["-rn"])]
    } else {
        &[("netstat", &["-rn"])]
    };
    let text = match first_available(attempts).await {
        Ok((banner, out)) => format!("{banner}\n{out}"),
        #[cfg(target_os = "linux")]
        Err(cmd_err) => format!(
            "(commands unavailable: {cmd_err})\n{}",
            proc_net_text(PROC_NET_ROUTE_TABLES).await
        ),
        #[cfg(not(target_os = "linux"))]
        Err(cmd_err) => return Err(cmd_err.into()),
    };
    w.add_bytes(
        &format!("{dest}/net/routes.txt"),
        text.as_bytes(),
        Redaction::None,
    )
    .await
}

fn is_mac(tok: &str) -> bool {
    tok.len() == 17
        && tok.bytes().enumerate().all(|(i, b)| match i % 3 {
            2 => b == b':',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Masks the device-unique half of every MAC address, keeping the vendor OUI.
///
/// Tokens are maximal runs of non-whitespace and separators are preserved byte-for-byte.
/// `ifconfig` indents with tabs, so splitting on `' '` alone would leave a tab-adjacent MAC
/// inside a larger token, unmasked. Whole-token matching also leaves IPv6 shorthand such as
/// `fe80::aa:bb:cc:dd:ee:ff` untouched.
fn mask_macs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let sep = rest
            .find(|c: char| !c.is_whitespace())
            .unwrap_or(rest.len());
        out.push_str(&rest[..sep]);
        rest = &rest[sep..];
        if rest.is_empty() {
            break;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let tok = &rest[..end];
        if is_mac(tok) {
            out.push_str(&tok[..8]);
            out.push_str(":<redacted>");
        } else {
            out.push_str(tok);
        }
        rest = &rest[end..];
    }
    out
}

/// Raw `/proc/net` tables, not parsed.
async fn proc_net_text(tables: &[&str]) -> String {
    let mut text = String::new();
    for table in tables {
        let path = format!("/proc/net/{table}");
        text.push_str(&format!("=== {path} ===\n"));
        match tokio::fs::read_to_string(&path).await {
            Ok(t) => text.push_str(&t),
            Err(e) => text.push_str(&format!("<unreadable: {e}>\n")),
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_macs_keeps_oui_and_leaves_ipv6_alone() {
        let input = "\tether f0:18:98:aa:bb:cc\n\
                     \tinet6 fe80::aa:bb:cc:dd:ee:ff%en0 prefixlen 64\n\
                     2: eth0: link/ether 02:42:ac:11:00:02 brd ff:ff:ff:ff:ff:ff\n\
                     \tinet 192.168.1.10 netmask 0xffffff00";
        let out = mask_macs(input);
        assert!(out.contains("ether f0:18:98:<redacted>"), "{out}");
        assert!(out.contains("link/ether 02:42:ac:<redacted>"), "{out}");
        assert!(
            out.contains("ff:ff:ff:<redacted>"),
            "broadcast is MAC-shaped too: {out}"
        );
        assert!(
            out.contains("fe80::aa:bb:cc:dd:ee:ff%en0"),
            "IPv6 survives: {out}"
        );
        assert!(out.contains("192.168.1.10"), "IPv4 survives: {out}");
    }

    /// `ifconfig` indents with tabs, so a tab-separated MAC must mask too.
    #[test]
    fn mask_macs_is_whitespace_delimited_not_space_delimited() {
        let out = mask_macs("\tether\tf0:18:98:aa:bb:cc\n  ether  02:42:ac:11:00:02  \n");
        assert!(
            !out.contains("f0:18:98:aa:bb:cc"),
            "tab-adjacent MAC: {out}"
        );
        assert!(out.contains("f0:18:98:<redacted>"), "{out}");
        assert!(out.contains("02:42:ac:<redacted>"), "{out}");
        assert_eq!(
            out, "\tether\tf0:18:98:<redacted>\n  ether  02:42:ac:<redacted>  \n",
            "original whitespace preserved"
        );
    }
}
