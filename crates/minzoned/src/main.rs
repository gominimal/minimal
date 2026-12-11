//! `minzoned`: the host's box-zone answerer service. The service manager runs it as the operator,
//! never root, and hands it the hook port's listener and the machine-global channel. It reads no
//! configuration beyond what its unit passes it.
//!
//! It also carries the `release` and `release-cancel` verbs, which talk to the operator's VM host
//! daemons over control sockets, and on macOS the `reserve-local-range` verb, which runs as root
//! at boot. That one is a verb here because macOS lists a launchd job under an app's name only
//! when the job's program is signed code inside that app's bundle.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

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
        #[arg(long, default_value_t = minvmd::net::answerer::DEFAULT_ANSWERER_PORT)]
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
        Some(Command::Release { controls, port }) => {
            minvmd::cmd::answerer::release(&controls, port)
        }
        Some(Command::ReleaseCancel { controls }) => {
            minvmd::cmd::answerer::release_cancel(&controls);
            Ok(())
        }
        #[cfg(target_os = "macos")]
        Some(Command::ReserveLocalRange) => reserve_local_range(),
        None => minvmd::cmd::answerer::run(cli.protocol_version),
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
}
