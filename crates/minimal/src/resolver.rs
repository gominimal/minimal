//! The host-resolver side of in-zone name resolution (NET-122, NET-123).
//!
//! A daemon answers `*.{ZONE}` lookups from a UDP answerer it holds on the
//! host's loopback; the host's *native* resolver has to be pointed at that
//! answerer before any process on the host can resolve a box name with no
//! proxy settings (NET-009). The hook that points it is per-OS: a resolver
//! file under `/etc/resolver/` on macOS, a systemd-resolved routing domain
//! on a link dedicated to the zone on Linux. This module detects the hook,
//! renders the exact root script that installs it — and, on macOS, the boot
//! step that reserves the local range in the same script (design §7.1,
//! NET-123) — and the script that removes it again, reads the reserved range's loopback state for the diagnostic
//! bundle, and, where the OS installs a range unit, checks its custody
//! beside the hook it detected.
//!
//! Nothing here prompts. Detecting reads files and runs `resolvectl`
//! read-only; the advisory is pure string assembly over what those reads
//! found. The privilege prompt, when there is one, belongs to `min
//! finalize-install`, which the user chooses to run — never to a session start, which
//! prints no part of the script (NET-122: opt-in, "with no privilege
//! prompt"; NET-123's interim arm: neither prompt nor hang).

// The answerer-liveness query's wire codec: the same codec the VM host
// daemon's answerer answers with, so the query and the answer agree by
// construction instead of by copy.
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, RecordType};
use minimald_rpc::{AnswererStatusReply, ProxyDown, ProxyDownCause, ZoneAnswererStatus};
use serde::Serialize;
use std::net::Ipv4Addr;
use std::time::Duration;
use switch::loopback::RangeProbe;

/// The zone the daemon's answerer holds: the sessions zone's apex, the one
/// spelling the daemons' registries read too.
pub(crate) const ZONE: &str = boxes::core::zone_answer::ZONE_APEX;

/// The link dedicated to [`ZONE`]'s DNS hook on Linux: a dummy interface
/// the advisory's command creates, whose only job is to carry the routing
/// domain that scopes the zone to the answerer (NET-122: the design's
/// "dedicated link of routable scope"). The host's general-purpose DNS
/// link keeps its servers, domains and default-route flag untouched — a
/// link that exists for the zone alone is what keeps `resolvectl dns`'s
/// replace-semantics from ever reaching the host's upstream resolution.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ZONE_LINK: &str = "minzone0";

/// The address [`ZONE_LINK`] carries, as a `/32` of global scope: the
/// machine-internal plane's reserved-from-the-top address — the RFC 6598
/// `100.64.0.0/10` block the switch's default `100.64.0.0/16` subnet also
/// lives in, mirroring the switch's `host_alias` convention of reserving an
/// infrastructure address at `broadcast - 1` of its block, outside that
/// subnet's leases, and never one of [`RESERVED_LOCAL_RANGE`], whose aliases
/// belong to `lo` and the boxes publishing from it.
///
/// The address is what makes the link "of routable scope" at all:
/// systemd-resolved consults a link's DNS servers and routing domains only
/// while the link is *relevant* to it — up, with carrier, and carrying at
/// least one address whose scope is below `RT_SCOPE_LINK` (v255's
/// `link_relevant`/`link_address_relevant`) — and a link with no address
/// never has its DNS scope allocated, so the routing domain the command
/// sets is configuration nothing consults: the state the native lane's
/// `getent` failed on before this address existed. A `/32` routes nowhere
/// beyond the address itself.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ZONE_LINK_ADDR: Ipv4Addr = Ipv4Addr::new(100, 127, 255, 254);

/// The systemd unit that re-creates [`ZONE_LINK`] and its `resolvectl`
/// settings at every boot (NET-122's Linux names step): the link is a dummy
/// interface and resolved's per-link settings live in `/run`, so neither
/// survives a restart without it.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ZONE_LINK_SYSTEMD_UNIT: &str = "minzone0-link";

/// Where the names step writes [`ZONE_LINK_SYSTEMD_UNIT`]: root's unit
/// directory, never a user-session unit.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ZONE_LINK_UNIT_PATH: &str = "/etc/systemd/system/minzone0-link.service";

/// The link `systemctl enable` makes for [`ZONE_LINK_UNIT_PATH`]: its
/// presence is what says the unit runs at boot.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ZONE_LINK_UNIT_WANTS_PATH: &str =
    "/etc/systemd/system/multi-user.target.wants/minzone0-link.service";

/// The heredoc delimiter the names step writes the boot unit under.
#[cfg(any(test, not(target_os = "macos")))]
const ZONE_LINK_UNIT_HEREDOC: &str = "MINIMAL_ZONE_LINK_UNIT_EOF";

/// The `ExecStart=` prefix of the boot unit's line that points the link at
/// the answerer: the line the detection reads the unit's port from.
#[cfg(any(test, not(target_os = "macos")))]
fn zone_link_unit_dns_prefix() -> String {
    format!("ExecStart=resolvectl dns {ZONE_LINK} 127.0.0.1:")
}

/// The boot unit for the answerer on `port`: a oneshot that runs after
/// systemd-resolved starts and applies the same settings the names step's
/// own resolver lines apply. It runs no shell and reads no configuration.
/// A link that is already there is not an error (the `-` prefix), and the
/// address is replaced, so the unit is safe to run again. Its last line
/// writes one info line to the system journal.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn zone_link_boot_unit(port: u16) -> String {
    format!(
        "[Unit]\n\
         Description=Minimal box names: route *.{ZONE} lookups to Minimal's DNS service\n\
         After=systemd-resolved.service\n\
         Wants=systemd-resolved.service\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         ExecStart=-ip link add {ZONE_LINK} type dummy\n\
         ExecStart=ip link set {ZONE_LINK} up\n\
         ExecStart=ip addr replace {ZONE_LINK_ADDR}/32 dev {ZONE_LINK}\n\
         ExecStart=resolvectl default-route {ZONE_LINK} false\n\
         {dns}{port}\n\
         ExecStart=resolvectl domain {ZONE_LINK} ~{ZONE}\n\
         ExecStartPost=echo \"re-created {ZONE_LINK}: *.{ZONE} lookups go to 127.0.0.1:{port}\"\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        dns = zone_link_unit_dns_prefix(),
    )
}

/// The answerer port an installed boot unit points the link at, read from
/// its own text.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn zone_link_unit_port(text: &str) -> Option<u16> {
    let prefix = zone_link_unit_dns_prefix();
    text.lines()
        .find_map(|line| line.trim().strip_prefix(prefix.as_str()))
        .and_then(|port| port.trim().parse().ok())
}

/// The boot unit's state on this host: the unit file and its enable link.
#[cfg(not(target_os = "macos"))]
async fn read_zone_link_boot_unit() -> BootUnit {
    let enabled = tokio::fs::symlink_metadata(ZONE_LINK_UNIT_WANTS_PATH)
        .await
        .is_ok();
    match tokio::fs::read_to_string(ZONE_LINK_UNIT_PATH).await {
        Ok(text) if enabled => BootUnit::Installed {
            port: zone_link_unit_port(&text),
        },
        _ => BootUnit::Absent,
    }
}

/// The reserved local range the daemon publishes per-box addresses from and
/// whose presence at session start NET-123's bind probe verifies: the one
/// definition of the range, owned by the `switch` crate and re-exported by
/// the daemon's DNS zone (`minimald::net::dns::RESERVED_LOCAL_RANGE`), so the
/// probe here and the publish there are the same constant and cannot drift
/// on where published addresses live.
pub(crate) use switch::RESERVED_LOCAL_RANGE;

/// The resolver file the advisory's command writes on macOS. `nameserver`
/// plus `port` is the format the loopback-alias spike verified against
/// mDNSResponder (docs/spikes/2026-09-22-macos-loopback-alias.md).
#[cfg(any(test, target_os = "macos"))]
pub(crate) const RESOLVER_FILE: &str = "/etc/resolver/min.internal";

/// The label of the LaunchDaemon unit the macOS advisory command installs
/// beside the resolver file: the boot-time service that re-applies the
/// reserved local range at every boot (design §7.1's privileged step,
/// NET-123's macOS half). The unit's plist, its program, the command that
/// installs both, and the custody checks over them, all name these three
/// constants — one definition beside the command that writes them, so the
/// installed unit, the advisory that reinstalls it, and the bundle that
/// reads it cannot drift apart.
pub(crate) const RANGE_UNIT_LABEL: &str = "dev.minimal.local-range";

/// The root-owned path the unit's program is installed at, inside the
/// system-managed helper directory — a path no user can write: `/Library`
/// and every directory under it is root's, and the custody check
/// ([`range_step_over`]) walks every directory component of both this
/// path and the plist's, from `/` down, so a unit under `$HOME` or a
/// user-owned Homebrew prefix fails custody whatever its files' own owner
/// reads.
pub(crate) const RANGE_PROGRAM_PATH: &str =
    "/Library/PrivilegedHelperTools/dev.minimal.local-range";

/// The root-owned path the unit's plist is installed at: the plist launchd
/// scans at boot, which is what makes the range re-apply at every one.
pub(crate) const RANGE_PLIST_PATH: &str = "/Library/LaunchDaemons/dev.minimal.local-range.plist";

/// The directories the two files live in, which the command makes before it
/// writes them: `mkdir -p`, because a stock host has no
/// `/Library/PrivilegedHelperTools` and the command must not die on its
/// first range step.
#[cfg(any(test, target_os = "macos"))]
const RANGE_PROGRAM_DIR: &str = "/Library/PrivilegedHelperTools";
#[cfg(any(test, target_os = "macos"))]
const RANGE_PLIST_DIR: &str = "/Library/LaunchDaemons";

/// The range program's template
/// ([`reserve-local-range.sh`](resolver/reserve-local-range.sh)): a `/bin/sh`
/// script whose [`RANGE_ADDRESS_PLACEHOLDER`] list is replaced at command
/// time with every usable host address of [`RESERVED_LOCAL_RANGE`]. The
/// rendered program reads no argument, no environment variable and no file.
/// The script writes both bodies under quoted heredocs (see
/// [`macos_command`]), so nothing in them expands.
#[cfg(any(test, target_os = "macos"))]
const RANGE_PROGRAM_TEMPLATE: &str = include_str!("resolver/reserve-local-range.sh");

/// The line of [`RANGE_PROGRAM_TEMPLATE`] the render replaces.
#[cfg(any(test, target_os = "macos"))]
const RANGE_ADDRESS_PLACEHOLDER: &str = "@RANGE_ADDRESSES@";

/// The unit's plist, as the command writes it: label [`RANGE_UNIT_LABEL`],
/// ProgramArguments the root-owned program path alone, `RunAtLoad` true, no
/// `KeepAlive`, no `UserName` (it runs as root), no environment variables.
#[cfg(any(test, target_os = "macos"))]
const RANGE_UNIT_PLIST: &str = include_str!("resolver/dev.minimal.local-range.plist");

/// The verb of the box-name service's program that applies the reserved
/// local range (`minzoned reserve-local-range`): the range is compiled into
/// the program, and the verb takes no argument and reads no environment
/// variable and no file.
#[cfg(any(test, target_os = "macos"))]
const RANGE_PROGRAM_VERB: &str = "reserve-local-range";

/// The template of the unit's plist when its program is the box-name
/// service's own program inside the root-owned app bundle
/// ([`MACOS_ANSWERER_PROGRAM_PATH`]) and not the script
/// ([`range_unit_bundle_plist`] renders it): the same label, `RunAtLoad`
/// true, no `KeepAlive`, no `UserName` (it runs as root), no environment
/// variables, and ProgramArguments the program and [`RANGE_PROGRAM_VERB`].
///
/// macOS lists a launchd job under an app's name and icon only when the
/// job's program is code signed by the app's developer. A script carries no
/// signature, and the unit that runs one is listed as an item from an
/// unidentified developer. So where the step installs the signed bundle, the
/// range unit runs the bundle's program, and `AssociatedBundleIdentifiers`
/// names the bundle ([`ANSWERER_BUNDLE_IDENTIFIER`]).
#[cfg(any(test, target_os = "macos"))]
const RANGE_UNIT_BUNDLE_PLIST_TEMPLATE: &str = "\
<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
\t<key>Label</key>
\t<string>dev.minimal.local-range</string>
\t<key>ProgramArguments</key>
\t<array>
\t\t<string>__PROGRAM__</string>
\t\t<string>__VERB__</string>
\t</array>
\t<key>AssociatedBundleIdentifiers</key>
\t<array>
\t\t<string>__BUNDLE__</string>
\t</array>
\t<key>RunAtLoad</key>
\t<true/>
</dict>
</plist>
";

/// [`RANGE_UNIT_BUNDLE_PLIST_TEMPLATE`], rendered: constants alone fill it,
/// so the plist is the same bytes on every host.
#[cfg(any(test, target_os = "macos"))]
fn range_unit_bundle_plist() -> String {
    RANGE_UNIT_BUNDLE_PLIST_TEMPLATE
        .replace("__PROGRAM__", MACOS_ANSWERER_PROGRAM_PATH)
        .replace("__VERB__", RANGE_PROGRAM_VERB)
        .replace("__BUNDLE__", ANSWERER_BUNDLE_IDENTIFIER)
}

/// The heredoc delimiters the command carries the two files' bytes under.
/// Distinctive enough that no rendered byte can close one early: the
/// program's lines are `ifconfig` aliases and the plist's are XML, and
/// neither can spell these. The leading `\` in the command quotes the
/// delimiter, so the body's lines are written byte for byte, never expanded.
#[cfg(any(test, target_os = "macos"))]
const RANGE_PROGRAM_HEREDOC: &str = "MINIMAL_RANGE_PROGRAM_EOF";
#[cfg(any(test, target_os = "macos"))]
const RANGE_PLIST_HEREDOC: &str = "MINIMAL_RANGE_PLIST_EOF";

/// Whether the script the advisory names also reserves the local range:
/// on macOS the one root script writes the resolver file *and* installs
/// the range unit (design §7.1's privileged step), so the advisory's lead
/// sentence and its interim fact say so; on Linux the whole `127/8` is
/// local to `lo`, the command configures the routing-domain link alone,
/// and it takes no range step.
///
/// A constant of the platform, never of the render: the advisory is pure
/// over the [`RangeStep`] it is handed (see [`advisory_at`]), so the suite
/// unit-tests both arms' text on every platform it runs on, and this
/// constant decides only what the *detection* reads on the host it runs
/// against ([`read_range_step`]).
#[cfg(target_os = "macos")]
const COMMAND_RESERVES_THE_RANGE: bool = true;
#[cfg(not(target_os = "macos"))]
const COMMAND_RESERVES_THE_RANGE: bool = false;

/// launchd's job label for the answerer service: the plist file is named
/// after it.
#[cfg(any(test, target_os = "macos"))]
pub(crate) const ANSWERER_LAUNCHD_LABEL: &str = "dev.gominimal.zone";

/// systemd's unit name stem for the answerer service:
/// `minzoned.socket` and `minzoned.service`, named after the program
/// they run.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ANSWERER_SYSTEMD_UNIT: &str = "minzoned";

/// The name of the app bundle `minzoned` ships in on macOS, and of the
/// root-owned copy the step installs.
const ANSWERER_BUNDLE_NAME: &str = "Minimal.app";

/// The answerer program's path inside its app bundle.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_BUNDLE_PROGRAM: &str = "Contents/MacOS/minzoned";

/// The bundle's other files, by their paths inside it: the two a bundle is
/// assembled from, the seal a signature adds, and the notarization ticket a
/// staple adds. The step copies the ones the source bundle has. Only a
/// signed bundle has the seal and only a stapled one the ticket, and the
/// signature check on the root-owned copy is what refuses a release bundle
/// that lacks a file its signature covers.
const ANSWERER_BUNDLE_FILES: &[&str] = &[
    "Contents/Info.plist",
    "Contents/Resources/AppIcon.icns",
    "Contents/_CodeSignature/CodeResources",
    "Contents/CodeResources",
];

/// The bundle's `CFBundleIdentifier` (`packaging/macos/Info.plist`), which
/// both launchd plists name under `AssociatedBundleIdentifiers`. It is also
/// the code-signing identifier the release signs the bundle under; the
/// release build fails when the two differ.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_BUNDLE_IDENTIFIER: &str = "dev.minimal.minzoned";

/// The root-owned app bundle the step installs: `/Library/PrivilegedHelperTools`
/// is the directory the range unit's files live in, every component of it
/// root's.
///
/// The service's program lives in a bundle because macOS lists a launchd job
/// under an app's name and icon (System Settings > General > Login Items &
/// Extensions) only when the job's program belongs to an app bundle signed
/// with the vendor's Developer ID. A bare program is listed under the
/// developer's name with a placeholder icon.
#[cfg(any(test, target_os = "macos"))]
const MACOS_ANSWERER_BUNDLE_PATH: &str = "/Library/PrivilegedHelperTools/Minimal.app";

/// The directory of [`MACOS_ANSWERER_BUNDLE_PATH`] the program is copied into.
#[cfg(any(test, target_os = "macos"))]
const MACOS_ANSWERER_PROGRAM_DIR: &str =
    "/Library/PrivilegedHelperTools/Minimal.app/Contents/MacOS";

/// The root-owned path the answerer program is copied to — never a
/// user-writable binary: inside [`MACOS_ANSWERER_BUNDLE_PATH`], every
/// component of it root's, so a user can neither replace
/// the copy the service runs nor read what the step wrote before the
/// ownership converged ([`answerer_step_over`] walks every component).
pub(crate) const MACOS_ANSWERER_PROGRAM_PATH: &str =
    "/Library/PrivilegedHelperTools/Minimal.app/Contents/MacOS/minzoned";

/// The path the step copied the answerer program to before it shipped in a
/// bundle. A unit that still names it fails the step's check
/// ([`answerer_step_over`]), so `min finalize-install` installs the bundle
/// and removes this file, and the removal script removes it too.
#[cfg(any(test, target_os = "macos"))]
const LEGACY_MACOS_ANSWERER_PROGRAM_PATH: &str = "/Library/PrivilegedHelperTools/minzoned";

/// The plist the answerer step installs: the file launchd scans at boot,
/// which is what makes the service hold the sockets at every one.
#[cfg(any(test, target_os = "macos"))]
pub(crate) const ANSWERER_PLIST_PATH: &str = "/Library/LaunchDaemons/dev.gominimal.zone.plist";

/// The root-owned directory the macOS answerer service's log lives in. The
/// step makes it, root's with mode 0755, before it loads the unit, and
/// `--undo` removes it. A fixed path, never one under the operator's home
/// or read from the caller's environment: launchd does not create a
/// missing parent, so a log under a directory that can vanish stops the
/// job from starting, and every directory the unit names is in the custody
/// walk. `/private/var/log` is root's with no group write on a stock
/// macOS, which the walk requires and `/Library/Logs` does not give.
#[cfg(any(test, target_os = "macos"))]
pub(crate) const MACOS_ANSWERER_LOG_DIR: &str = "/private/var/log/minimal";

/// The file the macOS answerer service's stdout and stderr go to
/// (`StandardOutPath` and `StandardErrorPath`), and the file `min bug`
/// collects. The step makes it the operator's, mode 0644, so the service
/// and the size cap ([`ANSWERER_LOG_CAP_PLIST`]) both run as the operator.
#[cfg(any(test, target_os = "macos"))]
pub(crate) const MACOS_ANSWERER_LOG_PATH: &str = "/private/var/log/minimal/minzoned.log";

/// The size past which the cap job cuts the log down
/// ([`ANSWERER_LOG_KEEP_BYTES`]): 1 MiB.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_MAX_BYTES: u64 = 1024 * 1024;

/// What the cap job keeps of an oversized log: its last 256 KiB.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_KEEP_BYTES: u64 = 256 * 1024;

/// How often the cap job runs, in seconds: hourly.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_CAP_INTERVAL_SECS: u32 = 3600;

/// launchd's job label for the log's size cap.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_CAP_LABEL: &str = "dev.gominimal.zone.logcap";

/// The plist of the log's size cap ([`ANSWERER_LOG_CAP_TEMPLATE`]).
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_CAP_PLIST_PATH: &str = "/Library/LaunchDaemons/dev.gominimal.zone.logcap.plist";

/// The root-owned path the answerer program is copied to on Linux — never
/// a user-writable binary, the same rule as [`MACOS_ANSWERER_PROGRAM_PATH`]'s
/// macOS arm: `/usr/local/lib/minimal` is root's alone, and the walk over
/// it is what custody means here.
#[cfg(any(test, not(target_os = "macos")))]
const LINUX_ANSWERER_PROGRAM_PATH: &str = "/usr/local/lib/minimal/minzoned";

/// The root-owned program copy this host's step installs and its checks
/// read back: [`MACOS_ANSWERER_PROGRAM_PATH`] on macOS,
/// [`LINUX_ANSWERER_PROGRAM_PATH`] elsewhere. Both renders compile under
/// test on either platform, each with its own platform's path.
#[cfg(target_os = "macos")]
pub(crate) const ANSWERER_PROGRAM_PATH: &str = MACOS_ANSWERER_PROGRAM_PATH;
#[cfg(not(target_os = "macos"))]
pub(crate) const ANSWERER_PROGRAM_PATH: &str = LINUX_ANSWERER_PROGRAM_PATH;

/// The directory [`LINUX_ANSWERER_PROGRAM_PATH`] lives in, which the command
/// makes before it copies.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ANSWERER_PROGRAM_DIR: &str = "/usr/local/lib/minimal";

/// The systemd socket unit the answerer step installs: the unit that
/// holds both of the answerer's sockets for the machine — the datagram
/// listener at the answerer's port on the host loopback and the unix
/// stream channel at the channel's path — and hands them to the service
/// at socket activation.
#[cfg(any(test, not(target_os = "macos")))]
const ANSWERER_UNIT_SOCKET_PATH: &str = "/etc/systemd/system/minzoned.socket";

/// The systemd service unit the answerer step installs: the unit that
/// runs the root-owned program copy as the operator and receives the
/// sockets the socket unit holds.
#[cfg(any(test, not(target_os = "macos")))]
const ANSWERER_UNIT_SERVICE_PATH: &str = "/etc/systemd/system/minzoned.service";

/// The unit files the step installs — launchd's one plist on macOS,
/// systemd's socket+service pair on Linux — in the order the custody
/// facts carry them and the walk covers them.
#[cfg(target_os = "macos")]
const ANSWERER_UNIT_PATHS: &[&str] = &[ANSWERER_PLIST_PATH];
#[cfg(not(target_os = "macos"))]
const ANSWERER_UNIT_PATHS: &[&str] = &[ANSWERER_UNIT_SOCKET_PATH, ANSWERER_UNIT_SERVICE_PATH];

/// The launchd unit the answerer step installs, as the command writes
/// it: label [`ANSWERER_LAUNCHD_LABEL`], `ProgramArguments` the root-owned
/// `minzoned` copy and nothing else, `UserName` the operator
/// the service manager runs it as — never root: the channel's uid gate
/// serves the uid the unit names, so a root-run service is one no daemon
/// of this operator could ever publish to — and the two sockets launchd
/// itself holds and hands over at socket activation: the `Listener`
/// datagram at [`minvmd::net::answerer::DEFAULT_ANSWERER_PORT`] on the
/// host loopback (`SockType dgram`: launchd's default type is `stream`,
/// which it cannot pair with UDP, and the name then activates no socket;
/// `SockNodeName`, the key launchd binds by, else the port takes every
/// interface) and the `Channel` unix stream at the channel's path,
/// named exactly as [`minvmd::cmd::answerer::LISTENER_SOCKET_NAME`] and
/// [`minvmd::cmd::answerer::CHANNEL_SOCKET_NAME`] spell them in code, so
/// the names the service asks launchd for and the names this unit
/// carries cannot drift apart. `SockPathOwner` the operator and
/// `SockPathMode 0600`: the channel socket is owner-only — the connect
/// is what every daemon the operator runs needs, and the answerer's own
/// gate, the peer uid check, stays what decides who may publish, as
/// defence in depth rather than the only check.
/// `AssociatedBundleIdentifiers` names the app bundle the program sits in
/// ([`ANSWERER_BUNDLE_IDENTIFIER`]), the key by which macOS lists the job
/// under the bundle's name and icon. `StandardOutPath` and
/// `StandardErrorPath` send the service's output to the root-owned
/// [`MACOS_ANSWERER_LOG_PATH`], where `min bug` collects it: without them
/// launchd drops it, and a service that exits at start leaves no record.
///
/// Like [`RANGE_UNIT_PLIST`], the script writes the body under a quoted
/// heredoc, so nothing in it expands.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_PLIST_TEMPLATE: &str = "\
<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
\t<key>Label</key>
\t<string>dev.gominimal.zone</string>
\t<key>ProgramArguments</key>
\t<array>
\t\t<string>__PROGRAM__</string>
\t</array>
\t<key>UserName</key>
\t<string>__OPERATOR__</string>
\t<key>AssociatedBundleIdentifiers</key>
\t<array>
\t\t<string>__BUNDLE__</string>
\t</array>
\t<key>StandardOutPath</key>
\t<string>/private/var/log/minimal/minzoned.log</string>
\t<key>StandardErrorPath</key>
\t<string>/private/var/log/minimal/minzoned.log</string>
\t<key>Sockets</key>
\t<dict>
\t\t<key>Listener</key>
\t\t<dict>
\t\t\t<key>SockFamily</key>
\t\t\t<string>IPv4</string>
\t\t\t<key>SockType</key>
\t\t\t<string>dgram</string>
\t\t\t<key>SockProtocol</key>
\t\t\t<string>UDP</string>
\t\t\t<key>SockNodeName</key>
\t\t\t<string>127.0.0.1</string>
\t\t\t<key>SockServiceName</key>
\t\t\t<string>7656</string>
\t\t</dict>
\t\t<key>Channel</key>
\t\t<dict>
\t\t\t<key>SockFamily</key>
\t\t\t<string>Unix</string>
\t\t\t<key>SockPathName</key>
\t\t\t<string>__CHANNEL__</string>
\t\t\t<key>SockPathOwner</key>
\t\t\t<integer>__OPERATOR_UID__</integer>
\t\t\t<key>SockPathMode</key>
\t\t\t<integer>384</integer>
\t\t</dict>
\t</dict>
\t<key>RunAtLoad</key>
\t<true/>
\t<key>KeepAlive</key>
\t<true/>
</dict>
</plist>
";

/// The launchd unit that keeps the answerer's log ([`MACOS_ANSWERER_LOG_PATH`])
/// bounded. launchd has no size limit for `StandardOutPath`, and the
/// service holds the file open for as long as it runs, so a rename-based
/// rotation would leave it writing to the renamed file. launchd opens the
/// log for append, so a cut in place is safe: every
/// [`ANSWERER_LOG_CAP_INTERVAL_SECS`], a log over [`ANSWERER_LOG_MAX_BYTES`]
/// is cut to its last [`ANSWERER_LOG_KEEP_BYTES`]. The job runs as the
/// operator, who owns the log, never as root.
///
/// The script writes the body under a quoted heredoc, so nothing in it
/// expands. `__SCRIPT__` is XML-escaped text.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_CAP_TEMPLATE: &str = "\
<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
\t<key>Label</key>
\t<string>dev.gominimal.zone.logcap</string>
\t<key>ProgramArguments</key>
\t<array>
\t\t<string>/bin/sh</string>
\t\t<string>-c</string>
\t\t<string>__SCRIPT__</string>
\t</array>
\t<key>UserName</key>
\t<string>__OPERATOR__</string>
\t<key>StartInterval</key>
\t<integer>__INTERVAL__</integer>
\t<key>RunAtLoad</key>
\t<true/>
</dict>
</plist>
";

/// The heredoc delimiter the cap's plist is written under.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_CAP_HEREDOC: &str = "MINIMAL_ANSWERER_LOGCAP_EOF";

/// The systemd socket unit the answerer step installs, as the command
/// writes it: both sockets held by the machine's service manager — the
/// datagram listener at [`minvmd::net::answerer::DEFAULT_ANSWERER_PORT`]
/// on the host loopback, the unix stream channel at the machine-global
/// path — with `SocketUser` the operator and `SocketMode 0600` for the
/// channel (the connect is what every daemon of the operator needs; the
/// answerer's uid gate decides who may publish, defence in depth rather
/// than the only check), and the channel's directory the unit's own
/// `RuntimeDirectory` (`/run/minimal`, root's, made when the sockets are
/// bound and removed with them). `WantedBy=sockets.target` is what makes
/// `enable` hold the sockets at every boot after the step runs.
///
/// The script writes the body under a quoted heredoc, so nothing in it
/// expands.
#[cfg(any(test, not(target_os = "macos")))]
const ANSWERER_SOCKET_TEMPLATE: &str = "\
[Unit]
Description=The Minimal box-zone answerer sockets

[Socket]
ListenDatagram=127.0.0.1:7656
ListenStream=__CHANNEL__
SocketUser=__OPERATOR__
SocketMode=0600
__RUNTIME_DIRECTORY__Service=minzoned.service

[Install]
WantedBy=sockets.target
";

/// The systemd service unit the answerer step installs, as the command
/// writes it: the root-owned `minzoned` copy, run as the operator — `User=` is the uid the channel's
/// gate serves, the one whose daemons may publish — and restarted when
/// it dies, because the sockets it serves belong to the socket unit, not
/// the process: a service that comes back serves from the same
/// manager-held sockets without a session's action.
///
/// Written under a quoted heredoc, like [`ANSWERER_SOCKET_TEMPLATE`].
#[cfg(any(test, not(target_os = "macos")))]
const ANSWERER_SERVICE_TEMPLATE: &str = "\
[Unit]
Description=The Minimal box-zone answerer, run by the operator

[Service]
Type=simple
ExecStart=__PROGRAM__
User=__OPERATOR__
Restart=on-failure
";

/// The heredoc delimiters the command carries the unit files' bytes
/// under, beside [`RANGE_PROGRAM_HEREDOC`]'s pair: quoted delimiters, so
/// the bodies write byte for byte — the plist is XML and the unit files
/// are INI, and neither can spell these.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_PLIST_HEREDOC: &str = "MINIMAL_ANSWERER_PLIST_EOF";
#[cfg(any(test, not(target_os = "macos")))]
const ANSWERER_SOCKET_HEREDOC: &str = "MINIMAL_ANSWERER_SOCKET_EOF";
#[cfg(any(test, not(target_os = "macos")))]
const ANSWERER_SERVICE_HEREDOC: &str = "MINIMAL_ANSWERER_SERVICE_EOF";

/// The range program, rendered from [`RANGE_PROGRAM_TEMPLATE`] with every
/// usable host address of the reserved range
/// ([`switch::loopback::range_hosts`], host parts 1 to 254 — the addresses
/// the bind probe reads) filled in at render time, one literal address per
/// word of the list the program walks. The rendered script reads no
/// argument, no environment variable and no file — its one read is the
/// interface's own state, reported by the same absolute-path system tool
/// the aliases are added with, so nothing user-writable can change what it
/// applies — and it applies exactly the reserved range and nothing else:
/// each address is one `/32` lo0 alias, the mask given with `ifconfig`'s
/// `netmask` keyword (without it the alias takes the `/8` of its class), and
/// an address `lo0` already carries with that mask is skipped rather than
/// re-added, so a re-run over a fully- or partially-applied range adds only
/// what is missing. An address carried with any other mask is applied
/// again, to set its mask: the one case where the program relies on
/// `ifconfig` accepting an address the interface already carries.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn range_program() -> String {
    let addresses = switch::loopback::range_hosts()
        .map(|addr| addr.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    RANGE_PROGRAM_TEMPLATE.replace(RANGE_ADDRESS_PLACEHOLDER, &addresses)
}

/// One path's custody facts, as the range unit's checks read them: the
/// owner uid and the permission bits of a file or a directory component.
/// `mode` is what `stat` reports, `st_mode & 0o7777`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct FileCustody {
    /// The owning uid.
    pub owner: u32,
    /// The permission bits, base 8 (`0644` reads `420`).
    pub mode: u32,
}

impl FileCustody {
    /// Whether this is root's file, with no group or other write: the
    /// custody every component of the unit's paths and both its files must
    /// hold — uid 0 owning, and nobody but root able to change what sits
    /// there.
    pub(crate) fn root_owned(&self) -> bool {
        self.owner == 0 && self.mode & 0o022 == 0
    }
}

/// The state of the range step on this host, as the advisory, the
/// session-start log line, and the bundle print it: the one-line view of
/// [`RangeStep`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub(crate) enum RangeStepState {
    /// This host's OS installs no range unit: the whole `127/8` is local
    /// to its loopback (Linux), the advisory's command configures the
    /// resolver alone, and no custody question arises.
    #[default]
    NotNeeded,
    /// macOS: nothing is installed at the unit's paths.
    Absent,
    /// macOS: the unit is installed and every custody check holds over
    /// its path, its files, its plist and its loaded job.
    Installed,
    /// macOS: a custody check failed — [`RangeStep::failed_check`] names it.
    CustodyFailed,
    /// macOS: the unit is installed and every custody check holds, but lo0
    /// carries an address of the range with a mask other than `/32` —
    /// [`RangeStep::failed_check`] names the address and its mask. The
    /// installed program is one that applies the wrong mask, so the step
    /// runs again to replace it.
    WrongMask,
}

/// The range step on this host, as the detection reads it beside the hook:
/// the macOS range unit's state, the custody check that failed when one
/// did, and the facts the `min bug` bundle records — whether the unit is
/// installed, the owner and mode of its plist and its program, the
/// program path the plist runs, and the program path the loaded job runs.
/// On a host whose OS needs no step, the state alone says so.
///
/// The advisory, the log and the bundle are pure over this: the tests hand
/// the render functions either arm's step and assert its text, so the
/// suite covers both platforms' behaviour on every platform it runs on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RangeStep {
    /// The one-line view.
    pub state: RangeStepState,
    /// The check that failed, spelled out for the advisory and the bundle,
    /// when one did: a custody check, or the mask lo0 carries the range
    /// with.
    pub failed_check: Option<String>,
    /// The program file's owner and mode, when it exists.
    pub program: Option<FileCustody>,
    /// The plist file's owner and mode, when it exists.
    pub plist: Option<FileCustody>,
    /// The program path the plist's `ProgramArguments` names, when it
    /// names one.
    pub plist_program: Option<String>,
    /// The program path the loaded job's `Program`/`ProgramArguments`
    /// names, when a job is loaded under the unit's label.
    pub loaded_program: Option<String>,
}

impl RangeStep {
    /// The step a host whose OS installs no range unit carries: no state
    /// to read, no custody to check, nothing for the bundle to record —
    /// Linux's `lo` is the whole `127/8`, so the command the advisory
    /// names configures the resolver and nothing else.
    pub(crate) fn not_needed() -> Self {
        RangeStep {
            state: RangeStepState::NotNeeded,
            failed_check: None,
            program: None,
            plist: None,
            plist_program: None,
            loaded_program: None,
        }
    }

    /// Whether the step's custody holds — the fact the advisory's quiet
    /// arm needs beside the probe's present (NET-123: the advisory stops
    /// re-surfacing for the range once the probe reads present *and*
    /// custody holds). A host that needs no step holds vacuously; an
    /// absent unit does not — a range with no unit behind it is a range
    /// the next boot removes. Neither does a unit over a range carried with
    /// the wrong mask: its program is the one that applied that mask, and
    /// the next boot runs it again.
    pub(crate) fn custody_holds(&self) -> bool {
        matches!(
            self.state,
            RangeStepState::NotNeeded | RangeStepState::Installed
        )
    }
}

/// The facts the range unit's custody checks decide on, as the macOS
/// detection gathers them and [`range_step_over`] reads them. Pure data,
/// so the checks over it — the path walk, the file ownership, the plist's
/// and the loaded job's program paths — are unit-tested on every platform
/// the suite runs on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub(crate) struct RangeFacts {
    /// The owner and mode of every directory component of both the unit's
    /// paths, from `/` down, as the walk read them. A component with no
    /// entry here did not read; the verdict treats it as unverified, never
    /// as passing.
    pub components: Vec<(String, FileCustody)>,
    /// The program file's owner and mode, when it exists.
    pub program: Option<FileCustody>,
    /// The plist file's owner and mode, when it exists.
    pub plist: Option<FileCustody>,
    /// The program path the plist's `ProgramArguments` names, when it
    /// names one.
    pub plist_program: Option<String>,
    /// The program path the loaded job's `Program`/`ProgramArguments`
    /// names, when a job is loaded under the unit's label.
    pub loaded_program: Option<String>,
    /// The first address of the range that lo0 carries with a mask other
    /// than `/32` ([`wide_range_alias`]), when it carries one. `None` also
    /// when lo0 could not be read: a read that did not happen claims
    /// nothing.
    pub wide_alias: Option<String>,
}

/// The mask `ifconfig` prints for a `/32` alias: the mask the range step
/// gives every address of the range.
const RANGE_ALIAS_MASK: &str = "0xffffffff";

/// The first address of the reserved local range that `ifconfig lo0 inet`
/// output lists with a mask other than `/32`, as `<address> with netmask
/// <mask>`. `None` when every listed range address reads `/32`.
///
/// An earlier range step added each alias without the `netmask` keyword,
/// so each took the `/8` of its class. Such an address still binds, so the
/// bind probe reads the range present. The root-owned program that added it
/// runs again at every boot, and this is the read that tells an installed
/// unit from one whose program still applies the wrong mask. Pure over
/// the output, so the parse is unit-tested on every platform the suite
/// runs on.
///
/// An address listed twice, once at `/32` and once wider, counts as wide.
/// That is stricter than the range program's own skip, which looks only for
/// the `/32` line, and it is on purpose. An interface holds one entry per
/// address, so applying an address it already carries updates that entry:
/// on a host that carried the range at `/8`, the re-applied address read
/// one line at `/32` and none at `/8`. No host is known to list an address
/// twice, and no command of the range program would repair one that did.
/// So if one ever does, this read keeps the step open and names the
/// address, where the looser check would report a finished install over a
/// `/8` line.
pub(crate) fn wide_range_alias(present: &str) -> Option<String> {
    present.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        let (Some("inet"), Some(addr), Some("netmask"), Some(mask)) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return None;
        };
        let parsed: Ipv4Addr = addr.parse().ok()?;
        (mask != RANGE_ALIAS_MASK && switch::loopback::range_hosts().any(|host| host == parsed))
            .then(|| format!("{addr} with netmask {mask}"))
    })
}

/// Every directory component of `path`, from `/` down: the walk the
/// custody check makes, so a path under `$HOME` or a user-owned Homebrew
/// prefix fails on the component that makes it user-writable, never on the
/// files' own owner alone. The path's last component — the file — is not a
/// directory and is not walked here; its custody is checked beside the
/// walk. Pure, so the walk is unit-tested on every platform the suite runs
/// on.
pub(crate) fn path_components(path: &str) -> Vec<String> {
    let mut components = vec!["/".to_string()];
    let mut prefix = String::new();
    for component in path.split('/').filter(|component| !component.is_empty()) {
        prefix.push('/');
        prefix.push_str(component);
        components.push(prefix.clone());
    }
    components.pop();
    components
}

/// The custody wording for a path that is not root's, with what it read.
fn not_root_owned(what: &str, path: &str, custody: &FileCustody) -> String {
    format!(
        "{what} {path} is owned by uid {} with mode {:o}, not root with \
         no group or other write",
        custody.owner, custody.mode
    )
}

/// The program the range unit runs, read from what its plist names: the
/// box-name service's program inside the root-owned app bundle
/// ([`MACOS_ANSWERER_PROGRAM_PATH`]) when the plist names that, and the
/// script ([`RANGE_PROGRAM_PATH`]) otherwise. The step installs the first
/// where it installs the bundle and the second where it has no bundle to
/// install; both are root-owned paths, and the custody checks hold the unit
/// to whichever one its plist names.
pub(crate) fn range_program_path(plist_program: Option<&str>) -> &'static str {
    if plist_program == Some(MACOS_ANSWERER_PROGRAM_PATH) {
        MACOS_ANSWERER_PROGRAM_PATH
    } else {
        RANGE_PROGRAM_PATH
    }
}

/// The range step the custody facts decide (NET-123's privileged step's
/// custody, checked where the hook is detected): absent when neither of
/// the unit's files is installed; wrong mask when every check holds but
/// lo0 carries an address of the range with a mask other than `/32`;
/// installed when every check holds — every
/// directory component of both paths root-owned with no group or other
/// write, both files root-owned with no group or other write, the plist's
/// `ProgramArguments` naming the root-owned program path, and the loaded
/// job's `Program`/`ProgramArguments` in `launchctl print` naming that
/// same path, so a job loaded from elsewhere under the label fails
/// custody; custody failed, naming the first check that did not hold.
///
/// Pure over the facts, so every check is unit-tested on every platform
/// the suite runs on; the macOS detection is the reader that gathers them
/// ([`range_unit_state`]).
pub(crate) fn range_step_over(facts: &RangeFacts) -> RangeStep {
    let mut step = RangeStep {
        state: RangeStepState::CustodyFailed,
        failed_check: None,
        program: facts.program,
        plist: facts.plist,
        plist_program: facts.plist_program.clone(),
        loaded_program: facts.loaded_program.clone(),
    };
    // Nothing at either path: the unit is not installed, the interim's
    // and the missing-range facts' state, and no custody question arises.
    if facts.program.is_none() && facts.plist.is_none() {
        step.state = RangeStepState::Absent;
        return step;
    }
    // The walk, from `/` down over both paths, in the order the checks are
    // stated: a directory a user can write is a unit a user can replace,
    // whatever the files' own owner reads.
    let program_path = range_program_path(facts.plist_program.as_deref());
    let mut walked = Vec::new();
    for path in [program_path, RANGE_PLIST_PATH] {
        for component in path_components(path) {
            if !walked.contains(&component) {
                walked.push(component);
            }
        }
    }
    let mut checks = Vec::new();
    for component in &walked {
        let Some(custody) = facts
            .components
            .iter()
            .find(|(path, _)| path == component)
            .map(|(_, custody)| custody)
        else {
            checks.push(format!("its directory {component} could not be read"));
            continue;
        };
        if !custody.root_owned() {
            checks.push(not_root_owned("its directory", component, custody));
        }
    }
    // Both files, then what each of them points at.
    for (what, path, custody) in [
        ("its program", program_path, facts.program),
        ("its plist", RANGE_PLIST_PATH, facts.plist),
    ] {
        match custody {
            None => checks.push(format!("{what} {path} is missing")),
            Some(custody) if !custody.root_owned() => {
                checks.push(not_root_owned(what, path, &custody));
            }
            Some(_) => {}
        }
    }
    match facts.plist_program.as_deref() {
        None => checks.push(format!(
            "its plist's ProgramArguments names no program, not the \
             root-owned {program_path}"
        )),
        Some(named) if named == program_path => {}
        Some(other) => checks.push(format!(
            "its plist's ProgramArguments names {other}, not the \
             root-owned {program_path}"
        )),
    }
    match facts.loaded_program.as_deref() {
        None => checks.push(format!(
            "no job is loaded under the label {RANGE_UNIT_LABEL}, so the \
             installed files are not the unit that runs"
        )),
        Some(loaded) if loaded == program_path => {}
        Some(other) => checks.push(format!(
            "the loaded job under the label {RANGE_UNIT_LABEL} runs {other}, \
             not the root-owned {program_path}"
        )),
    }
    match (checks.first(), &facts.wide_alias) {
        (Some(check), _) => step.failed_check = Some(check.clone()),
        // Custody holds, so the unit is the one that runs at boot; the mask
        // it left on the range is the one thing still to check.
        (None, Some(alias)) => {
            step.state = RangeStepState::WrongMask;
            step.failed_check = Some(format!("lo0 carries {alias}, not {RANGE_ALIAS_MASK}"));
        }
        (None, None) => step.state = RangeStepState::Installed,
    }
    step
}

/// The program path the plist's `ProgramArguments` names: the first
/// `<string>` after the `ProgramArguments` key, as launchd reads it.
/// `None` when the key or its argument is not there. Pure over the file's
/// bytes, so the parse is unit-tested on every platform the suite runs on.
pub(crate) fn plist_program_argument(text: &str) -> Option<&str> {
    let key = text.find("<key>ProgramArguments</key>")?;
    let argument = text[key..].find("<string>")? + key;
    let end = text[argument..].find("</string>")? + argument;
    Some(text[argument + "<string>".len()..end].trim())
}

/// The program path a `launchctl print` names for the unit: its `program`
/// line, else the first argument of its `program arguments` block — the
/// two fields a loaded job's program reaches the reader through.
/// `None` when neither reads (an output of a job that is not loaded, or
/// one whose arguments carry nothing). Pure, so the parse is unit-tested
/// on every platform the suite runs on.
pub(crate) fn launchctl_program_path(output: &str) -> Option<&str> {
    for line in output.lines() {
        if let Some(program) = line.trim().strip_prefix("program = ") {
            return Some(program.trim());
        }
    }
    let block = output.find("program arguments = {")?;
    let after = &output[block..];
    for line in after.lines().skip(1) {
        let line = line.trim();
        if line == "}" {
            return None;
        }
        if !line.is_empty() {
            return Some(line.trim_matches('"'));
        }
    }
    None
}

/// The owner and mode of `path`, when it exists.
async fn file_custody(path: &str) -> Option<FileCustody> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let metadata = tokio::fs::metadata(path).await.ok()?;
    Some(FileCustody {
        owner: metadata.uid(),
        mode: metadata.permissions().mode() & 0o7777,
    })
}

/// The owner and mode of every directory component of `paths`, from `/`
/// down, in walk order. A component that did not read simply carries no
/// facts; the verdict treats that as unverified, never as passing.
async fn path_component_custody(paths: &[&str]) -> Vec<(String, FileCustody)> {
    let mut components = Vec::new();
    for path in paths {
        for component in path_components(path) {
            if let Some(custody) = file_custody(&component).await {
                components.push((component, custody));
            }
        }
    }
    components
}

/// The program path the loaded job under [`RANGE_UNIT_LABEL`] names, from
/// `launchctl print`'s output: `None` when no job is loaded under the
/// label, or the print could not be read within [`LAUNCHCTL_BOUND`]. One
/// read-only call of the system's own service manager; nothing it does can
/// prompt, and a wedged launchd reads as unread — custody unverified, so
/// the advisory re-surfaces — rather than hanging the activate or `min ls`.
async fn launchctl_print_program() -> Option<String> {
    let output = tokio::time::timeout(
        LAUNCHCTL_BOUND,
        tokio::process::Command::new("launchctl")
            .arg("print")
            .arg(format!("system/{RANGE_UNIT_LABEL}"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !output.status.success() {
        return None;
    }
    launchctl_program_path(&String::from_utf8(output.stdout).ok()?).map(str::to_string)
}

/// [`wide_range_alias`] over this host's lo0: one read-only call of the
/// absolute-path system tool the aliases are added with, run with an empty
/// environment and bounded by [`LAUNCHCTL_BOUND`]. `None` when the call
/// does not run, fails or outlives the bound, the same as a loopback that
/// carries no wide alias: an unread interface is never a reason to offer
/// the step again.
async fn lo0_wide_range_alias() -> Option<String> {
    let output = tokio::time::timeout(
        LAUNCHCTL_BOUND,
        tokio::process::Command::new("/sbin/ifconfig")
            .args(["lo0", "inet"])
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !output.status.success() {
        return None;
    }
    wide_range_alias(&String::from_utf8_lossy(&output.stdout))
}

/// The range unit's state on this host, read where the hook is detected:
/// both files' presence, owner and mode; every directory component of both
/// their paths, from `/` down; the program path the plist's
/// `ProgramArguments` names; and the program path the loaded job's
/// `Program`/`ProgramArguments` names in `launchctl print`; and whether lo0
/// carries an address of the range with a mask other than `/32` — the facts
/// [`range_step_over`] decides the step over. Read-only, and nothing
/// prompts: the same discipline as the hook detection it sits beside, and
/// the command that fixes what it finds is the user's to run, never the
/// session start's (NET-122).
pub(crate) async fn range_unit_state() -> RangeStep {
    let plist_program = tokio::fs::read_to_string(RANGE_PLIST_PATH)
        .await
        .ok()
        .and_then(|text| plist_program_argument(&text).map(str::to_string));
    let program_path = range_program_path(plist_program.as_deref());
    let facts = RangeFacts {
        components: path_component_custody(&[program_path, RANGE_PLIST_PATH]).await,
        program: file_custody(program_path).await,
        plist: file_custody(RANGE_PLIST_PATH).await,
        plist_program,
        loaded_program: launchctl_print_program().await,
        wide_alias: lo0_wide_range_alias().await,
    };
    range_step_over(&facts)
}

/// The range step this host's detection reads beside its hook, for the
/// advisory, the session-start log line, and the bundle: the unit's state
/// and custody where the host's OS installs one
/// ([`COMMAND_RESERVES_THE_RANGE`] — macOS, whose one advisory command
/// configures the resolver *and* reserves the range); the no-step state
/// everywhere else, where the loopback already carries the whole `127/8`.
async fn read_range_step() -> RangeStep {
    if COMMAND_RESERVES_THE_RANGE {
        range_unit_state().await
    } else {
        RangeStep::not_needed()
    }
}

/// The box-zone answerer's step on this host, as the detection reads it
/// beside the hook and the advisory, the session-start note, and the
/// bundle print it: the one-line view of the service NET-122's privileged
/// step installs — a host service whose two sockets the machine's service
/// manager holds, running as the operator, from a root-owned program copy
/// ([`ANSWERER_PROGRAM_PATH`]).
///
/// The states are the range step's ([`RangeStepState`]) with one the
/// range never carries: the installed copy can *fall behind* — speak a
/// channel protocol this daemon no longer understands — and that state
/// re-surfaces the advisory exactly like a custody failure, so an
/// upgrade that changes the wire re-runs the step and re-copies the
/// program the new daemon speaks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) enum AnswererStep {
    /// The service is installed and holds: root-owned program copy and
    /// unit files, the unit naming the copy, and the copy answering the
    /// channel protocol probe with this daemon's version.
    Installed,
    /// Nothing at the service's paths: no host service, so the zone
    /// answers only while a session's daemon holds it.
    Absent,
    /// A custody check failed — `failed_check` names the first one, in
    /// the range step's wording.
    CustodyFailed {
        /// The first check that did not hold.
        failed_check: String,
    },
    /// The installed copy speaks another channel protocol than this
    /// daemon — or did not answer the probe at all (`installed` `None`:
    /// a program from before the probe existed). The step re-runs to
    /// re-copy the program this daemon ships.
    ProtocolMismatch {
        /// The protocol version the installed copy answered with, when
        /// it answered.
        installed: Option<u32>,
        /// The protocol version this daemon speaks.
        daemon: u32,
    },
    /// The installed copy passes every check and speaks this daemon's
    /// protocol, but its bytes are not the `minzoned` this machine ships:
    /// an upgrade shipped a new program and the root-owned copy is the old
    /// one. The step re-runs to replace it.
    CopyDiffers,
    /// The installed service is loaded but its program is not running:
    /// the service manager holds the port, and the program keeps exiting.
    /// The step re-runs to reinstall it.
    NotRunning,
    /// The step's copy source — this machine's `minzoned` — passed the
    /// identity check the advisory runs before offering the privileged step
    /// ([`answerer_step_with_source`]), and its bytes are pinned: the
    /// command carries the step, copying exactly those bytes or nothing.
    /// `service` is the service state the detection read underneath.
    SourceVerified {
        /// The service state the checks read: what the host is missing.
        service: Box<AnswererStep>,
        /// The verified source and its pin.
        source: VerifiedSource,
    },
    /// The step's copy source failed the identity check the advisory runs
    /// before offering the privileged step ([`answerer_step_with_source`]):
    /// on macOS, the Developer ID requirement. The command then carries no
    /// answerer step at all. `service` is the service state the detection
    /// read underneath it, so the fact that names what the host is missing
    /// survives; `reason` names the check that failed.
    SourceRefused {
        /// The service state the checks read: what the host is missing
        /// while the source cannot be copied.
        service: Box<AnswererStep>,
        /// The named check that failed on the copy source.
        reason: String,
    },
    /// The step cannot be offered at all, for a named reason no check could
    /// change: this release ships no `minzoned`, or this build carries
    /// no signing identity to verify one by. The step is said to be
    /// unavailable — never silently dropped — and the command carries none.
    SourceUnavailable {
        /// The service state the checks read: what the host is missing.
        service: Box<AnswererStep>,
        /// Why the step is unavailable.
        reason: String,
    },
}

impl AnswererStep {
    /// Whether the step is done — the service is there, root-owned, and
    /// speaks this daemon's channel protocol. This is the fact the
    /// advisory's quiet arm needs beside the hook and the range: the
    /// advisory re-surfaces until the host service exists, and
    /// re-surfaces again the moment the installed copy falls behind.
    pub(crate) fn holds(&self) -> bool {
        matches!(self, AnswererStep::Installed)
    }

    /// Whether the service is installed but stale or failing — a copy that
    /// speaks another protocol, a copy that differs from the shipped
    /// `minzoned`, or a job that is loaded and not running — read through
    /// the copy source's verdict. These are the states where the installed
    /// service can hold the port while no daemon's channel reaches it, and
    /// where the step reinstalls the service instead of waiting on a daemon.
    pub(crate) fn installed_but_stale_or_failing(&self) -> bool {
        match self {
            AnswererStep::ProtocolMismatch { .. }
            | AnswererStep::CopyDiffers
            | AnswererStep::NotRunning => true,
            AnswererStep::SourceVerified { service, .. }
            | AnswererStep::SourceRefused { service, .. }
            | AnswererStep::SourceUnavailable { service, .. } => {
                service.installed_but_stale_or_failing()
            }
            AnswererStep::Installed | AnswererStep::Absent | AnswererStep::CustodyFailed { .. } => {
                false
            }
        }
    }

    /// Whether `min finalize-install --show` prints a script that
    /// reinstalls the service for this step: the service is stale or
    /// failing, the copy source passed its identity check, and the step
    /// can carry it ([`answerer_install`]). A custody failure, a refused
    /// source and an unavailable one are not offered, so a surface that
    /// names the command for a failing service asks this first.
    pub(crate) fn reinstall_offered(&self) -> bool {
        match self {
            AnswererStep::SourceVerified { service, source } => {
                service.installed_but_stale_or_failing() && answerer_install(source).is_some()
            }
            _ => false,
        }
    }
}

/// The state of the installed DNS service's job, as the service manager
/// reports it: launchd's `dev.gominimal.zone` job on macOS, systemd's
/// `minzoned.service` on Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub enum AnswererJob {
    /// No job is loaded, or the read did not decide: no claim either way.
    #[default]
    Unknown,
    /// The job is loaded and its program runs.
    Running,
    /// The job is loaded and its program is not running: launchd's
    /// `KeepAlive` job between respawns, or a systemd service that failed
    /// or waits to restart. The service manager still holds the port.
    NotRunning,
}

/// The job state `launchctl print system/dev.gominimal.zone` reports: the
/// first `state = ` line, which is the job's own (nested sections follow
/// it). `running` is running. Every other state of a loaded `KeepAlive`
/// job — `not running`, `spawn scheduled`, `exited` — is a program that
/// is not running. Pure over the output.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn launchd_job_state(output: &str) -> AnswererJob {
    let state = output
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("state = "));
    match state.map(str::trim) {
        None => AnswererJob::Unknown,
        Some("running") => AnswererJob::Running,
        Some(_) => AnswererJob::NotRunning,
    }
}

/// The job state `systemctl show minzoned.service
/// --property=LoadState,ActiveState,SubState` reports. A failed service,
/// or one waiting to restart, is not running. An active one runs. An
/// inactive one is a socket-activated service that has not started yet,
/// which claims nothing. Pure over the output.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn systemd_job_state(output: &str) -> AnswererJob {
    let property = |name: &str| {
        output
            .lines()
            .find_map(|line| line.trim().strip_prefix(name)?.strip_prefix('='))
            .map(str::trim)
    };
    if property("LoadState") != Some("loaded") {
        return AnswererJob::Unknown;
    }
    match (property("ActiveState"), property("SubState")) {
        (Some("failed"), _) | (_, Some("auto-restart")) => AnswererJob::NotRunning,
        (Some("active"), _) => AnswererJob::Running,
        _ => AnswererJob::Unknown,
    }
}

/// The bound on the one service-manager read of the job state.
const ANSWERER_JOB_READ_BOUND: Duration = Duration::from_secs(1);

/// The installed DNS service's job state, read from this host's service
/// manager, blocking and bounded by [`ANSWERER_JOB_READ_BOUND`]. A read
/// that does not finish in time is killed. A read that does not finish,
/// or does not run, is [`AnswererJob::Unknown`].
pub(crate) fn answerer_job_blocking() -> AnswererJob {
    #[cfg(target_os = "macos")]
    let (program, args, parse): (&str, Vec<String>, fn(&str) -> AnswererJob) = (
        "launchctl",
        vec![
            "print".to_string(),
            format!("system/{ANSWERER_LAUNCHD_LABEL}"),
        ],
        launchd_job_state,
    );
    #[cfg(not(target_os = "macos"))]
    let (program, args, parse): (&str, Vec<String>, fn(&str) -> AnswererJob) = (
        "systemctl",
        vec![
            "show".to_string(),
            format!("{ANSWERER_SYSTEMD_UNIT}.service"),
            "--property=LoadState,ActiveState,SubState".to_string(),
        ],
        systemd_job_state,
    );
    let mut child = match std::process::Command::new(program)
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return AnswererJob::Unknown,
    };
    // The output is read on its own thread, so a report larger than the
    // pipe buffer cannot stall the child while this thread waits on it.
    let reader = child.stdout.take().map(|mut stdout| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut stdout, &mut text);
            text
        })
    });
    let deadline = std::time::Instant::now() + ANSWERER_JOB_READ_BOUND;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                tracing::warn!(
                    program,
                    "the DNS service job state read did not finish in time; killed it and \
                     claiming nothing"
                );
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let text = reader.and_then(|reader| reader.join().ok());
    match (status, text) {
        (Some(status), Some(text)) if status.success() => parse(&text),
        _ => AnswererJob::Unknown,
    }
}

/// [`answerer_job_blocking`] on a blocking thread, for the async readers.
pub(crate) async fn answerer_job() -> AnswererJob {
    tokio::task::spawn_blocking(answerer_job_blocking)
        .await
        .unwrap_or(AnswererJob::Unknown)
}

/// The facts the answerer service's checks decide on, as the detection
/// gathers them and [`answerer_step_over`] reads them — the answerer's
/// counterpart of [`RangeFacts`]. Pure data, so the checks over it are
/// unit-tested on every platform the suite runs on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub(crate) struct AnswererFacts {
    /// The owner and mode of every directory component of the program
    /// copy's path and every unit's, from `/` down, in walk order. A
    /// component with no entry here did not read; the verdict treats it
    /// as unverified, never as passing.
    pub components: Vec<(String, FileCustody)>,
    /// The program copy's owner and mode, when it exists.
    pub program: Option<FileCustody>,
    /// The unit files' owner and mode, in [`ANSWERER_UNIT_PATHS`] order,
    /// each when it exists.
    pub units: Vec<Option<FileCustody>>,
    /// The program path the unit that runs the program names — the
    /// plist's `ProgramArguments` on macOS, the service unit's
    /// `ExecStart` on Linux — when it names one.
    pub unit_program: Option<String>,
    /// The log file the unit sends the service's output to — the plist's
    /// `StandardErrorPath` on macOS — when it names one. Linux reads none:
    /// the journal keeps the service's output there.
    pub unit_log: Option<String>,
    /// The mode of the installed channel socket's node, when it exists.
    /// The unit the step installs binds it owner-only; an install that
    /// predates that — or one a foreign hand relaxed — is re-surfaced,
    /// so a step re-run re-binds it.
    pub channel_mode: Option<u32>,
    /// The owning uid of the installed channel socket's node, read with
    /// [`AnswererFacts::channel_mode`]: the unit the step installs binds it
    /// as the operator's, so a node anyone else owns is re-surfaced the
    /// same way.
    pub channel_owner: Option<u32>,
    /// The operator's uid ([`account_uid`]), the owner the channel socket
    /// must carry; `None` when the operator's name resolves to no account.
    pub operator_uid: Option<u32>,
    /// The channel protocol version the installed copy answered the
    /// probe with, when it exists, runs, and answers a number.
    pub installed_version: Option<u32>,
    /// The owner and mode of the log's size-cap unit
    /// ([`ANSWERER_LOG_CAP_PLIST_PATH`]), when it exists. macOS only:
    /// Linux keeps the service's output in the journal, which has its
    /// own cap.
    pub log_cap: Option<FileCustody>,
    /// The `ProgramArguments` the size-cap unit names, unescaped, when it
    /// reads.
    pub log_cap_arguments: Option<Vec<String>>,
    /// The SHA-256 of the installed copy's bytes, when it reads.
    pub installed_sha256: Option<String>,
    /// The SHA-256 of the `minzoned` this machine ships — the copy source
    /// beside this `min` or on `PATH` — when there is one and it reads.
    pub shipped_sha256: Option<String>,
    /// The installed service's job state, as the service manager reports it.
    pub job: AnswererJob,
    /// The group of the installed channel socket's node, read with
    /// [`AnswererFacts::channel_mode`]: what a shared service's socket is
    /// bound to.
    pub channel_group: Option<u32>,
    /// The shared service the unit describes, when it admits a group
    /// (`minzoned --admit-group`: the macOS package's service, one for
    /// every user of the Mac). Its socket is the group's, not owner-only,
    /// and the service's own account owns it, not the operator.
    pub shared: Option<SharedService>,
}

/// A unit that runs the answerer for a group of users rather than one
/// operator: the package's `minzoned --admit-group GROUP` as the role
/// account `_minimal`. The checks then expect the socket to be the
/// group's (mode `0660`) and the account's, and the step is never
/// offered to replace it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SharedService {
    /// The group's name, as the unit passes it.
    pub group_name: String,
    /// Its gid on this host; `None` when no such group exists.
    pub group: Option<u32>,
    /// The uid of the account the unit runs the service as; `None` when
    /// the unit names none, or the name resolves to no account.
    pub account_uid: Option<u32>,
}

/// The group the unit tells the answerer to admit: the word after
/// `--admit-group` in the unit's program arguments — the next `<string>`
/// of a plist, the next word of a service unit's `ExecStart=`. `None`
/// when the unit passes none. Pure over the file's bytes.
pub(crate) fn unit_admit_group(text: &str) -> Option<&str> {
    let arguments = unit_program_arguments(text);
    let mut arguments = arguments.iter().copied();
    while let Some(argument) = arguments.next() {
        // The flag's `--admit-group=GROUP` spelling, which the service
        // takes too, names the group in the same word.
        if let Some(attached) = argument.strip_prefix("--admit-group=") {
            return Some(attached).filter(|group| !group.is_empty());
        }
        if argument == "--admit-group" {
            return arguments.next().filter(|group| !group.is_empty());
        }
    }
    None
}

/// The program arguments the unit passes, in order: the `<string>`s of a
/// plist's `ProgramArguments` array (up to its `</array>`), else the
/// words of a service unit's first `ExecStart=` line. A word elsewhere in
/// the file (a comment, a `Description=`) is not an argument. Pure.
fn unit_program_arguments(text: &str) -> Vec<&str> {
    if let Some((_, after)) = text.split_once("<key>ProgramArguments</key>") {
        let Some((_, array)) = after.split_once("<array>") else {
            return Vec::new();
        };
        let array = array
            .split_once("</array>")
            .map_or(array, |(inside, _)| inside);
        return array
            .split("<string>")
            .skip(1)
            .filter_map(|rest| rest.split_once("</string>").map(|(value, _)| value.trim()))
            .collect();
    }
    service_exec_start_line(text)
        .map(|line| line.split_whitespace().collect())
        .unwrap_or_default()
}

/// The value of a service unit's first `ExecStart=` line, if any.
fn service_exec_start_line(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.trim_start().strip_prefix("ExecStart="))
}

/// The account the unit runs the service as, by platform: the plist's
/// `UserName`, the service unit's `User=`.
#[cfg(target_os = "macos")]
fn unit_user_name(text: &str) -> Option<&str> {
    plist_user_name(text)
}

#[cfg(not(target_os = "macos"))]
fn unit_user_name(text: &str) -> Option<&str> {
    service_user(text)
}

/// The program path a systemd service unit's `ExecStart=` names: the
/// first word of the first such line, as systemd reads it. `None` when
/// no `ExecStart=` line is there. Pure over the file's bytes, so the
/// parse is unit-tested on every platform the suite runs on.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn service_exec_start(text: &str) -> Option<&str> {
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with("ExecStart="))?;
    let start = line.trim_start().strip_prefix("ExecStart=")?;
    start.split_whitespace().next()
}

/// The program path the unit that runs the answerer names: the plist's
/// `ProgramArguments` on macOS, the service unit's `ExecStart` on Linux —
/// the one fact that says the installed service runs the root-owned
/// copy, not some other program.
#[cfg(target_os = "macos")]
fn unit_program_argument(text: &str) -> Option<&str> {
    plist_program_argument(text)
}

#[cfg(not(target_os = "macos"))]
fn unit_program_argument(text: &str) -> Option<&str> {
    service_exec_start(text)
}

/// The answerer step the facts decide (`daemon` is the channel protocol
/// version this daemon speaks — [`minvmd::net::answerer::CHANNEL_PROTOCOL_VERSION`],
/// the version of the daemon this CLI links and spawns): absent when
/// neither the program copy nor any unit file is installed; installed
/// when every check holds — every directory component of every path
/// root-owned with no group or other write, the copy and every unit
/// file root-owned the same, the unit naming the copy, the channel
/// socket owner-only and the operator's when it exists — *and* the copy
/// answers the probe with this daemon's version; custody failed, naming
/// the first check that did not hold; protocol mismatch when the copy
/// answers anything else, or nothing at all. The macOS log checks
/// ([`answerer_log_checks`]) come after the protocol, the bytes and the
/// job: they fail on every install older than the log, and must not hide
/// a copy that speaks an older protocol behind a custody failure, which
/// `min finalize-install` does not reinstall while that copy holds the
/// port ([`AnswererStep::reinstall_offered`]).
///
/// Pure over the facts, so every check is unit-tested on every platform
/// the suite runs on; the detection is the reader that gathers them
/// ([`read_answerer_step`]).
pub(crate) fn answerer_step_over(facts: &AnswererFacts, daemon: u32) -> AnswererStep {
    answerer_step_over_with_log(facts, daemon, answerer_log_checks(facts))
}

/// [`answerer_step_over`] with the failed log check, if any, read
/// beforehand ([`answerer_log_checks`]), so its order against the protocol,
/// the bytes and the job is unit-tested on every platform the suite runs on.
fn answerer_step_over_with_log(
    facts: &AnswererFacts,
    daemon: u32,
    log_check: Option<String>,
) -> AnswererStep {
    // Nothing at any path: the service is not installed, and no custody
    // question arises.
    if facts.program.is_none() && facts.units.iter().all(Option::is_none) {
        return AnswererStep::Absent;
    }
    let mut checks = Vec::new();
    let mut walked = Vec::new();
    for path in std::iter::once(ANSWERER_PROGRAM_PATH)
        .chain(ANSWERER_UNIT_PATHS.iter().copied())
        .chain(answerer_log_walk(facts.unit_log.as_deref()))
    {
        for component in path_components(path) {
            if !walked.contains(&component) {
                walked.push(component);
            }
        }
    }
    for component in &walked {
        let Some(custody) = facts
            .components
            .iter()
            .find(|(path, _)| path == component)
            .map(|(_, custody)| custody)
        else {
            checks.push(format!("its directory {component} could not be read"));
            continue;
        };
        if !custody.root_owned() {
            checks.push(not_root_owned("its directory", component, custody));
        }
    }
    match facts.program {
        None => checks.push(format!("its program {ANSWERER_PROGRAM_PATH} is missing")),
        Some(custody) if !custody.root_owned() => {
            checks.push(not_root_owned(
                "its program",
                ANSWERER_PROGRAM_PATH,
                &custody,
            ));
        }
        Some(_) => {}
    }
    for (what, path, custody) in ANSWERER_UNIT_PATHS
        .iter()
        .copied()
        .zip(&facts.units)
        .map(|(path, custody)| ("its unit", path, *custody))
    {
        match custody {
            None => checks.push(format!("{what} {path} is missing")),
            Some(custody) if !custody.root_owned() => {
                checks.push(not_root_owned(what, path, &custody));
            }
            Some(_) => {}
        }
    }
    let channel = minvmd::net::answerer::resolve_channel_sock();
    match &facts.shared {
        None => {
            // The channel socket's mode, only when the service is installed
            // enough to have one: an absent node carries no facts and no
            // check, but one the unit did not bind owner-only — an install
            // that predates the mode, or a hand that relaxed it — is
            // re-surfaced, so the step re-runs and re-binds it.
            if let Some(mode) = facts.channel_mode
                && mode & 0o177 != 0
            {
                checks.push(format!(
                    "its channel socket at {} is connectable by others, not owner-only",
                    channel.display()
                ));
            }
            // The channel socket's owner, on the same terms: a node another
            // account owns (an install that predates the owner, or a hand
            // that changed it) is re-surfaced, and an absent node carries
            // no check.
            if let Some(owner) = facts.channel_owner
                && Some(owner) != facts.operator_uid
            {
                checks.push(format!(
                    "its channel socket at {} is owned by uid {owner}, not the operator's",
                    channel.display()
                ));
            }
        }
        // A shared service's socket is its group's and its account's: the
        // group may connect, nobody else, and the owner is the account the
        // unit runs the service as, never the operator.
        Some(shared) => {
            let group = &shared.group_name;
            match shared.group {
                None => checks.push(format!(
                    "its unit admits the group {group}, which is no group on this host"
                )),
                Some(gid) => {
                    // The group connects by its write bit; nobody else by
                    // any bit of theirs.
                    if let Some(mode) = facts.channel_mode
                        && mode & 0o117 != 0
                    {
                        checks.push(format!(
                            "its channel socket at {} is connectable by others, not only \
                             by the group {group}",
                            channel.display()
                        ));
                    } else if let Some(mode) = facts.channel_mode
                        && mode & 0o020 == 0
                    {
                        checks.push(format!(
                            "its channel socket at {} is mode {mode:o}, which the group \
                             {group} cannot connect to (the service's is 0660)",
                            channel.display(),
                            mode = mode & 0o777,
                        ));
                    }
                    if let Some(socket_group) = facts.channel_group
                        && socket_group != gid
                    {
                        checks.push(format!(
                            "its channel socket at {} is group {socket_group}, not the group \
                             {group} its unit admits",
                            channel.display()
                        ));
                    }
                }
            }
            if let Some(owner) = facts.channel_owner
                && Some(owner) != shared.account_uid
            {
                checks.push(format!(
                    "its channel socket at {} is owned by uid {owner}, not the service \
                     account's",
                    channel.display()
                ));
            }
        }
    }
    match facts.unit_program.as_deref() {
        None => checks.push(format!(
            "its unit names no program, not the root-owned {ANSWERER_PROGRAM_PATH}"
        )),
        Some(ANSWERER_PROGRAM_PATH) => {}
        Some(other) => checks.push(format!(
            "its unit names {other}, not the root-owned {ANSWERER_PROGRAM_PATH}"
        )),
    }
    match checks.first() {
        None => match facts.installed_version {
            Some(installed) if installed != daemon => AnswererStep::ProtocolMismatch {
                installed: Some(installed),
                daemon,
            },
            None => AnswererStep::ProtocolMismatch {
                installed: None,
                daemon,
            },
            // The copy speaks this daemon's protocol. An upgrade can still
            // ship a new program that speaks the same protocol, so the copy
            // is compared with the shipped bytes, and a job that keeps
            // exiting is reinstalled too.
            //
            // A shared service's program is its package's, and the copy
            // this `min` would ship is one user's: another release beside
            // the package (a curl install on the same Mac) differs by
            // design, and no step replaces the shared service with it.
            Some(_) => match (&facts.installed_sha256, &facts.shipped_sha256) {
                (Some(installed), Some(shipped))
                    if installed != shipped && facts.shared.is_none() =>
                {
                    AnswererStep::CopyDiffers
                }
                _ if facts.job == AnswererJob::NotRunning => AnswererStep::NotRunning,
                _ => match log_check {
                    Some(check) => AnswererStep::CustodyFailed {
                        failed_check: check,
                    },
                    None => AnswererStep::Installed,
                },
            },
        },
        Some(check) => AnswererStep::CustodyFailed {
            failed_check: check.clone(),
        },
    }
}

/// The first of the macOS unit's log checks that fails: the log the unit
/// names, then the log's size cap. An install from before the unit kept a
/// log, or before the cap, fails them, and the step re-runs and writes
/// both. [`answerer_step_over`] reads them only once the copy speaks this
/// daemon's protocol, matches the shipped bytes and runs, so an older
/// install that also speaks an older protocol reads as the protocol
/// mismatch it is (gominimal/minimal#3925). `None` on Linux, whose service
/// keeps its output in the journal.
fn answerer_log_checks(facts: &AnswererFacts) -> Option<String> {
    #[cfg(target_os = "macos")]
    if facts.units.iter().all(Option::is_some) {
        return answerer_log_check(facts.unit_log.as_deref())
            .or_else(|| answerer_log_cap_check(facts.log_cap, facts.log_cap_arguments.as_deref()));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = facts;
    None
}

/// The check on the log the macOS unit names (`unit_log`, its
/// `StandardErrorPath`): `None` when it is [`MACOS_ANSWERER_LOG_PATH`],
/// else the check that failed. Pure, so it is unit-tested on every
/// platform the suite runs on.
#[cfg(any(test, target_os = "macos"))]
fn answerer_log_check(unit_log: Option<&str>) -> Option<String> {
    match unit_log {
        Some(MACOS_ANSWERER_LOG_PATH) => None,
        None => Some(format!(
            "its unit keeps no log at {MACOS_ANSWERER_LOG_PATH}"
        )),
        Some(other) => Some(format!(
            "its unit logs to {other}, not {MACOS_ANSWERER_LOG_PATH}"
        )),
    }
}

/// The check on the log's size-cap unit (`custody` and `arguments`, its
/// file and its `ProgramArguments`): `None` when the unit is root-owned
/// and runs the cap ([`answerer_log_cap_script`]), else the check that
/// failed. Pure, so it is unit-tested on every platform the suite runs on.
#[cfg(any(test, target_os = "macos"))]
fn answerer_log_cap_check(
    custody: Option<FileCustody>,
    arguments: Option<&[String]>,
) -> Option<String> {
    let Some(custody) = custody else {
        return Some(format!(
            "its log size cap {ANSWERER_LOG_CAP_PLIST_PATH} is missing"
        ));
    };
    if !custody.root_owned() {
        return Some(not_root_owned(
            "its log size cap",
            ANSWERER_LOG_CAP_PLIST_PATH,
            &custody,
        ));
    }
    let script = answerer_log_cap_script();
    let expected = ["/bin/sh", "-c", script.as_str()];
    match arguments {
        Some(arguments) if arguments.iter().map(String::as_str).eq(expected) => None,
        _ => Some(format!(
            "its log size cap {ANSWERER_LOG_CAP_PLIST_PATH} does not run the cap on {MACOS_ANSWERER_LOG_PATH}"
        )),
    }
}

/// The `<string>` values of the plist array under the key `key`, with the
/// XML escapes undone, as launchd reads them. `None` when the key is not
/// there or its value is not an array. Pure, so the parse is unit-tested
/// on every platform the suite runs on.
#[cfg(any(test, target_os = "macos"))]
fn plist_string_array(text: &str, key: &str) -> Option<Vec<String>> {
    let marker = format!("<key>{key}</key>");
    let at = text.find(&marker)? + marker.len();
    let body = text[at..].trim_start().strip_prefix("<array>")?;
    let body = &body[..body.find("</array>")?];
    let mut values = Vec::new();
    let mut rest = body.trim_start();
    while !rest.is_empty() {
        let value = rest.strip_prefix("<string>")?;
        let end = value.find("</string>")?;
        values.push(xml_unescape(&value[..end]));
        rest = value[end + "</string>".len()..].trim_start();
    }
    Some(values)
}

/// `text` with the five XML escapes [`xml_escape`] writes undone.
#[cfg(any(test, target_os = "macos"))]
fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The log paths whose directories the custody walk covers: the macOS log
/// when the unit names it. A unit that names no log, or another one, fails
/// [`answerer_log_check`] instead, so its directories are not walked. Linux
/// keeps the service's output in the journal and walks none.
fn answerer_log_walk(unit_log: Option<&str>) -> Option<&'static str> {
    #[cfg(target_os = "macos")]
    if unit_log == Some(MACOS_ANSWERER_LOG_PATH) {
        return Some(MACOS_ANSWERER_LOG_PATH);
    }
    let _ = unit_log;
    None
}

/// The log file the unit names: the plist's `StandardErrorPath` on macOS.
/// Linux's units name none.
#[cfg(target_os = "macos")]
fn unit_log_path(text: &str) -> Option<&str> {
    plist_string_value(text, "StandardErrorPath")
}

#[cfg(not(target_os = "macos"))]
fn unit_log_path(_text: &str) -> Option<&str> {
    None
}

/// The `<string>` value right after the plist key `key`, as launchd reads
/// it. `None` when the key is not there or its value is not a string.
/// Pure over the file's bytes, so the parse is unit-tested on every
/// platform the suite runs on.
pub(crate) fn plist_string_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("<key>{key}</key>");
    let at = text.find(&marker)? + marker.len();
    let value = text[at..].trim_start().strip_prefix("<string>")?;
    let end = value.find("</string>")?;
    Some(value[..end].trim())
}

/// The inputs the answerer install renders from that only the running
/// machine knows, gathered once per render: the operator the unit runs
/// the service as, the machine-global channel the unit holds, the
/// `minzoned` program on this machine the step copies, and the control
/// sockets of the VM host daemons the step asks to release the hook port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnswererInstall {
    /// The user the unit runs the service as.
    pub operator: String,
    /// The uid the channel socket's owner is set to — launchd's
    /// `SockPathOwner` takes an integer uid, systemd's `SocketUser=` the
    /// operator's name: the socket stays owner-only, and the answerer's
    /// own uid gate stays what decides who may publish.
    pub operator_uid: u32,
    /// The channel socket's path, absolute.
    pub channel: String,
    /// The channel socket's directory.
    pub channel_dir: String,
    /// The `minzoned` program the step copies — beside this `min`, or
    /// on `PATH`; never a bare name the shell might resolve to anything.
    pub source: String,
    /// The SHA-256 of the source bytes verified at render time: the
    /// privileged step refuses a root-owned copy that hashes otherwise.
    pub sha256: String,
    /// The other files of the app bundle the source sits in
    /// ([`VerifiedSource::bundle`]), each pinned the same way. Empty for a
    /// bare program: the step then copies the program alone.
    pub bundle: Vec<BundleFile>,
    /// The designated requirement the privileged step re-verifies its copy
    /// with on macOS ([`VerifiedSource::requirement`]); `None` renders no
    /// signature re-check.
    pub requirement: Option<String>,
    /// The control sockets of the daemons the step asks to release the hook
    /// port: this CLI's own state dir's — its VM host daemons, the default
    /// VM and its named VMs, or its native daemon. Empty when none is known
    /// — the step then starts the unit directly.
    pub controls: Vec<String>,
}

/// The program the answerer step copies: `minzoned`, the dedicated
/// answerer binary — never `minvmd`, and never a bare name.
pub(crate) const ANSWERER_PROGRAM_NAME: &str = "minzoned";

/// The operator the answerer unit runs the service as: the user this CLI
/// runs as, read the way launchd and every login shell record it
/// (`USER`, then `LOGNAME`), falling back to the password database for
/// the uid the process carries — never root by choice, and empty only
/// when no name reads at all, a unit the manager refuses to load rather
/// than a service run as the wrong user.
pub(crate) fn operator_name() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .ok()
        .or_else(|| {
            nix::unistd::User::from_uid(nix::unistd::getuid())
                .ok()
                .flatten()
                .map(|user| user.name.to_string())
        })
        .unwrap_or_default()
}

/// The uid of the account `name`, when the password database has one —
/// for the operator [`operator_name`] names, the socket owner the
/// channel's unit sets. `None` when the name resolves to no account: the
/// step then cannot be offered ([`require_operator_account`]), and no
/// other uid stands in for it.
fn account_uid(name: &str) -> Option<u32> {
    nix::unistd::User::from_name(name)
        .ok()
        .flatten()
        .map(|user| user.uid.as_raw())
}

/// Why the step is unavailable when the operator's name resolves to no
/// account: the unit would own the channel socket by that account's uid.
fn operator_unresolved(name: &str) -> String {
    if name.is_empty() {
        "no account name could be read for the DNS service to run as".to_string()
    } else {
        format!(
            "this machine has no account named {name}, the account the DNS service would run as"
        )
    }
}

/// `step`, unless it still needs the service step and the operator's
/// name (`name`, resolved to `uid`) is no account on this machine: then
/// the step cannot be offered, and says so, naming the account. Pure.
fn require_operator_account(step: AnswererStep, name: &str, uid: Option<u32>) -> AnswererStep {
    if step.holds() || uid.is_some() {
        return step;
    }
    AnswererStep::SourceUnavailable {
        service: Box::new(step),
        reason: operator_unresolved(name),
    }
}

/// What a channel socket another operator's account owns means: the
/// host's DNS service is that account's. The same sentence the daemons
/// say when the socket refuses their connect.
const FOREIGN_OPERATOR_SERVICE: &str = "the host's DNS service belongs to another account; \
     hosts with more than one operator are not supported";

/// `step`, unless the channel socket's owner (`owner`) is another
/// existing account than the operator's (`operator_uid`) — not root, and
/// `owner_is_account` true: then the service is another operator's, and
/// reinstalling it would take it over, so the step is unavailable,
/// saying so. A root-owned socket, or one whose uid names no account, is
/// a stale or relaxed install the custody check re-surfaces, and a
/// socket left behind with no service installed ([`AnswererStep::Absent`])
/// is one the step's install replaces. Pure.
fn refuse_foreign_operator(
    step: AnswererStep,
    owner: Option<u32>,
    operator_uid: Option<u32>,
    owner_is_account: bool,
) -> AnswererStep {
    if matches!(
        step,
        AnswererStep::SourceUnavailable { .. } | AnswererStep::Absent
    ) {
        return step;
    }
    match owner {
        Some(owner) if owner != 0 && Some(owner) != operator_uid && owner_is_account => {
            AnswererStep::SourceUnavailable {
                service: Box::new(step),
                reason: FOREIGN_OPERATOR_SERVICE.to_string(),
            }
        }
        _ => step,
    }
}

/// `step`, unless the operator is outside the group the shared service
/// admits (and not root, which the service admits too): then the service
/// is there but not theirs to publish to, the step is unavailable, and
/// the reason names the command an administrator runs. An absent step
/// stays absent.
fn refuse_outside_the_group(
    step: AnswererStep,
    shared: &SharedService,
    operator: &str,
    operator_uid: Option<u32>,
) -> AnswererStep {
    if matches!(
        step,
        AnswererStep::SourceUnavailable { .. } | AnswererStep::Absent
    ) || operator_uid == Some(0)
    {
        return step;
    }
    let Some(gid) = shared.group else {
        return step;
    };
    if uid_in_group(operator_uid, gid) {
        return step;
    }
    AnswererStep::SourceUnavailable {
        service: Box::new(step),
        reason: format!(
            "the host's DNS service is installed for the members of the group {group}, and \
             {operator} is not one; an administrator adds them with: {add}",
            group = shared.group_name,
            add = add_to_group_command(operator, &shared.group_name),
        ),
    }
}

/// `step`, unless it would carry the copy over a shared service: a
/// custody check failed, the protocol differs or its job does not run, and
/// the step's install would replace the service of everyone the group admits with one
/// user's own. Then the step is unavailable, and the reason names what
/// repairs the shared service instead: the package that installed it.
/// An installed, absent or already-unavailable step stays as it is.
fn refuse_replacing_the_shared(step: AnswererStep, shared: &SharedService) -> AnswererStep {
    if matches!(
        step,
        AnswererStep::Installed | AnswererStep::Absent | AnswererStep::SourceUnavailable { .. }
    ) {
        return step;
    }
    let what = shared_service_fault(&step);
    AnswererStep::SourceUnavailable {
        service: Box::new(step),
        reason: format!(
            "the host's DNS service is the one installed for the members of the group \
             {group}, and {what}; this step would replace it with one user's own, so \
             it is not offered. {SHARED_SERVICE_REMEDY}",
            group = shared.group_name,
        ),
    }
}

/// What is wrong with the shared service, in the words a refusal puts
/// after "and": the service state underneath a source verdict, read
/// through it, so no state is ever named by its Rust rendering. A custody
/// check's wording already starts with "its …".
fn shared_service_fault(step: &AnswererStep) -> String {
    match step {
        AnswererStep::ProtocolMismatch { installed, daemon } => match installed {
            Some(installed) => {
                format!("it speaks channel protocol {installed}, not this daemon's {daemon}")
            }
            None => format!(
                "it did not answer the channel protocol probe (this daemon speaks {daemon})"
            ),
        },
        AnswererStep::CustodyFailed { failed_check } => failed_check.clone(),
        AnswererStep::NotRunning => "its job is loaded and its program is not running".to_string(),
        AnswererStep::CopyDiffers => {
            "its program is not the copy this min would install".to_string()
        }
        AnswererStep::SourceVerified { service, .. }
        | AnswererStep::SourceRefused { service, .. }
        | AnswererStep::SourceUnavailable { service, .. } => shared_service_fault(service),
        // Never a step this is asked about (the caller returns those as
        // they are), but said plainly all the same.
        AnswererStep::Installed | AnswererStep::Absent => {
            "it is not the service this min would install".to_string()
        }
    }
}

/// What repairs or removes the shared service: whatever installed it,
/// never `min finalize-install`. On macOS that is the minimal package; a
/// Linux host has no package that installs one, so it is whoever wrote a
/// unit passing `--admit-group`.
#[cfg(target_os = "macos")]
pub(crate) const SHARED_SERVICE_REMEDY: &str = "A newer minimal package upgrades it \
    (sudo installer -pkg minimal-<version>.pkg -target /), and the package that installed \
    it is what removes it; `min finalize-install` does neither";

/// See the macOS [`SHARED_SERVICE_REMEDY`].
#[cfg(not(target_os = "macos"))]
pub(crate) const SHARED_SERVICE_REMEDY: &str = "Whoever installed it (a unit that runs \
    minzoned --admit-group) upgrades or removes it; `min finalize-install` does neither";

/// Whether the account of `uid` is in the group `gid`, by the service's
/// own definition ([`minvmd::net::answerer::uid_in_group`]), so `--show`
/// and the service never disagree about who is admitted.
fn uid_in_group(uid: Option<u32>, gid: u32) -> bool {
    uid.is_some_and(|uid| minvmd::net::answerer::uid_in_group(uid, gid))
}

/// The command that adds `user` to `group` on this platform: the
/// service's own line, so the channel's refusal and `--show` agree.
fn add_to_group_command(user: &str, group: &str) -> String {
    minvmd::net::answerer::add_to_group_command(user, group)
}

/// What a read of the installed unit file found: no file, its text, or a
/// file that is not text (a binary plist an MDM rewrote, or one this user
/// may not read). The third is judged closed: the file may well be the
/// shared service's, and a guess that it is not would run a removal or a
/// replacement over everyone the service admits.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UnitRead {
    Absent,
    Text(String),
    Unreadable(String),
}

/// [`UnitRead`] of the bytes a read of `path` gave. Pure over the read's
/// result, so each arm is unit-tested without a root-owned path.
pub(crate) fn unit_read(path: &str, read: std::io::Result<Vec<u8>>) -> UnitRead {
    match read {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => UnitRead::Absent,
        Err(error) => UnitRead::Unreadable(format!("{path} could not be read: {error}")),
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => UnitRead::Text(text),
            Err(_) => UnitRead::Unreadable(format!(
                "{path} is not a text file (a binary plist, as `plutil -convert binary1` \
                 or a device-management rewrite leaves it; `plutil -convert xml1 {path}` \
                 as root makes it readable again)"
            )),
        },
    }
}

/// The refusal an unreadable unit earns from every guard: nothing that
/// would act on the service runs while what the unit says is unknown.
fn unreadable_unit_refusal(why: &str) -> String {
    format!(
        "Minimal's DNS service unit on this machine could not be read, so whether it is \
         one user's or the one installed for a group is unknown: {why}. Nothing was run."
    )
}

/// [`unit_read`] over the installed unit on this host.
fn read_installed_unit(path: &str) -> UnitRead {
    unit_read(path, std::fs::read(path))
}

/// The gid of the group `name`; `None` when no such group exists.
fn group_gid(name: &str) -> Option<u32> {
    nix::unistd::Group::from_name(name)
        .ok()
        .flatten()
        .map(|group| group.gid.as_raw())
}

/// Where the answerer program is on this machine, pure over where to look:
/// beside the running `min` first (a release ships the two together; a dev
/// build puts them in one target dir), then each directory of `path`. Only
/// `minzoned` is ever named — never `minvmd`, whatever sits beside it —
/// and `None` when no such file exists, so the advisory names no program
/// it cannot find. On macOS the program inside its app bundle
/// ([`BUNDLED_ANSWERER_SOURCE`]) is found before a bare one in the same
/// directory.
pub(crate) fn answerer_source_in(
    exe_dir: Option<&std::path::Path>,
    path: Option<&std::ffi::OsStr>,
) -> Option<String> {
    answerer_source_named(ANSWERER_SOURCE_NAMES, exe_dir, path)
}

/// The answerer program inside its app bundle, relative to the directory
/// the bundle sits in: where a macOS release ships it.
const BUNDLED_ANSWERER_SOURCE: &str = "Minimal.app/Contents/MacOS/minzoned";

/// The names the answerer program is looked for under in each directory, in
/// order: on macOS inside its app bundle first, then bare (a dev build has
/// no bundle); elsewhere bare alone.
#[cfg(target_os = "macos")]
const ANSWERER_SOURCE_NAMES: &[&str] = &[BUNDLED_ANSWERER_SOURCE, ANSWERER_PROGRAM_NAME];
#[cfg(not(target_os = "macos"))]
const ANSWERER_SOURCE_NAMES: &[&str] = &[ANSWERER_PROGRAM_NAME];

/// [`answerer_source_in`] over the names to look for: each directory is
/// tried under every name before the next directory is, so a program beside
/// `min` is found before any on `PATH`, bundled or bare.
fn answerer_source_named(
    names: &[&str],
    exe_dir: Option<&std::path::Path>,
    path: Option<&std::ffi::OsStr>,
) -> Option<String> {
    let on_path = path.into_iter().flat_map(std::env::split_paths);
    exe_dir
        .map(std::path::Path::to_path_buf)
        .into_iter()
        .chain(on_path)
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|candidate| candidate.is_file())
        .map(|found| found.display().to_string())
}

/// The app bundle a copy source sits in, when it sits in one: the source's
/// path up to and including [`ANSWERER_BUNDLE_NAME`] when it ends with the
/// program's path inside the bundle. `None` for a bare program.
fn bundle_root_of(source: &str) -> Option<&str> {
    let before = source.strip_suffix(BUNDLED_ANSWERER_SOURCE)?;
    before
        .ends_with('/')
        .then(|| &source[..before.len() + ANSWERER_BUNDLE_NAME.len()])
}

/// One file of the app bundle the copy source sits in, pinned beside the
/// program: the privileged step copies it into the root-owned bundle and
/// refuses a copy that hashes otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BundleFile {
    /// The file's path inside the bundle, one of [`ANSWERER_BUNDLE_FILES`].
    pub path: String,
    /// Lowercase hex SHA-256 of the bytes read at render time.
    pub sha256: String,
}

/// The files of the bundle `source` sits in, each with its SHA-256: every
/// one of [`ANSWERER_BUNDLE_FILES`] that exists. Empty for a bare program,
/// and for a bundle that holds the program alone.
async fn bundle_files_of(source: &str) -> std::io::Result<Vec<BundleFile>> {
    let Some(root) = bundle_root_of(source) else {
        return Ok(Vec::new());
    };
    let mut files = Vec::new();
    for path in ANSWERER_BUNDLE_FILES {
        match sha256_of(&format!("{root}/{path}")).await {
            Ok(sha256) => files.push(BundleFile {
                path: (*path).to_string(),
                sha256,
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(files)
}

/// The answerer program this machine's step copies ([`answerer_source_in`]
/// over this `min`'s directory and `PATH`); the not-found arm is asserted
/// on the pure half.
pub(crate) fn answerer_source() -> Option<String> {
    let exe = std::env::current_exe().ok();
    answerer_source_in(
        exe.as_deref().and_then(std::path::Path::parent),
        std::env::var_os("PATH").as_deref(),
    )
}

/// The stand-in program path the suite's fixed installs carry.
#[cfg(test)]
pub(crate) const TEST_ANSWERER_SOURCE: &str = "/opt/minimal-test/bin/minzoned";

/// The control sockets the answerer step asks to release the hook port,
/// set by the `min finalize-install` run that renders the advisory (its own state dir's
/// daemons: the running VM host daemons, see `running_vm_controls` in
/// `cmd/session.rs`, or the native daemon).
static HANDOVER_CONTROLS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Records the control sockets the next render's answerer step releases.
pub(crate) fn set_handover_controls(controls: Vec<String>) {
    *HANDOVER_CONTROLS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = controls;
}

/// [`AnswererInstall`] for this machine and the copy source the advisory
/// verified — `None` when a value it would carry cannot be quoted.
/// The channel path is the daemon's own resolution —
/// [`minvmd::net::answerer::resolve_channel_sock`], the machine-global path
/// every node connects to — so the socket the unit holds and the socket
/// the daemons connect to are one path by one definition.
pub(crate) fn answerer_install(verified: &VerifiedSource) -> Option<AnswererInstall> {
    let channel = minvmd::net::answerer::resolve_channel_sock();
    let operator = operator_name();
    // The detection already turned an unresolved operator into an
    // unavailable step ([`require_operator_account`]); an account gone
    // since is left out the same way, never owned by a stand-in uid.
    let Some(operator_uid) = account_uid(&operator) else {
        tracing::warn!(
            "the answerer service step is left out of the advisory: {}",
            operator_unresolved(&operator)
        );
        return None;
    };
    let install = AnswererInstall {
        operator,
        operator_uid,
        channel_dir: channel.parent().unwrap_or(&channel).display().to_string(),
        channel: channel.display().to_string(),
        source: verified.path.clone(),
        sha256: verified.sha256.clone(),
        bundle: verified.bundle.clone(),
        requirement: verified.requirement.clone(),
        controls: HANDOVER_CONTROLS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
    };
    if let Some(value) = unquotable_value(&install) {
        tracing::warn!(
            value,
            "the answerer service step is left out of the advisory: a path it would carry \
             holds a quote, `$`, a backtick, a backslash or a line break, which the privileged \
             command cannot quote safely; the daemon hosting the session keeps the interim \
             answerer"
        );
        return None;
    }
    Some(install)
}

/// The first value of `install` the root script could not carry inside
/// its double quotes — any quote, `$`, backtick, backslash or line break
/// in an interpolated path would end that quoting context, or expand, in
/// a root-run script. `None` when every
/// value is safe to render.
fn unquotable_value(install: &AnswererInstall) -> Option<&str> {
    let unsafe_char = |c: char| matches!(c, '\'' | '"' | '$' | '`' | '\\' | '\n' | '\r' | '\0');
    [
        &install.operator,
        &install.channel_dir,
        &install.channel,
        &install.source,
    ]
    .into_iter()
    .chain(install.controls.iter())
    .map(String::as_str)
    .find(|value| value.chars().any(unsafe_char))
}

/// The Developer ID team the release signs `minzoned` with, compiled in
/// from `MINIMAL_ZONED_TEAMID` by the release build of this CLI — the
/// `<TEAMID>` of [`answerer_requirement`]. A release build without it
/// carries no signing identity and offers no answerer step on macOS (see
/// [`macos_answerer_requirement`]); there is no fallback to a bare
/// `codesign --strict`, which any ad-hoc signature passes.
#[cfg(all(target_os = "macos", not(any(test, debug_assertions))))]
const ANSWERER_SIGNING_TEAMID: Option<&str> = option_env!("MINIMAL_ZONED_TEAMID");

/// The code-signing identifier the release signs `minzoned` under
/// (`codesign --identifier`), compiled in from `MINIMAL_ZONED_IDENTIFIER`
/// beside [`ANSWERER_SIGNING_TEAMID`] and required the same way.
#[cfg(all(target_os = "macos", not(any(test, debug_assertions))))]
const ANSWERER_SIGNING_IDENTIFIER: Option<&str> = option_env!("MINIMAL_ZONED_IDENTIFIER");

/// The reason the step is unavailable when this machine has no
/// `minzoned` to copy: the release this `min` came from shipped none
/// beside it, and none is on `PATH`.
const ANSWERER_NOT_SHIPPED: &str = "this release ships no minzoned";

/// The reason the step is unavailable on a macOS release build that was
/// compiled without [`ANSWERER_SIGNING_TEAMID`] or
/// [`ANSWERER_SIGNING_IDENTIFIER`]: there is no requirement to verify the
/// copy source against, so nothing is offered.
#[cfg(any(test, all(target_os = "macos", not(debug_assertions))))]
const ANSWERER_NO_SIGNING_IDENTITY: &str = "this build carries no signing identity";

/// The designated requirement `minzoned` must satisfy on macOS: signed
/// by Apple's Developer ID chain (the intermediate's Developer ID marker,
/// the leaf's Developer ID Application marker), by this team, under this
/// identifier. `None` when either value holds anything but ASCII letters,
/// digits, `.`, `-` or `_`: the requirement rides inside the privileged
/// command's quotes, so a value that could end them is never rendered.
#[cfg(any(test, all(target_os = "macos", not(debug_assertions))))]
fn answerer_requirement(teamid: &str, identifier: &str) -> Option<String> {
    let safe = |value: &str| {
        !value.is_empty()
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    };
    (safe(teamid) && safe(identifier)).then(|| {
        format!(
            "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and \
             certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate \
             leaf[subject.OU] = \"{teamid}\" and identifier \"{identifier}\""
        )
    })
}

/// The requirement a macOS release build checks the copy source against,
/// from the signing identity compiled into it — or, when none is, the
/// named reason the step is unavailable. Pure over the two compiled-in
/// values, so the no-identity arm is asserted in the suite.
#[cfg(any(test, all(target_os = "macos", not(debug_assertions))))]
fn macos_answerer_requirement(
    teamid: Option<&str>,
    identifier: Option<&str>,
) -> Result<String, SourceProblem> {
    teamid
        .zip(identifier)
        .and_then(|(teamid, identifier)| answerer_requirement(teamid, identifier))
        .ok_or_else(|| SourceProblem::Unavailable(ANSWERER_NO_SIGNING_IDENTITY.to_string()))
}

/// The copy source the advisory verified, as the step renders it: the path,
/// the SHA-256 of the bytes the verification read — the pin the privileged
/// step re-hashes its root-owned copy against — and, on a macOS release
/// build, the designated requirement the privileged step re-verifies the
/// copy with ([`answerer_requirement`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct VerifiedSource {
    /// The `minzoned` the step copies.
    pub path: String,
    /// Lowercase hex SHA-256 of the bytes verified at render time.
    pub sha256: String,
    /// The other files of the app bundle the program sits in, each pinned
    /// like the program ([`bundle_files_of`]). Empty when the source is a
    /// bare program, as it is on Linux and in a dev build.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bundle: Vec<BundleFile>,
    /// The designated requirement the root step re-checks the copy with;
    /// `None` on Linux, where the hash pin is the identity, and in debug
    /// and test builds.
    pub requirement: Option<String>,
}

/// Why the copy source cannot be offered: refused, with the named check it
/// failed, or unavailable, with the named reason no check could run. The
/// identity check's `Ok` is the requirement the root step re-checks the
/// copy with, where there is one ([`VerifiedSource::requirement`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SourceProblem {
    /// The source failed the identity check; the reason names it.
    Refused(String),
    /// No identity check can run, or there is no source to check; the
    /// reason names why.
    Unavailable(String),
}

/// The bound on the user-side `codesign` run: a verification that wedges
/// costs the read that ran it a few seconds, never the verb.
#[cfg(all(target_os = "macos", not(any(test, debug_assertions))))]
const ANSWERER_IDENTITY_BOUND: Duration = Duration::from_secs(5);

/// The identity check on the copy source, run unprivileged before the step
/// is offered. It is a pre-check only: the source sits beside `min` in a
/// prefix its user can write, so the check that counts is the privileged
/// step's own, on the root-owned copy (design §7.1, post-install custody).
///
/// On a macOS release build: `codesign --verify --strict -R` against the
/// Developer ID requirement this build carries ([`answerer_requirement`]),
/// or unavailable when it carries none. On Linux the identity is the
/// SHA-256 pin alone ([`answerer_step_with_source`]); link-cleanliness is
/// proven at release (`scripts/check-zoned-links.sh`), not here.
///
/// Skipped for debug and test builds under the same gate as the
/// channel-path override (`debug_path_override` in minvmd's answerer
/// module): a dev tree's binaries carry no Developer ID signature.
#[cfg(any(test, debug_assertions))]
async fn answerer_source_identity(_source: String) -> Result<Option<String>, SourceProblem> {
    Ok(None)
}

/// The macOS release half of [`answerer_source_identity`].
#[cfg(all(target_os = "macos", not(any(test, debug_assertions))))]
async fn answerer_source_identity(source: String) -> Result<Option<String>, SourceProblem> {
    let requirement =
        macos_answerer_requirement(ANSWERER_SIGNING_TEAMID, ANSWERER_SIGNING_IDENTIFIER)?;
    // A bundled program is verified as its bundle: the signature covers
    // the bundle's other files too.
    let run = tokio::process::Command::new("codesign")
        .args(["--verify", "--strict", "-R"])
        .arg(format!("={requirement}"))
        .arg(bundle_root_of(&source).unwrap_or(&source))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(ANSWERER_IDENTITY_BOUND, run).await {
        Ok(Ok(output)) if output.status.success() => Ok(Some(requirement)),
        Ok(Ok(output)) => Err(SourceProblem::Refused(format!(
            "failed its Developer ID check: codesign --verify --strict -R did not accept it ({})",
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .last()
                .unwrap_or("no reason given")
                .trim()
        ))),
        _ => Err(SourceProblem::Refused(
            "failed its Developer ID check: codesign did not run, or did not answer within 5 s"
                .to_string(),
        )),
    }
}

/// The Linux release half of [`answerer_source_identity`]: no signature to
/// check, so the source is verified by the SHA-256 pin alone.
#[cfg(all(not(target_os = "macos"), not(any(test, debug_assertions))))]
async fn answerer_source_identity(_source: String) -> Result<Option<String>, SourceProblem> {
    Ok(None)
}

/// The lowercase hex SHA-256 of `path`'s bytes.
pub(crate) async fn sha256_of(path: &str) -> std::io::Result<String> {
    use sha2::Digest as _;
    let bytes = tokio::fs::read(path).await?;
    Ok(hex::encode(sha2::Sha256::digest(&bytes)))
}

/// The answerer step with its copy source's verdict folded in — the half of
/// [`read_answerer_step`] that runs after the service state is read, with
/// the identity check injected so the suite drives it without a real
/// `codesign`. Only a step that would carry the copy is touched: a held or
/// not-offered step comes back as it went in. Otherwise the source is
/// unavailable (none shipped, or no identity to check it by), refused (it
/// failed the check), or verified — and only a verified source is pinned:
/// its bytes are hashed after the check passes, and the privileged step
/// refuses a copy whose hash differs. A source inside an app bundle has the
/// bundle's other files pinned with it.
pub(crate) async fn answerer_step_with_source<F, Fut>(
    step: AnswererStep,
    source: Option<String>,
    identity: F,
) -> AnswererStep
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<String>, SourceProblem>>,
{
    if step.holds() {
        return step;
    }
    let pinned = match source {
        None => Err(SourceProblem::Unavailable(ANSWERER_NOT_SHIPPED.to_string())),
        Some(path) => match identity(path.clone()).await {
            Ok(requirement) => {
                let pins = async {
                    let sha256 = sha256_of(&path).await?;
                    let bundle = bundle_files_of(&path).await?;
                    Ok::<_, std::io::Error>((sha256, bundle))
                };
                pins.await
                    .map(|(sha256, bundle)| VerifiedSource {
                        path: path.clone(),
                        sha256,
                        bundle,
                        requirement,
                    })
                    .map_err(|error| {
                        SourceProblem::Refused(format!(
                            "could not be read to pin its SHA-256: {error}"
                        ))
                    })
            }
            Err(problem) => Err(problem),
        },
    };
    let service = Box::new(step);
    match pinned {
        Ok(source) => AnswererStep::SourceVerified { service, source },
        Err(SourceProblem::Refused(reason)) => AnswererStep::SourceRefused { service, reason },
        Err(SourceProblem::Unavailable(reason)) => {
            AnswererStep::SourceUnavailable { service, reason }
        }
    }
}

/// The deadline on the installed copy's one protocol probe: the second
/// the detection's other bounded reads carry, so a copy that wedges —
/// or a program from before the probe, one that starts serving instead
/// of answering — costs one second of the verb that read it, never the
/// verb itself.
const ANSWERER_VERSION_PROBE_BOUND: Duration = Duration::from_secs(1);

/// The channel protocol version the installed copy speaks, asked of the
/// copy itself: `{ANSWERER_PROGRAM_PATH} --protocol-version`,
/// which prints the version and exits — never serving, never binding.
/// `None` when the copy is missing, does not answer within
/// [`ANSWERER_VERSION_PROBE_BOUND`], or does not name a number: a program from
/// before the probe reads the same as one that speaks no protocol, and
/// the advisory re-runs the step for both.
async fn installed_protocol_version() -> Option<u32> {
    let output = tokio::time::timeout(
        ANSWERER_VERSION_PROBE_BOUND,
        tokio::process::Command::new(ANSWERER_PROGRAM_PATH)
            .arg("--protocol-version")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()?.trim().parse().ok()
}

/// The answerer service's step on this host, read where the hook is
/// detected (NET-122's host service): the program copy's and the unit
/// files' presence, owner and mode; every directory component of their
/// paths, from `/` down; the program the unit names; and the channel
/// protocol version the installed copy speaks, asked of the copy itself.
/// Read-only, bounded, and nothing prompts: the same discipline as the
/// range step it sits beside, and the command that fixes what it finds
/// is the user's to run, never the session start's.
pub(crate) async fn read_answerer_step() -> AnswererStep {
    read_answerer_step_with_job(answerer_job().await).await
}

/// [`read_answerer_step`] over a job state the caller already read, so a
/// command that read it once does not read it again.
pub(crate) async fn read_answerer_step_with_job(job: AnswererJob) -> AnswererStep {
    let mut units = Vec::new();
    for path in ANSWERER_UNIT_PATHS {
        units.push(file_custody(path).await);
    }
    let unit_path = ANSWERER_UNIT_PATHS
        .last()
        .copied()
        .expect("every platform names at least one unit path");
    let unit = unit_read(unit_path, tokio::fs::read(unit_path).await);
    let unit_text = match &unit {
        UnitRead::Text(text) => Some(text.as_str()),
        UnitRead::Absent | UnitRead::Unreadable(_) => None,
    };
    let mut paths = vec![ANSWERER_PROGRAM_PATH];
    paths.extend(ANSWERER_UNIT_PATHS.iter().copied());
    paths.extend(answerer_log_walk(unit_text.and_then(unit_log_path)));
    let channel = file_custody(
        &minvmd::net::answerer::resolve_channel_sock()
            .display()
            .to_string(),
    )
    .await;
    let operator = operator_name();
    let operator_uid = account_uid(&operator);
    #[cfg(target_os = "macos")]
    let (log_cap, log_cap_arguments) = (
        file_custody(ANSWERER_LOG_CAP_PLIST_PATH).await,
        tokio::fs::read_to_string(ANSWERER_LOG_CAP_PLIST_PATH)
            .await
            .ok()
            .and_then(|text| plist_string_array(&text, "ProgramArguments")),
    );
    #[cfg(not(target_os = "macos"))]
    let (log_cap, log_cap_arguments) = (None, None);
    let shipped = answerer_source();
    let shipped_sha256 = match &shipped {
        Some(path) => sha256_of(path).await.ok(),
        None => None,
    };
    let shared = unit_text
        .and_then(unit_admit_group)
        .map(|group| SharedService {
            group_name: group.to_string(),
            group: group_gid(group),
            account_uid: unit_text.and_then(unit_user_name).and_then(account_uid),
        });
    let channel_group = tokio::fs::metadata(&minvmd::net::answerer::resolve_channel_sock())
        .await
        .ok()
        .map(|metadata| std::os::unix::fs::MetadataExt::gid(&metadata));
    let facts = AnswererFacts {
        components: path_component_custody(&paths).await,
        program: file_custody(ANSWERER_PROGRAM_PATH).await,
        units,
        unit_program: unit_text
            .and_then(unit_program_argument)
            .map(str::to_string),
        unit_log: unit_text.and_then(unit_log_path).map(str::to_string),
        channel_mode: channel.map(|custody| custody.mode),
        channel_owner: channel.map(|custody| custody.owner),
        operator_uid,
        installed_version: installed_protocol_version().await,
        log_cap,
        log_cap_arguments,
        installed_sha256: sha256_of(ANSWERER_PROGRAM_PATH).await.ok(),
        shipped_sha256,
        job,
        channel_group,
        shared,
    };
    let step = answerer_step_over(&facts, minvmd::net::answerer::CHANNEL_PROTOCOL_VERSION);
    // A channel socket another operator's account owns is that operator's
    // service: no step is offered that would take it over.
    // A shared service's socket is its account's by design, and the
    // service is everyone's the group admits: the operator outside the
    // group is told the way in, and no step replaces the service, for a
    // member or root either; what it lacks, the package it came with
    // repairs.
    let step = match &facts.shared {
        Some(shared) => {
            let step = refuse_outside_the_group(step, shared, &operator, operator_uid);
            refuse_replacing_the_shared(step, shared)
        }
        None => {
            // The unit owns the channel socket by the operator's uid, so an
            // operator whose name resolves to no account leaves the step
            // nothing to offer.
            let step = require_operator_account(step, &operator, operator_uid);
            let owner_is_account = facts.channel_owner.is_some_and(|owner| {
                nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(owner))
                    .ok()
                    .flatten()
                    .is_some()
            });
            refuse_foreign_operator(step, facts.channel_owner, operator_uid, owner_is_account)
        }
    };
    // A unit that is there but not readable as text may be the shared
    // service's: no step is offered over it (fail closed), and the reason
    // names the file and what makes it readable.
    if let UnitRead::Unreadable(why) = &unit {
        return AnswererStep::SourceUnavailable {
            service: Box::new(step),
            reason: unreadable_unit_refusal(why),
        };
    }
    if matches!(step, AnswererStep::SourceUnavailable { .. }) {
        return step;
    }
    // The copy source's identity, only when the step would carry the copy
    // (NET-122's privileged step copies this program as root): checked
    // unprivileged before the step is ever offered, and pinned by hash for
    // the privileged step to re-check ([`answerer_step_with_source`]).
    answerer_step_with_source(step, shipped, answerer_source_identity).await
}

/// `/etc/resolv.conf`: the file every host process's lookup reads (through
/// the `dns` NSS module), and so the one that must name resolved's stub for
/// the routing-domain link to matter to host processes at all.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const RESOLV_CONF: &str = "/etc/resolv.conf";

/// systemd-resolved's stub address, as `/etc/resolv.conf` names it on every
/// host resolved serves.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const RESOLVED_STUB: &str = "127.0.0.53";

/// `/etc/nsswitch.conf`: the file that names the sources a host lookup
/// consults, in the order it consults them — the routing the stub-bypass
/// blocker reads before it decides a foreign `/etc/resolv.conf` can keep
/// this host's lookups from systemd-resolved.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const NSSWITCH_CONF: &str = "/etc/nsswitch.conf";

/// The `resolve` NSS source's module, by the exact name glibc dlopen's for
/// it: the file whose presence makes a `resolve` entry in the `hosts:` chain
/// a source host lookups can consult at all.
#[cfg(any(test, not(target_os = "macos")))]
const NSS_RESOLVE_MODULE: &str = "libnss_resolve.so.2";

/// The directories glibc finds NSS service modules in, on the layouts the
/// shipped hosts run: Debian and Ubuntu's multiarch directories, then the
/// `/usr/lib64` layout Fedora and Alpine use, then the unmerged `/lib` and
/// the plain `/usr/lib` of a 32-bit host. A host with the module somewhere
/// else keeps the blocker — the safe arm, naming no command rather than
/// naming one this cannot prove the chain reaches.
#[cfg(any(test, not(target_os = "macos")))]
const NSS_MODULE_DIRS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/usr/lib/powerpc64le-linux-gnu",
    "/usr/lib/riscv64-linux-gnu",
    "/usr/lib/s390x-linux-gnu",
    "/usr/lib64",
    "/lib64",
    "/lib",
    "/usr/lib",
];

/// The state of the host resolver's hook for [`ZONE`]: what was read, and
/// the port it points the zone's lookups at, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Hook {
    /// What was read: the resolver file (macOS), the link carrying the
    /// routing domain (Linux), or the reason nothing could be read.
    pub source: String,
    /// The port the hook points the zone's lookups at, when the state
    /// names one.
    pub port: Option<u16>,
    /// One line describing the state, for the advisory and the bundle.
    pub detail: String,
    /// The unit that re-applies the hook at every boot, where the host's
    /// hook needs one (Linux).
    pub boot_unit: BootUnit,
}

/// The state of the unit that re-applies the Linux hook at every boot
/// ([`ZONE_LINK_SYSTEMD_UNIT`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub(crate) enum BootUnit {
    /// Not read: this host's hook survives a restart on its own (macOS's
    /// resolver file), or nothing read it.
    #[default]
    NotRead,
    /// The unit file or its enable link is not there.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Absent,
    /// The unit is installed and enabled, pointing the link at `port`.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Installed {
        /// The answerer port the unit's `resolvectl dns` line names.
        port: Option<u16>,
    },
}

impl Hook {
    fn configured(source: impl Into<String>, port: Option<u16>, detail: impl Into<String>) -> Self {
        Hook {
            source: source.into(),
            port,
            detail: detail.into(),
            boot_unit: BootUnit::NotRead,
        }
    }

    fn absent(source: impl Into<String>, detail: impl Into<String>) -> Self {
        Hook {
            source: source.into(),
            port: None,
            detail: detail.into(),
            boot_unit: BootUnit::NotRead,
        }
    }

    /// This hook with the boot unit's state beside it.
    #[cfg(any(test, not(target_os = "macos")))]
    pub(crate) fn with_boot_unit(self, boot_unit: BootUnit) -> Self {
        Hook { boot_unit, ..self }
    }

    /// Whether the hook was read to need a boot unit that is not there, or
    /// that points the link at a port other than `answerer_port`: the
    /// state where `*.{ZONE}` stops resolving after the next restart.
    pub(crate) fn boot_unit_missing(&self, answerer_port: u16) -> bool {
        match self.boot_unit {
            BootUnit::NotRead => false,
            BootUnit::Absent => true,
            BootUnit::Installed { port } => port != Some(answerer_port),
        }
    }

    /// Whether this hook routes [`ZONE`] lookups to the answerer on
    /// `answerer_port` — the one condition NET-122's advisory stays quiet
    /// under (once the interim is out of the picture).
    pub(crate) fn routes(&self, answerer_port: u16) -> bool {
        self.port == Some(answerer_port)
    }
}

/// The value of the first `<key> <value>` directive in a resolver file, if
/// any. A bare word that only *starts* with the key is not a directive.
#[cfg(any(test, target_os = "macos"))]
fn directive<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().map(str::trim).find_map(|line| {
        let (directive, value) = line.split_once(char::is_whitespace)?;
        (directive == key).then_some(value.trim())
    })
}

/// The macOS hook: parse a `/etc/resolver/min.internal` file's contents
/// (or `None` for its absence) into a [`Hook`]. Pure, so it is unit-tested
/// on every platform the suite runs on.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn resolver_file_hook(contents: Option<&str>) -> Hook {
    let Some(text) = contents else {
        return Hook::absent(
            RESOLVER_FILE,
            "no resolver file for the zone; the stub resolver does not carry the zone",
        );
    };
    match directive(text, "nameserver") {
        Some("127.0.0.1") => match directive(text, "port").and_then(|value| value.parse().ok()) {
            Some(port) => Hook::configured(
                RESOLVER_FILE,
                Some(port),
                format!("resolver file routes {ZONE} to 127.0.0.1:{port}"),
            ),
            None => Hook::configured(
                RESOLVER_FILE,
                None,
                "resolver file names 127.0.0.1 with no `port` directive; the host \
                 would ask on 53, where the answerer does not listen",
            ),
        },
        // The foreign server is not echoed: the detail is printed in the
        // advisory and recorded verbatim in the `min bug` bundle, and a
        // host's DNS server address is not the bundle's to carry.
        Some(_) => Hook::configured(
            RESOLVER_FILE,
            None,
            "resolver file names a nameserver other than 127.0.0.1, so the \
             zone is not routed to the answerer",
        ),
        None => Hook::configured(
            RESOLVER_FILE,
            None,
            "resolver file has no `nameserver` directive",
        ),
    }
}

/// The interface named by a `resolvectl` line's `Link N (<iface>)` prefix.
#[cfg(any(test, not(target_os = "macos")))]
fn link_name(prefix: &str) -> Option<&str> {
    let start = prefix.find('(')? + 1;
    let end = prefix.rfind(')')?;
    prefix.get(start..end)
}

/// The first `resolvectl` line whose carried value satisfies `carries`, as
/// (`<link>`, `<value>`).
#[cfg(any(test, not(target_os = "macos")))]
fn link_line(output: &str, carries: impl Fn(&str) -> bool) -> Option<(&str, &str)> {
    output.lines().find_map(|line| {
        let (prefix, value) = line.split_once(':')?;
        let link = link_name(prefix)?;
        carries(value).then_some((link, value))
    })
}

/// The answerer port a link's `resolvectl dns` line names, when it points a
/// `127.0.0.1:<port>` server at it.
#[cfg(any(test, not(target_os = "macos")))]
fn answerer_port_on_link(dns_output: &str, link: &str) -> Option<u16> {
    for line in dns_output.lines() {
        let Some((prefix, servers)) = line.split_once(':') else {
            continue;
        };
        if link_name(prefix) != Some(link) {
            continue;
        }
        for token in servers.split_whitespace() {
            let Some((server, port)) = token.split_once(':') else {
                continue;
            };
            if let Ok(port) = port.parse()
                && server == "127.0.0.1"
            {
                return Some(port);
            }
        }
    }
    None
}

/// The Linux hook: parse `resolvectl domain` and `resolvectl dns` output
/// (either `None` when the call could not be made) into a [`Hook`]. Pure,
/// so it is unit-tested on every platform the suite runs on.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn routing_domain_hook(domain_output: Option<&str>, dns_output: Option<&str>) -> Hook {
    let Some(domain_output) = domain_output else {
        return Hook::absent(
            "systemd-resolved",
            "`resolvectl domain` did not run; the routing domain cannot be read",
        );
    };
    let Some((link, _)) = link_line(domain_output, |domains| {
        // The routing domain `~min.internal` is what the advisory's command
        // sets; the bare form routes the zone too, so it counts as a hook.
        domains
            .split_whitespace()
            .any(|domain| domain == ZONE || domain == format!("~{ZONE}"))
    }) else {
        return Hook::absent(
            "systemd-resolved",
            "no link carries a routing domain for the zone",
        );
    };
    let source = format!("systemd-resolved routing domain on {link}");
    let Some(dns_output) = dns_output else {
        return Hook::configured(
            source,
            None,
            "the link carries the routing domain but its DNS servers did not read",
        );
    };
    match answerer_port_on_link(dns_output, link) {
        Some(port) => Hook::configured(
            source,
            Some(port),
            format!("the routing domain routes {ZONE} to 127.0.0.1:{port}"),
        ),
        None => Hook::configured(
            source,
            None,
            "the link carries the routing domain but no 127.0.0.1:<port> server",
        ),
    }
}

/// What an `nsswitch.conf` action rule makes the chain do after the source
/// it follows reports a status.
#[cfg(any(test, not(target_os = "macos")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainAction {
    /// Stop the walk and return what this source reported.
    Return,
    /// Walk on to the next source.
    Continue,
    /// Take this source's answer and walk on anyway.
    Merge,
}

/// One status an NSS source reports for a lookup, as `nsswitch.conf`'s
/// action rules name them.
#[cfg(any(test, not(target_os = "macos")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LookupStatus {
    Success,
    NotFound,
    Unavail,
    TryAgain,
}

// The NSS-chain machinery (this impl, `HostsRule`'s and `HostsSource`'s, the
// parsers below) is Linux-only, but gated `any(test, …)` so the suite unit-
// tests it everywhere — the macOS unit lane builds this crate's *lib* with
// no test cfg (`cargo test -p minimal` is off there: the CLI's dev-deps pull
// the Linux-only daemon), so the three impls carry the same cfg as their
// types or that lane dies on `cannot find type`.
#[cfg(any(test, not(target_os = "macos")))]
impl LookupStatus {
    /// The statuses a source that does not hold the zone's names can report
    /// for one: the misses. A rule that returns on a miss ends the walk
    /// before any source after it is reached.
    fn misses() -> [LookupStatus; 3] {
        [
            LookupStatus::NotFound,
            LookupStatus::Unavail,
            LookupStatus::TryAgain,
        ]
    }

    fn parse(word: &str) -> Option<Self> {
        match word.to_ascii_lowercase().as_str() {
            "success" => Some(LookupStatus::Success),
            "notfound" => Some(LookupStatus::NotFound),
            "unavail" => Some(LookupStatus::Unavail),
            "tryagain" => Some(LookupStatus::TryAgain),
            _ => None,
        }
    }
}

/// One `[STATUS=action]` rule of `nsswitch.conf`, the `!` negation included.
#[cfg(any(test, not(target_os = "macos")))]
struct HostsRule {
    /// The status the rule names, or `None` when it names none.
    status: Option<LookupStatus>,
    /// Whether the rule decides every status *but* the one it names.
    negated: bool,
    action: ChainAction,
}

#[cfg(any(test, not(target_os = "macos")))]
impl HostsRule {
    /// Whether this rule is the one that decides `status`: a plain rule
    /// decides the status it names, a negated one every status except it.
    fn decides(&self, status: LookupStatus) -> bool {
        match self.status {
            None => true,
            Some(named) => (named == status) != self.negated,
        }
    }
}

/// One source of an `nsswitch.conf` `hosts:` chain: its name and the action
/// rules written after it.
#[cfg(any(test, not(target_os = "macos")))]
struct HostsSource {
    name: String,
    rules: Vec<HostsRule>,
}

#[cfg(any(test, not(target_os = "macos")))]
impl HostsSource {
    /// What the chain does after this source reports `status`: the last rule
    /// that decides it, else glibc's default — the walk returns on a hit and
    /// continues past a miss, which is what makes `hosts: files dns` consult
    /// `dns` at all.
    fn action_for(&self, status: LookupStatus) -> ChainAction {
        let mut action = match status {
            LookupStatus::Success => ChainAction::Return,
            _ => ChainAction::Continue,
        };
        for rule in &self.rules {
            if rule.decides(status) {
                action = rule.action;
            }
        }
        action
    }

    /// Whether a lookup this source cannot answer walks on to the next one:
    /// every miss continues, the defaults included.
    fn passes_a_miss_by(&self) -> bool {
        LookupStatus::misses()
            .iter()
            .all(|miss| self.action_for(*miss) == ChainAction::Continue)
    }
}

/// The rules inside one bracket group, comma-separated as `nsswitch.conf`
/// writes them. `None` when one does not parse: a chain carrying a rule this
/// cannot read is a chain this cannot speak for.
#[cfg(any(test, not(target_os = "macos")))]
fn parse_hosts_rules(rules: &str) -> Option<Vec<HostsRule>> {
    rules
        .split(',')
        .filter(|rule| !rule.is_empty())
        .map(|rule| {
            let (status, action) = rule.trim().split_once('=')?;
            let status = status.trim();
            let (negated, status) = match status.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, status),
            };
            Some(HostsRule {
                status: LookupStatus::parse(status),
                negated,
                action: match action.trim().to_ascii_lowercase().as_str() {
                    "return" => ChainAction::Return,
                    "continue" => ChainAction::Continue,
                    "merge" => ChainAction::Merge,
                    _ => return None,
                },
            })
        })
        .collect()
}

/// The `hosts:` chain of an `/etc/nsswitch.conf`, as the sources a host
/// lookup walks, in order. `None` when the file carries no such line — or
/// carries one this cannot read: a chain that is not understood proves
/// nothing about where this host's lookups go.
#[cfg(any(test, not(target_os = "macos")))]
fn hosts_chain(nsswitch: &str) -> Option<Vec<HostsSource>> {
    let line = nsswitch.lines().map(str::trim).find(|line| {
        line.split_once(':')
            .is_some_and(|(database, _)| database.trim().eq_ignore_ascii_case("hosts"))
    })?;
    let mut chain: Vec<HostsSource> = Vec::new();
    for token in line.split_once(':')?.1.split_whitespace() {
        if token.starts_with('#') {
            break; // a trailing comment: nothing after it is a source
        }
        if let Some(rules) = token.strip_prefix('[') {
            let rules = rules.strip_suffix(']')?;
            chain.last_mut()?.rules.extend(parse_hosts_rules(rules)?);
            continue;
        }
        if token.contains('=') {
            return None; // a rule outside its brackets: not a form this reads
        }
        chain.push(HostsSource {
            name: token.to_ascii_lowercase(),
            rules: Vec::new(),
        });
    }
    Some(chain)
}

/// Whether this host's `hosts:` lookups consult systemd-resolved — the fact
/// that decides a foreign `/etc/resolv.conf` is not the bypass it looks like.
/// The `resolve` NSS source asks resolved directly, never the file's
/// servers, so where a lookup reaches it, a host process's question reaches
/// resolved however the file is written and the routing-domain command
/// works.
///
/// Proved only in its strictest form, because what this clears is the
/// blocker that withholds NET-122's command: `resolve` is in the chain and
/// its module is installed; the walk reaches it — nothing before it asks
/// `/etc/resolv.conf`'s servers (`dns`, the bypass this names, whose answer
/// or search-domain guess could end the walk before resolved is asked), and
/// no rule before it returns on a miss; and the walk stops where it answers
/// (`[SUCCESS=continue]` lets the sources after it answer after resolved
/// already has). Anything else — a chain with no `resolve`, a missing
/// module, a rule that passes it by, or no chain this could read at all —
/// leaves the blocker standing, so the advisory withholds a command it
/// cannot prove works rather than naming one that does nothing.
#[cfg(any(test, not(target_os = "macos")))]
fn lookups_reach_resolved(nsswitch: Option<&str>, module_installed: bool) -> bool {
    let Some(chain) = nsswitch.and_then(hosts_chain) else {
        return false;
    };
    let Some(at) = chain.iter().position(|source| source.name == "resolve") else {
        return false;
    };
    module_installed
        && chain[at].action_for(LookupStatus::Success) == ChainAction::Return
        && chain[..at]
            .iter()
            .all(|source| source.name != "dns" && source.passes_a_miss_by())
}

/// The paths the `resolve` source's module could be installed at, in the
/// order they are tried.
#[cfg(any(test, not(target_os = "macos")))]
fn resolve_module_candidates() -> impl Iterator<Item = String> {
    NSS_MODULE_DIRS
        .iter()
        .map(|dir| format!("{dir}/{NSS_RESOLVE_MODULE}"))
}

/// Whether the `resolve` source's module is installed where glibc finds it:
/// one `stat` per candidate directory, read-only. glibc dlopen's
/// `libnss_<source>.so.2` for every source the chain names, and a missing
/// module reads as UNAVAIL — the walk passes `resolve` by and lands on the
/// foreign `/etc/resolv.conf` servers, which is exactly the bypass the
/// blocker names, so a chain that names `resolve` without the module
/// clears nothing.
#[cfg(not(target_os = "macos"))]
async fn resolve_module_installed() -> bool {
    for path in resolve_module_candidates() {
        if tokio::fs::metadata(&path).await.is_ok() {
            return true;
        }
    }
    false
}

/// Why no routing-domain command would reach this host's lookups, when none
/// would: `/etc/resolv.conf` names a resolver other than systemd-resolved's
/// stub, and the `hosts:` chain a host lookup walks does not consult
/// `nss-resolve` first, so the lookup never travels through resolved and a
/// link's routing domain — however exactly it is configured — never applies
/// to it. The command NET-122's advisory names configures resolved; on this
/// host that is configuration nothing consults, so the advisory says this
/// instead of naming it.
///
/// `domain_read` is whether `resolvectl domain` answered: a host with no
/// resolved at all has no routing-domain command to withhold, so the blocker
/// is absent there. Also `None` when the stub is named (the command works,
/// alone or beside foreign servers — glibc asks every listed resolver), when
/// the file could not be read or names nothing, and when the chain consults
/// `nss-resolve` (see [`lookups_reach_resolved`]): there the command reaches
/// host lookups whatever the file names. Pure over the reads, so it is
/// unit-tested on every platform the suite runs on.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn stub_bypass_blocker(
    domain_read: Option<&str>,
    resolv_conf: Option<&str>,
    nsswitch: Option<&str>,
    resolve_module: bool,
) -> Option<String> {
    let text = resolv_conf?;
    let mut servers = Vec::new();
    for line in text.lines() {
        let mut tokens = line.split_whitespace();
        if tokens.next() != Some("nameserver") {
            continue;
        }
        let Some(server) = tokens.next() else {
            continue;
        };
        if server == RESOLVED_STUB {
            return None;
        }
        servers.push(server.to_string());
    }
    if servers.is_empty() || domain_read.is_none() {
        return None;
    }
    if lookups_reach_resolved(nsswitch, resolve_module) {
        return None;
    }
    Some(format!(
        "this machine's lookups bypass systemd-resolved: {RESOLV_CONF} names \
         {} and not {RESOLVED_STUB}, so Minimal cannot set up *.{ZONE} for \
         them; once {RESOLV_CONF} lists nameserver {RESOLVED_STUB}, run `min \
         finalize-install` again",
        servers.join(" ")
    ))
}

/// How long the detection's two `resolvectl` queries may take between
/// them before detection gives up on both: the deadline is the *pair's*,
/// paid once — the queries run together ([`host_detection`]), so a wedged
/// systemd-resolved costs the verb that reads this one wait, not one wait
/// per query. A healthy systemd-resolved answers in milliseconds, but a
/// wedged one — or its D-Bus bus — blocks each call indefinitely, and the
/// session start this deadline was sized for must neither prompt nor hang
/// (NET-123); a query the deadline outlives reads as absent, the arm the
/// advisory is safe under, instead of wedging the activate. Generous on
/// purpose: a loaded host's slow-but-healthy query must not misread. The
/// queries this bounds run on Linux; macOS's detection is one file read
/// that carries no deadline.
const RESOLVECTL_BOUND: Duration = Duration::from_secs(5);

/// The same deadline sized for the verb that must not wait:
/// [`ls_detection`] — `min ls`'s form of the same detection — reads under
/// this one. The list is the most frequently-invoked verb, run in loops
/// and from shell prompts, and its read of the host's resolver must stay
/// a status read, not a wait, so this is the deadline the list's own
/// host-side subprocess probes already carry (`minimal-client`'s
/// `GIT_PROBE_TIMEOUT`: "a list response must stay fast even when a
/// session's project sits on a wedged filesystem"). A wedged
/// systemd-resolved costs a `min ls` this one second — not the session
/// start's five, and not ten when its two queries each pay that five —
/// and a read the deadline outlives reads as absent, which is the
/// proxy's arm: the verdict that cannot strand the user (NET-019 keeps
/// the proxy serving), and the verdict a wedged resolver genuinely
/// leaves. The queries this bounds run on Linux; macOS's detection is one
/// file read that carries no deadline.
const LIST_RESOLVECTL_BOUND: Duration = Duration::from_secs(1);

/// One read-only query of `program`, or `None` when the binary is missing,
/// the call failed, or its output is not UTF-8. Reading through
/// systemd-resolved's read API writes nothing, so it cannot prompt.
/// `kill_on_drop` reaps a query the caller's deadline abandons — the
/// deadline itself is the caller's, over the pair of queries
/// [`host_detection`] makes — so a wedged call leaves no process behind
/// on the host it hung.
#[cfg(any(test, not(target_os = "macos")))]
async fn query(program: &str, args: &[&str]) -> Option<String> {
    let output = tokio::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .output()
        .await;
    let output = output.ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// [`query`] under `bound`: the form the deadline's mechanism is tested
/// in. The production reads run the pair under one deadline instead
/// ([`host_detection`]); this stays the seam that proves the mechanism —
/// a call that outlives its bound reads as absent and leaves nothing
/// behind on the host it hung.
#[cfg(all(test, not(target_os = "macos")))]
async fn bounded_query(program: &str, args: &[&str], bound: Duration) -> Option<String> {
    // A query that outlived its bound reads as absent.
    tokio::time::timeout(bound, query(program, args))
        .await
        .unwrap_or_default()
}

/// The query program a test installed in place of `resolvectl`, when one is
/// installed. A wedged `resolvectl`, or a slow-but-healthy one, is not a
/// state this host can be put in, so the tests that need one write a
/// stand-in script and install its path here — the same stand-in discipline
/// the daemon's tests use for their loopback probe. Process-global: under
/// libtest the tests of one binary share a process, so the tests that use
/// it hold the stand-in mutex in the tests module below for the whole
/// install→assert→clear window; the other detection readers assert on no
/// particular arm, so a stand-in they read by accident is a slower pass,
/// not a wrong one.
#[cfg(all(test, not(target_os = "macos")))]
static QUERY_STANDIN: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// The program the detection's queries run: `resolvectl`, or the stand-in
/// a test installed.
#[cfg(all(test, not(target_os = "macos")))]
fn query_program() -> String {
    QUERY_STANDIN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
        .unwrap_or_else(|| "resolvectl".to_string())
}

/// Reads the host's current hook state (NET-122's detection proper), the
/// reason no zone command would reach this host's lookups, when there is
/// one, and the range step this host's OS carries — its unit's state and
/// custody where it installs one, the no-step state where it does not
/// (NET-123's privileged step, checked where the hook is detected). The
/// three facts are one read of one host: the advisory, the verdict, the
/// session-start log line and the bundle all draw from it and cannot
/// disagree about the host. Detection is read-only and never prompts: on
/// Linux, two `resolvectl` queries under one [`RESOLVECTL_BOUND`] deadline
/// — run together, so the deadline is paid once, and a wedged
/// systemd-resolved reads as absent rather than hanging the activate —
/// and three file reads; on macOS, one file read and the range unit's
/// custody facts.
pub(crate) async fn session_detection() -> (Hook, Option<String>, RangeStep) {
    host_detection(RESOLVECTL_BOUND).await
}

/// The deadline on the macOS range-unit read's one `launchctl print`: the
/// list's second, on both verbs, since the call is the same and a wedged
/// launchd must cost neither a wait.
const LAUNCHCTL_BOUND: Duration = Duration::from_secs(1);

/// [`session_detection`] at [`LIST_RESOLVECTL_BOUND`], the deadline the
/// list's read carries: `min ls` is the most frequently-invoked verb, so
/// the same host state it reads must not make it a wait — the verdict a
/// wedged systemd-resolved leaves is decided inside this one second, and
/// it is the proxy's arm, the one that cannot strand the user, so the
/// worst a wedged resolver costs a list is a second, never the session
/// start's five.
async fn ls_detection() -> (Hook, Option<String>, RangeStep) {
    host_detection(LIST_RESOLVECTL_BOUND).await
}

#[cfg(target_os = "macos")]
async fn host_detection(_bound: Duration) -> (Hook, Option<String>, RangeStep) {
    // macOS's resolver consults the resolver file directly — there is no
    // stub for host lookups to bypass, so nothing can block the command;
    // the range unit's one `launchctl print` carries its own
    // [`LAUNCHCTL_BOUND`], so this read never waits on launchd.
    (
        host_hook().await,
        None,
        // The range unit's state and custody, read beside the hook: the
        // same read-only detection, no prompt, and the facts the advisory
        // and the bundle draw on. The range's own presence stays the bind
        // probe's fact (see [`live_name_surface_with_range_at`]).
        read_range_step().await,
    )
}

#[cfg(not(target_os = "macos"))]
async fn host_detection(bound: Duration) -> (Hook, Option<String>, RangeStep) {
    // The queries' program: the stand-in a test installed, else
    // `resolvectl` itself.
    #[cfg(test)]
    let program = query_program();
    #[cfg(not(test))]
    let program = "resolvectl".to_string();
    // Both queries under the one deadline, run together: the deadline is
    // the pair's, paid once, so a wedged systemd-resolved costs the verb
    // that reads this one wait — not one per query — and a pair that
    // outlives it reads as absent, both queries reaped where they hang.
    let (domain, dns) = tokio::time::timeout(bound, async {
        tokio::join!(query(&program, &["domain"]), query(&program, &["dns"]))
    })
    .await
    .unwrap_or((None, None));
    let resolv_conf = tokio::fs::read_to_string(RESOLV_CONF).await.ok();
    let nsswitch = tokio::fs::read_to_string(NSSWITCH_CONF).await.ok();
    let resolve_module = resolve_module_installed().await;
    (
        routing_domain_hook(domain.as_deref(), dns.as_deref())
            .with_boot_unit(read_zone_link_boot_unit().await),
        stub_bypass_blocker(
            domain.as_deref(),
            resolv_conf.as_deref(),
            nsswitch.as_deref(),
            resolve_module,
        ),
        // No range step on this host: `lo` carries the whole `127/8`, so
        // the command's job ends at the resolver. Read through
        // [`read_range_step`] — the one place the platform's step is
        // decided — so the state the detection reports is the same fact
        // the advisory and the render parameterize on.
        read_range_step().await,
    )
}

#[cfg(target_os = "macos")]
async fn host_hook() -> Hook {
    match tokio::fs::read_to_string(RESOLVER_FILE).await {
        Ok(text) => resolver_file_hook(Some(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => resolver_file_hook(None),
        Err(e) => Hook::absent(RESOLVER_FILE, format!("resolver file unreadable: {e}")),
    }
}

/// The lines every host-setup script opens with: the interpreter, the
/// sentence that says what the script does, how to run it, and `set -eu`.
/// `what` is that sentence, without its final period: the lead-in
/// [`macos_command`] and [`linux_command`] pick for the steps they carry,
/// or the removal [`undo_command`] renders. `verb` is the `min` invocation
/// that prints the script.
///
/// `set -e` stops the script at the first step that fails, and every step
/// is its own statement — never part of an `&&` list, where POSIX ignores
/// `-e` for every command but the last, so a step that failed inside one
/// would short-circuit its list silently and the script would run on over
/// a host it half-configured. `set -u` stops it at the first variable it
/// reads unset. Every variable the scripts read is one the script itself
/// set. The `min finalize-install` script runs each item's block in a
/// subshell of its own under `set -e`, so there the first failure stops
/// that item's block and the blocks after it still run
/// (`cmd::finalize_install::Plan::script`).
pub(crate) fn script_header(what: &str, shown_by: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # {what}.\n\
         # Printed by `{shown_by}`; it must run as root: sudo sh <this file>\n\
         set -eu\n"
    )
}

/// The verb whose `--show --script` prints the install script, the one
/// [`script_header`] names.
pub(crate) const FINALIZE_SHOWN_BY: &str = "min finalize-install --show --script";

/// The verb whose `--show --script` prints the removal script.
pub(crate) const UNDO_SHOWN_BY: &str = "min finalize-install --undo --show --script";

/// The exact script that points macOS's resolver at the answerer *and*
/// installs the range unit that reserves the local range at boot — the one
/// privileged step `min finalize-install` runs (NET-122), carrying the range step
/// NET-123's interim ends with (design §7.1: one script, one privilege
/// elevation, for one host's configuration).
///
/// The steps, in the order they run, each block under a comment that says
/// what it does: make the three directories the files live in (`mkdir -p`
/// because a stock host has no `/etc/resolver` until the first hook and no
/// [`RANGE_PROGRAM_DIR`] either, and a re-run must not die on `File
/// exists`), write the resolver file, then write the unit's program and its
/// plist **from the bytes this script itself carries** — the heredoc bodies
/// are the rendered [`range_program`] and [`RANGE_UNIT_PLIST`], under
/// quoted delimiters (`<<\\…`) so nothing inside expands — so no staged
/// copy, no `$PATH` lookup, no argument and no environment feeds either
/// file. `chown root:wheel` and the `0755`/`0644` modes then converge both
/// files to the exact state the custody checks ([`range_step_over`])
/// verify, whatever a previous attempt or a tampered host left there. The
/// boot step loads next: `launchctl bootout` of the old unit first —
/// guarded, because a first run has nothing to boot out — then `bootstrap`
/// loads the new unit into the system domain, where launchd starts it at
/// once, asynchronously, so the range appears on the loopback within about
/// a second of the script returning, and [`RANGE_UNIT_PLIST`]'s `RunAtLoad`
/// re-applies it at every boot after. A re-run replaces the unit and
/// re-runs the program rather than dying on a label collision.
///
/// Last, the script flushes the system resolver cache
/// (`dscacheutil -flushcache`, `killall -HUP mDNSResponder`, each
/// `|| true`), so a negative answer cached before the resolver file existed
/// does not outlive it.
///
/// Where the step installs the answerer, its verified copy runs before all
/// of the above ([`macos_names_steps`]): the copy's checks are the ones that
/// can refuse, so a refusal leaves no resolver file and no range behind.
/// Where that copy is the answerer's app bundle, the range unit runs the
/// program inside it ([`macos_range_bundle_steps`]) and carries no script
/// of its own.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn macos_command(port: u16, install: Option<&AnswererInstall>) -> String {
    let what = if install.is_some() {
        "Configure the host's resolver, reserve the local range, and install the Minimal \
         box-name service (DNS and addresses for boxes)"
    } else {
        "Configure the host's resolver and reserve the local range"
    };
    format!(
        "{}\n{}",
        script_header(what, FINALIZE_SHOWN_BY),
        with_root_dirs_function(&macos_names_steps(port, install))
    )
}

/// The steps of [`macos_command`] without its header: the block the
/// finalize-install script carries for the names item, under the one
/// header that script renders for every item.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn macos_names_steps(port: u16, install: Option<&AnswererInstall>) -> String {
    // The copy goes first: its checks are the ones that can refuse, and
    // nothing before them changes the host, so a refusal leaves no
    // resolver file and no range behind.
    let mut script = String::new();
    if let Some(install) = install {
        script.push_str(&macos_answerer_copy_steps(install));
        script.push('\n');
    }
    script.push_str(&format!(
        "# The resolver: send *.{ZONE} lookups to the box-zone answerer on 127.0.0.1:{port}.\n\
         mkdir -p /etc/resolver {RANGE_PROGRAM_DIR} {RANGE_PLIST_DIR}\n\
         printf \"nameserver 127.0.0.1\\nport {port}\\n\" > {RESOLVER_FILE}\n\
         \n",
    ));
    match install {
        // The step installed the app bundle: the range unit runs the
        // program inside it.
        Some(install) if !install.bundle.is_empty() => {
            script.push_str(&macos_range_bundle_steps());
            script.push('\n');
            script.push_str(&macos_answerer_unit_steps(install));
        }
        // A bare program, or none: the range unit runs the script this
        // command carries.
        _ => {
            script.push_str(&macos_range_script_steps());
            if let Some(install) = install {
                script.push('\n');
                script.push_str(&macos_answerer_unit_steps(install));
            }
        }
    }
    // The resolver file and the answerer are in place; configd loads the
    // file on its own schedule and keeps its negative cache, so ask the
    // system to re-read the first and drop the second.
    script.push_str(
        "\n\
         # Reload the resolver: the file is read on demand, and cached\n\
         # negatives from before it existed must not outlive it.\n\
         dscacheutil -flushcache 2>/dev/null || true\n\
         killall -HUP mDNSResponder 2>/dev/null || true\n",
    );
    script
}

/// The range steps of [`macos_names_steps`] that install the unit with the
/// script as its program: both files written from the bytes this command
/// carries, converged to root's ownership and modes, and the unit loaded.
/// The form a host takes when the step has no app bundle to install.
#[cfg(any(test, target_os = "macos"))]
fn macos_range_script_steps() -> String {
    let program = range_program();
    let range = range_text();
    format!(
        "# The local range: a boot-time unit, root's, that adds {range} to lo0\n\
         # now and at every boot.\n\
         cat > {RANGE_PROGRAM_PATH} <<\\{RANGE_PROGRAM_HEREDOC}\n\
         {program}\
         {RANGE_PROGRAM_HEREDOC}\n\
         cat > {RANGE_PLIST_PATH} <<\\{RANGE_PLIST_HEREDOC}\n\
         {RANGE_UNIT_PLIST}\
         {RANGE_PLIST_HEREDOC}\n\
         chown root:wheel {RANGE_PROGRAM_PATH} {RANGE_PLIST_PATH}\n\
         chmod 0755 {RANGE_PROGRAM_PATH}\n\
         chmod 0644 {RANGE_PLIST_PATH}\n\
         (launchctl bootout system/{RANGE_UNIT_LABEL} 2>/dev/null || true)\n\
         launchctl bootstrap system {RANGE_PLIST_PATH}\n",
    )
}

/// The range steps of [`macos_names_steps`] that install the unit with the
/// box-name service's program as its program ([`range_unit_bundle_plist`]):
/// the plist written from the bytes this command carries and converged to
/// root's ownership and mode, the old unit booted out, the script an
/// earlier install left removed, and the unit loaded. They run after the
/// bundle is in place ([`bundle_copy_steps`]), so the program the plist
/// names is the verified, root-owned copy.
///
/// The unit's program is signed code inside the bundle, which is what
/// lets macOS list the unit under the bundle's name; a script has no
/// signature for it to read. The range the program applies is compiled into
/// it, so the unit still reads no configuration.
#[cfg(any(test, target_os = "macos"))]
fn macos_range_bundle_steps() -> String {
    let range = range_text();
    let plist = range_unit_bundle_plist();
    format!(
        "# The local range: a boot-time unit, root's, that adds {range} to lo0\n\
         # now and at every boot. It runs the box-name service's program.\n\
         cat > {RANGE_PLIST_PATH} <<\\{RANGE_PLIST_HEREDOC}\n\
         {plist}\
         {RANGE_PLIST_HEREDOC}\n\
         chown root:wheel {RANGE_PLIST_PATH}\n\
         chmod 0644 {RANGE_PLIST_PATH}\n\
         (launchctl bootout system/{RANGE_UNIT_LABEL} 2>/dev/null || true)\n\
         rm -f {RANGE_PROGRAM_PATH}\n\
         launchctl bootstrap system {RANGE_PLIST_PATH}\n",
    )
}

/// How many quarter-second polls the step waits for the service's channel
/// to come up once it starts the unit: 20, five seconds.
const UNIT_UP_POLLS: &str = "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20";

/// The `--control` arguments the handover verbs carry, each path
/// double-quoted.
fn control_args(install: &AnswererInstall) -> String {
    install
        .controls
        .iter()
        .map(|control| format!(" --control \"{control}\""))
        .collect()
}

/// The comment over the step that starts the answerer service: with
/// daemons to ask (`controls` non-empty), they release the hook port
/// first; with none, `start` alone. Either way the script then waits for
/// the service to come up.
fn handover_comment(controls: &str, start: &str) -> String {
    if controls.is_empty() {
        format!("# Start the service: {start}, and the script waits for it to come up.\n")
    } else {
        format!(
            "# Free the port for the service: this user's Minimal daemons release it,\n\
             # then {start}, and the script waits for it to come up.\n"
        )
    }
}

/// The script's block that fails the answerer step: `cleanup`'s lines,
/// which remove what the step installed, then — when the script knows any
/// daemon — the copy's `release-cancel`, asking those daemons to re-bind
/// their interims before the copy is removed, then the reason on stderr,
/// and exit 1. Rendered after a `||`, so it runs only when the step before
/// it failed.
fn answerer_fail_block(
    install: &AnswererInstall,
    copy: &str,
    cleanup: &str,
    reason: &str,
) -> String {
    let controls = control_args(install);
    // The cancel runs before the cleanup removes the copy it runs, and
    // tolerates a daemon that is gone: the reason is the failure to say.
    let cancel = if controls.is_empty() {
        String::new()
    } else {
        format!("  \"{copy}\" release-cancel{controls} || true\n")
    };
    format!(
        "{{\n\
         {cancel}\
         {cleanup}\
         \x20 echo \"minimal: {reason}; Minimal's DNS service was not installed\" >&2\n\
         \x20 exit 1\n\
         }}"
    )
}

/// The privileged step's verified copy of the answerer program (design
/// §7.1, post-install custody): the user-side checks ran on a source in a
/// prefix its user can write, so these are the checks that count, run as
/// root on the root-owned copy before anything names it. In order:
///
/// 1. `dir` and every ancestor of it, up to `/`, must be a root-owned
///    directory with no group or other write. Otherwise someone
///    else could swap the copy, or rename a directory on its path away,
///    between the check and the rename. The step names the first offender
///    and refuses before it copies anything.
/// 2. `install` copies the source, root's and mode 0755, to an exclusive
///    `mktemp` name inside `dir`.
/// 3. The temp copy is hashed (`shasum -a 256` on macOS, `sha256sum` on
///    Linux) and compared with the SHA-256 `min finalize-install` pinned when it
///    verified the source; a mismatch removes the temp copy and exits
///    non-zero naming both hashes.
/// 4. On macOS, when the install carries a requirement, `codesign --verify
///    --strict -R` re-verifies the temp copy against it.
/// 5. The copy is renamed into `dest` atomically; the caller writes and
///    loads the unit or plist only after this, naming only `dest`.
///
/// Nothing here touches the running service or the units, so a refusal
/// leaves the host as it was. Every interpolated path is double-quoted,
/// and [`unquotable_value`] has already refused any that could end the
/// quote.
fn verified_copy_steps(install: &AnswererInstall, dir: &str, dest: &str, macos: bool) -> String {
    let (group, hash) = if macos {
        ("wheel", "shasum -a 256")
    } else {
        ("root", "sha256sum")
    };
    let source = &install.source;
    let sha = &install.sha256;
    let refuse = |reason: &str| {
        format!(
            "{{ rm -f \"$t\" ; echo \"minimal: {reason}; Minimal's DNS service was not \
             installed\" >&2 ; exit 1 ; }}"
        )
    };
    let codesign = match (&install.requirement, macos) {
        (Some(requirement), true) => format!(
            "codesign --verify --strict -R \"={}\" \"$t\" || {}\n",
            requirement.replace('"', "\\\""),
            refuse("the copied DNS service program failed its Developer ID check (codesign -R)")
        ),
        _ => String::new(),
    };
    format!(
        "{root_dir}\
         t=$(mktemp \"{dir}/.{ANSWERER_PROGRAM_NAME}.XXXXXX\")\n\
         install -m 0755 -o root -g {group} \"{source}\" \"$t\" || {copy_failed}\n\
         h=$({hash} < \"$t\" || true)\n\
         h=${{h%% *}}\n\
         case \"$h\" in {sha}) ;; *) rm -f \"$t\" ; echo \"minimal: the copied DNS service program hashes \
         $h, not the {sha} min finalize-install verified: the source changed after it was checked; \
         Minimal's DNS service was not installed\" >&2 ; exit 1 ;; esac\n\
         {codesign}\
         mv -f \"$t\" \"{dest}\"\n",
        root_dir = root_dir_steps(dir, group, DNS_SERVICE),
        copy_failed = refuse("the DNS service program could not be copied"),
    )
}

/// How many symbolic links [`root_dir_steps`] follows on one path before it
/// refuses: the walk ends on a loop, and on a chain no host needs.
const ROOT_DIR_MAX_LINKS: u32 = 40;

/// The shell function every root-owned destination check calls:
/// `minimal_root_dirs <dir> <what>` walks `<dir>` and every ancestor up to
/// `/`, refusing at the first component that fails, and the refusal says
/// that `<what>` was not installed. A directory passes when it is
/// root-owned and closed to group and other writes. A symbolic link passes
/// when root owns it (its parent, walked next, is what keeps others from
/// replacing it) and its target passes the same walk: the target itself and
/// every ancestor of it up to `/`, a link among them under the same rule.
/// So `/usr/local` as a root-owned link to a root-owned `/var/usrlocal`
/// (Fedora atomic, #4115) passes, and a link others own, or one that leads
/// through a directory others can write, refuses. The targets wait on the
/// function's own argument list, and the walk refuses past
/// [`ROOT_DIR_MAX_LINKS`] links, which ends a loop. A relative target is
/// joined to the link's directory and walked as written, `..` included:
/// each prefix the walk checks is resolved by the kernel the way the
/// destination's path is. `readlink` without `-f` prints the target on
/// Linux and macOS alike; the `x` echoed after it keeps a target's trailing
/// newlines, and the substitution exits 1 when `readlink` fails, with no
/// `&&` list for `set -e` to skip. The sticky bit is not checked: it only
/// narrows who may rename or remove an entry, and macOS sets it on
/// `/Library/PrivilegedHelperTools` on some hosts.
///
/// A script defines it once, at its top level, ahead of every step
/// ([`with_root_dirs_function`]): each step's subshell inherits it.
pub(crate) fn root_dirs_function() -> String {
    let refuse = |what: &str| {
        format!("{{ echo \"minimal: {what}; $rd_what was not installed\" >&2 ; exit 1 ; }}")
    };
    format!(
        "# minimal_root_dirs <dir> <what>: refuse, naming <what> as not installed,\n\
         # unless <dir> and every directory on its path are root's and closed to\n\
         # group and other writes. A symbolic link on the path counts when root owns\n\
         # it and what it leads to passes the same check.\n\
         minimal_root_dirs() {{\n\
         \x20 rd_dir=$1 ; rd_what=$2 ; n=0\n\
         \x20 set -- \"$rd_dir\"\n\
         \x20 while [ $# -gt 0 ] ; do\n\
         \x20   p=$1 ; shift\n\
         \x20   while : ; do\n\
         \x20     case \"$p\" in */) p=${{p%\"${{p##*[!/]}}\"}} ; p=${{p:-/}} ;; esac\n\
         \x20     if [ -L \"$p\" ] ; then\n\
         \x20       find \"$p\" -maxdepth 0 -type l -user root | grep -q . || {link_owner}\n\
         \x20       n=$((n + 1))\n\
         \x20       [ \"$n\" -le {ROOT_DIR_MAX_LINKS} ] || {too_many}\n\
         \x20       t=$(readlink \"$p\" || exit 1 ; echo x) || {unreadable}\n\
         \x20       t=${{t%x}} ; t=${{t%?}}\n\
         \x20       case \"$t\" in /*) ;; *) t=\"$(dirname \"$p\")/$t\" ;; esac\n\
         \x20       set -- \"$t\" \"$@\"\n\
         \x20     else\n\
         \x20       find \"$p\" -maxdepth 0 -type d -user root -not -perm -g+w -not -perm -o+w \
         | grep -q . || {not_dir}\n\
         \x20     fi\n\
         \x20     if [ \"$p\" = / ] ; then break ; fi\n\
         \x20     p=$(dirname \"$p\")\n\
         \x20   done\n\
         \x20 done\n\
         }}\n",
        link_owner =
            refuse("$p, on the path to $rd_dir, is a symbolic link that root does not own"),
        too_many = refuse(&format!(
            "$p, on the path to $rd_dir, is past the {ROOT_DIR_MAX_LINKS} symbolic links the \
             check follows: the links loop, or the chain is too long"
        )),
        unreadable =
            refuse("$p, on the path to $rd_dir, is a symbolic link that could not be read"),
        not_dir = refuse(
            "$p, on the path to $rd_dir, is not a root-owned directory closed to group and \
             other writes"
        ),
    )
}

/// The line that calls [`root_dirs_function`], and the marker a script
/// looks for to know it needs the definition.
const ROOT_DIRS_CALL: &str = "minimal_root_dirs \"";

/// `steps` with [`root_dirs_function`] defined ahead of them when any step
/// calls it, and `steps` alone otherwise.
pub(crate) fn with_root_dirs_function(steps: &str) -> String {
    if steps.contains(ROOT_DIRS_CALL) {
        format!("{}\n{steps}", root_dirs_function())
    } else {
        steps.to_string()
    }
}

/// The first check of a step that writes into a root-owned directory (the
/// privileged copy's, [`verified_copy_steps`] and [`bundle_copy_steps`], and
/// the egress classifier's steps): make `dir` root-owned at 0755 when it is
/// not there, then check it and every ancestor with
/// [`root_dirs_function`], whose refusal says `what` was not installed. The
/// step creates and writes nothing in `dir` before both pass.
pub(crate) fn root_dir_steps(dir: &str, group: &str, what: &str) -> String {
    format!(
        "[ -d \"{dir}\" ] || install -d -m 0755 -o root -g {group} \"{dir}\" \
         || {{ echo \"minimal: {dir} could not be created root-owned; {what} was not \
         installed\" >&2 ; exit 1 ; }}\n\
         {ROOT_DIRS_CALL}{dir}\" \"{what}\"\n"
    )
}

/// What a refusal of the DNS service's steps says was not installed.
const DNS_SERVICE: &str = "Minimal's DNS service";

/// The privileged step's verified copy of the answerer's app bundle: the
/// macOS form of [`verified_copy_steps`] for a source that sits in a bundle,
/// with the same order of checks and the same rule that nothing reaches the
/// root-owned path unverified. `dir` is the root-owned directory the bundle
/// is installed in and `bundle` the bundle's path inside it.
///
/// 1. `dir` and every ancestor of it pass [`root_dir_steps`].
/// 2. `mktemp -d` makes an exclusive directory inside `dir`, root's alone
///    (mode 0700), and the bundle is built in it: nobody else can read a
///    file there until every check has passed.
/// 3. The program and every bundle file the render pinned
///    ([`AnswererInstall::bundle`]) are copied in, root's, each hashed and
///    compared with its pin. A mismatch removes the directory and exits
///    non-zero naming the file and both hashes. Every file is pinned, not
///    only the program, because the signature does not cover the stapled
///    ticket and a dev build's bundle carries no signature at all.
/// 4. When the install carries a requirement, `codesign --verify --strict
///    -R` verifies the built bundle against it: the program's signature,
///    and through it the files the signature seals.
/// 5. The directory is opened to 0755 and renamed to `bundle`. A bundle
///    already there is renamed aside first and removed after, so a failed
///    rename never leaves a half-replaced bundle.
///
/// Nothing here touches the running service or the units, so a refusal
/// leaves the host as it was.
#[cfg(any(test, target_os = "macos"))]
fn bundle_copy_steps(install: &AnswererInstall, dir: &str, bundle: &str) -> String {
    let source_bundle = bundle_root_of(&install.source).unwrap_or(&install.source);
    let refuse = |reason: &str| {
        format!(
            "{{ rm -rf \"$t\" ; echo \"minimal: {reason}; Minimal's DNS service was not \
             installed\" >&2 ; exit 1 ; }}"
        )
    };
    // The program first, then the bundle's other files: (path inside the
    // bundle, pin, mode, what a refusal calls it).
    let mut files = vec![(
        ANSWERER_BUNDLE_PROGRAM.to_string(),
        install.sha256.as_str(),
        "0755",
        "DNS service program".to_string(),
    )];
    files.extend(install.bundle.iter().map(|file| {
        (
            file.path.clone(),
            file.sha256.as_str(),
            "0644",
            format!("DNS service bundle file {}", file.path),
        )
    }));
    // Every directory a file lands in, outermost first.
    let mut dirs: Vec<String> = Vec::new();
    for (path, ..) in &files {
        let mut prefix = String::new();
        let mut parts: Vec<&str> = path.split('/').collect();
        parts.pop();
        for part in parts {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if !dirs.contains(&prefix) {
                dirs.push(prefix.clone());
            }
        }
    }
    let mut script = format!(
        "{root_dir}\
         t=$(mktemp -d \"{dir}/.{ANSWERER_BUNDLE_NAME}.XXXXXX\")\n",
        root_dir = root_dir_steps(dir, "wheel", DNS_SERVICE),
    );
    for made in &dirs {
        script.push_str(&format!(
            "install -d -m 0755 -o root -g wheel \"$t/{made}\" || {}\n",
            refuse("the DNS service's app bundle could not be created")
        ));
    }
    for (path, sha, mode, what) in &files {
        script.push_str(&format!(
            "install -m {mode} -o root -g wheel \"{source_bundle}/{path}\" \"$t/{path}\" \
             || {copy_failed}\n\
             h=$(shasum -a 256 < \"$t/{path}\" || true)\n\
             h=${{h%% *}}\n\
             case \"$h\" in {sha}) ;; *) rm -rf \"$t\" ; echo \"minimal: the copied {what} hashes \
             $h, not the {sha} min finalize-install verified: the source changed after it was \
             checked; Minimal's DNS service was not installed\" >&2 ; exit 1 ;; esac\n",
            copy_failed = refuse(&format!("the {what} could not be copied")),
        ));
    }
    if let Some(requirement) = &install.requirement {
        script.push_str(&format!(
            "codesign --verify --strict -R \"={}\" \"$t\" || {}\n",
            requirement.replace('"', "\\\""),
            refuse("the copied DNS service program failed its Developer ID check (codesign -R)")
        ));
    }
    script.push_str(&format!(
        "chmod 0755 \"$t\"\n\
         rm -rf \"{bundle}.old\"\n\
         if [ -e \"{bundle}\" ] ; then mv \"{bundle}\" \"{bundle}.old\" ; fi\n\
         mv \"$t\" \"{bundle}\"\n\
         rm -rf \"{bundle}.old\"\n"
    ));
    script
}

/// The lines that take the macOS answerer service down and remove what
/// its step installed: boot the job out (guarded — a host where it is not
/// loaded has nothing to boot out), then remove its plist and its channel
/// socket ([`macos_unit_removal`]), then its root-owned app bundle, a bundle
/// an interrupted replace left aside, and the program an install from
/// before the bundle left ([`LEGACY_MACOS_ANSWERER_PROGRAM_PATH`]). Shared
/// by the failure block of a step that copied a bare program
/// ([`macos_answerer_unit_steps`]) and the removal script
/// ([`macos_undo_command`]), so a failed install and an undo remove the
/// same files. `indent` prefixes every line.
/// `root` prefixes every path, as in [`macos_undo_command_under`].
#[cfg(any(test, target_os = "macos"))]
fn macos_service_removal(root: &str, channel: &str, indent: &str) -> String {
    format!(
        "{unit}\
         {indent}rm -rf \"{root}{MACOS_ANSWERER_BUNDLE_PATH}\" \"{root}{MACOS_ANSWERER_BUNDLE_PATH}.old\" \
         \"{root}{LEGACY_MACOS_ANSWERER_PROGRAM_PATH}\"\n",
        unit = macos_unit_removal(root, channel, indent),
    )
}

/// The lines that take the macOS answerer service down and remove its
/// plist and its channel socket, leaving the app bundle: what the step's
/// failure block runs where the range unit runs the bundle's program
/// ([`macos_range_bundle_steps`]), so a service that failed to start does
/// not take the range unit's program with it. `indent` prefixes every line.
/// `root` prefixes every path, as in [`macos_undo_command_under`].
#[cfg(any(test, target_os = "macos"))]
fn macos_unit_removal(root: &str, channel: &str, indent: &str) -> String {
    format!(
        "{indent}(launchctl bootout system/{ANSWERER_LAUNCHD_LABEL} 2>/dev/null || true)\n\
         {indent}rm -f {root}{ANSWERER_PLIST_PATH} \"{root}{channel}\"\n"
    )
}

/// The macOS answerer steps of the privileged script (NET-122's host
/// service) come in two halves. This one copies `minzoned` to the
/// root-owned path, verified first: with its app bundle when the source
/// sits in one ([`bundle_copy_steps`]), and alone when it is a bare
/// program ([`verified_copy_steps`]), as a dev build's is.
/// [`macos_answerer_unit_steps`] is the other half.
///
/// A copy that fails its hash pin or its Developer ID re-check never
/// reaches the root-owned path, and the running service is left as it was.
#[cfg(any(test, target_os = "macos"))]
fn macos_answerer_copy_steps(install: &AnswererInstall) -> String {
    if install.bundle.is_empty() {
        // A bare program replaces whatever bundle an earlier install left:
        // its other files go, so no signature sits beside a program it does
        // not cover.
        let stale: String = ANSWERER_BUNDLE_FILES
            .iter()
            .map(|path| format!(" \"{MACOS_ANSWERER_BUNDLE_PATH}/{path}\""))
            .collect();
        format!(
            "# The box-name service's program: {ANSWERER_PROGRAM_NAME}, copied to a root-owned\n\
             # path and checked there, as root, before anything names it.\n\
             {verified_copy}\
             rm -f{stale}\n",
            verified_copy = verified_copy_steps(
                install,
                MACOS_ANSWERER_PROGRAM_DIR,
                MACOS_ANSWERER_PROGRAM_PATH,
                true
            ),
        )
    } else {
        format!(
            "# The box-name service's program: {ANSWERER_PROGRAM_NAME}, copied with its app bundle\n\
             # to a root-owned path and checked there, as root, before anything names it.\n\
             {}",
            bundle_copy_steps(install, RANGE_PROGRAM_DIR, MACOS_ANSWERER_BUNDLE_PATH),
        )
    }
}

/// The unit half of the macOS answerer steps, after the copy
/// ([`macos_answerer_copy_steps`]): boot out a running service; remove the
/// program an install from before the bundle left; write the plist naming
/// the copy, root's; ask this CLI's VM host daemons
/// to release the hook port (the copy's `release` verb, which waits up to
/// 2 s for the port to be free); then load the plist and wait up to 5 s
/// for the channel. Either wait running out asks the daemons to re-bind
/// their interims (`release-cancel`), boots the half-installed service
/// out, removes its files and exits non-zero naming the reason, so the
/// host is never left with nobody answering. With no daemon known, the
/// unit is loaded directly.
#[cfg(any(test, target_os = "macos"))]
fn macos_answerer_unit_steps(install: &AnswererInstall) -> String {
    let controls = control_args(install);
    let copy = MACOS_ANSWERER_PROGRAM_PATH;
    let channel = &install.channel;
    // Where the range unit runs the bundle's program, a service that fails
    // to start leaves the bundle in place.
    let cleanup = if install.bundle.is_empty() {
        macos_service_removal("", channel, "  ")
    } else {
        macos_unit_removal("", channel, "  ")
    };
    let fail = |reason: &str| answerer_fail_block(install, copy, &cleanup, reason);
    let release = if controls.is_empty() {
        String::new()
    } else {
        format!(
            "\"{copy}\" release{controls} || {}\n",
            fail("the port the DNS service listens on did not come free")
        )
    };
    format!(
        "# The box-name service: a launchd unit run as {operator}, holding the\n\
         # answerer's listener on 127.0.0.1 and its channel socket.\n\
         (launchctl bootout system/{ANSWERER_LAUNCHD_LABEL} 2>/dev/null || true)\n\
         rm -f \"{LEGACY_MACOS_ANSWERER_PROGRAM_PATH}\"\n\
         mkdir -p \"{channel_dir}\"\n\
         cat > {ANSWERER_PLIST_PATH} <<\\{ANSWERER_PLIST_HEREDOC}\n\
         {answerer_plist}\
         {ANSWERER_PLIST_HEREDOC}\n\
         chown root:wheel {ANSWERER_PLIST_PATH}\n\
         chmod 0644 {ANSWERER_PLIST_PATH}\n\
         \n\
         # The service's log: a root-owned directory, and a file the service's\n\
         # user owns. launchd does not make a missing directory.\n\
         mkdir -p {MACOS_ANSWERER_LOG_DIR}\n\
         chown root:wheel {MACOS_ANSWERER_LOG_DIR}\n\
         chmod 0755 {MACOS_ANSWERER_LOG_DIR}\n\
         touch {MACOS_ANSWERER_LOG_PATH}\n\
         chown \"{operator}\" {MACOS_ANSWERER_LOG_PATH}\n\
         chmod 0644 {MACOS_ANSWERER_LOG_PATH}\n\
         \n\
         {handover}\
         {release}\
         rm -f \"{channel}\"\n\
         launchctl bootstrap system {ANSWERER_PLIST_PATH} || {load_failed}\n\
         for _poll in {UNIT_UP_POLLS} ; do\n\
         \x20 if [ -S \"{channel}\" ] ; then break ; fi\n\
         \x20 sleep 0.25\n\
         done\n\
         [ -S \"{channel}\" ] || {not_up}\n\
         \n\
         # The log's size cap: an hourly job, run as {operator}, that cuts\n\
         # {MACOS_ANSWERER_LOG_PATH} to its last {keep_kib} KiB once it passes {max_kib} KiB.\n\
         (launchctl bootout system/{ANSWERER_LOG_CAP_LABEL} 2>/dev/null || true)\n\
         cat > {ANSWERER_LOG_CAP_PLIST_PATH} <<\\{ANSWERER_LOG_CAP_HEREDOC}\n\
         {cap_plist}\
         {ANSWERER_LOG_CAP_HEREDOC}\n\
         chown root:wheel {ANSWERER_LOG_CAP_PLIST_PATH}\n\
         chmod 0644 {ANSWERER_LOG_CAP_PLIST_PATH}\n\
         launchctl bootstrap system {ANSWERER_LOG_CAP_PLIST_PATH} || \
         {{ rm -f {ANSWERER_LOG_CAP_PLIST_PATH} ; \
         echo \"minimal: the hourly size cap on {MACOS_ANSWERER_LOG_PATH} did not load, so the log can grow without a limit. Run min finalize-install to try again.\" >&2 ; }}\n",
        handover = handover_comment(&controls, "launchd loads the service"),
        cap_plist = answerer_log_cap_plist(install),
        keep_kib = ANSWERER_LOG_KEEP_BYTES / 1024,
        max_kib = ANSWERER_LOG_MAX_BYTES / 1024,
        operator = install.operator,
        channel_dir = install.channel_dir,
        answerer_plist = answerer_unit_plist(install),
        load_failed = fail("launchd did not load the DNS service"),
        not_up = fail("the DNS service did not start within 5 s"),
    )
}

/// The answerer's launchd unit, rendered from [`ANSWERER_PLIST_TEMPLATE`]
/// for this host: the root-owned program copy the step installs, the
/// operator the unit runs it as, and the channel path the daemon this CLI
/// spawns publishes to — the same three facts the step's checks read back
/// ([`answerer_step_over`]).
#[cfg(any(test, target_os = "macos"))]
fn answerer_unit_plist(install: &AnswererInstall) -> String {
    ANSWERER_PLIST_TEMPLATE
        .replace("__PROGRAM__", MACOS_ANSWERER_PROGRAM_PATH)
        .replace("__BUNDLE__", ANSWERER_BUNDLE_IDENTIFIER)
        .replace("__OPERATOR__", &install.operator)
        .replace("__OPERATOR_UID__", &install.operator_uid.to_string())
        .replace("__CHANNEL__", &install.channel)
}

/// The shell line the cap job runs ([`ANSWERER_LOG_CAP_TEMPLATE`]): when
/// the log is over [`ANSWERER_LOG_MAX_BYTES`], copy its tail to a temp
/// file and write it back over the log. The operator cannot create a file
/// in the root-owned log directory, so the temp file is `mktemp`'s.
#[cfg(any(test, target_os = "macos"))]
fn answerer_log_cap_script() -> String {
    format!(
        "f={MACOS_ANSWERER_LOG_PATH}; \
         [ \"$(stat -f %z \"$f\" 2>/dev/null || echo 0)\" -gt {ANSWERER_LOG_MAX_BYTES} ] || exit 0; \
         t=$(mktemp) || exit 1; \
         tail -c {ANSWERER_LOG_KEEP_BYTES} \"$f\" > \"$t\" && cat \"$t\" > \"$f\"; \
         rm -f \"$t\""
    )
}

/// The cap's launchd unit, rendered from [`ANSWERER_LOG_CAP_TEMPLATE`]
/// for the operator the answerer runs as.
#[cfg(any(test, target_os = "macos"))]
fn answerer_log_cap_plist(install: &AnswererInstall) -> String {
    ANSWERER_LOG_CAP_TEMPLATE
        .replace("__SCRIPT__", &xml_escape(&answerer_log_cap_script()))
        .replace("__OPERATOR__", &install.operator)
        .replace("__INTERVAL__", &ANSWERER_LOG_CAP_INTERVAL_SECS.to_string())
}

/// `text` with the five XML special characters escaped, for a value the
/// plist carries inside a `<string>`.
#[cfg(any(test, target_os = "macos"))]
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// The answerer's systemd socket unit, rendered from
/// [`ANSWERER_SOCKET_TEMPLATE`] for this host: the channel path and its
/// directory ([`answerer_unit_plist`]'s three facts, Linux's pair — the
/// program is a constant path on this platform too).
#[cfg(any(test, not(target_os = "macos")))]
fn answerer_socket_unit(install: &AnswererInstall) -> String {
    // The channel's directory is the unit's `RuntimeDirectory` when it sits
    // directly under `/run` — the machine-global path always does; a test
    // build's overridden path elsewhere carries none.
    let runtime = std::path::Path::new(&install.channel_dir)
        .strip_prefix("/run")
        .ok()
        .filter(|name| name.components().count() == 1)
        .map(|name| format!("RuntimeDirectory={}\n", name.display()))
        .unwrap_or_default();
    ANSWERER_SOCKET_TEMPLATE
        .replace("__CHANNEL__", &install.channel)
        .replace("__OPERATOR__", &install.operator)
        .replace("__RUNTIME_DIRECTORY__", &runtime)
}

/// The answerer's systemd service unit, rendered from
/// [`ANSWERER_SERVICE_TEMPLATE`] for this host: the root-owned program copy
/// and the operator.
#[cfg(any(test, not(target_os = "macos")))]
fn answerer_service_unit(install: &AnswererInstall) -> String {
    ANSWERER_SERVICE_TEMPLATE
        .replace("__PROGRAM__", LINUX_ANSWERER_PROGRAM_PATH)
        .replace("__OPERATOR__", &install.operator)
}

/// The exact script that points systemd-resolved at the answerer *and*
/// installs the box-zone answerer as the host service the machine's
/// service manager holds (NET-122's privileged step): one script, one
/// privilege elevation, for one host's configuration.
///
/// The dedicated link exists because `resolvectl dns` and `resolvectl
/// domain` *replace* a link's server and domain lists: on the host's
/// general-purpose link they would wipe its upstream resolvers and search
/// domains, and a link whose only server is the answerer — which holds
/// just the zone and forwards nothing — must not carry the host's other
/// queries either.
///
/// The steps, in the order they run: create the dedicated link if this
/// host does not have it yet (a re-run after `resolvectl revert`, which
/// undoes the DNS configuration but not the link, must not die on `File
/// exists` — the guard covers the link, and `ip addr replace` covers its
/// address), bring it up, give it [`ZONE_LINK_ADDR`] — the fact that makes
/// resolved treat the link as routable and ever consult its routing
/// domain — take it off the default route, then give it the answerer as
/// its server and the zone as its routing domain. `default-route false`
/// comes *before* the server because a link with servers and no routing
/// domain is a default-route link implicitly — the flag first means no
/// partially-run script ever routes non-zone queries here.
///
/// Where the step installs the answerer, its verified copy runs before all
/// of the above ([`linux_answerer_copy_steps`]), so a refusal leaves no
/// resolver link behind, and its units after
/// ([`linux_answerer_unit_steps`]): the program copy is the install — the
/// program is the daemon's own binary and cannot ride in the script the way
/// [`RANGE_PROGRAM_TEMPLATE`] does; the rule the range steps carry (nothing
/// copied in from anywhere, user-writable or not) is the *destination's*
/// custody here: root-owned at a path no user can write, which is what
/// [`answerer_step_over`] checks back. A re-run over a running service is
/// the upgrade path: the unit files are re-written, the copy re-copied,
/// and the restart re-holds.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn linux_command(port: u16, install: Option<&AnswererInstall>) -> String {
    let what = if install.is_some() {
        "Configure the host's resolver and install the Minimal box-name service (DNS and \
         addresses for boxes)"
    } else {
        "Configure the host's resolver for the zone"
    };
    format!(
        "{}\n{}",
        script_header(what, FINALIZE_SHOWN_BY),
        with_root_dirs_function(&linux_names_steps(port, install))
    )
}

/// The steps of [`linux_command`] without its header: the block the
/// finalize-install script carries for the names item.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn linux_names_steps(port: u16, install: Option<&AnswererInstall>) -> String {
    // The copy goes first: its checks are the ones that can refuse, and
    // nothing before them changes the host, so a refusal leaves no resolver
    // link behind.
    let mut script = String::new();
    if let Some(install) = install {
        script.push_str(&linux_answerer_copy_steps(install));
        script.push('\n');
    }
    script.push_str(&format!(
        "# The resolver: a dummy link, {ZONE_LINK}, whose only job is to route\n\
         # *.{ZONE} lookups to the box-zone answerer on 127.0.0.1:{port}.\n\
         [ -e /sys/class/net/{ZONE_LINK} ] || ip link add {ZONE_LINK} type dummy\n\
         ip link set {ZONE_LINK} up\n\
         ip addr replace {ZONE_LINK_ADDR}/32 dev {ZONE_LINK}\n\
         resolvectl default-route {ZONE_LINK} false\n\
         resolvectl dns {ZONE_LINK} 127.0.0.1:{port}\n\
         resolvectl domain {ZONE_LINK} '~{ZONE}'\n",
    ));
    script.push_str(&linux_zone_link_unit_steps(port));
    if let Some(install) = install {
        script.push_str(&linux_answerer_unit_steps(install));
    }
    script
}

/// The boot half of the Linux resolver step: write the root-owned unit
/// that re-creates [`ZONE_LINK`] and its settings at every boot
/// ([`zone_link_boot_unit`]) and enable it. The link is already set up by
/// the lines before, so the unit is enabled, not started.
#[cfg(any(test, not(target_os = "macos")))]
fn linux_zone_link_unit_steps(port: u16) -> String {
    format!(
        "\n\
         # The boot unit: systemd re-creates {ZONE_LINK} with the settings above at\n\
         # every boot, after systemd-resolved starts, so box names keep resolving.\n\
         cat > {ZONE_LINK_UNIT_PATH} <<\\{ZONE_LINK_UNIT_HEREDOC}\n\
         {unit}\
         {ZONE_LINK_UNIT_HEREDOC}\n\
         chown root:root {ZONE_LINK_UNIT_PATH}\n\
         chmod 0644 {ZONE_LINK_UNIT_PATH}\n\
         systemctl daemon-reload\n\
         systemctl enable {ZONE_LINK_SYSTEMD_UNIT}.service\n",
        unit = zone_link_boot_unit(port),
    )
}

/// The lines that remove the boot unit: disable it (tolerating a unit that
/// is not there), remove its file and reload the manager. They run before
/// the link is deleted, so nothing re-creates it.
/// `root` prefixes every path, as in [`linux_undo_command_under`].
#[cfg(any(test, not(target_os = "macos")))]
fn linux_zone_link_unit_removal(root: &str) -> String {
    format!(
        "systemctl disable {ZONE_LINK_SYSTEMD_UNIT}.service 2>/dev/null || true\n\
         rm -f {root}{ZONE_LINK_UNIT_PATH}\n\
         systemctl daemon-reload || true\n"
    )
}

/// The lines that take the Linux answerer service down and remove what its
/// step installed: disable and stop both units (tolerating units that are
/// not there), remove the unit files and the root-owned program copy, and
/// reload the manager so it forgets them. Shared by the step's failure
/// block ([`linux_answerer_unit_steps`]) and the removal script
/// ([`linux_undo_command`]), so a failed install and an undo remove the
/// same files. `indent` prefixes every line.
/// `root` prefixes every path, as in [`linux_undo_command_under`].
#[cfg(any(test, not(target_os = "macos")))]
fn linux_service_removal(root: &str, indent: &str) -> String {
    format!(
        "{indent}systemctl disable --now {ANSWERER_SYSTEMD_UNIT}.socket \
         {ANSWERER_SYSTEMD_UNIT}.service 2>/dev/null || true\n\
         {indent}rm -f {root}{ANSWERER_UNIT_SOCKET_PATH} {root}{ANSWERER_UNIT_SERVICE_PATH} \
         \"{root}{LINUX_ANSWERER_PROGRAM_PATH}\"\n\
         {indent}systemctl daemon-reload || true\n"
    )
}

/// The copy half of the Linux answerer steps (NET-122's host service),
/// ahead of the resolver's: copy `minzoned` to the root-owned path, verified
/// first ([`verified_copy_steps`]). It runs before anything else in the
/// script, so a refusal leaves the host as it was.
/// [`linux_answerer_unit_steps`] is the other half.
///
/// A copy that fails its hash pin never reaches the root-owned path, and
/// the running service is left as it was.
#[cfg(any(test, not(target_os = "macos")))]
fn linux_answerer_copy_steps(install: &AnswererInstall) -> String {
    format!(
        "# The box-name service's program: {ANSWERER_PROGRAM_NAME}, copied to a root-owned\n\
         # path and checked there, as root, before anything names it.\n\
         {}",
        verified_copy_steps(
            install,
            ANSWERER_PROGRAM_DIR,
            LINUX_ANSWERER_PROGRAM_PATH,
            false
        ),
    )
}

/// The unit half of the Linux answerer steps, after the copy
/// ([`linux_answerer_copy_steps`]) and the resolver's: stop a running service; write
/// the socket and service units naming the copy, root's both, and enable
/// the socket for every boot without starting it; ask this CLI's daemons
/// to release the hook port (the copy's `release` verb, which waits up to
/// 2 s for the port to be free); then start the socket unit and wait up to
/// 5 s for it to be active with its channel bound. Either wait running out
/// asks the daemons to re-bind their interims (`release-cancel`), disables
/// and removes what the step installed, and exits non-zero naming the
/// reason, so the host is never left with nobody answering. With no daemon
/// known, the unit is started directly.
#[cfg(any(test, not(target_os = "macos")))]
fn linux_answerer_unit_steps(install: &AnswererInstall) -> String {
    let controls = control_args(install);
    let copy = LINUX_ANSWERER_PROGRAM_PATH;
    let channel = &install.channel;
    let unit = format!("{ANSWERER_SYSTEMD_UNIT}.socket");
    let cleanup = linux_service_removal("", "  ");
    let fail = |reason: &str| answerer_fail_block(install, copy, &cleanup, reason);
    let release = if controls.is_empty() {
        String::new()
    } else {
        format!(
            "\"{copy}\" release{controls} || {}\n",
            fail("the port the DNS service listens on did not come free")
        )
    };
    format!(
        "\n\
         # The box-name service: a systemd socket and service pair run as {operator},\n\
         # the socket unit holding the answerer's listener on 127.0.0.1 and its\n\
         # channel socket.\n\
         (systemctl stop {unit} {ANSWERER_SYSTEMD_UNIT}.service 2>/dev/null || true)\n\
         cat > {ANSWERER_UNIT_SOCKET_PATH} <<\\{ANSWERER_SOCKET_HEREDOC}\n\
         {answerer_socket}\
         {ANSWERER_SOCKET_HEREDOC}\n\
         cat > {ANSWERER_UNIT_SERVICE_PATH} <<\\{ANSWERER_SERVICE_HEREDOC}\n\
         {answerer_service}\
         {ANSWERER_SERVICE_HEREDOC}\n\
         chown root:root {ANSWERER_UNIT_SOCKET_PATH} {ANSWERER_UNIT_SERVICE_PATH}\n\
         chmod 0644 {ANSWERER_UNIT_SOCKET_PATH} {ANSWERER_UNIT_SERVICE_PATH}\n\
         systemctl daemon-reload\n\
         systemctl enable {unit}\n\
         \n\
         {handover}\
         {release}\
         rm -f \"{channel}\"\n\
         systemctl start --no-block {unit}\n\
         for _poll in {UNIT_UP_POLLS} ; do\n\
         \x20 if systemctl is-active --quiet {unit} ; then\n\
         \x20   if [ -S \"{channel}\" ] ; then break ; fi\n\
         \x20 fi\n\
         \x20 sleep 0.25\n\
         done\n\
         systemctl is-active --quiet {unit} || {not_active}\n\
         [ -S \"{channel}\" ] || {not_up}\n",
        handover = handover_comment(&controls, "systemd starts the socket unit"),
        operator = install.operator,
        answerer_socket = answerer_socket_unit(install),
        answerer_service = answerer_service_unit(install),
        not_active = fail("the DNS service socket did not become active within 5 s"),
        not_up = fail("the DNS service did not start within 5 s"),
    )
}

/// The exact script that configures this host's resolver for [`ZONE`] at
/// `port` — the script `min finalize-install` runs and `min finalize-install --show --script`
/// prints. `install` is the answerer step's inputs when the step is
/// offered and this machine has a `minzoned` to copy; `None` renders the
/// resolver (and, on macOS, the range) alone.
#[cfg(target_os = "macos")]
pub(crate) fn command(port: u16, install: Option<&AnswererInstall>) -> String {
    macos_command(port, install)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn command(port: u16, install: Option<&AnswererInstall>) -> String {
    linux_command(port, install)
}

/// The names item's steps for this host, without a header: what the
/// finalize-install script carries for the item, under its one header.
#[cfg(target_os = "macos")]
pub(crate) fn names_steps(port: u16, install: Option<&AnswererInstall>) -> String {
    macos_names_steps(port, install)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn names_steps(port: u16, install: Option<&AnswererInstall>) -> String {
    linux_names_steps(port, install)
}

/// The lead-in sentence of the removal script on macOS.
#[cfg(any(test, target_os = "macos"))]
const MACOS_UNDO_WHAT: &str = "Remove what `min finalize-install` installed on this host: the \
     resolver setting for box names, the boot-time setup for the loopback IPs boxes use, and \
     Minimal's DNS service";

/// The note the macOS removal prints when a VM is running, in place of
/// taking the range aliases off lo0. The check matches any `minvmd`
/// process on the host, not only the caller's VM, so the note covers one
/// left behind too. Echoed inside single quotes, so it holds none.
#[cfg(any(test, target_os = "macos"))]
const MACOS_UNDO_VM_RUNNING_NOTE: &str = "note: a VM is running, so the loopback IPs boxes use \
     stay on lo0. The other items come off without stopping a VM, and min finalize-install can \
     install them again with the IPs in place. To remove the IPs as well, stop every VM (run min \
     host stop <host> for each host that min host list shows as running, and end any minvmd \
     process still running), then run min finalize-install --undo again";

/// The lead-in sentence of the removal script on Linux.
#[cfg(any(test, not(target_os = "macos")))]
const LINUX_UNDO_WHAT: &str = "Remove what `min finalize-install` installed on this host: the \
     resolver setting for box names, Minimal's DNS service, the user-namespace profile, \
     the classifier tree, and the kvm and TPM device group memberships the step added. From \
     the next login after the TPM device group membership is gone, an encrypted file store \
     whose key the TPM sealed does not open";

/// The AppArmor profile directory the user-namespace profile installs under.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const APPARMOR_DIR: &str = "/etc/apparmor.d";

/// The classifier tree the privileged step lays out
/// (`sandbox::classifier::TREE_ROOT`, spelled here because the CLI does
/// not build the sandbox crate on every host).
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_TREE_ROOT: &str = "/sys/fs/cgroup/minimald.slice";

/// The record the step leaves when it adds the operator to the `kvm`
/// group, naming the user it added, so the removal takes back only the
/// membership the step gave.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const KVM_GROUP_RECORD: &str = "/var/lib/minimal/finalize-install-kvm-group";

/// The record the step leaves when it adds the operator to the group of
/// the TPM device: the group and the user it added, on one line, so the
/// removal takes back only the membership the step gave.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const TPM_GROUP_RECORD: &str = "/var/lib/minimal/finalize-install-tpm-group";

/// The record the step leaves when it installs the user-namespace
/// profile, so the removal takes away only a profile the step put there;
/// one installed another way (`install-apparmor-profile.sh`) stays.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const APPARMOR_PROFILE_RECORD: &str =
    "/var/lib/minimal/finalize-install-apparmor-profile";

/// The record the step leaves when it installs the classifier tree, so
/// the removal takes away only a tree the step put there; one installed
/// another way (the script by hand) stays.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_TREE_RECORD: &str = "/var/lib/minimal/finalize-install-classifier";

/// The heredoc delimiter the classifier's installer rides under in a
/// script.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_SCRIPT_HEREDOC: &str = "MINIMAL_CLASSIFIER_SCRIPT_EOF";

/// The classifier's privileged step, the very file the native lane runs:
/// the install step writes it to [`CLASSIFIER_PROGRAM_PATH`] and runs it,
/// and the removal script carries it whole and runs its `--uninstall`.
/// This binary is its one source: nothing is fetched.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_SCRIPT: &str =
    include_str!("../../../scripts/install-host-classifier.sh");

/// The root-owned copy of the classifier's step the install step leaves,
/// which the placement unit runs on every daemon start.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_PROGRAM_PATH: &str =
    "/usr/local/lib/minimal/install-host-classifier.sh";

/// The systemd unit pair that places the daemon's listener in its leaf on
/// every daemon start: a socket unit at [`paths::PLACE_REQUEST_SOCKET`], which the
/// daemon connects to once its own listener is bound, and the template
/// service systemd starts for each connection, which runs the step's
/// `--place-listener`. The pair is why no daemon restart needs a root step
/// of its own. A socket in `/run` that systemd itself created needs no
/// inotify watch, which SELinux policy can deny systemd for a socket under
/// the account's home (gominimal/inbox#1206).
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const PLACE_SYSTEMD_UNIT: &str = "minimald-place";
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const PLACE_UNIT_SOCKET_PATH: &str = "/etc/systemd/system/minimald-place.socket";
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const PLACE_UNIT_SERVICE_PATH: &str = "/etc/systemd/system/minimald-place@.service";
/// The path unit and its oneshot an earlier install placed the daemon with,
/// by watching the daemon's socket. The install removes them before it
/// writes the socket pair, and `--undo` removes whichever it finds.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const LEGACY_PLACE_UNIT_PATH_PATH: &str = "/etc/systemd/system/minimald-place.path";
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const LEGACY_PLACE_UNIT_SERVICE_PATH: &str =
    "/etc/systemd/system/minimald-place.service";

/// The boot unit: a oneshot that re-runs the classifier's step from the
/// root-owned copy at every boot, which the placement service is ordered
/// after. The tree lives in cgroupfs and the table in the kernel, so
/// neither survives a reboot on its own; without this unit the first
/// placement request after a boot would find no tree to place the daemon
/// in.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_SYSTEMD_UNIT: &str = "minimald-classifier";
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_UNIT_SERVICE_PATH: &str =
    "/etc/systemd/system/minimald-classifier.service";

/// The lines that remove the Linux items beyond the names: the
/// user-namespace profile (unloaded, then its files), the classifier tree
/// (the step's own `--uninstall`, run only while the tree exists) with its
/// units and the root-owned copy of the step, and the
/// `kvm` membership the step recorded adding. The profile and the tree
/// come away only by the step's records: one without its record was
/// installed another way and stays, named in a note. The classifier's removal runs last and its
/// failure is held to the end — the tree is still held while minimald or
/// a box has a leaf, and the script is `set -e` — so every other item's
/// removal runs whatever it does, and the script still exits non-zero
/// with the note that names what to stop. Every other line tolerates what
/// is already gone.
/// `root` prefixes every path, as in [`linux_undo_command_under`].
#[cfg(any(test, not(target_os = "macos")))]
fn linux_host_items_removal(root: &str) -> String {
    format!(
        "\n\
         # The user-namespace profile, by the step's record: unload it, then remove\n\
         # its files. A profile without the record was installed another way and stays.\n\
         if [ -f {root}{APPARMOR_PROFILE_RECORD} ] ; then\n\
         \x20 if [ -f {root}{APPARMOR_DIR}/minimald ] ; then\n\
         \x20   apparmor_parser --remove {root}{APPARMOR_DIR}/minimald 2>/dev/null || true\n\
         \x20 fi\n\
         \x20 rm -f {root}{APPARMOR_DIR}/minimald {root}{APPARMOR_DIR}/tunables/minimald \
         {root}{APPARMOR_DIR}/tunables/minimald.d/local\n\
         \x20 rmdir {root}{APPARMOR_DIR}/tunables/minimald.d 2>/dev/null || true\n\
         \x20 rm -f {root}{APPARMOR_PROFILE_RECORD}\n\
         elif [ -f {root}{APPARMOR_DIR}/minimald ] ; then\n\
         \x20 echo 'note: {root}{APPARMOR_DIR}/minimald was not installed by min finalize-install and \
         stays; remove it with: apparmor_parser --remove {root}{APPARMOR_DIR}/minimald && rm -f \
         {root}{APPARMOR_DIR}/minimald {root}{APPARMOR_DIR}/tunables/minimald' >&2\n\
         fi\n\
         # One unit per call: systemctl refuses a whole call that names a unit this\n\
         # host does not have, and an install carries either the socket pair or the\n\
         # earlier path pair.\n\
         for unit in {PLACE_SYSTEMD_UNIT}.socket {PLACE_SYSTEMD_UNIT}.path \
         {PLACE_SYSTEMD_UNIT}.service {CLASSIFIER_SYSTEMD_UNIT}.service ; do\n\
         \x20 systemctl disable --now \"$unit\" 2>/dev/null || true\n\
         done\n\
         rm -f {root}{PLACE_UNIT_SOCKET_PATH} {root}{PLACE_UNIT_SERVICE_PATH} \
         {root}{LEGACY_PLACE_UNIT_PATH_PATH} {root}{LEGACY_PLACE_UNIT_SERVICE_PATH} \
         {root}{CLASSIFIER_UNIT_SERVICE_PATH} {root}{CLASSIFIER_PROGRAM_PATH}\n\
         systemctl daemon-reload 2>/dev/null || true\n\
         rmdir \"{root}{ANSWERER_PROGRAM_DIR}\" 2>/dev/null || true\n\
         \n\
         # The kvm group memberships the step added, one user per line of its record.\n\
         if [ -f {root}{KVM_GROUP_RECORD} ] ; then\n\
         \x20 while IFS= read -r kvm_user ; do\n\
         \x20   [ -z \"$kvm_user\" ] || gpasswd -d \"$kvm_user\" kvm 2>/dev/null || true\n\
         \x20 done < {root}{KVM_GROUP_RECORD}\n\
         \x20 rm -f {root}{KVM_GROUP_RECORD}\n\
         fi\n\
         \n\
         # The TPM device group memberships the step added, one group and user per\n\
         # line of its record.\n\
         if [ -f {root}{TPM_GROUP_RECORD} ] ; then\n\
         \x20 while read -r tpm_group tpm_user ; do\n\
         \x20   [ -z \"$tpm_user\" ] || gpasswd -d \"$tpm_user\" \"$tpm_group\" 2>/dev/null || true\n\
         \x20 done < {root}{TPM_GROUP_RECORD}\n\
         \x20 rm -f {root}{TPM_GROUP_RECORD}\n\
         fi\n\
         \n\
         # The classifier tree: the step's own removal, by the step's record and while\n\
         # the tree is there. A tree without the record was installed another way and\n\
         # stays. Last, and its failure held to the end: the tree stays held while\n\
         # minimald or a box has a leaf, and nothing above should be skipped for that.\n\
         classifier_held=\n\
         if [ -f {root}{CLASSIFIER_TREE_RECORD} ] ; then\n\
         \x20 if [ -d {root}{CLASSIFIER_TREE_ROOT} ] ; then\n\
         \x20   bash -s -- --uninstall <<\\{CLASSIFIER_SCRIPT_HEREDOC} || classifier_held=1\n\
         {CLASSIFIER_SCRIPT}\
         {CLASSIFIER_SCRIPT_HEREDOC}\n\
         \x20 fi\n\
         \x20 [ -n \"$classifier_held\" ] || rm -f {root}{CLASSIFIER_TREE_RECORD}\n\
         elif [ -d {root}{CLASSIFIER_TREE_ROOT} ] ; then\n\
         \x20 echo 'note: the classifier tree at {root}{CLASSIFIER_TREE_ROOT} was not installed by min \
         finalize-install and stays; remove it as root with: {root}{CLASSIFIER_PROGRAM_PATH} --uninstall \
         (or the same script from a checkout)' >&2\n\
         fi\n\
         if [ -n \"$classifier_held\" ] ; then\n\
         \x20 echo 'note: the classifier tree at {root}{CLASSIFIER_TREE_ROOT} is still held: stop minimald \
         and its boxes, then run min finalize-install --undo again' >&2\n\
         \x20 exit 1\n\
         fi\n"
    )
}

/// The lines that remove the answerer channel's directories when nothing
/// else is in them: `channel_dir` itself, then its parent when that is
/// named `minimal` — the directory the step's `mkdir -p` made for it.
/// `rmdir` removes only an empty directory, and its failure is tolerated,
/// so a directory holding anything else stays.
fn channel_dir_removal(channel: &str) -> String {
    let channel = std::path::Path::new(channel);
    let mut lines = String::new();
    if let Some(dir) = channel.parent() {
        lines.push_str(&format!(
            "rmdir \"{}\" 2>/dev/null || true\n",
            dir.display()
        ));
        if let Some(parent) = dir
            .parent()
            .filter(|parent| parent.file_name().is_some_and(|name| name == "minimal"))
        {
            lines.push_str(&format!(
                "rmdir \"{}\" 2>/dev/null || true\n",
                parent.display()
            ));
        }
    }
    lines
}

/// The script that removes everything [`macos_command`] installs (NET-122's
/// removal): the box-name service — booted out, its plist, channel socket
/// and app bundle removed ([`macos_service_removal`]), with the program an
/// install from before the bundle left, its channel's directories when
/// empty — then the range unit, booted out and its plist and script
/// removed (a unit that runs the bundle's program has no script, and its
/// program went with the bundle), every alias in its reserved range taken
/// off lo0 (the range is reserved, so this includes one the range program
/// found already there and skipped) unless a VM host daemon is running
/// (its boxes use them; the script names the way to finish with
/// [`MACOS_UNDO_VM_RUNNING_NOTE`]), then the resolver file and its
/// directory when empty. Every step tolerates what is already gone — a
/// job that is not loaded, a file that is not there — so the script succeeds on a host it already cleaned, or on one
/// `min finalize-install` never touched. `channel` is the machine-global
/// channel path the step's plist names.
///
/// The removal ends with the same flush the install step ends with: the
/// resolver's cached answers outlive both the file it read and the answerer
/// they came from, so taking the zone away also drops what the system
/// already resolved through it.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn macos_undo_command(channel: &str) -> String {
    macos_undo_command_under("", channel)
}

/// [`macos_undo_command`] for the host whose `/` is `root`: every absolute
/// path the script names, tools and `channel` included, is `root` followed
/// by that path, so a test gives one temp dir and the script reaches
/// nothing outside it. `root` is empty for the host itself, and the script
/// is then byte for byte the one `--show --script` prints.
#[cfg(any(test, target_os = "macos"))]
fn macos_undo_command_under(root: &str, channel: &str) -> String {
    let aliases = switch::loopback::range_hosts()
        .map(|addr| addr.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "{header}\n\
         # The box-name service: unload it, then remove its plist, its channel\n\
         # socket, its app bundle, and the channel's directories when empty.\n\
         {service}\
         {channel_dirs}\
         \n\
         # The box-name service's log: unload its size cap, then remove the\n\
         # cap's plist and the log's directory.\n\
         (launchctl bootout system/{ANSWERER_LOG_CAP_LABEL} 2>/dev/null || true)\n\
         rm -f {root}{ANSWERER_LOG_CAP_PLIST_PATH}\n\
         rm -rf {root}{MACOS_ANSWERER_LOG_DIR}\n\
         \n\
         # The local range unit: unload it, remove its program and plist, and\n\
         # take the aliases it added to lo0 off, unless a VM is running: its\n\
         # boxes use them, so they stay until the VM stops.\n\
         (launchctl bootout system/{RANGE_UNIT_LABEL} 2>/dev/null || true)\n\
         rm -f {root}{RANGE_PLIST_PATH} {root}{RANGE_PROGRAM_PATH}\n\
         if pgrep -x minvmd >/dev/null 2>&1 ; then\n\
         \x20 echo '{MACOS_UNDO_VM_RUNNING_NOTE}' >&2\n\
         else\n\
         \x20 for addr in {aliases}; do\n\
         \x20   {root}/sbin/ifconfig lo0 -alias \"$addr\" 2>/dev/null || true\n\
         \x20 done\n\
         fi\n\
         \n\
         # The resolver file, and its directory when it is empty.\n\
         rm -f {root}{RESOLVER_FILE}\n\
         rmdir {root}/etc/resolver 2>/dev/null || true\n\
         \n\
         # Reload the resolver: the file and the answerer it named are\n\
         # gone, and what the system cached through them must go too.\n\
         dscacheutil -flushcache 2>/dev/null || true\n\
         killall -HUP mDNSResponder 2>/dev/null || true\n",
        header = script_header(MACOS_UNDO_WHAT, UNDO_SHOWN_BY),
        service = macos_service_removal(root, channel, ""),
        channel_dirs = channel_dir_removal(&format!("{root}{channel}")),
    )
}

/// The script that removes everything [`linux_command`] installs (NET-122's
/// removal): the box-name service — both units disabled and stopped, their
/// files and the program copy removed and the manager reloaded, by the
/// same lines the step's own failure block runs ([`linux_service_removal`])
/// — its channel socket and the program's and channel's directories when
/// empty, then the dedicated link: its DNS configuration reverted and the
/// link deleted, when the host has it. Every step tolerates what is
/// already gone, so the script succeeds on a host it already cleaned, or
/// on one `min finalize-install` never touched. `channel` is the machine-global
/// channel path the step's socket unit names.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn linux_undo_command(channel: &str) -> String {
    linux_undo_command_under("", channel)
}

/// [`linux_undo_command`] for the host whose `/` is `root`: every absolute
/// path the script names, `channel` included, is `root` followed by that
/// path, so a test gives one temp dir and the script reaches nothing
/// outside it. `root` is empty for the host itself, and the script is then
/// byte for byte the one `--show --script` prints. The classifier's own
/// step rides whole in a heredoc to `bash`, which a test stands in for.
#[cfg(any(test, not(target_os = "macos")))]
fn linux_undo_command_under(root: &str, channel: &str) -> String {
    format!(
        "{header}\n\
         # The box-name service: disable and stop it, remove its units and its\n\
         # program copy, then its channel socket and the directories when empty.\n\
         {service}\
         systemctl reset-failed {ANSWERER_SYSTEMD_UNIT}.socket {ANSWERER_SYSTEMD_UNIT}.service \
         2>/dev/null || true\n\
         rmdir \"{root}{ANSWERER_PROGRAM_DIR}\" 2>/dev/null || true\n\
         rm -f \"{root}{channel}\"\n\
         {channel_dirs}\
         \n\
         # The resolver: remove the unit that re-creates the dedicated link at\n\
         # boot, then revert the link's DNS configuration and delete it.\n\
         {boot_unit}\
         if [ -e {root}/sys/class/net/{ZONE_LINK} ] ; then\n\
         \x20 resolvectl revert {ZONE_LINK} 2>/dev/null || true\n\
         \x20 ip link del {ZONE_LINK}\n\
         fi\n\
         {host_items}",
        header = script_header(LINUX_UNDO_WHAT, UNDO_SHOWN_BY),
        service = linux_service_removal(root, ""),
        boot_unit = linux_zone_link_unit_removal(root),
        channel_dirs = channel_dir_removal(&format!("{root}{channel}")),
        host_items = linux_host_items_removal(root),
    )
}

/// The script that removes what `min finalize-install` installs on this host
/// ([`macos_undo_command`] or [`linux_undo_command`]), for the
/// machine-global channel this build's daemons resolve. It reads nothing
/// from a daemon: removal works with nothing running.
#[cfg(target_os = "macos")]
pub(crate) fn undo_command() -> String {
    macos_undo_command(
        &minvmd::net::answerer::resolve_channel_sock()
            .display()
            .to_string(),
    )
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn undo_command() -> String {
    linux_undo_command(
        &minvmd::net::answerer::resolve_channel_sock()
            .display()
            .to_string(),
    )
}

/// The operator an installed launchd plist runs its job as: the
/// `<string>` after its `UserName` key. `None` when the key or its value
/// is not there. Pure over the file's bytes, so the parse is unit-tested
/// on every platform the suite runs on.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn plist_user_name(text: &str) -> Option<&str> {
    let key = text.find("<key>UserName</key>")?;
    let value = text[key..].find("<string>")? + key;
    let end = text[value..].find("</string>")? + value;
    Some(text[value + "<string>".len()..end].trim())
}

/// The operator an installed systemd service unit runs as: the value of
/// its first `User=` line. `None` when there is none. Pure, like
/// [`plist_user_name`].
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn service_user(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.trim_start().strip_prefix("User="))
        .map(str::trim)
}

/// The refusal `min finalize-install` prints before it runs anything, when the
/// box-name service this host already has is another user's: `unit_text`
/// is the installed unit that names the operator (the plist on macOS, the
/// service unit on Linux), `None` when there is none, and `me` the user
/// the script would install the service as. `None` — nothing to refuse —
/// when no unit is installed, when it names no operator, or when it names
/// `me`. Pure, so the decision is unit-tested without a root-owned path.
pub(crate) fn other_operator_refusal(
    unit_text: Option<&str>,
    operator_of: fn(&str) -> Option<&str>,
    me: &str,
) -> Option<String> {
    let text = unit_text?;
    // A unit that admits a group is a shared service, everyone's the
    // group admits: nothing of another user's to replace.
    if unit_admit_group(text).is_some() {
        return None;
    }
    let installed = operator_of(text)?;
    (!installed.is_empty() && installed != me).then(|| {
        format!(
            "Minimal's DNS service on this machine is installed for the user {installed}; \
             setting it up as {me} would replace their service, so nothing was run. Once \
             {installed} removes it with `min finalize-install --undo`, `min \
             finalize-install` sets it up for {me}"
        )
    })
}

/// Why `--undo` refuses on this host, when it does: the installed answerer
/// unit is a shared service's (it admits a group), so the package that
/// installed it is what removes it, with its account and receipt; the
/// removal script would take the service from everyone the group admits
/// and leave the rest of the package behind. `None` when no unit is
/// installed or it is one operator's.
pub(crate) fn shared_service_undo_refusal_on_this_host() -> Option<String> {
    #[cfg(target_os = "macos")]
    let path = ANSWERER_PLIST_PATH;
    #[cfg(not(target_os = "macos"))]
    let path = ANSWERER_UNIT_SERVICE_PATH;
    match read_installed_unit(path) {
        UnitRead::Absent => None,
        UnitRead::Text(text) => shared_service_undo_refusal(&text),
        UnitRead::Unreadable(why) => Some(unreadable_unit_refusal(&why)),
    }
}

/// [`shared_service_undo_refusal_on_this_host`] over a unit's text. Pure.
pub(crate) fn shared_service_undo_refusal(unit_text: &str) -> Option<String> {
    let group = unit_admit_group(unit_text)?;
    Some(format!(
        "Minimal's DNS service on this machine is the one installed for the members of \
         the group {group}, by the minimal package; `--undo` would remove it for all of \
         them and leave the rest of the package, so nothing was run. \
         {SHARED_SERVICE_REMEDY}"
    ))
}

/// [`other_operator_refusal`] over this host's installed answerer unit and
/// the operator this CLI runs as.
pub(crate) fn other_operator_refusal_on_this_host() -> Option<String> {
    #[cfg(target_os = "macos")]
    let (path, operator_of): (&str, fn(&str) -> Option<&str>) =
        (ANSWERER_PLIST_PATH, plist_user_name);
    #[cfg(not(target_os = "macos"))]
    let (path, operator_of): (&str, fn(&str) -> Option<&str>) =
        (ANSWERER_UNIT_SERVICE_PATH, service_user);
    match read_installed_unit(path) {
        UnitRead::Absent => other_operator_refusal(None, operator_of, &operator_name()),
        UnitRead::Text(text) => other_operator_refusal(Some(&text), operator_of, &operator_name()),
        UnitRead::Unreadable(why) => Some(unreadable_unit_refusal(&why)),
    }
}

/// The command [`command`] renders for this host with the answerer step
/// carried, from the same reads `min finalize-install` makes — so a
/// test can run the exact privileged command without starting a daemon.
/// An error when the step cannot be carried (no `minzoned` beside this
/// `min` or on `PATH`, or a path the command cannot quote): a test must
/// not pass on a command without the service in it. Debug builds only,
/// where the identity check offers every source (see
/// [`answerer_source_identity`]).
#[cfg(debug_assertions)]
pub(crate) async fn answerer_command_for_this_host() -> anyhow::Result<String> {
    let step = read_answerer_step().await;
    let install = match &step {
        AnswererStep::SourceVerified { source, .. } => answerer_install(source),
        _ => None,
    }
    .ok_or_else(|| anyhow::anyhow!("the answerer service step cannot be carried: {step:?}"))?;
    Ok(command(
        minvmd::net::answerer::DEFAULT_ANSWERER_PORT,
        Some(&install),
    ))
}

/// The answerer service's own state as an advisory fact, beside the
/// range's. Every state but the first two is a fact the user has no other
/// way to see; `carried` is whether the step this item names carries the
/// service step, and only then does the fact say it installs or
/// reinstalls it — a step rendered without the service must never claim
/// it.
fn answerer_fact(answerer: &AnswererStep, carried: bool) -> Option<String> {
    let remedy = |verb: &str| {
        if carried {
            format!("; this step {verb}")
        } else {
            String::new()
        }
    };
    match answerer {
        AnswererStep::Installed => None,
        AnswererStep::Absent => Some(format!(
            "Minimal's DNS service is not installed, so box names answer \
             only while a box is running{}",
            remedy("installs it")
        )),
        AnswererStep::CustodyFailed { failed_check } => Some(format!(
            "the installed DNS service fails a safety check: {failed_check}{}",
            remedy("reinstalls it")
        )),
        AnswererStep::ProtocolMismatch {
            installed: None,
            daemon,
        } => Some(format!(
            "the installed DNS service does not speak this daemon's \
             protocol {daemon}{}",
            remedy("reinstalls it from this machine's own copy")
        )),
        AnswererStep::ProtocolMismatch {
            installed: Some(installed),
            daemon,
        } => Some(format!(
            "the installed DNS service speaks protocol {installed}, not \
             this daemon's {daemon}{}",
            remedy("reinstalls it from this machine's own copy")
        )),
        AnswererStep::CopyDiffers => Some(format!(
            "the installed DNS service runs a different {ANSWERER_PROGRAM_NAME} than the one \
             this version of Minimal ships{}",
            remedy("replaces it with this machine's own copy")
        )),
        AnswererStep::NotRunning => Some(format!(
            "Minimal's DNS service is installed but not running{}",
            remedy("reinstalls it from this machine's own copy")
        )),
        // The refusal itself is said beside this one (see [`advisory_at`]):
        // what the host is missing is still a fact, and the service state
        // underneath the refusal is the one the detection read.
        AnswererStep::SourceVerified { service, .. }
        | AnswererStep::SourceRefused { service, .. }
        | AnswererStep::SourceUnavailable { service, .. } => answerer_fact(service, carried),
    }
}

/// The advisory `min finalize-install` renders, as a function of the hook state, the
/// daemon's interim verdict, whether the reserved local range read present
/// on this host's own loopback, the range step and the answerer step this
/// host's detection read beside the hook, and whether anything blocks the
/// command (NET-122, NET-123). Pure.
///
/// `None` — nothing to say — when the hook already routes the zone to this
/// answerer, the daemon did not publish at the interim, the range read
/// present on this host's own loopback, the range step holds custody, the
/// answerer service is installed and speaks this daemon's channel
/// protocol, *and* nothing blocks the command. Otherwise the advisory says
/// what is missing and names the exact command. The interim re-surfaces
/// the advisory even when the hook routes (NET-123: "re-surface the
/// advisory of NET-122"): a session on the interim is a fact the user has
/// no other way to see. The interim fact names the step that ends it —
/// installing the range on the host — and whose job that step is is the
/// platform's: on macOS the same advisory command does it
/// ([`COMMAND_RESERVES_THE_RANGE`]'s platform — [`macos_command`]'s one
/// root script installs the range unit beside the resolver file it
/// writes), so the fact says this step installs the range and
/// ends the interim; on Linux the whole `127/8` is local to `lo`, no
/// install is needed, and the fact names the range as what is missing
/// and stops there.
///
/// `answerer` is the box-zone answerer service's step (see
/// [`AnswererStep`]) — NET-122's host service, installed by the same
/// privileged step the command carries. Its holding is part of the quiet
/// arm, so the advisory re-surfaces until the service exists and again
/// the moment the installed copy falls behind this daemon's channel
/// protocol: an upgrade that changes the wire re-runs the step and
/// re-copies the program. The Absent fact says what the service is for —
/// the zone answers only while a session's daemon holds it, and this
/// step installs the one service that answers between sessions
/// and across them — and the CustodyFailed and ProtocolMismatch facts
/// name their check and their versions the way the range's do. Either way
/// the command the advisory names is the whole of the host's missing
/// configuration: the script's header says what it does — on macOS "configure
/// the host's resolver, reserve the local range, and install the
/// Minimal box-name service (DNS and addresses for boxes)", on Linux
/// "configure the host's resolver and install the Minimal box-name service
/// (DNS and addresses for boxes)" — and nothing the note
/// asks for stands beside that command unprovided. String assembly only.
///
/// `range_step` is what the detection read beside the hook: the range
/// unit's state and custody where the host's OS installs one, the no-step
/// state where none is needed (see [`read_range_step`]). Its custody is
/// part of the quiet arm — NET-123 stops the advisory re-surfacing for the
/// range "once the probe reads present and custody holds", and custody
/// holding is [`RangeStep::custody_holds`]: a probe that reads present over
/// a unit whose files are not root's, or whose plist points at another
/// program, is a range the next boot does not re-apply, so the advisory
/// says the check that failed and names the command that reinstalls both
/// files. A unit whose files read absent on a probe that reads present —
/// the aliases without the boot step behind them — is said too, for the
/// same reason: the range would not survive the next boot.
///
/// `range_present` is this host's own read of the range — the one read the
/// live-surface verdict shares with this advisory (see
/// [`session_advisory_at`]) — and not the daemon's interim flag, which on a
/// VM-backed host reads the guest's loopback and always says present, so a
/// daemon's `false` cannot vouch for the host whose names the verdict
/// decides. A read that says absent keeps the advisory from falling quiet
/// on a hook that routes — the very state whose verdict names the proxy for
/// exactly that missing range — and adds the fact saying so. `None`, no
/// read made, claims nothing: the advisory stays quiet where it did, the
/// one start that reaches its quiet arm without a read being a reply whose
/// answerer is not bound, where no verdict prints beside it to disagree.
///
/// `blocker` names why the command would do nothing on this host — a host
/// whose lookups never reach the resolver the command configures — in which
/// case the advisory says that instead of naming a command: NET-122's
/// "exact command" is only ever one that works, and printing a dead one
/// would take a privilege prompt in exchange for configuration no host
/// process would ever consult. That holds on a hook that routes too: the
/// bypass leaves the configured hook as dead as an unconfigured one, so
/// the blocker is still said (and is then the whole of the note, no fact
/// being missing — a hook that routes is not a fact the note can lean on).
///
/// `min finalize-install` renders the verdict itself (its names item);
/// this is the note-and-script form the table tests assert it through.
#[cfg(test)]
pub(crate) fn advisory_at(
    hook: &Hook,
    port: u16,
    interim: bool,
    range_present: Option<bool>,
    range_step: &RangeStep,
    answerer: &AnswererStep,
    blocker: Option<&str>,
) -> Option<String> {
    match names_verdict_at(
        hook,
        port,
        interim,
        range_present,
        range_step,
        answerer,
        blocker,
    ) {
        NamesVerdict::Done => None,
        NamesVerdict::Blocked { note } => Some(note),
        NamesVerdict::Missing { facts, install } => {
            // The note's facts, then the script itself: the sentence that
            // says what the script does is the first comment of its header,
            // so the script `min finalize-install --show --script` prints carries it too.
            let command = command(port, install.as_ref());
            let facts = facts.join("; ");
            Some(format!("note: {facts}.\n{command}"))
        }
    }
}

/// The names item's state on this host, as [`advisory_at`] decides it: done
/// (the hook routes, the range and the service hold), missing (the facts
/// that say what is missing, and the service step's inputs when the step
/// is carried), or blocked by a host fact no script changes (the note that
/// says so, with no script to name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NamesVerdict {
    /// Nothing to do: `*.{ZONE}` resolves natively on this host.
    Done,
    /// The names step is wanted: `facts` says what is missing, `install`
    /// the service step's inputs when the step is carried.
    Missing {
        /// What is missing, one short line each, in the order the note
        /// says it (no trailing periods).
        facts: Vec<String>,
        /// The answerer step's inputs, when the command carries it.
        install: Option<AnswererInstall>,
    },
    /// A host fact no script changes blocks every names script.
    Blocked {
        /// The full note, `note: …`.
        note: String,
    },
}

/// The names item's fact for a Linux host whose hook routes now but has
/// no boot unit to re-apply it.
pub(crate) const BOOT_UNIT_MISSING: &str =
    "box names stop resolving after a restart until `min finalize-install` runs again";

/// [`advisory_at`]'s decision, before it is rendered: see [`NamesVerdict`].
pub(crate) fn names_verdict_at(
    hook: &Hook,
    port: u16,
    interim: bool,
    range_present: Option<bool>,
    range_step: &RangeStep,
    answerer: &AnswererStep,
    blocker: Option<&str>,
) -> NamesVerdict {
    // A hook routing this answerer's port is configured, but only on a
    // host whose lookups reach the resolver it points at. A blocker says
    // they do not, so it outranks the quiet arm: staying silent there
    // would tell the user their resolver is set up while no host process's
    // lookup consults it, and `*.{ZONE}` would not resolve — NET-122's
    // WHILE clause is about the resolver that works, not the one whose
    // configuration is on paper. The range beside them is the host's own
    // read, the verdict's read — and custody is the second half of the
    // range's own quiet condition (NET-123), so a unit whose files are not
    // root's does not let the note fall quiet on a probe that reads
    // present: that is a range the next boot does not re-apply, not a
    // host whose missing configuration has nothing left to name. The
    // answerer service is the same half of its own condition (NET-122's
    // host service): a host without it is one whose zone answers only
    // while a session holds it, which is a fact the note says, not one
    // it hides.
    // The Linux hook lives in `/run` and on a dummy link, so a hook that
    // routes now with no boot unit behind it stops routing at the next
    // restart: that is a missing part of the item too.
    if hook.routes(port)
        && !interim
        && !matches!(range_present, Some(false))
        && blocker.is_none()
        && range_step.custody_holds()
        && answerer.holds()
        && !hook.boot_unit_missing(port)
    {
        return NamesVerdict::Done;
    }
    let mut facts = Vec::new();
    if interim {
        // The interim ends when the range is installed on the host, and
        // whose job that install is is the platform's: on macOS the same
        // advisory command installs the range unit (design §7.1 folds the
        // privileged step into the one root script the note names), so the
        // fact says this step adds the box IPs and ends the interim; on
        // Linux the whole `127/8` is local to `lo` and the fact names the
        // range as what is missing and stops there — there is no step the
        // command could claim to run.
        let installs_the_range = if range_step.state == RangeStepState::NotNeeded {
            ""
        } else {
            "; this step adds them and ends the interim"
        };
        facts.push(format!(
            "this session publishes at the shared 127.0.0.1 interim: the \
             loopback IPs boxes use ({}) are not on this \
             machine's loopback{installs_the_range}",
            range_text()
        ));
    } else if matches!(range_present, Some(false)) {
        // The same missing range without the interim behind it: the daemon
        // published this session from the range — its flag says no interim —
        // so the names that resolve answer with addresses from a range this
        // host's loopback does not carry, and the host cannot reach them.
        // The verdict says the proxy for exactly this fact (NET-018); the
        // advisory says the fact.
        facts.push(format!(
            "the loopback IPs boxes use ({}) are not on this \
             machine's loopback, so this session's box names resolve to \
             addresses this machine cannot reach",
            range_text()
        ));
    }
    if !range_step.custody_holds() {
        // The range step's own state, beside the probe's. A failed custody
        // check is said whenever it reads, over an interim or a missing
        // range or neither: it is the one fact that says *which* step of
        // the unit is not root's, and this step is the one that
        // reinstalls both files. An absent unit is said only when no other
        // fact already names the range as missing — under the interim, or
        // on a probe that reads absent, the missing range is the fact and
        // the command already ends it.
        match range_step.state {
            RangeStepState::CustodyFailed => {
                let check = range_step
                    .failed_check
                    .as_deref()
                    .unwrap_or("its state could not be read");
                facts.push(format!(
                    "the boot-time setup that adds the loopback IPs boxes \
                     use ({}) fails a safety check: {check}",
                    range_text()
                ));
            }
            // Said beside whatever else is missing: the range is on the
            // loopback, so no other fact names it, and this step is what
            // replaces the program that applied the mask.
            RangeStepState::WrongMask => {
                facts.push(format!(
                    "the loopback IPs boxes use ({}) have the wrong network \
                     mask, which can slow name lookups on this machine",
                    range_text()
                ));
            }
            RangeStepState::Absent if !interim && !matches!(range_present, Some(false)) => {
                facts.push(format!(
                    "the loopback IPs boxes use ({}) are not \
                     re-added at boot",
                    range_text()
                ));
            }
            _ => {}
        }
    }
    // The step's inputs, when the advisory verified and pinned the copy
    // source: only then does the command carry the step. Every other state
    // of a step the host still needs is said, never silently dropped.
    let install = match answerer {
        AnswererStep::SourceVerified { source, .. } => answerer_install(source),
        _ => None,
    };
    if !answerer.holds() && install.is_none() {
        facts.push(match answerer {
            // The identity check refused the copy source: the reason names
            // the check that failed.
            AnswererStep::SourceRefused { reason, .. } => format!(
                "this machine's DNS service program {ANSWERER_PROGRAM_NAME} failed the \
                 check Minimal runs before copying it ({reason}), so this step leaves \
                 the DNS service out"
            ),
            AnswererStep::SourceUnavailable { reason, .. } => format!(
                "{reason}; the DNS service install is unavailable, so this \
                 step leaves it out"
            ),
            AnswererStep::SourceVerified { .. } => "a path the DNS service step would \
                 carry holds a quote, `$`, a backtick, a backslash or a line break, which the \
                 privileged command cannot quote safely, so this step leaves the \
                 DNS service out"
                .to_string(),
            // A state no source verdict was folded into: nothing vouches for
            // the bytes the step would copy, so it is not carried.
            _ => format!(
                "this machine's DNS service program {ANSWERER_PROGRAM_NAME} was not \
                 verified, so this step leaves the DNS service out"
            ),
        });
    }
    if let Some(fact) = answerer_fact(answerer, install.is_some()) {
        facts.push(fact);
    }
    if !hook.routes(port) {
        facts.push(format!(
            "*.{ZONE} does not resolve in browsers or other programs on \
             this machine"
        ));
    } else if hook.boot_unit_missing(port) {
        // Said only while the hook routes: a hook that does not route is
        // already the fact above, and the step installs both.
        facts.push(BOOT_UNIT_MISSING.to_string());
    }
    match blocker {
        // The note is built from the parts that are there. A blocker can be
        // the whole of it — the hook routes, so no fact is missing — and a
        // missing fact must not print as a dangling `; ` after the colon.
        Some(blocker) if facts.is_empty() => NamesVerdict::Blocked {
            note: format!("note: {blocker}."),
        },
        Some(blocker) => NamesVerdict::Blocked {
            note: format!("note: {}; {blocker}.", facts.join("; ")),
        },
        None => NamesVerdict::Missing { facts, install },
    }
}

/// The advisory to print at this session's start, given what the daemon
/// reported on its create response and a detection the caller already read
/// — the session-start path's form, so the advisory and the live-surface
/// verdict printed below it share one read of this host's resolver state
/// and cannot disagree about it.
///
/// `zone_answerer_port` is `None` while the daemon is still bringing its
/// answerer up (or from a daemon predating the field, which the create's
/// version gate already refuses); there is then no port to point a command
/// at, so the advisory stays quiet rather than naming a command that
/// cannot work. `interim_loopback` is the daemon's NET-123 verdict: its
/// session-start bind probe found the reserved range absent and it
/// published this session at the 127.0.0.1 interim. `range_present` is
/// *this* host's own read of the same range — the read the surface verdict
/// the same start decides, passed back here so both lines draw the one
/// fact from the one probe: the daemon's interim flag is not that fact on
/// a VM-backed host, where it reads the guest's loopback and always says
/// present, and a host whose own loopback lacks the range is one the
/// verdict calls the proxy, so the advisory must say the range is what is
/// missing there instead of going quiet. `None`, no read made, claims
/// nothing (see [`advisory_at`]). On a host whose `/etc/resolv.conf`
/// bypasses systemd-resolved's stub *and* whose `hosts:` lookups do not
/// consult `nss-resolve`, the advisory says so and names no command (see
/// [`session_detection`]): none would reach host lookups there.
///
/// `answerer` is this host's answerer service step
/// ([`read_answerer_step`]), read beside the detection: the advisory
/// re-surfaces until the service is installed and speaks this daemon's
/// channel protocol (see [`advisory_at`]).
///
/// `min finalize-install` prints its note to stderr and runs (or, with
/// `--show --script`, prints) its script; a session start prints none of it.
#[cfg(test)]
pub(crate) fn session_advisory_at(
    detection: &(Hook, Option<String>, RangeStep),
    zone_answerer_port: Option<u16>,
    interim_loopback: bool,
    range_present: Option<bool>,
    answerer: &AnswererStep,
) -> Option<String> {
    let port = zone_answerer_port?;
    let (hook, blocker, range_step) = detection;
    advisory_at(
        hook,
        port,
        interim_loopback,
        range_present,
        range_step,
        answerer,
        blocker.as_deref(),
    )
}

/// The surface a `*.{ZONE}` name resolves through on this host, as the two
/// verbs that can print it report it (NET-018). [`LiveSurface::Native`] is
/// native DNS: the host's own resolver answers the zone from the daemon's
/// answerer, no proxy settings involved. [`LiveSurface::Proxy`] is the
/// hostname proxy: names resolve only through the listener an
/// `HTTP(S)_PROXY` export points at.
///
/// It lives here, beside the detection and the advisory, because the
/// verdict is the *host's* — the one place it can be computed is the host
/// the names resolve on — so `min session activate` and `min ls` both
/// print from the one function that reads it and cannot disagree about
/// one host. T65's verbs inherit it unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveSurface {
    /// Native DNS: the host resolver answers `*.{ZONE}` from the answerer.
    Native,
    /// The hostname proxy: names resolve only through it.
    Proxy,
    /// The hostname proxy, with the named cause for its *not serving* —
    /// the terminal publish outcome the VM host daemon reports (T93): the
    /// port another process on the host holds, or the redraws that ran
    /// out — or that its publish is unconfirmed (the VM is up, the publish
    /// is not one the host saw land). Carries its own port because the
    /// status that reported it named the port the failure is about, which
    /// is not the serving port a reply's discovery field would carry — and
    /// names the cause because "not serving" alone does not tell a user
    /// which thing to free.
    ProxyNotServing { port: u16, cause: ProxyDownCause },
}

/// Design §7.1's supersession condition, as the three facts it is: this
/// host's resolver hook routes [`ZONE`] to the answerer on `answerer_port`
/// — with no [`stub_bypass_blocker`], because on a host whose lookups
/// bypass the resolver a routing-domain hook configures, the hook is
/// configuration no host process consults — the daemon's box-zone answerer
/// is bound in its own namespace, and the reserved local range whose
/// addresses the boxes publish from is present on this host's loopback.
/// Native DNS is live only when all three hold; any one of them missing
/// and the hostname proxy is the only surface that answers a box name.
/// Pure, so the table is unit-testable on every platform the suite runs
/// on, whatever that host's own files say.
pub(crate) fn native_surface_at(
    hook: &Hook,
    answerer_port: u16,
    answerer_bound: bool,
    range_present: bool,
    blocker: Option<&str>,
) -> bool {
    answerer_bound && hook.routes(answerer_port) && range_present && blocker.is_none()
}

/// The verdict [`live_name_surface_at`] decides, with the range fact of the
/// host's own read carried back beside it — the form `min session activate`
/// logs at session start (NET-018's host-side record): the daemon's line can
/// name only the answerer *it* binds, so the surface a host's names actually
/// resolve through is the host's to record, logged where the host read it.
/// [`Self::range_present`] is `None` when the two cheap facts settled the
/// proxy without a probe — the honest record: a range never read is not a
/// range reported present or absent.
pub(crate) struct LiveSurfaceVerdict {
    /// Which surface the three facts decided is live.
    pub surface: LiveSurface,
    /// Whether the reserved range read present on this host's loopback,
    /// when the verdict read it.
    pub range_present: Option<bool>,
}

/// The live surface for the facts one reply carries, from a detection the
/// caller already read, with the range fact of the host's own read beside
/// the verdict — `min session activate`'s form: the session start reads
/// this host's resolver state once (see [`session_advisory_at`]) and
/// decides the advisory, this verdict, and the log that records it from
/// that one read, carrying [`LiveSurfaceVerdict::range_present`] back to
/// the advisory so the two lines draw the range from the one probe and
/// cannot disagree about the host whose loopback it read.
///
/// `None` — nothing to print — when the daemon's answerer is not bound in
/// its own namespace (`answerer_bound` false, or the reply carrying no
/// port): there is then no native surface to name, the proxy is the only
/// surface and the port lines and the advisory already tell its story, and
/// — the same read — a daemon old enough to predate the field is not
/// evidence its answerer serves, so silence is the arm that cannot
/// misreport (see the field's doc in `minimald-rpc`). Otherwise the
/// verdict is the three facts': native when they all hold, the proxy when
/// any one of them does not.
///
/// The published-range fact is read last, and only behind the two cheap
/// ones: a host whose resolver does not route the zone to the answerer —
/// or one whose lookups bypass the resolver a hook would configure —
/// cannot read native whatever the range says, so it pays no bind probe.
pub(crate) async fn live_name_surface_with_range_at(
    detection: &(Hook, Option<String>, RangeStep),
    zone_answerer_port: Option<u16>,
    answerer_bound: bool,
) -> Option<LiveSurfaceVerdict> {
    let port = zone_answerer_port?;
    if !answerer_bound {
        return None;
    }
    let (hook, blocker, _) = detection;
    // The two cheap facts first: a host whose resolver does not route the
    // zone to the answerer — or one whose lookups bypass the resolver a
    // hook would configure — cannot read native whatever the range says,
    // so it settles on the proxy without paying the bind probe below.
    if !hook.routes(port) || blocker.is_some() {
        return Some(LiveSurfaceVerdict {
            surface: LiveSurface::Proxy,
            range_present: None,
        });
    }
    let range_present = range_present_on_host().await;
    Some(LiveSurfaceVerdict {
        surface: if native_surface_at(hook, port, true, range_present, blocker.as_deref()) {
            LiveSurface::Native
        } else {
            LiveSurface::Proxy
        },
        range_present: Some(range_present),
    })
}

/// [`live_name_surface_with_range_at`] as the printed verdict alone — the
/// form `min ls` reads and the table tests assert: just the surface, the
/// facts it was decided from staying where the caller that holds them (the
/// detection, the reply) can log them.
pub(crate) async fn live_name_surface_at(
    detection: &(Hook, Option<String>, RangeStep),
    zone_answerer_port: Option<u16>,
    answerer_bound: bool,
) -> Option<LiveSurface> {
    live_name_surface_with_range_at(detection, zone_answerer_port, answerer_bound)
        .await
        .map(|verdict| verdict.surface)
}

/// [`live_name_surface_at`] with the detection this verb reads itself —
/// `min ls`'s form, one verdict per VM the list spans: the list has no
/// session-start advisory to share a read with, so the same bounded,
/// read-only detection runs here — at [`ls_detection`]'s
/// [`LIST_RESOLVECTL_BOUND`], the list's deadline, not the session
/// start's, because the list is the most frequently-invoked verb and its
/// read must stay a status read — and only when some VM's daemon reports
/// its answerer bound (the cheap half each reply carries). The answerer
/// is bound on every current daemon, so this read is not one only rare
/// hosts pay: `cmd_ls` runs it in the modes that print the verdict alone,
/// which is where the read belongs.
///
/// The list spans every VM on the host (NET-057), and the verdict is the
/// VM's, not the host's alone: each VM's daemon publishes its answerer on
/// a host port of its own (NET-059), so the host's resolver hook routes
/// the zone to one VM's answerer and a sibling VM's names answer through
/// its proxy. One detection read decides every VM's verdict — the pair of
/// queries it runs is paid once for the whole list, never once per VM,
/// and at most one VM's verdict reaches the bind probe behind the two
/// cheap facts — so a wedged systemd-resolved costs the list the same one
/// second however many VMs it lists. A VM whose daemon reports no bound
/// answerer contributes `None`, the arm that cannot misreport (see the
/// field's doc in `minimald-rpc`).
pub(crate) async fn live_name_surfaces(
    vms: impl Iterator<Item = (Option<u16>, bool)>,
) -> Vec<Option<LiveSurface>> {
    let vms: Vec<(Option<u16>, bool)> = vms.collect();
    let any_bound = vms.iter().any(|(port, bound)| port.is_some() && *bound);
    let detection = if any_bound {
        Some(ls_detection().await)
    } else {
        None
    };
    let mut surfaces = Vec::with_capacity(vms.len());
    for (port, bound) in vms {
        let surface = match &detection {
            Some(detection) => live_name_surface_at(detection, port, bound).await,
            None => None,
        };
        surfaces.push(surface);
    }
    surfaces
}

/// The host answerer's state as the two verbs consume it on a VM-backed
/// host (NET-138): the port the VM host daemon's status read reported, the
/// liveness proof this CLI ran itself against that port, and the machine
/// fact that says this VM's names are not answered on the host at all.
///
/// The status read says *where to look and who holds the port*; the query
/// proves the answerer is live — the pair the directive's condition (b)
/// names, and the reason [`Self::answerer_bound`] is this CLI's own read
/// and not the status's word: a holder that has since died still reports
/// itself held, so the verdict pays one bounded query before it says
/// native. [`Self::port`] is `None` while the acquisition loop has not run
/// its first pass — the pre-acquisition state, which the verbs treat as
/// "nothing to say yet" rather than a verdict, exactly as a daemon still
/// bringing its answerer up is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostAnswererRead {
    /// The port the VM host daemon reported, when its acquisition loop has
    /// decided one.
    pub port: Option<u16>,
    /// Whether this CLI's own A query for [`minvmd::net::answerer::HOST_NAME`]
    /// answered 127.0.0.1 from that port — the answerer-live proof.
    pub answerer_bound: bool,
    /// Whether the port is held by a process no zone-answerer channel
    /// reaches: this VM's table is not in any daemon's answers, so this
    /// VM's names are not answered on the host and the proxy is the
    /// surface. The liveness query is not run in this arm — the status
    /// already says the port is no daemon's answerer, so a reply from it
    /// would be some other process's behaviour, not this zone's.
    pub held_no_channel: bool,
    /// The terminal hostname-proxy publish outcome the VM host daemon
    /// reported (T93): the port the failure is about and its named cause —
    /// another process on the host holds the port, or the redraws ran out.
    /// Rides the read from the reply's `proxy_down` sibling in every state,
    /// because the proxy's publish outcome is a fact about the proxy, not a
    /// state of the answerer: a reply may carry both an answerer verdict
    /// and a proxy cause, and the reads the verdict earns still run. The
    /// old daemon's substituting state carries its cause in the state
    /// itself; that arm reads it from there.
    pub proxy_down: Option<(u16, ProxyDownCause)>,
}

/// [`HostAnswererRead`] from the reply the VM host daemon's control
/// socket answered: the answerer's own state — `Holder` and `Registered`
/// and `ManagerHeld` name their port and earn the one bounded liveness
/// query that proves it answers; `PortHeldNoChannel` names its port with
/// no query to run; `Starting` claims nothing — with the proxy's publish
/// outcome, when the reply carries one, riding beside it as the sibling
/// it now is. An old daemon's substituting `ProxyNotServing` state still
/// reads as the old arm did: the cause rides the read, the answerer
/// claims nothing, and the CLI keeps that mapping for the daemons that
/// still send it.
pub(crate) async fn host_answerer_read(reply: AnswererStatusReply) -> HostAnswererRead {
    host_answerer_read_probing(reply, answerer_bound_at).await
}

/// [`host_answerer_read`] with the liveness query passed in: `probe` is
/// called at most once, with the port of an arm that earns the query, and
/// its answer is [`HostAnswererRead::answerer_bound`]. The verbs pass
/// [`answerer_bound_at`]; a unit test passes its own answer, so a zone
/// answerer some other daemon on the machine holds at the reply's port
/// cannot decide the test's read.
async fn host_answerer_read_probing<P, F>(reply: AnswererStatusReply, probe: P) -> HostAnswererRead
where
    P: FnOnce(u16) -> F,
    F: std::future::Future<Output = bool>,
{
    let proxy_down = reply
        .proxy_down
        .as_ref()
        .map(|down| (down.port, down.cause.clone()));
    match reply.answerer {
        ZoneAnswererStatus::Starting => HostAnswererRead {
            port: None,
            answerer_bound: false,
            held_no_channel: false,
            // The pre-acquisition answerer and a proxy cause are two
            // facts about two services: a daemon too early in its boot to
            // have an answerer verdict may still have a proxy verdict,
            // so the sibling rides even here rather than being dropped.
            proxy_down,
        },
        ZoneAnswererStatus::PortHeldNoChannel { port } => HostAnswererRead {
            port: Some(port),
            answerer_bound: false,
            held_no_channel: true,
            proxy_down,
        },
        ZoneAnswererStatus::Holder { port }
        | ZoneAnswererStatus::Registered { port }
        | ZoneAnswererStatus::ManagerHeld { port } => HostAnswererRead {
            port: Some(port),
            answerer_bound: probe(port).await,
            held_no_channel: false,
            proxy_down,
        },
        ZoneAnswererStatus::ProxyNotServing { port, cause } => HostAnswererRead {
            port: None,
            answerer_bound: false,
            held_no_channel: false,
            // The old daemon's substituting shape carries the cause in
            // the state itself and no sibling; a newer daemon sends the
            // answerer's own state beside the sibling, so this arm —
            // which names no answerer fact — takes the cause from
            // wherever the reply put it, the sibling first.
            proxy_down: proxy_down.or(Some((port, cause))),
        },
    }
}

/// The liveness proof behind `answerer_bound` on a VM-backed host: this
/// CLI's own bounded A query for the host's row —
/// [`minvmd::net::answerer::HOST_NAME`], the name the answerer itself holds
/// at 127.0.0.1 (NET-003's host half) — expecting the answer 127.0.0.1, in
/// the same wire codec the answerer answers with, so the question and the
/// answer agree by construction instead of by copy. `false` on anything
/// else — no reply inside the window, a reply that does not decode, or one
/// answering any other name or address — because every verb reading this
/// may not say native without the proof.
///
/// One UDP datagram to the machine's own loopback, under
/// [`ANSWERER_PROBE_BOUND`]: a status read, paid only on a VM-backed host
/// whose status read named a holder, so `min ls` stays the status read it
/// is. Blocking, so on a blocking thread; a task that panics or is lost
/// reads as not bound.
pub(crate) async fn answerer_bound_at(port: u16) -> bool {
    tokio::task::spawn_blocking(move || answerer_bound_blocking(port))
        .await
        .unwrap_or_else(|join| {
            tracing::warn!(
                error = %join,
                "the answerer liveness query did not run; treating the \
                 answerer as not bound"
            );
            false
        })
}

/// The bound on the answerer liveness query's reply window: generous for a
/// loopback datagram — the answerer answers in well under the round trip —
/// and short enough that a wedged holder costs the verb a fraction of its
/// own detection budget ([`LIST_RESOLVECTL_BOUND`], the tighter of the two
/// the verbs read under), never a wait of its own.
const ANSWERER_PROBE_BOUND: Duration = Duration::from_millis(250);

/// [`answerer_bound_at`]'s blocking half: one query datagram out, one
/// bounded reply window, the answer decoded and judged.
#[expect(
    clippy::indexing_slicing,
    reason = "recv_from's length is bounded by the buffer it filled, so the \
              slice is the reply and no more"
)]
fn answerer_bound_blocking(port: u16) -> bool {
    let Ok(socket) = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)) else {
        return false;
    };
    if socket.set_read_timeout(Some(ANSWERER_PROBE_BOUND)).is_err() {
        return false;
    }
    let query = host_row_query();
    if socket
        .send_to(&query, (std::net::Ipv4Addr::LOCALHOST, port))
        .is_err()
    {
        return false;
    }
    let mut buf = vec![0u8; MAX_ANSWERER_DATAGRAM];
    match socket.recv_from(&mut buf) {
        Ok((len, _)) => Message::from_vec(&buf[..len])
            .map(|reply| reply_answers_host_row(&reply))
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// The largest reply the liveness query reads: the answer it wants is one A
/// record, and a reply that does not fit here is not one it would accept
/// either — larger than the classic minimal UDP datagram, so no real
/// single-record answer is lost to it.
const MAX_ANSWERER_DATAGRAM: usize = 512;

/// The A query for the host's row, on the wire: the same scaffolding the
/// answerer's own tests drive, so the query proves the same wire the
/// answers are given by.
fn host_row_query() -> Vec<u8> {
    let name = Name::from_utf8(minvmd::net::answerer::HOST_NAME).expect("the host row name parses");
    let mut query = Message::query();
    query.add_query(Query::query(name, RecordType::A));
    query.to_vec().expect("the liveness query encodes")
}

/// Whether `reply` is the proof the query was after: NoError, answering
/// the host's row with 127.0.0.1. Anything else — a negative response, a
/// different name, a different address — is not a live answerer, whatever
/// the status said.
fn reply_answers_host_row(reply: &Message) -> bool {
    reply.metadata.response_code == ResponseCode::NoError
        && reply.answers.iter().any(|record| {
            record.record_type() == RecordType::A
                && matches!(
                    &record.data,
                    RData::A(A(address)) if *address == std::net::Ipv4Addr::LOCALHOST
                )
        })
}

/// `min ls`'s DNS SERVICE line from a control socket's status read
/// (NET-138) — a VM host daemon's, or a native minimald's, which answers
/// the same verb — printed when the listing's daemon reports no answerer
/// port of its own: the line that says who answers this VM's box names,
/// as the status read reported it: this VM's host daemon when it holds the
/// port, another VM host daemon when this one's table is registered with
/// it, or the installed DNS service (NET-122's host service) when that
/// holds the port. The
/// fourth arm is the one that must not claim an answer: a port held by a
/// process no channel reaches means this VM's names are not answered, and
/// the line says that instead. `None` for the pre-acquisition state —
/// nothing to name yet, and the verb prints nothing for a listener still
/// coming up, exactly as a native daemon's absent port does.
#[must_use]
pub fn vm_host_answerer_line(status: ZoneAnswererStatus) -> Option<String> {
    match status {
        ZoneAnswererStatus::Starting => None,
        ZoneAnswererStatus::Holder { port } => Some(format!(
            "this VM's host daemon answers its box names on 127.0.0.1:{port} (UDP)"
        )),
        ZoneAnswererStatus::Registered { port } => Some(format!(
            "another VM host daemon answers this VM's box names on 127.0.0.1:{port} (UDP)"
        )),
        ZoneAnswererStatus::ManagerHeld { port } => Some(format!(
            "Minimal's DNS service answers this VM's box names on 127.0.0.1:{port} (UDP)"
        )),
        // Worded with no host kind, like [`port_held_no_channel_warning`]:
        // a native minimald reports this state over the same control
        // socket, and `min ls` prints it for that host too.
        ZoneAnswererStatus::PortHeldNoChannel { port } => Some(format!(
            "box names are not answered: another program holds 127.0.0.1:{port} (UDP)"
        )),
        // The status that carries the hostname proxy's terminal publish
        // failure says nothing about the zone answerer, so the answerer
        // row claims nothing for it — the same silence the
        // pre-acquisition state keeps. The proxy's own named cause
        // prints in the BOX NAMES row below, which is where the
        // directive puts it.
        ZoneAnswererStatus::ProxyNotServing { .. } => None,
    }
}

/// The installed DNS service's state, as a command reads it once for every
/// line it prints: its job state, and whether `min finalize-install
/// --show` prints a script that reinstalls it
/// ([`AnswererStep::reinstall_offered`]). The default claims nothing, so a
/// line printed without the read names no failing service.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsServiceState {
    /// The job state the service manager reports.
    pub job: AnswererJob,
    /// Whether `min finalize-install --show` offers the reinstall.
    pub reinstall_offered: bool,
}

/// [`vm_host_answerer_line`] with the installed DNS service's state read
/// beside it: when another program holds the answerer's port, and that
/// program is Minimal's own DNS service job — loaded, holding the port its
/// unit binds, and not running — the line names that service in place of
/// "another program". It names `min finalize-install` only when that
/// command offers the reinstall. `min ls` and the session start both print
/// this line. Pure.
#[must_use]
pub fn vm_host_answerer_line_beside(
    status: ZoneAnswererStatus,
    service: DnsServiceState,
) -> Option<String> {
    match status {
        ZoneAnswererStatus::PortHeldNoChannel { port }
            if service.job == AnswererJob::NotRunning
                && port == minvmd::net::answerer::DEFAULT_ANSWERER_PORT =>
        {
            Some(failing_dns_service_line(port, service.reinstall_offered))
        }
        status => vm_host_answerer_line(status),
    }
}

/// Whether a status read names the state where the DNS service's own job
/// can hold the port: the port it binds, held with no channel behind it.
pub(crate) fn port_held_by_service_job(status: &ZoneAnswererStatus) -> bool {
    matches!(
        status,
        ZoneAnswererStatus::PortHeldNoChannel { port }
            if *port == minvmd::net::answerer::DEFAULT_ANSWERER_PORT
    )
}

/// The installed DNS service's state on this host, read once for every
/// status a command prints. The job state is read only when one of
/// `statuses` is the port held with no channel, and the service step only
/// when that job is not running. Every other read claims nothing.
pub async fn dns_service_state_on_this_host<'a>(
    statuses: impl IntoIterator<Item = &'a ZoneAnswererStatus>,
) -> DnsServiceState {
    if !statuses.into_iter().any(port_held_by_service_job) {
        return DnsServiceState::default();
    }
    let job = answerer_job().await;
    if job != AnswererJob::NotRunning {
        return DnsServiceState {
            job,
            reinstall_offered: false,
        };
    }
    DnsServiceState {
        job,
        reinstall_offered: read_answerer_step_with_job(job).await.reinstall_offered(),
    }
}

/// The DNS SERVICE line for Minimal's own DNS service when its job holds
/// the port and its program is not running. The line names `min
/// finalize-install` only when `reinstall_offered`: that command then
/// offers the reinstall ([`AnswererStep::reinstall_offered`]). Otherwise
/// the line states the situation and stops.
#[must_use]
pub fn failing_dns_service_line(port: u16, reinstall_offered: bool) -> String {
    let line = format!(
        "box names are not answered: Minimal's DNS service holds 127.0.0.1:{port} (UDP). The \
         service is not running."
    );
    if reinstall_offered {
        format!("{line} Run `min finalize-install` to reinstall it.")
    } else {
        line
    }
}

/// The live surface from the reply a control socket answered — the VM host
/// daemon's, or a native minimald's beside its ssh socket, which answers
/// the same status verb — `min ls`'s form. The no-channel state
/// settles the proxy by the status's own word, without paying the
/// detection or the liveness query: the port is no daemon's answerer, so
/// the two reads could only misreport native. The two decided states read
/// the list's own bounded detection and this CLI's liveness query at the
/// port the status named — the same facts the session start reads, at the
/// list's own deadline, as [`live_name_surfaces`] does for a native host —
/// and now they do so **while the proxy is down or its publish unconfirmed
/// too**: the sibling cause is a fact about the proxy, not a verdict on
/// the answerer, so a proxy that failed to publish no longer keeps the
/// host read from running; the cause prints on its own line beside
/// whatever the detection decided. The pre-acquisition state claims
/// nothing: no port named, no verdict to print, exactly as a native
/// daemon's absent port is. The old daemon's substituting
/// `ProxyNotServing` state still settles the proxy with its named cause
/// carried whole — no detection or liveness query runs, because that
/// daemon's verdict on the proxy's publication is the fact, and the row
/// below must name why the proxy is not serving, not re-derive that it
/// is not (T93).
pub(crate) async fn vm_host_name_surface(reply: AnswererStatusReply) -> Option<LiveSurface> {
    match reply.answerer {
        ZoneAnswererStatus::Starting => None,
        ZoneAnswererStatus::PortHeldNoChannel { .. } => Some(LiveSurface::Proxy),
        ZoneAnswererStatus::ProxyNotServing { port, cause } => {
            Some(LiveSurface::ProxyNotServing { port, cause })
        }
        ZoneAnswererStatus::Holder { port }
        | ZoneAnswererStatus::Registered { port }
        | ZoneAnswererStatus::ManagerHeld { port } => {
            let detection = ls_detection().await;
            let answerer_bound = answerer_bound_at(port).await;
            live_name_surface_at(&detection, Some(port), answerer_bound).await
        }
    }
}

/// The hostname-proxy port a surface line may name as serving (T93): the
/// port the daemon reported, unless the VM host daemon's reply carries a
/// proxy-down sibling — then `None`, because the host-side verdict is that
/// the proxy is not seen serving, and a BOX NAMES line or a `listening
/// on` row naming the reported port as live would contradict the cause
/// line printed beside it.
#[must_use]
pub fn serving_proxy_port(reported: Option<u16>, proxy_down: Option<&ProxyDown>) -> Option<u16> {
    if proxy_down.is_some() { None } else { reported }
}

/// The surface verdict with a proxy-down sibling folded in (T93): a
/// `Proxy` or `ProxyNotServing` verdict beside the VM host daemon's cause
/// becomes a plain [`LiveSurface::Proxy`], so the BOX NAMES line
/// ([`name_surface_line_beside`]) says the cause's headline and does not
/// repeat its detail. The cause prints once, on the HOSTNAME PROXY row
/// ([`proxy_down_line_beside`]), as NET-020 says (#3046). A `Native`
/// verdict is returned unchanged.
#[must_use]
pub fn surface_beside_proxy_down(
    surface: LiveSurface,
    proxy_down: Option<&ProxyDown>,
) -> LiveSurface {
    match (surface, proxy_down) {
        (LiveSurface::Proxy | LiveSurface::ProxyNotServing { .. }, Some(_)) => LiveSurface::Proxy,
        (surface, _) => surface,
    }
}

/// The standalone proxy-down line for the HOSTNAME PROXY row (NET-020):
/// the [`proxy_down_line`] whenever the VM host daemon reports a cause,
/// whatever the surface verdict. The BOX NAMES line beside it never names
/// the cause, because [`surface_beside_proxy_down`] folds the cause out of
/// it, so the cause is named exactly once.
#[must_use]
pub fn proxy_down_line_beside(
    surface: Option<&LiveSurface>,
    proxy_down: Option<&ProxyDown>,
) -> Option<String> {
    debug_assert!(
        !(proxy_down.is_some() && matches!(surface, Some(LiveSurface::ProxyNotServing { .. }))),
        "fold the surface with surface_beside_proxy_down first"
    );
    proxy_down.map(proxy_down_line)
}

/// The proxy's publish outcome as its own printed line (T93): the same
/// named cause — the port the failure is about, the thing to free — said
/// beside the answerer's own facts instead of in place of them, and
/// without the BOX NAMES row's claim that the proxy is the surface a
/// name resolves through, because the reply that carries the cause also
/// carries the answerer's state, and the two may disagree about which
/// surface is live. The cause wordings mirror [`name_surface_line`]'s,
/// with the same ports and the same things to free. Pure, so both verbs
/// print the same words and tests assert the wording without capturing
/// output.
#[must_use]
pub fn proxy_down_line(proxy_down: &ProxyDown) -> String {
    match &proxy_down.cause {
        // NET-021: the VM host daemon retries a held port while the VM
        // runs, so the line says the proxy comes back by itself.
        ProxyDownCause::PortHeld => format!(
            "the hostname proxy is not serving: {}",
            held_port_detail(None, proxy_down.port)
        ),
        ProxyDownCause::RedrawsRanOut => format!(
            "the hostname proxy is not serving: every port Minimal tried for \
             it was already taken; the last was 127.0.0.1:{}",
            proxy_down.port
        ),
        // Said as unconfirmed, never as serving, until the guest's report
        // clears it — the same words the surface row prints for it.
        ProxyDownCause::PublishUnconfirmed => format!(
            "the hostname proxy is not confirmed yet: the VM is up, but the VM \
             host daemon has not seen it listening on 127.0.0.1:{}; box \
             names may not open through it yet",
            proxy_down.port
        ),
        // A running VM's state: the port, who holds it, and that the
        // proxy serves once the port frees (NET-021, NET-022).
        ProxyDownCause::PortHeldAfterStart { holder } => format!(
            "the hostname proxy is not serving: {}",
            held_port_detail(holder.as_deref(), proxy_down.port)
        ),
    }
}

/// The cause of a proxy whose port another program holds (NET-021): who
/// holds it, the port, and that the proxy starts serving by itself once the
/// port is free. The VM host daemon retries the port while the VM runs, so
/// the words carry no restart. The process that holds the port chooses its
/// own name, so control characters in it are dropped: an escape sequence in
/// a process name never reaches the terminal.
fn held_port_detail(holder: Option<&str>, port: u16) -> String {
    let holder: String = holder
        .unwrap_or("another program on this machine")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    format!(
        "{holder} holds 127.0.0.1:{port}. It starts serving by itself when the \
         port is free."
    )
}

/// The warning every session start prints when the answerer's port is held
/// by a process no channel reaches (NET-138): the box names do not resolve
/// through DNS on this machine. Printed to stderr unconditionally — the
/// directive's "at every session start, TTY and non-TTY" — because the fact
/// it names is the one a user relying on the names needs before the first
/// lookup fails; the verdict printed below it says which surface the names
/// do route through. The wording names no host kind: a VM host daemon and a
/// native daemon report the same state, and the names it fails are the
/// machine's either way. Pure, so tests assert the wording without
/// capturing stderr.
#[must_use]
pub fn port_held_no_channel_warning(port: u16) -> String {
    format!(
        "warning: box names do not resolve through DNS on this machine: \
         another program holds 127.0.0.1:{port} (UDP)"
    )
}

/// The sentence `min ls` and `min session activate` print for one mirrored
/// port that collided on the host (NET-138, T126): a `host_ip` box on a VM
/// host listens on `port`, and the VM host daemon cannot open it at the
/// node's address because another program holds it. The VM host daemon's
/// `mirror_collisions` read is the code path that makes it true. Pure, so
/// tests pin the wording.
#[must_use]
pub fn mirror_collision_sentence(port: u16) -> String {
    format!(
        "port {port} is held by another program on this machine, so a host_ip box \
         cannot open it here."
    )
}

/// The lines `min session activate` prints for a `host_ip` box on a VM
/// host: one [`mirror_collision_sentence`] per collided port, in order.
#[must_use]
pub fn mirror_collision_lines(ports: &[u16]) -> Vec<String> {
    ports
        .iter()
        .copied()
        .map(mirror_collision_sentence)
        .collect()
}

/// The sentence `min ls` and `min session activate` print for a VM host
/// whose VM host daemon did not answer the collided-port read: no socket
/// file, a timeout, or a daemon without the read. A read that did not
/// happen is never shown as a VM with no collisions (§7.1). Pure, so tests
/// pin the wording.
#[must_use]
pub fn mirror_collision_unread_sentence() -> &'static str {
    "the VM did not report which ports are held by another program on this machine."
}

/// Reads the collided mirror ports from the VM host daemon's control socket
/// and prints one line per port on stderr. `min session activate` calls it
/// for a `host_ip` box on a VM host, after the activation and only when it
/// does not attach. A socket that is not there, or a daemon that does not
/// answer the read, prints [`mirror_collision_unread_sentence`]. Returns the
/// lines it printed.
pub(crate) async fn print_mirror_collisions(
    control_sock: Option<std::path::PathBuf>,
) -> Vec<String> {
    let ports = match control_sock {
        Some(sock) => minvmd::control::read_mirror_collisions(&sock).await,
        None => None,
    };
    tracing::info!(
        mirror_collisions = ports.as_ref().map(Vec::len),
        "read the VM host's collided mirror ports after the activation"
    );
    let lines = match ports {
        Some(ports) => mirror_collision_lines(&ports),
        None => vec![mirror_collision_unread_sentence().to_string()],
    };
    for line in &lines {
        eprintln!("{line}");
    }
    lines
}

/// Whether the reserved local range is present on *this* host's loopback:
/// the same bind probe the daemon runs at session start (`switch::loopback`,
/// one definition next to the range it probes), run where the verdict is
/// decided — the CLI's own host, which is the host whose processes resolve
/// the names, on a VM-backed one and a native one alike. Blocking, so on a
/// blocking thread; a probe task that panics or is lost reads as absent,
/// because without a verdict the verbs may not say native.
async fn range_present_on_host() -> bool {
    tokio::task::spawn_blocking(switch::loopback::probe)
        .await
        .map(|probe| probe.present())
        .unwrap_or_else(|join| {
            tracing::warn!(
                error = %join,
                "the live-surface bind probe did not run; treating the \
                 reserved local range as absent"
            );
            false
        })
}

/// The command the install clause points at (NET-122): the installed CLI's
/// own verb, named and never run.
pub const FINALIZE_INSTALL: &str = "min finalize-install";

/// The install facts the host line reads beyond the surface verdict
/// (NET-018): the names item is the surface verdict itself, so only the
/// other items' state travels here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostInstall {
    /// A finalize-install item other than names is not done on this host —
    /// the ones `min finalize-install --show` lists for it, under the same
    /// scoping the plan applies (a VM-backed daemon carries no classifier
    /// item, a native one no KVM item).
    pub other_items_unfinished: bool,
    /// The installed DNS service's state, which the `DNS SERVICE` line
    /// reads to name a failing service. Read once per command.
    pub dns_service: DnsServiceState,
}

/// Whether this host's install is unfinished (NET-018, NET-122): the names
/// item is done exactly when the surface is native, and any other item
/// not done counts the same.
#[must_use]
pub fn install_unfinished(surface: &LiveSurface, host: HostInstall) -> bool {
    *surface != LiveSurface::Native || host.other_items_unfinished
}

/// The install clause both verbs end their surface line with while this
/// host's install is unfinished (NET-018, NET-122): the one command that
/// finishes it. Empty on a finished host, so the line carries no pointer
/// then.
#[must_use]
pub fn install_clause(unfinished: bool) -> &'static str {
    if unfinished {
        "; finish setup: min finalize-install"
    } else {
        ""
    }
}

/// `line` with the install pointer after it while this host's install is
/// unfinished (NET-018, NET-122), the same on both verbs. A line that ends
/// a sentence, such as the held-port cause, gets the pointer as a sentence
/// of its own. Any other line gets [`install_clause`]. A finished host
/// gets the line unchanged.
#[must_use]
pub fn with_install_pointer(line: String, unfinished: bool) -> String {
    if !unfinished {
        line
    } else if line.ends_with('.') {
        format!("{line} Finish setup: min finalize-install")
    } else {
        format!("{line}{}", install_clause(true))
    }
}

/// The line under a start's result line that says how the box's name
/// opens on this host (NET-018, NET-142), or `None` when the result line's
/// `<box>.min.internal` is the whole answer. The result line names the box
/// and its address. This line adds the hostname proxy's port when the proxy
/// is the path that opens the name: `opens through the HTTP proxy at
/// 127.0.0.1:<port>` where native DNS is not deployed, and `resolves on this
/// machine; open it through the HTTP proxy at 127.0.0.1:<port>` where it is
/// but the box's ports answer only at the `127.0.0.1` fallback. A box that
/// opens at its own name gets no such line. Independently, the line carries
/// the clause `; finish setup: min finalize-install` while any
/// finalize-install item is not done, and is that clause alone when there
/// is nothing else to say. The words are [`box_name_opens`]'s, which the
/// `min ls` BOX NAMES row prints too. Pure, so tests assert the words
/// without capturing stderr. [`host_line_beside`] is the same line with a
/// proxy-down cause (NET-020) in place of the resolution half.
#[must_use]
pub fn host_line(
    surface: &LiveSurface,
    proxy_port: Option<u16>,
    host: HostInstall,
) -> Option<String> {
    host_line_beside(surface, proxy_port, host, None, true)
}

/// [`host_line`] beside a proxy-down cause (NET-020), for a box whose ports
/// answer at its own address (`at_own_address`) or only at the `127.0.0.1`
/// fallback, as the `min ls` BOX NAMES row reads the same fact from the
/// box's report. When the hostname proxy failed to bind — the VM host
/// daemon's sibling cause, or a native daemon's own report — the cause
/// replaces the resolution half, `the hostname proxy is not serving:
/// <cause>`, whatever the surface verdict says, because a name the line
/// claims resolves while the proxy is down is the claim a failing lookup
/// contradicts first. The install clause is still the verdict's: a host
/// whose native DNS is deployed and whose every item is done has nothing
/// to finish, proxy down or not.
#[must_use]
pub fn host_line_beside(
    surface: &LiveSurface,
    proxy_port: Option<u16>,
    host: HostInstall,
    proxy_cause: Option<&str>,
    at_own_address: bool,
) -> Option<String> {
    let opens = match proxy_cause {
        Some(cause) => Some(format!("the hostname proxy is not serving: {cause}")),
        // The result line's address is the whole answer: the name opens
        // there directly. With no proxy port and only the fallback, there
        // is no path by name to add.
        None if *surface == LiveSurface::Native && (at_own_address || proxy_port.is_none()) => None,
        // The words `min ls` prints, without the name the result line
        // already carries.
        None => Some(
            box_name_opens("", surface, proxy_port, at_own_address)
                .trim_start_matches([':', ' '])
                .to_owned(),
        ),
    };
    let unfinished = install_unfinished(surface, host);
    match opens {
        Some(line) => Some(with_install_pointer(line, unfinished)),
        None => unfinished.then(|| "finish setup: min finalize-install".to_owned()),
    }
}

/// How a box name opens on this host (T110): the one statement the
/// activate host line ([`host_line_beside`]) and the `min ls` BOX NAMES row
/// ([`name_surface_line_at`]) both print, so the two verbs say it in the
/// same words. `name` is the name as the line prints it, such as
/// `web.min.internal` or `<box>.min.internal`.
///
/// With native DNS live, the words depend on where the box's ports answer.
/// At the box's own address (`at_own_address`) the name opens directly and
/// the proxy opens it too. At the `127.0.0.1` fallback the name only
/// resolves, and the proxy is the path that opens it. Without native DNS
/// the proxy is the only path, and the not-serving arms name the box and
/// then the cause.
#[must_use]
pub fn box_name_opens(
    name: &str,
    surface: &LiveSurface,
    proxy_port: Option<u16>,
    at_own_address: bool,
) -> String {
    match (surface, proxy_port) {
        (LiveSurface::Native, Some(port)) if at_own_address => format!(
            "{name} opens at its name on this machine; the HTTP proxy at \
             127.0.0.1:{port} opens it too"
        ),
        (LiveSurface::Native, None) if at_own_address => {
            format!("{name} opens at its name on this machine")
        }
        (LiveSurface::Native, Some(port)) => format!(
            "{name} resolves on this machine; open it through the HTTP proxy at \
             127.0.0.1:{port}"
        ),
        (LiveSurface::Native, None) => format!("{name} resolves on this machine"),
        (LiveSurface::Proxy, Some(port)) => {
            format!("{name} opens through the HTTP proxy at 127.0.0.1:{port}")
        }
        (LiveSurface::Proxy, None) => format!("{name}: the hostname proxy is not serving"),
        (LiveSurface::ProxyNotServing { port, cause }, _) => {
            let detail = proxy_down_detail(*port, cause);
            match cause {
                ProxyDownCause::PortHeld
                | ProxyDownCause::RedrawsRanOut
                | ProxyDownCause::PortHeldAfterStart { .. } => {
                    format!("{name}: the hostname proxy is not serving: {detail}")
                }
                ProxyDownCause::PublishUnconfirmed => {
                    format!("{name}: the hostname proxy is not confirmed yet: {detail}")
                }
            }
        }
    }
}

/// The proxy-down cause a session start's host line names (NET-020), from
/// either report the create reply can carry: the VM host daemon's sibling
/// cause, in the words [`name_surface_line`]'s folded arm uses, or a native
/// daemon's own reason for its hostname proxy not serving. `None` while the
/// proxy serves. The sibling wins where both are present: it names the
/// port the host reserved, which the daemon inside the VM cannot see.
#[must_use]
pub fn host_line_proxy_cause(
    proxy_down: Option<&ProxyDown>,
    routing_unavailable: Option<&str>,
) -> Option<String> {
    proxy_down
        .map(|down| proxy_down_detail(down.port, &down.cause))
        .or_else(|| routing_unavailable.map(str::to_string))
}

/// The named cause of a proxy that is not serving (T93), the words both
/// verbs' lines carry after their own prefix: the port the failure is
/// about and the thing to free — another process on the host, or a redraw
/// that ran out of tries — because a user who cannot resolve a name needs
/// which port to check, not the fact that something failed.
fn proxy_down_detail(port: u16, cause: &ProxyDownCause) -> String {
    match cause {
        ProxyDownCause::PortHeld => held_port_detail(None, port),
        ProxyDownCause::RedrawsRanOut => format!(
            "every port Minimal tried for it was already taken; the last was \
             127.0.0.1:{port}"
        ),
        // The VM is up, but the VM host daemon never saw the publish land:
        // no report from the guest, and no listener on the port it could
        // attribute to this VM. Said as unconfirmed, never as serving,
        // until the guest's report clears it.
        ProxyDownCause::PublishUnconfirmed => format!(
            "the VM is up, but the VM host daemon has not seen it listening on \
             127.0.0.1:{port}; box names may not open through it yet"
        ),
        // The port was held at the start or after it: the VM runs with no
        // hostname proxy, and the VM host daemon publishes the port once it
        // frees (NET-021), so the words name the holder and no restart.
        ProxyDownCause::PortHeldAfterStart { holder } => held_port_detail(holder.as_deref(), port),
    }
}

/// NET-018's report: the BOX NAMES row `min ls` prints, naming the surface
/// [`live_name_surfaces`] decided is live, in the words the activate host
/// line uses ([`box_name_opens`]) for `<box>.min.internal`. `proxy_port` is
/// the port the same reply carries, when the proxy came up: NET-019 keeps
/// it serving beside native DNS, and the row says so. With no port the
/// proxy is down, and the row says that rather than claiming it still
/// serves. A native verdict reads the own-address form, because it holds
/// the reserved range on this host's loopback. Pure, so tests assert the
/// words without capturing output.
#[must_use]
pub fn name_surface_line(surface: LiveSurface, proxy_port: Option<u16>) -> String {
    name_surface_line_at(surface, proxy_port, true)
}

/// [`name_surface_line`] for a listing that knows where its boxes' ports
/// answer (T110). The row speaks for every box, so pass `at_own_address`
/// as `true` only when the listing proves a box at its own address and
/// reports none at the `127.0.0.1` fallback. A listing that reports no
/// fallback fact, such as one from a daemon that predates the fact, cannot
/// prove the stronger claim: pass `false`, and the row reads the fallback
/// form. Only [`name_surface_line`] defaults to the own-address form.
#[must_use]
pub fn name_surface_line_at(
    surface: LiveSurface,
    proxy_port: Option<u16>,
    at_own_address: bool,
) -> String {
    box_name_opens(
        &format!("<box>.{ZONE}"),
        &surface,
        proxy_port,
        at_own_address,
    )
}

/// [`name_surface_line_at`] beside a proxy-down sibling (NET-020, #3046):
/// pass the surface folded by [`surface_beside_proxy_down`]. A `Proxy`
/// verdict beside a cause keeps the cause's headline, "not serving" or
/// "not confirmed yet", so the row agrees with the HOSTNAME PROXY row. It
/// leaves out the detail, because that row names it once. Any other
/// verdict, or no cause, reads as [`name_surface_line_at`].
#[must_use]
pub fn name_surface_line_beside(
    surface: LiveSurface,
    proxy_port: Option<u16>,
    at_own_address: bool,
    proxy_down: Option<&ProxyDown>,
) -> String {
    match (&surface, proxy_down) {
        (LiveSurface::Proxy, Some(down)) => {
            let headline = match down.cause {
                ProxyDownCause::PublishUnconfirmed => "not confirmed yet",
                ProxyDownCause::PortHeld
                | ProxyDownCause::RedrawsRanOut
                | ProxyDownCause::PortHeldAfterStart { .. } => "not serving",
            };
            format!("<box>.{ZONE}: the hostname proxy is {headline}")
        }
        _ => name_surface_line_at(surface, proxy_port, at_own_address),
    }
}

/// The reserved range as `network/prefix`, the form the advisory and the
/// bundle print.
pub(crate) fn range_text() -> String {
    let (network, prefix) = RESERVED_LOCAL_RANGE;
    format!("{network}/{prefix}")
}

/// The bind probe's result as the bundle records it: the same probe the
/// daemon runs at session start (`switch::loopback`, one definition next to
/// the range it probes), with its refusal spelled out for a JSON reader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BindProbe {
    /// How many addresses in the range accepted a bind.
    pub bound: usize,
    /// How many addresses were probed — every usable host address in the
    /// range.
    pub probed: usize,
    /// The first address that refused, and why, when one did.
    pub first_refusal: Option<(String, String)>,
}

impl From<&RangeProbe> for BindProbe {
    fn from(probe: &RangeProbe) -> Self {
        BindProbe {
            bound: probe.bound,
            probed: probe.probed,
            first_refusal: probe
                .first_failure
                .map(|(address, kind)| (address.to_string(), kind.to_string())),
        }
    }
}

/// The host's naming surface for the diagnostic bundle: the resolver hook
/// state (the macOS resolver file or the Linux routing-domain link), the
/// loopback aliases the bind probe found, the probe's result, whether the
/// host is on the 127.0.0.1 interim, and the range step the detection read
/// beside the hook — on macOS, whether the range unit is installed, the
/// owner and mode of its plist and its program, the program path the plist
/// runs, and the custody verdict over all of it (NET-122, NET-123).
#[derive(Debug, Serialize)]
pub(crate) struct NamingSurface {
    /// The zone the hooks and the range serve.
    pub zone: &'static str,
    /// The reserved local range, as `network/prefix`.
    pub reserved_range: String,
    /// The host resolver's hook state for the zone.
    pub resolver_hook: Hook,
    /// Whether every address in the reserved range accepted a bind.
    pub loopback_aliases_present: bool,
    /// The bind probe that decided the aliases question.
    pub bind_probe: BindProbe,
    /// Whether the host is on the 127.0.0.1 interim.
    pub interim_loopback: bool,
    /// The range step this host carries: on macOS the range unit's state
    /// and custody — whether it is installed, the owner and mode of its
    /// plist and its program, the program path the plist runs, and the
    /// custody verdict — else the no-step state of a host whose OS needs
    /// none. Beside the bind probe's result, so a macOS host still on the
    /// interim, or holding a unit whose custody fails, reads why.
    pub range_step: RangeStep,
}

/// Reads everything [`NamingSurface`] holds, for `min bug` to record.
pub(crate) async fn naming_surface() -> NamingSurface {
    let (hook, _, range_step) = session_detection().await;
    // The daemon's session-start probe, run here on the CLI's own host:
    // blocking, so on a blocking thread.
    let probe = tokio::task::spawn_blocking(switch::loopback::probe)
        .await
        .unwrap_or_else(|join| {
            tracing::warn!(
                error = %join,
                "the naming-surface bind probe did not run; treating the \
                 reserved local range as absent"
            );
            RangeProbe::failed_to_run()
        });
    NamingSurface {
        zone: ZONE,
        reserved_range: range_text(),
        loopback_aliases_present: probe.present(),
        interim_loopback: probe.interim(),
        resolver_hook: hook,
        bind_probe: BindProbe::from(&probe),
        range_step,
    }
}

#[cfg(test)]
pub(crate) mod tests {

    // T126 (NET-138): `min session activate` of a `host_ip` box on a VM host
    // reads the collided mirror ports over the VM host daemon's control
    // socket and prints one sentence per port. A socket that is not there
    // prints the unread sentence.
    #[tokio::test]
    async fn activate_names_collided_mirror_ports() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().expect("temp dir");
        let sock = dir.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&sock).expect("binds");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accepts");
            let (read, mut write) = stream.split();
            let mut line = String::new();
            tokio::io::BufReader::new(read)
                .read_line(&mut line)
                .await
                .expect("reads");
            write
                .write_all(b"{\"mirror_collisions\":[5432,8080]}\n")
                .await
                .expect("writes");
            line
        });
        let lines = super::print_mirror_collisions(Some(sock.clone())).await;
        assert_eq!(
            server.await.expect("the server ran").trim(),
            r#"{"verb":"mirror_collisions"}"#
        );
        assert_eq!(
            lines,
            vec![
                "port 5432 is held by another program on this machine, so a host_ip box \
                 cannot open it here."
                    .to_string(),
                "port 8080 is held by another program on this machine, so a host_ip box \
                 cannot open it here."
                    .to_string(),
            ]
        );
        // A VM host that gave no answer says so, and never looks like one
        // with no collisions: the same wording `min ls` prints.
        let unread = vec![
            "the VM did not report which ports are held by another program on this machine."
                .to_string(),
        ];
        assert_eq!(
            super::print_mirror_collisions(Some(dir.path().join("absent.sock"))).await,
            unread
        );
        assert_eq!(super::print_mirror_collisions(None).await, unread);
    }
    use super::*;

    /// The CLI's zone spellings are the sessions zone's, byte for byte: the
    /// hook's zone is the apex, and the macOS resolver file is named for it.
    #[test]
    fn zone_spellings_are_the_sessions_zone() {
        assert_eq!(ZONE, "min.internal");
        assert_eq!(ZONE, boxes::core::zone_answer::ZONE_APEX);
        assert_eq!(RESOLVER_FILE, format!("/etc/resolver/{ZONE}"));
    }

    /// The answerer step's inputs as a test renders them: the stand-in
    /// program, the operator, the machine-global channel, and two control
    /// sockets for the handover's verbs.
    fn test_install() -> AnswererInstall {
        let channel = minvmd::net::answerer::resolve_channel_sock();
        AnswererInstall {
            operator: "operator".to_string(),
            operator_uid: 1000,
            channel_dir: channel.parent().unwrap_or(&channel).display().to_string(),
            channel: channel.display().to_string(),
            source: TEST_ANSWERER_SOURCE.to_string(),
            sha256: TEST_ANSWERER_SHA256.to_string(),
            bundle: Vec::new(),
            requirement: None,
            controls: vec![
                "/state/minimal/providers/local-minvmd0/control.sock".to_string(),
                "/state/minimal/providers/local-minvmd0/alpha/control.sock".to_string(),
            ],
        }
    }

    /// The pin [`test_install`] carries: the SHA-256 of the empty input.
    const TEST_ANSWERER_SHA256: &str =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// `step` with a verified, pinned copy source folded in — what
    /// [`read_answerer_step`] returns for a host that still needs the step
    /// and has a `minzoned` that passed its identity check.
    fn verified(step: AnswererStep) -> AnswererStep {
        AnswererStep::SourceVerified {
            service: Box::new(step),
            source: VerifiedSource {
                path: TEST_ANSWERER_SOURCE.to_string(),
                sha256: TEST_ANSWERER_SHA256.to_string(),
                bundle: Vec::new(),
                requirement: None,
            },
        }
    }

    /// [`answerer_install`] over the verified source [`verified`] folds in.
    fn verified_install() -> Option<AnswererInstall> {
        answerer_install(&VerifiedSource {
            path: TEST_ANSWERER_SOURCE.to_string(),
            sha256: TEST_ANSWERER_SHA256.to_string(),
            bundle: Vec::new(),
            requirement: None,
        })
    }

    /// The fragments the advisory must carry on this platform: the exact
    /// command differs per OS, and each lane checks its own.
    #[cfg(target_os = "macos")]
    fn command_markers(port: u16) -> Vec<String> {
        vec![
            "#!/bin/sh".into(),
            RESOLVER_FILE.into(),
            format!("port {port}"),
            "nameserver 127.0.0.1".into(),
        ]
    }

    #[cfg(not(target_os = "macos"))]
    fn command_markers(port: u16) -> Vec<String> {
        vec![
            "#!/bin/sh".into(),
            format!("ip addr replace {ZONE_LINK_ADDR}/32 dev {ZONE_LINK}"),
            format!("resolvectl dns {ZONE_LINK} 127.0.0.1:{port}"),
            format!("resolvectl domain {ZONE_LINK} '~{ZONE}'"),
            format!("resolvectl default-route {ZONE_LINK} false"),
        ]
    }

    // NET-138: the VM-backed host's answerer lines. The state the VM host
    // daemon's control socket answers is the fact both verbs surface, and
    // the wording is pinned here because the session e2e greps `min ls`
    // for exactly this line.
    #[test]
    fn answerer_fact_claims_the_step_only_when_the_command_carries_it() {
        let states = [
            AnswererStep::Absent,
            AnswererStep::CustodyFailed {
                failed_check: "the plist is group-writable".to_string(),
            },
            AnswererStep::ProtocolMismatch {
                installed: None,
                daemon: 2,
            },
            AnswererStep::ProtocolMismatch {
                installed: Some(1),
                daemon: 2,
            },
        ];
        for state in &states {
            let carried = answerer_fact(state, true).expect("the state is a fact");
            assert!(
                carried.contains("this step"),
                "a carried step names its remedy: {carried}"
            );
            let left_out = answerer_fact(state, false).expect("the state is still a fact");
            assert!(
                !left_out.contains("this step"),
                "a command without the step never claims it: {left_out}"
            );
        }
        assert_eq!(answerer_fact(&AnswererStep::Installed, true), None);
    }

    #[test]
    fn answerer_install_refuses_unquotable_paths() {
        let base = AnswererInstall {
            operator: "operator".to_string(),
            operator_uid: 1000,
            channel_dir: "/run/minimal".to_string(),
            channel: "/run/minimal/answerer.sock".to_string(),
            source: "/home/operator/.local/bin/minzoned".to_string(),
            sha256: TEST_ANSWERER_SHA256.to_string(),
            bundle: Vec::new(),
            requirement: None,
            controls: vec!["/home/operator/.minimal/vm/control.sock".to_string()],
        };
        assert_eq!(unquotable_value(&base), None, "plain paths render");
        let spaced = AnswererInstall {
            source: "/Users/an operator/Application Support/minzoned".to_string(),
            ..base.clone()
        };
        assert_eq!(
            unquotable_value(&spaced),
            None,
            "a space is quoted, not refused"
        );
        for bad in ["'", "\"", "$", "`", "\\", "\n", "\r"] {
            let source = AnswererInstall {
                source: format!("/home/o{bad}brien/minzoned"),
                ..base.clone()
            };
            assert!(
                unquotable_value(&source).is_some(),
                "source carrying {bad:?} is refused"
            );
            let control = AnswererInstall {
                controls: vec![format!("/home/o{bad}brien/control.sock")],
                ..base.clone()
            };
            assert!(
                unquotable_value(&control).is_some(),
                "control carrying {bad:?} is refused"
            );
        }
    }

    #[test]
    fn vm_host_answerer_line_names_the_holder() {
        // The lone-holder shape: this VM's minvmd holds the port.
        let line = vm_host_answerer_line(ZoneAnswererStatus::Holder { port: 7_656 })
            .expect("the holder state prints its line");
        assert_eq!(
            line,
            "this VM's host daemon answers its box names on 127.0.0.1:7656 (UDP)"
        );
        // The co-resident shape: another daemon holds, this one registered.
        let line = vm_host_answerer_line(ZoneAnswererStatus::Registered { port: 7_656 })
            .expect("the registered state prints its line");
        assert_eq!(
            line,
            "another VM host daemon answers this VM's box names on 127.0.0.1:7656 (UDP)"
        );
        // The arm that must not claim an answer: a port held by a process
        // no channel reaches means this VM's names are not answered, and
        // saying something answers them there would be the lie.
        let line = vm_host_answerer_line(ZoneAnswererStatus::PortHeldNoChannel { port: 7_656 })
            .expect("the no-channel state prints its line");
        assert_eq!(
            line,
            "box names are not answered: another program holds 127.0.0.1:7656 (UDP)"
        );
        assert!(
            !line.contains("answers") && !line.contains("answering"),
            "a port with no daemon behind it is not an answered zone: {line}"
        );
        // The pre-acquisition state prints nothing, like a daemon still
        // bringing a listener up.
        assert_eq!(vm_host_answerer_line(ZoneAnswererStatus::Starting), None);
    }

    /// The hook probe's two answers about who holds the zone: the installed
    /// DNS service when it holds the port, a VM host daemon when one hosts
    /// the interim. Pinned because the session e2e greps the installed
    /// service's wording after the handover.
    #[test]
    fn vm_host_answerer_line_says_dns_service_or_host_daemon() {
        let line = vm_host_answerer_line(ZoneAnswererStatus::ManagerHeld { port: 7_656 })
            .expect("the manager-held state prints its line");
        assert_eq!(
            line,
            "Minimal's DNS service answers this VM's box names on 127.0.0.1:7656 (UDP)"
        );
        assert!(
            !line.contains("VM host daemon"),
            "a manager-held zone is not the session-held interim: {line}"
        );
        for status in [
            ZoneAnswererStatus::Holder { port: 7_656 },
            ZoneAnswererStatus::Registered { port: 7_656 },
        ] {
            let line =
                vm_host_answerer_line(status).expect("the session-held states print their lines");
            assert!(
                line.contains("this VM's host daemon answers")
                    || line.contains("another VM host daemon answers"),
                "the interim is session-held: {line}"
            );
            assert!(
                !line.contains("Minimal's DNS service"),
                "the session-held interim never claims the service: {line}"
            );
        }
    }

    /// NET-138's session-start warning: the fact and its cause, the exact
    /// text every session start prints when the port is held by a process
    /// no channel reaches — pinned because the warning rides stderr at
    /// every start, TTY and non-TTY, and a wrong fact there strands the
    /// user at the first failed lookup.
    #[test]
    fn port_held_no_channel_warning_says_names_do_not_resolve() {
        assert_eq!(
            port_held_no_channel_warning(7_656),
            "warning: box names do not resolve through DNS on this machine: another \
             program holds 127.0.0.1:7656 (UDP)"
        );
    }

    /// The verdict the status decides on its own, without reading this
    /// host's files: the no-channel state settles the proxy by the status's
    /// word (the port is no daemon's answerer, so no hook or range could
    /// make it native), and the pre-acquisition state claims nothing. The
    /// two decided states' arms read this host's own resolver state, so
    /// they are the e2e's to prove on a real VM host, not a unit test's to
    /// pin against whatever machine runs it.
    #[tokio::test]
    async fn vm_host_name_surface_decides_the_status_settled_arms_alone() {
        assert_eq!(
            vm_host_name_surface(AnswererStatusReply {
                answerer: ZoneAnswererStatus::Starting,
                proxy_down: None,
            })
            .await,
            None,
            "the pre-acquisition state names no surface"
        );
        assert_eq!(
            vm_host_name_surface(AnswererStatusReply {
                answerer: ZoneAnswererStatus::PortHeldNoChannel { port: 7_656 },
                proxy_down: None,
            })
            .await,
            Some(LiveSurface::Proxy),
            "a port held by a process no channel reaches is the proxy's verdict"
        );
        // The old daemon's substituting state still settles the proxy with
        // its named cause carried whole, whichever half of the reply a
        // daemon that old put it in.
        assert_eq!(
            vm_host_name_surface(AnswererStatusReply {
                answerer: ZoneAnswererStatus::ProxyNotServing {
                    port: 19_911,
                    cause: ProxyDownCause::PortHeld,
                },
                proxy_down: None,
            })
            .await,
            Some(LiveSurface::ProxyNotServing {
                port: 19_911,
                cause: ProxyDownCause::PortHeld,
            }),
            "the old daemon's substituting state keeps its cause whole"
        );
    }

    /// The liveness query's negative arms, the ones a unit test can pin
    /// without the answerer: a port nothing answers — held by a silent
    /// process, or free — is not a bound answerer, whatever the status
    /// read said, because the query is the proof and the status only the
    /// pointer. The positive arm (the answerer answering this exact query)
    /// is the minvmd answerer tests' wire and the session e2e's dig.
    #[tokio::test]
    async fn answerer_bound_at_reads_silent_and_closed_ports_as_not_bound() {
        // A silent holder: a socket bound on loopback that never answers.
        let silent = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("the silent stand-in binds");
        let port = silent.local_addr().expect("the port is named").port();
        assert!(
            !answerer_bound_at(port).await,
            "a silent port is not a bound answerer"
        );
        // A free port: the query's datagram has nothing to reach.
        let probe =
            std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("the probe binds");
        let free = probe.local_addr().expect("the port is named").port();
        drop(probe);
        assert!(
            !answerer_bound_at(free).await,
            "a port nothing holds is not a bound answerer"
        );
    }

    /// Whether `/bin/sh` parses `script`: the shell `sudo sh` runs the setup
    /// script in. Parse only — nothing runs, so no privilege is ever asked
    /// for — and a shell that could not be spawned reads as a script that
    /// does not parse, never as one that does. The script goes in on stdin:
    /// some `dash` builds ignore `-n` beside `-c` and run the script.
    fn sh_parses(script: &str) -> bool {
        use std::io::Write as _;
        let Ok(mut child) = std::process::Command::new("/bin/sh")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            return false;
        };
        let written = child
            .stdin
            .take()
            .is_some_and(|mut stdin| stdin.write_all(script.as_bytes()).is_ok());
        child.wait().is_ok_and(|status| status.success()) && written
    }

    /// Root's custody facts, the state [`macos_command`] installs: every
    /// directory component of both the unit's paths root-owned with no
    /// group or other write, both files root-owned at their modes, and the
    /// plist and the loaded job both naming the root-owned program path.
    /// The pure verdict over these facts ([`range_step_over`]) is the
    /// installed state the advisory's quiet arm needs beside the probe's
    /// present.
    fn root_owned_facts() -> RangeFacts {
        let mut components = Vec::new();
        for path in [RANGE_PROGRAM_PATH, RANGE_PLIST_PATH] {
            for component in path_components(path) {
                components.push((
                    component,
                    FileCustody {
                        owner: 0,
                        mode: 0o755,
                    },
                ));
            }
        }
        RangeFacts {
            components,
            program: Some(FileCustody {
                owner: 0,
                mode: 0o755,
            }),
            plist: Some(FileCustody {
                owner: 0,
                mode: 0o644,
            }),
            plist_program: Some(RANGE_PROGRAM_PATH.to_string()),
            loaded_program: Some(RANGE_PROGRAM_PATH.to_string()),
            wide_alias: None,
        }
    }

    /// The installed range step: the verdict over root's facts, the state
    /// every custody check holds in.
    fn installed_range_step() -> RangeStep {
        range_step_over(&root_owned_facts())
    }

    /// The range step this platform's advisory renders over — the step its
    /// own detection reads on a healthy host: an installed unit on macOS,
    /// the no-step state on Linux. The render's *other* arm is passed
    /// explicitly by the tests that assert its text (NET-123's
    /// platform-parameterized tests below): the platform is a parameter of
    /// the render ([`advisory_at`] takes [`RangeStep`]), never a cfg the
    /// tests read.
    #[cfg(target_os = "macos")]
    fn range_step_on_this_os() -> RangeStep {
        installed_range_step()
    }

    #[cfg(not(target_os = "macos"))]
    fn range_step_on_this_os() -> RangeStep {
        RangeStep::not_needed()
    }

    // NET-122's test name. The advisory `min finalize-install` prints names the
    // exact script and nothing in its path prompts: every builder here is
    // pure over strings and the reads behind `detect` are read-only — no
    // reader is ever opened, so the "no privilege prompt" clause holds by
    // construction and the assertions below pin the text it produces.
    #[test]
    fn finalize_install_names_missing_items_and_runs_the_script() {
        let port = 15353;
        // An unconfigured host is advised, with the exact command to run.
        let unconfigured = Hook::absent("test", "no hook for the zone");
        let advisory = advisory_at(
            &unconfigured,
            port,
            false,
            None,
            &range_step_on_this_os(),
            &AnswererStep::Installed,
            None,
        )
        .expect("an unconfigured host must be advised");
        for marker in command_markers(port) {
            assert!(
                advisory.contains(&marker),
                "the advisory must name the exact command ({marker}): {advisory}"
            );
        }
        assert!(
            !advisory.contains('?'),
            "an advisory never asks a question — it names a command: {advisory}"
        );

        // A hook already routing this answerer is not advised again — on a
        // host whose own loopback carries the range, the quiet arm's every
        // fact holds.
        let configured = Hook::configured("test", Some(port), "routes the zone");
        assert!(
            advisory_at(
                &configured,
                port,
                false,
                Some(true),
                &range_step_on_this_os(),
                &AnswererStep::Installed,
                None
            )
            .is_none(),
            "a configured host must not be re-advised"
        );

        // A hook routing a *stale* port is advised: the command points the
        // resolver at this daemon's answerer, not the old one's.
        let stale = Hook::configured("test", Some(port - 1), "routes the zone elsewhere");
        let advisory = advisory_at(
            &stale,
            port,
            false,
            None,
            &range_step_on_this_os(),
            &AnswererStep::Installed,
            None,
        )
        .expect("a stale hook must be re-advised for this answerer's port");
        for marker in command_markers(port) {
            assert!(
                advisory.contains(&marker),
                "the re-advice must name the exact command ({marker}): {advisory}"
            );
        }

        // NET-123's interim arm: a session published at the 127.0.0.1
        // interim re-surfaces the advisory even when the hook routes.
        let interim = advisory_at(
            &configured,
            port,
            true,
            None,
            &range_step_on_this_os(),
            &AnswererStep::Installed,
            None,
        )
        .expect("the interim must re-surface the advisory");
        assert!(
            interim.contains("127.0.0.1 interim"),
            "the interim advisory must name the interim: {interim}"
        );
        assert!(interim.contains(&range_text()));
        // The interim fact names what is missing — the range on the host's
        // loopback — and whose step ends it is this platform's: the fact's
        // platform arms (does this step end the interim, or is
        // nothing left for it to install?) are pinned by
        // `interim_advisory_says_the_command_ends_it_on_macos`, on both
        // arms' steps.
        assert!(
            interim.contains("are not on this machine's loopback"),
            "the interim advisory must name the missing range: {interim}"
        );
        assert!(
            !interim.contains("nothing is needed"),
            "the interim advisory must not claim nothing ends it: {interim}"
        );
        for marker in command_markers(port) {
            assert!(
                interim.contains(&marker),
                "the interim advisory must name the exact command ({marker}): {interim}"
            );
        }

        // The Linux hook routes now but has no boot unit behind it: the
        // item names the missing unit and the script that installs it.
        for stale_unit in [
            BootUnit::Absent,
            BootUnit::Installed {
                port: Some(port - 1),
            },
            BootUnit::Installed { port: None },
        ] {
            let no_boot = configured.clone().with_boot_unit(stale_unit);
            let advisory = advisory_at(
                &no_boot,
                port,
                false,
                Some(true),
                &range_step_on_this_os(),
                &AnswererStep::Installed,
                None,
            )
            .expect("a hook with no boot unit behind it must be advised");
            assert!(
                advisory.contains(
                    "box names stop resolving after a restart until `min finalize-install` \
                     runs again"
                ),
                "the advisory names the missing boot unit ({stale_unit:?}): {advisory}"
            );
            for marker in command_markers(port) {
                assert!(
                    advisory.contains(&marker),
                    "the boot-unit advisory names the exact command ({marker}): {advisory}"
                );
            }
        }
        let with_boot = configured
            .clone()
            .with_boot_unit(BootUnit::Installed { port: Some(port) });
        assert!(
            advisory_at(
                &with_boot,
                port,
                false,
                Some(true),
                &range_step_on_this_os(),
                &AnswererStep::Installed,
                None
            )
            .is_none(),
            "a hook whose boot unit re-applies it is not re-advised"
        );
        // A hook that does not route says that, and not the boot unit too:
        // the step installs both.
        let advisory = advisory_at(
            &unconfigured.clone().with_boot_unit(BootUnit::Absent),
            port,
            false,
            None,
            &range_step_on_this_os(),
            &AnswererStep::Installed,
            None,
        )
        .expect("an unconfigured host must be advised");
        assert!(!advisory.contains(BOOT_UNIT_MISSING), "{advisory}");
    }

    // The full path on this host: whatever `detect` finds, the advisory
    // either stays quiet because the hook already routes the port, the
    // range step holds and nothing blocks the command, or says what the
    // host needs — this
    // platform's exact command, or the blocker that makes it dead. Either
    // arm is a pass; only the mismatch — advised without anything to say,
    // or quiet while the host cannot resolve the zone — fails.
    #[tokio::test]
    async fn session_advisory_agrees_with_the_hook_it_detected() {
        let port = 15353;
        let detection = session_detection().await;
        let advisory = session_advisory_at(
            &detection,
            Some(port),
            false,
            None,
            &AnswererStep::Installed,
        );
        let (hook, blocker, range_step) = &detection;
        if hook.routes(port)
            && blocker.is_none()
            && range_step.custody_holds()
            && !hook.boot_unit_missing(port)
        {
            assert!(advisory.is_none(), "configured host must not be advised");
        } else if let Some(blocker) = blocker {
            let advisory = advisory.expect("a host the command cannot reach must be told why");
            assert!(
                advisory.contains(blocker),
                "the advisory says why no command is named: {advisory}"
            );
            assert!(
                !advisory.contains("#!/bin/sh"),
                "a script that does nothing is not named: {advisory}"
            );
        } else {
            let advisory = advisory.expect("an unconfigured host must be advised");
            for marker in command_markers(port) {
                assert!(
                    advisory.contains(&marker),
                    "the advisory must name this host's exact command ({marker}): {advisory}"
                );
            }
        }
    }

    #[tokio::test]
    async fn session_advisory_without_a_port_stays_quiet() {
        // `None` is the daemon still bringing its answerer up — there is no
        // port to point a command at, so nothing is printed rather than a
        // command that cannot work.
        let detection = session_detection().await;
        assert!(
            session_advisory_at(&detection, None, false, None, &AnswererStep::Installed).is_none()
        );
    }

    /// A routing hook for the answerer's port, the state a host is in once
    /// the advisory's command has run.
    fn routing_hook() -> Hook {
        Hook::configured("test", Some(15353), "test hook routes the zone")
    }

    /// NET-122's opt-in: a session start never prints the privileged step.
    /// While the host is not set up for native names the host line under
    /// the start's result line ends with the `min finalize-install` pointer — one line,
    /// never a block, no script and no advisory. A host whose install is
    /// finished carries no pointer; `min ls`'s own surface row carries the
    /// pointer only as the same install clause, never on its own words.
    #[test]
    fn session_start_points_at_finalize_install_without_the_advisory() {
        let unfinished = host_line(&LiveSurface::Proxy, Some(15390), HostInstall::default())
            .expect("the proxy is the path, so the line prints");
        assert!(
            unfinished.ends_with("; finish setup: min finalize-install"),
            "{unfinished}"
        );
        assert_eq!(unfinished.lines().count(), 1, "{unfinished}");
        assert!(
            !unfinished.contains("#!/bin/sh")
                && !unfinished.contains("sudo")
                && !unfinished.contains("note:"),
            "the line names the step, never the step's script: {unfinished}"
        );
        assert_eq!(
            host_line(&LiveSurface::Native, Some(15390), HostInstall::default()),
            None,
            "a finished native host has nothing to add to the result line"
        );
        for line in [
            name_surface_line(LiveSurface::Native, Some(15390)),
            name_surface_line(LiveSurface::Native, None),
            name_surface_line(LiveSurface::Proxy, Some(15390)),
            name_surface_line(LiveSurface::Proxy, None),
            name_surface_line(
                LiveSurface::ProxyNotServing {
                    port: 15390,
                    cause: ProxyDownCause::PortHeld,
                },
                None,
            ),
        ] {
            assert!(
                !line.contains("min finalize-install"),
                "the surface row's own words carry no pointer; the install clause does: {line}"
            );
        }
    }

    /// NET-018, NET-142: the start's result line names the box and its
    /// address, and the line under it says how the name opens when the
    /// address alone does not: through the proxy's port while native DNS is
    /// not deployed. Independently, that line carries `; finish setup: min
    /// finalize-install` while any finalize-install item is not done, and
    /// is that clause alone on a native host with another item open. A
    /// proxy-down cause (NET-020) replaces the resolution half in both
    /// forms, with the clause as it was.
    #[test]
    fn activate_prints_one_host_line_per_install_state() {
        let others_open = HostInstall {
            other_items_unfinished: true,
            ..HostInstall::default()
        };
        let unfinished =
            host_line(&LiveSurface::Proxy, Some(7654), others_open).expect("the proxy is the path");
        assert_eq!(
            unfinished,
            "opens through the HTTP proxy at 127.0.0.1:7654; finish setup: min finalize-install"
        );
        // Names alone open: the names item is the surface verdict itself,
        // so the clause rides without any other item.
        assert_eq!(
            host_line(&LiveSurface::Proxy, Some(7654), HostInstall::default()).as_deref(),
            Some(unfinished.as_str())
        );
        // Native names with another item still open: the address is the
        // whole answer, and the clause is the line.
        let names_done = host_line(&LiveSurface::Native, Some(7654), others_open)
            .expect("an item is still open");
        assert_eq!(names_done, "finish setup: min finalize-install");
        assert_eq!(
            host_line(&LiveSurface::Native, Some(7654), HostInstall::default()),
            None,
            "a finished native host prints the result line alone"
        );
        // NET-020: a proxy-down cause replaces the resolution half, and the
        // rest of the line is unchanged.
        let down = host_line(
            &LiveSurface::ProxyNotServing {
                port: 7654,
                cause: ProxyDownCause::PortHeld,
            },
            None,
            others_open,
        )
        .expect("the proxy is down");
        assert_eq!(
            down,
            "the hostname proxy is not serving: another program on this machine holds \
             127.0.0.1:7654. It starts serving by itself when the port is free. Finish setup: \
             min finalize-install"
        );
        // NET-020 in both forms: the cause the start reads beside its
        // verdict replaces the resolution half whether the verdict was the
        // proxy's or native DNS, and the clause stays the pre-fold
        // verdict's: a finished native host grows none, an unfinished one
        // keeps it.
        let sibling = ProxyDown {
            port: 7654,
            cause: ProxyDownCause::PortHeld,
        };
        let cause = host_line_proxy_cause(Some(&sibling), None).expect("the sibling's cause");
        let native_down = host_line_beside(
            &LiveSurface::Native,
            Some(7654),
            HostInstall::default(),
            Some(&cause),
            true,
        )
        .expect("the proxy is down");
        assert_eq!(
            native_down,
            "the hostname proxy is not serving: another program on this machine holds \
             127.0.0.1:7654. It starts serving by itself when the port is free."
        );
        let native_down_open = host_line_beside(
            &LiveSurface::Native,
            Some(7654),
            others_open,
            Some(&cause),
            true,
        )
        .expect("the proxy is down");
        assert_eq!(
            native_down_open,
            "the hostname proxy is not serving: another program on this machine holds \
             127.0.0.1:7654. It starts serving by itself when the port is free. Finish setup: \
             min finalize-install"
        );
        // A native daemon's own report — no VM sibling — is the cause in the
        // daemon's words, and a Proxy verdict beside it never claims a port.
        let daemon_cause = host_line_proxy_cause(
            None,
            Some("could not bind 127.0.0.1:7654: address in use. Remedy: free the port"),
        )
        .expect("the daemon's reason");
        let proxy_down_native_daemon = host_line_beside(
            &LiveSurface::Proxy,
            Some(7654),
            HostInstall::default(),
            Some(&daemon_cause),
            true,
        )
        .expect("the proxy is down");
        assert_eq!(
            proxy_down_native_daemon,
            "the hostname proxy is not serving: could not bind 127.0.0.1:7654: address in use. \
             Remedy: free the port; finish setup: min finalize-install"
        );
        assert!(
            !proxy_down_native_daemon.contains("opens through the HTTP proxy at"),
            "a down proxy is never named as the route: {proxy_down_native_daemon}"
        );
        // The sibling wins where both are present, and nothing is a cause
        // while the proxy serves.
        assert_eq!(
            host_line_proxy_cause(Some(&sibling), Some("stale")).as_deref(),
            Some(
                "another program on this machine holds 127.0.0.1:7654. It starts serving by \
                 itself when the port is free."
            )
        );
        assert_eq!(host_line_proxy_cause(None, None), None);
        assert_eq!(
            host_line_beside(&LiveSurface::Native, Some(7654), others_open, None, true),
            Some(names_done),
            "no cause: the same line host_line prints"
        );
        for line in [
            &unfinished,
            &down,
            &native_down,
            &native_down_open,
            &proxy_down_native_daemon,
        ] {
            assert_eq!(line.lines().count(), 1, "one line, never a block: {line}");
            assert!(
                !line.starts_with("names:") && !line.contains("min.internal"),
                "the result line names the box; this line does not repeat it: {line}"
            );
        }
    }

    /// NET-142, T110: the line under the result line is keyed on the
    /// host-DNS state. Native DNS deployed, a box whose ports answer at its
    /// own address opens at its name, so no line prints. One that answers
    /// only at the `127.0.0.1` fallback resolves, and opens through the
    /// proxy. Not deployed, the name opens through the proxy's port, and
    /// the native words never print.
    #[test]
    fn activate_host_line_names_native_dns_when_deployed() {
        for host in [
            HostInstall::default(),
            HostInstall {
                other_items_unfinished: true,
                ..HostInstall::default()
            },
        ] {
            let clause_alone = host
                .other_items_unfinished
                .then(|| "finish setup: min finalize-install".to_owned());
            assert_eq!(
                host_line(&LiveSurface::Native, Some(7654), host),
                clause_alone,
                "the name opens at its address: the proxy is not the path"
            );
            assert_eq!(host_line(&LiveSurface::Native, None, host), clause_alone);
            // The `127.0.0.1` fallback: the name resolves, and the proxy
            // is the path that opens it.
            assert_eq!(
                host_line_beside(&LiveSurface::Native, Some(7654), host, None, false),
                Some(format!(
                    "resolves on this machine; open it through the HTTP proxy at \
                     127.0.0.1:7654{}",
                    install_clause(host.other_items_unfinished)
                )),
            );
            assert_eq!(
                box_name_opens("api.min.internal", &LiveSurface::Native, Some(7654), false),
                "api.min.internal resolves on this machine; open it through the HTTP proxy \
                 at 127.0.0.1:7654"
            );
            let proxy = host_line(&LiveSurface::Proxy, Some(7654), host).expect("the proxy");
            assert!(
                proxy.starts_with("opens through the HTTP proxy at 127.0.0.1:7654"),
                "{proxy}"
            );
            assert!(!proxy.contains("resolves on this machine"), "{proxy}");
        }
    }

    /// NET-142: the install clause `; finish setup: min finalize-install`
    /// rides the line while any finalize-install item is not done —
    /// names (the surface not native) or any other item, in whichever
    /// state short of done — and is absent once every item is done.
    #[test]
    fn activate_host_line_carries_finish_setup_clause_while_items_missing() {
        let others_open = HostInstall {
            other_items_unfinished: true,
            ..HostInstall::default()
        };
        let cases = [
            (LiveSurface::Proxy, HostInstall::default(), true),
            (LiveSurface::Proxy, others_open, true),
            (LiveSurface::Native, others_open, true),
            (LiveSurface::Native, HostInstall::default(), false),
            (
                LiveSurface::ProxyNotServing {
                    port: 7654,
                    cause: ProxyDownCause::RedrawsRanOut,
                },
                HostInstall::default(),
                true,
            ),
        ];
        for (surface, host, expected) in cases {
            let line = host_line(&surface, Some(7654), host).unwrap_or_default();
            assert_eq!(
                line.ends_with("finish setup: min finalize-install"),
                expected,
                "clause expected={expected} for {surface:?} {host:?}: {line}"
            );
            assert_eq!(
                line.matches("min finalize-install").count(),
                usize::from(expected),
                "the pointer prints once or not at all: {line}"
            );
        }
    }

    /// NET-122's removal: `min finalize-install --undo` renders one annotated
    /// script per OS that removes everything the setup step installs, and
    /// every step of it tolerates what is already gone — a job or unit
    /// that is not loaded, a file or link that is not there — so it
    /// succeeds on a host it already cleaned.
    #[test]
    fn finalize_install_undo_removes_what_the_step_installs() {
        let channel = "/Library/Application Support/minimal/run/answerer.sock";
        let mac = macos_undo_command(channel);
        let linux = linux_undo_command("/run/minimal/answerer.sock");
        for script in [&mac, &linux] {
            let lines: Vec<&str> = script.lines().collect();
            assert_eq!(lines[0], "#!/bin/sh", "{script}");
            assert!(lines[1].starts_with("# Remove what `min finalize-install` installed"));
            assert!(
                lines[2].contains("min finalize-install --undo --show --script")
                    && lines[2].contains("sudo sh <this file>"),
                "{script}"
            );
            assert_eq!(lines[3], "set -eu", "{script}");
            assert!(sh_parses(script), "{script}");
            for statement in script_statements(&without_heredoc_bodies(script)) {
                assert!(
                    !statement.contains("sh -c") && !statement.contains("sudo"),
                    "{statement}"
                );
            }
        }

        // macOS: both jobs booted out (tolerating a job not loaded), the
        // two plists, the app bundle, the range script and the program an
        // install from before the bundle left removed, the range's
        // loopback aliases taken off, the resolver file with its
        // directory, and the channel's directories only when empty.
        let addresses = switch::loopback::range_hosts()
            .map(|addr| addr.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        for step in [
            format!("(launchctl bootout system/{ANSWERER_LAUNCHD_LABEL} 2>/dev/null || true)"),
            format!("(launchctl bootout system/{RANGE_UNIT_LABEL} 2>/dev/null || true)"),
            format!("rm -f {ANSWERER_PLIST_PATH} \"{channel}\""),
            format!(
                "rm -rf \"{MACOS_ANSWERER_BUNDLE_PATH}\" \"{MACOS_ANSWERER_BUNDLE_PATH}.old\" \
                 \"{LEGACY_MACOS_ANSWERER_PROGRAM_PATH}\""
            ),
            format!("rm -f {RANGE_PLIST_PATH} {RANGE_PROGRAM_PATH}"),
            "if pgrep -x minvmd >/dev/null 2>&1 ; then".to_string(),
            format!("echo '{MACOS_UNDO_VM_RUNNING_NOTE}' >&2"),
            format!("for addr in {addresses}; do"),
            "/sbin/ifconfig lo0 -alias \"$addr\" 2>/dev/null || true".to_string(),
            format!("rm -f {RESOLVER_FILE}"),
            "rmdir /etc/resolver 2>/dev/null || true".to_string(),
            "rmdir \"/Library/Application Support/minimal/run\" 2>/dev/null || true".to_string(),
            "rmdir \"/Library/Application Support/minimal\" 2>/dev/null || true".to_string(),
        ] {
            assert!(
                mac.contains(&step),
                "the macOS removal runs {step:?}: {mac}"
            );
        }
        assert!(
            !mac.contains("rmdir \"/Library/Application Support\""),
            "a directory that is not the step's is never removed: {mac}"
        );
        // The aliases come off only after the range unit is booted out, so
        // its program cannot put them back.
        let bootout_range = mac
            .find(&format!("launchctl bootout system/{RANGE_UNIT_LABEL}"))
            .expect("the range unit is booted out");
        let vm_check = mac
            .find("if pgrep -x minvmd")
            .expect("the removal checks for a running VM");
        assert!(
            bootout_range < vm_check,
            "the range unit is booted out before its aliases come off: {mac}"
        );
        // The service's removal is the step's own failure cleanup.
        assert!(
            mac.contains(&macos_service_removal("", channel, "")),
            "{mac}"
        );
        assert!(
            macos_command(15353, Some(&test_install())).contains(&macos_service_removal(
                "",
                &test_install().channel,
                "  "
            )),
            "the setup's failure block removes the same files"
        );

        // Linux: both units disabled and stopped (tolerating units that
        // are absent), the unit files and the program removed, the manager
        // reloaded, and the dedicated link reverted and deleted only when
        // the host has it.
        for step in [
            format!(
                "systemctl disable --now {ANSWERER_SYSTEMD_UNIT}.socket \
                 {ANSWERER_SYSTEMD_UNIT}.service 2>/dev/null || true"
            ),
            format!(
                "rm -f {ANSWERER_UNIT_SOCKET_PATH} {ANSWERER_UNIT_SERVICE_PATH} \
                 \"{LINUX_ANSWERER_PROGRAM_PATH}\""
            ),
            "systemctl daemon-reload || true".to_string(),
            format!("if [ -e /sys/class/net/{ZONE_LINK} ] ; then"),
            format!("  resolvectl revert {ZONE_LINK} 2>/dev/null || true"),
            format!("  ip link del {ZONE_LINK}"),
            "rm -f \"/run/minimal/answerer.sock\"".to_string(),
            "rmdir \"/run/minimal\" 2>/dev/null || true".to_string(),
            format!("rmdir \"{ANSWERER_PROGRAM_DIR}\" 2>/dev/null || true"),
            format!("systemctl disable {ZONE_LINK_SYSTEMD_UNIT}.service 2>/dev/null || true"),
            format!("rm -f {ZONE_LINK_UNIT_PATH}"),
        ] {
            assert!(
                linux.contains(&step),
                "the Linux removal runs {step:?}: {linux}"
            );
        }
        // The boot unit goes before the link, so nothing re-creates it.
        assert!(
            linux.find(&format!("rm -f {ZONE_LINK_UNIT_PATH}")).unwrap()
                < linux.find(&format!("ip link del {ZONE_LINK}")).unwrap(),
            "{linux}"
        );
        assert!(!linux.contains("rmdir \"/run\""), "{linux}");
        assert!(linux.contains(&linux_service_removal("", "")), "{linux}");
        // Linux: the other items the step installs come away too — the
        // user-namespace profile unloaded and its files removed, the
        // classifier tree by the step's own `--uninstall` (the script
        // carried whole, run only while the tree exists), and the kvm
        // membership the step recorded adding.
        for step in [
            format!("if [ -f {APPARMOR_PROFILE_RECORD} ] ; then"),
            format!("  if [ -f {APPARMOR_DIR}/minimald ] ; then"),
            format!("    apparmor_parser --remove {APPARMOR_DIR}/minimald 2>/dev/null || true"),
            format!(
                "  rm -f {APPARMOR_DIR}/minimald {APPARMOR_DIR}/tunables/minimald \
                 {APPARMOR_DIR}/tunables/minimald.d/local"
            ),
            format!("  rm -f {APPARMOR_PROFILE_RECORD}"),
            format!("elif [ -f {APPARMOR_DIR}/minimald ] ; then"),
            format!(
                "  echo 'note: {APPARMOR_DIR}/minimald was not installed by min finalize-install"
            ),
            format!("if [ -f {CLASSIFIER_TREE_RECORD} ] ; then"),
            format!("  if [ -d {CLASSIFIER_TREE_ROOT} ] ; then"),
            format!(
                "    bash -s -- --uninstall <<\\{CLASSIFIER_SCRIPT_HEREDOC} || classifier_held=1"
            ),
            format!("  [ -n \"$classifier_held\" ] || rm -f {CLASSIFIER_TREE_RECORD}"),
            format!("elif [ -d {CLASSIFIER_TREE_ROOT} ] ; then"),
            format!(
                "for unit in {PLACE_SYSTEMD_UNIT}.socket {PLACE_SYSTEMD_UNIT}.path \
                 {PLACE_SYSTEMD_UNIT}.service {CLASSIFIER_SYSTEMD_UNIT}.service ; do"
            ),
            "  systemctl disable --now \"$unit\" 2>/dev/null || true".to_string(),
            format!(
                "rm -f {PLACE_UNIT_SOCKET_PATH} {PLACE_UNIT_SERVICE_PATH} \
                 {LEGACY_PLACE_UNIT_PATH_PATH} {LEGACY_PLACE_UNIT_SERVICE_PATH} \
                 {CLASSIFIER_UNIT_SERVICE_PATH} {CLASSIFIER_PROGRAM_PATH}"
            ),
            format!("if [ -f {KVM_GROUP_RECORD} ] ; then"),
            "  while IFS= read -r kvm_user ; do".to_string(),
            "    [ -z \"$kvm_user\" ] || gpasswd -d \"$kvm_user\" kvm 2>/dev/null || true"
                .to_string(),
            format!("  done < {KVM_GROUP_RECORD}"),
            format!("if [ -f {TPM_GROUP_RECORD} ] ; then"),
            "  while read -r tpm_group tpm_user ; do".to_string(),
            "    [ -z \"$tpm_user\" ] || gpasswd -d \"$tpm_user\" \"$tpm_group\" 2>/dev/null || true"
                .to_string(),
            format!("  done < {TPM_GROUP_RECORD}"),
        ] {
            assert!(
                linux.contains(&step),
                "the Linux removal runs {step:?}: {linux}"
            );
        }
        // The classifier's removal, the one that can fail while the tree
        // is held, runs after every other item's.
        assert!(
            linux.find("gpasswd -d").unwrap() < linux.find("bash -s -- --uninstall").unwrap()
                && linux.find("apparmor_parser --remove").unwrap()
                    < linux.find("bash -s -- --uninstall").unwrap(),
            "{linux}"
        );
        assert!(
            linux.contains(&format!("{CLASSIFIER_SCRIPT}{CLASSIFIER_SCRIPT_HEREDOC}\n")),
            "the classifier's own step rides whole under its delimiter"
        );
        assert!(
            !CLASSIFIER_SCRIPT
                .lines()
                .any(|line| line == CLASSIFIER_SCRIPT_HEREDOC),
            "the delimiter never occurs in the script it delimits"
        );
        assert!(
            !mac.contains("apparmor_parser") && !mac.contains("gpasswd"),
            "{mac}"
        );
        assert!(
            linux_command(15353, Some(&test_install())).contains(&linux_service_removal("", "  ")),
            "the setup's failure block removes the same files"
        );
    }

    /// The tools the removal scripts run by name that change the host.
    /// [`run_confined`] finds each one in the test's stand-ins directory:
    /// the test's own stand-in, or one it writes that fails the way the
    /// real tool fails on a host without the item. `bash` is among them
    /// because it runs the classifier's step, and that heredoc names the
    /// real cgroup paths.
    const HOST_TOOLS: &[&str] = &[
        "apparmor_parser",
        "bash",
        "dscacheutil",
        "gpasswd",
        "ip",
        "killall",
        "launchctl",
        "pgrep",
        "resolvectl",
        "systemctl",
    ];

    /// The absolute paths a confined script may name outside its root.
    /// The script only reads or runs them; it changes neither. `/` and the
    /// `/*` pattern are the directory check's ([`root_dirs_function`]),
    /// which only reads.
    const HOST_PATHS_ALLOWED: &[&str] = &["/bin/sh", "/dev/null", "/", "/*"];

    /// Every absolute path `script` names where the shell acts on it. It
    /// skips comment lines and heredoc bodies: a heredoc body is input to
    /// the command before it, and [`run_confined`] stands that command in.
    /// A path starts at a `/` that opens a word, and ends at the next
    /// space, quote or shell operator.
    fn absolute_paths(script: &str) -> Vec<String> {
        let opens = |b: u8| b" \t\"'=(<>:;|&`".contains(&b);
        let closes = |b: u8| b" \t\"';)|&`<>".contains(&b);
        let mut paths = Vec::new();
        let mut heredoc: Option<String> = None;
        for line in script.lines() {
            if let Some(delimiter) = &heredoc {
                if line.trim() == delimiter {
                    heredoc = None;
                }
                continue;
            }
            if line.trim_start().starts_with('#') {
                continue;
            }
            if let Some((_, after)) = line.split_once("<<") {
                let word: String = after
                    .trim_start_matches(['-', '\\', '\'', '"'])
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !word.is_empty() {
                    heredoc = Some(word);
                }
            }
            let bytes = line.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'/' && (i == 0 || opens(bytes[i - 1])) {
                    let end = bytes[i..]
                        .iter()
                        .position(|&b| closes(b))
                        .map_or(bytes.len(), |n| i + n);
                    paths.push(String::from_utf8_lossy(&bytes[i..end]).into_owned());
                    i = end;
                } else {
                    i += 1;
                }
            }
        }
        paths
    }

    /// The absolute paths `script` names outside `root`, less
    /// [`HOST_PATHS_ALLOWED`]: the host paths a run of it could change.
    fn paths_outside(script: &str, root: &str) -> Vec<String> {
        absolute_paths(script)
            .into_iter()
            .filter(|path| {
                !(path == root
                    || path.starts_with(&format!("{root}/"))
                    || HOST_PATHS_ALLOWED.contains(&path.as_str()))
            })
            .collect()
    }

    /// `path` on the host whose `/` is `root`: the file a script rendered
    /// under `root` names for it.
    fn rooted(root: &std::path::Path, path: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!("{}{path}", root.display()))
    }

    /// Runs a removal script rendered under `root` with `/bin/sh`, with
    /// `stubs` first on `PATH` and then `/usr/bin:/bin`. Before it runs
    /// anything, it asserts that the script names no host path outside
    /// `root`, so a test that renders a script for the host fails here.
    /// It never reaches `rm`. Every tool in [`HOST_TOOLS`] that `stubs`
    /// lacks gets a stand-in that exits 1.
    /// A `find` stand-in for the directory check under `tree`: inside it,
    /// the real `find` with `-user root` read as this user; outside it, every
    /// path passes, as a stock host's ancestors do.
    pub(crate) fn root_dirs_find_stub(tree: &str) -> String {
        format!(
            "#!/bin/sh\n\
             p=$1; shift\n\
             case \"$p\" in '{tree}'|'{tree}'/*) ;; *) printf '%s\\n' \"$p\"; exit 0 ;; esac\n\
             exec /usr/bin/find \"$p\" $(printf '%s ' \"$@\" | sed \"s/-user root/-user $(id -un)/\")\n"
        )
    }

    pub(crate) fn run_confined(
        root: &std::path::Path,
        stubs: &std::path::Path,
        script: &str,
    ) -> std::process::Output {
        use std::os::unix::fs::PermissionsExt as _;
        let root_str = root.to_str().expect("the temp root is UTF-8");
        assert!(
            root.is_absolute() && root.parent().is_some() && root.is_dir(),
            "the root is a temp dir, never the host's /: {root_str}"
        );
        let outside = paths_outside(script, root_str);
        assert!(
            outside.is_empty(),
            "the script names host paths outside {root_str}, so the test does not run it: \
             {outside:?}\n{script}"
        );
        // The directory check asks `find` whether root owns each directory
        // on a path. Under the root, the stand-in answers for this user, so
        // a test's temp tree reads as root's while its modes still count;
        // above the root, it answers as root's.
        let find = stubs.join("find");
        if !find.exists() {
            std::fs::write(&find, root_dirs_find_stub(root_str)).unwrap();
            std::fs::set_permissions(&find, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        for tool in HOST_TOOLS {
            let path = stubs.join(tool);
            if !path.exists() {
                std::fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        std::process::Command::new("/bin/sh")
            .args(["-c", script])
            .env("PATH", format!("{}:/usr/bin:/bin", stubs.display()))
            .output()
            .expect("sh runs")
    }

    /// The removal scripts come from one root: rendered under a root, every
    /// path they name is inside it, and without that root they are byte
    /// for byte the scripts the host runs. So a test that renders under a
    /// temp root cannot miss a path, and the prefix changes nothing on the
    /// host.
    #[test]
    fn finalize_install_undo_renders_every_path_under_one_root() {
        let root = "/minimal-undo-test-root";
        let linux_channel = "/run/minimal/answerer.sock";
        let mac_channel = "/Library/Application Support/minimal/run/answerer.sock";
        for (rooted, host) in [
            (
                linux_undo_command_under(root, linux_channel),
                linux_undo_command(linux_channel),
            ),
            (
                macos_undo_command_under(root, mac_channel),
                macos_undo_command(mac_channel),
            ),
        ] {
            assert_eq!(
                paths_outside(&rooted, root),
                Vec::<String>::new(),
                "{rooted}"
            );
            assert_eq!(rooted.replace(root, ""), host);
        }
    }

    /// The guard [`run_confined`] runs catches a script rendered for the
    /// host: the host's removal scripts name the unit files, the program
    /// copies and the records, and none is inside a temp root.
    #[test]
    fn finalize_install_undo_guard_catches_host_paths() {
        let root = "/minimal-undo-test-root";
        let linux = paths_outside(&linux_undo_command("/run/minimal/answerer.sock"), root);
        for path in [
            PLACE_UNIT_SOCKET_PATH,
            PLACE_UNIT_SERVICE_PATH,
            LEGACY_PLACE_UNIT_PATH_PATH,
            LEGACY_PLACE_UNIT_SERVICE_PATH,
            CLASSIFIER_UNIT_SERVICE_PATH,
            CLASSIFIER_PROGRAM_PATH,
            ANSWERER_UNIT_SOCKET_PATH,
            ANSWERER_UNIT_SERVICE_PATH,
            ZONE_LINK_UNIT_PATH,
            KVM_GROUP_RECORD,
            TPM_GROUP_RECORD,
            CLASSIFIER_TREE_ROOT,
            "/run/minimal/answerer.sock",
        ] {
            assert!(linux.iter().any(|named| named == path), "{path}: {linux:?}");
        }
        let mac = paths_outside(&macos_undo_command("/run/answerer.sock"), root);
        for path in [RESOLVER_FILE, RANGE_PLIST_PATH, "/sbin/ifconfig"] {
            assert!(mac.iter().any(|named| named == path), "{path}: {mac:?}");
        }
        // The classifier's own step in its heredoc is not scanned: `bash`,
        // the command it is fed to, is always a stand-in.
        assert!(
            !linux.iter().any(|named| named.contains("cgroup.procs")),
            "{linux:?}"
        );
        assert_eq!(
            absolute_paths("rm -f /etc/x \"/usr/y\" 2>/dev/null\n# /var/z\ncat <<\\E\n/opt/w\nE\n"),
            ["/etc/x", "/usr/y", "/dev/null"]
        );
    }

    /// The removal succeeds on a clean host: every step run against an
    /// empty root, with every system tool a stand-in that fails the way
    /// the real one does when its target is not there, exits 0. The
    /// stand-ins record what ran, and the macOS script's absolute-path
    /// `ifconfig` is a stand-in under the root.
    #[test]
    fn finalize_install_undo_succeeds_on_a_clean_host() {
        use std::os::unix::fs::PermissionsExt as _;
        let host = tempfile::tempdir().expect("a temp dir");
        let root = host.path();
        let root_str = root.to_str().unwrap();
        let stubs = root.join("stubs");
        std::fs::create_dir(&stubs).unwrap();
        for tool in [
            "launchctl",
            "systemctl",
            "resolvectl",
            "rmdir",
            "ip",
            "pgrep",
        ] {
            let path = stubs.join(tool);
            std::fs::write(
                &path,
                "#!/bin/sh
echo \"$0 $*\" >&2
exit 1
",
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // `rm -f` succeeds on a missing file; the stand-in records and
        // succeeds the same way.
        let rm = stubs.join("rm");
        std::fs::write(
            &rm,
            "#!/bin/sh
echo \"$0 $*\" >&2
exit 0
",
        )
        .unwrap();
        std::fs::set_permissions(&rm, std::fs::Permissions::from_mode(0o755)).unwrap();
        // The script sends `ifconfig`'s stderr to /dev/null, so its
        // stand-in logs its calls to a file.
        let calls = root.join("calls");
        let ifconfig = rooted(root, "/sbin/ifconfig");
        std::fs::create_dir_all(ifconfig.parent().unwrap()).unwrap();
        std::fs::write(
            &ifconfig,
            format!(
                "#!/bin/sh\necho \"ifconfig $*\" >> {}\nexit 1\n",
                calls.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&ifconfig, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mac_channel = "/Library/Application Support/minimal/run/answerer.sock";
        for script in [
            macos_undo_command_under(root_str, mac_channel),
            linux_undo_command_under(root_str, "/run/minimal/answerer.sock"),
        ] {
            let output = run_confined(root, &stubs, &script);
            assert!(
                output.status.success(),
                "the removal succeeds on a clean host: {}\n{script}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !stderr.contains("/ip "),
                "no link to delete on a clean host"
            );
            assert!(
                !stderr.contains("apparmor_parser") && !stderr.contains("gpasswd"),
                "no profile to unload and no membership to take back on a clean host: {stderr}"
            );
        }
        // No VM running (`pgrep` exits 1): the macOS removal takes every
        // range alias off lo0, with no note.
        let calls_made = std::fs::read_to_string(&calls).unwrap_or_default();
        for addr in switch::loopback::range_hosts() {
            assert!(
                calls_made.contains(&format!("ifconfig lo0 -alias {addr}\n")),
                "the alias {addr} comes off lo0: {calls_made}"
            );
        }

        // A VM running (`pgrep` exits 0): the aliases stay, the note says
        // how to finish, and the rest of the removal still runs and succeeds.
        std::fs::remove_file(&calls).unwrap();
        let pgrep = stubs.join("pgrep");
        std::fs::write(&pgrep, "#!/bin/sh\necho \"$0 $*\" >&2\nexit 0\n").unwrap();
        std::fs::set_permissions(&pgrep, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = macos_undo_command_under(root_str, mac_channel);
        let output = run_confined(root, &stubs, &script);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}\n{script}");
        assert!(stderr.contains(MACOS_UNDO_VM_RUNNING_NOTE), "{stderr}");
        // #3939: the note asks for the VMs to stop only to take the IPs
        // off, and says the other items need no VM stopped.
        let note = MACOS_UNDO_VM_RUNNING_NOTE;
        assert!(
            note.starts_with(
                "note: a VM is running, so the loopback IPs boxes use stay on lo0. The other \
                 items come off without stopping a VM"
            ),
            "{note}"
        );
        let stop = note.find("stop every VM").expect("the note names the stop");
        assert!(
            note[..stop].ends_with("To remove the IPs as well, "),
            "the stop is only for removing the IPs: {note}"
        );
        assert!(
            !calls.exists(),
            "no alias comes off lo0 while a VM runs: {}",
            std::fs::read_to_string(&calls).unwrap_or_default()
        );
        assert!(
            stderr.contains(&format!("rm -f {root_str}{RESOLVER_FILE}")),
            "the rest of the removal runs: {stderr}"
        );
    }

    /// The profile comes away only when the step's record says the step
    /// installed it: with the record, the removal unloads it, removes its
    /// files and the record; without, a profile that is there (installed
    /// by `install-apparmor-profile.sh`) stays, named in a note.
    #[test]
    fn finalize_install_undo_removes_only_the_profile_it_recorded() {
        use std::os::unix::fs::PermissionsExt as _;
        let host = tempfile::tempdir().expect("a temp dir");
        let root = host.path();
        let stubs = root.join("stubs");
        std::fs::create_dir(&stubs).unwrap();
        // The stubs log their calls to a file: the script sends
        // `apparmor_parser`'s stderr to /dev/null, so stderr cannot tell.
        let calls = root.join("calls");
        for (tool, code) in [
            ("apparmor_parser", 0),
            ("systemctl", 1),
            ("resolvectl", 1),
            ("ip", 1),
            ("gpasswd", 1),
        ] {
            let path = stubs.join(tool);
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\necho \"{tool} $*\" >> {}\nexit {code}\n",
                    calls.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let apparmor_dir = rooted(root, APPARMOR_DIR);
        let record = rooted(root, APPARMOR_PROFILE_RECORD);
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        let profile = apparmor_dir.join("minimald");
        let tunable = apparmor_dir.join("tunables/minimald");
        let local = apparmor_dir.join("tunables/minimald.d/local");
        let script = linux_undo_command_under(root.to_str().unwrap(), "/run/minimal/answerer.sock");
        // Runs the removal; gives back the stubs' calls and the stderr.
        let run = || {
            let _ = std::fs::remove_file(&calls);
            let output = run_confined(root, &stubs, &script);
            assert!(
                output.status.success(),
                "the removal succeeds: {}\n{script}",
                String::from_utf8_lossy(&output.stderr)
            );
            (
                std::fs::read_to_string(&calls).unwrap_or_default(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        };

        // A profile the step did not record: it stays, with the note.
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
        for file in [&profile, &tunable, &local] {
            std::fs::write(file, "x").unwrap();
        }
        let (calls, stderr) = run();
        assert!(
            profile.is_file() && tunable.is_file() && local.is_file(),
            "{stderr}"
        );
        assert!(
            !calls.contains("apparmor_parser"),
            "an unowned profile is not unloaded: {calls}"
        );
        assert!(
            stderr.contains("was not installed by min finalize-install")
                && stderr.contains("apparmor_parser --remove"),
            "the note names the profile and how to remove it: {stderr}"
        );

        // The same profile with the record: unloaded, removed, record gone.
        std::fs::write(&record, "").unwrap();
        let (calls, stderr) = run();
        assert!(calls.contains("apparmor_parser --remove"), "{calls}");
        assert!(!stderr.contains("note:"), "{stderr}");
        for file in [&profile, &tunable, &local, &record] {
            assert!(!file.exists(), "{} is removed: {stderr}", file.display());
        }
        assert!(
            !local.parent().unwrap().exists(),
            "the empty local dir goes too"
        );

        // Nothing at all: silent.
        let (calls, stderr) = run();
        assert!(
            !calls.contains("apparmor_parser") && !stderr.contains("note:"),
            "{calls}\n{stderr}"
        );
    }

    /// A classifier tree still held (minimald or a box has a leaf) fails
    /// the step's own `--uninstall`, and the script is `set -e`: that
    /// removal runs last, so the kvm membership and its record (and every
    /// item before) still come away, and the script ends non-zero with
    /// the note naming what to stop.
    #[test]
    fn finalize_install_undo_removes_the_other_items_before_a_held_classifier_tree() {
        use std::os::unix::fs::PermissionsExt as _;
        let host = tempfile::tempdir().expect("a temp dir");
        let root = host.path();
        let stubs = root.join("stubs");
        std::fs::create_dir(&stubs).unwrap();
        let calls = root.join("calls");
        // `bash` stands for the classifier's `--uninstall`, failing the way
        // `die` does on a held tree; the service tools are absent-tolerant.
        for (tool, code) in [
            ("bash", 1),
            ("gpasswd", 0),
            ("systemctl", 1),
            ("resolvectl", 1),
            ("ip", 1),
        ] {
            let path = stubs.join(tool);
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\necho \"{tool} $*\" >> {}\nexit {code}\n",
                    calls.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let tree = rooted(root, CLASSIFIER_TREE_ROOT);
        std::fs::create_dir_all(&tree).unwrap();
        let tree_record = rooted(root, CLASSIFIER_TREE_RECORD);
        std::fs::create_dir_all(tree_record.parent().unwrap()).unwrap();
        std::fs::write(&tree_record, "").unwrap();
        let record = rooted(root, KVM_GROUP_RECORD);
        // Two users ran the step: both memberships come away.
        std::fs::write(&record, "alice\nbob\n").unwrap();
        let tpm_record = rooted(root, TPM_GROUP_RECORD);
        std::fs::write(&tpm_record, "tss alice\n").unwrap();
        let script = linux_undo_command_under(root.to_str().unwrap(), "/run/minimal/answerer.sock");
        let output = run_confined(root, &stubs, &script);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let calls = std::fs::read_to_string(&calls).unwrap_or_default();
        assert_eq!(
            output.status.code(),
            Some(1),
            "a held tree ends the script non-zero: {stderr}"
        );
        assert!(
            calls.contains("gpasswd -d alice kvm\n") && calls.contains("gpasswd -d bob kvm\n"),
            "every recorded membership comes away before the classifier runs: {calls}"
        );
        assert!(!record.exists(), "its record goes with it");
        assert!(
            calls.contains("gpasswd -d alice tss\n"),
            "the recorded TPM device group membership comes away: {calls}"
        );
        assert!(!tpm_record.exists(), "its record goes with it");
        assert!(calls.contains("bash -s -- --uninstall"), "{calls}");
        assert!(
            stderr.contains("classifier tree") && stderr.contains("still held"),
            "the note names what to stop: {stderr}"
        );
        assert!(
            tree_record.exists(),
            "a held tree keeps its record, so the next --undo tries again"
        );
    }

    /// The classifier tree comes away only when the step's record says
    /// the step installed it: with the record, the step's own `--uninstall`
    /// runs and the record goes; without, a tree that is there (the script
    /// run by hand) stays, named in a note, and the script still exits 0.
    #[test]
    fn finalize_install_undo_removes_only_the_classifier_tree_it_recorded() {
        use std::os::unix::fs::PermissionsExt as _;
        let host = tempfile::tempdir().expect("a temp dir");
        let root = host.path();
        let stubs = root.join("stubs");
        std::fs::create_dir(&stubs).unwrap();
        let calls = root.join("calls");
        // `bash` stands for the classifier's `--uninstall`, succeeding.
        for (tool, code) in [
            ("bash", 0),
            ("gpasswd", 0),
            ("systemctl", 1),
            ("resolvectl", 1),
            ("ip", 1),
        ] {
            let path = stubs.join(tool);
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\necho \"{tool} $*\" >> {}\nexit {code}\n",
                    calls.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let tree = rooted(root, CLASSIFIER_TREE_ROOT);
        std::fs::create_dir_all(&tree).unwrap();
        let tree_record = rooted(root, CLASSIFIER_TREE_RECORD);
        std::fs::create_dir_all(tree_record.parent().unwrap()).unwrap();
        let script = linux_undo_command_under(root.to_str().unwrap(), "/run/minimal/answerer.sock");
        let run = || {
            let _ = std::fs::remove_file(&calls);
            let output = run_confined(root, &stubs, &script);
            assert!(
                output.status.success(),
                "the removal succeeds: {}\n{script}",
                String::from_utf8_lossy(&output.stderr)
            );
            (
                std::fs::read_to_string(&calls).unwrap_or_default(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        };

        // A tree the step did not record: it stays, with the note.
        let (calls, stderr) = run();
        assert!(
            !calls.contains("bash -s -- --uninstall"),
            "an unowned tree is not uninstalled: {calls}"
        );
        assert!(
            stderr.contains("classifier tree")
                && stderr.contains("was not installed by min finalize-install")
                && stderr.contains("--uninstall"),
            "the note names the tree and how to remove it: {stderr}"
        );

        // The same tree with the record: uninstalled, record gone.
        std::fs::write(&tree_record, "").unwrap();
        let (calls, stderr) = run();
        assert!(calls.contains("bash -s -- --uninstall"), "{calls}");
        assert!(!stderr.contains("note:"), "{stderr}");
        assert!(!tree_record.exists(), "the record goes with the tree");

        // A record over no tree (the tree removed by hand): the record
        // goes, nothing runs.
        std::fs::write(&tree_record, "").unwrap();
        std::fs::remove_dir(&tree).unwrap();
        let (calls, _) = run();
        assert!(!calls.contains("bash -s -- --uninstall"), "{calls}");
        assert!(!tree_record.exists(), "a stale record is cleared");
    }

    /// The service is machine-wide and runs as one operator: `min
    /// finalize-install` refuses, before it runs anything, when the installed unit
    /// names another user, and runs over a unit that names this user or
    /// over none at all. The parse reads the unit's own bytes, so the
    /// decision is tested without a root-owned path.
    #[test]
    fn finalize_install_refuses_another_users_service() {
        /// `text` with `--admit-group _minimal` among its program
        /// arguments: inside the plist's `ProgramArguments` array, or on
        /// the service unit's `ExecStart=` line.
        fn shared_unit(text: &str) -> String {
            if let Some((before, after)) = text.split_once("<key>ProgramArguments</key>") {
                let (array, rest) = after.split_once("</array>").expect("the array closes");
                format!(
                    "{before}<key>ProgramArguments</key>{array}\
                     <string>--admit-group</string><string>_minimal</string></array>{rest}"
                )
            } else {
                text.lines()
                    .map(|line| {
                        if line.trim_start().starts_with("ExecStart=") {
                            format!("{line} --admit-group _minimal\n")
                        } else {
                            format!("{line}\n")
                        }
                    })
                    .collect()
            }
        }
        let install = AnswererInstall {
            operator: "alice".to_string(),
            ..test_install()
        };
        let plist = answerer_unit_plist(&install);
        let service = answerer_service_unit(&install);
        assert_eq!(plist_user_name(&plist), Some("alice"));
        assert_eq!(service_user(&service), Some("alice"));
        for (text, operator_of) in [
            (plist.as_str(), plist_user_name as fn(&str) -> Option<&str>),
            (service.as_str(), service_user),
        ] {
            let refusal = other_operator_refusal(Some(text), operator_of, "bob")
                .expect("another user's service is refused");
            assert!(
                refusal.contains("installed for the user alice"),
                "{refusal}"
            );
            assert!(refusal.contains("would replace their service"), "{refusal}");
            assert!(
                refusal.contains("removes it with `min finalize-install --undo`"),
                "the refusal keeps its remedy: {refusal}"
            );
            assert_eq!(
                other_operator_refusal(Some(text), operator_of, "alice"),
                None
            );
            assert_eq!(other_operator_refusal(None, operator_of, "bob"), None);
            // A shared service's unit (it admits a group) is nobody's to
            // replace: no refusal, whoever asks. The flag goes into the
            // unit's own program arguments, where the package puts it.
            let shared = shared_unit(text);
            assert_ne!(shared, text, "the fixture carries the flag");
            assert_eq!(
                other_operator_refusal(Some(&shared), operator_of, "bob"),
                None
            );
            assert_eq!(unit_admit_group(&shared), Some("_minimal"));
            assert_eq!(
                unit_admit_group("ExecStart=/x/minzoned --admit-group minimal --bindings /f"),
                Some("minimal")
            );
            // The flag's attached spelling, in a unit and in a plist.
            assert_eq!(
                unit_admit_group("ExecStart=/x/minzoned --admit-group=minimal --x"),
                Some("minimal")
            );
            assert_eq!(
                unit_admit_group(
                    "<key>ProgramArguments</key><array><string>/x/minzoned</string>\
                     <string>--admit-group=_minimal</string></array>"
                ),
                Some("_minimal")
            );
            assert_eq!(
                unit_admit_group("ExecStart=/x/minzoned --admit-group="),
                None
            );
            assert_eq!(unit_admit_group(text), None);
            // The flag is read from the program arguments only: the word
            // in a comment, a description or past the array is not one.
            assert_eq!(
                unit_admit_group("# --admit-group staff\nExecStart=/x/minzoned\n"),
                None
            );
            assert_eq!(
                unit_admit_group(
                    "<key>ProgramArguments</key><array><string>/x/minzoned</string>\
                     </array><key>Comment</key><string>--admit-group staff</string>"
                ),
                None
            );
            assert_eq!(
                unit_admit_group(
                    "<key>ProgramArguments</key><array><string>/x/minzoned</string>\
                     <string>--admit-group</string></array>"
                ),
                None,
                "a flag with no word after it names no group"
            );
            // A unit that is there but is not text is read closed: the
            // --undo guard refuses naming the file, as the step reader does.
            assert_eq!(
                unit_read(
                    "/x/unit",
                    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
                ),
                UnitRead::Absent
            );
            assert_eq!(
                unit_read("/x/unit", Ok(b"<plist/>".to_vec())),
                UnitRead::Text("<plist/>".to_string())
            );
            let binary = unit_read(
                "/x/unit",
                Ok(vec![0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0xff]),
            );
            let UnitRead::Unreadable(why) = &binary else {
                panic!("a binary plist is unreadable, not text: {binary:?}");
            };
            assert!(
                why.contains("/x/unit is not a text file") && why.contains("plutil -convert xml1"),
                "{why}"
            );
            let denied = unit_read(
                "/x/unit",
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
            );
            assert!(
                matches!(&denied, UnitRead::Unreadable(why) if why.starts_with("/x/unit could not be read")),
                "{denied:?}"
            );
            let refusal = unreadable_unit_refusal(why);
            assert!(
                refusal.contains("could not be read, so whether it is one user's")
                    && refusal.ends_with("Nothing was run."),
                "{refusal}"
            );
            // `--undo` over a shared unit is refused with the package named;
            // over one operator's, or none, it is not.
            let undo = shared_service_undo_refusal(&shared).expect("a shared unit refuses --undo");
            assert!(
                undo.contains("the members of the group _minimal")
                    && undo.contains("--undo` would remove it for all of them")
                    && undo.ends_with(SHARED_SERVICE_REMEDY),
                "{undo}"
            );
            assert_eq!(shared_service_undo_refusal(text), None);
            assert_eq!(
                other_operator_refusal(Some("no operator here"), operator_of, "bob"),
                None
            );
        }
    }

    /// The log's size-cap unit is one of the step's custody checks: the
    /// unit the step writes passes, and a missing unit, one root does not
    /// own, or one that runs other arguments re-surfaces the step. A cap
    /// that launchd did not load is removed, so the next read fails too.
    #[test]
    fn answerer_plist_sets_a_log_path_and_checks_its_cap() {
        let install = test_install();
        let cap = answerer_log_cap_plist(&install);
        let root = Some(FileCustody {
            owner: 0,
            mode: 0o644,
        });
        let arguments =
            plist_string_array(&cap, "ProgramArguments").expect("the cap names its arguments");
        assert_eq!(arguments[2], answerer_log_cap_script(), "{cap}");
        assert_eq!(answerer_log_cap_check(root, Some(&arguments)), None);

        let check = answerer_log_cap_check(None, None).expect("a missing cap fails");
        assert!(check.contains(ANSWERER_LOG_CAP_PLIST_PATH), "{check}");
        assert!(check.contains("missing"), "{check}");

        let foreign = Some(FileCustody {
            owner: 501,
            mode: 0o644,
        });
        assert!(answerer_log_cap_check(foreign, Some(&arguments)).is_some());

        let other = cap.replace(&xml_escape(&answerer_log_cap_script()), "exit 0");
        let other = plist_string_array(&other, "ProgramArguments").expect("still an array");
        let check = answerer_log_cap_check(root, Some(&other)).expect("other arguments fail");
        assert!(check.contains(MACOS_ANSWERER_LOG_PATH), "{check}");
        assert!(answerer_log_cap_check(root, None).is_some());

        let steps = macos_answerer_unit_steps(&install);
        assert!(
            steps.contains(&format!(
                "launchctl bootstrap system {ANSWERER_LOG_CAP_PLIST_PATH} || \
                 {{ rm -f {ANSWERER_LOG_CAP_PLIST_PATH} ;"
            )),
            "a cap that did not load is removed:\n{steps}"
        );
    }

    /// The answerer's launchd unit sends its stdout and stderr to a fixed,
    /// root-owned log, the file `min bug` collects, so a service that exits
    /// at start leaves its reason there. The step makes the log's directory
    /// before it loads the unit, caps the log's size, and `--undo` removes
    /// both. A unit from before the log re-surfaces the step.
    #[test]
    fn answerer_plist_sets_a_log_path() {
        let install = test_install();
        let plist = answerer_unit_plist(&install);
        let log = MACOS_ANSWERER_LOG_PATH;
        assert_eq!(
            log,
            format!("{MACOS_ANSWERER_LOG_DIR}/minzoned.log"),
            "the log sits in its own directory"
        );
        assert!(
            log.starts_with("/private/var/log/"),
            "the log is root's, never the caller's: {log}"
        );
        let home = std::env::var("HOME").unwrap_or_default();
        assert!(
            home.is_empty() || !log.starts_with(&home),
            "the log is not under $HOME: {log}"
        );
        for key in ["StandardOutPath", "StandardErrorPath"] {
            assert_eq!(
                plist_string_value(&plist, key),
                Some(log),
                "{key}:\n{plist}"
            );
        }
        assert_eq!(
            answerer_log_check(plist_string_value(&plist, "StandardErrorPath")),
            None
        );

        // A unit from before the log names none, and re-surfaces the step.
        let old = plist.replace(
            &format!("\t<key>StandardErrorPath</key>\n\t<string>{log}</string>\n"),
            "",
        );
        assert_eq!(plist_string_value(&old, "StandardErrorPath"), None);
        let check = answerer_log_check(None).expect("a unit with no log fails");
        assert!(check.contains(log), "{check}");
        let check = answerer_log_check(Some("/Users/u/.local/state/minimal/logs/minzoned.log"))
            .expect("a unit with another log fails");
        assert!(check.contains(log), "{check}");

        // The step makes the directory root's and the file the operator's,
        // before launchd loads the unit that names them.
        let steps = macos_answerer_unit_steps(&install);
        let load = steps
            .find(&format!("launchctl bootstrap system {ANSWERER_PLIST_PATH}"))
            .expect("the step loads the unit");
        for line in [
            format!("mkdir -p {MACOS_ANSWERER_LOG_DIR}\n"),
            format!("chown root:wheel {MACOS_ANSWERER_LOG_DIR}\n"),
            format!("chmod 0755 {MACOS_ANSWERER_LOG_DIR}\n"),
            format!("touch {log}\n"),
            format!("chown \"{}\" {log}\n", install.operator),
            format!("chmod 0644 {log}\n"),
        ] {
            let at = steps
                .find(&line)
                .unwrap_or_else(|| panic!("{line}:\n{steps}"));
            assert!(at < load, "{line} runs before the unit loads:\n{steps}");
        }

        // The size cap: written root's, loaded, and run as the operator.
        let cap = answerer_log_cap_plist(&install);
        assert!(steps.contains(&cap), "{steps}");
        assert!(
            steps.contains(&format!(
                "launchctl bootstrap system {ANSWERER_LOG_CAP_PLIST_PATH}"
            )),
            "{steps}"
        );
        assert_eq!(
            plist_string_value(&cap, "UserName"),
            Some(install.operator.as_str())
        );
        assert!(!cap.contains("__"), "{cap}");
        let script = answerer_log_cap_script();
        assert!(cap.contains(&xml_escape(&script)), "{cap}");
        assert!(
            !xml_escape(&script).contains('>'),
            "the script is escaped: {cap}"
        );
        for part in [
            format!("f={log};"),
            format!("-gt {ANSWERER_LOG_MAX_BYTES} ]"),
            format!("tail -c {ANSWERER_LOG_KEEP_BYTES} \"$f\""),
            "t=$(mktemp)".to_string(),
        ] {
            assert!(script.contains(&part), "{part}: {script}");
        }

        // `--undo` unloads the cap and removes its plist and the log.
        let undo = macos_undo_command("/run/answerer.sock");
        for line in [
            format!("(launchctl bootout system/{ANSWERER_LOG_CAP_LABEL} 2>/dev/null || true)\n"),
            format!("rm -f {ANSWERER_LOG_CAP_PLIST_PATH}\n"),
            format!("rm -rf {MACOS_ANSWERER_LOG_DIR}\n"),
        ] {
            assert!(undo.contains(&line), "{line}:\n{undo}");
        }
        assert_eq!(xml_escape("a&b<c>'\""), "a&amp;b&lt;c&gt;&apos;&quot;");
    }

    #[test]
    fn native_surface_needs_all_three_facts() {
        let port = 15353;
        let routes = routing_hook();
        let blocker: Option<&str> = None;
        // All three facts: native DNS is live.
        assert!(
            native_surface_at(&routes, port, true, true, blocker),
            "a routing hook on a bound answerer over a present range is native DNS"
        );
        // Each fact on its own is the difference between native and the
        // proxy, so each missing one must drop the verdict.
        assert!(
            !native_surface_at(&routes, port, false, true, blocker),
            "an unbound answerer cannot answer the zone natively"
        );
        assert!(
            !native_surface_at(&Hook::absent("test", "no hook"), port, true, true, blocker),
            "a host whose resolver does not route the zone reads the proxy"
        );
        assert!(
            !native_surface_at(&routes, port, true, false, blocker),
            "a host without the reserved range has no published addresses to resolve"
        );
        // A dead hook: the routing-domain hook is
        // configured — it routes — but the stub-bypass blocker says no host
        // process's lookups consult what it configures, so it is dead
        // configuration and the verdict must not be native on its word.
        assert!(
            !native_surface_at(&routes, port, true, true, Some("lookups bypass resolved")),
            "a hook no host process consults does not make native DNS live"
        );
    }

    #[tokio::test]
    async fn live_surface_prints_nothing_until_the_answerer_binds() {
        // No port on the reply — the daemon still bringing its answerer up
        // — and no bound report are both the read that changes nothing:
        // nothing prints, and an old daemon's silence is never mistaken
        // for an answerer that serves. The list's form reads the host not
        // at all until some VM's daemon reports a bound answerer, and a
        // VM that reports none keeps the arm that cannot misreport even
        // when a sibling VM's report paid for the read.
        let detection = (routing_hook(), None, RangeStep::not_needed());
        assert!(live_name_surface_at(&detection, None, true).await.is_none());
        assert!(
            live_name_surface_at(&detection, Some(15353), false)
                .await
                .is_none()
        );
        // And the list's form: no VM reporting a bound answerer means no
        // verdict for any of them — the read that changes nothing, however
        // many VMs carry it.
        let list = live_name_surfaces([(None, true), (Some(15353), false)].into_iter()).await;
        assert_eq!(
            list,
            [None, None],
            "no VM reporting a bound answerer leaves every verdict the read that \
             changes nothing"
        );
    }

    #[tokio::test]
    async fn live_surface_is_the_proxy_when_either_cheap_fact_is_missing() {
        let port = 15353;
        // A hook that does not route: proxy, settled without a probe.
        let absent = (
            Hook::absent("test", "no hook"),
            None,
            RangeStep::not_needed(),
        );
        assert_eq!(
            live_name_surface_at(&absent, Some(port), true).await,
            Some(LiveSurface::Proxy),
            "a host whose resolver does not route the zone prints the proxy as live"
        );
        // A dead hook: a routing hook whose stub-bypass blocker
        // makes it configuration no host process consults — the proxy, and
        // both verbs must read it, never native on the hook's word alone.
        let blocked = (
            routing_hook(),
            Some("lookups bypass resolved".to_string()),
            RangeStep::not_needed(),
        );
        assert_eq!(
            live_name_surface_at(&blocked, Some(port), true).await,
            Some(LiveSurface::Proxy),
            "a hook no host process consults is the proxy's story, on both verbs"
        );
    }

    /// NET-018's positive arm on the real host, on NET-018's verify line:
    /// the routing hook and the bound answerer are the two facts a table
    /// can spell, but the third — the reserved range on this host's own
    /// loopback — is a fact about a real loopback, so this arm runs the
    /// verdict's own bind probe against the host the suite runs on. Linux
    /// only: the whole `127/8` is local to `lo` there, so the probe always
    /// reads the range present and the arm takes the real path both verbs
    /// take to a native verdict — the same probe the daemon's
    /// session-start one mirrors (NET-123).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn activate_and_ls_report_native_surface_verdict_on_host() {
        let port = 15353;
        assert_eq!(
            live_name_surface_at(
                &(routing_hook(), None, RangeStep::not_needed()),
                Some(port),
                true
            )
            .await,
            Some(LiveSurface::Native),
            "a routing hook on a bound answerer over this host's present range is \
             native DNS, and both verbs print it"
        );
    }

    #[tokio::test]
    async fn native_verdict_and_advisory_cannot_disagree() {
        let port = 15353;
        // The two lines share one read, so the states they print from are
        // the same: a host the verdict calls native is a host the advisory
        // has nothing to say about, and a host the advisory must warn is
        // one the verdict calls the proxy.
        let detection = (routing_hook(), None, RangeStep::not_needed());
        let advisory = session_advisory_at(
            &detection,
            Some(port),
            false,
            Some(true),
            &AnswererStep::Installed,
        );
        assert!(
            advisory.is_none(),
            "a native verdict has no advisory: {advisory:?}"
        );
        let blocked = (
            routing_hook(),
            Some("lookups bypass resolved".to_string()),
            RangeStep::not_needed(),
        );
        assert!(
            session_advisory_at(
                &blocked,
                Some(port),
                false,
                Some(true),
                &AnswererStep::Installed
            )
            .is_some(),
            "the blocked hook is still the advisory's to say"
        );
        assert!(
            !native_surface_at(&blocked.0, port, true, true, blocked.1.as_deref()),
            "and it is the proxy the verdict names for the same read"
        );
        // The range-absent arm, the one state the daemon's interim flag
        // cannot vouch for: on a VM-backed host that flag reads the guest's
        // loopback, which always carries the range, so a host whose own
        // loopback lacks it is one only this host's read can name — and the
        // two lines must read it the one way. The verdict calls the proxy
        // for exactly this fact, so the advisory says the range is what is
        // missing rather than staying quiet on the daemon's `false`.
        let absent = session_advisory_at(
            &detection,
            Some(port),
            false,
            Some(false),
            &AnswererStep::Installed,
        )
        .expect("a host whose own loopback lacks the range is the advisory's to say");
        assert!(
            absent.contains("are not on this machine's loopback"),
            "the advisory names the missing range: {absent}"
        );
        assert!(
            !native_surface_at(&detection.0, port, true, false, None),
            "and the verdict for the same read is the proxy's, not native"
        );
    }

    /// One proxy verdict per surface (T93, NET-020): with a proxy-down
    /// sibling, the standalone cause line always prints, and the BOX NAMES
    /// line beside it never repeats the cause, whatever the verdict
    /// (Native, Proxy, none, or the pre-acquisition `ProxyNotServing`
    /// arm). No line names the reported port as serving or routing.
    #[test]
    fn a_proxy_down_sibling_is_named_once_beside_any_verdict() {
        let causes = [
            ProxyDownCause::PortHeld,
            ProxyDownCause::RedrawsRanOut,
            ProxyDownCause::PublishUnconfirmed,
            ProxyDownCause::PortHeldAfterStart { holder: None },
        ];
        for cause in causes {
            let down = ProxyDown {
                port: 19_911,
                cause: cause.clone(),
            };
            let serving = serving_proxy_port(Some(7_654), Some(&down));
            assert_eq!(serving, None, "a down proxy has no serving port");
            let verdicts = [
                None,
                Some(LiveSurface::Native),
                Some(LiveSurface::Proxy),
                Some(LiveSurface::ProxyNotServing {
                    port: 19_911,
                    cause: cause.clone(),
                }),
            ];
            for verdict in verdicts {
                let folded = verdict.map(|surface| surface_beside_proxy_down(surface, Some(&down)));
                let cause_line = proxy_down_line_beside(folded.as_ref(), Some(&down))
                    .expect("the cause always has its own row");
                assert!(
                    cause_line.contains("127.0.0.1:19911"),
                    "the cause row names the port: {cause_line}"
                );
                let mut lines = vec![cause_line];
                if let Some(surface) = folded.clone() {
                    let names = name_surface_line_beside(surface, serving, true, Some(&down));
                    if folded == Some(LiveSurface::Proxy) {
                        // The headline agrees with the HOSTNAME PROXY row.
                        let headline = match cause {
                            ProxyDownCause::PublishUnconfirmed => {
                                "<box>.min.internal: the hostname proxy is not confirmed yet"
                            }
                            _ => "<box>.min.internal: the hostname proxy is not serving",
                        };
                        assert_eq!(names, headline, "the BOX NAMES row for {cause:?}");
                    }
                    assert!(
                        !names.contains("127.0.0.1:19911")
                            && !names.contains("holds")
                            && !names.contains("by itself"),
                        "the BOX NAMES line does not repeat the cause: {names}"
                    );
                    lines.push(names);
                }
                let all = lines.join("\n");
                assert_eq!(
                    all.matches("127.0.0.1:19911").count(),
                    1,
                    "the cause is named exactly once for {folded:?}: {all}"
                );
                assert!(
                    !all.contains("also listens")
                        && !all.contains("opens through the HTTP proxy at"),
                    "no line names the down proxy as serving for {folded:?}: {all}"
                );
                assert!(
                    !matches!(folded, Some(LiveSurface::ProxyNotServing { .. })),
                    "a verdict beside a cause folds the cause out: {all}"
                );
            }
        }
        // Without a sibling nothing folds and no cause line prints.
        assert_eq!(
            surface_beside_proxy_down(LiveSurface::Proxy, None),
            LiveSurface::Proxy
        );
        assert_eq!(
            proxy_down_line_beside(Some(&LiveSurface::Native), None),
            None
        );
    }

    /// The install clause is the same words on both verbs: `min ls` appends
    /// [`install_clause`] to its surface row, and the host line ends with
    /// it, so the two cannot drift apart.
    #[test]
    fn both_verbs_end_with_the_same_install_clause() {
        let host = HostInstall {
            other_items_unfinished: true,
            ..HostInstall::default()
        };
        let clause = install_clause(install_unfinished(&LiveSurface::Proxy, host));
        assert_eq!(clause, "; finish setup: min finalize-install");
        assert!(
            host_line(&LiveSurface::Proxy, Some(15390), host)
                .is_some_and(|line| line.ends_with(clause)),
            "the host line ends with the clause"
        );
        assert!(
            !install_unfinished(&LiveSurface::Native, HostInstall::default())
                && install_clause(false).is_empty(),
            "a finished host has no clause"
        );
    }

    #[test]
    fn name_surface_line_says_which_surface_and_where_the_proxy_serves() {
        let native = name_surface_line(LiveSurface::Native, Some(15390));
        assert_eq!(
            native,
            "<box>.min.internal opens at its name on this machine; the HTTP proxy at \
             127.0.0.1:15390 opens it too",
            "the native arm names the surface and the proxy serving beside it (NET-019)"
        );
        let no_port = name_surface_line(LiveSurface::Native, None);
        assert!(
            !no_port.contains("HTTP proxy"),
            "with no port to name, the line must not claim the proxy serves: {no_port}"
        );
        assert_eq!(
            name_surface_line_at(LiveSurface::Native, Some(15390), false),
            "<box>.min.internal resolves on this machine; open it through the HTTP proxy \
             at 127.0.0.1:15390",
            "a listing whose boxes answer only at the fallback reads the resolve form"
        );
        let proxy = name_surface_line(LiveSurface::Proxy, Some(15390));
        assert_eq!(
            proxy,
            "<box>.min.internal opens through the HTTP proxy at 127.0.0.1:15390"
        );
        assert_eq!(
            name_surface_line(LiveSurface::Proxy, None),
            "<box>.min.internal: the hostname proxy is not serving"
        );
    }

    /// T110: the `min ls` BOX NAMES row states how a box name opens in the
    /// same words the activate host line uses, for every surface: with the
    /// box's ports at its own address, at the `127.0.0.1` fallback, through
    /// the proxy alone, and with the proxy not serving. The row says
    /// `<box>` where the line names the box, and the finish-setup clause
    /// is the same on both.
    #[test]
    fn ls_name_surface_matches_activate_host_line() {
        let held = LiveSurface::ProxyNotServing {
            port: 7654,
            cause: ProxyDownCause::PortHeld,
        };
        let unconfirmed = LiveSurface::ProxyNotServing {
            port: 7654,
            cause: ProxyDownCause::PublishUnconfirmed,
        };
        for surface in [
            LiveSurface::Native,
            LiveSurface::Proxy,
            held.clone(),
            unconfirmed,
        ] {
            for port in [Some(7654), None] {
                for host in [
                    HostInstall::default(),
                    HostInstall {
                        other_items_unfinished: true,
                        ..HostInstall::default()
                    },
                ] {
                    for at_own_address in [true, false] {
                        let activate = host_line_beside(&surface, port, host, None, at_own_address);
                        let row = with_install_pointer(
                            name_surface_line_at(surface.clone(), port, at_own_address),
                            install_unfinished(&surface, host),
                        );
                        // Where the address alone opens the box, the start
                        // prints no line under its result line, or the
                        // install clause alone.
                        let opens_at_address =
                            surface == LiveSurface::Native && (at_own_address || port.is_none());
                        let Some(activate) = activate else {
                            assert!(
                                opens_at_address && !install_unfinished(&surface, host),
                                "{surface:?} {port:?} {host:?} {at_own_address}"
                            );
                            continue;
                        };
                        // The install pointer never follows a full stop as
                        // a clause: after a sentence it is a sentence.
                        assert!(!activate.contains(".;"), "{activate}");
                        if opens_at_address {
                            assert_eq!(activate, "finish setup: min finalize-install");
                            continue;
                        }
                        // The words after the name are the row's.
                        let row = row.replace("<box>.min.internal", "");
                        assert_eq!(
                            activate,
                            row.trim_start_matches([':', ' ']),
                            "{surface:?} {port:?} {host:?} {at_own_address}"
                        );
                    }
                    assert_eq!(
                        host_line(&surface, port, host),
                        host_line_beside(&surface, port, host, None, true),
                    );
                }
            }
        }
        assert_eq!(
            host_line(&LiveSurface::Native, Some(7654), HostInstall::default()),
            None
        );
        assert_eq!(
            name_surface_line(LiveSurface::Native, Some(7654)),
            "<box>.min.internal opens at its name on this machine; the HTTP proxy at \
             127.0.0.1:7654 opens it too"
        );
        assert_eq!(
            name_surface_line_at(LiveSurface::Native, Some(7654), false),
            "<box>.min.internal resolves on this machine; open it through the HTTP proxy \
             at 127.0.0.1:7654"
        );
        assert_eq!(
            host_line_beside(
                &LiveSurface::Native,
                Some(7654),
                HostInstall::default(),
                None,
                false
            )
            .as_deref(),
            Some("resolves on this machine; open it through the HTTP proxy at 127.0.0.1:7654")
        );
        assert_eq!(
            name_surface_line(held, None),
            "<box>.min.internal: the hostname proxy is not serving: another program on \
             this machine holds 127.0.0.1:7654. It starts serving by itself when the port \
             is free."
        );
    }

    /// T93: the BOX NAMES row and the session-start message name *why*
    /// the hostname proxy is not serving — the port the failure is about
    /// and the cause the VM host daemon reported — instead of a bare "not
    /// serving". The two named causes are the two terminal publish
    /// outcomes: a port another program on this machine holds, and a
    /// redraw that ran out of tries. The old daemon's substituting state carries
    /// the cause in the state itself; the answerer row beside it claims
    /// nothing the status did not say, and the session start's read of
    /// it carries the cause whole, claiming no answerer facts of its own.
    #[tokio::test]
    async fn name_surface_names_why_the_proxy_is_not_serving() {
        let held = AnswererStatusReply {
            answerer: ZoneAnswererStatus::ProxyNotServing {
                port: 7_654,
                cause: ProxyDownCause::PortHeld,
            },
            proxy_down: None,
        };
        let line = name_surface_line(
            vm_host_name_surface(held)
                .await
                .expect("the terminal proxy failure settles a surface"),
            None,
        );
        assert!(
            line.contains(
                "the hostname proxy is not serving: another program on this machine holds \
                 127.0.0.1:7654"
            ),
            "the held port is named with its cause: {line}"
        );

        let redrawn = AnswererStatusReply {
            answerer: ZoneAnswererStatus::ProxyNotServing {
                port: 19_911,
                cause: ProxyDownCause::RedrawsRanOut,
            },
            proxy_down: None,
        };
        let line = name_surface_line(
            vm_host_name_surface(redrawn.clone())
                .await
                .expect("the terminal proxy failure settles a surface"),
            None,
        );
        assert!(
            line.contains("was already taken; the last was 127.0.0.1:19911"),
            "the exhausted redraw is named with its last port: {line}"
        );
        assert!(
            !line.contains("also listens"),
            "a proxy the VM host daemon reported down must not be said to serve: {line}"
        );

        // The session start's read of the same reply: the named cause is
        // the machine fact, and no answerer fact is claimed beside it.
        let read = host_answerer_read(redrawn.clone()).await;
        assert_eq!(
            read.proxy_down,
            Some((19_911, ProxyDownCause::RedrawsRanOut)),
            "the cause rides the session start's read whole"
        );
        assert_eq!(read.port, None, "a proxy failure carries no answerer port");
        assert!(!read.answerer_bound, "and no liveness proof is claimed");
        assert!(!read.held_no_channel, "it is not the no-channel arm");
        assert_eq!(
            vm_host_answerer_line(redrawn.answerer),
            None,
            "the answerer row claims nothing the status did not say"
        );
    }

    /// T93's sibling: a reply that carries the answerer's own state *and*
    /// the proxy's publish outcome keeps both — the answerer's facts ride
    /// beside the cause, not displaced by it, because the cause is a fact
    /// about the proxy and no verdict on the answerer. This is the shape
    /// the fix exists for: a hostname proxy down or unconfirmed no longer
    /// makes the answerer line or the answerer's reads vanish.
    #[tokio::test]
    async fn the_answerer_facts_ride_beside_a_down_proxy_sibling() {
        let reply = AnswererStatusReply {
            answerer: ZoneAnswererStatus::Holder { port: 7_656 },
            proxy_down: Some(ProxyDown {
                port: 19_911,
                cause: ProxyDownCause::RedrawsRanOut,
            }),
        };
        // The session start's read: the answerer's port and its liveness
        // query still run, and the cause rides whole beside them. The
        // query is this test's own stand-in, never a datagram to
        // 127.0.0.1:7656: any daemon's zone answerer on the machine running
        // the test holds that port, and would answer a real query.
        let probed = std::cell::Cell::new(None);
        let read = host_answerer_read_probing(reply.clone(), |port| {
            probed.set(Some(port));
            std::future::ready(false)
        })
        .await;
        assert_eq!(
            probed.get(),
            Some(7_656),
            "the liveness proof still ran at the holder's port"
        );
        assert_eq!(
            read.port,
            Some(7_656),
            "a holder's port is named even while the proxy is down"
        );
        assert!(
            !read.answerer_bound,
            "a query nobody answered proves no answerer"
        );
        assert!(
            !read.held_no_channel,
            "the holder is not the no-channel arm"
        );
        assert_eq!(
            read.proxy_down,
            Some((19_911, ProxyDownCause::RedrawsRanOut)),
            "the sibling cause rides the same read whole"
        );
        // A query the holder answers is the proof, cause or no cause.
        let live = host_answerer_read_probing(reply.clone(), |_| std::future::ready(true)).await;
        assert!(
            live.answerer_bound && live.port == Some(7_656),
            "an answered query reads as a bound answerer beside the down proxy: {live:?}"
        );
        assert_eq!(
            live.proxy_down,
            Some((19_911, ProxyDownCause::RedrawsRanOut)),
            "and the cause still rides beside it"
        );
        // The answerer row prints from the answerer field, not from the
        // cause — the DNS SERVICE line names the holder.
        assert_eq!(
            vm_host_answerer_line(reply.answerer.clone()),
            Some("this VM's host daemon answers its box names on 127.0.0.1:7656 (UDP)".to_string()),
            "the answerer line names the holder, cause or no cause"
        );
        // And the cause has a line of its own, naming neither surface as
        // live — the surface is the detection's to decide.
        assert_eq!(
            proxy_down_line(
                reply
                    .proxy_down
                    .as_ref()
                    .expect("the sibling cause is present")
            ),
            "the hostname proxy is not serving: every port Minimal tried for \
             it was already taken; the last was 127.0.0.1:19911",
            "the cause names itself on the line of its own"
        );
    }

    /// T93: a VM whose publish the VM host daemon could not confirm — no
    /// report from the guest, and no listener on the port it could
    /// attribute to this VM — is shown as unconfirmed on the BOX NAMES
    /// row, never as serving, even beside a serving port the reply carries.
    #[tokio::test]
    async fn name_surface_shows_an_unconfirmed_publish_as_unconfirmed() {
        let unconfirmed = AnswererStatusReply {
            answerer: ZoneAnswererStatus::ProxyNotServing {
                port: 19_917,
                cause: ProxyDownCause::PublishUnconfirmed,
            },
            proxy_down: None,
        };
        let line = name_surface_line(
            vm_host_name_surface(unconfirmed)
                .await
                .expect("an unconfirmed publish settles a surface"),
            Some(19_917),
        );
        assert!(
            line.starts_with("<box>.min.internal: the hostname proxy is not confirmed yet"),
            "the row says the publish is unconfirmed: {line}"
        );
        assert!(
            line.contains("127.0.0.1:19917"),
            "the row names the port: {line}"
        );
        assert!(
            !line.contains("also listens") && !line.contains("opens through the HTTP proxy at"),
            "an unconfirmed publish must not be said to serve: {line}"
        );
    }

    /// T93: a refusal the guest reports after an unconfirmed start leaves
    /// the VM up with no hostname proxy. The row and the session start say
    /// so — the port, its holder, and that the VM is up — never in the
    /// start failure's words.
    #[tokio::test]
    async fn name_surface_names_a_late_refusal_as_a_running_vm_without_a_proxy() {
        let late = AnswererStatusReply {
            answerer: ZoneAnswererStatus::ProxyNotServing {
                port: 19_918,
                cause: ProxyDownCause::PortHeldAfterStart {
                    holder: Some("pid 4242 (python3)".to_string()),
                },
            },
            proxy_down: None,
        };
        let line = name_surface_line(
            vm_host_name_surface(late)
                .await
                .expect("a late refusal settles a surface"),
            None,
        );
        assert_eq!(
            line,
            "<box>.min.internal: the hostname proxy is not serving: pid 4242 (python3) \
             holds 127.0.0.1:19918. It starts serving by itself when the port is free.",
            "the row names the port, the holder, and that the proxy comes back"
        );
        assert!(
            !line.contains("box names open only through it"),
            "a late refusal must not recycle the start failure's words: {line}"
        );

        let unnamed = LiveSurface::ProxyNotServing {
            port: 19_918,
            cause: ProxyDownCause::PortHeldAfterStart { holder: None },
        };
        let line = name_surface_line(unnamed, None);
        assert!(
            line.contains("another program on this machine holds 127.0.0.1:19918")
                && line.contains("It starts serving by itself when the port is free."),
            "an unnamed holder still names the port and the recovery: {line}"
        );
    }

    /// NET-021, NET-022: a held proxy port, at the start or after it, reads
    /// the same on the activate `names:` line and the `min ls` HOSTNAME
    /// PROXY row: the holder, the port, and that the proxy serves by itself
    /// once the port frees. The folded BOX NAMES row does not repeat it
    /// (NET-020). No surface tells the user to run `min stop` or to restart
    /// the VM.
    #[test]
    fn proxy_held_line_names_holder_without_restart() {
        let named = ProxyDown {
            port: 7_654,
            cause: ProxyDownCause::PortHeldAfterStart {
                holder: Some("pid 4242 (python3)".to_string()),
            },
        };
        let unnamed = ProxyDown {
            port: 7_654,
            cause: ProxyDownCause::PortHeld,
        };
        for (down, holder) in [
            (&named, "pid 4242 (python3)"),
            (&unnamed, "another program on this machine"),
        ] {
            let sentence = format!(
                "the hostname proxy is not serving: {holder} holds 127.0.0.1:7654. It \
                 starts serving by itself when the port is free."
            );
            // The `min ls` HOSTNAME PROXY row.
            assert_eq!(proxy_down_line(down), sentence);
            // The BOX NAMES row folded beside a Proxy verdict: no cause.
            let folded = surface_beside_proxy_down(LiveSurface::Proxy, Some(down));
            assert_eq!(
                name_surface_line_beside(folded, None, true, Some(down)),
                "<box>.min.internal: the hostname proxy is not serving"
            );
            // The line under a start's result line, on a finished host and
            // on one whose install pointer rides after the sentence.
            let cause = host_line_proxy_cause(Some(down), None).expect("the cause");
            let names = host_line_beside(
                &LiveSurface::Native,
                Some(7_654),
                HostInstall::default(),
                Some(&cause),
                true,
            )
            .expect("the proxy is down");
            assert_eq!(names, sentence);
            let unfinished = host_line_beside(
                &LiveSurface::Proxy,
                Some(7_654),
                HostInstall::default(),
                Some(&cause),
                true,
            )
            .expect("the proxy is down");
            assert_eq!(
                unfinished,
                format!("{sentence} Finish setup: min finalize-install")
            );
            for line in [&sentence, &names, &unfinished] {
                assert!(
                    !line.contains("min stop") && !line.contains("restart"),
                    "a held port needs no restart: {line}"
                );
            }
        }

        // The holder's name comes from the process that holds the port, so
        // its control characters never reach the terminal.
        let hostile = ProxyDown {
            port: 7_654,
            cause: ProxyDownCause::PortHeldAfterStart {
                holder: Some("pid 7 (\u{1b}[2Jevil\u{7}\r\n)".to_string()),
            },
        };
        let line = proxy_down_line(&hostile);
        assert_eq!(
            line,
            "the hostname proxy is not serving: pid 7 ([2Jevil) holds 127.0.0.1:7654. It \
             starts serving by itself when the port is free."
        );
        assert!(!line.chars().any(char::is_control), "{line:?}");
    }

    #[cfg(any(test, target_os = "macos"))]
    #[test]
    fn resolver_file_hook_parses_nameserver_and_port() {
        let hook = resolver_file_hook(Some("nameserver 127.0.0.1\nport 15353\n"));
        assert_eq!(hook.port, Some(15353));
        assert!(hook.routes(15353));
        assert!(!hook.routes(15354));
    }

    #[cfg(any(test, target_os = "macos"))]
    #[test]
    fn resolver_file_hook_states_its_gaps() {
        assert_eq!(resolver_file_hook(None).port, None);
        assert!(
            resolver_file_hook(Some("search example.com\n"))
                .detail
                .contains("no `nameserver` directive"),
            "a file without a nameserver says so"
        );
        let no_port = resolver_file_hook(Some("nameserver 127.0.0.1\n"));
        assert_eq!(no_port.port, None);
        assert!(
            no_port.detail.contains("no `port` directive"),
            "{}",
            no_port.detail
        );
        let other = resolver_file_hook(Some("nameserver 10.0.0.1\nport 15353\n"));
        assert_eq!(other.port, None, "a foreign nameserver does not route here");
    }

    #[cfg(any(test, not(target_os = "macos")))]
    #[test]
    fn routing_domain_hook_finds_the_carrying_link_and_its_port() {
        let domain = "Global Domains: ~.\nLink 2 (enp3s0): ~min.internal\nLink 3 (wlp3s0): lab.example.com\n";
        let dns = "Global: 10.0.0.1\nLink 2 (enp3s0): 127.0.0.1:15353\nLink 3 (wlp3s0): 192.168.1.1 1.1.1.1\n";
        let hook = routing_domain_hook(Some(domain), Some(dns));
        assert_eq!(hook.port, Some(15353));
        assert!(hook.routes(15353));
        assert!(
            hook.source.contains("enp3s0"),
            "the hook names the carrying link: {}",
            hook.source
        );
    }

    #[cfg(any(test, not(target_os = "macos")))]
    #[test]
    fn routing_domain_hook_states_its_gaps() {
        let domain = "Global Domains: ~.\nLink 3 (wlp3s0): lab.example.com\n";
        let absent = routing_domain_hook(Some(domain), None);
        assert_eq!(absent.port, None);
        assert!(
            absent.detail.contains("no link carries"),
            "{}",
            absent.detail
        );

        assert_eq!(routing_domain_hook(None, None).port, None);

        // The bare (search-and-routing) form of the zone still routes it.
        let domain = "Link 2 (enp3s0): min.internal\n";
        let dns = "Link 2 (enp3s0): 1.1.1.1 127.0.0.1:15353\n";
        let hook = routing_domain_hook(Some(domain), Some(dns));
        assert_eq!(hook.port, Some(15353));

        // A carrying link whose DNS server is not the answerer is a hook
        // that does not route — the advisory must say so, not stay quiet.
        let dns = "Link 2 (enp3s0): 192.168.1.1\n";
        let hook = routing_domain_hook(Some(domain), Some(dns));
        assert_eq!(hook.port, None);
        assert!(hook.detail.contains("no 127.0.0.1"), "{}", hook.detail);
    }

    #[cfg(any(test, target_os = "macos"))]
    #[test]
    fn macos_command_writes_the_resolver_file_with_its_port() {
        let command = macos_command(15353, None);
        assert!(command.contains(RESOLVER_FILE), "{command}");
        assert!(
            command.contains("nameserver 127.0.0.1\\nport 15353\\n"),
            "{command}"
        );
        assert!(command.starts_with("#!/bin/sh\n"), "{command}");
    }

    /// Both macOS scripts end by asking the system to re-read its resolver
    /// configuration and drop the cache it holds: the install script after
    /// the answerer is up (configd loads the file on its own schedule, and
    /// a negative answer cached before the file existed must not stand),
    /// the undo script after the resolver file is gone (its answers must
    /// not outlive it). Each line tolerates the tool being absent — the
    /// scripts must succeed on a host without them, `set -eu` and all.
    #[cfg(any(test, target_os = "macos"))]
    #[test]
    fn macos_scripts_flush_the_system_resolver_cache() {
        let flush = "dscacheutil -flushcache 2>/dev/null || true";
        let hup = "killall -HUP mDNSResponder 2>/dev/null || true";
        // With the answerer step: the flush follows the channel coming up,
        // so the cache is dropped over a zone the answerer already serves.
        let install = test_install();
        let script = macos_names_steps(15353, Some(&install));
        let up_at = script
            .rfind("[ -S ")
            .expect("the script waits on the channel");
        for line in [flush, hup] {
            let at = script
                .find(line)
                .unwrap_or_else(|| panic!("{line}: {script}"));
            assert!(
                up_at < at,
                "the flush follows the answerer's channel coming up: {script}"
            );
        }
        // Without the answerer step the flush still runs, after the range
        // unit the script installs.
        let bare = macos_names_steps(15353, None);
        let range_at = bare
            .find(&format!("launchctl bootstrap system {RANGE_PLIST_PATH}"))
            .expect("the script loads the range unit");
        for line in [flush, hup] {
            let at = bare.find(line).unwrap_or_else(|| panic!("{line}: {bare}"));
            assert!(
                range_at < at,
                "the flush follows the range unit's load: {bare}"
            );
        }
        // The undo script flushes after the resolver file and its
        // directory are gone, so its cached answers do not outlive them.
        let undo = macos_undo_command(&install.channel);
        let gone_at = undo
            .find(&format!("rm -f {RESOLVER_FILE}"))
            .expect("the undo removes the resolver file")
            .max(
                undo.find("rmdir /etc/resolver")
                    .expect("the undo removes the resolver directory"),
            );
        for line in [flush, hup] {
            let at = undo.find(line).unwrap_or_else(|| panic!("{line}: {undo}"));
            assert!(
                gone_at < at,
                "the flush follows the resolver file's and directory's removal: {undo}"
            );
        }
    }

    // The answerer's copy can refuse (a directory on its path that fails
    // custody, a hash that moved, a failed Developer ID check), so it runs
    // before the step changes anything: a refusal leaves no resolver file
    // and no range unit behind.
    #[test]
    fn copy_runs_before_anything_changes_the_host() {
        let bare = test_install();
        let bundled = AnswererInstall {
            bundle: vec![BundleFile {
                path: "Contents/Info.plist".to_string(),
                sha256: "0".repeat(64),
            }],
            ..test_install()
        };
        for install in [&bare, &bundled] {
            let command = macos_names_steps(15353, Some(install));
            let check_at = command
                .find(ROOT_DIRS_CALL)
                .expect("the directory check is named");
            for changes in [
                "mkdir -p /etc/resolver".to_string(),
                RESOLVER_FILE.to_string(),
                format!("cat > {RANGE_PLIST_PATH}"),
                format!("launchctl bootstrap system {RANGE_PLIST_PATH}"),
            ] {
                let at = command.find(&changes).expect("the step is named");
                assert!(check_at < at, "the check runs before {changes}: {command}");
            }
        }
        let command = linux_names_steps(15353, Some(&bare));
        let check_at = command
            .find(ROOT_DIRS_CALL)
            .expect("the directory check is named");
        for changes in [
            format!("ip link add {ZONE_LINK}"),
            format!("resolvectl dns {ZONE_LINK}"),
            format!("cat > {ANSWERER_UNIT_SOCKET_PATH}"),
        ] {
            let at = command.find(&changes).expect("the step is named");
            assert!(check_at < at, "the check runs before {changes}: {command}");
        }
    }

    // NET-123's privileged step, in the one script NET-122 already
    // renders (design §7.1): the script's own bytes do the whole install —
    // the program and the plist are written from what the command carries,
    // not staged, not copied, not read from anywhere user-writable — and
    // the boot step loads last, so a re-run replaces the unit rather than
    // dying on its label. Pinned here on the text the render builds from
    // the same templates the e2e runs; the operator-run
    // `local_range_reserved_by_privileged_step` (MINIMAL_E2E_PRIVILEGED=1,
    // a macOS host with passwordless sudo) proves this command against a
    // real launchd.
    #[test]
    fn advisory_command_reserves_the_range_on_macos() {
        let install = test_install();
        let command = macos_command(15353, Some(&install));
        // The three files, written in order: the resolver file first
        // (NET-122's step, unchanged), then the unit's program and plist.
        let resolver_at = command
            .find(RESOLVER_FILE)
            .expect("the resolver step is named");
        let program_at = command
            .find(&format!("cat > {RANGE_PROGRAM_PATH}"))
            .expect("the program step is named");
        let plist_at = command
            .find(&format!("cat > {RANGE_PLIST_PATH}"))
            .expect("the plist step is named");
        assert!(
            resolver_at < program_at,
            "the resolver file is written before the range step's files: {command}"
        );
        assert!(program_at < plist_at, "{command}");
        // The directories the three files live in are made first — a stock
        // host has no `/etc/resolver` and no `/Library/PrivilegedHelperTools`
        // either.
        let mkdir_at = command
            .find(&format!(
                "mkdir -p /etc/resolver {RANGE_PROGRAM_DIR} {RANGE_PLIST_DIR}"
            ))
            .expect("the directory step is named");
        assert!(mkdir_at < resolver_at, "{command}");
        // The bytes the command writes are the bytes the render builds: the
        // heredoc bodies are byte-identical to the rendered program and to
        // the plist template, under their quoted delimiters — no staged
        // copy, no `$PATH` lookup, no argument, no environment, no file
        // read feeds either one.
        let program = range_program();
        assert!(
            command.contains(&program),
            "the command carries the rendered program's own bytes: {command}"
        );
        assert!(
            command.contains(RANGE_UNIT_PLIST),
            "the command carries the plist's own bytes: {command}"
        );
        assert!(
            command.contains(&format!("<<\\{RANGE_PROGRAM_HEREDOC}"))
                && command.contains(&format!("<<\\{RANGE_PLIST_HEREDOC}")),
            "the heredoc delimiters are quoted, so the bodies write byte for byte: {command}"
        );
        // The script must parse in the shell `sudo sh` runs it in.
        assert!(
            sh_parses(&command),
            "the script must parse in the shell it runs in: {command}"
        );
        // Fail closed: the script opens with `set -eu`, and every step is
        // its own statement, because POSIX ignores `-e` for every command
        // of an `&&` list except its last: a `mkdir` or `printf` that
        // failed inside one would short-circuit its list silently and the
        // script would run on, the plist landing beside a resolver file
        // that did not, `launchctl bootstrap` loading the stale program,
        // and the script exiting 0 over a host it half-configured. As
        // statements, the first failure stops the script before any later
        // step runs.
        assert!(
            command.lines().any(|line| line == "set -eu"),
            "the script fails closed — set -eu before any step: {command}"
        );
        assert!(
            !command.contains("&&"),
            "no step hides inside an && list, where set -e reaches only the \
             last command: {command}"
        );
        // The range's steps outside the two bodies substitute nothing — no
        // `$`, no backtick — and the bodies themselves are quoted-delimiter
        // (asserted above), so a backtick inside one (the program's comments
        // carry markdown) writes rather than runs. The log cap's plist is a
        // quoted-delimiter body too: its shell line runs under launchd, not
        // here.
        let steps_only = command
            .replace(&root_dirs_function(), "")
            .replace(&program, "")
            .replace(RANGE_UNIT_PLIST, "")
            .replace(&answerer_log_cap_plist(&install), "");
        let (range_steps, answerer_steps) = steps_only
            .split_once("\n# The box-name service's program")
            .expect("the answerer service's step follows the range's");
        assert!(
            !range_steps.contains('$')
                && !script_statements(&steps_only)
                    .iter()
                    .any(|statement| statement.contains('`')),
            "the range's steps substitute nothing — the bytes they write are the bytes \
             they carry: {range_steps}"
        );
        // The answerer's steps substitute only the verified copy's own
        // names: the path component it walks, the links it follows on the
        // way and its count of them, its temp file and its hash.
        let copy_names = answerer_steps
            .replace("$(dirname ", "")
            .replace("${p%\"${p##*[!/]}\"}", "")
            .replace("${p:-/}", "")
            .replace("$(readlink ", "")
            .replace("${t%x}", "")
            .replace("${t%?}", "")
            .replace("$((n + 1))", "")
            .replace("$n", "")
            .replace("$#", "")
            .replace("$1", "")
            .replace("$@", "")
            .replace("$p", "")
            .replace("$(mktemp ", "")
            .replace("$(shasum ", "")
            .replace("${h%% *}", "")
            .replace("$t", "")
            .replace("$h", "");
        assert!(
            !copy_names.contains('$'),
            "the answerer's steps substitute nothing but the copy's own names: {answerer_steps}"
        );
        // The range's steps copy nothing in from anywhere, user-writable or
        // not. The answerer service's step after them (NET-122's host
        // service) copies exactly one program — the daemon's own binary,
        // which cannot ride in the command — and only to the root-owned
        // path its custody checks read back, through a pinned temp copy.
        assert!(
            !script_statements(range_steps)
                .iter()
                .any(|statement| statement.contains("cp ") || statement.contains("install ")),
            "nothing is copied in for the range, user-writable or not: {range_steps}"
        );
        assert_eq!(
            answerer_steps.matches("install -m ").count(),
            1,
            "the answerer step copies its one program: {answerer_steps}"
        );
        assert!(
            answerer_steps.contains(&format!(
                "install -m 0755 -o root -g wheel \"{}\" \"$t\"",
                install.source
            )) && answerer_steps
                .contains(&format!("mv -f \"$t\" \"{MACOS_ANSWERER_PROGRAM_PATH}\"")),
            "the copy lands at the root-owned path: {answerer_steps}"
        );
        // Root owns both files, at the exact modes the custody checks
        // verify, before launchd ever reads them.
        assert!(
            command.contains(&format!(
                "chown root:wheel {RANGE_PROGRAM_PATH} {RANGE_PLIST_PATH}"
            )),
            "both files are converged to root's ownership: {command}"
        );
        assert!(
            command.contains(&format!("chmod 0755 {RANGE_PROGRAM_PATH}")),
            "the program is root's alone to run: {command}"
        );
        assert!(
            command.contains(&format!("chmod 0644 {RANGE_PLIST_PATH}")),
            "the plist is root's alone to write: {command}"
        );
        // The boot step loads last: the old unit is booted out first — so a
        // re-run replaces it and re-runs the program rather than dying on
        // the label collision — then the new one is bootstrapped, which
        // loads it into the system domain, where launchd starts it at once,
        // asynchronously, so the range appears within about a second, and
        // its RunAtLoad re-applies the range at every boot after.
        let bootout = format!("(launchctl bootout system/{RANGE_UNIT_LABEL} 2>/dev/null || true)");
        let bootout_at = command.find(&bootout).expect("the boot-out step is named");
        let bootstrap = format!("launchctl bootstrap system {RANGE_PLIST_PATH}");
        let bootstrap_at = command
            .find(&bootstrap)
            .expect("the bootstrap step is named");
        assert!(
            plist_at < bootout_at,
            "the files are installed before the unit loads: {command}"
        );
        assert!(
            bootout_at < bootstrap_at,
            "the old unit is booted out before the new one loads: {command}"
        );
        // The answerer's copy runs before all of it, and its unit after:
        // the copy is the part that can refuse, the unit the part that
        // needs the range.
        assert!(
            command
                .find("\n# The box-name service's program")
                .expect("the answerer's copy is named")
                < mkdir_at,
            "the answerer's copy runs before the step changes the host: {command}"
        );
        assert!(
            bootstrap_at
                < command
                    .find("\n# The box-name service: a launchd unit")
                    .expect("the answerer service's unit step is named"),
            "the range unit loads before the answerer service's unit: {command}"
        );
        // And the resolver step is still NET-122's: the same file, the same
        // port, in the same one command — the range step stands beside it,
        // not in front of it.
        assert!(
            command.contains("nameserver 127.0.0.1\\nport 15353\\n"),
            "{command}"
        );
    }

    /// The rendered program applies exactly the reserved range and nothing
    /// else (NET-123): the addresses it walks are exactly the usable host
    /// addresses of the /24 — the addresses the bind probe probes — each one
    /// applied by a single absolute-path `ifconfig` alias as a `/32` on lo0,
    /// and an address lo0 already carries is skipped rather than re-added,
    /// so a re-run adds only the missing aliases and removes nothing. The
    /// program reads no argument, no environment variable and no file — its
    /// one read is the interface's own state, reported by the same
    /// absolute-path tool — so nothing user-writable can change what the
    /// boot step applies.
    #[test]
    fn range_program_applies_exactly_the_reserved_range() {
        let program = range_program();
        let lines: Vec<&str> = program.lines().collect();
        assert_eq!(
            lines.first(),
            Some(&"#!/bin/sh"),
            "the unit's program is a /bin/sh script: {program}"
        );
        // The walk: exactly the range's host addresses, in probe order, and
        // no address outside the range.
        let walk = lines
            .iter()
            .find(|line| line.starts_with("for addr in ") && line.ends_with("; do"))
            .copied()
            .unwrap_or_else(|| panic!("the program walks the range's addresses: {program}"));
        let list = walk
            .strip_prefix("for addr in ")
            .and_then(|rest| rest.strip_suffix("; do"))
            .expect("the walk line is `for addr in <addresses>; do`");
        let walked: Vec<String> = list.split_whitespace().map(str::to_string).collect();
        let expected: Vec<String> = switch::loopback::range_hosts()
            .map(|addr| addr.to_string())
            .collect();
        assert_eq!(
            walked, expected,
            "the program walks exactly the addresses the bind probe probes — every \
             usable host address of the /24 and no address outside it: {program}"
        );
        // The one application form: an absolute-path `ifconfig` alias with
        // the /32 mask, guarded by the skip over what lo0 already carries.
        assert!(
            program.contains(
                "case \"$present\" in *\"inet $addr netmask 0xffffffff\"*) ;; *) \
                 /sbin/ifconfig lo0 alias \"$addr\" netmask 255.255.255.255 ;; esac"
            ),
            "each address is applied as one /32 lo0 alias by absolute path, the mask \
             given with the netmask keyword, skipped when lo0 already carries it at \
             /32: {program}"
        );
        assert_eq!(
            program.matches("/sbin/ifconfig").count(),
            2,
            "ifconfig appears exactly twice — the read of the interface's own state \
             and the alias — both by absolute path: {program}"
        );
        // No address outside the range is named anywhere the program acts:
        // every IPv4-shaped literal on its working lines is one of the
        // walked addresses or the /32 mask.
        let addresses: std::collections::BTreeSet<String> = expected.iter().cloned().collect();
        for line in lines.iter().filter(|line| !line.starts_with('#')) {
            for word in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '.') {
                if word.parse::<Ipv4Addr>().is_ok() {
                    assert!(
                        addresses.contains(word) || word == "255.255.255.255",
                        "the program names no address outside the reserved range \
                         ({word}): {program}"
                    );
                }
            }
        }
        // The program substitutes nothing but its own reads: no positional
        // argument, no environment variable, no file read in — the only
        // identifiers behind its `$` signs are its own two and the one
        // command substitution.
        for rest in program.split('$').skip(1) {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            assert!(
                rest.starts_with('(') || name == "present" || name == "addr",
                "the program substitutes nothing but its own reads (found {name:?}) — \
                 no argument, no environment variable, no file: {program}"
            );
        }
        assert!(
            !program.contains('<'),
            "the program reads no file — nothing redirects one in: {program}"
        );
        assert!(
            !program.contains("127.0.0.1"),
            "the program applies the range, not the interim address: {program}"
        );
        assert!(
            program.contains("set -e"),
            "an alias that fails fails the program, so the unit says so: {program}"
        );
    }

    /// The custody checks over the range unit — NET-123's privileged step,
    /// checked where the hook is detected: root owns both files with no
    /// group or other write, the plist's `ProgramArguments` names the
    /// root-owned program path, and the loaded job under the label runs
    /// that same path, so files copied in without the unit behind them — or
    /// a job loaded from elsewhere under the label — are not mistaken for
    /// the unit. The first check that does not hold is the one the advisory
    /// and the bundle name.
    #[test]
    fn range_step_custody_is_root_owned() {
        // Root's facts: the state the command installs — installed, custody
        // holding, which is the advisory's quiet arm beside the probe's
        // present.
        let step = range_step_over(&root_owned_facts());
        assert_eq!(step.state, RangeStepState::Installed);
        assert!(step.custody_holds(), "root's files hold custody: {step:?}");
        assert_eq!(step.failed_check, None);

        // Neither file: absent, and no custody question arises — the
        // interim's state, whose fact is the range's, not the unit's.
        assert_eq!(
            range_step_over(&RangeFacts::default()).state,
            RangeStepState::Absent
        );

        // The program a user owns, however it reads otherwise: custody
        // fails, naming the file and the ownership it read.
        let mut facts = root_owned_facts();
        facts.program = Some(FileCustody {
            owner: 501,
            mode: 0o755,
        });
        let step = range_step_over(&facts);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        let check = step.failed_check.as_deref().expect("the check is named");
        assert!(check.contains(RANGE_PROGRAM_PATH), "{check}");
        assert!(
            check.contains("uid 501"),
            "the check names the owner it read: {check}"
        );

        // Group-writable is not root's alone, whoever owns it.
        let mut facts = root_owned_facts();
        facts.plist = Some(FileCustody {
            owner: 0,
            mode: 0o666,
        });
        let step = range_step_over(&facts);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        let check = step.failed_check.as_deref().expect("the check is named");
        assert!(
            check.contains(RANGE_PLIST_PATH) && check.contains("666"),
            "the check names the file and the mode it read: {check}"
        );

        // One file without the other is not the unit: the plist without its
        // program fails custody on the missing file, not on the ones that
        // read.
        let mut facts = root_owned_facts();
        facts.program = None;
        let step = range_step_over(&facts);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        let check = step.failed_check.as_deref().expect("the check is named");
        assert!(
            check.contains(&format!("{RANGE_PROGRAM_PATH} is missing")),
            "the check names the file that is not there: {check}"
        );

        // The plist's ProgramArguments must name the root-owned program:
        // a plist pointing anywhere else — the easy way to run another
        // program under a root label — fails custody on exactly that.
        let mut facts = root_owned_facts();
        facts.plist_program = Some("/Users/runner/pwned".to_string());
        let step = range_step_over(&facts);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        let check = step.failed_check.as_deref().expect("the check is named");
        assert!(
            check.contains("/Users/runner/pwned") && check.contains(RANGE_PROGRAM_PATH),
            "the check names the program the plist runs and the one it must: {check}"
        );
        // A plist that names no program at all does not pass either.
        let mut facts = root_owned_facts();
        facts.plist_program = None;
        assert_eq!(
            range_step_over(&facts).state,
            RangeStepState::CustodyFailed,
            "a plist with no ProgramArguments is no unit"
        );

        // And the loaded job must run that same path: a job loaded from
        // elsewhere under the label — or no job loaded at all — fails
        // custody, so the installed files alone are never mistaken for a
        // unit that runs.
        let mut facts = root_owned_facts();
        facts.loaded_program = Some("/Users/runner/pwned".to_string());
        let step = range_step_over(&facts);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        let check = step.failed_check.as_deref().expect("the check is named");
        assert!(
            check.contains(RANGE_UNIT_LABEL) && check.contains("/Users/runner/pwned"),
            "the check names the label and the program the loaded job runs: {check}"
        );
        let mut facts = root_owned_facts();
        facts.loaded_program = None;
        let step = range_step_over(&facts);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        let check = step.failed_check.as_deref().expect("the check is named");
        assert!(
            check.contains(RANGE_UNIT_LABEL),
            "the check names the label no job is loaded under: {check}"
        );
    }

    /// The walk: every directory component of both the unit's paths, from
    /// `/` down, is checked — not just the files' own owner. That is what
    /// makes a unit under `$HOME` or a user-owned Homebrew prefix fail
    /// custody: the component a user can write is inside the unit's path,
    /// and the failure names it.
    #[test]
    fn range_step_custody_walks_every_path_component() {
        // The walk, from `/` down — the directories, never the file itself
        // (the file's custody is its own check, beside this one).
        assert_eq!(
            path_components(RANGE_PROGRAM_PATH),
            ["/", "/Library", "/Library/PrivilegedHelperTools"]
        );
        assert_eq!(
            path_components(RANGE_PLIST_PATH),
            ["/", "/Library", "/Library/LaunchDaemons"]
        );
        // A home-directory path walks the same way — and that is the point:
        // the walk is what makes a unit under `$HOME` fail custody on the
        // component a user owns, never on the files' own owner alone.
        assert_eq!(
            path_components("/Users/runner/dev.minimal.local-range"),
            ["/", "/Users", "/Users/runner"]
        );
        // A user-owned component of the unit's own path fails custody, at
        // that component, however root-owned both files are.
        let mut facts = root_owned_facts();
        let tampered = facts
            .components
            .iter_mut()
            .find(|(path, _)| path == "/Library/PrivilegedHelperTools")
            .expect("the component is on the walk");
        tampered.1 = FileCustody {
            owner: 501,
            mode: 0o755,
        };
        let step = range_step_over(&facts);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        let check = step.failed_check.as_deref().expect("the check is named");
        assert!(
            check.contains("its directory /Library/PrivilegedHelperTools is owned by uid 501"),
            "the check names the directory and the ownership it read: {check}"
        );
        // A component that did not read is never counted as passing: the
        // walk's honest gap is said, not assumed.
        let mut facts = root_owned_facts();
        facts.components.clear();
        let step = range_step_over(&facts);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        assert!(
            step.failed_check
                .as_deref()
                .is_some_and(|check| check.contains("its directory / could not be read")),
            "the walk says which component it could not read: {step:?}"
        );
    }

    /// `script` with every quoted heredoc's body removed: the bytes between
    /// a `<<\\DELIM` line and its `DELIM` line are a file's contents, not
    /// statements the shell runs.
    fn without_heredoc_bodies(script: &str) -> String {
        let mut out = String::new();
        let mut delimiter: Option<String> = None;
        for line in script.lines() {
            match &delimiter {
                Some(end) if line == end => delimiter = None,
                Some(_) => {}
                None => {
                    if let Some((_, end)) = line.split_once("<<\\") {
                        // The delimiter is the word; what follows it on the
                        // line (`|| held=1`) is the command's, not the body's.
                        delimiter = end.split_whitespace().next().map(str::to_string);
                    }
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
        out
    }

    /// The lines of `script` a shell runs: every line that is not a
    /// comment.
    fn script_statements(script: &str) -> Vec<&str> {
        script
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .collect()
    }

    /// The setup step is one readable POSIX script (NET-122): `#!/bin/sh`,
    /// a header that says what it configures and that it runs as root, `set
    /// -eu` before any step, and a comment over every step's block. It
    /// carries no `sh -c` wrapper and no outer quoting layer, and nothing
    /// inside it escalates on its own: the one elevation is the `sudo sh`
    /// that runs the file, however many files the script writes.
    #[test]
    fn finalize_install_show_script_is_an_annotated_posix_script() {
        let mac = macos_command(15353, Some(&test_install()));
        let linux = linux_command(15353, Some(&test_install()));
        for (script, steps) in [
            (
                &mac,
                &[
                    "# The box-name service's program: ",
                    "# The resolver: ",
                    "# The local range: ",
                    "# The box-name service: a launchd unit",
                    "# Free the port for the service: ",
                ][..],
            ),
            (
                &linux,
                &[
                    "# The box-name service's program: ",
                    "# The resolver: ",
                    "# The box-name service: a systemd socket and service pair",
                    "# Free the port for the service: ",
                ][..],
            ),
        ] {
            let lines: Vec<&str> = script.lines().collect();
            assert_eq!(lines[0], "#!/bin/sh", "{script}");
            assert!(
                lines[1].starts_with("# Configure the host's resolver"),
                "the header says what the script configures: {script}"
            );
            assert!(
                lines[2].contains("it must run as root: sudo sh <this file>"),
                "the header says how to run it: {script}"
            );
            assert_eq!(lines[3], "set -eu", "{script}");
            let mut at = 0;
            for step in steps {
                let found = script[at..]
                    .find(&format!("\n{step}"))
                    .unwrap_or_else(|| panic!("a comment opens the step {step:?}: {script}"));
                at += found + 1;
            }
            for statement in script_statements(script) {
                assert!(
                    !statement.contains("sh -c")
                        && !statement.contains("sudo")
                        && !statement.contains("osascript"),
                    "no wrapper and no second escalation inside the script: {statement}"
                );
            }
            assert!(sh_parses(script), "{script}");
            for old in [
                "answerer service",
                "answerer program",
                "answerer copy",
                "hook port",
            ] {
                assert!(
                    !script.contains(old),
                    "the script says {old:?} nowhere: {script}"
                );
            }
        }
        assert!(
            mac.contains(
                "Configure the host's resolver, reserve the local range, and install \
                 the Minimal box-name service (DNS and addresses for boxes)."
            ),
            "{mac}"
        );
        assert!(
            linux.contains(
                "Configure the host's resolver and install the Minimal box-name \
                 service (DNS and addresses for boxes)."
            ),
            "{linux}"
        );
        assert!(
            macos_command(15353, None)
                .contains("# Configure the host's resolver and reserve the local range.\n"),
            "without the service the lead-in names the resolver and the range"
        );
        assert!(
            linux_command(15353, None).contains("# Configure the host's resolver for the zone.\n"),
            "without the service the lead-in names the resolver alone"
        );
        // The macOS script's paths are absolute, never shell-expanded.
        assert!(!mac.contains('~'), "{mac}");
    }

    /// The read that tells a `/32` range from one an earlier step added
    /// without the `netmask` keyword: only an address of the range counts,
    /// only a mask other than `/32` makes it wide, and the first such
    /// address is the one named.
    #[test]
    fn wide_range_alias_names_the_first_range_address_off_the_host_mask() {
        let lo0 = |range_mask: &str| {
            let mut out = String::from(
                "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\
                 \toptions=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>\n\
                 \tinet 127.0.0.1 netmask 0xff000000\n",
            );
            for addr in switch::loopback::range_hosts() {
                out.push_str(&format!("\tinet {addr} netmask {range_mask}\n"));
            }
            out
        };
        // The healthy host: 127.0.0.1 keeps its own /8, which is not the
        // range's business.
        assert_eq!(wide_range_alias(&lo0("0xffffffff")), None);
        // A bare loopback carries no range address, so none is wide.
        assert_eq!(
            wide_range_alias("\tinet 127.0.0.1 netmask 0xff000000\n"),
            None
        );
        // The host an earlier step left: every range address at /8.
        assert_eq!(
            wide_range_alias(&lo0("0xff000000")).as_deref(),
            Some("127.0.64.1 with netmask 0xff000000")
        );
        // One address still wide among 253 repaired ones.
        let mixed = lo0("0xffffffff").replace(
            "inet 127.0.64.10 netmask 0xffffffff",
            "inet 127.0.64.10 netmask 0xff000000",
        );
        assert_eq!(
            wide_range_alias(&mixed).as_deref(),
            Some("127.0.64.10 with netmask 0xff000000")
        );
        // An address listed at /32 and again at /8 is still wide.
        let twice = format!(
            "{}\tinet 127.0.64.1 netmask 0xff000000\n",
            lo0("0xffffffff")
        );
        assert_eq!(
            wide_range_alias(&twice).as_deref(),
            Some("127.0.64.1 with netmask 0xff000000")
        );
    }

    /// A unit that passes every custody check over a range lo0 carries with
    /// the wrong mask is not a finished step. The bind probe reads that
    /// range present, so without this the names item reads done and the
    /// root-owned program that applies the wrong mask is never replaced.
    /// The advisory comes back, says the mask is wrong in plain words, and
    /// carries the script that writes the program again. It falls quiet
    /// once the range reads `/32`.
    #[test]
    fn range_alias_with_a_wide_mask_resurfaces_the_advisory() {
        let port = 15353;
        let configured = routing_hook();
        let mut facts = root_owned_facts();
        facts.wide_alias = Some("127.0.64.1 with netmask 0xff000000".to_string());
        let wide = range_step_over(&facts);
        assert_eq!(wide.state, RangeStepState::WrongMask);
        assert!(
            !wide.custody_holds(),
            "a range carried with the wrong mask is not an installed step: {wide:?}"
        );
        assert!(
            wide.failed_check
                .as_deref()
                .is_some_and(|check| check.contains("127.0.64.1 with netmask 0xff000000")),
            "the bundle's record names the address and its mask: {wide:?}"
        );
        let advisory = advisory_at(
            &configured,
            port,
            false,
            Some(true),
            &wide,
            &AnswererStep::Installed,
            None,
        )
        .expect("a wide mask re-surfaces the advisory over a probe that reads present");
        assert!(
            advisory.contains(&format!(
                "the loopback IPs boxes use ({}) have the wrong network mask, which can \
                 slow name lookups on this machine",
                range_text()
            )),
            "the advisory says the mask is wrong: {advisory}"
        );
        assert!(
            !advisory.contains("safety check"),
            "a wrong mask is not a custody failure: {advisory}"
        );
        // The script the names step carries on macOS writes the program
        // again, with the mask keyword, and reloads the unit that runs it.
        let script = macos_command(port, None);
        assert!(
            script.contains(&format!("cat > {RANGE_PROGRAM_PATH} <<"))
                && script.contains("alias \"$addr\" netmask 255.255.255.255")
                && script.contains(&format!("launchctl bootstrap system {RANGE_PLIST_PATH}")),
            "{script}"
        );
        // Custody failing on the same host is still the fact that is said
        // first: the reinstall is the same script either way.
        facts.plist_program = Some("/Users/runner/pwned".to_string());
        assert_eq!(range_step_over(&facts).state, RangeStepState::CustodyFailed);
        // The repaired host: quiet again.
        assert!(
            advisory_at(
                &configured,
                port,
                false,
                Some(true),
                &installed_range_step(),
                &AnswererStep::Installed,
                None
            )
            .is_none(),
            "a range at /32 behind an installed unit is the quiet arm"
        );
        // A unit that is not installed stays absent, whatever lo0 carries.
        let absent = range_step_over(&RangeFacts {
            wide_alias: Some("127.0.64.1 with netmask 0xff000000".to_string()),
            ..RangeFacts::default()
        });
        assert_eq!(absent.state, RangeStepState::Absent);
    }

    /// NET-123's re-surface clause, the custody half: the advisory that
    /// fell quiet on a hook that routes comes back when the unit's custody
    /// fails — naming the failed check, and the command that reinstalls
    /// both files — and goes quiet again only when custody holds, the
    /// probe reading present beside it. The probe's own half is
    /// `bind_probe_reads_present_after_the_range_step`'s.
    #[test]
    fn range_step_custody_failure_resurfaces_the_advisory() {
        let port = 15353;
        let configured = routing_hook();
        // The host the command leaves behind: quiet — the probe present,
        // custody holding.
        assert!(
            advisory_at(
                &configured,
                port,
                false,
                Some(true),
                &installed_range_step(),
                &AnswererStep::Installed,
                None
            )
            .is_none(),
            "custody holding over a present range is the quiet arm's whole condition"
        );
        // Custody failing on the same host: the advisory re-surfaces,
        // naming the check that failed, whatever the probe says — custody
        // is the fact the next boot turns on.
        let mut facts = root_owned_facts();
        facts.plist_program = Some("/Users/runner/pwned".to_string());
        let failed = range_step_over(&facts);
        let check = failed.failed_check.as_deref().expect("the check is named");
        let advisory = advisory_at(
            &configured,
            port,
            false,
            Some(true),
            &failed,
            &AnswererStep::Installed,
            None,
        )
        .expect("a custody failure re-surfaces the advisory");
        assert!(
            advisory.contains(check),
            "the advisory names the failed check: {advisory}"
        );
        assert!(
            advisory.contains(&format!(
                "the boot-time setup that adds the loopback IPs boxes use ({}) fails a \
                 safety check",
                range_text()
            )),
            "the advisory says the custody verdict: {advisory}"
        );
        assert!(
            advisory.contains(&command(port, None)),
            "and names the script that reinstalls both files: {advisory}"
        );
        // The same failure under the interim: the interim is said, and the
        // custody check with it — the one fact that says *which* step of
        // the unit is not root's.
        let interim = advisory_at(
            &configured,
            port,
            true,
            None,
            &failed,
            &AnswererStep::Installed,
            None,
        )
        .expect("the interim re-surfaces the advisory");
        assert!(
            interim.contains(check),
            "the check is said under the interim too: {interim}"
        );
        // And an absent unit over a probe that reads present: the aliases
        // without the boot step behind them are a range the next boot
        // removes, not a host with nothing left to say.
        let advisory = advisory_at(
            &configured,
            port,
            false,
            Some(true),
            &range_step_over(&RangeFacts::default()),
            &AnswererStep::Installed,
            None,
        )
        .expect("an absent unit re-surfaces the advisory");
        assert!(
            advisory.contains("are not re-added at boot"),
            "the advisory names the absent unit: {advisory}"
        );
    }

    /// The Linux command's resolver steps are the ones NET-122 shipped, now
    /// as `set -e` statements: the range step the macOS arm carries must
    /// not touch them. Linux takes no range step — `lo` carries the whole
    /// `127/8` — and the dedicated link keeps its address, so the advisory
    /// over the not-needed step says nothing of the range's unit, its
    /// paths or its install. What stands around the resolver steps is the
    /// answerer service's (NET-122's host service), never the range's: its
    /// verified copy ahead of them, its units after.
    #[test]
    fn linux_advisory_command_is_unchanged() {
        let port = 15353;
        let resolver_steps = "\
# The resolver: a dummy link, minzone0, whose only job is to route
# *.min.internal lookups to the box-zone answerer on 127.0.0.1:15353.
[ -e /sys/class/net/minzone0 ] || ip link add minzone0 type dummy
ip link set minzone0 up
ip addr replace 100.127.255.254/32 dev minzone0
resolvectl default-route minzone0 false
resolvectl dns minzone0 127.0.0.1:15353
resolvectl domain minzone0 '~min.internal'
";
        // The resolver's boot unit follows its steps (NET-122's restart
        // half, pinned by `linux_zone_link_restored_at_boot`).
        let boot_unit_steps = linux_zone_link_unit_steps(port);
        let alone = linux_command(port, None);
        assert!(
            alone.ends_with(&format!("set -eu\n\n{resolver_steps}{boot_unit_steps}")),
            "without the answerer step the script is the resolver's alone: {alone}"
        );
        let command = linux_command(port, Some(&test_install()));
        let (copy_steps, unit_steps) = command
            .split_once(resolver_steps)
            .unwrap_or_else(|| panic!("the resolver steps are unchanged: {command}"));
        assert!(
            copy_steps.contains("\n# The box-name service's program: ")
                && copy_steps.contains("\n[ -d \"/usr/local/lib/minimal\" ] || install -d"),
            "the answerer's verified copy runs ahead of them: {copy_steps}"
        );
        let unit_steps = unit_steps
            .strip_prefix(boot_unit_steps.as_str())
            .unwrap_or_else(|| panic!("the boot unit follows the resolver steps: {unit_steps}"));
        assert!(
            unit_steps.starts_with("\n# The box-name service: a systemd socket and service pair"),
            "the answerer service's units follow them: {unit_steps}"
        );
        assert!(
            !command.contains(RANGE_UNIT_LABEL) && !command.contains("local-range"),
            "the Linux command carries no range step: {command}"
        );
        // The quiet arm over the Linux step: the resolver's alone.
        let configured = routing_hook();
        assert!(
            advisory_at(
                &configured,
                port,
                false,
                Some(true),
                &RangeStep::not_needed(),
                &AnswererStep::Installed,
                None
            )
            .is_none(),
            "the Linux quiet arm is unchanged by the range step"
        );
        let unconfigured = Hook::absent("test", "no hook for the zone");
        let advisory = advisory_at(
            &unconfigured,
            port,
            false,
            None,
            &RangeStep::not_needed(),
            &AnswererStep::Installed,
            None,
        )
        .expect("an unconfigured Linux host is advised");
        assert!(
            advisory.contains(&super::command(port, None)),
            "the advisory names this host's script: {advisory}"
        );
        assert!(
            !advisory.contains("ends the interim"),
            "the Linux facts claim no range step: {advisory}"
        );
        // The interim arm over the Linux step: the fact names the range
        // and stops — no claim that a command installs what it does not.
        let interim = advisory_at(
            &configured,
            port,
            true,
            None,
            &RangeStep::not_needed(),
            &AnswererStep::Installed,
            None,
        )
        .expect("the interim re-surfaces the advisory");
        assert!(
            !interim.contains("ends the interim"),
            "the Linux interim fact claims no range step the command has not: {interim}"
        );
    }

    /// The probe's own half of the range step: the addresses the installed
    /// program applies are exactly the addresses the bind probe probes, so
    /// the probe that read absent — the interim the advisory names — reads
    /// present once the step has run. Pinned purely, over the program's
    /// own bytes and the probe's injected bind (`probe_over`'s stand-in for
    /// a loopback); the operator-run e2e case (the local-range one, under
    /// its opt-in) proves the same fact against a real lo0.
    #[test]
    fn bind_probe_reads_present_after_the_range_step() {
        // The addresses the program applies, parsed from its own bytes: the
        // list its one walk carries.
        let program = range_program();
        let walk = program
            .lines()
            .find(|line| line.starts_with("for addr in ") && line.ends_with("; do"))
            .unwrap_or_else(|| panic!("the program walks the range's addresses: {program}"));
        let list = walk
            .strip_prefix("for addr in ")
            .and_then(|rest| rest.strip_suffix("; do"))
            .expect("the walk line is `for addr in <addresses>; do`");
        let applied: Vec<Ipv4Addr> = list
            .split_whitespace()
            .filter_map(|address| address.parse().ok())
            .collect();
        assert_eq!(
            applied.len(),
            254,
            "the program applies every usable host address: {program}"
        );
        // The host the step has not run on: none of the range is aliased,
        // and the probe — the same address list it always reads — reads
        // absent, the interim.
        let before = switch::loopback::probe_over(applied.iter().copied(), |_| {
            Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))
        });
        assert!(
            before.interim(),
            "a host whose lo0 carries none of the range is on the interim"
        );
        // The host after the step: the program's own addresses are the ones
        // aliased, and the probe over the range's addresses — the exact
        // list the daemon and the CLI read — finds every one of them. That
        // is the fact that ends the interim.
        let after = switch::loopback::probe_over(switch::loopback::range_hosts(), |addr| {
            if applied.contains(&addr) {
                Ok(())
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))
            }
        });
        assert_eq!(after.probed, 254);
        assert_eq!(after.first_failure, None, "no address the step misses");
        assert!(
            after.present(),
            "the probe reads present over the range the step applied"
        );
        assert!(!after.interim());
    }

    /// NET-123's interim fact, in the platform's arms: on macOS the same
    /// command ends the interim — the range step is folded into the one
    /// `sudo` the note names — and on Linux nothing the command runs
    /// installs a range, so the fact names the range and stops. The render
    /// takes the step as its parameter, so both arms' text is asserted
    /// wherever the suite runs.
    #[test]
    fn interim_advisory_says_the_command_ends_it_on_macos() {
        let port = 15353;
        let configured = routing_hook();
        // The macOS arm: the fact says this step adds the box IPs and
        // ends the interim.
        let interim = advisory_at(
            &configured,
            port,
            true,
            None,
            &range_step_over(&RangeFacts::default()),
            &AnswererStep::Installed,
            None,
        )
        .expect("the interim re-surfaces the advisory");
        assert!(
            interim.contains("127.0.0.1 interim") && interim.contains(&range_text()),
            "the interim and the range are still the fact's own words: {interim}"
        );
        assert!(
            interim.contains("this step adds them and ends the interim"),
            "the macOS interim fact names the command that ends it: {interim}"
        );
        // The Linux arm: the same fact, no claim about a step the command
        // does not carry.
        let interim = advisory_at(
            &configured,
            port,
            true,
            None,
            &RangeStep::not_needed(),
            &AnswererStep::Installed,
            None,
        )
        .expect("the interim re-surfaces the advisory");
        assert!(
            !interim.contains("ends the interim"),
            "the Linux fact claims no range step: {interim}"
        );
    }

    #[cfg(any(test, not(target_os = "macos")))]
    // NET-122 on Linux: the resolver link and its settings live on a dummy
    // interface and in `/run`, so the names step installs a root-owned
    // boot unit that re-applies exactly what the step's own lines apply,
    // after systemd-resolved starts, at every boot; the detection reads the
    // unit back, and the removal takes it away before the link.
    #[test]
    fn linux_zone_link_restored_at_boot() {
        let port = 15353;
        let unit = zone_link_boot_unit(port);
        // Ordered after systemd-resolved, wanted at every boot, a oneshot
        // that stays active, with one info line for the journal.
        for line in [
            "After=systemd-resolved.service",
            "Wants=systemd-resolved.service",
            "Type=oneshot",
            "RemainAfterExit=yes",
            "WantedBy=multi-user.target",
        ] {
            assert!(unit.lines().any(|l| l == line), "{line}: {unit}");
        }
        assert_eq!(
            unit.lines()
                .filter(|l| l.starts_with("ExecStartPost=echo "))
                .count(),
            1,
            "one journal line when the unit re-applies the link: {unit}"
        );
        // The unit runs no shell and reads no configuration: every command
        // is a plain `ip` or `resolvectl` call.
        let exec: Vec<&str> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("ExecStart="))
            .map(|l| l.trim_start_matches('-'))
            .collect();
        assert!(
            exec.iter()
                .all(|cmd| cmd.starts_with("ip ") || cmd.starts_with("resolvectl ")),
            "{unit}"
        );
        assert!(!unit.contains("sh -c") && !unit.contains('%'), "{unit}");
        // It re-applies every setting the step's own resolver lines apply,
        // with the same values: the link, its address, its server and its
        // routing domain.
        let script = linux_names_steps(port, None);
        for setting in [
            format!("ip link add {ZONE_LINK} type dummy"),
            format!("ip link set {ZONE_LINK} up"),
            format!("ip addr replace {ZONE_LINK_ADDR}/32 dev {ZONE_LINK}"),
            format!("resolvectl default-route {ZONE_LINK} false"),
            format!("resolvectl dns {ZONE_LINK} 127.0.0.1:{port}"),
        ] {
            assert!(script.contains(&setting), "the step sets {setting}");
            assert!(
                exec.contains(&setting.as_str()),
                "the unit re-applies {setting}"
            );
        }
        assert!(script.contains(&format!("resolvectl domain {ZONE_LINK} '~{ZONE}'")));
        assert!(exec.contains(&format!("resolvectl domain {ZONE_LINK} ~{ZONE}").as_str()));
        // A link that is already there does not fail the unit.
        assert!(
            unit.contains(&format!("ExecStart=-ip link add {ZONE_LINK} type dummy")),
            "{unit}"
        );

        // The step writes the unit root-owned and enables it, after the
        // resolver lines and under its own comment.
        for statement in [
            format!("cat > {ZONE_LINK_UNIT_PATH} <<\\{ZONE_LINK_UNIT_HEREDOC}"),
            format!("chown root:root {ZONE_LINK_UNIT_PATH}"),
            format!("chmod 0644 {ZONE_LINK_UNIT_PATH}"),
            format!("systemctl enable {ZONE_LINK_SYSTEMD_UNIT}.service"),
        ] {
            assert!(
                script.lines().any(|l| l == statement),
                "the step runs {statement:?}: {script}"
            );
        }
        assert!(
            script.contains(&format!("{unit}{ZONE_LINK_UNIT_HEREDOC}\n")),
            "the unit rides whole under its delimiter: {script}"
        );
        assert!(
            script.find("resolvectl domain").unwrap() < script.find(ZONE_LINK_UNIT_PATH).unwrap(),
            "{script}"
        );
        assert!(script.contains("# The boot unit: "), "{script}");
        let full = linux_command(port, Some(&test_install()));
        assert!(sh_parses(&full), "{full}");
        assert!(full.contains(&zone_link_boot_unit(port)), "{full}");

        // The detection reads the port back from the unit's own text.
        assert_eq!(zone_link_unit_port(&unit), Some(port));
        assert_eq!(zone_link_unit_port("[Unit]\n"), None);

        // The removal disables and removes the unit before it deletes the
        // link, so nothing re-creates the link once it is gone.
        let undo = linux_undo_command("/run/minimal/answerer.sock");
        assert!(sh_parses(&undo), "{undo}");
        let disable = undo
            .find(&format!(
                "systemctl disable {ZONE_LINK_SYSTEMD_UNIT}.service"
            ))
            .expect("the removal disables the boot unit");
        let remove = undo
            .find(&format!("rm -f {ZONE_LINK_UNIT_PATH}"))
            .expect("the removal deletes the unit file");
        let link = undo
            .find(&format!("ip link del {ZONE_LINK}"))
            .expect("the removal deletes the link");
        assert!(disable < remove && remove < link, "{undo}");
    }

    #[test]
    fn linux_command_targets_a_dedicated_link_off_the_default_route() {
        let command = linux_command(15353, Some(&test_install()));
        // The hook rides a link dedicated to the zone, never the host's
        // general-purpose DNS link: `resolvectl dns` and `resolvectl
        // domain` replace a link's lists, so on the general-purpose link
        // this command would wipe the host's upstream resolvers and search
        // domains.
        assert!(
            command.contains(&format!("ip link add {ZONE_LINK} type dummy")),
            "{command}"
        );
        assert!(
            command.contains(&format!("resolvectl dns {ZONE_LINK} 127.0.0.1:15353")),
            "{command}"
        );
        assert!(
            command.contains(&format!("resolvectl domain {ZONE_LINK} '~{ZONE}'")),
            "{command}"
        );
        // The link carries an address of global scope — the fact that makes
        // systemd-resolved treat it as relevant and ever consult its routing
        // domain. A bare dummy link has no address, is not relevant to
        // resolved, and its routing domain is configuration nothing consults:
        // the state the native lane's resolution check failed on. `replace`,
        // not `add`: a re-run on a host that still has the link must re-apply
        // the servers, not die on `File exists` before it reaches them.
        let address = format!("ip addr replace {ZONE_LINK_ADDR}/32 dev {ZONE_LINK}");
        assert!(command.contains(&address), "{command}");
        assert!(
            !command.contains("ip addr add "),
            "the address step must re-apply, not fail a re-run: {command}"
        );
        let up_at = command
            .find(&format!("ip link set {ZONE_LINK} up"))
            .expect("the link-up step is named");
        let address_at = command.find(&address).expect("the address step is named");
        assert!(
            up_at < address_at,
            "the link must be up before it carries the address: {command}"
        );
        // The dedicated link never carries non-zone queries: it is
        // explicitly off the default route, and that flag is set before
        // its server, so not even a partially-run command leaves it a
        // default-route link (a link with servers and no routing domain is
        // one implicitly).
        let isolate = format!("resolvectl default-route {ZONE_LINK} false");
        let isolate_at = command
            .find(&isolate)
            .expect("the default-route step is named");
        let serve_at = command
            .find(&format!("resolvectl dns {ZONE_LINK}"))
            .expect("the dns step is named");
        assert!(
            isolate_at < serve_at,
            "default-route false must precede the server: {command}"
        );
        assert!(
            address_at < serve_at,
            "the routable address must precede the server it routes: {command}"
        );
        // A host that already has the link — a re-run after
        // `resolvectl revert`, which undoes the DNS configuration but not
        // the link — can run the command again: creation is guarded, the
        // rest re-applies.
        assert!(
            command.contains(&format!("[ -e /sys/class/net/{ZONE_LINK} ] || ")),
            "{command}"
        );
        // And it is one privileged script the user opts into, not the
        // session start (NET-122: no privilege prompt — the prompt, if any,
        // is the `sudo sh` that runs it).
        assert!(command.starts_with("#!/bin/sh\n"), "{command}");
    }

    #[cfg(any(test, not(target_os = "macos")))]
    #[test]
    fn a_stub_bypassing_host_is_advised_without_a_dead_command() {
        let domain = "Global Domains: ~.\nLink 2 (enp3s0): lab.example.com\n";
        // A resolv.conf naming anything but resolved's stub, on a host whose
        // resolved answered and whose lookups walk a chain with no `resolve`
        // source in it: host lookups bypass resolved, and the routing-domain
        // command would configure nothing they consult.
        let resolv_conf = "search example.com\nnameserver 192.168.1.1\nnameserver 1.1.1.1\n";
        let nsswitch = "hosts: files dns myhostname\n";
        let blocker = stub_bypass_blocker(Some(domain), Some(resolv_conf), Some(nsswitch), false)
            .expect("a stub-bypassing host must block the command");
        assert!(blocker.contains("bypass systemd-resolved"), "{blocker}");
        assert!(
            blocker.contains("run `min finalize-install` again"),
            "the blocker keeps its remedy: {blocker}"
        );
        assert!(blocker.contains("192.168.1.1 1.1.1.1"), "{blocker}");
        assert!(blocker.contains(RESOLVED_STUB), "{blocker}");

        let hook = Hook::absent("test", "no link carries a routing domain for the zone");
        let advisory = advisory_at(
            &hook,
            15353,
            false,
            None,
            &range_step_on_this_os(),
            &AnswererStep::Installed,
            Some(&blocker),
        )
        .expect("a stub-bypassing host is still advised");
        assert!(
            advisory.contains(&blocker),
            "the advisory says why no command is named: {advisory}"
        );
        assert!(
            !advisory.contains("#!/bin/sh"),
            "a script that does nothing is not named, and no prompt is asked \
             for it: {advisory}"
        );
        assert!(
            !advisory.contains('?'),
            "an advisory never asks a question — it says what is wrong: {advisory}"
        );

        // The same host whose hook already routes this answerer's port —
        // `minzone0` configured earlier, `/etc/resolv.conf` since rewritten
        // to bypass the stub — is advised too, and by the blocker alone:
        // nothing is missing there, so the note carries no dangling `; `
        // where a fact would sit and no dead command either.
        let routed = Hook::configured("test", Some(15353), "the routing domain routes the zone");
        let advisory = advisory_at(
            &routed,
            15353,
            false,
            None,
            &range_step_on_this_os(),
            &AnswererStep::Installed,
            Some(&blocker),
        )
        .expect("a bypassing host is advised even when its hook routes");
        assert_eq!(
            advisory,
            format!("note: {blocker}."),
            "the note is the blocker alone, with no empty facts to separate: {advisory}"
        );

        // The stub named — alone or beside foreign servers — is a host the
        // command works on: no blocker, the command is named.
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some("nameserver 127.0.0.53\n"),
                Some(nsswitch),
                false
            )
            .is_none()
        );
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some("nameserver 192.168.1.1\nnameserver 127.0.0.53\n"),
                Some(nsswitch),
                false
            )
            .is_none()
        );

        // No resolved to configure — `resolvectl domain` did not run — no
        // routing-domain command to withhold, however foreign the file: the
        // advisory's mechanism question does not arise on that host.
        assert!(stub_bypass_blocker(None, Some(resolv_conf), Some(nsswitch), false).is_none());

        // An unreadable or empty resolv.conf is no evidence against the stub:
        // the command is named rather than withheld for no reason.
        assert!(stub_bypass_blocker(Some(domain), None, Some(nsswitch), false).is_none());
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some("search example.com\n"),
                Some(nsswitch),
                false
            )
            .is_none(),
            "a file naming no resolver blocks nothing"
        );
    }

    // A host whose `hosts:` lookups consult `nss-resolve` is a host the
    // routing-domain command reaches however its `/etc/resolv.conf` is
    // written: the `resolve` source asks resolved directly, never the file's
    // servers. The blocker clears on that chain only, never on a bare
    // `resolve` token — the finding this answers: the token alone used to
    // read as a bypass and withheld a command the host's lookups could use.
    #[cfg(any(test, not(target_os = "macos")))]
    #[test]
    fn nss_resolved_lookups_clear_the_stub_bypass_blocker() {
        let domain = "Global Domains: ~.\n";
        let resolv_conf = "search example.com\nnameserver 192.168.1.1\nnameserver 1.1.1.1\n";
        // systemd's own recommended chain: `files` first, `resolve` before
        // `dns`, with `!UNAVAIL=return` so a resolved that is down falls
        // through to `dns` — a hit still ends the walk, and `files`'s miss
        // walks on. The negated rule is lower-case on purpose: the statuses
        // and actions are matched case-insensitively, as they are written.
        let resolved_host =
            "passwd: files systemd\nhosts: files resolve [!unavail=Return] dns myhostname\n";
        assert!(
            stub_bypass_blocker(Some(domain), Some(resolv_conf), Some(resolved_host), true)
                .is_none(),
            "a chain whose lookups reach resolved is not a bypassing host"
        );

        // Which is the whole point: that host's advisory names the command.
        let hook = Hook::absent("test", "no link carries a routing domain for the zone");
        let advisory = advisory_at(
            &hook,
            15353,
            false,
            None,
            &range_step_on_this_os(),
            &AnswererStep::Installed,
            None,
        )
        .expect("an nss-resolve host is advised the command");
        assert!(
            advisory.contains("#!/bin/sh"),
            "the script is named, not withheld: {advisory}"
        );

        // A bare `resolve` token clears nothing without the module behind
        // it: glibc reads a missing module as UNAVAIL and walks on to `dns`,
        // the file's foreign servers.
        assert!(
            stub_bypass_blocker(Some(domain), Some(resolv_conf), Some(resolved_host), false)
                .is_some(),
            "a `resolve` token without libnss_resolve is a bypassing host"
        );
        // Nor does a chain that names no `resolve` source at all.
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some(resolv_conf),
                Some("hosts: files mdns4_minimal dns\n"),
                true
            )
            .is_some()
        );
        // Nor one whose earlier rule ends the walk on a miss before it: for
        // the zone's names `mdns4_minimal` passes by, but the rule cannot be
        // read as passing them, and the blocker is the arm that withholds
        // what this cannot prove works.
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some(resolv_conf),
                Some("hosts: files mdns4_minimal [NOTFOUND=return] resolve dns\n"),
                true
            )
            .is_some()
        );
        // Nor one that asks the file's servers before it.
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some(resolv_conf),
                Some("hosts: files dns resolve [!UNAVAIL=return]\n"),
                true
            )
            .is_some()
        );
        // Nor one whose rules walk past resolved's own answer.
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some(resolv_conf),
                Some("hosts: files resolve [SUCCESS=continue] dns\n"),
                true
            )
            .is_some()
        );
        // Nor a chain this cannot read at all.
        assert!(
            stub_bypass_blocker(Some(domain), Some(resolv_conf), None, true).is_some(),
            "no `hosts:` chain to read proves nothing about where lookups go"
        );
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some(resolv_conf),
                Some("hosts: files resolve [a rule this cannot read]\n"),
                true
            )
            .is_some(),
            "a chain with an unreadable rule proves nothing either"
        );
    }

    // glibc dlopen's an NSS source's module by the exact name
    // `libnss_<source>.so.2`, out of the directories it searches, so the
    // paths this probes are load-bearing: a wrong name or a relative
    // directory is a host whose blocker never clears.
    #[cfg(any(test, not(target_os = "macos")))]
    #[test]
    fn the_resolve_module_is_looked_up_under_glibcs_module_name() {
        let candidates: Vec<String> = resolve_module_candidates().collect();
        assert!(!candidates.is_empty());
        assert!(
            candidates
                .iter()
                .all(|path| path.starts_with('/') && path.ends_with("/libnss_resolve.so.2")),
            "every candidate is the module's name under an absolute directory: {candidates:?}"
        );
    }

    /// The bundle's record of the probe carries the same counts and the
    /// refusal spelled out, so the record and the daemon's verdict cannot
    /// disagree about one host.
    #[test]
    fn the_bundle_record_mirrors_the_probe() {
        let refused = RangeProbe {
            bound: 3,
            probed: 254,
            first_failure: Some((
                Ipv4Addr::new(127, 0, 64, 4),
                std::io::ErrorKind::AddrNotAvailable,
            )),
        };
        let record = BindProbe::from(&refused);
        assert_eq!(record.bound, 3);
        assert_eq!(record.probed, 254);
        assert_eq!(
            record.first_refusal,
            Some((
                "127.0.64.4".to_string(),
                "address not available".to_string()
            ))
        );
        assert_eq!(
            BindProbe::from(&RangeProbe::failed_to_run()).first_refusal,
            None
        );
    }

    #[test]
    fn naming_surface_records_hook_range_and_interim() {
        let surface = NamingSurface {
            zone: ZONE,
            reserved_range: range_text(),
            loopback_aliases_present: true,
            interim_loopback: false,
            resolver_hook: Hook::configured("test", Some(15353), "routes the zone"),
            bind_probe: BindProbe {
                bound: 254,
                probed: 254,
                first_refusal: None,
            },
            // The range step's record beside the probe's result (NET-123's
            // diagnostics): whether the unit is installed, its files' owner
            // and mode, the program path the plist runs, and the custody
            // verdict over all of it.
            range_step: installed_range_step(),
        };
        let json = serde_json_lenient::to_string_pretty(&surface).unwrap();
        assert!(json.contains("\"zone\": \"min.internal\""), "{json}");
        assert!(json.contains("127.0.64.0/24"), "{json}");
        assert!(json.contains("\"interim_loopback\": false"), "{json}");
        assert!(json.contains("\"port\": 15353"), "{json}");
        assert!(
            json.contains("\"range_step\""),
            "the bundle carries the range step beside the probe: {json}"
        );
        assert!(
            json.contains("\"state\": \"Installed\""),
            "the record says the unit is installed: {json}"
        );
        assert!(
            json.contains(&format!("\"plist_program\": \"{RANGE_PROGRAM_PATH}\"")),
            "the record says which program the plist runs: {json}"
        );
        assert!(
            json.contains("\"owner\": 0"),
            "the record says who owns the unit's files: {json}"
        );
        assert!(
            json.contains("\"mode\": 493") && json.contains("\"mode\": 420"),
            "the record carries the files' modes (0755, 0644): {json}"
        );
        assert!(
            json.contains("\"failed_check\": null"),
            "an installed unit has no failed check to name: {json}"
        );
    }

    // The mechanism under the detection's deadlines: a wedged
    // systemd-resolved — or its D-Bus bus — blocks the call indefinitely,
    // and no verb that reads it may hang (NET-123). A call past its bound
    // reads as absent, the arm the advisory is safe under.
    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn a_query_outliving_its_bound_reads_absent_instead_of_hanging() {
        let started = std::time::Instant::now();
        let read = bounded_query("sleep", &["30"], Duration::from_millis(50)).await;
        assert_eq!(read, None, "a call past its bound must read as absent");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the bound must give up on the call, not wait it out: {:?}",
            started.elapsed()
        );
    }

    // The arms besides the bound: a query that answers within it reads as
    // its stdout, and a binary that does not exist reads as absent — the
    // call a host with no systemd-resolved at all makes.
    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn a_query_within_its_bound_reads_and_a_missing_one_reads_absent() {
        let read = bounded_query("printf", &["resolvectl answered"], RESOLVECTL_BOUND)
            .await
            .expect("a call within its bound must be read");
        assert_eq!(read.trim(), "resolvectl answered");
        assert!(
            bounded_query("minimal-no-such-binary", &[], RESOLVECTL_BOUND)
                .await
                .is_none(),
            "a missing binary must read as absent"
        );
    }

    // NET-018's list read, and the deadline it carries, sized for the
    // list's frequency: `min ls`
    // is the most frequently-invoked verb, run in loops and from shell
    // prompts, and the session start's generous deadline was never a choice
    // a list made. The two halves of the answer, each made testable by the
    // query stand-in: a wedged resolver costs the list one deadline, not a
    // hang, and the deadline is the pair's — paid once by the two queries
    // that run under it together, not once per query.
    //
    /// Serializes the window in which a query stand-in is installed: the
    /// stand-in is process-global (`query_program`), so under libtest —
    /// where every test in this binary shares one process — a detection
    /// driven by another test would read it too. Nextest runs each test
    /// in its own process; the mutex keeps the in-process runner as safe.
    #[cfg(not(target_os = "macos"))]
    static QUERY_STANDIN_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// One stand-in `resolvectl`: `script` written executable into a fresh
    /// tempdir and installed as the detection's query program. Dropping the
    /// guard clears the install and the script together; hold the stand-in
    /// mutex for the whole install→assert window, because the slot is
    /// process-global.
    #[cfg(not(target_os = "macos"))]
    struct QueryStandin {
        _script: tempfile::TempDir,
    }

    #[cfg(not(target_os = "macos"))]
    impl Drop for QueryStandin {
        fn drop(&mut self) {
            *QUERY_STANDIN.lock().unwrap() = None;
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn install_query_standin(script: &str) -> QueryStandin {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("a dir for the stand-in script");
        let path = dir.path().join("resolvectl");
        std::fs::write(&path, script).expect("the stand-in script to write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("the stand-in script to be made executable");
        *QUERY_STANDIN.lock().unwrap() = Some(path.to_string_lossy().into_owned());
        QueryStandin { _script: dir }
    }

    /// A wedged resolver: a systemd-resolved wedged hard
    /// enough that both queries hang — the exact case the deadline exists
    /// for. The list still answers, inside its own one-second deadline and
    /// not the session start's five, and the verdict it prints is the
    /// proxy's — the arm a wedged resolver genuinely leaves, and the one
    /// that cannot strand the user, because the proxy keeps serving
    /// (NET-019).
    // The window is held across the awaited read on purpose: the stand-in
    // it installs is the point of the test.
    #[expect(
        clippy::await_holding_lock,
        reason = "the stand-in window must span the awaited read it stands in for"
    )]
    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn a_wedged_resolver_costs_the_list_one_deadline_not_a_hang() {
        let _standin_window = QUERY_STANDIN_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let standin = install_query_standin("#!/bin/sh\nsleep 30\n");
        let started = std::time::Instant::now();
        let [surface] = live_name_surfaces(std::iter::once((Some(15353), true)))
            .await
            .try_into()
            .expect("one VM's facts in, one verdict out");
        assert_eq!(
            surface,
            Some(LiveSurface::Proxy),
            "a wedged resolver leaves the proxy's arm — after {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < LIST_RESOLVECTL_BOUND * 3,
            "the list's read must give up at its own deadline, not the session \
             start's: {:?} against the deadline {:?}",
            started.elapsed(),
            LIST_RESOLVECTL_BOUND
        );
        drop(standin);
    }

    /// The deadline is the pair's, paid once: two queries that each answer
    /// in 600 ms — slow but healthy, faster than the deadline — read whole
    /// under the one second the list allows, because they run together. A
    /// pair run one after the other instead would lose the second query to
    /// the same deadline (it starts at 600 ms and the deadline fires at
    /// 1 s), and a hook that reads takes both queries' facts together —
    /// the routing domain from `domain`, the 127.0.0.1:<port> server from
    /// `dns` — so the hook that routes is the proof both landed.
    // The window is held across the awaited read on purpose: the stand-in
    // it installs is the point of the test.
    #[expect(
        clippy::await_holding_lock,
        reason = "the stand-in window must span the awaited read it stands in for"
    )]
    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn the_lists_two_queries_run_under_one_deadline() {
        let _standin_window = QUERY_STANDIN_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let standin = install_query_standin(
            "#!/bin/sh\nsleep 0.6\n\
             if [ \"$1\" = domain ]; then \
             printf 'Global Domains: ~.\\nLink 2 (enp3s0): ~min.internal\\n'\nelse \
             printf 'Global: 10.0.0.1\\nLink 2 (enp3s0): 127.0.0.1:15353\\n'\nfi\n",
        );
        let (hook, _, _) = ls_detection().await;
        assert!(
            hook.routes(15353),
            "both queries must read within the one deadline — run together, not \
             one after the other: {hook:?}"
        );
        drop(standin);
    }

    /// The answerer service's custody facts as the step leaves them: every
    /// directory component of the program copy's path and every unit's
    /// root-owned with no group or other write, the copy and every unit
    /// file root's, the unit naming the copy, and the copy answering
    /// `version` to the protocol probe.
    fn root_owned_answerer_facts(version: Option<u32>) -> AnswererFacts {
        // macOS's unit names its log, and the walk covers its directory.
        let unit_log = cfg!(target_os = "macos").then(|| MACOS_ANSWERER_LOG_PATH.to_string());
        let mut components = Vec::new();
        for path in std::iter::once(ANSWERER_PROGRAM_PATH)
            .chain(ANSWERER_UNIT_PATHS.iter().copied())
            .chain(answerer_log_walk(unit_log.as_deref()))
        {
            for component in path_components(path) {
                components.push((
                    component,
                    FileCustody {
                        owner: 0,
                        mode: 0o755,
                    },
                ));
            }
        }
        AnswererFacts {
            components,
            program: Some(FileCustody {
                owner: 0,
                mode: 0o755,
            }),
            units: ANSWERER_UNIT_PATHS
                .iter()
                .map(|_| {
                    Some(FileCustody {
                        owner: 0,
                        mode: 0o644,
                    })
                })
                .collect(),
            unit_program: Some(ANSWERER_PROGRAM_PATH.to_string()),
            unit_log,
            channel_mode: Some(0o600),
            channel_owner: Some(1000),
            operator_uid: Some(1000),
            installed_version: version,
            // macOS's step installs the log's size cap as well.
            log_cap: cfg!(target_os = "macos").then_some(FileCustody {
                owner: 0,
                mode: 0o644,
            }),
            log_cap_arguments: cfg!(target_os = "macos").then(|| {
                ["/bin/sh", "-c", answerer_log_cap_script().as_str()]
                    .map(str::to_string)
                    .to_vec()
            }),
            ..AnswererFacts::default()
        }
    }

    // NET-122's host service, on the advisory's one privileged step: the
    // command copies `minzoned` to a root-owned path and installs the
    // service unit pointing at that copy — a launchd plist with socket
    // activation on macOS, a systemd socket and service pair on Linux —
    // run as the operator, never at the user-writable binary it copied
    // from; and the advisory re-surfaces until that service holds.
    #[test]
    fn advisory_installs_manager_held_answerer() {
        let install = test_install();
        let daemon = minvmd::net::answerer::CHANNEL_PROTOCOL_VERSION;

        // macOS: the copy, root's, and the plist naming it with both
        // sockets launchd holds.
        let mac = macos_command(15353, Some(&install));
        let copy = format!(
            "install -m 0755 -o root -g wheel \"{}\" \"$t\"",
            install.source
        );
        let copy_at = mac
            .find(&copy)
            .expect("the macOS step copies the program, root's");
        let chown_at = mac
            .find(&format!("mv -f \"$t\" \"{MACOS_ANSWERER_PROGRAM_PATH}\""))
            .expect("the macOS step renames the verified copy into place");
        assert!(
            chown_at
                < mac
                    .find(&format!("chown root:wheel {ANSWERER_PLIST_PATH}"))
                    .unwrap(),
            "the copy is in place before the plist is written: {mac}"
        );
        let load_at = mac
            .find(&format!("launchctl bootstrap system {ANSWERER_PLIST_PATH}"))
            .expect("the macOS step loads the service into the system domain");
        assert!(copy_at < chown_at && chown_at < load_at, "{mac}");
        let plist = answerer_unit_plist(&install);
        assert!(
            mac.contains(&plist),
            "the command carries the plist's bytes: {mac}"
        );
        assert_eq!(
            plist_program_argument(&plist),
            Some(MACOS_ANSWERER_PROGRAM_PATH),
            "the plist runs the root-owned copy, never the source: {plist}"
        );
        assert!(
            !plist.contains(&format!("<string>{}</string>", install.source)),
            "the plist never names the user-writable source: {plist}"
        );
        for socket in [
            "<key>Sockets</key>",
            "<key>Listener</key>",
            "<key>Channel</key>",
        ] {
            assert!(
                plist.contains(socket),
                "launchd holds both sockets: {plist}"
            );
        }
        assert!(
            plist.contains(&format!(
                "<key>SockPathOwner</key>\n\t\t\t<integer>{}</integer>",
                install.operator_uid
            )),
            "the channel socket is the operator's own: {plist}"
        );
        assert!(
            plist.contains("<key>SockPathMode</key>\n\t\t\t<integer>384</integer>"),
            "the channel socket is owner-only (0600): {plist}"
        );
        assert!(
            !plist.contains("<integer>438</integer>"),
            "the channel socket is never world-connectable: {plist}"
        );
        assert!(
            plist.contains(&format!(
                "<key>UserName</key>\n\t<string>{}</string>",
                install.operator
            )),
            "the service runs as the operator: {plist}"
        );
        assert!(
            plist.contains(
                "<key>SockType</key>\n\t\t\t<string>dgram</string>\n\t\t\t\
                 <key>SockProtocol</key>\n\t\t\t<string>UDP</string>\n\t\t\t\
                 <key>SockNodeName</key>\n\t\t\t<string>127.0.0.1</string>"
            ),
            "the listener is a loopback-only datagram socket launchd can create: {plist}"
        );
        assert!(
            !plist.contains('\''),
            "no apostrophe inside the single quotes"
        );
        assert!(sh_parses(&mac), "the macOS command parses: {mac}");

        // Linux: the copy, root's, and a system socket+service pair naming
        // it, run as the operator, the channel's directory the socket
        // unit's RuntimeDirectory.
        let linux = linux_command(15353, Some(&install));
        let copy = format!(
            "install -m 0755 -o root -g root \"{}\" \"$t\"",
            install.source
        );
        let copy_at = linux
            .find(&copy)
            .expect("the Linux step copies the program, root's");
        let chown_at = linux
            .find(&format!("mv -f \"$t\" \"{LINUX_ANSWERER_PROGRAM_PATH}\""))
            .expect("the Linux step renames the verified copy into place");
        assert!(
            chown_at
                < linux
                    .find(&format!("cat > {ANSWERER_UNIT_SOCKET_PATH}"))
                    .unwrap(),
            "the copy is in place before the units are written: {linux}"
        );
        let enable_at = linux
            .find(&format!("systemctl enable {ANSWERER_SYSTEMD_UNIT}.socket"))
            .expect("the Linux step enables the socket unit");
        assert!(copy_at < chown_at && chown_at < enable_at, "{linux}");
        let socket = answerer_socket_unit(&install);
        let service = answerer_service_unit(&install);
        assert!(
            linux.contains(&socket) && linux.contains(&service),
            "{linux}"
        );
        assert!(socket.contains("ListenDatagram=127.0.0.1:7656"), "{socket}");
        assert!(
            socket.contains(&format!("ListenStream={}", install.channel)),
            "{socket}"
        );
        assert!(
            socket.contains(&format!("SocketUser={}", install.operator))
                && socket.contains("SocketMode=0600"),
            "the channel socket is the operator's own and owner-only: {socket}"
        );
        assert!(
            !socket.contains("0666"),
            "the channel socket is never world-connectable: {socket}"
        );
        if install.channel == "/run/minimal/answerer.sock" {
            assert!(socket.contains("RuntimeDirectory=minimal\n"), "{socket}");
        }
        assert_eq!(
            service_exec_start(&service),
            Some(LINUX_ANSWERER_PROGRAM_PATH),
            "the service runs the root-owned copy, never the source: {service}"
        );
        assert!(
            service.contains(&format!("User={}", install.operator)),
            "the service runs as the operator: {service}"
        );
        assert!(
            ANSWERER_UNIT_SOCKET_PATH.starts_with("/etc/systemd/system/")
                && ANSWERER_UNIT_SERVICE_PATH.starts_with("/etc/systemd/system/"),
            "system units, never a user-session unit"
        );
        assert!(sh_parses(&linux), "the Linux command parses: {linux}");
        // The install marker the daemons decide "installed" by is the unit
        // file this step writes.
        #[cfg(target_os = "macos")]
        assert_eq!(minvmd::net::answerer::INSTALL_MARKER, ANSWERER_PLIST_PATH);
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            minvmd::net::answerer::INSTALL_MARKER,
            ANSWERER_UNIT_SOCKET_PATH
        );

        // The step's checks read that state back as installed, and a unit
        // that names any other program fails custody.
        assert_eq!(
            answerer_step_over(&root_owned_answerer_facts(Some(daemon)), daemon),
            AnswererStep::Installed
        );
        let mut user_writable = root_owned_answerer_facts(Some(daemon));
        user_writable.unit_program = Some("/home/operator/.minimal/bin/minvmd".to_string());
        assert!(
            matches!(
                answerer_step_over(&user_writable, daemon),
                AnswererStep::CustodyFailed { .. }
            ),
            "a unit naming a user-writable binary fails custody"
        );

        // The channel socket the step binds is owner-only; an install
        // whose socket anyone else can connect to fails custody, naming
        // the socket so the step re-runs and re-binds it — and an absent
        // socket node (the service down, or its facts unread) stays
        // what the other checks say it is.
        let mut world_connectable = root_owned_answerer_facts(Some(daemon));
        world_connectable.channel_mode = Some(0o666);
        let step = answerer_step_over(&world_connectable, daemon);
        assert!(
            matches!(step, AnswererStep::CustodyFailed { ref failed_check } if failed_check
                .contains("its channel socket at")
                && failed_check.contains("is connectable by others, not owner-only")),
            "a world-connectable channel socket fails custody: {step:?}"
        );
        // A socket node another account owns fails custody the same way,
        // with its own check naming the owner.
        let mut foreign_owned = root_owned_answerer_facts(Some(daemon));
        foreign_owned.channel_owner = Some(0);
        let step = answerer_step_over(&foreign_owned, daemon);
        assert!(
            matches!(step, AnswererStep::CustodyFailed { ref failed_check } if failed_check
                .contains("its channel socket at")
                && failed_check.contains("is owned by uid 0, not the operator's")),
            "a channel socket another account owns fails custody: {step:?}"
        );

        // A shared service (the unit admits a group): the socket is the
        // group's, 0660, and the service account's, and that holds. A
        // world-connectable socket, another group's, or the operator's
        // own fails custody, each check naming what it found; a group no
        // host account has fails before any of them.
        let shared = |group: Option<u32>| {
            let mut facts = root_owned_answerer_facts(Some(daemon));
            facts.shared = Some(SharedService {
                group_name: "_minimal".to_string(),
                group,
                account_uid: Some(309),
            });
            facts.channel_mode = Some(0o660);
            facts.channel_group = Some(310);
            facts.channel_owner = Some(309);
            facts
        };
        assert_eq!(
            answerer_step_over(&shared(Some(310)), daemon),
            AnswererStep::Installed,
            "the group's 0660 socket, owned by the service account, holds"
        );
        // The copy this `min` would ship is one user's (a curl install
        // beside the package): that it differs from the shared service's
        // program says nothing against the service. A job that keeps
        // exiting is still read, and refused with words below.
        let mut beside = shared(Some(310));
        beside.installed_sha256 = Some("a".repeat(64));
        beside.shipped_sha256 = Some("b".repeat(64));
        assert_eq!(
            answerer_step_over(&beside, daemon),
            AnswererStep::Installed,
            "another release's copy beside a shared service is no stale service"
        );
        beside.job = AnswererJob::NotRunning;
        assert_eq!(
            answerer_step_over(&beside, daemon),
            AnswererStep::NotRunning
        );
        let failed = |facts: &AnswererFacts| match answerer_step_over(facts, daemon) {
            AnswererStep::CustodyFailed { failed_check } => failed_check,
            other => panic!("expected a failed check, got {other:?}"),
        };
        let mut open = shared(Some(310));
        open.channel_mode = Some(0o666);
        assert!(
            failed(&open).contains("not only by the group _minimal"),
            "{}",
            failed(&open)
        );
        // A socket the group cannot write is one it cannot connect to:
        // owner-only is not the shared service's, however private.
        let mut closed = shared(Some(310));
        closed.channel_mode = Some(0o600);
        assert!(
            failed(&closed).contains("is mode 600, which the group _minimal cannot connect to"),
            "{}",
            failed(&closed)
        );

        // Over a shared service, no step carries the copy: a custody
        // failure or a protocol mismatch is reported, and the step is
        // unavailable with the package named as the remedy, for a member
        // (whom `refuse_outside_the_group` let through) as for anyone.
        let service = shared(Some(310)).shared.expect("shared");
        for step in [
            AnswererStep::ProtocolMismatch {
                installed: Some(daemon - 1),
                daemon,
            },
            AnswererStep::ProtocolMismatch {
                installed: None,
                daemon,
            },
            AnswererStep::CustodyFailed {
                failed_check: "its channel socket is mode 600".to_string(),
            },
            AnswererStep::NotRunning,
        ] {
            let refused = refuse_replacing_the_shared(step.clone(), &service);
            match &refused {
                AnswererStep::SourceUnavailable { service, reason } => {
                    assert_eq!(
                        **service, step,
                        "the service state read survives underneath"
                    );
                    assert!(
                        reason.contains("installed for the members of the group _minimal")
                            && reason.contains("would replace it with one user's own")
                            && reason.ends_with(SHARED_SERVICE_REMEDY),
                        "{reason}"
                    );
                    if let AnswererStep::ProtocolMismatch { installed, .. } = &step {
                        assert!(
                            reason.contains(&match installed {
                                Some(v) => format!("speaks channel protocol {v}, not"),
                                None => "did not answer the channel protocol probe".to_string(),
                            }),
                            "{reason}"
                        );
                    }
                    if step == AnswererStep::NotRunning {
                        assert!(reason.contains("its program is not running"), "{reason}");
                    }
                }
                other => panic!("a shared service's step is never carried: {other:?}"),
            }
        }
        // A state under a source verdict is named by the state, never by
        // the step's Rust rendering.
        let refused_source = AnswererStep::SourceRefused {
            service: Box::new(AnswererStep::CopyDiffers),
            reason: "the source failed its check".to_string(),
        };
        match refuse_replacing_the_shared(refused_source, &service) {
            AnswererStep::SourceUnavailable { reason, .. } => assert!(
                reason.contains("and its program is not the copy this min would install;")
                    && !reason.contains("SourceRefused")
                    && !reason.contains('{'),
                "{reason}"
            ),
            other => panic!("a shared service's step is never carried: {other:?}"),
        }
        // The remedy names what installed the service, with a placeholder
        // in angle brackets and no path this tree does not install.
        assert!(
            !SHARED_SERVICE_REMEDY.contains("VERSION")
                && !SHARED_SERVICE_REMEDY.contains("/usr/local/share")
                && SHARED_SERVICE_REMEDY.ends_with("`min finalize-install` does neither"),
            "{SHARED_SERVICE_REMEDY}"
        );
        if cfg!(target_os = "macos") {
            assert!(
                SHARED_SERVICE_REMEDY.contains("installer -pkg minimal-<version>.pkg"),
                "{SHARED_SERVICE_REMEDY}"
            );
        } else {
            assert!(
                !SHARED_SERVICE_REMEDY.contains("installer"),
                "{SHARED_SERVICE_REMEDY}"
            );
        }
        for step in [AnswererStep::Installed, AnswererStep::Absent] {
            assert_eq!(
                refuse_replacing_the_shared(step.clone(), &service),
                step,
                "nothing to replace, nothing refused"
            );
        }
        let outside = AnswererStep::SourceUnavailable {
            service: Box::new(AnswererStep::Installed),
            reason: "not in the group".to_string(),
        };
        assert_eq!(
            refuse_replacing_the_shared(outside.clone(), &service),
            outside,
            "the non-member's own refusal stands"
        );
        let mut other_group = shared(Some(310));
        other_group.channel_group = Some(20);
        assert!(
            failed(&other_group).contains("is group 20, not the group _minimal"),
            "{}",
            failed(&other_group)
        );
        let mut operators = shared(Some(310));
        operators.channel_owner = Some(1000);
        assert!(
            failed(&operators).contains("owned by uid 1000, not the service account's"),
            "{}",
            failed(&operators)
        );
        assert!(
            failed(&shared(None)).contains("_minimal, which is no group on this host"),
            "{}",
            failed(&shared(None))
        );
        // A root-owned socket, or one whose uid names no account, is a
        // stale or relaxed install: it stays a custody failure, the step
        // re-runs and re-binds it.
        assert_eq!(
            refuse_foreign_operator(step.clone(), Some(0), Some(1000), true),
            step,
            "a root-owned channel socket stays a custody failure"
        );
        let mut accountless = root_owned_answerer_facts(Some(daemon));
        accountless.channel_owner = Some(4242);
        let step = answerer_step_over(&accountless, daemon);
        assert_eq!(
            refuse_foreign_operator(step.clone(), Some(4242), Some(1000), false),
            step,
            "a channel socket whose owner is no account stays a custody failure"
        );
        // A socket another account's service left behind, with no service
        // installed: the step's install replaces it, so it is offered.
        assert_eq!(
            refuse_foreign_operator(AnswererStep::Absent, Some(4242), Some(1000), true),
            AnswererStep::Absent,
            "a leftover socket with no service installed refuses nothing"
        );
        // One another existing account owns is that operator's service:
        // the step is unavailable, saying so, and carries nothing that
        // would take the service over.
        let other_operator = refuse_foreign_operator(step.clone(), Some(4242), Some(1000), true);
        assert_eq!(
            other_operator,
            AnswererStep::SourceUnavailable {
                service: Box::new(step),
                reason: FOREIGN_OPERATOR_SERVICE.to_string(),
            }
        );
        let advisory = advisory_at(
            &Hook::configured("test", Some(15353), "routes the zone"),
            15353,
            false,
            Some(true),
            &range_step_on_this_os(),
            &other_operator,
            None,
        )
        .expect("a host whose DNS service is another operator's is advised");
        assert!(
            advisory.contains(
                "the host's DNS service belongs to another account; hosts with more than \
                 one operator are not supported"
            ),
            "{advisory}"
        );
        assert!(
            !advisory.contains("install the Minimal box-name service")
                && !advisory.contains("reinstalls it"),
            "the command carries no answerer step: {advisory}"
        );
        let mut no_socket_node = root_owned_answerer_facts(Some(daemon));
        no_socket_node.channel_mode = None;
        no_socket_node.channel_owner = None;
        assert_eq!(
            answerer_step_over(&no_socket_node, daemon),
            AnswererStep::Installed,
            "an absent socket node changes no verdict"
        );

        // The advisory re-surfaces until the service holds, naming the
        // command that installs it; it falls quiet once it does.
        let port = 15353;
        let configured = Hook::configured("test", Some(port), "routes the zone");
        let advisory = advisory_at(
            &configured,
            port,
            false,
            Some(true),
            &range_step_on_this_os(),
            &verified(AnswererStep::Absent),
            None,
        )
        .expect("a host without the answerer service is advised");
        assert!(
            advisory.contains("Minimal's DNS service is not installed")
                && advisory.contains("install the Minimal box-name service"),
            "{advisory}"
        );
        assert!(
            advisory.contains(&command(port, verified_install().as_ref())),
            "{advisory}"
        );
        assert!(
            advisory_at(
                &configured,
                port,
                false,
                Some(true),
                &range_step_on_this_os(),
                &AnswererStep::Installed,
                None,
            )
            .is_none(),
            "an installed, manager-held answerer lets the advisory fall quiet"
        );
    }

    // NET-122's upgrade path: the hook probe compares the installed copy's
    // channel protocol version with the daemon's and re-surfaces the
    // advisory on a mismatch — including a copy that does not answer the
    // probe at all — so an upgrade re-runs the step.
    #[test]
    fn hook_probe_resurfaces_advisory_on_protocol_mismatch() {
        let daemon = minvmd::net::answerer::CHANNEL_PROTOCOL_VERSION;
        let port = 15353;
        let configured = Hook::configured("test", Some(port), "routes the zone");
        let advise = |step: &AnswererStep| {
            advisory_at(
                &configured,
                port,
                false,
                Some(true),
                &range_step_on_this_os(),
                step,
                None,
            )
        };

        let behind = answerer_step_over(&root_owned_answerer_facts(Some(daemon + 1)), daemon);
        assert_eq!(
            behind,
            AnswererStep::ProtocolMismatch {
                installed: Some(daemon + 1),
                daemon
            }
        );
        assert!(!behind.holds());
        let advisory =
            advise(&verified(behind)).expect("a mismatched copy re-surfaces the advisory");
        assert!(
            advisory.contains(&format!("speaks protocol {}", daemon + 1))
                && advisory.contains(&format!("not this daemon's {daemon}")),
            "the advisory names both versions: {advisory}"
        );
        assert!(
            advisory.contains(&command(port, verified_install().as_ref())),
            "{advisory}"
        );

        let silent = answerer_step_over(&root_owned_answerer_facts(None), daemon);
        assert_eq!(
            silent,
            AnswererStep::ProtocolMismatch {
                installed: None,
                daemon
            }
        );
        let advisory =
            advise(&verified(silent)).expect("a copy that does not answer re-surfaces it");
        assert!(
            advisory.contains(&format!("does not speak this daemon's protocol {daemon}")),
            "{advisory}"
        );

        let current = answerer_step_over(&root_owned_answerer_facts(Some(daemon)), daemon);
        assert!(current.holds());
        assert!(
            advise(&current).is_none(),
            "a matching copy lets it fall quiet"
        );
    }

    // D3472: an upgrade that ships a new `minzoned` speaking the same
    // protocol leaves the old root-owned copy in place. The step compares
    // the copy's SHA-256 with the shipped program's, and a copy that
    // differs is a step that replaces it.
    #[test]
    fn answerer_step_over_reinstalls_a_copy_that_differs_from_the_shipped_minzoned() {
        let daemon = minvmd::net::answerer::CHANNEL_PROTOCOL_VERSION;
        let port = 15353;
        let stale = AnswererFacts {
            installed_sha256: Some("a".repeat(64)),
            shipped_sha256: Some("b".repeat(64)),
            ..root_owned_answerer_facts(Some(daemon))
        };
        let step = answerer_step_over(&stale, daemon);
        assert_eq!(step, AnswererStep::CopyDiffers);
        assert!(!step.holds());
        assert!(step.installed_but_stale_or_failing());
        let advisory = advisory_at(
            &Hook::configured("test", Some(port), "routes the zone"),
            port,
            false,
            Some(true),
            &range_step_on_this_os(),
            &verified(step),
            None,
        )
        .expect("a stale copy re-surfaces the advisory");
        assert!(
            advisory.contains(
                "the installed DNS service runs a different minzoned than the one this \
                 version of Minimal ships; this step replaces it with this machine's own copy"
            ),
            "{advisory}"
        );
        assert!(
            advisory.contains(&command(port, verified_install().as_ref())),
            "the advisory carries the step that replaces the copy: {advisory}"
        );

        // The same bytes on both sides, or a side that did not read, holds.
        let current = AnswererFacts {
            installed_sha256: Some("a".repeat(64)),
            shipped_sha256: Some("a".repeat(64)),
            ..root_owned_answerer_facts(Some(daemon))
        };
        assert!(answerer_step_over(&current, daemon).holds());
        let unread = AnswererFacts {
            installed_sha256: Some("a".repeat(64)),
            shipped_sha256: None,
            ..root_owned_answerer_facts(Some(daemon))
        };
        assert!(answerer_step_over(&unread, daemon).holds());
    }

    // gominimal/minimal#3925: a macOS service installed before its unit
    // kept a log fails the log checks, and its copy speaks an older
    // protocol, so it holds the port with no daemon's channel behind it.
    // The protocol, the bytes and the job decide the step before the log
    // checks do, so `min finalize-install` offers the reinstall instead of
    // reporting a custody failure and waiting on a daemon.
    #[test]
    fn a_stale_copy_outranks_a_unit_from_before_the_log() {
        let daemon = minvmd::net::answerer::CHANNEL_PROTOCOL_VERSION;
        let no_log = answerer_log_check(None).expect("a unit with no log fails the check");
        assert_eq!(
            no_log,
            "its unit keeps no log at /private/var/log/minimal/minzoned.log"
        );
        let no_cap = answerer_log_cap_check(None, None).expect("a missing cap fails the check");

        for log_check in [no_log.clone(), no_cap] {
            let behind = AnswererFacts {
                installed_sha256: Some("a".repeat(64)),
                shipped_sha256: Some("b".repeat(64)),
                ..root_owned_answerer_facts(Some(daemon - 1))
            };
            let step = answerer_step_over_with_log(&behind, daemon, Some(log_check.clone()));
            assert_eq!(
                step,
                AnswererStep::ProtocolMismatch {
                    installed: Some(daemon - 1),
                    daemon
                },
                "{log_check}"
            );
            assert!(verified(step).reinstall_offered(), "{log_check}");

            // A copy that answers the version probe with nothing reads as a
            // protocol mismatch too.
            let silent = root_owned_answerer_facts(None);
            let step = answerer_step_over_with_log(&silent, daemon, Some(log_check.clone()));
            assert_eq!(
                step,
                AnswererStep::ProtocolMismatch {
                    installed: None,
                    daemon
                },
                "{log_check}"
            );
            assert!(verified(step).reinstall_offered(), "{log_check}");

            let differs = AnswererFacts {
                installed_sha256: Some("a".repeat(64)),
                shipped_sha256: Some("b".repeat(64)),
                ..root_owned_answerer_facts(Some(daemon))
            };
            let step = answerer_step_over_with_log(&differs, daemon, Some(log_check.clone()));
            assert_eq!(step, AnswererStep::CopyDiffers, "{log_check}");
            assert!(verified(step).reinstall_offered(), "{log_check}");

            let exiting = AnswererFacts {
                job: AnswererJob::NotRunning,
                ..root_owned_answerer_facts(Some(daemon))
            };
            let step = answerer_step_over_with_log(&exiting, daemon, Some(log_check.clone()));
            assert_eq!(step, AnswererStep::NotRunning, "{log_check}");
            assert!(verified(step).reinstall_offered(), "{log_check}");
        }

        // A current copy that runs still fails the log check, which the
        // step re-runs to add.
        let current = answerer_step_over_with_log(
            &root_owned_answerer_facts(Some(daemon)),
            daemon,
            Some(no_log.clone()),
        );
        assert_eq!(
            current,
            AnswererStep::CustodyFailed {
                failed_check: no_log.clone()
            }
        );

        // A current copy that fails both a log check and another custody
        // check names the other check.
        let mut misnamed = root_owned_answerer_facts(Some(daemon));
        misnamed.unit_program = Some("/usr/local/bin/minzoned".to_string());
        assert_eq!(
            answerer_step_over_with_log(&misnamed, daemon, Some(no_log)),
            AnswererStep::CustodyFailed {
                failed_check: format!(
                    "its unit names /usr/local/bin/minzoned, not the root-owned \
                     {ANSWERER_PROGRAM_PATH}"
                )
            }
        );

        // A custody check outranks the protocol: a program another account
        // owns is a custody failure whatever it answers.
        let mut foreign = root_owned_answerer_facts(Some(daemon - 1));
        foreign.program = Some(FileCustody {
            owner: 501,
            mode: 0o755,
        });
        assert!(matches!(
            answerer_step_over_with_log(&foreign, daemon, None),
            AnswererStep::CustodyFailed { .. }
        ));
    }

    // D3472: a loaded job whose program keeps exiting holds the port with
    // no channel behind it. The step reads the job state and reinstalls.
    #[test]
    fn answerer_step_over_reinstalls_a_job_that_keeps_exiting() {
        let daemon = minvmd::net::answerer::CHANNEL_PROTOCOL_VERSION;
        let exiting = AnswererFacts {
            job: AnswererJob::NotRunning,
            ..root_owned_answerer_facts(Some(daemon))
        };
        let step = answerer_step_over(&exiting, daemon);
        assert_eq!(step, AnswererStep::NotRunning);
        assert!(!step.holds());
        assert!(verified(step.clone()).installed_but_stale_or_failing());
        assert_eq!(
            answerer_fact(&step, true).as_deref(),
            Some(
                "Minimal's DNS service is installed but not running; this step reinstalls \
                 it from this machine's own copy"
            )
        );
        for job in [AnswererJob::Running, AnswererJob::Unknown] {
            let facts = AnswererFacts {
                job,
                ..root_owned_answerer_facts(Some(daemon))
            };
            assert!(answerer_step_over(&facts, daemon).holds(), "{job:?}");
        }
        assert!(!AnswererStep::Installed.installed_but_stale_or_failing());
        assert!(!AnswererStep::Absent.installed_but_stale_or_failing());

        // The service managers' own reports of such a job.
        let launchd = "system/dev.gominimal.zone = {\n\tactive count = 0\n\tpath = \
                       /Library/LaunchDaemons/dev.gominimal.zone.plist\n\tstate = not running\n\
                       \n\truns = 41\n\tlast exit code = 1\n\tsockets = {\n\t\tstate = active\n\t}\n}\n";
        assert_eq!(launchd_job_state(launchd), AnswererJob::NotRunning);
        assert_eq!(
            launchd_job_state(&launchd.replace("not running", "spawn scheduled")),
            AnswererJob::NotRunning
        );
        assert_eq!(
            launchd_job_state(&launchd.replace("state = not running", "state = running")),
            AnswererJob::Running
        );
        assert_eq!(launchd_job_state(""), AnswererJob::Unknown);
        assert_eq!(
            systemd_job_state("LoadState=loaded\nActiveState=failed\nSubState=failed\n"),
            AnswererJob::NotRunning
        );
        assert_eq!(
            systemd_job_state("LoadState=loaded\nActiveState=activating\nSubState=auto-restart\n"),
            AnswererJob::NotRunning
        );
        assert_eq!(
            systemd_job_state("LoadState=loaded\nActiveState=active\nSubState=running\n"),
            AnswererJob::Running
        );
        assert_eq!(
            systemd_job_state("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"),
            AnswererJob::Unknown
        );
        assert_eq!(
            systemd_job_state("LoadState=not-found\nActiveState=failed\nSubState=failed\n"),
            AnswererJob::Unknown
        );
    }

    // D3472: when the port is held with no channel and the holder is
    // Minimal's own DNS service job, loaded and not running, the DNS
    // SERVICE line names that service and the command that fixes it.
    #[test]
    fn vm_host_answerer_line_names_a_failing_dns_service() {
        let port = minvmd::net::answerer::DEFAULT_ANSWERER_PORT;
        let held = ZoneAnswererStatus::PortHeldNoChannel { port };
        let failing = |reinstall_offered| DnsServiceState {
            job: AnswererJob::NotRunning,
            reinstall_offered,
        };
        // `min finalize-install --show` offers the reinstall: the line
        // names the command.
        assert_eq!(
            vm_host_answerer_line_beside(held.clone(), failing(true)).as_deref(),
            Some(
                format!(
                    "box names are not answered: Minimal's DNS service holds 127.0.0.1:{port} \
                     (UDP). The service is not running. Run `min finalize-install` to \
                     reinstall it."
                )
                .as_str()
            )
        );
        // No reinstall is offered (a custody failure, or no verified copy
        // source): the line states the situation and stops.
        assert_eq!(
            vm_host_answerer_line_beside(held.clone(), failing(false)).as_deref(),
            Some(
                format!(
                    "box names are not answered: Minimal's DNS service holds 127.0.0.1:{port} \
                     (UDP). The service is not running."
                )
                .as_str()
            )
        );
        // A running job, or no read, keeps the other-program line.
        for job in [AnswererJob::Running, AnswererJob::Unknown] {
            let service = DnsServiceState {
                job,
                reinstall_offered: true,
            };
            assert_eq!(
                vm_host_answerer_line_beside(held.clone(), service),
                vm_host_answerer_line(held.clone()),
                "{job:?}"
            );
        }
        assert_eq!(
            vm_host_answerer_line_beside(held.clone(), DnsServiceState::default()),
            vm_host_answerer_line(held.clone())
        );
        // A port the job does not bind is another program's.
        let other = ZoneAnswererStatus::PortHeldNoChannel { port: port + 1 };
        assert_eq!(
            vm_host_answerer_line_beside(other.clone(), failing(true)),
            vm_host_answerer_line(other)
        );
        // The other states print as before.
        let holder = ZoneAnswererStatus::Holder { port };
        assert_eq!(
            vm_host_answerer_line_beside(holder.clone(), failing(true)),
            vm_host_answerer_line(holder)
        );
        // Only the service's own port held with no channel asks for a read.
        assert!(port_held_by_service_job(&held));
        assert!(!port_held_by_service_job(
            &ZoneAnswererStatus::PortHeldNoChannel { port: port + 1 }
        ));
        assert!(!port_held_by_service_job(&ZoneAnswererStatus::Holder {
            port
        }));

        // The reinstall is offered only over a verified copy source.
        let source = VerifiedSource {
            path: TEST_ANSWERER_SOURCE.to_string(),
            sha256: "0".repeat(64),
            bundle: Vec::new(),
            requirement: None,
        };
        let over = |service: AnswererStep| AnswererStep::SourceVerified {
            service: Box::new(service),
            source: source.clone(),
        };
        assert!(over(AnswererStep::NotRunning).reinstall_offered());
        assert!(over(AnswererStep::CopyDiffers).reinstall_offered());
        assert!(!over(AnswererStep::Installed).reinstall_offered());
        assert!(!AnswererStep::NotRunning.reinstall_offered());
        assert!(
            !AnswererStep::CustodyFailed {
                failed_check: "its program is missing".to_string(),
            }
            .reinstall_offered()
        );
        assert!(
            !AnswererStep::SourceUnavailable {
                service: Box::new(AnswererStep::NotRunning),
                reason: "no copy of minzoned ships beside min".to_string(),
            }
            .reinstall_offered()
        );
    }

    /// NET-122's identity check, through the real wiring
    /// ([`answerer_step_with_source`], the half of [`read_answerer_step`]
    /// after the service state is read) with the identity checker injected:
    /// a source that fails it is refused with the reason and never carried;
    /// a source that passes is pinned, and the rendered command carries the
    /// SHA-256 of exactly the bytes that were checked. The source sits in a
    /// prefix its user can write, so this is the pre-check; the privileged
    /// step's own re-check of the root-owned copy is
    /// `privileged_copy_refuses_a_source_swapped_after_render`.
    #[tokio::test]
    async fn advisory_refuses_an_unsigned_or_link_unclean_source() {
        use sha2::Digest as _;
        let port = 15353;
        let configured = Hook::configured("test", Some(port), "routes the zone");
        let advise = |step: &AnswererStep| {
            advisory_at(
                &configured,
                port,
                false,
                Some(true),
                &range_step_on_this_os(),
                step,
                None,
            )
        };
        let dir = tempfile::tempdir().expect("a temp dir");
        let source = dir.path().join(ANSWERER_PROGRAM_NAME);
        let bytes = b"minzoned fixture bytes\n";
        std::fs::write(&source, bytes).expect("the fixture source");
        let source = source.display().to_string();
        let pinned = hex::encode(sha2::Sha256::digest(bytes));

        // A source that fails its identity check: refused, with the reason.
        let reason = "failed its Developer ID check: codesign --verify --strict -R did not \
                      accept it (test-requirement: code failed to satisfy specified code \
                      requirement(s))";
        let refused =
            answerer_step_with_source(AnswererStep::Absent, Some(source.clone()), |_| async {
                Err(SourceProblem::Refused(reason.to_string()))
            })
            .await;
        assert_eq!(
            refused,
            AnswererStep::SourceRefused {
                service: Box::new(AnswererStep::Absent),
                reason: reason.to_string(),
            }
        );
        assert!(!refused.holds(), "a refused source leaves the step to do");
        let advisory = advise(&refused).expect("a refused source still advises");
        assert!(
            advisory.contains(&format!(
                "this machine's DNS service program {ANSWERER_PROGRAM_NAME} failed the \
                 check Minimal runs before copying it ({reason})"
            )),
            "the advisory names the reason: {advisory}"
        );
        assert!(
            advisory.contains("Minimal's DNS service is not installed"),
            "the service state underneath the refusal survives: {advisory}"
        );
        assert!(
            !advisory.contains(ANSWERER_PROGRAM_PATH) && !advisory.contains(&pinned),
            "no copy of the program is carried: {advisory}"
        );
        assert!(
            !advisory.contains("install the Minimal box-name service"),
            "the lead-in offers no answerer install: {advisory}"
        );
        assert!(
            advisory.contains(&format!("\n{}", command(port, None))),
            "the command is the resolver's alone: {advisory}"
        );

        // A source that passes: verified and pinned to its bytes' SHA-256,
        // with the requirement the root step re-checks the copy by.
        let requirement =
            answerer_requirement("3G47C5HY64", "dev.minimal.minzoned").expect("safe values");
        let checked = std::sync::Mutex::new(None);
        let passed =
            answerer_step_with_source(AnswererStep::Absent, Some(source.clone()), |path| {
                *checked.lock().unwrap() = Some(path);
                let requirement = requirement.clone();
                async move { Ok(Some(requirement)) }
            })
            .await;
        assert_eq!(
            checked.lock().unwrap().as_deref(),
            Some(source.as_str()),
            "the identity check ran on the source the step copies"
        );
        let AnswererStep::SourceVerified {
            service,
            source: verified,
        } = &passed
        else {
            panic!("a passing source is verified: {passed:?}");
        };
        assert_eq!(**service, AnswererStep::Absent);
        assert_eq!(
            verified.sha256, pinned,
            "the pin is the checked bytes' hash"
        );
        assert_eq!(verified.requirement.as_deref(), Some(requirement.as_str()));
        let advisory = advise(&passed).expect("a verified source advises the step");
        assert!(
            advisory.contains(&format!(" in {pinned}) ;;")),
            "the rendered command carries the pinned hash: {advisory}"
        );
        assert!(
            advisory.contains("install the Minimal box-name service"),
            "the lead-in offers the answerer install: {advisory}"
        );
        #[cfg(target_os = "macos")]
        assert!(
            advisory.contains(&format!(
                "codesign --verify --strict -R \"={}\" \"$t\"",
                requirement.replace('"', "\\\"")
            )),
            "the root step re-verifies the copy against the requirement: {advisory}"
        );

        // The checker this build really runs — the debug-and-test half of
        // the gate — verifies without a requirement, and the pin still
        // applies.
        let real = answerer_step_with_source(
            AnswererStep::Absent,
            Some(source.clone()),
            answerer_source_identity,
        )
        .await;
        assert!(
            matches!(
                &real,
                AnswererStep::SourceVerified { source: VerifiedSource { sha256, requirement: None, .. }, .. }
                    if *sha256 == pinned
            ),
            "{real:?}"
        );

        // A source that cannot be read is refused, never pinned to nothing.
        let unreadable = answerer_step_with_source(
            AnswererStep::Absent,
            Some(dir.path().join("absent").display().to_string()),
            answerer_source_identity,
        )
        .await;
        assert!(
            matches!(&unreadable, AnswererStep::SourceRefused { reason, .. }
                if reason.starts_with("could not be read to pin its SHA-256")),
            "{unreadable:?}"
        );

        // A held step is not touched: no source is checked.
        for step in [AnswererStep::Installed] {
            let untouched =
                answerer_step_with_source(step.clone(), Some(source.clone()), |_| async {
                    panic!("a step that holds checks no source")
                })
                .await;
            assert_eq!(untouched, step);
        }
    }

    /// When the release ships no `minzoned`, or the build carries no
    /// signing identity to verify one by, the step is unavailable and the
    /// advisory says so by name — it never silently drops the step.
    #[tokio::test]
    async fn advisory_names_an_unavailable_answerer_step() {
        let port = 15353;
        let configured = Hook::configured("test", Some(port), "routes the zone");
        let advise = |step: &AnswererStep| {
            advisory_at(
                &configured,
                port,
                false,
                Some(true),
                &range_step_on_this_os(),
                step,
                None,
            )
            .expect("a host still missing the service is advised")
        };

        let unshipped = answerer_step_with_source(AnswererStep::Absent, None, |_| async {
            panic!("no source, nothing to check")
        })
        .await;
        assert_eq!(
            unshipped,
            AnswererStep::SourceUnavailable {
                service: Box::new(AnswererStep::Absent),
                reason: ANSWERER_NOT_SHIPPED.to_string(),
            }
        );
        let advisory = advise(&unshipped);
        assert!(
            advisory
                .contains("this release ships no minzoned; the DNS service install is unavailable"),
            "{advisory}"
        );
        assert!(
            advisory.contains("Minimal's DNS service is not installed"),
            "the service state underneath survives: {advisory}"
        );
        assert!(
            advisory.contains(&format!("\n{}", command(port, None)))
                && !advisory.contains("install the Minimal box-name service"),
            "the command carries no answerer step: {advisory}"
        );

        // An operator whose name resolves to no account: the unit would own
        // the channel socket by that account's uid, so the step is
        // unavailable, naming the account — no other uid stands in.
        assert_eq!(account_uid("root"), Some(0));
        assert_eq!(account_uid("minimal-no-such-account"), None);
        let unresolved =
            require_operator_account(AnswererStep::Absent, "minimal-no-such-account", None);
        assert_eq!(
            unresolved,
            AnswererStep::SourceUnavailable {
                service: Box::new(AnswererStep::Absent),
                reason: operator_unresolved("minimal-no-such-account"),
            }
        );
        let advisory = advise(&unresolved);
        assert!(
            advisory.contains(
                "this machine has no account named minimal-no-such-account, the account the \
                 DNS service would run as; the DNS service install is unavailable"
            ),
            "{advisory}"
        );
        assert!(
            !advisory.contains("install the Minimal box-name service"),
            "the command carries no answerer step: {advisory}"
        );
        assert_eq!(
            require_operator_account(AnswererStep::Installed, "minimal-no-such-account", None),
            AnswererStep::Installed,
            "a service that holds needs no step"
        );
        assert_eq!(
            require_operator_account(AnswererStep::Absent, "operator", Some(1000)),
            AnswererStep::Absent,
            "a resolved operator leaves the step as it was"
        );

        // A macOS release build with no TEAMID or identifier compiled in.
        let no_identity = macos_answerer_requirement(None, Some("dev.minimal.minzoned"))
            .expect_err("no TEAMID, no requirement");
        assert_eq!(
            no_identity,
            SourceProblem::Unavailable(ANSWERER_NO_SIGNING_IDENTITY.to_string())
        );
        assert!(macos_answerer_requirement(Some("3G47C5HY64"), None).is_err());
        let step = answerer_step_with_source(
            AnswererStep::Absent,
            Some(TEST_ANSWERER_SOURCE.to_string()),
            |_| async { Err(no_identity) },
        )
        .await;
        let advisory = advise(&step);
        assert!(
            advisory.contains(
                "this build carries no signing identity; the DNS service install is \
                 unavailable"
            ),
            "{advisory}"
        );
        assert!(
            !advisory.contains("install the Minimal box-name service"),
            "never a fallback to a weaker check: {advisory}"
        );

        // The requirement a build that does carry one checks by.
        assert_eq!(
            macos_answerer_requirement(Some("3G47C5HY64"), Some("dev.minimal.minzoned")),
            Ok(
                "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
                and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate \
                leaf[subject.OU] = \"3G47C5HY64\" and identifier \"dev.minimal.minzoned\""
                    .to_string()
            )
        );
        for (teamid, identifier) in [("3G47\"C5", "id"), ("TEAM", "id' x"), ("", "id")] {
            assert_eq!(
                answerer_requirement(teamid, identifier),
                None,
                "{teamid:?} / {identifier:?} cannot ride in the command"
            );
        }
    }

    /// A temp tree the privileged copy fragment runs in, unprivileged:
    /// `install` is stubbed to a plain `cp` (ownership needs root), and
    /// `find` delegates to the real one inside the tree with `-user root`
    /// mapped to `COPY_ROOT` (this user unless a test says otherwise), or
    /// for a symbolic link to `COPY_LINK_ROOT` when a test sets it, and
    /// answers as root's for the ancestors above the tree.
    struct CopyHarness {
        _root: tempfile::TempDir,
        stubs: std::path::PathBuf,
        tree: std::path::PathBuf,
        ancestor: std::path::PathBuf,
        dest_dir: std::path::PathBuf,
        dest: std::path::PathBuf,
        source: std::path::PathBuf,
        checked: &'static [u8],
        pinned: String,
    }

    impl CopyHarness {
        fn new() -> Self {
            use sha2::Digest as _;
            use std::os::unix::fs::PermissionsExt as _;
            let root = tempfile::tempdir().expect("a temp dir");
            let base = root.path().canonicalize().expect("the temp dir resolves");
            let stubs = base.join("stubs");
            let tree = base.join("tree");
            let ancestor = tree.join("a");
            let dest_dir = ancestor.join("dest");
            std::fs::create_dir_all(&stubs).unwrap();
            std::fs::create_dir_all(&dest_dir).unwrap();
            for dir in [&tree, &ancestor, &dest_dir] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let stub = |name: &str, body: &str| {
                let path = stubs.join(name);
                std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            };
            // `install -m 0755 -o root -g <group> <src> <dst>`: the last two
            // arguments are the copy.
            stub(
                "install",
                "if [ \"$1\" = -d ]; then while [ $# -gt 1 ]; do shift; done; \
                 mkdir -m 0755 \"$1\"; exit; fi\n\
                 while [ $# -gt 2 ]; do shift; done\ncp \"$1\" \"$2\"",
            );
            stub(
                "find",
                "p=$1; shift\n\
                 case \"$p\" in \"$COPY_TREE\"|\"$COPY_TREE\"/*) ;; *) printf '%s\\n' \"$p\"; exit 0 ;; esac\n\
                 owner=${COPY_ROOT:-$(id -un)}\n\
                 case \" $* \" in *\" -type l \"*) owner=${COPY_LINK_ROOT:-$owner} ;; esac\n\
                 exec /usr/bin/find \"$p\" $(printf '%s ' \"$@\" | sed \"s/-user root/-user $owner/\")",
            );
            let source = base.join(ANSWERER_PROGRAM_NAME);
            let checked: &'static [u8] = b"the bytes the advisory checked\n";
            std::fs::write(&source, checked).unwrap();
            let pinned = hex::encode(sha2::Sha256::digest(checked));
            let dest = dest_dir.join("minzoned");
            CopyHarness {
                _root: root,
                stubs,
                tree,
                ancestor,
                dest_dir,
                dest,
                source,
                checked,
                pinned,
            }
        }

        /// Runs the rendered fragment the way the setup script runs it —
        /// after its `set -eu` — with `COPY_ROOT` as the owner the `find`
        /// stub calls root.
        fn run(&self, copy_root: Option<&str>) -> std::process::Output {
            self.run_as(copy_root, None)
        }

        /// [`CopyHarness::run`] with `COPY_LINK_ROOT`, when given, as the
        /// owner the `find` stub calls root of a symbolic link.
        fn run_as(&self, copy_root: Option<&str>, link_root: Option<&str>) -> std::process::Output {
            let macos = cfg!(target_os = "macos");
            let install = AnswererInstall {
                source: self.source.display().to_string(),
                sha256: self.pinned.clone(),
                ..test_install()
            };
            let fragment = verified_copy_steps(
                &install,
                &self.dest_dir.display().to_string(),
                &self.dest.display().to_string(),
                macos,
            );
            let script = format!("set -eu\n{}", with_root_dirs_function(&fragment));
            let mut command = std::process::Command::new("/bin/sh");
            command
                .args(["-c", &script])
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        self.stubs.display(),
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .env("COPY_TREE", &self.tree)
                .env_remove("COPY_ROOT")
                .env_remove("COPY_LINK_ROOT");
            if let Some(owner) = copy_root {
                command.env("COPY_ROOT", owner);
            }
            if let Some(owner) = link_root {
                command.env("COPY_LINK_ROOT", owner);
            }
            command.output().expect("sh runs")
        }

        /// The temp copies left in the destination directory.
        fn leftovers(&self) -> Vec<String> {
            std::fs::read_dir(&self.dest_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with('.'))
                .collect()
        }

        /// Asserts a refusal that names `offender` as the first component
        /// of the destination's path that fails custody, with nothing
        /// copied.
        fn assert_refused_at(&self, output: &std::process::Output, offender: &std::path::Path) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "refused: {stderr}");
            assert!(
                stderr.contains(&format!(
                    "minimal: {}, on the path to {}, is not a root-owned directory",
                    offender.display(),
                    self.dest_dir.display()
                )),
                "the refusal names the first offender {}: {stderr}",
                offender.display()
            );
            assert!(!self.dest.exists(), "nothing reaches the destination");
            assert!(self.leftovers().is_empty(), "{:?}", self.leftovers());
        }
    }

    /// A stock host has no destination dir until the first install: the
    /// root step creates it root-owned at 0755 (never the umask's mode)
    /// before the ancestor walk, which then checks the new dir with the rest.
    #[test]
    fn privileged_copy_creates_a_missing_destination() {
        use std::os::unix::fs::PermissionsExt as _;
        let harness = CopyHarness::new();
        std::fs::remove_dir(&harness.dest_dir).unwrap();

        let output = harness.run(None);
        assert!(
            output.status.success(),
            "a missing destination is created and the checked bytes install: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mode = std::fs::metadata(&harness.dest_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o755, "the destination is created at 0755");
        assert_eq!(std::fs::read(&harness.dest).unwrap(), harness.checked);
    }

    /// The privileged step's verified copy (design §7.1): the rendered copy
    /// fragment copies the pinned bytes into place, and refuses a source
    /// swapped after the render, removing its temp copy and naming both
    /// hashes.
    #[test]
    fn privileged_copy_refuses_a_source_swapped_after_render() {
        use sha2::Digest as _;
        let harness = CopyHarness::new();

        let output = harness.run(None);
        assert!(
            output.status.success(),
            "the checked bytes install: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(&harness.dest).unwrap(), harness.checked);
        assert!(harness.leftovers().is_empty(), "{:?}", harness.leftovers());

        std::fs::remove_file(&harness.dest).unwrap();
        let swapped = b"bytes planted after the advisory checked\n";
        std::fs::write(&harness.source, swapped).unwrap();
        let actual = hex::encode(sha2::Sha256::digest(swapped));
        let output = harness.run(None);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "a swapped source is refused");
        assert!(
            stderr.contains(&harness.pinned) && stderr.contains(&actual),
            "the refusal names both hashes: {stderr}"
        );
        assert!(!harness.dest.exists(), "nothing reaches the destination");
        assert!(
            harness.leftovers().is_empty(),
            "the temp copy is removed: {:?}",
            harness.leftovers()
        );
    }

    /// Every ancestor of the destination counts, not only the directory
    /// itself: one that others can write lets a user rename the directory
    /// away between the check and the rename, so the step refuses and names
    /// it before anything is copied. The sticky bit alone refuses nothing:
    /// on a directory closed to group and other writes it grants no one
    /// anything, and macOS sets it on `/Library/PrivilegedHelperTools` on
    /// some hosts.
    #[test]
    fn privileged_copy_refuses_a_user_writable_ancestor() {
        use std::os::unix::fs::PermissionsExt as _;
        let harness = CopyHarness::new();
        for mode in [0o777, 0o775, 0o757, 0o1777] {
            std::fs::set_permissions(&harness.ancestor, std::fs::Permissions::from_mode(mode))
                .unwrap();
            let output = harness.run(None);
            harness.assert_refused_at(&output, &harness.ancestor);
        }
        for mode in [0o755, 0o1755] {
            std::fs::set_permissions(&harness.ancestor, std::fs::Permissions::from_mode(mode))
                .unwrap();
            let output = harness.run(None);
            assert!(
                output.status.success(),
                "the same tree with the ancestor closed ({mode:o}) installs: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    /// A destination directory root does not own is refused before
    /// anything is copied: the real `find` says so of this user-owned temp
    /// tree, the destination directory the first component it walks. A
    /// suite run as root owns the tree, so the test asserts only off root.
    #[test]
    fn privileged_copy_refuses_a_user_owned_destination() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let harness = CopyHarness::new();
        let output = harness.run(Some("root"));
        harness.assert_refused_at(&output, &harness.dest_dir);
    }

    impl CopyHarness {
        /// Moves the destination behind a symbolic link the way Fedora
        /// atomic lays out `/usr/local` (#4115): `tree/usr/local` is a link
        /// to `target` (`../var/usrlocal` there), and the destination is
        /// `tree/usr/local/minimal`, a directory in `tree/var/usrlocal`.
        /// Every directory is 0755. Returns `tree/usr/local`.
        fn behind_a_link(&mut self, target: &str) -> std::path::PathBuf {
            use std::os::unix::fs::PermissionsExt as _;
            let real = self.tree.join("var/usrlocal/minimal");
            std::fs::create_dir_all(&real).unwrap();
            std::fs::create_dir_all(self.tree.join("usr")).unwrap();
            for dir in ["usr", "var", "var/usrlocal", "var/usrlocal/minimal"] {
                std::fs::set_permissions(
                    self.tree.join(dir),
                    std::fs::Permissions::from_mode(0o755),
                )
                .unwrap();
            }
            let link = self.tree.join("usr/local");
            std::os::unix::fs::symlink(target, &link).unwrap();
            self.dest_dir = link.join("minimal");
            self.dest = self.dest_dir.join("minzoned");
            link
        }
    }

    /// #4115: a root-owned link to a root-owned directory closed to group
    /// and other writes passes, whether its target is relative (Fedora
    /// atomic's `/usr/local -> ../var/usrlocal`) or absolute, and the copy
    /// installs through it.
    #[test]
    fn privileged_copy_accepts_a_root_owned_link_to_a_closed_directory() {
        for relative in [true, false] {
            let mut harness = CopyHarness::new();
            let target = if relative {
                "../var/usrlocal".to_string()
            } else {
                harness.tree.join("var/usrlocal").display().to_string()
            };
            harness.behind_a_link(&target);
            let output = harness.run(None);
            assert!(
                output.status.success(),
                "a link to a closed directory passes ({target}): {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                std::fs::read(harness.tree.join("var/usrlocal/minimal/minzoned")).unwrap(),
                harness.checked,
                "the copy lands in the link's target"
            );
        }
    }

    /// A link counts only as much as what it leads to: a target that group
    /// or others can write refuses, named as the walk reaches it, and so
    /// does a target whose ancestor others can write. Nothing is copied.
    #[test]
    fn privileged_copy_refuses_a_link_to_a_writable_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        for mode in [0o775, 0o757, 0o777, 0o1777] {
            let mut harness = CopyHarness::new();
            harness.behind_a_link("../var/usrlocal");
            let target = harness.tree.join("var/usrlocal");
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode)).unwrap();
            let output = harness.run(None);
            harness.assert_refused_at(&output, &harness.tree.join("usr/../var/usrlocal"));
        }
        let mut harness = CopyHarness::new();
        let absolute = harness.tree.join("var/usrlocal");
        harness.behind_a_link(&absolute.display().to_string());
        std::fs::set_permissions(&absolute, std::fs::Permissions::from_mode(0o777)).unwrap();
        let output = harness.run(None);
        harness.assert_refused_at(&output, &absolute);

        let mut harness = CopyHarness::new();
        harness.behind_a_link("../var/usrlocal");
        std::fs::set_permissions(
            harness.tree.join("var"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let output = harness.run(None);
        harness.assert_refused_at(&output, &harness.tree.join("usr/../var"));
    }

    /// A link on the way to the target gets the same rule as the first
    /// one: `tree/usr/local` leads to a link in a directory others can
    /// write, which refuses although the directory both links resolve to
    /// is closed.
    #[test]
    fn privileged_copy_refuses_a_link_chain_through_a_writable_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        let mut harness = CopyHarness::new();
        harness.behind_a_link("../pub/usrlocal");
        let public = harness.tree.join("pub");
        std::fs::create_dir(&public).unwrap();
        std::os::unix::fs::symlink("../var/usrlocal", public.join("usrlocal")).unwrap();
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o777)).unwrap();
        let output = harness.run(None);
        harness.assert_refused_at(&output, &harness.tree.join("usr/../pub"));
    }

    /// A link root does not own refuses, named as the link, even when what
    /// it leads to passes: its owner could point it elsewhere. The real
    /// `find` says so of this user's link once the stub calls only root
    /// the owner of a link. A suite run as root owns the link, so the test
    /// asserts only off root.
    #[test]
    fn privileged_copy_refuses_a_link_root_does_not_own() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let mut harness = CopyHarness::new();
        let link = harness.behind_a_link("../var/usrlocal");
        let output = harness.run_as(None, Some("root"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "refused: {stderr}");
        assert!(
            stderr.contains(&format!(
                "minimal: {}, on the path to {}, is a symbolic link that root does not own; \
                 Minimal's DNS service was not installed",
                link.display(),
                harness.dest_dir.display()
            )),
            "the refusal names the link: {stderr}"
        );
        assert!(!harness.dest.exists(), "nothing reaches the destination");
        assert!(harness.leftovers().is_empty(), "{:?}", harness.leftovers());
    }

    /// The walk follows at most [`ROOT_DIR_MAX_LINKS`] links, which ends a
    /// loop. It counts every link it walks, and a relative target walks
    /// the links above it again, so ten nested relative links refuse
    /// although the kernel resolves them.
    #[test]
    fn privileged_copy_refuses_past_the_link_limit() {
        use std::os::unix::fs::PermissionsExt as _;
        let mut harness = CopyHarness::new();
        let mut at = harness.tree.clone();
        for level in 0..10 {
            let real = at.join(format!("d{level}"));
            std::fs::create_dir(&real).unwrap();
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::symlink(format!("d{level}"), at.join(format!("l{level}"))).unwrap();
            at = at.join(format!("l{level}"));
        }
        harness.dest_dir = at;
        harness.dest = harness.dest_dir.join("minzoned");
        let output = harness.run(None);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "refused: {stderr}");
        assert!(
            stderr.contains(&format!(
                ", on the path to {}, is past the {ROOT_DIR_MAX_LINKS} symbolic links the check \
                 follows: the links loop, or the chain is too long; Minimal's DNS service was \
                 not installed",
                harness.dest_dir.display()
            )),
            "{stderr}"
        );
        assert!(!harness.dest.exists(), "nothing reaches the destination");
    }

    /// NET-122's upgrade path the other way: a root-owned copy OLDER than
    /// this daemon — what a release upgrade leaves behind — re-surfaces
    /// the advisory the way a newer one does, and the command it names
    /// re-copies the program, so an old root copy never runs silently
    /// against a new channel.
    #[test]
    fn advisory_resurfaces_when_service_binary_is_older() {
        let daemon = minvmd::net::answerer::CHANNEL_PROTOCOL_VERSION;
        let port = 15353;
        let configured = Hook::configured("test", Some(port), "routes the zone");

        let older = answerer_step_over(&root_owned_answerer_facts(Some(daemon - 1)), daemon);
        assert_eq!(
            older,
            AnswererStep::ProtocolMismatch {
                installed: Some(daemon - 1),
                daemon
            }
        );
        assert!(!older.holds(), "a behind copy does not hold");

        // Even with the hook routing the zone and everything else held, a
        // behind copy re-surfaces the advisory: the host service exists,
        // and it still speaks the box a release upgrade replaced.
        let advisory = advisory_at(
            &configured,
            port,
            false,
            Some(true),
            &range_step_on_this_os(),
            &verified(older),
            None,
        )
        .expect("a behind copy re-surfaces the advisory even when the hook routes");
        assert!(
            advisory.contains(&format!("speaks protocol {}", daemon - 1))
                && advisory.contains(&format!("not this daemon's {daemon}")),
            "the advisory names both versions: {advisory}"
        );
        // And the command it names re-copies the root-owned program.
        let install = verified_install().expect("the step's inputs");
        assert!(
            advisory.contains(&command(port, Some(&install))),
            "the command carries the answerer step: {advisory}"
        );
        #[cfg(target_os = "macos")]
        let re_copy = [
            format!(
                "install -m 0755 -o root -g wheel \"{}\" \"$t\"",
                install.source
            ),
            format!("mv -f \"$t\" \"{MACOS_ANSWERER_PROGRAM_PATH}\""),
        ];
        #[cfg(not(target_os = "macos"))]
        let re_copy = [
            format!(
                "install -m 0755 -o root -g root \"{}\" \"$t\"",
                install.source
            ),
            format!("mv -f \"$t\" \"{LINUX_ANSWERER_PROGRAM_PATH}\""),
        ];
        for step in &re_copy {
            assert!(
                advisory.contains(step),
                "the command re-copies the root-owned program ({step}): {advisory}"
            );
        }
        assert!(
            advisory.contains(&format!(" in {}) ;;", install.sha256)),
            "the re-copy is pinned to the verified source's hash: {advisory}"
        );
    }

    /// The handover's order (NET-122's privileged step): the command
    /// installs the units without starting the port socket, asks each of
    /// this CLI's daemons to release the hook port, and only then starts
    /// the unit and waits for it; either wait running out removes what the
    /// step installed, asks the daemons to re-bind, and exits non-zero —
    /// and with no daemon known the unit starts directly.
    #[test]
    fn advisory_releases_the_port_before_starting_the_unit() {
        let install = test_install();
        let linux = linux_command(15353, Some(&install));
        let release = format!(
            "\"{LINUX_ANSWERER_PROGRAM_PATH}\" release --control \"{}\" --control \"{}\"",
            install.controls[0], install.controls[1]
        );
        let enable_at = linux
            .find(&format!("systemctl enable {ANSWERER_SYSTEMD_UNIT}.socket"))
            .expect("the units are enabled");
        let release_at = linux
            .find(&release)
            .expect("the daemons are asked to release");
        let start_at = linux
            .find(&format!(
                "systemctl start --no-block {ANSWERER_SYSTEMD_UNIT}.socket"
            ))
            .expect("the socket unit is started");
        assert!(
            enable_at < release_at && release_at < start_at,
            "install, release, then start: {linux}"
        );
        assert!(
            !linux[..release_at].contains("systemctl start") && !linux.contains("enable --now"),
            "nothing starts the port socket before the release: {linux}"
        );
        let cancel = format!(
            "\"{LINUX_ANSWERER_PROGRAM_PATH}\" release-cancel --control \"{}\" --control \"{}\"",
            install.controls[0], install.controls[1]
        );
        assert_eq!(
            linux.matches(&cancel).count(),
            3,
            "every failed wait asks the daemons to re-bind: {linux}"
        );
        // Each re-bind runs the copy before the failure's cleanup removes
        // it: a cancel after the `rm` would name a program that is gone.
        for block in linux.split(&cancel).skip(1) {
            let rm_at = block
                .find(&format!("rm -f {ANSWERER_UNIT_SOCKET_PATH}"))
                .expect("the failure removes what the step installed");
            assert!(
                !block[..rm_at].contains(LINUX_ANSWERER_PROGRAM_PATH),
                "the cancel is the copy's last use before it is removed: {block}"
            );
        }
        // Those three, and the verified copy's seven refusals (creating the
        // destination dir; in its ancestor walk, a directory, a link root
        // does not own, too many links and a link that cannot be read, with
        // the `readlink` substitution's own exit; the copy; the hash pin),
        // which run before anything is released and so have nothing to
        // re-bind.
        assert_eq!(
            linux.matches("exit 1").count(),
            11,
            "and fails the command: {linux}"
        );
        assert!(
            linux.contains("the port the DNS service listens on did not come free"),
            "a port that did not come free is named"
        );
        assert!(sh_parses(&linux), "{linux}");

        let mac = macos_command(15353, Some(&install));
        let release_at = mac.find("release --control").expect("macOS releases too");
        let load_at = mac
            .find(&format!("launchctl bootstrap system {ANSWERER_PLIST_PATH}"))
            .expect("macOS loads the plist");
        assert!(
            release_at < load_at,
            "launchd follows the same order: {mac}"
        );
        assert!(sh_parses(&mac), "{mac}");

        // No daemon known: the unit starts directly, nothing to release.
        let alone = AnswererInstall {
            controls: Vec::new(),
            ..install
        };
        let direct = linux_command(15353, Some(&alone));
        assert!(!direct.contains(" release"), "{direct}");
        assert!(
            direct.contains(&format!(
                "systemctl start --no-block {ANSWERER_SYSTEMD_UNIT}.socket"
            )),
            "{direct}"
        );
        assert!(sh_parses(&direct), "{direct}");
    }

    /// NET-122's host service on a native host: the advisory offers the
    /// same privileged step a VM-backed host gets — the root-owned copy of
    /// `minzoned`, released out of the daemon serving this session and
    /// then started as the manager-held answerer — and the socket the
    /// command asks to release is the native daemon's own, the control
    /// socket beside its ssh socket in the Minimald host dir this
    /// CLI's state dir resolves. The advisory goes quiet only once the
    /// service holds the zone, never when the resolver step alone is done.
    #[test]
    fn native_advisory_installs_manager_held_answerer() {
        // The control socket a native session start records, by the same
        // rule the start itself uses: beside the daemon's ssh socket.
        let native_control = crate::cmd::control_sock_beside(
            &crate::client::resolve_socket_path(
                Some(std::path::Path::new("/state/minimal")),
                false,
            )
            .expect("the native daemon's ssh socket"),
        )
        .expect("the control socket beside it");
        assert_eq!(
            native_control,
            std::path::Path::new("/state/minimal/providers/local-minimald0/control.sock"),
            "the native daemon's control socket sits in the Minimald provider dir"
        );
        set_handover_controls(vec![native_control.display().to_string()]);
        struct ControlsReset;
        impl Drop for ControlsReset {
            fn drop(&mut self) {
                set_handover_controls(Vec::new());
            }
        }
        let _reset = ControlsReset;

        let port = 15353;
        // A host without the service: the step is offered, and the
        // command asks the native daemon to release the interim before the
        // manager-held answerer takes the port.
        let unconfigured = Hook::absent("test", "no hook for the zone");
        let advisory = advisory_at(
            &unconfigured,
            port,
            false,
            None,
            &RangeStep::not_needed(),
            &verified(AnswererStep::Absent),
            None,
        )
        .expect("a native host without the answerer service is advised");
        assert!(
            advisory.contains("Minimal's DNS service is not installed")
                && advisory.contains("install the Minimal box-name service"),
            "the native advisory offers the answerer service step: {advisory}"
        );
        assert!(
            advisory.contains(&command(port, verified_install().as_ref())),
            "the command is the step's own render: {advisory}"
        );
        assert!(
            advisory.contains(&native_control.display().to_string()),
            "the command names the native daemon's control socket: {advisory}"
        );
        let release_at = advisory
            .find("release --control")
            .expect("the native daemon is asked to release the hook port");
        #[cfg(target_os = "macos")]
        let start_at = advisory
            .find(&format!("launchctl bootstrap system {ANSWERER_PLIST_PATH}"))
            .expect("the service is loaded into launchd");
        #[cfg(not(target_os = "macos"))]
        let start_at = advisory
            .find(&format!(
                "systemctl start --no-block {ANSWERER_SYSTEMD_UNIT}.socket"
            ))
            .expect("the socket unit is started");
        assert!(
            release_at < start_at,
            "release the interim before the service takes the port: {advisory}"
        );

        // The resolver step alone no longer quiets a native host: with the
        // hook routing and the range present, the advisory still names the
        // missing service, and goes quiet only once it holds the zone.
        assert!(
            advisory_at(
                &routing_hook(),
                port,
                false,
                Some(true),
                &RangeStep::not_needed(),
                &verified(AnswererStep::Absent),
                None,
            )
            .is_some(),
            "a routing hook does not quiet a native host without the service"
        );
        assert!(
            advisory_at(
                &routing_hook(),
                port,
                false,
                Some(true),
                &RangeStep::not_needed(),
                &AnswererStep::Installed,
                None,
            )
            .is_none(),
            "the native advisory goes quiet once the answerer service is \
             manager-held"
        );
    }

    /// `answerer_source` resolves `minzoned` — beside this `min`, then
    /// on `PATH` — and never names `minvmd`, nor a bare name: with no
    /// `minzoned` anywhere it finds nothing, however many `minvmd`s
    /// sit where it looks.
    #[test]
    fn answerer_source_never_names_an_absent_minvmd() {
        let beside = tempfile::TempDir::new().expect("a dir beside min");
        let on_path = tempfile::TempDir::new().expect("a dir on PATH");
        for dir in [&beside, &on_path] {
            std::fs::write(dir.path().join("minvmd"), b"").expect("a minvmd sits here");
        }
        let path = std::env::join_paths([on_path.path()]).expect("a PATH");
        assert_eq!(
            answerer_source_in(Some(beside.path()), Some(&path)),
            None,
            "no minzoned anywhere: nothing is named"
        );
        std::fs::write(on_path.path().join(ANSWERER_PROGRAM_NAME), b"").expect("on PATH");
        let found =
            answerer_source_in(Some(beside.path()), Some(&path)).expect("the one on PATH is found");
        assert!(
            found.ends_with("/minzoned") && found.starts_with('/'),
            "{found}"
        );
        std::fs::write(beside.path().join(ANSWERER_PROGRAM_NAME), b"").expect("beside min");
        assert_eq!(
            answerer_source_in(Some(beside.path()), Some(&path)),
            Some(
                beside
                    .path()
                    .join(ANSWERER_PROGRAM_NAME)
                    .display()
                    .to_string()
            ),
            "the one beside min wins"
        );
    }

    /// [`test_install`] for a copy source that sits in an app bundle, with
    /// every bundle file pinned: what a macOS release's `min` renders from.
    fn bundled_install() -> AnswererInstall {
        AnswererInstall {
            source: format!("/opt/minimal-test/bin/{BUNDLED_ANSWERER_SOURCE}"),
            bundle: ANSWERER_BUNDLE_FILES
                .iter()
                .map(|path| BundleFile {
                    path: (*path).to_string(),
                    sha256: TEST_ANSWERER_SHA256.to_string(),
                })
                .collect(),
            ..test_install()
        }
    }

    /// The bundle's layout is stated in four places: the paths here, the
    /// bundle's `Info.plist`, the script that assembles it, and the release's
    /// component table. They agree, so the bundle `min` looks for is the one
    /// a release ships and the identifier both plists name is the bundle's.
    #[test]
    fn the_app_bundle_layout_matches_packaging() {
        assert_eq!(
            MACOS_ANSWERER_PROGRAM_PATH,
            format!("{MACOS_ANSWERER_BUNDLE_PATH}/{ANSWERER_BUNDLE_PROGRAM}")
        );
        assert_eq!(
            MACOS_ANSWERER_PROGRAM_PATH,
            format!("{MACOS_ANSWERER_PROGRAM_DIR}/{ANSWERER_PROGRAM_NAME}")
        );
        assert_eq!(
            MACOS_ANSWERER_BUNDLE_PATH,
            format!("{RANGE_PROGRAM_DIR}/{ANSWERER_BUNDLE_NAME}")
        );
        assert_eq!(
            BUNDLED_ANSWERER_SOURCE,
            format!("{ANSWERER_BUNDLE_NAME}/{ANSWERER_BUNDLE_PROGRAM}")
        );

        let info = include_str!("../../../packaging/macos/Info.plist");
        for (key, value) in [
            ("CFBundleIdentifier", ANSWERER_BUNDLE_IDENTIFIER),
            ("CFBundleExecutable", ANSWERER_PROGRAM_NAME),
        ] {
            assert!(
                info.contains(&format!("<key>{key}</key>\n\t<string>{value}</string>")),
                "packaging/macos/Info.plist sets {key} to {value}: {info}"
            );
        }

        let assemble = include_str!("../../../scripts/build-app-bundle.sh");
        let stage = include_str!("../../../scripts/stage-release.sh");
        for path in std::iter::once(&ANSWERER_BUNDLE_PROGRAM).chain(ANSWERER_BUNDLE_FILES) {
            assert!(
                assemble.contains(&format!("\"{path}|")),
                "scripts/build-app-bundle.sh carries {path}"
            );
            assert!(
                stage.contains(&format!("|bin/{ANSWERER_BUNDLE_NAME}/{path}|")),
                "scripts/stage-release.sh installs {path} beside min"
            );
        }
    }

    /// On macOS the program is looked for inside its app bundle before a
    /// bare one in the same directory, a directory is exhausted before the
    /// next is tried, and only a path that ends with the bundle's own layout
    /// reads as bundled.
    #[test]
    fn answerer_source_prefers_the_app_bundle() {
        let names = &[BUNDLED_ANSWERER_SOURCE, ANSWERER_PROGRAM_NAME];
        let beside = tempfile::TempDir::new().expect("a dir beside min");
        let on_path = tempfile::TempDir::new().expect("a dir on PATH");
        let path = std::env::join_paths([on_path.path()]).expect("a PATH");
        let bundle_in = |dir: &std::path::Path| {
            let program = dir.join(BUNDLED_ANSWERER_SOURCE);
            std::fs::create_dir_all(program.parent().unwrap()).unwrap();
            std::fs::write(&program, b"").unwrap();
            program.display().to_string()
        };

        let on_path_bundle = bundle_in(on_path.path());
        assert_eq!(
            answerer_source_named(names, Some(beside.path()), Some(&path)),
            Some(on_path_bundle.clone()),
            "a bundle on PATH is found when nothing sits beside min"
        );
        assert_eq!(
            bundle_root_of(&on_path_bundle),
            Some(
                on_path
                    .path()
                    .join(ANSWERER_BUNDLE_NAME)
                    .display()
                    .to_string()
                    .as_str()
            )
        );

        let bare = beside.path().join(ANSWERER_PROGRAM_NAME);
        std::fs::write(&bare, b"").unwrap();
        assert_eq!(
            answerer_source_named(names, Some(beside.path()), Some(&path)),
            Some(bare.display().to_string()),
            "a bare program beside min is found before a bundle on PATH"
        );
        let beside_bundle = bundle_in(beside.path());
        assert_eq!(
            answerer_source_named(names, Some(beside.path()), Some(&path)),
            Some(beside_bundle),
            "the bundle beside min is found before the bare program beside it"
        );

        assert_eq!(bundle_root_of(&bare.display().to_string()), None);
        assert_eq!(bundle_root_of(BUNDLED_ANSWERER_SOURCE), None);
        assert_eq!(
            bundle_root_of("/opt/NotMinimal.app/Contents/MacOS/minzoned"),
            None
        );
    }

    /// A verified source inside an app bundle has every bundle file that
    /// exists pinned beside the program, by its path inside the bundle; a
    /// bare program has none.
    #[tokio::test]
    async fn a_bundled_source_pins_every_bundle_file() {
        use sha2::Digest as _;
        let dir = tempfile::TempDir::new().expect("a temp dir");
        let bundle = dir.path().join(ANSWERER_BUNDLE_NAME);
        let program = dir.path().join(BUNDLED_ANSWERER_SOURCE);
        std::fs::create_dir_all(program.parent().unwrap()).unwrap();
        std::fs::write(&program, b"program").unwrap();
        // Two of the four: an unsigned bundle has no seal and no ticket.
        let present = ["Contents/Info.plist", "Contents/Resources/AppIcon.icns"];
        for path in present {
            let file = bundle.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, path.as_bytes()).unwrap();
        }

        let step = answerer_step_with_source(
            AnswererStep::Absent,
            Some(program.display().to_string()),
            answerer_source_identity,
        )
        .await;
        let AnswererStep::SourceVerified { source, .. } = &step else {
            panic!("a readable bundled source verifies: {step:?}");
        };
        assert_eq!(source.path, program.display().to_string());
        assert_eq!(source.sha256, hex::encode(sha2::Sha256::digest(b"program")));
        assert_eq!(
            source.bundle,
            present
                .iter()
                .map(|path| BundleFile {
                    path: (*path).to_string(),
                    sha256: hex::encode(sha2::Sha256::digest(path.as_bytes())),
                })
                .collect::<Vec<_>>()
        );
        let install = answerer_install(source).expect("the paths quote");
        assert_eq!(install.bundle, source.bundle);

        let bare = dir.path().join(ANSWERER_PROGRAM_NAME);
        std::fs::write(&bare, b"program").unwrap();
        let step = answerer_step_with_source(
            AnswererStep::Absent,
            Some(bare.display().to_string()),
            answerer_source_identity,
        )
        .await;
        assert!(
            matches!(&step, AnswererStep::SourceVerified { source, .. } if source.bundle.is_empty()),
            "{step:?}"
        );
    }

    // NET-122 and NET-123 on macOS where the release ships the answerer in
    // an app bundle: the one privileged step copies the bundle to a
    // root-owned path, and both launchd units run the program inside that
    // copy and name the bundle, so macOS lists them under the bundle's name.
    // The range unit carries no script: its program is signed code, and the
    // range it applies is compiled into that program.
    #[test]
    fn advisory_runs_both_units_from_the_app_bundle_on_macos() {
        let install = bundled_install();
        let mac = macos_command(15353, Some(&install));
        assert!(sh_parses(&mac), "{mac}");
        assert!(mac.lines().any(|line| line == "set -eu"), "{mac}");
        assert!(!mac.contains("&&"), "no step hides in an && list: {mac}");
        for statement in script_statements(&without_heredoc_bodies(&mac)) {
            assert!(!statement.contains("sudo"), "{statement}");
        }

        // The bundle is in place before either unit is written or loaded.
        let source_bundle = bundle_root_of(&install.source).expect("the source is bundled");
        let program_copy = format!(
            "install -m 0755 -o root -g wheel \"{}\" \"$t/{ANSWERER_BUNDLE_PROGRAM}\"",
            install.source
        );
        let copy_at = mac.find(&program_copy).expect("the program is copied");
        for file in &install.bundle {
            let copy = format!(
                "install -m 0644 -o root -g wheel \"{source_bundle}/{path}\" \"$t/{path}\"",
                path = file.path
            );
            assert!(mac.contains(&copy), "{} is copied: {mac}", file.path);
        }
        assert_eq!(
            mac.matches(&format!(" in {TEST_ANSWERER_SHA256}) ;;"))
                .count(),
            1 + install.bundle.len(),
            "the program and every bundle file are checked against their pins: {mac}"
        );
        let placed_at = mac
            .find(&format!("mv \"$t\" \"{MACOS_ANSWERER_BUNDLE_PATH}\""))
            .expect("the verified bundle is renamed into place");
        let range_plist_at = mac
            .find(&format!("cat > {RANGE_PLIST_PATH}"))
            .expect("the range plist is written");
        let range_load_at = mac
            .find(&format!("launchctl bootstrap system {RANGE_PLIST_PATH}"))
            .expect("the range unit is loaded");
        let service_load_at = mac
            .find(&format!("launchctl bootstrap system {ANSWERER_PLIST_PATH}"))
            .expect("the service is loaded");
        assert!(
            copy_at < placed_at
                && placed_at < range_plist_at
                && range_plist_at < range_load_at
                && range_load_at < service_load_at,
            "copy, then the range unit, then the service: {mac}"
        );

        // The range unit: the bundle's program and its verb, nothing else to
        // read, and no script.
        let range_plist = range_unit_bundle_plist();
        assert!(mac.contains(&range_plist), "{mac}");
        assert_eq!(
            plist_program_argument(&range_plist),
            Some(MACOS_ANSWERER_PROGRAM_PATH)
        );
        assert!(
            range_plist.contains(&format!(
                "<string>{MACOS_ANSWERER_PROGRAM_PATH}</string>\n\t\t<string>{RANGE_PROGRAM_VERB}</string>\n\t</array>"
            )),
            "the program and its one verb are the whole argument list: {range_plist}"
        );
        assert!(range_plist.contains(&format!("<string>{RANGE_UNIT_LABEL}</string>")));
        for absent in ["UserName", "EnvironmentVariables", "KeepAlive"] {
            assert!(!range_plist.contains(absent), "{range_plist}");
        }
        assert!(
            !mac.contains(&format!("cat > {RANGE_PROGRAM_PATH}")),
            "no range script is written: {mac}"
        );
        assert!(
            mac.contains(&format!("rm -f {RANGE_PROGRAM_PATH}\n")),
            "the script an earlier install left is removed: {mac}"
        );
        assert_eq!(
            range_program_path(plist_program_argument(&range_plist)),
            MACOS_ANSWERER_PROGRAM_PATH
        );

        // Both units name the bundle.
        let service_plist = answerer_unit_plist(&install);
        assert!(mac.contains(&service_plist), "{mac}");
        let association = format!(
            "<key>AssociatedBundleIdentifiers</key>\n\t<array>\n\t\t\
             <string>{ANSWERER_BUNDLE_IDENTIFIER}</string>\n\t</array>"
        );
        for plist in [&range_plist, &service_plist] {
            assert!(plist.contains(&association), "{plist}");
        }

        // What an install from before the bundle left is removed, and a
        // service that fails to start leaves the bundle the range unit runs.
        assert!(
            mac.contains(&format!("rm -f \"{LEGACY_MACOS_ANSWERER_PROGRAM_PATH}\"\n")),
            "{mac}"
        );
        assert!(
            !mac[range_load_at..].contains(&format!("rm -rf \"{MACOS_ANSWERER_BUNDLE_PATH}\"")),
            "no failure block removes the bundle: {mac}"
        );
        assert!(
            mac.contains(&macos_unit_removal("", &install.channel, "  ")),
            "{mac}"
        );

        // A bare program is copied alone, and the range unit keeps its script.
        let bare = macos_command(15353, Some(&test_install()));
        assert!(
            bare.contains(&format!("cat > {RANGE_PROGRAM_PATH}")),
            "{bare}"
        );
        assert!(!bare.contains(&range_plist), "{bare}");
        assert!(
            bare.contains(&format!(
                "rm -f \"{MACOS_ANSWERER_BUNDLE_PATH}/Contents/Info.plist\""
            )),
            "a bare program leaves no stale bundle file beside it: {bare}"
        );
    }

    /// The range unit's custody follows the program its plist names: the
    /// bundle's program holds exactly as the script does, a loaded job that
    /// still runs the other one fails, and so does a bundle directory
    /// someone else can write.
    #[test]
    fn range_step_custody_follows_the_program_the_plist_names() {
        let root = |mode| FileCustody { owner: 0, mode };
        let mut components = Vec::new();
        for path in [MACOS_ANSWERER_PROGRAM_PATH, RANGE_PLIST_PATH] {
            for component in path_components(path) {
                components.push((component, root(0o755)));
            }
        }
        let facts = RangeFacts {
            components,
            program: Some(root(0o755)),
            plist: Some(root(0o644)),
            plist_program: Some(MACOS_ANSWERER_PROGRAM_PATH.to_string()),
            loaded_program: Some(MACOS_ANSWERER_PROGRAM_PATH.to_string()),
            wide_alias: None,
        };
        assert_eq!(range_step_over(&facts).state, RangeStepState::Installed);
        assert_eq!(installed_range_step().state, RangeStepState::Installed);

        let stale = RangeFacts {
            loaded_program: Some(RANGE_PROGRAM_PATH.to_string()),
            ..facts.clone()
        };
        let step = range_step_over(&stale);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        let check = step.failed_check.expect("the check is named");
        assert!(
            check.contains(RANGE_PROGRAM_PATH) && check.contains(MACOS_ANSWERER_PROGRAM_PATH),
            "{check}"
        );

        let mut open = facts.clone();
        for (path, custody) in &mut open.components {
            if path == MACOS_ANSWERER_BUNDLE_PATH {
                custody.mode = 0o775;
            }
        }
        let step = range_step_over(&open);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        assert!(
            step.failed_check
                .as_deref()
                .is_some_and(|check| check.contains(MACOS_ANSWERER_BUNDLE_PATH)),
            "{step:?}"
        );
    }

    /// A host whose service was installed before the program shipped in a
    /// bundle has a unit naming the old path and nothing at the new one: the
    /// step does not hold, so `min finalize-install` runs again and installs
    /// the bundle.
    #[test]
    fn a_service_installed_before_the_bundle_resurfaces_the_step() {
        let daemon = minvmd::net::answerer::CHANNEL_PROTOCOL_VERSION;
        let facts = AnswererFacts {
            components: path_components(LEGACY_MACOS_ANSWERER_PROGRAM_PATH)
                .into_iter()
                .chain(path_components(ANSWERER_PLIST_PATH))
                .map(|component| {
                    (
                        component,
                        FileCustody {
                            owner: 0,
                            mode: 0o755,
                        },
                    )
                })
                .collect(),
            program: None,
            units: ANSWERER_UNIT_PATHS
                .iter()
                .map(|_| {
                    Some(FileCustody {
                        owner: 0,
                        mode: 0o644,
                    })
                })
                .collect(),
            unit_program: Some(LEGACY_MACOS_ANSWERER_PROGRAM_PATH.to_string()),
            unit_log: None,
            channel_mode: Some(0o600),
            channel_owner: Some(1000),
            operator_uid: Some(1000),
            installed_version: Some(daemon),
            ..AnswererFacts::default()
        };
        let step = answerer_step_over(&facts, daemon);
        assert!(
            matches!(step, AnswererStep::CustodyFailed { .. }) && !step.holds(),
            "{step:?}"
        );
    }

    /// A temp tree the bundle copy fragment runs in, unprivileged, like
    /// [`CopyHarness`]: `install` is a plain `cp` or `mkdir -p`, `find`
    /// answers as root's above the tree, `shasum` is whichever SHA-256 tool
    /// the host has, and `codesign` records its arguments and fails when
    /// `CODESIGN_FAILS` is set.
    struct BundleHarness {
        _root: tempfile::TempDir,
        stubs: std::path::PathBuf,
        tree: std::path::PathBuf,
        dest_dir: std::path::PathBuf,
        bundle: std::path::PathBuf,
        source_bundle: std::path::PathBuf,
        codesign_log: std::path::PathBuf,
        install: AnswererInstall,
    }

    impl BundleHarness {
        fn new() -> Self {
            use sha2::Digest as _;
            use std::os::unix::fs::PermissionsExt as _;
            let root = tempfile::tempdir().expect("a temp dir");
            let base = root.path().canonicalize().expect("the temp dir resolves");
            let stubs = base.join("stubs");
            let tree = base.join("tree");
            let dest_dir = tree.join("dest");
            std::fs::create_dir_all(&stubs).unwrap();
            std::fs::create_dir_all(&dest_dir).unwrap();
            for dir in [&tree, &dest_dir] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let stub = |name: &str, body: &str| {
                let path = stubs.join(name);
                std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            };
            stub(
                "install",
                "if [ \"$1\" = -d ]; then while [ $# -gt 1 ]; do shift; done; \
                 mkdir -p \"$1\"; exit; fi\n\
                 while [ $# -gt 2 ]; do shift; done\ncp \"$1\" \"$2\"",
            );
            stub(
                "find",
                "p=$1; shift\n\
                 case \"$p\" in \"$COPY_TREE\"|\"$COPY_TREE\"/*) ;; *) printf '%s\\n' \"$p\"; exit 0 ;; esac\n\
                 exec /usr/bin/find \"$p\" $(printf '%s ' \"$@\" | sed \"s/-user root/-user $(id -un)/\")",
            );
            stub(
                "shasum",
                "if command -v sha256sum >/dev/null 2>&1; then exec sha256sum; fi\n\
                 exec /usr/bin/shasum -a 256",
            );
            stub(
                "codesign",
                "printf '%s\\n' \"$*\" >> \"$CODESIGN_LOG\"\n[ -z \"${CODESIGN_FAILS:-}\" ]",
            );

            let source_bundle = base.join("source").join(ANSWERER_BUNDLE_NAME);
            let write = |path: &str| {
                let file = source_bundle.join(path);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                let bytes = format!("the checked bytes of {path}\n");
                std::fs::write(&file, &bytes).unwrap();
                hex::encode(sha2::Sha256::digest(bytes.as_bytes()))
            };
            let sha256 = write(ANSWERER_BUNDLE_PROGRAM);
            let bundle_files = ANSWERER_BUNDLE_FILES
                .iter()
                .map(|path| BundleFile {
                    path: (*path).to_string(),
                    sha256: write(path),
                })
                .collect();
            let install = AnswererInstall {
                source: source_bundle
                    .join(ANSWERER_BUNDLE_PROGRAM)
                    .display()
                    .to_string(),
                sha256,
                bundle: bundle_files,
                ..test_install()
            };
            BundleHarness {
                _root: root,
                stubs,
                tree,
                bundle: dest_dir.join(ANSWERER_BUNDLE_NAME),
                dest_dir,
                source_bundle,
                codesign_log: base.join("codesign.log"),
                install,
            }
        }

        /// Runs the rendered fragment for `install` the way the setup script
        /// runs it, after its `set -eu`.
        fn run(&self, install: &AnswererInstall, codesign_fails: bool) -> std::process::Output {
            let fragment = bundle_copy_steps(
                install,
                &self.dest_dir.display().to_string(),
                &self.bundle.display().to_string(),
            );
            let mut command = std::process::Command::new("/bin/sh");
            command
                .args([
                    "-c",
                    &format!("set -eu\n{}", with_root_dirs_function(&fragment)),
                ])
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        self.stubs.display(),
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .env("COPY_TREE", &self.tree)
                .env("CODESIGN_LOG", &self.codesign_log)
                .env_remove("CODESIGN_FAILS");
            if codesign_fails {
                command.env("CODESIGN_FAILS", "1");
            }
            command.output().expect("sh runs")
        }

        /// What sits in the destination directory beside the bundle.
        fn leftovers(&self) -> Vec<String> {
            std::fs::read_dir(&self.dest_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name != ANSWERER_BUNDLE_NAME)
                .collect()
        }
    }

    /// The privileged step's verified copy of the app bundle: every pinned
    /// file reaches the root-owned bundle with the bytes that were checked,
    /// a bundle already there is replaced whole, and nothing is left beside
    /// it.
    #[test]
    fn privileged_bundle_copy_installs_every_pinned_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let harness = BundleHarness::new();
        let stale = harness.bundle.join("Contents/stale");
        std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
        std::fs::write(&stale, b"from an earlier install").unwrap();

        let output = harness.run(&harness.install, false);
        assert!(
            output.status.success(),
            "the checked bundle installs: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        for path in std::iter::once(&ANSWERER_BUNDLE_PROGRAM).chain(ANSWERER_BUNDLE_FILES) {
            assert_eq!(
                std::fs::read(harness.bundle.join(path)).unwrap(),
                std::fs::read(harness.source_bundle.join(path)).unwrap(),
                "{path}"
            );
        }
        assert!(!stale.exists(), "the earlier bundle is replaced whole");
        assert!(harness.leftovers().is_empty(), "{:?}", harness.leftovers());
        let mode = std::fs::metadata(&harness.bundle)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o755, "the bundle is opened once it is verified");
        assert!(
            !harness.codesign_log.exists(),
            "an install with no requirement runs no signature check"
        );
    }

    /// A bundle file swapped after the render is refused like a swapped
    /// program: the refusal names the file and both hashes, the temp
    /// directory is removed, and the bundle already installed stays as it
    /// was. The ticket is the file no signature covers, so it is the one
    /// swapped here.
    #[test]
    fn privileged_bundle_copy_refuses_a_bundle_file_swapped_after_render() {
        use sha2::Digest as _;
        let harness = BundleHarness::new();
        assert!(harness.run(&harness.install, false).status.success());
        let installed = std::fs::read(harness.bundle.join("Contents/CodeResources")).unwrap();

        let swapped = b"bytes planted after the advisory checked\n";
        std::fs::write(
            harness.source_bundle.join("Contents/CodeResources"),
            swapped,
        )
        .unwrap();
        let output = harness.run(&harness.install, false);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "a swapped bundle file is refused");
        let pinned = &harness
            .install
            .bundle
            .iter()
            .find(|file| file.path == "Contents/CodeResources")
            .unwrap()
            .sha256;
        assert!(
            stderr.contains("bundle file Contents/CodeResources")
                && stderr.contains(pinned.as_str())
                && stderr.contains(&hex::encode(sha2::Sha256::digest(swapped))),
            "the refusal names the file and both hashes: {stderr}"
        );
        assert_eq!(
            std::fs::read(harness.bundle.join("Contents/CodeResources")).unwrap(),
            installed,
            "the installed bundle is left as it was"
        );
        assert!(harness.leftovers().is_empty(), "{:?}", harness.leftovers());
    }

    /// A bundle file that cannot be copied is refused by its own name, not
    /// the program's, and nothing is installed.
    #[test]
    fn privileged_bundle_copy_names_the_file_that_could_not_be_copied() {
        let harness = BundleHarness::new();
        std::fs::remove_file(harness.source_bundle.join("Contents/CodeResources")).unwrap();

        let output = harness.run(&harness.install, false);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "a failed copy is refused");
        assert!(
            stderr
                .contains("the DNS service bundle file Contents/CodeResources could not be copied"),
            "the refusal names the file: {stderr}"
        );
        assert!(
            !stderr.contains("the DNS service program could not be copied"),
            "the refusal does not blame the program: {stderr}"
        );
        assert!(!harness.bundle.exists(), "nothing reaches the destination");
        assert!(harness.leftovers().is_empty(), "{:?}", harness.leftovers());
    }

    /// With a requirement, the built bundle is verified against it as a
    /// bundle before it is renamed into place, and a bundle that fails is
    /// removed with nothing installed.
    #[test]
    fn privileged_bundle_copy_verifies_the_bundle_signature() {
        let harness = BundleHarness::new();
        let requirement = answerer_requirement("3G47C5HY64", "dev.minimal.minzoned").unwrap();
        let install = AnswererInstall {
            requirement: Some(requirement.clone()),
            ..harness.install.clone()
        };

        let output = harness.run(&install, true);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "a failed signature check refuses");
        assert!(
            stderr.contains("failed its Developer ID check (codesign -R)"),
            "{stderr}"
        );
        assert!(!harness.bundle.exists(), "nothing reaches the destination");
        assert!(harness.leftovers().is_empty(), "{:?}", harness.leftovers());

        let output = harness.run(&install, false);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let log = std::fs::read_to_string(&harness.codesign_log).unwrap();
        let last = log.lines().last().expect("codesign ran");
        assert!(
            last.starts_with(&format!("--verify --strict -R ={requirement} "))
                && last.contains(&format!(
                    "{}/.{ANSWERER_BUNDLE_NAME}.",
                    harness.dest_dir.display()
                )),
            "the temp bundle is what is verified: {last}"
        );
    }
}
