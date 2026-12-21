//! Points the host's native resolver at the daemon's `*.{ZONE}` answerer. It detects the per-OS hook
//! (a resolver file on macOS, a systemd-resolved routing domain on Linux), renders the root script
//! that installs or removes it (on macOS also the boot unit that reserves the local range), and
//! reads the range's loopback state for the diagnostic bundle.
//!
//! Nothing here prompts. Detecting reads files and runs `resolvectl` read-only. The privilege prompt
//! belongs to `min finalize-install`, never to a session start.

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, RecordType};
use minimald_rpc::{AnswererStatusReply, ProxyDown, ProxyDownCause, ZoneAnswererStatus};
use serde::Serialize;
use std::net::Ipv4Addr;
use std::time::Duration;
use switch::loopback::RangeProbe;

pub(crate) const ZONE: &str = boxes::core::zone_answer::ZONE_APEX;

/// A dummy interface that carries the zone's routing domain alone, so `resolvectl dns` replacing a
/// link's servers never reaches the host's general-purpose DNS link.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ZONE_LINK: &str = "minzone0";

/// The `/32` address [`ZONE_LINK`] carries, taken from the RFC 6598 `100.64.0.0/10` block at
/// `broadcast - 1`, outside the switch's leases and [`RESERVED_LOCAL_RANGE`].
///
/// systemd-resolved consults a link's DNS servers and routing domains only while the link has an
/// address of scope below `RT_SCOPE_LINK`, so on a link with no address the routing domain is
/// configuration nothing reads.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ZONE_LINK_ADDR: Ipv4Addr = Ipv4Addr::new(100, 127, 255, 254);

/// The systemd unit that re-creates [`ZONE_LINK`] at every boot, because the dummy interface and
/// resolved's per-link settings in `/run` do not survive a restart.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ZONE_LINK_SYSTEMD_UNIT: &str = "minzone0-link";

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ZONE_LINK_UNIT_PATH: &str = "/etc/systemd/system/minzone0-link.service";

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ZONE_LINK_UNIT_WANTS_PATH: &str =
    "/etc/systemd/system/multi-user.target.wants/minzone0-link.service";

#[cfg(any(test, not(target_os = "macos")))]
const ZONE_LINK_UNIT_HEREDOC: &str = "MINIMAL_ZONE_LINK_UNIT_EOF";

#[cfg(any(test, not(target_os = "macos")))]
fn zone_link_unit_dns_prefix() -> String {
    format!("ExecStart=resolvectl dns {ZONE_LINK} 127.0.0.1:")
}

/// The boot unit for the answerer on `port`. A link that already exists is not an error (the `-`
/// prefix) and the address is replaced, so the unit is safe to run again.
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

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn zone_link_unit_port(text: &str) -> Option<u16> {
    let prefix = zone_link_unit_dns_prefix();
    text.lines()
        .find_map(|line| line.trim().strip_prefix(prefix.as_str()))
        .and_then(|port| port.trim().parse().ok())
}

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

/// Owned by the `switch` crate and re-exported by the daemon's DNS zone, so the bind probe here and
/// the daemon's publish cannot disagree on where published addresses live.
pub(crate) use switch::RESERVED_LOCAL_RANGE;

/// The resolver file macOS reads, with `nameserver` and `port` lines.
#[cfg(any(test, target_os = "macos"))]
pub(crate) const RESOLVER_FILE: &str = "/etc/resolver/min.internal";

pub(crate) const RANGE_UNIT_LABEL: &str = "dev.minimal.local-range";

/// The root-owned path the unit's program is installed at. The custody check ([`range_step_over`])
/// walks every directory component of this path and the plist's, so a unit under `$HOME` or a
/// user-owned Homebrew prefix fails custody.
pub(crate) const RANGE_PROGRAM_PATH: &str =
    "/Library/PrivilegedHelperTools/dev.minimal.local-range";

pub(crate) const RANGE_PLIST_PATH: &str = "/Library/LaunchDaemons/dev.minimal.local-range.plist";

/// The directories the command makes with `mkdir -p`, because a stock host has no
/// `/Library/PrivilegedHelperTools`.
#[cfg(any(test, target_os = "macos"))]
const RANGE_PROGRAM_DIR: &str = "/Library/PrivilegedHelperTools";
#[cfg(any(test, target_os = "macos"))]
const RANGE_PLIST_DIR: &str = "/Library/LaunchDaemons";

/// The range program's template, a `/bin/sh` script. [`RANGE_ADDRESS_PLACEHOLDER`] is replaced with
/// every usable host address of [`RESERVED_LOCAL_RANGE`]. The rendered program reads no argument,
/// environment variable or file.
#[cfg(any(test, target_os = "macos"))]
const RANGE_PROGRAM_TEMPLATE: &str = include_str!("resolver/reserve-local-range.sh");

#[cfg(any(test, target_os = "macos"))]
const RANGE_ADDRESS_PLACEHOLDER: &str = "@RANGE_ADDRESSES@";

#[cfg(any(test, target_os = "macos"))]
const RANGE_UNIT_PLIST: &str = include_str!("resolver/dev.minimal.local-range.plist");

/// The verb of `minzoned` that applies the reserved local range. The range is compiled in, and the
/// verb reads no argument, environment variable or file.
#[cfg(any(test, target_os = "macos"))]
const RANGE_PROGRAM_VERB: &str = "reserve-local-range";

/// The template of the unit's plist when its program is the box-name service's program inside the
/// root-owned app bundle ([`range_unit_bundle_plist`] renders it).
///
/// macOS lists a launchd job under an app's name and icon only when the job's program is code signed
/// by the app's developer. A script carries no signature, so a unit that runs one is listed as from
/// an unidentified developer. `AssociatedBundleIdentifiers` names the bundle
/// ([`ANSWERER_BUNDLE_IDENTIFIER`]).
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

#[cfg(any(test, target_os = "macos"))]
fn range_unit_bundle_plist() -> String {
    RANGE_UNIT_BUNDLE_PLIST_TEMPLATE
        .replace("__PROGRAM__", MACOS_ANSWERER_PROGRAM_PATH)
        .replace("__VERB__", RANGE_PROGRAM_VERB)
        .replace("__BUNDLE__", ANSWERER_BUNDLE_IDENTIFIER)
}

/// Distinctive enough that no line of either body can close the heredoc early.
#[cfg(any(test, target_os = "macos"))]
const RANGE_PROGRAM_HEREDOC: &str = "MINIMAL_RANGE_PROGRAM_EOF";
#[cfg(any(test, target_os = "macos"))]
const RANGE_PLIST_HEREDOC: &str = "MINIMAL_RANGE_PLIST_EOF";

/// Whether the script also reserves the local range. On macOS the one root script installs the range
/// unit. On Linux all of `127/8` is local to `lo`, so the command takes no range step. This decides
/// only what the detection reads on this host: the advisory is pure over the [`RangeStep`] it is
/// handed (see [`advisory_at`]).
#[cfg(target_os = "macos")]
const COMMAND_RESERVES_THE_RANGE: bool = true;
#[cfg(not(target_os = "macos"))]
const COMMAND_RESERVES_THE_RANGE: bool = false;

#[cfg(any(test, target_os = "macos"))]
pub(crate) const ANSWERER_LAUNCHD_LABEL: &str = "dev.gominimal.zone";

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ANSWERER_SYSTEMD_UNIT: &str = "minzoned";

const ANSWERER_BUNDLE_NAME: &str = "Minimal.app";

#[cfg(any(test, target_os = "macos"))]
const ANSWERER_BUNDLE_PROGRAM: &str = "Contents/MacOS/minzoned";

/// The bundle's other files. The step copies the ones the source bundle has, because only a signed
/// bundle has the seal and only a stapled one the ticket. The signature check on the root-owned copy
/// refuses a bundle that lacks a file its signature covers.
const ANSWERER_BUNDLE_FILES: &[&str] = &[
    "Contents/Info.plist",
    "Contents/Resources/AppIcon.icns",
    "Contents/_CodeSignature/CodeResources",
    "Contents/CodeResources",
];

/// The bundle's `CFBundleIdentifier` (`packaging/macos/Info.plist`), which both launchd plists name
/// under `AssociatedBundleIdentifiers`. The release signs the bundle under the same identifier and
/// fails when the two differ.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_BUNDLE_IDENTIFIER: &str = "dev.minimal.minzoned";

/// The root-owned app bundle the step installs. The service's program lives in a bundle so macOS
/// lists its launchd job under the app's name and icon, as described at
/// [`RANGE_UNIT_BUNDLE_PLIST_TEMPLATE`].
#[cfg(any(test, target_os = "macos"))]
const MACOS_ANSWERER_BUNDLE_PATH: &str = "/Library/PrivilegedHelperTools/Minimal.app";

#[cfg(any(test, target_os = "macos"))]
const MACOS_ANSWERER_PROGRAM_DIR: &str =
    "/Library/PrivilegedHelperTools/Minimal.app/Contents/MacOS";

/// The root-owned path the answerer program is copied to. It sits inside the root-owned bundle, so
/// a user can neither replace the copy the service runs nor read what the step wrote before the
/// ownership converged ([`answerer_step_over`] walks every component).
pub(crate) const MACOS_ANSWERER_PROGRAM_PATH: &str =
    "/Library/PrivilegedHelperTools/Minimal.app/Contents/MacOS/minzoned";

/// A program path outside the bundle. A unit that names it fails [`answerer_step_over`], and both
/// the install and removal scripts remove the file.
#[cfg(any(test, target_os = "macos"))]
const LEGACY_MACOS_ANSWERER_PROGRAM_PATH: &str = "/Library/PrivilegedHelperTools/minzoned";

#[cfg(any(test, target_os = "macos"))]
pub(crate) const ANSWERER_PLIST_PATH: &str = "/Library/LaunchDaemons/dev.gominimal.zone.plist";

/// The root-owned directory of the macOS answerer service's log. The path is fixed because launchd
/// does not create a missing parent, so a log under a directory that can vanish stops the job from
/// starting, and every directory the unit names is in the custody walk. `/private/var/log` is
/// root's with no group write on stock macOS, which the walk requires and `/Library/Logs` does not
/// give.
#[cfg(any(test, target_os = "macos"))]
pub(crate) const MACOS_ANSWERER_LOG_DIR: &str = "/private/var/log/minimal";

/// The file the service's stdout and stderr go to, and the file `min bug` collects. The step makes
/// it the operator's, so the service and the size cap both run as the operator.
#[cfg(any(test, target_os = "macos"))]
pub(crate) const MACOS_ANSWERER_LOG_PATH: &str = "/private/var/log/minimal/minzoned.log";

#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_MAX_BYTES: u64 = 1024 * 1024;

#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_KEEP_BYTES: u64 = 256 * 1024;

#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_CAP_INTERVAL_SECS: u32 = 3600;

#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_CAP_LABEL: &str = "dev.gominimal.zone.logcap";

#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_CAP_PLIST_PATH: &str = "/Library/LaunchDaemons/dev.gominimal.zone.logcap.plist";

/// The root-owned path the answerer program is copied to on Linux. `/usr/local/lib/minimal` is
/// root's alone, and the walk over it is what custody means here.
#[cfg(any(test, not(target_os = "macos")))]
const LINUX_ANSWERER_PROGRAM_PATH: &str = "/usr/local/lib/minimal/minzoned";

#[cfg(target_os = "macos")]
pub(crate) const ANSWERER_PROGRAM_PATH: &str = MACOS_ANSWERER_PROGRAM_PATH;
#[cfg(not(target_os = "macos"))]
pub(crate) const ANSWERER_PROGRAM_PATH: &str = LINUX_ANSWERER_PROGRAM_PATH;

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const ANSWERER_PROGRAM_DIR: &str = "/usr/local/lib/minimal";

#[cfg(any(test, not(target_os = "macos")))]
const ANSWERER_UNIT_SOCKET_PATH: &str = "/etc/systemd/system/minzoned.socket";

#[cfg(any(test, not(target_os = "macos")))]
const ANSWERER_UNIT_SERVICE_PATH: &str = "/etc/systemd/system/minzoned.service";

/// The unit files the step installs, in the order the custody facts carry them and the walk covers
/// them.
#[cfg(target_os = "macos")]
const ANSWERER_UNIT_PATHS: &[&str] = &[ANSWERER_PLIST_PATH];
#[cfg(not(target_os = "macos"))]
const ANSWERER_UNIT_PATHS: &[&str] = &[ANSWERER_UNIT_SOCKET_PATH, ANSWERER_UNIT_SERVICE_PATH];

/// The launchd unit the answerer step installs. It runs as the operator, never root: the channel's
/// uid gate serves the uid the unit names, so a root-run service is one no daemon of this operator
/// could publish to.
///
/// `SockType dgram` is required because launchd's default type is `stream`, which it cannot pair
/// with UDP, and the name then activates no socket. `SockNodeName` is the key launchd binds by, and
/// without it the port takes every interface. The channel socket is owner-only (`SockPathMode 0600`)
/// and the answerer's peer uid check stays the gate on who may publish. `StandardOutPath` and
/// `StandardErrorPath` send output to [`MACOS_ANSWERER_LOG_PATH`], because launchd otherwise drops it
/// and a service that exits at start leaves no record. The socket names must equal
/// [`zoneanswerer::answerer::LISTENER_SOCKET_NAME`] and
/// [`zoneanswerer::answerer::CHANNEL_SOCKET_NAME`].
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

/// The launchd unit that keeps the answerer's log ([`MACOS_ANSWERER_LOG_PATH`]) bounded. launchd has
/// no size limit for `StandardOutPath` and the service holds the file open, so a rename-based
/// rotation would leave it writing to the renamed file. launchd opens the log for append, so a cut
/// in place is safe. The job runs as the operator, who owns the log. `__SCRIPT__` is XML-escaped
/// text.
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

#[cfg(any(test, target_os = "macos"))]
const ANSWERER_LOG_CAP_HEREDOC: &str = "MINIMAL_ANSWERER_LOGCAP_EOF";

/// The systemd socket unit the answerer step installs. The channel is `SocketMode 0600` because the
/// connect is all every daemon of the operator needs, and the answerer's uid gate decides who may
/// publish. The channel's directory is the unit's own `RuntimeDirectory` (`/run/minimal`), made when
/// the sockets are bound and removed with them. `WantedBy=sockets.target` is what makes `enable` hold
/// the sockets at every boot.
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

/// The systemd service unit the answerer step installs. `User=` is the uid the channel's gate
/// serves. `Restart=on-failure` is enough because the sockets belong to the socket unit, so a
/// restarted service serves from the same manager-held sockets.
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

/// Distinctive enough that no line of the bodies can close a heredoc early.
#[cfg(any(test, target_os = "macos"))]
const ANSWERER_PLIST_HEREDOC: &str = "MINIMAL_ANSWERER_PLIST_EOF";
#[cfg(any(test, not(target_os = "macos")))]
const ANSWERER_SOCKET_HEREDOC: &str = "MINIMAL_ANSWERER_SOCKET_EOF";
#[cfg(any(test, not(target_os = "macos")))]
const ANSWERER_SERVICE_HEREDOC: &str = "MINIMAL_ANSWERER_SERVICE_EOF";

/// The range program, rendered from [`RANGE_PROGRAM_TEMPLATE`] with every usable host address of the
/// reserved range ([`switch::loopback::range_hosts`]) filled in. Its one read is lo0's own state,
/// through the same absolute-path system tool the aliases are added with, so nothing user-writable
/// can change what it applies. Each address is one `/32` alias given with `ifconfig`'s `netmask`
/// keyword, because without it the alias takes the `/8` of its class. An address lo0 already carries
/// with that mask is skipped, and one carried with another mask is applied again to set its mask.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn range_program() -> String {
    let addresses = switch::loopback::range_hosts()
        .map(|addr| addr.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    RANGE_PROGRAM_TEMPLATE.replace(RANGE_ADDRESS_PLACEHOLDER, &addresses)
}

/// One path's owner uid and permission bits (`st_mode & 0o7777`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct FileCustody {
    pub owner: u32,
    /// The permission bits, base 8 (`0644` reads `420`).
    pub mode: u32,
}

impl FileCustody {
    /// Whether this is root's file with no group or other write.
    pub(crate) fn root_owned(&self) -> bool {
        self.owner == 0 && self.mode & 0o022 == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub(crate) enum RangeStepState {
    /// Linux: the whole `127/8` is local to `lo`, so no range unit exists.
    #[default]
    NotNeeded,
    /// macOS: nothing is installed at the unit's paths.
    Absent,
    /// macOS: the unit is installed and every custody check holds over
    /// its path, its files, its plist and its loaded job.
    Installed,
    /// macOS: a custody check failed — [`RangeStep::failed_check`] names it.
    CustodyFailed,
    /// macOS: custody holds, but lo0 carries a range address with a mask other than `/32`
    /// ([`RangeStep::failed_check`] names it). The installed program applies the wrong mask, so the
    /// step runs again to replace it.
    WrongMask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RangeStep {
    pub state: RangeStepState,
    /// The failed custody check, or the mask lo0 carries the range with.
    pub failed_check: Option<String>,
    pub program: Option<FileCustody>,
    pub plist: Option<FileCustody>,
    pub plist_program: Option<String>,
    pub loaded_program: Option<String>,
}

impl RangeStep {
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

    /// A host that needs no step holds vacuously. An absent unit does not, because a range with no
    /// unit behind it is removed at the next boot. Neither does a unit over a wrongly masked range,
    /// because the next boot runs the program that applied that mask.
    pub(crate) fn custody_holds(&self) -> bool {
        matches!(
            self.state,
            RangeStepState::NotNeeded | RangeStepState::Installed
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub(crate) struct RangeFacts {
    /// The owner and mode of every directory component of both the unit's
    /// paths, from `/` down, as the walk read them. A component with no
    /// entry here did not read; the verdict treats it as unverified, never
    /// as passing.
    pub components: Vec<(String, FileCustody)>,
    pub program: Option<FileCustody>,
    pub plist: Option<FileCustody>,
    pub plist_program: Option<String>,
    pub loaded_program: Option<String>,
    /// The first address of the range that lo0 carries with a mask other
    /// than `/32` ([`wide_range_alias`]), when it carries one. `None` also
    /// when lo0 could not be read: a read that did not happen claims
    /// nothing.
    pub wide_alias: Option<String>,
}

const RANGE_ALIAS_MASK: &str = "0xffffffff";

/// The first address of the reserved local range that `ifconfig lo0 inet` output lists with a mask
/// other than `/32`, as `<address> with netmask <mask>`.
///
/// Such an address still binds, so the bind probe reads the range present. This read tells an
/// installed unit from one whose program applies the wrong mask.
///
/// An address listed twice, once at `/32` and once wider, counts as wide. That is stricter than the
/// range program's own skip, which looks only for the `/32` line. No host is known to list an
/// address twice, and if one did, this read keeps the step open and names the address.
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

/// Every directory component of `path`, from `/` down, so a path under `$HOME` or a user-owned
/// Homebrew prefix fails on the component that makes it user-writable. The last component, the
/// file, is not included.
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

fn not_root_owned(what: &str, path: &str, custody: &FileCustody) -> String {
    format!(
        "{what} {path} is owned by uid {} with mode {:o}, not root with \
         no group or other write",
        custody.owner, custody.mode
    )
}

/// The program the range unit runs, read from what its plist names: the bundle's program when the
/// plist names that, the script otherwise. Both are root-owned paths, and the custody checks hold
/// the unit to whichever one its plist names.
pub(crate) fn range_program_path(plist_program: Option<&str>) -> &'static str {
    if plist_program == Some(MACOS_ANSWERER_PROGRAM_PATH) {
        MACOS_ANSWERER_PROGRAM_PATH
    } else {
        RANGE_PROGRAM_PATH
    }
}

/// Decides the range step from the custody facts. It is absent when neither file is installed, wrong
/// mask when every check holds but lo0 carries a range address with a mask other than `/32`,
/// installed when every check holds, and otherwise custody failed, naming the first check that did
/// not hold. The checks are: every directory component of both paths and both files root-owned with
/// no group or other write, the plist's `ProgramArguments` naming the root-owned program path, and
/// the loaded job in `launchctl print` naming that same path, so a job loaded from elsewhere under
/// the label fails.
pub(crate) fn range_step_over(facts: &RangeFacts) -> RangeStep {
    let mut step = RangeStep {
        state: RangeStepState::CustodyFailed,
        failed_check: None,
        program: facts.program,
        plist: facts.plist,
        plist_program: facts.plist_program.clone(),
        loaded_program: facts.loaded_program.clone(),
    };
    if facts.program.is_none() && facts.plist.is_none() {
        step.state = RangeStepState::Absent;
        return step;
    }
    // A directory a user can write is a unit a user can replace, whatever the files' own owner reads.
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
        (None, Some(alias)) => {
            step.state = RangeStepState::WrongMask;
            step.failed_check = Some(format!("lo0 carries {alias}, not {RANGE_ALIAS_MASK}"));
        }
        (None, None) => step.state = RangeStepState::Installed,
    }
    step
}

/// The first `<string>` after the plist's `ProgramArguments` key.
pub(crate) fn plist_program_argument(text: &str) -> Option<&str> {
    let key = text.find("<key>ProgramArguments</key>")?;
    let argument = text[key..].find("<string>")? + key;
    let end = text[argument..].find("</string>")? + argument;
    Some(text[argument + "<string>".len()..end].trim())
}

/// The program path a `launchctl print` names for the unit: its `program` line, else the first
/// argument of its `program arguments` block.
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

async fn file_custody(path: &str) -> Option<FileCustody> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let metadata = tokio::fs::metadata(path).await.ok()?;
    Some(FileCustody {
        owner: metadata.uid(),
        mode: metadata.permissions().mode() & 0o7777,
    })
}

/// The owner and mode of every directory component of `paths`. A component that did not read
/// carries no facts, and the verdict treats it as unverified, never as passing.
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

/// The program path the loaded job under [`RANGE_UNIT_LABEL`] names. `None` when no job is loaded or
/// the print does not finish within [`LAUNCHCTL_BOUND`]. A wedged launchd reads as unread, so custody
/// is unverified and the advisory re-surfaces, rather than hanging the activate or `min ls`.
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

/// [`wide_range_alias`] over this host's lo0, read with an empty environment and bounded by
/// [`LAUNCHCTL_BOUND`]. `None` when the call fails or outlives the bound, because an unread
/// interface is never a reason to offer the step again.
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

/// The range unit's state on this host, from the facts [`range_step_over`] decides over. Read-only,
/// and nothing prompts.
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

async fn read_range_step() -> RangeStep {
    if COMMAND_RESERVES_THE_RANGE {
        range_unit_state().await
    } else {
        RangeStep::not_needed()
    }
}

/// The box-zone answerer service's state on this host. Beyond the range step's states it has some
/// for an installed copy that has fallen behind, and these re-surface the advisory like a custody
/// failure, so an upgrade that changes the wire re-copies the program.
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
    CustodyFailed { failed_check: String },
    /// The installed copy speaks another channel protocol than this daemon, or did not answer the
    /// probe (`installed` is `None`). The step re-runs to re-copy the program this daemon ships.
    ProtocolMismatch {
        /// The protocol version the installed copy answered with, when
        /// it answered.
        installed: Option<u32>,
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
    /// The copy source passed the identity check ([`answerer_step_with_source`]) and its bytes are
    /// pinned. `service` is the service state the detection read underneath.
    SourceVerified {
        service: Box<AnswererStep>,
        source: VerifiedSource,
    },
    /// The copy source failed the identity check ([`answerer_step_with_source`]), on macOS the
    /// Developer ID requirement, so the command carries no answerer step. `service` is the state read
    /// underneath, so the fact that names what the host is missing survives.
    SourceRefused {
        service: Box<AnswererStep>,
        reason: String,
    },
    /// The step cannot be offered, for a reason no check could change: this release ships no
    /// `minzoned`, or this build carries no signing identity to verify one by. It is said to be
    /// unavailable, never silently dropped.
    SourceUnavailable {
        service: Box<AnswererStep>,
        reason: String,
    },
}

impl AnswererStep {
    pub(crate) fn holds(&self) -> bool {
        matches!(self, AnswererStep::Installed)
    }

    /// Whether the installed service is stale or failing, the states where it can hold the port
    /// while no daemon's channel reaches it and the step reinstalls it.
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

    /// Whether `min finalize-install --show` prints a script that reinstalls the service. A custody
    /// failure, a refused source and an unavailable one are not offered.
    pub(crate) fn reinstall_offered(&self) -> bool {
        match self {
            AnswererStep::SourceVerified { service, source } => {
                service.installed_but_stale_or_failing() && answerer_install(source).is_some()
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub enum AnswererJob {
    /// No job is loaded, or the read did not decide: no claim either way.
    #[default]
    Unknown,
    Running,
    /// The job is loaded and its program is not running: launchd's
    /// `KeepAlive` job between respawns, or a systemd service that failed
    /// or waits to restart. The service manager still holds the port.
    NotRunning,
}

/// The job state `launchctl print system/dev.gominimal.zone` reports. The first `state = ` line is
/// the job's own, and nested sections follow it. Every state other than `running` of a loaded
/// `KeepAlive` job (`not running`, `spawn scheduled`, `exited`) is a program that is not running.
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

/// The job state `systemctl show minzoned.service --property=LoadState,ActiveState,SubState`
/// reports. A failed service, or one waiting to restart, is not running. An inactive one is a
/// socket-activated service that has not started yet, which claims nothing.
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

const ANSWERER_JOB_READ_BOUND: Duration = Duration::from_secs(1);

/// The installed DNS service's job state from this host's service manager, bounded by
/// [`ANSWERER_JOB_READ_BOUND`]. A read that does not run or finish is [`AnswererJob::Unknown`].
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub(crate) struct AnswererFacts {
    /// Every directory component of the program copy's and units' paths. A component with no entry
    /// did not read, and the verdict treats it as unverified, never as passing.
    pub components: Vec<(String, FileCustody)>,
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
    /// The mode of the installed channel socket's node, when it exists. The unit binds it
    /// owner-only, and a relaxed node is re-surfaced so a step re-run re-binds it.
    pub channel_mode: Option<u32>,
    /// The owning uid of the channel socket's node. The unit binds it as the operator's, so a node
    /// anyone else owns is re-surfaced.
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
    pub log_cap_arguments: Option<Vec<String>>,
    pub installed_sha256: Option<String>,
    /// The SHA-256 of the `minzoned` this machine ships — the copy source
    /// beside this `min` or on `PATH` — when there is one and it reads.
    pub shipped_sha256: Option<String>,
    pub job: AnswererJob,
}

/// The program path a systemd service unit's `ExecStart=` names: the first word of the first such
/// line.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn service_exec_start(text: &str) -> Option<&str> {
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with("ExecStart="))?;
    let start = line.trim_start().strip_prefix("ExecStart=")?;
    start.split_whitespace().next()
}

/// The program path the unit that runs the answerer names: the plist's `ProgramArguments` on macOS,
/// the service unit's `ExecStart` on Linux.
#[cfg(target_os = "macos")]
fn unit_program_argument(text: &str) -> Option<&str> {
    plist_program_argument(text)
}

#[cfg(not(target_os = "macos"))]
fn unit_program_argument(text: &str) -> Option<&str> {
    service_exec_start(text)
}

/// The answerer step the facts decide, where `daemon` is the channel protocol version this daemon
/// speaks ([`zoneanswerer::answerer::CHANNEL_PROTOCOL_VERSION`]). Absent when neither the program
/// copy nor any unit file is installed. Installed when every custody check holds (every directory
/// component, the copy and unit files root-owned with no group or other write, the unit naming the
/// copy, the channel socket owner-only and the operator's when it exists) and the copy answers the
/// probe with this daemon's version. Custody failed names the first check that did not hold, and
/// protocol mismatch covers a copy that answers anything else or nothing. The macOS log checks
/// ([`answerer_log_checks`]) come after the protocol, the bytes and the job, so a copy that speaks
/// an older protocol is not hidden behind a custody failure, which `min finalize-install` does not
/// reinstall while that copy holds the port ([`AnswererStep::reinstall_offered`]).
pub(crate) fn answerer_step_over(facts: &AnswererFacts, daemon: u32) -> AnswererStep {
    answerer_step_over_with_log(facts, daemon, answerer_log_checks(facts))
}

/// [`answerer_step_over`] with the failed log check, if any, read beforehand.
fn answerer_step_over_with_log(
    facts: &AnswererFacts,
    daemon: u32,
    log_check: Option<String>,
) -> AnswererStep {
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
    // An absent node carries no check. One the unit did not bind owner-only is re-surfaced, so the
    // step re-runs and re-binds it.
    if let Some(mode) = facts.channel_mode
        && mode & 0o177 != 0
    {
        checks.push(format!(
            "its channel socket at {} is connectable by others, not owner-only",
            zoneanswerer::answerer::resolve_channel_sock().display()
        ));
    }
    if let Some(owner) = facts.channel_owner
        && Some(owner) != facts.operator_uid
    {
        checks.push(format!(
            "its channel socket at {} is owned by uid {owner}, not the operator's",
            zoneanswerer::answerer::resolve_channel_sock().display()
        ));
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
            Some(_) => match (&facts.installed_sha256, &facts.shipped_sha256) {
                (Some(installed), Some(shipped)) if installed != shipped => {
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

/// The first failing check of the macOS unit's log, then of the log's size cap.
/// [`answerer_step_over`] reads them only once the copy speaks this daemon's protocol, matches the
/// shipped bytes and runs, so an install that also speaks an older protocol reads as the protocol
/// mismatch. `None` on Linux, whose service keeps its output in the journal.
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

/// The `<string>` values of the plist array under `key`, with the XML escapes undone.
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

/// The log path whose directories the custody walk covers: the macOS log, when the unit names it. A
/// unit that names another log fails [`answerer_log_check`] instead. Linux walks none.
fn answerer_log_walk(unit_log: Option<&str>) -> Option<&'static str> {
    #[cfg(target_os = "macos")]
    if unit_log == Some(MACOS_ANSWERER_LOG_PATH) {
        return Some(MACOS_ANSWERER_LOG_PATH);
    }
    let _ = unit_log;
    None
}

#[cfg(target_os = "macos")]
fn unit_log_path(text: &str) -> Option<&str> {
    plist_string_value(text, "StandardErrorPath")
}

#[cfg(not(target_os = "macos"))]
fn unit_log_path(_text: &str) -> Option<&str> {
    None
}

/// The `<string>` value right after the plist key `key`.
pub(crate) fn plist_string_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("<key>{key}</key>");
    let at = text.find(&marker)? + marker.len();
    let value = text[at..].trim_start().strip_prefix("<string>")?;
    let end = value.find("</string>")?;
    Some(value[..end].trim())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnswererInstall {
    pub operator: String,
    /// launchd's `SockPathOwner` takes an integer uid, systemd's `SocketUser=` the operator's name.
    pub operator_uid: u32,
    pub channel: String,
    pub channel_dir: String,
    /// The `minzoned` program the step copies, beside this `min` or on `PATH`, never a bare name.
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

pub(crate) const ANSWERER_PROGRAM_NAME: &str = "minzoned";

/// The user this CLI runs as, read from `USER`, then `LOGNAME`, then the password database. It is
/// empty only when no name reads, which gives a unit the manager refuses to load rather than a
/// service run as the wrong user.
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

/// The uid of the account `name`. `None` when it resolves to no account, so the step cannot be
/// offered ([`require_operator_account`]) and no other uid stands in.
fn account_uid(name: &str) -> Option<u32> {
    nix::unistd::User::from_name(name)
        .ok()
        .flatten()
        .map(|user| user.uid.as_raw())
}

fn operator_unresolved(name: &str) -> String {
    if name.is_empty() {
        "no account name could be read for the DNS service to run as".to_string()
    } else {
        format!(
            "this machine has no account named {name}, the account the DNS service would run as"
        )
    }
}

/// `step`, unless it still needs the service step and the operator's name is no account on this
/// machine: then the step is unavailable, naming the account.
fn require_operator_account(step: AnswererStep, name: &str, uid: Option<u32>) -> AnswererStep {
    if step.holds() || uid.is_some() {
        return step;
    }
    AnswererStep::SourceUnavailable {
        service: Box::new(step),
        reason: operator_unresolved(name),
    }
}

/// What a channel socket owned by another operator's account means. The daemons say the same
/// sentence when the socket refuses their connect.
const FOREIGN_OPERATOR_SERVICE: &str = "the host's DNS service belongs to another account; \
     hosts with more than one operator are not supported";

/// `step`, unless the channel socket's owner is another existing account than the operator's: that
/// service is another operator's, and reinstalling it would take it over. A root-owned socket and
/// one whose uid names no account are stale or relaxed installs the custody check re-surfaces, and
/// a socket left with no service installed ([`AnswererStep::Absent`]) is replaced by the install.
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

/// Where the answerer program is: beside the running `min` first, then each directory of `path`.
/// Only `minzoned` is named, never `minvmd`, and `None` when no such file exists, so the advisory
/// names no program it cannot find. On macOS the program in its app bundle
/// ([`BUNDLED_ANSWERER_SOURCE`]) is found before a bare one in the same directory.
pub(crate) fn answerer_source_in(
    exe_dir: Option<&std::path::Path>,
    path: Option<&std::ffi::OsStr>,
) -> Option<String> {
    answerer_source_named(ANSWERER_SOURCE_NAMES, exe_dir, path)
}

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

fn bundle_root_of(source: &str) -> Option<&str> {
    let before = source.strip_suffix(BUNDLED_ANSWERER_SOURCE)?;
    before
        .ends_with('/')
        .then(|| &source[..before.len() + ANSWERER_BUNDLE_NAME.len()])
}

/// One file of the app bundle, pinned beside the program. The privileged step refuses a copy that
/// hashes otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BundleFile {
    pub path: String,
    /// Lowercase hex SHA-256 of the bytes read at render time.
    pub sha256: String,
}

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

/// The answerer program this machine's step copies, found over this `min`'s directory and `PATH`.
pub(crate) fn answerer_source() -> Option<String> {
    let exe = std::env::current_exe().ok();
    answerer_source_in(
        exe.as_deref().and_then(std::path::Path::parent),
        std::env::var_os("PATH").as_deref(),
    )
}

#[cfg(test)]
pub(crate) const TEST_ANSWERER_SOURCE: &str = "/opt/minimal-test/bin/minzoned";

/// The control sockets the answerer step asks to release the hook port, set by the
/// `min finalize-install` run that renders the advisory.
static HANDOVER_CONTROLS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn set_handover_controls(controls: Vec<String>) {
    *HANDOVER_CONTROLS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = controls;
}

/// [`AnswererInstall`] for this machine and the verified copy source. `None` when a value it would
/// carry cannot be quoted. The channel path is [`zoneanswerer::answerer::resolve_channel_sock`], so
/// the socket the unit holds and the one the daemons connect to share one definition.
pub(crate) fn answerer_install(verified: &VerifiedSource) -> Option<AnswererInstall> {
    let channel = zoneanswerer::answerer::resolve_channel_sock();
    let operator = operator_name();
    // An account gone since the detection is left out, never owned by a stand-in uid.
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

/// The first value of `install` that would end the root script's double quoting or expand inside
/// it: any quote, `$`, backtick, backslash or line break.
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

/// The Developer ID team the release signs `minzoned` with, compiled in from
/// `MINIMAL_ZONED_TEAMID`. A release build without it offers no answerer step on macOS
/// ([`macos_answerer_requirement`]), because a bare `codesign --strict` passes any ad-hoc
/// signature.
#[cfg(all(target_os = "macos", not(any(test, debug_assertions))))]
const ANSWERER_SIGNING_TEAMID: Option<&str> = option_env!("MINIMAL_ZONED_TEAMID");

/// The code-signing identifier the release signs `minzoned` under, compiled in from
/// `MINIMAL_ZONED_IDENTIFIER` and required the same way as [`ANSWERER_SIGNING_TEAMID`].
#[cfg(all(target_os = "macos", not(any(test, debug_assertions))))]
const ANSWERER_SIGNING_IDENTIFIER: Option<&str> = option_env!("MINIMAL_ZONED_IDENTIFIER");

const ANSWERER_NOT_SHIPPED: &str = "this release ships no minzoned";

#[cfg(any(test, all(target_os = "macos", not(debug_assertions))))]
const ANSWERER_NO_SIGNING_IDENTITY: &str = "this build carries no signing identity";

/// The designated requirement `minzoned` must satisfy on macOS: signed by Apple's Developer ID
/// chain, by this team, under this identifier. `None` when either value holds anything but ASCII
/// letters, digits, `.`, `-` or `_`, because the requirement rides inside the privileged command's
/// quotes.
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

/// The copy source the advisory verified: its path, the SHA-256 the privileged step re-hashes its
/// copy against, and on a macOS release build the requirement it re-verifies the copy with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct VerifiedSource {
    pub path: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bundle: Vec<BundleFile>,
    /// `None` on Linux, where the hash pin is the identity, and in debug and test builds.
    pub requirement: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SourceProblem {
    Refused(String),
    Unavailable(String),
}

#[cfg(all(target_os = "macos", not(any(test, debug_assertions))))]
const ANSWERER_IDENTITY_BOUND: Duration = Duration::from_secs(5);

/// The identity check on the copy source, run unprivileged before the step is offered. It is a
/// pre-check only, because the source sits beside `min` in a prefix its user can write, so the check
/// that counts is the privileged step's own on the root-owned copy. On a macOS release build it runs
/// `codesign --verify --strict -R` against the requirement this build carries
/// ([`answerer_requirement`]) and is unavailable when it carries none. On Linux the identity is the
/// SHA-256 pin alone. Debug and test builds skip it, because a dev tree's binaries carry no
/// Developer ID signature.
#[cfg(any(test, debug_assertions))]
async fn answerer_source_identity(_source: String) -> Result<Option<String>, SourceProblem> {
    Ok(None)
}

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

#[cfg(all(not(target_os = "macos"), not(any(test, debug_assertions))))]
async fn answerer_source_identity(_source: String) -> Result<Option<String>, SourceProblem> {
    Ok(None)
}

pub(crate) async fn sha256_of(path: &str) -> std::io::Result<String> {
    use sha2::Digest as _;
    let bytes = tokio::fs::read(path).await?;
    Ok(hex::encode(sha2::Sha256::digest(&bytes)))
}

/// The answerer step with its copy source's verdict folded in, with the identity check injected. A
/// held or not-offered step comes back as it went in. Otherwise the source is unavailable, refused,
/// or verified, and only a verified source is pinned: its bytes are hashed after the check passes,
/// and the privileged step refuses a copy whose hash differs. A source inside an app bundle has the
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

/// The deadline on the installed copy's one protocol probe, so a copy that wedges or starts serving
/// instead of answering costs the verb one second and never hangs it.
const ANSWERER_VERSION_PROBE_BOUND: Duration = Duration::from_secs(1);

/// The channel protocol version the installed copy speaks, asked of the copy itself with
/// `--protocol-version`, which prints the version and exits. `None` when the copy is missing, does
/// not answer within [`ANSWERER_VERSION_PROBE_BOUND`], or does not print a number, and the advisory
/// re-runs the step for each.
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

/// The answerer service's step on this host, read where the hook is detected. Read-only, bounded,
/// and nothing prompts.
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
    let unit_text = tokio::fs::read_to_string(ANSWERER_UNIT_PATHS[ANSWERER_UNIT_PATHS.len() - 1])
        .await
        .ok();
    let mut paths = vec![ANSWERER_PROGRAM_PATH];
    paths.extend(ANSWERER_UNIT_PATHS.iter().copied());
    paths.extend(answerer_log_walk(
        unit_text.as_deref().and_then(unit_log_path),
    ));
    let channel = file_custody(
        &zoneanswerer::answerer::resolve_channel_sock()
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
    let facts = AnswererFacts {
        components: path_component_custody(&paths).await,
        program: file_custody(ANSWERER_PROGRAM_PATH).await,
        units,
        unit_program: unit_text
            .as_deref()
            .and_then(unit_program_argument)
            .map(str::to_string),
        unit_log: unit_text
            .as_deref()
            .and_then(unit_log_path)
            .map(str::to_string),
        channel_mode: channel.map(|custody| custody.mode),
        channel_owner: channel.map(|custody| custody.owner),
        operator_uid,
        installed_version: installed_protocol_version().await,
        log_cap,
        log_cap_arguments,
        installed_sha256: sha256_of(ANSWERER_PROGRAM_PATH).await.ok(),
        shipped_sha256,
        job,
    };
    let step = answerer_step_over(&facts, zoneanswerer::answerer::CHANNEL_PROTOCOL_VERSION);
    // The unit owns the channel socket by the operator's uid, so an
    // operator whose name resolves to no account leaves the step nothing
    // to offer.
    let step = require_operator_account(step, &operator, operator_uid);
    // A channel socket another operator's account owns is that operator's
    // service: no step is offered that would take it over.
    let owner_is_account = facts.channel_owner.is_some_and(|owner| {
        nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(owner))
            .ok()
            .flatten()
            .is_some()
    });
    let step = refuse_foreign_operator(step, facts.channel_owner, operator_uid, owner_is_account);
    if matches!(step, AnswererStep::SourceUnavailable { .. }) {
        return step;
    }
    // The copy source's identity is checked unprivileged, and only when the step would carry the
    // copy. The source is pinned by hash for the privileged step to re-check.
    answerer_step_with_source(step, shipped, answerer_source_identity).await
}

/// The file every host lookup reads, so the one that must name resolved's stub for the
/// routing-domain link to matter to host processes.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const RESOLV_CONF: &str = "/etc/resolv.conf";

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const RESOLVED_STUB: &str = "127.0.0.53";

/// The file that names the sources a host lookup consults, which the stub-bypass blocker reads
/// before it decides a foreign `/etc/resolv.conf` can keep lookups from systemd-resolved.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const NSSWITCH_CONF: &str = "/etc/nsswitch.conf";

/// The `resolve` NSS source's module, which glibc dlopens for a `resolve` entry in the `hosts:`
/// chain.
#[cfg(any(test, not(target_os = "macos")))]
const NSS_RESOLVE_MODULE: &str = "libnss_resolve.so.2";

/// The directories glibc finds NSS service modules in on the supported layouts. A host with the
/// module elsewhere keeps the blocker, the safe arm: it names no command rather than one this cannot
/// prove the chain reaches.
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Hook {
    /// What was read: the resolver file (macOS), the link carrying the
    /// routing domain (Linux), or the reason nothing could be read.
    pub source: String,
    pub port: Option<u16>,
    pub detail: String,
    /// The unit that re-applies the hook at every boot, where the host's
    /// hook needs one (Linux).
    pub boot_unit: BootUnit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub(crate) enum BootUnit {
    /// Not read: this host's hook survives a restart on its own (macOS's
    /// resolver file), or nothing read it.
    #[default]
    NotRead,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Absent,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Installed { port: Option<u16> },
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

    /// Whether this hook routes [`ZONE`] lookups to the answerer on `answerer_port`.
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

/// The macOS hook: parses a `/etc/resolver/min.internal` file's contents, `None` for its absence.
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

/// The Linux hook: parses `resolvectl domain` and `resolvectl dns` output, each `None` when the call
/// could not be made.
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

#[cfg(any(test, not(target_os = "macos")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainAction {
    Return,
    Continue,
    Merge,
}

#[cfg(any(test, not(target_os = "macos")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LookupStatus {
    Success,
    NotFound,
    Unavail,
    TryAgain,
}

// The NSS-chain types and their impls are gated `any(test, ...)` and not only non-macOS, so the
// suite tests them everywhere. The macOS lib build has no test cfg, so the impls need the same cfg
// as their types or it fails on `cannot find type`.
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

#[cfg(any(test, not(target_os = "macos")))]
struct HostsRule {
    status: Option<LookupStatus>,
    /// Whether the rule decides every status *but* the one it names.
    negated: bool,
    action: ChainAction,
}

#[cfg(any(test, not(target_os = "macos")))]
impl HostsRule {
    fn decides(&self, status: LookupStatus) -> bool {
        match self.status {
            None => true,
            Some(named) => (named == status) != self.negated,
        }
    }
}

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

/// Whether this host's `hosts:` lookups consult systemd-resolved, which decides that a foreign
/// `/etc/resolv.conf` is not the bypass it looks like. The `resolve` NSS source asks resolved
/// directly, never the file's servers.
///
/// Proved only in its strictest form. `resolve` is in the chain and its module is installed. The
/// walk reaches it: nothing before it is `dns`, whose answer or search-domain guess could end the
/// walk before resolved is asked, and no rule before it returns on a miss. The walk stops where it
/// answers, because `[SUCCESS=continue]` lets later sources answer after resolved already has.
/// Anything else leaves the blocker standing, so the advisory withholds a command it cannot prove
/// works.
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

#[cfg(any(test, not(target_os = "macos")))]
fn resolve_module_candidates() -> impl Iterator<Item = String> {
    NSS_MODULE_DIRS
        .iter()
        .map(|dir| format!("{dir}/{NSS_RESOLVE_MODULE}"))
}

/// Whether the `resolve` source's module is installed where glibc finds it, by one read-only `stat`
/// per candidate directory. glibc dlopens `libnss_<source>.so.2` for every source the chain names,
/// and a missing module reads as UNAVAIL: the walk passes `resolve` by and lands on the foreign
/// `/etc/resolv.conf` servers, so a chain that names `resolve` without the module clears nothing.
#[cfg(not(target_os = "macos"))]
async fn resolve_module_installed() -> bool {
    for path in resolve_module_candidates() {
        if tokio::fs::metadata(&path).await.is_ok() {
            return true;
        }
    }
    false
}

/// Why no routing-domain command would reach this host's lookups, when none would: `/etc/resolv.conf`
/// names a resolver other than systemd-resolved's stub, and the `hosts:` chain does not consult
/// `nss-resolve` first, so the lookup never travels through resolved and a link's routing domain
/// never applies to it.
///
/// `domain_read` is whether `resolvectl domain` answered: a host with no resolved has no command to
/// withhold. Also `None` when the stub is named (the command works, alone or beside foreign servers,
/// because glibc asks every listed resolver), when the file could not be read or names nothing, and
/// when the chain consults `nss-resolve` ([`lookups_reach_resolved`]).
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

/// The deadline for the detection's two `resolvectl` queries together, paid once because they run
/// together ([`host_detection`]). A wedged systemd-resolved or its D-Bus bus blocks each call
/// indefinitely, so a query the deadline outlives reads as absent, the arm the advisory is safe
/// under, instead of wedging the activate. It is generous so a loaded host's slow query does not
/// misread. macOS's detection is one file read with no deadline.
const RESOLVECTL_BOUND: Duration = Duration::from_secs(5);

/// The same deadline for [`ls_detection`], `min ls`'s form of the detection. `min ls` runs in loops
/// and from shell prompts and must stay a status read, so this matches the list's own host-side
/// probes (`GIT_PROBE_TIMEOUT` in `minimal-client`). A read the deadline outlives reads as absent,
/// the proxy's arm, which cannot strand the user. macOS's detection is one file read with no
/// deadline.
const LIST_RESOLVECTL_BOUND: Duration = Duration::from_secs(1);

/// One read-only query of `program`, or `None` when the binary is missing, the call failed, or its
/// output is not UTF-8. `kill_on_drop` reaps a query the caller's deadline abandons, so a wedged
/// call leaves no process behind.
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

#[cfg(all(test, not(target_os = "macos")))]
async fn bounded_query(program: &str, args: &[&str], bound: Duration) -> Option<String> {
    tokio::time::timeout(bound, query(program, args))
        .await
        .unwrap_or_default()
}

/// The query program a test installed in place of `resolvectl`. Process-global, so the tests that
/// use it hold the stand-in mutex in the tests module for the whole install, assert and clear
/// window. The other detection readers assert on no particular arm, so a stand-in they read by
/// accident is a slower pass, not a wrong one.
#[cfg(all(test, not(target_os = "macos")))]
static QUERY_STANDIN: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[cfg(all(test, not(target_os = "macos")))]
fn query_program() -> String {
    QUERY_STANDIN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
        .unwrap_or_else(|| "resolvectl".to_string())
}

/// Reads the host's hook state, the reason no zone command would reach this host's lookups when
/// there is one, and the range step this host's OS carries. These are one read of one host, so the
/// advisory, the log line and the bundle cannot disagree about it. It is read-only and never
/// prompts. On Linux it runs two `resolvectl` queries together under one [`RESOLVECTL_BOUND`]
/// deadline, so a wedged systemd-resolved reads as absent rather than hanging the activate, and
/// three file reads.
pub(crate) async fn session_detection() -> (Hook, Option<String>, RangeStep) {
    host_detection(RESOLVECTL_BOUND).await
}

/// The deadline on the range-unit read's one `launchctl print`, so a wedged launchd costs neither
/// verb a wait.
const LAUNCHCTL_BOUND: Duration = Duration::from_secs(1);

/// [`session_detection`] at [`LIST_RESOLVECTL_BOUND`], so a wedged systemd-resolved costs `min ls`
/// at most a second.
async fn ls_detection() -> (Hook, Option<String>, RangeStep) {
    host_detection(LIST_RESOLVECTL_BOUND).await
}

#[cfg(target_os = "macos")]
async fn host_detection(_bound: Duration) -> (Hook, Option<String>, RangeStep) {
    // macOS's resolver consults the resolver file directly, so there is no stub to bypass and
    // nothing can block the command.
    (host_hook().await, None, read_range_step().await)
}

#[cfg(not(target_os = "macos"))]
async fn host_detection(bound: Duration) -> (Hook, Option<String>, RangeStep) {
    #[cfg(test)]
    let program = query_program();
    #[cfg(not(test))]
    let program = "resolvectl".to_string();
    // One deadline for both queries, run together, so a wedged systemd-resolved costs one wait and
    // both queries are reaped where they hang.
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

/// The lines every host-setup script opens with: the interpreter, a sentence saying what the script
/// does and how to run it, and `set -eu`. `what` is that sentence without its final period, and
/// `shown_by` is the `min` invocation that prints the script.
///
/// `set -e` stops the script at the first failing step, and every step is its own statement, never
/// part of an `&&` list, where POSIX ignores `-e` for every command but the last. `set -u` stops it
/// at the first unset variable, and every variable the scripts read is one the script set. The
/// `min finalize-install` script runs each item's block in a subshell under `set -e`, so a failure
/// stops that block and the blocks after it still run.
pub(crate) fn script_header(what: &str, shown_by: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # {what}.\n\
         # Printed by `{shown_by}`; it must run as root: sudo sh <this file>\n\
         set -eu\n"
    )
}

pub(crate) const FINALIZE_SHOWN_BY: &str = "min finalize-install --show --script";

pub(crate) const UNDO_SHOWN_BY: &str = "min finalize-install --undo --show --script";

/// The script that points macOS's resolver at the answerer and installs the range unit that
/// reserves the local range at boot, as the one privileged step `min finalize-install` runs.
///
/// The directories are made with `mkdir -p`, because a stock host has no `/etc/resolver` or
/// [`RANGE_PROGRAM_DIR`] and a re-run must not die on `File exists`. The unit's program and plist
/// are written from bytes the script itself carries, under quoted heredoc delimiters so nothing
/// expands, so no staged copy, `$PATH` lookup, argument or environment feeds either file.
/// `chown root:wheel` and the `0755` and `0644` modes converge both files to the state the custody
/// checks ([`range_step_over`]) verify, whatever a previous attempt or a tampered host left there.
/// `launchctl bootout` of the old unit is guarded because a first run has nothing to boot out. Then
/// `bootstrap` loads the new unit, which launchd starts at once and asynchronously, so the range
/// appears within about a second, and `RunAtLoad` re-applies it at every boot. A re-run replaces the
/// unit rather than dying on a label collision. Last, the script flushes the system resolver cache,
/// each step `|| true`, so a negative answer cached before the resolver file existed does not
/// outlive it.
///
/// Where the step installs the answerer, its verified copy runs first ([`macos_names_steps`]),
/// because its checks can refuse and a refusal then leaves no resolver file and no range behind.
/// Where that copy is the answerer's app bundle, the range unit runs the program inside it
/// ([`macos_range_bundle_steps`]) and carries no script of its own.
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

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn macos_names_steps(port: u16, install: Option<&AnswererInstall>) -> String {
    // The copy goes first: its checks can refuse and nothing before them changes the host, so a
    // refusal leaves no resolver file and no range behind.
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
        Some(install) if !install.bundle.is_empty() => {
            script.push_str(&macos_range_bundle_steps());
            script.push('\n');
            script.push_str(&macos_answerer_unit_steps(install));
        }
        _ => {
            script.push_str(&macos_range_script_steps());
            if let Some(install) = install {
                script.push('\n');
                script.push_str(&macos_answerer_unit_steps(install));
            }
        }
    }
    // configd loads the file on its own schedule and keeps its negative cache, so ask the system to
    // re-read the file and drop the cache.
    script.push_str(
        "\n\
         # Reload the resolver: the file is read on demand, and cached\n\
         # negatives from before it existed must not outlive it.\n\
         dscacheutil -flushcache 2>/dev/null || true\n\
         killall -HUP mDNSResponder 2>/dev/null || true\n",
    );
    script
}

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

/// The plist names the program inside the bundle, so these steps run after the bundle is in place.
/// That program is signed code in the bundle, which lets macOS list the unit under the bundle's
/// name.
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

/// Twenty quarter-second polls, five seconds, for the service's channel to come up.
const UNIT_UP_POLLS: &str = "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20";

fn control_args(install: &AnswererInstall) -> String {
    install
        .controls
        .iter()
        .map(|control| format!(" --control \"{control}\""))
        .collect()
}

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

/// Runs as root on the root-owned copy. `dir` and every ancestor up to `/` must be a root-owned
/// directory with no group or other write, otherwise someone else could swap the copy or rename a
/// directory on its path between the check and the rename. A hash mismatch against the pin removes
/// the temp copy. Nothing here touches the running service or the units, so a refusal leaves the
/// host as it was, and the caller writes the unit only after the rename, naming only `dest`. Every
/// interpolated path is double-quoted, and [`unquotable_value`] has already refused any that could
/// end the quote.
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

/// Bounds the symbolic links [`root_dir_steps`] follows on one path, so a loop ends the walk.
const ROOT_DIR_MAX_LINKS: u32 = 40;

/// A symbolic link passes when root owns it (its parent, walked next, keeps others from replacing
/// it) and its target passes the same walk, so `/usr/local` as a root-owned link to a root-owned
/// `/var/usrlocal` (Fedora atomic) passes. A relative target is joined to the link's directory and
/// walked as written, `..` included, because each prefix the walk checks is resolved by the kernel
/// the way the destination's path is. `readlink` without `-f` prints the target on Linux and macOS
/// alike. The `x` echoed after it keeps a target's trailing newlines, and the substitution exits 1
/// when `readlink` fails, with no `&&` list for `set -e` to skip. The sticky bit is not checked: it
/// only narrows who may rename or remove an entry, and macOS sets it on
/// `/Library/PrivilegedHelperTools` on some hosts.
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

const ROOT_DIRS_CALL: &str = "minimal_root_dirs \"";

pub(crate) fn with_root_dirs_function(steps: &str) -> String {
    if steps.contains(ROOT_DIRS_CALL) {
        format!("{}\n{steps}", root_dirs_function())
    } else {
        steps.to_string()
    }
}

/// Makes `dir` root-owned at 0755 when it is not there, then checks it and every ancestor with
/// [`root_dirs_function`]. The step creates and writes nothing in `dir` before both pass.
pub(crate) fn root_dir_steps(dir: &str, group: &str, what: &str) -> String {
    format!(
        "[ -d \"{dir}\" ] || install -d -m 0755 -o root -g {group} \"{dir}\" \
         || {{ echo \"minimal: {dir} could not be created root-owned; {what} was not \
         installed\" >&2 ; exit 1 ; }}\n\
         {ROOT_DIRS_CALL}{dir}\" \"{what}\"\n"
    )
}

const DNS_SERVICE: &str = "Minimal's DNS service";

/// The bundle is built in a `mktemp -d` directory inside `dir`, root's alone (mode 0700), so nobody
/// else can read a file there until every check has passed. Every bundle file is pinned, not only
/// the program, because the signature does not cover the stapled ticket and a dev build's bundle
/// carries no signature at all. A bundle already at `bundle` is renamed aside first and removed
/// after, so a failed rename never leaves a half-replaced bundle. A refusal leaves the host as it
/// was.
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

/// Shared by the failure block of a step that copied a bare program and the removal script, so a
/// failed install and an undo remove the same files.
#[cfg(any(test, target_os = "macos"))]
fn macos_service_removal(root: &str, channel: &str, indent: &str) -> String {
    format!(
        "{unit}\
         {indent}rm -rf \"{root}{MACOS_ANSWERER_BUNDLE_PATH}\" \"{root}{MACOS_ANSWERER_BUNDLE_PATH}.old\" \
         \"{root}{LEGACY_MACOS_ANSWERER_PROGRAM_PATH}\"\n",
        unit = macos_unit_removal(root, channel, indent),
    )
}

/// Leaves the app bundle: the step's failure block runs this where the range unit runs the
/// bundle's program, so a service that failed to start does not take that program with it.
#[cfg(any(test, target_os = "macos"))]
fn macos_unit_removal(root: &str, channel: &str, indent: &str) -> String {
    format!(
        "{indent}(launchctl bootout system/{ANSWERER_LAUNCHD_LABEL} 2>/dev/null || true)\n\
         {indent}rm -f {root}{ANSWERER_PLIST_PATH} \"{root}{channel}\"\n"
    )
}

/// A copy that fails its hash pin or its Developer ID re-check never reaches the root-owned path,
/// and the running service is left as it was.
#[cfg(any(test, target_os = "macos"))]
fn macos_answerer_copy_steps(install: &AnswererInstall) -> String {
    if install.bundle.is_empty() {
        // A bare program removes the bundle's other files, so no signature sits beside a program it
        // does not cover.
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

/// If the copy's `release` (up to 2 s) or the wait for the channel (up to 5 s) runs out, the step
/// asks the daemons to re-bind their interims (`release-cancel`), boots the half-installed service
/// out, removes its files and exits non-zero naming the reason, so the host is never left with
/// nobody answering.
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

#[cfg(any(test, target_os = "macos"))]
fn answerer_unit_plist(install: &AnswererInstall) -> String {
    ANSWERER_PLIST_TEMPLATE
        .replace("__PROGRAM__", MACOS_ANSWERER_PROGRAM_PATH)
        .replace("__BUNDLE__", ANSWERER_BUNDLE_IDENTIFIER)
        .replace("__OPERATOR__", &install.operator)
        .replace("__OPERATOR_UID__", &install.operator_uid.to_string())
        .replace("__CHANNEL__", &install.channel)
}

/// The operator cannot create a file in the root-owned log directory, so the temp file is
/// `mktemp`'s.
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

#[cfg(any(test, target_os = "macos"))]
fn answerer_log_cap_plist(install: &AnswererInstall) -> String {
    ANSWERER_LOG_CAP_TEMPLATE
        .replace("__SCRIPT__", &xml_escape(&answerer_log_cap_script()))
        .replace("__OPERATOR__", &install.operator)
        .replace("__INTERVAL__", &ANSWERER_LOG_CAP_INTERVAL_SECS.to_string())
}

#[cfg(any(test, target_os = "macos"))]
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(any(test, not(target_os = "macos")))]
fn answerer_socket_unit(install: &AnswererInstall) -> String {
    // The channel's directory is the unit's `RuntimeDirectory` when it sits directly under `/run`,
    // as the machine-global path always does. A test build's overridden path elsewhere carries
    // none.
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

#[cfg(any(test, not(target_os = "macos")))]
fn answerer_service_unit(install: &AnswererInstall) -> String {
    ANSWERER_SERVICE_TEMPLATE
        .replace("__PROGRAM__", LINUX_ANSWERER_PROGRAM_PATH)
        .replace("__OPERATOR__", &install.operator)
}

/// The dedicated link exists because `resolvectl dns` and `resolvectl domain` replace a link's
/// server and domain lists: on the host's general-purpose link they would wipe its upstream
/// resolvers and search domains. Creating the link is guarded and `ip addr replace` covers its
/// address, so a re-run after `resolvectl revert` does not die on `File exists`. [`ZONE_LINK_ADDR`]
/// is what makes resolved treat the link as routable and consult its routing domain. `default-route
/// false` comes before the server because a link with servers and no routing domain is a
/// default-route link implicitly, so no partially-run script ever routes non-zone queries here.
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

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn linux_names_steps(port: u16, install: Option<&AnswererInstall>) -> String {
    // The copy goes first: its checks can refuse and nothing before them changes the host, so a
    // refusal leaves no resolver link behind.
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

/// The link is already set up by the lines before, so the unit is enabled, not started.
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

/// These lines run before the link is deleted, so nothing re-creates it.
#[cfg(any(test, not(target_os = "macos")))]
fn linux_zone_link_unit_removal(root: &str) -> String {
    format!(
        "systemctl disable {ZONE_LINK_SYSTEMD_UNIT}.service 2>/dev/null || true\n\
         rm -f {root}{ZONE_LINK_UNIT_PATH}\n\
         systemctl daemon-reload || true\n"
    )
}

/// Shared by the step's failure block and the removal script, so a failed install and an undo
/// remove the same files.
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

/// Runs before anything else in the script, so a refusal leaves the host as it was. A copy that
/// fails its hash pin never reaches the root-owned path, and the running service is left as it was.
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

/// If the copy's `release` (up to 2 s) or the wait for the active unit and bound channel (up to
/// 5 s) runs out, the step asks the daemons to re-bind their interims (`release-cancel`), removes
/// what the step installed and exits non-zero naming the reason, so the host is never left with
/// nobody answering.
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

/// `install` is the answerer step's inputs. `None` renders the resolver (and, on macOS, the range)
/// alone.
#[cfg(target_os = "macos")]
pub(crate) fn command(port: u16, install: Option<&AnswererInstall>) -> String {
    macos_command(port, install)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn command(port: u16, install: Option<&AnswererInstall>) -> String {
    linux_command(port, install)
}

#[cfg(target_os = "macos")]
pub(crate) fn names_steps(port: u16, install: Option<&AnswererInstall>) -> String {
    macos_names_steps(port, install)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn names_steps(port: u16, install: Option<&AnswererInstall>) -> String {
    linux_names_steps(port, install)
}

#[cfg(any(test, target_os = "macos"))]
const MACOS_UNDO_WHAT: &str = "Remove what `min finalize-install` installed on this host: the \
     resolver setting for box names, the boot-time setup for the loopback IPs boxes use, and \
     Minimal's DNS service";

/// The check matches any `minvmd` process on the host, not only the caller's VM. Echoed inside
/// single quotes, so it holds none.
#[cfg(any(test, target_os = "macos"))]
const MACOS_UNDO_VM_RUNNING_NOTE: &str = "note: a VM is running, so the loopback IPs boxes use \
     stay on lo0. The other items come off without stopping a VM, and min finalize-install can \
     install them again with the IPs in place. To remove the IPs as well, stop every VM (run min \
     host stop <host> for each host that min host list shows as running, and end any minvmd \
     process still running), then run min finalize-install --undo again";

#[cfg(any(test, not(target_os = "macos")))]
const LINUX_UNDO_WHAT: &str = "Remove what `min finalize-install` installed on this host: the \
     resolver setting for box names, Minimal's DNS service, the user-namespace profile, \
     the classifier tree, and the kvm and TPM device group memberships the step added. From \
     the next login after the TPM device group membership is gone, an encrypted file store \
     whose key the TPM sealed does not open";

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const APPARMOR_DIR: &str = "/etc/apparmor.d";

/// `sandbox::classifier::TREE_ROOT`, spelled here because the CLI does not build the sandbox crate
/// on every host.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_TREE_ROOT: &str = "/sys/fs/cgroup/minimald.slice";

/// Names the user the step added to `kvm`, so the removal takes back only the membership the step
/// gave.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const KVM_GROUP_RECORD: &str = "/var/lib/minimal/finalize-install-kvm-group";

/// Holds the group and the user on one line, so the removal takes back only the membership the
/// step gave.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const TPM_GROUP_RECORD: &str = "/var/lib/minimal/finalize-install-tpm-group";

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const APPARMOR_PROFILE_RECORD: &str =
    "/var/lib/minimal/finalize-install-apparmor-profile";

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_TREE_RECORD: &str = "/var/lib/minimal/finalize-install-classifier";

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_SCRIPT_HEREDOC: &str = "MINIMAL_CLASSIFIER_SCRIPT_EOF";

/// The classifier's privileged step, the file the native lane runs. The install step writes it to
/// [`CLASSIFIER_PROGRAM_PATH`] and runs it, and the removal script carries it whole.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_SCRIPT: &str =
    include_str!("../../../scripts/install-host-classifier.sh");

/// The root-owned copy of the classifier's step the install step leaves,
/// which the placement unit runs on every daemon start.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_PROGRAM_PATH: &str =
    "/usr/local/lib/minimal/install-host-classifier.sh";

/// A socket unit the daemon connects to once its listener is bound, and a template service started
/// per connection that runs the step's `--place-listener`, so no daemon restart needs a root step.
/// A socket in `/run` that systemd itself created needs no inotify watch, which SELinux policy can
/// deny systemd for a socket under the account's home.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const PLACE_SYSTEMD_UNIT: &str = "minimald-place";
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const PLACE_UNIT_SOCKET_PATH: &str = "/etc/systemd/system/minimald-place.socket";
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const PLACE_UNIT_SERVICE_PATH: &str = "/etc/systemd/system/minimald-place@.service";
/// A path unit and its oneshot that place the daemon by watching its socket. The install removes
/// them before it writes the socket pair, and `--undo` removes whichever it finds.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const LEGACY_PLACE_UNIT_PATH_PATH: &str = "/etc/systemd/system/minimald-place.path";
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const LEGACY_PLACE_UNIT_SERVICE_PATH: &str =
    "/etc/systemd/system/minimald-place.service";

/// The tree lives in cgroupfs and the table in the kernel, so neither survives a reboot: this
/// oneshot re-runs the classifier's step from the root-owned copy at every boot, before the
/// placement service.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_SYSTEMD_UNIT: &str = "minimald-classifier";
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) const CLASSIFIER_UNIT_SERVICE_PATH: &str =
    "/etc/systemd/system/minimald-classifier.service";

/// The profile and the tree come away only by the step's records: one without its record was
/// installed another way and stays, named in a note. The classifier's removal runs last and its
/// failure is held to the end, because the tree stays held while minimald or a box has a leaf and
/// the script is `set -e`.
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

/// The parent is removed only when it is named `minimal`, the directory the step's `mkdir -p`
/// made.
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

/// The aliases stay while a VM host daemon runs, because its boxes use them. Every step tolerates
/// what is already gone, so the script succeeds on a host it already cleaned or one `min
/// finalize-install` never touched.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn macos_undo_command(channel: &str) -> String {
    macos_undo_command_under("", channel)
}

/// `root` is the host's `/`: every absolute path the script names is prefixed with it, so a test
/// reaches nothing outside a temp dir. Empty for the host itself, where the script is byte for byte
/// the one `--show --script` prints.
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

/// Every step tolerates what is already gone, so the script succeeds on a host it already cleaned
/// or one `min finalize-install` never touched.
#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn linux_undo_command(channel: &str) -> String {
    linux_undo_command_under("", channel)
}

/// `root` is the host's `/`, as in [`macos_undo_command_under`]. The classifier's own step rides
/// whole in a heredoc to `bash`, which a test stands in for.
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

/// Reads nothing from a daemon: removal works with nothing running.
#[cfg(target_os = "macos")]
pub(crate) fn undo_command() -> String {
    macos_undo_command(
        &zoneanswerer::answerer::resolve_channel_sock()
            .display()
            .to_string(),
    )
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn undo_command() -> String {
    linux_undo_command(
        &zoneanswerer::answerer::resolve_channel_sock()
            .display()
            .to_string(),
    )
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn plist_user_name(text: &str) -> Option<&str> {
    let key = text.find("<key>UserName</key>")?;
    let value = text[key..].find("<string>")? + key;
    let end = text[value..].find("</string>")? + value;
    Some(text[value + "<string>".len()..end].trim())
}

#[cfg(any(test, not(target_os = "macos")))]
pub(crate) fn service_user(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.trim_start().strip_prefix("User="))
        .map(str::trim)
}

pub(crate) fn other_operator_refusal(
    unit_text: Option<&str>,
    operator_of: fn(&str) -> Option<&str>,
    me: &str,
) -> Option<String> {
    let installed = operator_of(unit_text?)?;
    (!installed.is_empty() && installed != me).then(|| {
        format!(
            "Minimal's DNS service on this machine is installed for the user {installed}; \
             setting it up as {me} would replace their service, so nothing was run. Once \
             {installed} removes it with `min finalize-install --undo`, `min \
             finalize-install` sets it up for {me}"
        )
    })
}

pub(crate) fn other_operator_refusal_on_this_host() -> Option<String> {
    #[cfg(target_os = "macos")]
    let (path, operator_of): (&str, fn(&str) -> Option<&str>) =
        (ANSWERER_PLIST_PATH, plist_user_name);
    #[cfg(not(target_os = "macos"))]
    let (path, operator_of): (&str, fn(&str) -> Option<&str>) =
        (ANSWERER_UNIT_SERVICE_PATH, service_user);
    let text = std::fs::read_to_string(path).ok();
    other_operator_refusal(text.as_deref(), operator_of, &operator_name())
}

/// An error when the step cannot be carried, so a test cannot pass on a command without the
/// service. Debug builds only, where the identity check offers every source.
#[cfg(debug_assertions)]
pub(crate) async fn answerer_command_for_this_host() -> anyhow::Result<String> {
    let step = read_answerer_step().await;
    let install = match &step {
        AnswererStep::SourceVerified { source, .. } => answerer_install(source),
        _ => None,
    }
    .ok_or_else(|| anyhow::anyhow!("the answerer service step cannot be carried: {step:?}"))?;
    Ok(command(
        zoneanswerer::answerer::DEFAULT_ANSWERER_PORT,
        Some(&install),
    ))
}

/// `carried` is whether the command carries the service step. Only then does the fact say it
/// installs or reinstalls it: a step rendered without the service must never claim it.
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
        // `names_verdict_at` says the refusal itself beside this one.
        AnswererStep::SourceVerified { service, .. }
        | AnswererStep::SourceRefused { service, .. }
        | AnswererStep::SourceUnavailable { service, .. } => answerer_fact(service, carried),
    }
}

/// `None` when nothing is missing and nothing blocks the command. Custody is part of the quiet
/// condition: a probe that reads present over a unit whose files are not root's is a range the
/// next boot does not re-apply.
///
/// `range_present` is this host's own read of the range, not the daemon's interim flag, which on a
/// VM-backed host reads the guest's loopback and always says present. `None` claims nothing.
///
/// A `blocker` replaces the command with its reason, because a command that no host process's
/// lookups would honour costs a privilege prompt for nothing. That holds when the hook routes too,
/// since the bypass leaves the hook as dead as an unconfigured one.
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
            let command = command(port, install.as_ref());
            let facts = facts.join("; ");
            Some(format!("note: {facts}.\n{command}"))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NamesVerdict {
    Done,
    Missing {
        /// One short line each, in the order the note says them, with no trailing periods.
        facts: Vec<String>,
        install: Option<AnswererInstall>,
    },
    Blocked {
        note: String,
    },
}

pub(crate) const BOOT_UNIT_MISSING: &str =
    "box names stop resolving after a restart until `min finalize-install` runs again";

pub(crate) fn names_verdict_at(
    hook: &Hook,
    port: u16,
    interim: bool,
    range_present: Option<bool>,
    range_step: &RangeStep,
    answerer: &AnswererStep,
    blocker: Option<&str>,
) -> NamesVerdict {
    // A blocker outranks the quiet arm: a configured hook is dead when the host's lookups never
    // reach the resolver it points at. Custody and the answerer service are part of the quiet
    // condition too. The Linux hook lives in `/run` and on a dummy link, so a hook with no boot
    // unit behind it stops routing at the next restart.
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
        // On macOS the same command installs the range unit, so the fact says this step ends the
        // interim. On Linux the whole `127/8` is local to `lo`, so the fact names the range as
        // missing and stops.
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
        // The daemon published from the range, so the names that resolve answer with addresses this
        // host's loopback does not carry.
        facts.push(format!(
            "the loopback IPs boxes use ({}) are not on this \
             machine's loopback, so this session's box names resolve to \
             addresses this machine cannot reach",
            range_text()
        ));
    }
    if !range_step.custody_holds() {
        // A failed custody check is said whenever it reads. An absent unit is said only when no
        // other fact already names the range as missing.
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
            // Said beside whatever else is missing: no other fact names a range that is on the
            // loopback.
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
    // The command carries the step only when the advisory verified and pinned the copy source.
    // Every other state of a step the host still needs is said, never dropped.
    let install = match answerer {
        AnswererStep::SourceVerified { source, .. } => answerer_install(source),
        _ => None,
    };
    if !answerer.holds() && install.is_none() {
        facts.push(match answerer {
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
        // The hook that does not route is already the fact above, and the step installs both.
        facts.push(BOOT_UNIT_MISSING.to_string());
    }
    match blocker {
        // A blocker can be the whole note, and a missing fact must not print as a dangling `; `.
        Some(blocker) if facts.is_empty() => NamesVerdict::Blocked {
            note: format!("note: {blocker}."),
        },
        Some(blocker) => NamesVerdict::Blocked {
            note: format!("note: {}; {blocker}.", facts.join("; ")),
        },
        None => NamesVerdict::Missing { facts, install },
    }
}

/// `zone_answerer_port` is `None` while the daemon is still bringing its answerer up, so there is
/// no port to name and the advisory stays quiet. `range_present` is this host's own read, shared
/// with the live-surface verdict so both lines draw from one probe.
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

/// The surface a `*.{ZONE}` name resolves through on this host. `Native` is the host's own
/// resolver answering from the daemon's answerer. `Proxy` is names resolving only through the
/// hostname proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveSurface {
    Native,
    Proxy,
    /// The hostname proxy with the cause it is not serving. `port` is the port the failure is
    /// about, not a serving port.
    ProxyNotServing {
        port: u16,
        cause: ProxyDownCause,
    },
}

/// Native DNS is live only when the hook routes the zone to the bound answerer, the reserved range
/// is present, and there is no stub-bypass blocker: a host whose lookups bypass the resolver a
/// routing-domain hook configures never consults the hook.
pub(crate) fn native_surface_at(
    hook: &Hook,
    answerer_port: u16,
    answerer_bound: bool,
    range_present: bool,
    blocker: Option<&str>,
) -> bool {
    answerer_bound && hook.routes(answerer_port) && range_present && blocker.is_none()
}

pub(crate) struct LiveSurfaceVerdict {
    pub surface: LiveSurface,
    /// `None` when the two cheap facts settled the proxy without a probe: a range never read is not
    /// reported present or absent.
    pub range_present: Option<bool>,
}

/// `None` when the answerer is not bound or the reply carries no port: a daemon old enough to
/// predate the field is not evidence its answerer serves. The range is read last, behind the two
/// cheap facts, so a host that cannot read native pays no bind probe.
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

pub(crate) async fn live_name_surface_at(
    detection: &(Hook, Option<String>, RangeStep),
    zone_answerer_port: Option<u16>,
    answerer_bound: bool,
) -> Option<LiveSurface> {
    live_name_surface_with_range_at(detection, zone_answerer_port, answerer_bound)
        .await
        .map(|verdict| verdict.surface)
}

/// Each VM's daemon publishes its answerer on a host port of its own, so the host's resolver hook
/// routes the zone to one VM's answerer and a sibling VM's names answer through its proxy. One
/// detection read decides every VM's verdict, so its queries are paid once per list.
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

/// `answerer_bound` is this CLI's own query and not the status's word, because a holder that has
/// since died still reports itself held. `port` is `None` before the acquisition loop's first pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostAnswererRead {
    pub port: Option<u16>,
    pub answerer_bound: bool,
    /// The liveness query does not run in this arm: the status says the port is no daemon's
    /// answerer, so a reply would be some other process's.
    pub held_no_channel: bool,
    /// Rides the read in every state, because the proxy's publish outcome is a fact about the
    /// proxy, not the answerer.
    pub proxy_down: Option<(u16, ProxyDownCause)>,
}

pub(crate) async fn host_answerer_read(reply: AnswererStatusReply) -> HostAnswererRead {
    host_answerer_read_probing(reply, answerer_bound_at).await
}

/// `probe` is called at most once. A unit test passes its own, so a zone answerer some other daemon
/// holds at the reply's port cannot decide the read.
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
            // A daemon early in its boot may have a proxy verdict before an answerer verdict.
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
            // An old daemon sends the cause in this state with no sibling. Take it from the sibling
            // first, else from the state.
            proxy_down: proxy_down.or(Some((port, cause))),
        },
    }
}

/// False unless a reply answers the host row with 127.0.0.1, because the verbs may not say native
/// without the proof. One UDP datagram to loopback under [`ANSWERER_PROBE_BOUND`]. A task that
/// panics or is lost reads as not bound.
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

/// Short enough that a wedged holder costs the verb a fraction of its detection budget, never a
/// wait of its own.
const ANSWERER_PROBE_BOUND: Duration = Duration::from_millis(250);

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

/// A reply larger than the classic 512-byte UDP datagram is not the single A record the query
/// wants.
const MAX_ANSWERER_DATAGRAM: usize = 512;

fn host_row_query() -> Vec<u8> {
    let name =
        Name::from_utf8(zoneanswerer::answerer::HOST_NAME).expect("the host row name parses");
    let mut query = Message::query();
    query.add_query(Query::query(name, RecordType::A));
    query.to_vec().expect("the liveness query encodes")
}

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
        // Worded with no host kind: a native minimald reports this state over the same socket.
        ZoneAnswererStatus::PortHeldNoChannel { port } => Some(format!(
            "box names are not answered: another program holds 127.0.0.1:{port} (UDP)"
        )),
        // The proxy's publish failure says nothing about the zone answerer. Its cause prints in the
        // BOX NAMES row.
        ZoneAnswererStatus::ProxyNotServing { .. } => None,
    }
}

/// The default claims nothing, so a line printed without the read names no failing service.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsServiceState {
    pub job: AnswererJob,
    pub reinstall_offered: bool,
}

#[must_use]
pub fn vm_host_answerer_line_beside(
    status: ZoneAnswererStatus,
    service: DnsServiceState,
) -> Option<String> {
    match status {
        ZoneAnswererStatus::PortHeldNoChannel { port }
            if service.job == AnswererJob::NotRunning
                && port == zoneanswerer::answerer::DEFAULT_ANSWERER_PORT =>
        {
            Some(failing_dns_service_line(port, service.reinstall_offered))
        }
        status => vm_host_answerer_line(status),
    }
}

pub(crate) fn port_held_by_service_job(status: &ZoneAnswererStatus) -> bool {
    matches!(
        status,
        ZoneAnswererStatus::PortHeldNoChannel { port }
            if *port == zoneanswerer::answerer::DEFAULT_ANSWERER_PORT
    )
}

/// The job state is read only when a status is the port held with no channel, and the service
/// step only when that job is not running.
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

/// `Starting`, `PortHeldNoChannel` and `ProxyNotServing` settle from the status alone, with no
/// detection or liveness query.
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

/// `None` when the reply carries a proxy-down sibling, because a line naming the reported port as
/// live would contradict the cause line printed beside it.
#[must_use]
pub fn serving_proxy_port(reported: Option<u16>, proxy_down: Option<&ProxyDown>) -> Option<u16> {
    if proxy_down.is_some() { None } else { reported }
}

/// The cause prints once, on the HOSTNAME PROXY row, so a `Proxy` or `ProxyNotServing` verdict
/// beside a cause becomes a plain `Proxy`.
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

/// Said beside the answerer's own facts and without the BOX NAMES row's claim that the proxy is
/// the surface names resolve through, because the reply carries both and they may disagree about
/// which surface is live.
#[must_use]
pub fn proxy_down_line(proxy_down: &ProxyDown) -> String {
    match &proxy_down.cause {
        ProxyDownCause::PortHeld => format!(
            "the hostname proxy is not serving: {}",
            held_port_detail(None, proxy_down.port)
        ),
        ProxyDownCause::RedrawsRanOut => format!(
            "the hostname proxy is not serving: every port Minimal tried for \
             it was already taken; the last was 127.0.0.1:{}",
            proxy_down.port
        ),
        ProxyDownCause::PublishUnconfirmed => format!(
            "the hostname proxy is not confirmed yet: the VM is up, but the VM \
             host daemon has not seen it listening on 127.0.0.1:{}; box \
             names may not open through it yet",
            proxy_down.port
        ),
        ProxyDownCause::PortHeldAfterStart { holder } => format!(
            "the hostname proxy is not serving: {}",
            held_port_detail(holder.as_deref(), proxy_down.port)
        ),
    }
}

/// The VM host daemon retries the port while the VM runs, so the words carry no restart. Control
/// characters in the holder's name are dropped so an escape sequence never reaches the terminal.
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

#[must_use]
pub fn port_held_no_channel_warning(port: u16) -> String {
    format!(
        "warning: box names do not resolve through DNS on this machine: \
         another program holds 127.0.0.1:{port} (UDP)"
    )
}

#[must_use]
pub fn mirror_collision_sentence(port: u16) -> String {
    format!(
        "port {port} is held by another program on this machine, so a host_ip box \
         cannot open it here."
    )
}

#[must_use]
pub fn mirror_collision_lines(ports: &[u16]) -> Vec<String> {
    ports
        .iter()
        .copied()
        .map(mirror_collision_sentence)
        .collect()
}

#[must_use]
pub fn mirror_collision_unread_sentence() -> &'static str {
    "the VM did not report which ports are held by another program on this machine."
}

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

/// Runs on the CLI's own host, whose processes resolve the names. A probe task that panics or is
/// lost reads as absent, because without a verdict the verbs may not say native.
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

pub const FINALIZE_INSTALL: &str = "min finalize-install";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostInstall {
    /// A finalize-install item other than names is not done. A VM-backed daemon carries no
    /// classifier item and a native one no KVM item.
    pub other_items_unfinished: bool,
    pub dns_service: DnsServiceState,
}

#[must_use]
pub fn install_unfinished(surface: &LiveSurface, host: HostInstall) -> bool {
    *surface != LiveSurface::Native || host.other_items_unfinished
}

#[must_use]
pub fn install_clause(unfinished: bool) -> &'static str {
    if unfinished {
        "; finish setup: min finalize-install"
    } else {
        ""
    }
}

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

#[must_use]
pub fn host_line(
    surface: &LiveSurface,
    proxy_port: Option<u16>,
    host: HostInstall,
) -> Option<String> {
    host_line_beside(surface, proxy_port, host, None, true)
}

/// A proxy-down cause replaces the resolution half whatever the surface verdict says. The install
/// clause still follows the verdict.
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
        None if *surface == LiveSurface::Native && (at_own_address || proxy_port.is_none()) => None,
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

/// The activate host line and the `min ls` BOX NAMES row both print this, so the two verbs use the
/// same words.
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

/// The VM host daemon's sibling cause wins over a native daemon's report, because it names the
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

fn proxy_down_detail(port: u16, cause: &ProxyDownCause) -> String {
    match cause {
        ProxyDownCause::PortHeld => held_port_detail(None, port),
        ProxyDownCause::RedrawsRanOut => format!(
            "every port Minimal tried for it was already taken; the last was \
             127.0.0.1:{port}"
        ),
        ProxyDownCause::PublishUnconfirmed => format!(
            "the VM is up, but the VM host daemon has not seen it listening on \
             127.0.0.1:{port}; box names may not open through it yet"
        ),
        // The VM host daemon publishes the port once it frees, so the detail names the holder and
        // never a restart.
        ProxyDownCause::PortHeldAfterStart { holder } => held_port_detail(holder.as_deref(), port),
    }
}

#[must_use]
pub fn name_surface_line(surface: LiveSurface, proxy_port: Option<u16>) -> String {
    name_surface_line_at(surface, proxy_port, true)
}

/// Pass `at_own_address` as `true` only when the listing proves the boxes answer at their own
/// address. A listing without the fallback fact cannot prove it.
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

/// A `Proxy` verdict beside a cause keeps only the cause's headline, because the HOSTNAME PROXY
/// row names the detail.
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

pub(crate) fn range_text() -> String {
    let (network, prefix) = RESERVED_LOCAL_RANGE;
    format!("{network}/{prefix}")
}

/// The bind probe's result as the bundle records it, the same probe the daemon runs at session
/// start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BindProbe {
    pub bound: usize,
    pub probed: usize,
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

#[derive(Debug, Serialize)]
pub(crate) struct NamingSurface {
    pub zone: &'static str,
    pub reserved_range: String,
    pub resolver_hook: Hook,
    pub loopback_aliases_present: bool,
    pub bind_probe: BindProbe,
    pub interim_loopback: bool,
    pub range_step: RangeStep,
}

pub(crate) async fn naming_surface() -> NamingSurface {
    let (hook, _, range_step) = session_detection().await;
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

    #[test]
    fn zone_spellings_are_the_sessions_zone() {
        assert_eq!(ZONE, "min.internal");
        assert_eq!(ZONE, boxes::core::zone_answer::ZONE_APEX);
        assert_eq!(RESOLVER_FILE, format!("/etc/resolver/{ZONE}"));
    }

    fn test_install() -> AnswererInstall {
        let channel = zoneanswerer::answerer::resolve_channel_sock();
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

    const TEST_ANSWERER_SHA256: &str =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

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

    fn verified_install() -> Option<AnswererInstall> {
        answerer_install(&VerifiedSource {
            path: TEST_ANSWERER_SOURCE.to_string(),
            sha256: TEST_ANSWERER_SHA256.to_string(),
            bundle: Vec::new(),
            requirement: None,
        })
    }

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
        let line = vm_host_answerer_line(ZoneAnswererStatus::Holder { port: 7_656 })
            .expect("the holder state prints its line");
        assert_eq!(
            line,
            "this VM's host daemon answers its box names on 127.0.0.1:7656 (UDP)"
        );
        let line = vm_host_answerer_line(ZoneAnswererStatus::Registered { port: 7_656 })
            .expect("the registered state prints its line");
        assert_eq!(
            line,
            "another VM host daemon answers this VM's box names on 127.0.0.1:7656 (UDP)"
        );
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
        assert_eq!(vm_host_answerer_line(ZoneAnswererStatus::Starting), None);
    }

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

    #[test]
    fn port_held_no_channel_warning_says_names_do_not_resolve() {
        assert_eq!(
            port_held_no_channel_warning(7_656),
            "warning: box names do not resolve through DNS on this machine: another \
             program holds 127.0.0.1:7656 (UDP)"
        );
    }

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

    #[tokio::test]
    async fn answerer_bound_at_reads_silent_and_closed_ports_as_not_bound() {
        let silent = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("the silent stand-in binds");
        let port = silent.local_addr().expect("the port is named").port();
        assert!(
            !answerer_bound_at(port).await,
            "a silent port is not a bound answerer"
        );
        let probe =
            std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("the probe binds");
        let free = probe.local_addr().expect("the port is named").port();
        drop(probe);
        assert!(
            !answerer_bound_at(free).await,
            "a port nothing holds is not a bound answerer"
        );
    }

    /// A shell that cannot be spawned reads as a script that does not parse. The script goes in on
    /// stdin because some `dash` builds ignore `-n` beside `-c` and run the script.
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

    /// Root's custody facts: the state [`macos_command`] installs.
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

    fn installed_range_step() -> RangeStep {
        range_step_over(&root_owned_facts())
    }

    #[cfg(target_os = "macos")]
    fn range_step_on_this_os() -> RangeStep {
        installed_range_step()
    }

    #[cfg(not(target_os = "macos"))]
    fn range_step_on_this_os() -> RangeStep {
        RangeStep::not_needed()
    }

    #[test]
    fn finalize_install_names_missing_items_and_runs_the_script() {
        let port = 15353;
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
        let detection = session_detection().await;
        assert!(
            session_advisory_at(&detection, None, false, None, &AnswererStep::Installed).is_none()
        );
    }

    fn routing_hook() -> Hook {
        Hook::configured("test", Some(15353), "test hook routes the zone")
    }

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
        assert_eq!(
            host_line(&LiveSurface::Proxy, Some(7654), HostInstall::default()).as_deref(),
            Some(unfinished.as_str())
        );
        let names_done = host_line(&LiveSurface::Native, Some(7654), others_open)
            .expect("an item is still open");
        assert_eq!(names_done, "finish setup: min finalize-install");
        assert_eq!(
            host_line(&LiveSurface::Native, Some(7654), HostInstall::default()),
            None,
            "a finished native host prints the result line alone"
        );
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
        // The aliases come off after the range unit is booted out, so its program cannot put them
        // back.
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

    /// The tools the removal scripts run by name that change the host. `bash` is among them
    /// because it runs the classifier's step, and that heredoc names the real cgroup paths.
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

    /// The absolute paths a confined script may name outside its root. None of them is changed.
    const HOST_PATHS_ALLOWED: &[&str] = &["/bin/sh", "/dev/null", "/", "/*"];

    /// Every absolute path `script` names where the shell acts on it, skipping comment lines and
    /// heredoc bodies (input to a command that [`run_confined`] stands in).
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

    fn rooted(root: &std::path::Path, path: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!("{}{path}", root.display()))
    }

    /// A `find` stand-in for the directory check under `tree`: inside it, `-user root` reads as
    /// this user. Outside it every path passes, as a stock host's ancestors do.
    pub(crate) fn root_dirs_find_stub(tree: &str) -> String {
        format!(
            "#!/bin/sh\n\
             p=$1; shift\n\
             case \"$p\" in '{tree}'|'{tree}'/*) ;; *) printf '%s\\n' \"$p\"; exit 0 ;; esac\n\
             exec /usr/bin/find \"$p\" $(printf '%s ' \"$@\" | sed \"s/-user root/-user $(id -un)/\")\n"
        )
    }

    /// Runs a removal script rendered under `root` with `/bin/sh` and `stubs` first on `PATH`. It
    /// asserts first that the script names no host path outside `root`. Every tool in
    /// [`HOST_TOOLS`] that `stubs` lacks gets a stand-in that exits 1.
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
        // The classifier's heredoc is not scanned: `bash`, which it is fed to, is always a
        // stand-in.
        assert!(
            !linux.iter().any(|named| named.contains("cgroup.procs")),
            "{linux:?}"
        );
        assert_eq!(
            absolute_paths("rm -f /etc/x \"/usr/y\" 2>/dev/null\n# /var/z\ncat <<\\E\n/opt/w\nE\n"),
            ["/etc/x", "/usr/y", "/dev/null"]
        );
    }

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
        // The script sends `ifconfig`'s stderr to /dev/null, so its stand-in logs its calls to a
        // file.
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
        let calls_made = std::fs::read_to_string(&calls).unwrap_or_default();
        for addr in switch::loopback::range_hosts() {
            assert!(
                calls_made.contains(&format!("ifconfig lo0 -alias {addr}\n")),
                "the alias {addr} comes off lo0: {calls_made}"
            );
        }

        std::fs::remove_file(&calls).unwrap();
        let pgrep = stubs.join("pgrep");
        std::fs::write(&pgrep, "#!/bin/sh\necho \"$0 $*\" >&2\nexit 0\n").unwrap();
        std::fs::set_permissions(&pgrep, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = macos_undo_command_under(root_str, mac_channel);
        let output = run_confined(root, &stubs, &script);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}\n{script}");
        assert!(stderr.contains(MACOS_UNDO_VM_RUNNING_NOTE), "{stderr}");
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

    #[test]
    fn finalize_install_undo_removes_only_the_profile_it_recorded() {
        use std::os::unix::fs::PermissionsExt as _;
        let host = tempfile::tempdir().expect("a temp dir");
        let root = host.path();
        let stubs = root.join("stubs");
        std::fs::create_dir(&stubs).unwrap();
        // The script sends `apparmor_parser`'s stderr to /dev/null, so the stubs log their calls
        // to a file.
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

        let (calls, stderr) = run();
        assert!(
            !calls.contains("apparmor_parser") && !stderr.contains("note:"),
            "{calls}\n{stderr}"
        );
    }

    #[test]
    fn finalize_install_undo_removes_the_other_items_before_a_held_classifier_tree() {
        use std::os::unix::fs::PermissionsExt as _;
        let host = tempfile::tempdir().expect("a temp dir");
        let root = host.path();
        let stubs = root.join("stubs");
        std::fs::create_dir(&stubs).unwrap();
        let calls = root.join("calls");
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

    #[test]
    fn finalize_install_undo_removes_only_the_classifier_tree_it_recorded() {
        use std::os::unix::fs::PermissionsExt as _;
        let host = tempfile::tempdir().expect("a temp dir");
        let root = host.path();
        let stubs = root.join("stubs");
        std::fs::create_dir(&stubs).unwrap();
        let calls = root.join("calls");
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

        std::fs::write(&tree_record, "").unwrap();
        let (calls, stderr) = run();
        assert!(calls.contains("bash -s -- --uninstall"), "{calls}");
        assert!(!stderr.contains("note:"), "{stderr}");
        assert!(!tree_record.exists(), "the record goes with the tree");

        std::fs::write(&tree_record, "").unwrap();
        std::fs::remove_dir(&tree).unwrap();
        let (calls, _) = run();
        assert!(!calls.contains("bash -s -- --uninstall"), "{calls}");
        assert!(!tree_record.exists(), "a stale record is cleared");
    }

    #[test]
    fn finalize_install_refuses_another_users_service() {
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
            assert_eq!(
                other_operator_refusal(Some("no operator here"), operator_of, "bob"),
                None
            );
        }
    }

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
        assert!(
            native_surface_at(&routes, port, true, true, blocker),
            "a routing hook on a bound answerer over a present range is native DNS"
        );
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
        assert!(
            !native_surface_at(&routes, port, true, true, Some("lookups bypass resolved")),
            "a hook no host process consults does not make native DNS live"
        );
    }

    #[tokio::test]
    async fn live_surface_prints_nothing_until_the_answerer_binds() {
        let detection = (routing_hook(), None, RangeStep::not_needed());
        assert!(live_name_surface_at(&detection, None, true).await.is_none());
        assert!(
            live_name_surface_at(&detection, Some(15353), false)
                .await
                .is_none()
        );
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

    /// Runs the verdict's own bind probe against the suite's host. Linux only: all of `127/8` is
    /// local to `lo` there, so the probe always reads the range present.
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
        assert_eq!(
            surface_beside_proxy_down(LiveSurface::Proxy, None),
            LiveSurface::Proxy
        );
        assert_eq!(
            proxy_down_line_beside(Some(&LiveSurface::Native), None),
            None
        );
    }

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
                        let opens_at_address =
                            surface == LiveSurface::Native && (at_own_address || port.is_none());
                        let Some(activate) = activate else {
                            assert!(
                                opens_at_address && !install_unfinished(&surface, host),
                                "{surface:?} {port:?} {host:?} {at_own_address}"
                            );
                            continue;
                        };
                        assert!(!activate.contains(".;"), "{activate}");
                        if opens_at_address {
                            assert_eq!(activate, "finish setup: min finalize-install");
                            continue;
                        }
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

    #[tokio::test]
    async fn the_answerer_facts_ride_beside_a_down_proxy_sibling() {
        let reply = AnswererStatusReply {
            answerer: ZoneAnswererStatus::Holder { port: 7_656 },
            proxy_down: Some(ProxyDown {
                port: 19_911,
                cause: ProxyDownCause::RedrawsRanOut,
            }),
        };
        // The liveness query is a stand-in: any daemon's zone answerer on the machine running the
        // test holds 127.0.0.1:7656 and would answer a real query.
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
        assert_eq!(
            vm_host_answerer_line(reply.answerer.clone()),
            Some("this VM's host daemon answers its box names on 127.0.0.1:7656 (UDP)".to_string()),
            "the answerer line names the holder, cause or no cause"
        );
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
            assert_eq!(proxy_down_line(down), sentence);
            let folded = surface_beside_proxy_down(LiveSurface::Proxy, Some(down));
            assert_eq!(
                name_surface_line_beside(folded, None, true, Some(down)),
                "<box>.min.internal: the hostname proxy is not serving"
            );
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

        let domain = "Link 2 (enp3s0): min.internal\n";
        let dns = "Link 2 (enp3s0): 1.1.1.1 127.0.0.1:15353\n";
        let hook = routing_domain_hook(Some(domain), Some(dns));
        assert_eq!(hook.port, Some(15353));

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

    #[cfg(any(test, target_os = "macos"))]
    #[test]
    fn macos_scripts_flush_the_system_resolver_cache() {
        let flush = "dscacheutil -flushcache 2>/dev/null || true";
        let hup = "killall -HUP mDNSResponder 2>/dev/null || true";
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

    // The answerer's copy can refuse (custody, a moved hash, a failed Developer ID check), so it
    // runs before the step changes anything.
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

    #[test]
    fn advisory_command_reserves_the_range_on_macos() {
        let install = test_install();
        let command = macos_command(15353, Some(&install));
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
        let mkdir_at = command
            .find(&format!(
                "mkdir -p /etc/resolver {RANGE_PROGRAM_DIR} {RANGE_PLIST_DIR}"
            ))
            .expect("the directory step is named");
        assert!(mkdir_at < resolver_at, "{command}");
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
        assert!(
            sh_parses(&command),
            "the script must parse in the shell it runs in: {command}"
        );
        // Every step is its own statement: POSIX ignores `-e` for all but the last command of an
        // `&&` list, so a failed `mkdir` or `printf` inside one would be skipped silently.
        assert!(
            command.lines().any(|line| line == "set -eu"),
            "the script fails closed — set -eu before any step: {command}"
        );
        assert!(
            !command.contains("&&"),
            "no step hides inside an && list, where set -e reaches only the \
             last command: {command}"
        );
        // The bodies are quoted-delimiter, so a backtick inside one (the program's comments carry
        // markdown) is written, not run. The steps outside them substitute nothing.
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
        assert!(
            command.contains("nameserver 127.0.0.1\\nport 15353\\n"),
            "{command}"
        );
    }

    #[test]
    fn range_program_applies_exactly_the_reserved_range() {
        let program = range_program();
        let lines: Vec<&str> = program.lines().collect();
        assert_eq!(
            lines.first(),
            Some(&"#!/bin/sh"),
            "the unit's program is a /bin/sh script: {program}"
        );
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

    #[test]
    fn range_step_custody_is_root_owned() {
        let step = range_step_over(&root_owned_facts());
        assert_eq!(step.state, RangeStepState::Installed);
        assert!(step.custody_holds(), "root's files hold custody: {step:?}");
        assert_eq!(step.failed_check, None);

        assert_eq!(
            range_step_over(&RangeFacts::default()).state,
            RangeStepState::Absent
        );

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

        let mut facts = root_owned_facts();
        facts.program = None;
        let step = range_step_over(&facts);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        let check = step.failed_check.as_deref().expect("the check is named");
        assert!(
            check.contains(&format!("{RANGE_PROGRAM_PATH} is missing")),
            "the check names the file that is not there: {check}"
        );

        let mut facts = root_owned_facts();
        facts.plist_program = Some("/Users/runner/pwned".to_string());
        let step = range_step_over(&facts);
        assert_eq!(step.state, RangeStepState::CustodyFailed);
        let check = step.failed_check.as_deref().expect("the check is named");
        assert!(
            check.contains("/Users/runner/pwned") && check.contains(RANGE_PROGRAM_PATH),
            "the check names the program the plist runs and the one it must: {check}"
        );
        let mut facts = root_owned_facts();
        facts.plist_program = None;
        assert_eq!(
            range_step_over(&facts).state,
            RangeStepState::CustodyFailed,
            "a plist with no ProgramArguments is no unit"
        );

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

    #[test]
    fn range_step_custody_walks_every_path_component() {
        assert_eq!(
            path_components(RANGE_PROGRAM_PATH),
            ["/", "/Library", "/Library/PrivilegedHelperTools"]
        );
        assert_eq!(
            path_components(RANGE_PLIST_PATH),
            ["/", "/Library", "/Library/LaunchDaemons"]
        );
        assert_eq!(
            path_components("/Users/runner/dev.minimal.local-range"),
            ["/", "/Users", "/Users/runner"]
        );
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

    fn script_statements(script: &str) -> Vec<&str> {
        script
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .collect()
    }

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
        assert!(!mac.contains('~'), "{mac}");
    }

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
        assert_eq!(wide_range_alias(&lo0("0xffffffff")), None);
        assert_eq!(
            wide_range_alias("\tinet 127.0.0.1 netmask 0xff000000\n"),
            None
        );
        assert_eq!(
            wide_range_alias(&lo0("0xff000000")).as_deref(),
            Some("127.0.64.1 with netmask 0xff000000")
        );
        let mixed = lo0("0xffffffff").replace(
            "inet 127.0.64.10 netmask 0xffffffff",
            "inet 127.0.64.10 netmask 0xff000000",
        );
        assert_eq!(
            wide_range_alias(&mixed).as_deref(),
            Some("127.0.64.10 with netmask 0xff000000")
        );
        let twice = format!(
            "{}\tinet 127.0.64.1 netmask 0xff000000\n",
            lo0("0xffffffff")
        );
        assert_eq!(
            wide_range_alias(&twice).as_deref(),
            Some("127.0.64.1 with netmask 0xff000000")
        );
    }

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
        let script = macos_command(port, None);
        assert!(
            script.contains(&format!("cat > {RANGE_PROGRAM_PATH} <<"))
                && script.contains("alias \"$addr\" netmask 255.255.255.255")
                && script.contains(&format!("launchctl bootstrap system {RANGE_PLIST_PATH}")),
            "{script}"
        );
        facts.plist_program = Some("/Users/runner/pwned".to_string());
        assert_eq!(range_step_over(&facts).state, RangeStepState::CustodyFailed);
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
        let absent = range_step_over(&RangeFacts {
            wide_alias: Some("127.0.64.1 with netmask 0xff000000".to_string()),
            ..RangeFacts::default()
        });
        assert_eq!(absent.state, RangeStepState::Absent);
    }

    #[test]
    fn range_step_custody_failure_resurfaces_the_advisory() {
        let port = 15353;
        let configured = routing_hook();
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

    #[test]
    fn bind_probe_reads_present_after_the_range_step() {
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
        let before = switch::loopback::probe_over(applied.iter().copied(), |_| {
            Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))
        });
        assert!(
            before.interim(),
            "a host whose lo0 carries none of the range is on the interim"
        );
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

    #[test]
    fn interim_advisory_says_the_command_ends_it_on_macos() {
        let port = 15353;
        let configured = routing_hook();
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
    #[test]
    fn linux_zone_link_restored_at_boot() {
        let port = 15353;
        let unit = zone_link_boot_unit(port);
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
        assert!(
            unit.contains(&format!("ExecStart=-ip link add {ZONE_LINK} type dummy")),
            "{unit}"
        );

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

        assert_eq!(zone_link_unit_port(&unit), Some(port));
        assert_eq!(zone_link_unit_port("[Unit]\n"), None);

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
        assert!(
            command.contains(&format!("[ -e /sys/class/net/{ZONE_LINK} ] || ")),
            "{command}"
        );
        assert!(command.starts_with("#!/bin/sh\n"), "{command}");
    }

    #[cfg(any(test, not(target_os = "macos")))]
    #[test]
    fn a_stub_bypassing_host_is_advised_without_a_dead_command() {
        let domain = "Global Domains: ~.\nLink 2 (enp3s0): lab.example.com\n";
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

        assert!(stub_bypass_blocker(None, Some(resolv_conf), Some(nsswitch), false).is_none());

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

    #[cfg(any(test, not(target_os = "macos")))]
    #[test]
    fn nss_resolved_lookups_clear_the_stub_bypass_blocker() {
        let domain = "Global Domains: ~.\n";
        let resolv_conf = "search example.com\nnameserver 192.168.1.1\nnameserver 1.1.1.1\n";
        // The mixed case checks that statuses and actions match case-insensitively.
        let resolved_host =
            "passwd: files systemd\nhosts: files resolve [!unavail=Return] dns myhostname\n";
        assert!(
            stub_bypass_blocker(Some(domain), Some(resolv_conf), Some(resolved_host), true)
                .is_none(),
            "a chain whose lookups reach resolved is not a bypassing host"
        );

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

        assert!(
            stub_bypass_blocker(Some(domain), Some(resolv_conf), Some(resolved_host), false)
                .is_some(),
            "a `resolve` token without libnss_resolve is a bypassing host"
        );
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some(resolv_conf),
                Some("hosts: files mdns4_minimal dns\n"),
                true
            )
            .is_some()
        );
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some(resolv_conf),
                Some("hosts: files mdns4_minimal [NOTFOUND=return] resolve dns\n"),
                true
            )
            .is_some()
        );
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some(resolv_conf),
                Some("hosts: files dns resolve [!UNAVAIL=return]\n"),
                true
            )
            .is_some()
        );
        assert!(
            stub_bypass_blocker(
                Some(domain),
                Some(resolv_conf),
                Some("hosts: files resolve [SUCCESS=continue] dns\n"),
                true
            )
            .is_some()
        );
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

    // glibc loads an NSS source from `libnss_<source>.so.2` in the directories it searches, so a
    // wrong name or a relative directory leaves the blocker uncleared.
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

    /// Serializes tests that install a query stand-in. The stand-in is process-global
    /// (`query_program`) and libtest runs the tests of this binary in one process.
    #[cfg(not(target_os = "macos"))]
    static QUERY_STANDIN_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A stand-in `resolvectl` script, installed as the detection's query program until dropped.
    /// Hold `QUERY_STANDIN_MUTEX` while it is installed.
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

    /// Each stand-in query answers in 600 ms. Run in sequence, the second would start at 600 ms
    /// and lose to the one-second deadline.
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

    /// The answerer service's custody facts as the install step leaves them.
    fn root_owned_answerer_facts(version: Option<u32>) -> AnswererFacts {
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

    #[test]
    fn advisory_installs_manager_held_answerer() {
        let install = test_install();
        let daemon = zoneanswerer::answerer::CHANNEL_PROTOCOL_VERSION;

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
        #[cfg(target_os = "macos")]
        assert_eq!(zoneanswerer::answerer::INSTALL_MARKER, ANSWERER_PLIST_PATH);
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            zoneanswerer::answerer::INSTALL_MARKER,
            ANSWERER_UNIT_SOCKET_PATH
        );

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

        let mut world_connectable = root_owned_answerer_facts(Some(daemon));
        world_connectable.channel_mode = Some(0o666);
        let step = answerer_step_over(&world_connectable, daemon);
        assert!(
            matches!(step, AnswererStep::CustodyFailed { ref failed_check } if failed_check
                .contains("its channel socket at")
                && failed_check.contains("is connectable by others, not owner-only")),
            "a world-connectable channel socket fails custody: {step:?}"
        );
        let mut foreign_owned = root_owned_answerer_facts(Some(daemon));
        foreign_owned.channel_owner = Some(0);
        let step = answerer_step_over(&foreign_owned, daemon);
        assert!(
            matches!(step, AnswererStep::CustodyFailed { ref failed_check } if failed_check
                .contains("its channel socket at")
                && failed_check.contains("is owned by uid 0, not the operator's")),
            "a channel socket another account owns fails custody: {step:?}"
        );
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
        assert_eq!(
            refuse_foreign_operator(AnswererStep::Absent, Some(4242), Some(1000), true),
            AnswererStep::Absent,
            "a leftover socket with no service installed refuses nothing"
        );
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

    #[test]
    fn hook_probe_resurfaces_advisory_on_protocol_mismatch() {
        let daemon = zoneanswerer::answerer::CHANNEL_PROTOCOL_VERSION;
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

    #[test]
    fn answerer_step_over_reinstalls_a_copy_that_differs_from_the_shipped_minzoned() {
        let daemon = zoneanswerer::answerer::CHANNEL_PROTOCOL_VERSION;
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

    #[test]
    fn a_stale_copy_outranks_a_unit_from_before_the_log() {
        let daemon = zoneanswerer::answerer::CHANNEL_PROTOCOL_VERSION;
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

    #[test]
    fn answerer_step_over_reinstalls_a_job_that_keeps_exiting() {
        let daemon = zoneanswerer::answerer::CHANNEL_PROTOCOL_VERSION;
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

    #[test]
    fn vm_host_answerer_line_names_a_failing_dns_service() {
        let port = zoneanswerer::answerer::DEFAULT_ANSWERER_PORT;
        let held = ZoneAnswererStatus::PortHeldNoChannel { port };
        let failing = |reinstall_offered| DnsServiceState {
            job: AnswererJob::NotRunning,
            reinstall_offered,
        };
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
        let other = ZoneAnswererStatus::PortHeldNoChannel { port: port + 1 };
        assert_eq!(
            vm_host_answerer_line_beside(other.clone(), failing(true)),
            vm_host_answerer_line(other)
        );
        let holder = ZoneAnswererStatus::Holder { port };
        assert_eq!(
            vm_host_answerer_line_beside(holder.clone(), failing(true)),
            vm_host_answerer_line(holder)
        );
        assert!(port_held_by_service_job(&held));
        assert!(!port_held_by_service_job(
            &ZoneAnswererStatus::PortHeldNoChannel { port: port + 1 }
        ));
        assert!(!port_held_by_service_job(&ZoneAnswererStatus::Holder {
            port
        }));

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

        for step in [AnswererStep::Installed] {
            let untouched =
                answerer_step_with_source(step.clone(), Some(source.clone()), |_| async {
                    panic!("a step that holds checks no source")
                })
                .await;
            assert_eq!(untouched, step);
        }
    }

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

    /// A temp tree the privileged copy fragment runs in, unprivileged. `install` is a plain `cp`
    /// and `find` answers as root's above the tree.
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
            // `install -m 0755 -o root -g <group> <src> <dst>`: the last two arguments are the
            // copy.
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

        fn run(&self, copy_root: Option<&str>) -> std::process::Output {
            self.run_as(copy_root, None)
        }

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

        fn leftovers(&self) -> Vec<String> {
            std::fs::read_dir(&self.dest_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with('.'))
                .collect()
        }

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

    /// Every ancestor of the destination counts. The sticky bit alone refuses nothing: on a
    /// directory closed to group and other writes it grants no one anything, and macOS sets it on
    /// `/Library/PrivilegedHelperTools` on some hosts.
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

    /// A suite run as root owns the tree, so this test asserts only off root.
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
        /// Moves the destination behind a symbolic link, as Fedora atomic lays out `/usr/local`.
        /// Returns `tree/usr/local`, a link to `target` that holds the destination `minimal`.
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

    /// A suite run as root owns the link, so this test asserts only off root.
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

    /// The walk counts every link, and a relative target walks the links above it again. Ten nested
    /// relative links refuse although the kernel resolves them.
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

    #[test]
    fn advisory_resurfaces_when_service_binary_is_older() {
        let daemon = zoneanswerer::answerer::CHANNEL_PROTOCOL_VERSION;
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
        for block in linux.split(&cancel).skip(1) {
            let rm_at = block
                .find(&format!("rm -f {ANSWERER_UNIT_SOCKET_PATH}"))
                .expect("the failure removes what the step installed");
            assert!(
                !block[..rm_at].contains(LINUX_ANSWERER_PROGRAM_PATH),
                "the cancel is the copy's last use before it is removed: {block}"
            );
        }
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

    #[test]
    fn native_advisory_installs_manager_held_answerer() {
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

    /// [`test_install`] for a copy source in an app bundle, with every bundle file pinned.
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

    /// The bundle layout is stated in four places: these paths, the bundle's `Info.plist`, the
    /// assembly script and the release's component table. They must agree.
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

    #[tokio::test]
    async fn a_bundled_source_pins_every_bundle_file() {
        use sha2::Digest as _;
        let dir = tempfile::TempDir::new().expect("a temp dir");
        let bundle = dir.path().join(ANSWERER_BUNDLE_NAME);
        let program = dir.path().join(BUNDLED_ANSWERER_SOURCE);
        std::fs::create_dir_all(program.parent().unwrap()).unwrap();
        std::fs::write(&program, b"program").unwrap();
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

        let service_plist = answerer_unit_plist(&install);
        assert!(mac.contains(&service_plist), "{mac}");
        let association = format!(
            "<key>AssociatedBundleIdentifiers</key>\n\t<array>\n\t\t\
             <string>{ANSWERER_BUNDLE_IDENTIFIER}</string>\n\t</array>"
        );
        for plist in [&range_plist, &service_plist] {
            assert!(plist.contains(&association), "{plist}");
        }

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

    #[test]
    fn a_service_installed_before_the_bundle_resurfaces_the_step() {
        let daemon = zoneanswerer::answerer::CHANNEL_PROTOCOL_VERSION;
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

    /// A temp tree the bundle copy fragment runs in, unprivileged. `install` is a plain `cp` or
    /// `mkdir -p`, `find` answers as root's above the tree, and `codesign` records its arguments
    /// and fails when `CODESIGN_FAILS` is set.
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

        fn leftovers(&self) -> Vec<String> {
            std::fs::read_dir(&self.dest_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name != ANSWERER_BUNDLE_NAME)
                .collect()
        }
    }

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
