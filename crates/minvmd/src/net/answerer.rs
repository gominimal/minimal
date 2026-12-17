//! The VM host daemon's zone answerer for `*.min.internal`, served on the host loopback from the
//! host-authored table in [`crate::box_registry`].
//!
//! Answer decisions come from [`boxes::core::zone_answer`]. This module owns the DNS wire, the
//! loopback listener, the channel protocol and the choice of which process holds the answerer port.
//!
//! Exactly one process on the host serves the port. When the host service (`minzoned`) is
//! installed, this daemon connects to its machine-global channel and publishes its table's rows
//! there. The unit file (the install marker) says whether the service is installed, never the
//! channel socket's existence. A channel that refuses or times out is an error at session start,
//! never a reason to hold the port. When the service is not installed, the node tries the
//! operator's per-user interim channel. When that is absent too, the node hosts the answerer
//! itself: it binds the port and the interim channel and serves its own table merged with the rows
//! other nodes publish. A port held with no channel behind it is reported as a collision. The
//! privileged step takes the port over by asking the hosting daemon to release it over the control
//! socket.
//!
//! The channel carries a hello (node id and [`CHANNEL_PROTOCOL_VERSION`]), then one publish per
//! line. A name belongs to the connection that first published it. A publish is held only while its
//! connection lives. The peer uid must be the service's own.
//!
//! Only lookups that originate on this machine are answered, so the zone leaves the machine with
//! nothing, not even a refusal. Every negative carries the zone's SOA and every record's TTL is at
//! most 15 s, as the shared decision sets.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, UdpSocket};
use std::os::unix::io::AsRawFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, Metadata, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use minimald_rpc::ZoneAnswererStatus;
use serde::{Deserialize, Serialize};

use boxes::core::zone_answer::{self, ZoneRow, ZoneView};
use switch::loopback::RangeProbe;

use crate::box_registry::{BoxRegistry, canonical_box_name, is_host_answerable};

const COMPONENT: &str = "zone-answerer";

/// Mirrors `ANSWERER_PORT` in minimald's `net/answerer.rs`, which `minvmd` does not depend on.
/// The e2e lane names it in the resolver command it builds. A daemon that finds the port held registers with the holder at it, so it is never probed away
/// to an OS-assigned port.
pub const DEFAULT_ANSWERER_PORT: u16 = 7656;

#[cfg(test)]
pub const CHANNEL_SOCK_FILE: &str = "answerer.sock";

const MAX_DATAGRAM: usize = 4096;

/// Bumped whenever the channel's wire changes. The service checks a node's hello version against its
/// own, and the CLI's step probe compares `<installed copy> --protocol-version` with this value, so
/// an upgrade re-surfaces the privileged step.
pub const CHANNEL_PROTOCOL_VERSION: u32 = zone_answer::CHANNEL_PROTOCOL_VERSION;

/// A connection that never speaks is a stray connect and must not pin the per-connection slot.
const HELLO_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// A socket-activated service starts at the connect, so the bound only has to cover the manager's
/// start latency.
const CHANNEL_REPLY_TIMEOUT: Duration = Duration::from_secs(10);

const CHANNEL_RETRY: Duration = Duration::from_millis(250);

/// Slice at which the serving loops poll their stop flag. It is a read timeout and not a
/// non-blocking flip, see [`read_line_resumable`].
const CONNECTION_POLL: Duration = Duration::from_millis(250);

/// Longer than the privileged step's whole handover (2 s for the port, 5 s for the unit), so a
/// daemon never re-binds while the unit is still starting.
const RELEASE_WINDOW: Duration = Duration::from_secs(15);

const RELEASE_POLL: Duration = Duration::from_millis(250);

const RELEASE_REPLY_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_REQUEST_LINE: usize = 64 * 1024;

const PORT_RECHECK: Duration = Duration::from_secs(30);

/// Two daemons that start together race, and the loser of the port bind can look for the channel
/// before the winner has bound it right after the port. A holder with no channel is named after
/// this wait. It is also how long the status read says `starting` for a node whose first publish
/// is unacknowledged.
const HOLDER_CHANNEL_WAIT: Duration = Duration::from_secs(3);

/// On Linux under the socket unit's `RuntimeDirectory`, on macOS under a root-owned
/// `Application Support` dir that survives a reboot, which `/var/run` does not.
#[cfg(target_os = "macos")]
pub const GLOBAL_CHANNEL_SOCK: &str = "/Library/Application Support/minimal/run/answerer.sock";
#[cfg(not(target_os = "macos"))]
pub const GLOBAL_CHANNEL_SOCK: &str = "/run/minimal/answerer.sock";

/// The unit file's presence alone says the service is installed. A stale socket file with no marker
/// is a leftover.
#[cfg(target_os = "macos")]
pub const INSTALL_MARKER: &str = "/Library/LaunchDaemons/dev.gominimal.zone.plist";
#[cfg(not(target_os = "macos"))]
pub const INSTALL_MARKER: &str = "/etc/systemd/system/minzoned.socket";

/// Read only by test and debug builds, so no production configuration can point a node at another
/// channel.
pub const CHANNEL_SOCK_ENV: &str = "MINIMAL_ANSWERER_CHANNEL_SOCK";

pub const INSTALL_MARKER_ENV: &str = "MINIMAL_ANSWERER_INSTALL_MARKER";

fn debug_path_override(var: &str) -> Option<PathBuf> {
    #[cfg(any(test, debug_assertions))]
    {
        std::env::var_os(var)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(any(test, debug_assertions)))]
    {
        let _ = var;
        None
    }
}

fn channel_sock_from(override_path: Option<PathBuf>) -> PathBuf {
    override_path.unwrap_or_else(|| PathBuf::from(GLOBAL_CHANNEL_SOCK))
}

#[must_use]
pub fn resolve_channel_sock() -> PathBuf {
    channel_sock_from(debug_path_override(CHANNEL_SOCK_ENV))
}

#[must_use]
pub fn resolve_install_marker() -> PathBuf {
    debug_path_override(INSTALL_MARKER_ENV).unwrap_or_else(|| PathBuf::from(INSTALL_MARKER))
}

pub const INTERIM_CHANNEL_SOCK_FILE: &str = "answerer-interim.sock";

/// One per user whatever the state dir, so every node of the operator resolves the same path.
/// `runtime_dir` is `$XDG_RUNTIME_DIR` on Linux and `home` the operator's home on macOS.
fn interim_channel_sock_from(
    runtime_dir: Option<PathBuf>,
    home: Option<PathBuf>,
    uid: u32,
) -> PathBuf {
    if cfg!(target_os = "macos") {
        let _ = (runtime_dir, uid);
        home.unwrap_or_else(|| PathBuf::from("/var/empty"))
            .join("Library/Application Support/minimal/run")
            .join(INTERIM_CHANNEL_SOCK_FILE)
    } else {
        let _ = home;
        match runtime_dir.filter(|dir| dir.is_absolute()) {
            Some(dir) => dir.join("minimal").join(INTERIM_CHANNEL_SOCK_FILE),
            None => PathBuf::from(format!("/tmp/minimal-{uid}")).join(INTERIM_CHANNEL_SOCK_FILE),
        }
    }
}

#[must_use]
pub fn interim_channel_sock() -> PathBuf {
    // SAFETY: geteuid only reads the process's own uid.
    let uid = unsafe { libc::geteuid() };
    interim_channel_sock_from(
        std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
        uid,
    )
}

/// The `/tmp/minimal-<uid>` fallback lives in a shared sticky dir another user could have
/// pre-created, so an existing dir owned by another uid or open to group or other is refused.
fn prepare_interim_dir(sock: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    let Some(dir) = sock.parent() else {
        return Ok(());
    };
    match std::fs::symlink_metadata(dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir),
        Err(error) => Err(error),
        Ok(meta) => {
            // SAFETY: geteuid only reads the process's own uid.
            let uid = unsafe { libc::geteuid() };
            if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} must be a directory owned by uid {uid} with mode 0700, \
                         but it has owner {} and mode {:o}; the VM will not create its socket there",
                        dir.display(),
                        meta.uid(),
                        meta.mode() & 0o7777
                    ),
                ));
            }
            Ok(())
        }
    }
}

/// The canonical state dir keeps the id stable across restarts and symlinked spellings of one dir.
/// Nodes under different state dirs never share an id even when both run the default VM.
fn node_id_for(base: &Path, vm: &str) -> String {
    let canonical = std::fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
    format!("{}#{vm}", canonical.display())
}

#[must_use]
pub fn node_id() -> String {
    node_id_for(
        crate::state::state_base_dir().as_utf8_path().as_std_path(),
        crate::state::vm_name(),
    )
}

#[derive(Debug, Clone)]
struct ChannelPaths {
    global: PathBuf,
    interim: PathBuf,
    marker: PathBuf,
    release_window: Duration,
}

/// The holder re-applies the address gate as it folds a row in, so no registration can put an
/// address in the zone the host may not be told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RegisteredRow {
    name: String,
    address: Option<Ipv4Addr>,
    live: bool,
    /// A dormant creation's row, whose box is away and may resume at the address. It answers
    /// nothing and never takes a name from another node's row. Absent on the wire when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    address_only: bool,
    /// A running host-address box's name, which answers at the node's own address that every such
    /// box on the node shares. Such a row claims nothing in the book, so one box's end never frees
    /// the node's address. Absent on the wire when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    node_address: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct Hello {
    node: String,
    version: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct PublishRequest {
    rows: Vec<RegisteredRow>,
}

/// The answerer picks the lowest free address of the box range, so co-resident nodes never
/// self-assign. Asking again for the same box returns the same address.
#[derive(Debug, Serialize, Deserialize)]
struct AllocateRequest {
    allocate: String,
    /// The address the box was created at, when a resume asks. The book returns it while no other
    /// box holds it, without reading the range, so a resume never moves the box
    /// ([`AddressBook::allocate_keeping_at`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keep: Option<Ipv4Addr>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ReleaseAddressRequest {
    release: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum NodeLine {
    Publish(PublishRequest),
    Allocate(AllocateRequest),
    Release(ReleaseAddressRequest),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RefusedRow {
    name: String,
    reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct RegistrationReply {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    refused: Vec<RefusedRow>,
    /// `service` (the installed host service) or `daemon` (the interim holder). Present only on a
    /// hello's reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    holder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<Ipv4Addr>,
}

impl RegistrationReply {
    fn hello(holder: impl Into<String>) -> Self {
        Self {
            ok: true,
            error: None,
            refused: Vec::new(),
            holder: Some(holder.into()),
            address: None,
        }
    }

    fn published(refused: Vec<RefusedRow>) -> Self {
        Self {
            ok: true,
            error: None,
            refused,
            holder: None,
            address: None,
        }
    }

    fn allocated(address: Ipv4Addr) -> Self {
        Self {
            ok: true,
            error: None,
            refused: Vec::new(),
            holder: None,
            address: Some(address),
        }
    }

    fn refused(reason: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(reason.into()),
            refused: Vec::new(),
            holder: None,
            address: None,
        }
    }
}

const DAEMON_HOLDER: &str = "daemon";

pub(crate) const SERVICE_HOLDER: &str = "service";

#[derive(Debug)]
struct NodeRows {
    node: String,
    rows: Vec<RegisteredRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AddressHolder {
    node: String,
    name: String,
}

/// Allocation is host-global, so no two nodes' boxes share an address. An address is released when
/// its box goes and when its node's last connection ends. A restarted answerer starts empty and
/// the nodes' re-publishes claim their addresses back.
///
/// A released address is quarantined for [`REUSE_QUARANTINE`] because a host resolver may still
/// hold the old name's answer, and a client connecting by it must not reach a different box. Only
/// the box that held it may take it back early.
#[derive(Debug)]
struct AddressBook {
    held: BTreeMap<Ipv4Addr, AddressHolder>,
    released: BTreeMap<Ipv4Addr, (AddressHolder, Instant)>,
    range_probe: fn() -> RangeProbe,
    /// Whether the last probe read the range absent, so the warning logs once per episode.
    range_absent: bool,
}

impl Default for AddressBook {
    fn default() -> Self {
        Self {
            held: BTreeMap::new(),
            released: BTreeMap::new(),
            range_probe: HOST_RANGE_PROBE,
            range_absent: false,
        }
    }
}

/// A box name holds no space, so no box's release can free this holder.
const NODE_ADDRESS_HOLDER: &str = "host_ip boxes";

/// The positive answer TTL, the longest a host resolver may keep answering the old name.
const REUSE_QUARANTINE: Duration = Duration::from_secs(zone_answer::ANSWER_TTL_SECS as u64);

fn in_box_range(address: Ipv4Addr) -> bool {
    let (first, last) = switch::box_loopback_interior();
    first <= address && address <= last
}

/// Unit tests may run on hosts without the range aliases (macOS without the lo0 aliases), so their
/// books read the range present.
#[cfg(not(test))]
const HOST_RANGE_PROBE: fn() -> RangeProbe = switch::loopback::probe;
#[cfg(test)]
const HOST_RANGE_PROBE: fn() -> RangeProbe = || RangeProbe {
    bound: 1,
    probed: 1,
    first_failure: None,
};

impl AddressBook {
    #[cfg(test)]
    fn allocate(&mut self, node: &str, name: &str) -> Result<Ipv4Addr, String> {
        self.allocate_keeping(node, name, None)
    }

    fn allocate_keeping(
        &mut self,
        node: &str,
        name: &str,
        keep: Option<Ipv4Addr>,
    ) -> Result<Ipv4Addr, String> {
        let probe = self.range_probe;
        self.allocate_keeping_at(node, name, keep, Instant::now(), probe)
    }

    #[cfg(test)]
    fn allocate_at(
        &mut self,
        node: &str,
        name: &str,
        now: Instant,
        range_probe: impl FnOnce() -> RangeProbe,
    ) -> Result<Ipv4Addr, String> {
        self.allocate_keeping_at(node, name, None, now, range_probe)
    }

    /// Returns the address `name` of `node` holds, or the lowest free one whose quarantine has
    /// passed by `now`. Idempotent per box. A box re-registered inside its old address's quarantine
    /// gets that address back. When every free address is quarantined the allocation fails naming
    /// when the first frees.
    ///
    /// A fresh address is handed out only when `range_probe` reads the whole box range present.
    /// Otherwise the caller gets the 127.0.0.1 interim, recorded nowhere, so a published name
    /// always answers where something listens. A box's own address comes back without the probe. A
    /// probe refused for any reason other than an absent address refuses the allocation.
    ///
    /// `keep` is the address a resumed box was created at, which the book may hold no record of
    /// after an answerer restart. It comes back without the probe when it is in the box range and
    /// no other box holds it or released it inside its quarantine. Otherwise the allocation goes on
    /// as for a fresh box.
    fn allocate_keeping_at(
        &mut self,
        node: &str,
        name: &str,
        keep: Option<Ipv4Addr>,
        now: Instant,
        range_probe: impl FnOnce() -> RangeProbe,
    ) -> Result<Ipv4Addr, String> {
        if let Some((address, _)) = self
            .held
            .iter()
            .find(|(_, holder)| holder.node == node && holder.name == name)
        {
            return Ok(*address);
        }
        self.released
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < REUSE_QUARANTINE);
        let holder = AddressHolder {
            node: node.to_string(),
            name: name.to_string(),
        };
        let own = self
            .released
            .iter()
            .find(|(_, (was, _))| *was == holder)
            .map(|(address, _)| *address)
            .or_else(|| {
                keep.filter(|address| {
                    in_box_range(*address)
                        && !self.held.contains_key(address)
                        && !self.released.contains_key(address)
                })
            });
        let (first, last) = switch::box_loopback_interior();
        let free = own.or_else(|| {
            (u32::from(first)..=u32::from(last))
                .map(Ipv4Addr::from)
                .find(|address| {
                    !self.held.contains_key(address) && !self.released.contains_key(address)
                })
        });
        let Some(free) = free else {
            let next = self
                .released
                .values()
                .map(|(_, at)| REUSE_QUARANTINE.saturating_sub(now.saturating_duration_since(*at)))
                .min();
            let capacity = u32::from(last)
                .saturating_sub(u32::from(first))
                .saturating_add(1);
            let (held, quarantined) = (self.held.len(), self.released.len());
            return Err(match next {
                Some(wait) => format!(
                    "{} {first}-{last} is in use or was released in the last {} s: \
                     {held} of {capacity} are in use and {quarantined} were just released; \
                     the next one frees in {} s",
                    minimald_rpc::BOX_ADDRESSES_EXHAUSTED,
                    REUSE_QUARANTINE.as_secs(),
                    wait.as_secs().max(1)
                ),
                None => format!(
                    "{} {first}-{last} is in use ({held} of {capacity}); none is free",
                    minimald_rpc::BOX_ADDRESSES_EXHAUSTED,
                ),
            });
        };
        if own.is_none() {
            let probe = range_probe();
            if !probe.present() {
                if let Some((address, kind)) = probe.first_failure
                    && kind != io::ErrorKind::AddrNotAvailable
                {
                    return Err(format!(
                        "this host could not check that it can listen on the box range: \
                         {address} refused the bind ({kind:?})"
                    ));
                }
                if !self.range_absent {
                    tracing::warn!(
                        component = COMPONENT,
                        probe = %probe.summary(),
                        "this host cannot bind the whole box address range; boxes get the \
                         127.0.0.1 interim until the range aliases are installed"
                    );
                    self.range_absent = true;
                }
                return Ok(Ipv4Addr::LOCALHOST);
            }
            if self.range_absent {
                tracing::info!(
                    component = COMPONENT,
                    probe = %probe.summary(),
                    "this host binds the whole box address range again; new boxes get \
                     addresses out of it"
                );
                self.range_absent = false;
            }
        }
        self.released.remove(&free);
        self.held.insert(free, holder);
        Ok(free)
    }

    fn claim(&mut self, node: &str, name: &str, address: Ipv4Addr) -> Result<(), String> {
        self.claim_at(node, name, address, Instant::now())
    }

    fn claim_at(
        &mut self,
        node: &str,
        name: &str,
        address: Ipv4Addr,
        now: Instant,
    ) -> Result<(), String> {
        if let Some(holder) = self.held.get(&address)
            && holder.node != node
        {
            return Err(format!(
                "another node ({}) holds the address {address}; the answerer hands each \
                 box its own",
                holder.node
            ));
        }
        let holder = AddressHolder {
            node: node.to_string(),
            name: name.to_string(),
        };
        if let Some((was, at)) = self.released.get(&address)
            && now.saturating_duration_since(*at) < REUSE_QUARANTINE
            && *was != holder
        {
            return Err(format!(
                "the address {address} was released less than {} s ago (the answer TTL a \
                 host resolver may still serve it under); it is not reused before then",
                REUSE_QUARANTINE.as_secs()
            ));
        }
        self.released.remove(&address);
        self.held.insert(address, holder);
        Ok(())
    }

    /// An address the node already holds stays under whatever name holds it. A free one is claimed
    /// under [`NODE_ADDRESS_HOLDER`].
    fn claim_node_address(&mut self, node: &str, address: Ipv4Addr) -> Result<(), String> {
        if self
            .held
            .get(&address)
            .is_some_and(|holder| holder.node == node)
        {
            return Ok(());
        }
        self.claim(node, NODE_ADDRESS_HOLDER, address)
    }

    fn release(&mut self, node: &str, name: &str) -> Option<Ipv4Addr> {
        self.release_at(node, name, Instant::now())
    }

    fn release_at(&mut self, node: &str, name: &str, now: Instant) -> Option<Ipv4Addr> {
        let address = self
            .held
            .iter()
            .find(|(_, holder)| holder.node == node && holder.name == name)
            .map(|(address, _)| *address)?;
        if let Some(holder) = self.held.remove(&address) {
            self.released.insert(address, (holder, now));
        }
        Some(address)
    }

    fn release_node(&mut self, node: &str) {
        let now = Instant::now();
        let gone: Vec<Ipv4Addr> = self
            .held
            .iter()
            .filter(|(_, holder)| holder.node == node)
            .map(|(address, _)| *address)
            .collect();
        for address in gone {
            if let Some(holder) = self.held.remove(&address) {
                self.released.insert(address, (holder, now));
            }
        }
    }
}

/// Built from [`canonical_box_name`], so every name that folds to the same box shares one
/// address.
fn box_zone_name(name: &str) -> String {
    canonical(&format!(
        "{}.{}",
        canonical_box_name(name),
        zone_answer::ZONE_APEX
    ))
}

/// The rows other VM host daemons published, keyed by the connection that filed them. The
/// channel's serving threads and the answerer share it, so a lookup and the channel never see
/// different tables.
#[derive(Debug, Default)]
struct RegisteredTables {
    rows: Mutex<BTreeMap<u64, NodeRows>>,
    /// Locked after `rows` when both are held, never before.
    book: Mutex<AddressBook>,
}

struct PublishOutcome {
    held: Vec<RegisteredRow>,
    refused: Vec<RefusedRow>,
}

impl RegisteredTables {
    fn new() -> Self {
        Self::default()
    }

    /// Holds `rows` as the publish `connection` of `node` filed, replacing what it held before, and
    /// refuses the rows it may not take with the reason. It runs under one lock, so two publishes
    /// racing over a name are decided by the one that entered first.
    ///
    /// A name another node holds is the first publisher's, a name in `reserved` is not a
    /// publish's to take, and an A address outside the host-answerable range never reaches the
    /// zone. Every refusal is per row.
    fn install_validated(
        &self,
        connection: u64,
        node: &str,
        rows: Vec<RegisteredRow>,
        reserved: &[String],
    ) -> PublishOutcome {
        let mut held = self.rows.lock().expect(
            "the registered tables' lock is never held across a panic, so it cannot \
                 be poisoned",
        );
        let mut accepted = Vec::with_capacity(rows.len());
        let mut refused = Vec::new();
        // Box addresses claimed by earlier rows of this publish. Without it one node's two boxes
        // could share an address, and the second's holder record would overwrite the first's, so
        // its release would free an address the first box still answers at.
        let mut claimed: Vec<(Ipv4Addr, String)> = Vec::new();
        for row in rows {
            let name = canonical(&row.name);
            if !row.address_only && reserved.contains(&name) {
                refused.push(RefusedRow {
                    name: row.name,
                    reason: "the answerer holds this name itself".to_string(),
                });
                continue;
            }
            // A re-publish of a name the same node holds is a replace, not a clash, so a
            // reconnecting node never loses its names to its own retired connection.
            let holder = held.values().find_map(|held| {
                held.rows
                    .iter()
                    .any(|held_row| !held_row.address_only && canonical(&held_row.name) == name)
                    .then_some(held.node.as_str())
            });
            if !row.address_only
                && let Some(holder) = holder
                && holder != node
            {
                refused.push(RefusedRow {
                    name: row.name,
                    reason: format!(
                        "another node ({holder}) holds this name; the first publisher \
                         keeps it"
                    ),
                });
                continue;
            }
            if let Some(address) = row.address
                && !is_host_answerable(address)
            {
                refused.push(RefusedRow {
                    name: row.name,
                    reason: format!(
                        "the address {address} is outside the host-answerable range \
                         (the reserved local range or the host loopback)"
                    ),
                });
                continue;
            }
            // The claim is the node's, never the box's, so the box's end frees nothing.
            if row.node_address {
                let claimed = match row.address {
                    Some(address) if in_box_range(address) => {
                        self.book().claim_node_address(node, address)
                    }
                    _ => {
                        let (first, last) = switch::box_loopback_interior();
                        Err(format!(
                            "a host-address box's row must carry its node's address in the \
                             box address range {first}-{last}"
                        ))
                    }
                };
                match claimed {
                    Ok(()) => accepted.push(row),
                    Err(reason) => refused.push(RefusedRow {
                        name: row.name,
                        reason,
                    }),
                }
                continue;
            }
            // One inside the box range that no other node holds is recorded as this node's. Any
            // other address of the reserved range is never a box's.
            if let Some(address) = row.address
                && address != Ipv4Addr::LOCALHOST
            {
                if !in_box_range(address) {
                    let (first, last) = switch::box_loopback_interior();
                    refused.push(RefusedRow {
                        name: row.name,
                        reason: format!(
                            "the address {address} is outside the box address range \
                             {first}-{last} the answerer hands out"
                        ),
                    });
                    continue;
                }
                if let Some((_, first)) = claimed
                    .iter()
                    .find(|(held, held_name)| *held == address && *held_name != name)
                {
                    refused.push(RefusedRow {
                        reason: format!(
                            "this publish's box {first} already carries the address \
                             {address}; the answerer hands each box its own"
                        ),
                        name: row.name,
                    });
                    continue;
                }
                if let Err(reason) = self.book().claim(node, &name, address) {
                    refused.push(RefusedRow {
                        name: row.name,
                        reason,
                    });
                    continue;
                }
                claimed.push((address, name));
            }
            accepted.push(row);
        }
        let outcome = PublishOutcome {
            held: accepted,
            refused,
        };
        held.insert(
            connection,
            NodeRows {
                node: node.to_string(),
                rows: outcome.held.clone(),
            },
        );
        outcome
    }

    /// The node's box addresses go with its last connection. Its re-publish on reconnect claims
    /// them back.
    fn remove(&self, connection: u64) -> Option<NodeRows> {
        let mut rows = self.rows.lock().expect(
            "the registered tables' lock is never held across a panic, so it cannot \
             be poisoned",
        );
        let removed = rows.remove(&connection);
        if let Some(gone) = &removed
            && !rows.values().any(|held| held.node == gone.node)
        {
            self.book().release_node(&gone.node);
        }
        removed
    }

    fn book(&self) -> std::sync::MutexGuard<'_, AddressBook> {
        self.book
            .lock()
            .expect("the address book's lock is never held across a panic")
    }

    fn allocate(&self, node: &str, name: &str, keep: Option<Ipv4Addr>) -> Result<Ipv4Addr, String> {
        self.book().allocate_keeping(node, name, keep)
    }

    fn release_address(&self, node: &str, name: &str) -> Option<Ipv4Addr> {
        self.book().release(node, name)
    }

    /// Records the hosting node's own rows' addresses, so the interim never hands them to another
    /// node.
    fn claim_own(&self, node: &str, rows: &[RegisteredRow]) {
        let mut book = self.book();
        for row in rows {
            if row.node_address
                && let Some(address) = row.address
                && in_box_range(address)
            {
                let _ = book.claim_node_address(node, address);
            } else if let Some(address) = row.address
                && in_box_range(address)
            {
                let _ = book.claim(node, &canonical(&row.name), address);
            }
        }
    }

    /// The rows are in connection order, the earlier connection being the earlier writer that the
    /// clash rule keeps. The connection rides along so a refused row's log can name both sources.
    fn rows(&self) -> Vec<(u64, RegisteredRow)> {
        self.rows
            .lock()
            .expect(
                "the registered tables' lock is never held across a panic, so it cannot \
                 be poisoned",
            )
            .iter()
            .flat_map(|(connection, held)| held.rows.iter().map(|row| (*connection, row.clone())))
            .collect()
    }

    /// The service's node row is live while some node is connected.
    fn is_empty(&self) -> bool {
        self.rows
            .lock()
            .expect(
                "the registered tables' lock is never held across a panic, so it cannot \
                 be poisoned",
            )
            .is_empty()
    }

    /// Holds `rows` unvalidated, so the fold's answer-time gates are exercised even against a
    /// publish-time gate that let a row through.
    #[cfg(test)]
    fn install(&self, connection: u64, rows: Vec<RegisteredRow>) {
        self.rows
            .lock()
            .expect(
                "the registered tables' lock is never held across a panic, so it cannot \
                 be poisoned",
            )
            .insert(
                connection,
                NodeRows {
                    node: "a test node".to_string(),
                    rows,
                },
            );
    }
}

struct HostAnswerer {
    /// Empty for the installed service, which answers only what nodes publish.
    own: BoxRegistry,
    registered: Arc<RegisteredTables>,
    soa: Record,
    /// The installed service holds the node's shared name itself, because every node excludes it
    /// from its publishes. The interim holder does not, its own table holds its own node row.
    holds_node_row: bool,
    /// One warn per clash, not one per lookup. A clash that clears is warnable again if it returns.
    warned: Mutex<BTreeSet<String>>,
}

impl HostAnswerer {
    fn new(own: BoxRegistry, registered: Arc<RegisteredTables>) -> Self {
        Self {
            own,
            registered,
            soa: zone_soa(),
            holds_node_row: false,
            warned: Mutex::new(BTreeSet::new()),
        }
    }

    fn for_service(registered: Arc<RegisteredTables>) -> Self {
        Self {
            own: BoxRegistry::new(switch::DEFAULT_SUBNET),
            registered,
            soa: zone_soa(),
            holds_node_row: true,
            warned: Mutex::new(BTreeSet::new()),
        }
    }

    /// Returns `None` to send nothing, for a source that did not originate on this machine and for
    /// a datagram that is a response rather than a query, since answering one starts a reflection
    /// loop.
    fn respond(&self, peer: SocketAddr, datagram: &[u8]) -> Option<Vec<u8>> {
        let request = match Message::from_vec(datagram) {
            Ok(request) => request,
            Err(error) => {
                tracing::debug!(
                    component = COMPONENT,
                    %peer,
                    %error,
                    "dropping an unparseable box-zone datagram"
                );
                return None;
            }
        };
        if request.metadata.message_type != MessageType::Query {
            return None;
        }
        let query = request.queries.first().cloned()?;
        let qname = query.name().clone();
        let qtype = query.query_type();
        let asked = qname.to_lowercase().to_string();
        let asked = asked.strip_suffix('.').unwrap_or(&asked);

        let lookup = zone_answer::Lookup {
            name: asked.to_string(),
            record: if qtype == RecordType::A {
                zone_answer::RecordType::A
            } else {
                zone_answer::RecordType::Other
            },
            origin: origin_for(peer),
        };
        let view = self.zone_view();
        match zone_answer::decide(&lookup, &view) {
            zone_answer::Verdict::Silent => {
                tracing::warn!(
                    component = COMPONENT,
                    %peer,
                    name = asked,
                    query_type = ?qtype,
                    "refused an off-host box-zone lookup; the zone answers only this machine"
                );
                None
            }
            // After `Silent`, so an off-host datagram gets silence whatever it carried.
            _ if request.metadata.op_code != OpCode::Query => {
                let reply = Message::error_msg(
                    request.metadata.id,
                    request.metadata.op_code,
                    ResponseCode::NotImp,
                );
                tracing::debug!(
                    component = COMPONENT,
                    name = asked,
                    query_type = ?qtype,
                    answer = "notimp",
                    "answered a box-zone lookup"
                );
                reply.to_vec().ok()
            }
            zone_answer::Verdict::Refused => {
                let reply = self.reply(&request, query, ResponseCode::Refused, None, false);
                tracing::debug!(
                    component = COMPONENT,
                    name = asked,
                    query_type = ?qtype,
                    answer = "refused",
                    "answered an out-of-zone lookup"
                );
                reply
            }
            zone_answer::Verdict::Nodata => {
                let reply = self.reply(&request, query, ResponseCode::NoError, None, true);
                tracing::debug!(
                    component = COMPONENT,
                    name = asked,
                    query_type = ?qtype,
                    answer = "nodata",
                    "answered a box-zone lookup"
                );
                reply
            }
            zone_answer::Verdict::Nxdomain => {
                let reply = self.reply(&request, query, ResponseCode::NXDomain, None, true);
                tracing::debug!(
                    component = COMPONENT,
                    name = asked,
                    query_type = ?qtype,
                    answer = "nxdomain",
                    "answered a box-zone lookup"
                );
                reply
            }
            zone_answer::Verdict::Address(address) => {
                let record =
                    Record::from_rdata(qname, zone_answer::ANSWER_TTL_SECS, RData::A(A(address)));
                let reply = self.reply(&request, query, ResponseCode::NoError, Some(record), true);
                tracing::debug!(
                    component = COMPONENT,
                    name = asked,
                    query_type = ?qtype,
                    answer = "a",
                    "answered a box-zone lookup"
                );
                reply
            }
        }
    }

    /// The own table is filed first, so a name both tables hold is answered by this host's own row.
    /// The host's own name follows, then the registered rows with their address re-gated, so no
    /// registration can put an address in the zone the host may not be told.
    ///
    /// A name two sources both hold is folded once. The first writer keeps it and the later one is
    /// refused, so the answer never depends on which row arrived last. [`ZoneView::hold`] replaces,
    /// which suits rows a builder owns but not rows from daemons this one does not control. Each
    /// refusal is logged once per clash at warn, naming both sources.
    fn zone_view(&self) -> ZoneView {
        let mut view = own_zone_view(&self.own);
        // The source each folded name came from, for the clash warn.
        let mut held: BTreeMap<String, String> = view
            .rows()
            .map(|(name, _)| (name.to_string(), OWN_TABLE.to_string()))
            .collect();
        // The host's own name is held by the answerer itself. Held after the own table, so a box
        // named `host` cannot take it, and before the fold, so no registration can.
        held.insert(HOST_NAME.to_string(), HOST_ROW.to_string());
        view.hold(
            HOST_NAME,
            ZoneRow {
                address: Some(Ipv4Addr::LOCALHOST),
                live: true,
            },
        );
        // The installed service holds the node's shared name itself, because every node excludes it
        // from its publishes. It is live while any node is connected.
        if self.holds_node_row {
            let node_name = crate::box_registry::node_zone_name();
            held.insert(node_name.clone(), THE_SERVICE_NODE_ROW.to_string());
            view.hold(
                node_name,
                ZoneRow {
                    address: Some(Ipv4Addr::LOCALHOST),
                    live: !self.registered.is_empty(),
                },
            );
        }
        let mut refused: BTreeSet<String> = BTreeSet::new();
        for (connection, row) in self.registered.rows() {
            if row.address_only {
                continue;
            }
            let name = canonical(&row.name);
            if let Some(kept_by) = held.get(&name) {
                refused.insert(name.clone());
                // One warn per standing clash, not one per lookup. `insert` is true only on the
                // first pass that sees the clash.
                if self
                    .warned
                    .lock()
                    .expect(
                        "the clash set's lock is never held across a panic, so it cannot \
                         be poisoned",
                    )
                    .insert(name.clone())
                {
                    tracing::warn!(
                        component = COMPONENT,
                        name = %name,
                        kept_by = %kept_by,
                        refused = %registration(connection),
                        "refused a registered zone row for a name another source holds; \
                         the first writer keeps the name, the later one answers nothing \
                         here"
                    );
                }
                continue;
            }
            held.insert(name.clone(), registration(connection));
            view.hold(
                name,
                ZoneRow {
                    address: row.address.filter(|address| is_host_answerable(*address)),
                    live: row.live,
                },
            );
        }
        self.warned
            .lock()
            .expect(
                "the clash set's lock is never held across a panic, so it cannot \
                 be poisoned",
            )
            .retain(|name| refused.contains(name));
        view
    }

    /// The envelope every verdict's reply shares. An authoritative reply with no answer record
    /// carries the zone's SOA in the authority section, which the host resolver needs to cache the
    /// negative. REFUSED is not authoritative, so it never cites our SOA over someone else's
    /// namespace.
    fn reply(
        &self,
        request: &Message,
        query: hickory_proto::op::Query,
        rcode: ResponseCode,
        answer: Option<Record>,
        authoritative: bool,
    ) -> Option<Vec<u8>> {
        let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
        reply.metadata = Metadata::response_from_request(&request.metadata);
        reply.metadata.authoritative = authoritative;
        reply.metadata.response_code = rcode;
        reply.add_query(query);
        if let Some(record) = answer {
            reply.add_answer(record);
        }
        if authoritative && reply.answers.is_empty() {
            reply.add_authority(self.soa.clone());
        }
        reply.to_vec().ok()
    }
}

const OWN_TABLE: &str = "this host's own table";

/// The host's own name, held by the answerer itself at the host loopback. Public so the CLI's
/// liveness query asks for the name this answerer holds.
pub const HOST_NAME: &str = zone_answer::HOST_ROW_NAME;

const HOST_ROW: &str = "the host's own row";

const THE_SERVICE_NODE_ROW: &str = "the service's own node row";

fn registration(connection: u64) -> String {
    format!("zone registration {connection}")
}

/// Lower-case with no root dot, as the shared decision normalizes, so no registrant can slip a case
/// variant of a held name past the clash rule.
fn canonical(name: &str) -> String {
    let lowered = name.to_ascii_lowercase();
    lowered.strip_suffix('.').unwrap_or(&lowered).to_string()
}

/// The source is checked per datagram even though the listener binds loopback, so a misbound
/// socket never serves the zone to the network.
fn origin_for(peer: SocketAddr) -> zone_answer::Origin {
    let on_machine = match peer.ip() {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback(),
    };
    if on_machine {
        zone_answer::Origin::OnMachine
    } else {
        zone_answer::Origin::OffMachine
    }
}

/// Every field but `minimum` is inert because the zone has no secondaries. All carry the shared
/// TTL ceiling so no number the answerer emits exceeds it. RFC 2308's negative TTL is this
/// record's TTL capped by its `minimum`.
fn zone_soa() -> Record {
    let apex =
        Name::from_utf8(format!("{}.", zone_answer::ZONE_APEX)).expect("the zone apex parses");
    let mname =
        Name::from_utf8(format!("ns.{}.", zone_answer::ZONE_APEX)).expect("the SOA mname parses");
    let rname = Name::from_utf8(format!("hostmaster.{}.", zone_answer::ZONE_APEX))
        .expect("the SOA rname parses");
    // `SOA` is `#[non_exhaustive]`, so the constructor is the only way in.
    let soa = SOA::new(
        mname,
        rname,
        1,
        zone_answer::ANSWER_TTL_SECS as i32,
        zone_answer::ANSWER_TTL_SECS as i32,
        zone_answer::ANSWER_TTL_SECS as i32,
        zone_answer::ANSWER_TTL_SECS,
    );
    Record::from_rdata(apex, zone_answer::ANSWER_TTL_SECS, RData::SOA(soa))
}

/// Resumes across read timeouts, keeping the bytes read so far in `partial`, so a caller that
/// polls between timeout slices never loses a line the timeout split. A close before any byte
/// reads as no request. A line past [`MAX_REQUEST_LINE`] is an error.
#[expect(
    clippy::indexing_slicing,
    reason = "cut at `read`, the byte count `read()` reported, or at `newline`, an index `position` found inside `buf[..read]`"
)]
fn read_line_resumable(
    stream: &mut UnixStream,
    partial: &mut Vec<u8>,
) -> io::Result<Option<String>> {
    if let Some(newline) = partial.iter().position(|byte| *byte == b'\n') {
        let line: Vec<u8> = partial.drain(..newline).collect();
        partial.remove(0);
        return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
    }
    let mut buf = [0u8; 1024];
    loop {
        let read = stream.read(&mut buf)?;
        if read == 0 {
            return if partial.is_empty() {
                Ok(None)
            } else {
                // A peer that died mid-write: hand back what arrived, not a hang until a timeout.
                Ok(Some(String::from_utf8_lossy(partial).into_owned()))
            };
        }
        if let Some(newline) = buf[..read].iter().position(|byte| *byte == b'\n') {
            partial.extend_from_slice(&buf[..newline]);
            let line = std::mem::take(partial);
            return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
        }
        partial.extend_from_slice(&buf[..read]);
        if partial.len() > MAX_REQUEST_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("channel line exceeded {MAX_REQUEST_LINE} bytes without a newline"),
            ));
        }
    }
}

/// The hello is read only so the reply is not written into a connection the peer is still writing
/// to, never to act on it.
const FOREIGN_PEER_HELLO_WAIT: Duration = Duration::from_secs(1);

/// The service is one operator's, so another operator's daemons are turned away with a one-line
/// reason. The hello is drained on a thread of its own, so a peer that never writes cannot stall
/// the accept loop.
fn refuse_foreign_peer(mut stream: UnixStream, peer_uid: u32, service_uid: u32) {
    // The refusals in flight are capped, so no peer can grow the service's threads or fds by
    // connecting. Past the cap a foreign peer is closed bare.
    if FOREIGN_REFUSALS_IN_FLIGHT.fetch_add(1, Ordering::SeqCst) >= FOREIGN_REFUSALS_MAX {
        FOREIGN_REFUSALS_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("minvmd-zone-refuse".to_string())
        .spawn(move || {
            let _in_flight = RefusalSlot;
            let _ = stream.set_read_timeout(Some(FOREIGN_PEER_HELLO_WAIT));
            let _ = read_reply_line(&mut stream);
            let reply = RegistrationReply::refused(format!(
                "the host answerer service serves uid {service_uid}; this operator \
                 (uid {peer_uid}) is refused: multi-operator hosts are not supported"
            ));
            if let Err(error) = write_reply(&mut stream, &reply) {
                tracing::debug!(component = COMPONENT, %error, "foreign peer refusal failed");
            }
        });
    if let Err(error) = spawned {
        // The closure never ran, so its slot is released here.
        FOREIGN_REFUSALS_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
        tracing::debug!(component = COMPONENT, %error, "could not answer a foreign peer");
    }
}

const FOREIGN_REFUSALS_MAX: usize = 4;

/// Warns per second written for foreign peers. The refusals themselves are never limited.
const FOREIGN_WARN_RATE_PER_SECOND: usize = 4;

const FOREIGN_WARN_WINDOW: Duration = Duration::from_secs(1);

static FOREIGN_REFUSALS_IN_FLIGHT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct RefusalSlot;

impl Drop for RefusalSlot {
    fn drop(&mut self) {
        FOREIGN_REFUSALS_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A reply is a single write on the other side, so a fresh buffer per read is all it needs.
fn read_reply_line(stream: &mut UnixStream) -> io::Result<Option<String>> {
    let mut partial = Vec::new();
    read_line_resumable(stream, &mut partial)
}

fn parse_hello(line: &str) -> Result<Hello, String> {
    serde_json_lenient::from_str(line).map_err(|error| error.to_string())
}

fn parse_node_line(line: &str) -> Result<NodeLine, String> {
    serde_json_lenient::from_str(line).map_err(|error| error.to_string())
}

/// Every message on the channel is a single line, so a read on the other side answers a whole
/// message per call.
fn write_line<T: ?Sized + Serialize>(stream: &mut UnixStream, message: &T) -> io::Result<()> {
    let mut line = serde_json_lenient::to_string(message).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("channel line did not serialize: {error}"),
        )
    })?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()
}

fn write_reply(stream: &mut UnixStream, reply: &RegistrationReply) -> io::Result<()> {
    write_line(stream, reply)
}

/// The kernel's answer for who holds the other end of `stream`. The credential is decided at
/// connect time, so nothing the peer writes can influence it.
#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `size_of::<ucred>()` bytes into
    // `cred`, whose length is passed alongside it; the fd is the stream's
    // own and stays valid for the borrow's life.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(cred.uid)
}

/// `LOCAL_PEERCRED` is the BSD and macOS spelling of `SO_PEERCRED`.
#[cfg(not(target_os = "linux"))]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = libc::xucred {
        cr_version: 0,
        cr_uid: 0,
        cr_ngroups: 0,
        cr_groups: [0; 16],
    };
    let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `size_of::<xucred>()` bytes into
    // `cred`, whose length is passed alongside it; the fd is the stream's
    // own and stays valid for the borrow's life.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(cred.cr_uid)
}

/// The host's own name and the node's shared one, and for the interim holder every name its own
/// table holds. Computed per publish, so a table that changed between publishes is honoured.
fn reserved_names(own: Option<&Arc<BoxRegistry>>) -> Vec<String> {
    let mut reserved = vec![HOST_NAME.to_string(), crate::box_registry::node_zone_name()];
    if let Some(own) = own {
        reserved.extend(own.zone_view().rows().map(|(name, _)| name.to_string()));
    }
    reserved
}

/// The bind happens on the calling thread so its failure surfaces where the answerer is started.
/// The socket gets the bridge socket's posture (path-length check, 0700 parent dir, stale socket
/// removed, 0600 on the socket), so only the same user may connect. The uid gate ([`peer_uid`]) is
/// the wire's own check.
fn hold_channel(
    sock: &Path,
    registered: Arc<RegisteredTables>,
    own: Option<Arc<BoxRegistry>>,
    expected_uid: u32,
) -> io::Result<Arc<AtomicBool>> {
    crate::sock::check_uds_path_len(sock)?;
    prepare_interim_dir(sock)?;
    crate::sock::remove_stale_socket(sock)?;
    let listener = UnixListener::bind(sock)?;
    crate::sock::enforce_socket_permissions(sock)?;
    // Serves until a release sets the returned flag, or the daemon exits.
    let stop = Arc::new(AtomicBool::new(false));
    let serving = Arc::clone(&stop);
    std::thread::Builder::new()
        .name("minvmd-zone-channel".to_string())
        .spawn(move || {
            serve_channel(
                listener,
                registered,
                expected_uid,
                own,
                DAEMON_HOLDER,
                serving,
            );
        })
        .map(|_| stop)
}

/// One thread per connection. `expected_uid` is the operator's uid, whichever user the unit runs
/// the service as. `holder` is how a hello's ack names this answerer.
fn serve_channel(
    listener: UnixListener,
    registered: Arc<RegisteredTables>,
    expected_uid: u32,
    own: Option<Arc<BoxRegistry>>,
    holder: &'static str,
    stop: Arc<AtomicBool>,
) {
    // The accept loop is a poll, not a blocking accept, so a stop is
    // honoured within one slice however idle the channel is.
    if let Err(error) = listener.set_nonblocking(true) {
        tracing::warn!(
            component = COMPONENT,
            %error,
            "could not put the answerer channel into poll mode; no node's rows can \
             be held here"
        );
        return;
    }
    let mut next: u64 = 0;
    // Foreign-uid warns written inside the current window, so a connect storm is capped while
    // every peer is still refused.
    let mut foreign_warns: std::collections::VecDeque<Instant> = Default::default();
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                // On macOS (and the BSDs) an accepted socket inherits the
                // listener's O_NONBLOCK, so the hello's bounded read would
                // answer WouldBlock at once whenever the node's hello had
                // not arrived yet, and the connection would be dropped
                // unanswered. The connection's reads are bounded by their
                // own timeouts, so it is put back in blocking mode first.
                if let Err(error) = stream.set_nonblocking(false) {
                    tracing::warn!(
                        component = COMPONENT,
                        %error,
                        "could not put a channel connection into blocking mode; \
                         dropped the connection"
                    );
                    continue;
                }
                // The uid gate runs before any byte of the peer is read. The refusal is a
                // rate-limited warn naming the uid.
                match peer_uid(&stream) {
                    Ok(uid) if uid == expected_uid => {
                        let connection = next;
                        next += 1;
                        let registered = Arc::clone(&registered);
                        let own = own.clone();
                        let stop = Arc::clone(&stop);
                        let spawned = std::thread::Builder::new()
                            .name("minvmd-zone-publish".to_string())
                            .spawn(move || {
                                serve_registration(
                                    connection, stream, registered, own, holder, stop,
                                )
                            });
                        if let Err(error) = spawned {
                            tracing::warn!(
                                component = COMPONENT,
                                %error,
                                "could not serve a node's publishes; that node's names \
                                 will not answer here"
                            );
                        }
                    }
                    Ok(uid) => {
                        // The warn is rate-limited; the refusal never is.
                        let now = Instant::now();
                        while foreign_warns
                            .front()
                            .is_some_and(|at| now.duration_since(*at) >= FOREIGN_WARN_WINDOW)
                        {
                            foreign_warns.pop_front();
                        }
                        if foreign_warns.len() < FOREIGN_WARN_RATE_PER_SECOND {
                            tracing::warn!(
                                component = COMPONENT,
                                peer_uid = uid,
                                service_uid = expected_uid,
                                "refused an answerer channel connection from a foreign uid; \
                                 only the uid this answerer serves may publish rows"
                            );
                            foreign_warns.push_back(now);
                        }
                        refuse_foreign_peer(stream, uid, expected_uid);
                    }
                    Err(error) => {
                        // A dropped connect loses that node's publishes
                        // until it reconnects, so the drop is a warn.
                        tracing::warn!(
                            component = COMPONENT,
                            %error,
                            "could not read a channel peer's uid; dropped the connection"
                        );
                    }
                }
            }
            Err(error) => {
                // A poll slice with no connection in it is the idle loop's
                // own shape, not a failure worth a line at any level.
                if error.kind() != io::ErrorKind::WouldBlock {
                    tracing::debug!(
                        component = COMPONENT,
                        %error,
                        "answerer channel accept failed"
                    );
                }
                std::thread::sleep(CONNECTION_POLL);
            }
        }
    }
}

/// The hello is bounded because a connection that never speaks is a stray connect. The reads
/// between publishes are polls that resume across timeouts, so a harness can retire the loop
/// without stranding a thread per connection. A node's exit is the read's EOF.
fn serve_registration(
    connection: u64,
    mut stream: UnixStream,
    registered: Arc<RegisteredTables>,
    own: Option<Arc<BoxRegistry>>,
    holder: &'static str,
    stop: Arc<AtomicBool>,
) {
    if let Err(error) = stream.set_read_timeout(Some(HELLO_READ_TIMEOUT)) {
        tracing::debug!(
            component = COMPONENT,
            %error,
            "a channel connection could not set its read bound"
        );
        return;
    }
    let hello = match read_reply_line(&mut stream) {
        Ok(Some(line)) => line,
        Ok(None) => return,
        Err(error) => {
            tracing::debug!(
                component = COMPONENT,
                %error,
                "a channel connection went before it said hello"
            );
            return;
        }
    };
    // A node on a different release of the wire is refused outright, so the error surfaces at the
    // node and the CLI's step probe re-runs the privileged install.
    let node = match parse_hello(&hello) {
        Ok(hello) if hello.version == CHANNEL_PROTOCOL_VERSION => hello.node,
        Ok(hello) => {
            let reply = RegistrationReply::refused(protocol_refusal(
                CHANNEL_PROTOCOL_VERSION,
                hello.version,
            ));
            if let Err(error) = write_reply(&mut stream, &reply) {
                tracing::debug!(component = COMPONENT, %error, "channel hello reply failed");
            }
            tracing::warn!(
                component = COMPONENT,
                node = %hello.node,
                said = hello.version,
                speaks = CHANNEL_PROTOCOL_VERSION,
                "refused a node speaking a different answerer channel protocol; \
                 re-running the privileged step re-installs the answerer it speaks"
            );
            return;
        }
        Err(error) => {
            let reply = RegistrationReply::refused(error);
            if let Err(error) = write_reply(&mut stream, &reply) {
                tracing::debug!(component = COMPONENT, %error, "channel hello reply failed");
            }
            return;
        }
    };
    if let Err(error) = write_reply(&mut stream, &RegistrationReply::hello(holder)) {
        tracing::debug!(component = COMPONENT, %error, "channel hello reply failed");
        return;
    }
    tracing::info!(
        component = COMPONENT,
        node = %node,
        "a node connected to the zone answerer channel"
    );
    let mut partial = Vec::new();
    if let Err(error) = stream.set_read_timeout(Some(CONNECTION_POLL)) {
        tracing::debug!(
            component = COMPONENT,
            %error,
            "a channel connection could not arm its poll"
        );
        return;
    }
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        match read_line_resumable(&mut stream, &mut partial) {
            Ok(Some(line)) => {
                if !accept_publish(
                    &mut stream,
                    connection,
                    &node,
                    &line,
                    &registered,
                    own.as_ref(),
                ) {
                    break;
                }
            }
            // The node's end withdraws all its rows. A stopped loop retires them the same way.
            Ok(None) => break,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(error) => {
                tracing::debug!(
                    component = COMPONENT,
                    %error,
                    "a channel connection's read failed"
                );
                break;
            }
        }
    }
    let withdrawn = registered.remove(connection);
    tracing::info!(
        component = COMPONENT,
        node = %node,
        rows = withdrawn
            .map(|held| held
                .rows
                .iter()
                .map(|row| row.name.as_str())
                .collect::<Vec<_>>()
                .join(", "))
            .unwrap_or_default(),
        "a node disconnected from the zone answerer channel; its rows answer \
         here no more"
    );
}

/// Returns whether the connection may carry on. A line that does not parse ends it and its rows
/// go. A publish with some rows refused keeps the rest.
fn accept_publish(
    stream: &mut UnixStream,
    connection: u64,
    node: &str,
    line: &str,
    registered: &RegisteredTables,
    own: Option<&Arc<BoxRegistry>>,
) -> bool {
    let publish = match parse_node_line(line) {
        Ok(NodeLine::Publish(publish)) => Ok(publish),
        Ok(NodeLine::Allocate(request)) => {
            let reply =
                match registered.allocate(node, &box_zone_name(&request.allocate), request.keep) {
                    Ok(address) => {
                        tracing::info!(
                            component = COMPONENT,
                            node = %node,
                            name = %request.allocate,
                            %address,
                            "handed a box its published address"
                        );
                        RegistrationReply::allocated(address)
                    }
                    Err(reason) => {
                        tracing::warn!(
                            component = COMPONENT,
                            node = %node,
                            name = %request.allocate,
                            %reason,
                            "could not hand a box a published address"
                        );
                        RegistrationReply::refused(reason)
                    }
                };
            return reply_or_end(stream, connection, registered, &reply);
        }
        Ok(NodeLine::Release(request)) => {
            if let Some(address) =
                registered.release_address(node, &box_zone_name(&request.release))
            {
                tracing::info!(
                    component = COMPONENT,
                    node = %node,
                    name = %request.release,
                    %address,
                    "released a gone box's published address"
                );
            }
            return reply_or_end(
                stream,
                connection,
                registered,
                &RegistrationReply::published(Vec::new()),
            );
        }
        Err(error) => Err(error),
    };
    let outcome = match publish {
        Ok(publish) => {
            let outcome =
                registered.install_validated(connection, node, publish.rows, &reserved_names(own));
            let held: Vec<&str> = outcome.held.iter().map(|row| row.name.as_str()).collect();
            if held.is_empty() {
                tracing::debug!(
                    component = COMPONENT,
                    node = %node,
                    "a node published no rows"
                );
            } else {
                tracing::info!(
                    component = COMPONENT,
                    node = %node,
                    rows = held.join(", "),
                    "a node published its zone rows to the answerer"
                );
            }
            for refused in &outcome.refused {
                tracing::warn!(
                    component = COMPONENT,
                    node = %node,
                    name = %refused.name,
                    reason = %refused.reason,
                    "refused a published zone row"
                );
            }
            outcome
        }
        Err(error) => {
            let outcome = write_reply(stream, &RegistrationReply::refused(error));
            if let Err(error) = outcome {
                tracing::debug!(component = COMPONENT, %error, "channel publish reply failed");
            }
            registered.remove(connection);
            return false;
        }
    };
    match write_reply(stream, &RegistrationReply::published(outcome.refused)) {
        Ok(()) => true,
        Err(error) => {
            tracing::debug!(component = COMPONENT, %error, "channel publish reply failed");
            registered.remove(connection);
            false
        }
    }
}

/// Writes `reply`, ending the connection (and retiring its rows) when the
/// write fails. Returns whether the connection may carry on.
fn reply_or_end(
    stream: &mut UnixStream,
    connection: u64,
    registered: &RegisteredTables,
    reply: &RegistrationReply,
) -> bool {
    match write_reply(stream, reply) {
        Ok(()) => true,
        Err(error) => {
            tracing::debug!(component = COMPONENT, %error, "channel reply failed");
            registered.remove(connection);
            false
        }
    }
}

/// Dropping this retires the rows, because the connection's end is the whole withdrawal.
struct Registration {
    stream: UnixStream,
}

struct Published {
    registration: Registration,
    holder: String,
    refused: Vec<RefusedRow>,
}

impl Registration {
    /// A publish that did not land is not held, so the error tells the caller to connect again.
    fn send(&mut self, rows: Vec<RegisteredRow>) -> io::Result<Vec<RefusedRow>> {
        let reply = self.request(&PublishRequest { rows })?;
        if !reply.ok {
            return Err(io::Error::new(
                // PermissionDenied, not ConnectionRefused, which is reserved for the connect itself,
                // the marker of a socket file with no listener behind it.
                io::ErrorKind::PermissionDenied,
                reply
                    .error
                    .unwrap_or_else(|| "the answerer refused the publish".to_string()),
            ));
        }
        Ok(reply.refused)
    }

    /// The outer error is the connection's (the caller reconnects), the inner one is the answerer's
    /// refusal.
    fn allocate(
        &mut self,
        name: &str,
        keep: Option<Ipv4Addr>,
    ) -> io::Result<Result<Ipv4Addr, String>> {
        let reply = self.request(&AllocateRequest {
            allocate: name.to_string(),
            keep,
        })?;
        Ok(if reply.ok {
            reply
                .address
                .ok_or_else(|| "the answerer acknowledged the request with no address".to_string())
        } else {
            Err(reply
                .error
                .unwrap_or_else(|| "the answerer refused the request".to_string()))
        })
    }

    fn release_address(&mut self, name: &str) -> io::Result<()> {
        self.request(&ReleaseAddressRequest {
            release: name.to_string(),
        })
        .map(|_| ())
    }

    fn request<T: Serialize>(&mut self, line: &T) -> io::Result<RegistrationReply> {
        let _ = self.stream.set_read_timeout(Some(CHANNEL_REPLY_TIMEOUT));
        write_line(&mut self.stream, line)?;
        let reply_line = read_reply_line(&mut self.stream)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the answerer closed the channel",
            )
        })?;
        serde_json_lenient::from_str(reply_line.trim()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the answerer's reply did not parse: {error}"),
            )
        })
    }

    /// Peeks one byte without consuming it, so a reply the next publish waits for is still its next
    /// read's. `MSG_DONTWAIT` returns at once however idle the stream is.
    fn answerer_alive(&self) -> io::Result<bool> {
        let mut probe = 0u8;
        // SAFETY: recv writes at most one byte into `probe`, whose length is
        // passed alongside it; the fd is the stream's own and stays valid
        // for the borrow's life. MSG_PEEK never consumes, MSG_DONTWAIT never
        // blocks.
        let seen = unsafe {
            libc::recv(
                self.stream.as_raw_fd(),
                std::ptr::addr_of_mut!(probe).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if seen < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock || error.kind() == io::ErrorKind::TimedOut
            {
                // Nothing waiting is how a live answerer with nothing to say looks.
                return Ok(true);
            }
            return Err(error);
        }
        // Zero bytes means the answerer's end closed (a restarted service or a gone interim
        // holder) and the rows this connection held went with it. Any buffered byte means the end
        // is still there.
        Ok(seen != 0)
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // Closing the connection is the whole withdrawal: the answerer
        // retires this publish's rows when its read ends.
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// The channel socket is owner-only, so a connect its mode refused means the host's DNS service is
/// another account's.
const FOREIGN_CHANNEL_CONNECT: &str = "the host's DNS service belongs to another \
     account; hosts with more than one operator are not supported";

/// The kind stays `PermissionDenied`, the kind the gate's refusal carries.
fn foreign_channel_connect(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        io::Error::new(io::ErrorKind::PermissionDenied, FOREIGN_CHANNEL_CONNECT)
    } else {
        error
    }
}

/// A connect is what starts a socket-activated answerer. A socket path that is absent and a connect
/// that is refused (a dead holder's socket file with no listener) mean the channel is nobody's,
/// and the acquisition loop hosts. Every other failure, such as a hello that gets no ack or gets
/// refused, surfaces and is never a reason to host.
fn connect_and_publish(sock: &Path, node: &str, rows: Vec<RegisteredRow>) -> io::Result<Published> {
    let mut registration = Registration {
        stream: UnixStream::connect(sock).map_err(foreign_channel_connect)?,
    };
    // The bound only has to cover the start of a socket-activated answerer, and one that does not
    // answer inside it is broken, not busy.
    let _ = registration
        .stream
        .set_read_timeout(Some(CHANNEL_REPLY_TIMEOUT));
    write_line(
        &mut registration.stream,
        &Hello {
            node: node.to_string(),
            version: CHANNEL_PROTOCOL_VERSION,
        },
    )?;
    let reply_line = read_reply_line(&mut registration.stream)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the answerer closed the channel before it answered the hello",
        )
    })?;
    let reply: RegistrationReply =
        serde_json_lenient::from_str(reply_line.trim()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the answerer's hello reply did not parse: {error}"),
            )
        })?;
    if !reply.ok {
        return Err(io::Error::new(
            // PermissionDenied, not ConnectionRefused: the answerer accepted the connect and
            // answered no, and ConnectionRefused stays the connect's own kind.
            io::ErrorKind::PermissionDenied,
            reply
                .error
                .unwrap_or_else(|| "the answerer refused the hello".to_string()),
        ));
    }
    let holder = reply.holder.unwrap_or_else(|| DAEMON_HOLDER.to_string());
    let refused = registration.send(rows)?;
    Ok(Published {
        registration,
        holder,
        refused,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostAddressAnswer {
    /// The box is running and the node's binds are mirrored at `0`.
    Address(Ipv4Addr),
    /// No attachment on the host holds the box as running.
    NotRunning,
    /// The node's binds are not mirrored at its reserved-range address.
    NotMirrored,
}

impl HostAddressAnswer {
    fn describe(self) -> String {
        match self {
            Self::Address(address) => format!("A {address}"),
            Self::NotRunning => {
                "NODATA: no attachment on the host holds the box as running".to_string()
            }
            Self::NotMirrored => {
                "NODATA: the node's binds are not mirrored at its reserved-range address"
                    .to_string()
            }
        }
    }
}

/// Keyed by canonical zone name. A held name a row also publishes is the row's, so it is not
/// here. A held name answers the node's address while the session the hold is for is a resident
/// `host_ip` box that the host's end of the attachment holds running
/// ([`BoxRegistry::admit_host_ip_box`]) and the node's binds are mirrored there
/// ([`crate::box_registry::NodeMirror::mirrored_address`]). Otherwise it answers NODATA, which
/// includes a hold that names no session.
fn host_address_answers(registry: &BoxRegistry) -> BTreeMap<String, HostAddressAnswer> {
    let running: BTreeSet<boxes::SessionId> = registry
        .table()
        .host_ip_boxes()
        .iter()
        .map(|rules| rules.session_id())
        .collect();
    let mirrored = registry.node_mirror().mirrored_address();
    let answers: BTreeMap<String, HostAddressAnswer> = registry
        .held_name_owners()
        .into_iter()
        .filter(|(name, _)| registry.row_by_name(name).is_none())
        .map(|(name, owner)| {
            let answer = match (
                owner.is_some_and(|owner| running.contains(&owner)),
                mirrored,
            ) {
                (false, _) => HostAddressAnswer::NotRunning,
                (true, None) => HostAddressAnswer::NotMirrored,
                (true, Some(address)) => HostAddressAnswer::Address(address),
            };
            (
                canonical(&format!("{name}.{}", zone_answer::ZONE_APEX)),
                answer,
            )
        })
        .collect();
    log_host_address_answer_changes(&answers);
    answers
}

/// The view is rebuilt for every lookup and publish, so a line per rebuild would bury the change.
/// Process-wide because a process runs one VM host daemon and so one node.
static HOST_ADDRESS_ANSWERS: std::sync::LazyLock<Mutex<BTreeMap<String, HostAddressAnswer>>> =
    std::sync::LazyLock::new(|| Mutex::new(BTreeMap::new()));

fn log_host_address_answer_changes(answers: &BTreeMap<String, HostAddressAnswer>) {
    let mut last = HOST_ADDRESS_ANSWERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (name, answer) in answers {
        if last.get(name) != Some(answer) {
            tracing::debug!(
                component = COMPONENT,
                name = %name,
                answer = %answer.describe(),
                "a host-address box's name answers anew"
            );
        }
    }
    for name in last.keys().filter(|name| !answers.contains_key(*name)) {
        tracing::debug!(
            component = COMPONENT,
            name = %name,
            "a host-address box's name is no longer held; it answers nothing"
        );
    }
    last.clone_from(answers);
}

/// `registry`'s zone view with each running host-address box's held name answering its node's
/// address.
pub(crate) fn own_zone_view(registry: &BoxRegistry) -> ZoneView {
    own_zone_view_with(registry, &host_address_answers(registry))
}

fn own_zone_view_with(
    registry: &BoxRegistry,
    host_address: &BTreeMap<String, HostAddressAnswer>,
) -> ZoneView {
    let mut view = registry.zone_view();
    for (name, answer) in host_address {
        if let HostAddressAnswer::Address(address) = answer {
            view.hold(
                name.clone(),
                ZoneRow {
                    address: Some(*address),
                    live: true,
                },
            );
        }
    }
    view
}

/// The view the holder's own answers come from, encoded for the publish wire, minus the node
/// namespace's row. Every VM host daemon's table holds that name (`minimald.min.internal`) and the
/// answerer answers it itself, so a second VM's publish of it would only be refused as a clash.
/// The host's own name is in no table's view.
///
/// The host's dormant creations (boxes whose rows were withdrawn but whose creations kept their
/// addresses, [`BoxRegistry::dormant_creation_rows`]) travel as address-only rows. Such a row
/// holds no name, so it never wins a name from another node's live box. Its address must stay
/// claimed in the holder's book, or a fresh book hands it to a new box and the dormant box can
/// never resume.
fn zone_rows(registry: &BoxRegistry) -> Vec<RegisteredRow> {
    let node = crate::box_registry::node_zone_name();
    let host_address = host_address_answers(registry);
    let mut rows: Vec<_> = own_zone_view_with(registry, &host_address)
        .rows()
        .filter(|(name, _)| **name != node)
        .map(|(name, row)| RegisteredRow {
            name: name.to_string(),
            address: row.address,
            live: row.live,
            address_only: false,
            node_address: matches!(
                host_address.get(&canonical(name)),
                Some(HostAddressAnswer::Address(_))
            ),
        })
        .collect();
    for (name, address) in registry.dormant_creation_rows() {
        if !in_box_range(address) {
            continue;
        }
        let row_name = canonical(&name);
        // A row that carries this address holds it already: a second claim
        // at it would put two boxes on one loopback address. A row of the
        // same name that carries an address holds the name's book entry.
        // A name hold with no address claims nothing, so it does not stop
        // the dormant creation's claim.
        if rows.iter().any(|row| {
            row.address == Some(address)
                || (row.address.is_some() && canonical(&row.name) == row_name)
        }) {
            continue;
        }
        rows.push(RegisteredRow {
            name,
            address: Some(address),
            live: false,
            address_only: true,
            node_address: false,
        });
    }
    rows
}

/// The answerer's state as the control socket's status read serves it, written by the acquisition
/// loop at every pass. It says where to look and who holds the port. Whether the answerer is live
/// at the named port is for the client's own A query for `host.min.internal` to prove, because
/// only a host fact the host's client reads itself is inside the escape boundary's trust. Before
/// the loop's first pass the state is [`ZoneAnswererStatus::Starting`], which prints nothing.
#[derive(Debug, Clone)]
pub struct AnswererStatus(Arc<AnswererShared>);

#[derive(Debug)]
struct AnswererShared {
    status: Mutex<ZoneAnswererStatus>,
    /// Whether the status is a verdict the status read may report. Until then the read reports
    /// `starting`, so a registration still in flight never reads as a failure.
    settled: AtomicBool,
    /// When the acquisition began its first publish: the start of the
    /// bound past which an error it surfaces settles the status.
    acquiring_since: Mutex<Option<Instant>>,
    hosting: AtomicBool,
    commands: Mutex<Option<std::sync::mpsc::Sender<HandoverCommand>>>,
}

#[derive(Debug)]
enum HandoverCommand {
    /// Stop the interim and free the port; wait for the service's channel.
    Release(std::sync::mpsc::Sender<ReleaseReply>),
    /// Re-bind the interim at once.
    Cancel(std::sync::mpsc::Sender<ReleaseReply>),
    /// Hand box `name` its published address, from whichever answerer this
    /// daemon reaches: its own book while it hosts the interim, the
    /// answerer's over the channel otherwise.
    Allocate {
        name: String,
        /// The address a resumed box was created at, kept while it is free.
        keep: Option<Ipv4Addr>,
        reply: std::sync::mpsc::Sender<Result<Ipv4Addr, String>>,
    },
    /// Release box `name`'s published address.
    ReleaseAddress { name: String },
}

fn refuse_command(command: HandoverCommand, why: &str) {
    match command {
        HandoverCommand::Release(reply) | HandoverCommand::Cancel(reply) => {
            let _ = reply.send(ReleaseReply::no_op(
                "the running VM is not answering box names itself",
            ));
        }
        HandoverCommand::Allocate { reply, .. } => {
            let _ = reply.send(Err(why.to_string()));
        }
        HandoverCommand::ReleaseAddress { .. } => {}
    }
}

/// Refuses every command that arrives while waiting `bound` for a table ping, so a registration
/// hears `why` at once rather than at its own timeout.
fn wait_refusing(
    pings: &std::sync::mpsc::Receiver<()>,
    commands: &Commands,
    bound: Duration,
    why: &str,
) {
    let deadline = Instant::now() + bound;
    loop {
        while let Ok(command) = commands.try_recv() {
            refuse_command(command, why);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        match pings.recv_timeout(remaining.min(CONNECTION_POLL)) {
            Ok(()) => return,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(remaining.min(CONNECTION_POLL));
            }
        }
    }
}

/// The acquisition's end of the command channel. Commands put back by a pass are read before any
/// command still in the channel, so no later request for the same box overtakes them.
struct Commands {
    channel: std::sync::mpsc::Receiver<HandoverCommand>,
    put_back: std::cell::RefCell<std::collections::VecDeque<HandoverCommand>>,
}

impl Commands {
    fn new(channel: std::sync::mpsc::Receiver<HandoverCommand>) -> Self {
        Self {
            channel,
            put_back: std::cell::RefCell::default(),
        }
    }

    /// Puts `taken` in front of every unread command, keeping its order.
    fn put_back(&self, taken: impl IntoIterator<Item = HandoverCommand>) {
        let mut put_back = self.put_back.borrow_mut();
        let taken: Vec<HandoverCommand> = taken.into_iter().collect();
        for command in taken.into_iter().rev() {
            put_back.push_front(command);
        }
    }

    fn take_put_back(&self) -> Option<HandoverCommand> {
        self.put_back.borrow_mut().pop_front()
    }

    fn try_recv(&self) -> Result<HandoverCommand, std::sync::mpsc::TryRecvError> {
        self.take_put_back()
            .map_or_else(|| self.channel.try_recv(), Ok)
    }

    fn recv(&self) -> Result<HandoverCommand, std::sync::mpsc::RecvError> {
        self.take_put_back().map_or_else(|| self.channel.recv(), Ok)
    }

    fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<HandoverCommand, std::sync::mpsc::RecvTimeoutError> {
        self.take_put_back()
            .map_or_else(|| self.channel.recv_timeout(timeout), Ok)
    }
}

/// Like [`wait_refusing`], but each box address request rechecks the hook port. If the port is
/// free, the request is put back and the wait ends so the next pass serves it first.
fn wait_refusing_held_port(
    pings: &std::sync::mpsc::Receiver<()>,
    commands: &Commands,
    port: u16,
    bound: Duration,
) {
    let deadline = Instant::now() + bound;
    loop {
        while let Ok(command) = commands.try_recv() {
            if !matches!(command, HandoverCommand::Allocate { .. }) {
                refuse_command(command, NO_ANSWERER);
                continue;
            }
            if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_err() {
                let holder = hook_port_holder(port);
                refuse_command(command, &channelless_holder_error(port, holder));
                continue;
            }
            commands.put_back([command]);
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        match pings.recv_timeout(remaining.min(CONNECTION_POLL)) {
            Ok(()) => return,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(remaining.min(CONNECTION_POLL));
            }
        }
    }
}

/// The pid and executable of the process holding UDP `127.0.0.1:port`, or `None` when this
/// process cannot see it (another user's process, no `lsof`).
fn hook_port_holder(port: u16) -> Option<(u32, String)> {
    #[cfg(target_os = "linux")]
    {
        let wanted = [
            format!("0100007F:{port:04X}"),
            format!("00000000:{port:04X}"),
        ];
        let table = std::fs::read_to_string("/proc/net/udp").ok()?;
        let inode = table.lines().skip(1).find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() > 9 && wanted.iter().any(|want| fields[1] == want))
                .then(|| fields[9].to_string())
        })?;
        let target = format!("socket:[{inode}]");
        for entry in std::fs::read_dir("/proc").ok()?.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            if fds.flatten().any(|fd| {
                std::fs::read_link(fd.path()).is_ok_and(|link| link.as_os_str() == target.as_str())
            }) {
                let exe = std::fs::read_link(entry.path().join("exe")).map_or_else(
                    |_| "an unreadable executable".to_string(),
                    |exe| exe.display().to_string(),
                );
                return Some((pid, exe));
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/lsof")
            .args(["-nP", "-t", &format!("-iUDP@127.0.0.1:{port}")])
            .output()
            .ok()?;
        let pid: u32 = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()?
            .trim()
            .parse()
            .ok()?;
        let comm = std::process::Command::new("/bin/ps")
            .args(["-o", "comm=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        let exe = String::from_utf8_lossy(&comm.stdout).trim().to_string();
        Some((
            pid,
            if exe.is_empty() {
                "an unnamed executable".to_string()
            } else {
                exe
            },
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = port;
        None
    }
}

/// The `providers/local-minimald<N>` directory whose `minimald.lock` the native daemon `pid` holds
/// open. `None` off Linux or when it holds no such lock.
fn native_host_dir(pid: u32) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .ok()?
            .flatten()
            .filter_map(|fd| std::fs::read_link(fd.path()).ok())
            .find_map(|file| {
                let dir = file.parent()?;
                (file.file_name()? == paths::MINIMALD_LOCK_FILE
                    && native_instance_of(dir).is_some())
                .then(|| dir.to_path_buf())
            })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

fn native_instance_of(dir: &Path) -> Option<u32> {
    if dir.parent()?.file_name()? != "providers" {
        return None;
    }
    let digits = dir.file_name()?.to_str()?.strip_prefix("local-minimald")?;
    let instance: u32 = digits.parse().ok()?;
    // `local-minimald01` and `+1` are no instance `min` lists.
    (instance.to_string() == digits).then_some(instance)
}

/// The `min` command that stops the native daemon with host directory `dir`. It adds
/// `--minimal-dir` unless the state directory is `default_state`, and returns `None` if the state
/// path is not a single shell word.
fn native_stop_command(dir: &Path, default_state: Option<&Path>) -> Option<String> {
    let instance = native_instance_of(dir)?;
    let state = dir.parent()?.parent()?;
    let same = |default: &Path| {
        default == state || std::fs::canonicalize(default).is_ok_and(|default| default == state)
    };
    if default_state.is_some_and(same) {
        return Some(format!("min host stop local{instance}"));
    }
    let state = state.to_str()?;
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"/._-+,:@%".contains(&byte);
    state
        .bytes()
        .all(plain)
        .then(|| format!("min --minimal-dir {state} host stop local{instance}"))
}

fn channelless_holder_error(port: u16, holder: Option<(u32, String)>) -> String {
    let stop = holder.as_ref().and_then(|(pid, _)| {
        let default_state = paths::try_minimal_state_dir();
        native_stop_command(
            &native_host_dir(*pid)?,
            default_state
                .as_ref()
                .map(|dir| dir.as_utf8_path().as_std_path()),
        )
    });
    holder_error(port, holder, stop.as_deref())
}

fn holder_error(port: u16, holder: Option<(u32, String)>, stop: Option<&str>) -> String {
    let native = holder.as_ref().is_some_and(|(_, exe)| {
        Path::new(exe)
            .file_name()
            .is_some_and(|name| name == "minimald")
    });
    let who = holder.map_or_else(
        || "a process this daemon cannot identify".to_string(),
        |(pid, exe)| format!("pid {pid} ({exe})"),
    );
    let in_use = format!("port 127.0.0.1:{port}, which box names are answered on, is in use by");
    match (native, stop) {
        (true, Some(stop)) => format!(
            "{in_use} a Minimal daemon running directly on this machine ({who}), so no box in \
             the VM can be given an address; run `{stop}` to stop that daemon and the boxes \
             running on it, then try again"
        ),
        (true, None) => format!(
            "{in_use} a Minimal daemon running directly on this machine ({who}), so no box in \
             the VM can be given an address; if `min host list` lists that daemon's host, run \
             `min host stop <host>` to stop that daemon and the boxes running on it, then try \
             again. A daemon that another user or another Minimal directory runs is not listed: \
             stop it from there"
        ),
        (false, _) => format!(
            "{in_use} {who}, so no box in the VM can be given an address; free the port, then \
             try again"
        ),
    }
}

const NO_ANSWERER: &str = "the running VM cannot reach Minimal's DNS service for box names, so \
                           this box cannot be given an address; run `min finalize-install --show` \
                           to check the service's setup, or see minvmd.log for the cause (`min \
                           dirs` shows where logs are kept)";

const OLDER_ANSWERER: &str = "Minimal's DNS service on this machine is from an older release \
                              and does not work with this version of Minimal, so this box cannot \
                              be given an address; run `min finalize-install` to replace the \
                              service, then start the box again";

/// Answerers from earlier releases send this text, so it must not change.
const PROTOCOL_REFUSAL_PREFIX: &str = "this answerer speaks channel protocol ";

fn protocol_refusal(speaks: u32, said: u32) -> String {
    format!("{PROTOCOL_REFUSAL_PREFIX}{speaks}; the node said {said}")
}

fn refusing_answerer_protocol(error: &io::Error) -> Option<u32> {
    if error.kind() != io::ErrorKind::PermissionDenied {
        return None;
    }
    let reason = error.to_string();
    let (speaks, _) = reason
        .strip_prefix(PROTOCOL_REFUSAL_PREFIX)?
        .split_once(';')?;
    speaks.parse().ok()
}

fn no_installed_answerer(error: &io::Error) -> &'static str {
    match refusing_answerer_protocol(error) {
        Some(speaks) if speaks < CHANNEL_PROTOCOL_VERSION => OLDER_ANSWERER,
        _ => NO_ANSWERER,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseReply {
    pub acted: bool,
    pub detail: String,
}

impl ReleaseReply {
    fn acted(detail: impl Into<String>) -> Self {
        Self {
            acted: true,
            detail: detail.into(),
        }
    }

    fn no_op(detail: impl Into<String>) -> Self {
        Self {
            acted: false,
            detail: detail.into(),
        }
    }
}

impl AnswererStatus {
    #[must_use]
    pub fn starting() -> Self {
        Self(Arc::new(AnswererShared {
            status: Mutex::new(ZoneAnswererStatus::Starting),
            settled: AtomicBool::new(false),
            acquiring_since: Mutex::new(None),
            hosting: AtomicBool::new(false),
            commands: Mutex::new(None),
        }))
    }

    #[must_use]
    pub fn get(&self) -> ZoneAnswererStatus {
        self.0
            .status
            .lock()
            .expect("the answerer status lock is never held across a panic")
            .clone()
    }

    pub(crate) fn set(&self, status: ZoneAnswererStatus) {
        let acknowledged = matches!(
            status,
            ZoneAnswererStatus::Holder { .. }
                | ZoneAnswererStatus::Registered { .. }
                | ZoneAnswererStatus::ManagerHeld { .. }
        );
        *self
            .0
            .status
            .lock()
            .expect("the answerer status lock is never held across a panic") = status;
        if acknowledged {
            self.settle();
        }
    }

    /// Lets `reported` return the state the loop last wrote without an acknowledged publish.
    pub(crate) fn settle(&self) {
        self.0.settled.store(true, Ordering::SeqCst);
    }

    fn begin_acquiring(&self) {
        *self
            .0
            .acquiring_since
            .lock()
            .expect("the answerer status lock is never held across a panic") = Some(Instant::now());
    }

    /// An error inside the bound can be a channel that is still starting. An error past it is
    /// final.
    fn settle_past_bound(&self) {
        let since = *self
            .0
            .acquiring_since
            .lock()
            .expect("the answerer status lock is never held across a panic");
        if since.is_none_or(|since| since.elapsed() >= HOLDER_CHANNEL_WAIT) {
            self.settle();
        }
    }

    /// `Starting` until the node's first publish is acknowledged or the acquisition gives up on it,
    /// then the state the loop last wrote. An activation that reads it while the registration is
    /// in flight is told nothing, never a failure.
    #[must_use]
    pub fn reported(&self) -> ZoneAnswererStatus {
        if self.0.settled.load(Ordering::SeqCst) {
            self.get()
        } else {
            ZoneAnswererStatus::Starting
        }
    }

    /// Whether this daemon hosts the interim answerer, or is in a release window it may re-bind
    /// from.
    fn set_hosting(&self, hosting: bool) {
        self.0.hosting.store(hosting, Ordering::SeqCst);
    }

    fn attach_commands(&self) -> std::sync::mpsc::Receiver<HandoverCommand> {
        let (sender, receiver) = std::sync::mpsc::channel();
        *self
            .0
            .commands
            .lock()
            .expect("the answerer command lock is never held across a panic") = Some(sender);
        receiver
    }

    /// Asks the acquisition to release its interim answerer. Answered once the port is free, or as
    /// a no-op by a daemon that hosts no interim.
    #[must_use]
    pub fn release(&self) -> ReleaseReply {
        self.ask(HandoverCommand::Release, "nothing to release")
    }

    #[must_use]
    pub fn release_cancel(&self) -> ReleaseReply {
        self.ask(HandoverCommand::Cancel, "nothing to re-bind")
    }

    /// Asks the machine's answerer for box `name`'s published address. Allocation is host-global
    /// and arbitrated by the answerer this daemon reaches, so co-resident nodes never self-assign.
    pub fn allocate(&self, name: &str) -> Result<Ipv4Addr, String> {
        self.allocate_keeping(name, None)
    }

    /// [`Self::allocate`] for a resumed box created at `keep`. The answerer hands `keep` back while
    /// no other box holds it, even where the host cannot bind the box range now, so a resume never
    /// moves the box.
    pub fn allocate_keeping(&self, name: &str, keep: Option<Ipv4Addr>) -> Result<Ipv4Addr, String> {
        let Some(sender) = self.sender() else {
            return Err(NO_ANSWERER.to_string());
        };
        let (reply_to, reply) = std::sync::mpsc::channel();
        if sender
            .send(HandoverCommand::Allocate {
                name: name.to_string(),
                keep,
                reply: reply_to,
            })
            .is_err()
        {
            return Err(NO_ANSWERER.to_string());
        }
        // Bounded past the handover window an allocation may wait out.
        reply
            .recv_timeout(RELEASE_WINDOW + RELEASE_REPLY_TIMEOUT)
            .unwrap_or_else(|_| {
                Err(
                    "Minimal's DNS service for box names did not give this box an address in \
                     time; try again"
                        .to_string(),
                )
            })
    }

    pub fn release_address(&self, name: &str) {
        if let Some(sender) = self.sender() {
            let _ = sender.send(HandoverCommand::ReleaseAddress {
                name: name.to_string(),
            });
        }
    }

    fn sender(&self) -> Option<std::sync::mpsc::Sender<HandoverCommand>> {
        self.0
            .commands
            .lock()
            .expect("the answerer command lock is never held across a panic")
            .clone()
    }

    /// A status whose allocations a test thread answers from its own book as node `node`, in place
    /// of the acquisition loop.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn allocating_for_tests(node: &str) -> Self {
        Self::allocating_for_tests_with(node, || None, |_, _| {})
    }

    /// [`Self::allocating_for_tests`] that asks `hold_reply` after each allocation and runs
    /// `on_release` with the box's name and the address it freed after each release. If
    /// `hold_reply` returns a gate, the reply is held until the gate opens (a send or a drop) while
    /// the book keeps serving.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn allocating_for_tests_with(
        node: &str,
        hold_reply: impl FnMut() -> Option<std::sync::mpsc::Receiver<()>> + Send + 'static,
        on_release: impl FnMut(&str, Option<Ipv4Addr>) + Send + 'static,
    ) -> Self {
        Self::allocating_for_tests_probed(node, hold_reply, on_release, || RangeProbe {
            bound: 1,
            probed: 1,
            first_failure: None,
        })
    }

    /// [`Self::allocating_for_tests_with`] whose book reads the box range with `range_probe`
    /// before each fresh address, so a test can stand in for a host that lacks the range aliases
    /// or gains them mid-test.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn allocating_for_tests_probed(
        node: &str,
        mut hold_reply: impl FnMut() -> Option<std::sync::mpsc::Receiver<()>> + Send + 'static,
        mut on_release: impl FnMut(&str, Option<Ipv4Addr>) + Send + 'static,
        mut range_probe: impl FnMut() -> RangeProbe + Send + 'static,
    ) -> Self {
        let status = Self::starting();
        let commands = status.attach_commands();
        let node = node.to_string();
        std::thread::spawn(move || {
            let mut book = AddressBook::default();
            while let Ok(command) = commands.recv() {
                match command {
                    HandoverCommand::Allocate { name, keep, reply } => {
                        let answer = book.allocate_keeping_at(
                            &node,
                            &box_zone_name(&name),
                            keep,
                            Instant::now(),
                            &mut range_probe,
                        );
                        match hold_reply() {
                            Some(gate) => {
                                std::thread::spawn(move || {
                                    let _ = gate.recv();
                                    let _ = reply.send(answer);
                                });
                            }
                            None => {
                                let _ = reply.send(answer);
                            }
                        }
                    }
                    HandoverCommand::ReleaseAddress { name } => {
                        let released = book.release(&node, &box_zone_name(&name));
                        on_release(&name, released);
                    }
                    other => refuse_command(other, NO_ANSWERER),
                }
            }
        });
        status
    }

    fn ask(
        &self,
        command: fn(std::sync::mpsc::Sender<ReleaseReply>) -> HandoverCommand,
        nothing: &str,
    ) -> ReleaseReply {
        if !self.0.hosting.load(Ordering::SeqCst) {
            return ReleaseReply::no_op(format!(
                "the running VM is not answering box names itself; {nothing}"
            ));
        }
        let sender = self
            .0
            .commands
            .lock()
            .expect("the answerer command lock is never held across a panic")
            .clone();
        let Some(sender) = sender else {
            return ReleaseReply::no_op(format!(
                "the running VM is not answering box names right now; {nothing}"
            ));
        };
        let (reply_to, reply) = std::sync::mpsc::channel();
        if sender.send(command(reply_to)).is_err() {
            return ReleaseReply::no_op(format!(
                "the running VM is not answering box names right now; {nothing}"
            ));
        }
        reply
            .recv_timeout(RELEASE_REPLY_TIMEOUT)
            .unwrap_or_else(|_| {
                ReleaseReply::no_op("the running VM did not answer the request in time")
            })
    }
}

/// Starts the host answerer thread for the daemon's lifetime. It publishes this table's zone rows
/// to the answerer that holds the port, and hosts one itself only when no channel socket exists
/// and the port is free. Each pass writes its resulting state to `status`.
///
/// # Errors
///
/// Returns the OS error when the thread cannot be spawned. An answerer held by someone else is the
/// normal multi-VM case and is not an error.
pub fn spawn(
    registry: BoxRegistry,
    port: u16,
    status: AnswererStatus,
) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("minvmd-zone-answerer".to_string())
        .spawn(move || acquire_loop(registry, port, status))
}

fn acquire_loop(registry: BoxRegistry, port: u16, status: AnswererStatus) {
    let paths = ChannelPaths {
        global: resolve_channel_sock(),
        interim: interim_channel_sock(),
        marker: resolve_install_marker(),
        release_window: RELEASE_WINDOW,
    };
    acquire(registry, port, &paths, &node_id(), &status);
}

/// Makes the directory of a test's interim channel mode 0700, as [`prepare_interim_dir`] requires.
#[cfg(test)]
fn private_test_dir(sock: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    if let Some(dir) = sock.parent() {
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
}

#[cfg(test)]
fn acquire_loop_at(registry: BoxRegistry, port: u16, channel: PathBuf, status: AnswererStatus) {
    private_test_dir(&channel);
    let paths = ChannelPaths {
        global: channel.with_file_name("no-global-channel.sock"),
        marker: channel.with_file_name("no-install-marker"),
        interim: channel,
        release_window: RELEASE_WINDOW,
    };
    acquire(registry, port, &paths, crate::state::vm_name(), &status);
}

#[cfg(test)]
fn acquire_loop_as(
    registry: BoxRegistry,
    port: u16,
    channel: PathBuf,
    node: &str,
    status: AnswererStatus,
) {
    private_test_dir(&channel);
    let paths = ChannelPaths {
        global: channel.with_file_name("no-global-channel.sock"),
        marker: channel.with_file_name("no-install-marker"),
        interim: channel,
        release_window: RELEASE_WINDOW,
    };
    acquire(registry, port, &paths, node, &status);
}

enum Wake {
    Table,
    Loss,
    Cadence,
    Command(HandoverCommand),
}

/// Waits for a table change ping, a command, the end of the held connection, or `bound`. The
/// connection is peeked, never read, so a reply the next publish waits for stays unread. std cannot
/// select on two blocking reads, so the peek runs once per slice, which notices a departed answerer
/// long before the next cadence.
fn wait_for_wake(
    pings: &mut std::sync::mpsc::Receiver<()>,
    commands: &Commands,
    held: Option<&Registration>,
    bound: Duration,
) -> Wake {
    let deadline = Instant::now() + bound;
    loop {
        if let Ok(command) = commands.try_recv() {
            return Wake::Command(command);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Wake::Cadence;
        }
        match pings.recv_timeout(remaining.min(CONNECTION_POLL)) {
            Ok(()) => return Wake::Table,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Wake::Cadence,
        }
        if let Some(held) = held
            && matches!(held.answerer_alive(), Ok(false) | Err(_))
        {
            return Wake::Loss;
        }
    }
}

/// Waits for the next wake after a publish landed. A lost connection is dropped and starts an
/// error episode, because this table's rows answer nothing from the moment the answerer's side
/// closes. The caller reconnects next pass.
fn wait_out_wake(
    pings: &mut std::sync::mpsc::Receiver<()>,
    commands: &Commands,
    mut registration: Registration,
    status: &AnswererStatus,
    port: u16,
    erroring: &mut bool,
) -> Option<Registration> {
    loop {
        match wait_for_wake(pings, commands, Some(&registration), PORT_RECHECK) {
            Wake::Table | Wake::Cadence => return Some(registration),
            Wake::Command(command) => {
                if !serve_over_channel(&mut registration, command) {
                    surface_error(
                        status,
                        port,
                        erroring,
                        "the answerer channel failed while serving a box address request",
                    );
                    return None;
                }
            }
            Wake::Loss => {
                surface_error(
                    status,
                    port,
                    erroring,
                    "the answerer's end of the channel closed (a service restart, or the \
                     interim holder's exit)",
                );
                return None;
            }
        }
    }
}

/// Serves one command over the held connection and returns whether the connection survived. A
/// handover request is a no-op for a daemon that hosts nothing.
fn serve_over_channel(registration: &mut Registration, command: HandoverCommand) -> bool {
    match command {
        HandoverCommand::Allocate { name, keep, reply } => match registration.allocate(&name, keep)
        {
            Ok(result) => {
                let _ = reply.send(result);
                true
            }
            Err(error) => {
                let _ = reply.send(Err(format!(
                    "the answerer channel failed during the request: {error}"
                )));
                false
            }
        },
        HandoverCommand::ReleaseAddress { name } => registration.release_address(&name).is_ok(),
        other => {
            refuse_command(other, NO_ANSWERER);
            true
        }
    }
}

/// Enters an error episode. The first entry warns with `why` and later passes log at debug, until
/// a publish lands and the caller resets `erroring`, which re-arms the warn for an unrelated later
/// failure.
fn surface_error(status: &AnswererStatus, port: u16, erroring: &mut bool, why: &str) {
    status.set(ZoneAnswererStatus::PortHeldNoChannel { port });
    status.settle_past_bound();
    if *erroring {
        tracing::debug!(
            component = COMPONENT,
            "the zone answerer still answers nothing for this VM: {why}"
        );
    } else {
        *erroring = true;
        tracing::warn!(
            component = COMPONENT,
            port,
            "this VM's box names are not answered on the host: {why}"
        );
    }
}

/// Warns each row an answerer refused, with its reason, so the operator sees it when it happens
/// and not at the first lookup that finds the row absent.
fn warn_refused(node: &str, refused: Vec<RefusedRow>) {
    for row in refused {
        tracing::warn!(
            component = COMPONENT,
            node = %node,
            name = %row.name,
            reason = %row.reason,
            "the answerer refused a published zone row"
        );
    }
}

/// The acquisition over named channel paths. The install marker, not the channel socket's
/// existence, says whether the service is installed. With the marker, the node publishes only to
/// the global channel, because a connect is what starts a socket-activated service, so a refusal
/// or timeout is an error and never a reason to host. Without it, a socket at the global path is a
/// leftover, and the node tries the interim channel, then hosts the answerer itself only if the
/// port is free. A port held by a process with no channel is an error.
///
/// After a publish lands, the loop re-publishes the whole table on every change ping and on the
/// [`PORT_RECHECK`] cadence, and reconnects with backoff when the answerer's end closes.
fn acquire(
    registry: BoxRegistry,
    port: u16,
    paths: &ChannelPaths,
    node: &str,
    status: &AnswererStatus,
) {
    // Subscribed before the first connect, so no change goes unpinged before the answerer is
    // decided.
    let mut pings = registry.subscribe_table_pings();
    let commands = Commands::new(status.attach_commands());
    status.begin_acquiring();
    let mut held: Option<Registration> = None;
    // Set once the first publish lands, which logs the answerer the rows went to.
    let mut published_once = false;
    let mut erroring = false;
    // A leftover socket file is logged once, not per pass of a collision episode.
    let mut stale_once = false;
    let mut stale_global_once = false;
    // Backoff for a channel that is present but not answering, doubling up to `PORT_RECHECK`.
    let mut retry = CHANNEL_RETRY;
    // The status a held connection reports, as the last publish's hello ack named the answerer.
    let mut held_status = ZoneAnswererStatus::Registered { port };
    loop {
        // Held connection: re-publish the whole table. A failed send ends the connection, and the
        // next pass reconnects at once because a restarted answerer is most likely back.
        if let Some(mut registration) = held.take() {
            match registration.send(zone_rows(&registry)) {
                Ok(refused) => {
                    erroring = false;
                    status.set(held_status.clone());
                    warn_refused(node, refused);
                    held = wait_out_wake(
                        &mut pings,
                        &commands,
                        registration,
                        status,
                        port,
                        &mut erroring,
                    );
                }
                Err(error) => {
                    surface_error(
                        status,
                        port,
                        &mut erroring,
                        &format!("the answerer channel connection failed: {error}"),
                    );
                }
            }
            continue;
        }
        // The installed service is decided by its marker: its channel or nothing.
        let installed = paths.marker.exists();
        let channel = if installed {
            &paths.global
        } else {
            if !stale_global_once && std::fs::symlink_metadata(&paths.global).is_ok() {
                stale_global_once = true;
                tracing::info!(
                    component = COMPONENT,
                    channel = %paths.global.display(),
                    marker = %paths.marker.display(),
                    "a socket sits at the machine-global answerer channel path but no \
                     answerer service is installed (no install marker); treating the \
                     path as absent"
                );
            }
            &paths.interim
        };
        match connect_and_publish(channel, node, zone_rows(&registry)) {
            Ok(published) => {
                retry = CHANNEL_RETRY;
                erroring = false;
                held_status = registered_status(&published.holder, port);
                status.set(held_status.clone());
                warn_refused(node, published.refused);
                if !published_once {
                    published_once = true;
                    announce_publish(&published.holder, port, channel, node);
                }
                held = wait_out_wake(
                    &mut pings,
                    &commands,
                    published.registration,
                    status,
                    port,
                    &mut erroring,
                );
                continue;
            }
            // The service is installed and its channel did not answer: an
            // error, never a reason to host.
            Err(error) if installed => {
                surface_error(
                    status,
                    port,
                    &mut erroring,
                    &format!(
                        "the answerer service is installed ({}) but its channel {} did not \
                         answer: {error}",
                        paths.marker.display(),
                        paths.global.display()
                    ),
                );
                wait_refusing(&pings, &commands, retry, no_installed_answerer(&error));
                retry = (retry * 2).min(PORT_RECHECK);
                continue;
            }
            // The interim channel's path is absent, so the host arm below decides.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            // A refused connect means a socket file with no listener, left by a dead interim
            // holder. The host arm replaces it when it binds the channel.
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                if !stale_once {
                    stale_once = true;
                    tracing::info!(
                        component = COMPONENT,
                        channel = %channel.display(),
                        "the answerer channel socket file is a dead holder's leftover: \
                         nothing listens behind it, so this VM's host daemon takes the \
                         zone answerer from here"
                    );
                }
            }
            // A live interim channel that refuses or times out is an error,
            // never a reason to host. Retried with backoff.
            Err(error) => {
                surface_error(
                    status,
                    port,
                    &mut erroring,
                    &format!("the answerer channel is present but did not answer: {error}"),
                );
                wait_refusing(&pings, &commands, retry, NO_ANSWERER);
                retry = (retry * 2).min(PORT_RECHECK);
                continue;
            }
        }
        // Host arm: with no service and no interim channel, this daemon hosts the answerer itself
        // if the port is free.
        match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(socket) => {
                if let Some(published) =
                    host_interim(&registry, port, paths, node, status, &commands, socket)
                {
                    // A release handed the port to the service and the publish landed there, so
                    // this daemon is now a channel client. Pings filed while it hosted are moot
                    // because the publish carried the whole table.
                    while pings.try_recv().is_ok() {}
                    erroring = false;
                    retry = CHANNEL_RETRY;
                    held_status = registered_status(&published.holder, port);
                    status.set(held_status.clone());
                    warn_refused(node, published.refused);
                    held = wait_out_wake(
                        &mut pings,
                        &commands,
                        published.registration,
                        status,
                        port,
                        &mut erroring,
                    );
                }
            }
            // No answerer channel and the hook port held. The holder is not a node of this
            // operator's (those publish over the per-user interim channel), so nothing here can
            // answer or allocate, and every box registration fails with a loud error until the
            // port frees.
            //
            // Unless the holder is a node that started beside this one and won the bind. It binds
            // its interim channel right after the port, so wait a bounded window for that channel
            // and register into it first.
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                match await_holder_channel(
                    &registry,
                    &paths.interim,
                    node,
                    &mut pings,
                    &commands,
                    HOLDER_CHANNEL_WAIT,
                ) {
                    Ok((published, queued)) => {
                        retry = CHANNEL_RETRY;
                        erroring = false;
                        held_status = registered_status(&published.holder, port);
                        status.set(held_status.clone());
                        warn_refused(node, published.refused);
                        if !published_once {
                            published_once = true;
                            announce_publish(&published.holder, port, &paths.interim, node);
                        }
                        let mut registration = published.registration;
                        let mut alive = true;
                        for command in queued {
                            if alive {
                                alive = serve_over_channel(&mut registration, command);
                            } else {
                                refuse_command(command, NO_ANSWERER);
                            }
                        }
                        if !alive {
                            surface_error(
                                status,
                                port,
                                &mut erroring,
                                "the answerer channel failed while serving a box address \
                                 request",
                            );
                            continue;
                        }
                        held = wait_out_wake(
                            &mut pings,
                            &commands,
                            registration,
                            status,
                            port,
                            &mut erroring,
                        );
                    }
                    Err((queued, last)) => {
                        // The holder can leave inside the wait: then the
                        // next pass takes the port and serves the requests.
                        if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
                            commands.put_back(queued);
                            continue;
                        }
                        let why = channelless_holder_error(port, hook_port_holder(port));
                        for command in queued {
                            refuse_command(command, &why);
                        }
                        // The node gave up on the holder's channel: the
                        // state below is a verdict, not a registration in
                        // flight.
                        status.settle();
                        surface_error(
                            status,
                            port,
                            &mut erroring,
                            &format!(
                                "{why} (waited {} s for an answerer channel at {} beside the \
                                 port; last attempt: {last})",
                                HOLDER_CHANNEL_WAIT.as_secs(),
                                paths.interim.display()
                            ),
                        );
                        wait_refusing_held_port(&pings, &commands, port, PORT_RECHECK);
                    }
                }
            }
            Err(error) => {
                let why = format!(
                    "could not listen on 127.0.0.1:{port}, which box names are answered on: \
                     {error}; free the port, then try again"
                );
                status.settle();
                surface_error(status, port, &mut erroring, &why);
                wait_refusing(&pings, &commands, PORT_RECHECK, &why);
            }
        }
    }
}

/// Waits up to `bound` for the interim channel of the node that holds the answerer port, then
/// publishes this table into it. The holder binds that channel right after the port, so a node
/// that lost the bind registers here instead of naming the port held with no channel.
///
/// Box address requests that arrive in the window are queued, never refused, and returned with the
/// publish or with the last attempt's error for the caller to serve. A handover request is a no-op
/// here, since this node hosts nothing.
fn await_holder_channel(
    registry: &BoxRegistry,
    channel: &Path,
    node: &str,
    pings: &mut std::sync::mpsc::Receiver<()>,
    commands: &Commands,
    bound: Duration,
) -> Result<(Published, Vec<HandoverCommand>), (Vec<HandoverCommand>, io::Error)> {
    let deadline = Instant::now() + bound;
    let mut queued = Vec::new();
    loop {
        while let Ok(command) = commands.try_recv() {
            match command {
                command @ (HandoverCommand::Allocate { .. }
                | HandoverCommand::ReleaseAddress { .. }) => queued.push(command),
                other => refuse_command(other, NO_ANSWERER),
            }
        }
        // The publish carries the whole table as it stands now, so a
        // change pinged before it is in it.
        while pings.try_recv().is_ok() {}
        let error = match connect_and_publish(channel, node, zone_rows(registry)) {
            Ok(published) => return Ok((published, queued)),
            Err(error) => error,
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err((queued, error));
        }
        tracing::debug!(
            component = COMPONENT,
            node = %node,
            channel = %channel.display(),
            %error,
            "the answerer port is held and the holder's channel did not answer yet; waiting"
        );
        std::thread::sleep(remaining.min(CHANNEL_RETRY));
    }
}

fn registered_status(holder: &str, port: u16) -> ZoneAnswererStatus {
    if holder == SERVICE_HOLDER {
        ZoneAnswererStatus::ManagerHeld { port }
    } else {
        ZoneAnswererStatus::Registered { port }
    }
}

fn announce_publish(holder: &str, port: u16, channel: &Path, node: &str) {
    let whose = match holder {
        SERVICE_HOLDER => "the manager-held answerer service",
        _ => "another VM host daemon holding the port (the single-operator interim)",
    };
    tracing::info!(
        component = COMPONENT,
        holder = %holder,
        port,
        node = %node,
        channel = %channel.display(),
        "the zone answerer is held by {whose}; registered this table's zone rows with it \
         over the channel at {} and hosts nothing here",
        channel.display()
    );
}

enum WindowEnd {
    Switched(Published),
    /// A cancel arrived: re-bind now, answering it once bound.
    Cancelled(std::sync::mpsc::Sender<ReleaseReply>),
    TimedOut,
}

/// Hosts the interim answerer on `socket` until a release hands the port to the installed service
/// and this node's publish lands on the service's channel, which is returned for the caller to
/// hold as a channel client. A cancelled or timed out release re-binds and keeps hosting, and a
/// re-bind that finds the port taken returns `None` for the caller's next pass to surface.
///
/// The interim holds its per-user channel beside the port, so the operator's other nodes publish
/// into it whatever their state dir. A release stops both, removes the channel's socket file, and
/// answers once the port is free.
fn host_interim(
    registry: &BoxRegistry,
    port: u16,
    paths: &ChannelPaths,
    node: &str,
    status: &AnswererStatus,
    commands: &Commands,
    socket: UdpSocket,
) -> Option<Published> {
    let mut socket = socket;
    let mut rebound: Option<std::sync::mpsc::Sender<ReleaseReply>> = None;
    loop {
        let addr = socket
            .local_addr()
            .map_or_else(|_| format!("127.0.0.1:{port}"), |addr| addr.to_string());
        status.set(ZoneAnswererStatus::Holder { port });
        status.set_hosting(true);
        tracing::info!(
            component = COMPONENT,
            listener = %addr,
            port,
            node = %node,
            channel = %paths.interim.display(),
            status = "serving",
            "no answerer service is installed and no interim channel answers; this \
             VM's host daemon holds the host loopback answerer port itself as the \
             single-operator interim: the box zone answers here, from this \
             host-authored table, and this state dir's other nodes publish over \
             the interim channel at {}",
            paths.interim.display()
        );
        let registered = Arc::new(RegisteredTables::new());
        // This node's own boxes keep their addresses: the interim's book starts with them, so no
        // co-resident node is handed one.
        registered.claim_own(node, &zone_rows(registry));
        let answerer = HostAnswerer::new(registry.clone(), Arc::clone(&registered));
        let channel_stop = match hold_channel(
            &paths.interim,
            Arc::clone(&registered),
            Some(Arc::new(registry.clone())),
            // SAFETY: geteuid only reads the process's own uid.
            unsafe { libc::geteuid() },
        ) {
            Ok(stop) => Some(stop),
            Err(error) => {
                tracing::warn!(
                    component = COMPONENT,
                    %error,
                    "could not bind the interim answerer channel socket; other VM host \
                     daemons cannot publish their names to this answerer"
                );
                None
            }
        };
        let serve_stop = Arc::new(AtomicBool::new(false));
        let serving = Arc::clone(&serve_stop);
        let server = std::thread::Builder::new()
            .name("minvmd-zone-answers".to_string())
            .spawn(move || serve_with_stop(socket, answerer, Some(serving)));
        let server = match server {
            Ok(server) => server,
            Err(error) => {
                tracing::warn!(
                    component = COMPONENT,
                    %error,
                    "could not start the interim answerer's serving thread"
                );
                status.set_hosting(false);
                return None;
            }
        };
        if let Some(reply_to) = rebound.take() {
            let _ = reply_to.send(ReleaseReply::acted(format!(
                "the running VM is answering box names on 127.0.0.1:{port} again"
            )));
        }
        let release = loop {
            match commands.recv() {
                Ok(HandoverCommand::Release(reply_to)) => break reply_to,
                Ok(HandoverCommand::Cancel(reply_to)) => {
                    let _ = reply_to.send(ReleaseReply::no_op(
                        "no handover is in progress; the running VM is answering box names",
                    ));
                }
                // The interim is the answerer: its own boxes are handed
                // addresses from the same book its channel's nodes are.
                Ok(HandoverCommand::Allocate { name, keep, reply }) => {
                    let _ = reply.send(registered.allocate(node, &box_zone_name(&name), keep));
                }
                Ok(HandoverCommand::ReleaseAddress { name }) => {
                    registered.release_address(node, &box_zone_name(&name));
                }
                // The command channel closed with its daemon: serve for the process's life.
                Err(_) => {
                    let _ = server.join();
                    return None;
                }
            }
        };
        serve_stop.store(true, Ordering::SeqCst);
        let _ = server.join();
        if let Some(stop) = channel_stop {
            stop.store(true, Ordering::SeqCst);
        }
        let _ = std::fs::remove_file(&paths.interim);
        status.set(ZoneAnswererStatus::Starting);
        let detail = format!(
            "released the interim answerer: 127.0.0.1:{port} is free; waiting up to {} s \
             for the answerer service's channel at {}",
            paths.release_window.as_secs(),
            paths.global.display()
        );
        tracing::info!(component = COMPONENT, port, "{detail}");
        let _ = release.send(ReleaseReply::acted(format!(
            "the running VM stopped answering box names on 127.0.0.1:{port} so Minimal's DNS \
             service can take over; it resumes after {} s if the handover has not finished",
            paths.release_window.as_secs()
        )));
        let deadline = Instant::now() + paths.release_window;
        // Box address requests that arrive mid-handover wait for the service's channel and are
        // served there once it answers, not refused.
        let mut queued: Vec<HandoverCommand> = Vec::new();
        let end = loop {
            match commands.recv_timeout(RELEASE_POLL) {
                Ok(HandoverCommand::Cancel(reply_to)) => break WindowEnd::Cancelled(reply_to),
                Ok(HandoverCommand::Release(reply_to)) => {
                    let _ = reply_to.send(ReleaseReply::no_op(
                        "the running VM already stopped answering box names",
                    ));
                }
                Ok(
                    command @ (HandoverCommand::Allocate { .. }
                    | HandoverCommand::ReleaseAddress { .. }),
                ) => queued.push(command),
                Err(_) => {}
            }
            if paths.marker.exists()
                && let Ok(published) = connect_and_publish(&paths.global, node, zone_rows(registry))
            {
                break WindowEnd::Switched(published);
            }
            if Instant::now() >= deadline {
                break WindowEnd::TimedOut;
            }
        };
        match end {
            WindowEnd::Switched(mut published) => {
                status.set_hosting(false);
                announce_publish(&published.holder, port, &paths.global, node);
                for command in queued {
                    serve_over_channel(&mut published.registration, command);
                }
                return Some(published);
            }
            WindowEnd::Cancelled(reply_to) => {
                tracing::info!(
                    component = COMPONENT,
                    port,
                    "the release was cancelled; re-binding the interim answerer"
                );
                rebound = Some(reply_to);
            }
            WindowEnd::TimedOut => {
                tracing::info!(
                    component = COMPONENT,
                    port,
                    "no answerer service channel came within {} s of the release; \
                     re-binding the interim answerer",
                    paths.release_window.as_secs()
                );
            }
        }
        // The window ended without the service: the queued requests fail,
        // naming why, rather than being served by an interim book that no
        // longer holds the addresses the service's nodes may republish.
        for command in queued {
            refuse_command(
                command,
                "the handover of box names to Minimal's DNS service did not finish, so this \
                 box was not given an address; try again",
            );
        }
        match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(bound) => socket = bound,
            Err(error) => {
                let detail = format!(
                    "the running VM could not resume answering box names on \
                     127.0.0.1:{port}: {error}"
                );
                tracing::warn!(component = COMPONENT, port, "{detail}");
                if let Some(reply_to) = rebound.take() {
                    let _ = reply_to.send(ReleaseReply::no_op(detail));
                }
                status.set_hosting(false);
                return None;
            }
        }
    }
}

/// The serving loop both holders share. Without a stop flag it serves forever. With one it polls
/// [`CONNECTION_POLL`] between receives, so a stop takes effect within a slice instead of blocking
/// in `recv_from` until the next datagram.
fn serve_with_stop(socket: UdpSocket, answerer: HostAnswerer, stop: Option<Arc<AtomicBool>>) {
    if stop.is_some() {
        let _ = socket.set_read_timeout(Some(CONNECTION_POLL));
    }
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        if let Some(stop) = &stop
            && stop.load(Ordering::SeqCst)
        {
            return;
        }
        match socket.recv_from(&mut buf) {
            Ok((len, peer)) => {
                if let Some(reply) = answerer.respond(peer, &buf[..len])
                    && let Err(error) = socket.send_to(&reply, peer)
                {
                    tracing::debug!(
                        component = COMPONENT,
                        %peer,
                        %error,
                        "could not send a box-zone reply"
                    );
                }
            }
            // A poll wake with the stop still unset is the next turn.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && stop.is_some() =>
            {
                continue;
            }
            Err(error) => {
                tracing::debug!(
                    component = COMPONENT,
                    %error,
                    "box-zone receive failed; continuing"
                );
            }
        }
    }
}

/// Serves the answerer as the installed host service on the inherited listener and channel
/// socket. Rows live only while their node's connection is up, so a service restart holds nothing
/// until the nodes reconnect and re-publish. A peer whose uid is not the service's own is refused
/// before a byte of its payload is read ([`serve_channel`]).
pub(crate) fn serve_service(
    listener: UdpSocket,
    channel: UnixListener,
    expected_uid: u32,
    stop: Arc<AtomicBool>,
) {
    let registered = Arc::new(RegisteredTables::new());
    let answerer = HostAnswerer::for_service(Arc::clone(&registered));
    // The answers run on their own thread so a slow DNS exchange never delays a publish. The
    // channel is served on the calling thread, so a service manager's journal reads the per-node
    // connect and disconnect lines from one thread.
    let answer_stop = Arc::clone(&stop);
    std::thread::Builder::new()
        .name("minvmd-zone-answers".to_string())
        .spawn(move || serve_with_stop(listener, answerer, Some(answer_stop)))
        .expect("the answerer's answers thread should spawn");
    serve_channel(
        channel,
        registered,
        expected_uid,
        None,
        SERVICE_HOLDER,
        stop,
    );
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use hickory_proto::op::Query;
    use tracing_subscriber::fmt::MakeWriter;

    use crate::box_registry::BoxRegistration;

    use super::*;

    /// The CLI's liveness query reads [`HOST_NAME`], so a spelling that drifts from the zone must
    /// fail here.
    #[test]
    fn host_name_is_the_zone_host_row() {
        assert_eq!(HOST_NAME, "host.min.internal");
        assert_eq!(HOST_NAME, zone_answer::HOST_ROW_NAME);
    }

    /// A `MakeWriter` that accumulates everything written into a shared buffer, so a test can
    /// assert on the fields a `tracing` event emitted.
    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl CaptureWriter {
        fn contents(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl io::Write for CaptureWriter {
        #[expect(
            clippy::unwrap_in_result,
            reason = "the lock is never poisoned: the capture's only other \
                      holder unwraps it too, and a test that panics there \
                      has already failed"
        )]
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl MakeWriter<'_> for CaptureWriter {
        type Writer = CaptureWriter;
        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    const SUBNET: switch::SwitchSubnet = switch::DEFAULT_SUBNET;

    fn encode_query(name: &str, rtype: RecordType) -> Vec<u8> {
        let qname = Name::from_utf8(name).expect("query name parses");
        let mut msg = Message::query();
        msg.add_query(Query::query(qname, rtype));
        msg.to_vec().expect("query encodes")
    }

    /// One published box, `web`, beside the node's own namespace. Returns the registry and the
    /// box's published loopback address.
    fn web_registry() -> (BoxRegistry, Ipv4Addr) {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let web = Ipv4Addr::new(127, 0, 64, 9);
        registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::new(100, 64, 0, 9),
            web,
        ));
        (registry, web)
    }

    /// The answerer over `own`, with `install` filling the rows a co-resident daemon would have
    /// filed over the channel.
    fn answerer_over(own: BoxRegistry, install: impl FnOnce(&RegisteredTables)) -> HostAnswerer {
        let registered = Arc::new(RegisteredTables::new());
        install(&registered);
        HostAnswerer::new(own, registered)
    }

    fn answerer(own: BoxRegistry) -> HostAnswerer {
        answerer_over(own, |_| {})
    }

    fn on_host() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353)
    }

    fn exchange(answerer: &HostAnswerer, peer: SocketAddr, datagram: &[u8]) -> Option<Message> {
        let reply = answerer.respond(peer, datagram)?;
        Some(Message::from_vec(&reply).expect("the answerer's reply decodes"))
    }

    /// One query exchange against the answerer on `port`, `None` if nothing answers inside the
    /// read window.
    fn query(port: u16, name: &str, rtype: RecordType) -> Option<Message> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds loopback");
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("the probe sets its read timeout");
        socket
            .send_to(&encode_query(name, rtype), (Ipv4Addr::LOCALHOST, port))
            .expect("the probe sends on loopback");
        let mut buf = vec![0u8; MAX_DATAGRAM];
        match socket.recv_from(&mut buf) {
            Ok((len, _)) => Some(Message::from_vec(&buf[..len]).expect("the reply decodes")),
            Err(_) => None,
        }
    }

    /// Waits until `probe` returns `Some`. The holder's serve loop and a registrant's EOF are the
    /// only asynchronous turns these tests wait on.
    fn await_answer(probe: impl Fn() -> Option<Message>, what: &str) -> Message {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(reply) = probe() {
                return reply;
            }
            assert!(
                Instant::now() < deadline,
                "{what}: nothing answered within 10 s"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits until `probe` returns a reply with an answer record. A freshly restarted answerer
    /// answers its nodes' names with negatives until the nodes reconnect and re-publish.
    fn await_a_record(probe: impl Fn() -> Option<Message>, what: &str) -> Message {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(reply) = probe()
                && !reply.answers.is_empty()
            {
                return reply;
            }
            assert!(
                Instant::now() < deadline,
                "{what}: the name never answered a record within 10 s"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits until `probe` reports a state other than `Starting`. Only the acquisition's first
    /// pass is asynchronous.
    fn await_status(probe: impl Fn() -> ZoneAnswererStatus, what: &str) -> ZoneAnswererStatus {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let status = probe();
            if status != ZoneAnswererStatus::Starting {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "{what}: the status never left `starting` within 10 s"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn a_answer(reply: &Message) -> Ipv4Addr {
        let [record] = &reply.answers[..] else {
            panic!("an A answer holds exactly one record");
        };
        assert_eq!(
            record.record_type(),
            RecordType::A,
            "the answer is an A record"
        );
        let RData::A(A(address)) = &record.data else {
            panic!("the answer is an A record");
        };
        *address
    }

    /// The zone's SOA, which a host resolver needs to cache a negative reply.
    fn soa_of(reply: &Message) -> &Record {
        let [record] = &reply.authorities[..] else {
            panic!("a negative carries exactly the zone's SOA");
        };
        assert_eq!(record.record_type(), RecordType::SOA);
        assert_eq!(
            record.name,
            Name::from_utf8(format!("{}.", zone_answer::ZONE_APEX)).expect("the apex parses"),
            "the SOA is the zone's own"
        );
        record
    }

    fn published_row(name: &str, address: Ipv4Addr) -> RegisteredRow {
        RegisteredRow {
            name: format!("{name}.{}", zone_answer::ZONE_APEX),
            address: Some(address),
            live: true,
            address_only: false,
            node_address: false,
        }
    }

    /// [`web_registry`] with a caller-chosen name and address, so two daemons in one test hold
    /// rows that cannot meet.
    fn named_box_registry(name: &str, tail: u8) -> (BoxRegistry, Ipv4Addr) {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let web = Ipv4Addr::new(127, 0, 64, tail);
        registry.register(BoxRegistration::new(
            name,
            Ipv4Addr::new(100, 64, 0, tail),
            web,
        ));
        (registry, web)
    }

    /// The installed service's two sockets, bound as the service manager binds them for socket
    /// activation: the listener at a free hook port and the channel beside it.
    fn service_sockets(dir: &tempfile::TempDir) -> (u16, PathBuf, UdpSocket, UnixListener) {
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds loopback");
        let port = probe.local_addr().expect("the probe names its port").port();
        drop(probe);
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
            .expect("the service's listener binds the hook port");
        let channel_listener = UnixListener::bind(&channel).expect("the service's channel binds");
        (port, channel, listener, channel_listener)
    }

    /// Runs [`serve_service`] on its own thread over sockets the test holds. Returns the stop flag
    /// and the thread handle, so a restart proof can end one run before starting the next.
    fn start_service(
        listener: UdpSocket,
        channel: UnixListener,
    ) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let stop = Arc::new(AtomicBool::new(false));
        let service_stop = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("test-zone-service".to_string())
            .spawn(move || {
                // SAFETY: geteuid only reads the process's own uid.
                let expected_uid = unsafe { libc::geteuid() };
                serve_service(listener, channel, expected_uid, service_stop);
            })
            .expect("the service's thread spawns");
        (stop, handle)
    }

    /// Waits until `probe` reads exactly `wanted`. Unlike [`await_status`], it can wait for a state
    /// the acquisition held before.
    fn await_status_is(probe: &AnswererStatus, wanted: ZoneAnswererStatus, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if probe.get() == wanted {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{what}: the status never read {wanted:?} within 10 s"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Serializes the tests that take [`FOREIGN_REFUSALS_IN_FLIGHT`]'s slots. The count is
    /// process-global, so a parallel burst would close another test's peer bare, and a hand-set
    /// count would underflow under a live refusal's release.
    static REFUSAL_SLOTS: Mutex<()> = Mutex::new(());

    /// A test's exclusive hold on the refusal slots, released only once every refusal the test
    /// caused has ended, so the next holder starts from a count of zero.
    struct RefusalSlotsHeld(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    fn hold_refusal_slots() -> RefusalSlotsHeld {
        let guard = REFUSAL_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
        await_refusal_slots_free();
        RefusalSlotsHeld(guard)
    }

    impl Drop for RefusalSlotsHeld {
        fn drop(&mut self) {
            await_refusal_slots_free();
        }
    }

    fn await_refusal_slots_free() {
        let deadline = Instant::now() + Duration::from_secs(10);
        while FOREIGN_REFUSALS_IN_FLIGHT.load(Ordering::SeqCst) != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Waits until some captured log line satisfies `says`. A thread's logging races the fact that
    /// made its caller return: the disconnect line is written after the withdrawal a negative
    /// lookup observes, so the assert waits.
    fn await_log(buf: &CaptureWriter, says: impl Fn(&str) -> bool, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if buf.contents().lines().any(&says) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{what}: the log never said it within 10 s, got: {}",
                buf.contents()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn host_answerer_answers_zone_from_table() {
        let (registry, web) = web_registry();
        let answerer = answerer(registry);

        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("web.min.internal.", RecordType::A),
        )
        .expect("a held live name answers an A lookup");
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(
            reply.metadata.authoritative,
            "the zone is authoritative for its own names"
        );
        assert_eq!(
            a_answer(&reply),
            web,
            "the name answers the row's published loopback address"
        );

        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("minimald.min.internal.", RecordType::A),
        )
        .expect("the node's own namespace is a held row");
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::LOCALHOST,
            "the node row answers the shared loopback address"
        );

        // The host's own name is a row the answerer holds itself, not one any table published.
        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("host.min.internal.", RecordType::A),
        )
        .expect("the host's own name is a held row");
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(
            reply.metadata.authoritative,
            "the host's own name is the zone's to answer"
        );
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::LOCALHOST,
            "the host's own name answers the host loopback"
        );
    }

    /// A record type other than A is NODATA on a held name, never NXDOMAIN, which negative-caches
    /// the name away. The NODATA carries the zone's SOA so the host resolver can cache it.
    #[test]
    fn host_answerer_non_a_is_nodata() {
        let (registry, _) = web_registry();
        let answerer = answerer(registry);

        for rtype in [RecordType::AAAA, RecordType::HTTPS, RecordType::TXT] {
            let reply = exchange(
                &answerer,
                on_host(),
                &encode_query("web.min.internal.", rtype),
            )
            .expect("a held name answers every type");
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "a {rtype:?} lookup on a held name is NODATA, never NXDOMAIN"
            );
            assert!(
                reply.answers.is_empty(),
                "NODATA carries no {rtype:?} record"
            );
            soa_of(&reply);
        }
    }

    #[test]
    fn host_answerer_unknown_name_is_nxdomain() {
        let (registry, _) = web_registry();
        let answerer = answerer(registry);

        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("gone.min.internal.", RecordType::A),
        )
        .expect("an in-zone lookup is answered");
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        assert!(
            reply.answers.is_empty(),
            "NXDOMAIN carries no answer record"
        );
        assert!(
            reply.metadata.authoritative,
            "the zone's own negative is authoritative"
        );
        soa_of(&reply);

        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("example.com.", RecordType::A),
        )
        .expect("an out-of-zone lookup is answered");
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
        assert!(
            reply.authorities.is_empty(),
            "REFUSED cites no SOA over another namespace"
        );
    }

    /// Every record the answerer emits, including the SOA `minimum` that is a negative's TTL, has a
    /// TTL of at most `ANSWER_TTL_SECS`. A registered row is re-gated on arrival: an address the
    /// host may not be told answers NODATA.
    #[test]
    fn host_answerer_short_ttl_and_local_addresses_only() {
        let (registry, _) = web_registry();
        let answerer = answerer(registry.clone());

        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("web.min.internal.", RecordType::A),
        )
        .expect("the held name answers");
        for record in reply.answers.iter().chain(&reply.authorities) {
            assert!(
                record.ttl <= zone_answer::ANSWER_TTL_SECS,
                "{} carries a {}s TTL, past the {}s ceiling",
                record.name,
                record.ttl,
                zone_answer::ANSWER_TTL_SECS
            );
        }

        // A negative's SOA `minimum` is its own TTL (RFC 2308).
        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("gone.min.internal.", RecordType::A),
        )
        .expect("an unknown name is answered");
        let soa = soa_of(&reply);
        assert!(
            soa.ttl <= zone_answer::ANSWER_TTL_SECS,
            "the SOA carries a {}s TTL, past the ceiling",
            soa.ttl
        );
        let RData::SOA(rdata) = &soa.data else {
            panic!("the negative carries the zone's SOA");
        };
        assert!(
            rdata.minimum <= zone_answer::ANSWER_TTL_SECS,
            "the SOA's {}s minimum is the negative's TTL, past the ceiling",
            rdata.minimum
        );

        // One row at an address the host may not be told (a box's switch lease, inside the
        // guest's fabric) and one at an address it may.
        let answerer = answerer_over(registry, |registered| {
            registered.install(
                0,
                vec![
                    RegisteredRow {
                        name: "lease.min.internal".to_string(),
                        address: Some(Ipv4Addr::new(100, 64, 0, 10)),
                        live: true,
                        address_only: false,
                        node_address: false,
                    },
                    RegisteredRow {
                        name: "peer.min.internal".to_string(),
                        address: Some(Ipv4Addr::new(127, 0, 64, 10)),
                        live: true,
                        address_only: false,
                        node_address: false,
                    },
                ],
            );
        });

        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("lease.min.internal.", RecordType::A),
        )
        .expect("a registered name is held");
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::NoError,
            "a name held at an address the host may not be told answers NODATA (NET-127)"
        );
        assert!(
            reply.answers.is_empty(),
            "the registered switch lease never reaches the host's zone"
        );
        soa_of(&reply);

        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("peer.min.internal.", RecordType::A),
        )
        .expect("a registered name is held");
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::new(127, 0, 64, 10),
            "a registered row at a host-answerable address answers it"
        );
    }

    #[test]
    fn host_answerer_withdrawn_row_is_nxdomain() {
        let (registry, web) = web_registry();
        let answerer = answerer(registry.clone());

        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("web.min.internal.", RecordType::A),
        )
        .expect("the published box's name is held");
        assert_eq!(a_answer(&reply), web);

        assert!(
            registry.withdraw(Ipv4Addr::new(100, 64, 0, 9)).is_some(),
            "the box was published at its lease"
        );
        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("web.min.internal.", RecordType::A),
        )
        .expect("the withdrawn name is still an in-zone lookup");
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::NXDomain,
            "a withdrawn namespace's name is held by nothing"
        );
        assert!(reply.answers.is_empty());
        soa_of(&reply);
    }

    /// The first writer keeps a name. This host's own table is filed first, so a registered row
    /// for a name it holds is refused, and the host's own name is refused from any node the same
    /// way because the answerer holds it before the fold.
    #[test]
    fn registered_row_does_not_take_a_held_name() {
        let (registry, web) = web_registry();
        let answerer = answerer_over(registry, |registered| {
            registered.install(
                0,
                vec![
                    RegisteredRow {
                        name: "web.min.internal".to_string(),
                        address: Some(Ipv4Addr::new(127, 0, 64, 99)),
                        live: true,
                        address_only: false,
                        node_address: false,
                    },
                    RegisteredRow {
                        name: "host.min.internal".to_string(),
                        address: Some(Ipv4Addr::new(127, 0, 64, 98)),
                        live: true,
                        address_only: false,
                        node_address: false,
                    },
                    RegisteredRow {
                        name: "peer.min.internal".to_string(),
                        address: Some(Ipv4Addr::new(127, 0, 64, 10)),
                        live: true,
                        address_only: false,
                        node_address: false,
                    },
                ],
            );
        });

        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("web.min.internal.", RecordType::A),
        )
        .expect("the clashing name is answered by its keeper");
        assert_eq!(
            a_answer(&reply),
            web,
            "the first writer keeps the name; a registrant does not overwrite it"
        );

        // The answerer holds its own name itself, so no registration moves it.
        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("host.min.internal.", RecordType::A),
        )
        .expect("the host's own name is answered");
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::LOCALHOST,
            "a registration for the host's own name is refused; the host row keeps it"
        );

        let reply = exchange(
            &answerer,
            on_host(),
            &encode_query("peer.min.internal.", RecordType::A),
        )
        .expect("the registration's other row is held");
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::new(127, 0, 64, 10),
            "the refusal is per name, not per registration"
        );
    }

    /// A daemon that does not hold the port registers its box names over the channel, never its
    /// node row, because every VM's node row is the same name and the channel would refuse it. The
    /// registration lasts as long as its connection, so an exited daemon leaves no names answering.
    #[test]
    fn second_vm_host_daemon_registers_names_with_holder() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        // Reserve a free port number, then release it for the holder to bind.
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds loopback");
        let port = probe.local_addr().expect("the probe names its port").port();
        drop(probe);

        // The holder: its acquisition loop takes the port and holds the channel beside it. A
        // clone of its status is kept for the assertions below.
        let (holder_registry, holder_web) = web_registry();
        let holder_channel = channel.clone();
        let holder_status = AnswererStatus::starting();
        let holder_status_probe = holder_status.clone();
        std::thread::Builder::new()
            .name("test-zone-holder".to_string())
            .spawn(move || acquire_loop_at(holder_registry, port, holder_channel, holder_status))
            .expect("the holder's thread spawns");

        // The channel is bound before the serve loop starts, so the first
        // answer implies the registration can land.
        let reply = await_answer(
            || query(port, "web.min.internal.", RecordType::A),
            "the holder never answered its own table",
        );
        assert_eq!(
            a_answer(&reply),
            holder_web,
            "the holder answers its own table's name"
        );

        // The second daemon's table, registered as its own acquisition loop would. The rows are
        // held before the ack is written, so they answer by the time this returns.
        let second = BoxRegistry::new(SUBNET);
        second.register_node_namespace(7654);
        let second_web = Ipv4Addr::new(127, 0, 64, 11);
        second.register(BoxRegistration::new(
            "peer",
            Ipv4Addr::new(100, 64, 0, 11),
            second_web,
        ));
        let rows = zone_rows(&second);
        assert_eq!(
            rows.iter().map(|row| row.name.as_str()).collect::<Vec<_>>(),
            ["peer.min.internal"],
            "the registration carries the second VM's box names and never the \
             node row: every VM's node row is the same name, so the channel \
             would only refuse it"
        );
        // Published as the node the second daemon's own acquisition loop
        // below is (`acquire_loop_at`'s node id): the same node coming
        // back, which may re-take its released address inside the reuse
        // quarantine that keeps it from any other node.
        let published = connect_and_publish(&channel, crate::state::vm_name(), rows.clone())
            .expect("the holder accepts the table");
        assert!(
            published.refused.is_empty(),
            "the holder refuses no row of the second table: {:?}",
            published.refused
        );
        assert_eq!(
            published.holder, DAEMON_HOLDER,
            "the interim holder names itself in the hello ack"
        );
        let registration = published.registration;

        for row in &rows {
            let reply = query(port, &format!("{}.", row.name), RecordType::A)
                .unwrap_or_else(|| panic!("the holder answers {}", row.name));
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "{} registered with the holder",
                row.name
            );
            assert_eq!(
                a_answer(&reply),
                row.address.expect("the sent rows hold addresses"),
                "{} answers at the address the second daemon's table holds for it",
                row.name
            );
        }

        let reply = query(port, "peer.min.internal.", RecordType::A).expect("the holder answers");
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::NoError,
            "a registered row answers through the holder"
        );
        assert_eq!(
            a_answer(&reply),
            second_web,
            "the second daemon's name answers at its own address, through the first's socket"
        );

        // The holder's own node row answers host-side. Inside the guest the second VM's own DNS
        // layer answers its own.
        let reply = query(port, "minimald.min.internal.", RecordType::A)
            .expect("the node's name is answered by the holder's own row");
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::LOCALHOST,
            "the node's name answers the holder's own row host-side"
        );

        drop(registration);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let answered = query(port, "peer.min.internal.", RecordType::A)
                .expect("an in-zone lookup is still answered");
            if answered.metadata.response_code == ResponseCode::NXDomain {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the retired registration's name still answers: {:?}",
                answered.metadata.response_code
            );
            std::thread::sleep(Duration::from_millis(50));
        }

        let reply = query(port, "web.min.internal.", RecordType::A).expect("the holder answers");
        assert_eq!(
            a_answer(&reply),
            holder_web,
            "the holder's own table still answers after a registrant exited"
        );

        assert_eq!(
            holder_status_probe.get(),
            ZoneAnswererStatus::Holder { port },
            "the holder reports itself holding the machine's answerer port"
        );

        // The second daemon's own acquisition loop, as `run` starts it, reports the registered
        // state and keeps the second VM's box name answering after the manual registration exited.
        let second_channel = channel.clone();
        let second_status = AnswererStatus::starting();
        let second_status_probe = second_status.clone();
        std::thread::Builder::new()
            .name("test-zone-registrant".to_string())
            .spawn(move || acquire_loop_at(second, port, second_channel, second_status))
            .expect("the second daemon's thread spawns");
        assert_eq!(
            await_status(
                || second_status_probe.get(),
                "the second daemon never said what the machine's answerer is"
            ),
            ZoneAnswererStatus::Registered { port },
            "a daemon whose port is held by another VM host daemon reports its \
             rows answering through the holder"
        );
        let reply = query(port, "peer.min.internal.", RecordType::A)
            .expect("the second daemon's own registration answers");
        assert_eq!(
            a_answer(&reply),
            second_web,
            "the second daemon's own registration keeps its box name answering"
        );
    }

    /// A dormant creation keeps its loopback in the answerer's zone view, because its resume would
    /// otherwise hand its address to a second box.
    #[test]
    fn a_dormant_creation_keeps_its_loopback_in_the_zone_view() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry
            .register_client_box(crate::box_registry::ClientBoxSpec {
                name: "web".into(),
                ingress_ports: vec![],
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has an address for the box");
        assert!(registry.withdraw(web.switch_addr()).is_some());
        assert!(registry.row_by_name("web").is_none(), "the row is gone");

        let rows = zone_rows(&registry);
        assert!(rows.contains(&RegisteredRow {
            name: box_zone_name("web"),
            address: Some(web.loopback_addr()),
            live: false,
            address_only: true,
            node_address: false,
        }));
        let registered = RegisteredTables::new();
        registered.claim_own("a-node", &rows);
        assert_eq!(
            registered.allocate("a-node", &box_zone_name("web"), None),
            Ok(web.loopback_addr()),
            "the dormant creation's address is claimed for its own name"
        );
        let peer = registered
            .allocate("a-node", &box_zone_name("peer"), None)
            .expect("a fresh name draws an address");
        assert_ne!(peer, web.loopback_addr());
    }

    /// A dormant creation's row claims its address and holds no name. A row that already carries
    /// the address stops the claim, because two rows on one loopback address would each answer for
    /// it.
    #[test]
    fn a_dormant_creation_claims_only_an_address_no_row_carries() {
        let registry = BoxRegistry::new(SUBNET);
        let spec = |name: &str| crate::box_registry::ClientBoxSpec {
            name: name.into(),
            ingress_ports: vec![],
            egress: None,
            credentialed_upstream: None,
            dynamic_ingress: None,
            dynamic_allowed_range: None,
        };
        let web = registry
            .register_client_box(spec("web"))
            .expect("the plan has an address for the box");
        assert!(registry.withdraw(web.switch_addr()).is_some());
        registry.hold_box_name("web", None);
        let dormant = RegisteredRow {
            name: box_zone_name("web"),
            address: Some(web.loopback_addr()),
            live: false,
            address_only: true,
            node_address: false,
        };
        assert!(
            zone_rows(&registry).contains(&dormant),
            "a name hold with no address does not stop the dormant claim"
        );

        registry
            .register_client_box_at(spec("peer"), web.loopback_addr())
            .expect("a fresh box takes the dormant creation's address");
        let rows = zone_rows(&registry);
        assert!(
            !rows.contains(&dormant),
            "a row that carries the address keeps it alone: {rows:?}"
        );
        assert_eq!(
            rows.iter()
                .filter(|row| row.address == Some(web.loopback_addr()))
                .count(),
            1
        );
    }

    /// A dormant creation's address-only row never takes a name from another node's live box, and
    /// its address stays claimed against the other node.
    #[test]
    fn an_address_only_row_wins_no_name_against_a_live_box() {
        let registered = RegisteredTables::new();
        let dormant = Ipv4Addr::new(127, 0, 64, 10);
        let live = Ipv4Addr::new(127, 0, 64, 11);
        let first = registered.install_validated(
            1,
            "a-node",
            vec![RegisteredRow {
                name: "web.min.internal".to_string(),
                address: Some(dormant),
                live: false,
                address_only: true,
                node_address: false,
            }],
            &[],
        );
        assert!(first.refused.is_empty(), "{:?}", first.refused);
        let second = registered.install_validated(
            2,
            "b-node",
            vec![published_row("web", live), published_row("api", dormant)],
            &[],
        );
        assert_eq!(
            second.held,
            vec![published_row("web", live)],
            "the live box keeps its name; the dormant address is not handed on"
        );

        let answerer = HostAnswerer::new(BoxRegistry::new(SUBNET), Arc::new(registered));
        let view = answerer.zone_view();
        let held: Vec<_> = view
            .rows()
            .filter(|(name, _)| *name == "web.min.internal")
            .map(|(_, row)| row.address)
            .collect();
        assert_eq!(held, vec![Some(live)], "the zone answers the live box");
    }

    /// After a box is renamed on its node, the node's next publish carries the row under the new
    /// name at the same address, and the service's book moves the address to that name. A release
    /// by the old name frees nothing.
    #[test]
    fn a_publish_under_a_new_name_moves_the_address_to_it() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry
            .register_client_box(crate::box_registry::ClientBoxSpec {
                name: "web".into(),
                ingress_ports: vec![],
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has an address for the box");
        let registered = Arc::new(RegisteredTables::new());
        registered
            .book()
            .claim("a-node", &box_zone_name("web"), web.loopback_addr())
            .expect("the allocation handed the box its address");
        let first = registered.install_validated(1, "a-node", zone_rows(&registry), &[]);
        assert!(first.refused.is_empty(), "{:?}", first.refused);

        registry
            .rename_client_box(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                web.box_id(),
            )
            .expect("the creator's rename moves the row");
        let second = registered.install_validated(1, "a-node", zone_rows(&registry), &[]);
        assert!(second.refused.is_empty(), "{:?}", second.refused);

        let service = HostAnswerer::for_service(Arc::clone(&registered));
        assert_eq!(a_answer(&ask_a(&service, "front")), web.loopback_addr());
        assert_eq!(
            ask_a(&service, "web").metadata.response_code,
            ResponseCode::NXDomain,
            "the old name answers nothing"
        );
        assert_eq!(
            registered.release_address("a-node", &box_zone_name("web")),
            None,
            "the old name holds no address"
        );
        assert_eq!(
            registered.release_address("a-node", &box_zone_name("front")),
            Some(web.loopback_addr()),
            "the release by the new name frees the box's address"
        );
    }

    // A node that finds the answerer port held waits for the holder's channel and registers into
    // it, and two daemons that start together end with exactly one holder.
    #[test]
    fn second_vm_registers_into_the_running_holder() {
        // The race held open: the port is bound and the holder's channel is not yet, the window a
        // losing node must not read as a port held with no channel.
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let hold = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the hold binds loopback");
        let port = hold.local_addr().expect("the hold names its port").port();
        let (registry, web) = web_registry();
        let status = AnswererStatus::starting();
        let probe = status.clone();
        let node_channel = channel.clone();
        std::thread::Builder::new()
            .name("test-zone-late-channel".to_string())
            .spawn(move || acquire_loop_as(registry, port, node_channel, "vm-second", status))
            .expect("the node's thread spawns");
        let channel_at = Instant::now() + HOLDER_CHANNEL_WAIT / 3;
        while Instant::now() < channel_at {
            assert_eq!(
                probe.get(),
                ZoneAnswererStatus::Starting,
                "a node waiting on the holder's channel names no failure"
            );
            assert_eq!(probe.reported(), ZoneAnswererStatus::Starting);
            std::thread::sleep(Duration::from_millis(20));
        }
        let tables = Arc::new(RegisteredTables::new());
        hold_channel(
            &channel,
            Arc::clone(&tables),
            None,
            // SAFETY: geteuid only reads the process's own uid.
            unsafe { libc::geteuid() },
        )
        .expect("the holder's channel binds beside the port");
        assert_eq!(
            await_status(|| probe.reported(), "the node never registered"),
            ZoneAnswererStatus::Registered { port },
            "the node registers into the holder's channel once it answers"
        );
        let rows: Vec<_> = tables.rows().into_iter().map(|(_, row)| row).collect();
        assert!(
            rows.iter()
                .any(|row| row.name == "web.min.internal" && row.address == Some(web)),
            "the node's box rows are held by the holder: {rows:?}"
        );
        drop(hold);

        for round in 0..3 {
            let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
            let channel = dir.path().join(CHANNEL_SOCK_FILE);
            let free = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds");
            let port = free.local_addr().expect("the probe names its port").port();
            drop(free);
            let (first, first_web) = web_registry();
            let second = BoxRegistry::new(SUBNET);
            second.register_node_namespace(7654);
            let second_web = Ipv4Addr::new(127, 0, 64, 11);
            second.register(BoxRegistration::new(
                "peer",
                Ipv4Addr::new(100, 64, 0, 11),
                second_web,
            ));
            let start = Arc::new(std::sync::Barrier::new(2));
            let mut probes = Vec::new();
            for (node, registry) in [("vm-default", first), ("vm-named", second)] {
                let status = AnswererStatus::starting();
                probes.push(status.clone());
                let start = Arc::clone(&start);
                let channel = channel.clone();
                std::thread::Builder::new()
                    .name(format!("test-zone-{node}"))
                    .spawn(move || {
                        start.wait();
                        acquire_loop_as(registry, port, channel, node, status);
                    })
                    .expect("the node's thread spawns");
            }
            let states: Vec<_> = probes
                .iter()
                .map(|probe| await_status(|| probe.reported(), "a node never settled"))
                .collect();
            let holders = states
                .iter()
                .filter(|state| **state == ZoneAnswererStatus::Holder { port })
                .count();
            let registered = states
                .iter()
                .filter(|state| **state == ZoneAnswererStatus::Registered { port })
                .count();
            assert_eq!(
                (holders, registered),
                (1, 1),
                "round {round}: exactly one node holds the port and the other registers: \
                 {states:?}"
            );
            for (name, address) in [
                ("web.min.internal.", first_web),
                ("peer.min.internal.", second_web),
            ] {
                let reply = await_answer(
                    || {
                        query(port, name, RecordType::A)
                            .filter(|reply| reply.metadata.response_code == ResponseCode::NoError)
                    },
                    "a node's box name never answered",
                );
                assert_eq!(a_answer(&reply), address, "round {round}: {name}");
            }
        }
    }

    /// A port held by a process with no channel (a native minimald, a foreign process) is
    /// reported, not papered over.
    #[test]
    fn a_port_held_with_no_channel_reports_it() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        // The channel is never bound, the shape of a native daemon's or a foreign process's hold.
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let held = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the hold binds loopback");
        let port = held.local_addr().expect("the hold names its port").port();
        let (registry, _) = web_registry();
        let status = AnswererStatus::starting();
        let probe = status.clone();
        std::thread::Builder::new()
            .name("test-zone-answerer-no-channel".to_string())
            .spawn(move || acquire_loop_at(registry, port, channel, status))
            .expect("the answerer's thread spawns");
        assert_eq!(
            await_status(
                || probe.get(),
                "the answerer never said why this VM's names answer nothing"
            ),
            ZoneAnswererStatus::PortHeldNoChannel { port },
            "a port held by a process with no channel is named as exactly that"
        );
    }

    /// The once-only warn for a port held with no channel must not suppress the info line that
    /// announces the daemon's first registration. The foreign hold stays for the whole test, so
    /// the daemon's later passes can only register, never bind.
    #[test]
    fn a_warned_daemon_announces_its_first_registration() {
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        // The global default, not a thread-local one: the acquisition loop logs from its own thread.
        // The default `fmt` filter is info, so the registration's info line is captured and the
        // re-registration's debug line is not.
        tracing::subscriber::set_global_default(subscriber)
            .expect("the capturing subscriber installs once per test process");

        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let held = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the hold binds loopback");
        let port = held.local_addr().expect("the hold names its port").port();
        let (registry, _) = web_registry();
        let pinger = registry.clone();
        let daemon_channel = channel.clone();
        let status = AnswererStatus::starting();
        let probe = status.clone();
        std::thread::Builder::new()
            .name("test-zone-answerer-late-holder".to_string())
            .spawn(move || acquire_loop_at(registry, port, daemon_channel, status))
            .expect("the answerer's thread spawns");
        assert_eq!(
            await_status(
                || probe.get(),
                "the answerer never said why this VM's names answer nothing"
            ),
            ZoneAnswererStatus::PortHeldNoChannel { port },
            "the first pass against a hold with no channel warns, exactly once"
        );

        hold_channel(
            &channel,
            Arc::new(RegisteredTables::new()),
            None,
            // SAFETY: geteuid only reads the process's own uid.
            unsafe { libc::geteuid() },
        )
        .expect("the holder's channel binds beside the foreign hold");
        // A table change wakes the loop at once instead of at the port-recheck cadence.
        pinger.register(BoxRegistration::new(
            "late",
            Ipv4Addr::new(100, 64, 0, 11),
            Ipv4Addr::new(127, 0, 64, 11),
        ));

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let decided = probe.get();
            if decided == (ZoneAnswererStatus::Registered { port }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the daemon never registered with the holder that came up \
                 beside the hold (status: {decided:?})"
            );
            std::thread::sleep(Duration::from_millis(50));
        }

        // Awaited, because the loop writes the Registered status before it logs the announcement.
        // The line must name this test's channel so a co-resident test's publish cannot satisfy it.
        let channel_text = channel.to_string_lossy().into_owned();
        await_log(
            &buf,
            |line| {
                line.contains("registered this table's zone rows")
                    && line.contains(channel_text.as_str())
            },
            "the first publish after a warn must still name its holder at info",
        );
    }

    // ── the installed service ───────────────────────────────────────────────

    #[test]
    fn answerer_service_answers_rows_from_two_nodes() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let (port, channel, listener, channel_listener) = service_sockets(&dir);
        let (stop, _handle) = start_service(listener, channel_listener);

        let a = connect_and_publish(
            &channel,
            "vm-a",
            vec![published_row("web-a", Ipv4Addr::new(127, 0, 64, 9))],
        )
        .expect("the service accepts the first node");
        assert_eq!(
            a.holder, SERVICE_HOLDER,
            "the installed service names itself in the hello ack"
        );
        let b = connect_and_publish(
            &channel,
            "vm-b",
            vec![published_row("web-b", Ipv4Addr::new(127, 0, 64, 10))],
        )
        .expect("the service accepts the second node");
        assert_eq!(
            b.holder, SERVICE_HOLDER,
            "the installed service names itself in the hello ack"
        );
        assert!(
            a.refused.is_empty() && b.refused.is_empty(),
            "no row of either node is refused: {:?} / {:?}",
            a.refused,
            b.refused
        );

        let reply = await_answer(
            || query(port, "web-a.min.internal.", RecordType::A),
            "the service never answered the first node's name",
        );
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::new(127, 0, 64, 9),
            "the first node's name answers at the address it published"
        );
        let reply = await_answer(
            || query(port, "web-b.min.internal.", RecordType::A),
            "the service never answered the second node's name",
        );
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::new(127, 0, 64, 10),
            "the second node's name answers at the address it published"
        );

        let reply = await_answer(
            || query(port, "host.min.internal.", RecordType::A),
            "the service never answered the host's own name",
        );
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::LOCALHOST,
            "the host's own name is the service's row, at the host loopback"
        );
        let reply = query(port, "minimald.min.internal.", RecordType::A)
            .expect("the node's shared name answers while a node is connected");
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::LOCALHOST,
            "the node's shared name is the service's row, live while nodes are"
        );

        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn helper_publishes_when_service_holds_the_port() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let (port, channel, listener, channel_listener) = service_sockets(&dir);
        let (stop, _handle) = start_service(listener, channel_listener);

        // The subscriber is set inside the spawned thread, which is where the acquisition logs.
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let (registry, web) = web_registry();
        let status = AnswererStatus::starting();
        let probe = status.clone();
        let daemon_channel = channel.clone();
        std::thread::Builder::new()
            .name("test-zone-helper".to_string())
            .spawn(move || {
                let _guard = tracing::subscriber::set_default(subscriber);
                acquire_loop_at(registry, port, daemon_channel, status);
            })
            .expect("the helper's thread spawns");

        assert_eq!(
            await_status(
                || probe.get(),
                "the helper never said what the machine's answerer is"
            ),
            ZoneAnswererStatus::ManagerHeld { port },
            "a daemon whose channel the service holds publishes, and reports the service"
        );

        let reply = await_answer(
            || query(port, "web.min.internal.", RecordType::A),
            "the helper's name never answered through the service",
        );
        assert_eq!(
            a_answer(&reply),
            web,
            "the helper's name answers at its own address, through the service"
        );

        let channel_text = channel.to_string_lossy().into_owned();
        await_log(
            &buf,
            |line| {
                line.contains("registered this table's zone rows")
                    && line.contains("the manager-held answerer service")
                    && line.contains(&channel_text)
            },
            "the helper's start line never announced its publish",
        );

        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn answerer_channel_refuses_foreign_uid() {
        let _slots = hold_refusal_slots();
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let listener = UnixListener::bind(&channel).expect("the channel binds");
        let registered = Arc::new(RegisteredTables::new());
        let tables = Arc::clone(&registered);
        // SAFETY: geteuid only reads the process's own uid. The xor flips the low bit, so the uid
        // is never the test process's own.
        let expected_uid = unsafe { libc::geteuid() } ^ 1;

        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let stop = Arc::new(AtomicBool::new(false));
        let gate = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("test-zone-gate".to_string())
            .spawn(move || {
                let _guard = tracing::subscriber::set_default(subscriber);
                serve_channel(
                    listener,
                    registered,
                    expected_uid,
                    None,
                    SERVICE_HOLDER,
                    gate,
                );
            })
            .expect("the gate's thread spawns");

        let refused = connect_and_publish(
            &channel,
            "vm-a",
            vec![published_row("web-a", Ipv4Addr::new(127, 0, 64, 9))],
        );
        let Err(refused) = refused else {
            panic!("a channel peer with a foreign uid is refused");
        };
        // SAFETY: geteuid only reads the process's own uid.
        let peer_uid = unsafe { libc::geteuid() };
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
        let reason = refused.to_string();
        assert!(
            reason.contains(&format!("serves uid {expected_uid}"))
                && reason.contains(&format!("(uid {peer_uid}) is refused"))
                && reason.contains("multi-operator hosts are not supported"),
            "the refusal names both uids and why: {reason}"
        );

        assert!(tables.is_empty(), "the refused peer's rows were never held");

        // SAFETY: geteuid only reads the process's own uid.
        let own_uid = unsafe { libc::geteuid() };
        await_log(
            &buf,
            |line| {
                line.contains("refused an answerer channel connection from a foreign uid")
                    && line.contains(&format!("peer_uid={own_uid}"))
                    && line.contains(&format!("service_uid={expected_uid}"))
            },
            "the gate never warned about the foreign peer",
        );

        stop.store(true, Ordering::SeqCst);
        handle
            .join()
            .expect("the gate's thread ends when its stop is set");
    }

    #[test]
    fn a_connect_the_socket_mode_refuses_names_the_other_account() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: geteuid only reads the process's own uid.
        if unsafe { libc::geteuid() } == 0 {
            // Root connects through any mode, so there is no refusal to see.
            return;
        }
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let _listener = UnixListener::bind(&channel).expect("the channel binds");
        std::fs::set_permissions(&channel, std::fs::Permissions::from_mode(0o000))
            .expect("the channel's mode is set");
        let Err(refused) = connect_and_publish(&channel, "vm-a", Vec::new()) else {
            panic!("a connect the socket's mode refuses never publishes");
        };
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
        assert_eq!(refused.to_string(), FOREIGN_CHANNEL_CONNECT);
    }

    #[test]
    fn foreign_refusal_warns_are_rate_limited() {
        let _slots = hold_refusal_slots();
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let listener = UnixListener::bind(&channel).expect("the channel binds");
        let registered = Arc::new(RegisteredTables::new());
        let tables = Arc::clone(&registered);
        // SAFETY: geteuid only reads the process's own uid; the xor flips
        // the low bit, so this test's connects are foreign.
        let expected_uid = unsafe { libc::geteuid() } ^ 1;

        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let stop = Arc::new(AtomicBool::new(false));
        let gate = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("test-zone-warn-rate".to_string())
            .spawn(move || {
                let _guard = tracing::subscriber::set_default(subscriber);
                serve_channel(
                    listener,
                    registered,
                    expected_uid,
                    None,
                    SERVICE_HOLDER,
                    gate,
                );
            })
            .expect("the gate's thread spawns");

        // The connects run in parallel so the gate accepts them back-to-back inside one window.
        let connects = std::thread::scope(|scope| {
            (0..(FOREIGN_WARN_RATE_PER_SECOND * 4))
                .map(|_| {
                    scope.spawn(|| {
                        connect_and_publish(
                            &channel,
                            "vm-a",
                            vec![published_row("web-a", Ipv4Addr::new(127, 0, 64, 9))],
                        )
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|joined| joined.join().expect("the connect's thread ends"))
                .collect::<Vec<_>>()
        });
        assert!(
            connects.iter().all(|connect| connect.is_err()),
            "every foreign peer of the burst is refused, none served"
        );
        assert!(tables.is_empty(), "none of the burst's rows were ever held");

        // The scope joined every connect and the accept loop writes each warn before the refusal
        // it names, so once one warn is visible they have all been written.
        await_log(
            &buf,
            |line| line.contains("refused an answerer channel connection from a foreign uid"),
            "the gate never warned about the foreign peers",
        );
        let warns = buf
            .contents()
            .lines()
            .filter(|line| {
                line.contains("refused an answerer channel connection from a foreign uid")
            })
            .count();
        // A loaded runner can spread the burst over a second window.
        assert!(
            (1..=FOREIGN_WARN_RATE_PER_SECOND * 2).contains(&warns),
            "a burst is capped at the warn rate, not one line per peer: {warns}"
        );

        stop.store(true, Ordering::SeqCst);
        handle
            .join()
            .expect("the gate's thread ends when its stop is set");
    }

    /// A node whose hello reaches the channel after the connect is accepted
    /// is still served: the accepted connection blocks on its bounded hello
    /// read rather than inheriting the poll-mode listener's O_NONBLOCK (the
    /// macOS default), which would drop the connect unanswered.
    #[test]
    fn answerer_channel_serves_a_late_hello() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let listener = UnixListener::bind(&channel).expect("the channel binds");
        // SAFETY: geteuid only reads the process's own uid.
        let expected_uid = unsafe { libc::geteuid() };
        let stop = Arc::new(AtomicBool::new(false));
        let gate = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("test-zone-late-hello".to_string())
            .spawn(move || {
                serve_channel(
                    listener,
                    Arc::new(RegisteredTables::new()),
                    expected_uid,
                    None,
                    SERVICE_HOLDER,
                    gate,
                );
            })
            .expect("the channel's thread spawns");

        let mut stream = UnixStream::connect(&channel).expect("the channel accepts");
        // Longer than one accept poll slice, so the answerer has accepted
        // the connect and started its hello read before the hello is sent.
        std::thread::sleep(CONNECTION_POLL * 2);
        stream
            .set_read_timeout(Some(CHANNEL_REPLY_TIMEOUT))
            .expect("the read bound arms");
        write_line(
            &mut stream,
            &Hello {
                node: "vm-late".to_string(),
                version: CHANNEL_PROTOCOL_VERSION,
            },
        )
        .expect("the hello is written");
        let reply = read_reply_line(&mut stream)
            .expect("the hello reply reads")
            .expect("the answerer answered the late hello");
        let reply: RegistrationReply =
            serde_json_lenient::from_str(reply.trim()).expect("the hello reply parses");
        assert!(reply.ok, "the late hello is acked: {:?}", reply.error);

        drop(stream);
        stop.store(true, Ordering::SeqCst);
        handle
            .join()
            .expect("the channel's thread ends when its stop is set");
    }

    #[test]
    fn answerer_channel_refuses_a_hello_from_the_previous_protocol_version() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let listener = UnixListener::bind(&channel).expect("the channel binds");
        // SAFETY: geteuid only reads the process's own uid.
        let expected_uid = unsafe { libc::geteuid() };
        let registered = Arc::new(RegisteredTables::new());
        let tables = Arc::clone(&registered);
        let stop = Arc::new(AtomicBool::new(false));
        let gate = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("test-zone-old-hello".to_string())
            .spawn(move || {
                serve_channel(listener, tables, expected_uid, None, SERVICE_HOLDER, gate);
            })
            .expect("the channel's thread spawns");

        let previous = CHANNEL_PROTOCOL_VERSION - 1;
        let mut stream = UnixStream::connect(&channel).expect("the channel accepts");
        stream
            .set_read_timeout(Some(CHANNEL_REPLY_TIMEOUT))
            .expect("the read bound arms");
        write_line(
            &mut stream,
            &Hello {
                node: "vm-old".to_string(),
                version: previous,
            },
        )
        .expect("the hello is written");
        let reply = read_reply_line(&mut stream)
            .expect("the hello reply reads")
            .expect("the answerer answered the old hello");
        let reply: RegistrationReply =
            serde_json_lenient::from_str(reply.trim()).expect("the hello reply parses");
        assert!(
            !reply.ok,
            "a hello from another protocol version is refused"
        );
        assert_eq!(
            reply.error.as_deref(),
            Some(
                format!(
                    "this answerer speaks channel protocol {CHANNEL_PROTOCOL_VERSION}; the node \
                     said {previous}"
                )
                .as_str()
            ),
            "answerers from earlier releases send this text, and a node reads it"
        );
        assert_eq!(
            read_reply_line(&mut stream).expect("the read ends before its bound"),
            None,
            "the answerer closes the connection after the refusal"
        );
        assert!(
            registered.is_empty(),
            "a refused node's rows are never held"
        );

        stop.store(true, Ordering::SeqCst);
        handle
            .join()
            .expect("the channel's thread ends when its stop is set");
    }

    #[test]
    fn an_older_installed_service_names_finalize_install_in_the_address_refusal() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        private_test_dir(&channel);
        let marker = dir.path().join("install-marker");
        std::fs::write(&marker, b"").expect("the install marker writes");
        let listener = UnixListener::bind(&channel).expect("the service's channel binds");
        // The reply the previous protocol version's service gives, verbatim.
        let previous = CHANNEL_PROTOCOL_VERSION - 1;
        let refusal = format!(
            "{{\"ok\":false,\"error\":\"this answerer speaks channel protocol {previous}; the \
             node said {CHANNEL_PROTOCOL_VERSION}\"}}\n"
        );
        std::thread::Builder::new()
            .name("test-zone-older-service".to_string())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let mut partial = Vec::new();
                    if read_line_resumable(&mut stream, &mut partial).is_ok() {
                        let _sent = stream.write_all(refusal.as_bytes());
                    }
                }
            })
            .expect("the older service's thread spawns");

        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds loopback");
        let port = probe.local_addr().expect("the probe names its port").port();
        drop(probe);
        let (registry, _) = web_registry();
        let status = AnswererStatus::starting();
        let daemon_status = status.clone();
        let paths = ChannelPaths {
            global: channel,
            interim: dir.path().join("no-interim-channel.sock"),
            marker,
            release_window: RELEASE_WINDOW,
        };
        std::thread::Builder::new()
            .name("test-zone-newer-daemon".to_string())
            .spawn(move || acquire(registry, port, &paths, "vm-new", &daemon_status))
            .expect("the daemon's thread spawns");

        assert_eq!(
            await_status(
                || status.get(),
                "the daemon never said the service refused it"
            ),
            ZoneAnswererStatus::PortHeldNoChannel { port },
        );
        let refused = status
            .allocate("web")
            .expect_err("no address without an answerer");
        assert_eq!(refused, OLDER_ANSWERER);
        assert!(
            refused.contains("run `min finalize-install` to replace the service"),
            "{refused}"
        );

        let denied = |reason: String| io::Error::new(io::ErrorKind::PermissionDenied, reason);
        assert_eq!(
            no_installed_answerer(&denied(protocol_refusal(
                previous,
                CHANNEL_PROTOCOL_VERSION
            ))),
            OLDER_ANSWERER
        );
        assert_eq!(
            no_installed_answerer(&denied(protocol_refusal(
                CHANNEL_PROTOCOL_VERSION + 1,
                CHANNEL_PROTOCOL_VERSION
            ))),
            NO_ANSWERER
        );
        assert_eq!(
            no_installed_answerer(&denied("this channel refuses every hello".to_string())),
            NO_ANSWERER
        );
        assert_eq!(
            no_installed_answerer(&io::Error::from(io::ErrorKind::TimedOut)),
            NO_ANSWERER
        );
    }

    #[test]
    fn foreign_refusals_past_the_cap_close_bare() {
        let _slots = hold_refusal_slots();
        FOREIGN_REFUSALS_IN_FLIGHT.store(FOREIGN_REFUSALS_MAX, Ordering::SeqCst);
        let (served, mut peer) = UnixStream::pair().expect("a socket pair");
        refuse_foreign_peer(served, 1001, 1000);
        assert_eq!(
            FOREIGN_REFUSALS_IN_FLIGHT.load(Ordering::SeqCst),
            FOREIGN_REFUSALS_MAX,
            "a refusal past the cap takes no slot"
        );
        let _ = peer.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = String::new();
        let read = std::io::Read::read_to_string(&mut peer, &mut buf).expect("the close is read");
        assert_eq!(read, 0, "past the cap the peer is closed bare: {buf:?}");
        FOREIGN_REFUSALS_IN_FLIGHT.store(0, Ordering::SeqCst);
    }

    #[test]
    fn answerer_service_forgets_rows_of_a_gone_node() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let (port, channel, listener, channel_listener) = service_sockets(&dir);

        // The global default, not a thread-local one: the per-node lines are logged from the
        // channel's per-connection threads. It installs once per process because nextest runs each
        // test in its own process.
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("the capturing subscriber installs once per test process");
        let (stop, handle) = start_service(listener, channel_listener);

        let published = connect_and_publish(
            &channel,
            "vm-a",
            vec![published_row("gone", Ipv4Addr::new(127, 0, 64, 9))],
        )
        .expect("the service accepts the node");
        assert!(
            published.refused.is_empty(),
            "the node's row is held: {:?}",
            published.refused
        );
        let reply = await_answer(
            || query(port, "gone.min.internal.", RecordType::A),
            "the service never answered the node's name",
        );
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::new(127, 0, 64, 9),
            "the node's name answers while its connection is up"
        );

        await_log(
            &buf,
            |line| {
                line.contains("a node connected to the zone answerer channel")
                    && line.contains("vm-a")
            },
            "the service never logged the node's connection",
        );
        await_log(
            &buf,
            |line| {
                line.contains("a node published its zone rows to the answerer")
                    && line.contains("gone.min.internal")
            },
            "the service never logged the node's publish",
        );

        drop(published);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let answered = query(port, "gone.min.internal.", RecordType::A)
                .expect("an in-zone lookup is still answered");
            if answered.metadata.response_code == ResponseCode::NXDomain {
                soa_of(&answered);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the gone node's name still answers: {:?}",
                answered.metadata.response_code
            );
            std::thread::sleep(Duration::from_millis(50));
        }

        await_log(
            &buf,
            |line| {
                line.contains("a node disconnected from the zone answerer channel")
                    && line.contains("gone.min.internal")
            },
            "the service never logged the node's withdrawal",
        );

        let reply = query(port, "minimald.min.internal.", RecordType::A)
            .expect("the service still answers the node's name with a negative");
        assert!(
            reply.answers.is_empty(),
            "the node's shared name answers nothing once no node is connected"
        );

        stop.store(true, Ordering::SeqCst);
        let _ = handle;
    }

    #[test]
    fn second_node_publishing_a_held_name_is_refused() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let (port, channel, listener, channel_listener) = service_sockets(&dir);
        let (stop, _handle) = start_service(listener, channel_listener);

        let shared = Ipv4Addr::new(127, 0, 64, 9);
        let a = connect_and_publish(
            &channel,
            "vm-a",
            vec![
                published_row("shared", shared),
                published_row("only-a", Ipv4Addr::new(127, 0, 64, 10)),
            ],
        )
        .expect("the service accepts the first node");
        assert!(
            a.refused.is_empty(),
            "the first publish holds every row: {:?}",
            a.refused
        );

        let b = connect_and_publish(
            &channel,
            "vm-b",
            vec![
                published_row("shared", Ipv4Addr::new(127, 0, 64, 11)),
                published_row("only-b", Ipv4Addr::new(127, 0, 64, 12)),
            ],
        )
        .expect("the service keeps the second node's connection open");
        let [refused] = &b.refused[..] else {
            panic!("the held name is refused, exactly once: {:?}", b.refused);
        };
        assert_eq!(
            refused.name, "shared.min.internal",
            "the refused row is the held name"
        );
        assert!(
            refused.reason.contains("another node (vm-a)")
                && refused.reason.contains("first publisher"),
            "the refusal names the node that keeps the name: {}",
            refused.reason
        );

        let reply = await_answer(
            || query(port, "shared.min.internal.", RecordType::A),
            "the held name never answered",
        );
        assert_eq!(
            a_answer(&reply),
            shared,
            "the first publisher keeps the name at its own address"
        );
        let reply = await_answer(
            || query(port, "only-b.min.internal.", RecordType::A),
            "the second node's other name never answered",
        );
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::new(127, 0, 64, 12),
            "the second node's other row holds, refused row or no"
        );
        let reply = query(port, "only-a.min.internal.", RecordType::A)
            .expect("the first node's other name answers");
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::new(127, 0, 64, 10),
            "the first node's other row is untouched by the refused publish"
        );

        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn answerer_refuses_an_address_outside_the_answer_rule() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let (port, channel, listener, channel_listener) = service_sockets(&dir);
        let (stop, _handle) = start_service(listener, channel_listener);

        let published = connect_and_publish(
            &channel,
            "vm-a",
            vec![
                published_row("far", Ipv4Addr::new(100, 64, 0, 9)),
                published_row("near", Ipv4Addr::new(127, 0, 64, 9)),
                published_row("loop", Ipv4Addr::LOCALHOST),
            ],
        )
        .expect("the service keeps the node's connection: the refusal is a row's");
        let [refused] = &published.refused[..] else {
            panic!(
                "the out-of-range row is refused, exactly once: {:?}",
                published.refused
            );
        };
        assert_eq!(
            refused.name, "far.min.internal",
            "the refused row is the out-of-range one"
        );
        assert!(
            refused.reason.contains("outside the host-answerable range"),
            "the refusal names the range rule: {}",
            refused.reason
        );

        let reply = await_answer(
            || query(port, "near.min.internal.", RecordType::A),
            "the reserved-range name never answered",
        );
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::new(127, 0, 64, 9),
            "the reserved-range row holds"
        );
        let reply = query(port, "loop.min.internal.", RecordType::A)
            .expect("the host-loopback name answers");
        assert_eq!(
            a_answer(&reply),
            Ipv4Addr::LOCALHOST,
            "the host-loopback row holds"
        );

        let reply = await_answer(
            || query(port, "far.min.internal.", RecordType::A),
            "the refused name never answered its negative",
        );
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::NXDomain,
            "a name whose only row was refused answers NXDOMAIN"
        );
        soa_of(&reply);

        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn nodes_republish_after_a_service_restart() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds loopback");
        let port = probe.local_addr().expect("the probe names its port").port();
        drop(probe);
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
            .expect("the service's listener binds the hook port");
        let channel_listener = UnixListener::bind(&channel).expect("the service's channel binds");

        let (stop, handle) = start_service(
            listener
                .try_clone()
                .expect("the manager re-hands its listener"),
            channel_listener
                .try_clone()
                .expect("the manager re-hands its channel"),
        );

        let (a_registry, a_web) = named_box_registry("web-a", 9);
        let (b_registry, b_web) = named_box_registry("web-b", 10);
        let a_status = AnswererStatus::starting();
        let a_probe = a_status.clone();
        let a_channel = channel.clone();
        std::thread::Builder::new()
            .name("test-zone-daemon-a".to_string())
            .spawn(move || acquire_loop_at(a_registry, port, a_channel, a_status))
            .expect("the first daemon's thread spawns");
        let b_status = AnswererStatus::starting();
        let b_probe = b_status.clone();
        let b_channel = channel.clone();
        std::thread::Builder::new()
            .name("test-zone-daemon-b".to_string())
            .spawn(move || acquire_loop_at(b_registry, port, b_channel, b_status))
            .expect("the second daemon's thread spawns");

        assert_eq!(
            await_status(
                || a_probe.get(),
                "the first daemon never said what the machine's answerer is"
            ),
            ZoneAnswererStatus::ManagerHeld { port },
            "the first daemon published to the service"
        );
        assert_eq!(
            await_status(
                || b_probe.get(),
                "the second daemon never said what the machine's answerer is"
            ),
            ZoneAnswererStatus::ManagerHeld { port },
            "the second daemon published to the service"
        );
        let reply = await_answer(
            || query(port, "web-a.min.internal.", RecordType::A),
            "the first daemon's name never answered",
        );
        assert_eq!(
            a_answer(&reply),
            a_web,
            "the first daemon's name answers at its own address"
        );
        let reply = query(port, "web-b.min.internal.", RecordType::A)
            .expect("the second daemon's name answers");
        assert_eq!(
            a_answer(&reply),
            b_web,
            "the second daemon's name answers at its own address"
        );

        // The old run's channel thread must be gone before the new run accepts on the same sockets.
        // A stop is honoured within one poll slice, and three slices is far past the whole loop.
        stop.store(true, Ordering::SeqCst);
        handle.join().expect("the service's first run ends");
        std::thread::sleep(CONNECTION_POLL * 3);
        let (stop, handle) = start_service(
            listener
                .try_clone()
                .expect("the manager re-hands its listener"),
            channel_listener
                .try_clone()
                .expect("the manager re-hands its channel"),
        );

        let reply = await_a_record(
            || query(port, "web-a.min.internal.", RecordType::A),
            "the first daemon never re-published after the restart",
        );
        assert_eq!(
            a_answer(&reply),
            a_web,
            "the first daemon's name answers again, at its own address"
        );
        let reply = await_a_record(
            || query(port, "web-b.min.internal.", RecordType::A),
            "the second daemon never re-published after the restart",
        );
        assert_eq!(
            a_answer(&reply),
            b_web,
            "the second daemon's name answers again, at its own address"
        );
        // The SOA minimum a host resolver caches a negative by (RFC 2308) must not exceed the A
        // answer's TTL, so a lookup in the restart window cannot outlive it in the negative cache.
        let positive = reply
            .answers
            .first()
            .expect("the re-published name answers a record")
            .ttl;
        let negative = query(port, "nobody-here.min.internal.", RecordType::A)
            .expect("an unknown name is answered after the restart");
        assert_eq!(negative.metadata.response_code, ResponseCode::NXDomain);
        let soa = soa_of(&negative);
        let RData::SOA(rdata) = &soa.data else {
            panic!("the negative carries the zone's SOA");
        };
        assert!(
            rdata.minimum <= positive && soa.ttl <= positive,
            "the negative TTL (SOA minimum {} s, record {} s) must not outlive the \
             positive TTL ({positive} s)",
            rdata.minimum,
            soa.ttl
        );
        await_status_is(
            &a_probe,
            ZoneAnswererStatus::ManagerHeld { port },
            "the first daemon never re-published its status",
        );
        await_status_is(
            &b_probe,
            ZoneAnswererStatus::ManagerHeld { port },
            "the second daemon never re-published its status",
        );

        stop.store(true, Ordering::SeqCst);
        let _ = handle;
    }

    /// A present channel that refuses is an error and never a reason to host. A connect starts a
    /// socket-activated service, so a healthy answerer always answers one.
    #[test]
    fn present_channel_that_refuses_is_an_error_not_a_host() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        // A channel that accepts the connect and refuses the hello, as a version-mismatched
        // service does.
        let listener = UnixListener::bind(&channel).expect("the refusing channel binds");
        let stop = Arc::new(AtomicBool::new(false));
        let gate = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("test-zone-refusing-channel".to_string())
            .spawn(move || {
                for stream in listener.incoming() {
                    if gate.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(mut stream) = stream else { continue };
                    let mut line = String::new();
                    let mut byte = [0u8; 1];
                    while !line.contains('\n') {
                        match stream.read(&mut byte) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => line.push(byte[0] as char),
                        }
                    }
                    let _ = stream.write_all(
                        b"{\"ok\":false,\"error\":\"this channel refuses every hello\"}\n",
                    );
                }
            })
            .expect("the refusing service's thread spawns");

        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds loopback");
        let port = probe.local_addr().expect("the probe names its port").port();
        drop(probe);

        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let (registry, _) = web_registry();
        let status = AnswererStatus::starting();
        let status_probe = status.clone();
        std::thread::Builder::new()
            .name("test-zone-refused-channel".to_string())
            .spawn(move || {
                let _guard = tracing::subscriber::set_default(subscriber);
                acquire_loop_at(registry, port, channel, status);
            })
            .expect("the daemon's thread spawns");

        assert_eq!(
            await_status(
                || status_probe.get(),
                "the daemon never said why this VM's names answer nothing"
            ),
            ZoneAnswererStatus::PortHeldNoChannel { port },
            "a present channel that refuses is surfaced as an error"
        );

        assert!(
            query(port, "host.min.internal.", RecordType::A).is_none(),
            "the daemon must not host the answerer over a present channel, \
             even with the hook port free"
        );

        await_log(
            &buf,
            |line| line.contains("did not answer"),
            "the daemon never warned why it published nothing",
        );
        stop.store(true, Ordering::Relaxed);
        // The refusing service gives up its socket so the temp dir can go.
        let _ = std::fs::remove_file(dir.path().join(CHANNEL_SOCK_FILE));
    }

    /// A leftover socket file with no listener is not a machine answerer. A service manager's
    /// socket never refuses a connect, so the daemon takes the answerer and replaces the file with
    /// its own channel.
    #[test]
    fn a_dead_holders_socket_file_does_not_wedge_the_machine() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channel socket");
        let channel = dir.path().join(CHANNEL_SOCK_FILE);
        let listener = UnixListener::bind(&channel).expect("the dead channel binds");
        drop(listener);

        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds loopback");
        let port = probe.local_addr().expect("the probe names its port").port();
        drop(probe);

        let (registry, web) = web_registry();
        let status = AnswererStatus::starting();
        let status_probe = status.clone();
        let channel_probe = channel.clone();
        std::thread::Builder::new()
            .name("test-zone-corpse-channel".to_string())
            .spawn(move || acquire_loop_at(registry, port, channel_probe, status))
            .expect("the daemon's thread spawns");

        assert_eq!(
            await_status(
                || status_probe.get(),
                "the daemon never took the machine's answerer over the leftover"
            ),
            ZoneAnswererStatus::Holder { port },
            "a dead holder's socket file is not a channel: the next daemon hosts"
        );

        let reply = query(port, "web.min.internal.", RecordType::A)
            .expect("the recovering daemon answers the zone");
        assert_eq!(
            a_answer(&reply),
            web,
            "the box zone answers from the daemon that took over the leftover"
        );

        // The channel is bound right after the holder's status flips, so poll briefly.
        let deadline = Instant::now() + Duration::from_secs(5);
        while UnixStream::connect(&channel).is_err() {
            assert!(
                Instant::now() < deadline,
                "the holder re-bound the channel over the dead file"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn test_paths(dir: &tempfile::TempDir, window: Duration) -> ChannelPaths {
        private_test_dir(&dir.path().join(CHANNEL_SOCK_FILE));
        ChannelPaths {
            global: dir.path().join("global.sock"),
            interim: dir.path().join(CHANNEL_SOCK_FILE),
            marker: dir.path().join("installed.marker"),
            release_window: window,
        }
    }

    fn free_port() -> u16 {
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds loopback");
        probe.local_addr().expect("the probe names its port").port()
    }

    fn start_daemon(
        registry: BoxRegistry,
        port: u16,
        paths: ChannelPaths,
        node: &str,
    ) -> AnswererStatus {
        let status = AnswererStatus::starting();
        let probe = status.clone();
        let node = node.to_string();
        std::thread::Builder::new()
            .name("test-zone-daemon".to_string())
            .spawn(move || acquire(registry, port, &paths, &node, &status))
            .expect("the daemon's thread spawns");
        probe
    }

    #[test]
    fn interim_host_allocates_without_a_service_or_a_resolver_hook() {
        let dir = tempfile::TempDir::new().expect("a temp dir");
        let port = free_port();
        let status = start_daemon(
            web_registry().0,
            port,
            test_paths(&dir, RELEASE_WINDOW),
            "node-without-service",
        );
        await_status_is(
            &status,
            ZoneAnswererStatus::Holder { port },
            "the node never hosted the interim",
        );
        let first = status
            .allocate("box-a")
            .expect("the interim hands out an address");
        let second = status.allocate("box-b").expect("and another");
        assert!(
            in_box_range(first) && in_box_range(second) && first != second,
            "the interim allocates distinct box addresses: {first}, {second}"
        );
    }

    /// A released address is quarantined for the positive answer TTL, because a host resolver may
    /// still answer the old name with it that long. Driven on an injected clock.
    #[test]
    fn released_address_is_not_reused_within_the_answer_ttl() {
        let ttl = Duration::from_secs(u64::from(zone_answer::ANSWER_TTL_SECS));
        assert_eq!(
            REUSE_QUARANTINE, ttl,
            "the quarantine is the served answer TTL"
        );
        let t0 = Instant::now();
        let mut book = AddressBook::default();
        let a = book
            .allocate_at("node-a", "a", t0, range_present)
            .expect(".2");
        let b = book
            .allocate_at("node-a", "b", t0, range_present)
            .expect(".3");
        assert_eq!(
            (a, b),
            (Ipv4Addr::new(127, 0, 64, 2), Ipv4Addr::new(127, 0, 64, 3))
        );

        assert_eq!(book.release_at("node-a", "a", t0), Some(a));
        let inside = (t0 + ttl).checked_sub(Duration::from_millis(1)).unwrap();
        let c = book
            .allocate_at("node-b", "c", inside, range_present)
            .expect("a fresh address");
        assert_eq!(
            c,
            Ipv4Addr::new(127, 0, 64, 4),
            "the quarantined .2 is skipped"
        );
        assert!(
            book.claim_at("node-b", "intruder", a, inside).is_err(),
            "another box's claim of a quarantined address is refused"
        );

        assert_eq!(
            book.release_at("node-b", "c", t0 + Duration::from_secs(5)),
            Some(c)
        );
        let after_a = t0 + ttl;
        assert_eq!(
            book.allocate_at("node-b", "d", after_a, range_present),
            Ok(a),
            "the lowest address whose quarantine has passed"
        );
        let e = book
            .allocate_at("node-b", "e", after_a, range_present)
            .expect("the next fresh one");
        assert_eq!(
            e,
            Ipv4Addr::new(127, 0, 64, 5),
            "the still-quarantined .4 is skipped"
        );

        assert_eq!(book.release_at("node-a", "b", after_a), Some(b));
        assert_eq!(
            book.allocate_at("node-a", "b", after_a, range_present),
            Ok(b),
            "a box re-registered gets its own address back"
        );

        let mut full = AddressBook::default();
        let (first, last) = switch::box_loopback_interior();
        for (index, _) in (u32::from(first)..=u32::from(last)).enumerate() {
            full.allocate_at("node-a", &format!("box{index}"), t0, range_present)
                .expect("the range holds it");
        }
        let freed = full.release_at("node-a", "box0", t0).expect("box0 held .2");
        let refused = full
            .allocate_at(
                "node-b",
                "late",
                t0 + Duration::from_secs(10),
                range_present,
            )
            .expect_err("nothing is free outside the quarantine");
        assert!(
            refused.contains("released in the last 15 s") && refused.contains("frees in 5 s"),
            "the refusal names the quarantine and the wait: {refused}"
        );
        assert_eq!(
            full.allocate_at("node-b", "late", t0 + ttl, range_present),
            Ok(freed),
            "once the TTL has passed the address is handed out"
        );
    }

    #[test]
    fn an_unbindable_host_is_handed_the_interim_and_the_book_stays_empty() {
        let now = Instant::now();
        let mut book = AddressBook::default();
        assert_eq!(
            book.allocate_at("node-a", "web", now, range_absent),
            Ok(Ipv4Addr::LOCALHOST),
            "a host that cannot bind the range gets the interim"
        );
        assert!(
            book.held.is_empty() && book.released.is_empty(),
            "the interim hand records nothing"
        );
        for name in ["api", "db", "worker"] {
            assert_eq!(
                book.allocate_at("node-a", name, now, range_absent),
                Ok(Ipv4Addr::LOCALHOST),
                "every box of an unbindable host shares the interim"
            );
        }
        assert_eq!(
            book.allocate_at("node-a", "web", now, range_absent),
            Ok(Ipv4Addr::LOCALHOST),
            "the interim hand is idempotent per box"
        );
        assert!(
            book.held.is_empty() && book.released.is_empty(),
            "repeated interim hands never exhaust or quarantine"
        );
    }

    fn range_present() -> RangeProbe {
        switch::loopback::probe_over(switch::loopback::range_hosts(), |_| Ok(()))
    }

    /// The box range as a host whose `lo0` carries none of the aliases (a
    /// stock macOS before `min finalize-install`) reads it.
    fn range_absent() -> RangeProbe {
        switch::loopback::probe_over(switch::loopback::range_hosts(), |_| {
            Err(io::ErrorKind::AddrNotAvailable.into())
        })
    }

    /// The interim hand stands in for a box created while the host lacks the range. A box created
    /// at the interim keeps 127.0.0.1 because its resume never asks the book
    /// (`control::resume_reply`).
    #[test]
    fn a_host_that_becomes_bindable_hands_out_range_addresses_again() {
        let now = Instant::now();
        let mut book = AddressBook::default();
        assert_eq!(
            book.allocate_at("node-a", "web", now, range_absent),
            Ok(Ipv4Addr::LOCALHOST),
            "before the aliases arrive the interim stands in"
        );
        let api = book
            .allocate_at("node-a", "api", now, range_present)
            .expect("the range answers once the host binds it");
        assert!(
            in_box_range(api),
            "a new box gets an address out of the range: {api}"
        );
        assert_eq!(
            book.allocate_at("node-a", "api", now, range_absent),
            Ok(api),
            "a re-ask hands back the recorded address"
        );
    }

    /// The probe's verdict is whole-range (`switch::loopback`): a host with only some of the
    /// aliases reads absent and hands the interim.
    #[test]
    fn a_partial_alias_set_is_handed_the_interim() {
        let mut book = AddressBook::default();
        let partial = || {
            switch::loopback::probe_over(switch::loopback::range_hosts(), |address| {
                if address.octets()[3] < 128 {
                    Ok(())
                } else {
                    Err(io::ErrorKind::AddrNotAvailable.into())
                }
            })
        };
        assert_eq!(
            book.allocate_at("node-a", "web", Instant::now(), partial),
            Ok(Ipv4Addr::LOCALHOST),
            "a partial alias set reads as absent"
        );
        assert!(book.held.is_empty() && book.released.is_empty());
    }

    #[test]
    fn a_box_gets_its_own_address_back_without_the_probe() {
        let t0 = Instant::now();
        let mut book = AddressBook::default();
        let web = book
            .allocate_at("node-a", "web", t0, range_present)
            .expect("the range binds");
        assert_eq!(
            book.allocate_at("node-a", "web", t0, range_absent),
            Ok(web),
            "a held address is handed back as it stands"
        );
        assert_eq!(book.release_at("node-a", "web", t0), Some(web));
        assert_eq!(
            book.allocate_at("node-a", "web", t0, range_absent),
            Ok(web),
            "a quarantined own address is handed back too"
        );
    }

    #[test]
    fn a_resume_keeps_its_address_in_a_book_with_no_record_of_it() {
        let mut book = AddressBook::default();
        let (first, _) = switch::box_loopback_interior();
        let kept = Ipv4Addr::from(u32::from(first) + 3);
        assert_eq!(
            book.allocate_keeping_at("node-a", "web", Some(kept), Instant::now(), range_absent),
            Ok(kept),
            "the box's own address comes back without the probe"
        );
        assert_eq!(
            book.allocate_at("node-a", "web", Instant::now(), range_absent),
            Ok(kept),
            "and it is recorded against the box"
        );
        assert_eq!(
            book.allocate_keeping_at("node-b", "api", Some(kept), Instant::now(), range_absent),
            Ok(Ipv4Addr::LOCALHOST),
            "an address another box holds is not kept"
        );
        assert_eq!(
            book.allocate_keeping_at(
                "node-a",
                "db",
                Some(Ipv4Addr::new(127, 0, 0, 9)),
                Instant::now(),
                range_absent
            ),
            Ok(Ipv4Addr::LOCALHOST),
            "an address outside the box range is not kept"
        );
    }

    #[test]
    fn a_probe_error_refuses_the_allocation() {
        let mut book = AddressBook::default();
        let refused = book
            .allocate_at("node-a", "web", Instant::now(), || {
                switch::loopback::probe_over(switch::loopback::range_hosts(), |_| {
                    Err(io::ErrorKind::PermissionDenied.into())
                })
            })
            .expect_err("a probe error is not an absent range");
        assert!(
            refused.contains("could not check that it can listen on the box range")
                && refused.contains("127.0.64.1 refused the bind (PermissionDenied)"),
            "the refusal names the address the probe was refused at: {refused}"
        );
        assert!(book.held.is_empty() && book.released.is_empty());
    }

    /// Under test the default probe reads the range present, so service-path tests hand distinct
    /// range addresses on hosts without the aliases.
    #[test]
    fn a_default_book_allocates_through_its_own_probe() {
        let mut book = AddressBook::default();
        assert!(in_box_range(
            book.allocate("node-a", "web").expect("present")
        ));
        book.range_probe = range_absent;
        assert_eq!(book.allocate("node-a", "api"), Ok(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn two_nodes_never_share_a_box_address() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the service");
        let (port, channel, listener, channel_listener) = service_sockets(&dir);
        let (stop, _handle) = start_service(listener, channel_listener);
        let paths = || ChannelPaths {
            global: dir.path().join("no-global.sock"),
            interim: channel.clone(),
            marker: dir.path().join("no-marker"),
            release_window: RELEASE_WINDOW,
        };
        let empty_registry = || {
            let registry = BoxRegistry::new(SUBNET);
            registry.register_node_namespace(7654);
            registry
        };
        let node_a = node_id_for(&dir.path().join("state-a"), "default");
        let node_b = node_id_for(&dir.path().join("state-b"), "default");
        let a = start_daemon(empty_registry(), port, paths(), &node_a);
        let b = start_daemon(empty_registry(), port, paths(), &node_b);
        await_status_is(
            &a,
            ZoneAnswererStatus::ManagerHeld { port },
            "node a never reached the service",
        );
        await_status_is(
            &b,
            ZoneAnswererStatus::ManagerHeld { port },
            "node b never reached the service",
        );

        let a_web = a
            .allocate("web")
            .expect("node a's box is handed an address");
        let b_web = b
            .allocate("web")
            .expect("node b's box is handed an address");
        assert_eq!(
            a_web,
            Ipv4Addr::new(127, 0, 64, 2),
            "the lowest box address first"
        );
        assert_eq!(
            b_web,
            Ipv4Addr::new(127, 0, 64, 3),
            "the next free one for node b"
        );
        assert_ne!(a_web, b_web, "two nodes never share a box address");
        assert_eq!(
            a.allocate("web"),
            Ok(a_web),
            "asking again for the same box hands back the same address"
        );
        let a_db = a.allocate("db").expect("node a's second box");
        assert!(
            a_db != a_web && a_db != b_web && in_box_range(a_db),
            "a third box takes a third address: {a_db}"
        );

        let node_c = node_id_for(&dir.path().join("state-c"), "default");
        let intruder = connect_and_publish(
            &channel,
            &node_c,
            vec![
                published_row("intruder", a_web),
                published_row("network", Ipv4Addr::new(127, 0, 64, 0)),
                published_row("one", Ipv4Addr::new(127, 0, 64, 1)),
                published_row("broadcast", Ipv4Addr::new(127, 0, 64, 255)),
            ],
        )
        .expect("node c's connection is served");
        assert_eq!(
            intruder.refused.len(),
            4,
            "every row is refused: {:?}",
            intruder.refused
        );
        assert!(
            intruder.refused[0].reason.contains("holds the address"),
            "the held address is refused naming its holder: {}",
            intruder.refused[0].reason
        );
        for refused in &intruder.refused[1..] {
            assert!(
                refused.reason.contains("outside the box address range"),
                "a reserved-range address outside .2-.254 is refused: {}",
                refused.reason
            );
        }
        drop(intruder);

        let shared = Ipv4Addr::new(127, 0, 64, 200);
        let twins = connect_and_publish(
            &channel,
            &node_c,
            vec![
                published_row("left", shared),
                published_row("right", shared),
            ],
        )
        .expect("node c's second connection is served");
        assert_eq!(
            twins.refused.len(),
            1,
            "only the second box is refused: {:?}",
            twins.refused
        );
        assert!(
            twins.refused[0].name.starts_with("right"),
            "the second box is the one refused: {}",
            twins.refused[0].name
        );
        assert!(
            twins.refused[0]
                .reason
                .contains("already carries the address"),
            "the shared address is refused naming the first box: {}",
            twins.refused[0].reason
        );
        drop(twins);

        a.release_address("db");
        let deadline = Instant::now() + Duration::from_secs(10);
        let b_api = loop {
            let address = b.allocate("api").expect("node b's next box");
            if address != a_db || Instant::now() > deadline {
                break address;
            }
            b.release_address("api");
            std::thread::sleep(CONNECTION_POLL);
        };
        assert!(
            b_api != a_db && b_api != a_web && b_api != b_web && in_box_range(b_api),
            "a released address is not handed to another box within the answer TTL: {b_api}"
        );

        let node_d = node_id_for(&dir.path().join("state-d"), "default");
        let mut leaving = connect_and_publish(&channel, &node_d, Vec::new())
            .expect("node d connects")
            .registration;
        let d_box = leaving
            .allocate("box", None)
            .expect("the channel serves node d")
            .expect("node d's box is handed an address");
        drop(leaving);
        std::thread::sleep(CONNECTION_POLL * 3);
        let node_e = node_id_for(&dir.path().join("state-e"), "default");
        let mut arriving = connect_and_publish(&channel, &node_e, Vec::new())
            .expect("node e connects")
            .registration;
        let e_box = arriving
            .allocate("box", None)
            .expect("the channel serves node e")
            .expect("node e's box is handed an address");
        assert_ne!(
            e_box, d_box,
            "a departed node's address is not handed on within the answer TTL"
        );
        drop(arriving);

        stop.store(true, Ordering::SeqCst);
    }

    /// Nothing of a node's state dir or VM name enters either channel path.
    #[test]
    fn channel_path_is_machine_global_across_state_dirs() {
        assert_eq!(
            channel_sock_from(None),
            PathBuf::from(GLOBAL_CHANNEL_SOCK),
            "with no test override the channel is the machine-global path"
        );
        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!(GLOBAL_CHANNEL_SOCK, "/run/minimal/answerer.sock");
            assert_eq!(
                interim_channel_sock_from(Some(PathBuf::from("/run/user/1000")), None, 1000),
                PathBuf::from("/run/user/1000/minimal/answerer-interim.sock"),
                "the interim channel is the operator's, in XDG_RUNTIME_DIR"
            );
            assert_eq!(
                interim_channel_sock_from(None, None, 1000),
                PathBuf::from("/tmp/minimal-1000/answerer-interim.sock"),
                "without XDG_RUNTIME_DIR it falls back to a per-uid /tmp dir"
            );
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                GLOBAL_CHANNEL_SOCK,
                "/Library/Application Support/minimal/run/answerer.sock"
            );
            assert_eq!(
                interim_channel_sock_from(None, Some(PathBuf::from("/Users/op")), 501),
                PathBuf::from(
                    "/Users/op/Library/Application Support/minimal/run/answerer-interim.sock"
                ),
                "the interim channel is the operator's, under their home"
            );
        }
        assert_ne!(
            interim_channel_sock(),
            PathBuf::from(GLOBAL_CHANNEL_SOCK),
            "the interim is never the global channel"
        );
        let a = tempfile::TempDir::new().expect("a first state dir");
        let b = tempfile::TempDir::new().expect("a second state dir");
        assert_ne!(
            node_id_for(a.path(), "default"),
            node_id_for(b.path(), "default"),
            "two state dirs' default VMs are two nodes"
        );
    }

    #[test]
    fn interim_dir_is_created_private_and_a_wide_one_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::TempDir::new().expect("a temp dir");
        let fresh = dir.path().join("fresh").join(INTERIM_CHANNEL_SOCK_FILE);
        prepare_interim_dir(&fresh).expect("an absent dir is created");
        let mode = std::fs::metadata(fresh.parent().expect("a parent"))
            .expect("the dir exists")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "created 0700");
        let wide = dir.path().join("wide");
        std::fs::create_dir(&wide).expect("a wide dir");
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o777)).expect("made wide");
        let refused = prepare_interim_dir(&wide.join(INTERIM_CHANNEL_SOCK_FILE))
            .expect_err("a dir open to others is refused");
        assert!(
            refused
                .to_string()
                .contains("will not create its socket there"),
            "{refused}"
        );
    }

    #[test]
    fn second_state_dir_publishes_into_the_first_ones_interim() {
        let dir = tempfile::TempDir::new().expect("a temp dir");
        let port = free_port();
        let paths = || test_paths(&dir, RELEASE_WINDOW);
        let node_a = node_id_for(&dir.path().join("state-a"), "default");
        let node_b = node_id_for(&dir.path().join("state-b"), "default");
        let (a_registry, a_web) = named_box_registry("web-a", 9);
        let (b_registry, b_web) = named_box_registry("web-b", 10);
        let a = start_daemon(a_registry, port, paths(), &node_a);
        await_status_is(
            &a,
            ZoneAnswererStatus::Holder { port },
            "node a never hosted the interim",
        );
        let b = start_daemon(b_registry, port, paths(), &node_b);
        await_status_is(
            &b,
            ZoneAnswererStatus::Registered { port },
            "node b, from another state dir, never published into a's interim",
        );
        for (name, address) in [
            ("web-a.min.internal.", a_web),
            ("web-b.min.internal.", b_web),
        ] {
            let reply = await_a_record(
                || query(port, name, RecordType::A),
                "a name never answered through the interim",
            );
            assert_eq!(
                a_answer(&reply),
                address,
                "{name} answers through a's interim"
            );
        }
        let a_box = a.allocate("box").expect("a's box");
        let b_box = b.allocate("box").expect("b's box, through a's interim");
        assert_ne!(
            a_box, b_box,
            "the two state dirs' boxes never share an address"
        );
    }

    #[test]
    fn name_ownership_is_per_node_not_per_uid() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the service");
        let (port, channel, listener, channel_listener) = service_sockets(&dir);
        let (stop, handle) = start_service(
            listener
                .try_clone()
                .expect("the manager re-hands its listener"),
            channel_listener
                .try_clone()
                .expect("the manager re-hands its channel"),
        );
        let state_a = dir.path().join("state-a");
        let state_b = dir.path().join("state-b");
        std::fs::create_dir_all(&state_a).expect("node a's state dir");
        std::fs::create_dir_all(&state_b).expect("node b's state dir");
        let link_a = dir.path().join("state-a-link");
        std::os::unix::fs::symlink(&state_a, &link_a).expect("a symlinked spelling of a's dir");
        let node_a = node_id_for(&state_a, "default");
        let node_b = node_id_for(&state_b, "default");
        let address = Ipv4Addr::new(127, 0, 64, 21);

        let first = connect_and_publish(&channel, &node_a, vec![published_row("owned", address)])
            .expect("node a publishes");
        assert!(first.refused.is_empty(), "node a's name is held");
        let second = connect_and_publish(&channel, &node_b, vec![published_row("owned", address)])
            .expect("node b's connection is served");
        let [refused] = &second.refused[..] else {
            panic!(
                "node b's claim on a's name is refused: {:?}",
                second.refused
            );
        };
        assert!(
            refused.reason.contains(&node_a),
            "the refusal names the owning node: {}",
            refused.reason
        );
        drop(second);
        drop(first);

        stop.store(true, Ordering::SeqCst);
        handle.join().expect("the service's first run ends");
        std::thread::sleep(CONNECTION_POLL * 3);
        let (stop, handle) = start_service(
            listener
                .try_clone()
                .expect("the manager re-hands its listener"),
            channel_listener
                .try_clone()
                .expect("the manager re-hands its channel"),
        );
        let relinked = node_id_for(&link_a, "default");
        assert_eq!(relinked, node_a, "a symlinked state dir is the same node");
        let again = connect_and_publish(&channel, &relinked, vec![published_row("owned", address)])
            .expect("node a re-publishes after the restart");
        assert!(again.refused.is_empty(), "node a keeps its name");
        let same = connect_and_publish(&channel, &node_a, vec![published_row("owned", address)])
            .expect("node a's second connection is served");
        assert!(
            same.refused.is_empty(),
            "the same node is never refused its own name"
        );
        let other = connect_and_publish(&channel, &node_b, vec![published_row("owned", address)])
            .expect("node b's connection is served");
        assert_eq!(other.refused.len(), 1, "node b is still refused the name");
        let reply = await_a_record(
            || query(port, "owned.min.internal.", RecordType::A),
            "the owned name never answered after the restart",
        );
        assert_eq!(a_answer(&reply), address);
        drop((again, same, other));
        stop.store(true, Ordering::SeqCst);
        let _ = handle;
    }

    #[test]
    fn release_frees_the_port_and_switches_to_the_channel() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channels");
        let paths = test_paths(&dir, Duration::from_secs(15));
        let port = free_port();
        let (registry, web) = web_registry();
        let status = start_daemon(registry, port, paths.clone(), "node-a");
        await_status_is(
            &status,
            ZoneAnswererStatus::Holder { port },
            "the daemon never hosted the interim",
        );
        assert!(paths.interim.exists(), "the interim holds its channel");

        std::fs::write(&paths.marker, b"").expect("the marker is written");
        let reply = status.release();
        assert!(reply.acted, "the hosting daemon releases: {reply:?}");
        assert!(
            reply.detail.contains("stopped answering box names")
                && !reply.detail.contains("interim answerer"),
            "the reply is the user's sentence, not the logged one: {}",
            reply.detail
        );
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
            .expect("the port is free once the release is answered");
        assert!(!paths.interim.exists(), "the interim's channel is retired");
        let channel_listener =
            UnixListener::bind(&paths.global).expect("the service's channel binds");
        let (stop, handle) = start_service(listener, channel_listener);

        await_status_is(
            &status,
            ZoneAnswererStatus::ManagerHeld { port },
            "the released daemon never published to the service",
        );
        let reply = await_a_record(
            || query(port, "web.min.internal.", RecordType::A),
            "the released daemon's name never answered through the service",
        );
        assert_eq!(a_answer(&reply), web);
        let noop = status.release();
        assert!(
            !noop.acted,
            "a channel client has nothing to release: {noop:?}"
        );
        let noop = status.release_cancel();
        assert!(
            !noop.acted,
            "a channel client has nothing to re-bind: {noop:?}"
        );
        stop.store(true, Ordering::SeqCst);
        let _ = handle;
    }

    #[test]
    fn allocation_during_handover_waits_then_proceeds() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channels");
        let paths = test_paths(&dir, Duration::from_secs(15));
        let port = free_port();
        let status = start_daemon(web_registry().0, port, paths.clone(), "node-a");
        await_status_is(
            &status,
            ZoneAnswererStatus::Holder { port },
            "the daemon never hosted the interim",
        );
        std::fs::write(&paths.marker, b"").expect("the marker is written");
        assert!(status.release().acted, "the hosting daemon releases");

        let asking = status.clone();
        let asked = Instant::now();
        let request = std::thread::spawn(move || asking.allocate("mid-handover"));
        std::thread::sleep(RELEASE_POLL * 4);
        assert!(
            !request.is_finished(),
            "the request waits instead of being refused"
        );

        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).expect("the port is free");
        let channel_listener =
            UnixListener::bind(&paths.global).expect("the service's channel binds");
        let (stop, _handle) = start_service(listener, channel_listener);
        let address = request
            .join()
            .expect("the requesting thread ends")
            .expect("the request proceeds once the service answers");
        assert!(in_box_range(address), "a box address: {address}");
        assert!(
            asked.elapsed() < Duration::from_secs(15),
            "served inside the handover window"
        );
        await_status_is(
            &status,
            ZoneAnswererStatus::ManagerHeld { port },
            "the released daemon never published to the service",
        );
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn registration_fails_naming_a_channelless_hook_port_holder() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channels");
        let squatter =
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a foreign holder binds a port");
        let port = squatter.local_addr().expect("the holder's port").port();
        let status = start_daemon(
            web_registry().0,
            port,
            test_paths(&dir, RELEASE_WINDOW),
            "node-a",
        );
        await_status_is(
            &status,
            ZoneAnswererStatus::PortHeldNoChannel { port },
            "the daemon never surfaced the held port",
        );
        let refused = status
            .allocate("box")
            .expect_err("no box is handed an address while the port is held");
        assert!(
            refused.contains(&format!("127.0.0.1:{port}")),
            "the error names the port: {refused}"
        );
        assert!(
            refused.contains(&format!("pid {}", std::process::id())),
            "the error names the holder's pid: {refused}"
        );
        assert!(
            refused.contains("free the port, then try again"),
            "the error gives the remedy: {refused}"
        );
        let native = holder_error(
            port,
            Some((42, "/usr/bin/minimald".to_string())),
            Some("min host stop local3"),
        );
        assert_eq!(
            native,
            format!(
                "port 127.0.0.1:{port}, which box names are answered on, is in use by a Minimal \
                 daemon running directly on this machine (pid 42 (/usr/bin/minimald)), so no box \
                 in the VM can be given an address; run `min host stop local3` to stop that \
                 daemon and the boxes running on it, then try again"
            )
        );
        let unknown = channelless_holder_error(port, Some((0, "/usr/bin/minimald".to_string())));
        assert_eq!(
            unknown,
            format!(
                "port 127.0.0.1:{port}, which box names are answered on, is in use by a Minimal \
                 daemon running directly on this machine (pid 0 (/usr/bin/minimald)), so no box \
                 in the VM can be given an address; if `min host list` lists that daemon's host, \
                 run `min host stop <host>` to stop that daemon and the boxes running on it, then \
                 try again. A daemon that another user or another Minimal directory runs is not \
                 listed: stop it from there"
            )
        );
        drop(squatter);
    }

    #[test]
    fn registration_after_the_holder_leaves_is_answered() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channels");
        let squatter =
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a foreign holder binds a port");
        let port = squatter.local_addr().expect("the holder's port").port();
        let status = start_daemon(
            web_registry().0,
            port,
            test_paths(&dir, RELEASE_WINDOW),
            "node-a",
        );
        await_status_is(
            &status,
            ZoneAnswererStatus::PortHeldNoChannel { port },
            "the daemon never surfaced the held port",
        );
        status
            .allocate("box")
            .expect_err("no box is handed an address while the port is held");
        drop(squatter);
        let asked = Instant::now();
        status
            .allocate("box")
            .expect("the freed port is taken and the box handed an address");
        assert!(
            asked.elapsed() < PORT_RECHECK,
            "answered on the registration, not the re-check cadence: {:?}",
            asked.elapsed()
        );
    }

    #[test]
    fn put_back_commands_are_read_before_later_ones() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let commands = Commands::new(receiver);
        let release = |name: &str| HandoverCommand::ReleaseAddress {
            name: name.to_string(),
        };
        for name in ["first", "second", "later"] {
            sender.send(release(name)).expect("the channel is open");
        }
        let taken = vec![
            commands.try_recv().expect("first"),
            commands.try_recv().expect("second"),
        ];
        commands.put_back(taken);
        sender
            .send(release("sent after"))
            .expect("the channel is open");
        let names: Vec<String> = std::iter::from_fn(|| commands.try_recv().ok())
            .map(|command| match command {
                HandoverCommand::ReleaseAddress { name } => name,
                _ => unreachable!("only releases were sent"),
            })
            .collect();
        assert_eq!(names, ["first", "second", "later", "sent after"]);
    }

    #[test]
    fn native_stop_command_names_the_holders_host() {
        let default = Path::new("/home/u/.local/state/minimal");
        let stop = |dir: &str| native_stop_command(Path::new(dir), Some(default));
        assert_eq!(
            stop("/home/u/.local/state/minimal/providers/local-minimald0").as_deref(),
            Some("min host stop local0")
        );
        assert_eq!(
            stop("/srv/minimal-ci/providers/local-minimald2").as_deref(),
            Some("min --minimal-dir /srv/minimal-ci host stop local2")
        );
        assert_eq!(
            native_stop_command(Path::new("/srv/m/providers/local-minimald1"), None).as_deref(),
            Some("min --minimal-dir /srv/m host stop local1")
        );
        assert_eq!(stop("/srv/my state/providers/local-minimald0"), None);
        assert_eq!(stop("/srv/m/providers/local-minimald01"), None);
        assert_eq!(stop("/srv/m/providers/local-minvmd0"), None);
        assert_eq!(stop("/srv/m/other/local-minimald0"), None);
    }

    /// A native daemon's host directory is the one whose lock it holds open.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_refusal_names_the_host_whose_lock_the_holder_holds() {
        let state = tempfile::TempDir::new().expect("a temp state directory");
        let host = state.path().join("providers").join("local-minimald4");
        std::fs::create_dir_all(&host).expect("the host directory");
        let _lock =
            std::fs::File::create(host.join(paths::MINIMALD_LOCK_FILE)).expect("the daemon's lock");
        let state = std::fs::canonicalize(state.path()).expect("the state directory's path");
        let refused = channelless_holder_error(
            53,
            Some((std::process::id(), "/usr/bin/minimald".to_string())),
        );
        assert!(
            refused.ends_with(&format!(
                "run `min --minimal-dir {} host stop local4` to stop that daemon and the boxes \
                 running on it, then try again",
                state.display()
            )),
            "{refused}"
        );
    }

    #[test]
    fn release_rebinds_the_interim_when_the_channel_never_comes() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channels");
        let window = Duration::from_secs(2);
        let paths = test_paths(&dir, window);
        let port = free_port();
        let (registry, web) = web_registry();
        let status = start_daemon(registry, port, paths.clone(), "node-a");
        await_status_is(
            &status,
            ZoneAnswererStatus::Holder { port },
            "the daemon never hosted the interim",
        );
        std::fs::write(&paths.marker, b"").expect("the marker is written");
        let released_at = Instant::now();
        assert!(status.release().acted, "the hosting daemon releases");
        assert!(
            query(port, "web.min.internal.", RecordType::A).is_none(),
            "nothing answers the released port"
        );
        let reply = await_a_record(
            || query(port, "web.min.internal.", RecordType::A),
            "the interim never re-bound after the window",
        );
        assert!(
            released_at.elapsed() >= window,
            "the interim re-bound only once the window ran out"
        );
        assert_eq!(a_answer(&reply), web);
        await_status_is(
            &status,
            ZoneAnswererStatus::Holder { port },
            "the daemon never said it hosts again",
        );
    }

    #[test]
    fn release_cancel_rebinds_immediately() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the channels");
        let window = Duration::from_secs(60);
        let paths = test_paths(&dir, window);
        let port = free_port();
        let (registry, web) = web_registry();
        let status = start_daemon(registry, port, paths.clone(), "node-a");
        await_status_is(
            &status,
            ZoneAnswererStatus::Holder { port },
            "the daemon never hosted the interim",
        );
        let idle = status.release_cancel();
        assert!(!idle.acted, "no release is pending: {idle:?}");
        assert!(status.release().acted, "the hosting daemon releases");
        let cancelled_at = Instant::now();
        let reply = status.release_cancel();
        assert!(reply.acted, "the cancel re-binds: {reply:?}");
        assert!(
            reply
                .detail
                .contains(&format!("is answering box names on 127.0.0.1:{port} again")),
            "and says so: {}",
            reply.detail
        );
        let answer = await_a_record(
            || query(port, "web.min.internal.", RecordType::A),
            "the cancelled release never re-bound",
        );
        assert!(
            cancelled_at.elapsed() < window / 4,
            "the cancel re-bound at once, not at the window"
        );
        assert_eq!(a_answer(&answer), web);
        assert!(
            paths.interim.exists(),
            "the re-bound interim holds its channel again"
        );
    }

    #[test]
    fn stale_channel_without_install_marker_hosts_the_interim() {
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let dir = tempfile::TempDir::new().expect("a temp dir for the channels");
        let paths = test_paths(&dir, Duration::from_secs(15));
        drop(UnixListener::bind(&paths.global).expect("the leftover binds"));
        assert!(paths.global.exists(), "the leftover socket file stays");
        let port = free_port();
        let (registry, web) = web_registry();
        let status = AnswererStatus::starting();
        let probe = status.clone();
        let global = paths.global.display().to_string();
        let daemon_paths = paths.clone();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        std::thread::Builder::new()
            .name("test-zone-daemon".to_string())
            .spawn(move || {
                tracing::dispatcher::with_default(&dispatch, || {
                    acquire(registry, port, &daemon_paths, "node-a", &status);
                });
            })
            .expect("the daemon's thread spawns");
        await_status_is(
            &probe,
            ZoneAnswererStatus::Holder { port },
            "a stale global channel without a marker kept the daemon from hosting",
        );
        let reply = await_a_record(
            || query(port, "web.min.internal.", RecordType::A),
            "the interim never answered",
        );
        assert_eq!(a_answer(&reply), web);
        await_log(
            &buf,
            |line| line.contains("no answerer service is installed") && line.contains(&global),
            "the stale global channel path was never logged",
        );

        let other = tempfile::TempDir::new().expect("a second temp dir");
        let installed = test_paths(&other, Duration::from_secs(15));
        drop(UnixListener::bind(&installed.global).expect("the refusing socket binds"));
        std::fs::write(&installed.marker, b"").expect("the marker is written");
        let port = free_port();
        let (registry, _) = web_registry();
        let status = start_daemon(registry, port, installed, "node-b");
        await_status_is(
            &status,
            ZoneAnswererStatus::PortHeldNoChannel { port },
            "an installed service's refusing channel was hosted around",
        );
        assert!(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok(),
            "the daemon never bound the port over an installed service"
        );
    }

    fn host_address_node() -> (BoxRegistry, Ipv4Addr) {
        let registry = BoxRegistry::new(SUBNET)
            .with_mirror_binder(Arc::new(crate::box_registry::TestMirrorBinder::default()));
        registry.register_node_namespace(7654);
        (registry, Ipv4Addr::new(127, 0, 64, 200))
    }

    fn host_address_session(n: u8) -> boxes::SessionId {
        boxes::SessionId::parse_str(&format!("00000000-0000-4000-8000-0000000001{n:02}"))
            .expect("a session id")
    }

    fn ask_a(answerer: &HostAnswerer, name: &str) -> Message {
        exchange(
            answerer,
            on_host(),
            &encode_query(&format!("{name}.min.internal."), RecordType::A),
        )
        .expect("an in-zone name is answered")
    }

    fn assert_nodata(reply: &Message, why: &str) {
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError, "{why}");
        assert!(reply.answers.is_empty(), "{why}");
        soa_of(reply);
    }

    #[test]
    fn host_address_name_answers_node_loopback_on_vm_host() {
        let (registry, node) = host_address_node();
        let web = host_address_session(1);
        let answerer = answerer(registry.clone());

        registry.hold_box_name("web", Some(web));
        assert_nodata(
            &ask_a(&answerer, "web"),
            "a held name whose box is not running answers NODATA",
        );

        assert!(registry.admit_host_ip_box(web, None));
        assert_nodata(
            &ask_a(&answerer, "web"),
            "a running box whose node's binds are not mirrored answers NODATA",
        );

        registry.open_node_mirror(node).expect("the mirror opens");
        assert_nodata(
            &ask_a(&answerer, "web"),
            "the binds are not mirrored until the range probe passes",
        );
        registry.node_mirror().set_range_probe(true);
        let reply = ask_a(&answerer, "web");
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            a_answer(&reply),
            node,
            "a running host-address box answers its node's address"
        );

        let rows = zone_rows(&registry);
        let row = rows
            .iter()
            .find(|row| row.name == "web.min.internal")
            .expect("the held name publishes");
        assert_eq!(row.address, Some(node));
        assert!(row.live && row.node_address, "{row:?}");

        let dumped = own_zone_view(&registry);
        let dumped_row = dumped
            .rows()
            .find(|(name, _)| *name == "web.min.internal")
            .map(|(_, row)| row.address);
        assert_eq!(
            dumped_row,
            Some(Some(node)),
            "the dump disagrees with a lookup"
        );

        // A failing probe pings a table change, so the installed service drops the node's address
        // without waiting for a recheck.
        let pings = registry.subscribe_table_pings();
        registry.set_node_range_probe(false);
        assert!(
            pings.try_recv().is_ok(),
            "a failing range probe pinged no table change"
        );
        assert_nodata(
            &ask_a(&answerer, "web"),
            "a failing range probe unbinds, so the name answers NODATA",
        );
        while pings.try_recv().is_ok() {}
        registry.set_node_range_probe(false);
        assert!(
            pings.try_recv().is_err(),
            "a repeated failing verdict changed nothing, yet pinged"
        );
        registry.set_node_range_probe(true);
        assert!(
            pings.try_recv().is_ok(),
            "a passing range probe pinged no table change"
        );
        assert_eq!(a_answer(&ask_a(&answerer, "web")), node);

        assert!(registry.retire_host_ip_box(web, minimald_rpc::HostIpBoxEnd::Destroyed));
        assert_nodata(
            &ask_a(&answerer, "web"),
            "the node's last running host-address box ended, so its name answers NODATA",
        );
        let rows = zone_rows(&registry);
        let row = rows
            .iter()
            .find(|row| row.name == "web.min.internal")
            .expect("the held name still publishes");
        assert_eq!(row.address, None);
        assert!(!row.node_address, "{row:?}");
    }

    #[test]
    fn two_host_address_boxes_answer_one_node_address() {
        let (registry, node) = host_address_node();
        let (web, api) = (host_address_session(1), host_address_session(2));
        registry.open_node_mirror(node).expect("the mirror opens");
        registry.node_mirror().set_range_probe(true);
        registry.hold_box_name("web", Some(web));
        registry.hold_box_name("api", Some(api));
        assert!(registry.admit_host_ip_box(web, None));
        assert!(registry.admit_host_ip_box(api, None));

        let own = answerer(registry.clone());
        assert_eq!(a_answer(&ask_a(&own, "web")), node);
        assert_eq!(a_answer(&ask_a(&own, "api")), node);

        let registered = Arc::new(RegisteredTables::new());
        registered
            .book()
            .claim("a-node", NODE_ADDRESS_HOLDER, node)
            .expect("the node's address is the node's");
        let outcome = registered.install_validated(1, "a-node", zone_rows(&registry), &[]);
        assert!(outcome.refused.is_empty(), "{:?}", outcome.refused);
        let service = HostAnswerer::for_service(Arc::clone(&registered));
        assert_eq!(a_answer(&ask_a(&service, "web")), node);
        assert_eq!(a_answer(&ask_a(&service, "api")), node);
        assert_eq!(
            registered.release_address("a-node", "web.min.internal"),
            None,
            "no box's name holds the node's address, so no box's release frees it"
        );

        let foreign = registered.install_validated(
            2,
            "b-node",
            vec![RegisteredRow {
                name: "db.min.internal".to_string(),
                address: Some(node),
                live: true,
                address_only: false,
                node_address: true,
            }],
            &[],
        );
        assert_eq!(foreign.held, Vec::new(), "{:?}", foreign.refused);

        assert!(registry.retire_host_ip_box(web, minimald_rpc::HostIpBoxEnd::Destroyed));
        assert_nodata(&ask_a(&own, "web"), "the ended box's name answers NODATA");
        assert_eq!(a_answer(&ask_a(&own, "api")), node);
    }

    /// The checked-in snapshot of every type the channel carries, with the
    /// protocol version it belongs to. The native daemon's copies of the
    /// node-side types are checked against the same file.
    const WIRE_SNAPSHOT: &str = include_str!("../../tests/golden/answerer_channel.json");

    /// Serializes one wire value whose every field is set, and checks that
    /// each field is in the JSON. The pattern names every field of the type,
    /// so a field added to it fails the build here until the sample sets it.
    macro_rules! full_sample {
        ($ty:ident { $($field:ident: $value:expr),+ $(,)? }) => {{
            let sample = $ty { $($field: $value),+ };
            let $ty { $($field: _),+ } = &sample;
            let json = serde_json_lenient::to_value(&sample).expect("the sample serializes");
            for field in [$(stringify!($field)),+] {
                assert!(
                    json.get(field).is_some(),
                    "the full {} sample must put `{field}` on the wire",
                    stringify!($ty)
                );
            }
            json
        }};
    }

    fn minimal_sample<T: Serialize>(sample: &T) -> serde_json_lenient::Value {
        serde_json_lenient::to_value(sample).expect("the sample serializes")
    }

    /// Every type the channel carries, as JSON. `full` has every field set.
    /// `minimal`, for a type with optional fields, leaves each of them out.
    fn wire_document() -> serde_json_lenient::Value {
        let address = Ipv4Addr::new(127, 0, 64, 9);
        let row = || RegisteredRow {
            name: "web.min.internal".to_string(),
            address: Some(address),
            live: true,
            address_only: true,
            node_address: true,
        };
        let bare_row = || RegisteredRow {
            name: "web.min.internal".to_string(),
            address: None,
            live: false,
            address_only: false,
            node_address: false,
        };
        let refused = || RefusedRow {
            name: "web.min.internal".to_string(),
            reason: "another node holds the name".to_string(),
        };
        serde_json_lenient::json!({
            "version": CHANNEL_PROTOCOL_VERSION,
            "types": {
                "Hello": {
                    "full": full_sample!(Hello {
                        node: "/var/lib/minimal#default".to_string(),
                        version: CHANNEL_PROTOCOL_VERSION,
                    }),
                },
                "RegisteredRow": {
                    "full": full_sample!(RegisteredRow {
                        name: row().name,
                        address: row().address,
                        live: true,
                        address_only: true,
                        node_address: true,
                    }),
                    "minimal": minimal_sample(&bare_row()),
                },
                "PublishRequest": {
                    "full": full_sample!(PublishRequest { rows: vec![row(), bare_row()] }),
                },
                "AllocateRequest": {
                    "full": full_sample!(AllocateRequest {
                        allocate: "web".to_string(),
                        keep: Some(address),
                    }),
                    "minimal": minimal_sample(&AllocateRequest {
                        allocate: "web".to_string(),
                        keep: None,
                    }),
                },
                "ReleaseAddressRequest": {
                    "full": full_sample!(ReleaseAddressRequest { release: "web".to_string() }),
                },
                "RefusedRow": {
                    "full": full_sample!(RefusedRow {
                        name: refused().name,
                        reason: refused().reason,
                    }),
                },
                "RegistrationReply": {
                    "full": full_sample!(RegistrationReply {
                        ok: true,
                        error: Some("the answerer refused the line".to_string()),
                        refused: vec![refused()],
                        holder: Some(SERVICE_HOLDER.to_string()),
                        address: Some(address),
                    }),
                    "minimal": minimal_sample(&RegistrationReply::published(Vec::new())),
                },
            },
        })
    }

    /// Asserts that both pinned forms of `ty` parse back into `T` and
    /// serialize to the same JSON, so a `default` taken off a field fails
    /// on the minimal form.
    fn assert_round_trips<T: Serialize + serde::de::DeserializeOwned>(
        document: &serde_json_lenient::Value,
        ty: &str,
    ) {
        let forms = document["types"][ty]
            .as_object()
            .unwrap_or_else(|| panic!("the wire document has no {ty}"));
        for (form, json) in forms {
            let parsed: T = serde_json_lenient::from_value(json.clone())
                .unwrap_or_else(|error| panic!("the {form} {ty} does not parse: {error}"));
            assert_eq!(
                &serde_json_lenient::to_value(&parsed).expect("the value serializes"),
                json,
                "the {form} {ty} changes when it is read and written again"
            );
        }
    }

    /// Fails when a channel type changes shape while
    /// [`CHANNEL_PROTOCOL_VERSION`] stays the same. An installed answerer
    /// from an earlier release accepts any hello that carries its own
    /// number, so it would misread the changed line and report nothing.
    #[test]
    fn channel_wire_matches_the_snapshot_for_its_protocol_version() {
        let document = wire_document();
        let mut actual =
            serde_json_lenient::to_string_pretty(&document).expect("the wire document renders");
        actual.push('\n');
        if actual != WIRE_SNAPSHOT {
            let pinned: serde_json_lenient::Value =
                serde_json_lenient::from_str(WIRE_SNAPSHOT).expect("the snapshot is JSON");
            let refresh = "ANSWERER_WIRE_BLESS=1 just test-one channel_wire_matches_the_snapshot";
            if pinned["version"] == CHANNEL_PROTOCOL_VERSION {
                panic!(
                    "The answerer channel's wire types changed and CHANNEL_PROTOCOL_VERSION is \
                     still {CHANNEL_PROTOCOL_VERSION}. An installed minzoned from an earlier \
                     release would accept this daemon's hello and misread its lines. Bump \
                     CHANNEL_PROTOCOL_VERSION in crates/boxes/src/core/zone_answer.rs, then \
                     refresh the snapshot with `{refresh}`.\n\
                     snapshot:\n{WIRE_SNAPSHOT}\nnow:\n{actual}"
                );
            }
            if std::env::var_os("ANSWERER_WIRE_BLESS").is_none() {
                panic!(
                    "CHANNEL_PROTOCOL_VERSION is {CHANNEL_PROTOCOL_VERSION} and \
                     crates/minvmd/tests/golden/answerer_channel.json pins version {}. Refresh \
                     the snapshot with `{refresh}`.",
                    pinned["version"]
                );
            }
            std::fs::write(
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/golden/answerer_channel.json"
                ),
                &actual,
            )
            .expect("the snapshot writes");
        }

        assert_round_trips::<Hello>(&document, "Hello");
        assert_round_trips::<RegisteredRow>(&document, "RegisteredRow");
        assert_round_trips::<PublishRequest>(&document, "PublishRequest");
        assert_round_trips::<AllocateRequest>(&document, "AllocateRequest");
        assert_round_trips::<ReleaseAddressRequest>(&document, "ReleaseAddressRequest");
        assert_round_trips::<RefusedRow>(&document, "RefusedRow");
        assert_round_trips::<RegistrationReply>(&document, "RegistrationReply");

        // The answerer reads every line after the hello as a `NodeLine`,
        // which has no tag, so each request must still parse as its own
        // variant.
        let node_line = |ty: &str, form: &str| {
            parse_node_line(&document["types"][ty][form].to_string())
                .unwrap_or_else(|error| panic!("the {form} {ty} is not a node line: {error}"))
        };
        assert!(matches!(
            node_line("PublishRequest", "full"),
            NodeLine::Publish(_)
        ));
        assert!(matches!(
            node_line("AllocateRequest", "full"),
            NodeLine::Allocate(_)
        ));
        assert!(matches!(
            node_line("AllocateRequest", "minimal"),
            NodeLine::Allocate(_)
        ));
        assert!(matches!(
            node_line("ReleaseAddressRequest", "full"),
            NodeLine::Release(_)
        ));
    }
}
