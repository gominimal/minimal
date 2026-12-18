//! gvproxy switch supervisor and the IP allocator for `OwnIp` PTasks.
//!
//! An `OwnIp` PTask gets its own network namespace and a tap device bridged into the switch
//! by the relay in [`switch`]. A `NoNet` PTask gets neither.

pub mod answerer;
pub mod dns;
pub mod listeners;
pub mod loopback;
pub mod policy;
pub mod shared_decision;

#[cfg(test)]
mod decision_compare;
pub mod proxy;
pub mod switch;

pub(crate) mod gvproxy_network;
pub(crate) mod provider;

pub(crate) mod dns_gate;

pub(crate) mod refused_names;

pub mod guest_dns;

// Public because the daemon's `main`, a separate bin crate, records the
// start-time fact of whether this host can decide egress per box. Not
// `#[cfg(not(test))]`, because its unit tests run over a stand-in tree.
pub mod classifier;

#[cfg(feature = "networking-wg")]
pub mod wg;

use std::collections::VecDeque;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::process::{Child, Command};
use tokio::sync::{Mutex, watch};

// `::switch` is the extern crate, not the sibling `crate::net::switch` relay module.
pub use ::switch::{
    DEFAULT_MTU, DEFAULT_SUBNET, InvalidPrefix, MacAddr, SwitchSubnet, VSOCK_GVPROXY_SHUTTLE_PORT,
    VSOCK_HOST_CID, render_gvproxy_config,
};
// The address plan is imported without re-export because it is not part of the `minimald::net` API.
use ::switch::AddressPlan;

/// How the per-host gvproxy switch is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SwitchTransport {
    /// `minimald` spawns gvproxy locally and taps attach over its UNIX control socket.
    #[default]
    LocalSpawn,
    /// gvproxy runs on the host, owned by `minvmd`, and taps attach over a vsock shuttle to
    /// `(cid, port)`. `minimald` never spawns gvproxy here.
    HostShuttle { cid: u32, port: u32 },
}

/// How long to wait for gvproxy's control socket to appear after spawn.
const SOCKET_READY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait for gvproxy to exit after `SIGTERM` before `SIGKILL`.
const TERM_GRACE: Duration = Duration::from_secs(5);

/// Errors from managing the gvproxy switch or allocating addresses.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetError {
    /// Every address in the self-allocation reserve is held by a live attach, quarantined, or
    /// named by a live gate row or flow.
    #[error(
        "the self-allocation reserve on subnet {0} is exhausted; no daemon-side address is free"
    )]
    SubnetExhausted(SwitchSubnet),
    /// The host handed the box a switch address outside the plan's PTask run.
    #[error("handed switch address {address} is outside the plan's PTask run on subnet {subnet}")]
    HandedAddressOutsidePlan {
        address: Ipv4Addr,
        subnet: SwitchSubnet,
    },
    /// The host handed the box a switch address a live attach still holds. Two taps on one
    /// address would key one PTask's frames to the other's host-side row.
    #[error("handed switch address {address} is already held by a lease (MAC {holder})")]
    HandedAddressCollision { address: Ipv4Addr, holder: MacAddr },
    /// The host handed the box an address inside the daemon's self-allocation reserve, so host
    /// and daemon disagree about the split of the PTask run ([`self_allocation_run`]).
    #[error(
        "handed switch address {address} is inside this daemon's self-allocation reserve on subnet {subnet}"
    )]
    HandedAddressInReserve {
        address: Ipv4Addr,
        subnet: SwitchSubnet,
    },
    /// An attach on a VM-host-owned switch carried no handed address, because the session
    /// predates host registration. The in-VM daemon draws nothing.
    #[error(
        "this session predates host registration of its addresses, and the VM host no longer \
         lets the daemon draw one; destroy the session and re-activate it"
    )]
    SelfAllocationRetired,
    /// Every task address registered for the session's box is held by a task run in progress.
    #[error("{slots} task runs already in progress for this session; wait for one to finish")]
    TaskSlotsBusy { slots: usize },
    /// A task run on a VM-host-owned switch for a box with no registered task address. The host
    /// registers none while its hand-out run is nearly full, or the session predates task addresses.
    #[error(
        "this box has no task addresses on this host (the VM host registers up to {capacity} \
         per box, and registered none: its address run was nearly full when the box \
         registered, or the session predates task addresses); destroy the session and \
         re-activate it once other boxes have been destroyed"
    )]
    NoTaskAddresses { capacity: u8 },
    /// Spawning the gvproxy binary failed.
    #[error("spawning gvproxy at {path:?}: {source}")]
    Spawn {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// gvproxy's control socket never appeared within [`SOCKET_READY_TIMEOUT`].
    #[error("gvproxy control socket {0:?} did not appear within {1:?}")]
    SocketTimeout(PathBuf, Duration),
    /// Writing the generated gvproxy YAML config failed.
    #[error("writing gvproxy config {path:?}: {source}")]
    WriteConfig {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// gvproxy exited before it was asked to stop.
    #[error("gvproxy exited unexpectedly (status {0:?})")]
    UnexpectedExit(Option<i32>),
    /// An I/O error not attributable to a more specific failure mode.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// One PTask's place on the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtaskLease {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    /// The allocator's hand count when this lease was made. An address handed again gets a new epoch.
    pub epoch: u64,
}

/// Returned by [`SwitchClient::attach`].
pub struct AttachResult {
    pub lease: PtaskLease,
    /// Fires (`true`) when gvproxy exits unexpectedly, and the PTask then tears down its tap relay.
    pub exit_signal: watch::Receiver<bool>,
}

/// The lower half of `subnet`'s PTask run, `[first_ptask, midpoint]` inclusive, which a native
/// daemon self-allocates from. The VM host daemon hands out of the upper half, which keeps one
/// more address when the run is odd. The midpoint rule is mirrored in `minvmd`'s
/// `box_registry::hand_out_run`, so change both together.
///
/// A daemon on a [`SwitchTransport::HostShuttle`] switch draws nothing from it.
#[must_use]
pub fn self_allocation_run(subnet: SwitchSubnet) -> (u32, u32) {
    let first = subnet.first_ptask();
    let last = subnet.last_ptask();
    let reserve_len = (last - first).div_ceil(2);
    (first, first + reserve_len - 1)
}

/// How long a released drawn address waits before it may be handed again. It outlasts a
/// replied-UDP flow and the Box Egress Proxy leg's neighbour-cache entry, which would otherwise
/// answer the new holder (same derived MAC) from the old holder's entry. The VM host daemon's
/// hand-out run uses the same value.
pub const REUSE_QUARANTINE: Duration = ::switch::SWITCH_ADDRESS_REUSE_QUARANTINE;

const _: () = assert!(
    REUSE_QUARANTINE.as_millis() > ::switch::BEP_NEIGHBOUR_CACHE_LIFETIME.as_millis(),
    "the reuse quarantine must outlast the BEP leg's neighbour-cache entry"
);
const _: () = assert!(
    REUSE_QUARANTINE.as_millis() >= self::switch::UDP_FLOW_TTL.as_millis(),
    "the reuse quarantine must outlast a replied-UDP flow"
);

/// Hands out switch addresses, each to one live attach at a time. [`Self::allocate`] draws from
/// the self-allocation reserve and [`Self::hand`] records an address the VM host daemon handed
/// out of the upper half. The leases are the static-lease table the switch is configured from,
/// so a lease leaves with its attach ([`Self::release`]).
///
/// Every lease carries an epoch that advances at each hand. A release withdraws only the lease
/// whose address and epoch it names, so a stale release cannot end the next holder's lease.
///
/// A released drawn address is handed again only after [`REUSE_QUARANTINE`] and when no live
/// gate row or flow names it, never-drawn addresses first and then in release order.
#[derive(Debug)]
pub struct IpAllocator {
    subnet: SwitchSubnet,
    /// The self-allocation reserve, inclusive. `allocate` draws only inside it.
    reserve: (u32, u32),
    /// The next never-drawn address in the reserve.
    next: u32,
    /// Released drawn addresses with their release instant, oldest first.
    released: VecDeque<(Ipv4Addr, Instant)>,
    /// The last epoch handed.
    epoch: u64,
    /// Every live lease, in allocation order. Written into gvproxy's config as the static-lease table.
    leases: Vec<PtaskLease>,
}

impl IpAllocator {
    #[must_use]
    pub fn new(subnet: SwitchSubnet) -> Self {
        Self {
            next: subnet.first_ptask(),
            reserve: self_allocation_run(subnet),
            subnet,
            released: VecDeque::new(),
            epoch: 0,
            leases: Vec::new(),
        }
    }

    /// Creates an allocator over the switch crate's default address plan.
    #[must_use]
    pub fn for_default_plan() -> Self {
        Self::new(AddressPlan::default().switch_subnet())
    }

    /// The subnet this allocator draws from.
    #[must_use]
    pub fn subnet(&self) -> SwitchSubnet {
        self.subnet
    }

    /// Allocates a free address and its derived MAC under a new epoch. Never-drawn addresses go
    /// first. Then the longest-released address is reused once [`REUSE_QUARANTINE`] has passed
    /// and no live gate row or flow names it, so a stale frame cannot reach the new holder.
    ///
    /// # Errors
    ///
    /// Returns [`NetError::SubnetExhausted`] when no address in the reserve
    /// is free: every one is held, still quarantined, or still referenced.
    pub fn allocate(&mut self) -> Result<PtaskLease, NetError> {
        self.allocate_at(Instant::now(), self::switch::address_referenced)
    }

    /// [`Self::allocate`] with the clock and the gate check injected.
    fn allocate_at(
        &mut self,
        now: Instant,
        referenced: impl Fn(Ipv4Addr) -> bool,
    ) -> Result<PtaskLease, NetError> {
        let ip = if self.next <= self.reserve.1 {
            let ip = Ipv4Addr::from(self.next);
            self.next += 1;
            ip
        } else {
            let reusable = self.released.iter().position(|&(ip, released_at)| {
                now.saturating_duration_since(released_at) >= REUSE_QUARANTINE && !referenced(ip)
            });
            let Some((ip, _)) = reusable.and_then(|at| self.released.remove(at)) else {
                return Err(NetError::SubnetExhausted(self.subnet));
            };
            ip
        };
        Ok(self.record(ip))
    }

    /// Records a lease for `ip` under the next epoch.
    fn record(&mut self, ip: Ipv4Addr) -> PtaskLease {
        self.epoch += 1;
        let lease = PtaskLease {
            ip,
            mac: MacAddr::for_switch_ip(ip),
            epoch: self.epoch,
        };
        self.leases.push(lease);
        lease
    }

    /// Every live lease, oldest first.
    #[must_use]
    pub fn leases(&self) -> &[PtaskLease] {
        &self.leases
    }

    /// Records `ip` as the address the VM host daemon handed a registered box. The same box
    /// re-attaching re-hands its address, because release withdraws the lease.
    ///
    /// # Errors
    ///
    /// [`NetError::HandedAddressOutsidePlan`] when `ip` is outside the plan's PTask run.
    /// [`NetError::HandedAddressInReserve`] when `ip` is inside the self-allocation reserve.
    /// [`NetError::HandedAddressCollision`] when a recorded lease still holds `ip`.
    pub fn hand(&mut self, ip: Ipv4Addr) -> Result<PtaskLease, NetError> {
        let ip_num = u32::from(ip);
        if ip_num < self.subnet.first_ptask() || ip_num > self.subnet.last_ptask() {
            return Err(NetError::HandedAddressOutsidePlan {
                address: ip,
                subnet: self.subnet,
            });
        }
        let (reserve_first, reserve_last) = self.reserve;
        if (reserve_first..=reserve_last).contains(&ip_num) {
            return Err(NetError::HandedAddressInReserve {
                address: ip,
                subnet: self.subnet,
            });
        }
        if let Some(lease) = self.leases.iter().find(|lease| lease.ip == ip) {
            return Err(NetError::HandedAddressCollision {
                address: ip,
                holder: lease.mac,
            });
        }
        Ok(self.record(ip))
    }

    /// Withdraws `lease` at its epoch and returns whether it was held. A lease from an earlier
    /// epoch of the same address withdraws nothing. A drawn address joins the reserve's free
    /// queue. The caller ends the lease's relay first, and the reference check in
    /// [`Self::allocate`] covers a relay still winding down.
    pub(crate) fn release(&mut self, lease: PtaskLease) -> bool {
        self.release_at(lease, Instant::now())
    }

    fn release_at(&mut self, lease: PtaskLease, now: Instant) -> bool {
        let Some(at) = self.leases.iter().position(|held| *held == lease) else {
            return false;
        };
        self.leases.remove(at);
        let (reserve_first, reserve_last) = self.reserve;
        if (reserve_first..=reserve_last).contains(&u32::from(lease.ip)) {
            self.released.push_back((lease.ip, now));
        }
        true
    }
}

impl Default for IpAllocator {
    fn default() -> Self {
        Self::for_default_plan()
    }
}

/// Supervises the gvproxy switch. With [`SwitchTransport::LocalSpawn`] it spawns gvproxy on the
/// first attach and stops it after the last detach, with `SIGTERM`, a grace period, then `SIGKILL`.
#[derive(Debug)]
pub struct SwitchClient {
    binary: PathBuf,
    state_dir: PathBuf,
    allocator: IpAllocator,
    /// The switch runs while this is non-zero.
    attached: usize,
    /// Always `None` in [`SwitchTransport::HostShuttle`] mode.
    child: Option<Child>,
    /// Replaced on each unexpected exit so new attachers get a fresh receiver.
    exit_tx: watch::Sender<bool>,
    transport: SwitchTransport,
    /// The daemon's id as a hostname label, so two daemons on one host mint distinct DNS names.
    host_id: String,
    /// The hostname proxy port boxes are compiled with, as the node address's one opening in
    /// every box's own-address set. Re-pointed to the port the proxy actually bound. `None`
    /// leaves the node with no opening.
    hostname_proxy_port: Option<u16>,
    /// `false` until [`Self::set_hostname_proxy_port`] records the port the proxy actually
    /// bound. A seeded port is only the bind's request, which the OS may relocate when busy, and
    /// a pinned one is retried while another process holds it. A box compiled against an
    /// unbound port would open the node address to an unrelated host process.
    hostname_proxy_serving: bool,
    /// Whether a proxy bind is still to come: set by a seeded port, and by
    /// [`Self::with_hostname_proxy_pending`] for the OS-picks `0`.
    hostname_proxy_pending: bool,
    /// Leases of attached boxes compiled with no opening because the proxy was not serving
    /// past its settle. The launch reads it to tell the session. Dropped only at detach, because the
    /// box keeps its openingless rules.
    hostname_proxy_stranded: std::collections::HashSet<Ipv4Addr>,
    /// Lets a test draw on a [`SwitchTransport::HostShuttle`] switch without a host.
    #[cfg(test)]
    allow_self_allocation: bool,
    /// Leases a native finalize drew before the box's first attach, with the declared forwards
    /// bound toward them. The first attach takes them, and stop or destroy releases any
    /// that no attach took ([`Self::release_activation_bind`]).
    activation_binds: Vec<ActivationBind>,
    /// How many times gvproxy was spawned. A forward lives in the gvproxy that bound it.
    spawns: u64,
    /// A test serves the control socket itself, so [`Self::ensure_running`] spawns nothing.
    #[cfg(test)]
    served_externally: bool,
}

/// One box's lease and the declared forwards bound toward it before any attach.
struct ActivationBind {
    box_id: boxes::BoxId,
    /// Counts as one attach from the draw on.
    lease: PtaskLease,
    forwards: Vec<policy::PortForwarder>,
    /// Once an attach took the lease, its forwards are the attach's and stop leaves them alone.
    claimed: bool,
    /// [`SwitchClient::spawns`] when the forwards were bound.
    spawn: u64,
}

impl std::fmt::Debug for ActivationBind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivationBind")
            .field("session", &self.box_id)
            .field("lease", &self.lease)
            .field("forwards", &self.forwards.len())
            .field("claimed", &self.claimed)
            .field("spawn", &self.spawn)
            .finish()
    }
}

impl SwitchClient {
    /// Builds a switch supervisor without spawning anything.
    #[must_use]
    pub fn new(binary: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        Self::with_subnet(binary, state_dir, AddressPlan::default().switch_subnet())
    }

    /// Builds a switch supervisor over a non-default subnet.
    #[must_use]
    pub fn with_subnet(
        binary: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
        subnet: SwitchSubnet,
    ) -> Self {
        let (exit_tx, _) = watch::channel(false);
        Self {
            binary: binary.into(),
            state_dir: state_dir.into(),
            allocator: IpAllocator::new(subnet),
            attached: 0,
            child: None,
            exit_tx,
            transport: SwitchTransport::default(),
            host_id: crate::net::dns::DEFAULT_HOST_ID.to_owned(),
            hostname_proxy_port: None,
            hostname_proxy_serving: false,
            hostname_proxy_pending: false,
            hostname_proxy_stranded: std::collections::HashSet::new(),
            #[cfg(test)]
            allow_self_allocation: false,
            activation_binds: Vec::new(),
            spawns: 0,
            #[cfg(test)]
            served_externally: false,
        }
    }

    /// Names this daemon's DNS registrations under `host_id` instead of the single-daemon default.
    #[must_use]
    pub fn with_host_id(mut self, host_id: impl Into<String>) -> Self {
        self.host_id = host_id.into();
        self
    }

    /// The host id this daemon's `OwnIp` DNS names register under.
    #[must_use]
    pub fn host_id(&self) -> &str {
        &self.host_id
    }

    /// Records the hostname proxy port that boxes on this switch are compiled with (see
    /// [`crate::net::switch::compiled_egress`]).
    #[must_use]
    pub fn with_hostname_proxy_port(mut self, port: Option<u16>) -> Self {
        self.hostname_proxy_port = port;
        self.hostname_proxy_pending |= port.is_some();
        self
    }

    /// Marks a proxy bind as still to come when no port was seeded (the OS-picks `0`), so an
    /// attaching box waits for it instead of reading "no port known" as "no proxy".
    #[must_use]
    pub fn with_hostname_proxy_pending(mut self, pending: bool) -> Self {
        self.hostname_proxy_pending |= pending;
        self
    }

    #[must_use]
    pub fn hostname_proxy_port(&self) -> Option<u16> {
        self.hostname_proxy_port
    }

    /// The port once the proxy serves on it, `None` before then.
    #[must_use]
    pub fn serving_hostname_proxy_port(&self) -> Option<u16> {
        self.hostname_proxy_port
            .filter(|_| self.hostname_proxy_serving)
    }

    /// Whether a proxy bind is still to come, the window in which
    /// [`Self::serving_hostname_proxy_port`] withholds the port.
    #[must_use]
    pub fn hostname_proxy_unsettled(&self) -> bool {
        self.hostname_proxy_pending && !self.hostname_proxy_serving
    }

    /// Whether the box on `lease` attached with no node-address opening (see [`hostname_proxy_serving_port`]).
    #[must_use]
    pub fn hostname_proxy_stranded(&self, lease: Ipv4Addr) -> bool {
        self.hostname_proxy_stranded.contains(&lease)
    }

    /// Re-points the port to the one the proxy actually bound, which is also the serving
    /// transition. Returns how many boxes attached openingless before it, on the first call
    /// only, and leaves each box's marker in place until it detaches.
    pub fn set_hostname_proxy_port(&mut self, port: Option<u16>) -> usize {
        self.hostname_proxy_port = port;
        let was_serving = std::mem::replace(&mut self.hostname_proxy_serving, true);
        if was_serving {
            0
        } else {
            self.hostname_proxy_stranded.len()
        }
    }

    /// Sets how PTask taps reach the switch. The default is [`SwitchTransport::LocalSpawn`].
    #[must_use]
    pub fn with_transport(mut self, transport: SwitchTransport) -> Self {
        self.transport = transport;
        self
    }

    /// Lets [`Self::attach`] draw on a [`SwitchTransport::HostShuttle`] switch.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn allowing_self_allocation(mut self) -> Self {
        self.allow_self_allocation = true;
        self
    }

    /// Lets a test serve the control socket itself, so no gvproxy is spawned.
    #[cfg(test)]
    pub(crate) fn serve_externally(&mut self) {
        self.served_externally = true;
    }

    fn control_channel(&self) -> policy::ControlChannel {
        match self.transport {
            SwitchTransport::LocalSpawn => policy::ControlChannel::Unix(self.control_socket()),
            SwitchTransport::HostShuttle { cid, port } => {
                policy::ControlChannel::Vsock { cid, port }
            }
        }
    }

    /// Whether this switch may draw an address of its own: only when it spawns its own gvproxy.
    fn self_allocates(&self) -> bool {
        #[cfg(test)]
        if self.allow_self_allocation {
            return true;
        }
        matches!(self.transport, SwitchTransport::LocalSpawn)
    }

    #[must_use]
    pub fn transport(&self) -> SwitchTransport {
        self.transport
    }

    #[must_use]
    pub fn attached(&self) -> usize {
        self.attached
    }

    /// The control socket path gvproxy listens on (host side only).
    #[must_use]
    pub fn control_socket(&self) -> PathBuf {
        self.state_dir.join("gvproxy-api.sock")
    }

    #[must_use]
    pub fn subnet(&self) -> SwitchSubnet {
        self.allocator.subnet()
    }

    /// Every lease, self-allocated and handed alike, oldest first.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn leases(&self) -> &[PtaskLease] {
        self.allocator.leases()
    }

    fn config_path(&self) -> PathBuf {
        self.state_dir.join("gvproxy.yaml")
    }

    fn pid_path(&self) -> PathBuf {
        self.state_dir.join("gvproxy.pid")
    }

    /// Allocates an address for a new PTask, rewrites the config, ensures gvproxy is running, and
    /// bumps the attach count. Only a native switch draws. On a VM-host-owned switch a box
    /// attaches at [`Self::attach_handed`] and a task run at [`Self::attach_task_slot`].
    ///
    /// # Errors
    ///
    /// [`NetError::SelfAllocationRetired`] on a
    /// [`SwitchTransport::HostShuttle`] switch. Propagates config-write,
    /// spawn, and socket-readiness failures.
    pub async fn attach(&mut self) -> Result<AttachResult, NetError> {
        if !self.self_allocates() {
            return Err(NetError::SelfAllocationRetired);
        }
        let lease = self.allocator.allocate()?;
        // With HostShuttle, `minvmd` owns gvproxy, so only the attach count is tracked.
        if matches!(self.transport, SwitchTransport::LocalSpawn) {
            self.write_config().await?;
            self.ensure_running().await?;
        }
        self.attached += 1;
        tracing::info!(
            ip = %lease.ip,
            mac = %lease.mac,
            epoch = lease.epoch,
            attached = self.attached,
            "attached OwnIp PTask to gvproxy switch"
        );
        let exit_signal = self.exit_tx.subscribe();
        Ok(AttachResult { lease, exit_signal })
    }

    /// Attaches a PTask at the switch address the host handed it instead of drawing one.
    /// [`Self::detach`] withdraws the lease, and the host's row for the box is untouched. This
    /// daemon does not check that the handed address is still the host row's for this box.
    ///
    /// # Errors
    ///
    /// [`NetError::HandedAddressOutsidePlan`], [`NetError::HandedAddressInReserve`] or
    /// [`NetError::HandedAddressCollision`] as [`IpAllocator::hand`] returns them, and the
    /// config-write, spawn and socket-readiness failures [`Self::attach`] propagates.
    pub async fn attach_handed(&mut self, handed: Ipv4Addr) -> Result<AttachResult, NetError> {
        if let Some(index) = self
            .activation_binds
            .iter()
            .position(|bind| !bind.claimed && bind.lease.ip == handed)
        {
            return self.claim_activation_lease(index).await;
        }
        let lease = self.allocator.hand(handed)?;
        // With HostShuttle, `minvmd` owns gvproxy, so only the attach count is tracked.
        if matches!(self.transport, SwitchTransport::LocalSpawn) {
            self.write_config().await?;
            self.ensure_running().await?;
        }
        self.attached += 1;
        tracing::info!(
            ip = %lease.ip,
            mac = %lease.mac,
            epoch = lease.epoch,
            attached = self.attached,
            "attached OwnIp PTask to gvproxy switch at its handed address"
        );
        let exit_signal = self.exit_tx.subscribe();
        Ok(AttachResult { lease, exit_signal })
    }

    /// Attaches a task run at the first of `slots` that no attach holds, through
    /// [`Self::attach_handed`]. With no slots a native switch draws via [`Self::attach`], and a
    /// VM-host-owned switch refuses with [`NetError::NoTaskAddresses`].
    ///
    /// # Errors
    ///
    /// [`NetError::TaskSlotsBusy`] when every slot is held, [`NetError::NoTaskAddresses`] as
    /// above, otherwise what [`Self::attach_handed`] or [`Self::attach`] returns.
    pub async fn attach_task_slot(&mut self, slots: &[Ipv4Addr]) -> Result<AttachResult, NetError> {
        if slots.is_empty() {
            if !self.self_allocates() {
                return Err(NetError::NoTaskAddresses {
                    capacity: minimald_rpc::TASK_SLOTS_PER_BOX,
                });
            }
            return self.attach().await;
        }
        for &slot in slots {
            match self.attach_handed(slot).await {
                Err(NetError::HandedAddressCollision { .. }) => {}
                attached => return attached,
            }
        }
        Err(NetError::TaskSlotsBusy { slots: slots.len() })
    }

    /// Attaches a box that was handed no switch address. It takes the lease
    /// [`Self::draw_for_activation`] drew for `box_id` when one stands, else draws.
    ///
    /// # Errors
    ///
    /// As [`Self::attach`].
    pub async fn attach_drawn(
        &mut self,
        box_id: Option<boxes::BoxId>,
    ) -> Result<AttachResult, NetError> {
        if let Some(index) = box_id.and_then(|box_id| {
            self.activation_binds
                .iter()
                .position(|bind| !bind.claimed && bind.box_id == box_id)
        }) {
            return self.claim_activation_lease(index).await;
        }
        self.attach().await
    }

    /// Hands the lease of `activation_binds[index]` to the attach. The count does not move,
    /// because the lease has counted as an attach since its draw.
    async fn claim_activation_lease(&mut self, index: usize) -> Result<AttachResult, NetError> {
        if matches!(self.transport, SwitchTransport::LocalSpawn) {
            self.ensure_running().await?;
        }
        let spawns = self.spawns;
        let bind = &mut self.activation_binds[index];
        bind.claimed = true;
        let lease = bind.lease;
        // The new gvproxy has none of the activation forwards.
        if bind.spawn != spawns && !bind.forwards.is_empty() {
            tracing::warn!(
                ip = %lease.ip,
                session_id = %bind.box_id,
                forwards = bind.forwards.len(),
                "the switch restarted after the box's activation; \
                 the attach binds its declared ports again"
            );
            bind.forwards.clear();
        }
        tracing::info!(
            ip = %lease.ip,
            epoch = lease.epoch,
            session_id = %bind.box_id,
            forwards = bind.forwards.len(),
            attached = self.attached,
            "attached OwnIp PTask to gvproxy switch at the lease its activation drew"
        );
        let exit_signal = self.exit_tx.subscribe();
        Ok(AttachResult { lease, exit_signal })
    }

    /// The lease drawn for `box_id` before any attach, while one stands.
    #[must_use]
    pub fn activation_lease(&self, box_id: boxes::BoxId) -> Option<PtaskLease> {
        self.activation_binds
            .iter()
            .find(|bind| bind.box_id == box_id)
            .map(|bind| bind.lease)
    }

    /// Draws `box_id`'s lease before its first attach, at `handed` or else from the
    /// reserve. The switch starts and the lease counts as an attach.
    ///
    /// # Errors
    ///
    /// As [`Self::attach_handed`] or [`Self::attach`]. A lease drawn for a switch that then
    /// cannot start is released.
    pub async fn draw_for_activation(
        &mut self,
        box_id: boxes::BoxId,
        handed: Option<Ipv4Addr>,
    ) -> Result<PtaskLease, NetError> {
        let lease = match handed {
            Some(handed) => self.allocator.hand(handed)?,
            None if self.self_allocates() => self.allocator.allocate()?,
            None => return Err(NetError::SelfAllocationRetired),
        };
        if matches!(self.transport, SwitchTransport::LocalSpawn) {
            let started = match self.write_config().await {
                Ok(()) => self.ensure_running().await,
                Err(e) => Err(e),
            };
            if let Err(e) = started {
                self.allocator.release(lease);
                return Err(e);
            }
        }
        self.attached += 1;
        tracing::info!(
            ip = %lease.ip,
            epoch = lease.epoch,
            session_id = %box_id,
            attached = self.attached,
            "drew a box's switch lease at its activation"
        );
        self.activation_binds.push(ActivationBind {
            box_id,
            lease,
            forwards: Vec::new(),
            claimed: false,
            spawn: self.spawns,
        });
        Ok(lease)
    }

    /// Keeps the forwards bound toward `box_id`'s activation lease for its first attach.
    pub(crate) fn record_activation_forwards(
        &mut self,
        box_id: boxes::BoxId,
        forwards: Vec<policy::PortForwarder>,
    ) {
        if let Some(bind) = self
            .activation_binds
            .iter_mut()
            .find(|bind| bind.box_id == box_id)
        {
            bind.forwards.extend(forwards);
        }
    }

    /// Takes the forwards bound at activation toward `lease`.
    pub(crate) fn take_activation_forwards(
        &mut self,
        lease: PtaskLease,
    ) -> Option<Vec<policy::PortForwarder>> {
        let index = self
            .activation_binds
            .iter()
            .position(|bind| bind.claimed && bind.lease == lease)?;
        Some(self.activation_binds.remove(index).forwards)
    }

    /// Takes `box_id`'s activation lease and forwards when no attach took them. The caller
    /// unbinds the forwards, then gives the lease back with [`Self::detach`].
    pub(crate) fn release_activation_bind(
        &mut self,
        box_id: boxes::BoxId,
    ) -> Option<(PtaskLease, Vec<policy::PortForwarder>)> {
        let index = self
            .activation_binds
            .iter()
            .position(|bind| !bind.claimed && bind.box_id == box_id)?;
        let bind = self.activation_binds.remove(index);
        Some((bind.lease, bind.forwards))
    }

    /// Records that a PTask detached and withdraws its lease ([`IpAllocator::release`]). The
    /// switch is stopped when the last one leaves.
    ///
    /// # Errors
    ///
    /// Propagates teardown failures from [`stop`](Self::stop).
    pub async fn detach(&mut self, released: PtaskLease) -> Result<(), NetError> {
        // Forwards an attach left behind go with the lease.
        if let Some(index) = self
            .activation_binds
            .iter()
            .position(|bind| bind.lease == released)
        {
            let bind = self.activation_binds.remove(index);
            if !bind.forwards.is_empty() {
                policy::release_declared_ingress(&self.control_channel(), &bind.forwards).await;
            }
        }
        self.attached = self.attached.saturating_sub(1);
        if self.allocator.release(released) {
            // A stale lease ends nothing, so it leaves the new holder's mark.
            self.hostname_proxy_stranded.remove(&released.ip);
            tracing::debug!(
                ip = %released.ip,
                epoch = released.epoch,
                "released the lease with the attach"
            );
        }
        tracing::info!(attached = self.attached, "detached OwnIp PTask from switch");
        if self.attached == 0 {
            self.stop().await?;
        }
        Ok(())
    }

    async fn write_config(&self) -> Result<(), NetError> {
        tokio::fs::create_dir_all(&self.state_dir)
            .await
            .map_err(|source| NetError::WriteConfig {
                path: self.state_dir.clone(),
                source,
            })?;
        let path = self.config_path();
        let leases: Vec<_> = self
            .allocator
            .leases()
            .iter()
            .map(|l| (l.ip, l.mac))
            .collect();
        let body = render_gvproxy_config(self.allocator.subnet(), &leases);
        tokio::fs::write(&path, body)
            .await
            .map_err(|source| NetError::WriteConfig { path, source })
    }

    async fn ensure_running(&mut self) -> Result<(), NetError> {
        if let Some(child) = &mut self.child {
            match child.try_wait() {
                Ok(Some(status)) => {
                    tracing::error!(
                        ?status,
                        "gvproxy exited unexpectedly; signalling attached PTasks"
                    );
                    let (new_tx, _) = watch::channel(false);
                    let old_tx = std::mem::replace(&mut self.exit_tx, new_tx);
                    let _ = old_tx.send(true);
                    self.child = None;
                    // self.attached is not reset: old PTasks call detach() as they see the exit
                    // signal. Resetting here would let a stale detach() zero the new
                    // generation's count and stop a live switch.
                }
                Ok(None) => return Ok(()),
                Err(e) => return Err(NetError::Io(e)),
            }
        }

        #[cfg(test)]
        if self.served_externally {
            return Ok(());
        }
        // Fail before the socket is cleared, so a failed start leaves it as it was.
        if self.binary.is_absolute() && !self.binary.exists() {
            return Err(NetError::Spawn {
                path: self.binary.clone(),
                source: io::Error::from_raw_os_error(libc::ENOENT),
            });
        }
        let sock = self.control_socket();
        // A stale socket blocks gvproxy's bind. If it cannot be cleared, fail now so
        // `wait_for_socket` does not mistake the leftover for a fresh one.
        match tokio::fs::remove_file(&sock).await {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(NetError::Io(e)),
        }

        let mut cmd = Command::new(&self.binary);
        cmd.arg("-config")
            .arg(self.config_path())
            .arg("-listen")
            .arg(format!("unix://{}", sock.display()))
            .arg("-pid-file")
            .arg(self.pid_path())
            // Disables the default 127.0.0.1:2222 -> 192.168.127.2:22 forward, whose target is not on our subnet.
            .arg("-ssh-port")
            .arg("-1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Reaps gvproxy if the supervisor is dropped without `stop()`.
        cmd.kill_on_drop(true);

        tracing::info!(binary = %self.binary.display(), socket = %sock.display(), "spawning gvproxy switch");
        let child = cmd.spawn().map_err(|source| NetError::Spawn {
            path: self.binary.clone(),
            source,
        })?;
        self.child = Some(child);
        self.spawns += 1;

        // Tear down a half-started child so a timeout leaves no orphan.
        if let Err(e) = self.wait_for_socket(&sock).await {
            let _ = self.stop().await;
            return Err(e);
        }
        Ok(())
    }

    async fn wait_for_socket(&mut self, sock: &Path) -> Result<(), NetError> {
        let deadline = tokio::time::Instant::now() + SOCKET_READY_TIMEOUT;
        loop {
            // Connect rather than check existence: bind() creates the socket file before
            // listen(), so the file can exist while a connect still gets ECONNREFUSED.
            match tokio::net::UnixStream::connect(sock).await {
                Ok(_) => return Ok(()),
                Err(e)
                    if e.kind() == io::ErrorKind::ConnectionRefused
                        || e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(NetError::Io(e)),
            }
            // Surface a startup death, and a try_wait() error, instead of a misleading SocketTimeout.
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let code = status.code();
                        self.child = None;
                        return Err(NetError::UnexpectedExit(code));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        self.child = None;
                        return Err(NetError::Io(e));
                    }
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(NetError::SocketTimeout(
                    sock.to_path_buf(),
                    SOCKET_READY_TIMEOUT,
                ));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Stops gvproxy with `SIGTERM`, escalating to `SIGKILL` after [`TERM_GRACE`].
    ///
    /// # Errors
    ///
    /// Propagates I/O errors from awaiting the child.
    pub async fn stop(&mut self) -> Result<(), NetError> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        if let Some(pid) = child.id() {
            tracing::info!(pid, "stopping gvproxy switch (SIGTERM)");
            // SAFETY: kill(pid, SIGTERM) only delivers a signal to the named,
            // still-owned child process; it has no other effect and cannot
            // violate any memory invariant.
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
        }
        match tokio::time::timeout(TERM_GRACE, child.wait()).await {
            Ok(Ok(status)) => {
                tracing::info!(?status, "gvproxy switch stopped");
            }
            Ok(Err(e)) => return Err(NetError::Io(e)),
            Err(_) => {
                tracing::warn!("gvproxy did not exit after SIGTERM; sending SIGKILL");
                let _ = child.start_kill();
                let _ = child.wait().await;
            }
        }
        let _ = tokio::fs::remove_file(self.control_socket()).await;
        Ok(())
    }
}

/// How long [`hostname_proxy_serving_port`] waits for the serving transition before failing
/// closed, and how often it re-checks. The transition normally lands within milliseconds of an
/// attach, so a proxy still unserving past it is backing off over a port another process holds.
const HOSTNAME_PROXY_SERVE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
const HOSTNAME_PROXY_SERVE_POLL: std::time::Duration = std::time::Duration::from_millis(25);

/// The port the proxy actually bound, not the seeded one, which the OS may have relocated.
/// Waits up to [`HOSTNAME_PROXY_SERVE_WAIT`] for the serving transition, then fails closed
/// with `None`, so no box compiles an opening against a port that is not yet the proxy's. A
/// switch with no bind pending answers at once.
///
/// `stranded` is the lease of the box whose opening this resolves. Failing closed records it as
/// stranded and warns. `None` is a lookup that compiles no box's opening and counts no box.
pub(crate) async fn hostname_proxy_serving_port(
    switch: &Arc<Mutex<SwitchClient>>,
    stranded: Option<Ipv4Addr>,
) -> Option<u16> {
    let deadline = tokio::time::Instant::now() + HOSTNAME_PROXY_SERVE_WAIT;
    loop {
        // The deadline bounds the serving transition, not this lock, and the fail-closed path
        // must hold the lock to record the box stranded. The lock is dropped before every poll,
        // so a waiter cannot starve `set_hostname_proxy_port`.
        let mut switch = switch.lock().await;
        let port = switch.hostname_proxy_port();
        if !switch.hostname_proxy_unsettled() {
            return port;
        }
        if tokio::time::Instant::now() >= deadline {
            match stranded {
                Some(lease) => {
                    switch.hostname_proxy_stranded.insert(lease);
                    drop(switch);
                    tracing::warn!(
                        ?port,
                        %lease,
                        "the hostname proxy is not serving yet; a box attaching now is \
                         compiled with no node-address opening rather than against \
                         the port it was seeded with (design §7.1), and cannot reach \
                         the hostname proxy until it restarts once the proxy serves"
                    );
                }
                None => {
                    drop(switch);
                    tracing::debug!(
                        ?port,
                        "the hostname proxy is not serving yet; a registration resolved \
                         now carries no node-address opening (design §7.1)"
                    );
                }
            }
            return None;
        }
        drop(switch);
        tokio::time::sleep(HOSTNAME_PROXY_SERVE_POLL).await;
    }
}

/// Whether this host can decide a host-address box's egress verdict per box,
/// and the cause while it cannot. One fact for the whole node, because it
/// rests on the host's cgroup tree, its mount table and the loaded table's
/// effect, none of which belongs to a box.
///
/// The daemon's start-up read sets it before any server exists, and each
/// host-address launch re-reads it, so it is a process-global cell and not
/// a field of the server's state.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HostIpEnforcementFact {
    /// The state itself, in the enum the listing's entries carry.
    pub(crate) enforcement: minimald_rpc::HostIpEnforcement,
    /// Why the host cannot decide per box. `None` while it can, and before
    /// any read has set the fact.
    pub(crate) cause: Option<classifier::Cause>,
}

impl HostIpEnforcementFact {
    /// The fact as a [`classifier::Decision`]. A `per_box` state is a decided
    /// verdict, a cause carries its own state, and a cause-less `none` state
    /// (the default before any read) is no decision at all.
    pub(crate) fn decision(&self) -> Option<classifier::Decision> {
        match (self.enforcement, self.cause) {
            (minimald_rpc::HostIpEnforcement::PerBox, _) => Some(classifier::Decision::decided()),
            (_, Some(cause)) => Some(classifier::Decision::undecidable(cause)),
            (_, None) => None,
        }
    }

    /// Whether the host can decide a host-address box's egress verdict per
    /// box. The default before any read answers `false`.
    pub(crate) fn can_decide_per_box(&self) -> bool {
        self.enforcement == minimald_rpc::HostIpEnforcement::PerBox
    }
}

/// The node's one [`HostIpEnforcementFact`], `none` with no cause until a
/// read sets it.
static HOST_IP_ENFORCEMENT_FACT: std::sync::Mutex<HostIpEnforcementFact> =
    std::sync::Mutex::new(HostIpEnforcementFact {
        enforcement: minimald_rpc::HostIpEnforcement::None,
        cause: None,
    });

/// Sets the node's fact from a decision the classifier read. `pub` because
/// the daemon binary's start-up read sets it before any server exists.
pub fn set_host_ip_enforcement_fact(decision: &classifier::Decision) {
    let mut fact = HOST_IP_ENFORCEMENT_FACT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    fact.enforcement = if decision.can_decide_per_box() {
        minimald_rpc::HostIpEnforcement::PerBox
    } else {
        minimald_rpc::HostIpEnforcement::None
    };
    fact.cause = decision.cause();
}

/// The node's fact as it stands. The lock is held for the copy alone.
pub(crate) fn host_ip_enforcement_fact() -> HostIpEnforcementFact {
    *HOST_IP_ENFORCEMENT_FACT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Puts the fact back to its start-up default, so a test that set a fact
/// leaves the process as it found it.
#[cfg(test)]
pub(crate) fn clear_host_ip_enforcement_fact() {
    let mut fact = HOST_IP_ENFORCEMENT_FACT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    fact.enforcement = minimald_rpc::HostIpEnforcement::None;
    fact.cause = None;
}

/// Names the running host-address box whose PID namespace is a given
/// `(device, inode)`, or `None` when no such box runs in it.
pub(crate) type BoxInNamespace = fn((u64, u64)) -> Option<boxes::BoxId>;

/// The lookup the part of the daemon that runs boxes installs when it records
/// a host-address box's PID namespace.
static BOX_IN_NAMESPACE: std::sync::OnceLock<BoxInNamespace> = std::sync::OnceLock::new();

/// Installs the lookup [`box_in_namespace`] answers with. The first lookup
/// installed stays.
pub(crate) fn set_box_in_namespace(lookup: BoxInNamespace) {
    let _ = BOX_IN_NAMESPACE.set(lookup);
}

/// The running host-address box whose PID namespace is `namespace`. `None`
/// before any lookup is installed, because no box has recorded a namespace
/// then.
pub(crate) fn box_in_namespace(namespace: (u64, u64)) -> Option<boxes::BoxId> {
    BOX_IN_NAMESPACE.get().and_then(|lookup| lookup(namespace))
}

/// The deepest PID namespace nesting the kernel allows, plus the daemon's own.
const MAX_PID_NAMESPACE_DEPTH: usize = 33;

/// The `(device, inode)` of process `pid`'s PID namespace and of each of its
/// parents, innermost first, up to the daemon's own. A process in a box that
/// makes a nested PID namespace (`unshare -p`, a container in the box) runs in
/// a namespace no box recorded, and its box's namespace is one of the parents.
/// `None` when `/proc` does not show the namespace or the kernel refuses to
/// name a parent.
pub(crate) fn pid_namespaces_of(pid: u32) -> Option<Vec<(u64, u64)>> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::fs::MetadataExt as _;
    // `_IO(0xb7, 0x2)` from `<linux/nsfs.h>`.
    const NS_GET_PARENT: u32 = 0xb702;
    let mut current = std::fs::File::open(format!("/proc/{pid}/ns/pid")).ok()?;
    let mut lineage = Vec::new();
    loop {
        let meta = current.metadata().ok()?;
        lineage.push((meta.dev(), meta.ino()));
        if lineage.len() > MAX_PID_NAMESPACE_DEPTH {
            return None;
        }
        // SAFETY: `current` is an open namespace file for the whole call,
        // and `NS_GET_PARENT` takes no argument.
        // The request is `c_ulong` on glibc and `c_int` on musl.
        let parent = unsafe { libc::ioctl(current.as_raw_fd(), NS_GET_PARENT as _) };
        if parent < 0 {
            // EPERM: the parent lies outside the daemon's own namespace, or
            // there is none. The walk is complete.
            return (std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
                .then_some(lineage);
        }
        // SAFETY: the ioctl returned a new descriptor that nothing else owns.
        current = unsafe { std::fs::File::from_raw_fd(parent) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_subnet_is_rfc6598_slash16() {
        let s = SwitchSubnet::default();
        assert_eq!(s.to_string(), "100.64.0.0/16");
        assert_eq!(s.gateway(), Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(s.broadcast(), Ipv4Addr::new(100, 64, 255, 255));
        assert_eq!(s.host_alias(), Ipv4Addr::new(100, 64, 255, 254));
    }

    #[test]
    fn allocate_yields_unique_sequential_addresses() {
        let mut a = IpAllocator::new(SwitchSubnet::default());
        let first = a.allocate().unwrap();
        let second = a.allocate().unwrap();
        assert_eq!(first.ip, Ipv4Addr::new(100, 64, 0, 2));
        assert_eq!(second.ip, Ipv4Addr::new(100, 64, 0, 3));
        assert_ne!(first.ip, second.ip);
        assert_eq!(a.leases().len(), 2);
    }

    #[test]
    fn allocator_uses_default_plan() {
        let plan = AddressPlan::default();
        let mut a = IpAllocator::for_default_plan();
        assert_eq!(a.subnet(), plan.switch_subnet());
        let lease = a.allocate().unwrap();
        assert_eq!(lease.ip, Ipv4Addr::from(plan.switch_subnet().first_ptask()));
        assert_eq!(lease.ip, Ipv4Addr::new(100, 64, 0, 2));
        assert_eq!(
            IpAllocator::default().allocate().unwrap().ip,
            Ipv4Addr::new(100, 64, 0, 2)
        );
        assert_eq!(
            plan.reserved_local_range(),
            crate::net::dns::RESERVED_LOCAL_RANGE
        );
        let (range_net, range_prefix) = plan.reserved_local_range();
        let range_first = u32::from(range_net);
        let range_len = 1u32 << (32 - range_prefix);
        for index in 0..plan.switch_capacity() {
            let slice = plan.switch_slice(index).unwrap().loopback();
            assert!(u32::from(slice.first()) >= range_first);
            assert!(u32::from(slice.last()) < range_first + range_len);
        }
    }

    #[test]
    fn allocate_never_shares_an_address_between_live_leases() {
        let mut a = IpAllocator::new(SwitchSubnet::default());
        let one = a.allocate().unwrap();
        let two = a.allocate().unwrap();
        let three = a.allocate().unwrap();
        assert!(one.ip < two.ip && two.ip < three.ip);
        assert!(one.epoch < two.epoch && two.epoch < three.epoch);
    }

    #[test]
    fn mac_is_derived_deterministically_from_ip() {
        // 52:54:00 OUI, then the low three octets of 100.64.0.2 in hex.
        let ip = Ipv4Addr::new(100, 64, 0, 2);
        assert_eq!(MacAddr::for_switch_ip(ip).to_string(), "52:54:00:40:00:02");
        assert_eq!(MacAddr::for_switch_ip(ip), MacAddr::for_switch_ip(ip));
    }

    #[test]
    fn allocator_exhausts_a_tiny_subnet() {
        // A /29 leaves two allocatable hosts, .2 and .3. The reserve is .2 alone and the host's hand-out run is .3.
        let subnet = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 29).unwrap();
        let first = Ipv4Addr::from(subnet.first_ptask());
        let last = Ipv4Addr::from(subnet.last_ptask());
        assert_eq!(
            (first, last),
            (Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3))
        );
        let mut a = IpAllocator::new(subnet);
        assert_eq!(a.allocate().unwrap().ip, first);
        assert!(matches!(a.allocate(), Err(NetError::SubnetExhausted(_))));
        a.hand(last).unwrap();
        assert!(matches!(
            a.hand(last),
            Err(NetError::HandedAddressCollision { .. })
        ));
        assert!(matches!(
            a.hand(subnet.box_egress_proxy_address()),
            Err(NetError::HandedAddressOutsidePlan { .. })
        ));
    }

    #[test]
    fn self_allocation_run_splits_the_plan_ptask_run() {
        // Pinned literally. The mirror is `minvmd`'s `box_registry::hand_out_run`, so change both together.
        let subnet = SwitchSubnet::default();
        let (reserve_first, reserve_last) = self_allocation_run(subnet);
        assert_eq!(
            (reserve_first, reserve_last),
            (
                u32::from(Ipv4Addr::new(100, 64, 0, 2)),
                u32::from(Ipv4Addr::new(100, 64, 127, 254)),
            ),
            "the reserve is the run's lower half, starting at the first PTask address"
        );
        assert_eq!(
            reserve_last + 1,
            u32::from(Ipv4Addr::new(100, 64, 127, 255)),
            "the host's hand-out run starts immediately above the reserve"
        );
        assert!(
            subnet.first_ptask() <= reserve_first && reserve_last < subnet.last_ptask(),
            "both sub-runs are inside the plan's PTask run, and neither is empty"
        );
        let tiny = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 29).unwrap();
        assert_eq!(
            self_allocation_run(tiny),
            (
                u32::from(Ipv4Addr::new(10, 0, 0, 2)),
                u32::from(Ipv4Addr::new(10, 0, 0, 2)),
            )
        );
    }

    #[test]
    fn hand_refuses_an_address_in_the_self_allocation_reserve() {
        let mut a = IpAllocator::new(SwitchSubnet::default());
        let task = a.allocate().unwrap();
        assert_eq!(task.ip, Ipv4Addr::new(100, 64, 0, 2));
        let err = a.hand(task.ip).unwrap_err();
        assert!(
            matches!(
                err,
                NetError::HandedAddressInReserve { address, .. } if address == task.ip
            ),
            "handing a reserve address is refused, held or not"
        );
        // The refusal is positional: an unheld reserve address is refused too.
        assert!(matches!(
            a.hand(Ipv4Addr::new(100, 64, 64, 128)),
            Err(NetError::HandedAddressInReserve { .. })
        ));
        assert_eq!(a.leases().len(), 1, "a refusal adds no lease");
        assert_eq!(a.allocate().unwrap().ip, Ipv4Addr::new(100, 64, 0, 3));
    }

    #[test]
    fn hand_refuses_an_address_a_local_lease_holds() {
        let mut a = IpAllocator::new(SwitchSubnet::default());
        let box_a = a.hand(Ipv4Addr::new(100, 64, 127, 255)).unwrap();
        let task = a.allocate().unwrap();
        assert_eq!(task.ip, Ipv4Addr::new(100, 64, 0, 2));
        let err = a.hand(box_a.ip).unwrap_err();
        assert!(
            matches!(
                err,
                NetError::HandedAddressCollision { address, holder }
                    if address == box_a.ip && holder == box_a.mac
            ),
            "handing a lease's address is refused with the holder named"
        );
        assert_eq!(a.leases().len(), 2);
        assert!(matches!(
            a.hand(box_a.ip),
            Err(NetError::HandedAddressCollision { .. })
        ));
    }

    #[test]
    fn handed_lease_releases_on_detach_and_the_box_rehands() {
        let mut a = IpAllocator::new(SwitchSubnet::default());
        let handed_ip = Ipv4Addr::new(100, 64, 128, 9);
        let lease = a
            .hand(handed_ip)
            .expect("the hand-out run's address is handed");
        assert_eq!(a.leases().len(), 1);

        let task = a.allocate().unwrap();
        assert!(a.release(task), "the drawn lease is withdrawn");
        assert_eq!(a.leases(), &[lease], "only the handed lease remains");
        let redrawn = a.allocate().unwrap();
        assert_eq!(
            redrawn.ip,
            Ipv4Addr::new(100, 64, 0, 3),
            "a never-drawn address goes before the withdrawn one"
        );
        let stranger = Ipv4Addr::new(100, 64, 200, 1);
        assert!(!a.release(PtaskLease {
            ip: stranger,
            mac: MacAddr::for_switch_ip(stranger),
            epoch: 1,
        }));
        assert_eq!(a.leases().len(), 2);

        assert!(matches!(
            a.hand(handed_ip),
            Err(NetError::HandedAddressCollision { .. })
        ));

        assert!(a.release(lease));
        assert_eq!(
            a.leases(),
            &[redrawn],
            "the table holds the live draw alone"
        );
        let rehanded = a
            .hand(handed_ip)
            .expect("the same box re-attaching re-hands its own address");
        assert_eq!(rehanded.ip, lease.ip);
        assert_eq!(rehanded.mac, lease.mac);
        assert!(rehanded.epoch > lease.epoch, "the re-hand is a new epoch");
    }

    #[test]
    fn subnet_rejects_overly_narrow_prefix() {
        assert!(matches!(
            SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 30),
            Err(InvalidPrefix(30))
        ));
    }

    #[test]
    fn subnet_rejects_overly_wide_prefix() {
        // A prefix wider than /8 lets the high octet vary, which the derived MAC does not cover.
        assert!(matches!(
            SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 7),
            Err(InvalidPrefix(7))
        ));
    }

    #[test]
    fn config_contains_subnet_gateway_and_leases() {
        let mut a = IpAllocator::new(SwitchSubnet::default());
        let lease = a.allocate().unwrap();
        let leases: Vec<_> = a.leases().iter().map(|l| (l.ip, l.mac)).collect();
        let cfg = render_gvproxy_config(a.subnet(), &leases);
        assert!(cfg.contains("subnet: \"100.64.0.0/16\""));
        assert!(cfg.contains("gatewayIP: \"100.64.0.1\""));
        assert!(cfg.contains(&format!("\"{}\": \"{}\"", lease.ip, lease.mac)));
        // The box egress proxy address must stay out of gvproxy's NAT and virtual-IP machinery.
        assert!(!cfg.contains("100.64.255.252"));
        assert!(cfg.contains("\"100.64.255.254\": \"127.0.0.1\""));
        assert!(cfg.contains("    - name: \"min.internal.\"\n"));
        assert!(cfg.contains("        - name: \"host\"\n          ip: \"100.64.255.254\"\n"));
    }

    #[test]
    fn empty_config_still_emits_a_lease_map() {
        let cfg = render_gvproxy_config(SwitchSubnet::default(), &[]);
        assert!(cfg.contains("dhcpStaticLeases:"));
        assert!(cfg.contains("{}"));
    }

    #[test]
    fn transport_defaults_to_local_spawn() {
        let switch = SwitchClient::new("/usr/bin/gvproxy", "/run/minimal/gvproxy");
        assert_eq!(switch.transport(), SwitchTransport::LocalSpawn);
    }

    #[test]
    fn with_transport_selects_host_shuttle() {
        let switch = SwitchClient::new("/usr/bin/gvproxy", "/run/minimal/gvproxy").with_transport(
            SwitchTransport::HostShuttle {
                cid: VSOCK_HOST_CID,
                port: VSOCK_GVPROXY_SHUTTLE_PORT,
            },
        );
        assert_eq!(
            switch.transport(),
            SwitchTransport::HostShuttle { cid: 2, port: 1024 }
        );
    }

    /// The gvproxy binary does not exist, so any attempt to spawn it fails.
    fn host_shuttle_switch(dir: &std::path::Path) -> SwitchClient {
        SwitchClient::new("/nonexistent/gvproxy-binary", dir.join("gvproxy")).with_transport(
            SwitchTransport::HostShuttle {
                cid: VSOCK_HOST_CID,
                port: VSOCK_GVPROXY_SHUTTLE_PORT,
            },
        )
    }

    fn handed_addresses(n: u32) -> Vec<Ipv4Addr> {
        let (_, reserve_last) = self_allocation_run(AddressPlan::default().switch_subnet());
        (1..=n).map(|k| Ipv4Addr::from(reserve_last + k)).collect()
    }

    #[tokio::test]
    async fn host_shuttle_attach_handed_without_spawning_gvproxy() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let mut switch = host_shuttle_switch(dir.path());
        let handed = handed_addresses(1)[0];
        let result = switch
            .attach_handed(handed)
            .await
            .expect("host-shuttle attach");
        assert_eq!(result.lease.ip, handed);
        switch.detach(result.lease).await.expect("detach");
    }

    #[tokio::test]
    async fn host_shuttle_switch_refuses_self_allocation() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let mut switch = host_shuttle_switch(dir.path());
        let Err(err) = switch.attach().await else {
            panic!("a switch the VM host owns draws nothing");
        };
        assert!(
            matches!(err, NetError::SelfAllocationRetired),
            "refused as retired: {err}"
        );
        assert!(
            err.to_string().contains("re-activate"),
            "the refusal names the remedy: {err}"
        );
        assert!(switch.leases().is_empty(), "nothing was drawn");
        assert_eq!(switch.attached(), 0);
        let Err(err) = switch.attach_task_slot(&[]).await else {
            panic!("a task run with no task address draws nothing either");
        };
        assert!(
            matches!(err, NetError::NoTaskAddresses { capacity: 4 }),
            "{err}"
        );
        let message = err.to_string();
        assert!(
            message.contains("no task addresses on this host") && message.contains("up to 4"),
            "the refusal names the box's state and the capacity: {message}"
        );
        assert!(switch.leases().is_empty(), "nothing was drawn");
    }

    #[tokio::test]
    async fn local_spawn_switch_still_self_allocates() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let mut switch =
            SwitchClient::new("/nonexistent/gvproxy-binary", dir.path().join("gvproxy"));
        let err = match switch.attach().await {
            Ok(_) => panic!("the missing gvproxy binary cannot be spawned"),
            Err(err) => err,
        };
        assert!(
            !matches!(err, NetError::SelfAllocationRetired),
            "a native switch is never refused the draw: {err}"
        );
        let (reserve_first, _) = self_allocation_run(switch.subnet());
        assert_eq!(
            switch.leases().first().map(|lease| lease.ip),
            Some(Ipv4Addr::from(reserve_first)),
            "the draw reached the reserve"
        );
    }

    #[tokio::test]
    async fn own_ip_task_attaches_at_a_handed_task_address() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let mut switch = host_shuttle_switch(dir.path());
        let slots = handed_addresses(2);
        let first = switch.attach_task_slot(&slots).await.expect("a free slot");
        assert_eq!(first.lease.ip, slots[0]);
        let second = switch.attach_task_slot(&slots).await.expect("a free slot");
        assert_eq!(second.lease.ip, slots[1], "a held slot is skipped");
        switch.detach(first.lease).await.expect("detach");
        let again = switch.attach_task_slot(&slots).await.expect("a freed slot");
        assert_eq!(again.lease.ip, slots[0], "the freed slot is taken again");
    }

    #[tokio::test]
    async fn own_ip_task_refused_when_no_task_address_free() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let mut switch = host_shuttle_switch(dir.path());
        let slots = handed_addresses(2);
        for _ in &slots {
            switch.attach_task_slot(&slots).await.expect("a free slot");
        }
        let Err(err) = switch.attach_task_slot(&slots).await else {
            panic!("no slot is free");
        };
        assert!(matches!(err, NetError::TaskSlotsBusy { slots: 2 }), "{err}");
        assert!(
            err.to_string()
                .contains("2 task runs already in progress for this session"),
            "{err}"
        );
        assert_eq!(switch.leases().len(), 2, "nothing was drawn beside them");
        assert_eq!(switch.attached(), 2);
    }

    /// The self-allocation reserve is `.2..=.126`.
    fn native_slash24() -> SwitchSubnet {
        SwitchSubnet::new(Ipv4Addr::new(100, 64, 37, 0), 24).unwrap()
    }

    #[test]
    fn reuse_quarantine_outlasts_the_bep_neighbour_cache() {
        assert!(REUSE_QUARANTINE > ::switch::BEP_NEIGHBOUR_CACHE_LIFETIME);
        assert!(REUSE_QUARANTINE >= Duration::from_secs(300));
    }

    #[test]
    fn a_thousand_launch_release_cycles_on_a_native_slash24_never_exhaust() {
        let subnet = native_slash24();
        let (first, last) = self_allocation_run(subnet);
        assert_eq!(
            (Ipv4Addr::from(first), Ipv4Addr::from(last)),
            (
                Ipv4Addr::new(100, 64, 37, 2),
                Ipv4Addr::new(100, 64, 37, 126)
            ),
            "125 addresses: the reserve that used to be a lifetime cap"
        );
        // 125 addresses cover the 300 s quarantine at any pace slower than one launch per 2.4 s.
        let step = Duration::from_secs(3);
        let mut a = IpAllocator::new(subnet);
        let mut now = Instant::now();
        let mut released_at = std::collections::HashMap::new();
        let mut last_epoch = 0;
        for cycle in 0..1000 {
            let lease = a
                .allocate_at(now, |_| false)
                .unwrap_or_else(|e| panic!("cycle {cycle} failed: {e}"));
            assert!(lease.epoch > last_epoch, "every hand is a new epoch");
            last_epoch = lease.epoch;
            if let Some(at) = released_at.get(&lease.ip) {
                assert!(
                    now.duration_since(*at) >= REUSE_QUARANTINE,
                    "cycle {cycle} re-handed {} inside the quarantine",
                    lease.ip
                );
            }
            assert!(a.release_at(lease, now));
            released_at.insert(lease.ip, now);
            now += step;
        }
        assert!(a.leases().is_empty());
    }

    #[test]
    fn a_rehanded_address_carries_a_new_epoch_and_its_old_lease_ends_nothing() {
        // A /29's reserve is one address, so every draw after the first re-hands it.
        let subnet = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 29).unwrap();
        let mut a = IpAllocator::new(subnet);
        let t0 = Instant::now();
        let old = a.allocate_at(t0, |_| false).unwrap();
        assert!(a.release_at(old, t0));
        let new = a.allocate_at(t0 + REUSE_QUARANTINE, |_| false).unwrap();
        assert_eq!((new.ip, new.mac), (old.ip, old.mac), "the same address");
        assert!(new.epoch > old.epoch, "under a new epoch");
        assert_ne!(new, old, "so the two leases are not the same lease");
        assert!(!a.release_at(old, t0 + REUSE_QUARANTINE));
        assert_eq!(a.leases(), &[new]);
        assert!(a.release_at(new, t0 + REUSE_QUARANTINE));
        assert!(a.leases().is_empty());
    }

    #[test]
    fn no_rehand_inside_the_quarantine_or_while_referenced() {
        let subnet = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 29).unwrap();
        let mut a = IpAllocator::new(subnet);
        let t0 = Instant::now();
        let lease = a.allocate_at(t0, |_| false).unwrap();
        assert!(matches!(
            a.allocate_at(t0 + REUSE_QUARANTINE, |_| false),
            Err(NetError::SubnetExhausted(_))
        ));
        assert!(a.release_at(lease, t0));
        assert!(matches!(
            a.allocate_at(
                t0 + REUSE_QUARANTINE.saturating_sub(Duration::from_millis(1)),
                |_| false
            ),
            Err(NetError::SubnetExhausted(_))
        ));
        assert!(matches!(
            a.allocate_at(t0 + REUSE_QUARANTINE, |ip| ip == lease.ip),
            Err(NetError::SubnetExhausted(_))
        ));
        let again = a.allocate_at(t0 + REUSE_QUARANTINE, |_| false).unwrap();
        assert_eq!(again.ip, lease.ip);
    }

    #[test]
    fn released_addresses_are_handed_longest_free_first() {
        let mut a = IpAllocator::new(native_slash24());
        let t0 = Instant::now();
        let drawn: Vec<PtaskLease> =
            std::iter::from_fn(|| a.allocate_at(t0, |_| false).ok()).collect();
        assert_eq!(drawn.len(), 125, "the never-drawn addresses go first");
        for (offset, index) in [7usize, 3, 5].into_iter().enumerate() {
            let at = t0 + Duration::from_secs(offset as u64);
            assert!(a.release_at(drawn[index], at));
        }
        let later = t0 + REUSE_QUARANTINE + Duration::from_secs(10);
        let order: Vec<Ipv4Addr> = (0..3)
            .map(|_| a.allocate_at(later, |_| false).unwrap().ip)
            .collect();
        assert_eq!(order, vec![drawn[7].ip, drawn[3].ip, drawn[5].ip]);
        assert!(a.release_at(drawn[9], later));
        assert!(a.release_at(drawn[11], later));
        let skip = drawn[9].ip;
        let next = a
            .allocate_at(later + REUSE_QUARANTINE, |ip| ip == skip)
            .unwrap();
        assert_eq!(next.ip, drawn[11].ip);
    }

    #[tokio::test(start_paused = true)]
    async fn serving_port_fails_closed_until_the_proxy_serves() {
        use std::sync::Arc;

        let unseeded = Arc::new(tokio::sync::Mutex::new(SwitchClient::new(
            "/nonexistent/gvproxy-binary",
            "/run/minimal/gvproxy",
        )));
        let lease = Ipv4Addr::new(10, 88, 0, 7);
        assert_eq!(
            hostname_proxy_serving_port(&unseeded, Some(lease)).await,
            None
        );

        let seeded = Arc::new(tokio::sync::Mutex::new(
            SwitchClient::new("/nonexistent/gvproxy-binary", "/run/minimal/gvproxy")
                .with_hostname_proxy_port(Some(7654)),
        ));
        let start = tokio::time::Instant::now();
        assert_eq!(
            hostname_proxy_serving_port(&seeded, Some(lease)).await,
            None,
            "a seeded-but-unserving switch must not hand its seed to a box"
        );
        assert!(
            start.elapsed() >= HOSTNAME_PROXY_SERVE_WAIT,
            "the fail-closed answer must come from the wait running out, not before"
        );

        let serving = Arc::new(tokio::sync::Mutex::new(
            SwitchClient::new("/nonexistent/gvproxy-binary", "/run/minimal/gvproxy")
                .with_hostname_proxy_port(Some(7654)),
        ));
        serving.lock().await.set_hostname_proxy_port(Some(41913));
        assert_eq!(
            hostname_proxy_serving_port(&serving, Some(lease)).await,
            Some(41913)
        );

        assert!(seeded.lock().await.hostname_proxy_stranded(lease));
        assert_eq!(
            hostname_proxy_serving_port(&seeded, Some(lease)).await,
            None
        );
        assert_eq!(hostname_proxy_serving_port(&seeded, None).await, None);
        assert_eq!(seeded.lock().await.set_hostname_proxy_port(Some(41914)), 1);
        assert!(seeded.lock().await.hostname_proxy_stranded(lease));
        assert_eq!(seeded.lock().await.set_hostname_proxy_port(Some(41914)), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pinned_seed_waits_for_the_bind_like_any_other() {
        use std::sync::Arc;

        let lease = Ipv4Addr::new(10, 88, 0, 9);
        let pinned = Arc::new(tokio::sync::Mutex::new(
            SwitchClient::new("/nonexistent/gvproxy-binary", "/run/minimal/gvproxy")
                .with_hostname_proxy_port(Some(7654)),
        ));
        let start = tokio::time::Instant::now();
        assert_eq!(
            hostname_proxy_serving_port(&pinned, Some(lease)).await,
            None,
            "a pinned seed not yet bound must not become a box's opening"
        );
        assert!(start.elapsed() >= HOSTNAME_PROXY_SERVE_WAIT);
        assert!(pinned.lock().await.hostname_proxy_stranded(lease));

        assert_eq!(pinned.lock().await.set_hostname_proxy_port(Some(7654)), 1);
        assert_eq!(
            hostname_proxy_serving_port(&pinned, Some(lease)).await,
            Some(7654)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiting_attach_takes_the_port_bound_mid_wait() {
        use std::sync::Arc;

        let switch = Arc::new(tokio::sync::Mutex::new(
            SwitchClient::new("/nonexistent/gvproxy-binary", "/run/minimal/gvproxy")
                .with_hostname_proxy_port(Some(7654)),
        ));
        let waiter = crate::traced::spawn({
            let switch = Arc::clone(&switch);
            async move { hostname_proxy_serving_port(&switch, Some(Ipv4Addr::new(10, 88, 0, 7))).await }
        });
        tokio::time::sleep(HOSTNAME_PROXY_SERVE_POLL * 3).await;
        assert!(!waiter.is_finished(), "the attach waits for the bind");
        assert_eq!(switch.lock().await.set_hostname_proxy_port(Some(41913)), 0);
        assert_eq!(waiter.await.expect("waiter"), Some(41913));
    }

    #[tokio::test(start_paused = true)]
    async fn an_os_picked_port_is_waited_for_not_read_as_no_proxy() {
        use std::sync::Arc;

        let switch = Arc::new(tokio::sync::Mutex::new(
            SwitchClient::new("/nonexistent/gvproxy-binary", "/run/minimal/gvproxy")
                .with_hostname_proxy_port(None)
                .with_hostname_proxy_pending(true),
        ));
        let waiter = crate::traced::spawn({
            let switch = Arc::clone(&switch);
            async move { hostname_proxy_serving_port(&switch, Some(Ipv4Addr::new(10, 88, 0, 7))).await }
        });
        tokio::time::sleep(HOSTNAME_PROXY_SERVE_POLL * 3).await;
        assert!(
            !waiter.is_finished(),
            "the attach waits for the OS-picked bind"
        );
        assert_eq!(switch.lock().await.set_hostname_proxy_port(Some(41915)), 0);
        assert_eq!(waiter.await.expect("waiter"), Some(41915));
    }
}
