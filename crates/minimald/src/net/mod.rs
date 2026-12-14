//! gvproxy switch lifecycle and IP allocation for `OwnIp` PTasks.
//!
//! This module owns the per-host gvproxy ("gvisor-tap-vsock") switch process
//! and the address book that backs it. An `OwnIp` PTask gets its own network
//! namespace plus a tap device that is bridged into the switch by an async
//! relay (see [`switch`]); from the switch's point of view every PTask is one
//! more L2 client on the same subnet, so two `OwnIp` PTasks on the same host
//! can talk directly (UC6) while a `NoNet` PTask — which never gets a tap or a
//! relay — sees only an empty namespace and cannot egress (UC1).
//!
//! The concrete attachment protocol (HTTP `POST /connect` on the control
//! socket, then HyperKit-framed Ethernet frames — no SCM_RIGHTS fd passing)
//! was pinned by the gvproxy v0.8.9 spike (`docs/spikes/2026-06-21-gvproxy-attachment.md`)
//! and is implemented in [`switch`].
//!
//! Covers R1.4 (gvproxy child lifecycle), R1.6 (per-host IP allocation, each
//! address to one live attach at a time, reused only under an allocation epoch
//! and a quarantine), and R1.8 (structured tracing for every switch lifecycle event).

pub mod answerer;
pub mod dns;
// The listen-publication watcher (NET-016, NET-017): publishes the ports a
// box's processes listen on, when its ingress rules permit them, and
// withdraws them when the listeners close. `pub mod` (not `pub(crate)`)
// because its unit tests live beside it and the launcher hands its plan to
// the session host.
pub mod listeners;
pub mod loopback;
pub mod policy;
pub mod proxy;
pub mod switch;

// The own-IP switch attach, and the mode-to-provider factory that reaches it.
// Not `#[cfg(not(test))]`: `provider` carries unit tests, and gating the module
// would compile them out.
pub(crate) mod gvproxy_network;
pub(crate) mod provider;

// The DNS gate the relay legs share: pins the addresses a box's allowed
// names resolved to for their admission window (NET-066), refuses denied
// ranges at resolution time (NET-067), and answers AAAA/HTTPS/SVCB empty
// (NET-136). Relay-internal, so no more public than this.
pub(crate) mod dns_gate;

// The names a box looked up that its egress refused (NET-172), kept for
// `min box show <box> --network`.
pub(crate) mod refused_names;

// The guest's own DNS listener (NET-079): the loopback answerer a deny-all
// host-address box's lookups are dstnat'd onto inside a VM-backed guest,
// which refuses out-of-zone names and forwards the zone's A questions to
// the switch gateway alone. Public because the daemon's `main` (a separate
// bin crate) starts it at the guest's boot. Carries unit tests, so it is
// not `#[cfg(not(test))]`.
pub mod guest_dns;

// The cgroup classifier a host-address box's egress verdict is decided on
// (NET-079): the deny-or-allow subtree a box's declaration places its leaf
// in, and the start-time fact of whether this host can decide per box at
// all — the fact the create response carries and session start advises
// with. Public because the daemon's `main` (a separate bin crate) records
// the start-time fact before it serves. Carries unit tests over a
// stand-in tree, so it is not `#[cfg(not(test))]`.
pub mod classifier;

// WireGuard mesh peer (Unit 4). Compiled only under `networking-wg` so the
// default build carries no WireGuard code (R4.7).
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

// The gvproxy-switch primitives (subnet arithmetic, MAC derivation, wire
// constants, `-config` rendering) live in the shared `switch` crate.
// Re-exported here so `minimald::net::{SwitchSubnet, MacAddr, …}` keeps working.
// `::switch` (leading `::`) is the extern crate, disambiguated from the sibling
// `crate::net::switch` relay module.
pub use ::switch::{
    DEFAULT_MTU, DEFAULT_SUBNET, InvalidPrefix, MacAddr, SwitchSubnet, VSOCK_GVPROXY_SHUTTLE_PORT,
    VSOCK_HOST_CID, render_gvproxy_config,
};
// The default address plan itself (NET-102) is imported un-re-exported: the
// plan is a definition the allocation below draws from, not part of the
// `minimald::net::*` vocabulary callers consume.
use ::switch::AddressPlan;

/// How the per-host gvproxy switch is reached, selected by deployment model.
///
/// On DM2 (native Linux) `minimald` owns gvproxy: it is spawned locally and
/// PTask taps attach over its `-listen` UNIX socket. On DM1/3/4 (a libkrun VM)
/// `minvmd` owns the host gvproxy; the in-guest `minimald` does **not** spawn
/// gvproxy — each PTask tap attaches over an AF_VSOCK shuttle to the host
/// switch. Keeping the two as an enum (rather than an `Option<sock>` plus a
/// bool) makes the illegal "spawn locally *and* shuttle to host" state
/// unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SwitchTransport {
    /// DM2: `minimald` spawns + owns gvproxy locally; taps attach over its UNIX
    /// control socket.
    #[default]
    LocalSpawn,
    /// DM1/3/4: gvproxy runs on the host (owned by `minvmd`); taps attach over a
    /// vsock shuttle to `(cid, port)`. `minimald` never spawns gvproxy here.
    HostShuttle { cid: u32, port: u32 },
}

/// How long to wait for gvproxy's control socket to appear after spawn.
const SOCKET_READY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait for gvproxy to exit after `SIGTERM` before escalating to
/// `SIGKILL`. Mirrors the vmm child teardown budget in `minvmd`.
const TERM_GRACE: Duration = Duration::from_secs(5);

/// Errors produced while managing the gvproxy switch or allocating addresses.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetError {
    /// The daemon's self-allocation reserve — the sub-run of the plan's PTask
    /// run a native daemon draws its task sandboxes and boxes from — has no
    /// address free: every one is held by a live attach, still inside its
    /// reuse quarantine, or still named by a live gate row or flow.
    #[error(
        "the self-allocation reserve on subnet {0} is exhausted; no daemon-side address is free"
    )]
    SubnetExhausted(SwitchSubnet),
    /// The host handed the box a switch address outside the plan's PTask run
    /// (T66): the daemon's subnet cannot honor it, and attaching with it
    /// would source frames from an address no row of the host-side table is
    /// keyed by.
    #[error("handed switch address {address} is outside the plan's PTask run on subnet {subnet}")]
    HandedAddressOutsidePlan {
        address: Ipv4Addr,
        subnet: SwitchSubnet,
    },
    /// The host handed the box a switch address an attach still holds (T66):
    /// two taps on one address would key one PTask's frames to the other's
    /// host-side row, so the collision is refused, never shared. Every lease
    /// is withdrawn when its attach ends ([`IpAllocator::release`], via
    /// [`SwitchClient::detach`]), so the same box re-attaching — the
    /// re-attach an in-process host rebuild produces, where this allocator
    /// survives the rebuild — re-hands its own address instead of meeting
    /// this refusal.
    #[error("handed switch address {address} is already held by a lease (MAC {holder})")]
    HandedAddressCollision { address: Ipv4Addr, holder: MacAddr },
    /// The host handed the box a switch address inside this daemon's
    /// self-allocation reserve (T66) — the sub-run a native daemon draws
    /// from. Host and daemon keep disjoint sub-runs
    /// of the plan's PTask run (the daemon's half is [`self_allocation_run`],
    /// the host's mirror `minvmd`'s `box_registry::hand_out_run`), so a
    /// handed address inside the reserve means the two sides disagree about
    /// the split — a skewed pair, a misconfigured host. Attaching with it
    /// would put the box's tap beside the daemon's own draws; refused, never
    /// shared.
    #[error(
        "handed switch address {address} is inside this daemon's self-allocation reserve on subnet {subnet}"
    )]
    HandedAddressInReserve {
        address: Ipv4Addr,
        subnet: SwitchSubnet,
    },
    /// An attach on a switch the VM host owns asked this daemon to draw an
    /// address of its own (NET-138): once a control socket exists the host
    /// registers every box and task address, and the in-VM daemon draws
    /// nothing. The session predates host registration — its record carries
    /// no handed address for this attach — and must be re-activated.
    #[error(
        "this session predates host registration of its addresses, and the VM host no longer \
         lets the daemon draw one; destroy the session and re-activate it"
    )]
    SelfAllocationRetired,
    /// Every task address the host registered with the session's box
    /// (NET-138) is held by a task run still in progress: one task run
    /// attaches per address at a time.
    #[error("{slots} task runs already in progress for this session; wait for one to finish")]
    TaskSlotsBusy { slots: usize },
    /// A task run on a switch the VM host owns, for a box the host
    /// registered no task address with (NET-138): task addresses are
    /// best-effort, and the host files none while its hand-out run is near
    /// full — or the session predates them. The in-VM daemon draws nothing,
    /// so the run cannot attach.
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

/// One PTask's place on the switch: an IP, its derived MAC, and the
/// allocation epoch it was handed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtaskLease {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    /// The allocator's hand count when this lease was made. An address
    /// handed again carries a new epoch, so equality names one hand of an
    /// address, never the address alone.
    pub epoch: u64,
}

/// Returned by [`SwitchClient::attach`].
pub struct AttachResult {
    /// The allocated IP/MAC for this PTask's tap device.
    pub lease: PtaskLease,
    /// Fires (`true`) when gvproxy exits unexpectedly; the PTask should tear
    /// down its tap relay on receipt.
    pub exit_signal: watch::Receiver<bool>,
}

/// The sub-run of `subnet`'s PTask run this daemon **self-allocates** from:
/// the run's lower half, `[first_ptask, midpoint]`, as an inclusive
/// `(first, last)` pair — the hand-out run above it keeps one address
/// more, a PTask run holding an odd number of addresses.
///
/// The plan's PTask run is split into two disjoint sub-runs so the two
/// allocators that draw on it cannot meet: a native daemon self-allocates
/// from the lower half, and the VM host daemon hands registered boxes and
/// their task addresses only from the upper half — the run above this
/// reserve. The host's half is the same midpoint rule mirrored in
/// `minvmd`'s `box_registry::hand_out_run`; one rule, two statements, so
/// change both together — each side's tests pin the default plan's split
/// literally.
///
/// A daemon whose switch is the VM host's ([`SwitchTransport::HostShuttle`])
/// draws nothing from it (NET-138): every own-address box arrives handed,
/// and every task run attaches at a task address registered with its box
/// ([`SwitchClient::attach_task_slot`]). [`SwitchClient::attach`] refuses
/// there with [`NetError::SelfAllocationRetired`].
#[must_use]
pub fn self_allocation_run(subnet: SwitchSubnet) -> (u32, u32) {
    let first = subnet.first_ptask();
    let last = subnet.last_ptask();
    let reserve_len = (last - first).div_ceil(2);
    (first, first + reserve_len - 1)
}

/// How long a released drawn address waits before it may be handed again.
///
/// It outlasts every record that can still name the address once its
/// holder is gone: a peer's replied-UDP flow (the relay's UDP flow TTL) and
/// the Box Egress Proxy leg's neighbour-cache entry, which would otherwise
/// answer the new holder, wearing the same derived MAC, from the old
/// holder's entry. Both are asserted below at compile time. Waiting out the
/// quarantine is necessary but not sufficient: [`IpAllocator`] also skips an
/// address any live gate row or flow still names.
///
/// The value is the switch crate's one quarantine
/// ([`::switch::SWITCH_ADDRESS_REUSE_QUARANTINE`]), shared with the VM host
/// daemon's hand-out run, so the two allocators that hand addresses on one
/// switch never wait out different spans.
pub const REUSE_QUARANTINE: Duration = ::switch::SWITCH_ADDRESS_REUSE_QUARANTINE;

const _: () = assert!(
    REUSE_QUARANTINE.as_millis() > ::switch::BEP_NEIGHBOUR_CACHE_LIFETIME.as_millis(),
    "the reuse quarantine must outlast the BEP leg's neighbour-cache entry"
);
const _: () = assert!(
    REUSE_QUARANTINE.as_millis() >= self::switch::UDP_FLOW_TTL.as_millis(),
    "the reuse quarantine must outlast a replied-UDP flow"
);

/// Hands out switch addresses, each to one live attach at a time, and
/// reuses a released drawn one only under an allocation epoch and a
/// quarantine (R1.6).
///
/// Two allocation shapes: [`Self::allocate`] draws a self-allocation from
/// the plan run's lower half — the sub-run [`self_allocation_run`] reserves
/// for a native daemon — and [`Self::hand`] records the address the VM host
/// daemon handed a registered box or one of its task runs, from the upper
/// half. The two sub-runs are disjoint, so a self-allocation can never
/// spend a handed address, nor the reverse. A lease's life is its
/// attachment's, handed or drawn alike: it joins the static-lease table the
/// switch is configured from when the tap arrives and leaves with the attach
/// ([`Self::release`], via [`SwitchClient::detach`]), so the table holds only
/// live taps.
///
/// Every lease carries an allocation epoch, a counter that advances at each
/// hand, so a lease names one hand of its address rather than the address
/// alone. A release withdraws only the lease whose address *and* epoch it
/// names: a stale release from an address's previous holder withdraws
/// nothing of its next one.
///
/// A drawn address is reused, never shared. Release returns it to the
/// reserve's free queue, and [`Self::allocate`] hands it again only when
/// [`REUSE_QUARANTINE`] has passed since its release **and** no live gate
/// row or flow still names it. Addresses are handed longest-free first: the
/// cursor's never-drawn addresses before any released one, then released
/// ones in release order, so the quarantine is the normal case rather than
/// the edge. A handed address, by contrast, is the registered box's — the
/// host-side row is keyed by it — and the same box re-attaching re-hands
/// it: that re-hand is the same row coming back, and the collision refusal
/// guards only an address an attach still holds.
///
/// Under a VM host no daemon-side draw happens (NET-138): every own-address
/// box and every task run arrives handed, and [`SwitchClient::attach`]
/// refuses to reach [`Self::allocate`] on a switch the host owns.
#[derive(Debug)]
pub struct IpAllocator {
    subnet: SwitchSubnet,
    /// This daemon's self-allocation reserve, inclusive — both bounds from
    /// [`self_allocation_run`]. `allocate` draws inside it and nothing else.
    reserve: (u32, u32),
    /// The next never-drawn host offset in the reserve; only ever advances.
    next: u32,
    /// Released drawn addresses with the instant each was released, oldest
    /// release first: the order [`Self::allocate`] reuses them in.
    released: VecDeque<(Ipv4Addr, Instant)>,
    /// The last allocation epoch handed; the next hand takes one more.
    epoch: u64,
    /// Every live lease, in allocation order. Doubles as the static-lease
    /// table written into gvproxy's config, which therefore holds only live
    /// taps: a lease leaves with its attach ([`Self::release`]), handed or
    /// drawn alike.
    leases: Vec<PtaskLease>,
}

impl IpAllocator {
    /// Creates an allocator over the given subnet, starting at the first
    /// allocatable PTask address.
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

    /// Creates an allocator over the switch crate's default address plan
    /// (NET-102): the block an un-enrolled host self-allocates box addresses
    /// from, because no control plane has handed it one. The plan's switch
    /// subnet is where the leases come from; its reserved local range is where
    /// their published addresses will.
    #[must_use]
    pub fn for_default_plan() -> Self {
        Self::new(AddressPlan::default().switch_subnet())
    }

    /// The subnet this allocator draws from.
    #[must_use]
    pub fn subnet(&self) -> SwitchSubnet {
        self.subnet
    }

    /// Allocates a free address and its derived MAC under a new epoch,
    /// drawing from the daemon's self-allocation reserve — the plan run's
    /// lower half.
    ///
    /// A never-drawn address is taken first, in order. Once the reserve has
    /// been drawn through, the released address free longest is reused,
    /// provided [`REUSE_QUARANTINE`] has passed since its release and no
    /// live gate row or flow on this daemon's relays still names it, so a
    /// stale frame or flow from a torn-down PTask can never be delivered to
    /// or admitted for a freshly-attached one.
    ///
    /// # Errors
    ///
    /// Returns [`NetError::SubnetExhausted`] when no address in the reserve
    /// is free: every one is held, still quarantined, or still referenced.
    pub fn allocate(&mut self) -> Result<PtaskLease, NetError> {
        self.allocate_at(Instant::now(), self::switch::address_referenced)
    }

    /// [`Self::allocate`] at `now`, with `referenced` saying whether a live
    /// gate row or flow still names an address — the clock and the check
    /// injected so the quarantine can be driven without waiting it out.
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

    /// Records `ip` as the switch address a registered box attaches at (T66):
    /// the VM host daemon allocated it into its table and handed it back, so
    /// the daemon mints nothing. The lease joins [`Self::leases`] — the
    /// static-lease table the switch is configured from — under a new epoch,
    /// and leaves with the box's attach ([`Self::release`]), so the same box
    /// re-attaching re-hands it: the host's persisted row still holds the
    /// address, and detach never touches that row. A drawn lease
    /// ([`Self::allocate`]) leaves the same way, and its address is never
    /// handed here — it sits in the reserve, which this refuses.
    ///
    /// Three refusals, never a share:
    ///
    /// * an address outside the plan's PTask run
    ///   ([`NetError::HandedAddressOutsidePlan`]) — the subnet cannot honor
    ///   it;
    /// * an address inside this daemon's self-allocation reserve
    ///   ([`NetError::HandedAddressInReserve`]) — the host hands only from
    ///   the run above the reserve, so one there means the two sides
    ///   disagree about the split;
    /// * an address a recorded lease still holds
    ///   ([`NetError::HandedAddressCollision`]) — two taps on one address
    ///   would key one PTask's frames to the other's host-side row. What the
    ///   refusal guards is a live attach: the lease of an attach that ended
    ///   is withdrawn ([`Self::release`]), so the same box's re-attach
    ///   re-hands its own address instead of meeting this refusal.
    ///
    /// # Errors
    ///
    /// [`NetError::HandedAddressOutsidePlan`] when `ip` is outside the
    /// plan's PTask run: the address cannot be honored on this subnet.
    /// [`NetError::HandedAddressInReserve`] when `ip` is inside the daemon's
    /// self-allocation reserve. [`NetError::HandedAddressCollision`] when a
    /// recorded lease still holds `ip`.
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

    /// Withdraws `lease` — its address at its epoch — when the allocator
    /// holds it: the attachment ended, so the lease ends with it, handed or
    /// drawn alike. A lease from an earlier epoch of the same address
    /// withdraws nothing, so a stale release cannot end the address's
    /// current holder. A handed address is free for the same box to re-hand
    /// on the re-attach an in-process host rebuild or a restart produces
    /// (T66): the host's persisted row still holds it, and nothing here
    /// does. A drawn address joins the reserve's free queue, to be handed
    /// again under a new epoch once [`Self::allocate`]'s quarantine and
    /// reference check both pass.
    ///
    /// The caller ends the lease's relay first (see the own-IP guard's
    /// teardown), so its gate row, flows and admission windows go with it;
    /// the reference check covers a relay still winding down.
    ///
    /// Returns whether a lease was withdrawn.
    pub(crate) fn release(&mut self, lease: PtaskLease) -> bool {
        self.release_at(lease, Instant::now())
    }

    /// [`Self::release`] at `now`, the clock injected as in
    /// [`Self::allocate_at`].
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
    /// The plan an un-enrolled host self-allocates from (NET-102): an
    /// allocator with no subnet named draws from the switch crate's default
    /// plan rather than an implicit constant of its own.
    fn default() -> Self {
        Self::for_default_plan()
    }
}

///
/// The switch is reference-counted against the set of attached `OwnIp` PTasks:
/// it is spawned lazily on the first attach and torn down after the last
/// detach. Teardown follows the same `SIGTERM` → grace → `SIGKILL` escalation
/// the vmm child uses.
#[derive(Debug)]
pub struct SwitchClient {
    /// Path to the pinned gvproxy binary (see `scripts/fetch-gvproxy.sh`).
    binary: PathBuf,
    /// Directory for the generated config, control socket, and pid file.
    state_dir: PathBuf,
    /// The address book; also the source of the static-lease table.
    allocator: IpAllocator,
    /// Number of attached PTasks; the switch runs while this is non-zero.
    attached: usize,
    /// The running gvproxy child, if started. Always `None` in
    /// [`SwitchTransport::HostShuttle`] mode (the host owns gvproxy).
    child: Option<Child>,
    /// Signals attached PTasks when gvproxy exits unexpectedly. Replaced
    /// on each unexpected exit so new attachers get a fresh receiver.
    exit_tx: watch::Sender<bool>,
    /// How PTask taps reach the switch: local spawn (DM2) or a
    /// vsock shuttle to the host gvproxy (DM1/3/4).
    transport: SwitchTransport,
    /// Which daemon instance this switch belongs to, as a hostname label:
    /// the daemon's own id, which the `OwnIp` attach path registers its
    /// DNS names under so two daemons on one host mint distinct ones
    /// (NET-027). Defaults to the single-daemon id `local`.
    host_id: String,
    /// The hostname proxy's port this switch's boxes are compiled with, as
    /// the node address's one interim opening in every box's own-address set
    /// (design §7.1): built from the configured port (or the documented
    /// default when none is pinned), then re-pointed to the port the proxy
    /// actually bound once its startup retry has it serving. `None` when no
    /// port is known, which leaves the node with no opening.
    hostname_proxy_port: Option<u16>,
    /// Whether that port is safe to compile a box's opening from: `false`
    /// from construction until [`Self::set_hostname_proxy_port`] records
    /// the port the proxy actually bound — the transition
    /// [`hostname_proxy_serving_port`] waits for — because a seeded default
    /// is only the bind's *request*, which the OS may relocate when busy
    /// (NET-025), and a box compiled against it would point its node
    /// address's opening at whatever unrelated host process holds the
    /// reselected port (design §7.1). A pinned seed is no exception: it
    /// never relocates (NET-024), but a busy one is retried while another
    /// host process holds it, so it too waits for the recorded bind.
    hostname_proxy_serving: bool,
    /// Whether a proxy bind is still to come on this host: set by a seeded
    /// port, and by [`Self::with_hostname_proxy_pending`] for the OS-picks
    /// `0`, which seeds no port but still binds one. A switch with nothing
    /// pending (no proxy on this host) answers [`hostname_proxy_serving_port`]
    /// at once; one with a bind pending waits for it, whether or not a port
    /// was seeded.
    hostname_proxy_pending: bool,
    /// The leases of the attached boxes [`hostname_proxy_serving_port`]
    /// compiled with no opening because the proxy was still not serving past
    /// its settle: told in-session at launch, said again with the remedy when
    /// the serving transition lands ([`Self::set_hostname_proxy_port`] hands
    /// the count back), and dropped only at detach — the box keeps its
    /// openingless rules until then, so the transition never clears it, and
    /// a launch that reads it after the bind still tells its session. A set
    /// keyed by lease, so one box is counted once and a box that left is not
    /// counted.
    hostname_proxy_stranded: std::collections::HashSet<Ipv4Addr>,
    /// Whether [`Self::attach`] may draw on a [`SwitchTransport::HostShuttle`]
    /// switch: never in production (NET-138), and only for a test that
    /// drives the draw path over a shuttle switch without a host to hand it
    /// addresses ([`Self::allowing_self_allocation`]).
    #[cfg(test)]
    allow_self_allocation: bool,
    /// The leases a native finalize drew before the box's first attach, each
    /// with the declared forwards bound toward it, so a program on the host
    /// reaches the box's declared ports as soon as it is active. The box's
    /// first attach takes the lease and the forwards
    /// ([`Self::attach_drawn`], [`Self::attach_handed`],
    /// [`Self::take_activation_forwards`]). The box's stop or destroy releases
    /// them when no attach took them ([`Self::release_activation_bind`]).
    activation_binds: Vec<ActivationBind>,
    /// How many times this supervisor spawned gvproxy. A forward lives in
    /// the gvproxy that bound it, so a lease drawn under an earlier spawn
    /// has lost its activation forwards.
    spawns: u64,
    /// Whether a test serves this switch's control socket itself, so
    /// [`Self::ensure_running`] spawns nothing ([`Self::serve_externally`]).
    #[cfg(test)]
    served_externally: bool,
}

/// One box's lease and the declared forwards a native finalize bound toward
/// it, before any attach ([`SwitchClient::draw_for_activation`]).
struct ActivationBind {
<<<<<<< HEAD
    /// The box the lease was drawn for.
    session: boxes::SessionId,
    /// The lease. It counts as one attach from the draw on, so the switch
    /// runs while the forwards stand.
=======
    box_id: boxes::BoxId,
    /// Counts as one attach from the draw on.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    lease: PtaskLease,
    /// The declared forwards bound toward the lease.
    forwards: Vec<policy::PortForwarder>,
    /// Whether an attach took the lease. Its forwards are then the attach's
    /// to take, and the box's stop leaves them alone.
    claimed: bool,
    /// [`SwitchClient::spawns`] when the forwards were bound. A later
    /// spawn means the gvproxy that held them exited.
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
    /// Builds a switch supervisor. Does not spawn anything; the first
    /// [`attach`](Self::attach) starts gvproxy. The allocator draws from the
    /// switch crate's default address plan (NET-102) — the block an un-enrolled
    /// host self-allocates from.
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

    /// Names this daemon instance's DNS registrations under a host id other
    /// than the single-daemon default. The daemon passes its own instance
    /// id, so a second daemon on the same host registers under its own
    /// label instead of overwriting the first's records.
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

    /// Records the port this daemon's hostname proxy listens on, which every
    /// box attached to this switch is compiled with as the node address's
    /// interim opening (see [`crate::net::switch::compiled_egress`]).
    #[must_use]
    pub fn with_hostname_proxy_port(mut self, port: Option<u16>) -> Self {
        self.hostname_proxy_port = port;
        self.hostname_proxy_pending |= port.is_some();
        self
    }

    /// Marks a proxy bind as still to come even when no port was seeded —
    /// the OS-picks `0`, whose port is known only once bound — so a box
    /// attaching before it waits for the bind like any other, rather than
    /// taking "no port known" as "no proxy on this host".
    #[must_use]
    pub fn with_hostname_proxy_pending(mut self, pending: bool) -> Self {
        self.hostname_proxy_pending |= pending;
        self
    }

    /// The hostname proxy's port this switch's boxes are compiled with, or
    /// `None` when none is known.
    #[must_use]
    pub fn hostname_proxy_port(&self) -> Option<u16> {
        self.hostname_proxy_port
    }

    /// The port a box may compile its opening from right now, without
    /// waiting: the port once the proxy serves on it, `None`
    /// before then (fail closed, design §7.1).
    #[must_use]
    pub fn serving_hostname_proxy_port(&self) -> Option<u16> {
        self.hostname_proxy_port
            .filter(|_| self.hostname_proxy_serving)
    }

    /// Whether a proxy bind is still to come and has not landed: the window
    /// in which [`Self::serving_hostname_proxy_port`] withholds the port.
    #[must_use]
    pub fn hostname_proxy_unsettled(&self) -> bool {
        self.hostname_proxy_pending && !self.hostname_proxy_serving
    }

    /// Whether the box on `lease` attached with no node-address opening
    /// because the proxy was not serving past the settle (see
    /// [`hostname_proxy_serving_port`]).
    #[must_use]
    pub fn hostname_proxy_stranded(&self, lease: Ipv4Addr) -> bool {
        self.hostname_proxy_stranded.contains(&lease)
    }

    /// Re-points the port this switch's boxes are compiled with to the port
    /// the proxy actually bound, called once its startup has bound it and
    /// spawned its serve loop (see [`crate::net::switch::compiled_egress`]):
    /// an OS-selected port replaces the configured/default opening the
    /// switch was built with. This call is also the serving transition: from
    /// it on, the port is one a box may compile its node address's opening
    /// from. Returns how many boxes attached openingless before it (see
    /// [`hostname_proxy_serving_port`]) — on the transition only, so a
    /// repeat call answers `0` — leaving each box's own marker in place
    /// until it detaches.
    pub fn set_hostname_proxy_port(&mut self, port: Option<u16>) -> usize {
        self.hostname_proxy_port = port;
        let was_serving = std::mem::replace(&mut self.hostname_proxy_serving, true);
        if was_serving {
            0
        } else {
            self.hostname_proxy_stranded.len()
        }
    }

    /// Sets how PTask taps reach the switch. The DM2 default is
    /// [`SwitchTransport::LocalSpawn`]; in a libkrun VM (DM1/3/4) the caller sets
    /// [`SwitchTransport::HostShuttle`] so this `minimald` attaches taps to the
    /// host-owned gvproxy over vsock instead of spawning gvproxy in-guest.
    #[must_use]
    pub fn with_transport(mut self, transport: SwitchTransport) -> Self {
        self.transport = transport;
        self
    }

    /// Lets [`Self::attach`] draw on a [`SwitchTransport::HostShuttle`]
    /// switch, for a test of the draw path that has no host to hand it
    /// addresses. Production has no such switch (NET-138).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn allowing_self_allocation(mut self) -> Self {
        self.allow_self_allocation = true;
        self
    }

    /// Lets a test serve this switch's control socket itself: the switch
    /// spawns no gvproxy and takes the socket the test binds as running.
    #[cfg(test)]
    pub(crate) fn serve_externally(&mut self) {
        self.served_externally = true;
    }

    /// The control channel this switch is reached on: its control socket
    /// for a switch this daemon spawns, the host shuttle's vsock port for
    /// the VM host's.
    fn control_channel(&self) -> policy::ControlChannel {
        match self.transport {
            SwitchTransport::LocalSpawn => policy::ControlChannel::Unix(self.control_socket()),
            SwitchTransport::HostShuttle { cid, port } => {
                policy::ControlChannel::Vsock { cid, port }
            }
        }
    }

    /// Whether this switch may draw an address of its own: only when it
    /// spawns its own gvproxy, the native shape (NET-102). A switch the VM
    /// host owns draws nothing (NET-138).
    fn self_allocates(&self) -> bool {
        #[cfg(test)]
        if self.allow_self_allocation {
            return true;
        }
        matches!(self.transport, SwitchTransport::LocalSpawn)
    }

    /// How this switch's PTask taps reach the gvproxy switch.
    #[must_use]
    pub fn transport(&self) -> SwitchTransport {
        self.transport
    }

    /// How many `OwnIp` PTasks are attached; the switch runs while non-zero.
    #[must_use]
    pub fn attached(&self) -> usize {
        self.attached
    }

    /// The control socket path gvproxy listens on (host side only).
    #[must_use]
    pub fn control_socket(&self) -> PathBuf {
        self.state_dir.join("gvproxy-api.sock")
    }

    /// The subnet this switch hands PTask addresses out of. The launcher needs
    /// it to render a lease's CIDR and the gateway when configuring a tap.
    #[must_use]
    pub fn subnet(&self) -> SwitchSubnet {
        self.allocator.subnet()
    }

    /// Every lease this switch knows — self-allocated and handed (T66)
    /// alike, oldest first — the table the generated config is written
    /// from. A diagnostic surface for the addresses the switch has handed
    /// out and which shape of attach took them, without reaching into the
    /// allocator.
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

    /// Allocates an address for a new PTask, (re)writes the config, ensures
    /// gvproxy is running, and bumps the attach count.
    ///
    /// Returns an [`AttachResult`] with the allocated lease and a receiver that
    /// fires `true` when gvproxy exits unexpectedly; the caller should tear down
    /// the PTask's tap relay when the signal fires.
    ///
    /// Only a native switch draws ([`SwitchTransport::LocalSpawn`],
    /// NET-102). On a switch the VM host owns, every address is the host's
    /// to hand (NET-138) — a box's at [`Self::attach_handed`], a task
    /// run's at [`Self::attach_task_slot`] — and a draw is refused.
    ///
    /// # Errors
    ///
    /// [`NetError::SelfAllocationRetired`] on a
    /// [`SwitchTransport::HostShuttle`] switch; propagates config-write,
    /// spawn, and socket-readiness failures.
    pub async fn attach(&mut self) -> Result<AttachResult, NetError> {
        if !self.self_allocates() {
            return Err(NetError::SelfAllocationRetired);
        }
        let lease = self.allocator.allocate()?;
        // DM2 spawns + configures gvproxy locally; DM1/3/4 (HostShuttle) leaves
        // gvproxy to `minvmd` on the host, so skip the spawn/config steps and
        // only track the attach count.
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

    /// Attaches a PTask with the switch address the host handed it (T66)
    /// instead of drawing one: the box was registered on the host-side table
    /// keyed by this address, so the daemon reuses it and mints nothing.
    ///
    /// The handed address is recorded like an allocated one — it joins the
    /// static-lease table the switch is configured from
    /// ([`IpAllocator::hand`]) — and leaves with the attach: [`Self::detach`]
    /// withdraws it, so the same box's re-attach re-hands it. That re-handed
    /// address comes from the host's persisted row — the registration
    /// allocated it into the host-side table — and detach never touches that
    /// row: the daemon-side lease ends with the attach, the host-side row
    /// does not. The row goes when the box's shuttle connection ends (the
    /// box's PTask stops) or when its creator withdraws it, so a re-attach
    /// here after the previous PTask ended finds no row unless the creator
    /// registers again. What this daemon cannot yet check is that the
    /// address it is handed is still the row's for this box: the host-row
    /// check by box id — the same address for the same box, a refusal on
    /// mismatch — lands with the box id in the registration (T44, #1660,
    /// NET-133), which names it as the gap; until then this daemon attaches
    /// with whatever the create request carries. A drawn lease, by
    /// contrast, is reused only under a new epoch and after the reuse
    /// quarantine ([`IpAllocator::allocate`]). Everything else matches
    /// [`Self::attach`], including the DM2 config/spawn steps and the
    /// attach count.
    ///
    /// # Errors
    ///
    /// [`NetError::HandedAddressOutsidePlan`] when the host handed an
    /// address this daemon's subnet cannot honor,
    /// [`NetError::HandedAddressInReserve`] when it handed one from the
    /// daemon's own self-allocation reserve, and
    /// [`NetError::HandedAddressCollision`] when an attach still holds the
    /// handed address; propagates config-write, spawn, and socket-readiness
    /// failures as [`Self::attach`] does.
    pub async fn attach_handed(&mut self, handed: Ipv4Addr) -> Result<AttachResult, NetError> {
        // The box's first attach after a native finalize drew its lease at
        // this address takes that lease, and the forwards bound toward it.
        if let Some(index) = self
            .activation_binds
            .iter()
            .position(|bind| !bind.claimed && bind.lease.ip == handed)
        {
            return self.claim_activation_lease(index).await;
        }
        let lease = self.allocator.hand(handed)?;
        // DM2 spawns + configures gvproxy locally; DM1/3/4 (HostShuttle) leaves
        // gvproxy to `minvmd` on the host, so skip the spawn/config steps and
        // only track the attach count — same shape as [`Self::attach`].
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

    /// Attaches a task run at one of the task addresses the host registered
    /// with its session's box (NET-138): the first of `slots` no attach
    /// holds, through [`Self::attach_handed`]. A slot frees when the task
    /// run that held it detaches, so the session's runs in progress are
    /// exactly the slots the switch's live leases hold, and no other state
    /// is kept.
    ///
    /// No slots at all is the plain [`Self::attach`] on a native switch,
    /// which draws; a switch the VM host owns refuses it with
    /// [`NetError::NoTaskAddresses`] — the session's registration handed
    /// none (task addresses are best-effort), or it predates them.
    ///
    /// # Errors
    ///
    /// [`NetError::TaskSlotsBusy`] when every slot is held,
    /// [`NetError::NoTaskAddresses`] as above; otherwise what
    /// [`Self::attach_handed`] or [`Self::attach`] returns.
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

<<<<<<< HEAD
    /// Attaches a box whose creator handed it no switch address. The lease
    /// a native finalize drew for `session` is taken when one stands
    /// ([`Self::draw_for_activation`]). Otherwise this draws, as
    /// [`Self::attach`] does.
=======
    /// Attaches a box that was handed no switch address. It takes the lease
    /// [`Self::draw_for_activation`] drew for `box_id` when one stands, else draws.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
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

    /// Hands the lease of `activation_binds[index]` to the attach that
    /// asks for it. The lease counts as an attach since its draw, so the
    /// count does not move.
    async fn claim_activation_lease(&mut self, index: usize) -> Result<AttachResult, NetError> {
        if matches!(self.transport, SwitchTransport::LocalSpawn) {
            self.ensure_running().await?;
        }
        let spawns = self.spawns;
        let bind = &mut self.activation_binds[index];
        bind.claimed = true;
        let lease = bind.lease;
        // The gvproxy that held the activation forwards exited, and the one
        // running now has none of them. The attach then binds every declared
        // port again, as it does when no forward stands.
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

<<<<<<< HEAD
    /// The lease a finalize drew for `session` before any attach, while
    /// one stands.
=======
    /// The lease drawn for `box_id` before any attach, while one stands.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    #[must_use]
    pub fn activation_lease(&self, box_id: boxes::BoxId) -> Option<PtaskLease> {
        self.activation_binds
            .iter()
            .find(|bind| bind.box_id == box_id)
            .map(|bind| bind.lease)
    }

<<<<<<< HEAD
    /// Draws `session`'s lease when a native finalize binds its declared
    /// forwards, before the box's first attach: at `handed` when the
    /// creator handed the box a switch address, else from the daemon's
    /// reserve. The switch starts, and the lease counts as an attach, so
    /// the forwards bound toward it stand until the box's first attach
    /// takes the lease or its stop releases it.
=======
    /// Draws `box_id`'s lease before its first attach, at `handed` or else from the
    /// reserve. The switch starts and the lease counts as an attach.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    ///
    /// # Errors
    ///
    /// As [`Self::attach_handed`] or [`Self::attach`]. A lease drawn for a
    /// switch that then cannot start is released.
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

<<<<<<< HEAD
    /// Keeps the declared forwards a finalize bound toward `session`'s
    /// activation lease, for the box's first attach to take.
=======
    /// Keeps the forwards bound toward `box_id`'s activation lease for its first attach.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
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

    /// Takes the forwards bound at activation toward `lease`, once the
    /// attach that took the lease adopts them.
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

<<<<<<< HEAD
    /// Takes `session`'s activation lease and its forwards when no attach
    /// took them: the box stopped, or its finalize failed. The caller
    /// unbinds the forwards, then gives the lease back with
    /// [`Self::detach`].
=======
    /// Takes `box_id`'s activation lease and forwards when no attach took them. The caller
    /// unbinds the forwards, then gives the lease back with [`Self::detach`].
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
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

    /// Records that a PTask detached, withdrawing its lease with it (T66):
    /// a lease's life is its attachment's, handed or drawn alike — a task
    /// sandbox's self-drawn address ends with the sandbox the way a
    /// registered box's handed one ends with the box's attach. The handed
    /// address is the registered box's, keyed by the host-side row, so once
    /// the box's attach ends the same box re-attaching re-hands it — the
    /// collision refusal then guards only an address an attach still holds.
    /// A drawn address goes back to the reserve's free queue, handed again
    /// only under a new epoch, after the reuse quarantine, and once nothing
    /// still names it (R1.6); see [`IpAllocator::release`]. A lease from an
    /// earlier epoch than the address's current one releases nothing. When
    /// the last one leaves, the switch is stopped.
    ///
    /// # Errors
    ///
    /// Propagates teardown failures from [`stop`](Self::stop).
    pub async fn detach(&mut self, released: PtaskLease) -> Result<(), NetError> {
        // An attach that took a lease drawn at activation and failed before
        // it took the forwards leaves them here: they go with the lease.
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
            // The box on that lease is gone: it no longer needs a restart to
            // reach the hostname proxy, and a later box may take the address.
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

    /// Spawns gvproxy if it is not already running and waits for its control
    /// socket to appear.
    async fn ensure_running(&mut self) -> Result<(), NetError> {
        if let Some(child) = &mut self.child {
            // Detect a switch that died out from under us so the caller does
            // not relay onto a dead socket (R1.4 unexpected-exit handling).
            match child.try_wait() {
                Ok(Some(status)) => {
                    tracing::error!(
                        ?status,
                        "gvproxy exited unexpectedly; signalling attached PTasks"
                    );
                    // Replace the channel so future attachers get a fresh receiver
                    // while all current receivers fire and know to tear down.
                    let (new_tx, _) = watch::channel(false);
                    let old_tx = std::mem::replace(&mut self.exit_tx, new_tx);
                    let _ = old_tx.send(true);
                    self.child = None;
                    // Do NOT reset self.attached: old PTasks will call detach()
                    // as they observe the exit signal, decrementing the counter
                    // naturally. Resetting here races with new-generation
                    // attachers and can cause a stale detach() to saturating_sub
                    // the new generation's count to 0, triggering a spurious
                    // stop() on a live switch.
                }
                Ok(None) => return Ok(()),
                Err(e) => return Err(NetError::Io(e)),
            }
        }

        #[cfg(test)]
        if self.served_externally {
            return Ok(());
        }
        // A switch binary that is not there cannot start. Fail before the
        // socket is cleared, so a failed start leaves the socket as it was.
        if self.binary.is_absolute() && !self.binary.exists() {
            return Err(NetError::Spawn {
                path: self.binary.clone(),
                source: io::Error::from_raw_os_error(libc::ENOENT),
            });
        }
        let sock = self.control_socket();
        // A stale socket from a previous run blocks gvproxy's own bind. If it
        // cannot be cleared, fail now rather than let `wait_for_socket` mistake
        // the leftover path for a freshly-bound one and report a switch that
        // never actually came up.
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
            // Disable the default 127.0.0.1:2222 -> 192.168.127.2:22 forward,
            // which targets an address that does not exist on our subnet.
            .arg("-ssh-port")
            .arg("-1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // If the supervisor is dropped without a clean `stop()` (an error path
        // or a panic), make sure gvproxy is reaped rather than orphaned.
        cmd.kill_on_drop(true);

        tracing::info!(binary = %self.binary.display(), socket = %sock.display(), "spawning gvproxy switch");
        let child = cmd.spawn().map_err(|source| NetError::Spawn {
            path: self.binary.clone(),
            source,
        })?;
        self.child = Some(child);
        self.spawns += 1;

        // If the control socket never appears, tear the half-started child down
        // so its timeout cannot leave gvproxy orphaned and a later attach does
        // not relay onto a process that never bound.
        if let Err(e) = self.wait_for_socket(&sock).await {
            let _ = self.stop().await;
            return Err(e);
        }
        Ok(())
    }

    async fn wait_for_socket(&mut self, sock: &Path) -> Result<(), NetError> {
        let deadline = tokio::time::Instant::now() + SOCKET_READY_TIMEOUT;
        loop {
            // Probe with an actual connect rather than just checking file
            // existence: bind() creates the socket file before listen() is
            // called, so sock.exists() can return true while ECONNREFUSED
            // would still occur in attach_to_switch on a scheduler stall
            // between gvproxy's bind and listen.
            match tokio::net::UnixStream::connect(sock).await {
                Ok(_) => return Ok(()),
                Err(e)
                    if e.kind() == io::ErrorKind::ConnectionRefused
                        || e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(NetError::Io(e)),
            }
            // If gvproxy died during startup, surface its status rather than
            // spinning until the timeout. A try_wait() error (e.g. the child was
            // already reaped) is surfaced too, not swallowed into a misleading
            // SocketTimeout.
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

/// How long [`hostname_proxy_serving_port`] waits for the serving
/// transition before failing closed, and how often it re-checks while it
/// waits. A settle, not a wait: the transition normally lands within
/// milliseconds of an attach, and a proxy still unserving past it is one
/// whose startup retry is backing off over a port some other process holds
/// (NET-021) — at which point a box compiled against the seeded port would
/// point its opening at whatever unrelated host process holds the port the
/// OS reselected, which is exactly what failing closed (design §7.1: no
/// opening) is the safe answer to.
const HOSTNAME_PROXY_SERVE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
const HOSTNAME_PROXY_SERVE_POLL: std::time::Duration = std::time::Duration::from_millis(25);

/// The hostname proxy's port for a box's own-address set (design §7.1):
/// the port the proxy actually bound, once its startup has it bound — not
/// the configured/default port the switch was seeded with, which is only the
/// bind's request and may have been relocated by the OS when busy
/// (NET-025). Bounded-waits for that transition, then fails closed: `None`
/// past [`HOSTNAME_PROXY_SERVE_WAIT`]. A switch with no bind pending (no
/// proxy on this host) answers at once. Called on the attach path — where a
/// box may arrive while the proxy's detached startup driver is still
/// retrying — so no box can compile a node-address opening against a port
/// that is not yet the proxy's own.
///
/// `stranded` is the lease of the box whose relay opening this resolves:
/// failing closed for it records the box as stranded (and warns), so its
/// launch can say so in-session and the serving transition can name it
/// with the remedy. `None` is a lookup that compiles no box's opening — a
/// caller-check registration — which fails closed without counting a box.
pub(crate) async fn hostname_proxy_serving_port(
    switch: &Arc<Mutex<SwitchClient>>,
    stranded: Option<Ipv4Addr>,
) -> Option<u16> {
    let deadline = tokio::time::Instant::now() + HOSTNAME_PROXY_SERVE_WAIT;
    loop {
        // Untimed on purpose: the deadline bounds the serving transition, not
        // contention on the switch mutex. Both callers take this same lock
        // unbounded immediately before (the `subnet()` read), so timing this
        // acquisition would not bound the attach, and the fail-closed path
        // below must hold the lock to record the box stranded. The lock is
        // dropped before every poll, so a waiter cannot starve the transition
        // writer (`set_hostname_proxy_port`, from `record_bound`).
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
        // NET-102: an un-enrolled host self-allocates box addresses from the
        // switch crate's default plan, so an allocator with no subnet named
        // draws from that plan rather than a constant of minimald's own.
        let plan = AddressPlan::default();
        let mut a = IpAllocator::for_default_plan();
        assert_eq!(a.subnet(), plan.switch_subnet());
        // The first lease is the plan's first allocatable box address...
        let lease = a.allocate().unwrap();
        assert_eq!(lease.ip, Ipv4Addr::from(plan.switch_subnet().first_ptask()));
        assert_eq!(lease.ip, Ipv4Addr::new(100, 64, 0, 2));
        // ...and the default allocator is the same one.
        assert_eq!(
            IpAllocator::default().allocate().unwrap().ip,
            Ipv4Addr::new(100, 64, 0, 2)
        );
        // The plan's reserved local range — where those boxes' published
        // addresses come from on the host's loopback — is the same block the
        // zone's published names answer at (NET-127). One definition now: the
        // answerer re-exports the switch crate's constant, so this asserts the
        // plan is built from the range it serves rather than bridging two
        // constants that could drift.
        assert_eq!(
            plan.reserved_local_range(),
            crate::net::dns::RESERVED_LOCAL_RANGE
        );
        // Every loopback slice the plan pairs with one of its switches stays
        // inside that range, so a published box answers on the host's
        // loopback, at an address no other switch on the host holds.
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
        // Live leases never share an address, and each hand is a new epoch.
        let mut a = IpAllocator::new(SwitchSubnet::default());
        let one = a.allocate().unwrap();
        let two = a.allocate().unwrap();
        let three = a.allocate().unwrap();
        assert!(one.ip < two.ip && two.ip < three.ip);
        assert!(one.epoch < two.epoch && two.epoch < three.epoch);
    }

    #[test]
    fn mac_is_derived_deterministically_from_ip() {
        // 52:54:00 OUI followed by the low three octets of 100.64.0.2 in hex:
        // 64 -> 0x40, 0 -> 0x00, 2 -> 0x02.
        let ip = Ipv4Addr::new(100, 64, 0, 2);
        assert_eq!(MacAddr::for_switch_ip(ip).to_string(), "52:54:00:40:00:02");
        // Stable across calls.
        assert_eq!(MacAddr::for_switch_ip(ip), MacAddr::for_switch_ip(ip));
    }

    #[test]
    fn allocator_exhausts_a_tiny_subnet() {
        // /29 => 8 addresses; network, gateway, proxy, daemon, host-alias and
        // broadcast reserved, leaving two allocatable hosts (.2 and .3). The
        // run's ends are the switch crate's, read rather than restated: the
        // run splits at its midpoint, so this daemon's reserve is .2 alone
        // and the host's hand-out run is .3 — exhaustion is explicit on each
        // side while every address is held.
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
        // The reserve bounds only the daemon's draws: the run's remainder is
        // still there for the host's hand-outs, none of them ever drawn.
        a.hand(last).unwrap();
        assert!(matches!(
            a.hand(last),
            Err(NetError::HandedAddressCollision { .. })
        ));
        // The address above the run is the proxy's, outside the plan's run.
        assert!(matches!(
            a.hand(subnet.box_egress_proxy_address()),
            Err(NetError::HandedAddressOutsidePlan { .. })
        ));
    }

    #[test]
    fn self_allocation_run_splits_the_plan_ptask_run() {
        // The default plan's split, pinned literally: the daemon's reserve
        // is the PTask run's lower half and the host hands registered boxes
        // from the run above it. The mirror is `minvmd`'s
        // `box_registry::hand_out_run` — one rule, two statements; change
        // both together.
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
        // A tiny subnet splits in half, so both sides keep at least one
        // address: a /29's two PTask addresses give the reserve .2 and the
        // hand-out run .3.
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
        // The host hands registered boxes only from the run above this
        // daemon's self-allocation reserve, so an address inside the reserve
        // means the two sides disagree about the split — a skewed pair, a
        // misconfigured host. Refused, never attached beside the daemon's
        // own draws: the sequence a shared run once allowed, a task sandbox
        // self-allocating an address a box is then handed, ends at the
        // refusal.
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
        // The refusal is positional, not lease-dependent: an unheld reserve
        // address refuses the same way, and a refusal records nothing — the
        // table holds the task's draw alone.
        assert!(matches!(
            a.hand(Ipv4Addr::new(100, 64, 64, 128)),
            Err(NetError::HandedAddressInReserve { .. })
        ));
        assert_eq!(a.leases().len(), 1, "a refusal adds no lease");
        // The task's address stays the task's: the next draw takes the
        // reserve's next address, never the refused one again.
        assert_eq!(a.allocate().unwrap().ip, Ipv4Addr::new(100, 64, 0, 3));
    }

    #[test]
    fn hand_refuses_an_address_a_local_lease_holds() {
        // An address a recorded lease still holds refuses a second hand:
        // two taps on one address would key one PTask's frames to the
        // other's host-side row. What the refusal guards is a live attach —
        // `handed_lease_releases_on_detach_and_the_box_rehands` covers the
        // release that lets the same box re-attach. With the run split, a
        // locally-drawn lease always sits in the daemon's reserve
        // (`hand_refuses_an_address_in_the_self_allocation_reserve` refuses
        // that shape outright), so the lease this one exercises is a handed
        // one — the same refusal rule.
        let mut a = IpAllocator::new(SwitchSubnet::default());
        let box_a = a.hand(Ipv4Addr::new(100, 64, 127, 255)).unwrap();
        // A task's sandbox self-allocates beside it, from the reserve...
        let task = a.allocate().unwrap();
        assert_eq!(task.ip, Ipv4Addr::new(100, 64, 0, 2));
        // ...and handing the box's address again is refused with the holder
        // named. The refusal changes nothing: no duplicate joined the table,
        // and handing the same address again refuses just the same — the
        // address stays with its holder while its attach lives.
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
        // T66's re-attach: a lease — handed or drawn alike — leaves the
        // table when its attach ends, so the same box re-attaching — the
        // re-attach an in-process host rebuild produces, where this
        // allocator survives the rebuild — re-hands its own address instead
        // of meeting the collision refusal.
        let mut a = IpAllocator::new(SwitchSubnet::default());
        let handed_ip = Ipv4Addr::new(100, 64, 128, 9);
        let lease = a
            .hand(handed_ip)
            .expect("the hand-out run's address is handed");
        assert_eq!(a.leases().len(), 1);

        // A drawn lease leaves the same way — a task sandbox's self-drawn
        // address ends with its sandbox — and the next draw takes a
        // never-drawn address before the withdrawn one (longest free first).
        let task = a.allocate().unwrap();
        assert!(a.release(task), "the drawn lease is withdrawn");
        assert_eq!(a.leases(), &[lease], "only the handed lease remains");
        let redrawn = a.allocate().unwrap();
        assert_eq!(
            redrawn.ip,
            Ipv4Addr::new(100, 64, 0, 3),
            "a never-drawn address goes before the withdrawn one"
        );
        // A lease the allocator never recorded releases nothing.
        let stranger = Ipv4Addr::new(100, 64, 200, 1);
        assert!(!a.release(PtaskLease {
            ip: stranger,
            mac: MacAddr::for_switch_ip(stranger),
            epoch: 1,
        }));
        assert_eq!(a.leases().len(), 2);

        // A handed address an attach still holds refuses a second hand: the
        // refusal guards a live attach, and the lease's withdrawal is what
        // lets the re-attach through.
        assert!(matches!(
            a.hand(handed_ip),
            Err(NetError::HandedAddressCollision { .. })
        ));

        // The handed lease releases, and the re-hand records the same lease
        // again — the same address, the same derived MAC, the same row the
        // host-side table is keyed by — beside the draw that replaced the
        // withdrawn one.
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
        // A prefix wider than /8 lets the high octet vary, which the derived MAC
        // does not cover, so the constructor rejects it to keep MACs unique.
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
        // NET-132: the box egress proxy address is infrastructure and must not be
        // handled by gvproxy's NAT or virtual-IP machinery.
        assert!(!cfg.contains("100.64.255.252"));
        // Host alias is NAT'd to loopback and never allocated.
        assert!(cfg.contains("\"100.64.255.254\": \"127.0.0.1\""));
        // NET-003: the static zone entry the bundle's switch-configuration copy
        // shows — `host` answered in `min.internal.` at the NAT'd alias.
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

    /// A switch the VM host owns, pointed at a gvproxy binary that does not
    /// exist: `minvmd` owns gvproxy in HostShuttle mode, so nothing here may
    /// try to spawn it.
    fn host_shuttle_switch(dir: &std::path::Path) -> SwitchClient {
        SwitchClient::new("/nonexistent/gvproxy-binary", dir.join("gvproxy")).with_transport(
            SwitchTransport::HostShuttle {
                cid: VSOCK_HOST_CID,
                port: VSOCK_GVPROXY_SHUTTLE_PORT,
            },
        )
    }

    /// The first `n` addresses of the default plan's hand-out run: the
    /// upper half the VM host hands boxes and task addresses from.
    fn handed_addresses(n: u32) -> Vec<Ipv4Addr> {
        let (_, reserve_last) = self_allocation_run(AddressPlan::default().switch_subnet());
        (1..=n).map(|k| Ipv4Addr::from(reserve_last + k)).collect()
    }

    #[tokio::test]
    async fn host_shuttle_attach_handed_without_spawning_gvproxy() {
        // In HostShuttle mode `minvmd` owns gvproxy, so a handed attach must
        // not try to spawn the (here nonexistent) binary: it records the
        // lease and only tracks the attach count. A LocalSpawn switch
        // pointed at the same missing binary would instead fail in
        // `ensure_running`.
        let dir = tempfile::TempDir::new().expect("tempdir");
        let mut switch = host_shuttle_switch(dir.path());
        let handed = handed_addresses(1)[0];
        let result = switch
            .attach_handed(handed)
            .await
            .expect("host-shuttle attach");
        assert_eq!(result.lease.ip, handed);
        // No gvproxy child was spawned; detach decrements the count and
        // withdraws the lease with the attach.
        switch.detach(result.lease).await.expect("detach");
    }

    /// NET-138's hard guarantee: on a switch the VM host owns, the daemon
    /// draws nothing — a draw is refused, telling the user to re-activate,
    /// and leaves no lease and no attach behind.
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
        // A task run with no task address on its record draws nothing
        // either, refused as a box without task addresses on this host.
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

    /// A native switch keeps self-allocation (NET-102): its draw reaches the
    /// reserve, and fails only where spawning the (missing) gvproxy does.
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

    /// A task run attaches at a task address registered with its box
    /// (NET-138): the first one no run holds, and a slot frees when the run
    /// holding it detaches.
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

    /// Every task address held: the run is refused with how many are in
    /// progress, and nothing is drawn in their place.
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

    /// A native daemon's switch: a /24 inside the default /16, whose
    /// self-allocation reserve is `.2..=.126`.
    fn native_slash24() -> SwitchSubnet {
        SwitchSubnet::new(Ipv4Addr::new(100, 64, 37, 0), 24).unwrap()
    }

    #[test]
    fn reuse_quarantine_outlasts_the_bep_neighbour_cache() {
        // A reused address wears the same derived MAC, so the BEP leg's
        // neighbour cache must have dropped the old holder's entry first.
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
        // One launch every 3 s: the reserve's 125 addresses cover the
        // 300 s quarantine at any pace slower than one per 2.4 s.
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
        // A /29's reserve is one address, so every draw after the first is
        // a re-hand of it.
        let subnet = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 29).unwrap();
        let mut a = IpAllocator::new(subnet);
        let t0 = Instant::now();
        let old = a.allocate_at(t0, |_| false).unwrap();
        assert!(a.release_at(old, t0));
        let new = a.allocate_at(t0 + REUSE_QUARANTINE, |_| false).unwrap();
        assert_eq!((new.ip, new.mac), (old.ip, old.mac), "the same address");
        assert!(new.epoch > old.epoch, "under a new epoch");
        assert_ne!(new, old, "so the two leases are not the same lease");
        // The old holder's lease admits nothing for the new one: a stale
        // release ends nothing, and the static-lease table keeps the new
        // holder's row.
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
        // Held: nothing to hand.
        assert!(matches!(
            a.allocate_at(t0 + REUSE_QUARANTINE, |_| false),
            Err(NetError::SubnetExhausted(_))
        ));
        assert!(a.release_at(lease, t0));
        // Released, but inside the quarantine.
        assert!(matches!(
            a.allocate_at(
                t0 + REUSE_QUARANTINE.saturating_sub(Duration::from_millis(1)),
                |_| false
            ),
            Err(NetError::SubnetExhausted(_))
        ));
        // Past the quarantine, but a live gate row or flow still names it.
        assert!(matches!(
            a.allocate_at(t0 + REUSE_QUARANTINE, |ip| ip == lease.ip),
            Err(NetError::SubnetExhausted(_))
        ));
        // Past the quarantine with nothing naming it: handed again.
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
        // Released out of address order, a second apart.
        for (offset, index) in [7usize, 3, 5].into_iter().enumerate() {
            let at = t0 + Duration::from_secs(offset as u64);
            assert!(a.release_at(drawn[index], at));
        }
        let later = t0 + REUSE_QUARANTINE + Duration::from_secs(10);
        let order: Vec<Ipv4Addr> = (0..3)
            .map(|_| a.allocate_at(later, |_| false).unwrap().ip)
            .collect();
        assert_eq!(order, vec![drawn[7].ip, drawn[3].ip, drawn[5].ip]);
        // A referenced address is skipped, not waited on: the next free one
        // in release order goes instead.
        assert!(a.release_at(drawn[9], later));
        assert!(a.release_at(drawn[11], later));
        let skip = drawn[9].ip;
        let next = a
            .allocate_at(later + REUSE_QUARANTINE, |ip| ip == skip)
            .unwrap();
        assert_eq!(next.ip, drawn[11].ip);
    }

    /// Design §7.1, the three shapes the attach path can meet: a switch that
    /// never learned a port answers at once; one whose proxy is not serving
    /// yet fails closed instead of handing out its seeded request; one whose
    /// proxy is serving hands over the port actually bound.
    #[tokio::test(start_paused = true)]
    async fn serving_port_fails_closed_until_the_proxy_serves() {
        use std::sync::Arc;

        // No port known: no proxy on this host — answered immediately, not
        // waited on.
        let unseeded = Arc::new(tokio::sync::Mutex::new(SwitchClient::new(
            "/nonexistent/gvproxy-binary",
            "/run/minimal/gvproxy",
        )));
        let lease = Ipv4Addr::new(10, 88, 0, 7);
        assert_eq!(
            hostname_proxy_serving_port(&unseeded, Some(lease)).await,
            None
        );

        // Seeded but not serving: the seeded port is only the bind's
        // request, so it must not become a box's opening. Fails closed,
        // within the wait bound, so an attach cannot hang behind it.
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

        // Serving: the port the proxy actually bound — here a relocation
        // away from the seed — is the answer, returned at once.
        let serving = Arc::new(tokio::sync::Mutex::new(
            SwitchClient::new("/nonexistent/gvproxy-binary", "/run/minimal/gvproxy")
                .with_hostname_proxy_port(Some(7654)),
        ));
        serving.lock().await.set_hostname_proxy_port(Some(41913));
        assert_eq!(
            hostname_proxy_serving_port(&serving, Some(lease)).await,
            Some(41913)
        );

        // The box that failed closed above is counted — once, however many
        // times its own lookups fail closed, and never for a lookup that
        // compiles no box's opening (a caller-check registration) — and the
        // serving transition hands the count back once (for its remedy line),
        // keeping the box's own marker: it stays openingless until it
        // detaches, and a launch reading it after the bind still says so.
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

    /// A pinned seed (NET-024) is pending like any other until the bind is
    /// recorded: it never relocates, but a busy one is retried while another
    /// host process holds it, so compiling a box's opening from it would let
    /// the box reach that foreign process (design §7.1). Not yet bound, it
    /// fails closed past the settle and records the box as stranded; once
    /// the bind is recorded, it is the answer.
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

    /// The race itself: a box that starts attaching while the proxy is
    /// still unbound waits, and the bind landing mid-wait — relocated off
    /// the seed — hands it the bound port, never the seed.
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

    /// The same race behind the OS-picks `0`, which seeds no port at all:
    /// a bind is still pending, so a box attaching before it waits and
    /// takes the port bound mid-wait, rather than reading "no port known"
    /// as "no proxy here" and attaching openingless for good.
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
