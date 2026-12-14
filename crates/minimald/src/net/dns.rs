//! In-memory registry of live PTask box names. The host-side egress proxy ([`super::proxy`]) routes
//! requests by it, and the zone answerer ([`super::answerer`]) answers from it. The registry also
//! answers for the deprecated three-label zone `<session>.<host-id>.min.internal`.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use boxes::core::egress::EgressRules;
#[cfg(target_os = "linux")]
use boxes::core::loopback::LoopbackAllocator;
use boxes::{BoxPolicy, SessionId};
use hickory_proto::rr::Name;
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::time::Duration;

use super::SwitchSubnet;

/// The DNS suffix every PTask box name carries.
pub const HOSTNAME_SUFFIX: &str = boxes::core::zone_answer::ZONE_APEX;

/// Whether `name` is a box-zone name, the zone apex or any name under it. `name` is a normalized
/// qname. The match is by labels, not string suffix: `evil\.min.internal` is one escaped label
/// under `internal`, not under the zone.
#[must_use]
pub fn is_zone_name(name: &str) -> bool {
    match (Name::from_ascii(name), Name::from_ascii(HOSTNAME_SUFFIX)) {
        (Ok(name), Ok(zone)) => zone.zone_of(&name),
        _ => false,
    }
}

/// Whether the Box Egress Proxy's listener is live, as the DNS gates read it. Every gate on a
/// switch shares one state.
///
/// A new state is down, so a steered name fails closed until the listener is reported live.
///
/// A state built by [`Self::for_switch`] asks the VM host daemon every [`PROXY_LISTENER_CACHE`],
/// whether or not anything reads it. A read never waits for an ask. A host that cannot be asked
/// answers down.
#[derive(Debug, Clone, Default)]
pub(crate) struct ProxyListenerState {
    shared: std::sync::Arc<SharedListener>,
}

#[derive(Debug, Default)]
struct SharedListener {
    live: std::sync::atomic::AtomicBool,
    /// `None` for a state only [`ProxyListenerState::set_live`] writes.
    source: Option<ListenerSource>,
}

/// How long one answer stands. A steered name answers from the last answer, so this bounds how long
/// a stopped proxy still gets its address handed out.
pub(crate) const PROXY_LISTENER_CACHE: Duration = Duration::from_millis(250);

#[derive(Debug)]
struct ListenerSource {
    control: super::policy::ControlChannel,
    asked: std::sync::Mutex<Option<std::time::Instant>>,
    /// Whether an ask is in flight. A door that does not answer holds one ask for its whole
    /// deadline.
    asking: std::sync::atomic::AtomicBool,
}

/// The one listener state of each switch, by control channel. Held weakly, so it ends with the
/// switch's last gate.
static SWITCH_LISTENERS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<String, std::sync::Weak<SharedListener>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

impl ProxyListenerState {
    #[must_use]
    pub(crate) fn down() -> Self {
        Self::default()
    }

    /// A new state that asks the VM host daemon over `control`. The first ask starts at once when a
    /// runtime runs.
    #[must_use]
    pub(crate) fn asking(control: super::policy::ControlChannel) -> Self {
        let state = Self {
            shared: std::sync::Arc::new(SharedListener {
                live: std::sync::atomic::AtomicBool::new(false),
                source: Some(ListenerSource {
                    control,
                    asked: std::sync::Mutex::new(None),
                    asking: std::sync::atomic::AtomicBool::new(false),
                }),
            }),
        };
        state.refresh_if_stale();
        state.keep_asking();
        state
    }

    /// Ask every [`PROXY_LISTENER_CACHE`] until the last clone is dropped. Does nothing without a
    /// runtime.
    fn keep_asking(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let shared = std::sync::Arc::downgrade(&self.shared);
        crate::traced::spawn_detached(
            tracing::info_span!(parent: None, "net.proxy_listener"),
            async move {
                loop {
                    tokio::time::sleep(PROXY_LISTENER_CACHE).await;
                    let Some(shared) = shared.upgrade() else {
                        return;
                    };
                    Self { shared }.refresh_if_stale();
                }
            },
        );
    }

    /// The state every gate on the switch at `control` shares. A state built after the last gate
    /// went reads down until its first answer.
    #[must_use]
    pub(crate) fn for_switch(control: &super::policy::ControlChannel) -> Self {
        let key = match control {
            super::policy::ControlChannel::Unix(path) => format!("unix:{}", path.display()),
            super::policy::ControlChannel::Vsock { cid, port } => format!("vsock:{cid}:{port}"),
        };
        let mut listeners = SWITCH_LISTENERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        listeners.retain(|_, shared| shared.strong_count() > 0);
        if let Some(shared) = listeners.get(&key).and_then(std::sync::Weak::upgrade) {
            return Self { shared };
        }
        let state = Self::asking(control.clone());
        listeners.insert(key, std::sync::Arc::downgrade(&state.shared));
        state
    }

    /// Whether the listener is live by the last answer. A stale answer starts the next ask without
    /// waiting for it.
    #[must_use]
    pub(crate) fn is_live(&self) -> bool {
        self.refresh_if_stale();
        self.shared.live.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The last answer, without starting an ask.
    #[cfg(test)]
    pub(crate) fn last_answer(&self) -> bool {
        self.shared.live.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Start an ask when the last one is older than [`PROXY_LISTENER_CACHE`] and none is in flight.
    /// Without a runtime the state keeps its last answer.
    fn refresh_if_stale(&self) {
        let Some(source) = &self.shared.source else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let now = std::time::Instant::now();
        {
            let mut asked = source
                .asked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if asked.is_some_and(|at| now.duration_since(at) < PROXY_LISTENER_CACHE) {
                return;
            }
            if source
                .asking
                .swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                return;
            }
            *asked = Some(now);
        }
        let state = self.clone();
        // The ask ends within the report door's deadline, so it keeps the reader's span.
        crate::traced::spawn(async move {
            state.refresh().await;
        });
    }

    /// Ask the VM host daemon now and record the answer, `false` when it cannot be asked or does
    /// not answer. A state with nowhere to ask keeps its last answer.
    pub(crate) async fn refresh(&self) -> bool {
        let Some(source) = &self.shared.source else {
            return self.shared.live.load(std::sync::atomic::Ordering::Acquire);
        };
        // The guard clears `asking` however the ask ends, including a drop or panic mid-ask, and
        // records down when no answer came.
        let mut guard = AskGuard {
            state: self,
            source,
            answered: false,
        };
        let live = super::listeners::proxy_listening(&source.control)
            .await
            .unwrap_or(false);
        guard.state.set_live(live);
        guard.answered = true;
        drop(guard);
        live
    }

    /// Records whether the listener is live and logs the change from down to live. Returns whether
    /// the state changed.
    pub(crate) fn set_live(&self, live: bool) -> bool {
        let was = self
            .shared
            .live
            .swap(live, std::sync::atomic::Ordering::AcqRel);
        if live && !was {
            tracing::info!(
                component = "dns-gate",
                "the Box Egress Proxy's listener is live; steered names resolve to it again"
            );
        }
        was != live
    }
}

/// Clears `asking` on drop, and records down when the ask ended without an answer.
struct AskGuard<'a> {
    state: &'a ProxyListenerState,
    source: &'a ListenerSource,
    answered: bool,
}

impl Drop for AskGuard<'_> {
    fn drop(&mut self) {
        if !self.answered {
            self.state.set_live(false);
        }
        self.source
            .asking
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Default `<host-id>` of the deprecated three-label zone, used when none is configured.
pub const DEFAULT_HOST_ID: &str = "local";

/// The reserved loopback range published box addresses come from (`127.0.64.0/24`), as network
/// address and prefix. Re-exported from the `switch` crate, which owns the range, so the zone's
/// answers and the published addresses share one definition.
pub use ::switch::RESERVED_LOCAL_RANGE;

/// The TTL of every box-zone answer, and the SOA `minimum` for negatives. Short, so a newly
/// published box is found without reloading the host resolver. Negatives must be cacheable because
/// an uncacheable negative stalls every lookup on a macOS host.
pub const ANSWER_TTL_SECS: u32 = 15;

/// Whether `addr` may be an A answer in the box zone for a lookup from the host OS: the reserved
/// local range, `127.0.0.1`, or an address in `node`. Any other address, such as a box's switch
/// lease, answers NODATA.
#[must_use]
pub fn is_host_answerable(addr: Ipv4Addr, node: &[Ipv4Addr]) -> bool {
    if addr == Ipv4Addr::LOCALHOST || node.contains(&addr) {
        return true;
    }
    in_reserved_local_range(addr)
}

fn in_reserved_local_range(addr: Ipv4Addr) -> bool {
    let (network, prefix) = RESERVED_LOCAL_RANGE;
    let host_bits = 32 - u32::from(prefix);
    // A /0 range has no network part, and the shift below would overflow.
    if host_bits >= 32 {
        return true;
    }
    let mask = u32::MAX << host_bits;
    u32::from(network) & mask == u32::from(addr) & mask
}

/// A registered PTask box name of the form `<session>.min.internal`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Hostname(String);

impl Hostname {
    /// Builds the box name for a PTask, lower-cased because DNS names are case-insensitive.
    fn for_ptask(session_name: &str) -> Self {
        Self(format!("{session_name}.{HOSTNAME_SUFFIX}").to_ascii_lowercase())
    }

    /// The hostname as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Hostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where a box name routes: the upstream a request forwards on and the session that owns the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    target: Target,
    session: String,
    /// The external ports a request to this name may name. `None` only for a host-address box,
    /// which no surface gates. `Some` for every own-address target, and empty when the box declares
    /// no ingress, which denies all. Carried on the route so the proxy's verdict and the relay's
    /// port gate share one derivation ([`super::switch::declared_ingress_ports`]).
    declared: Option<BTreeSet<u16>>,
    /// Ports the target published at runtime, by `min net expose` or a listener, read from the
    /// box's relay gate at [`HostnameRegistry::resolve`]. Empty for a host-address box and for a
    /// box with no live relay. A runtime port is the same number outside and inside the box.
    runtime: BTreeSet<u16>,
}

/// Why a [`Route`] carries a port, as the proxy's log lines name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteSource {
    Declared,
    Runtime,
    /// The target is a host-address box, so the route carries every port.
    Ungated,
}

impl RouteSource {
    /// The value the proxy's log lines carry in their `route_source` field.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Runtime => "runtime",
            Self::Ungated => "ungated",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// Host loopback at `address`: a `HostNet` box's listeners, or on a native host an `OwnIp`
    /// box's published-loopback forwarder, where the requested port is the published external one.
    /// `dial` is where the proxy connects when that is not `address`: on a VM node `address` is on
    /// the host loopback, but the proxy runs in the guest beside the listeners and dials the
    /// guest's own `127.0.0.1`. `None` dials `address`.
    Loopback {
        address: Ipv4Addr,
        dial: Option<Ipv4Addr>,
    },
    /// An `OwnIp` box at its lease on the switch (a VM host). `ports` maps each declared external
    /// port to its internal one. A port outside the map routes nowhere.
    Lease {
        lease: Ipv4Addr,
        ports: BTreeMap<u16, u16>,
    },
}

impl Route {
    /// A route to host loopback at `address`, owned by `session`, gating ports on `declared`.
    pub(crate) fn loopback(
        session: impl Into<String>,
        address: Ipv4Addr,
        declared: Option<BTreeSet<u16>>,
    ) -> Self {
        Self {
            target: Target::Loopback {
                address,
                dial: None,
            },
            session: session.into(),
            declared,
            runtime: BTreeSet::new(),
        }
    }

    /// A route to an `OwnIp` box at `lease`. The map's external keys are the declared ports, so
    /// translation and the port gate are one declaration.
    pub(crate) fn lease(
        session: impl Into<String>,
        lease: Ipv4Addr,
        ports: BTreeMap<u16, u16>,
    ) -> Self {
        Self {
            target: Target::Lease {
                lease,
                ports: ports.clone(),
            },
            session: session.into(),
            declared: Some(declared_keys(&ports)),
            runtime: BTreeSet::new(),
        }
    }

    /// This route with `runtime` as its runtime-published ports. A host-address route gates no
    /// port, so it keeps none.
    #[must_use]
    pub(crate) fn with_runtime(mut self, runtime: BTreeSet<u16>) -> Self {
        if self.declared.is_some() {
            self.runtime = runtime;
        }
        self
    }

    /// The ports the target published at runtime.
    #[must_use]
    pub fn runtime_ports(&self) -> &BTreeSet<u16> {
        &self.runtime
    }

    /// Why this route carries `port`, or `None` when it does not. A declared port wins over a
    /// runtime one with the same number, because the declared mapping is the forward bound at that
    /// port.
    #[must_use]
    pub fn source(&self, port: u16) -> Option<RouteSource> {
        match &self.declared {
            None => Some(RouteSource::Ungated),
            Some(declared) if declared.contains(&port) => Some(RouteSource::Declared),
            Some(_) if self.runtime.contains(&port) => Some(RouteSource::Runtime),
            Some(_) => None,
        }
    }

    /// The external ports the ingress declaration publishes, or `None` for a host-address box,
    /// which has no gate.
    #[must_use]
    pub fn declared_ports(&self) -> Option<&BTreeSet<u16>> {
        self.declared.as_ref()
    }

    /// The upstream socket a request for `port` forwards to, or `None` when the route does not
    /// carry that port. The proxy refuses such a request rather than dial a port the ingress gate
    /// would drop, because a silent SYN drop is a connect hang. A route with no gate forwards any
    /// port, while an own-address route with an empty set denies all. A runtime-published port
    /// keeps its number: on a lease route the box's own port, on a loopback route the forward the
    /// publish bound.
    #[must_use]
    pub fn upstream(&self, port: u16) -> Option<SocketAddr> {
        let source = self.source(port)?;
        match (&self.target, source) {
            (Target::Loopback { address, dial }, _) => {
                Some(SocketAddr::new(IpAddr::V4(dial.unwrap_or(*address)), port))
            }
            (Target::Lease { lease, ports }, RouteSource::Declared | RouteSource::Ungated) => {
                let internal = ports.get(&port).copied()?;
                Some(SocketAddr::new(IpAddr::V4(*lease), internal))
            }
            (Target::Lease { lease, .. }, RouteSource::Runtime) => {
                Some(SocketAddr::new(IpAddr::V4(*lease), port))
            }
        }
    }

    /// The session that owns the name.
    #[must_use]
    pub fn session(&self) -> &str {
        &self.session
    }

    /// The IPv4 address the name routes at: the host loopback address or the box's lease. It is
    /// always IPv4, so the caller's IPv4 egress verdict can be asked about it directly.
    #[must_use]
    pub fn address(&self) -> Ipv4Addr {
        match &self.target {
            Target::Loopback { address, .. } => *address,
            Target::Lease { lease, .. } => *lease,
        }
    }

    /// Moves this route from `from` to `to` after the node address was granted late
    /// ([`HostnameRegistry::set_node_address`]). Only a host-loopback route at exactly `from`
    /// moves. A lease or a box's own granted address is not the node's.
    pub(crate) fn repoint(&mut self, from: Ipv4Addr, to: Ipv4Addr) {
        if let Target::Loopback { address, .. } = &mut self.target
            && *address == from
        {
            *address = to;
        }
    }

    /// The A answer this name carries in the box zone for a lookup from the host OS, or `None` when
    /// the address may not be told to the host. A box's switch lease is unreachable from the host,
    /// so a name held only there answers NODATA, never NXDOMAIN. `node` is as for
    /// [`is_host_answerable`].
    #[must_use]
    pub fn zone_address(&self, node: &[Ipv4Addr]) -> Option<Ipv4Addr> {
        let addr = self.address();
        is_host_answerable(addr, node).then_some(addr)
    }

    /// Whether a listener makes `port` reachable by this host-address route's name, read from
    /// `/proc/net/tcp` and `/proc/net/tcp6`. `None` for any other route, which carries its own port
    /// gate. A port held only by a `127.0.0.1` listener is [`ListenerReach::LoopbackOnly`], so the
    /// proxy never reaches a host loopback service by a box's name. Listeners are judged at the
    /// address the proxy dials ([`Route::upstream`]), which inside a VM is the guest's `127.0.0.1`.
    /// Reads `/proc`, so an async caller runs it on the blocking pool.
    #[must_use]
    pub fn host_address_listener(&self, port: u16) -> Option<ListenerReach> {
        if self.declared.is_some() {
            return None;
        }
        let dial = match &self.target {
            Target::Loopback { address, dial } => dial.unwrap_or(*address),
            Target::Lease { .. } => return None,
        };
        Some(read_listener_reach(PROC_NET_TCP_TABLES, port, dial))
    }
}

fn declared_keys(ports: &BTreeMap<u16, u16>) -> BTreeSet<u16> {
    ports.keys().copied().collect()
}

/// A live registration: the box name minted for a session and its stable `SessionId`, captured so
/// `deregister`, keyed by the mutable name, logs the same id as the `registered` event.
#[derive(Debug, Clone)]
struct Registration {
    id: SessionId,
    hostname: Hostname,
}

/// The lease an `OwnIp` box attached with, kept by `SessionId`. Every later registration of the
/// session's name routes against it until the session ends.
#[derive(Debug, Clone)]
struct OwnAddress {
    lease: Ipv4Addr,
    ports: BTreeMap<u16, u16>,
}

/// The publish state of an own-address box, by stable session id: its host loopback address and the
/// ports it publishes there. Held by id, so the box keeps its address across a rename.
#[derive(Debug, Clone)]
struct OwnPublished {
    address: Ipv4Addr,
    ports: BTreeSet<u16>,
}

/// A box's publish moved off the `127.0.0.1` interim
/// ([`HostnameRegistry::hand_over_moved_publish`]). Sent as data so the receiver can bind the
/// declared ports at the new address and move the forwards `min net expose` bound at the old one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishMove {
    pub holder: SessionId,
    pub from: Ipv4Addr,
    pub to: Ipv4Addr,
    /// The declared ports the box holds at `to`. A port another box holds there is left out.
    pub hand_overs: Vec<PortHandOver>,
}

/// A shared-address port passing to a new holder: the box created earliest among the running boxes
/// still publishing it there, or among the stopped ones when none runs. Returned as data so the
/// caller can bind the new holder's forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortHandOver {
    pub holder: SessionId,
    pub address: Ipv4Addr,
    pub port: u16,
}

/// A same-address port collision: two boxes would both answer at the port on one shared address. It
/// is reported, not translated, and the declarations stand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedPortCollision {
    pub port: u16,
    /// The session whose box held the port first.
    pub other: String,
}

/// One own-address publish standing at the `127.0.0.1` interim, as the present landing's sweep
/// reads it. `hand` is the address a creator gave the box, `None` for a box the sweep grants a pool
/// address to.
#[derive(Debug, Clone)]
pub struct InterimPublish {
    pub session: SessionId,
    pub name: String,
    pub ports: BTreeSet<u16>,
    /// The loopback address a creator handed the box. A handed box moves to this address, never to
    /// a fresh grant.
    pub hand: Option<Ipv4Addr>,
}

/// Who a proxied request came from: the live session at a switch lease, with the compiled egress
/// rules its own outbound frames are decided by, so a request from it gets the verdict a direct
/// connection would. Named by [`HostnameRegistry::by_lease`] for a box on the switch and
/// [`HostnameRegistry::caller_owning`] for a host-address box. A host-side client is no caller.
#[derive(Debug, Clone)]
pub struct Caller {
    /// The address its proxied connections come from: the switch lease, or the node's address for a
    /// host-address box.
    lease: Ipv4Addr,
    name: String,
    /// Compiled at the join with this lease, so the verdict's source check reads a request as the
    /// box's own frame.
    egress: EgressRules,
}

impl Caller {
    /// The switch lease the caller's box holds.
    #[must_use]
    pub fn lease(&self) -> Ipv4Addr {
        self.lease
    }

    /// The caller's session name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The caller's compiled egress rules.
    #[must_use]
    pub fn egress(&self) -> &EgressRules {
        &self.egress
    }
}

/// The name and egress declaration of a live session, kept by stable id until its lease joins them.
/// The rules are compiled at the join ([`HostnameRegistry::caller_at`]), because the lease arrives
/// by a different path than the registration. They use [`super::switch::compiled_egress`], so both
/// surfaces agree whose frame a request stands for.
#[derive(Debug, Clone)]
struct CallerFacts {
    name: String,
    /// The caller's policy as launch recorded it. Only the egress half is read here.
    policy: BoxPolicy,
    /// The switch the box's relay is attached to, whose resolver its egress carve-out is keyed to.
    subnet: SwitchSubnet,
    /// The hostname proxy's port the switch's boxes are compiled with, so the caller check compiles
    /// the same rules the relay does.
    hostname_proxy_port: Option<u16>,
}

/// What the box zone holds for a name. Held-without-A is not absent: a box or node holding a name
/// without a host-answerable address gets NODATA, never NXDOMAIN, because negative caching is
/// name-wide and NXDOMAIN would poison the name the box owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneEntry {
    Absent,
    Held {
        owner: String,
        /// The A answer a host-OS lookup gets, or `None` when the name is held at an address the
        /// host may not be told (NODATA).
        address: Option<Ipv4Addr>,
    },
}

/// One row of the box-zone table in the daemon's state dump. `address` is `null` when the name is
/// held without a host-answerable address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ZoneRow {
    pub name: String,
    pub address: Option<Ipv4Addr>,
    pub owner: String,
}

/// An in-memory registry of live PTask box names, owned by the sessions manager (one per
/// `minimald`).
#[derive(Debug)]
pub struct HostnameRegistry {
    /// The `<host-id>` labels of the deprecated three-label zones: the daemon's own id first, then
    /// `local`, so a name like `web.local.min.internal` keeps routing (see [`host_ids_for`]).
    host_ids: Vec<String>,
    /// Whether the daemon sits on the gvproxy switch (a VM host), so an `OwnIp` route targets its
    /// lease.
    on_switch: bool,
    /// The host loopback address this node's `HostNet` boxes answer at. Default `127.0.0.1`.
    node: Ipv4Addr,
    /// Published own-address state by stable session id, from finalize until destroy. Holds only
    /// what a creator handed, because the daemon has no address of its own to stand in with.
    own_published: HashMap<SessionId, OwnPublished>,
    /// The one box holding each published `(address, port)`. Other boxes publishing it yield. When
    /// the holder withdraws, leaves the address or stops naming the port, the lowest [`SessionId`]
    /// still publishing it takes over ([`Self::hand_over`]), a running box before a stopped one.
    /// The id is a UUIDv7, so that is the box created earliest. An entry also exists while a box
    /// holds a port dynamically ([`Self::record_dynamic_hold`]), until
    /// [`Self::release_dynamic_hold`] or [`Self::unpublish_own_address`].
    own_holders: HashMap<(Ipv4Addr, u16), SessionId>,
    /// The published `address:port`s each box has bound a forward for
    /// ([`Self::mark_held_ports_bound`], [`Self::restore_bound_ports`]). After a daemon restart the
    /// boxes publish again in any order, and a box that bound a port takes it back from a holder
    /// that never did. Dropped per port when the box stops publishing it, and whole with its
    /// publish.
    own_bound: HashMap<SessionId, BTreeSet<SocketAddrV4>>,
    /// Where each hand-over is sent so the sessions manager can bind the new holder's forward while
    /// its box runs ([`Self::notify_hand_overs`]). `None` leaves it to the new holder's next
    /// attach.
    hand_overs: Option<tokio::sync::mpsc::UnboundedSender<(PortHandOver, crate::traced::Caller)>>,
    /// Where each move of a box's publish is sent so the sessions manager can move the forwards
    /// `min net expose` bound ([`Self::notify_publish_moves`]). `None` leaves them where they are
    /// until the box's spawn ends.
    publish_moves: Option<tokio::sync::mpsc::UnboundedSender<(PublishMove, crate::traced::Caller)>>,
    /// The loopback address a creator handed each own-address box, recorded at registration whether
    /// or not the publish lands at it. A present landing's sweep moves a handed box standing at the
    /// `127.0.0.1` interim back to its own hand, never to a pool grant. A hand is only ever
    /// replaced by `127.0.0.1`, which keeps the publish and the attach path's forwards at one
    /// address. Dropped at [`Self::unpublish_own_address`].
    hands: HashMap<SessionId, Ipv4Addr>,
    /// Sessions whose box has stopped. The name stays held, so a stopped box is never mistaken for
    /// one that never existed, but a name it shares with the node answers NODATA, so the node's own
    /// listener keeps answering and does not impersonate the stopped box.
    stopped: HashSet<SessionId>,
    /// Stopped boxes whose host launch has started and not reached [`Self::mark_running`]. The
    /// launch can start the box's processes before the host loop clears `stopped`, so
    /// [`Self::has_unleased_callers`] counts these as live.
    launching: HashSet<SessionId>,
    /// Each box's current host launch number. A host loop that a newer launch replaced holds an
    /// older number, so its late stop mark ([`Self::mark_host_stopped`]) changes nothing.
    host_launches: HashMap<SessionId, u64>,
    /// The last launch number given out. One counter for every box, so a number never repeats, even
    /// for a box id that [`Self::forget_own_address`] forgot and a later attach reuses.
    last_host_launch: u64,
    by_host: HashMap<Hostname, Route>,
    by_session: HashMap<String, Registration>,
    own: HashMap<SessionId, OwnAddress>,
    /// The name and egress declaration of every live session, recorded by [`Self::register_caller`]
    /// before the box has a lease, so the join is ready when it attaches.
    callers: HashMap<SessionId, CallerFacts>,
    /// The sessions registered as `HostNet` boxes ([`Self::register_host_net`]). They hold no
    /// switch lease, so a caller fact without a lease is an unreported own-address lease only for a
    /// session not in this set.
    host_net: HashSet<SessionId>,
    /// The own-address boxes whose attach is running and has not reported its lease
    /// ([`Self::begin_lease_attach`]). Only these make [`Self::has_unreported_lease_callers`] true,
    /// because a box that was never started or has stopped connects from no lease.
    attaching: HashSet<SessionId>,
    /// The lease-to-session map that names a caller. Reserved switch addresses never appear in it,
    /// because the switch hands a PTask a lease inside its lease range, so a peer at a reserved
    /// address is never misread as a box.
    by_lease: HashMap<Ipv4Addr, SessionId>,
    /// The zone table's change count and the installed answerer's acknowledgement of it, so a
    /// registration returns only once the name answers there.
    zone_track: ZoneTrack,
}

/// What the installed answerer has acknowledged of this registry's zone table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ZoneAckState {
    /// Whether this daemon publishes into an installed answerer. While it does not, the daemon's
    /// own table answers, so every waiter resolves at once.
    publishing: bool,
    acknowledged: u64,
}

/// The registry's count of zone-table changes: one generation per change of the rows a lookup is
/// answered from.
#[derive(Debug)]
struct ZoneTrack {
    generation: u64,
    observed: Vec<ZoneRow>,
    acks: std::sync::Arc<tokio::sync::watch::Sender<ZoneAckState>>,
    /// Pinged when a waiter is handed out for an unacknowledged generation, so the held publish
    /// sends at once.
    changed: std::sync::Arc<tokio::sync::Notify>,
}

impl Default for ZoneTrack {
    fn default() -> Self {
        Self {
            generation: 0,
            observed: Vec::new(),
            acks: std::sync::Arc::new(tokio::sync::watch::Sender::new(ZoneAckState::default())),
            changed: std::sync::Arc::new(tokio::sync::Notify::new()),
        }
    }
}

/// The publish's half of [`ZoneTrack`], held outside the registry's lock so an acknowledgement
/// never takes it.
#[derive(Debug, Clone)]
pub struct ZonePublishTrack {
    acks: std::sync::Arc<tokio::sync::watch::Sender<ZoneAckState>>,
    changed: std::sync::Arc<tokio::sync::Notify>,
}

impl ZonePublishTrack {
    /// Says whether this daemon publishes into an installed answerer. `false` resolves every waiter
    /// at once.
    pub fn set_publishing(&self, publishing: bool) {
        self.acks.send_if_modified(|state| {
            let modified = state.publishing != publishing;
            state.publishing = publishing;
            modified
        });
    }

    /// Records that the installed answerer acknowledged a publish at `generation`, resolving every
    /// waiter at or below it.
    pub fn acknowledge(&self, generation: u64) {
        self.acks.send_if_modified(|state| {
            let modified = generation > state.acknowledged;
            state.acknowledged = state.acknowledged.max(generation);
            modified
        });
    }

    /// The newest generation the installed answerer acknowledged.
    #[must_use]
    pub fn acknowledged(&self) -> u64 {
        self.acks.borrow().acknowledged
    }

    /// Resolves when a waiter is handed out for an unacknowledged generation. One ping is kept if
    /// nothing waits.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }
}

/// A wait for the installed answerer to acknowledge one zone-table
/// generation ([`HostnameRegistry::zone_change_waiter`]).
#[derive(Debug)]
pub struct ZoneChangeWaiter {
    generation: u64,
    acks: tokio::sync::watch::Receiver<ZoneAckState>,
}

impl ZoneChangeWaiter {
    /// The generation this waiter waits for.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Waits, at most `bound`, for the installed answerer to acknowledge this generation. Resolves
    /// at once when this daemon publishes into no answerer. `false` means the wait ran past its
    /// bound.
    pub async fn wait(mut self, bound: Duration) -> bool {
        let generation = self.generation;
        let waited = tokio::time::timeout(
            bound,
            self.acks
                .wait_for(|state| !state.publishing || state.acknowledged >= generation),
        )
        .await;
        // A closed channel means the registry is gone: nothing waits on it.
        !matches!(waited, Err(_elapsed))
    }
}

/// The `<host-id>` labels one daemon answers for: its own instance id and `local`. The same pair is
/// what [`register_dns_name`](crate::net::policy::register_dns_name) publishes into the gvproxy
/// zone, so DNS and routing answer for the same names.
#[must_use]
pub fn host_ids_for(host_id: &str) -> Vec<String> {
    let mut ids = vec![host_id.to_string()];
    if host_id != DEFAULT_HOST_ID {
        ids.push(DEFAULT_HOST_ID.to_string());
    }
    ids
}

impl HostnameRegistry {
    /// Creates an empty registry. `on_switch` says the daemon sits on the gvproxy switch (a VM
    /// host), which routes `OwnIp` boxes to their leases.
    #[must_use]
    pub fn new(host_id: impl Into<String>, on_switch: bool) -> Self {
        Self {
            host_ids: host_ids_for(&host_id.into()),
            on_switch,
            node: Ipv4Addr::LOCALHOST,
            own_published: HashMap::new(),
            own_holders: HashMap::new(),
            own_bound: HashMap::new(),
            hand_overs: None,
            publish_moves: None,
            hands: HashMap::new(),
            stopped: HashSet::new(),
            launching: HashSet::new(),
            host_launches: HashMap::new(),
            last_host_launch: 0,
            by_host: HashMap::new(),
            by_session: HashMap::new(),
            own: HashMap::new(),
            callers: HashMap::new(),
            host_net: HashSet::new(),
            attaching: HashSet::new(),
            by_lease: HashMap::new(),
            zone_track: ZoneTrack::default(),
        }
    }

    /// Sets the node's host loopback address, for the sessions manager to build its registry with
    /// at init.
    #[must_use]
    pub fn with_node_address(mut self, node: Ipv4Addr) -> Self {
        self.node = node;
        self
    }

    /// Sends every hand-over from here on to `sender`. The receiver binds the new holder's forward
    /// if its box is running. The send never waits, so the registry's lock is not held for it. Each
    /// hand-over carries the trace context of the work that made it.
    pub fn notify_hand_overs(
        &mut self,
        sender: tokio::sync::mpsc::UnboundedSender<(PortHandOver, crate::traced::Caller)>,
    ) {
        self.hand_overs = Some(sender);
    }

    /// Sends every move of a box's publish from here on to `sender`, with the same non-waiting send
    /// and trace context as [`Self::notify_hand_overs`]. The receiver moves the forwards the box's
    /// `min net expose` bound at the old address, if its box is running.
    pub fn notify_publish_moves(
        &mut self,
        sender: tokio::sync::mpsc::UnboundedSender<(PublishMove, crate::traced::Caller)>,
    ) {
        self.publish_moves = Some(sender);
    }

    /// The box holding `port` at `address` of record, declared or dynamic.
    /// [`Self::holds_shared_port`] also asks for a declared publish, so it cannot see a dynamic
    /// holder.
    #[must_use]
    pub(crate) fn shared_port_holder(&self, address: Ipv4Addr, port: u16) -> Option<SessionId> {
        self.own_holders.get(&(address, port)).copied()
    }

    /// Whether `session_id` still publishes `port` at `address` and no other box holds it. A
    /// hand-over's receiver reads it before binding, because the hand-over may be stale.
    #[must_use]
    pub fn holds_shared_port(&self, session_id: SessionId, address: Ipv4Addr, port: u16) -> bool {
        self.own_holders.get(&(address, port)) == Some(&session_id)
            && self
                .own_published
                .get(&session_id)
                .is_some_and(|own| own.address == address && own.ports.contains(&port))
    }

    /// Sends the move of the box `session_id`'s publish from `from` to the address it publishes at
    /// now, and returns one hand-over per declared port it holds there. The present landing calls
    /// it for each box it moves off the `127.0.0.1` interim, because a running box has its forwards
    /// bound at the interim and the name would answer where no forward listens. A port another box
    /// holds at the address is left out.
    ///
    /// The move goes to [`Self::notify_publish_moves`]'s receiver, never to
    /// [`Self::notify_hand_overs`]'s. A box with no running actor gets nothing and binds at the new
    /// address at its next attach.
    pub fn hand_over_moved_publish(
        &self,
        session_id: SessionId,
        from: Ipv4Addr,
    ) -> Vec<PortHandOver> {
        let Some(own) = self.own_published.get(&session_id) else {
            return Vec::new();
        };
        let hand_overs: Vec<PortHandOver> = own
            .ports
            .iter()
            .filter(|&&port| self.holds_shared_port(session_id, own.address, port))
            .map(|&port| PortHandOver {
                holder: session_id,
                address: own.address,
                port,
            })
            .collect();
        if own.address != from
            && let Some(sender) = &self.publish_moves
        {
            // A gone receiver moves nothing: the box binds at the new address at its next attach,
            // and its runtime forwards come down with its spawn.
            let moved = PublishMove {
                holder: session_id,
                from,
                to: own.address,
                hand_overs: hand_overs.clone(),
            };
            let caller = crate::traced::caller_context();
            drop(sender.send((moved, caller)));
        }
        hand_overs
    }

    /// Sets the node's host loopback address once the answerer granted it, for a daemon whose range
    /// verdict landed after its registry was built (a microVM daemon). Every route at the old
    /// address is re-pointed, so a host-address box registered while the node was on the interim
    /// does not keep answering it. A box's own handed address is never re-pointed, and no other
    /// part of a route moves.
    pub fn set_node_address(&mut self, node: Ipv4Addr) {
        let was = std::mem::replace(&mut self.node, node);
        if was == node {
            return;
        }
        tracing::info!(
            from = %was,
            to = %node,
            action = "node-loopback-address",
            "the node's own loopback address was granted; the names it answers move with it"
        );
        for route in self.by_host.values_mut() {
            route.repoint(was, node);
        }
    }

    /// Returns the node's host loopback address.
    #[must_use]
    pub fn node_address(&self) -> Ipv4Addr {
        self.node
    }

    /// Registers `session_name`'s box name along `route` and returns the name. `session_id` is the
    /// stable id the `registered` event carries for log correlation, while `session_name` is the
    /// mutable registry key, reusable after the session exits.
    fn register(&mut self, session_id: SessionId, session_name: &str, route: Route) -> Hostname {
        let hostname = Hostname::for_ptask(session_name);
        let address = route.address();
        self.by_session.insert(
            session_name.to_string(),
            Registration {
                id: session_id,
                hostname: hostname.clone(),
            },
        );
        if let Some(existing) = self.by_host.get(&hostname)
            && existing.session() != session_name
        {
            tracing::warn!(
                session_id = %session_id,
                session_name,
                hostname = %hostname,
                owner = existing.session(),
                action = "hostname-collision",
                "hostname already routed for a different session name"
            );
        }
        self.by_host.insert(hostname.clone(), route);
        tracing::info!(
            session_id = %session_id,
            session_name,
            hostname = %hostname,
            ip = %address,
            action = "registered",
            "registered PTask hostname"
        );
        hostname
    }

    /// Registers a `HostNet` PTask, routing its box name to this node's host loopback address. The
    /// route gates no port: a host-address box has no ingress declaration, since launch validation
    /// rejects one outside `own_ip`, and a direct connection to it is ungated. On a VM node
    /// (`on_switch`) the proxy runs in the guest and dials the listeners at the guest's own
    /// `127.0.0.1`.
    pub fn register_host_net(&mut self, session_id: SessionId, session_name: &str) -> Hostname {
        self.host_net.insert(session_id);
        let mut route = Route::loopback(session_name, self.node, None);
        if self.on_switch
            && let Target::Loopback { dial, .. } = &mut route.target
        {
            *dial = Some(Ipv4Addr::LOCALHOST);
        }
        self.register(session_id, session_name, route)
    }

    /// Registers an `OwnIp` PTask's box name at the address its declaration publishes on: the host
    /// loopback address a creator handed the box, never one the daemon chose. On a VM host the
    /// route targets the box's switch lease once the attach path has reported one
    /// ([`Self::report_own_address`]), and otherwise the published address, so the name is held
    /// from finalize to destroy whether or not a client is attached. `None` for a box nobody handed
    /// an address, whose name stays absent until the creator's hand publishes one. `declared` is
    /// the ports a request may name ([`super::switch::declared_request_ports`]). It is a plain set
    /// because an own-address box is always gated, and an empty one denies all. The session actor
    /// calls this at spawn, finalize and rename.
    pub fn register_own_ip(
        &mut self,
        session_id: SessionId,
        session_name: &str,
        declared: BTreeSet<u16>,
    ) -> Option<Hostname> {
        self.own_route(session_id, session_name, declared)
            .map(|route| self.register(session_id, session_name, route))
    }

    /// Records the facts that check this session as the caller of a proxied request: its name and
    /// the egress declaration launch recorded, over the switch its relay is attached to. The
    /// declaration is held uncompiled and completed at the join ([`Self::caller_at`]) by the lease
    /// the attach path reports ([`Self::report_own_address`]).
    pub fn register_caller(
        &mut self,
        session_id: SessionId,
        session_name: &str,
        policy: &BoxPolicy,
        subnet: SwitchSubnet,
        hostname_proxy_port: Option<u16>,
    ) {
        self.callers.insert(
            session_id,
            CallerFacts {
                name: session_name.to_string(),
                policy: policy.clone(),
                subnet,
                hostname_proxy_port,
            },
        );
    }

    /// The live caller at `lease`, with its egress rules compiled from the recorded declaration and
    /// `lease` by the relay's own compilation ([`super::switch::compiled_egress`]), so both
    /// surfaces decide by one rule set. `None` when the lease names no session, as for a host-side
    /// client or a host-address session, which has no box on the switch. A host-address box is
    /// named by its socket ([`Self::caller_owning`]).
    #[must_use]
    pub fn caller_at(&self, lease: Ipv4Addr) -> Option<Caller> {
        let id = self.by_lease.get(&lease)?;
        let facts = self.callers.get(id)?;
        Some(Caller {
            lease,
            name: facts.name.clone(),
            egress: super::switch::compiled_egress(
                Some(&facts.policy),
                facts.subnet,
                lease,
                facts.hostname_proxy_port,
            ),
        })
    }

    /// The caller a connection from the node's address stands for: the live host-address box
    /// `owner` that owns the connecting socket ([`connecting_box`]), with its egress rules compiled
    /// with `from` as their source. [`Self::caller_at`] cannot name it because it holds no lease.
    /// `None` when `owner` has no caller facts or is an own-address box, whose connections come
    /// from its lease. The proxy refuses that, because the kernel named a box, so the connection is
    /// not a host-side client's.
    #[must_use]
    pub fn caller_owning(&self, owner: SessionId, from: Ipv4Addr) -> Option<Caller> {
        if self.own.contains_key(&owner) || self.by_lease.values().any(|id| *id == owner) {
            return None;
        }
        let facts = self.callers.get(&owner)?;
        Some(Caller {
            lease: from,
            name: facts.name.clone(),
            egress: super::switch::compiled_egress(
                Some(&facts.policy),
                facts.subnet,
                from,
                facts.hostname_proxy_port,
            ),
        })
    }

    /// Whether any live session with caller facts holds no switch lease: a host-address box, or a
    /// box whose lease is not reported yet. While none does, no connection from the node's address
    /// can be a box's, so the proxy skips looking up who owns the connecting socket. A stopped box
    /// ([`Self::mark_stopped`]) does not count until [`Self::begin_host_launch`] or
    /// [`Self::mark_running`]. A launching box with no own address and no lease counts with or
    /// without caller facts, because an ended box brought up for its destroy hooks can have none,
    /// and the proxy must refuse its connections as unattributed.
    #[must_use]
    pub fn has_unleased_callers(&self) -> bool {
        let unleased =
            |id: &SessionId| !self.own.contains_key(id) && !self.by_lease.values().any(|v| v == id);
        self.callers
            .keys()
            .any(|id| !self.stopped.contains(id) && unleased(id))
            || self.launching.iter().any(unleased)
    }

    /// Whether any own-address box is attaching and has not reported its lease, between
    /// [`Self::begin_lease_attach`] and [`Self::report_own_address`]. Its connections come from a
    /// lease this node does not hold, so [`connecting_box`] answers [`ConnectingOwner::OffNode`].
    /// While this is true the proxy cannot tell such a peer from a host-side client off the node,
    /// and refuses it as unattributed. A registered box that is not attaching does not count.
    #[must_use]
    pub fn has_unreported_lease_callers(&self) -> bool {
        self.attaching.iter().any(|id| !self.host_net.contains(id))
    }

    /// Marks `session_id` as an own-address box whose attach has started. The mark ends at
    /// [`Self::report_own_address`], [`Self::end_lease_attach`], [`Self::mark_stopped`] and
    /// [`Self::forget_own_address`].
    pub fn begin_lease_attach(&mut self, session_id: SessionId) {
        self.attaching.insert(session_id);
    }

    /// Marks `session_id` as a box whose host launch has started, and returns the launch number,
    /// which becomes the box's current launch. A resumed box can run processes before its host loop
    /// calls [`Self::mark_running`], so from this mark it counts as live for
    /// [`Self::has_unleased_callers`]. The mark ends at [`Self::mark_running`],
    /// [`Self::mark_stopped`], [`Self::forget_own_address`] and [`Self::end_host_launch`]. The host
    /// loop passes the number to [`Self::mark_host_stopped`], so the loop of a replaced host cannot
    /// mark the new host's box stopped.
    pub fn begin_host_launch(&mut self, session_id: SessionId) -> u64 {
        self.last_host_launch += 1;
        self.host_launches.insert(session_id, self.last_host_launch);
        self.launching.insert(session_id);
        self.last_host_launch
    }

    /// Ends the launch mark of [`Self::begin_host_launch`] for a failed launch.
    pub fn end_host_launch(&mut self, session_id: SessionId) {
        self.launching.remove(&session_id);
    }

    /// Ends the attach mark of [`Self::begin_lease_attach`] for an attach that failed or was
    /// abandoned.
    pub fn end_lease_attach(&mut self, session_id: SessionId) {
        self.attaching.remove(&session_id);
    }

    /// The own-address publishes standing inside the reserved local range, as `(session id, session
    /// name, address, ports)`. An absent verdict landing moves these boxes onto the `127.0.0.1`
    /// interim, because the address they name cannot be bound and every forward there fails with
    /// `EADDRNOTAVAIL`. The name rides along because the move re-registers the route. A publish
    /// whose session holds no registered name is not listed.
    #[must_use]
    pub fn own_publishes_in_reserved_range(
        &self,
    ) -> Vec<(SessionId, String, Ipv4Addr, BTreeSet<u16>)> {
        let mut publishes: Vec<_> = self
            .own_published
            .iter()
            .filter(|(_, own)| in_reserved_local_range(own.address))
            .filter_map(|(id, own)| {
                self.by_session
                    .iter()
                    .find(|(_, registration)| registration.id == *id)
                    .map(|(name, _)| (*id, name.clone(), own.address, own.ports.clone()))
            })
            .collect();
        // Oldest box first, so the sweep's re-publishes elect shared-port holders by creation
        // order, not map order.
        publishes.sort_by_key(|(id, ..)| *id);
        publishes
    }

    /// The own-address publishes standing at the `127.0.0.1` interim, the boxes a present verdict
    /// landing moves off it. The interim is never an address the box owns, so the landing moves a
    /// handed box to its own hand, never to a pool grant, and a box nobody handed an address to a
    /// grant. Each row carries the hand, so the sweep needs no second read. A stopped box keeps its
    /// name and is moved too, with its stopped marker intact.
    #[must_use]
    pub fn interim_own_publishes(&self) -> Vec<InterimPublish> {
        let mut publishes: Vec<_> = self
            .own_published
            .iter()
            .filter(|(_, own)| own.address == Ipv4Addr::LOCALHOST)
            .filter_map(|(id, own)| {
                let (name, _) = self
                    .by_session
                    .iter()
                    .find(|(_, registration)| registration.id == *id)?;
                Some(InterimPublish {
                    session: *id,
                    name: name.clone(),
                    ports: own.ports.clone(),
                    hand: self.hands.get(id).copied(),
                })
            })
            .collect();
        // Oldest box first, as in the reserved-range sweep.
        publishes.sort_by_key(|publish| publish.session);
        publishes
    }

    /// Records the loopback address a creator handed this own-address box, at every registration
    /// that finds a hand on the box's record, whatever address the publish lands at. The present
    /// landing's sweep reads it through [`Self::interim_own_publishes`]. Dropped at
    /// [`Self::unpublish_own_address`].
    pub fn record_own_hand(&mut self, session_id: SessionId, address: Ipv4Addr) {
        self.hands.insert(session_id, address);
    }

    /// Whether `session_name` is still registered to `session_id`. A present landing's publish
    /// re-checks this under the write lock before it re-registers the name, so a box that died
    /// inside the landing's window does not re-claim a name the next box took. Gated by id, as
    /// [`Self::withdraw_own_name`] is.
    #[must_use]
    pub fn name_held_by(&self, session_id: SessionId, session_name: &str) -> bool {
        self.by_session
            .get(session_name)
            .is_some_and(|registration| registration.id == session_id)
    }

    /// Whether `session_name` is registered to a session other than `session_id`, the name a
    /// registration under the write lock must not publish over. A name nobody holds yet, as at a
    /// box's first finalize, is not held by another.
    #[must_use]
    pub fn name_held_by_another(&self, session_id: SessionId, session_name: &str) -> bool {
        self.by_session
            .get(session_name)
            .is_some_and(|registration| registration.id != session_id)
    }

    /// The session name whose route the box name `session_name` answers with now, when that route
    /// belongs to a session other than `session_id`: the collision a restart's resume must not
    /// overwrite. The lookup is by case-folded hostname, so it also finds a name differing only in
    /// ASCII case. Ownership is decided by `SessionId`, never by name, because two sessions can
    /// share one registry name (two unnamed sessions whose project directories share a basename).
    #[must_use]
    pub fn hostname_held_by_another(
        &self,
        session_id: SessionId,
        session_name: &str,
    ) -> Option<String> {
        let owner = self
            .by_host
            .get(&Hostname::for_ptask(session_name))?
            .session()
            .to_owned();
        self.by_session
            .get(&owner)
            .filter(|registration| registration.id != session_id)
            .map(|_| owner)
    }

    /// Reports the lease an `OwnIp` box attached with and registers the session's box name against
    /// it, so the name routes exactly when the box is reachable. On a VM host the lease is the
    /// route. On a native host the route needs the published address a creator handed, and with
    /// none nothing registers (`None`). The lease is kept by `session_id`, so a rename re-registers
    /// against it until [`Self::forget_own_address`]. Reporting also joins the lease onto the
    /// caller facts ([`Self::by_lease`]). The applied external→internal map is the route's declared
    /// set.
    pub fn report_own_address(
        &mut self,
        session_id: SessionId,
        session_name: &str,
        lease: Ipv4Addr,
        ports: BTreeMap<u16, u16>,
    ) -> Option<Hostname> {
        // A re-attach takes a new lease, and the old one must not name a session that no longer
        // holds it.
        if let Some(old) = self.own.get(&session_id) {
            self.by_lease.remove(&old.lease);
        }
        let own = OwnAddress {
            lease,
            ports: ports.clone(),
        };
        self.by_lease.insert(lease, session_id);
        self.attaching.remove(&session_id);
        // Recorded before the route is derived, because `own_route` reads the lease from this map,
        // and the first report is when a VM host's route turns from the published address onto the
        // lease. On a native host with no handed address `own_route` returns `None` and the name
        // stays absent.
        self.own.insert(session_id, own);
        self.own_route(session_id, session_name, declared_keys(&ports))
            .map(|route| self.register(session_id, session_name, route))
    }

    /// Drops an ended session's lease fact and its caller fact, so a later session reusing the
    /// stable id or name cannot route at a dead address and its address cannot name a gone caller.
    /// [`Self::deregister`] does not call it, because a rename withdraws and re-registers against
    /// the same lease.
    pub fn forget_own_address(&mut self, session_id: SessionId) {
        if let Some(own) = self.own.remove(&session_id) {
            self.by_lease.remove(&own.lease);
        }
        self.callers.remove(&session_id);
        self.host_net.remove(&session_id);
        self.attaching.remove(&session_id);
        self.launching.remove(&session_id);
        self.host_launches.remove(&session_id);
        self.stopped.remove(&session_id);
    }

    /// Publishes an `OwnIp` box's ingress declaration at `address`, the host loopback address a
    /// creator handed the box, with the external ports its declaration names, never translated.
    /// Recorded by stable id from finalize until destroy, so the name answers with no client
    /// attached and the box keeps its address across a rename or re-attach. The daemon never calls
    /// this with an address of its own choosing.
    ///
    /// Two boxes handed one address collide on every port both name. The collision is reported,
    /// never fixed by translating a port: one warn line per collision, and the list returned for
    /// the session-start report.
    ///
    /// Each shared port has one holder (`own_holders`). A box publishing a port nobody holds takes
    /// it. A box publishing a port another box holds yields it ([`Self::shared_port_collisions`]),
    /// so its attach skips the forward instead of failing on a bind the forwarder refuses. A holder
    /// that has bound the port's forward is never displaced by a publish. One that has not gives
    /// the port back to a box whose record says it bound it before a daemon restart
    /// ([`Self::restore_bound_ports`]), and to no other. A publish that moves the box off an
    /// address or drops a port hands each port it held there to the box created earliest among
    /// those still publishing it, a running box first ([`Self::hand_over`]).
    pub fn publish_own_address(
        &mut self,
        session_id: SessionId,
        session_name: &str,
        address: Ipv4Addr,
        ports: BTreeSet<u16>,
    ) -> Vec<SharedPortCollision> {
        let previous = self.own_published.insert(
            session_id,
            OwnPublished {
                address,
                ports: ports.clone(),
            },
        );
        if let Some(previous) = previous {
            let vacated = previous
                .ports
                .into_iter()
                .filter(|port| previous.address != address || !ports.contains(port));
            // The hand-overs are logged here and not returned: the new holder is elected now, and
            // its forward is bound by the receiver ([`Self::notify_hand_overs`]) or at the box's
            // next attach.
            for hand_over in self.hand_over(session_id, previous.address, vacated) {
                tracing::info!(
                    session_id = %hand_over.holder,
                    address = %hand_over.address,
                    port = hand_over.port,
                    from = %session_id,
                    action = "shared-address-port-hand-over",
                    "a shared-address port passes to the earliest-created box still publishing it"
                );
            }
        }
        let mut collisions = Vec::new();
        for port in ports {
            let key = (address, port);
            let mut holder = *self.own_holders.entry(key).or_insert(session_id);
            // A restart rebuilds this table in the order the boxes publish again, not the order
            // that decided the holder. The box that bound the port before the restart takes it
            // back from one that bound nothing, so no serving forward moves.
            if holder != session_id
                && self.has_bound(session_id, key)
                && !self.has_bound(holder, key)
            {
                tracing::info!(
                    session_id = %session_id,
                    address = %address,
                    port,
                    from = %holder,
                    action = "shared-address-port-reclaim",
                    "a shared-address port returns to the box that bound it before the daemon restarted"
                );
                self.own_holders.insert(key, session_id);
                holder = session_id;
            }
            if holder != session_id {
                collisions.push(SharedPortCollision {
                    port,
                    other: self.own_holder_name(holder),
                });
            }
        }
        for collision in &collisions {
            tracing::warn!(
                session_id = %session_id,
                session_name,
                address = %address,
                port = collision.port,
                other = %collision.other,
                action = "shared-address-port-collision",
                "two boxes publish one port at a shared loopback address"
            );
        }
        collisions
    }

    /// The ports a box yields at its shared address, each with the box that holds it now. Read from
    /// the holder table, so a box that yielded to a holder since destroyed or moved names the box
    /// that took over, or nothing once it holds the port itself. The attach path skips these
    /// forwards, and the session reports them.
    #[must_use]
    pub fn shared_port_collisions(&self, session_id: SessionId) -> Vec<SharedPortCollision> {
        self.own_published
            .get(&session_id)
            .map(|own| {
                own.ports
                    .iter()
                    .filter_map(|port| {
                        let holder = *self.own_holders.get(&(own.address, *port))?;
                        (holder != session_id).then(|| SharedPortCollision {
                            port: *port,
                            other: self.own_holder_name(holder),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The box that holds `port` at `address`, declared or dynamic, with its registered session
    /// name, or its stable id when nothing answers for it.
    #[must_use]
    pub fn own_port_holder(&self, address: Ipv4Addr, port: u16) -> Option<(SessionId, String)> {
        let holder = *self.own_holders.get(&(address, port))?;
        let name = self
            .by_session
            .iter()
            .find(|(_, registration)| registration.id == holder)
            .map_or_else(|| holder.to_string(), |(name, _)| name.clone());
        Some((holder, name))
    }

    /// The first declared port another box already holds where this box publishes at the shared
    /// `127.0.0.1` fallback, with the holder's box name. Nobody chose to share the fallback, so
    /// activation refuses such a port instead of yielding it. A box at any other address gets
    /// `None`, because a host-address box sharing its node's address keeps the shared-address rule
    /// and yields. The registry does not know the range verdict, so finalize asks
    /// [`LoopbackLeaseBook::range_verdict`] whether the box stays at the fallback before it
    /// refuses.
    #[must_use]
    pub fn fallback_port_refusal(&self, session_id: SessionId) -> Option<(u16, String)> {
        let own = self.own_published.get(&session_id)?;
        if own.address != Ipv4Addr::LOCALHOST {
            return None;
        }
        own.ports.iter().find_map(|&port| {
            let (holder, name) = self.own_port_holder(own.address, port)?;
            (holder != session_id).then_some((port, name))
        })
    }

    /// Elects the next holder of each of `ports` at `address` that `leaving` held and no longer
    /// publishes there: the lowest [`SessionId`] among the boxes still publishing the port, which
    /// is the box created earliest, or nobody when none is left. A box whose host is running is
    /// elected before one whose host is stopped, because a stopped box binds nothing and the port
    /// would go unserved. The election is not re-run when a box stops or starts. A port `leaving`
    /// only yielded is untouched. Called after `leaving`'s publish is removed or replaced.
    fn hand_over(
        &mut self,
        leaving: SessionId,
        address: Ipv4Addr,
        ports: impl IntoIterator<Item = u16>,
    ) -> Vec<PortHandOver> {
        let mut hand_overs = Vec::new();
        for port in ports {
            if let Some(bound) = self.own_bound.get_mut(&leaving) {
                bound.remove(&SocketAddrV4::new(address, port));
            }
            if self.own_holders.get(&(address, port)) != Some(&leaving) {
                continue;
            }
            let next = self
                .own_published
                .iter()
                .filter(|(_, own)| own.address == address && own.ports.contains(&port))
                .map(|(id, _)| *id)
                .min_by_key(|id| (self.stopped.contains(id), *id));
            match next {
                Some(holder) => {
                    self.own_holders.insert((address, port), holder);
                    let hand_over = PortHandOver {
                        holder,
                        address,
                        port,
                    };
                    // A gone receiver binds nothing: the hand-over stands as a change of record.
                    if let Some(sender) = &self.hand_overs {
                        let caller = crate::traced::caller_context();
                        drop(sender.send((hand_over.clone(), caller)));
                    }
                    hand_overs.push(hand_over);
                }
                None => {
                    self.own_holders.remove(&(address, port));
                }
            }
        }
        hand_overs
    }

    fn has_bound(&self, session_id: SessionId, (address, port): (Ipv4Addr, u16)) -> bool {
        self.own_bound
            .get(&session_id)
            .is_some_and(|bound| bound.contains(&SocketAddrV4::new(address, port)))
    }

    /// Marks every port `session_id` holds at its published address as bound and returns them, for
    /// the launch about to bind their forwards to record. Replaces what an earlier launch marked.
    pub fn mark_held_ports_bound(&mut self, session_id: SessionId) -> BTreeSet<SocketAddrV4> {
        let bound: BTreeSet<SocketAddrV4> = self
            .own_published
            .get(&session_id)
            .map(|own| {
                own.ports
                    .iter()
                    .filter(|port| {
                        self.own_holders.get(&(own.address, **port)) == Some(&session_id)
                    })
                    .map(|port| SocketAddrV4::new(own.address, *port))
                    .collect()
            })
            .unwrap_or_default();
        if bound.is_empty() {
            self.own_bound.remove(&session_id);
        } else {
            self.own_bound.insert(session_id, bound.clone());
        }
        bound
    }

    /// Restores the ports a box's record says its last launch bound, ahead of its first publish
    /// since the daemon started. A box that already publishes is left alone, because the registry's
    /// state is newer than its record.
    pub fn restore_bound_ports(&mut self, session_id: SessionId, bound: &BTreeSet<SocketAddrV4>) {
        if bound.is_empty() || self.own_published.contains_key(&session_id) {
            return;
        }
        self.own_bound.insert(session_id, bound.clone());
    }

    /// Records a port the listen watcher bound because the box's process listened on it, which no
    /// declaration names, as held at its published address. Declared and dynamic holders share one
    /// election: a later declared publish of the port yields to the dynamic holder, and the
    /// holder's close hands the port to the yielder ([`Self::release_dynamic_hold`]). A holder of
    /// record is never displaced.
    pub fn record_dynamic_hold(&mut self, session_id: SessionId, address: Ipv4Addr, port: u16) {
        self.own_holders
            .entry((address, port))
            .or_insert(session_id);
    }

    /// Releases a box's dynamically published port ([`Self::record_dynamic_hold`]) when the
    /// listener closed, passing it to the box created earliest among those still publishing it, a
    /// running box first ([`Self::hand_over`]). A port the box still declares keeps its record,
    /// because re-electing would churn it and hand a declared forward's port to a box that yielded
    /// it. The hand-overs are returned as data and also sent to the subscriber as they are made.
    pub fn release_dynamic_hold(
        &mut self,
        session_id: SessionId,
        address: Ipv4Addr,
        port: u16,
    ) -> Vec<PortHandOver> {
        let declared = self
            .own_published
            .get(&session_id)
            .is_some_and(|own| own.address == address && own.ports.contains(&port));
        if declared {
            return Vec::new();
        }
        self.hand_over(session_id, address, [port])
    }

    /// The name a collision report names its other box by: its registered box name, or its stable
    /// id.
    fn own_holder_name(&self, holder: SessionId) -> String {
        self.by_session
            .values()
            .find(|registration| registration.id == holder)
            .map(|registration| registration.hostname.to_string())
            .unwrap_or_else(|| holder.to_string())
    }

    /// The address a session's box publishes at, if it has one, for the session actor to keep
    /// across a rename or re-register without leasing a second address.
    #[must_use]
    pub fn published_own_address(&self, session_id: SessionId) -> Option<Ipv4Addr> {
        self.own_published.get(&session_id).map(|own| own.address)
    }

    /// The switch lease an own-address box's running PTask last reported
    /// ([`Self::report_own_address`]), the address a forward published for the box delivers to. It
    /// is per-spawn, so it is a delivery target and never a key a forward is found by.
    #[must_use]
    pub fn own_lease(&self, session_id: SessionId) -> Option<Ipv4Addr> {
        self.own.get(&session_id).map(|own| own.lease)
    }

    /// Withdraws a destroyed box's publish and returns the address it held, for the session actor
    /// to release into the allocator. The box's name is withdrawn by [`Self::deregister`]. The
    /// box's recorded hand goes with the publish, so a landing's sweep finds no hand for a box that
    /// no longer exists. Each shared port it held passes to the box created earliest among those
    /// still publishing it, a running box first ([`Self::hand_over`]), and the hand-overs are
    /// returned for the caller to bind the new holders' forwards.
    pub fn unpublish_own_address(
        &mut self,
        session_id: SessionId,
    ) -> (Option<Ipv4Addr>, Vec<PortHandOver>) {
        self.stopped.remove(&session_id);
        self.hands.remove(&session_id);
        self.own_bound.remove(&session_id);
        let own = self.own_published.remove(&session_id);
        let mut hand_overs = Vec::new();
        if let Some(own) = own.as_ref() {
            hand_overs = self.hand_over(session_id, own.address, own.ports.clone());
        }
        // The declared ports were handed over above. Dynamic holds recorded by a listen watcher
        // name no declaration, so they are swept here wherever they stand. Declared ports no
        // longer name this box, so what still names it is the dynamic set.
        let dynamic: Vec<(Ipv4Addr, u16)> = self
            .own_holders
            .iter()
            .filter(|(_, holder)| **holder == session_id)
            .map(|((address, port), _)| (*address, *port))
            .collect();
        for (address, port) in dynamic {
            hand_overs.extend(self.hand_over(session_id, address, [port]));
        }
        (own.map(|own| own.address), hand_overs)
    }

    /// Marks a box's host as running, the state every box is in from finalize, so a caller that
    /// never saw a stop changes nothing.
    pub fn mark_running(&mut self, session_id: SessionId) {
        self.launching.remove(&session_id);
        if self.stopped.remove(&session_id) {
            tracing::info!(
                session_id = %session_id,
                action = "name-answers",
                "a stopped box's name answers again"
            );
        }
    }

    /// Marks a box's host as stopped from the loop of the host that `launch` started
    /// ([`Self::begin_host_launch`]), as [`Self::mark_stopped`] does. A loop a newer launch
    /// replaced can end after that launch, so a `launch` older than the box's current one changes
    /// nothing and the box stays live for [`Self::has_unleased_callers`].
    pub fn mark_host_stopped(&mut self, session_id: SessionId, launch: u64) {
        if let Some(&current) = self.host_launches.get(&session_id)
            && launch < current
        {
            tracing::debug!(
                session_id = %session_id,
                launch,
                current,
                action = "stale-host-stop-ignored",
                "a replaced host's loop ended; its stop mark is ignored"
            );
            return;
        }
        self.mark_stopped(session_id);
    }

    /// Marks a box's host as stopped. The name stays held, so the zone never says NXDOMAIN for a
    /// stopped box, but a name it shares with the node answers NODATA, so the node's own listener
    /// at that port is not impersonated by a dead box's declaration. A box at its own address keeps
    /// answering A, because that address answers for it alone. This mark has no launch guard: a
    /// host's loop marks its stop through [`Self::mark_host_stopped`].
    pub fn mark_stopped(&mut self, session_id: SessionId) {
        // A stopped box has no attach in flight.
        self.attaching.remove(&session_id);
        self.launching.remove(&session_id);
        if self.stopped.insert(session_id) {
            tracing::info!(
                session_id = %session_id,
                action = "name-nodata-at-node-address",
                "a stopped box's shared-address name answers NODATA"
            );
        }
    }

    /// The route an `OwnIp` box's name follows: the lease on a VM host once the box holds one, and
    /// otherwise the address its declaration publishes on, so the name is held from finalize. On a
    /// native host the route targets only the published address a creator handed, because the
    /// daemon has no default to publish at. A box nobody handed an address has no route (`None`).
    /// `declared` is always a gate for an own-address box, empty when it declares no ingress. A
    /// lease route's applied map already carries it, so translation and gate stay one declaration.
    fn own_route(
        &self,
        session_id: SessionId,
        session_name: &str,
        declared: BTreeSet<u16>,
    ) -> Option<Route> {
        if self.on_switch
            && let Some(own) = self.own.get(&session_id)
        {
            return Some(Route::lease(session_name, own.lease, own.ports.clone()));
        }
        self.published_own_address(session_id)
            .map(|address| Route::loopback(session_name, address, Some(declared)))
    }

    /// Withdraws `session_name`'s box name, returning it if one was registered. Emits the
    /// `deregistered` event only when an entry is removed, so an unregistered session is a silent
    /// no-op.
    pub fn deregister(&mut self, session_name: &str) -> Option<Hostname> {
        let Registration { id, hostname } = self.by_session.remove(session_name)?;
        // Remove the host route only when it still belongs to this session. Two live sessions can
        // fold to the same hostname: names differing only in ASCII case, and two unnamed sessions
        // whose project directories' basenames fold together (`/x/App` and `/y/app`), since
        // `registry_name` falls back to the basename. The later registration owns the route, so
        // the other's deregistration must leave it.
        match self.by_host.entry(hostname.clone()) {
            Entry::Occupied(entry) if entry.get().session() == session_name => {
                let route = entry.remove();
                tracing::info!(
                    session_id = %id,
                    session_name,
                    hostname = %hostname,
                    ip = %route.address(),
                    action = "deregistered",
                    "deregistered PTask hostname"
                );
            }
            Entry::Occupied(entry) => {
                tracing::warn!(
                    session_id = %id,
                    session_name,
                    hostname = %hostname,
                    owner = entry.get().session(),
                    action = "deregister-kept-route",
                    "hostname route belongs to another session; leaving it in place"
                );
            }
            Entry::Vacant(_) => {
                tracing::warn!(
                    session_id = %id,
                    session_name,
                    hostname = %hostname,
                    action = "deregister-missing-route",
                    "hostname route already absent at deregistration"
                );
            }
        }
        Some(hostname)
    }

    /// Withdraws `session_name`'s box name only if it is still this session's own registration,
    /// undoing the name finalize registered after a failed attach, so a name that says "reachable
    /// here" is never left over ports that are not. Gated by id, because the name is reusable, and
    /// a rename that re-registered or a later session that took the name must not lose its
    /// registration to this session's failure.
    pub fn withdraw_own_name(&mut self, session_id: SessionId, session_name: &str) {
        let ours = self
            .by_session
            .get(session_name)
            .is_some_and(|registration| registration.id == session_id);
        if !ours {
            return;
        }
        let _ = self.deregister(session_name);
    }

    /// Resolves a `Host:` header to the route a host-side proxy forwards the request on, or `None`
    /// if no live PTask owns that name. The deprecated three-label form
    /// `<name>.<host-id>.min.internal` resolves to the same entry as `<name>.min.internal`, with
    /// one info line per deprecated request, routed or not. The optional `:port` suffix is ignored
    /// and matching is case-insensitive.
    #[must_use]
    pub fn resolve(&self, host_header: &str) -> Option<Route> {
        let host = host_component(host_header).to_ascii_lowercase();
        let mut route = self.by_host.get(&Hostname(host.clone())).cloned();
        if route.is_none()
            && let Some(two_label) = self.legacy_two_label(&host)
        {
            tracing::info!(
                component = "dns-proxy",
                host,
                two_label,
                "deprecated three-label hostname; use the two-label form"
            );
            route = self.by_host.get(&Hostname(two_label)).cloned();
        }
        // A box stopped on the node's shared address keeps its name held, but nothing may be
        // forwarded there, because the node's own listener at that port would answer for the dead
        // box. Mirrors `zone_answer`.
        route
            .filter(|route| !self.stopped_on_shared_address(route))
            .map(|route| {
                let runtime = self.runtime_published(&route);
                route.with_runtime(runtime)
            })
    }

    /// The ports `route`'s box published at runtime, read from its live relay gate: the ports a
    /// `min net expose` decided `allow` and the ports a listener published. Read at resolve time,
    /// so a publish is reachable through the proxy from the moment its gate admits it and refused
    /// from the moment the gate drops it, with no second copy to keep in step. Empty for a
    /// host-address route, a box that has reported no lease, and a box whose relay is gone.
    fn runtime_published(&self, route: &Route) -> BTreeSet<u16> {
        if route.declared_ports().is_none() {
            return BTreeSet::new();
        }
        self.by_session
            .get(route.session())
            .and_then(|registration| self.own.get(&registration.id))
            .and_then(|own| super::switch::live_gate(own.lease))
            .map(|gate| gate.runtime_published_tcp())
            .unwrap_or_default()
    }

    /// Whether `route`'s box is stopped while publishing on the node's shared address, where
    /// neither the zone nor the proxy may point a client at the node.
    fn stopped_on_shared_address(&self, route: &Route) -> bool {
        let Some(id) = self
            .by_session
            .get(route.session())
            .map(|registration| registration.id)
        else {
            return false;
        };
        if !self.stopped.contains(&id) {
            return false;
        }
        let address = self
            .own_published
            .get(&id)
            .map_or_else(|| route.address(), |own| own.address);
        address == self.node
    }

    /// The two-label name a deprecated three-label one maps to, when `host` is of the
    /// `<name>.<host-id>.min.internal` form. The `<host-id>` label must be one of this registry's
    /// own, because a dotted session name (`my.app`) renders `my.app.<host-id>.min.internal`, and a
    /// suffix match alone would strip the wrong label. Exact lookups win, so a live dotted name
    /// routes to itself and falls back to the legacy reading only once it is withdrawn.
    fn legacy_two_label(&self, host: &str) -> Option<String> {
        self.host_ids
            .iter()
            .find_map(|id| {
                let legacy_suffix = format!(".{id}.{HOSTNAME_SUFFIX}");
                host.strip_suffix(&legacy_suffix)
                    .filter(|name| !name.is_empty())
            })
            .map(|name| format!("{name}.{HOSTNAME_SUFFIX}"))
    }

    /// The A answer a live route's name carries in the box zone, with the per-box state applied.
    /// The address is the one the box's declaration publishes at, gate-checked as a route's own
    /// address is.
    ///
    /// A box stopped on a shared address answers `None`, so the zone says NODATA and the node's own
    /// listener at that port does not answer for a dead box. A box on its own address keeps
    /// answering A.
    ///
    /// On a VM node (`on_switch`) a host-address box answers `None`, because the VM host answers
    /// its name with the node's address while the box runs.
    fn zone_answer(&self, route: &Route, node: &[Ipv4Addr]) -> Option<Ipv4Addr> {
        let Some(id) = self
            .by_session
            .get(route.session())
            .map(|registration| registration.id)
        else {
            return route.zone_address(node);
        };
        if self.on_switch && self.host_net.contains(&id) {
            return None;
        }
        let address = self
            .own_published
            .get(&id)
            .map(|own| is_host_answerable(own.address, node).then_some(own.address))
            .unwrap_or_else(|| route.zone_address(node));
        if self.stopped.contains(&id) && address.is_some_and(|a| a == self.node) {
            return None;
        }
        address
    }

    /// What the box zone holds for a full zone name (`<name>.min.internal` or its deprecated
    /// three-label form), as [`ZoneEntry`] documents. The lookup is the one [`Self::resolve`]
    /// routes by, so a name answers exactly while it routes. `node` is as for
    /// [`is_host_answerable`].
    #[must_use]
    pub fn zone_entry(&self, host: &str, node: &[Ipv4Addr]) -> ZoneEntry {
        let host = host.to_ascii_lowercase();
        let entry = |route: &Route| ZoneEntry::Held {
            owner: route.session().to_string(),
            address: self.zone_answer(route, node),
        };
        match self.by_host.get(&Hostname(host.clone())) {
            Some(route) => entry(route),
            None => self
                .legacy_two_label(&host)
                .and_then(|two_label| self.by_host.get(&Hostname(two_label)))
                .map_or(ZoneEntry::Absent, entry),
        }
    }

    /// Every live name in the zone as a [`ZoneRow`], in name order, for the daemon's state dump.
    /// The address is the A answer a host-OS lookup gets, or `None` when the name is held at an
    /// address the host may not be told, or at a shared address by a stopped box. `node` is as for
    /// [`is_host_answerable`].
    #[must_use]
    pub fn zone_table(&self, node: &[Ipv4Addr]) -> Vec<ZoneRow> {
        let mut rows: Vec<ZoneRow> = self
            .by_host
            .iter()
            .map(|(name, route)| ZoneRow {
                name: name.as_str().to_string(),
                owner: route.session().to_string(),
                address: self.zone_answer(route, node),
            })
            .collect();
        rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        rows
    }

    /// The zone table with the generation it stands at. The generation advances by one when the
    /// table differs from the last observed, and a publish carries the generation it read, so its
    /// ack says how far the installed answerer has caught up.
    pub fn observe_zone(&mut self) -> (u64, Vec<ZoneRow>) {
        let table = self.zone_table(&[]);
        let track = &mut self.zone_track;
        if table != track.observed {
            track.generation += 1;
            track.observed.clone_from(&table);
        }
        (track.generation, table)
    }

    /// A waiter for the installed answerer to acknowledge the table as it stands now. Take it under
    /// the same write lock as the change it waits for. An unacknowledged generation wakes the held
    /// publish to send at once.
    pub fn zone_change_waiter(&mut self) -> ZoneChangeWaiter {
        let (generation, _) = self.observe_zone();
        let track = &self.zone_track;
        if generation > track.acks.borrow().acknowledged {
            track.changed.notify_one();
        }
        ZoneChangeWaiter {
            generation,
            acks: track.acks.subscribe(),
        }
    }

    /// The publish's handle on the acknowledgement state.
    #[must_use]
    pub fn zone_publish_track(&self) -> ZonePublishTrack {
        ZonePublishTrack {
            acks: std::sync::Arc::clone(&self.zone_track.acks),
            changed: std::sync::Arc::clone(&self.zone_track.changed),
        }
    }
}

/// Extracts the host of a `Host:` header, stripping an optional `:port` suffix. Handles the
/// bracketed IPv6 literal form (`[::1]:8080`), where the port follows the closing bracket, so a
/// split on the first colon does not truncate `[::1]` to `[`. Shared with [`super::proxy`].
pub(crate) fn host_component(host_header: &str) -> &str {
    if host_header.starts_with('[') {
        host_header
            .find(']')
            .map_or(host_header, |close| &host_header[..=close])
    } else {
        host_header.split(':').next().unwrap_or(host_header)
    }
}

// This record arbitrates only the daemons that share one state root. A second root on the same
// host, such as a microVM guest's own, keeps a second record the first cannot read, so grants
// across roots can collide. [`LoopbackLeaseBook::unrecorded_publishes`] reports every
// reserved-range address a live publish holds that this record does not name, at daemon start and
// at every session start.

/// The lease record's file name under the state root every daemon instance on this host shares.
#[cfg(target_os = "linux")]
const LEASE_RECORD_FILE: &str = "loopback-leases.json";

/// The lock file serializing every read-modify-write of the lease record, so two daemons asking at
/// once hand out different addresses. An advisory lock held for one read-modify-write, never across
/// an await.
#[cfg(target_os = "linux")]
const LEASE_LOCK_FILE: &str = "loopback-leases.lock";

/// Who a granted address belongs to: the namespace the answerer budgets one address per, a box or
/// the node, never a daemon.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseNamespace {
    /// One box, by the session's stable id. Unique across every daemon instance on the host and
    /// stable across daemon restarts, unlike the session's name, which a user may reuse.
    Box { session: SessionId },
    /// The node itself: the one address its host-address boxes answer at and publish on. A native
    /// node owns the host loopback and asks for nothing. A VM node holds one for its lifetime,
    /// re-answered to every daemon the node restarts and never swept, because the node's identity
    /// does not change with its daemon. The node is keyed by its state root, so two co-resident VMs
    /// hold two grants in two records.
    Node,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
struct LeaseEntry {
    namespace: LeaseNamespace,
    address: Ipv4Addr,
    /// The grant's stamp in Unix seconds, which [`LoopbackLeaseBook::release_dead_boxes`] guards
    /// the start sweep with, so a grant another daemon made while this one was starting is never
    /// read as dead. A record without the field reads as stamped at the epoch, older than every
    /// running daemon, so liveness alone decides it.
    #[serde(default)]
    granted_at: u64,
}

/// What asking the answerer for an address comes back with.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackGrant {
    /// The address the namespace holds, newly granted or already recorded.
    Granted(Ipv4Addr),
    /// Every address the answerer may grant on this host is held.
    PoolSpent,
    /// The range verdict has not landed, so nothing is granted. A namespace the
    /// record already names gets this too, and its recorded line is kept for
    /// the re-ask after the verdict lands.
    RangePending,
    /// The reserved local range is not bindable on this host, so none of its addresses is granted.
    RangeAbsent,
    /// The record could not be read or written. Grants are withheld, because a
    /// guess could hand out an address another namespace holds.
    RecordUnavailable,
}

#[cfg(target_os = "linux")]
impl LoopbackGrant {
    /// The address a box publishes at: the granted one, or `127.0.0.1` while
    /// the range verdict is pending or absent. `None` for a spent pool or an
    /// unreadable record, which are faults and are never substituted.
    #[must_use]
    pub fn publishable_address(self) -> Option<Ipv4Addr> {
        match self {
            LoopbackGrant::Granted(address) => Some(address),
            LoopbackGrant::RangePending | LoopbackGrant::RangeAbsent => Some(Ipv4Addr::LOCALHOST),
            LoopbackGrant::PoolSpent | LoopbackGrant::RecordUnavailable => None,
        }
    }
}

/// The verdict of the bind probe over the reserved local range, as it stands now.
/// A daemon inside a microVM cannot measure the host's loopback until the
/// forwarder-conducted walk lands, so its book opens `Pending`.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeVerdict {
    /// The probe is still running. No address is granted, recorded or not.
    Pending,
    Present,
    /// The range does not bind, so no address from it is granted, recorded or not.
    Absent,
}

#[cfg(target_os = "linux")]
impl RangeVerdict {
    fn key(self) -> u8 {
        match self {
            RangeVerdict::Pending => 0,
            RangeVerdict::Present => 1,
            RangeVerdict::Absent => 2,
        }
    }

    /// Unknown values read as `Pending`, which grants nothing, so a corrupt value fails safe.
    fn from_key(key: u8) -> Self {
        match key {
            1 => RangeVerdict::Present,
            2 => RangeVerdict::Absent,
            _ => RangeVerdict::Pending,
        }
    }
}

/// The answerer's channel for granting and releasing loopback addresses: one
/// record per state root, guarded by its own lock file. Every method is a
/// synchronous read-modify-write under the lock. A record that cannot be parsed
/// withholds grants ([`LoopbackGrant::RecordUnavailable`]) and a missing one
/// reads as empty. It arbitrates only between daemons sharing one state root.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LoopbackLeaseBook {
    record: camino::Utf8PathBuf,
    staging: camino::Utf8PathBuf,
    /// Read-only, because `flock` needs no write access and a write-open
    /// descriptor on the state volume at unmount defeats the journal's
    /// clean-replay check and wedges the volume read-only on the next boot.
    /// An `Option` so [`LoopbackLeaseBook::close`] can drop it at shutdown.
    /// The `Mutex` is needed because `fd_lock`'s `write` takes `&mut`.
    lock: std::sync::Mutex<Option<fd_lock::RwLock<std::fs::File>>>,
    /// The current range verdict, read by the synchronous paths.
    verdict: std::sync::atomic::AtomicU8,
    /// Wakes waiters in [`LoopbackLeaseBook::await_vouch_for`] when the verdict
    /// lands. Always set together with `verdict`.
    verdict_landing: tokio::sync::watch::Sender<RangeVerdict>,
    /// When the book opened. [`Self::hand_verdict_deadline`] counts from it.
    opened_at: std::time::Instant,
    /// The verdict deadline in milliseconds after `opened_at`, shared by every
    /// waiter in [`LoopbackLeaseBook::await_vouch_for`] so they return together.
    /// Atomic because the wait is async and a test moves it.
    hand_verdict_deadline: std::sync::atomic::AtomicU64,
}

/// How long after the book opens a finalize holding an unvouched hand waits
/// for the range verdict. One deadline for the whole daemon, so waits never add up.
#[cfg(target_os = "linux")]
pub(crate) const HAND_VERDICT_WAIT: Duration = Duration::from_secs(5);

#[cfg(target_os = "linux")]
impl LoopbackLeaseBook {
    /// Opens this host's book under `state_root`, binding its lock file.
    /// `verdict` is the range verdict known at open, `Pending` if the probe has
    /// not answered.
    ///
    /// # Errors
    ///
    /// Returns the failure to create or open the lock file.
    pub fn open(state_root: &paths::DaemonAbsPath, verdict: RangeVerdict) -> std::io::Result<Self> {
        let record = state_root
            .sub_path_unchecked(LEASE_RECORD_FILE)
            .as_utf8_path()
            .to_path_buf();
        let staging = camino::Utf8PathBuf::from(format!("{record}.tmp"));
        let lock_path = state_root
            .sub_path_unchecked(LEASE_LOCK_FILE)
            .as_utf8_path()
            .to_path_buf();
        // The flock is taken per read-modify-write, so this only creates the
        // file. The handle the book keeps is reopened read-only, see the `lock` field.
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path.as_std_path())?;
        let lock = std::fs::File::open(lock_path.as_std_path()).map(fd_lock::RwLock::new)?;
        let (verdict_landing, _) = tokio::sync::watch::channel(verdict);
        Ok(Self {
            record,
            staging,
            lock: std::sync::Mutex::new(Some(lock)),
            verdict: std::sync::atomic::AtomicU8::new(verdict.key()),
            verdict_landing,
            opened_at: std::time::Instant::now(),
            hand_verdict_deadline: std::sync::atomic::AtomicU64::new(
                HAND_VERDICT_WAIT.as_millis() as u64
            ),
        })
    }

    /// Drops the lock-file handle so shutdown leaves no descriptor the book
    /// holds open on the state volume. Afterwards grants are withheld and
    /// releases, sweeps and collision reports return nothing. Closing twice is a no-op.
    pub fn close(&self) {
        drop(self.lock.lock().ok().and_then(|mut held| held.take()));
    }

    fn verdict(&self) -> RangeVerdict {
        RangeVerdict::from_key(self.verdict.load(std::sync::atomic::Ordering::Acquire))
    }

    /// The verdict for callers outside the book. Under `Pending`, a box at the
    /// `127.0.0.1` fallback moves to its hand when the verdict lands present,
    /// so a port collision there is not lasting.
    #[must_use]
    pub fn range_verdict(&self) -> RangeVerdict {
        self.verdict()
    }

    /// Applies the probe's verdict when the book opened before it could answer,
    /// and wakes waiters. No grant is made or taken back.
    pub fn set_range_verdict(&self, verdict: RangeVerdict) {
        self.verdict
            .store(verdict.key(), std::sync::atomic::Ordering::Release);
        // `send_replace` stores the value even with no receiver subscribed, so a
        // registration that subscribes after the landing still reads it. `send` would drop it.
        self.verdict_landing.send_replace(verdict);
    }

    /// Waits without a bound for the verdict to leave `Pending` and returns it.
    /// Returns `Pending` if the book is dropped first.
    pub async fn await_landing(&self) -> RangeVerdict {
        let mut landing = self.verdict_landing.subscribe();
        loop {
            let verdict = *landing.borrow_and_update();
            if verdict != RangeVerdict::Pending {
                return verdict;
            }
            if landing.changed().await.is_err() {
                return RangeVerdict::Pending;
            }
        }
    }

    fn hand_verdict_deadline(&self) -> std::time::Instant {
        self.opened_at
            + std::time::Duration::from_millis(
                self.hand_verdict_deadline
                    .load(std::sync::atomic::Ordering::Acquire),
            )
    }

    /// Waits for the verdict to vouch for `address`, bounded by the daemon's one
    /// verdict deadline. `Present` vouches, `Absent` does not, and an address
    /// outside the range needs no verdict. Only `Pending` waits, and a verdict
    /// still pending at the deadline counts as not vouched.
    pub async fn await_vouch_for(&self, address: Ipv4Addr) -> bool {
        if !in_reserved_local_range(address) {
            return true;
        }
        let deadline = tokio::time::Instant::from_std(self.hand_verdict_deadline());
        let mut landing = self.verdict_landing.subscribe();
        loop {
            match *landing.borrow_and_update() {
                RangeVerdict::Present => return true,
                RangeVerdict::Absent => return false,
                RangeVerdict::Pending => {}
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            if tokio::time::timeout_at(deadline, landing.changed())
                .await
                .is_err()
            {
                return false;
            }
        }
    }

    #[cfg(test)]
    pub fn reset_hand_verdict_deadline(&self, millis: u64) {
        let from_open = self.opened_at.elapsed().as_millis() as u64;
        self.hand_verdict_deadline
            .store(from_open + millis, std::sync::atomic::Ordering::Release);
    }

    /// The number of registrations waiting in [`Self::await_vouch_for`].
    #[cfg(test)]
    pub fn verdict_waiters(&self) -> usize {
        self.verdict_landing.receiver_count()
    }

    /// Whether `address` may be published as a box's own. An address outside the
    /// reserved range needs no vouching. One inside it is vouched for only by a
    /// landed `Present` verdict, because the VM host daemon hands range addresses
    /// without measuring the host's loopback, and a bind there can fail with
    /// `EADDRNOTAVAIL` on a stock macOS host.
    #[must_use]
    pub fn vouches_for(&self, address: Ipv4Addr) -> bool {
        !in_reserved_local_range(address) || self.verdict() == RangeVerdict::Present
    }

    /// Grants `namespace` an address from the host's pool, or answers with the
    /// one it already holds.
    ///
    /// One read-modify-write under the record's lock. The ask is idempotent by
    /// namespace, so a rename racing a finalize gets the same address from both.
    /// Only a `Present` verdict reaches the record. `Absent` and `Pending` answer
    /// first, even for a recorded namespace, because nothing has measured this
    /// daemon's surface, and they leave the record as it is.
    pub fn grant(&self, namespace: LeaseNamespace) -> LoopbackGrant {
        match self.verdict() {
            RangeVerdict::Present => {}
            RangeVerdict::Absent => return LoopbackGrant::RangeAbsent,
            RangeVerdict::Pending => return LoopbackGrant::RangePending,
        }
        let Ok(mut held) = self.lock.lock() else {
            return LoopbackGrant::RecordUnavailable;
        };
        let Some(lock) = held.as_mut() else {
            // The book was closed for shutdown: nothing more is granted.
            return LoopbackGrant::RecordUnavailable;
        };
        let Ok(_flock) = lock.write() else {
            return LoopbackGrant::RecordUnavailable;
        };
        let Ok(mut entries) = self.read() else {
            return LoopbackGrant::RecordUnavailable;
        };
        if let Some(address) = entry_address(&entries, namespace) {
            // A stale or hand-edited record can map two namespaces to one address.
            // Refusing would strand the resumed box, so the grant stands and the
            // duplicate is warned about.
            if let Some(other) = namespace_holding(&entries, address, namespace) {
                tracing::warn!(
                    namespace = ?namespace,
                    other_namespace = ?other,
                    ip = %address,
                    action = "loopback-grant-collision",
                    "a recorded namespace shares its address with another namespace; \
                     granting rather than stranding it",
                );
            }
            return LoopbackGrant::Granted(address);
        }
        // `restore` ignores addresses outside the pool, so a bad record can only
        // narrow what a grant may take.
        let mut owned = LoopbackAllocator::restore(entries.iter().map(|entry| entry.address));
        let Some(address) = owned.lease() else {
            return LoopbackGrant::PoolSpent;
        };
        entries.push(LeaseEntry {
            namespace,
            address,
            granted_at: unix_now_secs(),
        });
        // A failed write leaves the address unrecorded, so the caller must not
        // publish it.
        if self.write(&entries).is_err() {
            return LoopbackGrant::RecordUnavailable;
        }
        LoopbackGrant::Granted(address)
    }

    /// Returns the address `namespace` holds to the pool and reports it. `None`
    /// if nothing is recorded or the record cannot be read, because rewriting
    /// blind could free an address another namespace now holds.
    #[must_use]
    pub fn release(&self, namespace: LeaseNamespace) -> Option<Ipv4Addr> {
        let Ok(mut held) = self.lock.lock() else {
            return None;
        };
        let lock = held.as_mut()?;
        let _flock = lock.write().ok()?;
        let mut entries = self.read().ok()?;
        let index = entries
            .iter()
            .position(|entry| entry.namespace == namespace)?;
        let address = entries.remove(index).address;
        self.write(&entries).ok()?;
        Some(address)
    }

    /// Frees the grant of every box whose session is gone from `live` and
    /// returns the freed addresses. Nothing is swept if the record cannot be
    /// read or written.
    ///
    /// A box destroyed while no daemon ran would otherwise keep its address,
    /// and a host that cycles boxes would run the pool down. `live` is the
    /// session store's set of ids, which every daemon on the host shares as
    /// it shares this record.
    ///
    /// `daemon_start` is the start time in Unix seconds. A line stamped at or
    /// after it may belong to a session another daemon granted while this one
    /// was starting, which `live` could not have seen, so it is kept. A line with
    /// no stamp reads as the epoch and is decided by `live`.
    #[must_use]
    pub fn release_dead_boxes(
        &self,
        live: &BTreeSet<SessionId>,
        daemon_start: u64,
    ) -> Vec<Ipv4Addr> {
        let Ok(mut held) = self.lock.lock() else {
            return Vec::new();
        };
        let Some(lock) = held.as_mut() else {
            return Vec::new();
        };
        let Ok(_flock) = lock.write() else {
            return Vec::new();
        };
        let mut entries = match self.read() {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(
                    record = %self.record,
                    error = %error,
                    "the answerer's lease record could not be read at start; grants are withheld",
                );
                return Vec::new();
            }
        };
        let before = entries.len();
        let freed: Vec<Ipv4Addr> = entries
            .iter()
            .filter(|entry| match entry.namespace {
                // The node's grant lasts for the node's lifetime and is never swept.
                LeaseNamespace::Node => false,
                LeaseNamespace::Box { session } => {
                    !live.contains(&session) && entry.granted_at < daemon_start
                }
            })
            .map(|entry| entry.address)
            .collect();
        entries.retain(|entry| match entry.namespace {
            LeaseNamespace::Node => true,
            LeaseNamespace::Box { session } => {
                live.contains(&session) || entry.granted_at >= daemon_start
            }
        });
        if entries.len() == before || self.write(&entries).is_err() {
            // Nothing swept, or the write failed: the record stands and the next start sweeps again.
            return Vec::new();
        }
        freed
    }

    /// The reserved-range addresses a live publish holds on this host that this
    /// record does not name.
    ///
    /// A box's gvproxy holds a listener at `address:port` for every published
    /// port, and the kernel's socket table is the one list global to the host
    /// whatever record granted each bind. Two state roots keep two records and
    /// can grant the same address, and `EADDRINUSE` never reports it because the
    /// collision is on the address, not a port. A grant writes its line before
    /// the box publishes, so a listener on an unnamed address is never this
    /// record's own grant in flight. The lock is held across the socket-table
    /// read, so a peer that grants and publishes between two reads is not
    /// reported as a collision. In a microVM guest the table is the
    /// guest's own, so this returns empty. It also returns empty when the book
    /// is closed or the record cannot be read.
    #[must_use]
    pub fn unrecorded_publishes(&self) -> Vec<Ipv4Addr> {
        let Ok(mut held) = self.lock.lock() else {
            return Vec::new();
        };
        let Some(lock) = held.as_mut() else {
            return Vec::new();
        };
        let Ok(_flock) = lock.write() else {
            return Vec::new();
        };
        let Ok(entries) = self.read() else {
            return Vec::new();
        };
        let recorded: BTreeSet<Ipv4Addr> = entries.iter().map(|entry| entry.address).collect();
        listening_reserved_range_addresses()
            .filter(|address| !recorded.contains(address))
            .collect()
    }

    /// Reads the record. A missing file is a host's first boot and reads as
    /// empty, and anything unparsable is an error.
    fn read(&self) -> std::io::Result<Vec<LeaseEntry>> {
        match std::fs::read(&self.record) {
            Ok(bytes) => {
                // Whitespace-only counts as empty, not as a parse failure.
                if bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
                    return Ok(Vec::new());
                }
                serde_json_lenient::from_slice(&bytes).map_err(std::io::Error::other)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    /// Writes the record to the staging file and renames it, so a crash
    /// mid-write leaves the last complete record.
    fn write(&self, entries: &[LeaseEntry]) -> std::io::Result<()> {
        let file = std::fs::File::create(&self.staging)?;
        serde_json_lenient::to_writer(&file, &entries)?;
        file.sync_all()?;
        drop(file);
        #[cfg(target_os = "linux")]
        common::renameat2::renameat2_cwd(self.staging.as_std_path(), self.record.as_std_path(), 0)?;
        #[cfg(not(target_os = "linux"))]
        std::fs::rename(&self.staging, &self.record)?;
        Ok(())
    }
}

/// The address `namespace` holds in the record, if any.
#[cfg(target_os = "linux")]
fn entry_address(entries: &[LeaseEntry], namespace: LeaseNamespace) -> Option<Ipv4Addr> {
    entries
        .iter()
        .find(|entry| entry.namespace == namespace)
        .map(|entry| entry.address)
}

/// The first namespace other than `exclude` that holds `address` in the record.
#[cfg(target_os = "linux")]
fn namespace_holding(
    entries: &[LeaseEntry],
    address: Ipv4Addr,
    exclude: LeaseNamespace,
) -> Option<LeaseNamespace> {
    entries
        .iter()
        .find(|entry| entry.namespace != exclude && entry.address == address)
        .map(|entry| entry.namespace)
}

/// The warn line both collision reports emit, so a diagnostics bundle's
/// daemon-log tail reads them as one report.
#[cfg(target_os = "linux")]
pub(crate) fn warn_publish_collision(address: Ipv4Addr) {
    tracing::warn!(
        ip = %address,
        action = "loopback-publish-collision",
        "a live publish holds a reserved local address no grant in \
         this state root's record names; another state root's daemon \
         may be publishing at it",
    );
}

/// What the kernel says owns the client end of a connection to this host,
/// as [`connecting_box`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectingOwner {
    /// A process in this box's classifier leaf holds the socket, and no
    /// holder runs in another box's leaf.
    Box(SessionId),
    /// Every process that holds the socket runs in no box's leaf, as the
    /// developer's browser does.
    NoBox,
    /// The lookup found no owner: the socket is gone from the tables or
    /// held by no process (the client closed it), `/proc` hides a holder or
    /// its cgroup from this process, a holder's pid stopped holding the
    /// socket while it was read, or holders run in two boxes' leaves.
    Unknown,
    /// The peer's address is one this node does not hold, so no lookup ran.
    /// The peer is a client off the node, such as the host side of a VM's
    /// forwarded port, or an own-address box whose lease is not reported
    /// yet. The caller decides which ([`HostnameRegistry::has_unreported_lease_callers`]).
    OffNode,
}

/// The box that owns the client end of a TCP connection to this host, where
/// `peer` is the client's address and `local` the address it connected to. The
/// socket's holders come from the kernel's socket tables, and a holder belongs
/// to a box when its cgroup leaf is `boxes/<allow|deny>/<box id>`.
/// [`ConnectingOwner::Unknown`] when any step finds nothing or holders run in
/// two boxes' leaves, so a caller can refuse a connection it cannot attribute.
///
/// A peer address this node does not hold is [`ConnectingOwner::OffNode`] with
/// no lookup. A host-address box shares the node's network namespace, so it
/// always connects from an address the node holds. A client off the node, such
/// as the host side of a VM's forwarded port, is never in this node's socket
/// tables, and a lookup for it would make the proxy refuse every host request
/// while a host-address box is live.
///
/// A holder in no classifier leaf is put to its PID namespace, because a host
/// without the classifier places no box in a leaf
/// ([`crate::box_runtime::host_address_box_in_namespace`]). A holder whose
/// namespace cannot be read makes the owner unknown.
#[must_use]
pub fn connecting_box(peer: SocketAddrV4, local: SocketAddrV4) -> ConnectingOwner {
    connecting_box_with(
        peer,
        local,
        crate::box_runtime::host_address_box_in_namespace,
    )
}

/// [`connecting_box`], with the box that runs in a PID namespace named by
/// `box_in_namespace`.
pub(crate) fn connecting_box_with(
    peer: SocketAddrV4,
    local: SocketAddrV4,
    box_in_namespace: impl Fn((u64, u64)) -> Option<SessionId>,
) -> ConnectingOwner {
    if !node_holds_address(*peer.ip()) {
        return ConnectingOwner::OffNode;
    }
    #[cfg(target_os = "linux")]
    {
        let Some(inode) = client_socket_inode(peer, local) else {
            return ConnectingOwner::Unknown;
        };
        let Some(holders) = socket_holders(inode) else {
            return ConnectingOwner::Unknown;
        };
        // Read each holder's cgroup and PID namespace, then check that the
        // pid still holds the socket. A pid that exited and was reused
        // between the reads names another process's cgroup and namespace,
        // so it counts as unreadable.
        owner_of_holders(holders.into_iter().map(|pid| {
            let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
            let namespaces = crate::box_runtime::pid_namespaces_of(pid);
            if !holds_socket(pid, inode) {
                return None;
            }
            holder_box(&cgroup, namespaces.as_deref(), &box_in_namespace)
        }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (peer, local, box_in_namespace);
        ConnectingOwner::Unknown
    }
}

/// [`connecting_box`] for many pairs at once, one answer per pair in order. It
/// reads each socket table once and walks `/proc/*/fd` once, so its cost does
/// not grow with the number of pairs.
#[must_use]
pub fn connecting_boxes(pairs: &[(SocketAddrV4, SocketAddrV4)]) -> Vec<ConnectingOwner> {
    connecting_boxes_with(pairs, crate::box_runtime::host_address_box_in_namespace)
}

/// [`connecting_boxes`], with the box that runs in a PID namespace named by
/// `box_in_namespace`.
fn connecting_boxes_with(
    pairs: &[(SocketAddrV4, SocketAddrV4)],
    box_in_namespace: impl Fn((u64, u64)) -> Option<SessionId>,
) -> Vec<ConnectingOwner> {
    #[cfg(target_os = "linux")]
    {
        let on_node: Vec<bool> = pairs
            .iter()
            .map(|(peer, _)| node_holds_address(*peer.ip()))
            .collect();
        if !on_node.contains(&true) {
            return vec![ConnectingOwner::OffNode; pairs.len()];
        }
        let tables: Vec<String> = ["/proc/net/tcp", "/proc/net/tcp6"]
            .iter()
            .filter_map(|table| std::fs::read_to_string(table).ok())
            .collect();
        let inodes: Vec<Option<u64>> = pairs
            .iter()
            .zip(&on_node)
            .map(|((peer, local), on_node)| {
                if !on_node {
                    return None;
                }
                let (ours, theirs) = (socket_table_keys(*peer), socket_table_keys(*local));
                tables
                    .iter()
                    .find_map(|text| socket_row_inode(text, &ours, &theirs))
            })
            .collect();
        let wanted: BTreeSet<u64> = inodes.iter().flatten().copied().collect();
        let holders = if wanted.is_empty() {
            Some(BTreeMap::new())
        } else {
            socket_holders_of(&wanted)
        };
        on_node
            .iter()
            .zip(&inodes)
            .map(|(on_node, inode)| {
                if !on_node {
                    return ConnectingOwner::OffNode;
                }
                let (Some(inode), Some(holders)) = (inode, holders.as_ref()) else {
                    return ConnectingOwner::Unknown;
                };
                owner_of_holders(
                    holders
                        .values()
                        .filter(|holder| holder.held.contains(inode))
                        .map(|holder| {
                            let cgroup = holder
                                .cgroup
                                .as_deref()
                                .filter(|_| holder.still.contains(inode))?;
                            holder_box(cgroup, holder.namespaces.as_deref(), &box_in_namespace)
                        }),
                )
            })
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        pairs
            .iter()
            .map(|(peer, local)| connecting_box_with(*peer, *local, &box_in_namespace))
            .collect()
    }
}

#[cfg(target_os = "linux")]
struct Holder {
    held: Vec<u64>,
    /// The wanted sockets it held on a second read of its `fd` directory,
    /// after its cgroup read. A socket in `held` and not here counts as
    /// unreadable for this holder, as [`connecting_box`] checks.
    still: Vec<u64>,
    cgroup: Option<String>,
    /// Its PID namespace and each parent, innermost first, or `None` when
    /// that read failed.
    namespaces: Option<Vec<(u64, u64)>>,
}

/// The processes that hold a descriptor for any socket in `wanted`, by pid,
/// from one walk of `/proc/*/fd`. `None` when `/proc` cannot be read.
#[cfg(target_os = "linux")]
fn socket_holders_of(wanted: &BTreeSet<u64>) -> Option<BTreeMap<u32, Holder>> {
    let held_by = |pid: u32| -> Vec<u64> {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            return Vec::new();
        };
        fds.flatten()
            .filter_map(|fd| {
                let link = std::fs::read_link(fd.path()).ok()?;
                let inode = link
                    .to_str()?
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .parse::<u64>()
                    .ok()?;
                wanted.contains(&inode).then_some(inode)
            })
            .collect()
    };
    let holders = std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|entry| entry.file_name().to_string_lossy().parse::<u32>().ok())
        .filter_map(|pid| {
            let held = held_by(pid);
            if held.is_empty() {
                return None;
            }
            let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok();
            let namespaces = crate::box_runtime::pid_namespaces_of(pid);
            let still = held_by(pid);
            Some((
                pid,
                Holder {
                    held,
                    still,
                    cgroup,
                    namespaces,
                },
            ))
        })
        .collect();
    Some(holders)
}

/// Whether `ip` is an address this node holds: a loopback address, or one
/// a socket can bind to. A bind to port 0 fails with `EADDRNOTAVAIL` for an
/// address no interface holds. A host that permits non-local binds
/// (`ip_nonlocal_bind`) answers true for every address, so the caller's
/// lookup still runs and fails closed.
fn node_holds_address(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_unspecified() || std::net::UdpSocket::bind((ip, 0)).is_ok()
}

/// The kernel's socket-table spelling of an IPv4 socket address: the
/// address as one little-endian word, then the port, both in upper-case hex
/// (`0100007F:1F90` for `127.0.0.1:8080`), and the v4-mapped IPv6 spelling
/// the `tcp6` table prints for the same address.
fn socket_table_keys(addr: SocketAddrV4) -> [String; 2] {
    let word = u32::from(*addr.ip()).swap_bytes();
    let port = addr.port();
    [
        format!("{word:08X}:{port:04X}"),
        format!("0000000000000000FFFF0000{word:08X}:{port:04X}"),
    ]
}

/// The inode of the socket whose local end is `peer` and whose remote end is
/// `local`: the client end of a connection the accepting side sees from
/// `peer` to `local`.
#[cfg(target_os = "linux")]
fn client_socket_inode(peer: SocketAddrV4, local: SocketAddrV4) -> Option<u64> {
    let ours = socket_table_keys(peer);
    let theirs = socket_table_keys(local);
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(table) else {
            continue;
        };
        if let Some(inode) = socket_row_inode(&text, &ours, &theirs) {
            return Some(inode);
        }
    }
    None
}

/// The inode of the first row of one socket table whose local address is
/// one of `ours` and whose remote address is one of `theirs`. Inode `0` is
/// a socket no process holds (a time-wait row), so it is skipped.
fn socket_row_inode(table: &str, ours: &[String; 2], theirs: &[String; 2]) -> Option<u64> {
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (local, remote, inode) = (fields.get(1)?, fields.get(2)?, fields.get(9)?);
        if !ours.iter().any(|key| key == local) || !theirs.iter().any(|key| key == remote) {
            return None;
        }
        inode.parse().ok().filter(|inode| *inode != 0)
    })
}

/// Every process that holds a descriptor for the socket `inode`, in `/proc`
/// order. A socket can have several holders: a forked child keeps its
/// parent's descriptors, and a descriptor can be passed over a Unix socket.
/// `None` when `/proc` cannot be read.
#[cfg(target_os = "linux")]
fn socket_holders(inode: u64) -> Option<Vec<u32>> {
    let holders = std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|entry| entry.file_name().to_string_lossy().parse::<u32>().ok())
        .filter(|pid| holds_socket(*pid, inode))
        .collect();
    Some(holders)
}

/// Whether process `pid` holds a descriptor for the socket `inode` now.
#[cfg(target_os = "linux")]
fn holds_socket(pid: u32, inode: u64) -> bool {
    let target = format!("socket:[{inode}]");
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    fds.flatten().any(|fd| {
        std::fs::read_link(fd.path()).is_ok_and(|link| link.as_os_str() == target.as_str())
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HolderBox {
    /// The holder runs in this box's classifier leaf.
    Leaf(SessionId),
    /// The holder runs in no classifier leaf, and in the PID namespace of
    /// this running host-address box or in one nested inside it.
    Namespace(SessionId),
    /// The holder runs in no classifier leaf and in no box's PID namespace,
    /// as the developer's browser does.
    Outside,
}

/// The box a holder runs in, from its `/proc/<pid>/cgroup` and its PID
/// namespaces, innermost first. A classifier leaf names its box first. A
/// holder in no leaf is put to the first namespace `box_in_namespace` names.
/// `None` when it is in no leaf and its namespaces could not be read.
fn holder_box(
    cgroup: &str,
    namespaces: Option<&[(u64, u64)]>,
    box_in_namespace: impl Fn((u64, u64)) -> Option<SessionId>,
) -> Option<HolderBox> {
    if let Some(id) = box_in_cgroup(cgroup) {
        return Some(HolderBox::Leaf(id));
    }
    Some(
        namespaces?
            .iter()
            .find_map(|namespace| box_in_namespace(*namespace))
            .map_or(HolderBox::Outside, HolderBox::Namespace),
    )
}

/// The owner of a socket from its holders' boxes. A `None` item is a failed
/// read. A box owns the socket when any holder runs in its leaf or PID
/// namespace, whatever other holders run outside every box, so a process
/// outside the boxes cannot lift the box's gate by sharing the socket.
/// [`ConnectingOwner::Unknown`] for no holder, an unreadable holder, or holders
/// in two different boxes. [`ConnectingOwner::NoBox`] only when every holder
/// runs outside every box.
fn owner_of_holders(holders: impl IntoIterator<Item = Option<HolderBox>>) -> ConnectingOwner {
    let mut owner = None;
    let mut by_leaf = false;
    let mut any = false;
    for holder in holders {
        any = true;
        let (id, leaf) = match holder {
            None => return ConnectingOwner::Unknown,
            Some(HolderBox::Outside) => continue,
            Some(HolderBox::Leaf(id)) => (id, true),
            Some(HolderBox::Namespace(id)) => (id, false),
        };
        match owner {
            Some(seen) if seen != id => return ConnectingOwner::Unknown,
            _ => owner = Some(id),
        }
        by_leaf |= leaf;
    }
    match owner {
        Some(id) => {
            tracing::debug!(
                component = "dns-proxy",
                box_id = %id,
                named_by = if by_leaf { "classifier leaf" } else { "pid namespace" },
                "named the box that holds a connecting socket"
            );
            ConnectingOwner::Box(id)
        }
        None if any => ConnectingOwner::NoBox,
        None => ConnectingOwner::Unknown,
    }
}

/// The box whose classifier leaf `/proc/<pid>/cgroup` names, if any.
fn box_in_cgroup(cgroup: &str) -> Option<SessionId> {
    use sandbox::classifier::BOXES_DIR;
    let subtrees = [
        sandbox::config::Verdict::Allow.dir_name(),
        sandbox::config::Verdict::Deny.dir_name(),
    ];
    cgroup.lines().find_map(|line| {
        // cgroup2's line is `0::<path>`. A v1 line names a controller.
        let path = line.strip_prefix("0::")?;
        let parts: Vec<&str> = path.split('/').collect();
        parts.windows(3).find_map(|window| {
            (window[0] == BOXES_DIR && subtrees.contains(&window[1]))
                .then(|| SessionId::parse_str(window[2]).ok())
                .flatten()
        })
    })
}

/// The wall clock in Unix seconds that both the grant stamp and the daemon-start
/// stamp use, so the sweep's [`LeaseEntry::granted_at`] guard compares like with
/// like. `0` for a clock before the epoch, which the sweep reads as sweepable.
#[cfg(target_os = "linux")]
pub(crate) fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The reserved local range's addresses that a listening socket holds on this
/// host now, read from the kernel's socket tables. In a microVM guest the
/// tables are the guest's.
#[cfg(target_os = "linux")]
fn listening_reserved_range_addresses() -> impl Iterator<Item = Ipv4Addr> {
    let mut seen = BTreeSet::new();
    for (table, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(text) = std::fs::read_to_string(table) else {
            // A missing table (a kernel with it disabled) means nothing is published there.
            continue;
        };
        for line in text.lines().skip(1) {
            let Some(address) = listen_local_v4(line, v6) else {
                continue;
            };
            if in_reserved_local_range(address) {
                seen.insert(address);
            }
        }
    }
    seen.into_iter()
}

/// The local IPv4 address of one line of the kernel's socket table, or
/// `None` for any other line: the header, a truncated row, a socket in any
/// state but `TCP_LISTEN` (an established or time-wait socket at an in-range
/// address is a client of a publish, not a publish), or a v6 address that is
/// not the v4-mapped shape, which names no IPv4 address.
#[cfg(target_os = "linux")]
fn listen_local_v4(line: &str, v6: bool) -> Option<Ipv4Addr> {
    let mut fields = line.split_whitespace();
    fields.next()?;
    let local = fields.next()?;
    // `rem_address`, then `st`: `0A` is `TCP_LISTEN`.
    let _remote = fields.next()?;
    if fields.next()? != "0A" {
        return None;
    }
    let word = if v6 {
        // Four little-endian 32-bit words. Only the v4-mapped shape names an
        // IPv4 address: two zero words, the `::ffff:0:0/96` marker
        // (`0xFFFF0000` printed little-endian), then the address in the
        // last word. `get` reads every slice out of bounds as `None`, so a
        // short or malformed row is skipped, never panicked on.
        if local.get(..16) != Some("0000000000000000")
            || local.get(16..24) != Some("FFFF0000")
            || local.get(32..33) != Some(":")
        {
            return None;
        }
        local.get(24..32)?
    } else {
        if local.get(8..9) != Some(":") {
            return None;
        }
        local.get(..8)?
    };
    // The kernel prints each 32-bit word little-endian, so the address is
    // the byte-swapped word: `0100007F` reads as `127.0.0.1`.
    Some(Ipv4Addr::from(
        u32::from_str_radix(word, 16).ok()?.swap_bytes(),
    ))
}

/// What the listeners on this node say about one port of a host-address
/// route, as [`Route::host_address_listener`] reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerReach {
    /// A listener holds the port at `0.0.0.0`, `::`, or the dial address
    /// when that is not `127.0.0.1`, and the dial reaches it. A request to
    /// the port by the box's name reaches the box.
    Reachable,
    /// A listener holds the port at `127.0.0.1`, and either the proxy dials
    /// `127.0.0.1`, where the kernel gives the connection to that listener,
    /// or no listener that makes it [`ListenerReach::Reachable`] does. Such
    /// a listener can be a host service, so the proxy refuses the request
    /// and never dials it.
    LoopbackOnly,
    /// No listener holds the port at an address the dial reaches. A request
    /// forwards and its dial fails.
    NoListener,
    /// The daemon cannot read its socket tables, so it cannot tell whether a
    /// `127.0.0.1` listener holds the port. The proxy refuses the request:
    /// the check fails closed, never open.
    Unreadable,
}

/// The socket tables [`Route::host_address_listener`] reads, each with
/// whether it is the `tcp6` table.
const PROC_NET_TCP_TABLES: &[(&str, bool)] = &[("/proc/net/tcp", false), ("/proc/net/tcp6", true)];

/// The local address and port of one `TCP_LISTEN` row of the kernel's socket
/// table, or `None` for any other row. `v6` says the row is from the `tcp6`
/// table, whose address is four little-endian 32-bit words.
fn listener_local(line: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let mut fields = line.split_whitespace();
    fields.next()?;
    let local = fields.next()?;
    let _remote = fields.next()?;
    if fields.next()? != "0A" {
        return None;
    }
    let (address, port) = local.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let address = if v6 {
        if address.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for (index, chunk) in octets.chunks_mut(4).enumerate() {
            let word = u32::from_str_radix(address.get(index * 8..index * 8 + 8)?, 16).ok()?;
            chunk.copy_from_slice(&word.swap_bytes().to_be_bytes());
        }
        let v6 = std::net::Ipv6Addr::from(octets);
        v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
    } else {
        if address.len() != 8 {
            return None;
        }
        IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(address, 16).ok()?.swap_bytes(),
        ))
    };
    Some((address, port))
}

/// The [`ListenerReach`] of `port` from the text of the kernel's socket
/// tables, each with whether it is the `tcp6` table. `dial` is the address
/// the proxy connects to. The kernel gives a connection to the listener at
/// the exact dial address before a wildcard one, so the verdict follows the
/// listener the dial reaches, never the order of the rows:
///
/// - When `dial` is `127.0.0.1`, which host services share, any listener
///   there makes the port loopback-only, even beside a `0.0.0.0` or `::`
///   listener (`SO_REUSEPORT`, or `IPV6_V6ONLY` on the `::` one).
/// - A listener at `dial`, when `dial` is not `127.0.0.1`, is the box's own.
/// - A listener at `0.0.0.0` or `::` is reachable.
/// - A listener at any other address, loopback or not, such as `::1`,
///   `127.0.0.2` or `10.0.0.5`, is one the dial never reaches. It counts as
///   no listener, so it can never make a `127.0.0.1` listener reachable.
fn listener_reach<'a>(
    tables: impl IntoIterator<Item = (&'a str, bool)>,
    port: u16,
    dial: Ipv4Addr,
) -> ListenerReach {
    let mut loopback = false;
    let mut at_dial = false;
    let mut wildcard = false;
    for (text, v6) in tables {
        for line in text.lines().skip(1) {
            let Some((address, listened)) = listener_local(line, v6) else {
                continue;
            };
            if listened != port {
                continue;
            }
            if address.is_unspecified() {
                wildcard = true;
            } else if address == IpAddr::V4(Ipv4Addr::LOCALHOST) {
                loopback = true;
            } else if address == IpAddr::V4(dial) {
                at_dial = true;
            }
        }
    }
    if dial == Ipv4Addr::LOCALHOST && loopback {
        ListenerReach::LoopbackOnly
    } else if at_dial || wildcard {
        ListenerReach::Reachable
    } else if loopback {
        ListenerReach::LoopbackOnly
    } else {
        ListenerReach::NoListener
    }
}

/// The [`ListenerReach`] of `port` from the socket tables at `paths`, each
/// with whether it is the `tcp6` table: this daemon's own `/proc/net/tcp` and
/// `/proc/net/tcp6` in production, the node's network namespace on a native
/// daemon and the guest's inside a VM, where the proxy dials the box's
/// listeners. A `tcp6` table that does not exist is a kernel without IPv6,
/// and holds no listener. Any other table that cannot be read is
/// [`ListenerReach::Unreadable`], and the read error is logged.
fn read_listener_reach(paths: &[(&str, bool)], port: u16, dial: Ipv4Addr) -> ListenerReach {
    let mut tables: Vec<(String, bool)> = Vec::with_capacity(paths.len());
    for &(path, v6) in paths {
        match std::fs::read_to_string(path) {
            Ok(text) => tables.push((text, v6)),
            Err(error) if v6 && error.kind() == std::io::ErrorKind::NotFound => {
                tracing::debug!(
                    component = "dns-proxy",
                    table = path,
                    "no IPv6 socket table, so no IPv6 listener to check"
                );
            }
            Err(error) => {
                tracing::warn!(
                    component = "dns-proxy",
                    table = path,
                    port,
                    %error,
                    "cannot read a socket table for the loopback-only listener check"
                );
                return ListenerReach::Unreadable;
            }
        }
    }
    listener_reach(
        tables.iter().map(|(text, v6)| (text.as_str(), *v6)),
        port,
        dial,
    )
}

/// The port a host-address box's steering answerer listens on:
/// DNS's own, because a box's `/etc/resolv.conf` names only addresses.
pub(crate) const STEERING_ANSWERER_PORT: u16 = 53;

const STEERING_COMPONENT: &str = "steering-answerer";

/// The TTL of the A answer a steered name gets: the DNS gate's, so a box
/// asks again soon and a listener that went down fails closed at the next
/// lookup.
const STEERING_TTL: u32 = 30;

const STEERING_MAX_DATAGRAM: usize = 4096;

const STEERING_FORWARD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Upper bound on the forwards one steering answerer has in flight. A
/// lookup that finds no room is dropped, and the box's resolver retries.
const STEERING_MAX_IN_FLIGHT: usize = 256;

const STEERING_SERVFAIL_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The loopback addresses held by live steering answerers: each
/// host-address box with steering has one of its own in `127.53.0.0/16`, so
/// the classifier can admit its leaf alone to it.
static STEERING_ADDRESSES: std::sync::Mutex<BTreeSet<Ipv4Addr>> =
    std::sync::Mutex::new(BTreeSet::new());

#[derive(Debug)]
struct SteeringAddress(Ipv4Addr);

impl SteeringAddress {
    /// The lowest free address of `127.53.0.0/16`, past the network and
    /// broadcast ends, or `None` when every one is held.
    fn claim() -> Option<Self> {
        let mut held = STEERING_ADDRESSES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let free = (1u32..0xffff)
            .map(|n| Ipv4Addr::from(0x7f35_0000 | n))
            .find(|address| !held.contains(address))?;
        held.insert(free);
        Some(Self(free))
    }
}

impl Drop for SteeringAddress {
    fn drop(&mut self) {
        STEERING_ADDRESSES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.0);
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SteeringPlan {
    box_label: String,
    /// The steered names, lowercased with no root dot.
    names: HashSet<String>,
    proxy: Ipv4Addr,
    listener: ProxyListenerState,
    upstream: SocketAddr,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SteeringVerdict {
    Answer(Vec<u8>),
    Forward,
    /// The datagram is too large or cannot be read, so it could hide a steered
    /// name and never reaches real DNS. The box's resolver gets no reply.
    Drop,
}

/// A DNS name lowercased, with no root dot: `github.com` for `GitHub.com.`.
fn steering_normalized(name: &str) -> String {
    let lowered = name.to_ascii_lowercase();
    lowered.strip_suffix('.').unwrap_or(&lowered).to_string()
}

impl SteeringPlan {
    pub(crate) fn new<'a>(
        box_label: impl Into<String>,
        names: impl IntoIterator<Item = &'a str>,
        proxy: Ipv4Addr,
        listener: ProxyListenerState,
        upstream: SocketAddr,
    ) -> Self {
        Self {
            box_label: box_label.into(),
            names: names.into_iter().map(steering_normalized).collect(),
            proxy,
            listener,
            upstream,
        }
    }

    fn steers(&self, question: &hickory_proto::op::Query) -> bool {
        self.names
            .contains(&steering_normalized(&question.name().to_string()))
    }

    /// The verdict for one datagram from the box, with the same rules as the
    /// switch's DNS gate for an `own_ip` box. A query that mixes a steered name
    /// with another name is answered SERVFAIL, so the steered name never reaches
    /// real DNS. Steered names with no A question and an AAAA, HTTPS or SVCB
    /// question are answered NODATA. Otherwise a steered query is answered
    /// SERVFAIL while the proxy's listener is down, and each A question gets the
    /// proxy's address while it is live.
    pub(crate) fn verdict(&self, datagram: &[u8]) -> SteeringVerdict {
        use hickory_proto::op::{Message, MessageType, Metadata, OpCode, ResponseCode};
        use hickory_proto::rr::{RData, Record, RecordType};

        // Fail closed: a datagram the answerer cannot read can hide a
        // steered name, so it never reaches the node's resolver.
        if datagram.len() > STEERING_MAX_DATAGRAM {
            return SteeringVerdict::Drop;
        }
        let Ok(query) = Message::from_vec(datagram) else {
            return SteeringVerdict::Drop;
        };
        if query.metadata.message_type != MessageType::Query
            || query.metadata.op_code != OpCode::Query
        {
            return SteeringVerdict::Forward;
        }
        let Some(question) = query.queries.iter().find(|q| self.steers(q)).cloned() else {
            return SteeringVerdict::Forward;
        };
        let name = steering_normalized(&question.name().to_string());
        let reply = |rcode: ResponseCode, answers: Vec<Record>| {
            let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
            reply.metadata = Metadata::response_from_request(&query.metadata);
            reply.metadata.response_code = rcode;
            reply.add_queries(query.queries.clone());
            for answer in answers {
                reply.add_answer(answer);
            }
            reply
                .to_vec()
                .map_or(SteeringVerdict::Drop, SteeringVerdict::Answer)
        };
        if query.queries.iter().any(|q| !self.steers(q)) {
            tracing::debug!(
                component = STEERING_COMPONENT,
                box_name = %self.box_label,
                name,
                "answered SERVFAIL for a lookup that mixes a steered name with another name"
            );
            return reply(ResponseCode::ServFail, Vec::new());
        }
        let has_a = query
            .queries
            .iter()
            .any(|q| q.query_type() == RecordType::A);
        let nodata = query.queries.iter().any(|q| {
            matches!(
                q.query_type(),
                RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB
            )
        });
        if !has_a && nodata {
            tracing::debug!(
                component = STEERING_COMPONENT,
                box_name = %self.box_label,
                name,
                query_type = ?question.query_type(),
                "answered NODATA for a steered name"
            );
            return reply(ResponseCode::NoError, Vec::new());
        }
        if !self.listener.is_live() {
            tracing::debug!(
                component = STEERING_COMPONENT,
                box_name = %self.box_label,
                name,
                "answered SERVFAIL for a steered name: the Box Egress Proxy is not listening"
            );
            return reply(ResponseCode::ServFail, Vec::new());
        }
        let answers = query
            .queries
            .iter()
            .filter(|q| q.query_type() == RecordType::A)
            .map(|q| {
                Record::from_rdata(
                    q.name().clone(),
                    STEERING_TTL,
                    RData::A(hickory_proto::rr::rdata::A(self.proxy)),
                )
            })
            .collect();
        tracing::debug!(
            component = STEERING_COMPONENT,
            box_name = %self.box_label,
            name,
            query_type = ?question.query_type(),
            proxy = %self.proxy,
            "answered a steered lookup with the Box Egress Proxy's address"
        );
        reply(ResponseCode::NoError, answers)
    }
}

/// A host-address box's own DNS answerer at a loopback address no other box
/// holds. The box's `/etc/resolv.conf` names it, so only this box's lookups
/// come here. It serves UDP and TCP on the same port, because a resolver retries a
/// truncated reply over TCP. Dropping it frees its address and port at once,
/// because it holds the only strong reference to each socket.
#[derive(Debug)]
pub(crate) struct SteeringAnswerer {
    bound: SocketAddrV4,
    stop: tokio_util::sync::CancellationToken,
    serve: Vec<tokio::task::JoinHandle<()>>,
    // The only strong references to the two sockets. Every task holds a
    // `Weak`, so a forward or a connection still in flight never keeps the
    // port bound after the answerer is dropped.
    _udp: std::sync::Arc<tokio::net::UdpSocket>,
    _tcp: std::sync::Arc<tokio::net::TcpListener>,
    _address: SteeringAddress,
}

/// How many times [`SteeringAnswerer::start`] tries a new port, when it
/// picks one, before it gives up because TCP holds each UDP port it got.
const STEERING_BIND_ATTEMPTS: usize = 8;

/// Upper bound on the TCP connections one steering answerer serves at
/// once. A connection that finds no room is closed, and the box's
/// resolver retries.
const STEERING_MAX_TCP_CONNECTIONS: usize = 64;

const STEERING_TCP_IDLE: std::time::Duration = std::time::Duration::from_secs(10);

impl SteeringAnswerer {
    /// Claims a steering address and serves `plan` on it at `port` over UDP and
    /// TCP. Port `0` picks one, for a test that cannot bind 53.
    pub(crate) async fn start(plan: SteeringPlan, port: u16) -> std::io::Result<Self> {
        let address = SteeringAddress::claim().ok_or_else(|| {
            std::io::Error::other("every steering answerer address in 127.53.0.0/16 is in use")
        })?;
        let (udp, tcp, bound) = bind_steering(address.0, port).await?;
        tracing::info!(
            component = STEERING_COMPONENT,
            box_name = %plan.box_label,
            %bound,
            upstream = %plan.upstream,
            proxy = %plan.proxy,
            "a host-address box's steering answerer is serving its lookups over UDP and TCP"
        );
        let udp = std::sync::Arc::new(udp);
        let tcp = std::sync::Arc::new(tcp);
        let stop = tokio_util::sync::CancellationToken::new();
        let plan = std::sync::Arc::new(plan);
        let warn = std::sync::Arc::new(SteeringServfailWarn::default());
        let serve = vec![
            crate::traced::spawn(serve_steering(
                std::sync::Arc::downgrade(&udp),
                std::sync::Arc::clone(&plan),
                std::sync::Arc::clone(&warn),
                stop.clone(),
            )),
            crate::traced::spawn(serve_steering_tcp(
                std::sync::Arc::downgrade(&tcp),
                plan,
                warn,
                stop.clone(),
            )),
        ];
        Ok(Self {
            bound,
            stop,
            serve,
            _udp: udp,
            _tcp: tcp,
            _address: address,
        })
    }

    pub(crate) fn bound(&self) -> SocketAddrV4 {
        self.bound
    }
}

impl Drop for SteeringAnswerer {
    fn drop(&mut self) {
        // Stop every task, the forwards and connections too. The sockets
        // close when the fields drop, right after this.
        self.stop.cancel();
        for serve in &self.serve {
            serve.abort();
        }
    }
}

/// Binds a UDP socket and a TCP listener at `address` and the same port.
/// With `port` 0 the UDP bind picks the port, and a port that TCP already
/// holds is given back for another.
async fn bind_steering(
    address: Ipv4Addr,
    port: u16,
) -> std::io::Result<(tokio::net::UdpSocket, tokio::net::TcpListener, SocketAddrV4)> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let udp = tokio::net::UdpSocket::bind(SocketAddrV4::new(address, port)).await?;
        let SocketAddr::V4(bound) = udp.local_addr()? else {
            return Err(std::io::Error::other(
                "a steering answerer bound an IPv6 address",
            ));
        };
        match tokio::net::TcpListener::bind(SocketAddr::V4(bound)).await {
            Ok(tcp) => return Ok((udp, tcp, bound)),
            Err(error)
                if port == 0
                    && error.kind() == std::io::ErrorKind::AddrInUse
                    && attempt < STEERING_BIND_ATTEMPTS => {}
            Err(error) => return Err(error),
        }
    }
}

fn steering_stopped() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::NotConnected,
        "the steering answerer stopped",
    )
}

/// Receives one datagram on `socket`, holding a strong reference only
/// inside each poll.
async fn steering_recv_from(
    socket: &std::sync::Weak<tokio::net::UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    let mut read = tokio::io::ReadBuf::new(buf);
    let peer = std::future::poll_fn(|cx| match socket.upgrade() {
        Some(socket) => socket.poll_recv_from(cx, &mut read),
        None => std::task::Poll::Ready(Err(steering_stopped())),
    })
    .await?;
    Ok((read.filled().len(), peer))
}

/// Sends one datagram from `socket`, holding a strong reference only
/// inside each poll.
async fn steering_send_to(
    socket: &std::sync::Weak<tokio::net::UdpSocket>,
    datagram: &[u8],
    peer: SocketAddr,
) -> std::io::Result<usize> {
    std::future::poll_fn(|cx| match socket.upgrade() {
        Some(socket) => socket.poll_send_to(cx, datagram, peer),
        None => std::task::Poll::Ready(Err(steering_stopped())),
    })
    .await
}

/// Accepts one connection on `listener`, holding a strong reference only
/// inside each poll.
async fn steering_accept(
    listener: &std::sync::Weak<tokio::net::TcpListener>,
) -> std::io::Result<(tokio::net::TcpStream, SocketAddr)> {
    std::future::poll_fn(|cx| match listener.upgrade() {
        Some(listener) => listener.poll_accept(cx),
        None => std::task::Poll::Ready(Err(steering_stopped())),
    })
    .await
}

/// The SERVFAIL warning's clock, shared by one answerer's UDP and TCP
/// halves so the warning is written at most once a period.
#[derive(Debug, Default)]
struct SteeringServfailWarn(std::sync::Mutex<Option<std::time::Instant>>);

impl SteeringServfailWarn {
    fn answered(&self, plan: &SteeringPlan) {
        if plan.listener.is_live() {
            return;
        }
        let mut warned = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if warned.is_none_or(|at| at.elapsed() >= STEERING_SERVFAIL_WARN_EVERY) {
            *warned = Some(std::time::Instant::now());
            tracing::warn!(
                component = STEERING_COMPONENT,
                box_name = %plan.box_label,
                "answered a steered lookup without the proxy's address: \
                 the Box Egress Proxy is not listening"
            );
        }
    }
}

async fn serve_steering(
    socket: std::sync::Weak<tokio::net::UdpSocket>,
    plan: std::sync::Arc<SteeringPlan>,
    warn: std::sync::Arc<SteeringServfailWarn>,
    stop: tokio_util::sync::CancellationToken,
) {
    let in_flight = std::sync::Arc::new(tokio::sync::Semaphore::new(STEERING_MAX_IN_FLIGHT));
    let mut buf = vec![0u8; STEERING_MAX_DATAGRAM + 1];
    loop {
        let (len, peer) = match steering_recv_from(&socket, &mut buf).await {
            Ok(received) => received,
            Err(error) if error.kind() == std::io::ErrorKind::NotConnected => return,
            Err(error) => {
                tracing::warn!(
                    component = STEERING_COMPONENT,
                    box_name = %plan.box_label,
                    %error,
                    "a steering answerer's receive loop stopped"
                );
                return;
            }
        };
        let datagram = &buf[..len];
        match plan.verdict(datagram) {
            SteeringVerdict::Answer(reply) => {
                warn.answered(&plan);
                if let Err(error) = steering_send_to(&socket, &reply, peer).await {
                    tracing::debug!(
                        component = STEERING_COMPONENT,
                        %peer,
                        %error,
                        "could not send a steering answerer's reply"
                    );
                }
            }
            SteeringVerdict::Drop => {
                tracing::debug!(
                    component = STEERING_COMPONENT,
                    box_name = %plan.box_label,
                    %peer,
                    len,
                    "dropped a lookup at a steering answerer: it is too large or cannot be read"
                );
            }
            SteeringVerdict::Forward => {
                let Ok(permit) = std::sync::Arc::clone(&in_flight).try_acquire_owned() else {
                    tracing::debug!(
                        component = STEERING_COMPONENT,
                        box_name = %plan.box_label,
                        "dropped a lookup at a steering answerer: too many forwards in flight"
                    );
                    continue;
                };
                let socket = socket.clone();
                let datagram = datagram.to_vec();
                let upstream = plan.upstream;
                drop(crate::traced::spawn(
                    stop.clone().run_until_cancelled_owned(async move {
                        forward_steering(&socket, upstream, &datagram, peer).await;
                        drop(permit);
                    }),
                ));
            }
        }
    }
}

/// Sends one datagram to `upstream` from a socket connected to it, so no
/// other sender can answer, and relays the reply to `peer` from the
/// answerer's own address. A lookup that gets no reply is dropped, and the
/// box's resolver retries.
async fn forward_steering(
    answerer: &std::sync::Weak<tokio::net::UdpSocket>,
    upstream: SocketAddr,
    datagram: &[u8],
    peer: SocketAddr,
) {
    let forwarded = async {
        let socket =
            tokio::net::UdpSocket::bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)).await?;
        socket.connect(upstream).await?;
        socket.send(datagram).await?;
        let mut buf = vec![0u8; STEERING_MAX_DATAGRAM];
        let len = tokio::time::timeout(STEERING_FORWARD_TIMEOUT, socket.recv(&mut buf))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        buf.truncate(len);
        steering_send_to(answerer, &buf, peer).await
    };
    if let Err(error) = forwarded.await {
        tracing::debug!(
            component = STEERING_COMPONENT,
            %upstream,
            %peer,
            %error,
            "could not forward a lookup from a steering answerer"
        );
    }
}

async fn serve_steering_tcp(
    listener: std::sync::Weak<tokio::net::TcpListener>,
    plan: std::sync::Arc<SteeringPlan>,
    warn: std::sync::Arc<SteeringServfailWarn>,
    stop: tokio_util::sync::CancellationToken,
) {
    let connections =
        std::sync::Arc::new(tokio::sync::Semaphore::new(STEERING_MAX_TCP_CONNECTIONS));
    loop {
        let (stream, peer) = match steering_accept(&listener).await {
            Ok(accepted) => accepted,
            Err(error) if error.kind() == std::io::ErrorKind::NotConnected => return,
            Err(error) => {
                // A failed accept (a connection reset before it was taken,
                // or no file descriptor free) does not stop the loop.
                tracing::debug!(
                    component = STEERING_COMPONENT,
                    box_name = %plan.box_label,
                    %error,
                    "a steering answerer could not accept a TCP connection"
                );
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = std::sync::Arc::clone(&connections).try_acquire_owned() else {
            tracing::debug!(
                component = STEERING_COMPONENT,
                box_name = %plan.box_label,
                %peer,
                "closed a TCP connection at a steering answerer: too many connections"
            );
            continue;
        };
        let plan = std::sync::Arc::clone(&plan);
        let warn = std::sync::Arc::clone(&warn);
        drop(crate::traced::spawn(
            stop.clone().run_until_cancelled_owned(async move {
                serve_steering_connection(stream, peer, &plan, &warn).await;
                drop(permit);
            }),
        ));
    }
}

/// Reads one length-prefixed DNS message from `stream`, or `None` when the
/// peer closed the connection between two messages.
async fn read_steering_message(
    stream: &mut tokio::net::TcpStream,
) -> std::io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    let mut prefix = [0u8; 2];
    match stream.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut message).await?;
    Ok(Some(message))
}

async fn write_steering_message(
    stream: &mut tokio::net::TcpStream,
    message: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let len = u16::try_from(message.len())
        .map_err(|_| std::io::Error::other("a DNS message over TCP is longer than 65535 bytes"))?;
    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(message);
    stream.write_all(&framed).await
}

/// Serves the lookups of one TCP connection in order, with the same
/// verdicts as a datagram. A message the answerer cannot read closes the
/// connection, so it never reaches real DNS.
async fn serve_steering_connection(
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    plan: &SteeringPlan,
    warn: &SteeringServfailWarn,
) {
    let served = async {
        loop {
            let Ok(read) =
                tokio::time::timeout(STEERING_TCP_IDLE, read_steering_message(&mut stream)).await
            else {
                return Ok(());
            };
            let Some(message) = read? else {
                return Ok(());
            };
            match plan.verdict(&message) {
                SteeringVerdict::Answer(reply) => {
                    warn.answered(plan);
                    write_steering_message(&mut stream, &reply).await?;
                }
                SteeringVerdict::Drop => {
                    tracing::debug!(
                        component = STEERING_COMPONENT,
                        box_name = %plan.box_label,
                        %peer,
                        len = message.len(),
                        "closed a TCP connection at a steering answerer: \
                         its lookup is too large or cannot be read"
                    );
                    return Ok(());
                }
                SteeringVerdict::Forward => {
                    let reply = forward_steering_tcp(plan.upstream, &message).await?;
                    write_steering_message(&mut stream, &reply).await?;
                }
            }
        }
    };
    let result: std::io::Result<()> = served.await;
    if let Err(error) = result {
        tracing::debug!(
            component = STEERING_COMPONENT,
            box_name = %plan.box_label,
            upstream = %plan.upstream,
            %peer,
            %error,
            "a steering answerer's TCP connection ended with an error"
        );
    }
}

/// Sends one DNS message to `upstream` over a TCP connection of its own,
/// and returns the reply.
async fn forward_steering_tcp(upstream: SocketAddr, message: &[u8]) -> std::io::Result<Vec<u8>> {
    let forwarded = async {
        let mut socket = tokio::net::TcpStream::connect(upstream).await?;
        write_steering_message(&mut socket, message).await?;
        read_steering_message(&mut socket).await?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the node's resolver closed the connection with no reply",
            )
        })
    };
    tokio::time::timeout(STEERING_FORWARD_TIMEOUT, forwarded)
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_only_listener_read_from_proc_net_tcp() {
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        let row = |local: &str, state: &str| {
            format!(
                "   0: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0 20 4 30 10 -1\n"
            )
        };
        // 127.0.0.1:8080, 0.0.0.0:9090 and 10.0.0.5:7070 listen. An
        // established socket at 127.0.0.1:6060 is no listener.
        let v4 = format!(
            "{header}{}{}{}{}{}",
            row("0100007F:1F90", "0A"),
            row("00000000:2382", "0A"),
            row("0500000A:1B9E", "0A"),
            row("0100007F:17AC", "01"),
            row("0200007F:07E4", "0A"),
        );
        // ::1:5050 listens, :: listens at 4040, and ::ffff:127.0.0.1 listens at 3030.
        // 127.0.0.2:2020 listens in the v4 table below.
        let v6 = format!(
            "{header}{}{}{}",
            row("00000000000000000000000001000000:13BA", "0A"),
            row("00000000000000000000000000000000:0FC8", "0A"),
            row("0000000000000000FFFF00000100007F:0BD6", "0A"),
        );
        let tables = || [(v4.as_str(), false), (v6.as_str(), true)];
        let node = Ipv4Addr::LOCALHOST;
        assert_eq!(
            listener_reach(tables(), 8080, node),
            ListenerReach::LoopbackOnly
        );
        assert_eq!(
            listener_reach(tables(), 9090, node),
            ListenerReach::Reachable
        );
        assert_eq!(
            listener_reach(tables(), 7070, node),
            ListenerReach::NoListener
        );
        assert_eq!(
            listener_reach(tables(), 6060, node),
            ListenerReach::NoListener
        );
        assert_eq!(
            listener_reach(tables(), 5050, node),
            ListenerReach::NoListener
        );
        assert_eq!(
            listener_reach(tables(), 2020, node),
            ListenerReach::NoListener
        );
        assert_eq!(
            listener_reach(tables(), 4040, node),
            ListenerReach::Reachable
        );
        assert_eq!(
            listener_reach(tables(), 3030, node),
            ListenerReach::LoopbackOnly
        );
        assert_eq!(listener_reach(tables(), 1, node), ListenerReach::NoListener);
        let own = format!("{header}{}", row("0500007F:1F90", "0A"));
        let node_address = Ipv4Addr::new(127, 0, 0, 5);
        assert_eq!(
            listener_reach([(own.as_str(), false)], 8080, node_address),
            ListenerReach::Reachable
        );
        assert_eq!(
            listener_reach(tables(), 8080, node_address),
            ListenerReach::LoopbackOnly
        );
        // Inside a VM the proxy dials 127.0.0.1, so a listener at the node's address does not
        // make a 127.0.0.1 host service reachable.
        let both = format!(
            "{header}{}{}",
            row("0500007F:1F90", "0A"),
            row("0100007F:1F90", "0A")
        );
        assert_eq!(
            listener_reach([(both.as_str(), false)], 8080, Ipv4Addr::LOCALHOST),
            ListenerReach::LoopbackOnly
        );
        // A box listener at another address, or a wildcard one, never makes a 127.0.0.1
        // host service reachable, in either row order.
        for rows in [
            ["0500000A:1F90", "0100007F:1F90"],
            ["0100007F:1F90", "0500000A:1F90"],
            ["00000000:1F90", "0100007F:1F90"],
            ["0100007F:1F90", "00000000:1F90"],
        ] {
            let table = format!("{header}{}{}", row(rows[0], "0A"), row(rows[1], "0A"));
            assert_eq!(
                listener_reach([(table.as_str(), false)], 8080, Ipv4Addr::LOCALHOST),
                ListenerReach::LoopbackOnly,
                "{rows:?}"
            );
        }
        let v6only = format!(
            "{header}{}",
            row("00000000000000000000000000000000:1F90", "0A")
        );
        let host = format!("{header}{}", row("0100007F:1F90", "0A"));
        assert_eq!(
            listener_reach(
                [(host.as_str(), false), (v6only.as_str(), true)],
                8080,
                Ipv4Addr::LOCALHOST
            ),
            ListenerReach::LoopbackOnly
        );

        let dir = tempfile::tempdir().unwrap();
        let v4_path = dir.path().join("tcp");
        std::fs::write(&v4_path, &v4).unwrap();
        let v4_path = v4_path.to_str().unwrap();
        let missing = dir.path().join("missing");
        let missing = missing.to_str().unwrap();
        assert_eq!(
            read_listener_reach(&[(missing, false), (v4_path, true)], 8080, node),
            ListenerReach::Unreadable,
            "an unreadable tcp table refuses"
        );
        assert_eq!(
            read_listener_reach(
                &[(v4_path, false), (dir.path().to_str().unwrap(), true)],
                8080,
                node
            ),
            ListenerReach::Unreadable,
            "a tcp6 table that exists and cannot be read refuses"
        );
        assert_eq!(
            read_listener_reach(&[(v4_path, false), (missing, true)], 8080, node),
            ListenerReach::LoopbackOnly,
            "a missing tcp6 table leaves the tcp table to decide"
        );

        let route = Route::loopback("web", Ipv4Addr::LOCALHOST, None);
        let loopback = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let loopback_port = loopback.local_addr().unwrap().port();
        assert_eq!(
            route.host_address_listener(loopback_port),
            Some(ListenerReach::LoopbackOnly),
            "a port only a 127.0.0.1 listener holds is loopback-only"
        );
        let wildcard = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let wildcard_port = wildcard.local_addr().unwrap().port();
        assert_eq!(
            route.host_address_listener(wildcard_port),
            Some(ListenerReach::Reachable),
            "a port a 0.0.0.0 listener holds is reachable"
        );
        drop(loopback);
        assert_eq!(
            route.host_address_listener(loopback_port),
            Some(ListenerReach::NoListener),
            "a port nothing listens on is not refused, only unreachable"
        );
        let mut vm_route = Route::loopback("web", node_address, None);
        if let Target::Loopback { dial, .. } = &mut vm_route.target {
            *dial = Some(Ipv4Addr::LOCALHOST);
        }
        let host_service = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let shared_port = host_service.local_addr().unwrap().port();
        let _at_node = std::net::TcpListener::bind((node_address, shared_port)).unwrap();
        assert_eq!(
            vm_route.host_address_listener(shared_port),
            Some(ListenerReach::LoopbackOnly),
            "a listener at the node's address does not hide the 127.0.0.1 one the proxy dials"
        );
        let own_ip = Route::loopback("own", Ipv4Addr::LOCALHOST, Some(BTreeSet::new()));
        assert_eq!(own_ip.host_address_listener(wildcard_port), None);
    }

    #[test]
    fn box_in_cgroup_reads_the_classifier_leaf() {
        let id = "00000000-0000-0000-0000-0000000000aa";
        let want = SessionId::parse_str(id).ok();
        for subtree in ["allow", "deny"] {
            let cgroup = format!("0::/minimald.slice/boxes/{subtree}/{id}\n");
            assert_eq!(box_in_cgroup(&cgroup), want, "{subtree}");
        }
        for cgroup in [
            "0::/user.slice/user-1000.slice/session-2.scope\n",
            "0::/minimald.slice/boxes/other/00000000-0000-0000-0000-0000000000aa\n",
            "0::/minimald.slice/boxes/allow/not-a-box-id\n",
            "4:cpu:/minimald.slice/boxes/allow/00000000-0000-0000-0000-0000000000aa\n",
        ] {
            assert_eq!(box_in_cgroup(cgroup), None, "{cgroup}");
        }
    }

    #[test]
    fn owner_of_holders_prefers_a_box_holder_and_refuses_two_boxes() {
        let a = "00000000-0000-0000-0000-0000000000aa";
        let b = "00000000-0000-0000-0000-0000000000bb";
        let in_box = |id: &str| {
            holder_box(
                &format!("0::/minimal/boxes/deny/{id}\n"),
                Some(&[(1, 1)]),
                |_| None,
            )
        };
        let outside = || {
            holder_box(
                "0::/user.slice/user-1000.slice/session-1.scope\n",
                Some(&[(1, 1)]),
                |_| None,
            )
        };
        let box_a = ConnectingOwner::Box(SessionId::parse_str(a).unwrap());

        assert_eq!(owner_of_holders([outside(), in_box(a)]), box_a);
        assert_eq!(owner_of_holders([in_box(a), outside()]), box_a);
        assert_eq!(owner_of_holders([in_box(a), in_box(a)]), box_a);
        assert_eq!(
            owner_of_holders([in_box(a), outside(), in_box(b)]),
            ConnectingOwner::Unknown,
            "holders in two boxes' leaves"
        );
        assert_eq!(
            owner_of_holders([outside(), outside()]),
            ConnectingOwner::NoBox
        );
        assert_eq!(
            owner_of_holders([outside(), None]),
            ConnectingOwner::Unknown,
            "a holder whose cgroup read failed or whose pid was reused"
        );
        assert_eq!(
            owner_of_holders(std::iter::empty()),
            ConnectingOwner::Unknown,
            "no holder"
        );
    }

    #[test]
    fn owner_by_pid_namespace_without_classifier_leaf() {
        let a = SessionId::parse_str("00000000-0000-0000-0000-0000000000aa").unwrap();
        let b = SessionId::parse_str("00000000-0000-0000-0000-0000000000bb").unwrap();
        let unplaced = "0::/user.slice/user-1000.slice/session-1.scope\n";
        let in_a = |namespace: (u64, u64)| (namespace == (7, 7)).then_some(a);

        assert_eq!(
            holder_box(unplaced, Some(&[(7, 7)]), in_a),
            Some(HolderBox::Namespace(a))
        );
        assert_eq!(
            holder_box(unplaced, Some(&[(9, 9), (7, 7), (1, 1)]), in_a),
            Some(HolderBox::Namespace(a)),
            "a namespace nested inside a box's is that box's"
        );
        assert_eq!(
            holder_box(unplaced, Some(&[(9, 9), (8, 8), (1, 1)]), in_a),
            Some(HolderBox::Outside)
        );
        assert_eq!(
            holder_box(unplaced, None, in_a),
            None,
            "a holder whose namespace cannot be read"
        );
        assert_eq!(
            holder_box(
                "0::/minimal/boxes/allow/00000000-0000-0000-0000-0000000000bb\n",
                None,
                in_a
            ),
            Some(HolderBox::Leaf(b)),
            "a classifier leaf names its box first"
        );
        assert_eq!(
            owner_of_holders([Some(HolderBox::Outside), Some(HolderBox::Namespace(a))]),
            ConnectingOwner::Box(a)
        );
        assert_eq!(
            owner_of_holders([Some(HolderBox::Namespace(a)), Some(HolderBox::Leaf(b))]),
            ConnectingOwner::Unknown,
            "holders in two boxes"
        );
        assert_eq!(
            owner_of_holders([Some(HolderBox::Namespace(a)), None]),
            ConnectingOwner::Unknown,
            "a holder that cannot be read"
        );

        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, peer) = listener.accept().unwrap();
        let (SocketAddr::V4(peer), SocketAddr::V4(local)) = (peer, listener.local_addr().unwrap())
        else {
            panic!("an IPv4 connection");
        };
        if cfg!(target_os = "linux") {
            let own = crate::box_runtime::pid_namespace_of(std::process::id())
                .expect("this process's namespace is readable");
            assert_eq!(
                crate::box_runtime::pid_namespaces_of(std::process::id())
                    .expect("this process's namespaces are readable")
                    .first(),
                Some(&own),
                "the walk starts at the process's own namespace"
            );
            let in_own = |namespace: (u64, u64)| (namespace == own).then_some(a);
            assert_eq!(
                connecting_box_with(peer, local, in_own),
                ConnectingOwner::Box(a)
            );
            assert_eq!(
                connecting_boxes_with(&[(peer, local)], in_own),
                [ConnectingOwner::Box(a)]
            );
            assert_eq!(
                connecting_box_with(peer, local, |_| None),
                ConnectingOwner::NoBox
            );
        }
        drop(client);
    }

    #[test]
    fn socket_row_inode_finds_the_client_end() {
        let peer = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 4), 40000);
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080);
        let ours = socket_table_keys(peer);
        let theirs = socket_table_keys(local);
        assert_eq!(ours[0], "0400007F:9C40");
        assert_eq!(theirs[0], "0100007F:1F90");
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
        let v4 = format!(
            "{header}\n   0: 0100007F:1F90 0400007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 111 1\n   1: 0400007F:9C40 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 222 1\n"
        );
        assert_eq!(socket_row_inode(&v4, &ours, &theirs), Some(222));
        let v6 = format!(
            "{header}\n   0: 0000000000000000FFFF00000400007F:9C40 0000000000000000FFFF00000100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 333 1\n"
        );
        assert_eq!(socket_row_inode(&v6, &ours, &theirs), Some(333));
        let time_wait = format!(
            "{header}\n   0: 0400007F:9C40 0100007F:1F90 06 00000000:00000000 00:00000000 00000000     0        0 0 1\n"
        );
        assert_eq!(socket_row_inode(&time_wait, &ours, &theirs), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn connecting_socket_holder_is_found() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, peer) = listener.accept().unwrap();
        let (SocketAddr::V4(peer), SocketAddr::V4(local)) = (peer, listener.local_addr().unwrap())
        else {
            panic!("an IPv4 connection");
        };
        let inode = client_socket_inode(peer, local).expect("the client socket is in the table");
        assert!(holds_socket(std::process::id(), inode));
        assert!(socket_holders(inode).is_some_and(|pids| pids.contains(&std::process::id())));
        assert_eq!(connecting_box(peer, local), ConnectingOwner::NoBox);
        drop(client);
    }

    #[test]
    fn connecting_boxes_names_each_pair_as_connecting_box_does() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(local) = listener.local_addr().unwrap() else {
            panic!("an IPv4 listener");
        };
        let mut held = Vec::new();
        let mut pairs = Vec::new();
        for _ in 0..3 {
            let client = std::net::TcpStream::connect(local).unwrap();
            let (accepted, SocketAddr::V4(peer)) = listener.accept().unwrap() else {
                panic!("an IPv4 connection");
            };
            held.push((client, accepted));
            pairs.push((peer, local));
        }
        pairs.insert(
            1,
            (SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40000), local),
        );
        pairs.push((SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1), local));
        let one_by_one: Vec<_> = pairs
            .iter()
            .map(|(peer, local)| connecting_box(*peer, *local))
            .collect();
        assert_eq!(connecting_boxes(&pairs), one_by_one);
        if cfg!(target_os = "linux") {
            assert_eq!(
                one_by_one,
                [
                    ConnectingOwner::NoBox,
                    ConnectingOwner::OffNode,
                    ConnectingOwner::NoBox,
                    ConnectingOwner::NoBox,
                    ConnectingOwner::Unknown,
                ]
            );
        }
        assert!(connecting_boxes(&[]).is_empty());
        drop(held);
    }

    #[test]
    fn off_node_peer_is_no_box() {
        // TEST-NET-1 (RFC 5737): no interface holds it.
        let peer = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40000);
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7654);
        assert!(!node_holds_address(*peer.ip()));
        assert!(node_holds_address(Ipv4Addr::new(127, 0, 0, 4)));
        assert_eq!(connecting_box(peer, local), ConnectingOwner::OffNode);
    }

    fn leased_ports() -> BTreeMap<u16, u16> {
        BTreeMap::from([(18080, 8080)])
    }

    #[test]
    fn zone_spellings_are_the_sessions_zone() {
        use boxes::core::zone_answer::{HOST_ROW_LABEL, HOST_ROW_NAME, ZONE_APEX};

        assert_eq!(HOSTNAME_SUFFIX, "min.internal");
        assert_eq!(HOSTNAME_SUFFIX, ZONE_APEX);
        assert_eq!(crate::net::switch::HOST_MIN_INTERNAL, "host.min.internal");
        assert_eq!(sandbox::HOST_MIN_INTERNAL, HOST_ROW_NAME);
        let yaml = ::switch::render_gvproxy_config(::switch::SwitchSubnet::default(), &[]);
        assert!(
            yaml.contains(&format!(
                "    - name: \"{ZONE_APEX}.\"\n      records:\n        - name: \"{HOST_ROW_LABEL}\"\n"
            )),
            "the gvproxy zone record spells the zone's host row; config was:\n{yaml}"
        );
    }

    #[test]
    fn is_zone_name_matches_the_zone_apex_and_its_names_only() {
        assert!(is_zone_name(HOSTNAME_SUFFIX), "the apex is the zone");
        assert!(is_zone_name("web.min.internal"), "a box name is the zone");
        assert!(
            is_zone_name("host.min.internal"),
            "the host record is the zone"
        );
        assert!(
            is_zone_name("web.local.min.internal"),
            "the deprecated three-label form is the zone too (NET-002)"
        );
        // Lookalikes: the zone's words inside a longer name, or glued to a label.
        assert!(!is_zone_name("min.internal.example.com"));
        assert!(!is_zone_name("web.min.internal.example.com"));
        assert!(!is_zone_name("webmin.internal"));
        assert!(!is_zone_name("example.com"));
        assert!(!is_zone_name(""), "no name is no zone");
        // An escaped dot makes one label under `internal`, not under the zone.
        assert!(!is_zone_name("evil\\.min.internal"));
        assert!(
            is_zone_name("a\\.b.min.internal"),
            "the escape is below the zone"
        );
    }

    #[test]
    fn host_net_registration_routes_by_host_header_then_withdraws() {
        let mut reg = HostnameRegistry::new("dev", false);

        let hostname = reg.register_host_net(SessionId::nil(), "myservice");
        assert_eq!(hostname.as_str(), "myservice.min.internal");

        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
        assert_eq!(
            reg.resolve("myservice.min.internal")
                .map(|r| r.upstream(8080)),
            Some(Some(loopback))
        );
        assert_eq!(
            reg.resolve("myservice.min.internal:8080")
                .map(|r| r.upstream(8080)),
            Some(Some(loopback))
        );
        assert_eq!(
            reg.resolve("myservice.min.internal")
                .map(|r| r.session().to_string()),
            Some("myservice".to_string())
        );

        let removed = reg
            .deregister("myservice")
            .expect("hostname was registered");
        assert_eq!(removed.as_str(), "myservice.min.internal");
        assert_eq!(reg.resolve("myservice.min.internal"), None);
    }

    #[test]
    fn own_ip_name_is_held_from_finalize_at_the_published_address() {
        let mut reg = HostnameRegistry::new("dev", false);

        assert_eq!(
            reg.register_own_ip(id("1"), "bare", declared_ports()),
            None,
            "no address handed, no registration"
        );
        assert_eq!(reg.resolve("bare.min.internal"), None, "the name is absent");
        assert_eq!(
            reg.zone_entry("bare.min.internal", &[]),
            ZoneEntry::Absent,
            "a lookup says NXDOMAIN, the honest answer for a name nothing routes"
        );

        let own = Ipv4Addr::new(127, 0, 64, 9);
        assert!(
            reg.publish_own_address(SessionId::nil(), "web", own, declared_ports())
                .is_empty(),
            "a box on its own address collides with nothing"
        );
        let hostname = reg
            .register_own_ip(SessionId::nil(), "web", declared_ports())
            .expect("the name is held at finalize");
        assert_eq!(hostname.as_str(), "web.min.internal");
        let route = reg.resolve("web.min.internal").expect("the name routes");
        assert_eq!(
            route.upstream(18080),
            Some(SocketAddr::new(IpAddr::V4(own), 18080))
        );
        assert_eq!(
            route.upstream(9000),
            None,
            "a port outside the declaration routes nowhere, attached or not"
        );
        assert_eq!(route.session(), "web");

        let hostname = reg
            .report_own_address(SessionId::nil(), "web", Ipv4Addr::LOCALHOST, leased_ports())
            .expect("the report registers the name at the published address");
        assert_eq!(hostname.as_str(), "web.min.internal");
        let route = reg
            .resolve("web.min.internal")
            .expect("routes after the report");
        assert_eq!(
            route.upstream(18080),
            Some(SocketAddr::new(IpAddr::V4(own), 18080))
        );
        assert_eq!(route.session(), "web");

        reg.deregister("web");
        assert!(
            reg.register_own_ip(SessionId::nil(), "web", declared_ports())
                .is_some()
        );
        let route = reg
            .resolve("web.min.internal")
            .expect("routes after the re-registration");
        assert_eq!(
            route.upstream(18080),
            Some(SocketAddr::new(IpAddr::V4(own), 18080)),
            "the re-registration carries the same declared ports and address"
        );

        assert_eq!(
            reg.unpublish_own_address(SessionId::nil()),
            (Some(own), Vec::new()),
            "the destroy path gets the address back to release into the allocator"
        );
        reg.forget_own_address(SessionId::nil());
        assert_eq!(
            reg.deregister("web").map(|h| h.as_str().to_string()),
            Some("web.min.internal".to_string())
        );
        assert_eq!(reg.resolve("web.min.internal"), None);
    }

    /// The published external ports of [`leased_ports`].
    fn declared_ports() -> BTreeSet<u16> {
        BTreeSet::from([18080])
    }

    fn loopback_addr() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    #[test]
    fn own_ip_on_a_vm_host_routes_to_the_lease_through_the_ingress_map() {
        let mut reg = HostnameRegistry::new("dev", true);
        let lease = std::net::Ipv4Addr::new(100, 64, 0, 7);
        reg.report_own_address(SessionId::nil(), "web", lease, leased_ports());

        let route = reg.resolve("web.min.internal:18080").expect("routes");
        assert_eq!(
            route.upstream(18080),
            Some(SocketAddr::new(IpAddr::V4(lease), 8080))
        );
        assert_eq!(route.session(), "web");

        assert_eq!(route.upstream(9000), None, "unrelated port is unpublished");
        assert_eq!(
            route.upstream(8080),
            None,
            "the internal port behind the map is not itself addressable"
        );
    }

    /// A session id distinct per test: the registry keys publish and lease state by id,
    /// so sharing [`SessionId::nil`] would fake a collision.
    fn id(last: &str) -> SessionId {
        SessionId::parse_str(&format!("00000000-0000-0000-0000-00000000000{last}"))
            .expect("a literal uuid")
    }

    #[test]
    fn host_ip_box_answers_node_loopback_address() {
        let mut native = HostnameRegistry::new("dev", false);
        native.register_host_net(id("1"), "web");
        assert_eq!(
            native.zone_entry("web.min.internal", &[]),
            ZoneEntry::Held {
                owner: "web".to_string(),
                address: Some(Ipv4Addr::LOCALHOST),
            }
        );
        let route = native
            .resolve("web.min.internal:8080")
            .expect("a host-address box's name routes");
        assert_eq!(
            route.upstream(8080),
            Some(SocketAddr::new(loopback_addr(), 8080)),
            "the box's own port number, at the node's address, ungated"
        );

        // The host forwarder mirrors the guest's listeners at the node address, and the
        // proxy in the guest dials them on its own loopback.
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut vm = HostnameRegistry::new("dev", true).with_node_address(node);
        vm.register_host_net(id("2"), "web");
        assert_eq!(
            vm.zone_entry("web.min.internal", &[]),
            ZoneEntry::Held {
                owner: "web".to_string(),
                address: None,
            },
            "the in-VM daemon reports no address: the VM host answers the name with \
             the node's address while the box runs and its binds are mirrored"
        );
        let route = vm
            .resolve("web.min.internal:8080")
            .expect("a host-address box's name routes");
        assert_eq!(
            route.address(),
            node,
            "the route answers at the node's address"
        );
        assert_eq!(
            route.upstream(8080),
            Some(SocketAddr::new(loopback_addr(), 8080)),
            "the proxy dials the box's own port number on the guest's loopback"
        );
        assert_eq!(
            route.upstream(9090),
            Some(SocketAddr::new(loopback_addr(), 9090)),
            "a host-address route gates no port, so no port is translated"
        );
    }

    #[test]
    fn a_late_node_address_re_points_the_names_the_interim_answered() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", true);
        reg.register_host_net(id("1"), "shared");
        let handed = Ipv4Addr::new(127, 0, 64, 9);
        reg.publish_own_address(id("2"), "handed", handed, declared_ports());
        reg.register_own_ip(id("2"), "handed", declared_ports());
        let lease = Ipv4Addr::new(100, 64, 0, 7);
        reg.report_own_address(id("3"), "leased", lease, leased_ports());

        reg.set_node_address(node);

        assert_eq!(
            reg.resolve("shared.min.internal:8080")
                .expect("a host-address box's name routes")
                .address(),
            node,
            "the host-address box routes at the node's granted address, not the interim it opened on"
        );
        assert_eq!(
            reg.resolve("shared.min.internal:8080")
                .expect("a host-address box's name routes")
                .upstream(8080),
            Some(SocketAddr::new(loopback_addr(), 8080)),
            "the proxy, in the guest, still dials the host-address box on the guest's \
             own loopback: the granted address is the host's, where its forwarder \
             mirrors the guest's listeners (#2748)"
        );
        assert_eq!(
            reg.resolve("handed.min.internal:18080")
                .expect("a handed box's name routes")
                .upstream(18080),
            Some(SocketAddr::new(IpAddr::V4(handed), 18080)),
            "a handed address is used exactly as handed: the node's grant \
             never moves it"
        );
        assert_eq!(
            reg.resolve("leased.min.internal:18080")
                .expect("a leased box's name routes")
                .upstream(18080),
            Some(SocketAddr::new(IpAddr::V4(lease), 8080)),
            "a box at its own lease keeps it: its address was never the node's"
        );
    }

    #[test]
    fn stopped_shared_address_box_is_nodata() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let shared = id("1");
        let own = id("2");
        let port = BTreeSet::from([8080u16]);

        reg.publish_own_address(shared, "shared", node, port.clone());
        reg.register_own_ip(shared, "shared", port.clone());
        let own_address = Ipv4Addr::new(127, 0, 64, 9);
        reg.publish_own_address(own, "own", own_address, port.clone());
        reg.register_own_ip(own, "own", port);

        let ZoneEntry::Held {
            address: shared_address,
            ..
        } = reg.zone_entry("shared.min.internal", &[])
        else {
            panic!("a registered box's name is held");
        };
        assert_eq!(shared_address, Some(node));
        let ZoneEntry::Held {
            address: own_address,
            ..
        } = reg.zone_entry("own.min.internal", &[])
        else {
            panic!("a registered box's name is held");
        };
        assert_eq!(own_address, Some(Ipv4Addr::new(127, 0, 64, 9)));

        reg.mark_stopped(shared);
        reg.mark_stopped(own);
        assert_eq!(
            reg.zone_entry("shared.min.internal", &[]),
            ZoneEntry::Held {
                owner: "shared".to_string(),
                address: None,
            },
            "a stopped shared-address box answers NODATA, not the node's address"
        );
        assert_eq!(
            reg.zone_entry("own.min.internal", &[]),
            ZoneEntry::Held {
                owner: "own".to_string(),
                address: Some(Ipv4Addr::new(127, 0, 64, 9)),
            },
            "a stopped box on its own address keeps answering A"
        );

        assert!(
            reg.resolve("shared.min.internal").is_none(),
            "the proxy must not forward a stopped shared-address box to the node"
        );
        assert!(
            reg.resolve("own.min.internal").is_some(),
            "a stopped box on its own address keeps its route"
        );

        // Rows sort by name, so `shared` pops first.
        let mut rows = reg.zone_table(&[]);
        assert_eq!(rows.len(), 2, "both names stay in the zone: {rows:?}");
        assert_eq!(
            rows.pop().expect("the shared box's row").address,
            None,
            "the zone table reports the shared-address box as held without an A answer"
        );
        assert_eq!(
            rows.pop().expect("the own box's row").address,
            Some(Ipv4Addr::new(127, 0, 64, 9))
        );

        reg.mark_running(shared);
        assert_eq!(
            reg.zone_entry("shared.min.internal", &[]),
            ZoneEntry::Held {
                owner: "shared".to_string(),
                address: Some(node),
            }
        );
    }

    #[test]
    fn shared_address_port_collision_reported_not_translated() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");

        let first_ports = BTreeSet::from([8080u16, 9090]);
        assert!(
            reg.publish_own_address(first, "first", node, first_ports.clone())
                .is_empty(),
            "the first box at a port collides with nothing"
        );
        reg.register_own_ip(first, "first", first_ports.clone());
        assert!(
            reg.publish_own_address(first, "first", node, first_ports.clone())
                .is_empty(),
            "a box does not collide with its own re-published declaration"
        );

        let second_ports = BTreeSet::from([8080u16]);
        assert_eq!(
            reg.publish_own_address(second, "second", node, second_ports.clone()),
            vec![SharedPortCollision {
                port: 8080,
                other: "first.min.internal".to_string(),
            }],
            "one collision, naming the box that held the port and the port itself"
        );
        reg.register_own_ip(second, "second", second_ports.clone());

        let first_route = reg
            .resolve("first.min.internal")
            .expect("the first box's name routes");
        assert_eq!(
            first_route.upstream(8080),
            Some(SocketAddr::new(IpAddr::V4(node), 8080))
        );
        assert_eq!(
            first_route.upstream(9090),
            Some(SocketAddr::new(IpAddr::V4(node), 9090)),
            "the first box keeps the port the collision did not touch"
        );
        let second_route = reg
            .resolve("second.min.internal")
            .expect("the second box's name routes");
        assert_eq!(
            second_route.upstream(8080),
            Some(SocketAddr::new(IpAddr::V4(node), 8080)),
            "the second box's port is published at the number it asked for"
        );
        assert_eq!(
            second_route.upstream(9090),
            None,
            "and it does not inherit the other box's port either"
        );

        let third = id("3");
        let own_address = Ipv4Addr::new(127, 0, 64, 9);
        assert!(
            reg.publish_own_address(third, "third", own_address, second_ports)
                .is_empty(),
            "the same port on a different address is not a collision"
        );
    }

    #[test]
    fn activation_refused_when_declared_port_is_held_at_the_fallback_only() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let ports = BTreeSet::from([8080u16]);
        for (address, first, second) in [
            (Ipv4Addr::LOCALHOST, id("1"), id("2")),
            (node, id("3"), id("4")),
        ] {
            reg.publish_own_address(first, &format!("first-{first}"), address, ports.clone());
            reg.register_own_ip(first, &format!("first-{first}"), ports.clone());
            reg.publish_own_address(second, "second", address, ports.clone());
            assert_eq!(
                reg.fallback_port_refusal(first),
                None,
                "the holder is never refused"
            );
            if address == Ipv4Addr::LOCALHOST {
                assert_eq!(
                    reg.fallback_port_refusal(second),
                    Some((8080, format!("first-{first}"))),
                    "the fallback refuses and names the holder by its box name"
                );
            } else {
                assert_eq!(
                    reg.fallback_port_refusal(second),
                    None,
                    "a node's shared address keeps the yield"
                );
            }
            reg.unpublish_own_address(second);
        }
    }

    #[test]
    fn shared_address_collision_is_recorded_on_the_later_box_first_come() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");
        let ports = BTreeSet::from([8080u16, 9090]);
        reg.publish_own_address(first, "first", node, ports.clone());
        reg.register_own_ip(first, "first", ports.clone());
        let held = vec![SharedPortCollision {
            port: 8080,
            other: "first.min.internal".to_string(),
        }];
        assert_eq!(
            reg.publish_own_address(second, "second", node, BTreeSet::from([8080u16, 7070])),
            held
        );
        reg.register_own_ip(second, "second", BTreeSet::from([8080u16, 7070]));
        assert_eq!(
            reg.shared_port_collisions(second),
            held,
            "the later box records the port it yields and who holds it"
        );
        assert!(
            reg.shared_port_collisions(first).is_empty(),
            "the holder yields nothing"
        );

        assert!(
            reg.publish_own_address(first, "first", node, ports.clone())
                .is_empty(),
            "a holder's re-publish does not collide with the box that yielded to it"
        );
        assert!(reg.shared_port_collisions(first).is_empty());
        assert_eq!(
            reg.publish_own_address(second, "second", node, BTreeSet::from([8080u16, 7070])),
            held
        );

        reg.unpublish_own_address(second);
        assert!(reg.shared_port_collisions(second).is_empty());
    }

    #[test]
    fn a_destroyed_holder_hands_the_yielded_port_back_to_the_yielder() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");
        let third = id("3");
        let port = BTreeSet::from([8080u16]);

        reg.publish_own_address(first, "first", node, port.clone());
        reg.register_own_ip(first, "first", port.clone());
        assert_eq!(
            reg.publish_own_address(second, "second", node, port.clone()),
            vec![SharedPortCollision {
                port: 8080,
                other: "first.min.internal".to_string(),
            }],
            "the later box yields the port the first box holds"
        );
        reg.register_own_ip(second, "second", port.clone());

        reg.unpublish_own_address(first);
        assert!(
            reg.shared_port_collisions(second).is_empty(),
            "a yield to a destroyed holder stops counting: the yielder \
             holds the port of record again, so its next attach binds it"
        );

        assert_eq!(
            reg.publish_own_address(third, "third", node, port.clone()),
            vec![SharedPortCollision {
                port: 8080,
                other: "second.min.internal".to_string(),
            }],
            "the third box collides with the box that yielded, not with \
             the box the stale yield still named"
        );
        reg.register_own_ip(third, "third", port.clone());
        assert_eq!(
            reg.shared_port_collisions(third),
            vec![SharedPortCollision {
                port: 8080,
                other: "second.min.internal".to_string(),
            }],
            "the third box records its yield against the live claimant"
        );

        assert!(
            reg.publish_own_address(second, "second", node, port.clone())
                .is_empty(),
            "the box that yielded to the destroyed holder holds the port \
             of record and collides with nothing"
        );
    }

    #[test]
    fn a_holder_moved_to_its_own_address_hands_the_yielded_port_back() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");
        let third = id("3");
        let port = BTreeSet::from([8080u16]);

        reg.publish_own_address(first, "first", node, port.clone());
        reg.register_own_ip(first, "first", port.clone());
        assert_eq!(
            reg.publish_own_address(second, "second", node, port.clone()),
            vec![SharedPortCollision {
                port: 8080,
                other: "first.min.internal".to_string(),
            }]
        );
        reg.register_own_ip(second, "second", port.clone());

        assert!(
            reg.publish_own_address(first, "first", Ipv4Addr::new(127, 0, 64, 9), port.clone())
                .is_empty(),
            "a publish at an address of its own collides with nothing"
        );
        assert!(
            reg.shared_port_collisions(second).is_empty(),
            "the yield's holder no longer publishes at this address, so \
             the yield stops standing and the box holds the port of record"
        );

        assert_eq!(
            reg.publish_own_address(third, "third", node, port),
            vec![SharedPortCollision {
                port: 8080,
                other: "second.min.internal".to_string(),
            }],
            "the moved holder's stale yield does not mask the live claim"
        );
    }

    #[test]
    fn shared_address_port_has_one_holder_earliest_created() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let (oldest, middle, newest) = (id("1"), id("2"), id("3"));
        let port = BTreeSet::from([8080u16]);
        let held_by = |name: &str| {
            vec![SharedPortCollision {
                port: 8080,
                other: format!("{name}.min.internal"),
            }]
        };

        for (session, name) in [(middle, "middle"), (newest, "newest"), (oldest, "oldest")] {
            reg.publish_own_address(session, name, node, port.clone());
            reg.register_own_ip(session, name, port.clone());
        }
        assert!(reg.shared_port_collisions(middle).is_empty());
        assert_eq!(reg.shared_port_collisions(newest), held_by("middle"));
        assert_eq!(reg.shared_port_collisions(oldest), held_by("middle"));

        let elsewhere = id("4");
        let other_port = id("5");
        reg.publish_own_address(elsewhere, "elsewhere", Ipv4Addr::new(127, 0, 64, 9), port);
        reg.publish_own_address(other_port, "other-port", node, BTreeSet::from([9090u16]));

        let (address, hand_overs) = reg.unpublish_own_address(middle);
        assert_eq!(address, Some(node));
        assert_eq!(
            hand_overs,
            vec![PortHandOver {
                holder: oldest,
                address: node,
                port: 8080,
            }],
            "one hand-over, to the lowest session id still publishing the port"
        );
        assert!(
            reg.shared_port_collisions(oldest).is_empty(),
            "the new holder yields nothing"
        );
        assert_eq!(
            reg.shared_port_collisions(newest),
            held_by("oldest"),
            "the other box still yields, and names the new holder"
        );

        assert_eq!(reg.unpublish_own_address(newest), (Some(node), Vec::new()));
        assert_eq!(reg.unpublish_own_address(oldest), (Some(node), Vec::new()));
        assert_eq!(
            reg.publish_own_address(newest, "newest", node, BTreeSet::from([8080u16])),
            Vec::new(),
            "a port nobody publishes any more is free for the next box"
        );
    }

    #[test]
    fn shared_address_yielders_name_the_current_holder() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let boxes = [(id("1"), "one"), (id("2"), "two"), (id("3"), "three")];
        let port = BTreeSet::from([8080u16]);
        let orders: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
            for (session, name) in boxes {
                reg.publish_own_address(session, name, node, port.clone());
                reg.register_own_ip(session, name, port.clone());
            }
            let mut remaining: Vec<usize> = vec![0, 1, 2];
            let mut holder = 0;
            for destroyed in order {
                let (_, hand_overs) = reg.unpublish_own_address(boxes[destroyed].0);
                reg.deregister(boxes[destroyed].1);
                remaining.retain(|index| *index != destroyed);
                let Some(lowest) = remaining.first().copied() else {
                    assert!(hand_overs.is_empty(), "nobody is left to hand the port to");
                    break;
                };
                if destroyed == holder {
                    holder = lowest;
                    assert_eq!(
                        hand_overs,
                        vec![PortHandOver {
                            holder: boxes[holder].0,
                            address: node,
                            port: 8080,
                        }],
                        "order {order:?}: the lowest remaining id takes the port"
                    );
                } else {
                    assert!(
                        hand_overs.is_empty(),
                        "order {order:?}: a yielding box's destroy moves nothing"
                    );
                }
                for index in &remaining {
                    let expected = if *index == holder {
                        Vec::new()
                    } else {
                        vec![SharedPortCollision {
                            port: 8080,
                            other: format!("{}.min.internal", boxes[holder].1),
                        }]
                    };
                    assert_eq!(
                        reg.shared_port_collisions(boxes[*index].0),
                        expected,
                        "order {order:?}: after destroying {}, {} reads the holder {}",
                        boxes[destroyed].1,
                        boxes[*index].1,
                        boxes[holder].1,
                    );
                }
            }
        }
    }

    #[test]
    fn a_destroyed_holder_hands_the_port_to_a_running_box_before_a_stopped_one() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let (one, two, three) = (id("1"), id("2"), id("3"));
        let port = BTreeSet::from([8080u16]);
        let held_by = |name: &str| {
            vec![SharedPortCollision {
                port: 8080,
                other: format!("{name}.min.internal"),
            }]
        };

        for (session, name) in [(two, "two"), (one, "one"), (three, "three")] {
            reg.publish_own_address(session, name, node, port.clone());
            reg.register_own_ip(session, name, port.clone());
        }
        reg.mark_stopped(one);

        let (_, hand_overs) = reg.unpublish_own_address(two);
        assert_eq!(
            hand_overs,
            vec![PortHandOver {
                holder: three,
                address: node,
                port: 8080,
            }],
            "the running box takes the port, though the stopped box was created earlier"
        );
        assert!(reg.shared_port_collisions(three).is_empty());
        assert_eq!(reg.shared_port_collisions(one), held_by("three"));

        reg.mark_running(one);
        assert!(reg.shared_port_collisions(three).is_empty());
        assert_eq!(reg.shared_port_collisions(one), held_by("three"));

        let four = id("4");
        reg.publish_own_address(four, "four", node, port.clone());
        reg.register_own_ip(four, "four", port);
        reg.mark_stopped(one);
        reg.mark_stopped(four);
        let (_, hand_overs) = reg.unpublish_own_address(three);
        assert_eq!(
            hand_overs,
            vec![PortHandOver {
                holder: one,
                address: node,
                port: 8080,
            }],
            "no running box is left, so the earliest-created stopped box holds the port"
        );
    }

    #[test]
    fn a_restored_bound_port_returns_to_the_box_that_bound_it() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let (older, newer) = (id("1"), id("2"));
        let port = BTreeSet::from([8080u16]);
        let held_by_newer = vec![SharedPortCollision {
            port: 8080,
            other: "newer.min.internal".to_string(),
        }];

        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        reg.publish_own_address(newer, "newer", node, port.clone());
        reg.register_own_ip(newer, "newer", port.clone());
        let bound = reg.mark_held_ports_bound(newer);
        assert_eq!(bound, BTreeSet::from([SocketAddrV4::new(node, 8080)]));
        assert_eq!(
            reg.publish_own_address(older, "older", node, port.clone()),
            held_by_newer
        );
        assert!(
            reg.mark_held_ports_bound(older).is_empty(),
            "a box that yields a port binds nothing for it"
        );

        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        reg.restore_bound_ports(older, &BTreeSet::new());
        assert!(
            reg.publish_own_address(older, "older", node, port.clone())
                .is_empty()
        );
        reg.register_own_ip(older, "older", port.clone());
        reg.restore_bound_ports(newer, &bound);
        assert!(
            reg.publish_own_address(newer, "newer", node, port.clone())
                .is_empty(),
            "the box that bound the port holds it again"
        );
        reg.register_own_ip(newer, "newer", port.clone());
        assert_eq!(reg.shared_port_collisions(older), held_by_newer);
        assert!(reg.shared_port_collisions(newer).is_empty());
    }

    #[test]
    fn a_restored_bound_port_does_not_displace_a_holder_that_bound_it() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let (older, newer) = (id("1"), id("2"));
        let port = BTreeSet::from([8080u16]);
        let bound = BTreeSet::from([SocketAddrV4::new(node, 8080)]);
        let held_by_older = vec![SharedPortCollision {
            port: 8080,
            other: "older.min.internal".to_string(),
        }];

        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        reg.publish_own_address(older, "older", node, port.clone());
        reg.register_own_ip(older, "older", port.clone());
        reg.mark_held_ports_bound(older);
        reg.restore_bound_ports(newer, &bound);
        assert_eq!(
            reg.publish_own_address(newer, "newer", node, port.clone()),
            held_by_older
        );

        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        reg.restore_bound_ports(older, &bound);
        reg.publish_own_address(older, "older", node, port.clone());
        reg.register_own_ip(older, "older", port.clone());
        reg.restore_bound_ports(newer, &bound);
        assert_eq!(
            reg.publish_own_address(newer, "newer", node, port.clone()),
            held_by_older
        );

        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        reg.publish_own_address(older, "older", node, port.clone());
        reg.register_own_ip(older, "older", port.clone());
        reg.publish_own_address(newer, "newer", node, port.clone());
        reg.register_own_ip(newer, "newer", port.clone());
        reg.restore_bound_ports(newer, &bound);
        assert_eq!(
            reg.publish_own_address(newer, "newer", node, port.clone()),
            held_by_older,
            "a record read after the box published is not a claim"
        );
        reg.mark_held_ports_bound(older);
        reg.publish_own_address(older, "older", Ipv4Addr::new(127, 0, 64, 9), port.clone());
        assert!(reg.shared_port_collisions(newer).is_empty());
        assert_eq!(
            reg.publish_own_address(older, "older", node, port),
            vec![SharedPortCollision {
                port: 8080,
                other: "newer.min.internal".to_string(),
            }],
            "the box that moved away comes back as a yielder"
        );
    }

    #[test]
    fn a_holder_that_drops_a_port_hands_only_that_port_over() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let (first, second, third) = (id("1"), id("2"), id("3"));
        let both = BTreeSet::from([8080u16, 9090]);
        for (session, name) in [(first, "first"), (third, "third"), (second, "second")] {
            reg.publish_own_address(session, name, node, both.clone());
            reg.register_own_ip(session, name, both.clone());
        }

        reg.publish_own_address(first, "first", node, BTreeSet::from([9090u16]));
        assert!(
            reg.shared_port_collisions(first).is_empty(),
            "the box still holds the port it kept, and no longer publishes the other"
        );
        assert_eq!(
            reg.shared_port_collisions(second),
            vec![SharedPortCollision {
                port: 9090,
                other: "first.min.internal".to_string(),
            }],
            "the lowest id still publishing the dropped port holds it now"
        );
        assert_eq!(
            reg.shared_port_collisions(third),
            vec![
                SharedPortCollision {
                    port: 8080,
                    other: "second.min.internal".to_string(),
                },
                SharedPortCollision {
                    port: 9090,
                    other: "first.min.internal".to_string(),
                },
            ],
            "the third box yields each port to its own holder"
        );
    }

    #[test]
    fn a_dynamic_hold_makes_a_declared_publish_yield() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");
        let port = BTreeSet::from([8080u16]);

        reg.register_host_net(first, "first");
        reg.record_dynamic_hold(first, node, 8080);
        assert_eq!(
            reg.publish_own_address(second, "second", node, port.clone()),
            vec![SharedPortCollision {
                port: 8080,
                other: "first.min.internal".to_string(),
            }],
            "a declared publish yields to a dynamic hold"
        );
        reg.register_own_ip(second, "second", port);
        assert!(reg.shared_port_collisions(first).is_empty());

        reg.record_dynamic_hold(second, node, 8080);
        assert_eq!(
            reg.shared_port_collisions(second),
            vec![SharedPortCollision {
                port: 8080,
                other: "first.min.internal".to_string(),
            }],
            "a dynamic record never displaces the holder of record"
        );

        let third = id("3");
        let elsewhere = Ipv4Addr::new(127, 0, 64, 9);
        reg.publish_own_address(third, "third", elsewhere, BTreeSet::from([8080u16]));
        reg.record_dynamic_hold(third, node, 8080);
        assert!(reg.shared_port_collisions(third).is_empty());
    }

    #[test]
    fn releasing_a_dynamic_hold_hands_the_port_to_the_declared_publisher() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let (sender, mut sent) = tokio::sync::mpsc::unbounded_channel();
        reg.notify_hand_overs(sender);
        let first = id("1");
        let second = id("2");
        let port = BTreeSet::from([8080u16]);

        reg.register_host_net(first, "first");
        reg.record_dynamic_hold(first, node, 8080);
        assert_eq!(
            reg.publish_own_address(second, "second", node, port.clone()),
            vec![SharedPortCollision {
                port: 8080,
                other: "first.min.internal".to_string(),
            }]
        );
        reg.register_own_ip(second, "second", port);

        assert_eq!(
            reg.release_dynamic_hold(first, node, 8080),
            vec![PortHandOver {
                holder: second,
                address: node,
                port: 8080,
            }],
            "the closed listener's port passes to the declared publisher"
        );
        assert_eq!(
            sent.try_recv().ok().map(|(hand_over, _)| hand_over),
            Some(PortHandOver {
                holder: second,
                address: node,
                port: 8080,
            }),
            "the hand-over is sent as it is made"
        );
        assert!(sent.try_recv().is_err());
        assert!(reg.shared_port_collisions(second).is_empty());

        let (sender, mut sent) = tokio::sync::mpsc::unbounded_channel();
        reg.notify_hand_overs(sender);
        reg.record_dynamic_hold(second, node, 9090);
        assert!(reg.release_dynamic_hold(second, node, 9090).is_empty());
        assert!(sent.try_recv().is_err());
        let third = id("3");
        assert!(
            reg.publish_own_address(third, "third", node, BTreeSet::from([9090u16]))
                .is_empty(),
            "a port nobody holds takes its next publish cleanly"
        );

        let second_ports = BTreeSet::from([7070u16]);
        reg.publish_own_address(second, "second", node, second_ports.clone());
        reg.record_dynamic_hold(second, node, 7070);
        assert!(
            reg.release_dynamic_hold(second, node, 7070).is_empty(),
            "the declaration is the claim: the release is a no-op"
        );
        assert!(
            reg.shared_port_collisions(second).is_empty(),
            "the declared holder keeps its port"
        );
    }

    #[test]
    fn unpublish_sweeps_the_destroyed_boxs_dynamic_holds_too() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");

        reg.register_host_net(first, "first");
        reg.record_dynamic_hold(first, node, 8080);
        reg.publish_own_address(second, "second", node, BTreeSet::from([8080u16]));
        reg.register_own_ip(second, "second", BTreeSet::from([8080u16]));
        assert_eq!(
            reg.unpublish_own_address(first),
            (
                None,
                vec![PortHandOver {
                    holder: second,
                    address: node,
                    port: 8080,
                }]
            ),
            "the destroyed box's dynamic hold passes to the declared publisher"
        );
        assert!(reg.shared_port_collisions(second).is_empty());

        reg.record_dynamic_hold(first, node, 9090);
        assert_eq!(
            reg.unpublish_own_address(first),
            (None, Vec::new()),
            "a dynamic hold nobody waits on is simply released"
        );
        let third = id("3");
        assert!(
            reg.publish_own_address(third, "third", node, BTreeSet::from([9090u16]))
                .is_empty(),
            "the released port takes its next publish cleanly"
        );
    }

    #[test]
    fn every_hand_over_is_sent_to_the_subscriber() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let elsewhere = Ipv4Addr::new(127, 0, 64, 9);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let (sender, mut sent) = tokio::sync::mpsc::unbounded_channel();
        reg.notify_hand_overs(sender);
        let (first, second, third) = (id("1"), id("2"), id("3"));
        let both = BTreeSet::from([8080u16, 9090]);
        for (session, name) in [(first, "first"), (second, "second"), (third, "third")] {
            reg.publish_own_address(session, name, node, both.clone());
            reg.register_own_ip(session, name, both.clone());
        }
        assert!(sent.try_recv().is_err(), "a publish hands nothing over");
        assert!(reg.holds_shared_port(first, node, 8080));
        assert!(!reg.holds_shared_port(second, node, 8080));

        reg.publish_own_address(first, "first", node, BTreeSet::from([9090u16]));
        assert_eq!(
            sent.try_recv().ok().map(|(hand_over, _)| hand_over),
            Some(PortHandOver {
                holder: second,
                address: node,
                port: 8080,
            })
        );
        assert!(sent.try_recv().is_err());
        assert!(reg.holds_shared_port(second, node, 8080));
        assert!(!reg.holds_shared_port(first, node, 8080));

        reg.publish_own_address(first, "first", elsewhere, BTreeSet::from([9090u16]));
        assert_eq!(
            sent.try_recv().ok().map(|(hand_over, _)| hand_over),
            Some(PortHandOver {
                holder: second,
                address: node,
                port: 9090,
            })
        );
        assert!(sent.try_recv().is_err());

        let _yielded = reg.unpublish_own_address(first);
        assert!(sent.try_recv().is_err());
        let (_, hand_overs) = reg.unpublish_own_address(second);
        let mut received = vec![
            sent.try_recv().expect("the first hand-over").0,
            sent.try_recv().expect("the second hand-over").0,
        ];
        received.sort_by_key(|hand_over| hand_over.port);
        let mut returned = hand_overs;
        returned.sort_by_key(|hand_over| hand_over.port);
        assert_eq!(received, returned, "what is sent is what is returned");
        assert!(received.iter().all(|hand_over| hand_over.holder == third));
        assert!(!reg.holds_shared_port(second, node, 8080));
        assert!(reg.holds_shared_port(third, node, 9090));

        drop(sent);
        let _last = reg.unpublish_own_address(third);
    }

    #[test]
    fn shared_address_sweeps_list_boxes_oldest_first() {
        let mut reg = HostnameRegistry::new("dev", false);
        let port = BTreeSet::from([8080u16]);
        let shuffled = ["5", "2", "6", "1", "4", "3"];
        for (index, last) in shuffled.into_iter().enumerate() {
            let own = Ipv4Addr::new(127, 0, 64, 10 + u8::try_from(index).expect("six boxes"));
            let name = format!("box-{last}");
            reg.publish_own_address(id(last), &name, own, port.clone());
            reg.register_own_ip(id(last), &name, port.clone());
        }
        let oldest_first: Vec<SessionId> = ["1", "2", "3", "4", "5", "6"].map(id).to_vec();
        let in_range = reg.own_publishes_in_reserved_range();
        assert_eq!(
            in_range
                .iter()
                .map(|(session, ..)| *session)
                .collect::<Vec<_>>(),
            oldest_first,
            "the reserved-range sweep lists boxes by session id"
        );

        for (session, name, _, ports) in in_range {
            reg.publish_own_address(session, &name, Ipv4Addr::LOCALHOST, ports);
        }
        assert_eq!(
            reg.interim_own_publishes()
                .into_iter()
                .map(|publish| publish.session)
                .collect::<Vec<_>>(),
            oldest_first,
            "the interim sweep lists boxes by session id"
        );
        assert!(
            reg.shared_port_collisions(id("1")).is_empty(),
            "the box created earliest holds the port the sweep made shared"
        );
        for last in ["2", "3", "4", "5", "6"] {
            assert_eq!(
                reg.shared_port_collisions(id(last)),
                vec![SharedPortCollision {
                    port: 8080,
                    other: "box-1.min.internal".to_string(),
                }],
                "box-{last} yields to the box created earliest"
            );
        }
    }

    #[test]
    fn legacy_three_label_resolves_to_the_same_entry() {
        let mut reg = HostnameRegistry::new("local", false);
        reg.register_host_net(SessionId::nil(), "web");

        let legacy = reg
            .resolve("web.local.min.internal")
            .expect("legacy form routes");
        assert_eq!(legacy.session(), "web");
        assert_eq!(
            reg.resolve("web.min.internal"),
            Some(legacy),
            "both forms resolve to the same entry"
        );

        assert!(reg.resolve("web.local.min.internal:8080").is_some());
        assert_eq!(reg.resolve("ghost.local.min.internal"), None);
        assert_eq!(reg.resolve("local.min.internal"), None);
    }

    /// Port stripping handles `name:port` and a bracketed IPv6 literal, where the port
    /// follows the closing bracket. The registry never holds a literal, so this guards
    /// against truncating `[::1]` at the first colon.
    #[test]
    fn host_component_strips_port_including_bracketed_ipv6() {
        assert_eq!(host_component("svc.min.internal"), "svc.min.internal");
        assert_eq!(host_component("svc.min.internal:8080"), "svc.min.internal");
        assert_eq!(host_component("[::1]:8080"), "[::1]");
        assert_eq!(host_component("[::1]"), "[::1]");
    }

    #[test]
    fn deregister_unknown_session_is_a_noop() {
        let mut reg = HostnameRegistry::new("dev", false);
        assert_eq!(reg.deregister("ghost"), None);
    }

    #[test]
    fn deregister_case_colliding_names_keeps_the_survivors_route() {
        let mut reg = HostnameRegistry::new("dev", false);

        reg.register_host_net(SessionId::nil(), "Case-R");
        reg.register_host_net(SessionId::nil(), "case-r");

        assert_eq!(
            reg.resolve("case-r.min.internal")
                .map(|r| r.session().to_string()),
            Some("case-r".to_string())
        );

        assert_eq!(
            reg.deregister("Case-R").map(|h| h.as_str().to_string()),
            Some("case-r.min.internal".to_string())
        );
        assert_eq!(
            reg.resolve("case-r.min.internal")
                .map(|r| r.session().to_string()),
            Some("case-r".to_string())
        );

        assert_eq!(
            reg.deregister("case-r").map(|h| h.as_str().to_string()),
            Some("case-r.min.internal".to_string())
        );
        assert_eq!(reg.resolve("case-r.min.internal"), None);
    }

    #[cfg(target_os = "linux")]
    fn lease_root(tmp: &tempfile::TempDir) -> paths::DaemonAbsPath {
        paths::DaemonAbsPath::try_new(tmp.path().to_str().unwrap()).unwrap()
    }

    #[cfg(target_os = "linux")]
    fn lease_book(state_root: &paths::DaemonAbsPath) -> LoopbackLeaseBook {
        LoopbackLeaseBook::open(state_root, RangeVerdict::Present)
            .expect("opening the lease record")
    }

    #[cfg(target_os = "linux")]
    fn session_id(millis: u128) -> SessionId {
        SessionId::parse_str(&format!("00000000-0000-0000-0000-{millis:012}")).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn two_daemons_on_one_host_never_share_a_granted_address() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let daemon_a = lease_book(&state_root);
        let daemon_b = lease_book(&state_root);

        let a1 = daemon_a.grant(LeaseNamespace::Box {
            session: session_id(1),
        });
        let b1 = daemon_b.grant(LeaseNamespace::Box {
            session: session_id(2),
        });
        let a2 = daemon_a.grant(LeaseNamespace::Box {
            session: session_id(3),
        });
        let b2 = daemon_b.grant(LeaseNamespace::Box {
            session: session_id(4),
        });
        let grants = [a1, b1, a2, b2];
        let addresses: Vec<Ipv4Addr> = grants
            .iter()
            .map(|grant| match grant {
                LoopbackGrant::Granted(address) => *address,
                other => panic!("a fresh host grants every namespace: {other:?}"),
            })
            .collect();
        let distinct: BTreeSet<_> = addresses.iter().copied().collect();
        assert_eq!(
            distinct.len(),
            addresses.len(),
            "two daemons on one host hold one address between them: {addresses:?}"
        );
        for address in &addresses {
            assert_ne!(
                *address,
                boxes::core::loopback::ANSWERER_ADDRESS,
                "the answerer's own address was granted"
            );
            assert!(
                in_reserved_local_range(*address),
                "{address} is not from the reserved local range"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_grant_survives_a_daemon_restart_and_answers_the_same_address() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let namespace = LeaseNamespace::Box {
            session: session_id(5),
        };

        let first = lease_book(&state_root);
        let granted = match first.grant(namespace) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("a fresh host grants the box: {other:?}"),
        };
        drop(first);
        let restarted = lease_book(&state_root);
        match restarted.grant(namespace) {
            LoopbackGrant::Granted(address) => assert_eq!(
                address, granted,
                "the resumed box did not get its recorded address back"
            ),
            other => panic!("the record survives the restart: {other:?}"),
        }

        let entries = restarted.read().expect("the record the restart re-opened");
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.namespace == namespace)
                .count(),
            1,
            "the resumed box spent a second grant"
        );

        assert_eq!(restarted.release(namespace), Some(granted));
        let next = match restarted.grant(LeaseNamespace::Box {
            session: session_id(6),
        }) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("the freed address is grantable: {other:?}"),
        };
        assert_eq!(next, granted, "the released address is the lowest free");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_spent_pool_reports_spent_rather_than_granting_the_answerer_s_address() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);

        let mut granted = BTreeSet::new();
        for millis in 1..=boxes::core::loopback::POOL_LEN {
            let namespace = LeaseNamespace::Box {
                session: session_id(u128::from(millis)),
            };
            match book.grant(namespace) {
                LoopbackGrant::Granted(address) => {
                    assert_ne!(
                        address,
                        boxes::core::loopback::ANSWERER_ADDRESS,
                        "no lease may include the answerer's own address"
                    );
                    assert!(granted.insert(address), "{address} granted twice");
                }
                other => panic!("the host's budget covers every namespace: {other:?}"),
            }
        }

        assert_eq!(book.grant(LeaseNamespace::Node), LoopbackGrant::PoolSpent);

        let released = session_id(1);
        assert!(
            book.release(LeaseNamespace::Box { session: released })
                .is_some(),
            "the box's grant is in the record"
        );
        match book.grant(LeaseNamespace::Node) {
            LoopbackGrant::Granted(address) => assert!(
                granted.contains(&address),
                "{address} is one of the released addresses"
            ),
            other => panic!("the released address is grantable: {other:?}"),
        }
    }

    /// A `daemon_start` stamp later than every grant the test has made, so the sweep
    /// decides those lines on liveness alone.
    #[cfg(target_os = "linux")]
    fn a_later_daemon_start() -> u64 {
        unix_now_secs() + 1
    }

    /// Open file descriptors of this process under `dir`, as `(fd, flags, path)`. The low
    /// two bits of the octal status flags are the access mode.
    #[cfg(target_os = "linux")]
    fn fds_under(dir: &std::path::Path) -> Vec<(u32, u32, String)> {
        let mut held: Vec<(u32, u32, String)> = std::fs::read_dir("/proc/self/fd")
            .expect("the kernel always serves its fd table")
            .flatten()
            .filter_map(|entry| {
                let fd = entry.file_name().to_string_lossy().parse::<u32>().ok()?;
                let target = std::fs::read_link(entry.path()).ok()?;
                if !target.starts_with(dir) {
                    return None;
                }
                let flags = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))
                    .ok()
                    .and_then(|info| {
                        info.lines().find_map(|line| {
                            line.strip_prefix("flags:").and_then(|rest| {
                                // Octal, as printed: a decimal read misplaces the access mode.
                                u32::from_str_radix(rest.trim(), 8).ok()
                            })
                        })
                    })
                    .unwrap_or(0);
                Some((fd, flags, target.to_string_lossy().into_owned()))
            })
            .collect();
        held.sort();
        held
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_start_sweep_frees_only_dead_boxes_grants() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);
        let dead = session_id(1);
        let live = session_id(2);
        let dead_namespace = LeaseNamespace::Box { session: dead };
        let live_namespace = LeaseNamespace::Box { session: live };
        let dead_address = match book.grant(dead_namespace) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("a fresh host grants the box: {other:?}"),
        };
        let live_address = match book.grant(live_namespace) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("a fresh host grants the box: {other:?}"),
        };
        let node_address = match book.grant(LeaseNamespace::Node) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("the node grants after the boxes: {other:?}"),
        };

        let live_ids = BTreeSet::from([live]);
        let freed = book.release_dead_boxes(&live_ids, a_later_daemon_start());
        assert_eq!(
            freed,
            vec![dead_address],
            "only the destroyed box's grant is swept"
        );

        assert_eq!(
            book.grant(live_namespace),
            LoopbackGrant::Granted(live_address)
        );
        assert_eq!(
            book.grant(LeaseNamespace::Box {
                session: session_id(3)
            }),
            LoopbackGrant::Granted(dead_address),
            "the swept address is the lowest free"
        );
        assert_eq!(
            book.grant(LeaseNamespace::Node),
            LoopbackGrant::Granted(node_address),
            "the node's grant is not a box's, and is never swept"
        );

        let swept: BTreeSet<Ipv4Addr> = book
            .release_dead_boxes(&BTreeSet::new(), a_later_daemon_start())
            .into_iter()
            .collect();
        assert_eq!(
            swept,
            BTreeSet::from([dead_address, live_address]),
            "every box's grant goes, the node's stays"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_start_sweep_spares_a_grant_made_as_this_daemon_was_starting() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);
        let namespace = LeaseNamespace::Box {
            session: session_id(1),
        };
        let granted = match book.grant(namespace) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("a fresh host grants the box: {other:?}"),
        };
        let daemon_start = book
            .read()
            .expect("the record the grant wrote")
            .first()
            .expect("the grant wrote one line")
            .granted_at;
        let live: BTreeSet<SessionId> = BTreeSet::new();
        assert_eq!(
            book.release_dead_boxes(&live, daemon_start),
            Vec::<Ipv4Addr>::new(),
            "a grant made while this daemon was starting is not read as dead"
        );
        assert_eq!(
            book.grant(namespace),
            LoopbackGrant::Granted(granted),
            "the spared grant still answers the same address"
        );

        assert_eq!(
            book.release_dead_boxes(&live, daemon_start + 1),
            vec![granted],
            "the next daemon's start predates nothing, and sweeps it"
        );
        assert_eq!(
            book.read().unwrap(),
            Vec::new(),
            "the swept line is gone from the record"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_record_from_before_grants_were_stamped_still_sweeps() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let record = state_root.sub_path_unchecked(LEASE_RECORD_FILE);
        let live = session_id(1);
        let dead = session_id(2);
        let pre_stamp_record = format!(
            concat!(
                r#"[{{"namespace":{{"box":{{"session":"{}"}}}},"#,
                r#""address":"127.0.64.2"}},"#,
                r#"{{"namespace":{{"box":{{"session":"{}"}}}},"#,
                r#""address":"127.0.64.3"}}]"#
            ),
            live, dead
        );
        std::fs::write(record.as_utf8_path(), pre_stamp_record).unwrap();
        let book = lease_book(&state_root);
        let entries = book.read().unwrap();
        assert_eq!(entries.len(), 2, "the pre-stamp record parses");
        assert!(
            entries.iter().all(|entry| entry.granted_at == 0),
            "a pre-stamp line reads as stamped at the epoch"
        );
        assert_eq!(
            book.grant(LeaseNamespace::Box { session: live }),
            LoopbackGrant::Granted(boxes::core::loopback::POOL_FIRST)
        );
        let freed = book.release_dead_boxes(&BTreeSet::from([live]), a_later_daemon_start());
        assert_eq!(freed, vec![std::net::Ipv4Addr::new(127, 0, 64, 3)]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_live_publish_the_record_does_not_name_is_reported_at_start() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);
        let recorded = match book.grant(LeaseNamespace::Node) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("a fresh host grants the node: {other:?}"),
        };

        let recorded_listener =
            std::net::TcpListener::bind((recorded, 0)).expect("the recorded address binds");
        let foreign = std::net::Ipv4Addr::new(127, 0, 64, 250);
        let foreign_listener =
            std::net::TcpListener::bind((foreign, 0)).expect("the unrecorded address binds");

        let reported = book.unrecorded_publishes();
        assert!(
            reported.contains(&foreign),
            "the unrecorded publish is reported: {reported:?}"
        );
        assert!(
            !reported.contains(&recorded),
            "the record's own publish is not: {reported:?}"
        );

        drop(recorded_listener);
        drop(foreign_listener);
    }

    /// The state volume must not carry a write-open descriptor across the daemon's stop.
    /// The book's one held descriptor is the read-only lock file, and `close` drops it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_closed_book_holds_no_file_descriptor_on_the_state_volume() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);
        let namespace = LeaseNamespace::Box {
            session: session_id(1),
        };
        assert_eq!(
            book.grant(namespace),
            LoopbackGrant::Granted(boxes::core::loopback::POOL_FIRST)
        );

        // `flock` asks the kernel about the file, not through it, so a read-only
        // descriptor still holds the lock.
        let held = fds_under(tmp.path());
        assert_eq!(
            held.len(),
            1,
            "the book holds one descriptor over the state volume: {held:?}"
        );
        let (_, flags, _) = &held[0];
        assert_eq!(
            flags & 0o3,
            0,
            "the lock file's descriptor is opened read-only: {flags:o}"
        );

        book.close();
        book.close();
        assert!(
            fds_under(tmp.path()).is_empty(),
            "after the shutdown-arm close, the state volume carries no descriptor the book holds"
        );

        assert_eq!(
            book.grant(LeaseNamespace::Box {
                session: session_id(2)
            }),
            LoopbackGrant::RecordUnavailable
        );
        assert_eq!(book.release(namespace), None);
        assert!(
            book.release_dead_boxes(&BTreeSet::new(), a_later_daemon_start())
                .is_empty()
        );
        assert!(book.unrecorded_publishes().is_empty());
        assert_eq!(book.read().unwrap().len(), 1, "the record stands");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_absent_range_grants_nothing_and_publishes_on_the_interim() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = LoopbackLeaseBook::open(&state_root, RangeVerdict::Absent).unwrap();
        assert_eq!(book.grant(LeaseNamespace::Node), LoopbackGrant::RangeAbsent);
        assert_eq!(
            book.grant(LeaseNamespace::Box {
                session: session_id(1)
            }),
            LoopbackGrant::RangeAbsent
        );
        assert_eq!(book.read().unwrap(), Vec::new());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_book_opens_interim_until_the_range_verdict_lands() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let namespace = LeaseNamespace::Node;
        let book = LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap();
        assert_eq!(book.grant(namespace), LoopbackGrant::RangePending);
        assert_eq!(book.read().unwrap(), Vec::new());

        book.set_range_verdict(RangeVerdict::Present);
        let granted = match book.grant(namespace) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("the landed verdict lets the same ask grant: {other:?}"),
        };
        assert_eq!(granted, boxes::core::loopback::POOL_FIRST);

        book.set_range_verdict(RangeVerdict::Present);
        assert_eq!(
            book.grant(namespace),
            LoopbackGrant::Granted(granted),
            "the namespace still holds the address the first landed verdict granted"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_pending_verdict_withholds_every_grant_and_keeps_the_recorded_line() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let namespace = LeaseNamespace::Box {
            session: session_id(1),
        };

        let first = lease_book(&state_root);
        let recorded = match first.grant(namespace) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("a present range grants the box its address: {other:?}"),
        };
        assert_eq!(recorded, boxes::core::loopback::POOL_FIRST);
        let fresh = LeaseNamespace::Box {
            session: session_id(2),
        };

        let restarted = LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap();
        assert_eq!(
            restarted.grant(namespace),
            LoopbackGrant::RangePending,
            "a resumed box publishes the interim while the verdict is pending"
        );
        assert_eq!(
            restarted.grant(fresh),
            LoopbackGrant::RangePending,
            "a namespace the record does not name waits for the verdict"
        );
        assert_eq!(
            restarted.read().unwrap(),
            first.read().unwrap(),
            "the pending window spends nothing and drops nothing: the record \
             carries the one line it held"
        );

        restarted.set_range_verdict(RangeVerdict::Present);
        assert_eq!(
            restarted.grant(namespace),
            LoopbackGrant::Granted(recorded),
            "the landed verdict restores a recorded namespace's address"
        );
        let [a, b, c, d] = recorded.octets();
        let next_up = std::net::Ipv4Addr::new(a, b, c, d + 1);
        assert_eq!(
            restarted.grant(fresh),
            LoopbackGrant::Granted(next_up),
            "the landed verdict grants the fresh ask the next address up"
        );

        restarted.set_range_verdict(RangeVerdict::Absent);
        assert_eq!(
            restarted.grant(namespace),
            LoopbackGrant::RangeAbsent,
            "a landed absent verdict refuses a recorded namespace too"
        );
        assert_eq!(
            restarted.grant(LeaseNamespace::Node),
            LoopbackGrant::RangeAbsent
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_landed_present_verdict_vouches_for_a_handed_range_address() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let handed = boxes::core::loopback::POOL_FIRST;

        let present = lease_book(&state_root);
        assert!(
            present.vouches_for(handed),
            "a present range vouches for the hand"
        );

        let pending = LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap();
        assert!(
            !pending.vouches_for(handed),
            "a pending verdict has not vouched for the hand, however it was chosen"
        );

        pending.set_range_verdict(RangeVerdict::Absent);
        assert!(
            !pending.vouches_for(handed),
            "a landed absent verdict overrules the hand: the surface cannot bind it"
        );

        assert!(
            pending.vouches_for(Ipv4Addr::LOCALHOST),
            "an address outside the reserved range needs no vouching"
        );
    }

    /// The deadline is moved to tens of milliseconds so expiry is tested without the
    /// real five seconds.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unvouched_hand_waits_for_the_verdict_and_is_answered_by_the_bound() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let handed = boxes::core::loopback::POOL_FIRST;

        let pending = std::sync::Arc::new(
            LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap(),
        );
        pending.reset_hand_verdict_deadline(30_000);
        let waiting = {
            let pending = std::sync::Arc::clone(&pending);
            crate::traced::spawn(async move { pending.await_vouch_for(handed).await })
        };
        // Land the verdict only once the waiter is parked, so the landing answers it.
        while pending.verdict_waiters() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        pending.set_range_verdict(RangeVerdict::Present);
        assert!(
            waiting.await.unwrap(),
            "a verdict that lands inside the bound vouches for the hand"
        );

        let absent = LoopbackLeaseBook::open(&state_root, RangeVerdict::Absent).unwrap();
        assert!(
            !absent.await_vouch_for(handed).await,
            "a landed absent verdict answers the wait with 'not vouched' at once"
        );

        let never = LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap();
        // The bar sits a few milliseconds under the deadline, which is kept to the millisecond.
        let started = std::time::Instant::now();
        never.reset_hand_verdict_deadline(50);
        assert!(
            !never.await_vouch_for(handed).await,
            "a verdict that never lands is answered by the bound, not vouched"
        );
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(45),
            "the bound is what the expiry answer waited on"
        );
        assert!(
            never.await_vouch_for(Ipv4Addr::LOCALHOST).await,
            "an address outside the reserved range never waits at all"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_hand_waiter_races_the_one_daemon_deadline() {
        const WAITERS: usize = 4;
        const STAGGER: std::time::Duration = std::time::Duration::from_millis(150);
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let handed = boxes::core::loopback::POOL_FIRST;

        let never = std::sync::Arc::new(
            LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap(),
        );
        let wait = STAGGER * u32::try_from(WAITERS).unwrap();
        never.reset_hand_verdict_deadline(u64::try_from(wait.as_millis()).unwrap());
        let started = std::time::Instant::now();
        let mut waiters = Vec::new();
        for _ in 0..WAITERS {
            let book = std::sync::Arc::clone(&never);
            waiters.push(crate::traced::spawn(async move {
                let began = std::time::Instant::now();
                let vouched = book.await_vouch_for(handed).await;
                (vouched, began.elapsed())
            }));
            tokio::time::sleep(STAGGER / 2).await;
        }
        let mut last_waited = std::time::Duration::ZERO;
        for waiter in waiters {
            let (vouched, waited) = waiter.await.unwrap();
            assert!(!vouched, "a deadline that passes answers 'not vouched'");
            last_waited = waited;
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < wait * 2,
            "every waiter returned by the one deadline ({wait:?}), not one wait \
             each after it began: took {elapsed:?}"
        );
        assert!(
            last_waited < wait,
            "the last waiter was answered by the shared deadline, not a whole wait \
             after it began: waited {last_waited:?}"
        );

        let pending = std::sync::Arc::new(
            LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap(),
        );
        pending.reset_hand_verdict_deadline(30_000);
        let waiters: Vec<_> = (0..WAITERS)
            .map(|_| {
                let book = std::sync::Arc::clone(&pending);
                crate::traced::spawn(async move { book.await_vouch_for(handed).await })
            })
            .collect();
        while pending.verdict_waiters() < WAITERS {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let landed = std::time::Instant::now();
        pending.set_range_verdict(RangeVerdict::Present);
        for waiter in waiters {
            assert!(
                waiter.await.unwrap(),
                "the landing vouches for every waiter"
            );
        }
        assert!(
            landed.elapsed() < std::time::Duration::from_secs(10),
            "the landing answered the waiters, not the deadline"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_surface_withheld_grant_publishes_the_interim_and_a_fault_publishes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);

        let absent = LoopbackLeaseBook::open(&state_root, RangeVerdict::Absent).unwrap();
        let withheld = absent.grant(LeaseNamespace::Box {
            session: session_id(1),
        });
        assert_eq!(withheld, LoopbackGrant::RangeAbsent);
        assert_eq!(
            withheld.publishable_address(),
            Some(Ipv4Addr::LOCALHOST),
            "an absent range publishes the box on the interim"
        );

        let pending = LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap();
        let walking = pending.grant(LeaseNamespace::Box {
            session: session_id(2),
        });
        assert_eq!(walking, LoopbackGrant::RangePending);
        assert_eq!(
            walking.publishable_address(),
            Some(Ipv4Addr::LOCALHOST),
            "the pending window publishes the box on the interim"
        );

        let present = LoopbackLeaseBook::open(&state_root, RangeVerdict::Present).unwrap();
        let granted = present.grant(LeaseNamespace::Box {
            session: session_id(3),
        });
        assert_eq!(
            granted.publishable_address(),
            Some(boxes::core::loopback::POOL_FIRST),
            "a granted address is the box's publish"
        );

        assert_eq!(
            LoopbackGrant::PoolSpent.publishable_address(),
            None,
            "a spent pool never stands the box at an address"
        );
        assert_eq!(
            LoopbackGrant::RecordUnavailable.publishable_address(),
            None,
            "an unreadable record never stands the box at an address"
        );
    }

    /// A recorded namespace is granted, never refused, even when a stale record holds two
    /// on one address.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_duplicate_address_in_the_record_is_granted_not_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let first = session_id(1);
        let second = session_id(2);
        let address = boxes::core::loopback::POOL_FIRST;
        let corrupted = format!(
            concat!(
                r#"[{{"namespace":{{"box":{{"session":"{}"}}}},"address":"{}","#,
                r#""granted_at":1}},"#,
                r#"{{"namespace":{{"box":{{"session":"{}"}}}},"address":"{}","#,
                r#""granted_at":2}}]"#
            ),
            first, address, second, address
        );
        let record = state_root.sub_path_unchecked(LEASE_RECORD_FILE);
        std::fs::write(record.as_utf8_path(), corrupted).unwrap();

        let book = lease_book(&state_root);
        assert_eq!(
            book.grant(LeaseNamespace::Box { session: first }),
            LoopbackGrant::Granted(address)
        );
        assert_eq!(
            book.grant(LeaseNamespace::Box { session: second }),
            LoopbackGrant::Granted(address)
        );
    }

    /// A record that does not parse withholds grants, because it could name one address twice.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreadable_record_withholds_grants_rather_than_guessing() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);
        let namespace = LeaseNamespace::Box {
            session: session_id(1),
        };
        assert_eq!(
            book.grant(namespace),
            LoopbackGrant::Granted(boxes::core::loopback::POOL_FIRST)
        );

        std::fs::write(
            state_root
                .sub_path_unchecked(LEASE_RECORD_FILE)
                .as_utf8_path(),
            "{not json",
        )
        .unwrap();
        assert_eq!(
            book.grant(LeaseNamespace::Box {
                session: session_id(2)
            }),
            LoopbackGrant::RecordUnavailable
        );
        assert_eq!(book.release(namespace), None);

        std::fs::write(
            state_root
                .sub_path_unchecked(LEASE_RECORD_FILE)
                .as_utf8_path(),
            "",
        )
        .unwrap();
        assert_eq!(
            book.grant(LeaseNamespace::Box {
                session: session_id(3)
            }),
            LoopbackGrant::Granted(boxes::core::loopback::POOL_FIRST),
            "an empty record reads as a fresh host"
        );
    }

    #[tokio::test]
    async fn a_dropped_listener_ask_clears_asking_and_reads_down() {
        let dir = tempfile::tempdir().expect("temp dir");
        let control_sock = dir.path().join("gvproxy.sock");
        let door = dir.path().join("guest-control.sock");
        let _silent = tokio::net::UnixListener::bind(&door).expect("bind the silent door");
        super::super::listeners::seed_vm_report_door_for_tests(&control_sock, &door);

        let state = ProxyListenerState {
            shared: std::sync::Arc::new(SharedListener {
                live: std::sync::atomic::AtomicBool::new(false),
                source: Some(ListenerSource {
                    control: super::super::policy::ControlChannel::Unix(control_sock.clone()),
                    asked: std::sync::Mutex::new(None),
                    asking: std::sync::atomic::AtomicBool::new(true),
                }),
            }),
        };
        state.set_live(true);
        let ask = tokio::time::timeout(Duration::from_millis(50), state.refresh()).await;
        assert!(
            ask.is_err(),
            "the silent door holds the ask past the timeout"
        );

        let source = state
            .shared
            .source
            .as_ref()
            .expect("the state has a source");
        assert!(
            !source.asking.load(std::sync::atomic::Ordering::Acquire),
            "the dropped ask clears asking"
        );
        assert!(!state.last_answer(), "the dropped ask records down");
        super::super::listeners::clear_vm_report_door_for_tests(&control_sock);
    }

    const STEERING_TCP_REAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

    async fn steering_tcp_resolver() -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>)
    {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::{RData, Record, RecordType, rdata::A};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&asked);
        crate::traced::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let counted = std::sync::Arc::clone(&counted);
                crate::traced::spawn(async move {
                    while let Ok(Some(message)) = read_steering_message(&mut stream).await {
                        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let Ok(query) = Message::from_vec(&message) else {
                            return;
                        };
                        let mut reply = query.clone();
                        reply.metadata.message_type = MessageType::Response;
                        for q in &query.queries {
                            if q.query_type() == RecordType::A {
                                reply.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    60,
                                    RData::A(A(STEERING_TCP_REAL)),
                                ));
                            }
                        }
                        let reply = reply.to_vec().unwrap();
                        if write_steering_message(&mut stream, &reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, asked)
    }

    async fn ask_steering_tcp(
        server: SocketAddrV4,
        name: &str,
        rtype: hickory_proto::rr::RecordType,
    ) -> hickory_proto::op::Message {
        let mut stream = tokio::net::TcpStream::connect(server).await.unwrap();
        write_steering_message(
            &mut stream,
            &crate::net::answerer::encode_query(name, rtype),
        )
        .await
        .unwrap();
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            read_steering_message(&mut stream),
        )
        .await
        .expect("the answerer replies over TCP")
        .unwrap()
        .expect("a reply, not a closed connection");
        hickory_proto::op::Message::from_vec(&reply).unwrap()
    }

    fn steering_a_answers(reply: &hickory_proto::op::Message) -> Vec<Ipv4Addr> {
        reply
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                hickory_proto::rr::RData::A(a) => Some(a.0),
                _ => None,
            })
            .collect()
    }

    /// A box's resolver retries a truncated reply over TCP, so the steering answerer
    /// serves TCP at its UDP address and port.
    #[tokio::test]
    async fn steering_answerer_answers_steered_names_over_tcp() {
        use hickory_proto::op::ResponseCode;
        use hickory_proto::rr::RecordType;

        let proxy = Ipv4Addr::new(10, 0, 2, 2);
        let (upstream, asked) = steering_tcp_resolver().await;
        let listener = ProxyListenerState::down();
        listener.set_live(true);
        let plan = SteeringPlan::new(
            "grant-box",
            ["github.com"],
            proxy,
            listener.clone(),
            upstream,
        );
        let answerer = SteeringAnswerer::start(plan, 0).await.unwrap();
        let server = answerer.bound();

        let reply = ask_steering_tcp(server, "GitHub.com.", RecordType::A).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(steering_a_answers(&reply), vec![proxy]);
        for rtype in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
            let reply = ask_steering_tcp(server, "github.com.", rtype).await;
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "{rtype}"
            );
            assert!(reply.answers.is_empty(), "{rtype} is NODATA");
        }
        listener.set_live(false);
        let reply = ask_steering_tcp(server, "github.com.", RecordType::A).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no steered name reaches real DNS"
        );
    }

    #[tokio::test]
    async fn steering_answerer_forwards_other_names_over_tcp() {
        use hickory_proto::rr::RecordType;

        let (upstream, asked) = steering_tcp_resolver().await;
        let listener = ProxyListenerState::down();
        listener.set_live(true);
        let plan = SteeringPlan::new(
            "grant-box",
            ["github.com"],
            Ipv4Addr::new(10, 0, 2, 2),
            listener,
            upstream,
        );
        let answerer = SteeringAnswerer::start(plan, 0).await.unwrap();

        let reply = ask_steering_tcp(answerer.bound(), "example.com.", RecordType::A).await;
        assert_eq!(steering_a_answers(&reply), vec![STEERING_TCP_REAL]);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Dropping a steering answerer frees its address and port at once for UDP and TCP,
    /// even with a forward pending and a TCP connection open.
    #[tokio::test]
    async fn steering_answerer_binds_again_at_once_after_drop() {
        use hickory_proto::rr::RecordType;

        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = silent.local_addr().unwrap();
        let plan = || {
            SteeringPlan::new(
                "grant-box",
                ["github.com"],
                Ipv4Addr::new(10, 0, 2, 2),
                ProxyListenerState::down(),
                upstream,
            )
        };
        let answerer = SteeringAnswerer::start(plan(), 0).await.unwrap();
        let bound = answerer.bound();

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(
                &crate::net::answerer::encode_query("example.com.", RecordType::A),
                bound,
            )
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            silent.recv_from(&mut buf),
        )
        .await
        .expect("the lookup is forwarded")
        .unwrap();
        let open = tokio::net::TcpStream::connect(bound).await.unwrap();

        drop(answerer);
        let again = SteeringAnswerer::start(plan(), bound.port())
            .await
            .expect("the address and port are free at once");
        assert_eq!(again.bound(), bound);
        drop(open);
    }
}
