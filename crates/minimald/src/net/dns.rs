//! In-memory PTask hostname registry: the host-side routing table for the B5
//! egress proxy (Unit 3, UC2a) on the native-Linux (DM2) path.
//!
//! ## `*.min.internal` + host-side egress proxy
//!
//! Open Question 1 of the networking spec is settled in favour of the spec's B5
//! model (re-scoped 2026-06-23, superseding spike #485's systemd-resolved
//! finding): a PTask's box name is `<session>.min.internal`, and both
//! resolution and routing stay **host-side**. The host resolver is never
//! consulted and `minimald` writes nothing to it — `*.min.internal` (the TLD is
//! an opaque label) is mapped internally by the host-side egress proxy
//! ([`super::proxy`]), which routes each incoming request to the right PTask by
//! its `Host:` header. This registry is the lookup table that proxy consults —
//! [`HostnameRegistry::resolve`] is the routing decision for a `Host:` header.
//! Because resolution is host-side, the no-systemd sandbox (hakoniwa) and
//! microVM (libkrun) runtimes never resolve anything, and the TLD choice is
//! irrelevant to correctness.
//!
//! The registry still answers for the former three-label zone
//! `<session>.<host-id>.min.internal` (default host id `local`), resolving it
//! to the same entry with a deprecation notice (NET-002), for one release.
//!
//! The registry is also the box zone's table of record. The zone answerer
//! ([`super::answerer`]) serves host-OS resolution (NET-009) from
//! [`HostnameRegistry::zone_entry`], which says held-without-A apart from
//! absent: a name a box or node holds is NODATA — never NXDOMAIN, since
//! negative caching is name-wide and NXDOMAIN would poison a live box's name
//! — while a name nothing holds is NXDOMAIN (NET-124, NET-125). The address a
//! held name may answer with is gated by [`is_host_answerable`] (NET-127).
//! [`HostnameRegistry::zone_table`] renders the same view for the daemon's
//! state dump.
//!
//! A route is where a request to the name forwards:
//!
//! - A `HostNet` PTask's listeners are on host loopback, so its name routes
//!   there (R3.6).
//! - An `OwnIp` PTask (R3.1) depends on where the daemon sits relative to the
//!   gvproxy switch. On a VM host (DM1/3/4) the daemon holds its own tap on the
//!   switch, so the name routes **straight to the box's lease** (NET-001), with
//!   the box's ingress declaration carried as an external→internal port map so
//!   a URL naming a published port reaches the internal one behind it. A URL
//!   naming a port the declaration does not publish routes nowhere: the proxy
//!   refuses it (the box has not published it), matching the ingress gate that
//!   denies an inbound SYN to any undeclared port on the switch too. On a
//!   native host (DM2) the daemon is off the switch and the name keeps the
//!   **published-loopback** model: the box's gvproxy forwarder binds
//!   `127.0.0.1:<external>` → `lease:<internal>`, and the client selects the
//!   published external port. Either way the `OwnIp` name registers only once
//!   the attach path has reported the lease — a box with no lease has no
//!   address to route to.
//!
//! Covers R3.5 (structured register/deregister tracing) and R3.6 (`HostNet`
//! registration). The former systemd-resolved startup probe (R3.4) is removed by
//! the re-scope; an egress-proxy reachability check
//! ([`super::proxy::bind_listener`]) replaces it.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use boxes::core::egress::EgressRules;
#[cfg(target_os = "linux")]
use boxes::core::loopback::LoopbackAllocator;
use boxes::{BoxId, BoxPolicy};
use hickory_proto::rr::Name;
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::time::Duration;

use super::SwitchSubnet;

/// The DNS suffix every PTask box name carries (see the module docs). Read
/// from the sessions zone's apex, the one spelling every registry shares.
pub const HOSTNAME_SUFFIX: &str = boxes::core::zone_answer::ZONE_APEX;

/// Whether `name` is a box-zone name — the zone apex itself or any name under
/// it (NET-072). `name` is an already-normalized qname in presentation form:
/// lowercased, no root dot, exactly what [`super::dns_gate`]'s gate asks
/// about. The match is by labels, not by string suffix: a single label
/// holding an escaped dot, `evil\.min` under `internal`, renders as
/// `evil\.min.internal` but sits under `internal`, not under the zone. A
/// name that does not parse is not the zone.
#[must_use]
pub fn is_zone_name(name: &str) -> bool {
    match (Name::from_ascii(name), Name::from_ascii(HOSTNAME_SUFFIX)) {
        (Ok(name), Ok(zone)) => zone.zone_of(&name),
        _ => false,
    }
}

/// Whether the Box Egress Proxy's listener is live, as the DNS gates of the
/// boxes it steers read it (BEP-062). One state is shared by every gate on
/// a switch: a clone reads and writes the same flag.
///
/// A new state is *down*. A steered name fails closed until the listener
/// is reported live, so no lookup answered before the first report can
/// fall back to real DNS.
///
/// A state built by [`Self::for_switch`] refreshes itself: it asks the VM
/// host daemon over the switch's control channel
/// ([`super::listeners::proxy_listening`]) every [`PROXY_LISTENER_CACHE`],
/// whether or not anything reads it, so a proxy that stopped while no box
/// looked anything up is already down at the next lookup. The asks end with
/// the switch's last gate. A read never waits for an ask: it answers from
/// the last answer. A host that cannot be asked, a native host among them,
/// answers down.
#[derive(Debug, Clone, Default)]
pub(crate) struct ProxyListenerState {
    shared: std::sync::Arc<SharedListener>,
}

/// What every clone of a [`ProxyListenerState`] reads and writes.
#[derive(Debug, Default)]
struct SharedListener {
    live: std::sync::atomic::AtomicBool,
    /// Where the state asks, or `None` for a state only
    /// [`ProxyListenerState::set_live`] writes.
    source: Option<ListenerSource>,
}

/// How long one answer about the proxy's listener stands before the next
/// ask. Short, because a steered name answers from the last answer: this
/// bounds how long a proxy that stopped listening still gets its address
/// handed out (BEP-062).
pub(crate) const PROXY_LISTENER_CACHE: Duration = Duration::from_millis(250);

/// Where a [`ProxyListenerState`] asks, and when it last asked.
#[derive(Debug)]
struct ListenerSource {
    /// The switch's control channel, the path to the VM host daemon.
    control: super::policy::ControlChannel,
    /// When the last ask started, or `None` before the first.
    asked: std::sync::Mutex<Option<std::time::Instant>>,
    /// Whether an ask is in flight: a door that does not answer holds one
    /// ask for its whole deadline, and the next read starts no other.
    asking: std::sync::atomic::AtomicBool,
}

/// The one listener state of each switch, by its control channel. Held
/// weakly: the gates own a state, so it ends with the switch's last gate.
static SWITCH_LISTENERS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<String, std::sync::Weak<SharedListener>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

impl ProxyListenerState {
    /// A state that reads down until [`Self::set_live`] reports otherwise.
    #[must_use]
    pub(crate) fn down() -> Self {
        Self::default()
    }

    /// A new state that asks the VM host daemon over `control`. The first
    /// ask starts at once when a runtime runs, and the asks repeat for as
    /// long as the state lives.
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

    /// Ask again every [`PROXY_LISTENER_CACHE`] until the last clone of the
    /// state is dropped. Without a runtime to run on, only reads start an
    /// ask.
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

    /// The state every gate on the switch at `control` shares: built and
    /// asked at the attach of a box that finds no gate on the switch, and
    /// handed to every box that attaches while one stands. A state built
    /// after the last gate went reads down until its first answer, as the
    /// first box's does.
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

    /// Whether the listener is live now, by the last answer. A read that
    /// finds the answer stale starts the next ask and does not wait for it.
    #[must_use]
    pub(crate) fn is_live(&self) -> bool {
        self.refresh_if_stale();
        self.shared.live.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The last answer, without starting an ask: a test can wait for an
    /// answer this way and leave the asking to the state.
    #[cfg(test)]
    pub(crate) fn last_answer(&self) -> bool {
        self.shared.live.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Start an ask when the last one is older than [`PROXY_LISTENER_CACHE`]
    /// and none is in flight. Without a runtime to run the ask on, the
    /// state keeps its last answer.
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
        // The ask ends within the report door's deadline, so it carries the
        // reader's span rather than a root span of its own.
        crate::traced::spawn(async move {
            state.refresh().await;
        });
    }

    /// Ask the VM host daemon now and record its answer: `false` when it
    /// cannot be asked or does not answer. Returns the recorded answer. A
    /// state with nowhere to ask keeps its last answer.
    pub(crate) async fn refresh(&self) -> bool {
        let Some(source) = &self.shared.source else {
            return self.shared.live.load(std::sync::atomic::Ordering::Acquire);
        };
        // The guard clears `asking` however the ask ends. A task dropped or
        // panicking mid-ask would otherwise leave `asking` set, and no later
        // read would ask again. An ask that ends without an answer also
        // records down, so steered names fail closed.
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

    /// Records whether the listener is live. The change from down to live
    /// writes one info line, so the log shows when steered names start to
    /// resolve to the proxy again. Returns whether the state changed.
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

/// Ends one ask of a [`ProxyListenerState`]: clears its `asking` flag on
/// drop, and records down when the ask ended without an answer.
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

/// Default `<host-id>` of the deprecated three-label zone: a stable short name
/// for this `minimald` instance. The host-id is configurable; this is the value
/// used when none is configured.
pub const DEFAULT_HOST_ID: &str = "local";

/// The reserved local range published box addresses come from on the host:
/// `127.0.64.0/24` (design §7.1), as network address and prefix. Loopback
/// space, so it never leaves the machine, with one address per published box
/// (NET-010's host-global allocation). Kept as a pair rather than a CIDR type
/// — the only question asked of it is membership, which
/// [`is_host_answerable`] answers with octet math.
///
/// Re-exported from the `switch` crate, which owns the range — the default
/// address plan publishes boxes from it — so the zone's answers and the
/// published addresses are the one definition and cannot drift.
pub use ::switch::RESERVED_LOCAL_RANGE;

/// The TTL every box-zone answer carries, and the ceiling on it (NET-126):
/// 15 s, short enough that a box published a moment ago is found without
/// reloading the host resolver. Also the `minimum` the zone's SOA reports for
/// negatives, so the host resolver caches them at all (NET-124): an
/// uncacheable negative stalls every lookup on a macOS host, not only the
/// zone's.
pub const ANSWER_TTL_SECS: u32 = 15;

/// Whether `addr` is one an A answer in the box zone may carry when the lookup
/// originates on the host OS (NET-127): an address from the reserved local
/// range, `127.0.0.1` itself, or one of the node's own addresses.
///
/// `node` is the set of addresses this daemon's host publishes at. Today the
/// daemon holds none — a native node's boxes mirror `127.0.0.1` and a VM
/// node's publish from the reserved range (NET-129) — so the set travels empty
/// from every caller; the guard is where a node's own addresses will land when
/// that changes. Anything else — a box's switch lease, an address another host
/// holds — is not answerable from the host, and a name held only there answers
/// NODATA rather than leaking the address.
#[must_use]
pub fn is_host_answerable(addr: Ipv4Addr, node: &[Ipv4Addr]) -> bool {
    if addr == Ipv4Addr::LOCALHOST || node.contains(&addr) {
        return true;
    }
    in_reserved_local_range(addr)
}

/// Whether `addr` falls in the reserved local range [`RESERVED_LOCAL_RANGE`].
fn in_reserved_local_range(addr: Ipv4Addr) -> bool {
    let (network, prefix) = RESERVED_LOCAL_RANGE;
    let host_bits = 32 - u32::from(prefix);
    // A /0 range would mean "every address"; the shift below needs a network
    // part to keep.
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
<<<<<<< HEAD
    /// Builds the two-label box name for a PTask. DNS names are
    /// case-insensitive, so the rendered form is lower-cased to keep lookups
    /// stable.
    fn for_ptask(session_name: &str) -> Self {
        Self(format!("{session_name}.{HOSTNAME_SUFFIX}").to_ascii_lowercase())
=======
    /// Builds the box name for a PTask, lower-cased because DNS names are case-insensitive.
    fn for_ptask(box_name: &str) -> Self {
        Self(format!("{box_name}.{HOSTNAME_SUFFIX}").to_ascii_lowercase())
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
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

<<<<<<< HEAD
/// Where a box name routes: the upstream socket a request forwards on, and the
/// session that owns the name — what a request "resolved to", which the proxy's
/// refusal logs carry for the diagnostics bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    target: Target,
    session: String,
    /// The ports a request to this name may name (NET-069, NET-071): the
    /// external ports the target's ingress declaration publishes. `None` only
    /// for a host-address box, whose direct connections no surface gates, so a
    /// proxied request to it gates nothing either; `Some(…)` for every
    /// own-address target, from the declaration of record
    /// ([`super::switch::declared_request_ports`] at registration, or the
    /// applied external→internal map the attach path reports) — empty when the
    /// box declares no ingress, which is the own-IP deny-all posture, never an
    /// open gate. Carried on the route, not read from the policy at request
    /// time, so the target's declaration decides it on both halves of the
    /// proxy's verdict and the relay's port gate stays the one derivation
    /// ([`super::switch::declared_ingress_ports`]).
=======
/// Where a box name routes: the upstream a request forwards on and the box that owns the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    target: Target,
    box_name: String,
    /// The external ports a request to this name may name. `None` only for a host-address box,
    /// which no surface gates. `Some` for every own-address target, and empty when the box declares
    /// no ingress, which denies all. Carried on the route so the proxy's verdict and the relay's
    /// port gate share one derivation ([`super::switch::declared_ingress_ports`]).
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    declared: Option<BTreeSet<u16>>,
    /// The ports the target published at runtime (NET-044, NET-016): the
    /// ports a `min net expose` decided `allow` and the ports a listener
    /// published, read from the box's own relay gate when the name is
    /// resolved ([`HostnameRegistry::resolve`]). The same set the gate admits
    /// a direct connection on beside the declared ports, so the proxy's
    /// verdict and the direct connection's read one published set
    /// (NET-069, NET-071). Empty for a host-address box, whose route gates
    /// nothing, and for a box with no live relay. A runtime port is the
    /// same number outside and inside the box: an expose and a listen
    /// publication both bind `port` to `port`.
    runtime: BTreeSet<u16>,
}

/// Why a [`Route`] carries a port: what the proxy's per-request line names
/// as the route source, and what a refusal line names when it carries none
/// (NET-069).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteSource {
    /// The target's ingress declaration publishes the port.
    Declared,
    /// The target published the port at runtime: an expose or a listener.
    Runtime,
    /// The target is a host-address box, whose direct connections no gate
    /// filters, so the route carries every port.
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

/// The upstream a [`Route`] forwards to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// Host loopback at `address`: a `HostNet` box's listeners, which sit on
    /// its node's published address (R3.6, NET-129) — and, on a native host,
    /// an `OwnIp` box's published-loopback forwarder, where the requested
    /// port is the published external one and `address` is the host loopback
    /// address a creator handed the box's own ports to publish at (NET-010).
    /// `dial` is where the proxy connects for it when that is not `address`:
    /// on a VM node `address` is the node's address on the *host* loopback,
    /// where the host's forwarder mirrors the guest's listeners (NET-129).
    /// The proxy runs in the guest beside those listeners, so it dials them
    /// at the guest's own `127.0.0.1` wherever the node's address moves
    /// (#2748). `None` dials `address`.
    Loopback {
        address: Ipv4Addr,
        dial: Option<Ipv4Addr>,
    },
    /// An `OwnIp` box at its lease on the switch (a VM host): the daemon is on
    /// the switch, so a request reaches the box itself instead of the guest
    /// loopback. `ports` is the box's ingress declaration as an
    /// external→internal map, so a URL naming a published port reaches the
    /// internal one behind it; a port outside the map routes nowhere — the box
    /// has not published it, and the ingress gate denies an inbound SYN to any
    /// undeclared port on the switch besides (NET-001).
    Lease {
        lease: Ipv4Addr,
        ports: BTreeMap<u16, u16>,
    },
}

impl Route {
<<<<<<< HEAD
    /// A route to host loopback at `address`, owned by `session`, gating the
    /// ports a request may name on `declared` (see [`Route::declared`]).
=======
    /// A route to host loopback at `address`, owned by `box_name`, gating ports on `declared`.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    pub(crate) fn loopback(
        box_name: impl Into<String>,
        address: Ipv4Addr,
        declared: Option<BTreeSet<u16>>,
    ) -> Self {
        Self {
            target: Target::Loopback {
                address,
                dial: None,
            },
            box_name: box_name.into(),
            declared,
            runtime: BTreeSet::new(),
        }
    }

    /// A route to an `OwnIp` box at `lease`, owned by `session`, carrying the
    /// box's ingress declaration as an external→internal port map. The map's
    /// external keys *are* the declared ports: the translation and the port
    /// gate are one declaration, so a request the route forwards is a
    /// request the declaration published (NET-069).
    pub(crate) fn lease(
        box_name: impl Into<String>,
        lease: Ipv4Addr,
        ports: BTreeMap<u16, u16>,
    ) -> Self {
        Self {
            target: Target::Lease {
                lease,
                ports: ports.clone(),
            },
            box_name: box_name.into(),
            declared: Some(declared_keys(&ports)),
            runtime: BTreeSet::new(),
        }
    }

    /// This route with `runtime` as the ports its target published at
    /// runtime (see [`Route::runtime`]). A host-address route gates no port,
    /// so it keeps no runtime set: every port is open on it already.
    #[must_use]
    pub(crate) fn with_runtime(mut self, runtime: BTreeSet<u16>) -> Self {
        if self.declared.is_some() {
            self.runtime = runtime;
        }
        self
    }

    /// The ports the target published at runtime, as this route carries them
    /// (see [`Route::runtime`]).
    #[must_use]
    pub fn runtime_ports(&self) -> &BTreeSet<u16> {
        &self.runtime
    }

    /// Why this route carries `port`, or `None` when it does not: the
    /// declaration publishes it, the target published it at runtime, or the
    /// target is a host-address box that gates nothing. A declared port wins
    /// over a runtime one with the same number, because the declared mapping
    /// is the forward bound at that port.
    #[must_use]
    pub fn source(&self, port: u16) -> Option<RouteSource> {
        match &self.declared {
            None => Some(RouteSource::Ungated),
            Some(declared) if declared.contains(&port) => Some(RouteSource::Declared),
            Some(_) if self.runtime.contains(&port) => Some(RouteSource::Runtime),
            Some(_) => None,
        }
    }

    /// The ports a request to this name may name (NET-069): the external ports
    /// the target's ingress declaration publishes, or `None` when the target
    /// declares no ingress at all — no gate to honour, the verdict a direct
    /// connection to it gets (NET-071).
    #[must_use]
    pub fn declared_ports(&self) -> Option<&BTreeSet<u16>> {
        self.declared.as_ref()
    }

    /// The upstream socket a request for `port` forwards to, or `None` when
    /// this route does not carry that port: a port the target's ingress did
    /// not publish has no upstream — the proxy refuses the request rather
    /// than dialing a port the target's ingress gate would drop, whose silent
    /// SYN drop is a connect hang instead of a refusal (NET-001, NET-014,
    /// NET-069). A route with no gate at all (`None`, a host-address box)
    /// forwards any port: its direct connections are ungated, so its proxied
    /// requests are too — while an own-address route with an empty set is a
    /// deny-all gate, the posture of a box that declared no ingress (NET-071).
    /// A port the target published at runtime ([`Route::runtime_ports`]) is
    /// carried too, at the same number: on a lease route the box's own port,
    /// on a loopback route the forward the publish bound at the box's
    /// published address (NET-044, NET-016).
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

<<<<<<< HEAD
    /// The session that owns the name — what a request to it resolved to.
=======
    /// The box that owns the name.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    #[must_use]
    pub fn box_name(&self) -> &str {
        &self.box_name
    }

    /// The IPv4 address the name routes at: the host loopback address its
    /// published ports bind on, or the box's lease on the switch. Every
    /// route's address is IPv4 — the switch fabric is, and so is the host
    /// loopback a host-address box's listeners sit on — which is what lets
    /// the caller's egress verdict, an IPv4 frame decision, be asked about
    /// it directly (NET-070). Also the address the R3.5 tracing events
    /// carry.
    #[must_use]
    pub fn address(&self) -> Ipv4Addr {
        match &self.target {
            Target::Loopback { address, .. } => *address,
            Target::Lease { lease, .. } => *lease,
        }
    }

    /// Moves this route from `from` to `to` — the registry's half of a node
    /// address that was granted after the routes citing it were registered
    /// ([`HostnameRegistry::set_node_address`]). Only a host-loopback route
    /// answering exactly the old address moves: a box's lease is not a
    /// host-loopback fact and never carries the node's address, and a box's
    /// own granted address is not the node's either.
    pub(crate) fn repoint(&mut self, from: Ipv4Addr, to: Ipv4Addr) {
        if let Target::Loopback { address, .. } = &mut self.target
            && *address == from
        {
            *address = to;
        }
    }

    /// The A answer this route's name carries in the box zone when the lookup
    /// originates on the host OS (NET-127): the route's address when it is one
    /// the host may be told, `None` when it is not. A box's switch lease, which
    /// routes requests inside the fabric, is not reachable from the host OS, so
    /// a name held only there answers NODATA, never NXDOMAIN — the box exists,
    /// and a name-wide negative would poison it (NET-124, NET-128).
    ///
    /// `node` is the set of addresses this daemon's host publishes at (see
    /// [`is_host_answerable`]).
    #[must_use]
    pub fn zone_address(&self, node: &[Ipv4Addr]) -> Option<Ipv4Addr> {
        let addr = self.address();
        is_host_answerable(addr, node).then_some(addr)
    }

    /// Whether a listener on this node makes `port` reachable by this
    /// host-address route's name (NET-071), read from the daemon's own
    /// `/proc/net/tcp` and `/proc/net/tcp6`. `None` for every route that is
    /// not a host-address one: those carry their own port gate. A port that
    /// only a `127.0.0.1` listener holds is [`ListenerReach::LoopbackOnly`],
    /// on a native daemon and inside a VM alike, so the proxy never reaches
    /// a host service on loopback by a box's name. The listeners are judged
    /// at the address the proxy dials ([`Route::upstream`]), which inside a
    /// VM is the guest's `127.0.0.1`, not the route's address. This reads
    /// `/proc`, so an async caller runs it on the blocking pool.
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

/// The declared ports of an applied external→internal map: its keys.
fn declared_keys(ports: &BTreeMap<u16, u16>) -> BTreeSet<u16> {
    ports.keys().copied().collect()
}

<<<<<<< HEAD
/// A live registration: the box name minted for a session, plus the stable
/// `SessionId` carried in its R3.5 tracing events. The id is captured at
/// registration so `deregister` (keyed by the mutable session name) emits the
/// same stable identifier the `registered` event did.
=======
/// A live registration: the box name minted for a session and its stable `BoxId`, captured so
/// `deregister`, keyed by the mutable name, logs the same id as the `registered` event.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
#[derive(Debug, Clone)]
struct Registration {
    id: BoxId,
    hostname: Hostname,
}

<<<<<<< HEAD
/// The lease an `OwnIp` box attached with, kept by the stable `SessionId`: the
/// attach path reports it once, and every later registration of the session's
/// name (spawn, finalize, rename) routes against it until the session ends.
=======
/// The lease an `OwnIp` box attached with, kept by `BoxId`. Every later registration of the
/// session's name routes against it until the session ends.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
#[derive(Debug, Clone)]
struct OwnAddress {
    lease: Ipv4Addr,
    /// The box's ingress declaration as an external→internal port map.
    ports: BTreeMap<u16, u16>,
}

/// The publish state of an own-address box, by stable session id (NET-010):
/// the host loopback address it leased from the reserved local range, and the
/// ports its ingress declaration publishes on it — the inputs of the
/// same-address collision check ([`HostnameRegistry::publish_own_address`],
/// NET-129). Held by id, never by name, so the box keeps its address across a
/// rename and the attach path can read it back without the session's current
/// name.
#[derive(Debug, Clone)]
struct OwnPublished {
    /// The host loopback address the box's ports are published at.
    address: Ipv4Addr,
    /// The external ports the box's declaration publishes on it.
    ports: BTreeSet<u16>,
}

/// A box's publish moved to a new address (#2748): the present landing moved
/// it off the `127.0.0.1` interim ([`HostnameRegistry::hand_over_moved_publish`]).
/// Sent as data so the receiver can bind the box's declared ports at the new
/// address and move the forwards its runtime `min net expose` bound at the
/// old one, while the box runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishMove {
<<<<<<< HEAD
    /// The session whose box moved.
    pub holder: SessionId,
    /// The address the box published at before the move.
=======
    pub holder: BoxId,
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    pub from: Ipv4Addr,
    /// The address the box publishes at now.
    pub to: Ipv4Addr,
    /// The declared ports the box holds at `to`, one hand-over each: a port
    /// another box holds there is left out, since the box yields it.
    pub hand_overs: Vec<PortHandOver>,
}

/// A shared-address port passing to a new holder (NET-129): the holder's
/// publish was withdrawn, left the address, or stopped naming the port, and
/// the box created earliest among the running boxes still publishing it
/// there took it — or among the stopped ones, when none is running. The
/// present landing makes one too, for a box it moved off the `127.0.0.1`
/// interim, and sends it inside the move ([`PublishMove`]). Returned as data
/// so the caller can bind the new holder's forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortHandOver {
<<<<<<< HEAD
    /// The session whose box holds the port now.
    pub holder: SessionId,
    /// The shared address the port is published at.
=======
    pub holder: BoxId,
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    pub address: Ipv4Addr,
    /// The port that changed hands.
    pub port: u16,
}

/// A same-address port collision a publish found (NET-129): a port two boxes
/// would both answer at on one shared address. Intrinsic to the mode — the
/// boxes were told to publish at the same place — so it is *reported*, at
/// session start and in the daemon log, and neither port is translated: the
/// declarations of record stand, and the collision is what the operator reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedPortCollision {
    /// The port both boxes publish at.
    pub port: u16,
    /// The session whose box held the port first — the collision's other
    /// half, named for the report.
    pub other: String,
}

/// One own-address publish standing at the `127.0.0.1` interim (NET-123
/// §7.1), as the present landing's sweep reads it: the box's stable id, the
/// name its ports re-register under, the ports its declaration publishes,
/// and the hand a creator gave it — `None` for a box nobody handed an
/// address, which is the box the sweep grants a pool address to.
#[derive(Debug, Clone)]
pub struct InterimPublish {
<<<<<<< HEAD
    /// The session whose box owns the publish.
    pub session: SessionId,
    /// The box name the move re-registers.
=======
    pub box_id: BoxId,
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    pub name: String,
    /// The ports the box's declaration publishes.
    pub ports: BTreeSet<u16>,
    /// The loopback address a creator handed the box, if one did: the
    /// move's target for a handed box — its own hand, never a fresh grant.
    pub hand: Option<Ipv4Addr>,
}

/// Who a proxied request came from (NET-070): the live session the request's
/// peer address names, at the switch lease its box holds, with the compiled
/// egress rules its own outbound frames are decided by — the same rules a
/// request from it is put to, exactly as a direct connection from it would be
/// ([`super::switch::proxied_request_verdict`]). Named by the
/// lease-to-session map ([`HostnameRegistry::by_lease`]) for a box on the
/// switch, and by the box that owns the connecting socket for a host-address
/// box ([`HostnameRegistry::caller_owning`]). A host-side client is no
/// caller: it has no declaration to honour.
#[derive(Debug, Clone)]
pub struct Caller {
    /// The address the caller's proxied connections come from: the switch
    /// lease its box holds, or the node's address for a host-address box.
    lease: Ipv4Addr,
    /// The caller's session name, for the refusal log.
    name: String,
    /// The caller's compiled egress rules, as the relay decides its own
    /// frames by ([`super::switch::compiled_egress`]) — compiled at the join
    /// with this lease, so the verdict's source check (NET-084) reads the
    /// frame a request stands for as the box's own.
    egress: EgressRules,
}

impl Caller {
    /// The switch lease the caller's box holds.
    #[must_use]
    pub fn lease(&self) -> Ipv4Addr {
        self.lease
    }

    /// The caller's box name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The caller's compiled egress rules — what its own outbound frames are
    /// decided by, and what a request from it is put to.
    #[must_use]
    pub fn egress(&self) -> &EgressRules {
        &self.egress
    }
}

<<<<<<< HEAD
/// The name and egress declaration of a live session, kept by stable id
/// ([`HostnameRegistry::callers`]) until its lease joins onto them and either
/// ends. The declaration is held uncompiled: the lease that completes it
/// arrives by a different path than the registration does, so the rules are
/// compiled at the join ([`HostnameRegistry::caller_at`]) — with the lease that
/// names the caller, through the same [`super::switch::compiled_egress`] the
/// relay's gate compiles its own rules by — and the two surfaces can never
/// disagree about whose frame a request from that lease stands for.
=======
/// The name and egress declaration of a live box, kept by stable id until its lease joins them.
/// The rules are compiled at the join ([`HostnameRegistry::caller_at`]), because the lease arrives
/// by a different path than the registration. They use [`super::switch::compiled_egress`], so both
/// surfaces agree whose frame a request stands for.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
#[derive(Debug, Clone)]
struct CallerFacts {
    name: String,
    /// The caller's policy as launch recorded it — the egress half is what a
    /// request from it is put to; the ingress half is not read here.
    policy: BoxPolicy,
    /// The switch the box's relay is attached to, whose resolver its egress
    /// carve-out is keyed to (NET-079).
    subnet: SwitchSubnet,
    /// The hostname proxy's port that switch's boxes are compiled with — the
    /// node address's interim opening — so the caller check compiles the
    /// same rules the relay does (NET-071).
    hostname_proxy_port: Option<u16>,
}

/// What the box zone holds for a name, as the answerer answers from it. The
/// distinction a negative turns on: **held-without-A is not absent.** A box or
/// node that holds a name without a host-answerable address gets NODATA (an
/// empty NOERROR), never NXDOMAIN — negative caching is name-wide, and
/// NXDOMAIN would poison the name the box already owns (NET-124, NET-128).
/// Only a name nothing holds is NXDOMAIN (NET-125).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneEntry {
    /// No box or node holds the name: NXDOMAIN (NET-125).
    Absent,
    /// A box or node holds the name.
    Held {
        /// The session that owns it (its owner in the zone table).
        owner: String,
        /// The A answer a host-OS lookup gets (NET-127), or `None` when the
        /// name is held at an address the host may not be told: NODATA.
        address: Option<Ipv4Addr>,
    },
}

/// One row of the box-zone table the daemon's state dump carries (NET-006's
/// "which names does this daemon hold"): the name, the A address it answers at
/// on the host — `null` when held without one, so the table reports the box
/// exists without claiming it is published on the host — and the session that
/// owns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ZoneRow {
    /// The full `<name>.min.internal` name.
    pub name: String,
    /// The host-answerable A address, if the name has one.
    pub address: Option<Ipv4Addr>,
    /// The session that owns the name.
    pub owner: String,
}

/// An in-memory registry of live PTask box names, owned by the sessions manager
/// (one per `minimald`). It maps each live PTask's box name to the route a
/// host-side proxy forwards its requests on, and tracks the reverse (session →
/// box name) so a name is withdrawn when its session exits.
#[derive(Debug)]
pub struct HostnameRegistry {
    /// The `<host-id>` labels of the deprecated three-label zones this
    /// registry still answers for (NET-002): the daemon's own id first — so
    /// a second daemon beside the first can hold a zone of its own
    /// (NET-027) — and `local` after it, because the pre-instance world
    /// promised every daemon's boxes that label and a name like
    /// `web.local.min.internal` keeps routing while it lives (see
    /// [`host_ids_for`]).
    host_ids: Vec<String>,
    /// Whether the daemon sits on the gvproxy switch (a VM host): an `OwnIp`
    /// box's route then targets its lease; on a native host it keeps the
    /// published-loopback model.
    on_switch: bool,
    /// The host loopback address this node's `HostNet` boxes answer at
    /// (R3.6, NET-129): the address the answerer's record holds for the node,
    /// which its boxes' listeners are forwarded to. Default `127.0.0.1` — a
    /// native node's address is the host loopback itself, and it asks for
    /// nothing.
    node: Ipv4Addr,
<<<<<<< HEAD
    /// Published own-address state, by stable session id (NET-010): the
    /// address and ports an `OwnIp` box's declaration publishes at, from
    /// finalize until destroy. Only what a creator handed: the daemon has no
    /// address of its own to stand in with — the shared-address interim this
    /// table once recorded beside it is gone with that default.
    own_published: HashMap<SessionId, OwnPublished>,
    /// The one box holding each published `(address, port)` (NET-129): the
    /// box whose forward the port is bound for. Every other box publishing
    /// the port there yields it to this one. A standing holder keeps the
    /// port; when its publish is withdrawn, leaves the address or stops
    /// naming the port, the lowest [`SessionId`] still publishing it takes
    /// over ([`Self::hand_over`]) — the id is a UUIDv7, so that is the box
    /// created earliest — a running box before a stopped one. An entry
    /// exists exactly while some box publishes the port at the address or
    /// holds it dynamically: a listen watcher's record of a port the box's
    /// process bound and no declaration names
    /// ([`Self::record_dynamic_hold`]), which stands until the listener's
    /// forward comes down ([`Self::release_dynamic_hold`]) or the box is
    /// destroyed ([`Self::unpublish_own_address`]).
    own_holders: HashMap<(Ipv4Addr, u16), SessionId>,
=======
    /// Published own-address state by stable box id, from finalize until destroy. Holds only
    /// what a creator handed, because the daemon has no address of its own to stand in with.
    own_published: HashMap<BoxId, OwnPublished>,
    /// The one box holding each published `(address, port)`. Other boxes publishing it yield. When
    /// the holder withdraws, leaves the address or stops naming the port, the lowest [`BoxId`]
    /// still publishing it takes over ([`Self::hand_over`]), a running box before a stopped one.
    /// The id is a UUIDv7, so that is the box created earliest. An entry also exists while a box
    /// holds a port dynamically ([`Self::record_dynamic_hold`]), until
    /// [`Self::release_dynamic_hold`] or [`Self::unpublish_own_address`].
    own_holders: HashMap<(Ipv4Addr, u16), BoxId>,
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    /// The published `address:port`s each box has bound a forward for
    /// (NET-129): marked when the box launches holding them
    /// ([`Self::mark_held_ports_bound`]), and restored from the box's
    /// record at its first publish after a daemon start
    /// ([`Self::restore_bound_ports`]). The registry is rebuilt at a
    /// restart in whatever order the boxes publish again; a box that bound
    /// a port takes it back, at that publish, from a holder that never did,
    /// so the port stays with the box that was serving it. Dropped per
    /// port when the box stops publishing it there, and whole with its
    /// publish.
<<<<<<< HEAD
    own_bound: HashMap<SessionId, BTreeSet<SocketAddrV4>>,
    /// Where each hand-over is sent as it is made ([`Self::hand_over`]),
    /// for the sessions manager to bind the new holder's forward while its
    /// box runs ([`Self::notify_hand_overs`]). `None` leaves a hand-over a
    /// change of record alone, bound at the new holder's next attach.
=======
    own_bound: HashMap<BoxId, BTreeSet<SocketAddrV4>>,
    /// Where each hand-over is sent so the box manager can bind the new holder's forward while
    /// its box runs ([`Self::notify_hand_overs`]). `None` leaves it to the new holder's next
    /// attach.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    hand_overs: Option<tokio::sync::mpsc::UnboundedSender<(PortHandOver, crate::traced::Caller)>>,
    /// Where each move of a box's publish is sent
    /// ([`Self::hand_over_moved_publish`]), for the sessions manager to move
    /// the forwards the box's `min net expose` bound while its box runs
    /// ([`Self::notify_publish_moves`]). `None` leaves those forwards where
    /// they are until the box's spawn ends.
    publish_moves: Option<tokio::sync::mpsc::UnboundedSender<(PublishMove, crate::traced::Caller)>>,
<<<<<<< HEAD
    /// The loopback address a creator handed each own-address box, by stable
    /// session id (T66, NET-123 §7.1): recorded at the box's registration
    /// whether the publish lands at it or at the `127.0.0.1` interim — a
    /// hand the pending verdict had not vouched for is the one publish that
    /// can be standing at the interim while an address the box owns exists
    /// — so a present landing's sweep moves a handed box standing at the
    /// interim back to its **own hand**, never to a grant drawn from the
    /// pool: the hand is the host-side table's row, an address this
    /// daemon's book never owned, and "a hand is only ever replaced by
    /// `127.0.0.1`" is the rule that keeps the publish and the attach
    /// path's forwards (which name the hand as their `local`) at one
    /// address. Dropped with the publish at
    /// [`Self::unpublish_own_address`].
    hands: HashMap<SessionId, Ipv4Addr>,
    /// Sessions whose box has stopped (NET-128): its name stays *held* —
    /// answered, not absent, so a stopped box is never mistaken for one that
    /// never existed — but a name it shares with the node answers NODATA, so
    /// the node's own listener at that port keeps answering and the stopped
    /// box is not silently impersonated by it.
    stopped: HashSet<SessionId>,
    /// Stopped boxes whose host launch has started and has not reached
    /// [`Self::mark_running`] yet ([`Self::begin_host_launch`]). The launch
    /// can start the box's processes before the host's loop clears `stopped`,
    /// so [`Self::has_unleased_callers`] counts a box with this mark as live
    /// (NET-070).
    launching: HashSet<SessionId>,
    /// Each box's current host launch number ([`Self::begin_host_launch`]).
    /// A host loop that a newer launch replaced holds an older number, so its
    /// late stop mark ([`Self::mark_host_stopped`]) changes nothing (NET-070).
    host_launches: HashMap<SessionId, u64>,
    /// The last launch number [`Self::begin_host_launch`] gave out. One
    /// counter for every box, so a number never repeats, even for a box id
    /// that [`Self::forget_own_address`] forgot and a later attach reuses.
=======
    /// The loopback address a creator handed each own-address box, recorded at registration whether
    /// or not the publish lands at it. A present landing's sweep moves a handed box standing at the
    /// `127.0.0.1` interim back to its own hand, never to a pool grant. A hand is only ever
    /// replaced by `127.0.0.1`, which keeps the publish and the attach path's forwards at one
    /// address. Dropped at [`Self::unpublish_own_address`].
    hands: HashMap<BoxId, Ipv4Addr>,
    /// Sessions whose box has stopped. The name stays held, so a stopped box is never mistaken for
    /// one that never existed, but a name it shares with the node answers NODATA, so the node's own
    /// listener keeps answering and does not impersonate the stopped box.
    stopped: HashSet<BoxId>,
    /// Stopped boxes whose host launch has started and not reached [`Self::mark_running`]. The
    /// launch can start the box's processes before the host loop clears `stopped`, so
    /// [`Self::has_unleased_callers`] counts these as live.
    launching: HashSet<BoxId>,
    /// Each box's current host launch number. A host loop that a newer launch replaced holds an
    /// older number, so its late stop mark ([`Self::mark_host_stopped`]) changes nothing.
    host_launches: HashMap<BoxId, u64>,
    /// The last launch number given out. One counter for every box, so a number never repeats, even
    /// for a box id that [`Self::forget_own_address`] forgot and a later attach reuses.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    last_host_launch: u64,
    /// box name → the route a host-side proxy forwards its requests on.
    by_host: HashMap<Hostname, Route>,
<<<<<<< HEAD
    /// session name → its live registration, for withdrawal on exit.
    by_session: HashMap<String, Registration>,
    /// Reported `OwnIp` leases, by stable session id (see [`OwnAddress`]).
    own: HashMap<SessionId, OwnAddress>,
    /// The name and egress declaration of every live session, by stable id
    /// — the facts that check a proxied request's *caller* (NET-070).
    /// Recorded by [`Self::register_caller`] at hostname registration, before
    /// the box has a lease, so the join is ready the moment it attaches.
    callers: HashMap<SessionId, CallerFacts>,
    /// The sessions registered as `HostNet` boxes
    /// ([`Self::register_host_net`]): they hold no switch lease by design, so
    /// a caller fact without a lease is an unreported own-address lease only
    /// for a session that is not in this set (NET-070).
    host_net: HashSet<SessionId>,
    /// The own-address boxes whose attach is running and has not reported
    /// its switch lease yet ([`Self::begin_lease_attach`]). Only these make
    /// [`Self::has_unreported_lease_callers`] true: a box created and never
    /// started, or stopped, has no attach in flight and connects from no
    /// lease at all (NET-070).
    attaching: HashSet<SessionId>,
    /// The lease-to-session map that names a caller (NET-070): the switch
    /// address a proxied request's peer resolves to a session with. Reserved
    /// switch addresses never appear in it — the switch hands a PTask a lease
    /// inside its lease range, never one of its own reserved addresses (the
    /// gateway, the host alias, the daemon) — so a peer at a reserved address
    /// is never misread as a box.
    by_lease: HashMap<Ipv4Addr, SessionId>,
    /// The zone table's change count and the installed answerer's
    /// acknowledgement of it (NET-011, NET-012): what lets a registration
    /// return only once the name answers there.
=======
    by_box: HashMap<String, Registration>,
    own: HashMap<BoxId, OwnAddress>,
    /// The name and egress declaration of every live box, recorded by [`Self::register_caller`]
    /// before the box has a lease, so the join is ready when it attaches.
    callers: HashMap<BoxId, CallerFacts>,
    /// The sessions registered as `HostNet` boxes ([`Self::register_host_net`]). They hold no
    /// switch lease, so a caller fact without a lease is an unreported own-address lease only for a
    /// box not in this set.
    host_net: HashSet<BoxId>,
    /// The own-address boxes whose attach is running and has not reported its lease
    /// ([`Self::begin_lease_attach`]). Only these make [`Self::has_unreported_lease_callers`] true,
    /// because a box that was never started or has stopped connects from no lease.
    attaching: HashSet<BoxId>,
    /// The lease-to-session map that names a caller. Reserved switch addresses never appear in it,
    /// because the switch hands a PTask a lease inside its lease range, so a peer at a reserved
    /// address is never misread as a box.
    by_lease: HashMap<Ipv4Addr, BoxId>,
    /// The zone table's change count and the installed answerer's acknowledgement of it, so a
    /// registration returns only once the name answers there.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    zone_track: ZoneTrack,
}

/// What the installed answerer has acknowledged of this registry's zone
/// table: whether this daemon publishes into one at all, and the newest
/// table generation one of its acks covered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ZoneAckState {
    /// Whether this daemon publishes into an installed answerer. While it
    /// does not, the daemon's own table is what answers, so every waiter
    /// resolves at once.
    publishing: bool,
    /// The newest generation an acknowledged publish carried.
    acknowledged: u64,
}

/// The registry's count of zone-table changes: one generation per change
/// of the rows a lookup is answered from, found by comparing the table
/// with the one last observed.
#[derive(Debug)]
struct ZoneTrack {
    /// The current generation.
    generation: u64,
    /// The table as last observed, at `generation`.
    observed: Vec<ZoneRow>,
    /// The acknowledgement state, shared with the publish.
    acks: std::sync::Arc<tokio::sync::watch::Sender<ZoneAckState>>,
    /// Pinged when a waiter is handed out for a generation the installed
    /// answerer has not acknowledged, so the held publish sends it at once.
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

/// The publish's half of [`ZoneTrack`]: held outside the registry's lock,
/// so an acknowledgement never takes it.
#[derive(Debug, Clone)]
pub struct ZonePublishTrack {
    acks: std::sync::Arc<tokio::sync::watch::Sender<ZoneAckState>>,
    changed: std::sync::Arc<tokio::sync::Notify>,
}

impl ZonePublishTrack {
    /// Says whether this daemon publishes into an installed answerer. Set
    /// to `false`, every waiter resolves at once.
    pub fn set_publishing(&self, publishing: bool) {
        self.acks.send_if_modified(|state| {
            let modified = state.publishing != publishing;
            state.publishing = publishing;
            modified
        });
    }

    /// Records that the installed answerer acknowledged a publish of the
    /// table at `generation`, resolving every waiter at or below it.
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

    /// Resolves when a waiter is handed out for a generation not yet
    /// acknowledged. One ping is kept if nothing waits for it.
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

    /// Waits, at most `bound`, for the installed answerer to acknowledge
    /// this waiter's generation. Resolves at once when this daemon
    /// publishes into no installed answerer. `false` is a wait that ran
    /// past its bound.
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

/// The `<host-id>` labels one daemon answers for: its own instance id, and
/// `local` — the label of the pre-instance zone, which every daemon keeps
/// answering so a `<name>.local.min.internal` that routed before the ids
/// existed still routes (NET-002, NET-027). The same pair is what
/// [`register_dns_name`](crate::net::policy::register_dns_name) publishes
/// into the gvproxy zone, so the DNS side and the routing side answer for
/// the same names.
#[must_use]
pub fn host_ids_for(host_id: &str) -> Vec<String> {
    let mut ids = vec![host_id.to_string()];
    if host_id != DEFAULT_HOST_ID {
        ids.push(DEFAULT_HOST_ID.to_string());
    }
    ids
}

impl HostnameRegistry {
    /// Creates an empty registry whose deprecated three-label zones use the
    /// given `<host-id>` (plus `local` — see [`host_ids_for`]), and which
    /// routes `OwnIp` boxes by whether the daemon sits on the gvproxy switch
    /// (`on_switch` — a VM host).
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
            by_box: HashMap::new(),
            own: HashMap::new(),
            callers: HashMap::new(),
            host_net: HashSet::new(),
            attaching: HashSet::new(),
            by_lease: HashMap::new(),
            zone_track: ZoneTrack::default(),
        }
    }

<<<<<<< HEAD
    /// Sets the node's host loopback address — the address the answerer's
    /// record holds for this node (NET-129) — and returns the registry, for
    /// the sessions manager to build its registry with at init, after it has
    /// asked. `HostNet` boxes answer at it.
=======
    /// Sets the node's host loopback address, for the box manager to build its registry with
    /// at init.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    #[must_use]
    pub fn with_node_address(mut self, node: Ipv4Addr) -> Self {
        self.node = node;
        self
    }

    /// Sends every hand-over this registry makes from here on to `sender`
    /// (NET-129): a destroyed holder's, and a holder's that moved off the
    /// address or stopped naming the port. The receiver binds the new
    /// holder's forward if its box is running; the send never waits, so the
    /// registry's lock is held no longer for it. Each hand-over carries the
    /// trace context of the work that made it (a destroy, a release, a
    /// publish), for the receiver's span to join (TEL-022).
    pub fn notify_hand_overs(
        &mut self,
        sender: tokio::sync::mpsc::UnboundedSender<(PortHandOver, crate::traced::Caller)>,
    ) {
        self.hand_overs = Some(sender);
    }

    /// Sends every move of a box's publish from here on to `sender`
    /// (#2748): the receiver moves the forwards the box's runtime
    /// `min net expose` bound at the old address, if its box is running.
    /// The send never waits, so the registry's lock is held no longer for
    /// it. Each move carries the trace context of the work that made it, as
    /// a hand-over does ([`Self::notify_hand_overs`]).
    pub fn notify_publish_moves(
        &mut self,
        sender: tokio::sync::mpsc::UnboundedSender<(PublishMove, crate::traced::Caller)>,
    ) {
        self.publish_moves = Some(sender);
    }

    /// The box holding `port` at `address` of record (NET-129), declared or
    /// dynamic — what a proof reads where [`Self::holds_shared_port`], which
    /// also asks for a declared publish, cannot see a dynamic holder, and
    /// what the listen watcher reads before it moves a port to a new
    /// address (#2748).
    #[must_use]
    pub(crate) fn shared_port_holder(&self, address: Ipv4Addr, port: u16) -> Option<BoxId> {
        self.own_holders.get(&(address, port)).copied()
    }

<<<<<<< HEAD
    /// Whether `session_id` holds `port` at `address` now (NET-129): it
    /// still publishes the port there, and no other box holds it. What a
    /// hand-over's receiver reads before it binds, since the hand-over may
    /// be stale by the time it is handled.
=======
    /// Whether `box_id` still publishes `port` at `address` and no other box holds it. A
    /// hand-over's receiver reads it before binding, because the hand-over may be stale.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    #[must_use]
    pub fn holds_shared_port(&self, box_id: BoxId, address: Ipv4Addr, port: u16) -> bool {
        self.own_holders.get(&(address, port)) == Some(&box_id)
            && self
                .own_published
                .get(&box_id)
                .is_some_and(|own| own.address == address && own.ports.contains(&port))
    }

<<<<<<< HEAD
    /// Sends the move of the box `session_id`'s publish from `from` to the
    /// address it publishes at now (NET-123 §7.1, #2748), with one hand-over
    /// per declared port it holds there, and returns the hand-overs. The
    /// present landing calls it for each box it moves off the `127.0.0.1`
    /// interim: a box that runs has its forwards bound at the interim, so
    /// the name would answer at an address no forward listens on. A port
    /// another box holds at the address is left out: the box yields it.
    ///
    /// The move goes to [`Self::notify_publish_moves`]'s receiver, never to
    /// [`Self::notify_hand_overs`]'s. The receiver passes it on only to a
    /// box whose actor runs, which binds each declared port at the new
    /// address and moves the forwards its `min net expose` bound at `from`.
    /// A box with no actor gets nothing and binds at the new address at its
    /// next attach. The listen watcher reads the box's published address
    /// here on every poll, and moves the ports it published itself.
    pub fn hand_over_moved_publish(
        &self,
        session_id: SessionId,
        from: Ipv4Addr,
    ) -> Vec<PortHandOver> {
        let Some(own) = self.own_published.get(&session_id) else {
=======
    /// Sends the move of the box `box_id`'s publish from `from` to the address it publishes at
    /// now, and returns one hand-over per declared port it holds there. The present landing calls
    /// it for each box it moves off the `127.0.0.1` interim, because a running box has its forwards
    /// bound at the interim and the name would answer where no forward listens. A port another box
    /// holds at the address is left out.
    ///
    /// The move goes to [`Self::notify_publish_moves`]'s receiver, never to
    /// [`Self::notify_hand_overs`]'s. A box with no running actor gets nothing and binds at the new
    /// address at its next attach.
    pub fn hand_over_moved_publish(&self, box_id: BoxId, from: Ipv4Addr) -> Vec<PortHandOver> {
        let Some(own) = self.own_published.get(&box_id) else {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
            return Vec::new();
        };
        let hand_overs: Vec<PortHandOver> = own
            .ports
            .iter()
            .filter(|&&port| self.holds_shared_port(box_id, own.address, port))
            .map(|&port| PortHandOver {
                holder: box_id,
                address: own.address,
                port,
            })
            .collect();
        if own.address != from
            && let Some(sender) = &self.publish_moves
        {
            // A receiver that is gone moves nothing: the box binds its
            // declared ports at the new address at its next attach, and its
            // runtime forwards come down with its spawn.
            let moved = PublishMove {
                holder: box_id,
                from,
                to: own.address,
                hand_overs: hand_overs.clone(),
            };
            let caller = crate::traced::caller_context();
            drop(sender.send((moved, caller)));
        }
        hand_overs
    }

    /// Sets the node's host loopback address once the answerer granted it —
    /// the half of [`Self::with_node_address`] a daemon whose range verdict
    /// landed *after* its registry was built needs (a microVM daemon: its
    /// probe is a walk through the host's forwarder, and the daemon does not
    /// hold its accept loop for it, so the registry opens on the interim and
    /// the walk hands the node its address when it answers).
    ///
    /// Every route the **old** address answers is re-pointed at the new one,
    /// not just the field: a host-address box registered while the node was
    /// still on the interim would otherwise keep answering the interim for
    /// its lifetime. Those are exactly the routes whose address is the node's
    /// — a box's own handed address is never repointed by a fact about the
    /// node — so that is the rule. Nothing else about a route moves: the
    /// ports a request may name are the box's own declaration, not a fact
    /// about where it publishes.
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

    /// Returns the node's host loopback address as the registry currently
    /// holds it.
    #[must_use]
    pub fn node_address(&self) -> Ipv4Addr {
        self.node
    }

<<<<<<< HEAD
    /// Registers `session_name`'s box name routing it along `route`, and
    /// returns the name. Emits the R3.5 `registered` tracing event.
    /// `session_id` is the stable, unique identifier carried in that event for
    /// log correlation; `session_name` is the registry key (mutable, and
    /// reusable after the session exits), so both are emitted.
    fn register(&mut self, session_id: SessionId, session_name: &str, route: Route) -> Hostname {
        let hostname = Hostname::for_ptask(session_name);
=======
    /// Registers `box_name`'s box name along `route` and returns the name. `box_id` is the
    /// stable id the `registered` event carries for log correlation, while `box_name` is the
    /// mutable registry key, reusable after the box exits.
    fn register(&mut self, box_id: BoxId, box_name: &str, route: Route) -> Hostname {
        let hostname = Hostname::for_ptask(box_name);
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        let address = route.address();
        self.by_box.insert(
            box_name.to_string(),
            Registration {
                id: box_id,
                hostname: hostname.clone(),
            },
        );
        if let Some(existing) = self.by_host.get(&hostname)
            && existing.box_name() != box_name
        {
            tracing::warn!(
                session_id = %box_id,
                session_name = box_name,
                hostname = %hostname,
                owner = existing.box_name(),
                action = "hostname-collision",
                "hostname already routed for a different session name"
            );
        }
        self.by_host.insert(hostname.clone(), route);
        tracing::info!(
            session_id = %box_id,
            session_name = box_name,
            hostname = %hostname,
            ip = %address,
            action = "registered",
            "registered PTask hostname"
        );
        hostname
    }

<<<<<<< HEAD
    /// Registers a `HostNet` PTask, routing its box name to this node's host
    /// loopback address (R3.6, NET-129) — the address the daemon leased for
    /// itself, which its boxes' forwarded listeners sit on. The route gates no
    /// port: a host-address box has no ingress declaration — launch validation
    /// rejects one on every network mode but `own_ip` — and a direct
    /// connection to it is ungated, so the proxy gates nothing either
    /// (NET-071).
    ///
    /// On a VM node (`on_switch`) the name answers at the node's host-side
    /// address, where the host mirrors the guest's listeners, and the proxy,
    /// which runs in the guest, dials those listeners at the guest's own
    /// `127.0.0.1` (#2748).
    pub fn register_host_net(&mut self, session_id: SessionId, session_name: &str) -> Hostname {
        self.host_net.insert(session_id);
        let mut route = Route::loopback(session_name, self.node, None);
=======
    /// Registers a `HostNet` PTask, routing its box name to this node's host loopback address. The
    /// route gates no port: a host-address box has no ingress declaration, since launch validation
    /// rejects one outside `own_ip`, and a direct connection to it is ungated. On a VM node
    /// (`on_switch`) the proxy runs in the guest and dials the listeners at the guest's own
    /// `127.0.0.1`.
    pub fn register_host_net(&mut self, box_id: BoxId, box_name: &str) -> Hostname {
        self.host_net.insert(box_id);
        let mut route = Route::loopback(box_name, self.node, None);
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        if self.on_switch
            && let Target::Loopback { dial, .. } = &mut route.target
        {
            *dial = Some(Ipv4Addr::LOCALHOST);
        }
        self.register(box_id, box_name, route)
    }

    /// Registers an `OwnIp` PTask's box name at the address its declaration
    /// publishes on (NET-010, NET-011): the host loopback address a creator
    /// handed the box and its record published — never one the daemon chose,
    /// because it has no default to publish at. On a VM host the route targets
    /// the box's switch lease as soon as the attach path has reported one
    /// ([`Self::report_own_address`], R3.1, NET-001); before that, and on a
    /// native host always, it targets the published address, so **the name is
    /// held from finalize to destroy** whether or not a client is attached.
    /// A box nobody handed an address registers nothing: `None`, the name
    /// absent until the creator's hand publishes one. `declared` is the
    /// session's own ingress declaration as the ports a request may name
    /// ([`super::switch::declared_request_ports`]) — a plain set, because an
    /// own-address box is always gated and a declaration of none is the
    /// deny-all posture, not an open gate; this is the half of the route that
    /// keeps the proxy's refusals identical to the direct connection's on a
    /// native host's published-loopback routes (NET-069, NET-071). The
    /// session actor calls this at spawn, finalize, and rename; the attach
    /// path reports the lease with [`Self::report_own_address`] as soon as
    /// the box attaches.
    pub fn register_own_ip(
        &mut self,
        box_id: BoxId,
        box_name: &str,
        declared: BTreeSet<u16>,
    ) -> Option<Hostname> {
        self.own_route(box_id, box_name, declared)
            .map(|route| self.register(box_id, box_name, route))
    }

<<<<<<< HEAD
    /// Records the facts that check this session as the *caller* of a proxied
    /// request (NET-070): its name and its egress declaration, as launch
    /// recorded it, over the switch its own relay is attached to — so the
    /// rules a request from it is put to are the ones its own outbound frames
    /// are decided by, exactly as a direct connection from it would be. The
    /// declaration is held uncompiled and the rules are built at the join
    /// ([`Self::caller_at`]): recorded here at hostname registration, before
    /// the box has a lease, and completed by the lease that names it once the
    /// attach path reports one ([`Self::report_own_address`], which maps the
    /// lease onto the stable id).
=======
    /// Records the facts that check this box as the caller of a proxied request: its name and
    /// the egress declaration launch recorded, over the switch its relay is attached to. The
    /// declaration is held uncompiled and completed at the join ([`Self::caller_at`]) by the lease
    /// the attach path reports ([`Self::report_own_address`]).
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    pub fn register_caller(
        &mut self,
        box_id: BoxId,
        box_name: &str,
        policy: &BoxPolicy,
        subnet: SwitchSubnet,
        hostname_proxy_port: Option<u16>,
    ) {
        self.callers.insert(
            box_id,
            CallerFacts {
                name: box_name.to_string(),
                policy: policy.clone(),
                subnet,
                hostname_proxy_port,
            },
        );
    }

    /// The live caller at `lease`, if one is (NET-070): the session whose box
    /// holds that lease, with its name and its compiled egress rules — built
    /// here, from the declaration recorded at registration and the `lease`
    /// that names it, by the same compilation the relay's gate makes
    /// ([`super::switch::compiled_egress`]), so the caller's rules carry the
    /// lease a request from it is put to as the one source its frames may
    /// carry (NET-084) and the two surfaces decide by one rule set (NET-071).
    /// `None` when the lease names no session — which is what a host-side
    /// caller (the developer's browser, the daemon's own lanes) is, and what a
    /// host-address session is too: neither has a box on the switch. A
    /// host-address box is named by the socket it connects from instead
    /// ([`Self::caller_owning`]).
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

    /// The caller a connection from the node's address stands for
    /// (NET-070): the live host-address box `owner`, which owns the
    /// connecting socket ([`connecting_box`]), with its egress rules compiled
    /// with `from`, the address the connection came from, as their source.
    /// A host-address box holds no switch lease, so [`Self::caller_at`]
    /// cannot name it. `None` when `owner` has no caller facts, or when it is
    /// an own-address box, whose connections come from its lease. The proxy
    /// refuses a connection that this returns `None` for: the kernel named a
    /// box, so the connection is not a host-side client's, and an unknown box
    /// is denied by default.
    #[must_use]
    pub fn caller_owning(&self, owner: BoxId, from: Ipv4Addr) -> Option<Caller> {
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

<<<<<<< HEAD
    /// Whether any live session with caller facts holds no switch lease: a
    /// host-address box, or a box whose lease is not reported yet. While
    /// none does, no connection from the node's address can be a box's, so
    /// the proxy does not look up who owns the connecting socket. A stopped
    /// box ([`Self::mark_stopped`]) is not live: it keeps its caller facts
    /// until destroy, but it runs nothing that can connect, so it does not
    /// count until [`Self::begin_host_launch`] or [`Self::mark_running`].
    /// A launching box with no own address and no lease counts whether or
    /// not it has caller facts: an ended box brought up for its destroy hooks
    /// can have none, and the proxy refuses its connections as unattributed
    /// rather than pass them as no box's (NET-070, design §7.1).
=======
    /// Whether any live box with caller facts holds no switch lease: a host-address box, or a
    /// box whose lease is not reported yet. While none does, no connection from the node's address
    /// can be a box's, so the proxy skips looking up who owns the connecting socket. A stopped box
    /// ([`Self::mark_stopped`]) does not count until [`Self::begin_host_launch`] or
    /// [`Self::mark_running`]. A launching box with no own address and no lease counts with or
    /// without caller facts, because an ended box brought up for its destroy hooks can have none,
    /// and the proxy must refuse its connections as unattributed.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    #[must_use]
    pub fn has_unleased_callers(&self) -> bool {
        let unleased =
            |id: &BoxId| !self.own.contains_key(id) && !self.by_lease.values().any(|v| v == id);
        self.callers
            .keys()
            .any(|id| !self.stopped.contains(id) && unleased(id))
            || self.launching.iter().any(unleased)
    }

    /// Whether any own-address box is attaching and has not reported its
    /// switch lease yet: it sits between [`Self::begin_lease_attach`] at the
    /// start of its attach and [`Self::report_own_address`] at the end of it.
    /// Its connections come from a lease this node does not hold, so
    /// [`connecting_box`] answers [`ConnectingOwner::OffNode`] for them. While
    /// this is true, the proxy cannot tell such a peer from a host-side client
    /// off the node, and it refuses the peer as unattributed (NET-070, design
    /// §7.1). A box that is registered but not attaching does not count: it
    /// runs nothing that can connect.
    #[must_use]
    pub fn has_unreported_lease_callers(&self) -> bool {
        self.attaching.iter().any(|id| !self.host_net.contains(id))
    }

<<<<<<< HEAD
    /// Marks `session_id` as an own-address box whose attach has started and
    /// whose switch lease is not reported yet (NET-070). The mark ends at
    /// [`Self::report_own_address`], at [`Self::end_lease_attach`] when the
    /// attach fails or is abandoned, at [`Self::mark_stopped`] and at
=======
    /// Marks `box_id` as an own-address box whose attach has started. The mark ends at
    /// [`Self::report_own_address`], [`Self::end_lease_attach`], [`Self::mark_stopped`] and
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    /// [`Self::forget_own_address`].
    pub fn begin_lease_attach(&mut self, box_id: BoxId) {
        self.attaching.insert(box_id);
    }

<<<<<<< HEAD
    /// Marks `session_id` as a box whose host launch has started (NET-070).
    /// A resumed box can run processes before its host's loop calls
    /// [`Self::mark_running`], so from this mark the box counts as live for
    /// [`Self::has_unleased_callers`], stopped or not. The mark ends at
    /// [`Self::mark_running`], at [`Self::mark_stopped`], at
    /// [`Self::forget_own_address`] and at [`Self::end_host_launch`] when the
    /// launch fails.
    ///
    /// Returns this launch's number, which becomes the box's current launch.
    /// The host's loop passes it to [`Self::mark_host_stopped`], so the loop
    /// of a host this launch replaced cannot mark the new host's box stopped.
    pub fn begin_host_launch(&mut self, session_id: SessionId) -> u64 {
=======
    /// Marks `box_id` as a box whose host launch has started, and returns the launch number,
    /// which becomes the box's current launch. A resumed box can run processes before its host loop
    /// calls [`Self::mark_running`], so from this mark it counts as live for
    /// [`Self::has_unleased_callers`]. The mark ends at [`Self::mark_running`],
    /// [`Self::mark_stopped`], [`Self::forget_own_address`] and [`Self::end_host_launch`]. The host
    /// loop passes the number to [`Self::mark_host_stopped`], so the loop of a replaced host cannot
    /// mark the new host's box stopped.
    pub fn begin_host_launch(&mut self, box_id: BoxId) -> u64 {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        self.last_host_launch += 1;
        self.host_launches.insert(box_id, self.last_host_launch);
        self.launching.insert(box_id);
        self.last_host_launch
    }

<<<<<<< HEAD
    /// Ends the launch mark [`Self::begin_host_launch`] set, for a launch
    /// that failed (NET-070).
    pub fn end_host_launch(&mut self, session_id: SessionId) {
        self.launching.remove(&session_id);
    }

    /// Ends the attach mark [`Self::begin_lease_attach`] set, for an attach
    /// that failed or was abandoned before it reported a lease (NET-070).
    pub fn end_lease_attach(&mut self, session_id: SessionId) {
        self.attaching.remove(&session_id);
=======
    /// Ends the launch mark of [`Self::begin_host_launch`] for a failed launch.
    pub fn end_host_launch(&mut self, box_id: BoxId) {
        self.launching.remove(&box_id);
    }

    /// Ends the attach mark of [`Self::begin_lease_attach`] for an attach that failed or was
    /// abandoned.
    pub fn end_lease_attach(&mut self, box_id: BoxId) {
        self.attaching.remove(&box_id);
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    }

    /// The own-address publishes standing inside the reserved local range, as
    /// `(session id, session_name, address, ports)` — the boxes an **absent**
    /// verdict landing moves onto the `127.0.0.1` interim (NET-123): a hand
    /// the pending window vouched for by its provenance rather than by a
    /// measurement, or a grant a recorded namespace holds, each now naming
    /// an address the publish surface cannot bind, so every forward the box
    /// would bind there fails with `EADDRNOTAVAIL`. The name rides along
    /// because the move re-registers the box's route at the interim; a
    /// publish whose session holds no registered name (one whose name
    /// another session took over) is not listed — its next
    /// finalize is the moment its ask runs again, through the verdict-gated
    /// reads the session actor makes.
    #[must_use]
    pub fn own_publishes_in_reserved_range(&self) -> Vec<(BoxId, String, Ipv4Addr, BTreeSet<u16>)> {
        let mut publishes: Vec<_> = self
            .own_published
            .iter()
            .filter(|(_, own)| in_reserved_local_range(own.address))
            .filter_map(|(id, own)| {
                self.by_box
                    .iter()
                    .find(|(_, registration)| registration.id == *id)
                    .map(|(name, _)| (*id, name.clone(), own.address, own.ports.clone()))
            })
            .collect();
        // Oldest box first, so the sweep's re-publishes elect the holder of
        // a port they share by creation order (NET-129), never map order.
        publishes.sort_by_key(|(id, ..)| *id);
        publishes
    }

    /// The own-address publishes standing at the `127.0.0.1` interim
    /// (NET-123 §7.1) — the boxes a **present** verdict landing moves off it.
    /// The interim is the ask's own answer for a verdict that had not
    /// landed, never an address the box owns, so the landing that replaces
    /// the verdict is the one moment those asks upgrade — to the box's own
    /// hand for a box a creator handed one (never a grant from the pool: a
    /// hand is only ever replaced by `127.0.0.1`), to a grant for a box
    /// nobody handed an address. Each row carries the hand with it, so the
    /// sweep's move needs no second read. A stopped box keeps its name, so
    /// the landing moves it too, its stopped marker intact. A box whose
    /// publish the landing misses asks again at its next finalize, which
    /// does not short-circuit on the interim either.
    #[must_use]
    pub fn interim_own_publishes(&self) -> Vec<InterimPublish> {
        let mut publishes: Vec<_> = self
            .own_published
            .iter()
            .filter(|(_, own)| own.address == Ipv4Addr::LOCALHOST)
            .filter_map(|(id, own)| {
                let (name, _) = self
                    .by_box
                    .iter()
                    .find(|(_, registration)| registration.id == *id)?;
                Some(InterimPublish {
                    box_id: *id,
                    name: name.clone(),
                    ports: own.ports.clone(),
                    hand: self.hands.get(id).copied(),
                })
            })
            .collect();
<<<<<<< HEAD
        // Oldest box first, for the same reason as the reserved-range sweep.
        publishes.sort_by_key(|publish| publish.session);
=======
        // Oldest box first, as in the reserved-range sweep.
        publishes.sort_by_key(|publish| publish.box_id);
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        publishes
    }

    /// Records the loopback address a creator handed this own-address box
    /// (T66, NET-123 §7.1) — called at every registration that finds a hand
    /// on the box's record, whatever address the publish lands at, because
    /// the hand is the box's own address whether it is standing at it or
    /// waiting on the interim for the verdict that vouches for it. The
    /// present landing's sweep reads it through
    /// [`Self::interim_own_publishes`] to move a handed box back to its own
    /// hand instead of drawing it a grant; it is dropped with the publish at
    /// [`Self::unpublish_own_address`].
    pub fn record_own_hand(&mut self, box_id: BoxId, address: Ipv4Addr) {
        self.hands.insert(box_id, address);
    }

<<<<<<< HEAD
    /// Whether `session_name` is still registered **to `session_id`** — the
    /// re-check a present landing's publish runs under the write lock before
    /// it re-registers the name (names are first-writer-owned, so a box that
    /// died inside the landing's window must not have its name re-claimed
    /// over the next box that takes it). Gated by id rather than the name
    /// alone, exactly as [`Self::withdraw_own_name`] gates its withdrawal.
=======
    /// Whether `box_name` is still registered to `box_id`. A present landing's publish
    /// re-checks this under the write lock before it re-registers the name, so a box that died
    /// inside the landing's window does not re-claim a name the next box took. Gated by id, as
    /// [`Self::withdraw_own_name`] is.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    #[must_use]
    pub fn name_held_by(&self, box_id: BoxId, box_name: &str) -> bool {
        self.by_box
            .get(box_name)
            .is_some_and(|registration| registration.id == box_id)
    }

<<<<<<< HEAD
    /// Whether `session_name` is registered to a session other than
    /// `session_id`: the name a registration under the write lock must not
    /// publish over. A name nobody holds yet — a box's first finalize, which
    /// registers its name only after its publish — is not held by another.
=======
    /// Whether `box_name` is registered to a session other than `box_id`, the name a
    /// registration under the write lock must not publish over. A name nobody holds yet, as at a
    /// box's first finalize, is not held by another.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    #[must_use]
    pub fn name_held_by_another(&self, box_id: BoxId, box_name: &str) -> bool {
        self.by_box
            .get(box_name)
            .is_some_and(|registration| registration.id != box_id)
    }

<<<<<<< HEAD
    /// The session name whose route the box name `session_name` answers with
    /// now, when that route belongs to a session **other than `session_id`**
    /// — the collision a restart's resume must not overwrite. The lookup
    /// goes through the name's hostname, which is case-folded, so it also
    /// finds a route registered under a name that differs from
    /// `session_name` only in ASCII case; and whether that route is this
    /// session's own is decided by the `SessionId` it was registered
    /// under, never by the name — two sessions can share one registry
    /// name outright (two unnamed sessions whose project directories
    /// share a basename), so a same-named owner is not necessarily self.
=======
    /// The session name whose route the box name `box_name` answers with now, when that route
    /// belongs to a session other than `box_id`: the collision a restart's resume must not
    /// overwrite. The lookup is by case-folded hostname, so it also finds a name differing only in
    /// ASCII case. Ownership is decided by `BoxId`, never by name, because two sessions can
    /// share one registry name (two unnamed sessions whose project directories share a basename).
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    #[must_use]
    pub fn hostname_held_by_another(&self, box_id: BoxId, box_name: &str) -> Option<String> {
        let owner = self
            .by_host
            .get(&Hostname::for_ptask(box_name))?
            .box_name()
            .to_owned();
        self.by_box
            .get(&owner)
            .filter(|registration| registration.id != box_id)
            .map(|_| owner)
    }

<<<<<<< HEAD
    /// Reports the lease an `OwnIp` box attached with (from the attach path)
    /// and registers the session's box name against it now, so the name routes
    /// exactly when the box is reachable. On a VM host the lease is the route;
    /// on a native host the route still needs the published address a creator
    /// handed — no address, no registration (`None`, the name absent). The
    /// lease is kept by the stable `session_id` — a later rename re-registers
    /// against the same lease without a fresh report — until
    /// [`Self::forget_own_address`] drops it at session end. Reporting also
    /// joins the lease onto the session's caller facts ([`Self::by_lease`]),
    /// so a proxied request from this box is checked against its own egress
    /// declaration (NET-070); the applied external→internal map the attach
    /// path hands over is the route's declared set here — the declaration of
    /// record in translation form.
=======
    /// Reports the lease an `OwnIp` box attached with and registers the session's box name against
    /// it, so the name routes exactly when the box is reachable. On a VM host the lease is the
    /// route. On a native host the route needs the published address a creator handed, and with
    /// none nothing registers (`None`). The lease is kept by `box_id`, so a rename re-registers
    /// against it until [`Self::forget_own_address`]. Reporting also joins the lease onto the
    /// caller facts ([`Self::by_lease`]). The applied external→internal map is the route's declared
    /// set.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    pub fn report_own_address(
        &mut self,
        box_id: BoxId,
        box_name: &str,
        lease: Ipv4Addr,
        ports: BTreeMap<u16, u16>,
    ) -> Option<Hostname> {
<<<<<<< HEAD
        // Retire the session's previous lease from the caller map, if it had
        // one: a re-attach takes a new lease and the old one must not name a
        // session that no longer holds it.
        if let Some(old) = self.own.get(&session_id) {
=======
        // A re-attach takes a new lease, and the old one must not name a session that no longer
        // holds it.
        if let Some(old) = self.own.get(&box_id) {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
            self.by_lease.remove(&old.lease);
        }
        let own = OwnAddress {
            lease,
            ports: ports.clone(),
        };
<<<<<<< HEAD
        self.by_lease.insert(lease, session_id);
        self.attaching.remove(&session_id);
        // Recorded before the route is derived from it, so the route this
        // registration installs already targets the lease it is reporting:
        // [`Self::own_route`] reads the box's lease from this map, and a box
        // that has just attached holds one — the first report is exactly the
        // moment a VM host's route turns from the published address onto the
        // lease, not the one case that misses it. On a native host the same
        // re-registration needs the published address a creator handed —
        // `None` leaves the name absent, the shape no-address attach leaves
        // behind.
        self.own.insert(session_id, own);
        self.own_route(session_id, session_name, declared_keys(&ports))
            .map(|route| self.register(session_id, session_name, route))
    }

    /// Drops an ended session's lease fact — and its caller fact with it. The
    /// route itself was already withdrawn by [`Self::deregister`]; this keeps
    /// the registry from outliving the box it pointed at, so a later session
    /// reusing the stable id — or the name — cannot route at a dead address,
    /// and its address cannot name a caller that is gone. Not called by
    /// `deregister` itself: a rename withdraws and re-registers against the
    /// same lease.
    pub fn forget_own_address(&mut self, session_id: SessionId) {
        if let Some(own) = self.own.remove(&session_id) {
=======
        self.by_lease.insert(lease, box_id);
        self.attaching.remove(&box_id);
        // Recorded before the route is derived, because `own_route` reads the lease from this map,
        // and the first report is when a VM host's route turns from the published address onto the
        // lease. On a native host with no handed address `own_route` returns `None` and the name
        // stays absent.
        self.own.insert(box_id, own);
        self.own_route(box_id, box_name, declared_keys(&ports))
            .map(|route| self.register(box_id, box_name, route))
    }

    /// Drops an ended session's lease fact and its caller fact, so a later session reusing the
    /// stable id or name cannot route at a dead address and its address cannot name a gone caller.
    /// [`Self::deregister`] does not call it, because a rename withdraws and re-registers against
    /// the same lease.
    pub fn forget_own_address(&mut self, box_id: BoxId) {
        if let Some(own) = self.own.remove(&box_id) {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
            self.by_lease.remove(&own.lease);
        }
        self.callers.remove(&box_id);
        self.host_net.remove(&box_id);
        self.attaching.remove(&box_id);
        self.launching.remove(&box_id);
        self.host_launches.remove(&box_id);
        self.stopped.remove(&box_id);
    }

    /// Publishes an `OwnIp` box's ingress declaration at `address` (NET-010):
    /// the host loopback address a creator handed the box — its record's grant
    /// or the address the VM activation handed — with the external ports its
    /// declaration names: the box's own port numbers, never translated.
    /// Recorded by stable id from finalize until destroy, so the name answers
    /// with no client attached (NET-011) and the box keeps its address across a
    /// rename or a re-attach. The daemon never calls this with an address of
    /// its own choosing: only a creator's hand reaches a publish.
    ///
    /// Two boxes handed one address — the shared-address mode — collide on
    /// every port both name (NET-129). The collision is intrinsic to the
    /// mode: the boxes were told to publish at the same place, so it is
    /// **reported**, never fixed by translating a port. One warn line here for
    /// the daemon log per collision, and the list returned for the
    /// session-start report.
    ///
    /// Each shared port has one holder (`own_holders`). A box publishing a
    /// port nobody holds takes it; a box publishing a port another box holds
    /// yields it ([`Self::shared_port_collisions`]), so its attach skips the
    /// yielded forward instead of failing on a bind the forwarder refuses. A
    /// holder that has bound the port's forward is never displaced by a
    /// publish, its own or another box's; one that has not gives the port
    /// back to a box whose record says it bound it before a daemon restart
    /// ([`Self::restore_bound_ports`]), and to no other. A publish that
    /// moves this box off an address, or drops a port, hands each port it
    /// held there to the box created earliest among those still publishing
    /// it, a running box first ([`Self::hand_over`]).
    pub fn publish_own_address(
        &mut self,
        box_id: BoxId,
        box_name: &str,
        address: Ipv4Addr,
        ports: BTreeSet<u16>,
    ) -> Vec<SharedPortCollision> {
        let previous = self.own_published.insert(
            box_id,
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
<<<<<<< HEAD
            // A move's hand-overs are logged here and not returned: the new
            // holder of record is elected now, and its forward is bound by
            // whoever receives the hand-over ([`Self::notify_hand_overs`]),
            // or at that box's next attach when its box is not running.
            for hand_over in self.hand_over(session_id, previous.address, vacated) {
=======
            // The hand-overs are logged here and not returned: the new holder is elected now, and
            // its forward is bound by the receiver ([`Self::notify_hand_overs`]) or at the box's
            // next attach.
            for hand_over in self.hand_over(box_id, previous.address, vacated) {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
                tracing::info!(
                    session_id = %hand_over.holder,
                    address = %hand_over.address,
                    port = hand_over.port,
                    from = %box_id,
                    action = "shared-address-port-hand-over",
                    "a shared-address port passes to the earliest-created box still publishing it"
                );
            }
        }
        let mut collisions = Vec::new();
        for port in ports {
            let key = (address, port);
<<<<<<< HEAD
            let mut holder = *self.own_holders.entry(key).or_insert(session_id);
            // A restart rebuilds this table in the order the boxes publish
            // again, which is not the order that decided the holder. The
            // box that bound the port before the restart takes it back
            // from one that has bound nothing, so no forward a box was
            // serving moves to another box.
            if holder != session_id
                && self.has_bound(session_id, key)
                && !self.has_bound(holder, key)
            {
=======
            let mut holder = *self.own_holders.entry(key).or_insert(box_id);
            // A restart rebuilds this table in the order the boxes publish again, not the order
            // that decided the holder. The box that bound the port before the restart takes it
            // back from one that bound nothing, so no serving forward moves.
            if holder != box_id && self.has_bound(box_id, key) && !self.has_bound(holder, key) {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
                tracing::info!(
                    session_id = %box_id,
                    address = %address,
                    port,
                    from = %holder,
                    action = "shared-address-port-reclaim",
                    "a shared-address port returns to the box that bound it before the daemon restarted"
                );
                self.own_holders.insert(key, box_id);
                holder = box_id;
            }
            if holder != box_id {
                collisions.push(SharedPortCollision {
                    port,
                    other: self.own_holder_name(holder),
                });
            }
        }
        for collision in &collisions {
            tracing::warn!(
                session_id = %box_id,
                session_name = box_name,
                address = %address,
                port = collision.port,
                other = %collision.other,
                action = "shared-address-port-collision",
                "two boxes publish one port at a shared loopback address"
            );
        }
        collisions
    }

    /// The ports a box yields at its shared address, each with the box that
    /// holds it now (NET-129): every port of its publish whose holder is
    /// another box. Read from the holder table, so a box that yielded to a
    /// holder since destroyed or moved names the box that took the port
    /// over, or nothing once it holds the port itself. Empty for a box with
    /// no publish, or one that holds every port it declares. The attach
    /// path skips these forwards, and the session reports them.
    #[must_use]
    pub fn shared_port_collisions(&self, box_id: BoxId) -> Vec<SharedPortCollision> {
        self.own_published
            .get(&box_id)
            .map(|own| {
                own.ports
                    .iter()
                    .filter_map(|port| {
                        let holder = *self.own_holders.get(&(own.address, *port))?;
                        (holder != box_id).then(|| SharedPortCollision {
                            port: *port,
                            other: self.own_holder_name(holder),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The box that holds `port` at `address`, with its box name (NET-144):
    /// the holder the shared-port table records there, declared or dynamic.
    /// The name is the box's registered session name, or its stable id when
    /// nothing answers for it. `None` when no box holds the port there.
    #[must_use]
    pub fn own_port_holder(&self, address: Ipv4Addr, port: u16) -> Option<(BoxId, String)> {
        let holder = *self.own_holders.get(&(address, port))?;
        let name = self
            .by_box
            .iter()
            .find(|(_, registration)| registration.id == holder)
            .map_or_else(|| holder.to_string(), |(name, _)| name.clone());
        Some((holder, name))
    }

    /// The first declared port another box already holds where this box
    /// publishes at the shared `127.0.0.1` fallback, with the holder's box
    /// name (NET-144). Nobody chose to share the fallback, so a port another
    /// box holds there is a refusal at activation, never a yielded port. A
    /// box at any other address gets `None`: a host-address box that shares
    /// its node's address keeps the shared-address rule (NET-129), and
    /// yields the port. The registry does not know the range verdict, so
    /// the finalize asks [`LoopbackLeaseBook::range_verdict`] whether the
    /// box stays at the fallback before it refuses.
    #[must_use]
    pub fn fallback_port_refusal(&self, box_id: BoxId) -> Option<(u16, String)> {
        let own = self.own_published.get(&box_id)?;
        if own.address != Ipv4Addr::LOCALHOST {
            return None;
        }
        own.ports.iter().find_map(|&port| {
            let (holder, name) = self.own_port_holder(own.address, port)?;
            (holder != box_id).then_some((port, name))
        })
    }

<<<<<<< HEAD
    /// Elects the next holder of each of `ports` at `address` that `leaving`
    /// held and no longer publishes there (NET-129): the lowest
    /// [`SessionId`] among the boxes still publishing the port at the
    /// address — exactly one, the box created earliest — or nobody when none
    /// is left. A box whose host is running is elected before one whose
    /// host is stopped (NET-128): a stopped box binds nothing, so the port
    /// would go unserved while a running box kept yielding it. The election
    /// is not re-run when a box stops or starts: the holder it made stands.
    /// A port `leaving` only yielded is untouched: its holder stands.
    /// Called after `leaving`'s publish is removed or replaced, so it is
    /// never a candidate for a port it vacated.
=======
    /// Elects the next holder of each of `ports` at `address` that `leaving` held and no longer
    /// publishes there: the lowest [`BoxId`] among the boxes still publishing the port, which
    /// is the box created earliest, or nobody when none is left. A box whose host is running is
    /// elected before one whose host is stopped, because a stopped box binds nothing and the port
    /// would go unserved. The election is not re-run when a box stops or starts. A port `leaving`
    /// only yielded is untouched. Called after `leaving`'s publish is removed or replaced.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    fn hand_over(
        &mut self,
        leaving: BoxId,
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
                    // A receiver that is gone binds nothing: the hand-over
                    // stands as a change of record.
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

<<<<<<< HEAD
    /// Whether `session_id` has bound a forward for the published port
    /// (`own_bound`).
    fn has_bound(&self, session_id: SessionId, (address, port): (Ipv4Addr, u16)) -> bool {
=======
    fn has_bound(&self, box_id: BoxId, (address, port): (Ipv4Addr, u16)) -> bool {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        self.own_bound
            .get(&box_id)
            .is_some_and(|bound| bound.contains(&SocketAddrV4::new(address, port)))
    }

<<<<<<< HEAD
    /// Marks every port `session_id` holds at its published address as
    /// bound (NET-129) and returns them, for the launch that is about to
    /// bind their forwards to record on the box's record. Replaces what an
    /// earlier launch marked: a port the box no longer holds is no longer
    /// one it bound.
    pub fn mark_held_ports_bound(&mut self, session_id: SessionId) -> BTreeSet<SocketAddrV4> {
=======
    /// Marks every port `box_id` holds at its published address as bound and returns them, for
    /// the launch about to bind their forwards to record. Replaces what an earlier launch marked.
    pub fn mark_held_ports_bound(&mut self, box_id: BoxId) -> BTreeSet<SocketAddrV4> {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        let bound: BTreeSet<SocketAddrV4> = self
            .own_published
            .get(&box_id)
            .map(|own| {
                own.ports
                    .iter()
                    .filter(|port| self.own_holders.get(&(own.address, **port)) == Some(&box_id))
                    .map(|port| SocketAddrV4::new(own.address, *port))
                    .collect()
            })
            .unwrap_or_default();
        if bound.is_empty() {
            self.own_bound.remove(&box_id);
        } else {
            self.own_bound.insert(box_id, bound.clone());
        }
        bound
    }

<<<<<<< HEAD
    /// Restores the ports a box's record says its last launch bound
    /// (NET-129), ahead of the box's first publish since the daemon
    /// started — the publish that takes each back from a holder that has
    /// bound nothing. A box that already publishes is left alone: what the
    /// registry holds for it is newer than its record.
    pub fn restore_bound_ports(&mut self, session_id: SessionId, bound: &BTreeSet<SocketAddrV4>) {
        if bound.is_empty() || self.own_published.contains_key(&session_id) {
=======
    /// Restores the ports a box's record says its last launch bound, ahead of its first publish
    /// since the daemon started. A box that already publishes is left alone, because the registry's
    /// state is newer than its record.
    pub fn restore_bound_ports(&mut self, box_id: BoxId, bound: &BTreeSet<SocketAddrV4>) {
        if bound.is_empty() || self.own_published.contains_key(&box_id) {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
            return;
        }
        self.own_bound.insert(box_id, bound.clone());
    }

<<<<<<< HEAD
    /// Records a box's dynamically published port — one the listen watcher
    /// bound because the box's process listened on it (NET-016), never named
    /// by any declaration — as held at its published address (NET-129), so
    /// the port is one box's to serve exactly as a declared publish's is.
    /// The same election reads both: a later declared publish of the port
    /// collides with the dynamic holder and yields, and the holder's close
    /// hands the port to the yielder ([`Self::release_dynamic_hold`]). A
    /// holder of record is never displaced: the record is a no-op on a port
    /// another box — declared or dynamic — already holds.
    pub fn record_dynamic_hold(&mut self, session_id: SessionId, address: Ipv4Addr, port: u16) {
        self.own_holders
            .entry((address, port))
            .or_insert(session_id);
=======
    /// Records a port the listen watcher bound because the box's process listened on it, which no
    /// declaration names, as held at its published address. Declared and dynamic holders share one
    /// election: a later declared publish of the port yields to the dynamic holder, and the
    /// holder's close hands the port to the yielder ([`Self::release_dynamic_hold`]). A holder of
    /// record is never displaced.
    pub fn record_dynamic_hold(&mut self, box_id: BoxId, address: Ipv4Addr, port: u16) {
        self.own_holders.entry((address, port)).or_insert(box_id);
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    }

    /// Releases a box's dynamically published port ([`Self::record_dynamic_hold`]):
    /// the listener closed, so the holder's own claim on it ends and the port
    /// passes to the box created earliest among those still publishing it
    /// there, a running box first ([`Self::hand_over`]) — the same election a
    /// declared holder's destroy makes. A port the box still declares keeps
    /// its record: the declaration is the claim now, and re-electing a holder
    /// for a port the same box publishes would churn the record and hand a
    /// declared forward's port to a box that yielded it on purpose. The
    /// hand-overs are returned as data, for the caller to say beside the
    /// release; the registry sends each to its subscriber as it is made.
    pub fn release_dynamic_hold(
        &mut self,
        box_id: BoxId,
        address: Ipv4Addr,
        port: u16,
    ) -> Vec<PortHandOver> {
        let declared = self
            .own_published
            .get(&box_id)
            .is_some_and(|own| own.address == address && own.ports.contains(&port));
        if declared {
            return Vec::new();
        }
        self.hand_over(box_id, address, [port])
    }

<<<<<<< HEAD
    /// The name a collision report names its other box by: its current
    /// registered box name, or its stable id when nothing answers for it.
    fn own_holder_name(&self, holder: SessionId) -> String {
        self.by_session
=======
    /// The name a collision report names its other box by: its registered box name, or its stable
    /// id.
    fn own_holder_name(&self, holder: BoxId) -> String {
        self.by_box
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
            .values()
            .find(|registration| registration.id == holder)
            .map(|registration| registration.hostname.to_string())
            .unwrap_or_else(|| holder.to_string())
    }

    /// The address a session's box publishes at, if it has one — for the
    /// session actor to keep across a rename or re-register without leasing a
    /// second address for the same box (NET-010).
    #[must_use]
    pub fn published_own_address(&self, box_id: BoxId) -> Option<Ipv4Addr> {
        self.own_published.get(&box_id).map(|own| own.address)
    }

    /// The switch lease an own-address box's running PTask last reported
    /// ([`Self::report_own_address`]), by stable session id — the address a
    /// forward published for the box delivers to, the same one its declared
    /// ports' forwards name. Read only beside [`Self::published_own_address`]
    /// by the session that owns the box: the lease is per-spawn, so it is a
    /// delivery target and never a key a forward is found by.
    #[must_use]
    pub fn own_lease(&self, box_id: BoxId) -> Option<Ipv4Addr> {
        self.own.get(&box_id).map(|own| own.lease)
    }

<<<<<<< HEAD
    /// Withdraws a destroyed box's publish and returns the address it held,
    /// for the session actor to release into the allocator (NET-010) — the
    /// lease's other half, at the same place the release is logged. A box
    /// whose publish is gone stops answering at the address: its name is
    /// withdrawn by [`Self::deregister`] in the same deregister. The box's
    /// recorded hand goes with the publish: a landing's sweep must not find
    /// a hand for a box that no longer exists. Each shared port it held
    /// passes to the box created earliest among those still publishing it
    /// at the address, a running box first ([`Self::hand_over`]) — one new
    /// holder per port, which the remaining boxes yield to — and those
    /// hand-overs are returned beside the address, for the caller to bind
    /// the new holders' forwards.
=======
    /// Withdraws a destroyed box's publish and returns the address it held, for the box actor
    /// to release into the allocator. The box's name is withdrawn by [`Self::deregister`]. The
    /// box's recorded hand goes with the publish, so a landing's sweep finds no hand for a box that
    /// no longer exists. Each shared port it held passes to the box created earliest among those
    /// still publishing it, a running box first ([`Self::hand_over`]), and the hand-overs are
    /// returned for the caller to bind the new holders' forwards.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    pub fn unpublish_own_address(
        &mut self,
        box_id: BoxId,
    ) -> (Option<Ipv4Addr>, Vec<PortHandOver>) {
        self.stopped.remove(&box_id);
        self.hands.remove(&box_id);
        self.own_bound.remove(&box_id);
        let own = self.own_published.remove(&box_id);
        let mut hand_overs = Vec::new();
        if let Some(own) = own.as_ref() {
            hand_overs = self.hand_over(box_id, own.address, own.ports.clone());
        }
        // The declared publish's ports are handed over above; the dynamic
        // holds a listen watcher recorded — ports no declaration names —
        // are swept here too, wherever they stand, so a destroyed box's
        // listeners pass like its declared ports do. The declared ports
        // no longer name this box, so what is left naming it is exactly
        // the dynamic set.
        let dynamic: Vec<(Ipv4Addr, u16)> = self
            .own_holders
            .iter()
            .filter(|(_, holder)| **holder == box_id)
            .map(|((address, port), _)| (*address, *port))
            .collect();
        for (address, port) in dynamic {
            hand_overs.extend(self.hand_over(box_id, address, [port]));
        }
        (own.map(|own| own.address), hand_overs)
    }

<<<<<<< HEAD
    /// Marks a box's host as running: its name answers at its address — the
    /// state every box is in from finalize, so a caller that never saw a stop
    /// changes nothing (NET-011).
    pub fn mark_running(&mut self, session_id: SessionId) {
        self.launching.remove(&session_id);
        if self.stopped.remove(&session_id) {
=======
    /// Marks a box's host as running, the state every box is in from finalize, so a caller that
    /// never saw a stop changes nothing.
    pub fn mark_running(&mut self, box_id: BoxId) {
        self.launching.remove(&box_id);
        if self.stopped.remove(&box_id) {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
            tracing::info!(
                session_id = %box_id,
                action = "name-answers",
                "a stopped box's name answers again"
            );
        }
    }

<<<<<<< HEAD
    /// Marks a box's host as stopped from the loop of the host that `launch`
    /// started ([`Self::begin_host_launch`]), as [`Self::mark_stopped`] does.
    /// A loop that a newer launch replaced can end after that launch, so a
    /// `launch` older than the box's current launch changes nothing: the box
    /// stays live for [`Self::has_unleased_callers`] (NET-070, design §7.1).
    pub fn mark_host_stopped(&mut self, session_id: SessionId, launch: u64) {
        if let Some(&current) = self.host_launches.get(&session_id)
=======
    /// Marks a box's host as stopped from the loop of the host that `launch` started
    /// ([`Self::begin_host_launch`]), as [`Self::mark_stopped`] does. A loop a newer launch
    /// replaced can end after that launch, so a `launch` older than the box's current one changes
    /// nothing and the box stays live for [`Self::has_unleased_callers`].
    pub fn mark_host_stopped(&mut self, box_id: BoxId, launch: u64) {
        if let Some(&current) = self.host_launches.get(&box_id)
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
            && launch < current
        {
            tracing::debug!(
                session_id = %box_id,
                launch,
                current,
                action = "stale-host-stop-ignored",
                "a replaced host's loop ended; its stop mark is ignored"
            );
            return;
        }
        self.mark_stopped(box_id);
    }

<<<<<<< HEAD
    /// Marks a box's host as stopped (NET-128). The name stays **held** — a
    /// stopped box is never mistaken for one that never existed, so the zone
    /// never says NXDOMAIN for it — but a name it shares with the node answers
    /// NODATA while it is stopped, so the node's own listener at that port is
    /// not silently impersonated by a dead box's declaration. A box at its own
    /// address keeps answering A: that address answers for it alone, and a
    /// client connecting there is told where the box would be.
    ///
    /// This mark has no launch guard. A host's loop marks its stop through
    /// [`Self::mark_host_stopped`].
    pub fn mark_stopped(&mut self, session_id: SessionId) {
        // A stopped box has no attach in flight (NET-070).
        self.attaching.remove(&session_id);
        self.launching.remove(&session_id);
        if self.stopped.insert(session_id) {
=======
    /// Marks a box's host as stopped. The name stays held, so the zone never says NXDOMAIN for a
    /// stopped box, but a name it shares with the node answers NODATA, so the node's own listener
    /// at that port is not impersonated by a dead box's declaration. A box at its own address keeps
    /// answering A, because that address answers for it alone. This mark has no launch guard: a
    /// host's loop marks its stop through [`Self::mark_host_stopped`].
    pub fn mark_stopped(&mut self, box_id: BoxId) {
        // A stopped box has no attach in flight.
        self.attaching.remove(&box_id);
        self.launching.remove(&box_id);
        if self.stopped.insert(box_id) {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
            tracing::info!(
                session_id = %box_id,
                action = "name-nodata-at-node-address",
                "a stopped box's shared-address name answers NODATA"
            );
        }
    }

<<<<<<< HEAD
    /// The route an `OwnIp` box's name follows: straight to the lease on a VM
    /// host once the box holds one (the daemon is on the switch, NET-001) —
    /// and, before that, at the address the box's declaration publishes on, so
    /// the name is held from finalize (NET-011). On a native host the route
    /// targets **only** the published address (NET-010): the host loopback
    /// address a creator handed this box and its record published — and
    /// nothing else, because the daemon has no default to publish at. A box
    /// nobody handed an address has no route: `None`, the name answers
    /// `Absent` until the creator's hand publishes one, rather than at an
    /// address nobody chose for it. `declared` is the ports-a-request-may-name
    /// set, always a gate for an own-address box — empty when the box declares
    /// no ingress; on a lease route the applied map carries it already, so the
    /// translation and the gate stay one declaration.
    fn own_route(
        &self,
        session_id: SessionId,
        session_name: &str,
        declared: BTreeSet<u16>,
    ) -> Option<Route> {
=======
    /// The route an `OwnIp` box's name follows: the lease on a VM host once the box holds one, and
    /// otherwise the address its declaration publishes on, so the name is held from finalize. On a
    /// native host the route targets only the published address a creator handed, because the
    /// daemon has no default to publish at. A box nobody handed an address has no route (`None`).
    /// `declared` is always a gate for an own-address box, empty when it declares no ingress. A
    /// lease route's applied map already carries it, so translation and gate stay one declaration.
    fn own_route(&self, box_id: BoxId, box_name: &str, declared: BTreeSet<u16>) -> Option<Route> {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        if self.on_switch
            && let Some(own) = self.own.get(&box_id)
        {
            return Some(Route::lease(box_name, own.lease, own.ports.clone()));
        }
        self.published_own_address(box_id)
            .map(|address| Route::loopback(box_name, address, Some(declared)))
    }

<<<<<<< HEAD
    /// Withdraws `session_name`'s box name, returning it if one was registered.
    /// Emits the R3.5 `deregistered` tracing event only when an entry is
    /// actually removed, so calling it for an unregistered session is a silent
    /// no-op. The event carries the same stable `session_id` the matching
    /// `registered` event did, and formats `ip` with `Display` to match it.
    pub fn deregister(&mut self, session_name: &str) -> Option<Hostname> {
        let Registration { id, hostname } = self.by_session.remove(session_name)?;
        // Remove the host route only when it still belongs to this session.
        // Two live sessions can fold to the same hostname: a named session
        // whose name differs from another's only in ASCII case (records that
        // predate case-insensitive name uniqueness), and, still today, two
        // unnamed sessions whose project directories' basenames fold
        // together (`/x/App` and `/y/app`), since `registry_name` falls back
        // to the basename. The later registration owns the route, so the
        // other session's deregistration must leave it in place.
=======
    /// Withdraws `box_name`'s box name, returning it if one was registered. Emits the
    /// `deregistered` event only when an entry is removed, so an unregistered box is a silent
    /// no-op.
    pub fn deregister(&mut self, box_name: &str) -> Option<Hostname> {
        let Registration { id, hostname } = self.by_box.remove(box_name)?;
        // Remove the host route only when it still belongs to this box. Two live boxes can
        // fold to the same hostname: names differing only in ASCII case, and two unnamed boxes
        // whose project directories' basenames fold together (`/x/App` and `/y/app`), since
        // `registry_name` falls back to the basename. The later registration owns the route, so
        // the other's deregistration must leave it.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        match self.by_host.entry(hostname.clone()) {
            Entry::Occupied(entry) if entry.get().box_name() == box_name => {
                let route = entry.remove();
                tracing::info!(
                    session_id = %id,
                    session_name = box_name,
                    hostname = %hostname,
                    ip = %route.address(),
                    action = "deregistered",
                    "deregistered PTask hostname"
                );
            }
            Entry::Occupied(entry) => {
                tracing::warn!(
                    session_id = %id,
                    session_name = box_name,
                    hostname = %hostname,
                    owner = entry.get().box_name(),
                    action = "deregister-kept-route",
                    "hostname route belongs to another session; leaving it in place"
                );
            }
            Entry::Vacant(_) => {
                tracing::warn!(
                    session_id = %id,
                    session_name = box_name,
                    hostname = %hostname,
                    action = "deregister-missing-route",
                    "hostname route already absent at deregistration"
                );
            }
        }
        Some(hostname)
    }

<<<<<<< HEAD
    /// Withdraws `session_name`'s box name **only if it is still this
    /// session's own registration** — the half of a failed attach that
    /// un-does the name finalize registered (NET-121: a bind that failed is
    /// reported, and the name that says "reachable here" is never left
    /// standing over the ports that are not). Gated by id rather than the
    /// name alone: the same `session_name` is reusable, and a rename that has
    /// already re-registered — or a later session that has taken the name —
    /// must not have its registration withdrawn by this session's failure.
    pub fn withdraw_own_name(&mut self, session_id: SessionId, session_name: &str) {
=======
    /// Withdraws `box_name`'s box name only if it is still this session's own registration,
    /// undoing the name finalize registered after a failed attach, so a name that says "reachable
    /// here" is never left over ports that are not. Gated by id, because the name is reusable, and
    /// a rename that re-registered or a later session that took the name must not lose its
    /// registration to this session's failure.
    pub fn withdraw_own_name(&mut self, box_id: BoxId, box_name: &str) {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        let ours = self
            .by_box
            .get(box_name)
            .is_some_and(|registration| registration.id == box_id);
        if !ours {
            return;
        }
        let _ = self.deregister(box_name);
    }

    /// Resolves a `Host:` header to the route a host-side proxy forwards the
    /// request on, or `None` if no live PTask owns that name.
    ///
    /// This is the registry/proxy contract: the per-PTask routing decision is
    /// made here, by hostname. The deprecated three-label form
    /// `<name>.<host-id>.min.internal` resolves to the same entry as
    /// `<name>.min.internal` (NET-002), with a deprecation notice naming the
    /// two-label form — one info line per deprecated three-label request,
    /// routed or not; a refused one is also named by the proxy's refusal warn
    /// line. The header's optional `:port` suffix is ignored and matching is
    /// case-insensitive, matching how a real `Host:` header arrives.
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
        // NET-128, mirrored from the zone (`zone_answer`): a box stopped on
        // the node's shared address keeps its name held, but nothing may be
        // forwarded there — the node's own listener at that port would answer
        // for the dead box.
        route
            .filter(|route| !self.stopped_on_shared_address(route))
            .map(|route| {
                let runtime = self.runtime_published(&route);
                route.with_runtime(runtime)
            })
    }

    /// The ports `route`'s box published at runtime, read from its live relay
    /// gate (NET-044, NET-016, NET-069): the ports a `min net expose` decided
    /// `allow` and the ports a listener published — the set the gate admits
    /// a direct connection on beside the declared ports. Read at resolve
    /// time, so a publish is reachable through the proxy from the moment its
    /// gate admits it, and a withdrawal is refused from the moment the gate
    /// drops it, without a second copy of the set to keep in step. Empty for
    /// a host-address route (it gates nothing), for a box that has reported
    /// no lease, and for a box whose relay is gone.
    fn runtime_published(&self, route: &Route) -> BTreeSet<u16> {
        if route.declared_ports().is_none() {
            return BTreeSet::new();
        }
        self.by_box
            .get(route.box_name())
            .and_then(|registration| self.own.get(&registration.id))
            .and_then(|own| super::switch::live_gate(own.lease))
            .map(|gate| gate.runtime_published_tcp())
            .unwrap_or_default()
    }

    /// Whether `route`'s box is stopped while publishing on the node's shared
    /// address (NET-128). Its name stays held, but neither the zone nor the
    /// host-side proxy may point a client at the node for it.
    fn stopped_on_shared_address(&self, route: &Route) -> bool {
        let Some(id) = self
            .by_box
            .get(route.box_name())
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

    /// The two-label name a deprecated three-label one maps to, when `host` is
    /// of the `<name>.<host-id>.min.internal` form (NET-002). The `<host-id>`
    /// label must be one of this registry's own — the daemon's instance id or
    /// `local`: a dotted session name (e.g. `my.app`) renders the two-label
    /// name `my.app.<host-id>.min.internal`, and a suffix match alone would
    /// strip the wrong label. A name that is both a live session's two-label
    /// name and a legacy form is unambiguous only while that session is live —
    /// exact lookups win, so a live dotted name routes to itself and only
    /// falls back to the legacy reading once it is withdrawn.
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

    /// The A answer a live route's name carries in the box zone, with the
    /// per-box state applied. The address is the one the box's declaration
    /// publishes at (NET-010) — the host loopback address a creator handed the
    /// box — gate-checked the same way a route's own address is (NET-127).
    ///
    /// A box that is **stopped on a shared address** answers `None` (NET-128):
    /// its name stays held, so the zone never says NXDOMAIN for a box that
    /// exists, but the node's own listener at that port must not answer for a
    /// dead box. A box on its own address keeps answering A — the address
    /// answers for it alone, and the lookup says where the box would be.
    ///
    /// On a VM node (`on_switch`) a host-address box answers `None`: the VM
    /// host answers its name with the node's address while the box runs
    /// and the host mirrors the node's binds there (NET-129). The host
    /// decides that answer, so the in-VM daemon reports none.
    fn zone_answer(&self, route: &Route, node: &[Ipv4Addr]) -> Option<Ipv4Addr> {
        let Some(id) = self
            .by_box
            .get(route.box_name())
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

    /// What the box zone holds for a full zone name (`<name>.min.internal`,
    /// or its deprecated three-label form): the held/absent distinction
    /// [`ZoneEntry`] documents, which is the difference between NODATA and
    /// NXDOMAIN in the answerer's reply (NET-124, NET-125). Matching is the
    /// same case-insensitive lookup — with the same deprecated three-label
    /// fallback — that [`Self::resolve`] routes by (NET-002), so a name
    /// answers exactly while it routes.
    ///
    /// `node` is the set of addresses this daemon's host publishes at (see
    /// [`is_host_answerable`], NET-127).
    #[must_use]
    pub fn zone_entry(&self, host: &str, node: &[Ipv4Addr]) -> ZoneEntry {
        let host = host.to_ascii_lowercase();
        let entry = |route: &Route| ZoneEntry::Held {
            owner: route.box_name().to_string(),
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

    /// Every live name in the zone as a [`ZoneRow`] — the zone table the
    /// daemon's state dump carries, one row per live name in name order. The
    /// address column is the box's state as a lookup sees it (NET-010,
    /// NET-128): the A answer a host-OS lookup gets — the box's own address
    /// where it has one — or `None` when the name is held at an address the
    /// host may not be told, or at a shared address by a box that is stopped.
    ///
    /// `node` is the set of addresses this daemon's host publishes at (see
    /// [`is_host_answerable`]).
    #[must_use]
    pub fn zone_table(&self, node: &[Ipv4Addr]) -> Vec<ZoneRow> {
        let mut rows: Vec<ZoneRow> = self
            .by_host
            .iter()
            .map(|(name, route)| ZoneRow {
                name: name.as_str().to_string(),
                owner: route.box_name().to_string(),
                address: self.zone_answer(route, node),
            })
            .collect();
        rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        rows
    }

    /// The zone table with the generation it stands at: the generation
    /// moves on by one when the table differs from the one last observed.
    /// A publish carries the generation it read, so its ack says how far
    /// the installed answerer has caught up.
    pub fn observe_zone(&mut self) -> (u64, Vec<ZoneRow>) {
        let table = self.zone_table(&[]);
        let track = &mut self.zone_track;
        if table != track.observed {
            track.generation += 1;
            track.observed.clone_from(&table);
        }
        (track.generation, table)
    }

    /// A waiter for the installed answerer to acknowledge the table as it
    /// stands now (NET-011, NET-012). Take it under the same write lock as
    /// the change it waits for. When the generation is not yet
    /// acknowledged, the held publish is woken to send it at once.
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

/// Extracts the host of a `Host:` header, stripping an optional `:port` suffix.
///
/// Handles both the common `name:port` form and the bracketed IPv6 literal
/// form (`[::1]:8080`), where the port follows the closing bracket rather than
/// the first colon. The registry only ever holds `*.min.internal` names, so an
/// IPv6 literal never routes; parsing it correctly keeps a naive split-on-first-
/// colon from silently truncating `[::1]` to `[`. Shared with [`super::proxy`],
/// which splits the same authority into host and port.
pub(crate) fn host_component(host_header: &str) -> &str {
    if host_header.starts_with('[') {
        // IPv6 literal: the host is everything up to and including the closing
        // bracket; any `:port` follows it.
        host_header
            .find(']')
            .map_or(host_header, |close| &host_header[..=close])
    } else {
        // `name` or `name:port`: the host ends at the first colon.
        host_header.split(':').next().unwrap_or(host_header)
    }
}

// ---------------------------------------------------------------------------
// The answerer's lease record (NET-010): the host-global arbitration.
//
// Allocation in the reserved local range is host-global (design §7.1): one
// owned set per host, arbitrated through the answerer's authenticated
// channel, and no daemon self-assigns. The record below is this host's
// answerer-side half of that: which namespace — a box or the node — holds
// which granted address, written by every node daemon on the host through
// this one type, and read back by each of them on start so a restarted
// daemon re-derives its live grants rather than starting from an empty
// table. "No daemon asks another" holds the way the design means it: a
// daemon's only peer conversation is with the answerer's record, never with
// another daemon.
//
// A bounded interim, stated plainly. This record arbitrates the daemons that
// share one state root — however many native node daemons run beside each
// other on one host, it is their one answerer and no two of them ever hold
// one address. It does **not** arbitrate across roots, and the design's
// LocalVM condition — one owned set per host, whatever the guest — is
// unmet here: a microVM guest's state root is the guest's own, so a second
// root on the same host keeps a second record the first cannot read. Each
// grants from its own pool and neither record names the other's grant, which
// is exactly the cross-root collision NET-010 cannot tolerate. The design's
// authenticated channel — grants written only by owning node daemons
// through it — holds here for the single-operator case this interim covers
// in that writing the record already means holding the filesystem identity
// the daemon state root is protected by. Closing the cross-root half needs
// the host-side answerer as the one arbiter over every root's allocation,
// not a per-root file. That work is outside this change and is filed as
// #1772: the host answerer as the one arbiter over every root's
// allocation, serving the design's authenticated channel (design §7.1,
// the answerer as the arbiter, "cross-node collisions reported at session
// start"). Until it lands the collision report
// ([`LoopbackLeaseBook::unrecorded_publishes`]) is the half this record can
// do on its own: the kernel's socket table is the one list of addresses that
// is global to the whole host whatever record granted them, and every
// reserved-range address a live publish holds that this record does not name
// is reported — once at this daemon's start, and again at every session
// start on it, like a port collision, so a grant a second root's daemon
// makes after this one booted is still reported.

/// The answerer's record of granted addresses, under the daemon's state
/// root — the one directory every daemon instance on this host shares
/// (`minimal_state_dir`; the session store under it is shared the same way,
/// which is what makes a box's session id a host-global key below).
#[cfg(target_os = "linux")]
const LEASE_RECORD_FILE: &str = "loopback-leases.json";

/// The lock file serializing every read-modify-write of the lease record:
/// a plain advisory lock, so two daemons on one host asking at the same
/// moment still hand out two different addresses rather than both reading
/// the same free bit. The lock is per record file, held for one
/// read-modify-write — never across an await, never for a daemon's
/// lifetime.
#[cfg(target_os = "linux")]
const LEASE_LOCK_FILE: &str = "loopback-leases.lock";

/// Who a granted address belongs to: the namespace the answerer budgets one
/// address per (design §7.1 — the budget is per published namespace, a box
/// or a node, never per daemon).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseNamespace {
<<<<<<< HEAD
    /// One box, by the session's stable id — the identifier the session
    /// store keys records by, unique across every daemon instance on the
    /// host, and stable across the daemon restarts a resumed session
    /// survives. *Not* the session's name, which a user may reuse for the
    /// next box the moment this one exits.
    Box { session: SessionId },
    /// The node itself: the one address its host-address boxes answer at and
    /// publish on (NET-129). A native node already owns the host loopback and
    /// asks for nothing; a VM node holds one for its lifetime — granted at its
    /// first daemon's start and re-answered to every daemon the node restarts,
    /// because the node's identity on the host does not change with its
    /// daemon, so its grant is never swept. The state root the node's daemon
    /// runs from is the node for keying it: a guest's root is the guest's own,
    /// so two co-resident VMs hold two grants in two records — the host-side
    /// channel across them is the minvmd answerer's to carry, not this
    /// record's.
=======
    /// One box, by the session's stable id. Unique across every daemon instance on the host and
    /// stable across daemon restarts, unlike the session's name, which a user may reuse.
    Box {
        #[serde(rename = "session")]
        box_id: BoxId,
    },
    /// The node itself: the one address its host-address boxes answer at and publish on. A native
    /// node owns the host loopback and asks for nothing. A VM node holds one for its lifetime,
    /// re-answered to every daemon the node restarts and never swept, because the node's identity
    /// does not change with its daemon. The node is keyed by its state root, so two co-resident VMs
    /// hold two grants in two records.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    Node,
}

/// One line of the answerer's record: a namespace, the address it holds,
/// and when that was granted.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
struct LeaseEntry {
    namespace: LeaseNamespace,
    address: Ipv4Addr,
    /// The grant's stamp, in Unix seconds — the clock
    /// [`LoopbackLeaseBook::release_dead_boxes`] guards the start sweep
    /// with, so a grant another daemon made while this one was starting is
    /// never read as dead. `#[serde(default)]` keeps a record written
    /// before the field existed reading as stamped at the epoch: older than
    /// every daemon now running, which the sweep treats as unguarded
    /// liveness decides it — the sweep's behaviour before the guard, safe
    /// for the same reason, since no daemon running now granted it.
    #[serde(default)]
    granted_at: u64,
}

/// What asking the answerer for an address comes back with.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackGrant {
    /// The address the namespace holds — granted now, or already in the
    /// record: a namespace that already holds one is answered with it, which
    /// is how a resumed session takes its address back after a restart
    /// without ever holding it in memory.
    Granted(Ipv4Addr),
    /// Every address the answerer may grant on this host is held: the
    /// published-namespace budget is spent. The asker reports it and is
    /// granted nothing — never a reserved-range address another namespace on
    /// this host holds.
    PoolSpent,
    /// The verdict over the reserved local range has not landed yet: the
    /// probe that produces it — on a microVM daemon, the forwarder-conducted
    /// walk [`crate::box_manager::BoxManager::init`] defers so the accept loop is
    /// never held for it — is still running, so nothing has yet vouched for
    /// an address of the range. Every ask is answered this way, one for a
    /// namespace the record already names too: the box publishes on the
    /// interim, its recorded line is kept, and the present landing's re-ask
    /// answers with that line, so a box resumed inside the window gets its
    /// address back (NET-013) without ever standing at it unvouched.
    RangePending,
    /// The reserved local range is not bindable on this host (NET-123's
    /// absent verdict): no address from it can be published, so none is
    /// granted.
    RangeAbsent,
    /// The answerer's record could not be read or written. Grants are
    /// **withheld**: a daemon that guessed would risk granting an address
    /// another namespace already holds — the one failure NET-010 cannot
    /// tolerate — where a withheld grant costs one box its published address.
    RecordUnavailable,
}

#[cfg(target_os = "linux")]
impl LoopbackGrant {
    /// The address a box's declaration publishes at, given this ask's answer
    /// (NET-123): the granted one where the answerer's record names or grants
    /// it, and the `127.0.0.1` interim where the host's publish surface
    /// cannot bind the range — the absent verdict's own arm, and the pending
    /// window's, where nothing has vouched for an address of the range so
    /// none is spent. The interim is recorded as the box's own publish — the
    /// name routes at it and the attach binds its forwards at it — but it is
    /// the surface's answer, never an address the box owns, so it cannot
    /// outstay the window that made it: the walk's landing re-points every
    /// box standing on it when its verdict lands (a present landing re-asks
    /// the grant, an absent one keeps it), and a finalize that finds the box
    /// standing on the interim asks again rather than answering from the
    /// record.
    ///
    /// `None` — publishing nothing, so the attach of a box that declared
    /// ingress fails with "no published address handed" — for the two
    /// answers that are faults rather than facts about the surface: a spent
    /// pool and an unreadable record. Those are reported, never substituted:
    /// standing a box at an address the answerer did not grant would be the
    /// silent fallback NET-121 forbids, and the interim is not one — it is the
    /// surface's own answer about what it can bind.
    #[must_use]
    pub fn publishable_address(self) -> Option<Ipv4Addr> {
        match self {
            LoopbackGrant::Granted(address) => Some(address),
            LoopbackGrant::RangePending | LoopbackGrant::RangeAbsent => Some(Ipv4Addr::LOCALHOST),
            LoopbackGrant::PoolSpent | LoopbackGrant::RecordUnavailable => None,
        }
    }
}

/// The verdict over the reserved local range on this host — NET-123's bind
/// probe's answer, as it stands **right now**, which is why it is a state and
/// not a fact. A daemon that can bind on its own publish surface has the
/// answer before the book opens; a daemon inside a microVM does not, because
/// the surface its publishes bind on is the *host's* loopback, a machine the
/// guest can only measure through the forwarder-conducted walk
/// [`crate::box_manager::BoxManager::init`] defers rather than holding its accept
/// loop for. The book opens holding whichever state the opening daemon is in
/// and the walk applies its own when it lands.
///
/// The state is what a grant waits on, and the one thing that decides whether
/// a namespace the record does not name may be handed an address: a recorded
/// namespace is answered whatever the state, because the address it holds was
/// vouched for by the verdict that granted it (NET-013 — a box resumed while
/// the probe is still walking finds its address waiting, whether the same
/// daemon or a restarted one answers).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeVerdict {
    /// The probe that produces the verdict is still walking: nothing has
    /// vouched for an address of the range yet, so no new one is granted —
    /// the asker publishes on the interim — while a recorded namespace keeps
    /// the address it already holds.
    Pending,
    /// The range binds on the publish surface: grants proceed.
    Present,
    /// The range does not bind (NET-123's absent verdict): no address from it
    /// can be published, so no namespace is granted one, recorded or not.
    Absent,
}

#[cfg(target_os = "linux")]
impl RangeVerdict {
    /// The discriminant the book's atomic verdict holds: one `u8` per state,
    /// so the verdict moves through one store rather than a swap.
    fn key(self) -> u8 {
        match self {
            RangeVerdict::Pending => 0,
            RangeVerdict::Present => 1,
            RangeVerdict::Absent => 2,
        }
    }

    /// The state a stored discriminant names. Only [`Self::key`]'s three
    /// values are ever stored; the fallback reads as the interim state, which
    /// is also the one that grants nothing to a namespace the record does not
    /// name, so a value that cannot have been written still fails safe.
    fn from_key(key: u8) -> Self {
        match key {
            1 => RangeVerdict::Present,
            2 => RangeVerdict::Absent,
            _ => RangeVerdict::Pending,
        }
    }
}

/// The answerer's channel a daemon grants and releases through: the durable
/// half of [`RESERVED_LOCAL_RANGE`]'s allocation, one record per host,
/// guarded by its own lock file, spent through the pure allocator
/// ([`boxes::core::loopback::LoopbackAllocator`]) the injectivity proof
/// covers.
///
/// Every method is a synchronous read-modify-write under the lock file, so a
/// book handle can be shared behind an `Arc` without a second mutex, and two
/// daemons on one host — or two handles in one process, in a test — are
/// serialized by the file system rather than by each other.
///
/// The record's shape is a list of `{"namespace": …, "address": …}` lines,
/// written staged-then-renamed like every other record under the state root
/// (a crash mid-write leaves the last complete record, never a partial
/// one), read leniently, and versioned by its field set: an unknown field is
/// ignored, so a future format can add to it without invalidating a record a
/// live daemon still reads. A record that cannot be parsed withholds grants
/// (see [`LoopbackGrant::RecordUnavailable`]); a record that is simply
/// missing is a host's first boot, and reads as empty.
///
/// Within one state root this record *is* the arbitration: every native node
/// daemon on that root asks it for a lease, and its lock file serializes the
/// asks so no two namespaces receive the same address. Across roots and across
/// the `minvmd` boundary, the host answerer of #1772 is the arbiter, and this
/// book is the per-root cache it will write through. See the module comment
/// for the bound this interim has and the work that closes the cross-root gap.
///
/// The book also carries the half NET-123 §7.1 asks of a registration that
/// holds a hand the verdict has not vouched for: a bounded wait for the
/// verdict to land ([`LoopbackLeaseBook::await_vouch_for`]), so the name
/// publishes once at its final address rather than moving under a live
/// session's clients.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LoopbackLeaseBook {
    /// The record file, `<state root>/<LEASE_RECORD_FILE>`.
    record: camino::Utf8PathBuf,
    /// The staged sibling the record is written through, before its rename.
    staging: camino::Utf8PathBuf,
    /// The lock file's open handle, held for the book's lifetime so the
    /// flock is one `open()` per daemon, not one per grant. Behind a
    /// `Mutex` because `fd_lock`'s `write` API takes `&mut` — the mutex
    /// serializes books sharing one process, the flock inside it books
    /// sharing one host.
    ///
    /// The handle is **read-only**: `flock` asks the kernel about the file
    /// rather than through it, so the lock holds with no write access, and
    /// a write-open descriptor on the state volume is one the quiesce
    /// contract forbids at shutdown — a live write-open fd at unmount time
    /// is what defeats the journal's clean-replay check and wedges the
    /// volume read-only on the next boot. That contract is also why the
    /// field is an `Option`: [`LoopbackLeaseBook::close`] — called from the
    /// manager's shutdown arm, beside the cache's read-tracker release —
    /// takes the handle and drops it, so the daemon's stop leaves the state
    /// volume with no descriptor the book holds open.
    lock: std::sync::Mutex<Option<fd_lock::RwLock<std::fs::File>>>,
    /// The verdict over the reserved local range on this host, as it stands
    /// right now: the daemon-start bind probe's (NET-123), applied once at
    /// start — or, on a host whose publish surface the probe can only reach
    /// through the forwarder, once that walk lands, by
    /// [`LoopbackLeaseBook::set_range_verdict`]. A landed absent verdict gates
    /// every ask ([`LoopbackGrant::RangeAbsent`]: the addresses this book
    /// would grant are not publishable, so none is spent); a pending one
    /// answers every ask with the interim ([`LoopbackGrant::RangePending`]),
    /// so no box is published at an address nothing has vouched for — a box
    /// the record already names keeps its line, and the present landing
    /// restores it to that address (NET-013).
    verdict: std::sync::atomic::AtomicU8,
    /// The verdict's landing, broadcast to the registrations waiting on it
    /// ([`LoopbackLeaseBook::await_vouch_for`]): the atomic above is the
    /// zero-latency read the synchronous paths (the grant, the vouch) take,
    /// and this is the wake-up the one async path takes, so a registration
    /// holding an unvouched hand is woken by the landing rather than polling
    /// for it. Seeded with the verdict the book opens on and moved beside
    /// the atomic by [`LoopbackLeaseBook::set_range_verdict`], so the two
    /// never disagree.
    verdict_landing: tokio::sync::watch::Sender<RangeVerdict>,
    /// The moment this book opened — the daemon's start, for the one book a
    /// daemon opens — which [`Self::hand_verdict_deadline`] is counted from.
    opened_at: std::time::Instant,
    /// The daemon's one verdict deadline, in milliseconds after
    /// `opened_at`: [`HAND_VERDICT_WAIT`] at open. Every registration that
    /// waits in [`LoopbackLeaseBook::await_vouch_for`] races this same
    /// instant, so waiters started at different moments all return together
    /// when the verdict lands or the deadline passes, and the waits never
    /// add up. An atomic because the wait is async and the setter is
    /// test-only.
    hand_verdict_deadline: std::sync::atomic::AtomicU64,
}

/// How long after the daemon starts — after its lease book opens — a box's
/// first finalize holding an unvouched hand may wait for the range verdict
/// to land (NET-123 §7.1). It is one deadline for the whole daemon, not a
/// per-call wait: the deferred walk starts with the daemon, so a verdict
/// that has not landed this long after the start is not one a session's
/// start should be held for, and every waiter is answered by the same
/// instant. A verdict that lands inside it publishes the hand; one that
/// does not publishes the `127.0.0.1` interim, which the present landing's
/// sweep upgrades to the hand it then vouches for. Test-only code moves
/// the deadline ([`LoopbackLeaseBook::reset_hand_verdict_deadline`]) so the
/// expiry shape is proven without paying it.
#[cfg(target_os = "linux")]
pub(crate) const HAND_VERDICT_WAIT: Duration = Duration::from_secs(5);

#[cfg(target_os = "linux")]
impl LoopbackLeaseBook {
    /// Opens this host's book under `state_root`, binding its lock file.
    ///
    /// `verdict` is the state the reserved local range's probe stands in as
    /// this book opens: [`RangeVerdict::Present`] or [`RangeVerdict::Absent`]
    /// where the probe has answered — a native daemon's own loopback is its
    /// publish surface, so it reads the answer before it gets here — and
    /// [`RangeVerdict::Pending`] where it has not, the microVM daemon's
    /// shape, whose walk is deferred so its accept loop is never held for it.
    /// See [`LoopbackGrant::RangePending`] for how the pending state answers
    /// an ask. The book's opening also starts the daemon's one verdict
    /// deadline ([`HAND_VERDICT_WAIT`]).
    ///
    /// # Errors
    ///
    /// Propagates the failure to create or open the lock file — the one
    /// artefact the book cannot run without, since without it two daemons
    /// cannot arbitrate.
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
        // Created once, then reopened read-only with the creating handle
        // dropped at once. The lock file is opened — not locked: the flock
        // is taken per read-modify-write, so two daemons on one host
        // serialize per grant rather than for their lifetimes. And the
        // handle the book keeps for its lifetime is read-only on purpose:
        // `flock` needs no write access, and this is the one fd the book
        // holds open across its life, so it must not be the write-open
        // descriptor on the state volume that defeats the quiesce contract
        // at shutdown — see the field's doc and [`Self::close`].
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

    /// Closes the book's lock-file handle, so a daemon shutting down leaves
    /// the state volume with no descriptor the book holds open — the same
    /// quiesce contract the cache's read-tracker release serves in the
    /// manager's shutdown arm, which calls this beside it.
    ///
    /// After a close every method answers as over a closed book: grants
    /// withhold ([`LoopbackGrant::RecordUnavailable`]), and releases,
    /// sweeps, and collision reports report nothing — which is the
    /// shutdown-time answer anyway, since the manager stops every session
    /// before it closes the book. Closing an already-closed book is a
    /// no-op.
    pub fn close(&self) {
        drop(self.lock.lock().ok().and_then(|mut held| held.take()));
    }

    /// The verdict over the reserved local range on this host, as it stands
    /// right now — what every grant is gated on.
    ///
    /// An interior read rather than a field because the verdict is not always
    /// known when the book opens: a daemon inside a microVM can only measure
    /// its publish surface through the host's forwarder, and that walk takes
    /// long enough that the daemon must not hold its accept loop for it (see
    /// [`crate::box_manager::BoxManager::init`]), so the book opens on the pending
    /// verdict and the walk applies its own when it lands.
    fn verdict(&self) -> RangeVerdict {
        RangeVerdict::from_key(self.verdict.load(std::sync::atomic::Ordering::Acquire))
    }

    /// The verdict over the reserved range as it stands now, for a caller
    /// outside the book (NET-144): a finalize refuses a port another box
    /// holds at the `127.0.0.1` fallback only once a landed verdict keeps
    /// the box there. Under [`RangeVerdict::Pending`] a box at the interim
    /// moves to its hand when the verdict lands present, so its collision
    /// there is not lasting.
    #[must_use]
    pub fn range_verdict(&self) -> RangeVerdict {
        self.verdict()
    }

    /// Applies the bind probe's verdict over the reserved local range, when
    /// the book opened before the probe that produced it could answer.
    ///
    /// The one transition this exists for is the deferred forwarder-conducted
    /// walk of a microVM daemon ([`crate::net::policy::probe_publish_surface`]):
    /// the book opens holding the pending verdict — so nothing is *freshly*
    /// granted at an address nothing has vouched for — and the walk, once it
    /// has an answer, applies it here. Only the verdict moves: no grant is
    /// made or taken back by this call, and a book that already holds the
    /// verdict it is asked for changes nothing. The move is broadcast beside
    /// the store, so a registration waiting on
    /// [`Self::await_vouch_for`] is woken by it.
    pub fn set_range_verdict(&self, verdict: RangeVerdict) {
        self.verdict
            .store(verdict.key(), std::sync::atomic::Ordering::Release);
        // `send_replace` — not `send`: a watch `send` with no receiver
        // subscribed is dropped on the floor by the channel itself, and a
        // landing often arrives while nothing waits on it (no session, or
        // every box standing on the interim), so the registration that
        // subscribes afterwards must still read the verdict that landed.
        self.verdict_landing.send_replace(verdict);
    }

    /// Waits, without a bound, for the verdict to land, and returns it. A
    /// verdict already landed returns at once. When the book is dropped
    /// before a landing, this returns [`RangeVerdict::Pending`]. The watcher
    /// of a box finalized at the `127.0.0.1` fallback under a pending verdict
    /// waits here (NET-144).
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

    /// The daemon's one verdict deadline, as an instant: the moment the book
    /// opened plus [`HAND_VERDICT_WAIT`] (or the instant a test moved it to).
    fn hand_verdict_deadline(&self) -> std::time::Instant {
        self.opened_at
            + std::time::Duration::from_millis(
                self.hand_verdict_deadline
                    .load(std::sync::atomic::Ordering::Acquire),
            )
    }

    /// Waits for the verdict to vouch for `address`, bounded by the daemon's
    /// one verdict deadline (NET-123 §7.1) — the path a handed box's first
    /// finalize takes when the verdict it must be vouched by has not landed
    /// yet.
    ///
    /// A verdict already landed answers at once: **present** vouches for an
    /// address of the range, **absent** does not, and an address outside the
    /// range needs no verdict either way. Only a **pending** verdict waits,
    /// and only until the deadline — the same instant for every waiter,
    /// counted from the daemon's start ([`HAND_VERDICT_WAIT`]), so waiters
    /// never add up and all return together. A walk that has not answered by
    /// then is answered as "not vouched", so the caller publishes the
    /// `127.0.0.1` interim rather than holding the session's start for a
    /// probe the landing sweep will settle the moment it lands. A waiter
    /// woken late re-reads the verdict before the deadline decides, so a
    /// verdict landing in the same instant as the bound is still answered by
    /// the verdict, not by the clock.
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
                // The bound spent and the verdict still walking: answered as
                // not vouched, so the caller publishes the interim — the
                // landing's sweep upgrades it when the walk finally lands.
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

    /// Moves the daemon's one verdict deadline to `millis` from now, so a
    /// test drives the expiry shape without paying the real deadline, or
    /// holds a window open long enough to tell "waited" from "did not".
    ///
    /// Test-only: no production path changes a deadline it is itself bounded
    /// by, and one that did would want a message, not a setter.
    #[cfg(test)]
    pub fn reset_hand_verdict_deadline(&self, millis: u64) {
        let from_open = self.opened_at.elapsed().as_millis() as u64;
        self.hand_verdict_deadline
            .store(from_open + millis, std::sync::atomic::Ordering::Release);
    }

    /// How many registrations are parked in [`Self::await_vouch_for`] right
    /// now: the subscribers of the verdict's landing broadcast. The book's
    /// own receiver is dropped at open, so every receiver counted is a
    /// waiter.
    ///
    /// Test-only: a test polls it before landing a verdict, so the landing
    /// provably answers a waiter rather than a registration that has not
    /// begun to wait.
    #[cfg(test)]
    pub fn verdict_waiters(&self) -> usize {
        self.verdict_landing.receiver_count()
    }

    /// Whether `address` may be published as a box's own under the verdict
    /// this book holds (NET-123 §7.1): the gate a handed address goes
    /// through before it stands in for a lease.
    ///
    /// An address outside the reserved local range needs no vouching — the
    /// hand that carried it chose it — while one from the range is
    /// publishable only once the host's publish surface has *measured* the
    /// range bindable. The measurement is the one this book holds: the
    /// daemon-start probe's on a native host, the forwarder-conducted walk's
    /// on a microVM one — and **only a landed present verdict vouches**. A
    /// pending one does not, because the VM host daemon hands slice
    /// addresses of the range without measuring the host's loopback at all
    /// — the root fix is the host daemon measuring before it hands (#1818),
    /// this gate the interim until it lands — so a hand's provenance (the
    /// host-side table row, which a resumed box keeps its address on,
    /// NET-013) is not a measurement, and a box that published it verbatim
    /// inside the window would bind its declared ports at an address the
    /// surface may refuse at every bind: `EADDRNOTAVAIL` on a stock macOS
    /// host, exactly the refusal the verdict exists to keep a box from
    /// publishing at. A box's first finalize therefore waits for the
    /// verdict ([`Self::await_vouch_for`]) before it gives up on the hand,
    /// bounded by the daemon's one verdict deadline, and publishes the
    /// interim only when the wait answers unvouched — an absent verdict, or
    /// a walk that has not landed by the deadline; every other registration
    /// reads the gate as it stands. With the verdict against it the hand
    /// publishes nothing and the box stands at the interim — and the gate
    /// reads the record the same way it reads the hand: a publish standing at an
    /// unvouched address asks again rather than standing at it, so no box
    /// holds an address a landed verdict contradicts.
    #[must_use]
    pub fn vouches_for(&self, address: Ipv4Addr) -> bool {
        !in_reserved_local_range(address) || self.verdict() == RangeVerdict::Present
    }

    /// Grants `namespace` an address from the host's pool, or answers with
    /// the one it already holds.
    ///
    /// The whole grant is one read-modify-write under the record's lock:
    /// read the record, restore the allocator from the addresses it names,
    /// lease the lowest free address (never the answerer's own), write the
    /// record back with the new line. A record that cannot be read or
    /// written withholds the grant rather than risking an address another
    /// namespace holds.
    ///
    /// The ask is idempotent by namespace, which is what lets a caller ask
    /// before taking its own registry lock: two paths asking for the same
    /// namespace — a rename racing a finalize — are both answered with the
    /// one address, the second by the line the first wrote.
    ///
    /// Only a **landed present** verdict lets the ask reach the record. A
    /// landed absent one answers [`LoopbackGrant::RangeAbsent`] (NET-123: an
    /// address the publish surface cannot bind is not grantable, to a
    /// namespace that holds one any more than to one that does not), and a
    /// pending one answers [`LoopbackGrant::RangePending`] — for a namespace
    /// the record names too: the verdict that granted that address was an
    /// earlier daemon's, and nothing has measured this daemon's surface yet,
    /// so no reserved-range address publishes under anything but a landed
    /// present. The record is left as it is, so the resumed box's line
    /// survives the window and the present landing's re-ask answers with it
    /// (NET-013).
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
        // The namespace may already hold an address — a resumed session
        // asking again after a restart, or a re-finalize. Answering with the
        // recorded one is what keeps a box's address stable across the
        // restart, and costs no second line in the record.
        if let Some(address) = entry_address(&entries, namespace) {
            // A stale or hand-edited record can map two namespaces to one
            // address. Refusing a recorded namespace would strand its resumed
            // box, so the grant stands and the duplicate is warned about at
            // the moment it would otherwise go unnoticed.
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
        // The pool the record's addresses are drawn against: the pure
        // allocator's restore ignores anything outside it, so a stale or
        // hand-edited record can only narrow what a grant may take.
        let mut owned = LoopbackAllocator::restore(entries.iter().map(|entry| entry.address));
        let Some(address) = owned.lease() else {
            return LoopbackGrant::PoolSpent;
        };
        entries.push(LeaseEntry {
            namespace,
            address,
            granted_at: unix_now_secs(),
        });
        // A failed write leaves the record as it was, so the namespace's
        // address stays unrecorded and the next ask grants a fresh one — the
        // failed grant leaks nothing. The caller must not publish an address
        // the record does not name.
        if self.write(&entries).is_err() {
            return LoopbackGrant::RecordUnavailable;
        }
        LoopbackGrant::Granted(address)
    }

    /// Returns the address `namespace` holds to the pool, and reports which
    /// address that was.
    ///
    /// `None` — and no change — when the namespace holds nothing this
    /// record names, or when the record cannot be read: a release that
    /// cannot see the record cannot rewrite it, and leaving the line in
    /// place only costs one address, where removing it blind could free one
    /// another namespace now holds.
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

    /// Re-derives the record from the sessions that are still live: every
    /// box whose session is gone from `live` loses its grant, and the
    /// addresses it freed come back.
    ///
<<<<<<< HEAD
    /// The start-time half of the record's durability: a daemon that restarts
    /// does not start from an empty table — it adopts every live box's line
    /// as it re-registers their names — but a box whose session was destroyed
    /// while no daemon was running must not keep its address, or a host that
    /// cycles its boxes would run the pool down without a live box on it.
    /// `live` is the session store's set of ids, which is shared by every
    /// daemon on the host the same way this record is, so the sweep is the
    /// answerer's own view of liveness, not one daemon's.
=======
    /// A box destroyed while no daemon ran would otherwise keep its address,
    /// and a host that cycles boxes would run the pool down. `live` is the
    /// box store's set of ids, which every daemon on the host shares as
    /// it shares this record.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    ///
    /// `daemon_start` is the moment this daemon began starting, in the Unix
    /// seconds the record stamps grants with, and it bounds the sweep: a
    /// line stamped at or after it is one some daemon granted while this one
    /// was starting — the race the liveness snapshot alone cannot see, since
    /// another daemon's fresh grant is for a session this daemon read the
    /// store before — so the sweep leaves such lines to liveness, and
    /// nothing is freed that a live neighbour may just have handed out. A
    /// line stamped before it predates this daemon, so no daemon granted it
    /// while this one was starting, and liveness alone decides it. A line
    /// with no stamp — a record written before the field existed — reads as
    /// stamped at the epoch: old, so the sweep decides it, which is the
    /// guardless behaviour and is safe for the same reason.
    ///
    /// Returns the addresses it freed, for the start line that reports them;
    /// a record it could not read or write sweeps nothing and answers empty,
    /// since grants are withheld for the same failure.
    #[must_use]
    pub fn release_dead_boxes(&self, live: &BTreeSet<BoxId>, daemon_start: u64) -> Vec<Ipv4Addr> {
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
                // The node's grant is for the node's lifetime, not a
                // session's: never swept, whatever liveness says.
                LeaseNamespace::Node => false,
                LeaseNamespace::Box { box_id: session } => {
                    !live.contains(&session) && entry.granted_at < daemon_start
                }
            })
            .map(|entry| entry.address)
            .collect();
        entries.retain(|entry| match entry.namespace {
            LeaseNamespace::Node => true,
            LeaseNamespace::Box { box_id } => {
                live.contains(&box_id) || entry.granted_at >= daemon_start
            }
        });
        if entries.len() == before || self.write(&entries).is_err() {
            // Nothing swept, or the sweep could not be written back: either
            // way the record stands, and the next start sweeps again.
            return Vec::new();
        }
        freed
    }

    /// The reserved-range addresses a live publish is holding on this host
    /// that this record does not name — the cross-record collision report
    /// (NET-010, design §7.1: reported at session start, like a port
    /// collision).
    ///
    /// A publish is a listener: a box's gvproxy holds one bind at
    /// `address:port` for every port it publishes, from finalize until it
    /// exits. The kernel's table of listening sockets is therefore the one
    /// list of what is actually published that is global to the whole host
    /// whatever record file granted each bind — which is what makes this the
    /// second root's check: two state roots on one host keep two records,
    /// the second daemon grants `.2` again, neither record names the other's
    /// grant, and `EADDRINUSE` never tells either daemon (the collision is
    /// on the address, not a port) — but both binds are in the one kernel
    /// table this reads. An address this record does name is the record's
    /// own grant, reported by nobody; an address with a listener the record
    /// does not name is reported, for the start line the manager logs and
    /// the operator acts on.
    ///
    /// Reading the record under its lock keeps the report from firing on
    /// this host's own mid-grant boxes: the grant writes the record's line
    /// before the box publishes, so a listener on an unnamed address is
    /// never a grant still between the write and the publish — and the lock
    /// is held across the socket-table read too, so the record's view and
    /// the table's are one moment: a peer that grants and publishes between
    /// two unlocked reads would appear in the older record as absent and in
    /// the newer table as listening, and be reported once as a collision
    /// that is not one. In a microVM
    /// guest the socket table is the guest's own network namespace, so no
    /// host-side publish appears and this answers empty — the same LocalVM
    /// boundary the record has (see the module comment): the cross-root
    /// report across co-resident guests is the host-side answerer's to
    /// carry.
    ///
    /// Reports nothing — like the sweep — when the book is closed for
    /// shutdown or the record cannot be read: the sweep already logged the
    /// latter's advisory, and a report that cannot see the record must not
    /// guess what it names.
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
        // The flock is still held here — see the doc above: the record's view
        // and the kernel's are one moment, or a peer's grant that lands
        // between the two reads is reported as a collision it is not.
        listening_reserved_range_addresses()
            .filter(|address| !recorded.contains(address))
            .collect()
    }

    /// Reads the record, or `Err` when it cannot be trusted: a missing file
    /// is a host's first boot and reads as empty; anything else that cannot
    /// be parsed withholds.
    fn read(&self) -> std::io::Result<Vec<LeaseEntry>> {
        match std::fs::read(&self.record) {
            Ok(bytes) => {
                // Empty (or whitespace-only, for a file someone touched):
                // nothing granted, rather than a parse failure.
                if bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
                    return Ok(Vec::new());
                }
                serde_json_lenient::from_slice(&bytes).map_err(std::io::Error::other)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    /// Writes the record staged-then-renamed, so a crash mid-write leaves
    /// the last complete record rather than a partial one — the same
    /// crash-safety every other record under the state root is written with.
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

/// The first namespace other than `exclude` that holds `address` in the
/// record, if any — the other half of a duplicate-address collision.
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

/// One warn line for `address`, a reserved local address a live publish
/// holds on this host that no grant in this daemon's record names
/// (NET-010) — the line both collision reports emit, the daemon's start and
/// a session's, so the two say the same thing the same way and a
/// diagnostics bundle's daemon-log tail reads them as one report.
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

/// What the kernel says owns the client end of a connection to this host
/// (NET-070), as [`connecting_box`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectingOwner {
    /// A process in this box's classifier leaf holds the socket, and no
    /// holder runs in another box's leaf.
    Box(BoxId),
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

/// The box that owns the client end of a TCP connection to this host
/// (NET-070): `peer` is the client's address and `local` the address it
/// connected to, as the accepting side sees them. The kernel's socket tables
/// give the client socket's inode, every process that holds a descriptor for
/// it, and each one's cgroup. A host-address box's processes run in its
/// classifier leaf, `boxes/<allow|deny>/<box id>`, and the leaf's name is the
/// box's id. The socket is the box's when any holder runs in its leaf
/// ([`owner_of_holders`]). [`ConnectingOwner::NoBox`] when every holder runs
/// in no box's leaf, and [`ConnectingOwner::Unknown`] when any step finds
/// nothing or holders run in two boxes' leaves, so a caller can refuse a
/// connection it cannot attribute.
///
/// A peer whose address this node does not hold is [`ConnectingOwner::OffNode`]
/// with no lookup. A host-address box shares the node's network namespace,
/// so it connects from an address the node holds. A client off the node,
/// such as the host side of a VM's forwarded port that arrives through the
/// switch's gateway, is never in this node's socket tables. Without this
/// rule its lookup finds nothing, and the proxy refuses every host request
/// while a host-address box is live.
///
/// A holder in no classifier leaf is put to its PID namespace: a host without
/// the classifier places no box in a leaf, and every process of a
/// host-address box runs in the PID namespace its launch recorded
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
    box_in_namespace: impl Fn((u64, u64)) -> Option<BoxId>,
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

/// The owners of many connections to this host at once (NET-070): one
/// answer for each `(peer, local)` pair, in order, as [`connecting_box`]
/// gives it for that pair alone. It reads each socket table once and walks
/// `/proc/*/fd` once for every pair, so its cost does not grow with the
/// number of pairs as a [`connecting_box`] call for each pair does. The
/// proxy's shared owner walk asks it for every connection that waits.
///
/// Each holder found in the walk then has its cgroup read and its `fd`
/// directory read again, once for each holder and not once for each pair. A
/// pid that exited and was reused between the two reads names another
/// process's cgroup, so it counts as unreadable, as in [`connecting_box`].
#[must_use]
pub fn connecting_boxes(pairs: &[(SocketAddrV4, SocketAddrV4)]) -> Vec<ConnectingOwner> {
    connecting_boxes_with(pairs, crate::box_runtime::host_address_box_in_namespace)
}

/// [`connecting_boxes`], with the box that runs in a PID namespace named by
/// `box_in_namespace`.
fn connecting_boxes_with(
    pairs: &[(SocketAddrV4, SocketAddrV4)],
    box_in_namespace: impl Fn((u64, u64)) -> Option<BoxId>,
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

/// One process that holds a descriptor for a wanted socket, as
/// [`socket_holders_of`] found it.
#[cfg(target_os = "linux")]
struct Holder {
    /// The wanted sockets it held in the walk.
    held: Vec<u64>,
    /// The wanted sockets it held on a second read of its `fd` directory,
    /// after its cgroup read. A socket in `held` and not here counts as
    /// unreadable for this holder, as [`connecting_box`] checks.
    still: Vec<u64>,
    /// Its `/proc/<pid>/cgroup`, or `None` when that read failed.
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

/// The box one holder of a socket runs in (NET-070), as [`holder_box`]
/// reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HolderBox {
    /// The holder runs in this box's classifier leaf.
    Leaf(BoxId),
    /// The holder runs in no classifier leaf, and in the PID namespace of
    /// this running host-address box or in one nested inside it.
    Namespace(BoxId),
    /// The holder runs in no classifier leaf and in no box's PID namespace,
    /// as the developer's browser does.
    Outside,
}

/// The box a holder runs in, from its `/proc/<pid>/cgroup` and its PID
/// namespaces, innermost first (NET-070). A classifier leaf names its box
/// first. A holder in no leaf is put to the first of its namespaces that
/// `box_in_namespace` names, so a holder in a namespace nested inside a box's
/// is that box's. `None` when the holder is in no leaf and its namespaces
/// could not be read: the owner is then unknown, and the proxy refuses the
/// connection.
fn holder_box(
    cgroup: &str,
    namespaces: Option<&[(u64, u64)]>,
    box_in_namespace: impl Fn((u64, u64)) -> Option<BoxId>,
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

/// The owner of a socket from the boxes its holders run in (NET-070). Each
/// item is one holder's [`HolderBox`], or `None` when a read failed or the
/// pid no longer held the socket after it. The socket is a box's when any
/// holder runs in that box's leaf or PID namespace, whatever other holders
/// run outside every box: a process outside the boxes must not lift the
/// box's gate by sharing its socket. [`ConnectingOwner::Unknown`] when there
/// is no holder, when any holder cannot be read, or when holders run in two
/// different boxes, so the proxy refuses the connection.
/// [`ConnectingOwner::NoBox`] only when every holder runs outside every box.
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

<<<<<<< HEAD
/// The box whose classifier leaf a process's `/proc/<pid>/cgroup` names:
/// the path component after `boxes/allow` or `boxes/deny`, read as a box id.
/// `None` for a process in no box's leaf.
fn box_in_cgroup(cgroup: &str) -> Option<SessionId> {
=======
/// The box whose classifier leaf `/proc/<pid>/cgroup` names, if any.
fn box_in_cgroup(cgroup: &str) -> Option<BoxId> {
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    use sandbox::classifier::BOXES_DIR;
    let subtrees = [
        sandbox::config::Verdict::Allow.dir_name(),
        sandbox::config::Verdict::Deny.dir_name(),
    ];
    cgroup.lines().find_map(|line| {
        // cgroup2's line is `0::<path>`; a v1 line names a controller.
        let path = line.strip_prefix("0::")?;
        let parts: Vec<&str> = path.split('/').collect();
        parts.windows(3).find_map(|window| {
            (window[0] == BOXES_DIR && subtrees.contains(&window[1]))
                .then(|| BoxId::parse_str(window[2]).ok())
                .flatten()
        })
    })
}

/// The wall clock the record stamps grants with, in Unix seconds — the same
/// clock a daemon stamps its own start with (the stamp the manager passes
/// to [`LoopbackLeaseBook::release_dead_boxes`]), so the sweep's
/// [`LeaseEntry::granted_at`] guard compares like with like. `0` on a host
/// whose clock reports a moment before the epoch: the stamp of "older than
/// any daemon now running", which the sweep reads as sweepable.
///
/// One clock for both stamps is the whole contract, so this is the only
/// definition — the daemon-start stamp and the grant stamp must never come
/// from two clocks, or the guard's "at or after this daemon's start" is
/// measured against a start that means something else.
#[cfg(target_os = "linux")]
pub(crate) fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The reserved local range's addresses that a listening socket holds on
/// this host right now, read from the kernel's socket tables — the one list
/// of what is published that is global to the whole host, whatever record
/// file granted each bind. See [`LoopbackLeaseBook::unrecorded_publishes`]
/// for what the list is for; the tables are this host's own network
/// namespace, which in a microVM guest is the guest's.
#[cfg(target_os = "linux")]
fn listening_reserved_range_addresses() -> impl Iterator<Item = Ipv4Addr> {
    let mut seen = BTreeSet::new();
    for (table, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(text) = std::fs::read_to_string(table) else {
            // The table itself missing — a kernel with it disabled — reads
            // as "nothing is published", not as a failure to look: there is
            // nothing to report either way.
            continue;
        };
        // The first line is the table's header.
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
/// state but `TCP_LISTEN` — an established or time-wait socket at an
/// in-range address is a client of a publish, not a publish — or a v6
/// address that is not the v4-mapped shape, which names no IPv4 address.
#[cfg(target_os = "linux")]
fn listen_local_v4(line: &str, v6: bool) -> Option<Ipv4Addr> {
    let mut fields = line.split_whitespace();
    // `sl:` — the table's index column, always first.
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
        // The one little-endian word, then the port.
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
/// route (NET-071), as [`Route::host_address_listener`] reads them.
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
    /// forwards and its dial fails as it did before this check.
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

/// The port a host-address box's steering answerer listens on (BEP-086):
/// DNS's own, because a box's `/etc/resolv.conf` names only addresses.
pub(crate) const STEERING_ANSWERER_PORT: u16 = 53;

/// The `component` field of every steering answerer log line.
const STEERING_COMPONENT: &str = "steering-answerer";

/// The TTL of the A answer a steered name gets: the DNS gate's, so a box
/// asks again soon and a listener that went down fails closed at the next
/// lookup.
const STEERING_TTL: u32 = 30;

/// Largest datagram a steering answerer reads.
const STEERING_MAX_DATAGRAM: usize = 4096;

/// How long a forwarded lookup waits for the node's resolver.
const STEERING_FORWARD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Upper bound on the forwards one steering answerer has in flight. A
/// lookup that finds no room is dropped, and the box's resolver retries.
const STEERING_MAX_IN_FLIGHT: usize = 256;

/// How often the SERVFAIL warning for a steered name is written, at most,
/// per answerer.
const STEERING_SERVFAIL_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The loopback addresses held by live steering answerers: each
/// host-address box with steering has one of its own in `127.53.0.0/16`, so
/// the classifier can admit its leaf alone to it.
static STEERING_ADDRESSES: std::sync::Mutex<BTreeSet<Ipv4Addr>> =
    std::sync::Mutex::new(BTreeSet::new());

/// One claimed steering address, given back on drop.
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

/// What one host-address box's steering answerer answers (BEP-086): the
/// box's steered names, the proxy's address, the proxy's listener state,
/// and the node's resolver that every other name goes to.
#[derive(Debug, Clone)]
pub(crate) struct SteeringPlan {
    /// The box the answerer serves, as its log lines name it.
    box_label: String,
    /// The steered names, lowercased with no root dot.
    names: HashSet<String>,
    /// The proxy's address, the one A answer a steered name gets.
    proxy: Ipv4Addr,
    /// Whether the proxy's listener is live (BEP-062).
    listener: ProxyListenerState,
    /// The node's resolver, which every name that is not steered goes to.
    upstream: SocketAddr,
}

/// What a steering answerer does with one datagram.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SteeringVerdict {
    /// Write this reply back to the box. Nothing is forwarded.
    Answer(Vec<u8>),
    /// Send the datagram to the node's resolver unchanged, and relay its
    /// reply.
    Forward,
    /// Send nothing anywhere. The datagram is too large or cannot be read,
    /// so the answerer cannot tell whether it asks a steered name, and it
    /// never reaches real DNS. The box's resolver gets no reply.
    Drop,
}

/// A DNS name lowercased, with no root dot: `github.com` for `GitHub.com.`.
fn steering_normalized(name: &str) -> String {
    let lowered = name.to_ascii_lowercase();
    lowered.strip_suffix('.').unwrap_or(&lowered).to_string()
}

impl SteeringPlan {
    /// A plan for the box `box_label` that steers `names` to `proxy` while
    /// `listener` reads live, and forwards every other name to `upstream`.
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

    /// Whether `question` asks for a steered name.
    fn steers(&self, question: &hickory_proto::op::Query) -> bool {
        self.names
            .contains(&steering_normalized(&question.name().to_string()))
    }

    /// The verdict for one datagram from the box, with the same rules as
    /// the switch's DNS gate for an `own_ip` box (BEP-062, BEP-078). A
    /// datagram that is too large or cannot be read is dropped. A datagram
    /// that is not a standard query, or that asks no steered name,
    /// is forwarded. A query that mixes a steered name with another name is
    /// answered SERVFAIL, so the steered name never reaches real DNS. A
    /// query of steered names with no A question and an AAAA, HTTPS or SVCB
    /// question is answered NODATA. Otherwise, while the proxy's listener
    /// is down, the query is answered SERVFAIL. While it is live, each A
    /// question gets the proxy's address, and every other type gets no
    /// answer.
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

/// A host-address box's own DNS answerer (BEP-086), in the guest's
/// namespace at a loopback address no other box holds. The box's
/// `/etc/resolv.conf` names it, so only this box's lookups come here. It
/// serves UDP and TCP at the same address and port, because a box's
/// resolver retries a truncated reply over TCP. It answers the box's
/// steered names as [`SteeringPlan::verdict`] says and forwards every other
/// lookup to the node's resolver, over the transport the lookup came in on.
/// It stops when it is dropped. Its address and port are free again at
/// once, because it holds the only strong reference to each socket.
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

/// How long a TCP connection to a steering answerer can wait between two
/// lookups before the answerer closes it.
const STEERING_TCP_IDLE: std::time::Duration = std::time::Duration::from_secs(10);

impl SteeringAnswerer {
    /// Claims a steering address and serves `plan` on it at `port`, over
    /// UDP and TCP: the DNS port in production, and `0` in a test that
    /// cannot bind it.
    ///
    /// # Errors
    ///
    /// Every steering address is held, or a bind fails.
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

    /// The address and port the answerer is bound at, for UDP and TCP.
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

/// The error a task gets once its answerer is dropped.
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
    /// Writes the warning for a steered answer while the proxy's listener
    /// is down, unless it was written less than a period ago.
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

/// The steering answerer's UDP receive loop: one datagram per turn,
/// answered here or forwarded in a task of its own.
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

/// The steering answerer's TCP accept loop: each connection is served in a
/// task of its own.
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

/// Writes one DNS message to `stream` with its two-byte length prefix.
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

    /// NET-071: a host-address route reads its port's listeners from the
    /// kernel's socket tables, at the address the proxy dials. A port that
    /// only a `127.0.0.1` listener holds is loopback-only. A port that a
    /// `0.0.0.0` or `::` listener holds is reachable, unless a `127.0.0.1`
    /// one that the dial reaches first also holds it. A listener at another
    /// specific address never counts. A table that cannot be read refuses,
    /// never forwards. The table text is the
    /// kernel's own shape, and the live half reads this process's
    /// `/proc/net/tcp`.
    #[test]
    fn loopback_only_listener_read_from_proc_net_tcp() {
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        let row = |local: &str, state: &str| {
            format!(
                "   0: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0 20 4 30 10 -1\n"
            )
        };
        // 127.0.0.1:8080 and 0.0.0.0:9090 listen; 10.0.0.5:7070 listens; an
        // established socket at 127.0.0.1:6060 is no listener.
        let v4 = format!(
            "{header}{}{}{}{}{}",
            row("0100007F:1F90", "0A"),
            row("00000000:2382", "0A"),
            row("0500000A:1B9E", "0A"),
            row("0100007F:17AC", "01"),
            row("0200007F:07E4", "0A"),
        );
        // ::1:5050 listens; :: listens at 4040; ::ffff:127.0.0.1 at 3030.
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
        // A listener at a specific address that is not the dial address is
        // one the dial never reaches.
        assert_eq!(
            listener_reach(tables(), 7070, node),
            ListenerReach::NoListener
        );
        assert_eq!(
            listener_reach(tables(), 6060, node),
            ListenerReach::NoListener
        );
        // A loopback listener at another address than 127.0.0.1 is one the
        // dial never reaches, so the refusal's "127.0.0.1" is never false.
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
        // A dial address in the reserved range is the box's own: a listener
        // there is reachable, and a 127.0.0.1 one is still loopback-only.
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
        // Inside a VM the proxy dials 127.0.0.1, not the node's address. A
        // listener at the node's address does not make a 127.0.0.1 host
        // service on the same port reachable.
        let both = format!(
            "{header}{}{}",
            row("0500007F:1F90", "0A"),
            row("0100007F:1F90", "0A")
        );
        assert_eq!(
            listener_reach([(both.as_str(), false)], 8080, Ipv4Addr::LOCALHOST),
            ListenerReach::LoopbackOnly
        );
        // A box listener at another address never makes a 127.0.0.1 host
        // service on the same port reachable, in either row order. Nor does
        // a wildcard listener beside it, since the dial reaches the
        // 127.0.0.1 one first.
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

        // A table that cannot be read fails closed. A missing tcp6 table is
        // a kernel without IPv6, and the tcp table alone decides.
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

        // Live: this process's own listeners, read from `/proc/net/tcp`.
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
        // A VM node's route answers at the node's address and dials the
        // guest's 127.0.0.1. Its listeners are judged at 127.0.0.1.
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
        // An own-address route carries its own port gate.
        let own_ip = Route::loopback("own", Ipv4Addr::LOCALHOST, Some(BTreeSet::new()));
        assert_eq!(own_ip.host_address_listener(wildcard_port), None);
    }

    /// NET-070's socket-owner lookup, step by step. The cgroup a process
    /// reports names its box when it runs in a classifier leaf, in either
    /// subtree, and names no box otherwise.
    #[test]
    fn box_in_cgroup_reads_the_classifier_leaf() {
        let id = "00000000-0000-0000-0000-0000000000aa";
        let want = BoxId::parse_str(id).ok();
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

    /// NET-070: a socket can have several holders. A holder in a box's leaf
    /// makes the socket that box's, whatever holder outside every box shares
    /// it and in whatever order `/proc` lists them. Holders in two boxes'
    /// leaves, or a holder that cannot be read, make the owner unknown.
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
        let box_a = ConnectingOwner::Box(BoxId::parse_str(a).unwrap());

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

    /// NET-070: on a host without the classifier, a holder in no classifier
    /// leaf is put to its PID namespace. The namespace of a running
    /// host-address box names that box, through the one-pair lookup and the
    /// batch lookup alike. A holder whose namespace cannot be read makes the
    /// owner unknown, and only a holder in neither a leaf nor a box's
    /// namespace is no box's.
    #[test]
    fn owner_by_pid_namespace_without_classifier_leaf() {
        let a = BoxId::parse_str("00000000-0000-0000-0000-0000000000aa").unwrap();
        let b = BoxId::parse_str("00000000-0000-0000-0000-0000000000bb").unwrap();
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

        // A real connection from this process, which runs in no leaf.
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

    /// The socket table row of a connection's client end is the one whose
    /// local address is the peer and whose remote address is the proxy's,
    /// in the v4 table and in the v4-mapped spelling of the v6 table alike.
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

    /// The kernel half of the lookup, against a real connection: the client
    /// socket's inode is found from the accepting side's view, and the
    /// process that holds it is this one.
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
        // A test process runs in no box's leaf, so it is no box.
        assert_eq!(connecting_box(peer, local), ConnectingOwner::NoBox);
        drop(client);
    }

    /// The batch lookup gives each pair the answer [`connecting_box`] gives
    /// it alone, in order: live connections from this process are no box's,
    /// an off-node peer is off the node, and a pair in no socket table has
    /// no owner (NET-070).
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
        // No socket connects from this port to the listener.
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

    /// A peer at an address this node does not hold is off the node, with no
    /// socket lookup: a host-address box connects from the node's own
    /// addresses, and an off-node client, such as a VM host's forwarded
    /// request through the switch's gateway, is never in the node's tables
    /// (NET-070).
    #[test]
    fn off_node_peer_is_no_box() {
        // TEST-NET-1 (RFC 5737): no interface holds it.
        let peer = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40000);
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7654);
        assert!(!node_holds_address(*peer.ip()));
        assert!(node_holds_address(Ipv4Addr::new(127, 0, 0, 4)));
        assert_eq!(connecting_box(peer, local), ConnectingOwner::OffNode);
    }

    /// A lease an attach path would report, with an `18080:8080` ingress
    /// declaration behind it.
    fn leased_ports() -> BTreeMap<u16, u16> {
        BTreeMap::from([(18080, 8080)])
    }

    /// The daemon's zone spellings are the sessions zone's, byte for byte:
    /// the box suffix is the apex, the switch's host name and the host-net
    /// `/etc/hosts` entry are the host row, and the gvproxy config renders
    /// the zone and the host row's label. A spelling that drifts from the
    /// zone fails here.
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

    /// NET-072's name boundary: the zone the gate carves out of the
    /// infrastructure deny set is the zone's own apex and the names under it —
    /// never a name that merely carries the zone's words. The matcher mirrors
    /// the answerer's `in_zone` suffix match, so the two layers cannot drift
    /// apart on a lookalike.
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
        // Lookalikes are not: the zone's words inside a longer name, or glued
        // to a label without the separating dot.
        assert!(!is_zone_name("min.internal.example.com"));
        assert!(!is_zone_name("web.min.internal.example.com"));
        assert!(!is_zone_name("webmin.internal"));
        assert!(!is_zone_name("example.com"));
        assert!(!is_zone_name(""), "no name is no zone");
        // One label holding an escaped dot sits under `internal`, not under
        // the zone, though its presentation form ends in `.min.internal`.
        assert!(!is_zone_name("evil\\.min.internal"));
        assert!(
            is_zone_name("a\\.b.min.internal"),
            "the escape is below the zone"
        );
    }

    /// Proof artifact 1 (registry/proxy contract): registering a `HostNet`
    /// PTask makes the host-side proxy route its `Host:` header to `127.0.0.1`;
    /// deregistering withdraws it so the proxy no longer routes it. `*.min.internal`
    /// is synthesized to loopback statically by the resolver, so this asserts the
    /// registry/proxy routing contract, not a `getaddrinfo` lifecycle.
    #[test]
    fn host_net_registration_routes_by_host_header_then_withdraws() {
        let mut reg = HostnameRegistry::new("dev", false);

        let hostname = reg.register_host_net(BoxId::nil(), "myservice");
        assert_eq!(hostname.as_str(), "myservice.min.internal");

        // The host-side proxy routes a request by its `Host:` header to the PTask
        // — with or without the `:port` a real header carries.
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
                .map(|r| r.box_name().to_string()),
            Some("myservice".to_string())
        );

        // After the session exits the entry is gone and the proxy no longer
        // routes it.
        let removed = reg
            .deregister("myservice")
            .expect("hostname was registered");
        assert_eq!(removed.as_str(), "myservice.min.internal");
        assert_eq!(reg.resolve("myservice.min.internal"), None);
    }

    /// An `OwnIp` box's name is **held from finalize**, before any client
    /// attaches (NET-011, NET-013): it registers at the address its creator
    /// handed — the published address the registry kept for it (NET-010) —
    /// and at nothing else, because the daemon has no address of its own to
    /// stand in with: a box nobody handed an address registers no name at
    /// all. The attach path's report carries the lease the box attached with
    /// (NET-001); on a native host (off the switch) the route keeps the
    /// published-loopback model — the requested port is the published
    /// external one (R3.1) — and the session's re-registration carries the
    /// same declared ports the attach path's map applied (NET-069). The
    /// lease and the publish are both kept by the stable session id, so a
    /// rename re-registers without a fresh report or a fresh address, and
    /// only the session's end drops them.
    #[test]
    fn own_ip_name_is_held_from_finalize_at_the_published_address() {
        let mut reg = HostnameRegistry::new("dev", false);

        // A box nobody handed an address registers no name: no default
        // publish exists to stand in — the name is absent, not answered at
        // an address nobody chose for it.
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

        // Finalize, with no client attached: the creator's hand has published
        // the box's address (T66's registration handed it), and the
        // registration that follows holds the name at exactly that address.
        let own = Ipv4Addr::new(127, 0, 64, 9);
        assert!(
            reg.publish_own_address(BoxId::nil(), "web", own, declared_ports())
                .is_empty(),
            "a box on its own address collides with nothing"
        );
        let hostname = reg
            .register_own_ip(BoxId::nil(), "web", declared_ports())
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
        assert_eq!(route.box_name(), "web");

        // The attach path reports the lease with the box's ingress
        // declaration. On a native host the route keeps the published address:
        // the published external port is carried in the URL, and the
        // forwarder sits on the box's own address at that same published
        // port.
        let hostname = reg
            .report_own_address(BoxId::nil(), "web", Ipv4Addr::LOCALHOST, leased_ports())
            .expect("the report registers the name at the published address");
        assert_eq!(hostname.as_str(), "web.min.internal");
        let route = reg
            .resolve("web.min.internal")
            .expect("routes after the report");
        assert_eq!(
            route.upstream(18080),
            Some(SocketAddr::new(IpAddr::V4(own), 18080))
        );
        assert_eq!(route.box_name(), "web");

        // A rename withdraws and re-registers against the same lease and the
        // same published address, passing the session's declared ports as the
        // session actor does.
        reg.deregister("web");
        assert!(
            reg.register_own_ip(BoxId::nil(), "web", declared_ports())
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

        // At session end the publish and the lease fact are dropped with the
        // name: nothing of the destroyed box's routes or addresses survives.
        assert_eq!(
            reg.unpublish_own_address(BoxId::nil()),
            (Some(own), Vec::new()),
            "the destroy path gets the address back to release into the allocator"
        );
        reg.forget_own_address(BoxId::nil());
        assert_eq!(
            reg.deregister("web").map(|h| h.as_str().to_string()),
            Some("web.min.internal".to_string())
        );
        assert_eq!(reg.resolve("web.min.internal"), None);
    }

    /// The declared ingress ports of [`leased_ports`] as the session actor
    /// passes them ([`crate::net::switch::declared_request_ports`] over the
    /// session's policy): the published external ports.
    fn declared_ports() -> BTreeSet<u16> {
        BTreeSet::from([18080])
    }

    /// The loopback a published-loopback route targets.
    fn loopback_addr() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    /// On a VM host (the daemon on the switch) an `OwnIp` box's name routes
    /// straight to its lease, translating the published external port through
    /// the ingress declaration's external→internal map; a port the declaration
    /// does not publish — an unrelated one or the internal number behind the
    /// map — routes nowhere (NET-001), matching the ingress gate that denies
    /// an inbound SYN to any undeclared port on the switch.
    #[test]
    fn own_ip_on_a_vm_host_routes_to_the_lease_through_the_ingress_map() {
        let mut reg = HostnameRegistry::new("dev", true);
        let lease = std::net::Ipv4Addr::new(100, 64, 0, 7);
        reg.report_own_address(BoxId::nil(), "web", lease, leased_ports());

        let route = reg.resolve("web.min.internal:18080").expect("routes");
        assert_eq!(
            route.upstream(18080),
            Some(SocketAddr::new(IpAddr::V4(lease), 8080))
        );
        assert_eq!(route.box_name(), "web");

        // A port the ingress declaration does not publish routes nowhere — both
        // an unrelated port and the box's internal port number behind the map.
        assert_eq!(route.upstream(9000), None, "unrelated port is unpublished");
        assert_eq!(
            route.upstream(8080),
            None,
            "the internal port behind the map is not itself addressable"
        );
    }

<<<<<<< HEAD
    /// A session id from a literal UUID, distinct per test: the registry holds
    /// publish and lease state by id, so two boxes in one registry must have
    /// two ids — sharing [`SessionId::nil`] would fake a collision and a
    /// shared publish.
    fn id(last: &str) -> SessionId {
        SessionId::parse_str(&format!("00000000-0000-0000-0000-00000000000{last}"))
=======
    /// A box id distinct per test: the registry keys publish and lease state by id,
    /// so sharing [`BoxId::nil`] would fake a collision.
    fn id(last: &str) -> BoxId {
        BoxId::parse_str(&format!("00000000-0000-0000-0000-00000000000{last}"))
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
            .expect("a literal uuid")
    }

    /// NET-129: a host-address box answers its name with its **node's**
    /// published host-loopback address — `127.0.0.1` on a native node, one
    /// allocated address per VM node — at the box's own port numbers, which a
    /// `HostNet` route never gates and never translates.
    #[test]
    fn host_ip_box_answers_node_loopback_address() {
        // A native node: the node address is the host loopback itself, and a
        // host-address box's name answers there.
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

        // A VM node: the node holds one allocated address of its own, and its
        // host-address boxes answer at it. The host's forwarder mirrors the
        // guest's listeners there, and the proxy, in the guest beside them,
        // dials them at the guest's own loopback (#2748).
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

    /// NET-129's other half: a node address that lands **after** the registry
    /// was built — the shape of a microVM daemon, whose range verdict comes
    /// back from a walk the daemon does not hold its accept loop for, so the
    /// registry opens on the interim — takes the names that answered the
    /// interim with it: a host-address box, whose route was always the node's.
    /// An own-address box's route never moves with it: its address was
    /// **handed**, and a fact about the node is not a fact about the box.
    #[test]
    fn a_late_node_address_re_points_the_names_the_interim_answered() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", true);
        // The interim the registry opens on: the host loopback — the address
        // a host-address box answers until the node's grant lands.
        reg.register_host_net(id("1"), "shared");
        // An own-address box at an address its creator handed, and one at
        // its own lease.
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

    /// NET-128: a box stopped on a **shared address** answers NODATA — held, so
    /// the zone never says NXDOMAIN for a box that exists — because the
    /// node's own listener at that port must not answer for a dead box. A box
    /// on an address of its own keeps answering A while it is stopped: the
    /// address answers for it alone, and a lookup says where the box would be.
    #[test]
    fn stopped_shared_address_box_is_nodata() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let shared = id("1");
        let own = id("2");
        let port = BTreeSet::from([8080u16]);

        // One box publishing on the node's shared address, one on an address
        // of its own — both registered from finalize, as the session actor
        // does.
        reg.publish_own_address(shared, "shared", node, port.clone());
        reg.register_own_ip(shared, "shared", port.clone());
        let own_address = Ipv4Addr::new(127, 0, 64, 9);
        reg.publish_own_address(own, "own", own_address, port.clone());
        reg.register_own_ip(own, "own", port);

        // Both answer while they run.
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

        // The hosts exit: both names stay held — never absent, so neither is
        // negatively cached — but the shared one answers NODATA while the
        // node's own listener at the port must not speak for the dead box.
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

        // The host-side proxy applies the same gate: nothing is forwarded to
        // the node for the stopped shared-address box, while the box on its
        // own address still routes.
        assert!(
            reg.resolve("shared.min.internal").is_none(),
            "the proxy must not forward a stopped shared-address box to the node"
        );
        assert!(
            reg.resolve("own.min.internal").is_some(),
            "a stopped box on its own address keeps its route"
        );

        // The same view in the zone table the state dump carries: name order
        // puts `own` first, so `shared` is the row that pops first.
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

        // Running again answers again — the stop is a state, not an end.
        reg.mark_running(shared);
        assert_eq!(
            reg.zone_entry("shared.min.internal", &[]),
            ZoneEntry::Held {
                owner: "shared".to_string(),
                address: Some(node),
            }
        );
    }

    /// NET-129: two boxes publishing at one shared address that name the same
    /// port are **reported** — each collision once, naming both boxes and the
    /// port — and neither port is translated: the declarations of record
    /// stand, at the port numbers the boxes asked for. The collision is
    /// intrinsic to the mode — the boxes were told to publish at the same
    /// place — so nothing remaps around it.
    #[test]
    fn shared_address_port_collision_reported_not_translated() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");

        // Finalize publishes and registers the first box: 8080 and 9090 on the
        // node's shared address.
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

        // A second box at the same address naming 8080 too: the collision is
        // reported against the first box's name, once, with the port — and
        // its own port is not translated, so its declaration still names 8080.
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

        // Neither port is translated: each box's route forwards at the port
        // its own declaration names, on the shared address.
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

        // A third box at an address of its own names the same port with no
        // collision at all (NET-010): different address, no shared port.
        let third = id("3");
        let own_address = Ipv4Addr::new(127, 0, 64, 9);
        assert!(
            reg.publish_own_address(third, "third", own_address, second_ports)
                .is_empty(),
            "the same port on a different address is not a collision"
        );
    }

    /// NET-144: at the shared `127.0.0.1` fallback a port another box holds
    /// is a refusal that names the holder's box name. At a node's shared
    /// address the same collision stays a yielded port (NET-129).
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

    /// NET-129's shared address is first-come: the later box records the
    /// ports it yields, with the box that holds each, and a re-publish of the
    /// holder (a rename, a resume) neither reports a collision of its own nor
    /// turns the collision around. The yielding box's attach reads the
    /// record and skips those forwards.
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

        // The holder publishes again: still the holder.
        assert!(
            reg.publish_own_address(first, "first", node, ports.clone())
                .is_empty(),
            "a holder's re-publish does not collide with the box that yielded to it"
        );
        assert!(reg.shared_port_collisions(first).is_empty());
        // The yielding box publishes again: it still yields.
        assert_eq!(
            reg.publish_own_address(second, "second", node, BTreeSet::from([8080u16, 7070])),
            held
        );

        // The box's publish going away takes its record with it.
        reg.unpublish_own_address(second);
        assert!(reg.shared_port_collisions(second).is_empty());
    }

    /// NET-129's first-come holds only while the holder's publish stands:
    /// a yield is a snapshot of its own publish, and a holder's destroy
    /// never touches the yielder's record, so a yield left standing on a
    /// destroyed holder would mask the port's next collision. The ports the
    /// holder was destroyed holding return to the boxes that yielded them:
    /// they hold them of record again, so a third box publishing one
    /// collides with *the yielder*, is reported, and its attach skips the
    /// forward — a stale yield would instead mask the collision, let the
    /// third box bind a forward over a name that still claims the port, and
    /// leave the yielder serving nothing.
    #[test]
    fn a_destroyed_holder_hands_the_yielded_port_back_to_the_yielder() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");
        let third = id("3");
        let port = BTreeSet::from([8080u16]);

        // The shared address as the PR leaves it: `first` holds 8080,
        // `second` yielded it.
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

        // The holder is destroyed while the yielder is still registered. Its
        // publish is gone, so the yield that named it stops standing: the
        // yielder holds the port of record again and reports no yield.
        reg.unpublish_own_address(first);
        assert!(
            reg.shared_port_collisions(second).is_empty(),
            "a yield to a destroyed holder stops counting: the yielder \
             holds the port of record again, so its next attach binds it"
        );

        // The third box publishes the same port: the collision is with the
        // yielder — reported, never masked by the yield it no longer
        // stands on — and the third box yields in turn.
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

        // The yielder publishes again: it holds the port now — the third
        // box yields to it — so it neither yields nor collides, and its
        // next attach binds the forward the holder's destroy freed.
        assert!(
            reg.publish_own_address(second, "second", node, port.clone())
                .is_empty(),
            "the box that yielded to the destroyed holder holds the port \
             of record and collides with nothing"
        );
    }

    /// The other half of the same rule: a holder that *moves* to an address
    /// of its own — the present landing's sweep off the `127.0.0.1`
    /// interim — takes the yields it was recorded with it, exactly as a
    /// destroy does. The box left at the shared address holds the port of
    /// record again, so the next box to publish it there collides with it
    /// and yields, instead of a stale yield masking the collision.
    #[test]
    fn a_holder_moved_to_its_own_address_hands_the_yielded_port_back() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");
        let third = id("3");
        let port = BTreeSet::from([8080u16]);

        // Two boxes at the shared address: the first holds the port, the
        // second yields it.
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

        // The holder moves to an address of its own — the sweep's re-publish
        // at the hand, a destroy's equal for everything left behind.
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

        // The third box publishing the port at the shared address collides
        // with the box the move left holding it, and yields.
        assert_eq!(
            reg.publish_own_address(third, "third", node, port),
            vec![SharedPortCollision {
                port: 8080,
                other: "second.min.internal".to_string(),
            }],
            "the moved holder's stale yield does not mask the live claim"
        );
    }

    /// NET-129: a shared port has exactly one holder. A standing holder
    /// keeps it whatever the ids of the boxes that publish after it; when
    /// the holder is destroyed the port passes to the lowest session id
    /// still publishing it — the box created earliest — and to that box
    /// only, so the other box still yields, now to the new holder. The
    /// hand-over is returned as data, one entry, and names nothing a box at
    /// another address or on another port holds.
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

<<<<<<< HEAD
        // The middle box publishes first and holds the port; the newest and
        // then the oldest box publish after it and yield. An older id does
        // not take a port from a standing holder.
        for (session, name) in [(middle, "middle"), (newest, "newest"), (oldest, "oldest")] {
            reg.publish_own_address(session, name, node, port.clone());
            reg.register_own_ip(session, name, port.clone());
=======
        for (box_id, name) in [(middle, "middle"), (newest, "newest"), (oldest, "oldest")] {
            reg.publish_own_address(box_id, name, node, port.clone());
            reg.register_own_ip(box_id, name, port.clone());
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        }
        assert!(reg.shared_port_collisions(middle).is_empty());
        assert_eq!(reg.shared_port_collisions(newest), held_by("middle"));
        assert_eq!(reg.shared_port_collisions(oldest), held_by("middle"));

        // Boxes the hand-over must not reach: the same port at another
        // address, and another port at the shared address.
        let elsewhere = id("4");
        let other_port = id("5");
        reg.publish_own_address(elsewhere, "elsewhere", Ipv4Addr::new(127, 0, 64, 9), port);
        reg.publish_own_address(other_port, "other-port", node, BTreeSet::from([9090u16]));

        // The holder is destroyed: the oldest box takes the port, alone.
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

        // A yielding box's destroy hands nothing over, and the last box's
        // destroy leaves nobody to hand the port to.
        assert_eq!(reg.unpublish_own_address(newest), (Some(node), Vec::new()));
        assert_eq!(reg.unpublish_own_address(oldest), (Some(node), Vec::new()));
        assert_eq!(
            reg.publish_own_address(newest, "newest", node, BTreeSet::from([8080u16])),
            Vec::new(),
            "a port nobody publishes any more is free for the next box"
        );
    }

    /// NET-129: whatever order three boxes on one port are destroyed in,
    /// after each destroy the port has one holder — the box that held it, or
    /// the lowest remaining id when that box was the one destroyed — every
    /// other box names that holder, and a destroy hands the port over at
    /// most once.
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
            for (box_id, name) in boxes {
                reg.publish_own_address(box_id, name, node, port.clone());
                reg.register_own_ip(box_id, name, port.clone());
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

    /// NET-129 beside NET-128: a destroyed holder's port goes to a box
    /// whose host is running before one whose host is stopped, whatever
    /// their ids — a stopped box binds nothing, so electing it would leave
    /// the port unserved while a running box kept yielding. The stopped box
    /// stays a candidate of last resort, and a box that starts again after
    /// the election does not take the port back from the standing holder.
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

<<<<<<< HEAD
        // Box 2 holds the port; box 1 — created earlier — yields and is
        // stopped; box 3 yields and is running.
        for (session, name) in [(two, "two"), (one, "one"), (three, "three")] {
            reg.publish_own_address(session, name, node, port.clone());
            reg.register_own_ip(session, name, port.clone());
=======
        for (box_id, name) in [(two, "two"), (one, "one"), (three, "three")] {
            reg.publish_own_address(box_id, name, node, port.clone());
            reg.register_own_ip(box_id, name, port.clone());
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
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

        // The stopped box starts again: the standing holder keeps the port.
        reg.mark_running(one);
        assert!(reg.shared_port_collisions(three).is_empty());
        assert_eq!(reg.shared_port_collisions(one), held_by("three"));

        // With only stopped boxes left, the earliest-created one takes it.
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

    /// NET-129 across a daemon restart: the registry is rebuilt in the
    /// order the boxes publish again, oldest first, which is not the order
    /// that decided the holder when a newer box published first. The box
    /// whose record says it bound the port takes it back at its publish
    /// from the box that only published first, and the older box yields as
    /// it did before the restart.
    #[test]
    fn a_restored_bound_port_returns_to_the_box_that_bound_it() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let (older, newer) = (id("1"), id("2"));
        let port = BTreeSet::from([8080u16]);
        let held_by_newer = vec![SharedPortCollision {
            port: 8080,
            other: "newer.min.internal".to_string(),
        }];

        // Before the restart: the newer box publishes first and launches,
        // the older one publishes after it and yields.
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

        // After it: a fresh registry, the older box published first.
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

    /// A restored bound port never takes a forward from under a box that
    /// has bound it: not from a holder that launched since the restart, not
    /// from one whose own record says it bound the port too, and not for a
    /// box that already publishes — its record is older than the registry.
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

        // The holder launched before the other box published again.
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        reg.publish_own_address(older, "older", node, port.clone());
        reg.register_own_ip(older, "older", port.clone());
        reg.mark_held_ports_bound(older);
        reg.restore_bound_ports(newer, &bound);
        assert_eq!(
            reg.publish_own_address(newer, "newer", node, port.clone()),
            held_by_older
        );

        // Both records say bound: the first to publish keeps the port.
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        reg.restore_bound_ports(older, &bound);
        reg.publish_own_address(older, "older", node, port.clone());
        reg.register_own_ip(older, "older", port.clone());
        reg.restore_bound_ports(newer, &bound);
        assert_eq!(
            reg.publish_own_address(newer, "newer", node, port.clone()),
            held_by_older
        );

        // A box that already publishes restores nothing, and a box that
        // left the port no longer counts as having bound it.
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

    /// A holder that stops naming a port hands it over as a destroyed
    /// holder does, and keeps the ports it still names.
    #[test]
    fn a_holder_that_drops_a_port_hands_only_that_port_over() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let (first, second, third) = (id("1"), id("2"), id("3"));
        let both = BTreeSet::from([8080u16, 9090]);
        for (box_id, name) in [(first, "first"), (third, "third"), (second, "second")] {
            reg.publish_own_address(box_id, name, node, both.clone());
            reg.register_own_ip(box_id, name, both.clone());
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

    /// NET-129's election reads dynamic holds too: a box's listen watcher
    /// records a port its process bound (NET-016) as held at the box's
    /// published address, so a later declared publish of the port collides
    /// with the dynamic holder — names it, yields, and never binds a second
    /// forward over the one the dynamic holder serves — exactly as it would
    /// against a declared publish. First-come holds: the dynamic holder of
    /// record is never displaced.
    #[test]
    fn a_dynamic_hold_makes_a_declared_publish_yield() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");
        let port = BTreeSet::from([8080u16]);

        // `first`'s listen watcher records the port its process bound. Its
        // box name is registered without a publish, the way a box whose
        // listeners are all dynamic registers.
        reg.register_host_net(first, "first");
        reg.record_dynamic_hold(first, node, 8080);
        // `second` declares the same port: it yields to the dynamic holder.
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

        // The dynamic holder's record stands: a record on a held port is a
        // no-op, never a displacement.
        reg.record_dynamic_hold(second, node, 8080);
        assert_eq!(
            reg.shared_port_collisions(second),
            vec![SharedPortCollision {
                port: 8080,
                other: "first.min.internal".to_string(),
            }],
            "a dynamic record never displaces the holder of record"
        );

        // A declared publish first, a dynamic record second: the declared
        // holder stands, so the yielder's record claims nothing.
        let third = id("3");
        let elsewhere = Ipv4Addr::new(127, 0, 64, 9);
        reg.publish_own_address(third, "third", elsewhere, BTreeSet::from([8080u16]));
        reg.record_dynamic_hold(third, node, 8080);
        assert!(reg.shared_port_collisions(third).is_empty());
    }

    /// A dynamic hold's release — the listener closed — hands the port to
    /// the box created earliest among those still publishing it there, a
    /// running box first, the same election a declared holder's destroy
    /// makes: a declared forward waiting on the port binds it at last
    /// (NET-129). A port the holder still declares keeps its record: the
    /// declaration is the claim now, and the release hands nothing over.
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

        // The listener closes: the declared publisher receives the port.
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

        // With nobody publishing it, the port goes unheld: `9090` is a
        // dynamic hold with no declared publish behind it.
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

        // A release on a port the session still declares hands nothing over.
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

    /// A destroyed box's dynamic holds pass like its declared ports do
    /// (NET-129): the unpublish sweeps every port the box held of record —
    /// the declared ones by its publish, the dynamic ones wherever they
    /// stand — so a declared publisher waiting on the port binds it, and a
    /// stale dynamic hold never outlives the box that made it.
    #[test]
    fn unpublish_sweeps_the_destroyed_boxs_dynamic_holds_too() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let first = id("1");
        let second = id("2");

        // One dynamic hold, no publish: only the sweep's hand-over names it.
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

        // A destroy with no publisher waiting releases the port outright.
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

    /// Every hand-over is sent to the registry's subscriber as it is made:
    /// a destroyed holder's, a holder's that moved to another address, and
    /// a holder's that stopped naming the port. A yielding box's destroy
    /// sends nothing. `holds_shared_port` reads the holder the hand-over
    /// named, and stops saying so once that box moves on.
    #[test]
    fn every_hand_over_is_sent_to_the_subscriber() {
        let node = Ipv4Addr::new(127, 0, 64, 200);
        let elsewhere = Ipv4Addr::new(127, 0, 64, 9);
        let mut reg = HostnameRegistry::new("dev", false).with_node_address(node);
        let (sender, mut sent) = tokio::sync::mpsc::unbounded_channel();
        reg.notify_hand_overs(sender);
        let (first, second, third) = (id("1"), id("2"), id("3"));
        let both = BTreeSet::from([8080u16, 9090]);
        for (box_id, name) in [(first, "first"), (second, "second"), (third, "third")] {
            reg.publish_own_address(box_id, name, node, both.clone());
            reg.register_own_ip(box_id, name, both.clone());
        }
        assert!(sent.try_recv().is_err(), "a publish hands nothing over");
        assert!(reg.holds_shared_port(first, node, 8080));
        assert!(!reg.holds_shared_port(second, node, 8080));

        // The holder stops naming one port: that port alone is handed over.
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

        // The holder of the other port moves to an address of its own.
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

        // A yielding box's destroy sends nothing; the holder's sends both
        // of its ports to the box that is left.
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

        // The subscriber going away costs the registry nothing.
        drop(sent);
        let _last = reg.unpublish_own_address(third);
    }

    /// The address sweeps list their boxes oldest first whatever order the
    /// boxes published in, so the re-publishes a sweep makes give a shared
    /// port to the box created earliest (NET-129) — the holder a restart
    /// elects too.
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
        let oldest_first: Vec<BoxId> = ["1", "2", "3", "4", "5", "6"].map(id).to_vec();
        let in_range = reg.own_publishes_in_reserved_range();
        assert_eq!(
            in_range
                .iter()
                .map(|(box_id, ..)| *box_id)
                .collect::<Vec<_>>(),
            oldest_first,
            "the reserved-range sweep lists boxes by session id"
        );

<<<<<<< HEAD
        // The absent landing's move, as the sweep makes it: every box onto
        // the one interim address, in the order listed.
        for (session, name, _, ports) in in_range {
            reg.publish_own_address(session, &name, Ipv4Addr::LOCALHOST, ports);
=======
        for (box_id, name, _, ports) in in_range {
            reg.publish_own_address(box_id, &name, Ipv4Addr::LOCALHOST, ports);
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        }
        assert_eq!(
            reg.interim_own_publishes()
                .into_iter()
                .map(|publish| publish.box_id)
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

    /// The deprecated three-label form resolves to the same entry as the
    /// two-label one (NET-002). Matching keys on the `<host-id>` label, so a
    /// dotted session name is not stripped at the wrong label.
    #[test]
    fn legacy_three_label_resolves_to_the_same_entry() {
        let mut reg = HostnameRegistry::new("local", false);
        reg.register_host_net(BoxId::nil(), "web");

        let legacy = reg
            .resolve("web.local.min.internal")
            .expect("legacy form routes");
        assert_eq!(legacy.box_name(), "web");
        assert_eq!(
            reg.resolve("web.min.internal"),
            Some(legacy),
            "both forms resolve to the same entry"
        );

        // With an `:port` suffix, as a real header carries.
        assert!(reg.resolve("web.local.min.internal:8080").is_some());
        // An unknown session's legacy form does not route.
        assert_eq!(reg.resolve("ghost.local.min.internal"), None);
        // The bare `<host-id>.min.internal` is not a legacy session name.
        assert_eq!(reg.resolve("local.min.internal"), None);
    }

    /// Port stripping handles both the common `name:port` form and the
    /// bracketed IPv6 literal form, where the port follows the closing bracket.
    /// The registry never holds an IPv6 literal, so this guards the parse from
    /// silently truncating `[::1]` to `[` at the first colon.
    #[test]
    fn host_component_strips_port_including_bracketed_ipv6() {
        assert_eq!(host_component("svc.min.internal"), "svc.min.internal");
        assert_eq!(host_component("svc.min.internal:8080"), "svc.min.internal");
        assert_eq!(host_component("[::1]:8080"), "[::1]");
        assert_eq!(host_component("[::1]"), "[::1]");
    }

    /// Deregistering a session that was never registered is a silent no-op, so
    /// the manager can call it unconditionally on session teardown.
    #[test]
    fn deregister_unknown_box_is_a_noop() {
        let mut reg = HostnameRegistry::new("dev", false);
        assert_eq!(reg.deregister("ghost"), None);
    }

    /// Two sessions whose names differ only in ASCII case fold to the same
    /// hostname. Deregistering the first must leave the second's route in
    /// place, and deregistering the second must not panic.
    #[test]
    fn deregister_case_colliding_names_keeps_the_survivors_route() {
        let mut reg = HostnameRegistry::new("dev", false);

        reg.register_host_net(BoxId::nil(), "Case-R");
        reg.register_host_net(BoxId::nil(), "case-r");

        // The second registration overwrote the shared hostname route, so the
        // name resolves to the second session.
        assert_eq!(
            reg.resolve("case-r.min.internal")
                .map(|r| r.box_name().to_string()),
            Some("case-r".to_string())
        );

        // Deregistering the first session must not withdraw the second's route.
        assert_eq!(
            reg.deregister("Case-R").map(|h| h.as_str().to_string()),
            Some("case-r.min.internal".to_string())
        );
        assert_eq!(
            reg.resolve("case-r.min.internal")
                .map(|r| r.box_name().to_string()),
            Some("case-r".to_string())
        );

        // Deregistering the second session removes the route without panicking.
        assert_eq!(
            reg.deregister("case-r").map(|h| h.as_str().to_string()),
            Some("case-r.min.internal".to_string())
        );
        assert_eq!(reg.resolve("case-r.min.internal"), None);
    }

    // The answerer's lease record (NET-010): the host-global arbitration.

    /// A tempdir turned into a state root two books can share, the way two
    /// daemon instances on one host share the daemon state dir.
    #[cfg(target_os = "linux")]
    fn lease_root(tmp: &tempfile::TempDir) -> paths::DaemonAbsPath {
        paths::DaemonAbsPath::try_new(tmp.path().to_str().unwrap()).unwrap()
    }

    /// A book open on `state_root` with the range present, the verdict a
    /// Linux daemon's bind probe always returns.
    #[cfg(target_os = "linux")]
    fn lease_book(state_root: &paths::DaemonAbsPath) -> LoopbackLeaseBook {
        LoopbackLeaseBook::open(state_root, RangeVerdict::Present)
            .expect("opening the lease record")
    }

    /// A distinct session id, so each box namespace in a test is its own.
    #[cfg(target_os = "linux")]
    fn box_id(millis: u128) -> BoxId {
        BoxId::parse_str(&format!("00000000-0000-0000-0000-{millis:012}")).unwrap()
    }

    /// The record the answerer holds over one host: two daemons asking over
    /// the same state root — the two gvproxy instances one host runs — never
    /// hold one address, and neither is ever granted the answerer's own
    /// (design §7.1: 127.0.64.1 is the answerer's, and no lease may include
    /// it).
    #[cfg(target_os = "linux")]
    #[test]
    fn two_daemons_on_one_host_never_share_a_granted_address() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        // Two books over the one record: two daemon instances, each with its
        // own open handle, serialized by the record's lock file rather than
        // by any memory they share (they share none).
        let daemon_a = lease_book(&state_root);
        let daemon_b = lease_book(&state_root);

<<<<<<< HEAD
        // Interleaved asks, the adversarial order: each daemon asks while
        // the other holds grants the first must have seen.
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
=======
        let a1 = daemon_a.grant(LeaseNamespace::Box { box_id: box_id(1) });
        let b1 = daemon_b.grant(LeaseNamespace::Box { box_id: box_id(2) });
        let a2 = daemon_a.grant(LeaseNamespace::Box { box_id: box_id(3) });
        let b2 = daemon_b.grant(LeaseNamespace::Box { box_id: box_id(4) });
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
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

    /// The grant a namespace already holds is answered with it — a resumed
    /// session's ask after a daemon restart — so a box's address is stable
    /// across the restart, and neither the record nor the pool is spent
    /// twice on one namespace.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_grant_survives_a_daemon_restart_and_answers_the_same_address() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let namespace = LeaseNamespace::Box { box_id: box_id(5) };

        // The daemon that first granted, then the one that starts after it —
        // the same session resuming on the second.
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

        // And the namespace holds exactly one line in the record: the
        // re-ask spent nothing.
        let entries = restarted.read().expect("the record the restart re-opened");
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.namespace == namespace)
                .count(),
            1,
            "the resumed box spent a second grant"
        );

        // Releasing on the restarted daemon returns the recorded address to
        // the pool, and the next box's ask takes it — not a fresh one.
        assert_eq!(restarted.release(namespace), Some(granted));
        let next = match restarted.grant(LeaseNamespace::Box { box_id: box_id(6) }) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("the freed address is grantable: {other:?}"),
        };
        assert_eq!(next, granted, "the released address is the lowest free");
    }

    /// The pool the answerer may grant is the range's usable addresses minus
    /// its own `.1` — and when that budget is spent, `PoolSpent` rather than
    /// the answerer's address or anything outside the range; releasing makes
    /// room again.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_spent_pool_reports_spent_rather_than_granting_the_answerer_s_address() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);

        let mut granted = BTreeSet::new();
        for millis in 1..=boxes::core::loopback::POOL_LEN {
            let namespace = LeaseNamespace::Box {
                box_id: box_id(u128::from(millis)),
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

        // The budget is spent: the node's ask — the next namespace, a
        // different kind than every box before it — reports the spent pool,
        // never an address that would break the property.
        assert_eq!(book.grant(LeaseNamespace::Node), LoopbackGrant::PoolSpent);

<<<<<<< HEAD
        // Releasing one box makes room for exactly the next ask.
        let released = session_id(1);
=======
        let released = box_id(1);
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
        assert!(
            book.release(LeaseNamespace::Box { box_id: released })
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

    /// A `daemon_start` stamp that is strictly after every grant the calling
    /// test has already made: the start of a daemon whose liveness snapshot
    /// — read from the store as it began — predates none of them, so the
    /// sweep decides those lines on liveness alone.
    #[cfg(target_os = "linux")]
    fn a_later_daemon_start() -> u64 {
        unix_now_secs() + 1
    }

    /// This process's open file descriptors whose path lies under `dir`, as
    /// `(fd, flags, path)`: the flags are the descriptor's status flags in
    /// octal, whose low two bits are the access mode — `00` `O_RDONLY`,
    /// `01` `O_WRONLY`, `02` `O_RDWR`.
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
                                // Octal, as printed: a decimal read of
                                // `0100002` would take the low bits from the
                                // eights digit, and `& 0o3` from it.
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

    /// The start-time sweep: a box whose session is gone from the store
    /// loses its grant, and a live box — even one another daemon instance
    /// owns — keeps it. The node's grant is not a box's and is never swept.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_start_sweep_frees_only_dead_boxes_grants() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);
        let dead = box_id(1);
        let live = box_id(2);
        let dead_namespace = LeaseNamespace::Box { box_id: dead };
        let live_namespace = LeaseNamespace::Box { box_id: live };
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

        // The store's live set names the live box alone.
        let live_ids = BTreeSet::from([live]);
        let freed = book.release_dead_boxes(&live_ids, a_later_daemon_start());
        assert_eq!(
            freed,
            vec![dead_address],
            "only the destroyed box's grant is swept"
        );

        // The live box keeps its grant; the freed address is grantable
        // again; the node keeps its own line, un-swept.
        assert_eq!(
            book.grant(live_namespace),
            LoopbackGrant::Granted(live_address)
        );
        assert_eq!(
            book.grant(LeaseNamespace::Box { box_id: box_id(3) }),
            LoopbackGrant::Granted(dead_address),
            "the swept address is the lowest free"
        );
        assert_eq!(
            book.grant(LeaseNamespace::Node),
            LoopbackGrant::Granted(node_address),
            "the node's grant is not a box's, and is never swept"
        );

        // An empty store sweeps every box — a host whose sessions were all
        // destroyed while no daemon was running starts with the whole pool.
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

    /// The sweep's race guard: a grant another daemon made while this one
    /// was starting is not this sweep's to free, however stale the liveness
    /// snapshot this daemon took — the snapshot was read from the store
    /// before the granting session ever appeared in it. The stamp bounds
    /// the sweep; the next daemon, starting after the grant, is the one
    /// whose sweep liveness alone decides it.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_start_sweep_spares_a_grant_made_as_this_daemon_was_starting() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);
        let namespace = LeaseNamespace::Box { box_id: box_id(1) };
        let granted = match book.grant(namespace) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("a fresh host grants the box: {other:?}"),
        };
        // This daemon started the same second the peer granted: everything
        // it stamps at or after its start is not its sweep's to free.
        let daemon_start = book
            .read()
            .expect("the record the grant wrote")
            .first()
            .expect("the grant wrote one line")
            .granted_at;
        let live: BTreeSet<BoxId> = BTreeSet::new();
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

        // The next daemon starts after the grant: nothing of the guard
        // protects it, and liveness alone decides.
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

    /// A record written before the stamp existed — the format a daemon on
    /// the previous release leaves behind — still parses, its lines read as
    /// stamped at the epoch, and the sweep decides them on liveness alone,
    /// the guardless behaviour.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_record_from_before_grants_were_stamped_still_sweeps() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let record = state_root.sub_path_unchecked(LEASE_RECORD_FILE);
<<<<<<< HEAD
        let live = session_id(1);
        let dead = session_id(2);
        // Two lines of the old field set: a live box's and a dead box's,
        // hand-written in the shape the previous release wrote.
=======
        let live = box_id(1);
        let dead = box_id(2);
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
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
        // Re-granting a pre-stamp line answers the recorded address, keeping
        // the box stable across the release that added the stamp.
        assert_eq!(
            book.grant(LeaseNamespace::Box { box_id: live }),
            LoopbackGrant::Granted(boxes::core::loopback::POOL_FIRST)
        );
        // A daemon started now — after the epoch, whenever that was —
        // sweeps the pre-stamp lines on liveness alone.
        let freed = book.release_dead_boxes(&BTreeSet::from([live]), a_later_daemon_start());
        assert_eq!(freed, vec![std::net::Ipv4Addr::new(127, 0, 64, 3)]);
    }

    /// The cross-record collision report: a live publish holding a
    /// reserved-range address this record does not name is reported, and one
    /// the record does name is not — this record's own grant, whatever it is
    /// publishing. Both binds sit in the one kernel table the whole host
    /// shares, which is what makes this the check a second state root cannot
    /// dodge by keeping its own record.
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

        // One publish at the recorded address, one at an address no line of
        // this record names — the shape a second state root's daemon
        // publishes at, having granted it from its own record.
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

        // Neither the answerer's own address — never grantable, and not this
        // report's to question — nor a client of a publish is one: a
        // connected socket at an in-range address holds no listener.
        drop(recorded_listener);
        drop(foreign_listener);
    }

    /// The quiesce contract: the state volume must not carry a live
    /// write-open descriptor across the daemon's stop — the fd the journal's
    /// clean-replay check trips over. The book's one held-open descriptor is
    /// the lock file, opened read-only, and `close` — the call the
    /// manager's shutdown arm makes beside the cache's read-tracker
    /// release — drops it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_closed_book_holds_no_file_descriptor_on_the_state_volume() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);
        let namespace = LeaseNamespace::Box { box_id: box_id(1) };
        assert_eq!(
            book.grant(namespace),
            LoopbackGrant::Granted(boxes::core::loopback::POOL_FIRST)
        );

        // One fd, the lock file, and it is read-only — the low two bits of
        // its status flags are the access mode, `00` `O_RDONLY`. `flock`
        // asks the kernel about the file, not through it, so the record's
        // lock holds anyway.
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

        // The shutdown arm's close leaves none, and a second close is a
        // no-op.
        book.close();
        book.close();
        assert!(
            fds_under(tmp.path()).is_empty(),
            "after the shutdown-arm close, the state volume carries no descriptor the book holds"
        );

        // Over a closed book every answer is the closed-book answer: grants
        // withhold, and releases, sweeps, and collision reports report
        // nothing. The record on disk stands as the grants left it.
        assert_eq!(
            book.grant(LeaseNamespace::Box { box_id: box_id(2) }),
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

    /// An absent reserved local range grants nothing — NET-123's interim:
    /// the addresses the book would grant are not bindable, so no namespace
    /// is ever handed one it cannot publish.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_absent_range_grants_nothing_and_publishes_on_the_interim() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = LoopbackLeaseBook::open(&state_root, RangeVerdict::Absent).unwrap();
        assert_eq!(book.grant(LeaseNamespace::Node), LoopbackGrant::RangeAbsent);
        assert_eq!(
            book.grant(LeaseNamespace::Box { box_id: box_id(1) }),
            LoopbackGrant::RangeAbsent
        );
        // The record stays empty: an absent range spends nothing.
        assert_eq!(book.read().unwrap(), Vec::new());
    }

    /// The verdict a book opens on while the probe that produces it is still
    /// walking — a microVM daemon's shape, the one daemon whose publish surface
    /// it cannot bind on itself and whose walk it must not hold its accept loop
    /// for. Grants for namespaces the record does not name are withheld — the
    /// interim, never a guess at an address — until the verdict lands and is
    /// applied, and then the same ask grants; a verdict the book already holds,
    /// applied again, spends nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_book_opens_interim_until_the_range_verdict_lands() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let namespace = LeaseNamespace::Node;
        let book = LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap();
        assert_eq!(book.grant(namespace), LoopbackGrant::RangePending);
        // The pending window spends nothing: the walk's verdict has not said
        // an address is publishable, so the record is not written to either.
        assert_eq!(book.read().unwrap(), Vec::new());

        // The walk lands, present: the book un-withholds, and the node's ask —
        // the one the walk itself makes — is answered from the same record any
        // later ask reads.
        book.set_range_verdict(RangeVerdict::Present);
        let granted = match book.grant(namespace) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("the landed verdict lets the same ask grant: {other:?}"),
        };
        assert_eq!(granted, boxes::core::loopback::POOL_FIRST);

        // And applying the verdict a second time changes nothing: the walk
        // lands once, and a book that already holds it is not re-opened.
        book.set_range_verdict(RangeVerdict::Present);
        assert_eq!(
            book.grant(namespace),
            LoopbackGrant::Granted(granted),
            "the namespace still holds the address the first landed verdict granted"
        );
    }

    /// The pending window publishes no reserved-range address, not even a
    /// recorded one, and takes no resumed box's address away from it either
    /// (NET-013): a daemon that restarts inside its walk window — the shape a
    /// VM host's is, where an attach right after `min up` brings a live box's
    /// actor up before the forwarder-conducted walk has answered — answers
    /// the resumed box's ask with the interim, because nothing has measured
    /// this daemon's surface yet, but keeps the record's line, so the present
    /// landing's re-ask answers with the very address the box held. A fresh
    /// ask is answered the same way and spends nothing, and a landed absent
    /// verdict refuses a recorded namespace too.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pending_verdict_withholds_every_grant_and_keeps_the_recorded_line() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let namespace = LeaseNamespace::Box { box_id: box_id(1) };

        // The box's own daemon, on a host whose verdict has landed: its grant
        // is the line the record carries across the restart.
        let first = lease_book(&state_root);
        let recorded = match first.grant(namespace) {
            LoopbackGrant::Granted(address) => address,
            other => panic!("a present range grants the box its address: {other:?}"),
        };
        assert_eq!(recorded, boxes::core::loopback::POOL_FIRST);
        let fresh = LeaseNamespace::Box { box_id: box_id(2) };

        // The restarted daemon, whose walk has not landed: the same ask the
        // resume path makes is answered with the interim — no reserved-range
        // address publishes under anything but a landed present — and so is a
        // box the record does not name.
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

        // The walk lands present: both asks grant now, and the resumed box
        // gets back the address its line kept through the window.
        restarted.set_range_verdict(RangeVerdict::Present);
        assert_eq!(
            restarted.grant(namespace),
            LoopbackGrant::Granted(recorded),
            "the landed verdict restores a recorded namespace's address"
        );
        // The next address up: the one the allocator hands a fresh ask over a
        // pool whose lowest address is taken.
        let [a, b, c, d] = recorded.octets();
        let next_up = std::net::Ipv4Addr::new(a, b, c, d + 1);
        assert_eq!(
            restarted.grant(fresh),
            LoopbackGrant::Granted(next_up),
            "the landed verdict grants the fresh ask the next address up"
        );

        // A landed absent verdict is the one that refuses everything: an
        // address the publish surface cannot bind is not grantable to a
        // namespace that holds one any more than to one that does not.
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

    /// The verdict gate a VM host daemon's hand goes through (NET-123 §7.1):
    /// the hand names a slice address of the reserved local range without
    /// measuring the loopback it binds on, so the guest's verdict decides
    /// whether it is publishable — and **only a landed verdict does**: a
    /// present one vouches, a pending one does not (the hand's provenance —
    /// the host-side table row a resumed box keeps its address on,
    /// NET-013 — is a fact about who chose the address, not a measurement
    /// of the surface it binds on), and an absent one is the surface's own
    /// answer against it. An address outside the range needs no vouching at
    /// all. The registration path that meets an unvouched hand waits for
    /// the verdict to land rather than publishing either address — that
    /// wait is the test below this one.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_landed_present_verdict_vouches_for_a_handed_range_address() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let handed = boxes::core::loopback::POOL_FIRST;

        // A native daemon's book: its own loopback answered before it opened.
        let present = lease_book(&state_root);
        assert!(
            present.vouches_for(handed),
            "a present range vouches for the hand"
        );

        // A microVM daemon's book inside the walk's window: nothing has
        // measured the surface yet, and provenance is not a measurement, so
        // the hand is not publishable until the walk answers.
        let pending = LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap();
        assert!(
            !pending.vouches_for(handed),
            "a pending verdict has not vouched for the hand, however it was chosen"
        );

        // The walk lands absent — the stock-macOS shape, where no alias of
        // the range binds — and the same hand is still not publishable: the
        // box that publishes it verbatim would bind its declared ports at an
        // address every bind refuses.
        pending.set_range_verdict(RangeVerdict::Absent);
        assert!(
            !pending.vouches_for(handed),
            "a landed absent verdict overrules the hand: the surface cannot bind it"
        );

        // An address outside the reserved range is not the surface's to
        // vouch for: a hand that names the interim needs no verdict.
        assert!(
            pending.vouches_for(Ipv4Addr::LOCALHOST),
            "an address outside the reserved range needs no vouching"
        );
    }

    /// The wait an unvouched hand takes (NET-123 §7.1): a registration
    /// holding a hand the verdict has not vouched for waits for the verdict
    /// to land, bounded by the daemon's one verdict deadline — a present
    /// verdict landing inside the bound vouches for the hand, an absent one
    /// refuses it at once, and a verdict that never lands has the deadline
    /// answered as "not vouched" so the caller publishes the interim
    /// instead of holding the session's start forever. The deadline here is
    /// moved to tens of milliseconds away so the expiry is proven without
    /// the real deadline's five seconds.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unvouched_hand_waits_for_the_verdict_and_is_answered_by_the_bound() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let handed = boxes::core::loopback::POOL_FIRST;

        // A pending book whose deadline is far off: the hand is unvouched,
        // the verdict lands inside the bound, and the wait answers with the
        // verdict, not with the clock.
        let pending = std::sync::Arc::new(
            LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap(),
        );
        pending.reset_hand_verdict_deadline(30_000);
        let waiting = {
            let pending = std::sync::Arc::clone(&pending);
            crate::traced::spawn(async move { pending.await_vouch_for(handed).await })
        };
        // Landed only once the waiter is parked, so the landing is what
        // answers it — not a verdict it read before it began to wait.
        while pending.verdict_waiters() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        pending.set_range_verdict(RangeVerdict::Present);
        assert!(
            waiting.await.unwrap(),
            "a verdict that lands inside the bound vouches for the hand"
        );

        // An absent verdict answers at once, with no wait to spend.
        let absent = LoopbackLeaseBook::open(&state_root, RangeVerdict::Absent).unwrap();
        assert!(
            !absent.await_vouch_for(handed).await,
            "a landed absent verdict answers the wait with 'not vouched' at once"
        );

        // A verdict that never lands: the bound is spent and answered as
        // "not vouched", so the caller publishes the interim rather than
        // waiting for a walk that is not walking.
        let never = LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap();
        // Taken before the deadline is set, and the bar a few milliseconds
        // short of it: the deadline is kept to the millisecond.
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

    /// The deadline is the daemon's, not each waiter's (NET-123 §7.1):
    /// registrations that begin to wait at different moments all race the
    /// one instant, so a late waiter is answered when the first one is —
    /// not a whole wait after it began — and N waiters never cost N waits.
    /// A landing likewise answers every waiter at once.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_hand_waiter_races_the_one_daemon_deadline() {
        const WAITERS: usize = 4;
        const STAGGER: std::time::Duration = std::time::Duration::from_millis(150);
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let handed = boxes::core::loopback::POOL_FIRST;

        // A deadline the waiters are staggered across: the last one begins
        // to wait well after the first, with less than a whole wait left.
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

        // A landing answers every parked waiter at once.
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

    /// What each grant answer means for the box's publish (NET-123): the two
    /// answers that are facts about the publish surface — the range absent,
    /// the verdict still walking — publish the box on the `127.0.0.1`
    /// interim, the one address a host can listen on whatever its loopback
    /// carries, while the two that are faults — a spent pool, an unreadable
    /// record — publish nothing, so the attach of a box that declared
    /// ingress fails rather than standing it at an address nobody granted.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_surface_withheld_grant_publishes_the_interim_and_a_fault_publishes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);

        // The absent range: the ask is answered with the surface's verdict,
        // and the publish a box makes of it is the interim.
        let absent = LoopbackLeaseBook::open(&state_root, RangeVerdict::Absent).unwrap();
        let withheld = absent.grant(LeaseNamespace::Box { box_id: box_id(1) });
        assert_eq!(withheld, LoopbackGrant::RangeAbsent);
        assert_eq!(
            withheld.publishable_address(),
            Some(Ipv4Addr::LOCALHOST),
            "an absent range publishes the box on the interim"
        );

        // The pending window: the same interim, for the same reason —
        // nothing has vouched for an address of the range, so none is spent.
        let pending = LoopbackLeaseBook::open(&state_root, RangeVerdict::Pending).unwrap();
        let walking = pending.grant(LeaseNamespace::Box { box_id: box_id(2) });
        assert_eq!(walking, LoopbackGrant::RangePending);
        assert_eq!(
            walking.publishable_address(),
            Some(Ipv4Addr::LOCALHOST),
            "the pending window publishes the box on the interim"
        );

        // A grant publishes exactly what the record names.
        let present = LoopbackLeaseBook::open(&state_root, RangeVerdict::Present).unwrap();
        let granted = present.grant(LeaseNamespace::Box { box_id: box_id(3) });
        assert_eq!(
            granted.publishable_address(),
            Some(boxes::core::loopback::POOL_FIRST),
            "a granted address is the box's publish"
        );

        // The faults publish nothing: a spent pool, and a record the
        // answerer cannot read or write.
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

    /// A stale record holding two namespaces on one address answers both
    /// with the recorded address rather than stranding the second: a
    /// recorded namespace is granted, never refused. The grant emits the
    /// `loopback-grant-collision` warn for the duplicate; that warn is not
    /// asserted here.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_duplicate_address_in_the_record_is_granted_not_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let first = box_id(1);
        let second = box_id(2);
        let address = boxes::core::loopback::POOL_FIRST;
        // A stale or hand-edited record with two namespaces on one address.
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
        // Both recorded namespaces are answered with the address the record
        // holds, and the second ask is not refused (which would strand it).
        assert_eq!(
            book.grant(LeaseNamespace::Box { box_id: first }),
            LoopbackGrant::Granted(address)
        );
        assert_eq!(
            book.grant(LeaseNamespace::Box { box_id: second }),
            LoopbackGrant::Granted(address)
        );
    }

    /// A record that cannot be trusted withholds grants rather than guessing:
    /// the one failure NET-010 cannot tolerate is two namespaces on one
    /// address, and a record that will not parse could name one either way.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreadable_record_withholds_grants_rather_than_guessing() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = lease_root(&tmp);
        let book = lease_book(&state_root);
        let namespace = LeaseNamespace::Box { box_id: box_id(1) };
        assert_eq!(
            book.grant(namespace),
            LoopbackGrant::Granted(boxes::core::loopback::POOL_FIRST)
        );

        // A hand-corrupted record: a grant may not proceed over it.
        std::fs::write(
            state_root
                .sub_path_unchecked(LEASE_RECORD_FILE)
                .as_utf8_path(),
            "{not json",
        )
        .unwrap();
        assert_eq!(
            book.grant(LeaseNamespace::Box { box_id: box_id(2) }),
            LoopbackGrant::RecordUnavailable
        );
        // And a release over it frees nothing, rather than rewriting the
        // record blind.
        assert_eq!(book.release(namespace), None);

        // An empty file is a first boot, not a corruption.
        std::fs::write(
            state_root
                .sub_path_unchecked(LEASE_RECORD_FILE)
                .as_utf8_path(),
            "",
        )
        .unwrap();
        assert_eq!(
            book.grant(LeaseNamespace::Box { box_id: box_id(3) }),
            LoopbackGrant::Granted(boxes::core::loopback::POOL_FIRST),
            "an empty record reads as a fresh host"
        );
    }

    /// An ask that is dropped before the host answers clears its `asking`
    /// flag and records down, so a later read asks again and a steered
    /// name fails closed meanwhile.
    #[tokio::test]
    async fn a_dropped_listener_ask_clears_asking_and_reads_down() {
        let dir = tempfile::tempdir().expect("temp dir");
        let control_sock = dir.path().join("gvproxy.sock");
        let door = dir.path().join("guest-control.sock");
        // A door that takes the connection and never answers.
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

    /// The address a TCP stand-in for the node's resolver answers each A
    /// question with.
    const STEERING_TCP_REAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

    /// A stand-in for the node's resolver over TCP on loopback: it answers
    /// each A question with [`STEERING_TCP_REAL`], and counts the lookups.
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

    /// Asks `server` one question over a TCP connection of its own.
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

    /// The A addresses of `reply`.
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

    /// BEP-086: a box's resolver retries a truncated reply over TCP, so
    /// the steering answerer serves TCP at its UDP address and port. A
    /// steered name gets the proxy's address over TCP as over UDP, NODATA
    /// for AAAA, HTTPS and SVCB, and SERVFAIL while the proxy is down. No
    /// steered name reaches the node's resolver.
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

    /// BEP-086: a TCP lookup for a name that is not steered goes to the
    /// node's resolver over TCP, and its reply comes back on the box's
    /// connection.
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

    /// Dropping a steering answerer frees its address and port at once,
    /// for UDP and TCP, even with a forward still waiting on the node's
    /// resolver and a TCP connection still open. A restart binds them
    /// again with no `AddrInUse`.
    #[tokio::test]
    async fn steering_answerer_binds_again_at_once_after_drop() {
        use hickory_proto::rr::RecordType;

        // A node's resolver that reads each lookup and never answers, so
        // the forward waits for its whole timeout.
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
