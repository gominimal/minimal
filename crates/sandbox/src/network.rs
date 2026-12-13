//! Per-sandbox network configuration: the [`Network`] trait, its [`NetPlan`], and the built-in
//! [`HostNet`] and [`NoNet`] providers. Richer providers live outside this crate.

use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;

/// The future returned by [`Network::plan`].
pub type PlanFuture<'a> = Pin<Box<dyn Future<Output = Result<NetPlan, NetworkError>> + Send + 'a>>;

/// The future returned by [`Network::attach`].
pub type AttachFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn NetGuard>, NetworkError>> + Send + 'a>>;

/// The future returned by [`Network::abandon`].
pub type AbandonFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Parameters for a tap device built inside the sandbox's own user+network namespace (rootless,
/// via hakoniwa's RustSlirp), surfaced as [`hakoniwa::Child::rustslirp_tapfd`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TapSpec {
    /// The PTask's switch address, assigned to the tap in-namespace.
    pub address: Ipv4Addr,
    /// The switch subnet netmask (e.g. `255.255.0.0` for a `/16`).
    pub netmask: Ipv4Addr,
    /// The switch gateway, installed as the default route.
    pub gateway: Ipv4Addr,
    /// The tap MTU; must match the relay's frame buffer.
    pub mtu: u16,
}

/// What `/etc/resolv.conf` should say inside the sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Resolver {
    /// Leave the rootfs's `/etc/resolv.conf` alone.
    #[default]
    None,
    /// Synthesise one from the host's resolver, unless the rootfs already has
    /// one. Correct only in a namespace that can reach it.
    Host,
    /// Write these nameservers. An isolated sandbox needs this: the host's stub
    /// resolver (`127.0.0.53`) is unreachable from a fresh netns.
    Nameservers(Vec<Ipv4Addr>),
}

/// The socket families a box's seal admits. Every other family is refused.
///
/// A network namespace does not confine every family: `AF_VSOCK` reaches the host whatever
/// namespace the box sits in. The seal is decided with the plan. It cannot be read back from
/// `isolate_netns` and `tap`, because an own-address box starts as an isolated plan with no tap and
/// gets its tap after the process exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketSeal {
    /// Admits unix, inet, inet6, netlink (the `NETLINK_ROUTE` protocol only) and packet. Other
    /// families fail with `EAFNOSUPPORT` and other netlink protocols with `EPROTONOSUPPORT`.
    /// Every plan but [`NetPlan::none`] uses it. `AF_PACKET` is admitted here and refused by the
    /// missing `CAP_NET_RAW`, which no box holds.
    ConfinedFamilies,
    /// Admits unix, inet, inet6 and netlink (the `NETLINK_ROUTE` protocol only), so the box can use
    /// its own loopback. Refuses the rest as [`SocketSeal::ConfinedFamilies`] does. The seal of
    /// [`NetPlan::none`]: the namespace holds only `lo`, so admitting inet blocks nothing the
    /// namespace does not already block. It applies only inside that namespace, see
    /// [`SocketSeal::in_netns`].
    Full,
    /// Admits `AF_UNIX` alone. No plan carries it: [`SocketSeal::in_netns`] falls back to it
    /// when the box is not in a fresh network namespace of its own.
    UnixOnly,
}

impl SocketSeal {
    /// The seal a box runs under, given whether it sits in a fresh network namespace of its own.
    /// [`SocketSeal::Full`] admits inet and netlink only because that namespace confines them, so
    /// it fails closed to [`SocketSeal::UnixOnly`] anywhere else. Other seals are unchanged.
    #[must_use]
    pub fn in_netns(self, fresh_netns: bool) -> Self {
        match self {
            Self::Full if !fresh_netns => Self::UnixOnly,
            seal => seal,
        }
    }
}

impl std::fmt::Display for SocketSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConfinedFamilies => write!(f, "confined-families"),
            Self::Full => write!(f, "full"),
            Self::UnixOnly => write!(f, "unix-only"),
        }
    }
}

/// What a sandbox needs from its network, decided before the process starts.
///
/// A plan carrying tap parameters always isolates the network namespace, because hakoniwa skips
/// the tap setup, leaving no descriptor, if that namespace was never unshared. The constructors
/// keep that invariant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPlan {
    isolate_netns: bool,
    tap: Option<TapSpec>,
    seal: SocketSeal,
    resolver: Resolver,
    hosts: Vec<HostEntry>,
}

/// A static `name → address` line the container build writes into the sandbox's `/etc/hosts`.
/// NSS consults `/etc/hosts` before DNS, so the name answers even when the box's resolver does not
/// know it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    /// The name to answer, as written — `/etc/hosts` needs no zone suffix.
    pub name: String,
    /// The address the name answers with.
    pub address: Ipv4Addr,
}

impl std::fmt::Display for NetPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.seal == SocketSeal::Full {
            write!(f, "none")
        } else if !self.isolate_netns {
            write!(f, "host_ip")
        } else if self.tap.is_some() {
            write!(f, "own_ip")
        } else {
            write!(f, "isolated")
        }
    }
}

impl NetPlan {
    /// Share the host's (or VM's) network namespace: no isolation, no tap.
    #[must_use]
    pub fn host() -> Self {
        Self {
            isolate_netns: false,
            tap: None,
            seal: SocketSeal::ConfinedFamilies,
            resolver: Resolver::None,
            hosts: Vec::new(),
        }
    }

    /// A fresh, empty network namespace: only a down `lo`, so every egress
    /// attempt fails.
    #[must_use]
    pub fn isolated() -> Self {
        Self {
            isolate_netns: true,
            tap: None,
            seal: SocketSeal::ConfinedFamilies,
            resolver: Resolver::None,
            hosts: Vec::new(),
        }
    }

    /// A fresh network namespace that never gets a tap, sealed with [`SocketSeal::Full`]. Its own
    /// loopback stays usable. Unlike [`NetPlan::isolated`], which an own-address box also starts
    /// from, this plan promises no reach outside the box.
    #[must_use]
    pub fn none() -> Self {
        Self {
            isolate_netns: true,
            tap: None,
            seal: SocketSeal::Full,
            resolver: Resolver::None,
            hosts: Vec::new(),
        }
    }

    /// A fresh network namespace with a tap built inside it.
    #[must_use]
    pub fn isolated_with_tap(tap: TapSpec) -> Self {
        Self {
            isolate_netns: true,
            tap: Some(tap),
            seal: SocketSeal::ConfinedFamilies,
            resolver: Resolver::None,
            hosts: Vec::new(),
        }
    }

    /// Sets what `/etc/resolv.conf` should say.
    #[must_use]
    pub fn with_resolver(mut self, resolver: Resolver) -> Self {
        self.resolver = resolver;
        self
    }

    /// Adds a static `/etc/hosts` entry for the sandbox.
    #[must_use]
    pub fn with_hosts_entry(mut self, name: impl Into<String>, address: Ipv4Addr) -> Self {
        self.hosts.push(HostEntry {
            name: name.into(),
            address,
        });
        self
    }

    /// Whether the sandbox runs in its own unshared network namespace.
    #[must_use]
    pub fn isolates_netns(&self) -> bool {
        self.isolate_netns
    }

    /// Whether this plan seals with [`SocketSeal::Full`]. Only [`NetPlan::none`] does. The shape of
    /// the plan cannot say, because an own-address box whose tap is moved in after spawn is also
    /// isolated with no tap at build time.
    #[must_use]
    pub fn blocks_outside_sockets(&self) -> bool {
        self.seal == SocketSeal::Full
    }

    /// The socket-family seal this plan's box runs under.
    #[must_use]
    pub fn seal(&self) -> SocketSeal {
        self.seal
    }

    /// The tap to build inside that namespace, if any.
    #[must_use]
    pub fn tap(&self) -> Option<TapSpec> {
        self.tap
    }

    /// What to write to `/etc/resolv.conf`.
    #[must_use]
    pub fn resolver(&self) -> &Resolver {
        &self.resolver
    }

    /// The static `/etc/hosts` entries to write.
    #[must_use]
    pub fn hosts(&self) -> &[HostEntry] {
        &self.hosts
    }
}

/// A plan is its own provider and reserves nothing.
impl Network for NetPlan {
    fn plan(&self) -> PlanFuture<'_> {
        Box::pin(std::future::ready(Ok(self.clone())))
    }
}

/// An error from [`Network::attach`], wrapping the consumer's error.
#[derive(Debug)]
pub struct NetworkError(pub Box<dyn std::error::Error + Send + Sync>);

impl NetworkError {
    /// Wraps any error as a [`NetworkError`].
    #[must_use]
    pub fn new<E: std::error::Error + Send + Sync + 'static>(err: E) -> Self {
        Self(Box::new(err))
    }
}

impl std::fmt::Display for NetworkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "network attach failed: {}", self.0)
    }
}

impl std::error::Error for NetworkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.0)
    }
}

/// Per-sandbox network configuration, in three operations around the spawn.
///
/// `plan` runs before the container is built, `attach` after the process starts, and `abandon`
/// releases what `plan` reserved when no `attach` follows. The sandbox layer runs `abandon` on
/// every path out of a launch that does not reach `attach`, including a cancelled one.
pub trait Network: Send + Sync + std::fmt::Debug {
    /// Before the process starts: reserve what the sandbox needs (a lease, a
    /// switch), and describe it.
    fn plan(&self) -> PlanFuture<'_>;

    /// After the process starts: wire its network namespace. Returns a
    /// [`NetGuard`] whose [`teardown`](NetGuard::teardown) reverses the wiring.
    ///
    /// The default is a no-op, for modes that need no post-spawn work
    /// ([`HostNet`], [`NoNet`]).
    fn attach(&self, spawned: Spawned) -> AttachFuture<'_> {
        drop(spawned);
        Box::pin(std::future::ready(Ok(noop_guard())))
    }

    /// Release whatever [`plan`](Self::plan) reserved, when no
    /// [`attach`](Self::attach) will follow. Runs at most once per `plan`, and
    /// never after a successful `attach`. The default is a no-op.
    fn abandon(&self) -> AbandonFuture<'_> {
        Box::pin(std::future::ready(()))
    }
}

/// What a launched sandbox process hands to [`Network::attach`].
///
/// The tap descriptor is moved here from the child and closed by the provider's guard at
/// teardown.
#[derive(Debug)]
pub struct Spawned {
    netns_pid: u32,
    tap_fd: Option<std::os::fd::OwnedFd>,
}

impl Spawned {
    /// A launched process with no tap of its own.
    #[must_use]
    pub fn new(netns_pid: u32) -> Self {
        Self {
            netns_pid,
            tap_fd: None,
        }
    }

    /// Adds the tap descriptor the sandbox layer's in-namespace tap produced.
    #[must_use]
    pub fn with_tap_fd(mut self, tap_fd: std::os::fd::OwnedFd) -> Self {
        self.tap_fd = Some(tap_fd);
        self
    }

    /// The PID whose `/proc/<pid>/ns/net` is the sandbox's network namespace.
    #[must_use]
    pub fn netns_pid(&self) -> u32 {
        self.netns_pid
    }

    /// Takes the tap descriptor, if the plan asked for one. Yields it once;
    /// a second call returns `None`.
    pub fn take_tap_fd(&mut self) -> Option<std::os::fd::OwnedFd> {
        self.tap_fd.take()
    }

    /// Reads a just-spawned container process: its PID, and the tap descriptor
    /// hakoniwa produced if the plan asked for a tap. Taking it out of the
    /// child is what makes it once-only: a `hakoniwa::Child` never closes the
    /// fd, so a second reader could adopt and double-close it.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn from_child(child: &mut hakoniwa::Child) -> Self {
        use std::os::fd::FromRawFd as _;

        let netns_pid = child.id();
        // SAFETY: hakoniwa hands out a live, owned tap fd, and `take` makes
        // this the only adoption of it.
        let tap_fd = child
            .rustslirp_tapfd
            .take()
            .map(|raw| unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) });
        Self { netns_pid, tap_fd }
    }
}

/// Reverses per-sandbox network wiring. Teardown is **explicit** — call
/// [`teardown`](NetGuard::teardown) on a live async runtime — rather than on
/// `Drop`, which cannot await and may run after the runtime has stopped.
pub trait NetGuard: Send {
    /// Reverses the wiring set up by [`Network::attach`]. Consumes the guard.
    fn teardown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

/// The name a host-address box uses for the host. The host's resolver has no `min.internal.`
/// zone, so the box resolves it through an `/etc/hosts` entry at the host's loopback.
pub const HOST_MIN_INTERNAL: &str = "host.min.internal";

/// Shares the host/VM network namespace (the default), and the host's
/// resolver with it. No isolation, no wiring.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostNet;

impl Network for HostNet {
    fn plan(&self) -> PlanFuture<'_> {
        Box::pin(std::future::ready(Ok(NetPlan::host()
            .with_resolver(Resolver::Host)
            .with_hosts_entry(HOST_MIN_INTERNAL, Ipv4Addr::LOCALHOST))))
    }
}

/// A fresh, empty network namespace: only `lo`, which the box's pre-exec closure brings up, so
/// every egress attempt past loopback fails. No post-spawn wiring.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoNet;

impl Network for NoNet {
    fn plan(&self) -> PlanFuture<'_> {
        Box::pin(std::future::ready(Ok(NetPlan::none())))
    }
}

/// The no-op guard returned by the default [`Network::attach`] and by sandboxes
/// with no custom network.
pub(crate) fn noop_guard() -> Box<dyn NetGuard> {
    struct NoopGuard;
    impl NetGuard for NoopGuard {
        fn teardown(self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(std::future::ready(()))
        }
    }
    Box::new(NoopGuard)
}
