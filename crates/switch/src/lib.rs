//! gvproxy-switch primitives: subnet arithmetic, MAC derivation, the vsock wire
//! constants, gvproxy `-config` rendering, the default address plan an
//! un-enrolled host self-allocates from, and the one refusal shape every leg
//! that refuses a connection answers with ([`refusal`]).
//!
//! Shared by `minimald` (the in-guest / native switch client + IP allocator) and
//! `minvmd` (the host switch supervisor). A standalone crate — these are network
//! primitives, not part of the `minimald-rpc` wire contract — so both sides have
//! one definition rather than drifting copies.

use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

#[cfg(feature = "stack-peer")]
pub mod bep_host;
#[cfg(feature = "stack-peer")]
pub use bep_host::{BepDevice, BepDeviceEnds, BepHost, BepPeer};
pub mod loopback;
pub mod refusal;

/// MTU advertised to the switch and the tap devices. gvproxy's own default.
pub const DEFAULT_MTU: u16 = 1500;

/// How many outbound TCP connection attempts the switch keeps in flight at
/// once (gvproxy's `tcpMaxInFlight`).
///
/// Each attempt holds its slot while the switch dials the remote host, and the
/// switch drops a SYN that arrives with every slot taken, leaving the guest to
/// retransmit on its backoff. gvproxy up to v0.8.9 fixed the bound at 10 and
/// v0.9.0 defaults it to 128. A package manager opens a few hundred
/// connections at once, so the bound is set above that burst.
pub const TCP_MAX_IN_FLIGHT: u32 = 512;

/// How long the switch waits on one outbound TCP dial before giving its slot
/// back, in seconds (gvproxy's `tcpConnectTimeout`). It is gvproxy v0.9.0's
/// own default, written out so the time an unanswered dial holds a slot does
/// not move with the pinned version.
pub const TCP_CONNECT_TIMEOUT_SECS: u32 = 30;

/// Stable, locally-administered MAC for the switch gateway.
pub const GATEWAY_MAC: MacAddr = MacAddr([0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd]);

/// Stable, locally-administered MAC for the Box Egress Proxy on the default
/// [`DEFAULT_SUBNET`]. It matches [`MacAddr::for_switch_ip`] applied to
/// [`SwitchSubnet::box_egress_proxy_address`] on that subnet.
pub const BEP_MAC: MacAddr = MacAddr([0x52, 0x54, 0x00, 0x40, 0xff, 0xfc]);

/// How long the Box Egress Proxy leg's smoltcp neighbour cache keeps an
/// entry: smoltcp 0.14's `iface::neighbor::Cache::ENTRY_LIFETIME`, which the
/// crate keeps `pub(crate)`, so it is restated here. A switch address handed
/// again wears the same derived MAC ([`MacAddr::for_switch_ip`]), so an
/// allocator that reuses addresses must quarantine a released one for longer
/// than this, or the leg could still answer the new holder from the old
/// holder's entry. Change it with the smoltcp version.
pub const BEP_NEIGHBOUR_CACHE_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a released switch address waits before it may be handed again,
/// by either allocator that hands them: the in-VM or native daemon's
/// self-allocation reserve and the VM host daemon's hand-out run. One value
/// for both, because both hand addresses that wear the same derived MAC
/// ([`MacAddr::for_switch_ip`]) on the one switch.
///
/// It must outlast every record that can still name a released address once
/// its holder is gone: [`BEP_NEIGHBOUR_CACHE_LIFETIME`] (asserted below), and
/// each allocator's own flow and admission timers, which each side asserts
/// against this constant where those timers live. Waiting it out is
/// necessary, not sufficient: each allocator also skips an address its own
/// live state still names.
pub const SWITCH_ADDRESS_REUSE_QUARANTINE: std::time::Duration =
    std::time::Duration::from_secs(300);

const _: () = assert!(
    SWITCH_ADDRESS_REUSE_QUARANTINE.as_millis() > BEP_NEIGHBOUR_CACHE_LIFETIME.as_millis(),
    "the reuse quarantine must outlast the BEP leg's neighbour-cache entry"
);

/// AF_VSOCK CID of the host as seen from inside a libkrun guest. Well-known:
/// `VMADDR_CID_HOST == 2`. The per-PTask shuttle dials this CID to reach the
/// host gvproxy switch (DM1/3/4).
pub const VSOCK_HOST_CID: u32 = 2;

/// vsock port the per-PTask shuttle connects to on the host to reach the host
/// gvproxy switch. libkrun bridges this guest-initiated connection to the host
/// gvproxy `-listen` socket.
pub const VSOCK_GVPROXY_SHUTTLE_PORT: u32 = 1024;

/// Default gvproxy switch subnet: the RFC 6598 (CGNAT) `100.64.0.0/16` block.
///
/// Chosen so PTask switch addresses never collide with the common RFC 1918
/// ranges a host or its containers already use.
pub const DEFAULT_SUBNET: SwitchSubnet = SwitchSubnet {
    base: Ipv4Addr::new(100, 64, 0, 0),
    prefix: 16,
};

/// The reserved local range published box addresses come from on the host's
/// loopback: `127.0.64.0/24` (design §7.1) — a loopback block no stock host
/// service claims, so a box published on the host answers there without
/// colliding with the host's own `127.0.0.1` services.
///
/// The one definition of the range. The daemon's DNS zone re-exports it as
/// `minimald::net::dns::RESERVED_LOCAL_RANGE` rather than restating it, so
/// the plan below and the answerer cannot drift on where published
/// addresses live: the range the plan publishes from is, by construction,
/// the range the zone answers.
pub const RESERVED_LOCAL_RANGE: (Ipv4Addr, u8) = (Ipv4Addr::new(127, 0, 64, 0), 24);

/// The run of [`RESERVED_LOCAL_RANGE`] a box's published address may come
/// from (design §7.1): the range's `.2` to its last-but-one address (`.254`
/// of the /24). The network address, `.1` and the broadcast address are
/// never a box's.
///
/// The one definition of that run: the answerer's address book hands boxes
/// out of it, and the box registry's single-node test cursor clamps its
/// slice to it, so the two cannot drift.
#[must_use]
pub fn box_loopback_interior() -> (Ipv4Addr, Ipv4Addr) {
    let (network, prefix) = RESERVED_LOCAL_RANGE;
    let size = 1u32 << (32 - u32::from(prefix));
    let first = u32::from(network);
    (Ipv4Addr::from(first + 2), Ipv4Addr::from(first + size - 2))
}

/// Prefix of the reserved local range slice each switch (one gvproxy) publishes
/// its boxes at. A /27 is 32 addresses — 32 published boxes per switch — and a
/// /24 range holds exactly eight of them, which is also how many switches the
/// default plan serves on one host (see [`AddressPlan`]).
pub const SWITCH_SLICE_PREFIX: u8 = 27;

/// Filename the switch binary is installed under, in the user-local `bin/`
/// prefix and the system paths below.
///
/// Deliberately **not** plain `gvproxy`: the installer's `bin` prefix is
/// `~/.local/bin`, which is on `PATH`, and podman/crc/Docker Desktop all ship
/// their own `gvproxy` there. Installing under the upstream name would let
/// whichever came last win a `PATH` lookup — in either direction — so the
/// binary carries a minimal-specific name even though the bytes are stock
/// gvproxy (`scripts/fetch-gvproxy.sh` pins and SHA-256-verifies them).
pub const GVPROXY_FILE: &str = "gvproxy-min";

/// System package install path for the switch binary: where the distro
/// packages of earlier releases placed it, so a host that installed minimal
/// through its package manager finds the binary without a user-local
/// install.
pub const PACKAGE_GVPROXY_BIN: &str = "/usr/bin/gvproxy-min";

/// Where the macOS system package places the switch binary. macOS seals
/// `/usr/bin`, so a machine-wide package there installs under `/usr/local/bin`
/// (`packaging/macos`); without this path a package-only Mac finds no switch
/// and its VM boots without guest egress.
pub const LOCAL_PACKAGE_GVPROXY_BIN: &str = "/usr/local/bin/gvproxy-min";

/// Operator-provisioned system-wide install path for the switch binary: the
/// final fallback when neither a user-local nor a system package install
/// exists.
pub const DEFAULT_GVPROXY_BIN: &str = "/usr/lib/minimal/bin/gvproxy-min";

/// The pre-rename system-wide path, still honoured when it exists and the
/// current one does not.
///
/// This directory is not on `PATH`, so the collision that motivates
/// [`GVPROXY_FILE`] never applied here — but an operator who provisioned the
/// old path has no install record for us to migrate (`install.sh` only walks
/// user-local rows), so renaming without this fallback would silently break
/// own-IP on their hosts.
const LEGACY_SYSTEM_GVPROXY_BIN: &str = "/usr/lib/minimal/bin/gvproxy";

/// The user-local bin directory the installer stamps into: `$MINIMAL_BIN`, else
/// `$HOME/.local/bin`. Mirrors the installer's `bin` prefix resolution in
/// `scripts/install.sh`. `None` when neither is set.
fn installer_bin_dir() -> Option<PathBuf> {
    if let Some(bin) = std::env::var("MINIMAL_BIN").ok().filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(bin));
    }
    std::env::var("HOME")
        .ok()
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".local/bin"))
}

/// Resolve the switch binary an install placed on this host: an existing
/// user-local install (`<bin-dir>/gvproxy-min`, where the curl|sh installer
/// stamps it), else the system package install ([`PACKAGE_GVPROXY_BIN`], or
/// [`LOCAL_PACKAGE_GVPROXY_BIN`] where the macOS package puts it), else the
/// operator-provisioned [`DEFAULT_GVPROXY_BIN`].
///
/// One definition shared by `minimald` (which spawns the switch for native
/// own-IP sessions) and `minvmd` (the host switch supervisor), so the two
/// daemons and the installer cannot drift on where the binary lives;
/// daemon-specific overrides (config field, env var) layer on top in the
/// callers. Never errors: the operator system path is returned as a last
/// resort even if nothing exists there, so the caller surfaces a spawn failure
/// naming a concrete path.
#[must_use]
pub fn installed_gvproxy_bin() -> PathBuf {
    resolve_installed(
        installer_bin_dir(),
        &package_install(&system_package_candidates()),
        Path::new(DEFAULT_GVPROXY_BIN),
        Path::new(LEGACY_SYSTEM_GVPROXY_BIN),
    )
}

/// Where a system package may have put the switch binary on this platform.
/// `/usr/bin` is the system's own on every platform. `/usr/local/bin` is
/// offered on macOS only, where the package installs there, and only when
/// [`root_keeps`] it: on a Mac whose `/usr/local/bin` belongs to a user
/// (Homebrew's Intel layout) any file there is that user's to replace, and a
/// daemon of another user must not run it.
fn system_package_candidates() -> Vec<&'static Path> {
    let mut candidates = vec![Path::new(PACKAGE_GVPROXY_BIN)];
    if cfg!(target_os = "macos") && root_keeps(Path::new(LOCAL_PACKAGE_GVPROXY_BIN)) {
        candidates.push(Path::new(LOCAL_PACKAGE_GVPROXY_BIN));
    }
    candidates
}

/// Whether only root can change what `path` names: the file and every
/// directory above it, up to `/`, are root's, none is writable by group or
/// others, and none is a link. A user who owns any directory on the way
/// (`/usr/local` on some Macs) can rename the one below it and put another
/// tree in its place, so one parent is not enough. A path that is not
/// absolute, or a file that is absent or cannot be read, is not kept.
fn root_keeps(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    root_keeps_by(path, |p| {
        std::fs::symlink_metadata(p).ok().map(|m| Node {
            uid: m.uid(),
            mode: m.mode(),
            is_file: m.file_type().is_file(),
            is_dir: m.file_type().is_dir(),
        })
    })
}

/// What [`root_keeps`] reads of one path, without following a link: a link
/// is neither a file nor a directory.
#[derive(Debug, Clone, Copy)]
struct Node {
    uid: u32,
    mode: u32,
    is_file: bool,
    is_dir: bool,
}

/// [`root_keeps`] over `stat`, which reads a path's [`Node`] (`None` when
/// it cannot). Pure over `stat`.
fn root_keeps_by(path: &Path, stat: impl Fn(&Path) -> Option<Node>) -> bool {
    let closed = |p: &Path, file: bool| {
        stat(p).is_some_and(|n| {
            n.uid == 0 && n.mode & 0o022 == 0 && if file { n.is_file } else { n.is_dir }
        })
    };
    path.is_absolute()
        && closed(path, true)
        && path.ancestors().skip(1).all(|dir| closed(dir, false))
}

/// The system package's copy: the first of `candidates` that exists, else the
/// first, which then fails the caller's own existence check.
fn package_install(candidates: &[&Path]) -> PathBuf {
    candidates
        .iter()
        .find(|path| path.exists())
        .or(candidates.first())
        .map(|path| path.to_path_buf())
        .unwrap_or_default()
}

/// The resolution itself, with every probed location passed in.
///
/// Split out so the tests can drive the system-path branches against temp
/// dirs. Probing the real `/usr/bin` and `/usr/lib/minimal/bin` instead would
/// make them depend on host install state — and fail on exactly the
/// pre-rename hosts the legacy branch exists to serve.
fn resolve_installed(
    bin_dir: Option<PathBuf>,
    package: &Path,
    system: &Path,
    legacy: &Path,
) -> PathBuf {
    if let Some(local) = bin_dir.map(|dir| dir.join(GVPROXY_FILE))
        && local.exists()
    {
        return local;
    }
    if package.exists() {
        return package.to_path_buf();
    }
    if system.exists() {
        return system.to_path_buf();
    }
    if legacy.exists() {
        return legacy.to_path_buf();
    }
    system.to_path_buf()
}

/// A subnet was constructed with a prefix outside the supported `8..=29` range —
/// a configuration error, distinct from runtime address exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPrefix(pub u8);

impl fmt::Display for InvalidPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "gvproxy subnet prefix /{} is invalid; must be in 8..=29 (narrower \
             has no room for a PTask address; wider lets the high octet vary, \
             which the derived MAC cannot keep collision-free)",
            self.0
        )
    }
}

impl std::error::Error for InvalidPrefix {}

/// An IPv4 subnet (`base`/`prefix`) the switch hands addresses out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchSubnet {
    base: Ipv4Addr,
    prefix: u8,
}

impl Default for SwitchSubnet {
    fn default() -> Self {
        DEFAULT_SUBNET
    }
}

impl fmt::Display for SwitchSubnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

impl SwitchSubnet {
    /// Builds a subnet from a base address and prefix length.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPrefix`] for a prefix outside `8..=29`. A prefix narrower
    /// than /29 has no room for the reserved network/gateway/proxy/daemon/
    /// host-alias/broadcast addresses plus a PTask address. A prefix wider than /8 lets the high octet
    /// vary, which [`MacAddr::for_switch_ip`] does not fold into the derived MAC,
    /// so two addresses differing only in that octet would collide.
    pub fn new(base: Ipv4Addr, prefix: u8) -> Result<Self, InvalidPrefix> {
        if !(8..=29).contains(&prefix) {
            return Err(InvalidPrefix(prefix));
        }
        // Canonicalize: zero the host bits so two subnets with the same network
        // compare equal regardless of host bits in `base` (Display and all
        // address math already normalize through `network()`). `prefix` is in
        // 8..=29, so the shift never overflows.
        let mask = u32::MAX << (32 - prefix);
        let base = Ipv4Addr::from(u32::from(base) & mask);
        Ok(Self { base, prefix })
    }

    fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        }
    }

    /// The prefix length (the `/N` of the subnet), used to render a PTask's
    /// address as CIDR when configuring its tap.
    #[must_use]
    pub fn prefix(self) -> u8 {
        self.prefix
    }

    /// The subnet mask in dotted-quad form, for the callers that configure an
    /// interface rather than render CIDR.
    ///
    /// [`prefix`](Self::prefix) is the same fact in the other notation; a tap
    /// wants this one, because that is the shape the interface API takes.
    #[must_use]
    pub fn netmask(self) -> Ipv4Addr {
        Ipv4Addr::from(self.mask())
    }

    /// The network address (host bits zeroed).
    #[must_use]
    pub fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.base) & self.mask())
    }

    /// The broadcast address (host bits set).
    #[must_use]
    pub fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network()) | !self.mask())
    }

    /// The gateway address: the first usable host (`network + 1`).
    #[must_use]
    pub fn gateway(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network()) + 1)
    }

    /// The DNS server for the switch. gvproxy answers DNS on the gateway
    /// (`render_gvproxy_config` sets `gatewayIP`), so an own-IP PTask — whose
    /// fresh netns cannot reach the host's `127.0.0.53` stub resolver — resolves
    /// via the gateway. The single source of truth for "own-IP DNS lives at the
    /// gateway", consumed by both the sandbox resolv.conf and the in-VM guest.
    #[must_use]
    pub fn dns_server(self) -> Ipv4Addr {
        self.gateway()
    }

    /// The host alias address (`broadcast - 1`): a virtual IP that gvproxy NATs
    /// to the host loopback so a PTask can reach host services. Reserved, never
    /// handed to a PTask.
    #[must_use]
    pub fn host_alias(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.broadcast()) - 1)
    }

    /// The documented host literal this switch also maps to the host's
    /// loopback (NET-004): the default subnet's host alias, `100.64.255.254`,
    /// when this subnet is a block carved out of [`DEFAULT_SUBNET`] that does
    /// not hold that address itself. A box on a carved `/24` reaches the host
    /// at its own subnet's alias, so the old literal needs its own `nat` and
    /// virtual-IP entry to keep reaching what `host.min.internal` reaches.
    /// `None` for the default subnet, whose own alias is the literal, and for
    /// a subnet outside the default block, which the literal never named.
    #[must_use]
    pub fn documented_host_literal(self) -> Option<Ipv4Addr> {
        let literal = DEFAULT_SUBNET.host_alias();
        let holds = |subnet: Self, addr: Ipv4Addr| {
            u32::from(addr) & subnet.mask() == u32::from(subnet.network())
        };
        (self.prefix > DEFAULT_SUBNET.prefix
            && holds(DEFAULT_SUBNET, self.network())
            && !holds(self, literal))
        .then_some(literal)
    }

    /// The Box Egress Proxy address (the address below [`Self::daemon_ip`],
    /// `broadcast - 3`): a second infrastructure address above the PTask lease
    /// pool that the host-side stack peer owns directly. Reserved, never
    /// handed to a PTask, and kept out of gvproxy's NAT/virtual-IP tables so
    /// the peer can answer ARP and reset stray TCP packets itself.
    #[must_use]
    pub fn box_egress_proxy_address(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.daemon_ip()) - 1)
    }

    /// The locally-administered MAC for [`Self::box_egress_proxy_address`].
    #[must_use]
    pub fn bep_mac(self) -> MacAddr {
        MacAddr::for_switch_ip(self.box_egress_proxy_address())
    }

    /// The daemon address (the address below [`Self::host_alias`],
    /// `broadcast - 2`): the guest root netns' primary tap, which gives
    /// `minimald` itself egress through the host gvproxy (so it can fetch
    /// upstream packages). Reserved from the top so the PTask range still
    /// starts at `network + 2` and never collides with it.
    #[must_use]
    pub fn daemon_ip(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.host_alias()) - 1)
    }

    /// The first address that may be allocated to a PTask (`network + 2`,
    /// i.e. the first host after the gateway).
    #[must_use]
    pub fn first_ptask(self) -> u32 {
        u32::from(self.network()) + 2
    }

    /// The last address that may be allocated to a PTask: the address below
    /// the lowest reserved one, [`Self::box_egress_proxy_address`]
    /// (`broadcast - 4`), leaving the proxy at `broadcast - 3`, the daemon at
    /// `broadcast - 2` and the host alias at `broadcast - 1` reserved.
    ///
    /// This is the one place the lease run's end is derived; every consumer
    /// — the daemon's lease book and its self-allocation reserve, the VM
    /// host's hand-out run, the rendered switch configuration — reads it
    /// from here rather than computing an offset of its own.
    #[must_use]
    pub fn last_ptask(self) -> u32 {
        u32::from(self.box_egress_proxy_address()) - 1
    }
}

/// An inclusive run of the reserved local range: [`first`](Self::first) through
/// [`last`](Self::last).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopbackSlice {
    first: Ipv4Addr,
    last: Ipv4Addr,
}

impl LoopbackSlice {
    /// The first address of the slice.
    #[must_use]
    pub fn first(self) -> Ipv4Addr {
        self.first
    }

    /// The last address of the slice (inclusive).
    #[must_use]
    pub fn last(self) -> Ipv4Addr {
        self.last
    }

    /// Whether `addr` falls inside the slice.
    #[must_use]
    pub fn contains(self, addr: Ipv4Addr) -> bool {
        self.first <= addr && addr <= self.last
    }

    /// Whether the two slices share at least one address. Slices the same
    /// [`AddressPlan`] minted never do — the property that keeps two gvproxies
    /// on one host from publishing boxes at the same loopback address.
    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        self.first <= other.last && other.first <= self.last
    }
}

impl fmt::Display for LoopbackSlice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.first, self.last)
    }
}

/// One switch the plan serves: the subnet its boxes lease addresses on, and
/// the slice of the reserved local range its published boxes come from.
///
/// The pairing is the point (NET-102): a switch's loopback slice is a function
/// of the switch itself, so two switches one host holds never publish from
/// the same addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchSlice {
    subnet: SwitchSubnet,
    loopback: LoopbackSlice,
}

impl SwitchSlice {
    /// The subnet this switch serves box addresses on.
    #[must_use]
    pub fn subnet(self) -> SwitchSubnet {
        self.subnet
    }

    /// The disjoint slice of the reserved local range this switch publishes at.
    #[must_use]
    pub fn loopback(self) -> LoopbackSlice {
        self.loopback
    }
}

/// The default address plan an **un-enrolled host self-allocates from**
/// (NET-102): the built-in block every box host draws on when no control plane
/// has handed it one.
///
/// Two paired halves:
///
/// * the [`switch subnet`](Self::switch_subnet) boxes lease addresses on —
///   the CGNAT [`DEFAULT_SUBNET`], which the host's switches carve `/24`s out
///   of;
/// * the [`RESERVED_LOCAL_RANGE`] those boxes' published addresses come from
///   on the host's loopback, carved one [`SWITCH_SLICE_PREFIX`] slice per
///   switch.
///
/// The pairing between the two is what makes published addresses safe to hand
/// out per switch: switch *i* holds slice *i*, so two gvproxies on one host
/// never hold the same loopback slice — whatever they are (the host switch a
/// `minvmd` owns beside a native daemon's own, two native daemons, ...). The
/// plan serves exactly [`switch_capacity`](Self::switch_capacity) switches —
/// eight on the default plan; a host needing more switches needs the
/// host-global arbitration NET-010 is the layer for, not a ninth slice of the
/// same block.
///
/// The plan pairs switches with loopback slices; it does **not** arbitrate the
/// box leases two switches' subnets could contend for — the `/24` a second
/// daemon carves sits inside the host switch's default subnet, and keeping
/// those leases distinct is exactly the host-global layer NET-010's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressPlan {
    switch_subnet: SwitchSubnet,
    reserved_local_range: (Ipv4Addr, u8),
    slice_prefix: u8,
}

/// The plan an un-enrolled host takes: the one built into the binaries.
pub const DEFAULT_ADDRESS_PLAN: AddressPlan = AddressPlan {
    switch_subnet: DEFAULT_SUBNET,
    reserved_local_range: RESERVED_LOCAL_RANGE,
    slice_prefix: SWITCH_SLICE_PREFIX,
};

impl Default for AddressPlan {
    fn default() -> Self {
        DEFAULT_ADDRESS_PLAN
    }
}

impl AddressPlan {
    /// The subnet a host's switches serve box addresses on: the CGNAT /16 the
    /// default switch runs on and later switches carve `/24`s out of.
    #[must_use]
    pub fn switch_subnet(self) -> SwitchSubnet {
        self.switch_subnet
    }

    /// The reserved local range published box addresses come from, as
    /// `(network, prefix)`.
    #[must_use]
    pub fn reserved_local_range(self) -> (Ipv4Addr, u8) {
        self.reserved_local_range
    }

    /// How many switches this plan serves on one host: the reserved local range
    /// holds exactly one slice per switch, so the capacity *is* the slice
    /// count — eight on the default plan.
    ///
    /// `const` so a caller can size its own state from it at compile time —
    /// `minimald`'s per-daemon slice arithmetic derives its wrap-around from
    /// this rather than restating the prefix.
    #[must_use]
    pub const fn switch_capacity(self) -> usize {
        1usize << (self.slice_prefix - self.reserved_local_range.1)
    }

    /// The switch a host self-allocates at `index`: the subnet it serves and
    /// the loopback slice it publishes at.
    ///
    /// Index `0` is the host's own switch — the plan's default subnet itself,
    /// the one a `minvmd`-owned gvproxy serves every VM's boxes on — and each
    /// later index is the next `/24` carved out of the plan's subnet, paired
    /// with the next slice of the reserved local range. `None` once the plan's
    /// switches are used up: a host that needs more switches is the
    /// host-global arbitration NET-010 is the layer for, and inventing a ninth
    /// slice of the same /24 would hand two gvproxies the same addresses.
    #[must_use]
    pub fn switch_slice(self, index: usize) -> Option<SwitchSlice> {
        let loopback = self.slice_at(index)?;
        let subnet = if index == 0 {
            self.switch_subnet
        } else {
            let [a, b, _, _] = self.switch_subnet.network().octets();
            SwitchSubnet::new(Ipv4Addr::new(a, b, index as u8, 0), 24).ok()?
        };
        Some(SwitchSlice { subnet, loopback })
    }

    /// The slice a switch already running on `subnet` publishes its boxes at —
    /// the same pairing [`switch_slice`](Self::switch_slice) mints, derived
    /// back from the switch's own subnet: the plan's default subnet is slice
    /// `0`, and the `/24` it carved at octet *o* is slice *o*.
    ///
    /// `None` for a switch this plan does not serve — a subnet outside its
    /// own, or a `/24` past its capacity: no slice exists to publish from, and
    /// a `None` the caller can log beats the wrap-around collision a
    /// `mod`-count slice derivation would silently hand two gvproxies.
    #[must_use]
    pub fn loopback_slice_for_switch(self, subnet: SwitchSubnet) -> Option<LoopbackSlice> {
        if subnet == self.switch_subnet {
            return self.slice_at(0);
        }
        if subnet.prefix() != 24 {
            return None;
        }
        if u32::from(subnet.network()) & u32::from(self.switch_subnet.netmask())
            != u32::from(self.switch_subnet.network())
        {
            return None;
        }
        let [_, _, octet, _] = subnet.network().octets();
        if octet == 0 || usize::from(octet) >= self.switch_capacity() {
            return None;
        }
        self.slice_at(usize::from(octet))
    }

    /// The `index`-th slice of the reserved local range: a run of
    /// `2^(32 - slice_prefix)` addresses starting at the range's network.
    fn slice_at(self, index: usize) -> Option<LoopbackSlice> {
        if index >= self.switch_capacity() {
            return None;
        }
        let step = 1u32 << (32 - self.slice_prefix);
        let first = u32::from(self.reserved_local_range.0) + (index as u32) * step;
        Some(LoopbackSlice {
            first: Ipv4Addr::from(first),
            last: Ipv4Addr::from(first + step - 1),
        })
    }
}

/// A 48-bit Ethernet MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl MacAddr {
    /// Derives a stable, locally-administered unicast MAC for a switch IP.
    ///
    /// Uses the QEMU OUI `52:54:00` (locally administered) followed by the low
    /// three octets of the address. Within a single `/16` (or narrower) switch
    /// subnet the low three octets are unique, so the derived MAC is
    /// collision-free and deterministic — the switch's static-lease table can be
    /// pre-seeded without round-tripping through DHCP.
    #[must_use]
    pub fn for_switch_ip(ip: Ipv4Addr) -> Self {
        let o = ip.octets();
        Self([0x52, 0x54, 0x00, o[1], o[2], o[3]])
    }
}

/// Renders the gvproxy `-config` YAML for the given subnet and static leases.
///
/// The subnet, gateway, NAT alias, DNS zone, DHCP static leases and TCP
/// forwarder bounds are all expressed through a `-config` YAML file (see the
/// 2026-06-21 spike): gvproxy v0.9.0 also takes the subnet and gateway as CLI
/// flags, but the rest is YAML-only. gvproxy reads this file only at spawn
/// time; an `OwnIp` PTask configures its switch address statically rather than
/// via DHCP, so `dhcpStaticLeases` is a startup-time seed, not a live source.
///
/// `tcpMaxInFlight` and `tcpConnectTimeout` need gvproxy v0.9.0 or later: an
/// older switch ignores both keys and keeps its fixed bound of 10 attempts.
#[must_use]
pub fn render_gvproxy_config(subnet: SwitchSubnet, leases: &[(Ipv4Addr, MacAddr)]) -> String {
    let mut s = String::with_capacity(256 + leases.len() * 48);
    s.push_str("stack:\n");
    s.push_str(&format!("  mtu: {DEFAULT_MTU}\n"));
    s.push_str(&format!("  subnet: \"{subnet}\"\n"));
    s.push_str(&format!("  gatewayIP: \"{}\"\n", subnet.gateway()));
    s.push_str(&format!("  gatewayMacAddress: \"{GATEWAY_MAC}\"\n"));
    s.push_str(&format!("  tcpMaxInFlight: {TCP_MAX_IN_FLIGHT}\n"));
    s.push_str(&format!(
        "  tcpConnectTimeout: {TCP_CONNECT_TIMEOUT_SECS}\n"
    ));
    // NET-004: a switch carved from the default block also maps the
    // documented literal to the host's loopback, beside its own alias, so the
    // literal reaches what `host.min.internal` reaches.
    let literal = subnet.documented_host_literal();
    s.push_str("  nat:\n");
    s.push_str(&format!("    \"{}\": \"127.0.0.1\"\n", subnet.host_alias()));
    if let Some(literal) = literal {
        s.push_str(&format!("    \"{literal}\": \"127.0.0.1\"\n"));
    }
    s.push_str("  gatewayVirtualIPs:\n");
    s.push_str(&format!("    - \"{}\"\n", subnet.host_alias()));
    if let Some(literal) = literal {
        s.push_str(&format!("    - \"{literal}\"\n"));
    }
    // NET-003: the switch answers `host.min.internal` itself, with the host
    // alias — the address its `nat` table maps to the host's loopback. Rendered
    // from first boot, ahead of any dynamic `min.internal.` registration; the
    // dynamic `/services/dns/add` merge keeps this record behind new ones.
    s.push_str("  dns:\n");
    s.push_str("    - name: \"min.internal.\"\n");
    s.push_str("      records:\n");
    s.push_str("        - name: \"host\"\n");
    s.push_str(&format!("          ip: \"{}\"\n", subnet.host_alias()));
    s.push_str("  dhcpStaticLeases:\n");
    if leases.is_empty() {
        // gvproxy accepts an empty map; keep the key present for clarity.
        s.push_str("    {}\n");
    } else {
        for (ip, mac) in leases {
            s.push_str(&format!("    \"{ip}\": \"{mac}\"\n"));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_cgnat_slash16() {
        let net = SwitchSubnet::default();
        assert_eq!(net.to_string(), "100.64.0.0/16");
        assert_eq!(net.gateway(), Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(
            net.box_egress_proxy_address(),
            Ipv4Addr::new(100, 64, 255, 252)
        );
        assert_eq!(net.bep_mac(), BEP_MAC);
        assert_eq!(BEP_MAC.to_string(), "52:54:00:40:ff:fc");
        assert_eq!(net.daemon_ip(), Ipv4Addr::new(100, 64, 255, 253));
        assert_eq!(net.host_alias(), Ipv4Addr::new(100, 64, 255, 254));
    }

    /// Design §7.1: a box's published address is the reserved local range's
    /// interior, `.2` to `.254`, never its network address, `.1` or its
    /// broadcast.
    #[test]
    fn box_loopback_interior_is_the_range_s_dot2_to_dot254() {
        assert_eq!(
            box_loopback_interior(),
            (Ipv4Addr::new(127, 0, 64, 2), Ipv4Addr::new(127, 0, 64, 254))
        );
    }

    /// The lease run's end has one source: the run the lease book hands from
    /// and the hand-out run the VM host registers boxes from both read
    /// [`SwitchSubnet::last_ptask`], and the rendered switch configuration
    /// seeds leases only inside that run while naming none of the reserved
    /// addresses above it except the host alias. The reserved addresses sit
    /// above the run in a fixed order: last PTask, proxy, daemon, host alias,
    /// broadcast.
    #[test]
    fn lease_run_gate_run_and_rendered_pool_agree() {
        for net in [
            SwitchSubnet::default(),
            SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 29).unwrap(),
            SwitchSubnet::new(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap(),
        ] {
            let run = net.first_ptask()..=net.last_ptask();
            let proxy = u32::from(net.box_egress_proxy_address());
            let daemon = u32::from(net.daemon_ip());
            let alias = u32::from(net.host_alias());
            let broadcast = u32::from(net.broadcast());
            assert!(!run.is_empty(), "{net}: the PTask run holds an address");
            assert_eq!(*run.end() + 1, proxy, "{net}: the run ends below the proxy");
            assert_eq!(proxy + 1, daemon, "{net}: the proxy sits below the daemon");
            assert_eq!(
                daemon + 1,
                alias,
                "{net}: the daemon sits below the host alias"
            );
            assert_eq!(
                alias + 1,
                broadcast,
                "{net}: the host alias sits below broadcast"
            );
            assert!(
                net.last_ptask() < proxy && proxy < daemon && daemon < alias,
                "{net}: last_ptask < proxy < daemon < host alias"
            );

            // The rendered configuration seeds leases from the run's two ends
            // and keeps every reserved address but the host alias out of its
            // tables: the switch neither answers ARP for the proxy or daemon
            // addresses nor translates them.
            let first = Ipv4Addr::from(*run.start());
            let last = Ipv4Addr::from(*run.end());
            let yaml = render_gvproxy_config(
                net,
                &[
                    (first, MacAddr::for_switch_ip(first)),
                    (last, MacAddr::for_switch_ip(last)),
                ],
            );
            assert!(yaml.contains(&format!(
                "\"{first}\": \"{}\"",
                MacAddr::for_switch_ip(first)
            )));
            assert!(yaml.contains(&format!("\"{last}\": \"{}\"", MacAddr::for_switch_ip(last))));
            assert!(!yaml.contains(&net.box_egress_proxy_address().to_string()));
            assert!(!yaml.contains(&net.daemon_ip().to_string()));
            assert!(yaml.contains(&format!("\"{}\": \"127.0.0.1\"", net.host_alias())));
            assert!(yaml.contains(&format!("- \"{}\"", net.host_alias())));
        }
    }

    /// NET-004: a `/24` switch carved from the default `/16` maps the
    /// documented literal to the host's loopback and carries it as a gateway
    /// virtual address, beside its own alias. The `/16` a guest daemon uses
    /// renders as before, and a subnet outside the default block gets nothing.
    #[test]
    fn gvproxy_config_maps_documented_literal_on_a_slash_24() {
        let literal = Ipv4Addr::new(100, 64, 255, 254);
        let carved = SwitchSubnet::new(Ipv4Addr::new(100, 64, 3, 0), 24).unwrap();
        assert_eq!(carved.documented_host_literal(), Some(literal));
        let yaml = render_gvproxy_config(carved, &[]);
        assert!(
            yaml.contains(
                "  nat:\n    \"100.64.3.254\": \"127.0.0.1\"\n    \"100.64.255.254\": \"127.0.0.1\"\n"
            ),
            "{yaml}"
        );
        assert!(
            yaml.contains(
                "  gatewayVirtualIPs:\n    - \"100.64.3.254\"\n    - \"100.64.255.254\"\n  dns:\n"
            ),
            "{yaml}"
        );
        // `host.min.internal` keeps the switch's own alias.
        assert!(yaml.contains("          ip: \"100.64.3.254\"\n"), "{yaml}");

        // The default /16: its own alias is the literal, rendered once each.
        assert_eq!(DEFAULT_SUBNET.documented_host_literal(), None);
        let yaml = render_gvproxy_config(DEFAULT_SUBNET, &[]);
        assert_eq!(yaml.matches("\"100.64.255.254\": \"127.0.0.1\"").count(), 1);
        assert_eq!(yaml.matches("- \"100.64.255.254\"").count(), 1);

        // The /24 that holds the literal as its own alias renders it once.
        let top = SwitchSubnet::new(Ipv4Addr::new(100, 64, 255, 0), 24).unwrap();
        assert_eq!(top.documented_host_literal(), None);
        let yaml = render_gvproxy_config(top, &[]);
        assert_eq!(yaml.matches("\"100.64.255.254\": \"127.0.0.1\"").count(), 1);

        // A subnet outside the default block never maps the literal.
        let custom = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap();
        assert_eq!(custom.documented_host_literal(), None);
        assert!(!render_gvproxy_config(custom, &[]).contains("100.64.255.254"));
    }

    #[test]
    fn proxy_address_is_neither_virtual_ip_nor_translated() {
        let yaml = render_gvproxy_config(SwitchSubnet::default(), &[]);
        let net = SwitchSubnet::default();
        // The proxy address must not appear in gvproxy's NAT map or in its
        // gatewayVirtualIPs list — the host-side stack peer owns it directly.
        assert!(!yaml.contains(&format!("\"{}\"", net.box_egress_proxy_address())));
        assert!(!yaml.contains("100.64.255.252"));
        // The daemon address is also infrastructure and should not be listed.
        assert!(!yaml.contains("100.64.255.253"));
        // The host alias, by contrast, is both NAT'd and a virtual IP.
        assert!(yaml.contains("100.64.255.254"));
    }

    #[test]
    fn new_rejects_out_of_range_prefixes() {
        assert_eq!(
            SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 7),
            Err(InvalidPrefix(7))
        );
        assert_eq!(
            SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 30),
            Err(InvalidPrefix(30))
        );
        assert!(SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 29).is_ok());
    }

    #[test]
    fn netmask_is_the_prefix_in_dotted_quad() {
        assert_eq!(
            SwitchSubnet::default().netmask(),
            Ipv4Addr::new(255, 255, 0, 0)
        );
        // Both ends of the prefix range `new` accepts, so the shift is proved
        // at the boundaries a caller can actually reach.
        let widest = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap();
        assert_eq!(widest.netmask(), Ipv4Addr::new(255, 0, 0, 0));
        let narrowest = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 29).unwrap();
        assert_eq!(narrowest.netmask(), Ipv4Addr::new(255, 255, 255, 248));
    }

    #[test]
    fn new_canonicalizes_host_bits_in_base() {
        // Equal networks compare equal regardless of host bits in `base`.
        let a = SwitchSubnet::new(Ipv4Addr::new(10, 1, 2, 3), 16).unwrap();
        let b = SwitchSubnet::new(Ipv4Addr::new(10, 1, 0, 0), 16).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.network(), Ipv4Addr::new(10, 1, 0, 0));
    }

    #[test]
    fn mac_is_derived_from_low_octets() {
        let mac = MacAddr::for_switch_ip(Ipv4Addr::new(100, 64, 1, 2));
        assert_eq!(mac.to_string(), "52:54:00:40:01:02");
    }

    #[test]
    fn render_emits_empty_lease_map() {
        let yaml = render_gvproxy_config(SwitchSubnet::default(), &[]);
        assert!(yaml.contains("dhcpStaticLeases:\n    {}\n"));
        assert!(yaml.contains("subnet: \"100.64.0.0/16\""));
    }

    /// The switch's outbound TCP bounds are scalars directly under `stack:`,
    /// spelled as gvproxy v0.9.0's `types.Configuration` reads them
    /// (`tcpMaxInFlight`, and `tcpConnectTimeout` in whole seconds).
    #[test]
    fn gvproxy_config_raises_the_tcp_connect_bound() {
        let yaml = render_gvproxy_config(SwitchSubnet::default(), &[]);
        let mut lines = yaml.lines();
        assert_eq!(lines.next(), Some("stack:"));
        let stack: Vec<&str> = lines.collect();
        assert!(
            stack.iter().all(|l| l.starts_with("  ")),
            "every key sits under `stack:`; config was:\n{yaml}"
        );
        assert!(stack.contains(&"  tcpMaxInFlight: 512"), "config:\n{yaml}");
        assert!(
            stack.contains(&"  tcpConnectTimeout: 30"),
            "config:\n{yaml}"
        );
    }

    #[test]
    fn gvproxy_config_carries_host_min_internal() {
        let yaml = render_gvproxy_config(SwitchSubnet::default(), &[]);
        // The static zone record NET-003 renders from first boot: `host`
        // answered inside the `min.internal.` zone at the NAT'd host-alias
        // address, so a box resolving the name gets the host's loopback.
        let zone = concat!(
            "  dns:\n",
            "    - name: \"min.internal.\"\n",
            "      records:\n",
            "        - name: \"host\"\n",
            "          ip: \"100.64.255.254\"\n",
        );
        assert!(yaml.contains(zone), "config was:\n{yaml}");
    }

    // Resolver tests mutate process-global env (MINIMAL_BIN), so serialise
    // them to avoid races when `cargo test` runs them in parallel.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn installed_name_is_not_the_upstream_one() {
        // The whole point of the rename: a stock `gvproxy` on PATH (podman,
        // crc) must not be mistaken for ours, nor ours for it.
        assert_ne!(GVPROXY_FILE, "gvproxy");
        assert!(DEFAULT_GVPROXY_BIN.ends_with(GVPROXY_FILE));
    }

    // The resolver tests below create real temp dirs; Miri's default isolation
    // has no `mkdir`, so exclude them there. The miri lane still covers the pure
    // subnet/MAC/vsock primitives above, which is what it was added to check.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn installed_gvproxy_prefers_existing_user_local_install() {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let want = tmp.path().join(GVPROXY_FILE);
        std::fs::write(&want, b"gvproxy").unwrap();
        unsafe { std::env::set_var("MINIMAL_BIN", tmp.path()) };
        assert_eq!(installed_gvproxy_bin(), want);
        unsafe { std::env::remove_var("MINIMAL_BIN") };
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn ignores_an_upstream_named_binary_in_the_bin_dir() {
        // A foreign `gvproxy` (podman's, crc's) sitting in the bin dir must not
        // be picked up — only our own filename counts. Driven through
        // `resolve_installed` so the assertion does not depend on what the host
        // has under /usr/bin or /usr/lib/minimal/bin.
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::write(bin.join("gvproxy"), b"podman's").unwrap();
        let package = tmp.path().join("package-gvproxy-min");
        let system = tmp.path().join("gvproxy-min");
        let legacy = tmp.path().join("gvproxy");
        assert_eq!(
            resolve_installed(Some(bin), &package, &system, &legacy),
            system
        );
    }

    // The system-path branches go through `resolve_installed` with temp paths.
    // Calling the public resolver would probe the real /usr/bin and
    // /usr/lib/minimal/bin and flip on a host that has any of the binaries
    // installed — failing on precisely the pre-rename hosts the legacy branch
    // exists to serve.

    #[cfg_attr(miri, ignore)]
    #[test]
    fn falls_back_to_the_current_system_path() {
        let tmp = tempfile::tempdir().unwrap();
        let package = tmp.path().join("package-gvproxy-min");
        let system = tmp.path().join("gvproxy-min");
        let legacy = tmp.path().join("gvproxy");
        std::fs::write(&system, b"current").unwrap();
        std::fs::write(&legacy, b"legacy").unwrap();
        // Both operator paths present: the current name wins.
        assert_eq!(resolve_installed(None, &package, &system, &legacy), system);
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn falls_back_to_the_legacy_system_path_when_only_it_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let package = tmp.path().join("package-gvproxy-min");
        let system = tmp.path().join("gvproxy-min");
        let legacy = tmp.path().join("gvproxy");
        std::fs::write(&legacy, b"legacy").unwrap();
        // An operator who provisioned the pre-rename path keeps working.
        assert_eq!(resolve_installed(None, &package, &system, &legacy), legacy);
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn reports_the_current_system_path_when_neither_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let package = tmp.path().join("package-gvproxy-min");
        let system = tmp.path().join("gvproxy-min");
        let legacy = tmp.path().join("gvproxy");
        // Nothing installed anywhere: name the current path, so the caller's
        // spawn failure cites the location an install should have used.
        assert_eq!(resolve_installed(None, &package, &system, &legacy), system);
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn package_install_wins_over_the_operator_paths() {
        // /usr/bin/gvproxy-min is where the system packages of earlier
        // releases put the binary: a managed package install outranks an
        // operator-provisioned /usr/lib path, and is itself outranked by a
        // user-local install.
        let tmp = tempfile::tempdir().unwrap();
        let package = tmp.path().join("package-gvproxy-min");
        std::fs::write(&package, b"from the package").unwrap();
        let system = tmp.path().join("gvproxy-min");
        let legacy = tmp.path().join("gvproxy");
        std::fs::write(&system, b"operator").unwrap();
        std::fs::write(&legacy, b"operator-legacy").unwrap();
        assert_eq!(resolve_installed(None, &package, &system, &legacy), package);

        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let want = bin.join(GVPROXY_FILE);
        std::fs::write(&want, b"user-local").unwrap();
        assert_eq!(
            resolve_installed(Some(bin), &package, &system, &legacy),
            want
        );
    }

    /// A binary in a directory a user owns is that user's to replace, so it
    /// is not offered to another user's daemon (differential review, F1).
    #[cfg_attr(miri, ignore)]
    #[test]
    fn a_binary_only_root_can_change_is_kept_and_a_users_is_not() {
        // The system's own tools: root's file in root's directory. Read
        // through its links first: on Linux `/bin` is a link to `usr/bin`,
        // and the check keeps no path that runs through a link.
        let ls = std::fs::canonicalize("/bin/ls").expect("the system has an ls");
        assert!(root_keeps(&ls), "{}", ls.display());
        #[cfg(target_os = "linux")]
        assert!(
            !root_keeps(Path::new("/bin/ls")) || !Path::new("/bin").is_symlink(),
            "a directory that is a link is not root's directory"
        );
        // A file this test wrote, in a directory it owns.
        let tmp = tempfile::tempdir().unwrap();
        let mine = tmp.path().join(GVPROXY_FILE);
        std::fs::write(&mine, b"anyone's").unwrap();
        // Root running the tests owns the file, but the temp dir's parent
        // chain is still not the point: only the uid-0 case could pass, and
        // then the file really is root's.
        if std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&mine).unwrap()) != 0 {
            assert!(!root_keeps(&mine));
        }
        assert!(!root_keeps(&tmp.path().join("absent")));
        // A link to a root-owned program is not the program.
        let link = tmp.path().join("ls");
        std::os::unix::fs::symlink("/bin/ls", &link).unwrap();
        assert!(!root_keeps(&link));
    }

    /// Every directory up to `/` is checked, not the file's own alone: a
    /// user who owns `/usr/local` can swap `/usr/local/bin` under a check
    /// that stops there (review of the macOS package, finding on root_keeps).
    #[test]
    fn a_user_owned_directory_anywhere_above_the_file_is_not_roots() {
        let program = Path::new("/usr/local/bin/gvproxy-min");
        let root_dir = Node {
            uid: 0,
            mode: 0o40755,
            is_file: false,
            is_dir: true,
        };
        let root_file = Node {
            uid: 0,
            mode: 0o100755,
            is_file: true,
            is_dir: false,
        };
        // Every node root's and closed, except the one `odd` names.
        let tree = |odd: &'static str, node: Option<Node>| {
            move |p: &Path| {
                if p == Path::new(odd) {
                    node
                } else if p == program {
                    Some(root_file)
                } else {
                    Some(root_dir)
                }
            }
        };
        assert!(root_keeps_by(program, tree("/nowhere", None)));
        let users = Node {
            uid: 501,
            ..root_dir
        };
        let open = Node {
            mode: 0o40775,
            ..root_dir
        };
        let link = Node {
            is_dir: false,
            ..root_dir
        };
        for dir in ["/usr/local/bin", "/usr/local", "/usr", "/"] {
            for (what, node) in [
                ("a user's", Some(users)),
                ("group-writable", Some(open)),
                ("a link", Some(link)),
                ("unreadable", None),
            ] {
                assert!(
                    !root_keeps_by(program, tree(dir, node)),
                    "{dir} {what} must not be kept"
                );
            }
        }
        // A world-writable directory with the sticky bit is refused too, as
        // the privileged step refuses it: the check reads owners and write
        // bits, and a sticky bit changes neither.
        let sticky = Node {
            mode: 0o41777,
            ..root_dir
        };
        assert!(!root_keeps_by(program, tree("/usr/local", Some(sticky))));
        // A relative path names nothing fixed.
        assert!(!root_keeps_by(
            Path::new("usr/local/bin/gvproxy-min"),
            tree("/nowhere", None)
        ));
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn the_macos_package_path_is_found_when_the_linux_one_is_absent() {
        // The macOS package cannot write /usr/bin; its copy under
        // /usr/local/bin must resolve, and a Linux package's copy still wins
        // where both exist.
        let tmp = tempfile::tempdir().unwrap();
        let usr_bin = tmp.path().join("usr-bin-gvproxy-min");
        let usr_local_bin = tmp.path().join("usr-local-bin-gvproxy-min");
        assert_eq!(package_install(&[&usr_bin, &usr_local_bin]), usr_bin);
        std::fs::write(&usr_local_bin, b"macOS package").unwrap();
        assert_eq!(package_install(&[&usr_bin, &usr_local_bin]), usr_local_bin);
        std::fs::write(&usr_bin, b"Linux package").unwrap();
        assert_eq!(package_install(&[&usr_bin, &usr_local_bin]), usr_bin);
        assert!(LOCAL_PACKAGE_GVPROXY_BIN.ends_with(GVPROXY_FILE));
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn user_local_install_beats_both_system_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let want = bin.join(GVPROXY_FILE);
        std::fs::write(&want, b"user-local").unwrap();
        let package = tmp.path().join("package-gvproxy-min");
        let system = tmp.path().join("gvproxy-min");
        let legacy = tmp.path().join("gvproxy");
        std::fs::write(&package, b"from the package").unwrap();
        std::fs::write(&system, b"current").unwrap();
        std::fs::write(&legacy, b"legacy").unwrap();
        assert_eq!(
            resolve_installed(Some(bin), &package, &system, &legacy),
            want
        );
    }

    #[test]
    fn unenrolled_self_allocates_default_plan() {
        // NET-102: no control plane hands this host a plan, so it
        // self-allocates the default one — the CGNAT /16 for box leases, the
        // reserved local /24 for published addresses.
        let plan = AddressPlan::default();
        assert_eq!(plan, DEFAULT_ADDRESS_PLAN);
        assert_eq!(plan.switch_subnet(), SwitchSubnet::default());
        assert_eq!(
            plan.reserved_local_range(),
            (Ipv4Addr::new(127, 0, 64, 0), 24)
        );
        // Box addresses self-allocated from the plan come from its switch
        // subnet, starting at the first allocatable host address — the same
        // address minimald's IpAllocator hands out.
        assert_eq!(
            Ipv4Addr::from(plan.switch_subnet().first_ptask()),
            Ipv4Addr::new(100, 64, 0, 2)
        );
        // The first switch an un-enrolled host takes is the plan's default
        // subnet — the host switch every VM's boxes ride on.
        let host = plan.switch_slice(0).unwrap();
        assert_eq!(host.subnet(), SwitchSubnet::default());
        assert_eq!(host.loopback().first(), Ipv4Addr::new(127, 0, 64, 0));
        assert_eq!(host.loopback().last(), Ipv4Addr::new(127, 0, 64, 31));
        assert!(host.loopback().contains(Ipv4Addr::new(127, 0, 64, 16)));
        assert_eq!(host.loopback().to_string(), "127.0.64.0-127.0.64.31");
        // A second daemon on the same host self-allocates the next switch: a
        // /24 carved from the plan's subnet, with its own slice to publish at.
        let second = plan.switch_slice(1).unwrap();
        assert_eq!(second.subnet().to_string(), "100.64.1.0/24");
        assert_eq!(second.loopback().first(), Ipv4Addr::new(127, 0, 64, 32));
        // The plan runs out of switches exactly when it runs out of slices.
        assert!(plan.switch_slice(plan.switch_capacity()).is_none());
    }

    #[test]
    fn loopback_slices_disjoint_per_switch() {
        let plan = AddressPlan::default();
        let n = plan.switch_capacity();
        assert_eq!(n, 8, "a /24 carved at /27 holds eight slices");
        // Every pair of switches the plan serves publishes from disjoint
        // slices: two gvproxies on one host never hold the same loopback
        // addresses, whatever they are.
        for i in 0..n {
            for j in (i + 1)..n {
                let a = plan.switch_slice(i).unwrap().loopback();
                let b = plan.switch_slice(j).unwrap().loopback();
                assert!(
                    !a.overlaps(b),
                    "slices {a} and {b} overlap: switches {i} and {j}"
                );
            }
        }
        // The slices tile the whole reserved range: no address is double-held
        // and none is unassigned.
        let (net, prefix) = plan.reserved_local_range();
        let expected: Vec<u32> =
            (u32::from(net)..u32::from(net) + (1u32 << (32 - prefix))).collect();
        let mut held: Vec<u32> = Vec::with_capacity(expected.len());
        for i in 0..n {
            let slice = plan.switch_slice(i).unwrap().loopback();
            held.extend(u32::from(slice.first())..=u32::from(slice.last()));
        }
        assert_eq!(held, expected);
        // A switch derives its own slice back from its subnet — including the
        // host switch, whose subnet (the plan's default) is slice 0.
        for i in 0..n {
            let switch = plan.switch_slice(i).unwrap();
            assert_eq!(
                plan.loopback_slice_for_switch(switch.subnet()),
                Some(switch.loopback())
            );
        }
        // A /24 past the plan's capacity has no slice: refusing beats the
        // wrap-around collision a `mod`-count derivation would hand out.
        let beyond = SwitchSubnet::new(Ipv4Addr::new(100, 64, n as u8, 0), 24).unwrap();
        assert_eq!(plan.loopback_slice_for_switch(beyond), None);
        // A /24 at octet 0 would share box addresses with the host switch's
        // own subnet, so the plan serves it no slice either.
        let inside_host = SwitchSubnet::new(Ipv4Addr::new(100, 64, 0, 0), 24).unwrap();
        assert_eq!(plan.loopback_slice_for_switch(inside_host), None);
        // Neither does a switch outside the plan's subnet.
        let foreign = SwitchSubnet::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap();
        assert_eq!(plan.loopback_slice_for_switch(foreign), None);
    }
}
