//! gvproxy-switch primitives: subnet arithmetic, MAC derivation, vsock constants, `-config`
//! rendering, the default address plan, the refusal shape ([`refusal`]), the client for the
//! switch's control API ([`control`]) and the reader of the host's socket tables ([`sockets`]).

use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

#[cfg(feature = "stack-peer")]
pub mod bep_host;
#[cfg(feature = "stack-peer")]
pub use bep_host::{BepDevice, BepDeviceEnds, BepHost, BepPeer};
pub mod control;
pub mod loopback;
pub mod refusal;
pub mod sockets;

/// MTU advertised to the switch and the tap devices.
pub const DEFAULT_MTU: u16 = 1500;

/// Outbound TCP connection attempts the switch keeps in flight (gvproxy's `tcpMaxInFlight`).
///
/// The switch drops a SYN that arrives with every slot taken. A package manager opens a few
/// hundred connections at once, so the bound is above that.
pub const TCP_MAX_IN_FLIGHT: u32 = 512;

/// Seconds one outbound TCP dial may hold a slot (gvproxy's `tcpConnectTimeout`). Written out so
/// it does not move with the pinned gvproxy version.
pub const TCP_CONNECT_TIMEOUT_SECS: u32 = 30;

/// Stable, locally-administered MAC for the switch gateway.
pub const GATEWAY_MAC: MacAddr = MacAddr([0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd]);

/// Stable, locally-administered MAC for the Box Egress Proxy on the default
/// [`DEFAULT_SUBNET`]. It matches [`MacAddr::for_switch_ip`] applied to
/// [`SwitchSubnet::box_egress_proxy_address`] on that subnet.
pub const BEP_MAC: MacAddr = MacAddr([0x52, 0x54, 0x00, 0x40, 0xff, 0xfc]);

/// smoltcp 0.14's `iface::neighbor::Cache::ENTRY_LIFETIME`, restated because smoltcp keeps it
/// `pub(crate)`. A reused switch address gets the same derived MAC ([`MacAddr::for_switch_ip`]),
/// so a released address must be quarantined for longer than this or the leg could answer the new
/// holder from the old holder's entry. Update it with the smoltcp version.
pub const BEP_NEIGHBOUR_CACHE_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a released switch address waits before any allocator may hand it again.
///
/// It must outlast [`BEP_NEIGHBOUR_CACHE_LIFETIME`] (asserted below) and each allocator's own flow
/// and admission timers, which each side asserts against this constant where those timers live.
/// Waiting it out is not sufficient: each allocator also skips an address its own live state still
/// names.
pub const SWITCH_ADDRESS_REUSE_QUARANTINE: std::time::Duration =
    std::time::Duration::from_secs(300);

const _: () = assert!(
    SWITCH_ADDRESS_REUSE_QUARANTINE.as_millis() > BEP_NEIGHBOUR_CACHE_LIFETIME.as_millis(),
    "the reuse quarantine must outlast the BEP leg's neighbour-cache entry"
);

/// AF_VSOCK CID of the host as seen from inside a libkrun guest (`VMADDR_CID_HOST`).
pub const VSOCK_HOST_CID: u32 = 2;

/// vsock port the per-PTask shuttle connects to on the host. libkrun bridges the connection to
/// the host gvproxy `-listen` socket.
pub const VSOCK_GVPROXY_SHUTTLE_PORT: u32 = 1024;

/// Default gvproxy switch subnet: the RFC 6598 (CGNAT) `100.64.0.0/16` block, which avoids the
/// common RFC 1918 ranges a host or its containers use.
pub const DEFAULT_SUBNET: SwitchSubnet = SwitchSubnet {
    base: Ipv4Addr::new(100, 64, 0, 0),
    prefix: 16,
};

/// The loopback range published box addresses come from: `127.0.64.0/24`, a block no stock host
/// service claims. `minimald::net::dns::RESERVED_LOCAL_RANGE` re-exports it so the plan and the DNS
/// zone agree.
pub const RESERVED_LOCAL_RANGE: (Ipv4Addr, u8) = (Ipv4Addr::new(127, 0, 64, 0), 24);

/// The run of [`RESERVED_LOCAL_RANGE`] a box's published address may come from: `.2` to `.254`.
/// The network address, `.1` and the broadcast address are never a box's.
#[must_use]
pub fn box_loopback_interior() -> (Ipv4Addr, Ipv4Addr) {
    let (network, prefix) = RESERVED_LOCAL_RANGE;
    let size = 1u32 << (32 - u32::from(prefix));
    let first = u32::from(network);
    (Ipv4Addr::from(first + 2), Ipv4Addr::from(first + size - 2))
}

/// Prefix of the reserved-range slice each switch publishes its boxes at. A /24 range holds eight
/// /27 slices, which is how many switches the default plan serves.
pub const SWITCH_SLICE_PREFIX: u8 = 27;

/// Filename the switch binary is installed under.
///
/// Not plain `gvproxy`: podman, crc and Docker Desktop install their own `gvproxy` into
/// `~/.local/bin`, so either could win a `PATH` lookup.
pub const GVPROXY_FILE: &str = "gvproxy-min";

/// System package install path for the switch binary.
pub const PACKAGE_GVPROXY_BIN: &str = "/usr/bin/gvproxy-min";

/// Operator-provisioned system-wide install path for the switch binary, the final fallback.
pub const DEFAULT_GVPROXY_BIN: &str = "/usr/lib/minimal/bin/gvproxy-min";

/// Older system-wide path, honoured when the current one does not exist. `install.sh` only walks
/// user-local installs, so a host provisioned here cannot be migrated.
const LEGACY_SYSTEM_GVPROXY_BIN: &str = "/usr/lib/minimal/bin/gvproxy";

/// The user-local bin directory the installer uses: `$MINIMAL_BIN`, else `$HOME/.local/bin`. `None`
/// when neither is set.
fn installer_bin_dir() -> Option<PathBuf> {
    if let Some(bin) = std::env::var("MINIMAL_BIN").ok().filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(bin));
    }
    std::env::var("HOME")
        .ok()
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".local/bin"))
}

/// Resolves the switch binary on this host: a user-local `<bin-dir>/gvproxy-min`, else
/// [`PACKAGE_GVPROXY_BIN`], else [`DEFAULT_GVPROXY_BIN`], else the older system path.
///
/// Never errors: the operator system path is returned as a last resort even if nothing exists
/// there, so the caller's spawn failure names a concrete path.
#[must_use]
pub fn installed_gvproxy_bin() -> PathBuf {
    resolve_installed(
        installer_bin_dir(),
        Path::new(PACKAGE_GVPROXY_BIN),
        Path::new(DEFAULT_GVPROXY_BIN),
        Path::new(LEGACY_SYSTEM_GVPROXY_BIN),
    )
}

/// The resolution with every probed location passed in, so tests do not depend on host install
/// state.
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

/// A subnet prefix outside the supported `8..=29` range.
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
    /// Returns [`InvalidPrefix`] for a prefix outside `8..=29`. A prefix narrower than /29 has no
    /// room for the reserved addresses plus a PTask address. A prefix wider than /8 lets the high
    /// octet vary, which [`MacAddr::for_switch_ip`] does not fold into the derived MAC, so two
    /// addresses could collide.
    pub fn new(base: Ipv4Addr, prefix: u8) -> Result<Self, InvalidPrefix> {
        if !(8..=29).contains(&prefix) {
            return Err(InvalidPrefix(prefix));
        }
        // Zero the host bits so subnets with the same network compare equal. `prefix` is in 8..=29,
        // so the shift cannot overflow.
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

    /// The prefix length (the `/N` of the subnet).
    #[must_use]
    pub fn prefix(self) -> u8 {
        self.prefix
    }

    /// The subnet mask in dotted-quad form.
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

    /// The DNS server for the switch, which is the gateway. gvproxy answers DNS there, and an
    /// own-IP PTask's fresh netns cannot reach the host's `127.0.0.53` stub resolver.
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

    /// The default subnet's host alias, `100.64.255.254`, when this subnet is carved out of
    /// [`DEFAULT_SUBNET`] and does not hold that address itself. Such a switch maps the literal to
    /// the host loopback too, so it keeps reaching what `host.min.internal` reaches. `None` for the
    /// default subnet and for a subnet outside the default block.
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

    /// The Box Egress Proxy address (`broadcast - 3`, below [`Self::daemon_ip`]). Reserved, never
    /// handed to a PTask, and kept out of gvproxy's NAT and virtual-IP tables so the host-side
    /// stack peer can answer ARP and reset stray TCP packets itself.
    #[must_use]
    pub fn box_egress_proxy_address(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.daemon_ip()) - 1)
    }

    /// The locally-administered MAC for [`Self::box_egress_proxy_address`].
    #[must_use]
    pub fn bep_mac(self) -> MacAddr {
        MacAddr::for_switch_ip(self.box_egress_proxy_address())
    }

    /// The daemon address (`broadcast - 2`, below the host alias): the guest root netns' primary
    /// tap, which gives `minimald` egress through the host gvproxy. Reserved from the top so the
    /// PTask range starting at `network + 2` never collides with it.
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

    /// The last address that may be allocated to a PTask: `broadcast - 4`, below the reserved
    /// proxy, daemon and host alias. Every consumer derives the end of the lease run from here.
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

/// One switch the plan serves: the subnet its boxes lease addresses on and the slice of the
/// reserved local range its published boxes come from.
///
/// A switch's loopback slice is a function of the switch, so two switches never publish from the
/// same addresses.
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

/// The default address plan an un-enrolled host self-allocates from: the CGNAT [`DEFAULT_SUBNET`]
/// for box leases, and one [`SWITCH_SLICE_PREFIX`] slice of [`RESERVED_LOCAL_RANGE`] per switch for
/// published addresses.
///
/// Switch *i* holds slice *i*, so two gvproxies on one host never share a loopback slice. The plan
/// serves exactly [`switch_capacity`](Self::switch_capacity) switches. It does not arbitrate box
/// leases between switches: the `/24` a second daemon carves sits inside the host switch's default
/// subnet.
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
    /// The subnet the host switch serves box addresses on. Later switches carve `/24`s out of it.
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

    /// How many switches this plan serves on one host: one per slice of the reserved local range.
    ///
    /// `const` so a caller can size its own state from it at compile time.
    #[must_use]
    pub const fn switch_capacity(self) -> usize {
        1usize << (self.slice_prefix - self.reserved_local_range.1)
    }

    /// The switch a host self-allocates at `index`: the subnet it serves and the loopback slice it
    /// publishes at.
    ///
    /// Index `0` is the plan's default subnet itself, and each later index is the next `/24`
    /// carved out of it, paired with the next slice. `None` once the plan's switches are used up,
    /// because another slice of the same /24 would hand two gvproxies the same addresses.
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

    /// The slice a switch running on `subnet` publishes its boxes at, inverting
    /// [`switch_slice`](Self::switch_slice): the default subnet is slice `0`, and the `/24` at
    /// octet *o* is slice *o*.
    ///
    /// `None` for a subnet this plan does not serve, because a `mod`-count derivation would wrap
    /// around and hand two gvproxies the same addresses.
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
    /// Derives a stable, locally-administered unicast MAC for a switch IP from the QEMU OUI
    /// `52:54:00` and the low three octets of the address. The low three octets are unique within a
    /// `/16` or narrower subnet, so the MAC is collision-free.
    #[must_use]
    pub fn for_switch_ip(ip: Ipv4Addr) -> Self {
        let o = ip.octets();
        Self([0x52, 0x54, 0x00, o[1], o[2], o[3]])
    }
}

/// Renders the gvproxy `-config` YAML for the given subnet and static leases.
///
/// gvproxy reads the file only at spawn, so `dhcpStaticLeases` is a startup seed. `tcpMaxInFlight`
/// and `tcpConnectTimeout` need gvproxy v0.9.0 or later: an older switch ignores both keys and
/// keeps its fixed bound of 10 attempts.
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
    // A switch carved from the default block also maps the documented literal to the host's
    // loopback, beside its own alias.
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
    // The switch answers `host.min.internal` with the host alias from first boot, ahead of any
    // dynamic `min.internal.` registration. The dynamic `/services/dns/add` merge keeps this record
    // behind new ones.
    s.push_str("  dns:\n");
    s.push_str("    - name: \"min.internal.\"\n");
    s.push_str("      records:\n");
    s.push_str("        - name: \"host\"\n");
    s.push_str(&format!("          ip: \"{}\"\n", subnet.host_alias()));
    s.push_str("  dhcpStaticLeases:\n");
    if leases.is_empty() {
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

    #[test]
    fn box_loopback_interior_is_the_range_s_dot2_to_dot254() {
        assert_eq!(
            box_loopback_interior(),
            (Ipv4Addr::new(127, 0, 64, 2), Ipv4Addr::new(127, 0, 64, 254))
        );
    }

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
        assert!(yaml.contains("          ip: \"100.64.3.254\"\n"), "{yaml}");

        assert_eq!(DEFAULT_SUBNET.documented_host_literal(), None);
        let yaml = render_gvproxy_config(DEFAULT_SUBNET, &[]);
        assert_eq!(yaml.matches("\"100.64.255.254\": \"127.0.0.1\"").count(), 1);
        assert_eq!(yaml.matches("- \"100.64.255.254\"").count(), 1);

        let top = SwitchSubnet::new(Ipv4Addr::new(100, 64, 255, 0), 24).unwrap();
        assert_eq!(top.documented_host_literal(), None);
        let yaml = render_gvproxy_config(top, &[]);
        assert_eq!(yaml.matches("\"100.64.255.254\": \"127.0.0.1\"").count(), 1);

        let custom = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap();
        assert_eq!(custom.documented_host_literal(), None);
        assert!(!render_gvproxy_config(custom, &[]).contains("100.64.255.254"));
    }

    #[test]
    fn proxy_address_is_neither_virtual_ip_nor_translated() {
        let yaml = render_gvproxy_config(SwitchSubnet::default(), &[]);
        let net = SwitchSubnet::default();
        assert!(!yaml.contains(&format!("\"{}\"", net.box_egress_proxy_address())));
        assert!(!yaml.contains("100.64.255.252"));
        assert!(!yaml.contains("100.64.255.253"));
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
        let widest = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap();
        assert_eq!(widest.netmask(), Ipv4Addr::new(255, 0, 0, 0));
        let narrowest = SwitchSubnet::new(Ipv4Addr::new(10, 0, 0, 0), 29).unwrap();
        assert_eq!(narrowest.netmask(), Ipv4Addr::new(255, 255, 255, 248));
    }

    #[test]
    fn new_canonicalizes_host_bits_in_base() {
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
        assert_ne!(GVPROXY_FILE, "gvproxy");
        assert!(DEFAULT_GVPROXY_BIN.ends_with(GVPROXY_FILE));
    }

    // Miri's default isolation has no `mkdir`, and the resolver tests below create temp dirs.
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

    // The branches below call `resolve_installed` with temp paths, because the public resolver
    // probes the real /usr/bin and /usr/lib/minimal/bin.

    #[cfg_attr(miri, ignore)]
    #[test]
    fn falls_back_to_the_current_system_path() {
        let tmp = tempfile::tempdir().unwrap();
        let package = tmp.path().join("package-gvproxy-min");
        let system = tmp.path().join("gvproxy-min");
        let legacy = tmp.path().join("gvproxy");
        std::fs::write(&system, b"current").unwrap();
        std::fs::write(&legacy, b"legacy").unwrap();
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
        assert_eq!(resolve_installed(None, &package, &system, &legacy), legacy);
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn reports_the_current_system_path_when_neither_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let package = tmp.path().join("package-gvproxy-min");
        let system = tmp.path().join("gvproxy-min");
        let legacy = tmp.path().join("gvproxy");
        assert_eq!(resolve_installed(None, &package, &system, &legacy), system);
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn package_install_wins_over_the_operator_paths() {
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
        let plan = AddressPlan::default();
        assert_eq!(plan, DEFAULT_ADDRESS_PLAN);
        assert_eq!(plan.switch_subnet(), SwitchSubnet::default());
        assert_eq!(
            plan.reserved_local_range(),
            (Ipv4Addr::new(127, 0, 64, 0), 24)
        );
        assert_eq!(
            Ipv4Addr::from(plan.switch_subnet().first_ptask()),
            Ipv4Addr::new(100, 64, 0, 2)
        );
        let host = plan.switch_slice(0).unwrap();
        assert_eq!(host.subnet(), SwitchSubnet::default());
        assert_eq!(host.loopback().first(), Ipv4Addr::new(127, 0, 64, 0));
        assert_eq!(host.loopback().last(), Ipv4Addr::new(127, 0, 64, 31));
        assert!(host.loopback().contains(Ipv4Addr::new(127, 0, 64, 16)));
        assert_eq!(host.loopback().to_string(), "127.0.64.0-127.0.64.31");
        let second = plan.switch_slice(1).unwrap();
        assert_eq!(second.subnet().to_string(), "100.64.1.0/24");
        assert_eq!(second.loopback().first(), Ipv4Addr::new(127, 0, 64, 32));
        assert!(plan.switch_slice(plan.switch_capacity()).is_none());
    }

    #[test]
    fn loopback_slices_disjoint_per_switch() {
        let plan = AddressPlan::default();
        let n = plan.switch_capacity();
        assert_eq!(n, 8, "a /24 carved at /27 holds eight slices");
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
        let (net, prefix) = plan.reserved_local_range();
        let expected: Vec<u32> =
            (u32::from(net)..u32::from(net) + (1u32 << (32 - prefix))).collect();
        let mut held: Vec<u32> = Vec::with_capacity(expected.len());
        for i in 0..n {
            let slice = plan.switch_slice(i).unwrap().loopback();
            held.extend(u32::from(slice.first())..=u32::from(slice.last()));
        }
        assert_eq!(held, expected);
        for i in 0..n {
            let switch = plan.switch_slice(i).unwrap();
            assert_eq!(
                plan.loopback_slice_for_switch(switch.subnet()),
                Some(switch.loopback())
            );
        }
        let beyond = SwitchSubnet::new(Ipv4Addr::new(100, 64, n as u8, 0), 24).unwrap();
        assert_eq!(plan.loopback_slice_for_switch(beyond), None);
        // A /24 at octet 0 shares box addresses with the host switch's subnet.
        let inside_host = SwitchSubnet::new(Ipv4Addr::new(100, 64, 0, 0), 24).unwrap();
        assert_eq!(plan.loopback_slice_for_switch(inside_host), None);
        let foreign = SwitchSubnet::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap();
        assert_eq!(plan.loopback_slice_for_switch(foreign), None);
    }
}
