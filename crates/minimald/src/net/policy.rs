//! Ingress port forwards, runtime publish decisions, the publish-surface range probe and
//! DNS name registration, driven through gvproxy's control socket, and the rate-limited
//! policy-violation warnings.
//!
//! The forwarder API is reachable only on gvproxy's host-side control socket, not on
//! the in-PTask gateway IP, so the daemon drives ingress from its side.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio_vsock::VsockAddr;

use boxes::core::egress::{DynamicPortVerdict, IngressRules};
use boxes::{IngressPolicy, IpProto, PortMapping};

/// The request body of gvproxy's `POST /services/forwarder/expose`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ExposeRequest {
    /// Host-side listen address, `host:port` (e.g. `127.0.0.1:8080`).
    pub local: String,
    /// PTask-side destination, `ip:port`.
    pub remote: String,
    /// Transport protocol (`tcp` / `udp`).
    pub protocol: String,
}

/// The body of `POST /services/forwarder/unexpose`, naming the forward to drop.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UnexposeRequest {
    /// The host-side listen address the forward was exposed on.
    pub local: String,
    /// The transport protocol the forward was exposed with.
    pub protocol: String,
}

/// How minimald reaches gvproxy's control socket: a local unix socket, or the host's
/// socket over the per-host vsock shuttle.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ControlChannel {
    /// Local unix control socket.
    Unix(std::path::PathBuf),
    /// Host gvproxy over vsock: `cid` is the host (2), `port` the shuttle port bridged to the
    /// control socket.
    Vsock { cid: u32, port: u32 },
}

/// A decision record goes to the VM host daemon over the box's audit route, or
/// over this channel's VM host door when no route names the box.
impl crate::audit::HostReporter for ControlChannel {
    fn report(record: &crate::audit::DecisionRecord, host: &crate::audit::HostReportKey<Self>) {
        super::listeners::report_expose_decision(record, host.box_id, host.control.as_ref());
    }
}

impl ControlChannel {
    /// Whether the host, not this daemon, unbinds a declared port's forward. True on a
    /// VM-backed host (the vsock channel), where the host's egress gate refuses any
    /// withdrawal of a declared port and unbinds the forwards itself when the box's row
    /// is withdrawn.
    #[must_use]
    pub fn host_unbinds_declared_forwards(&self) -> bool {
        #[cfg(test)]
        if let Self::Unix(sock) = self
            && VM_HOST_GATE_SEAM
                .lock()
                .expect("the vm host gate seam lock poisoned")
                .contains(sock)
        {
            return true;
        }
        matches!(self, Self::Vsock { .. })
    }
}

/// Unix control sockets a test serves as a VM host's gated forwarder.
#[cfg(test)]
static VM_HOST_GATE_SEAM: std::sync::LazyLock<Mutex<HashSet<std::path::PathBuf>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashSet::new()));

#[cfg(test)]
pub(crate) fn seed_vm_host_gate_for_tests(control_socket: &std::path::Path) {
    VM_HOST_GATE_SEAM
        .lock()
        .expect("the vm host gate seam lock poisoned")
        .insert(control_socket.to_path_buf());
}

#[cfg(test)]
pub(crate) fn clear_vm_host_gate_for_tests(control_socket: &std::path::Path) {
    VM_HOST_GATE_SEAM
        .lock()
        .expect("the vm host gate seam lock poisoned")
        .remove(control_socket);
}

fn protocol_str(proto: IpProto) -> &'static str {
    match proto {
        IpProto::Tcp => "tcp",
        IpProto::Udp => "udp",
        // The forwarder exposes only TCP and UDP, and `Record::validate_policy` rejects any
        // other protocol first. `IpProto` is `#[non_exhaustive]`, so the fallback arm stays:
        // it asserts in debug builds and falls back to TCP otherwise.
        _ => {
            debug_assert!(
                false,
                "protocol_str reached its fallback with {proto:?}; validate_policy \
                 must reject every non-TCP/UDP ingress protocol before apply_ingress"
            );
            "tcp"
        }
    }
}

/// Builds the [`ExposeRequest`] forwarding `mapping`'s external port at `published`
/// to `ptask_ip:internal_port`.
///
/// The forward binds host loopback only, at the box's own address, so two boxes can
/// name the same port. Boxes that share an address collide on a shared port, and the
/// registry's publish reports that. The port number is never remapped.
#[must_use]
pub fn expose_request(
    mapping: &PortMapping,
    published: Ipv4Addr,
    ptask_ip: Ipv4Addr,
) -> ExposeRequest {
    ExposeRequest {
        local: format!("{published}:{}", mapping.external_port),
        remote: format!("{ptask_ip}:{}", mapping.internal_port),
        protocol: protocol_str(mapping.proto).to_string(),
    }
}

/// A forward exposed on the switch, kept so [`remove_ingress`] can tear it down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposedMapping {
    local: String,
    protocol: String,
}

impl ExposedMapping {
    /// The `host:port` the forward is bound on, spelled as its expose request named it.
    #[must_use]
    pub fn local(&self) -> &str {
        &self.local
    }

    /// [`Self::local`] split into host and port. `None` when `local` is not a `host:port`
    /// pair with a numeric port.
    #[must_use]
    pub fn host_port(&self) -> Option<(&str, u16)> {
        let (host, port) = self.local.rsplit_once(':')?;
        Some((host, port.parse().ok()?))
    }
}

/// A declared port's forwarder, owned by the daemon, with the box gate that
/// [`revoke`](Self::revoke) drives when the box has one. `revoke` refuses the port at
/// the relay's ingress legs, terminates the gate's connections, then unexposes. The
/// switch's unexpose closes the forward's listener and the connections it accepted,
/// and leaves a sibling forward to the same internal port alone.
#[derive(Clone)]
pub struct PortForwarder {
    mapping: ExposedMapping,
    internal_port: u16,
    gate: Option<Arc<super::switch::BoxGate>>,
    /// Set once an unbind has succeeded, so a failed revoke stays retryable. Shared by
    /// every clone.
    revoked: Arc<AtomicBool>,
    /// The forward's port held as one of Minimal's own listeners while it binds at
    /// `127.0.0.1`, so no `[host-exposures]` entry can open a published box port to
    /// another box. Shared by every clone.
    listener_hold: Arc<Mutex<Option<super::switch::MinimalListenerHold>>>,
}

impl PortForwarder {
    fn bound(
        mapping: ExposedMapping,
        internal_port: u16,
        gate: Option<Arc<super::switch::BoxGate>>,
    ) -> Self {
        let listener_hold = loopback_listener_hold(&mapping);
        Self {
            mapping,
            internal_port,
            gate,
            revoked: Arc::new(AtomicBool::new(false)),
            listener_hold: Arc::new(Mutex::new(listener_hold)),
        }
    }

    /// Carries `gate`, so a revocation ends the connections of a forward bound before the box had
    /// one.
    #[must_use]
    pub(crate) fn with_gate(mut self, gate: Option<Arc<super::switch::BoxGate>>) -> Self {
        self.gate = gate;
        self
    }

    fn mark_unbound(&self) {
        self.revoked.store(true, Ordering::Release);
        self.release_listener_hold();
    }

    fn release_listener_hold(&self) {
        let released = self
            .listener_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(released);
    }

    /// The `host:port` the forward is bound on.
    #[must_use]
    pub fn local(&self) -> &str {
        self.mapping.local()
    }

    /// [`Self::local`] split into host and port.
    #[must_use]
    pub fn host_port(&self) -> Option<(&str, u16)> {
        self.mapping.host_port()
    }

    /// Whether this is the forward `mapping` declares at `published`: the same listener
    /// and protocol. TCP and UDP on one port are two forwards.
    #[must_use]
    pub fn is_forward_of(&self, published: Ipv4Addr, mapping: &PortMapping) -> bool {
        self.mapping.protocol == protocol_str(mapping.proto)
            && self.mapping.local == format!("{published}:{}", mapping.external_port)
    }

    /// The internal port the forward delivers to.
    #[must_use]
    pub fn internal_port(&self) -> u16 {
        self.internal_port
    }

    /// Whether an unbind already succeeded, so no forward stands at `local`.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// Unbinds the forwarder: the gate refuses its port and terminates its connections,
    /// then the switch unexposes the forward. The gate goes first, so no new connection
    /// arrives for a listener that is already gone.
    ///
    /// `keep_admitted` names the internal ports another live forwarder still forwards to.
    /// The gate refuses by internal port alone, so a revocation of such a port skips the
    /// gate's termination rather than end the sibling's connections. The unexpose still
    /// ends this forward's own connections.
    ///
    /// # Errors
    ///
    /// The unexpose error, after the termination has run.
    pub async fn revoke(
        &self,
        control: &ControlChannel,
        keep_admitted: &HashSet<u16>,
    ) -> io::Result<()> {
        let (host, external_port) = self.host_port().unwrap_or(("", 0));
        if let Some(gate) = &self.gate {
            if keep_admitted.contains(&self.internal_port) {
                // A live sibling forwarder maps another external port to this internal port, and
                // the gate cannot tell the two apart, so terminating here would end its
                // connections.
                tracing::info!(
                    host,
                    port = external_port,
                    internal_port = self.internal_port(),
                    reason = "internal port still served by another forwarder",
                    "unbinding ingress forwarder"
                );
            } else {
                let terminated = gate.revoke_port(self.internal_port());
                tracing::info!(
                    host,
                    port = external_port,
                    internal_port = self.internal_port(),
                    terminated,
                    reason = "ingress revoked",
                    "unbinding ingress forwarder"
                );
            }
        }
        let req = UnexposeRequest {
            local: self.mapping.local.clone(),
            protocol: self.mapping.protocol.clone(),
        };
        match unexpose_closing(control, &req).await {
            Ok(closed) => {
                tracing::info!(
                    host,
                    port = external_port,
                    closed_connections = %closed,
                    reason = "ingress revoked",
                    "unbound ingress forwarder"
                );
                // Marked only once the switch dropped the forward, so a failed unbind stays
                // retryable.
                self.mark_unbound();
                Ok(())
            }
            Err(e) => {
                tracing::warn!(
                    host,
                    port = external_port,
                    error = %e,
                    reason = "ingress revoked",
                    "unbinding ingress forwarder failed"
                );
                Err(e)
            }
        }
    }

    /// Unbinds the forward a move of the box's publish left at the old address. The gate
    /// keeps admitting the port, because the forward at the new address serves it.
    ///
    /// # Errors
    ///
    /// Returns the I/O error from the failing `unexpose` call.
    pub async fn unbind_moved(&self, control: &ControlChannel) -> io::Result<()> {
        if self.is_revoked() {
            return Ok(());
        }
        let closed = unexpose_mapping(control, &self.mapping).await?;
        self.mark_unbound();
        let (host, port) = self.mapping.host_port().unwrap_or(("", 0));
        tracing::info!(
            host,
            port,
            protocol = %self.mapping.protocol,
            closed_connections = %closed,
            "unbound the forward a move of the box's publish left at the old address"
        );
        Ok(())
    }
}

/// The registry hold for a forward bound at `127.0.0.1`, where the native host alias
/// lands. A forward at another address holds nothing.
fn loopback_listener_hold(mapping: &ExposedMapping) -> Option<super::switch::MinimalListenerHold> {
    use super::switch::{MinimalListener, MinimalListeners, PUBLISHED_BOX_PORT_LISTENER};
    let (host, port) = mapping.host_port()?;
    if host.parse() != Ok(Ipv4Addr::LOCALHOST) {
        return None;
    }
    let protocol = match mapping.protocol.as_str() {
        "tcp" => Some(6),
        "udp" => Some(17),
        _ => None,
    };
    Some(MinimalListeners::daemon().hold_while(MinimalListener {
        port,
        protocol,
        name: PUBLISHED_BOX_PORT_LISTENER,
    }))
}

/// Exposes every static port mapping in `ingress` at `published`, forwarding to
/// `ptask_ip`, and returns one [`PortForwarder`] per bound forward. The dynamic range
/// is not applied here.
///
/// `gate` is carried into every forwarder so a revocation can end its connections.
/// It is `None` when the box has no relay.
///
/// `yielded` lists the ports another box holds at a shared address. Each is skipped
/// with one warn line and the box's other forwards bind.
///
/// A host port another process holds fails like any refused bind. The error has kind
/// [`io::ErrorKind::AddrInUse`] and carries a [`minimald_rpc::PortInUseRefusal`] naming
/// the port and its holder, which is always the host here.
///
/// On the first failure the forwards already bound are rolled back, one warn line
/// names the failed port and the reason, and the error is returned.
///
/// # Errors
///
/// Returns the I/O error from the first failing `expose` call (after rollback).
pub async fn apply_ingress(
    control: &ControlChannel,
    published: Ipv4Addr,
    ptask_ip: Ipv4Addr,
    ingress: &IngressPolicy,
    gate: Option<&Arc<super::switch::BoxGate>>,
    yielded: &[super::dns::SharedPortCollision],
) -> io::Result<Vec<PortForwarder>> {
    apply_ingress_naming_holders(
        control,
        published,
        ptask_ip,
        ingress,
        gate,
        yielded,
        &|_| minimald_rpc::PortHolder::Host,
    )
    .await
}

/// [`apply_ingress`], with `holder_of` naming what holds a taken port.
///
/// # Errors
///
/// As [`apply_ingress`].
pub async fn apply_ingress_naming_holders(
    control: &ControlChannel,
    published: Ipv4Addr,
    ptask_ip: Ipv4Addr,
    ingress: &IngressPolicy,
    gate: Option<&Arc<super::switch::BoxGate>>,
    yielded: &[super::dns::SharedPortCollision],
    holder_of: &(dyn Fn(u16) -> minimald_rpc::PortHolder + Sync),
) -> io::Result<Vec<PortForwarder>> {
    apply_declared(
        control,
        control.host_unbinds_declared_forwards(),
        published,
        ptask_ip,
        ingress,
        gate,
        yielded,
        holder_of,
    )
    .await
}

/// Binds the declared forwards of a box at finalize, before its record goes `Active`,
/// toward `switch_address`. A held port fails with the typed refusal and a failure
/// rolls back as [`apply_ingress`] does.
///
/// On a VM-backed host `switch_address` is the address the VM host handed the box and
/// the forwards stay on the host. The first attach posts the same exposes, the host's
/// switch answers that the listener is already bound, and the attach takes that as
/// bound. The host unbinds the forwards when it withdraws the box's row.
///
/// On a native host `switch_address` is the lease drawn at activation. The caller
/// keeps the returned forwarders. The first attach takes the same lease, adopts them
/// and binds nothing again, and the box's stop unbinds any that no attach adopted.
///
/// # Errors
///
/// As [`apply_ingress`].
pub async fn bind_declared_at_publish(
    control: &ControlChannel,
    published: Ipv4Addr,
    switch_address: Ipv4Addr,
    ingress: &IngressPolicy,
    yielded: &[super::dns::SharedPortCollision],
    holder_of: &(dyn Fn(u16) -> minimald_rpc::PortHolder + Sync),
) -> io::Result<Vec<PortForwarder>> {
    bind_declared_on(
        control,
        control.host_unbinds_declared_forwards(),
        published,
        switch_address,
        ingress,
        yielded,
        holder_of,
    )
    .await
}

/// [`bind_declared_at_publish`], with `host_holds_listeners` given by the caller.
async fn bind_declared_on(
    control: &ControlChannel,
    host_holds_listeners: bool,
    published: Ipv4Addr,
    switch_address: Ipv4Addr,
    ingress: &IngressPolicy,
    yielded: &[super::dns::SharedPortCollision],
    holder_of: &(dyn Fn(u16) -> minimald_rpc::PortHolder + Sync),
) -> io::Result<Vec<PortForwarder>> {
    apply_declared(
        control,
        host_holds_listeners,
        published,
        switch_address,
        ingress,
        None,
        yielded,
        holder_of,
    )
    .await
}

/// [`apply_ingress_naming_holders`], with `host_holds_listeners` given by the caller.
/// Behind a VM host's gate, a listener the switch already holds is the box's own
/// forward or a publish the host keeps for it ([`HandedBind::HeldByHost`]), so the
/// forward is tracked as bound.
#[expect(
    clippy::too_many_arguments,
    reason = "the public wrappers above fix the flag; a struct would be single-use ceremony"
)]
async fn apply_declared(
    control: &ControlChannel,
    host_holds_listeners: bool,
    published: Ipv4Addr,
    ptask_ip: Ipv4Addr,
    ingress: &IngressPolicy,
    gate: Option<&Arc<super::switch::BoxGate>>,
    yielded: &[super::dns::SharedPortCollision],
    holder_of: &(dyn Fn(u16) -> minimald_rpc::PortHolder + Sync),
) -> io::Result<Vec<PortForwarder>> {
    let mut bound: Vec<PortForwarder> = Vec::with_capacity(ingress.port_mappings.len());
    for mapping in &ingress.port_mappings {
        if let Some(collision) = yielded
            .iter()
            .find(|collision| collision.port == mapping.external_port)
        {
            tracing::warn!(
                port = mapping.external_port,
                address = %published,
                other = %collision.other,
                action = "shared-address-port-collision",
                "declared ingress port not bound: another box at the shared \
                 address holds it"
            );
            continue;
        }
        let req = expose_request(mapping, published, ptask_ip);
        let answer = match post_json(control, "/services/forwarder/expose", &req).await {
            Err(e) if host_holds_listeners && is_already_running(&e) => {
                tracing::debug!(
                    port = mapping.external_port,
                    local = %req.local,
                    "the host already holds this declared forward for the box"
                );
                Ok(())
            }
            answer => answer,
        };
        match answer {
            Ok(()) => bound.push(PortForwarder::bound(
                ExposedMapping {
                    local: req.local,
                    protocol: req.protocol,
                },
                mapping.internal_port,
                gate.cloned(),
            )),
            Err(e) => {
                tracing::warn!(
                    port = mapping.external_port,
                    local = %req.local,
                    error = %e,
                    "binding declared ingress port failed"
                );
                // Roll back so a half-applied policy leaves no forwards on the shared switch.
                release_declared(control, host_holds_listeners, &bound).await;
                // A taken host port is a surfaced error, so a box never publishes a name while one
                // of its declared ports is missing.
                if is_address_in_use(&e) {
                    return Err(address_in_use_error(minimald_rpc::PortInUseRefusal {
                        port: mapping.external_port,
                        box_port: mapping.internal_port,
                        holder: holder_of(mapping.external_port),
                    }));
                }
                return Err(e);
            }
        }
    }
    Ok(bound)
}

/// The OS's text for a bind onto a held port, as it arrives inside the forwarder's refusal.
const ADDRESS_IN_USE_BODY: &str = "address already in use";

/// Whether `error` is the forwarder refusing an `expose` because the host port is in
/// use. It matches the OS's message, not the forwarder's wording around it.
fn is_address_in_use(error: &io::Error) -> bool {
    let said = error.to_string();
    said.contains("returned HTTP 500") && said.contains(ADDRESS_IN_USE_BODY)
}

/// The declared TCP host ports of `ingress` that another process holds at `published`,
/// found by a short-lived bind of each in this daemon's network namespace.
///
/// When the host unbinds the declared forwards the forwarder binds on the host OS, so
/// a bind here would test the wrong ports and the probe reports nothing. A port in
/// `yielded` is skipped. A bind that fails for a reason other than `EADDRINUSE`
/// reports nothing. Call this only when the box's forwards are not bound, or it finds
/// the box's own forwards.
#[must_use]
pub fn host_ports_in_use(
    control: &ControlChannel,
    published: Ipv4Addr,
    ingress: &IngressPolicy,
    yielded: &[u16],
) -> Vec<u16> {
    if control.host_unbinds_declared_forwards() {
        return Vec::new();
    }
    ingress
        .port_mappings
        .iter()
        .filter(|mapping| mapping.proto == boxes::IpProto::Tcp)
        .map(|mapping| mapping.external_port)
        .filter(|port| !yielded.contains(port))
        .filter(|&port| port_held_at(published, port))
        .collect()
}

/// How many binds [`port_held_at`] makes before it reports the port held.
const PORT_HELD_BINDS: u32 = 3;
const _: () = assert!(PORT_HELD_BINDS > 1, "one failed bind is not enough");

const PORT_HELD_RETRY: Duration = Duration::from_millis(20);

/// Whether another process holds `port` at `address`: every one of [`PORT_HELD_BINDS`]
/// binds fails with `EADDRINUSE`. One failed bind is not enough, because a parallel
/// probe of the same port holds it for the moment of its own bind. Any other outcome
/// ends the probe at once.
fn port_held_at(address: Ipv4Addr, port: u16) -> bool {
    port_held_by(|| std::net::TcpListener::bind((address, port)).map(drop))
}

fn port_held_by(mut bind: impl FnMut() -> io::Result<()>) -> bool {
    for attempt in 1..=PORT_HELD_BINDS {
        match bind() {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                if attempt < PORT_HELD_BINDS {
                    std::thread::sleep(PORT_HELD_RETRY);
                }
            }
            _ => return false,
        }
    }
    true
}

/// Builds the `AddrInUse` error carrying `refusal`, which [`port_in_use_refusal`]
/// reads back.
pub fn address_in_use_error(refusal: minimald_rpc::PortInUseRefusal) -> io::Error {
    io::Error::new(io::ErrorKind::AddrInUse, refusal)
}

/// The typed refusal inside `error`, whether [`address_in_use_error`] built it or the
/// text of a wrapping error carries it.
#[must_use]
pub fn port_in_use_refusal(error: &io::Error) -> Option<minimald_rpc::PortInUseRefusal> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<minimald_rpc::PortInUseRefusal>())
        .cloned()
        .or_else(|| minimald_rpc::PortInUseRefusal::find_in(&error.to_string()))
}

/// What holds `port` at `address`: the box whose publish stands there in the hostname
/// registry, else the host. A holder named `own_name` is the asking box and does not
/// count.
#[must_use]
pub fn port_holder(
    registry: &std::sync::RwLock<super::dns::HostnameRegistry>,
    own_name: &str,
    address: Ipv4Addr,
    port: u16,
) -> minimald_rpc::PortHolder {
    registry
        .read()
        .expect("hostname registry lock poisoned")
        .own_port_holder(address, port)
        .map(|(_, name)| name)
        .filter(|name| name != own_name)
        .map_or(
            minimald_rpc::PortHolder::Host,
            minimald_rpc::PortHolder::Box,
        )
}

/// The body of the forwarder's HTTP 500 for an expose of a listener that is already
/// bound. A VM host's egress gate gives the same answer for a publish whose listener
/// another box's row still holds.
const ALREADY_RUNNING_BODY: &str = "proxy already running";

fn is_already_running(error: &io::Error) -> bool {
    let said = error.to_string();
    said.contains("returned HTTP 500") && said.contains(ALREADY_RUNNING_BODY)
}

/// What binding a shared-address port's forward at its hand-over came to.
pub enum HandedBind {
    Bound(PortForwarder),
    /// On a VM-backed host the listener is still held by the row of the box that gave the
    /// port up. The host binds this publish when that row is withdrawn.
    HeldByHost(PortForwarder),
}

/// Binds one declared mapping's forward for a box that took its port over while
/// running. Nothing else of its ingress is touched, so a failure rolls nothing back.
///
/// On a VM-backed host an answer that the listener is already bound is the egress gate
/// holding the publish behind the old holder's row: [`HandedBind::HeldByHost`]. On a
/// native host the same answer is an error.
///
/// # Errors
///
/// Returns the I/O error from the failing `expose` call.
pub async fn bind_handed_port(
    control: &ControlChannel,
    published: Ipv4Addr,
    ptask_ip: Ipv4Addr,
    mapping: &PortMapping,
    gate: Option<&Arc<super::switch::BoxGate>>,
) -> io::Result<HandedBind> {
    let req = expose_request(mapping, published, ptask_ip);
    let answer = post_json(control, "/services/forwarder/expose", &req).await;
    let forwarder = PortForwarder::bound(
        ExposedMapping {
            local: req.local,
            protocol: req.protocol,
        },
        mapping.internal_port,
        gate.cloned(),
    );
    handed_bind(control.host_unbinds_declared_forwards(), answer, forwarder)
}

fn handed_bind(
    host_holds_listeners: bool,
    answer: io::Result<()>,
    forwarder: PortForwarder,
) -> io::Result<HandedBind> {
    match answer {
        Ok(()) => Ok(HandedBind::Bound(forwarder)),
        Err(error) if host_holds_listeners && is_already_running(&error) => {
            Ok(HandedBind::HeldByHost(forwarder))
        }
        Err(error) => Err(error),
    }
}

/// Unexposes every forward in `bound`. Best-effort: a failed unexpose is logged and
/// the rest still run, since teardown has no caller left to propagate to. A forward a
/// revocation already unbound is skipped.
pub async fn remove_ingress(control: &ControlChannel, bound: &[PortForwarder]) {
    for forwarder in bound {
        if forwarder.is_revoked() {
            continue;
        }
        let (host, external_port) = forwarder.host_port().unwrap_or(("", 0));
        let req = UnexposeRequest {
            local: forwarder.mapping.local.clone(),
            protocol: forwarder.mapping.protocol.clone(),
        };
        match unexpose_closing(control, &req).await {
            Ok(closed) => {
                forwarder.release_listener_hold();
                tracing::info!(
                    host,
                    port = external_port,
                    closed_connections = %closed,
                    reason = "box stopped",
                    "unbound ingress forwarder"
                );
            }
            Err(e) => {
                tracing::warn!(
                    local = %forwarder.local(),
                    error = %e,
                    "removing ingress port mapping from switch on PTask exit"
                );
            }
        }
    }
}

/// Unbinds one forward and returns the switch's error, so a caller can keep tracking a
/// forward the switch still holds and retry later. A revoked forward is already down.
pub async fn unexpose_forwarder(
    control: &ControlChannel,
    forwarder: &PortForwarder,
) -> io::Result<()> {
    if forwarder.is_revoked() {
        return Ok(());
    }
    let closed = unexpose_mapping(control, &forwarder.mapping).await?;
    forwarder.release_listener_hold();
    // Callers say why they unbind in their own line, so this one claims no withdrawal.
    let (host, port) = forwarder.mapping.host_port().unwrap_or(("", 0));
    tracing::info!(
        host,
        port,
        protocol = %forwarder.mapping.protocol,
        closed_connections = %closed,
        "unbound a port's forward on the switch"
    );
    Ok(())
}

/// Ends the declared forwards in `bound` when their box stops or a partial apply rolls
/// back. On a native host the daemon asks the switch through [`remove_ingress`]. On a
/// VM-backed host it asks nothing, because the egress gate drops any withdrawal of a
/// declared port unanswered. The host unbinds the forwards when it withdraws the box's
/// row, and each forward still gets one info line.
pub async fn release_declared_ingress(control: &ControlChannel, bound: &[PortForwarder]) {
    release_declared(control, control.host_unbinds_declared_forwards(), bound).await;
}

async fn release_declared(control: &ControlChannel, host_unbinds: bool, bound: &[PortForwarder]) {
    if !host_unbinds {
        remove_ingress(control, bound).await;
        return;
    }
    for forwarder in bound.iter().filter(|forwarder| !forwarder.is_revoked()) {
        let (host, external_port) = forwarder.host_port().unwrap_or(("", 0));
        tracing::info!(
            host,
            port = external_port,
            reason = "box stopped",
            "left the declared ingress forwarder for the host to unbind"
        );
    }
}

/// Exposes one port a process in the box listens on, published at `published` at the
/// same port number on both sides. Returns the [`ExposedMapping`] for
/// [`unexpose_mapping`] when the listener closes.
///
/// Unlike [`apply_ingress`], these forwards come and go with processes in the box, one
/// at a time, and bind only after the shared verdict permitted the port. The forward
/// binds before the caller admits the port at the box's gate, so the gate never admits
/// a port nothing answers.
///
/// # Errors
///
/// The expose error. The caller keeps the port unadmitted, says the failure once per
/// streak, and retries on the port's backoff.
pub async fn expose_mapping(
    control: &ControlChannel,
    published: Ipv4Addr,
    ptask_ip: Ipv4Addr,
    port: u16,
) -> io::Result<ExposedMapping> {
    let mapping = PortMapping {
        external_port: port,
        internal_port: port,
        proto: IpProto::Tcp,
    };
    let req = expose_request(&mapping, published, ptask_ip);
    post_json(control, "/services/forwarder/expose", &req)
        .await
        .map(|()| ExposedMapping {
            local: req.local,
            protocol: req.protocol,
        })
}

/// How many accepted connections the switch closed when it unexposed a forward, from
/// the `closed` field of its reply. `None` when the reply carries no count, as with an
/// unpatched switch, so the log says unknown rather than zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosedConnections(pub Option<u64>);

impl ClosedConnections {
    fn from_reply(body: &[u8]) -> Self {
        #[derive(serde::Deserialize)]
        struct Reply {
            closed: Option<u64>,
        }
        let text = String::from_utf8_lossy(body);
        let text = text.trim();
        if text.is_empty() {
            return Self(None);
        }
        Self(
            serde_json_lenient::from_str::<Reply>(text)
                .ok()
                .and_then(|reply| reply.closed),
        )
    }
}

impl fmt::Display for ClosedConnections {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(n) => write!(f, "{n}"),
            None => f.write_str("unknown"),
        }
    }
}

/// Unexposes the forward at `req.local`. The switch closes its listener and then every
/// connection it accepted. A forward at another `local` to the same in-box port keeps
/// its own connections.
async fn unexpose_closing(
    control: &ControlChannel,
    req: &UnexposeRequest,
) -> io::Result<ClosedConnections> {
    post_json_reply_within(
        control,
        "/services/forwarder/unexpose",
        req,
        GVPROXY_CONTROL_TIMEOUT,
    )
    .await
    .map(|body| ClosedConnections::from_reply(&body))
}

/// Unexposes one mapping [`expose_mapping`] bound and returns the count of connections
/// the switch closed. It logs nothing, because each caller logs its own line with the
/// count, and only [`log_withdrawal`] says a port was withdrawn.
///
/// The caller refuses the port at the box's gate first, as [`PortForwarder::revoke`]
/// does, so no new connection arrives for a listener that is already gone. A declared
/// port's forward never comes down here, because a withdrawal applies only to the
/// runtime-published set.
///
/// # Errors
///
/// The unexpose error. A forward that fails to come down still stands at its `local`,
/// so the caller keeps it in its published set and retries rather than leave it
/// standing unowned.
pub async fn unexpose_mapping(
    control: &ControlChannel,
    mapping: &ExposedMapping,
) -> io::Result<ClosedConnections> {
    let req = UnexposeRequest {
        local: mapping.local.clone(),
        protocol: mapping.protocol.clone(),
    };
    unexpose_closing(control, &req).await
}

/// Logs one line for a withdrawn port whose listener closed. It claims closed
/// connections only when the switch reported a count.
pub fn log_withdrawal(mapping: &ExposedMapping, closed: ClosedConnections) {
    let (host, port) = mapping.host_port().unwrap_or(("", 0));
    if closed.0.is_some() {
        tracing::info!(
            host,
            port,
            protocol = %mapping.protocol,
            closed_connections = %closed,
            "withdrew a published port, and the switch closed the connections it accepted"
        );
    } else {
        tracing::info!(
            host,
            port,
            protocol = %mapping.protocol,
            closed_connections = %closed,
            "withdrew a published port, and the switch did not report how many \
             accepted connections it closed"
        );
    }
}

/// Why a runtime port-publish request was refused before the switch was asked anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposeRefusal {
    /// `dynamic_ingress` is unset or `deny`.
    DeniedByPolicy,
    /// `dynamic_ingress` is `ask` with nobody attached to answer, so the request fails closed.
    AskNeedsAnswer,
    /// `dynamic_ingress` is `ask` and the attached human answered no or cancelled.
    DeniedByHuman,
    /// `dynamic_ingress` is `ask` and the VM host's attached client had no terminal to show the
    /// dialog.
    AskNoTerminal,
    /// `dynamic_ingress` allows, but the box declares no `dynamic_allowed_range`.
    NoDynamicRange,
    /// The requested port lies outside the declared `dynamic_allowed_range`.
    OutOfRange { requested: u16, range: (u16, u16) },
    /// The box has no address the hostname registry published for it, so there is nowhere to bind.
    NoPublishedAddress,
    /// The box has a published address but no running PTask attached to the switch, so
    /// there is nothing to forward to.
    NotAttached,
    /// No box is running behind the session, whose record still reads `active`. Starting the box
    /// fixes it.
    NotRunning,
    /// The port is already held by this box's reservation or publication, named by
    /// `owner`. While `pending` is true the hold is a reservation whose publish has not
    /// landed yet.
    AlreadyPublished {
        port: u16,
        owner: super::listeners::PublicationOwner,
        pending: bool,
    },
    /// The port is already published for this box by its own listening process, and is
    /// listed at `local`. The goal is met, so the in-box caller hears a plain message and
    /// exits 0. The publication stays the listener's and is withdrawn when the listener
    /// closes.
    ListenPublished { port: u16, local: SocketAddr },
    /// The box shares the host's network (`host_ip`), so the port already answers on the
    /// host. The goal is met, so the in-box caller hears a plain message and exits 0.
    /// `host_loopback` is true on a native host and false on a VM-backed one, where the
    /// loopback the box shares is the guest's.
    NeedsNoExposing { port: u16, host_loopback: bool },
}

impl ExposeRefusal {
    /// The line the in-box `min net expose` prints for this refusal: the verdict and,
    /// where one exists, a way forward naming the box and port. `network` matters because
    /// a `--network none` box has no dynamic ingress, so the host-side forward is offered
    /// instead of re-activating. `Display` is the verdict alone, which the log and audit
    /// record carry.
    #[must_use]
    pub fn for_caller(&self, box_name: &str, network: boxes::NetworkMode, port: u16) -> String {
        let forward = format!("min net forward {box_name} <local>:{port}");
        match self {
            Self::DeniedByPolicy => match network {
                boxes::NetworkMode::NoNet => format!(
                    "{self}: a --network none box has no address to publish at. Forward it \
                     from the host instead: {forward}"
                ),
                _ => format!(
                    "{self}. Re-activate with --network own_ip and --dynamic-ingress allow \
                     --dynamic-range <lo>-<hi> (or --dynamic-ingress ask) to allow it, or \
                     forward it from the host now: {forward}"
                ),
            },
            Self::DeniedByHuman => format!(
                "{self}: the person attached to this session answered no. Ask again, or \
                 forward it from the host: {forward}"
            ),
            Self::AskNoTerminal => format!(
                "{self}: no terminal was attached to answer. Attach one and retry, or \
                 forward it from the host: {forward}"
            ),
            Self::AskNeedsAnswer => format!(
                "{self}: attach a terminal (min session attach {box_name}) and retry, or \
                 have the host forward it ({forward})"
            ),
            Self::NeedsNoExposing {
                host_loopback: true,
                ..
            } => format!(
                "{self}, so it already answers at {box_name}.min.internal:{port} \
                 (and localhost:{port})"
            ),
            Self::NeedsNoExposing {
                host_loopback: false,
                ..
            } => format!("{self}, so it already answers at {box_name}.min.internal:{port}"),
            // The same words for allow and ask boxes: the range refused the port before any prompt.
            Self::OutOfRange { .. } => format!("{self}. Nothing was published."),
            Self::ListenPublished { .. } => {
                format!("{self}. It is unpublished when that process stops listening on it.")
            }
            _ => self.to_string(),
        }
    }
}

impl fmt::Display for ExposeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // One verdict for all three denies. The log and audit record pin these words, and
            // the caller's line tells them apart.
            Self::DeniedByPolicy | Self::DeniedByHuman | Self::AskNoTerminal => {
                write!(f, "dynamic ingress is denied for this box")
            }
            Self::AskNeedsAnswer => write!(
                f,
                "dynamic ingress is set to ask and nobody is attached to answer"
            ),
            Self::NoDynamicRange => write!(
                f,
                "this box has no --dynamic-range, so no port can be opened at runtime"
            ),
            Self::OutOfRange { requested, range } => write!(
                f,
                "port {requested} is outside this box's --dynamic-range {}-{}",
                range.0, range.1
            ),
            Self::NoPublishedAddress => write!(
                f,
                "this box was given no address on the host to open a port at"
            ),
            Self::NotAttached => write!(
                f,
                "this box's network is not connected, so no port can be opened on it; \
                 start the box and try again"
            ),
            Self::NotRunning => {
                write!(
                    f,
                    "this box is not running, so there is nothing to open a port on; \
                     start the box and try again"
                )
            }
            Self::AlreadyPublished {
                port,
                owner,
                pending,
            } => {
                let state = if *pending {
                    "is being published"
                } else {
                    "is published already"
                };
                write!(f, "port {port} {state} by this box ({})", owner.as_str())
            }
            Self::ListenPublished { port, local } => write!(
                f,
                "port {port} is published already at {local}, because a process in this box \
                 is listening on it"
            ),
            Self::NeedsNoExposing { port, .. } => write!(
                f,
                "port {port} needs no exposing: this box shares the host's network"
            ),
        }
    }
}

/// Why one runtime port-publish request ended without a publish, as the box's own `min net expose`
/// prints it.
#[derive(Debug)]
pub enum ExposeFailure {
    /// The `dynamic_ingress` decision refused the port, so the switch was asked nothing.
    Refused(ExposeRefusal),
    /// The switch refused the bind or never answered. Nothing was bound.
    Publish { port: u16, source: io::Error },
    /// The box's record could not be read, so its name, policy and addresses are unknown.
    /// Nothing was asked or bound. It is not `Publish`, so a caller that knows the box's
    /// name without the record can still say whose request this was in the log.
    RecordUnreadable { port: u16, source: io::Error },
    /// The session actor dropped the reply channel because the box is stopping or stopped.
    /// It is not `Publish`: the actor never reached the bind, and an `ENOTCONN` from a bind
    /// it did attempt stays `Publish`. Conflating them would log one request twice.
    ActorGone { port: u16 },
}

impl fmt::Display for ExposeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "{refusal}"),
            Self::Publish { port, source } => {
                write!(f, "publishing port {port} failed: {source}")
            }
            Self::RecordUnreadable { port, source } => {
                write!(
                    f,
                    "port {port} was not opened: the session's saved state could \
                     not be read: {source}"
                )
            }
            Self::ActorGone { port } => {
                write!(
                    f,
                    "port {port} was not opened: the box is stopping or stopped"
                )
            }
        }
    }
}

/// Decides one runtime port-publish request against the box's `dynamic_ingress`
/// setting. `ingress` is the declared ingress half, `None` the deny-all default.
/// Returns `Allow`, or the typed refusal saying why not.
///
/// [`IngressRules::dynamic_verdict`] derives the stance and range, shared with the
/// listen watcher so the two runtime ingress surfaces agree on a port. An `ask` box's
/// range is checked here too, so a port outside it is refused without a prompt.
pub fn dynamic_ingress_decision(
    ingress: Option<&IngressPolicy>,
    port: u16,
) -> Result<boxes::DynamicIngress, ExposeRefusal> {
    match IngressRules::from_policy(ingress).dynamic_verdict(port) {
        DynamicPortVerdict::Allow => Ok(boxes::DynamicIngress::Allow),
        DynamicPortVerdict::Deny => Err(ExposeRefusal::DeniedByPolicy),
        // An `ask` box refuses a port outside its range before any prompt, because no answer could
        // publish it.
        DynamicPortVerdict::Ask => match ingress.and_then(|i| i.dynamic_allowed_range) {
            Some(range) if port < range.0 || port > range.1 => Err(ExposeRefusal::OutOfRange {
                requested: port,
                range,
            }),
            _ => Err(ExposeRefusal::AskNeedsAnswer),
        },
        DynamicPortVerdict::NoRange => Err(ExposeRefusal::NoDynamicRange),
        DynamicPortVerdict::OutOfRange { range } => Err(ExposeRefusal::OutOfRange {
            requested: port,
            range,
        }),
    }
}

/// Publishes one port a process in the box asked for at runtime, at the same port
/// number on both sides, with the request shape of a declared mapping
/// ([`expose_request`]). The caller runs [`dynamic_ingress_decision`] first, so this is
/// the publish half only.
///
/// A failed request binds nothing, so unlike [`apply_ingress`] there is nothing to
/// roll back.
///
/// # Errors
///
/// Returns the I/O error from the failing `expose` call.
pub async fn expose_dynamic(
    control: &ControlChannel,
    published: Ipv4Addr,
    ptask_ip: Ipv4Addr,
    port: u16,
    proto: IpProto,
    gate: Option<&Arc<super::switch::BoxGate>>,
) -> io::Result<PortForwarder> {
    let req = ExposeRequest {
        local: format!("{published}:{port}"),
        remote: format!("{ptask_ip}:{port}"),
        protocol: protocol_str(proto).to_string(),
    };
    match post_json(control, "/services/forwarder/expose", &req).await {
        Ok(()) => Ok(PortForwarder::bound(
            ExposedMapping {
                local: req.local,
                protocol: req.protocol,
            },
            port,
            gate.cloned(),
        )),
        Err(e) => {
            tracing::warn!(
                port,
                local = %req.local,
                error = %e,
                "binding dynamic ingress port failed"
            );
            Err(e)
        }
    }
}

/// Probes the reserved local range through the forwarder: one [`ExposeRequest`] per
/// address, each released by its unexpose, classified as the local probe in
/// `switch::loopback` classifies its binds. Every address bound reads present, the
/// first refusal names the first missing alias, and anything that is not a bind (a
/// refused request, a stall, an unreachable channel) reads absent. The first failure's
/// kind tells them apart: `AddrNotAvailable` is a refusal the forwarder answered, any
/// other kind is a fault of the channel.
///
/// The forwarder binds an own-address box's declared ports. On a VM-backed host that is
/// the host's gvproxy, so the publish surface is the host's loopback, which the guest
/// cannot see. A Linux guest carries all of `127/8` whatever the host carries, so only
/// a bind through the forwarder measures it.
///
/// The probe accepts no connection, so its `remote` is a placeholder.
pub(crate) async fn probe_publish_surface(
    control: &ControlChannel,
) -> ::switch::loopback::RangeProbe {
    probe_publish_surface_within(control, RANGE_PROBE_BUDGET, RANGE_PROBE_REQUEST_BUDGET).await
}

/// [`probe_publish_surface`] with the budgets given: `budget` bounds the whole walk and `request`
/// one round.
async fn probe_publish_surface_within(
    control: &ControlChannel,
    budget: Duration,
    request: Duration,
) -> ::switch::loopback::RangeProbe {
    // One walk at a time in this process: two walks ask the same forwarder to bind the
    // same probe port, and an overlap would read the other's bind as a refusal. The wait
    // is outside the budget.
    let mut turn = RANGE_WALK_TURN.lock().await;
    // The addresses where an earlier walk on this channel may have left its probe forward
    // bound, through a failed unexpose or a budget cut between a round's expose and
    // unexpose. The forwarder answers `already running` for such a forward, so it would
    // read as a held address, and so as bound, on every later walk.
    let held = turn.entry(format!("{control:?}")).or_default();
    let mut probe = ::switch::loopback::RangeProbe::failed_to_run();
    let hosts: Vec<Ipv4Addr> = ::switch::loopback::range_hosts().collect();
    let walk = tokio::time::timeout(budget, async {
        for address in &hosts {
            probe.probed += 1;
            let expose = ExposeRequest {
                local: format!("{address}:{RANGE_PROBE_PORT}"),
                remote: ::switch::loopback::RANGE_PROBE_REMOTE.to_string(),
                protocol: "tcp".to_string(),
            };
            // Marked before the expose, so a budget cut in this round leaves the address marked for
            // the next walk.
            let leftover = !held.insert(*address);
            let mut answer =
                post_json_within(control, "/services/forwarder/expose", &expose, request).await;
            // The VM host's egress gate admits one probe round at a time and another is still
            // bound there: contention, not an answer about this address. Wait and ask again.
            // Contention that outlasts the budget ends the walk inconclusive, never absent.
            while answer
                .as_ref()
                .is_err_and(|error| error.kind() == io::ErrorKind::ResourceBusy)
            {
                tokio::time::sleep(RANGE_PROBE_CONTENTION_WAIT).await;
                answer =
                    post_json_within(control, "/services/forwarder/expose", &expose, request)
                        .await;
            }
            if leftover
                && answer
                    .as_ref()
                    .is_err_and(|error| error.kind() == io::ErrorKind::AddrInUse)
            {
                // The holder can be this walk's own earlier probe forward. Release it and ask
                // again, so the round reads the host. Only a probe round binds this port at a
                // marked address, so the release takes no box's forward.
                match release_range_probe(control, &expose.local, request).await {
                    Ok(()) => {
                        tracing::info!(
                            local = %expose.local,
                            "released a loopback range probe forward that an earlier walk left bound",
                        );
                        answer = post_json_within(
                            control,
                            "/services/forwarder/expose",
                            &expose,
                            request,
                        )
                        .await;
                    }
                    Err(error) => {
                        // The leftover stays, so this round cannot vouch for the address.
                        probe.first_failure.get_or_insert((*address, error.kind()));
                        tracing::warn!(
                            local = %expose.local,
                            error = %error,
                            "releasing a leftover loopback range probe forward failed, so the address does not count as bound",
                        );
                        continue;
                    }
                }
            }
            match answer {
                Ok(()) => {
                    probe.bound += 1;
                    match release_range_probe(control, &expose.local, request).await {
                        Ok(()) => {
                            held.remove(address);
                        }
                        Err(error) => {
                            // Best-effort: a probe round left bound holds one obscure port at one
                            // address, while stopping the walk would leave the range unread. The
                            // address stays marked, so the next walk releases it first.
                            tracing::warn!(
                                local = %expose.local,
                                error = %error,
                                "releasing the loopback range probe's forwarder bind failed",
                            );
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    // Something else holds the probe port here, a box's forward or a host_ip
                    // mirror. The bind reached the address, so it counts as bound. No unexpose
                    // runs, because it would tear down the holder's forward.
                    held.remove(address);
                    probe.bound += 1;
                    tracing::debug!(
                        local = %expose.local,
                        error = %error,
                        "the loopback range probe port is held at this address, so it counts as bound",
                    );
                }
                Err(error) => {
                    // A refusal the forwarder answered is recorded as `AddrNotAvailable`, as the
                    // local probe records a refused bind. Other errors keep their kind (timeout,
                    // missing socket, malformed reply), so a session-start walk can tell a channel
                    // fault from an answer about the range.
                    let refused = is_forwarder_refusal(&error);
                    if refused {
                        held.remove(address);
                    }
                    let kind = if refused {
                        io::ErrorKind::AddrNotAvailable
                    } else {
                        error.kind()
                    };
                    probe.first_failure.get_or_insert((*address, kind));
                    if error.kind() == io::ErrorKind::TimedOut {
                        // A control channel that does not answer says nothing about the host's
                        // loopback, so the walk stops rather than spend its budget re-asking. This
                        // round never bound, and one missing address is the whole range's answer.
                        break;
                    }
                }
            }
        }
    })
    .await;
    if walk.is_err() && probe.probed < hosts.len() {
        // The walk outran its budget mid-range, so it reads as a partial alias set, never
        // present. Widening `probed` to the whole range makes `present` demand every address
        // it never reached, and the address whose round expired is named as the first
        // failure.
        let stuck = hosts
            .get(probe.probed.saturating_sub(1))
            .copied()
            .or_else(|| hosts.first().copied())
            .expect("the reserved range's usable-host list is never empty");
        probe.probed = hosts.len();
        probe
            .first_failure
            .get_or_insert((stuck, io::ErrorKind::TimedOut));
    } else if walk.is_err()
        && let Some(last) = hosts.last()
    {
        // The budget expired inside the last round: the same overrun.
        probe
            .first_failure
            .get_or_insert((*last, io::ErrorKind::TimedOut));
    }
    probe
}

async fn release_range_probe(
    control: &ControlChannel,
    local: &str,
    request: Duration,
) -> io::Result<()> {
    let unexpose = UnexposeRequest {
        local: local.to_string(),
        protocol: "tcp".to_string(),
    };
    post_json_within(control, "/services/forwarder/unexpose", &unexpose, request).await
}

/// A gvproxy DNS zone-add body for `POST /services/dns/add`.
///
/// gvproxy merges on re-add with the newest first and resolves to the first match, so
/// re-registering a name with a new IP makes the newest win. That is how a rotated
/// lease is picked up with no remove verb.
#[derive(Debug, Serialize)]
struct DnsZone {
    name: String,
    records: Vec<DnsRecord>,
}

#[derive(Debug, Serialize)]
struct DnsRecord {
    name: String,
    ip: String,
}

/// Registers the box name `<box_name>`, and the deprecated three-label
/// `<box_name>.<host_id>`, in gvproxy's `min.internal.` DNS zone at the box's
/// current switch lease.
///
/// gvproxy's resolver is the switch gateway (`100.64.0.1`), which every own-IP
/// sandbox's `resolv.conf` already targets, so peers resolve the name with no new
/// resolver. The zone name carries the trailing dot gvproxy matches queries against,
/// and the record labels are lowercased because gvproxy matches labels
/// case-sensitively.
///
/// # Errors
///
/// Returns the I/O error from the gvproxy control request (non-2xx or transport).
pub async fn register_dns_name(
    control: &ControlChannel,
    host_id: &str,
    box_name: &str,
    lease_ip: Ipv4Addr,
) -> io::Result<()> {
    post_json(
        control,
        "/services/dns/add",
        &dns_add_body(host_id, box_name, lease_ip),
    )
    .await
}

/// Builds the `/services/dns/add` body: the box name and the deprecated three-label form, both at
/// the same lease.
fn dns_add_body(host_id: &str, box_name: &str, lease_ip: Ipv4Addr) -> DnsZone {
    DnsZone {
        name: format!("{}.", crate::net::dns::HOSTNAME_SUFFIX),
        records: vec![
            DnsRecord {
                name: box_name.to_ascii_lowercase(),
                ip: lease_ip.to_string(),
            },
            DnsRecord {
                name: format!("{box_name}.{host_id}").to_ascii_lowercase(),
                ip: lease_ip.to_string(),
            },
        ],
    }
}

/// `POST`s `body` as JSON to `path` on gvproxy's control socket over a fresh HTTP/1.1
/// keep-alive connection, succeeding on a 2xx status. The request has no
/// `Connection: close`, so the server never closes first, which the response needs to
/// survive the KVM vsock shuttle (see [`exchange`]).
pub(crate) async fn post_json<T: Serialize>(
    control: &ControlChannel,
    path: &str,
    body: &T,
) -> io::Result<()> {
    post_json_within(control, path, body, GVPROXY_CONTROL_TIMEOUT).await
}

/// [`post_json`] with the bound given: publish verbs run at [`GVPROXY_CONTROL_TIMEOUT`]
/// and the range probe at the tighter [`RANGE_PROBE_REQUEST_BUDGET`].
pub(crate) async fn post_json_within<T: Serialize>(
    control: &ControlChannel,
    path: &str,
    body: &T,
    timeout: Duration,
) -> io::Result<()> {
    post_json_reply_within(control, path, body, timeout)
        .await
        .map(drop)
}

/// [`post_json_within`] that returns the body of a 2xx reply, for a verb whose answer carries data.
async fn post_json_reply_within<T: Serialize>(
    control: &ControlChannel,
    path: &str,
    body: &T,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    let body = serde_json_lenient::to_vec(body).map_err(io::Error::other)?;
    let mut request = Vec::with_capacity(128 + body.len());
    // No `Connection: close`. On the KVM libkrun `add_vsock_port2(listen=false)` shuttle a
    // server-initiated close drops the response bytes still buffered, so the guest reads
    // EOF with 0 bytes and fails with "the control connection closed before any answer
    // came back" even though the forward was applied. With the connection held open the
    // response drains, and the guest reads `Content-Length` bytes and closes itself.
    request.extend_from_slice(format!("POST {path} HTTP/1.1\r\n").as_bytes());
    request.extend_from_slice(b"Host: localhost\r\n");
    request.extend_from_slice(b"Content-Type: application/json\r\n");
    request.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(&body);

    // Bound the whole exchange: a gvproxy that accepts the socket and then stalls must not
    // hang the launch or teardown path.
    let response = tokio::time::timeout(timeout, async {
        match control {
            ControlChannel::Unix(sock) => {
                exchange(UnixStream::connect(sock).await?, &request).await
            }
            ControlChannel::Vsock { cid, port } => {
                let stream = crate::cloexec_vsock::connect(VsockAddr::new(*cid, *port)).await?;
                exchange(stream, &request).await
            }
        }
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("gvproxy {path} control request timed out after {timeout:?}"),
        )
    })??;

    let status = parse_status_code(&response)?;
    if (200..300).contains(&status) {
        Ok(body_after_headers(&response).to_vec())
    } else {
        let said = String::from_utf8_lossy(body_after_headers(&response));
        // A refusal that says the listener is already held, by another host process or by a
        // forward this forwarder runs, is `AddrInUse`: the address exists, which a caller
        // reading the kind (the range walk) tells apart from a missing one.
        let kind = if status == 500
            && (said.contains(ADDRESS_IN_USE_BODY) || said.contains(ALREADY_RUNNING_BODY))
        {
            io::ErrorKind::AddrInUse
        } else if status == RANGE_PROBE_CONTENTION_STATUS {
            // The VM host's egress gate answers 409 while it holds another range probe round.
            // gvproxy never does, so it says nothing about the host's loopback and the walk waits
            // it out.
            io::ErrorKind::ResourceBusy
        } else {
            io::ErrorKind::Other
        };
        Err(io::Error::new(
            kind,
            ForwarderRefusal(format!("gvproxy {path} returned HTTP {status}: {said}")),
        ))
    }
}

/// The error for a non-2xx answer: the forwarder was reached and said no. The range
/// walk tells it from a channel fault, because only an answer is a fact about the
/// host's loopback.
#[derive(Debug)]
struct ForwarderRefusal(String);

impl std::fmt::Display for ForwarderRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ForwarderRefusal {}

fn is_forwarder_refusal(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<ForwarderRefusal>())
}

/// Writes `request` to a fresh control stream and reads the response framed by its
/// `Content-Length`, for both the unix and the vsock channel.
///
/// It must not read to EOF, because gvproxy keeps the connection open after responding
/// (see [`post_json`]) and the read would block until [`GVPROXY_CONTROL_TIMEOUT`]. The
/// caller drops the stream, closing from the guest side. The write side is not
/// `shutdown()` either, because that prompts a server close, and a server-initiated
/// close loses the buffered response on the KVM libkrun vsock splice.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request: &[u8],
) -> io::Result<Vec<u8>> {
    stream.write_all(request).await?;

    // Cap the buffered bytes: forwarder replies are tiny, so a stream that never completes
    // its headers within the bound is misbehaving.
    let mut response = Vec::with_capacity(256);
    let mut buf = [0u8; 512];
    let header_end = loop {
        if let Some(i) = find_header_end(&response) {
            break i;
        }
        if response.len() as u64 >= MAX_CONTROL_RESPONSE {
            return Err(io::Error::other(
                "gvproxy control response exceeded the size cap before its headers ended",
            ));
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            // EOF before any byte: the far end closed without answering, which is also how a VM
            // host's egress gate refuses a request it does not admit.
            if response.is_empty() {
                return Err(io::Error::other(
                    "the control connection closed before any answer came back",
                ));
            }
            // EOF after part of the head: the caller names the malformed status line or headers.
            return Ok(response);
        }
        response.extend_from_slice(&buf[..n]);
    };

    // Read until the body is fully buffered, so completion never depends on a server close.
    let want = content_length(&response[..header_end]).unwrap_or(0);
    let body_have = response.len() - header_end;
    let mut remaining = want.saturating_sub(body_have);
    while remaining > 0 {
        if response.len() as u64 >= MAX_CONTROL_RESPONSE {
            break;
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        response.extend_from_slice(&buf[..n]);
        remaining = remaining.saturating_sub(n);
    }
    Ok(response)
}

fn parse_status_code(response: &[u8]) -> io::Result<u16> {
    let line_end = response
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(response.len());
    let line = std::str::from_utf8(&response[..line_end])
        .map_err(|_| io::Error::other("gvproxy response status line was not UTF-8"))?;
    line.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| io::Error::other(format!("malformed gvproxy status line: {line:?}")))
}

fn find_header_end(response: &[u8]) -> Option<usize> {
    response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn content_length(headers: &[u8]) -> Option<usize> {
    std::str::from_utf8(headers).ok()?.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    })
}

/// Returns the whole buffer when there is no header terminator.
fn body_after_headers(response: &[u8]) -> &[u8] {
    response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(response, |i| &response[i + 4..])
}

/// Upper bound on a single gvproxy control request. A socket that accepts and then
/// stalls would otherwise block teardown's `remove_ingress` before the switch
/// `detach`, leaving the PTask attached with its forwards present.
const GVPROXY_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound on bytes buffered from one control response. Replies are a status line
/// and a tiny body, so 64 KiB is far above any legitimate one.
const MAX_CONTROL_RESPONSE: u64 = 64 * 1024;

/// The port the range probe binds at each address of the reserved local range. It is
/// obscure so no box declares it, and each round's unexpose releases it before the
/// next address takes it. One daemon probes a given forwarder, and [`RANGE_WALK_TURN`]
/// runs its walks one at a time. A round that finds the port held at an address (a
/// box's forward or a host_ip mirror) counts that address as bound. A VM-backed host's
/// egress gate admits each round by this port and
/// [`::switch::loopback::RANGE_PROBE_REMOTE`].
const RANGE_PROBE_PORT: u16 = ::switch::loopback::RANGE_PROBE_PORT;

/// The turn each range walk in this process takes before its first round, so two walks
/// never bind [`RANGE_PROBE_PORT`] at once. It also keeps, per control channel, the
/// addresses where a walk may have left its probe forward bound.
static RANGE_WALK_TURN: tokio::sync::Mutex<BTreeMap<String, BTreeSet<Ipv4Addr>>> =
    tokio::sync::Mutex::const_new(BTreeMap::new());

/// Upper bound on the whole range walk, the backstop for a forwarder that answers each
/// address slowly but within [`GVPROXY_CONTROL_TIMEOUT`]. The addresses a walk that
/// outruns it never reached are ones it cannot vouch for, so the range reads absent.
const RANGE_PROBE_BUDGET: Duration = Duration::from_secs(20);

/// The status the VM host's egress gate answers a range probe round with while another
/// round is still bound there. gvproxy never answers it.
const RANGE_PROBE_CONTENTION_STATUS: u16 = 409;

/// How long a contended range probe round waits before it asks again. The gate
/// releases a round left bound within seconds.
const RANGE_PROBE_CONTENTION_WAIT: Duration = Duration::from_millis(250);

/// Upper bound on one round of the range walk, tighter than
/// [`GVPROXY_CONTROL_TIMEOUT`] because the walk makes two rounds per address on one
/// channel. A round that does not answer in time says nothing about the host's
/// loopback, so the walk stops and the range reads absent. A live forwarder answers in
/// milliseconds.
const RANGE_PROBE_REQUEST_BUDGET: Duration = Duration::from_secs(1);

/// Minimum gap between policy-violation warnings for one box and rule.
const WARN_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Which direction a policy violation occurred in, logged as `direction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Egress,
    Ingress,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Egress => "egress",
            Self::Ingress => "ingress",
        })
    }
}

/// The transport a policy-violating frame is logged under, as `proto`.
///
/// Wider than [`IpProto`] because a dropped frame need not be an IP packet naming one
/// of the three protocols a policy can name: IPv6 is dropped as a family, a truncated
/// or non-IP frame has no header to read, and a policy can be violated by a protocol
/// Minimal does not model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    /// Any other IPv4 protocol number, logged as `ip-<number>`.
    Other(u8),
    /// An IPv6 frame, dropped as a family before any L4 protocol is read.
    Ipv6,
    /// No protocol to name: a truncated or non-IP frame, or a protocol Minimal does not model.
    None,
}

impl Proto {
    /// The transport of one of the three declared protocols. `IpProto` is
    /// `#[non_exhaustive]`, so a variant added later logs as `none` until it is rendered here.
    #[must_use]
    pub fn from_ipproto(proto: IpProto) -> Self {
        match proto {
            IpProto::Tcp => Self::Tcp,
            IpProto::Udp => Self::Udp,
            IpProto::Icmp => Self::Icmp,
            _ => Self::None,
        }
    }

    /// The transport of an IPv4 frame carrying protocol `number`.
    #[must_use]
    pub fn from_ipv4_number(number: u8) -> Self {
        match number {
            6 => Self::Tcp,
            17 => Self::Udp,
            1 => Self::Icmp,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
            Self::Icmp => f.write_str("icmp"),
            Self::Other(n) => write!(f, "ip-{n}"),
            Self::Ipv6 => f.write_str("ipv6"),
            Self::None => f.write_str("none"),
        }
    }
}

/// Rate-limited emitter for policy-violation warnings, keyed by box and rule: one box's
/// flood never silences another box's drop, and a box hitting several rules in a minute
/// is heard once per rule. The relay's egress enforcement and its ingress counterpart
/// share one limiter per box gate. A DNS refusal adds the refused name to its key
/// ([`warn_dns_refusal`](Self::warn_dns_refusal)).
#[derive(Debug, Default)]
pub struct PolicyWarnLimiter {
    last: Mutex<HashMap<String, HashMap<String, Instant>>>,
}

/// Who a violation line is about: the `box_id` the line and the rate limit are
/// keyed on, and the box's name when the gate has one.
#[derive(Debug, Clone, Copy)]
pub struct Offender<'a> {
    pub box_id: &'a str,
    pub box_name: Option<&'a str>,
}

impl PolicyWarnLimiter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether enough time has passed since the last emission for `box_id` under
    /// `rule` to warn at `now`, recording `now` when it returns `true`. Split from
    /// [`warn`](Self::warn) so the decision is testable without a clock or subscriber.
    #[must_use]
    pub fn should_warn_at(&self, box_id: &str, rule: &str, now: Instant) -> bool {
        let mut last = self.last.lock().expect("PolicyWarnLimiter mutex poisoned");
        let Some(emit) = last.get_mut(box_id) else {
            last.entry(box_id.to_string())
                .or_default()
                .insert(rule.to_string(), now);
            return true;
        };
        match emit.get(rule) {
            Some(prev) if now.duration_since(*prev) < WARN_MIN_INTERVAL => false,
            _ => {
                emit.insert(rule.to_string(), now);
                true
            }
        }
    }

    /// Emits a rate-limited `tracing::warn!` for a policy violation and returns whether it
    /// was emitted rather than suppressed. `remote_addr` renders as `none` when the frame
    /// had no IP destination, and `dst_port` is `None` when the drop is not about a port.
    /// The port is a field only, never part of `rule_matched`, so it does not fragment the
    /// rate-limit key.
    pub fn warn(
        &self,
        offender: Offender<'_>,
        direction: Direction,
        remote_addr: Option<SocketAddr>,
        proto: Proto,
        dst_port: Option<u16>,
        rule_matched: &str,
    ) -> bool {
        let Offender { box_id, box_name } = offender;
        if self.should_warn_at(box_id, rule_matched, Instant::now()) {
            let remote_addr = remote_addr.map_or_else(|| "none".to_string(), |a| a.to_string());
            tracing::warn!(
                session_id = box_id,
                box = box_name,
                %direction,
                %remote_addr,
                %proto,
                dst_port,
                rule_matched,
                "network policy violation"
            );
            true
        } else {
            false
        }
    }

    /// Emits a rate-limited `tracing::warn!` for a DNS answer the rebinding intersection
    /// refused: an address an allowed name resolved to inside `deny_subnets` or the
    /// infrastructure deny set.
    ///
    /// Rate-limited per box, name and rule, unlike [`warn`](Self::warn), so a second
    /// refused name inside the interval is its own line. The `rule_matched` field it logs
    /// is the rule alone.
    pub fn warn_dns_refusal(
        &self,
        box_id: &str,
        name: &str,
        answer: Ipv4Addr,
        rule_matched: &str,
    ) -> bool {
        let key = format!("{rule_matched}:{name}");
        if self.should_warn_at(box_id, &key, Instant::now()) {
            tracing::warn!(
                session_id = box_id,
                name,
                %answer,
                rule_matched,
                "an allowed name resolved into a refused range"
            );
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_add_body_matches_gvproxy_zone_shape() {
        let body = dns_add_body("Local", "Web", Ipv4Addr::new(100, 64, 0, 5));
        let json = serde_json_lenient::to_string(&body).unwrap();
        assert_eq!(
            json,
            r#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.5"},{"name":"web.local","ip":"100.64.0.5"}]}"#
        );
    }

    #[test]
    fn expose_request_maps_host_port_to_ptask_ip() {
        let mapping = PortMapping {
            external_port: 18080,
            internal_port: 80,
            proto: IpProto::Tcp,
        };
        let published = Ipv4Addr::new(127, 0, 64, 9);
        let req = expose_request(&mapping, published, Ipv4Addr::new(100, 64, 0, 2));
        assert_eq!(req.local, "127.0.64.9:18080");
        assert_eq!(req.remote, "100.64.0.2:80");
        assert_eq!(req.protocol, "tcp");
    }

    #[test]
    fn expose_request_serializes_to_gvproxy_fields() {
        let mapping = PortMapping {
            external_port: 5353,
            internal_port: 53,
            proto: IpProto::Udp,
        };
        let req = expose_request(&mapping, Ipv4Addr::LOCALHOST, Ipv4Addr::new(100, 64, 0, 7));
        let json = serde_json_lenient::to_string(&req).unwrap();
        assert!(json.contains("\"local\":\"127.0.0.1:5353\""), "got: {json}");
        assert!(json.contains("\"remote\":\"100.64.0.7:53\""), "got: {json}");
        assert!(json.contains("\"protocol\":\"udp\""), "got: {json}");
    }

    #[test]
    fn refusals_name_the_way_forward_for_the_caller() {
        use boxes::NetworkMode;

        assert_eq!(
            ExposeRefusal::DeniedByPolicy.for_caller("web", NetworkMode::OwnIp, 3001),
            "dynamic ingress is denied for this box. Re-activate with --network own_ip and \
             --dynamic-ingress allow --dynamic-range <lo>-<hi> (or --dynamic-ingress ask) \
             to allow it, or forward it from the host now: min net forward web <local>:3001"
        );
        assert_eq!(
            ExposeRefusal::DeniedByPolicy.for_caller("web", NetworkMode::NoNet, 3001),
            "dynamic ingress is denied for this box: a --network none box has no address \
             to publish at. Forward it from the host instead: min net forward web \
             <local>:3001"
        );
        assert_eq!(
            ExposeRefusal::DeniedByHuman.to_string(),
            ExposeRefusal::DeniedByPolicy.to_string()
        );
        assert_eq!(
            ExposeRefusal::AskNoTerminal.to_string(),
            ExposeRefusal::DeniedByPolicy.to_string()
        );
        assert_eq!(
            ExposeRefusal::DeniedByHuman.for_caller("web", NetworkMode::OwnIp, 3001),
            "dynamic ingress is denied for this box: the person attached to this session \
             answered no. Ask again, or forward it from the host: min net forward web \
             <local>:3001"
        );
        assert_eq!(
            ExposeRefusal::AskNoTerminal.for_caller("web", NetworkMode::OwnIp, 3001),
            "dynamic ingress is denied for this box: no terminal was attached to answer. \
             Attach one and retry, or forward it from the host: min net forward web \
             <local>:3001"
        );
        assert_eq!(
            ExposeRefusal::AskNeedsAnswer.for_caller("web", NetworkMode::OwnIp, 3001),
            "dynamic ingress is set to ask and nobody is attached to answer: attach a \
             terminal (min session attach web) and retry, or have the host forward it \
             (min net forward web <local>:3001)"
        );
        assert_eq!(
            ExposeRefusal::NeedsNoExposing {
                port: 3001,
                host_loopback: true
            }
            .for_caller("web", NetworkMode::HostNet, 3001),
            "port 3001 needs no exposing: this box shares the host's network, so it \
             already answers at web.min.internal:3001 (and localhost:3001)"
        );
        assert_eq!(
            ExposeRefusal::NeedsNoExposing {
                port: 3001,
                host_loopback: false
            }
            .for_caller("web", NetworkMode::HostNet, 3001),
            "port 3001 needs no exposing: this box shares the host's network, so it \
             already answers at web.min.internal:3001"
        );
        assert_eq!(
            ExposeRefusal::AlreadyPublished {
                port: 3001,
                owner: crate::net::listeners::PublicationOwner::Listen,
                pending: false
            }
            .for_caller("web", NetworkMode::OwnIp, 3001),
            "port 3001 is published already by this box (listen)"
        );
        assert_eq!(
            ExposeRefusal::AlreadyPublished {
                port: 3001,
                owner: crate::net::listeners::PublicationOwner::Listen,
                pending: true
            }
            .for_caller("web", NetworkMode::OwnIp, 3001),
            "port 3001 is being published by this box (listen)"
        );
        assert_eq!(
            ExposeRefusal::ListenPublished {
                port: 3001,
                local: SocketAddr::from(([127, 0, 64, 9], 3001)),
            }
            .for_caller("web", NetworkMode::OwnIp, 3001),
            "port 3001 is published already at 127.0.64.9:3001, because a process in this \
             box is listening on it. It is unpublished when that process stops listening on it."
        );
        assert_eq!(
            ExposeRefusal::NoDynamicRange.for_caller("web", NetworkMode::OwnIp, 3001),
            ExposeRefusal::NoDynamicRange.to_string()
        );
    }

    #[test]
    fn dynamic_ingress_decision_denies_the_absent_and_explicit_deny() {
        let allow = IngressPolicy {
            dynamic_ingress: Some(boxes::DynamicIngress::Allow),
            dynamic_allowed_range: Some((3000, 3999)),
            ..Default::default()
        };
        assert_eq!(
            dynamic_ingress_decision(None, 3000),
            Err(ExposeRefusal::DeniedByPolicy),
            "a box that declared no ingress denies every runtime publish"
        );
        let deny = IngressPolicy {
            dynamic_ingress: Some(boxes::DynamicIngress::Deny),
            dynamic_allowed_range: Some((3000, 3999)),
            ..Default::default()
        };
        assert_eq!(
            dynamic_ingress_decision(Some(&deny), 3000),
            Err(ExposeRefusal::DeniedByPolicy),
        );
        assert_eq!(
            dynamic_ingress_decision(Some(&allow), 3000),
            Ok(boxes::DynamicIngress::Allow),
        );
    }

    #[test]
    fn absent_dynamic_ingress_is_deny() {
        // Only a spelled `allow` allows, even when a range is declared.
        let absent = IngressPolicy {
            dynamic_ingress: None,
            dynamic_allowed_range: Some((3000, 3999)),
            ..Default::default()
        };
        let explicit = IngressPolicy {
            dynamic_ingress: Some(boxes::DynamicIngress::Deny),
            dynamic_allowed_range: Some((3000, 3999)),
            ..Default::default()
        };
        for port in [2999, 3000, 3500, 3999, 4000] {
            assert_eq!(
                dynamic_ingress_decision(Some(&absent), port),
                dynamic_ingress_decision(Some(&explicit), port),
                "an absent stance must decide exactly as the explicit deny at port {port}"
            );
            assert_eq!(
                dynamic_ingress_decision(Some(&absent), port),
                Err(ExposeRefusal::DeniedByPolicy),
                "an absent stance denies the runtime publish at port {port}"
            );
        }
        assert_eq!(
            dynamic_ingress_decision(None, 3000),
            Err(ExposeRefusal::DeniedByPolicy),
            "a box with no ingress declaration denies the runtime publish"
        );
    }

    #[test]
    fn dynamic_ingress_decision_gates_on_the_declared_range() {
        let allow = IngressPolicy {
            dynamic_ingress: Some(boxes::DynamicIngress::Allow),
            dynamic_allowed_range: Some((3000, 3999)),
            ..Default::default()
        };
        for port in [2999, 4000] {
            assert_eq!(
                dynamic_ingress_decision(Some(&allow), port),
                Err(ExposeRefusal::OutOfRange {
                    requested: port,
                    range: (3000, 3999),
                }),
                "port {port} is outside the range and must be refused by name"
            );
        }
        for port in [3000, 3999] {
            assert_eq!(
                dynamic_ingress_decision(Some(&allow), port),
                Ok(boxes::DynamicIngress::Allow),
                "the range's own bounds are inside it"
            );
        }
        let no_range = IngressPolicy {
            dynamic_ingress: Some(boxes::DynamicIngress::Allow),
            dynamic_allowed_range: None,
            ..Default::default()
        };
        assert_eq!(
            dynamic_ingress_decision(Some(&no_range), 3000),
            Err(ExposeRefusal::NoDynamicRange),
        );
        let ask = IngressPolicy {
            dynamic_ingress: Some(boxes::DynamicIngress::Ask),
            dynamic_allowed_range: Some((3000, 3999)),
            ..Default::default()
        };
        assert_eq!(
            dynamic_ingress_decision(Some(&ask), 3000),
            Err(ExposeRefusal::AskNeedsAnswer),
        );
    }

    #[test]
    fn expose_and_listen_share_one_verdict() {
        use boxes::DynamicIngress;
        use boxes::core::egress::ListenVerdict;

        const LOW: u16 = 3000;
        const HIGH: u16 = 3010;
        let stances = [
            (None, "absent"),
            (Some(DynamicIngress::Deny), "deny"),
            (Some(DynamicIngress::Ask), "ask"),
            (Some(DynamicIngress::Allow), "allow"),
        ];
        let ranges = [(None, "no range"), (Some((LOW, HIGH)), "3000-3010")];
        for port in [LOW - 1, LOW, HIGH, HIGH + 1] {
            for (stance, stance_name) in stances {
                for (range, range_name) in ranges {
                    let ingress = IngressPolicy {
                        dynamic_ingress: stance,
                        dynamic_allowed_range: range,
                        ..Default::default()
                    };
                    let decision = dynamic_ingress_decision(Some(&ingress), port);
                    let listen = IngressRules::from_policy(Some(&ingress))
                        .listen_verdict(IpProto::Tcp, port);
                    let allowed = decision == Ok(DynamicIngress::Allow);
                    let expected_listen = if allowed {
                        ListenVerdict::Publish
                    } else {
                        ListenVerdict::Deny
                    };
                    assert_eq!(
                        listen, expected_listen,
                        "stance {stance_name}, range {range_name}, port {port}"
                    );
                    let expected_decision = match stance {
                        None | Some(DynamicIngress::Deny) => Err(ExposeRefusal::DeniedByPolicy),
                        Some(DynamicIngress::Ask) => match range {
                            Some((low, high)) if port < low || port > high => {
                                Err(ExposeRefusal::OutOfRange {
                                    requested: port,
                                    range: (low, high),
                                })
                            }
                            _ => Err(ExposeRefusal::AskNeedsAnswer),
                        },
                        Some(DynamicIngress::Allow) => match range {
                            None => Err(ExposeRefusal::NoDynamicRange),
                            Some((low, high)) if low <= port && port <= high => {
                                Ok(DynamicIngress::Allow)
                            }
                            Some(range) => Err(ExposeRefusal::OutOfRange {
                                requested: port,
                                range,
                            }),
                        },
                    };
                    assert_eq!(
                        decision, expected_decision,
                        "stance {stance_name}, range {range_name}, port {port}"
                    );
                }
            }
        }
    }

    #[test]
    fn expose_refusals_render_their_own_reasons() {
        let refusal = ExposeRefusal::OutOfRange {
            requested: 80,
            range: (3000, 3999),
        };
        let rendered = refusal.to_string();
        assert!(rendered.contains("80"), "{rendered}");
        assert!(rendered.contains("3000-3999"), "{rendered}");
        assert!(
            ExposeRefusal::DeniedByPolicy
                .to_string()
                .contains("denied for this box")
        );
        let unpublished = ExposeRefusal::NoPublishedAddress.to_string();
        let unattached = ExposeRefusal::NotAttached.to_string();
        assert!(
            unpublished.contains("no address on the host to open a port at"),
            "{unpublished}"
        );
        assert!(
            unattached.contains("not connected") && unattached.contains("start the box"),
            "{unattached}"
        );
        assert_ne!(unpublished, unattached);
        assert!(!unattached.contains("denied") && !unpublished.contains("denied"));
        assert!(
            ExposeFailure::Refused(refusal)
                .to_string()
                .starts_with(&rendered),
            "the failure wraps the refusal's own words"
        );
        let failed = ExposeFailure::Publish {
            port: 3000,
            source: io::Error::other("gvproxy refused"),
        };
        assert!(
            failed.to_string().contains("3000"),
            "the publish failure names the port it could not bind: {failed}"
        );
    }

    #[test]
    fn parse_status_code_reads_the_code() {
        assert_eq!(parse_status_code(b"HTTP/1.1 200 OK\r\n\r\n").unwrap(), 200);
        assert_eq!(
            parse_status_code(b"HTTP/1.0 500 Internal Server Error\r\n").unwrap(),
            500
        );
    }

    #[test]
    fn parse_status_code_rejects_a_malformed_line() {
        assert!(parse_status_code(b"not http\r\n").is_err());
    }

    #[test]
    fn warn_limiter_suppresses_within_the_interval() {
        let limiter = PolicyWarnLimiter::new();
        let t0 = Instant::now();
        assert!(limiter.should_warn_at("box", "egress-undeclared-subnet", t0));
        assert!(!limiter.should_warn_at(
            "box",
            "egress-undeclared-subnet",
            t0 + Duration::from_millis(10)
        ));
        assert!(limiter.should_warn_at("box", "egress-undeclared-subnet", t0 + WARN_MIN_INTERVAL));
    }

    #[test]
    fn warn_limiter_keys_by_box_and_rule() {
        let limiter = PolicyWarnLimiter::new();
        let t0 = Instant::now();
        assert!(limiter.should_warn_at("box-a", "rule-1", t0));
        assert!(limiter.should_warn_at("box-b", "rule-1", t0));
        assert!(limiter.should_warn_at("box-a", "rule-2", t0));
        assert!(!limiter.should_warn_at("box-a", "rule-1", t0 + Duration::from_secs(1)));
        assert!(!limiter.should_warn_at("box-b", "rule-1", t0 + Duration::from_secs(1)));
    }

    #[test]
    fn warn_limiter_keys_ingress_drops_by_rule_not_port() {
        let limiter = PolicyWarnLimiter::new();
        let src = Some(SocketAddr::from(([100, 64, 0, 9], 40000)));
        let emitted = [80u16, 8080]
            .into_iter()
            .filter(|&dst_port| {
                limiter.warn(
                    Offender {
                        box_id: "box",
                        box_name: Some("b"),
                    },
                    Direction::Ingress,
                    src,
                    Proto::from_ipproto(IpProto::Tcp),
                    Some(dst_port),
                    "no ingress mapping",
                )
            })
            .count();
        assert_eq!(emitted, 1);
    }

    #[test]
    fn direction_renders_the_r2_7_field_values() {
        assert_eq!(Direction::Egress.to_string(), "egress");
        assert_eq!(Direction::Ingress.to_string(), "ingress");
    }

    #[test]
    fn proto_renders_the_r2_7_field_values() {
        assert_eq!(Proto::from_ipproto(IpProto::Tcp).to_string(), "tcp");
        assert_eq!(Proto::from_ipproto(IpProto::Udp).to_string(), "udp");
        assert_eq!(Proto::from_ipproto(IpProto::Icmp).to_string(), "icmp");
        assert_eq!(Proto::from_ipv4_number(47).to_string(), "ip-47");
        assert_eq!(Proto::Ipv6.to_string(), "ipv6");
        assert_eq!(Proto::None.to_string(), "none");
    }

    #[test]
    fn content_length_parses_case_insensitively_or_absent() {
        assert_eq!(
            content_length(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n"),
            Some(6)
        );
        assert_eq!(
            content_length(b"HTTP/1.1 200 OK\r\ncontent-length:  0\r\n\r\n"),
            Some(0)
        );
        assert_eq!(content_length(b"HTTP/1.1 200 OK\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn exchange_frames_by_content_length_without_a_server_close() {
        // Frame by `Content-Length`, never by the server closing: on the KVM libkrun vsock
        // shuttle a server-initiated close drops the buffered response. A revert to read-to-EOF
        // hangs this test, because the peer never closes.
        let (client, mut server) = tokio::io::duplex(1024);
        let server = crate::traced::spawn(async move {
            let mut buf = [0u8; 256];
            let _ = server.read(&mut buf).await.unwrap();
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nWEB_OK")
                .await
                .unwrap();
            // The peer holds the connection open until the caller is done.
            server
        });

        let resp = exchange(
            client,
            b"POST /services/forwarder/expose HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .expect("exchange returns the framed response without waiting for EOF");

        assert_eq!(parse_status_code(&resp).unwrap(), 200);
        assert_eq!(body_after_headers(&resp), b"WEB_OK");
        drop(server.await.unwrap());
    }

    #[tokio::test]
    async fn exchange_says_the_connection_closed_before_an_answer() {
        let (client, mut server) = tokio::io::duplex(1024);
        let server = crate::traced::spawn(async move {
            let mut buf = [0u8; 256];
            let _ = server.read(&mut buf).await.unwrap();
            drop(server);
        });

        let err = exchange(
            client,
            b"POST /services/dns/add HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .expect_err("a close with no answer is an error");
        server.await.unwrap();

        assert_eq!(
            err.to_string(),
            "the control connection closed before any answer came back"
        );
    }

    mod closed_on_retract {
        use super::forwarder_probe::read_request;
        use super::*;
        use tokio::net::UnixListener;
        use tokio::sync::mpsc;
        use tracing::Instrument as _;

        #[derive(Clone, Default)]
        struct LogCapture(Arc<Mutex<Vec<u8>>>);

        impl LogCapture {
            fn contents(&self) -> String {
                String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
            }
        }

        impl std::io::Write for LogCapture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl tracing_subscriber::fmt::MakeWriter<'_> for LogCapture {
            type Writer = LogCapture;
            fn make_writer(&self) -> Self::Writer {
                self.clone()
            }
        }

        /// A switch whose `/unexpose` answers each `local` with the body `reply` picks, and reports
        /// every request's body.
        fn spawn_switch(
            path: std::path::PathBuf,
            reply: impl Fn(&str) -> String + Send + Sync + 'static,
        ) -> (tokio::task::JoinHandle<()>, mpsc::Receiver<String>) {
            let listener = UnixListener::bind(&path).unwrap();
            let (tx, rx) = mpsc::channel(16);
            let handle = crate::traced::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        return;
                    };
                    let body = String::from_utf8(read_request(&mut sock).await).unwrap();
                    let answer = reply(&body);
                    sock.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{answer}",
                            answer.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .expect("the fake switch must answer");
                    if tx.send(body).await.is_err() {
                        return;
                    }
                }
            });
            (handle, rx)
        }

        #[tokio::test]
        async fn retracting_one_publish_closes_only_its_accepted_connections() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let retracted = ExposedMapping {
                local: "127.0.0.5:8080".to_string(),
                protocol: "tcp".to_string(),
            };
            let sibling = ExposedMapping {
                local: "127.0.0.6:9090".to_string(),
                protocol: "tcp".to_string(),
            };
            // A switch that reports no count stands in for an unpatched one.
            let (server, mut asked) = spawn_switch(sock.clone(), |body| {
                if body.contains("127.0.0.5:8080") {
                    r#"{"closed":2}"#.to_string()
                } else {
                    String::new()
                }
            });
            let control = ControlChannel::Unix(sock);

            let log = LogCapture::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(log.clone())
                .with_ansi(false)
                .finish();
            let guard = tracing::subscriber::set_default(subscriber);
            let span = tracing::info_span!("listen", session = "web-box");
            let closed = unexpose_mapping(&control, &retracted)
                .instrument(span.clone())
                .await
                .expect("the retracted publish comes down");
            assert_eq!(closed, ClosedConnections(Some(2)));
            assert!(
                log.contents().is_empty(),
                "the shared unexpose logs nothing, so a move or a revoke never claims a withdrawal: {}",
                log.contents()
            );
            span.in_scope(|| log_withdrawal(&retracted, closed));

            let first = asked.recv().await.expect("the switch was asked");
            assert!(
                first.contains("127.0.0.5:8080"),
                "the unexpose names the retracted publish: {first}"
            );
            assert!(
                asked.try_recv().is_err(),
                "the sibling publish of the same in-box port is not asked to come down"
            );
            let text = log.contents();
            let line = text
                .lines()
                .find(|l| l.contains("withdrew a published port"))
                .unwrap_or_else(|| panic!("no retraction line in the log: {text}"));
            assert!(
                line.contains("the switch closed the connections it accepted"),
                "a reported count is said as closed connections: {line}"
            );
            assert!(line.contains("web-box"), "the line names the box: {line}");
            assert!(
                line.contains("port=8080"),
                "the line names the port: {line}"
            );
            assert!(
                line.contains("closed_connections=2"),
                "the line carries the switch's count: {line}"
            );

            let closed = unexpose_mapping(&control, &sibling)
                .await
                .expect("the sibling publish comes down when it is retracted");
            assert_eq!(closed, ClosedConnections(None));
            log_withdrawal(&sibling, closed);
            drop(guard);
            let text = log.contents();
            let line = text
                .lines()
                .filter(|l| l.contains("withdrew a published port"))
                .nth(1)
                .unwrap_or_else(|| panic!("no second retraction line: {text}"));
            assert!(line.contains("port=9090"), "{line}");
            assert!(line.contains("closed_connections=unknown"), "{line}");
            assert!(
                line.contains("did not report how many accepted connections it closed"),
                "an unknown count says what is known: {line}"
            );
            assert!(
                !line.contains("the switch closed the connections"),
                "an unknown count claims no closed connection: {line}"
            );
            server.abort();
        }

        #[test]
        fn the_closed_count_reads_from_the_unexpose_reply() {
            assert_eq!(
                ClosedConnections::from_reply(br#"{"closed":3}"#),
                ClosedConnections(Some(3))
            );
            assert_eq!(
                ClosedConnections::from_reply(b"{\"closed\":0}\n"),
                ClosedConnections(Some(0))
            );
            assert_eq!(ClosedConnections::from_reply(b""), ClosedConnections(None));
            assert_eq!(
                ClosedConnections::from_reply(b"{}"),
                ClosedConnections(None)
            );
            assert_eq!(
                ClosedConnections::from_reply(b"not json"),
                ClosedConnections(None)
            );
            assert_eq!(ClosedConnections(None).to_string(), "unknown");
            assert_eq!(ClosedConnections(Some(4)).to_string(), "4");
        }
    }

    mod forwarder_probe {
        use std::collections::HashMap;
        use std::io;
        use std::net::Ipv4Addr;
        use std::path::PathBuf;
        use std::time::Duration;

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::{UnixListener, UnixStream};
        use tokio::sync::mpsc;

        use super::super::{
            ControlChannel, GVPROXY_CONTROL_TIMEOUT, RANGE_PROBE_BUDGET, RANGE_PROBE_PORT,
            RANGE_PROBE_REQUEST_BUDGET, UnexposeRequest, post_json, probe_publish_surface,
            probe_publish_surface_within,
        };

        /// Reads one control request off `sock`: its head, then exactly its `Content-Length` body,
        /// so the fake never blocks reading past what the probe sent.
        pub(super) async fn read_request(sock: &mut UnixStream) -> Vec<u8> {
            let mut buf = Vec::with_capacity(256);
            let mut scratch = [0u8; 512];
            let head_end = loop {
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4) {
                    break i;
                }
                let n = sock
                    .read(&mut scratch)
                    .await
                    .expect("the fake forwarder must receive the request head");
                assert!(n > 0, "the probe closed before sending its head");
                buf.extend_from_slice(&scratch[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
            let len: usize = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            while buf.len() < head_end + len {
                let n = sock
                    .read(&mut scratch)
                    .await
                    .expect("the fake forwarder must receive the request body");
                assert!(n > 0, "the probe closed mid-body");
                buf.extend_from_slice(&scratch[..n]);
            }
            buf[head_end..head_end + len].to_vec()
        }

        fn local_of(body: &[u8]) -> String {
            let text = String::from_utf8_lossy(body);
            text.split("\"local\":\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or_default()
                .to_string()
        }

        /// Serves a gvproxy-shaped control channel at `path`, answering each request with the
        /// status `decide` picks for its `local`. A bind on a missing alias is answered `500`,
        /// as the real forwarder answers `EADDRNOTAVAIL`. `delay` parks each answer. Every
        /// round's `local` goes to the returned receiver, and the returned handle aborts the
        /// server.
        pub(super) fn spawn_forwarder_answering(
            path: PathBuf,
            delay: Duration,
            decide: impl Fn(&str) -> u16 + Send + Sync + 'static,
        ) -> (tokio::task::JoinHandle<()>, mpsc::Receiver<String>) {
            let listener = UnixListener::bind(&path).unwrap();
            let (tx, rx) = mpsc::channel(512);
            let decide = std::sync::Arc::new(decide);
            let handle = crate::traced::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        return;
                    };
                    let body = read_request(&mut sock).await;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let local = local_of(&body);
                    let status = decide(&local);
                    let reason = if status == 200 {
                        "OK"
                    } else {
                        "Internal Server Error"
                    };
                    sock.write_all(
                        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n\r\n")
                            .as_bytes(),
                    )
                    .await
                    .expect("the fake forwarder must answer");
                    if tx.send(local).await.is_err() {
                        return;
                    }
                }
            });
            (handle, rx)
        }

        #[tokio::test]
        async fn reads_the_range_present_when_every_expose_binds() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let (forwarder, mut asked) =
                spawn_forwarder_answering(sock.clone(), Duration::ZERO, |_| 200);
            let probe = probe_publish_surface(&ControlChannel::Unix(sock)).await;
            forwarder.abort();

            assert_eq!(
                probe.probed,
                254,
                "the walk covers every usable host: {}",
                probe.summary()
            );
            assert!(
                probe.present(),
                "a forwarder that binds every address vouches for the range: {}",
                probe.summary()
            );
            assert_eq!(probe.first_failure, None);
            assert_eq!(probe.surface(), "reserved-range");

            let mut rounds: HashMap<String, usize> = HashMap::new();
            let mut requests = 0usize;
            while let Some(local) = asked.recv().await {
                requests += 1;
                *rounds.entry(local).or_default() += 1;
            }
            assert_eq!(
                rounds.len(),
                254,
                "every address of the range was asked, at the probe port: {requests} requests"
            );
            assert!(
                rounds.values().all(|&seen| seen == 2),
                "every bound round was released by its unexpose: {rounds:?}"
            );
            let round = |addr: std::net::Ipv4Addr| format!("{addr}:{RANGE_PROBE_PORT}");
            assert_eq!(rounds.get(&round(Ipv4Addr::new(127, 0, 64, 1))), Some(&2));
            assert_eq!(rounds.get(&round(Ipv4Addr::new(127, 0, 64, 254))), Some(&2));
            assert!(
                rounds
                    .keys()
                    .all(|local| local.ends_with(&format!(":{RANGE_PROBE_PORT}"))),
                "every round asked at the probe's fixed port: {rounds:?}"
            );
        }

        #[tokio::test]
        async fn waits_out_the_gates_outstanding_round_and_reads_the_answer_after_it() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let contended = format!("{}:{RANGE_PROBE_PORT}", Ipv4Addr::new(127, 0, 64, 5));
            let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = std::sync::Arc::clone(&asked);
            let (forwarder, _asked) =
                spawn_forwarder_answering(sock.clone(), Duration::ZERO, move |local| {
                    if local == contended
                        && counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 3
                    {
                        409
                    } else {
                        200
                    }
                });
            let probe = probe_publish_surface(&ControlChannel::Unix(sock)).await;
            forwarder.abort();
            assert!(
                probe.present(),
                "contention is waited out, not read as a missing address: {}",
                probe.summary()
            );
            assert_eq!(probe.first_failure, None);
            assert!(asked.load(std::sync::atomic::Ordering::SeqCst) >= 4);
        }

        #[tokio::test]
        async fn contention_past_the_budget_reads_inconclusive_never_refused() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let contended = format!("{}:{RANGE_PROBE_PORT}", Ipv4Addr::new(127, 0, 64, 5));
            let (forwarder, _asked) =
                spawn_forwarder_answering(sock.clone(), Duration::ZERO, move |local| {
                    if local == contended { 409 } else { 200 }
                });
            let probe = probe_publish_surface_within(
                &ControlChannel::Unix(sock),
                Duration::from_secs(2),
                RANGE_PROBE_REQUEST_BUDGET,
            )
            .await;
            forwarder.abort();
            assert!(!probe.present(), "{}", probe.summary());
            assert_eq!(
                probe.first_failure,
                Some((Ipv4Addr::new(127, 0, 64, 5), io::ErrorKind::TimedOut)),
                "contention reads as a fault of the channel, not a refusal: {}",
                probe.summary()
            );
        }

        #[tokio::test]
        async fn counts_an_address_whose_probe_port_is_held_as_bound() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            let box_held = format!("{}:{RANGE_PROBE_PORT}", Ipv4Addr::new(127, 0, 64, 3));
            let mirror_held = format!("{}:{RANGE_PROBE_PORT}", Ipv4Addr::new(127, 0, 64, 9));
            let (tx, mut asked) = mpsc::channel::<(String, String)>(1024);
            let (box_held_s, mirror_held_s) = (box_held.clone(), mirror_held.clone());
            let forwarder = crate::traced::spawn(async move {
                loop {
                    let Ok((mut conn, _)) = listener.accept().await else {
                        return;
                    };
                    // An expose body carries `remote` and an unexpose body does not.
                    let body = read_request(&mut conn).await;
                    let local = local_of(&body);
                    let verb = if String::from_utf8_lossy(&body).contains("\"remote\"") {
                        "expose"
                    } else {
                        "unexpose"
                    };
                    let said = if verb == "expose" && local == box_held_s {
                        Some("proxy already running".to_string())
                    } else if verb == "expose" && local == mirror_held_s {
                        Some(format!("listen tcp {local}: bind: address already in use"))
                    } else {
                        None
                    };
                    let answer = match said {
                        Some(said) => format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{said}",
                            said.len()
                        ),
                        None => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_string(),
                    };
                    conn.write_all(answer.as_bytes())
                        .await
                        .expect("the fake forwarder must answer");
                    if tx.send((verb.to_string(), local)).await.is_err() {
                        return;
                    }
                }
            });
            let probe = probe_publish_surface(&ControlChannel::Unix(sock)).await;
            forwarder.abort();

            assert!(
                probe.present(),
                "a held probe port says the address exists: {}",
                probe.summary()
            );
            assert_eq!(probe.first_failure, None);
            assert_eq!(probe.bound, 254, "{}", probe.summary());

            let mut unexposed = Vec::new();
            while let Some((verb, local)) = asked.recv().await {
                if verb == "unexpose" {
                    unexposed.push(local);
                }
            }
            assert_eq!(
                unexposed.len(),
                252,
                "one release per address the probe bound"
            );
            assert!(
                !unexposed.contains(&box_held) && !unexposed.contains(&mirror_held),
                "the walk never releases a forward it did not bind: {unexposed:?}"
            );
        }

        #[tokio::test]
        async fn a_probe_forward_left_by_an_earlier_walk_is_released_not_counted() {
            use std::collections::BTreeSet;
            use std::sync::{Arc, Mutex};

            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            let stuck = format!("{}:{RANGE_PROBE_PORT}", Ipv4Addr::new(127, 0, 64, 5));
            let table: Arc<Mutex<BTreeSet<String>>> = Arc::default();
            let host_has_stuck = Arc::new(Mutex::new(true));
            let failing_unexposes = Arc::new(Mutex::new(1u32));
            let (table_s, host_s, failing_s, stuck_s) = (
                table.clone(),
                host_has_stuck.clone(),
                failing_unexposes.clone(),
                stuck.clone(),
            );
            let forwarder = crate::traced::spawn(async move {
                loop {
                    let Ok((mut conn, _)) = listener.accept().await else {
                        return;
                    };
                    let body = read_request(&mut conn).await;
                    let local = local_of(&body);
                    let expose = String::from_utf8_lossy(&body).contains("\"remote\"");
                    let said: Option<String> = {
                        let mut table = table_s.lock().unwrap();
                        if expose {
                            if table.contains(&local) {
                                Some("proxy already running".to_string())
                            } else if local == stuck_s && !*host_s.lock().unwrap() {
                                Some(format!(
                                    "listen tcp {local}: bind: can't assign requested address"
                                ))
                            } else {
                                table.insert(local.clone());
                                None
                            }
                        } else {
                            let mut failing = failing_s.lock().unwrap();
                            if local == stuck_s && *failing > 0 {
                                *failing -= 1;
                                Some("unexpose failed".to_string())
                            } else {
                                table.remove(&local);
                                None
                            }
                        }
                    };
                    let answer = match said {
                        Some(said) => format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{said}",
                            said.len()
                        ),
                        None => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_string(),
                    };
                    conn.write_all(answer.as_bytes())
                        .await
                        .expect("the fake forwarder must answer");
                }
            });
            let control = ControlChannel::Unix(sock);

            let first = probe_publish_surface(&control).await;
            assert!(first.present(), "{}", first.summary());
            assert!(
                table.lock().unwrap().contains(&stuck),
                "the failed unexpose left the probe forward bound"
            );

            *host_has_stuck.lock().unwrap() = false;
            let second = probe_publish_surface(&control).await;
            forwarder.abort();

            assert!(
                !second.present(),
                "a leftover probe forward never vouches for an address the host lost: {}",
                second.summary()
            );
            assert_eq!(
                second.first_failure,
                Some((
                    Ipv4Addr::new(127, 0, 64, 5),
                    io::ErrorKind::AddrNotAvailable
                )),
            );
            assert!(
                table.lock().unwrap().is_empty(),
                "the second walk released its leftover"
            );
        }

        #[tokio::test]
        async fn reads_the_range_absent_when_the_host_refuses_every_bind() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let (forwarder, _asked) =
                spawn_forwarder_answering(sock.clone(), Duration::ZERO, |_| 500);
            let probe = probe_publish_surface(&ControlChannel::Unix(sock)).await;
            forwarder.abort();

            assert_eq!(probe.probed, 254, "{}", probe.summary());
            assert_eq!(probe.bound, 0);
            assert!(!probe.present());
            assert!(probe.interim());
            assert_eq!(probe.surface(), "127.0.0.1-interim");
            assert_eq!(
                probe.first_failure,
                Some((
                    Ipv4Addr::new(127, 0, 64, 1),
                    io::ErrorKind::AddrNotAvailable
                ))
            );
        }

        /// A partial alias set reads absent: the addresses the allocator could still hand out are
        /// the missing ones, and a fetch aimed at one hangs rather than refusing.
        #[tokio::test]
        async fn reads_a_partial_range_absent() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let (forwarder, _asked) =
                spawn_forwarder_answering(sock.clone(), Duration::ZERO, |local| {
                    if local.starts_with("127.0.64.100:") {
                        500
                    } else {
                        200
                    }
                });
            let probe = probe_publish_surface(&ControlChannel::Unix(sock)).await;
            forwarder.abort();

            assert_eq!(probe.probed, 254, "{}", probe.summary());
            assert_eq!(probe.bound, 253);
            assert!(!probe.present(), "one missing alias fails the whole range");
            assert!(
                probe.interim(),
                "a partially-aliased host publishes on the interim"
            );
            assert_eq!(
                probe.first_failure.map(|(addr, _)| addr),
                Some(Ipv4Addr::new(127, 0, 64, 100))
            );
        }

        #[tokio::test]
        async fn reads_an_unreachable_forwarder_absent() {
            let dir = tempfile::TempDir::new().unwrap();
            let probe =
                probe_publish_surface(&ControlChannel::Unix(dir.path().join("absent.sock"))).await;

            assert_eq!(probe.probed, 254, "{}", probe.summary());
            assert_eq!(probe.bound, 0);
            assert!(!probe.present());
            assert!(probe.interim());
            assert_eq!(
                probe.first_failure,
                Some((Ipv4Addr::new(127, 0, 64, 1), io::ErrorKind::NotFound)),
                "the first refusal names the first address, never a made-up one"
            );
        }

        #[tokio::test]
        async fn reads_a_walk_that_outran_its_budget_absent() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let (forwarder, _asked) =
                spawn_forwarder_answering(sock.clone(), Duration::from_millis(50), |_| 200);
            let probe = probe_publish_surface_within(
                &ControlChannel::Unix(sock),
                Duration::from_millis(1),
                RANGE_PROBE_REQUEST_BUDGET,
            )
            .await;
            forwarder.abort();

            assert_eq!(
                probe.probed, 254,
                "an overran walk is widened to the whole range, so `present` \
                 demands every address it never reached"
            );
            assert!(
                !probe.present(),
                "a walk that did not finish may not vouch for the range: {}",
                probe.summary()
            );
            assert!(probe.interim());
            assert_eq!(
                probe.first_failure,
                Some((Ipv4Addr::new(127, 0, 64, 1), io::ErrorKind::TimedOut)),
                "the address whose round the budget expired inside is the record's"
            );
        }

        #[tokio::test]
        async fn a_stalled_round_costs_the_walk_only_its_own_bound() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            // Parks far past the round bound and far inside the publish verbs' one, so only the
            // round bound can cut the walk short.
            let (forwarder, _asked) =
                spawn_forwarder_answering(sock.clone(), Duration::from_millis(60), |_| 200);
            let probe = probe_publish_surface_within(
                &ControlChannel::Unix(sock),
                RANGE_PROBE_BUDGET,
                Duration::from_millis(1),
            )
            .await;
            forwarder.abort();

            assert_eq!(probe.probed, 1, "{}", probe.summary());
            assert_eq!(probe.bound, 0);
            assert!(!probe.present());
            assert!(probe.interim());
            assert_eq!(
                probe.first_failure,
                Some((Ipv4Addr::new(127, 0, 64, 1), io::ErrorKind::TimedOut)),
                "the stalled round is the channel's own timeout, never a bind refusal"
            );
        }

        #[test]
        fn the_walks_round_bound_is_tighter_than_the_publish_verbs() {
            assert!(
                RANGE_PROBE_REQUEST_BUDGET <= Duration::from_secs(1),
                "the walk's round bound is {RANGE_PROBE_REQUEST_BUDGET:?}"
            );
            assert!(
                RANGE_PROBE_REQUEST_BUDGET < GVPROXY_CONTROL_TIMEOUT,
                "the walk never inherits the publish verbs' bound"
            );
        }

        #[tokio::test]
        async fn exposes_and_releases_the_probe_binds_over_the_control_channel() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let (forwarder, mut asked) =
                spawn_forwarder_answering(sock.clone(), Duration::ZERO, |_| 200);
            let expose = super::super::ExposeRequest {
                local: format!("127.0.64.1:{RANGE_PROBE_PORT}"),
                remote: "127.0.0.1:1".to_string(),
                protocol: "tcp".to_string(),
            };
            post_json(
                &ControlChannel::Unix(sock.clone()),
                "/services/forwarder/expose",
                &expose,
            )
            .await
            .expect("the fake forwarder must bind the probe address");
            let asked_expose = asked.recv().await.expect("the round's expose was recorded");
            let unexpose = UnexposeRequest {
                local: expose.local.clone(),
                protocol: expose.protocol,
            };
            post_json(
                &ControlChannel::Unix(sock),
                "/services/forwarder/unexpose",
                &unexpose,
            )
            .await
            .expect("the fake forwarder must release the probe bind");
            let asked_unexpose = asked
                .recv()
                .await
                .expect("the round's unexpose was recorded");
            forwarder.abort();

            assert_eq!(asked_expose, format!("127.0.64.1:{RANGE_PROBE_PORT}"));
            assert_eq!(asked_unexpose, asked_expose);
        }
    }

    mod handed_port {
        use std::net::Ipv4Addr;

        use tokio::io::AsyncWriteExt as _;
        use tokio::net::UnixListener;

        use super::super::{
            ControlChannel, HandedBind, PortMapping, bind_handed_port, handed_bind,
            is_already_running,
        };
        use super::forwarder_probe::read_request;

        const PUBLISHED: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 9);
        const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 128, 10);

        fn mapping() -> PortMapping {
            PortMapping {
                external_port: 18080,
                internal_port: 80,
                proto: boxes::IpProto::Tcp,
            }
        }

        /// A forwarder that answers one expose with `status` and `body` and hands back the request
        /// body it read.
        fn forwarder_answering_once(
            path: std::path::PathBuf,
            status: u16,
            body: &'static str,
        ) -> tokio::task::JoinHandle<String> {
            let listener = UnixListener::bind(&path).unwrap();
            crate::traced::spawn(async move {
                let (mut sock, _) = listener.accept().await.expect("the bind is asked");
                let request = String::from_utf8_lossy(&read_request(&mut sock).await).into_owned();
                sock.write_all(
                    format!(
                        "HTTP/1.1 {status} Whatever\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .expect("the fake forwarder must answer");
                request
            })
        }

        #[tokio::test]
        async fn a_bound_hand_over_hands_back_the_forwarder_to_track() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let forwarder = forwarder_answering_once(sock.clone(), 200, "");

            let bind = bind_handed_port(
                &ControlChannel::Unix(sock),
                PUBLISHED,
                LEASE,
                &mapping(),
                None,
            )
            .await
            .expect("the switch bound the forward");

            let request = forwarder.await.expect("the fake forwarder ran");
            assert!(
                request.contains("\"local\":\"127.0.64.9:18080\""),
                "{request}"
            );
            assert!(
                request.contains("\"remote\":\"100.64.128.10:80\""),
                "{request}"
            );
            let HandedBind::Bound(tracked) = bind else {
                panic!("a 2xx answer is a bound forward");
            };
            assert_eq!(tracked.local(), "127.0.64.9:18080");
            assert_eq!(tracked.internal_port(), 80);
            assert!(tracked.is_forward_of(PUBLISHED, &mapping()));
            let udp = PortMapping {
                proto: boxes::IpProto::Udp,
                ..mapping()
            };
            assert!(!tracked.is_forward_of(PUBLISHED, &udp));
        }

        #[tokio::test]
        async fn an_already_running_answer_is_held_only_behind_a_vm_hosts_gate() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let forwarder = forwarder_answering_once(sock.clone(), 500, "proxy already running\n");
            let control = ControlChannel::Unix(sock);
            assert!(!control.host_unbinds_declared_forwards());

            let Err(native) = bind_handed_port(&control, PUBLISHED, LEASE, &mapping(), None).await
            else {
                panic!("on a native host an already-bound listener is a failed bind");
            };
            let _request = forwarder.await.expect("the fake forwarder ran");
            assert!(is_already_running(&native), "got: {native}");

            let tracked = || super::declared_release::declared_at("127.0.64.9:18080");
            assert!(matches!(
                handed_bind(true, Err(native), tracked()),
                Ok(HandedBind::HeldByHost(_))
            ));
            let refused = || {
                std::io::Error::other(
                    "gvproxy /services/forwarder/expose returned HTTP 500: listen tcp: bind failed",
                )
            };
            assert!(!is_already_running(&refused()));
            assert!(handed_bind(true, Err(refused()), tracked()).is_err());
            assert!(handed_bind(false, Err(refused()), tracked()).is_err());
        }
    }

    mod declared_release {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use std::time::Duration;

        use super::super::{
            ControlChannel, ExposedMapping, PortForwarder, release_declared_ingress,
        };
        use super::forwarder_probe::spawn_forwarder_answering;

        /// A declared forwarder bound at `local` with no box gate behind it.
        pub(super) fn declared_at(local: &str) -> PortForwarder {
            PortForwarder {
                mapping: ExposedMapping {
                    local: local.to_string(),
                    protocol: "tcp".to_string(),
                },
                internal_port: 80,
                gate: None,
                revoked: Arc::new(AtomicBool::new(false)),
                listener_hold: Arc::new(std::sync::Mutex::new(None)),
            }
        }

        /// The ports are ones no other test binds, since the registry is the daemon's.
        #[tokio::test]
        async fn native_own_ip_runtime_published_box_port_held_until_it_unbinds() {
            use super::super::{expose_dynamic, remove_ingress, unexpose_forwarder};
            use crate::net::switch::{MinimalListeners, PUBLISHED_BOX_PORT_LISTENER};
            const TCP: u8 = 6;
            const UDP: u8 = 17;
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let (fake, _asked) = spawn_forwarder_answering(sock.clone(), Duration::ZERO, |_| 200);
            let control = ControlChannel::Unix(sock);
            let registry = MinimalListeners::daemon();
            let box_ip = std::net::Ipv4Addr::new(100, 64, 0, 9);
            let expose = |port, proto| {
                expose_dynamic(
                    &control,
                    std::net::Ipv4Addr::LOCALHOST,
                    box_ip,
                    port,
                    proto,
                    None,
                )
            };

            assert_eq!(registry.holder(TCP, 47280), None, "nothing holds 47280 yet");
            let first = expose(47280, boxes::IpProto::Tcp)
                .await
                .expect("the forward of 47280 binds");
            assert_eq!(
                registry.holder(TCP, 47280),
                Some(PUBLISHED_BOX_PORT_LISTENER),
                "the bound forward holds its port"
            );
            assert_eq!(
                registry.holder(UDP, 47280),
                None,
                "a TCP forward holds the port for TCP only"
            );
            let clone = first.clone();
            drop(first);
            assert_eq!(
                registry.holder(TCP, 47280),
                Some(PUBLISHED_BOX_PORT_LISTENER),
                "a clone that is still tracked keeps the hold"
            );
            unexpose_forwarder(&control, &clone)
                .await
                .expect("the forward of 47280 unbinds");
            assert_eq!(
                registry.holder(TCP, 47280),
                None,
                "an unexposed forward holds its port no more"
            );

            let revoked = expose(47281, boxes::IpProto::Udp)
                .await
                .expect("the forward of 47281 binds");
            assert_eq!(
                registry.holder(UDP, 47281),
                Some(PUBLISHED_BOX_PORT_LISTENER)
            );
            revoked
                .revoke(&control, &std::collections::HashSet::new())
                .await
                .expect("the forward of 47281 unbinds");
            assert_eq!(
                registry.holder(UDP, 47281),
                None,
                "a revoked forward holds its port no more"
            );

            let stopped = expose(47282, boxes::IpProto::Tcp)
                .await
                .expect("the forward of 47282 binds");
            assert_eq!(
                registry.holder(TCP, 47282),
                Some(PUBLISHED_BOX_PORT_LISTENER)
            );
            remove_ingress(&control, std::slice::from_ref(&stopped)).await;
            assert_eq!(
                registry.holder(TCP, 47282),
                None,
                "a forward removed at box stop holds its port no more"
            );

            let elsewhere = expose_dynamic(
                &control,
                std::net::Ipv4Addr::new(127, 0, 64, 9),
                box_ip,
                47283,
                boxes::IpProto::Tcp,
                None,
            )
            .await
            .expect("the forward at the box's own address binds");
            assert_eq!(
                registry.holder(TCP, 47283),
                None,
                "the host alias does not reach a forward at another address"
            );
            drop(elsewhere);
            fake.abort();
        }

        #[tokio::test]
        async fn declared_forwards_left_to_the_host_on_a_vm_host() {
            let log = crate::test_harness::captured_log();
            let control = ControlChannel::Vsock { cid: 2, port: 1 };
            assert!(control.host_unbinds_declared_forwards());
            let bound = [declared_at("127.0.64.201:18201")];

            tokio::time::timeout(
                Duration::from_secs(1),
                release_declared_ingress(&control, &bound),
            )
            .await
            .expect("releasing on a VM host asks nothing of the switch, so it returns at once");

            let logged = log.contents();
            assert!(
                logged.lines().any(|line| line
                    .contains("left the declared ingress forwarder for the host to unbind")
                    && line.contains("port=18201")),
                "each declared forward says it was left to the host, got: {logged}"
            );
            assert!(
                !logged
                    .lines()
                    .any(|line| line.contains("127.0.64.201:18201")
                        && line.contains("removing ingress port mapping")),
                "no retraction was attempted, so none failed, got: {logged}"
            );
        }

        #[tokio::test]
        async fn declared_forwards_unbound_by_the_daemon_on_a_native_host() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let (forwarder, mut asked) =
                spawn_forwarder_answering(sock.clone(), Duration::ZERO, |_| 200);
            let control = ControlChannel::Unix(sock);
            assert!(!control.host_unbinds_declared_forwards());

            release_declared_ingress(&control, &[declared_at("127.0.64.202:18202")]).await;
            forwarder.abort();

            assert_eq!(
                asked.recv().await.as_deref(),
                Some("127.0.64.202:18202"),
                "the daemon asked the switch to unbind the declared forward"
            );
        }
    }

    mod host_port_in_use {
        use std::io;
        use std::net::Ipv4Addr;

        use tokio::io::AsyncWriteExt as _;
        use tokio::net::UnixListener;

        use super::super::{
            ControlChannel, IngressPolicy, PORT_HELD_BINDS, PORT_HELD_RETRY, PortMapping,
            apply_declared, apply_ingress, bind_declared_on, host_ports_in_use, is_address_in_use,
            port_held_by, port_in_use_refusal,
        };
        use super::forwarder_probe::read_request;

        const PUBLISHED: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 9);
        const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 128, 10);

        fn mapping(external_port: u16) -> PortMapping {
            PortMapping {
                external_port,
                internal_port: 80,
                proto: boxes::IpProto::Tcp,
            }
        }

        fn ingress(ports: &[u16]) -> IngressPolicy {
            IngressPolicy {
                port_mappings: ports.iter().map(|&port| mapping(port)).collect(),
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }
        }

        /// Serves a gvproxy-shaped control channel at `path`: one request per entry of `answers`,
        /// each answered with its status and body.
        fn forwarder_answering_in_turn(
            path: std::path::PathBuf,
            answers: Vec<(u16, &'static str)>,
        ) -> tokio::task::JoinHandle<Vec<String>> {
            let listener = UnixListener::bind(&path).unwrap();
            crate::traced::spawn(async move {
                let mut asked = Vec::new();
                for (status, body) in answers {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        return asked;
                    };
                    asked
                        .push(String::from_utf8_lossy(&read_request(&mut sock).await).into_owned());
                    sock.write_all(
                        format!(
                            "HTTP/1.1 {status} Internal Server Error\r\n\
                             Content-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .expect("the fake forwarder must answer");
                }
                asked
            })
        }

        /// The OS's bind text as the forwarder returns it: the status line in the wrapper's words,
        /// the OS's message in the body.
        const IN_USE: (u16, &str) = (
            500,
            "listen tcp 127.0.0.1:18999: bind: address already in use",
        );

        #[tokio::test]
        async fn a_taken_host_port_fails_the_apply_and_rolls_back() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let forwarder =
                forwarder_answering_in_turn(sock.clone(), vec![(200, ""), IN_USE, (200, "")]);
            let err = match apply_ingress(
                &ControlChannel::Unix(sock),
                PUBLISHED,
                LEASE,
                &ingress(&[18080, 18999]),
                None,
                &[],
            )
            .await
            {
                Err(e) => e,
                Ok(_) => panic!("a taken host port must fail the apply"),
            };

            assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
            assert_eq!(
                port_in_use_refusal(&err),
                Some(minimald_rpc::PortInUseRefusal {
                    port: 18999,
                    box_port: 80,
                    holder: minimald_rpc::PortHolder::Host,
                }),
                "the error carries the typed refusal for the finalize to read"
            );
            assert_eq!(
                err.to_string(),
                "Port 18999 is already in use on this machine by another \
                 program on this machine.\nChoose another host port in --ingress (for \
                 example --ingress 19000:80) or in [network] ingress in \
                 minimal.toml.",
                "the error names the taken port and the next step, and no \
                 forwarder internals"
            );
            let asked = forwarder
                .await
                .expect("the fake forwarder served every round");
            assert_eq!(asked.len(), 3, "expose, expose, rollback: {asked:?}");
            assert!(
                asked[2].contains("127.0.64.9:18080"),
                "the rollback releases the forward that bound: {asked:?}"
            );
        }

        #[tokio::test]
        async fn activation_refused_when_declared_port_is_held_on_a_vm_host_at_publish() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let forwarder = forwarder_answering_in_turn(sock.clone(), vec![IN_USE]);
            let err = match apply_declared(
                &ControlChannel::Unix(sock),
                true,
                PUBLISHED,
                LEASE,
                &ingress(&[18999]),
                None,
                &[],
                &|_| minimald_rpc::PortHolder::Host,
            )
            .await
            {
                Err(e) => e,
                Ok(_) => panic!("a held host port must fail the bind at publish"),
            };
            assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
            assert_eq!(
                err.to_string(),
                "Port 18999 is already in use on this machine by another \
                 program on this machine.\nChoose another host port in --ingress (for \
                 example --ingress 19000:80) or in [network] ingress in \
                 minimal.toml.",
                "the VM-backed refusal is the native refusal's text"
            );
            let asked = forwarder.await.expect("the fake forwarder ran");
            assert_eq!(asked.len(), 1, "one expose and no rollback: {asked:?}");
            assert!(
                asked[0].contains("\"local\":\"127.0.64.9:18999\"")
                    && asked[0].contains("\"remote\":\"100.64.128.10:80\""),
                "the bind names the published address and the handed switch address: {asked:?}"
            );
        }

        #[tokio::test]
        async fn declared_ingress_bound_at_activation() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let forwarder = forwarder_answering_in_turn(
                sock.clone(),
                vec![(200, ""), (500, "proxy already running\n")],
            );
            let control = ControlChannel::Unix(sock);
            let holder_of = |_| minimald_rpc::PortHolder::Host;
            let activated = bind_declared_on(
                &control,
                true,
                PUBLISHED,
                LEASE,
                &ingress(&[18080]),
                &[],
                &holder_of,
            )
            .await
            .unwrap_or_else(|e| panic!("the activation must bind the port: {e}"));
            assert_eq!(activated.len(), 1, "the activation binds the forward");
            assert_eq!(activated[0].local(), "127.0.64.9:18080");
            let attached = apply_declared(
                &control,
                true,
                PUBLISHED,
                LEASE,
                &ingress(&[18080]),
                None,
                &[],
                &holder_of,
            )
            .await
            .unwrap_or_else(|e| panic!("the attach must take the bound forward: {e}"));
            assert_eq!(attached.len(), 1, "the attach tracks the forward");
            assert_eq!(attached[0].local(), "127.0.64.9:18080");
            let asked = forwarder.await.expect("the fake forwarder ran");
            assert_eq!(
                asked.len(),
                2,
                "one expose per round, no rollback: {asked:?}"
            );
            assert!(
                asked[0].contains("\"local\":\"127.0.64.9:18080\"")
                    && asked[0].contains("\"remote\":\"100.64.128.10:80\""),
                "the activation binds the published address toward the switch: {asked:?}"
            );
            assert_eq!(
                asked[0], asked[1],
                "the attach asks for the forward the activation bound"
            );
        }

        #[tokio::test]
        async fn activation_refused_when_declared_port_is_held_not_by_the_forward_bound_at_publish()
        {
            for host_holds_listeners in [true, false] {
                let dir = tempfile::TempDir::new().unwrap();
                let sock = dir.path().join("gvproxy.sock");
                let forwarder = forwarder_answering_in_turn(
                    sock.clone(),
                    vec![(500, "proxy already running\n"), (200, "")],
                );
                let applied = apply_declared(
                    &ControlChannel::Unix(sock),
                    host_holds_listeners,
                    PUBLISHED,
                    LEASE,
                    &ingress(&[18080]),
                    None,
                    &[],
                    &|_| minimald_rpc::PortHolder::Host,
                )
                .await;
                if host_holds_listeners {
                    let bound = applied.expect("the forward bound at publish is the box's own");
                    assert_eq!(bound.len(), 1);
                    assert_eq!(bound[0].local(), "127.0.64.9:18080");
                } else {
                    let Err(err) = applied else {
                        panic!("on a native host a bound listener fails");
                    };
                    assert!(port_in_use_refusal(&err).is_none(), "got: {err}");
                }
                forwarder.abort();
            }
        }

        #[test]
        fn the_probe_names_only_a_port_another_process_holds() {
            let native = ControlChannel::Unix("/nonexistent/gvproxy.sock".into());
            let held = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let held_port = held.local_addr().unwrap().port();
            let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let free_port = free.local_addr().unwrap().port();
            drop(free);

            let mut declared = ingress(&[held_port, free_port]);
            assert_eq!(
                host_ports_in_use(&native, Ipv4Addr::LOCALHOST, &declared, &[]),
                [held_port]
            );
            assert!(
                host_ports_in_use(&native, Ipv4Addr::LOCALHOST, &declared, &[held_port]).is_empty(),
                "a yielded port is the collision report's to name"
            );
            let vm_backed = ControlChannel::Vsock { cid: 2, port: 1024 };
            assert!(
                host_ports_in_use(&vm_backed, Ipv4Addr::LOCALHOST, &declared, &[]).is_empty(),
                "on a VM-backed host the forwarder binds on the host OS, so a \
                 bind in the guest proves nothing and the probe is skipped"
            );
            declared.port_mappings[0].proto = boxes::IpProto::Udp;
            assert!(
                host_ports_in_use(&native, Ipv4Addr::LOCALHOST, &declared, &[]).is_empty(),
                "a UDP mapping is not probed with a TCP bind"
            );
        }

        #[test]
        fn a_port_held_only_for_a_moment_is_not_reported() {
            let native = ControlChannel::Unix("/nonexistent/gvproxy.sock".into());
            let in_use = || Err(io::Error::from(io::ErrorKind::AddrInUse));
            for free_at in 2..=PORT_HELD_BINDS {
                let mut binds = 0;
                assert!(
                    !port_held_by(|| {
                        binds += 1;
                        if binds < free_at { in_use() } else { Ok(()) }
                    }),
                    "a port freed by bind {free_at} is not held by another program"
                );
                assert_eq!(
                    binds, free_at,
                    "the probe stops at the first bind that succeeds"
                );
            }
            let mut binds = 0;
            assert!(
                port_held_by(|| {
                    binds += 1;
                    in_use()
                }),
                "a port that refuses every bind is held"
            );
            assert_eq!(
                binds, PORT_HELD_BINDS,
                "the probe binds before it names a held port"
            );

            let held = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = held.local_addr().unwrap().port();
            let declared = ingress(&[port]);
            let started = std::time::Instant::now();
            assert_eq!(
                host_ports_in_use(&native, Ipv4Addr::LOCALHOST, &declared, &[]),
                [port],
                "a port held across every bind is still reported"
            );
            assert!(
                started.elapsed() >= PORT_HELD_RETRY * (PORT_HELD_BINDS - 1),
                "the probe binds again before it names a held port"
            );
            drop(held);
        }

        #[tokio::test]
        async fn any_other_refusal_still_rolls_back_and_fails() {
            let dir = tempfile::TempDir::new().unwrap();
            let sock = dir.path().join("gvproxy.sock");
            let forwarder = forwarder_answering_in_turn(
                sock.clone(),
                vec![(200, ""), (500, "listen tcp: permission denied")],
            );
            let err = match apply_ingress(
                &ControlChannel::Unix(sock),
                PUBLISHED,
                LEASE,
                &ingress(&[18080, 18181]),
                None,
                &[],
            )
            .await
            {
                Err(e) => e,
                Ok(_) => panic!("a refusal that is not the OS's bind text still fails"),
            };

            assert!(
                !is_address_in_use(&err),
                "a permission-denied refusal is not the bind text: {err}"
            );
            forwarder
                .await
                .expect("the fake forwarder served both rounds");
        }

        #[test]
        fn the_classifier_reads_the_wrappers_own_words() {
            let said = |body: &str| {
                std::io::Error::other(format!(
                    "gvproxy /services/forwarder/expose returned HTTP 500: {body}"
                ))
            };
            assert!(is_address_in_use(&said(
                "listen tcp 127.0.0.1:18999: bind: address already in use"
            )));
            assert!(!is_address_in_use(&said(
                "listen tcp 127.0.0.1:18999: bind: permission denied"
            )));
            assert!(!is_address_in_use(&said("proxy already running")));
            assert!(!is_address_in_use(&std::io::Error::other(
                "connection closed before the answer"
            )));
        }
    }
}
