//! [`network_for`] maps a PTask's network mode to its provider, and [`OwnAddressReporter`] reports an
//! own-address box's lease to the proxy's routing table. The providers lease from the daemon's
//! [`SwitchClient`] and wire a running switch into the sandbox's namespace. They do not own the gvproxy process.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use boxes::{NetworkMode, SessionId};
use sandbox::{
    AbandonFuture, AttachFuture, NetGuard, NetPlan, Network, NetworkError, PlanFuture, Resolver,
    Spawned, TapSpec,
};
use tokio::sync::Mutex;

use crate::net::SwitchClient;
use crate::net::policy::ControlChannel;

/// Reports an own-address box's lease to the proxy's routing table.
/// The registry keys the lease by the stable `SessionId`, so it stays with the session across a rename.
/// A task launch carries none, because a task owns no proxy route.
#[derive(Debug, Clone)]
pub(crate) struct OwnAddressReporter {
    registry: Arc<RwLock<crate::net::dns::HostnameRegistry>>,
    session_id: SessionId,
    /// The box's runtime publishes, shared with its session actor.
    runtime_ingress: RuntimeIngress,
}

/// A runtime publish the switch accepted, with the mapping it published.
pub(crate) struct LiveIngressForward {
    /// The daemon-owned forward: its unexpose releases the port.
    pub(crate) forwarder: crate::net::policy::PortForwarder,
    pub(crate) mapping: minimald_rpc::LiveMapping,
}

impl std::fmt::Debug for LiveIngressForward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveIngressForward")
            .field("mapping", &self.mapping)
            .finish()
    }
}

#[derive(Default)]
struct RuntimeIngressState {
    /// The spawn holding the box's switch address has ended and no new one has attached.
    /// A forward published now would deliver to a lease the switch may have given to another box.
    detached: bool,
    forwards: Vec<LiveIngressForward>,
    /// Declared forwards bound after the attach, for a shared-address port the box took over while it ran.
    /// They come down with the spawn like the attach's own forwards.
    handed: Vec<crate::net::policy::PortForwarder>,
    /// Runtime forwards a move left at the old address because their unbind failed.
    /// Nothing lists them, and they come down with the spawn or the box's stop.
    retired: Vec<crate::net::policy::PortForwarder>,
    /// Clones of the declared forwards this spawn's attach bound, so a move can unbind the one at the old address.
    /// A clone shares its forwarder's revoked mark, so the attach's teardown skips one unbound here.
    attached: Vec<crate::net::policy::PortForwarder>,
}

/// The ports a box published at runtime with `min net expose`, shared between its session actor and the guard
/// of the spawn they deliver to. Leases are per spawn, so the spawn's teardown unbinds these forwards and
/// the next spawn starts with none.
#[derive(Clone, Default)]
pub(crate) struct RuntimeIngress(Arc<std::sync::Mutex<RuntimeIngressState>>);

impl std::fmt::Debug for RuntimeIngress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeIngress")
            .field("mappings", &self.snapshot())
            .finish()
    }
}

impl RuntimeIngress {
    fn state(&self) -> std::sync::MutexGuard<'_, RuntimeIngressState> {
        self.0.lock().expect("runtime ingress lock poisoned")
    }

    /// The live mappings, in publish order.
    pub(crate) fn snapshot(&self) -> Vec<minimald_rpc::LiveMapping> {
        self.state()
            .forwards
            .iter()
            .map(|live| live.mapping.clone())
            .collect()
    }

    pub(crate) fn is_detached(&self) -> bool {
        self.state().detached
    }

    /// Records a publish the switch accepted. Refused, handing the forward back to unbind, when the spawn it
    /// delivers to ended while the publish was in flight.
    pub(crate) fn record(&self, live: LiveIngressForward) -> Result<(), LiveIngressForward> {
        let mut state = self.state();
        if state.detached {
            return Err(live);
        }
        state.forwards.push(live);
        Ok(())
    }

    /// Records a declared port's forward bound at a shared-address hand-over. Refused, handing the forward back
    /// to release, when the spawn it delivers to has ended.
    pub(crate) fn record_handed(
        &self,
        forwarder: crate::net::policy::PortForwarder,
    ) -> Result<(), crate::net::policy::PortForwarder> {
        let mut state = self.state();
        if state.detached {
            return Err(forwarder);
        }
        state.handed.push(forwarder);
        Ok(())
    }

    pub(crate) fn holds_handed(
        &self,
        published: std::net::Ipv4Addr,
        mapping: &boxes::PortMapping,
    ) -> bool {
        self.state()
            .handed
            .iter()
            .any(|forwarder| forwarder.is_forward_of(published, mapping))
    }

    /// Takes the hand-over forwards when the box stops.
    pub(crate) fn take_handed(&self) -> Vec<crate::net::policy::PortForwarder> {
        let mut state = self.state();
        state.attached.clear();
        std::mem::take(&mut state.handed)
    }

    pub(crate) fn record_attached(&self, forwarders: &[crate::net::policy::PortForwarder]) {
        self.state().attached = forwarders.to_vec();
    }

    /// The declared forwards still bound at `address:port`, from the attach and the hand-overs.
    pub(crate) fn declared_at(
        &self,
        address: std::net::Ipv4Addr,
        port: u16,
    ) -> Vec<crate::net::policy::PortForwarder> {
        let host = address.to_string();
        let state = self.state();
        state
            .attached
            .iter()
            .chain(&state.handed)
            .filter(|forwarder| !forwarder.is_revoked())
            .filter(|forwarder| forwarder.host_port() == Some((host.as_str(), port)))
            .cloned()
            .collect()
    }

    pub(crate) fn holds_handed_at(&self, address: std::net::Ipv4Addr, port: u16) -> bool {
        let host = address.to_string();
        self.state()
            .handed
            .iter()
            .any(|forwarder| forwarder.host_port() == Some((host.as_str(), port)))
    }

    /// Takes the hand-over forwards when the spawn ends, and refuses new ones until the next attach.
    pub(crate) fn detach_handed(&self) -> Vec<crate::net::policy::PortForwarder> {
        let mut state = self.state();
        state.detached = true;
        state.attached.clear();
        std::mem::take(&mut state.handed)
    }

    fn attached(&self) {
        self.state().detached = false;
    }

    /// Takes every runtime forward for the guard to unbind, and refuses publishes until the next attach.
    pub(crate) fn detach(&self) -> Vec<crate::net::policy::PortForwarder> {
        let mut state = self.state();
        state.detached = true;
        let retired = std::mem::take(&mut state.retired);
        std::mem::take(&mut state.forwards)
            .into_iter()
            .map(|live| live.forwarder)
            .chain(retired)
            .collect()
    }

    /// The internal port and protocol of each runtime forward bound at `address`.
    pub(crate) fn bound_at(&self, address: std::net::Ipv4Addr) -> Vec<(u16, boxes::IpProto)> {
        let host = address.to_string();
        self.state()
            .forwards
            .iter()
            .filter(|live| {
                live.forwarder
                    .host_port()
                    .is_some_and(|(bound, _)| bound == host)
            })
            .map(|live| (live.mapping.internal_port, live.mapping.proto))
            .collect()
    }

    /// Replaces the forward for `moved`'s port bound at `from` with `moved`, and returns the old one.
    /// The row keeps its admission state, because the gate names the port, not the address. Refused, handing
    /// `moved` back, when the spawn has ended or no forward for the port stands at `from`.
    pub(crate) fn rebind(
        &self,
        from: std::net::Ipv4Addr,
        mut moved: LiveIngressForward,
    ) -> Result<LiveIngressForward, LiveIngressForward> {
        let host = from.to_string();
        let mut state = self.state();
        if state.detached {
            return Err(moved);
        }
        let Some(standing) = state.forwards.iter_mut().find(|live| {
            live.mapping.internal_port == moved.mapping.internal_port
                && live
                    .forwarder
                    .host_port()
                    .is_some_and(|(bound, _)| bound == host)
        }) else {
            return Err(moved);
        };
        moved.mapping.pending = standing.mapping.pending;
        Ok(std::mem::replace(standing, moved))
    }

    /// Keeps a forward whose unbind failed during a move, so the spawn's end or the box's stop unbinds it.
    /// Refused, handing it back, when the spawn has ended.
    pub(crate) fn retire(
        &self,
        forwarder: crate::net::policy::PortForwarder,
    ) -> Result<(), crate::net::policy::PortForwarder> {
        let mut state = self.state();
        if state.detached {
            return Err(forwarder);
        }
        state.retired.push(forwarder);
        Ok(())
    }

    /// Takes the runtime forward published for `port`, or `None` when a spawn's end took it first.
    /// It returns the whole forward, so an unbind the switch refuses can [`Self::record`] it back as published.
    pub(crate) fn take(&self, port: u16) -> Option<LiveIngressForward> {
        let mut state = self.state();
        let position = state
            .forwards
            .iter()
            .position(|live| live.mapping.internal_port == port)?;
        Some(state.forwards.remove(position))
    }

    pub(crate) fn take_all(&self) -> Vec<crate::net::policy::PortForwarder> {
        let mut state = self.state();
        let retired = std::mem::take(&mut state.retired);
        std::mem::take(&mut state.forwards)
            .into_iter()
            .map(|live| live.forwarder)
            .chain(retired)
            .collect()
    }
}

impl OwnAddressReporter {
    #[must_use]
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn new(
        registry: Arc<RwLock<crate::net::dns::HostnameRegistry>>,
        session_id: SessionId,
    ) -> Self {
        Self {
            registry,
            session_id,
            runtime_ingress: RuntimeIngress::default(),
        }
    }

    #[must_use]
    pub(crate) fn with_runtime_ingress(mut self, runtime_ingress: RuntimeIngress) -> Self {
        self.runtime_ingress = runtime_ingress;
        self
    }

    pub(crate) fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub(crate) fn runtime_ingress(&self) -> RuntimeIngress {
        self.runtime_ingress.clone()
    }

    pub(crate) fn registry(&self) -> Arc<RwLock<crate::net::dns::HostnameRegistry>> {
        Arc::clone(&self.registry)
    }

    /// Reports `lease` with the box's external to internal ingress port map, and registers `session_name`
    /// against it. The lease is always recorded. On a native host the registration follows it only where the
    /// box has a published address.
    pub(crate) fn report(&self, session_name: &str, lease: Ipv4Addr, ports: BTreeMap<u16, u16>) {
        let mut registry = self
            .registry
            .write()
            .expect("hostname registry lock poisoned");
        registry.report_own_address(self.session_id, session_name, lease, ports);
        drop(registry);
        self.runtime_ingress.attached();
    }

    /// Marks this box as attaching with no lease reported yet. While the mark stands, the hostname proxy
    /// refuses a peer off the node, because it cannot tell this box's connections from one.
    /// [`Self::report`] and [`Self::attach_ended`] end the mark.
    pub(crate) fn attach_started(&self) {
        self.registry
            .write()
            .expect("hostname registry lock poisoned")
            .begin_lease_attach(self.session_id);
    }

    /// Ends the mark for an attach that failed or was abandoned before it reported a lease.
    pub(crate) fn attach_ended(&self) {
        self.registry
            .write()
            .expect("hostname registry lock poisoned")
            .end_lease_attach(self.session_id);
    }

    /// The lease the attach reported ([`Self::report`]), or `None` before one. On a VM host the daemon builds
    /// the tap after the spawn ([`TapMechanism::Privileged`]), so the plan carries no tap to read it from.
    pub(crate) fn lease(&self) -> Option<Ipv4Addr> {
        self.registry
            .read()
            .expect("hostname registry lock poisoned")
            .own_lease(self.session_id)
    }

    /// The host loopback address the box's declaration publishes on, or `None` when no creator handed one.
    /// The daemon has no address of its own to stand in, so a box with none fails its attach instead of
    /// publishing at a default.
    pub(crate) fn published_address(&self) -> Option<Ipv4Addr> {
        self.registry
            .read()
            .expect("hostname registry lock poisoned")
            .published_own_address(self.session_id)
    }

    /// The ports this box yields at a shared address, each with the box holding it, so the attach skips those forwards.
    pub(crate) fn shared_port_collisions(&self) -> Vec<crate::net::dns::SharedPortCollision> {
        self.registry
            .read()
            .expect("hostname registry lock poisoned")
            .shared_port_collisions(self.session_id)
    }

    /// Withdraws `session_name`'s box name if this session still owns it, so a failed attach leaves no name
    /// claiming reachability over ports that are not.
    pub(crate) fn withdraw(&self, session_name: &str) {
        let mut registry = self
            .registry
            .write()
            .expect("hostname registry lock poisoned");
        registry.withdraw_own_name(self.session_id, session_name);
    }
}

/// The box's switch lease for the listen watcher. It is the plan's tap address, or on a VM host, whose
/// privileged tap leaves the plan without one, the lease the attach reported. `None` for a box with neither.
pub(crate) fn attached_lease(
    plan: &NetPlan,
    own_address: Option<&OwnAddressReporter>,
) -> Option<Ipv4Addr> {
    plan.tap()
        .map(|tap| tap.address)
        .or_else(|| own_address.and_then(OwnAddressReporter::lease))
}

/// The network provider for `mode`. An unrecognised mode (`NetworkMode` is `#[non_exhaustive]`) gets the
/// empty namespace.
///
/// `policy` is the launch's whole session policy, which the own-IP relay gate applies to egress and to
/// inbound ports. `None` attaches ungated. `own_address` is the registry handle an own-address launch
/// reports its lease through. `box_addresses` holds the addresses the VM host handed the box's
/// registration, and an `OwnIp` PTask attaches at that switch address instead of drawing one, because the
/// host-side table's row is keyed by it. `decision` is the verdict decision this launch read for the box
/// before reserving anything, never another launch's. A task launch goes through [`task_network_for`].
pub(crate) fn network_for(
    mode: NetworkMode,
    switch: &Arc<Mutex<SwitchClient>>,
    identity: &str,
    policy: Option<boxes::BoxPolicy>,
    own_address: Option<OwnAddressReporter>,
    box_addresses: Option<boxes::BoxAddresses>,
    decision: Option<crate::net::classifier::Decision>,
) -> Arc<dyn Network> {
    match mode {
        NetworkMode::HostNet => Arc::new(HostIpAddressNetwork {
            switch: Arc::clone(switch),
            verdict: host_address_verdict(policy.as_ref().and_then(|p| p.egress.as_ref())),
            decision,
            steering: steering_seed(identity, policy.as_ref()),
            seams: SteeringSeams::default(),
            answerer: std::sync::Mutex::new(None),
        }),
        NetworkMode::OwnIp => Arc::new(OwnIpNetwork {
            switch: Arc::clone(switch),
            identity: identity.to_string(),
            policy,
            own_address,
            box_addresses,
            task_slots: None,
            reserved: std::sync::Mutex::new(None),
        }),
        _ => Arc::new(sandbox::NoNet),
    }
}

/// [`network_for`] for a task run. An `OwnIp` task attaches at one of `task_addresses`, the addresses the VM
/// host registered with its session's box, never at the box's own address or one it draws. With none it
/// draws, which only a native switch does ([`SwitchClient::attach_task_slot`]).
///
/// A `HostNet` task runs in its box's existing leaf, so its plan follows `box_verdict` and `decision`.
/// Without a box leaf it gets the plan [`network_for`] builds from the policy. Every other mode is
/// [`network_for`]'s with no reporter and no box addresses, because a task owns no proxy route.
pub(crate) fn task_network_for(
    mode: NetworkMode,
    switch: &Arc<Mutex<SwitchClient>>,
    identity: &str,
    policy: Option<boxes::BoxPolicy>,
    task_addresses: Vec<std::net::Ipv4Addr>,
    box_verdict: Option<sandbox::config::Verdict>,
    decision: Option<crate::net::classifier::Decision>,
) -> Arc<dyn Network> {
    match (mode, box_verdict) {
        (NetworkMode::HostNet, Some(verdict)) => Arc::new(HostIpAddressNetwork {
            switch: Arc::clone(switch),
            verdict,
            decision,
            steering: steering_seed(identity, policy.as_ref()),
            seams: SteeringSeams::default(),
            answerer: std::sync::Mutex::new(None),
        }),
        (NetworkMode::OwnIp, _) => Arc::new(OwnIpNetwork {
            switch: Arc::clone(switch),
            identity: identity.to_string(),
            policy,
            own_address: None,
            box_addresses: None,
            task_slots: Some(task_addresses),
            reserved: std::sync::Mutex::new(None),
        }),
        _ => network_for(mode, switch, identity, policy, None, None, None),
    }
}

/// A host-address box shares the daemon host's network namespace, so its plan is [`sandbox::HostNet`],
/// except in two cases.
/// On a VM host the shared namespace is the guest's and the host's resolver is unreachable from it, so the
/// plan points the resolver at the node's DNS layer at the switch gateway, for every host-address box there.
/// The guest's table admits the gateway on DNS's port as a deny-all box's one carve-out.
/// On a native host under a deny-all declaration the plan points the resolver at the box zone's answerer,
/// the one destination the deny rule admits, instead of the host's own.
struct HostIpAddressNetwork {
    switch: Arc<Mutex<SwitchClient>>,
    /// The cohort subtree the declaration places the box's leaf in, deny when it admits no destination.
    /// Decided before the box's first process exists, because the plan is built before the spawn.
    verdict: sandbox::config::Verdict,
    /// The verdict decision this launch read before reserving the plan, so the plan never follows a
    /// concurrent launch's reading. A task carries its box's decision when its caller holds one.
    decision: Option<crate::net::classifier::Decision>,
    /// The box's steered names, or `None` when its spec declares no credentialed upstream or its steering
    /// is not `dns` or `both`.
    steering: Option<SteeringSeed>,
    /// Where the steering answerer binds, asks and fences. The defaults are production's and a test replaces them.
    seams: SteeringSeams,
    /// The steering answerer the plan started, until attach hands it to
    /// the guard or abandon stops it.
    answerer: std::sync::Mutex<Option<crate::net::dns::SteeringAnswerer>>,
}

/// What a host-address box's steering answerer is built from: the box's name for its log lines, and its
/// steered names, the GitHub module's hosts and the host of each store-rule upstream its policy carries.
#[derive(Debug, Clone)]
struct SteeringSeed {
    box_label: String,
    names: Vec<String>,
}

/// The steering seed for a box with `policy`, or `None` when its own spec declares no credentialed upstream
/// or its steering needs no resolver. Only a box whose own spec steers gets one, so no other process of the
/// shared namespace is steered.
fn steering_seed(identity: &str, policy: Option<&boxes::BoxPolicy>) -> Option<SteeringSeed> {
    let declaration = policy?.credentialed_upstream.as_ref()?;
    if !declaration.bep.resolved_steering().needs_resolver() {
        return None;
    }
    let names = bep::module::GITHUB
        .hosts
        .iter()
        .map(|authority| authority.host.to_string())
        .chain(declaration.store_upstream_hosts().map(str::to_string))
        .collect();
    Some(SteeringSeed {
        box_label: identity.to_string(),
        names,
    })
}

/// The steering answerer's outside world: the port it binds, the node's resolver it forwards to, the
/// proxy's listener state, and the `nft` that fences it. `None` for the resolver and the listener state
/// means the switch gateway's resolver and the switch's one listener state.
#[derive(Debug, Clone)]
struct SteeringSeams {
    port: u16,
    upstream: Option<std::net::SocketAddr>,
    listener: Option<crate::net::dns::ProxyListenerState>,
    nft: std::path::PathBuf,
}

impl Default for SteeringSeams {
    fn default() -> Self {
        Self {
            port: crate::net::dns::STEERING_ANSWERER_PORT,
            upstream: None,
            listener: None,
            nft: std::path::PathBuf::from(crate::net::classifier::GUEST_NFT),
        }
    }
}

/// Holds a steered box's answerer and its fence while the box runs, and removes both at teardown.
struct SteeringGuard {
    answerer: Option<crate::net::dns::SteeringAnswerer>,
    nft: std::path::PathBuf,
}

impl NetGuard for SteeringGuard {
    fn teardown(
        self: Box<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
            let Some(answerer) = self.answerer else {
                return;
            };
            let address = *answerer.bound().ip();
            drop(answerer);
            crate::net::classifier::unfence_steering_answerer(&self.nft, address).await;
        })
    }
}

impl std::fmt::Debug for HostIpAddressNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostIpAddressNetwork")
            .finish_non_exhaustive()
    }
}

/// The cohort subtree a host-address box's declaration places its leaf in: deny when it admits no
/// destination, allow otherwise. The session launcher places the leaf. The provider selects the subtree,
/// because the box's plan follows the same verdict its connections do.
fn host_address_verdict(declaration: Option<&boxes::EgressPolicy>) -> sandbox::config::Verdict {
    crate::net::classifier::verdict_of(declaration)
}

impl Network for HostIpAddressNetwork {
    /// Reads the switch's transport. Nothing attaches, so no gvproxy process starts or stops.
    fn plan(&self) -> PlanFuture<'_> {
        Box::pin(async move {
            let shuttle = {
                let s = self.switch.lock().await;
                match s.transport() {
                    crate::net::SwitchTransport::HostShuttle { cid, port } => Some((cid, port)),
                    crate::net::SwitchTransport::LocalSpawn => None,
                }
            };
            let vm_host = shuttle.is_some();
            if !vm_host {
                // A native deny-all box resolves through the box zone's answerer, never the host's resolver. The host's
                // resolver forwards any name upstream, which would hand the box everything outside through the one
                // destination the deny rule admits. `/etc/resolv.conf` can name only an address, so the plan names the
                // answerer's address and the port stays the answerer's own.
                if self.verdict == sandbox::config::Verdict::Deny {
                    // With a table that decides per box, a carve-out naming a stale answerer, or none, refuses the box.
                    // The resolver is the live bind's address, never a constant.
                    let live = crate::net::classifier::live_answerer();
                    if let Some(decision) = self
                        .decision
                        .as_ref()
                        .filter(|decision| decision.can_decide_per_box())
                        && let Some(refusal) = crate::net::classifier::stale_carve_out_refusal(
                            decision.carve_out(),
                            live,
                        )
                    {
                        return Err(NetworkError::new(std::io::Error::other(refusal)));
                    }
                    let answerer = match live {
                        Some(std::net::SocketAddr::V4(bound)) => *bound.ip(),
                        _ => crate::net::classifier::ANSWERER_ADDRESS,
                    };
                    return Ok(NetPlan::host().with_resolver(Resolver::Nameservers(vec![answerer])));
                }
                return sandbox::HostNet.plan().await;
            }
            // On a VM host 127.0.0.1 in the shared namespace is the guest's loopback and the host's resolver is
            // unreachable, so `/etc/hosts` cannot help. The node's DNS layer answers at the gateway, and
            // `Resolver::Nameservers` replaces whatever the rootfs ships. Every host-address box takes this path,
            // deny-all or not. Its lookups leave the guest through the daemon's own relay
            // ([`crate::net::switch::spawn_node_relay`]), which carries the node's DNS layer. In a guest that decides
            // per box the table steers a deny-all box's lookups onto the guest's DNS listener, which refuses every
            // name outside the zone. A guest that decides nothing refuses the box before a plan is asked for.
            let subnet = { self.switch.lock().await.subnet() };
            let ns = subnet.dns_server();
            // A box whose own spec steers resolves through its own answerer. It answers steered names with the
            // proxy's address and forwards every other name to the node's DNS layer at the same gateway.
            let (Some(seed), Some((cid, port))) = (self.steering.as_ref(), shuttle) else {
                return Ok(NetPlan::host().with_resolver(Resolver::Nameservers(vec![ns])));
            };
            let listener = self.seams.listener.clone().unwrap_or_else(|| {
                crate::net::dns::ProxyListenerState::for_switch(
                    &crate::net::policy::ControlChannel::Vsock { cid, port },
                )
            });
            let plan = crate::net::dns::SteeringPlan::new(
                seed.box_label.clone(),
                seed.names.iter().map(String::as_str),
                subnet.box_egress_proxy_address(),
                listener,
                self.seams
                    .upstream
                    .unwrap_or_else(|| std::net::SocketAddr::new(ns.into(), 53)),
            );
            // Fail closed: a box whose steered names would reach real DNS
            // is not started.
            let answerer = crate::net::dns::SteeringAnswerer::start(plan, self.seams.port)
                .await
                .map_err(|error| {
                    NetworkError::new(std::io::Error::other(format!(
                        "cannot start the DNS answerer that sends this box's GitHub \
                         lookups to the Box Egress Proxy: {error}"
                    )))
                })?;
            let bound = answerer.bound();
            // Fail closed: until attach knows the box's leaf, no leaf
            // reaches the answerer. A box whose answerer cannot be closed
            // is not started.
            if let Err(error) = crate::net::classifier::close_steering_answerer(
                &self.seams.nft,
                *bound.ip(),
                bound.port(),
            )
            .await
            {
                drop(answerer);
                crate::net::classifier::unfence_steering_answerer(&self.seams.nft, *bound.ip())
                    .await;
                return Err(NetworkError::new(std::io::Error::other(format!(
                    "cannot keep other processes away from the DNS answerer that sends \
                     this box's GitHub lookups to the Box Egress Proxy: {error}"
                ))));
            }
            let address = *bound.ip();
            *self
                .answerer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(answerer);
            Ok(NetPlan::host().with_resolver(Resolver::Nameservers(vec![address])))
        })
    }

    /// Fences the steering answerer to the box's own leaf and hands both to the guard. A fence that cannot be
    /// set fails the attach and stops the answerer, so no other process of the guest can use it as a relay or
    /// read the box's steered answers.
    fn attach(&self, spawned: Spawned) -> AttachFuture<'_> {
        Box::pin(async move {
            let answerer = self
                .answerer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(bound) = answerer
                .as_ref()
                .map(crate::net::dns::SteeringAnswerer::bound)
                && let Err(error) = crate::net::classifier::fence_steering_answerer(
                    &self.seams.nft,
                    *bound.ip(),
                    bound.port(),
                    spawned.netns_pid(),
                )
                .await
            {
                drop(answerer);
                crate::net::classifier::unfence_steering_answerer(&self.seams.nft, *bound.ip())
                    .await;
                return Err(NetworkError::new(std::io::Error::other(format!(
                    "cannot limit the DNS answerer that sends this box's GitHub lookups \
                     to the Box Egress Proxy to this box alone: {error}"
                ))));
            }
            Ok(Box::new(SteeringGuard {
                answerer,
                nft: self.seams.nft.clone(),
            }) as Box<dyn NetGuard>)
        })
    }

    /// Stops the steering answerer and removes its closed fence when no attach follows.
    fn abandon(&self) -> AbandonFuture<'_> {
        let answerer = self
            .answerer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        Box::pin(async move {
            let Some(answerer) = answerer else {
                return;
            };
            let address = *answerer.bound().ip();
            drop(answerer);
            crate::net::classifier::unfence_steering_answerer(&self.seams.nft, address).await;
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TapMechanism {
    /// The sandbox layer builds it *inside* the PTask's own network namespace,
    /// rootless, and hands the descriptor out.
    InNamespace,
    /// The daemon builds it in its own namespace under `CAP_NET_ADMIN` and moves
    /// it in with `ip`, after the process exists.
    Privileged,
}

/// Which mechanism builds this PTask's tap, decided from the control channel once, before the sandbox starts.
///
/// In the x86_64 KVM guest, asking RustSlirp for a tap yields no descriptor and takes the container
/// supervisor with it, so there is no namespace to fall back into. `Privileged` execs `ip`/`nsenter` with
/// `CAP_NET_ADMIN`, so it is used only inside a microVM whose network the daemon owns.
fn tap_mechanism(control: &ControlChannel) -> TapMechanism {
    match control {
        // minimald is root in a guest whose network it owns outright.
        ControlChannel::Vsock { .. } => TapMechanism::Privileged,
        // Unprivileged on a native host. There is no catch-all arm, so a new transport must decide this.
        ControlChannel::Unix(_) => TapMechanism::InNamespace,
    }
}

fn own_ip_plan(
    subnet: crate::net::SwitchSubnet,
    lease_ip: std::net::Ipv4Addr,
    mechanism: TapMechanism,
) -> NetPlan {
    let plan = match mechanism {
        TapMechanism::InNamespace => NetPlan::isolated_with_tap(TapSpec {
            address: lease_ip,
            netmask: subnet.netmask(),
            gateway: subnet.gateway(),
            // Must match the relay's frame buffer.
            mtu: crate::net::DEFAULT_MTU,
        }),
        TapMechanism::Privileged => NetPlan::isolated(),
    };
    // A fresh netns cannot reach the host's stub resolver, and the switch answers DNS at the gateway.
    plan.with_resolver(Resolver::Nameservers(vec![subnet.dns_server()]))
}

/// Creates a tap in the daemon's own network namespace, moves it into the
/// PTask's, and configures it there — the [`TapMechanism::Privileged`] path.
async fn privileged_tap(
    lease: crate::net::PtaskLease,
    subnet: crate::net::SwitchSubnet,
    netns_pid: u32,
) -> std::io::Result<std::os::fd::OwnedFd> {
    // Check the destination before making anything: a tap made for a namespace
    // that is already gone is left in the daemon's own, holding its name.
    let netns = format!("/proc/{netns_pid}/ns/net");
    if !std::path::Path::new(&netns).exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "the box's sandbox exited before its network could be set up \
                 ({netns} does not exist)"
            ),
        ));
    }
    // Unique across every subnet the switch accepts (`/8` to `/29`), within
    // the 15-char `IFNAMSIZ` limit.
    let o = lease.ip.octets();
    let tap = format!("mtap{}_{}_{}", o[1], o[2], o[3]);
    let tap_fd = crate::net::switch::open_tap(&tap)?;
    crate::net::switch::move_tap_into_netns(&tap, netns_pid, lease, subnet).await?;
    Ok(tap_fd)
}

/// What [`OwnIpNetwork::plan`] reserved, waiting for an attach or an abandon.
#[derive(Debug, Clone)]
struct Reserved {
    /// The full lease: the privileged mechanism needs the MAC too.
    lease: crate::net::PtaskLease,
    subnet: crate::net::SwitchSubnet,
    /// gvproxy's control channel: a local socket on a native host, host vsock on a VM host.
    control: ControlChannel,
    /// Decided with the plan, so `attach` cannot reach a different conclusion
    /// than the plan the sandbox was built from.
    mechanism: TapMechanism,
}

/// An own-IP network: leases an address from the per-host gvproxy switch before the sandbox starts, then
/// relays the sandbox's own tap onto that switch, gated by the session's policy.
struct OwnIpNetwork {
    switch: Arc<Mutex<SwitchClient>>,
    /// Registered as the PTask's `*.min.internal` hostname on attach.
    identity: String,
    /// The launch's whole session policy, carried into the relay gate.
    policy: Option<boxes::BoxPolicy>,
    /// The registry handle the lease is reported through on attach.
    /// `None` for a task launch, which owns no proxy route.
    own_address: Option<OwnAddressReporter>,
    /// The addresses the VM host handed this box's registration. The PTask attaches at the switch address
    /// instead of drawing one, because the host-side table's row is keyed by it, and the host names the box
    /// by the published loopback address. `None` for an unregistered launch, which draws on a native switch
    /// and is refused on a VM host's.
    box_addresses: Option<boxes::BoxAddresses>,
    /// For a task launch, the task addresses the VM host registered with the session's box.
    /// The PTask attaches at the first one no task run holds. `None` for a box's own launch.
    task_slots: Option<Vec<std::net::Ipv4Addr>>,
    /// Taken by `plan`, taken back out by `attach` or `abandon`. A `std` mutex,
    /// never held across an await, so a cancelled launch cannot leak it.
    reserved: std::sync::Mutex<Option<Reserved>>,
}

impl std::fmt::Debug for OwnIpNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnIpNetwork")
            .field("identity", &self.identity)
            .field("has_policy", &self.policy.is_some())
            .field("handed_addresses", &self.box_addresses.is_some())
            .field("task_slots", &self.task_slots)
            .finish_non_exhaustive()
    }
}

impl Network for OwnIpNetwork {
    /// Leases an address and makes sure the switch is up, then describes the tap the sandbox layer builds.
    /// It runs before the process starts, because the sandbox layer assigns the address as it creates the tap.
    /// The lease is the host's handed address for a registered box, a free task address for a task launch, and
    /// otherwise a self-allocated one, which only a native switch draws.
    fn plan(&self) -> PlanFuture<'_> {
        Box::pin(async move {
            // From here until the attach reports the lease, the box's connections come from a lease the node does
            // not hold. A failed plan never reaches `attach` or `abandon`, so it ends the mark itself.
            if let Some(own_address) = &self.own_address {
                own_address.attach_started();
            }
            let planned = self.reserve().await;
            if planned.is_err()
                && let Some(own_address) = &self.own_address
            {
                own_address.attach_ended();
            }
            planned
        })
    }

    /// Relays the sandbox's tap onto the switch and applies its ingress. The reservation is read, not taken,
    /// until the attach succeeds, so a failed attach leaves the release to [`abandon`](Self::abandon).
    fn attach(&self, spawned: Spawned) -> AttachFuture<'_> {
        Box::pin(async move {
            let attached = self.attach_reserved(spawned).await;
            // A successful attach ended the mark when it reported the lease. A failed one ends it here.
            if attached.is_err()
                && let Some(own_address) = &self.own_address
            {
                own_address.attach_ended();
            }
            attached
        })
    }

    /// Gives the lease back. The sandbox layer runs this on every path out of a launch that does not reach
    /// `attach`. The detach releases the lease with the count, so no lease stays in the static-lease table for
    /// a tap nothing holds, which lets the same box re-attach with its handed address.
    fn abandon(&self) -> AbandonFuture<'_> {
        Box::pin(async move {
            // An abandoned launch reports no lease.
            if let Some(own_address) = &self.own_address {
                own_address.attach_ended();
            }
            let Some(reserved) = self
                .reserved
                .lock()
                .expect("reserved mutex poisoned")
                .take()
            else {
                // The plan failed or an attach took it; detaching anyway would
                // decrement the switch's count below the truth.
                return;
            };
            if let Err(e) = self.switch.lock().await.detach(reserved.lease).await {
                tracing::warn!(error = %e, "detaching OwnIp PTask after an abandoned launch");
            }
        })
    }
}

impl OwnIpNetwork {
    async fn reserve(&self) -> Result<NetPlan, NetworkError> {
        let (lease, control, subnet) = {
            let mut s = self.switch.lock().await;
            let subnet = s.subnet();
            let attach = match (self.box_addresses.as_ref(), self.task_slots.as_deref()) {
                (Some(handed), _) => s
                    .attach_handed(handed.switch_address)
                    .await
                    .map_err(NetworkError::new)?,
                (None, Some(slots)) => {
                    s.attach_task_slot(slots).await.map_err(NetworkError::new)?
                }
                // A native box takes the lease its finalize drew, when one
                // stands, with the forwards bound toward it.
                (None, None) => s
                    .attach_drawn(self.own_address.as_ref().map(|own| own.session_id))
                    .await
                    .map_err(NetworkError::new)?,
            };
            let control = match s.transport() {
                crate::net::SwitchTransport::LocalSpawn => ControlChannel::Unix(s.control_socket()),
                crate::net::SwitchTransport::HostShuttle { cid, port } => {
                    ControlChannel::Vsock { cid, port }
                }
            };
            (attach.lease, control, subnet)
        };

        let mechanism = tap_mechanism(&control);
        *self.reserved.lock().unwrap() = Some(Reserved {
            lease,
            subnet,
            control,
            mechanism,
        });
        Ok(own_ip_plan(subnet, lease.ip, mechanism))
    }

    async fn attach_reserved(
        &self,
        mut spawned: Spawned,
    ) -> Result<Box<dyn NetGuard>, NetworkError> {
        let Some(reserved) = self.reserved.lock().unwrap().clone() else {
            return Err(NetworkError::new(std::io::Error::other(
                "own-IP attach without a plan: nothing was leased",
            )));
        };

        // The mechanism `plan` chose; only the matching branch can succeed.
        let tap_fd = match reserved.mechanism {
            TapMechanism::InNamespace => {
                let Some(fd) = spawned.take_tap_fd() else {
                    // Report what building one in-namespace needs: which
                    // capability is missing separates a kernel-config
                    // problem from a policy one.
                    let tun = std::path::Path::new("/dev/net/tun").exists();
                    let userns = sandbox::user_namespaces_restriction()
                        .map_or_else(|| "available".to_string(), |r| r.to_string());
                    return Err(NetworkError::new(std::io::Error::other(format!(
                        "the box's sandbox could not create its network device \
                         (/dev/net/tun present: {tun}; user namespaces: {userns})"
                    ))));
                };
                fd
            }
            TapMechanism::Privileged => {
                privileged_tap(reserved.lease, reserved.subnet, spawned.netns_pid())
                    .await
                    .map_err(NetworkError::new)?
            }
        };

        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &self.switch,
            tap_fd,
            reserved.control,
            reserved.lease,
            &self.identity,
            self.policy.as_ref(),
            self.own_address.as_ref(),
            self.box_addresses.is_some()
                || self
                    .task_slots
                    .as_ref()
                    .is_some_and(|slots| !slots.is_empty()),
        )
        .await
        .map_err(NetworkError::new)?;
        // Committed: the guard owns the release from here.
        self.reserved.lock().unwrap().take();
        Ok(Box::new(guard) as Box<dyn NetGuard>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A switch whose attach and detach are pure bookkeeping, because `HostShuttle` leaves the gvproxy process
    /// to `minvmd`. It lets the daemon draw, which a VM host's switch never does in production.
    fn counting_switch() -> Arc<Mutex<SwitchClient>> {
        Arc::new(Mutex::new(
            SwitchClient::new("/usr/bin/gvproxy", "/run/minimal/gvproxy")
                .with_transport(crate::net::SwitchTransport::HostShuttle {
                    cid: crate::net::VSOCK_HOST_CID,
                    port: crate::net::VSOCK_GVPROXY_SHUTTLE_PORT,
                })
                .allowing_self_allocation(),
        ))
    }

    #[tokio::test]
    async fn every_mode_gets_its_provider() {
        let switch = counting_switch();

        let host = network_for(NetworkMode::HostNet, &switch, "s", None, None, None, None)
            .plan()
            .await
            .unwrap();
        assert!(!host.isolates_netns());
        // The fixture's switch is a `HostShuttle`, a VM host, so the box resolves through the node's DNS layer.
        // The native case is `host_min_internal_resolves_to_host_reach_address_per_mode`.
        assert_eq!(
            host.resolver(),
            &Resolver::Nameservers(vec![crate::net::SwitchSubnet::default().dns_server()])
        );

        let no_net = network_for(NetworkMode::NoNet, &switch, "s", None, None, None, None)
            .plan()
            .await
            .unwrap();
        assert!(no_net.isolates_netns() && no_net.tap().is_none());
        assert_eq!(no_net.resolver(), &Resolver::None);

        let own_ip = network_for(NetworkMode::OwnIp, &switch, "s", None, None, None, None);
        assert!(own_ip.plan().await.unwrap().isolates_netns());
        assert_eq!(switch.lock().await.attached(), 1, "own-IP takes a lease");
        own_ip.abandon().await;
        assert_eq!(switch.lock().await.attached(), 0);
    }

    #[test]
    fn the_control_channel_decides_the_tap_mechanism() {
        assert_eq!(
            tap_mechanism(&ControlChannel::Vsock { cid: 2, port: 1024 }),
            TapMechanism::Privileged
        );
        assert_eq!(
            tap_mechanism(&ControlChannel::Unix("/run/gvproxy.sock".into())),
            TapMechanism::InNamespace
        );
    }

    /// The plan asks the sandbox layer for a tap only when the sandbox layer builds it. In the x86_64 KVM
    /// guest, asking RustSlirp for one it cannot build destroys the container supervisor.
    #[test]
    fn the_plan_asks_for_a_tap_only_where_the_sandbox_builds_one() {
        let subnet = crate::net::SwitchSubnet::default();
        let ip = std::net::Ipv4Addr::new(100, 64, 0, 9);

        let rootless = own_ip_plan(subnet, ip, TapMechanism::InNamespace);
        let privileged = own_ip_plan(subnet, ip, TapMechanism::Privileged);
        assert!(rootless.tap().is_some());
        assert!(
            privileged.tap().is_none(),
            "the daemon builds this one itself"
        );
        assert!(privileged.isolates_netns() && rootless.isolates_netns());
        assert_eq!(privileged.resolver(), rootless.resolver());
    }

    /// A VM host's privileged-tap plan carries no tap, so the listen watcher's lease comes from the attach's
    /// report. Without it no listen of a VM box ever publishes.
    #[test]
    fn a_privileged_tap_box_reads_its_lease_from_the_attach_report() {
        let subnet = crate::net::SwitchSubnet::default();
        let lease = std::net::Ipv4Addr::new(100, 64, 128, 5);
        let registry = Arc::new(RwLock::new(crate::net::dns::HostnameRegistry::new(
            "dev", false,
        )));
        let reporter = OwnAddressReporter::new(registry, SessionId::nil());
        let privileged = own_ip_plan(subnet, lease, TapMechanism::Privileged);

        assert_eq!(
            attached_lease(&privileged, Some(&reporter)),
            None,
            "nothing is reported before the attach"
        );
        reporter.report("vm-box", lease, BTreeMap::new());
        assert_eq!(
            attached_lease(&privileged, Some(&reporter)),
            Some(lease),
            "the privileged plan has no tap, so the attach's reported lease is the box's"
        );
        let respawned = std::net::Ipv4Addr::new(100, 64, 128, 9);
        reporter.report("vm-box", respawned, BTreeMap::new());
        assert_eq!(
            attached_lease(&privileged, Some(&reporter)),
            Some(respawned),
            "a respawned box's watcher reads the lease its own attach reported"
        );
        let rootless = own_ip_plan(subnet, lease, TapMechanism::InNamespace);
        assert_eq!(attached_lease(&rootless, None), Some(lease));
        assert_eq!(attached_lease(&NetPlan::isolated(), None), None);
    }

    #[test]
    fn own_ip_resolver_points_at_the_switch() {
        let subnet = crate::net::SwitchSubnet::default();
        let lease = std::net::Ipv4Addr::new(100, 64, 0, 7);
        let plan = own_ip_plan(subnet, lease, TapMechanism::InNamespace);

        assert_eq!(
            plan.resolver(),
            &Resolver::Nameservers(vec![subnet.dns_server()])
        );
        // gvproxy answers DNS on the gateway; two accessors that could drift.
        assert_eq!(subnet.dns_server(), subnet.gateway());

        assert!(plan.isolates_netns());
        let tap = plan.tap().expect("own-IP gets a tap");
        assert_eq!(tap.address, lease);
        assert_eq!(tap.netmask, subnet.netmask());
        assert_eq!(tap.gateway, subnet.gateway());
        assert_eq!(tap.mtu, crate::net::DEFAULT_MTU);
    }

    #[tokio::test]
    async fn failed_attach_releases_the_switch_once() {
        let switch = counting_switch();
        let before = switch.lock().await.attached();

        let net = network_for(NetworkMode::OwnIp, &switch, "s", None, None, None, None);
        net.plan().await.expect("planning leases an address");
        assert_eq!(switch.lock().await.attached(), before + 1);

        // A pid that cannot exist, so `privileged_tap`'s namespace check refuses before anything is created.
        // `counting_switch` is `HostShuttle`, so this is the privileged mechanism.
        assert!(net.attach(Spawned::new(u32::MAX)).await.is_err());

        net.abandon().await;
        assert_eq!(
            switch.lock().await.attached(),
            before,
            "a failed attach must give the lease back"
        );
        net.abandon().await;
        assert_eq!(
            switch.lock().await.attached(),
            before,
            "an abandon with nothing reserved is a no-op"
        );
    }

    /// The switch is free once a plan returns, so four launches hold four leases at once.
    #[tokio::test]
    async fn concurrent_own_ip_launches_do_not_serialize() {
        let switch = counting_switch();
        let launches: Vec<_> = (0..4)
            .map(|i| {
                network_for(
                    NetworkMode::OwnIp,
                    &switch,
                    &format!("p{i}"),
                    None,
                    None,
                    None,
                    None,
                )
            })
            .collect();
        for net in &launches {
            net.plan().await.expect("planning leases an address");
            assert!(
                switch.try_lock().is_ok(),
                "the switch must be free between a plan and its attach"
            );
        }
        assert_eq!(switch.lock().await.attached(), 4);
        for net in &launches {
            net.abandon().await;
        }
        assert_eq!(switch.lock().await.attached(), 0);
    }

    /// On a VM host a host-address box resolves `host.min.internal` through the node's DNS layer at the switch
    /// gateway, never through the host's resolver or an `/etc/hosts` entry.
    ///
    /// The nameserver is only an address. What makes it the node's DNS layer is the path: the box's lookups
    /// leave the guest through the daemon's own relay. The test drives that relay from the guest's address at
    /// the plan's nameserver. An AAAA lookup, which only the layer answers, comes back NODATA without reaching
    /// the switch, and an A lookup is forwarded to the zone at the gateway.
    #[tokio::test]
    async fn host_ip_box_resolves_through_node_dns_layer() {
        use crate::net::dns_gate::tests::{dns_query, read_box_frame, udp_payload_frame};
        use crate::net::switch::tests::{read_framed, spawn_daemon_relay};
        use hickory_proto::op::{Message, MessageType, ResponseCode};
        use hickory_proto::rr::RecordType;
        use std::io::Write as _;

        let subnet = crate::net::SwitchSubnet::default();
        let switch = counting_switch();
        let plan = network_for(NetworkMode::HostNet, &switch, "s", None, None, None, None)
            .plan()
            .await
            .expect("host-address plans do not fail");

        assert_eq!(
            plan.resolver(),
            &Resolver::Nameservers(vec![subnet.dns_server()]),
            "the resolver is the node's DNS layer, at the switch gateway"
        );
        assert!(
            plan.hosts().is_empty(),
            "no /etc/hosts entry may shadow the node's answer"
        );

        let own = own_ip_plan(
            subnet,
            std::net::Ipv4Addr::new(100, 64, 0, 9),
            TapMechanism::InNamespace,
        );
        assert_eq!(plan.resolver(), own.resolver());

        let nameserver = subnet.dns_server();
        let source = subnet.daemon_ip();
        let mut relay = spawn_daemon_relay(source);

        let aaaa = udp_payload_frame(
            source,
            40000,
            nameserver,
            53,
            &dns_query("host.min.internal.", RecordType::AAAA),
        );
        relay.box_end.write_all(&aaaa).unwrap();
        let reply_frame = read_box_frame(&relay)
            .await
            .expect("the node's DNS layer on the daemon's relay answers the AAAA lookup");
        let (pkt, payload) =
            crate::net::switch::udp_datagram(&reply_frame).expect("the answer is a UDP frame");
        assert_eq!(
            pkt.src,
            std::net::SocketAddrV4::new(nameserver, 53),
            "the answer comes from the plan's nameserver"
        );
        assert_eq!(
            pkt.dst,
            std::net::SocketAddrV4::new(source, 40000),
            "to the lookup's own source"
        );
        let reply = Message::from_vec(payload).expect("the answer is a DNS message");
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::NoError,
            "NODATA is NOERROR"
        );
        assert!(reply.answers.is_empty(), "NODATA answers nothing");

        let a = udp_payload_frame(
            source,
            40001,
            nameserver,
            53,
            &dns_query("host.min.internal.", RecordType::A),
        );
        relay.box_end.write_all(&a).unwrap();
        let forwarded = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            read_framed(&mut relay.switch),
        )
        .await
        .expect("the node's DNS layer forwards the A lookup")
        .expect("the switch side stays open");
        assert_eq!(
            forwarded, a,
            "the A lookup is the first frame the switch sees: it is forwarded on to \
             the zone at the gateway, and the AAAA lookup before it never left the layer"
        );
    }

    /// On a native host with a table that decides per box, a deny-all box's resolver is the live answerer
    /// bind's address while the table's carve-out names that bind. Once it does not, the plan refuses the box
    /// as stale. A box that is not deny-all is unaffected.
    #[tokio::test]
    #[serial_test::serial]
    async fn carve_out_targets_live_answerer_bind_in_the_box_plan() {
        use crate::net::classifier::{Decision, clear_live_answerer, set_live_answerer};

        let deny_all = Some(boxes::BoxPolicy::new(
            Some(boxes::EgressPolicy::deny_all()),
            None,
        ));
        let native = Arc::new(Mutex::new(SwitchClient::new(
            "/usr/bin/gvproxy",
            "/run/minimal/gvproxy",
        )));
        let recorded = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 7656);
        let decision = Decision::decided().with_carve_out(Some(recorded));
        let plan = |policy| {
            network_for(
                NetworkMode::HostNet,
                &native,
                "s",
                policy,
                None,
                None,
                Some(decision.clone()),
            )
        };

        set_live_answerer(std::net::SocketAddr::V4(recorded));
        let live = plan(deny_all.clone())
            .plan()
            .await
            .expect("a carve-out naming the live bind plans the box");
        assert_eq!(
            live.resolver(),
            &Resolver::Nameservers(vec![*recorded.ip()]),
            "the resolver is the live bind's address"
        );

        set_live_answerer(std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            7700,
        ));
        let stale = plan(deny_all.clone()).plan().await;
        let refusal = stale.expect_err("a carve-out naming another bind is stale");
        assert!(
            refusal.to_string().contains("its name lookups would fail"),
            "the plan refuses the box as a stale carve-out: {refusal}"
        );

        clear_live_answerer();
        assert!(
            plan(deny_all).plan().await.is_err(),
            "no live answerer refuses the deny-all box"
        );
        assert!(
            plan(None).plan().await.is_ok(),
            "a box that is not deny-all is unaffected"
        );
    }

    /// A task in a deny leaf repeats the box launch's stale carve-out check with the carve-out the leaf's tree
    /// records, and never falls back to the constant answerer address.
    #[tokio::test]
    #[serial_test::serial]
    async fn task_in_a_deny_leaf_refuses_a_stale_carve_out() {
        use crate::net::classifier::{clear_live_answerer, set_live_answerer, task_box_decision};
        use sandbox::config::{ClassifierLeaf, Verdict};

        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let recorded = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 7656);
        std::fs::create_dir(tree.path().join("carve-out-127.0.0.1-7656"))
            .expect("the carve-out record the privileged step writes");
        let deny = ClassifierLeaf::under(tree.path(), "b", Verdict::Deny);
        let allow = ClassifierLeaf::under(tree.path(), "b", Verdict::Allow);
        assert_eq!(
            task_box_decision(&deny).and_then(|decision| decision.carve_out()),
            Some(recorded),
            "a deny leaf gives the carve-out its tree records"
        );
        assert!(
            task_box_decision(&allow).is_none(),
            "an allow leaf gives no decision"
        );

        let native = Arc::new(Mutex::new(SwitchClient::new(
            "/usr/bin/gvproxy",
            "/run/minimal/gvproxy",
        )));
        let plan = || {
            task_network_for(
                NetworkMode::HostNet,
                &native,
                "s-task",
                None,
                Vec::new(),
                Some(Verdict::Deny),
                task_box_decision(&deny),
            )
        };

        set_live_answerer(std::net::SocketAddr::V4(recorded));
        let live = plan()
            .plan()
            .await
            .expect("a carve-out naming the live bind plans the task");
        assert_eq!(
            live.resolver(),
            &Resolver::Nameservers(vec![*recorded.ip()]),
            "the task resolves through the live bind"
        );

        set_live_answerer(std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            7700,
        ));
        let refusal = plan()
            .plan()
            .await
            .expect_err("a carve-out naming another bind refuses the task");
        assert!(
            refusal.to_string().contains("its name lookups would fail"),
            "the task is refused as a stale carve-out: {refusal}"
        );

        clear_live_answerer();
        assert!(
            plan().plan().await.is_err(),
            "no live answerer refuses the task"
        );
    }

    /// On a native host a deny-all host-address box resolves through the box zone's answerer, never the host's
    /// resolver, which would hand it every name outside. A box that is not deny-all keeps the host's resolver.
    /// A deny-all box on a VM host keeps the node's DNS layer, because the answerer is on the host's loopback,
    /// which the guest's namespace cannot reach.
    #[tokio::test]
    async fn host_ip_box_resolves_through_answerer() {
        let deny_all = Some(boxes::BoxPolicy::new(
            Some(boxes::EgressPolicy::deny_all()),
            None,
        ));
        let native = Arc::new(Mutex::new(SwitchClient::new(
            "/usr/bin/gvproxy",
            "/run/minimal/gvproxy",
        )));

        let plan = network_for(
            NetworkMode::HostNet,
            &native,
            "s",
            deny_all.clone(),
            None,
            None,
            None,
        )
        .plan()
        .await
        .expect("host-address plans do not fail");
        assert_eq!(
            plan.resolver(),
            &Resolver::Nameservers(vec![crate::net::classifier::ANSWERER_ADDRESS]),
            "a native deny-all box resolves through the zone's answerer"
        );
        assert_ne!(
            plan.resolver(),
            &Resolver::Host,
            "never through the host's own resolver: it forwards any name upstream"
        );

        // The table's carve-out for that resolver: it steers the deny subtree's DNS lookups onto the answerer's
        // address and port. The match has no destination address, because the box asks the switch gateway like
        // every other host-address box. 53 is DNS, spelled here because `dns_gate::DNS_PORT` is private to its module.
        let ruleset = crate::net::classifier::rendered_ruleset();
        let dstnat = crate::net::classifier::chain_rules(&ruleset, "dstnat");
        let dnat = format!(
            "socket cgroupv2 level 3 \"minimald.slice/boxes/deny\" \
             udp dport 53 dnat ip to {}:{}",
            crate::net::classifier::ANSWERER_ADDRESS,
            crate::net::answerer::ANSWERER_PORT,
        );
        assert_eq!(
            dstnat,
            [dnat.as_str()],
            "the table retargets the deny subtree's DNS onto the answerer, and \
             does nothing else at dstnat: the carve-out is one DNAT rule"
        );

        let plain = network_for(NetworkMode::HostNet, &native, "s", None, None, None, None)
            .plan()
            .await
            .expect("host-address plans do not fail");
        assert_eq!(plain.resolver(), &Resolver::Host);

        // On a VM host with no decision carried in, nothing decides per box, so the node's DNS layer answers
        // even a deny-all box.
        let vm = counting_switch();
        let guest_plan = network_for(NetworkMode::HostNet, &vm, "s", deny_all, None, None, None)
            .plan()
            .await
            .expect("host-address plans do not fail");
        assert_eq!(
            guest_plan.resolver(),
            &Resolver::Nameservers(vec![crate::net::SwitchSubnet::default().dns_server()]),
            "a VM host's deny-all box resolves through the node's DNS layer"
        );
    }

    /// On a VM host a deny-all host-address box resolves through the node's DNS layer at the switch gateway,
    /// as every other host-address box there does. In a guest that decides per box, that address is the one
    /// the guest's table steers the deny subtree's lookups at, and the deny chain admits only the listener they
    /// are steered onto, so the plan's nameserver and the carve-out cannot drift apart. A guest that decided
    /// nothing gives the same resolver and refuses the deny-all box at launch. The decision is a parameter, so
    /// no other launch's reading moves the resolver.
    #[tokio::test]
    async fn guest_deny_all_box_resolves_through_answerer_once_decided() {
        use crate::net::classifier::{Cause, Decision};

        let deny_all = Some(boxes::BoxPolicy::new(
            Some(boxes::EgressPolicy::deny_all()),
            None,
        ));
        let switch = counting_switch();
        let subnet = crate::net::SwitchSubnet::default();
        let node_layer = Resolver::Nameservers(vec![subnet.dns_server()]);
        let plan = |policy, decision| {
            network_for(
                NetworkMode::HostNet,
                &switch,
                "s",
                policy,
                None,
                None,
                decision,
            )
        };

        let decided = plan(deny_all.clone(), Some(Decision::decided()))
            .plan()
            .await
            .expect("host-address plans do not fail");
        assert_eq!(
            decided.resolver(),
            &node_layer,
            "a guest that decides per box resolves a deny-all box through the \
             node's DNS layer at the gateway"
        );

        // That address is the one the guest's table steers the deny subtree's lookups at, and the deny chain
        // admits the listener alone.
        let guest_ip = std::net::IpAddr::V4(subnet.daemon_ip());
        let ruleset = String::from_utf8(crate::net::classifier::guest_ruleset(guest_ip, guest_ip))
            .expect("the guest's render is text");
        let deny_out = crate::net::classifier::chain_rules(&ruleset, "deny_out");
        let dstnat = crate::net::classifier::chain_rules(&ruleset, "dstnat");
        let Resolver::Nameservers(nameservers) = decided.resolver() else {
            panic!("the plan names its nameservers: {:?}", decided.resolver());
        };
        let listener_addr = crate::net::guest_dns::LISTENER_ADDRESS;
        let listener_port = crate::net::guest_dns::LISTENER_PORT;
        let steer = format!(
            "socket cgroupv2 level 3 \"minimald.slice/boxes/deny\" udp dport 53 dnat ip to \
             {listener_addr}:{listener_port}"
        );
        assert_eq!(
            dstnat,
            [steer.as_str()],
            "the guest's table steers the deny subtree's lookups onto the listener the \
             plan's nameserver {nameservers:?} answers at: {dstnat:?}"
        );
        let listener = format!("ip daddr {listener_addr} udp dport {listener_port} accept");
        assert!(
            deny_out.contains(&listener.as_str()),
            "the guest's table admits the listener the deny subtree's lookups are steered \
             onto: {deny_out:?}"
        );
        for rule in deny_out.iter().filter(|rule| rule.ends_with("accept")) {
            assert!(
                rule.contains("ct direction reply") || rule == &listener,
                "the listener and the reply direction are the whole carve-out: {deny_out:?}"
            );
        }

        for (decision, why) in [
            (
                Some(Decision::undecidable(Cause::GuestTableNotLoaded)),
                "a launch that read an undecidable cause",
            ),
            (None, "a launch that read no decision"),
            (
                Some(Decision::undecidable(Cause::GuestTableNotLoaded)),
                "a later launch that read an undecidable cause",
            ),
        ] {
            let other = plan(deny_all.clone(), decision)
                .plan()
                .await
                .expect("host-address plans do not fail");
            assert_eq!(
                other.resolver(),
                &node_layer,
                "{why} resolves through the node's DNS layer"
            );
        }

        let plain = plan(None, Some(Decision::decided()))
            .plan()
            .await
            .expect("host-address plans do not fail");
        assert_eq!(
            plain.resolver(),
            &node_layer,
            "a box that is not deny-all resolves through the same layer"
        );
    }

    /// A host-address box's leaf sits one level under the subtree its verdict picked, never directly under the
    /// cohort, where the refusing rule's level arithmetic would miss it and the box would run unenforced while
    /// looking classified.
    #[test]
    fn host_ip_box_cannot_leave_its_cgroup() {
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        let root = tree.path();
        let cohort = root.join(sandbox::classifier::BOXES_DIR);
        let deny = cohort.join(sandbox::config::DENY_DIR);
        let allow = cohort.join(sandbox::config::ALLOW_DIR);

        for (declaration, expected, why) in [
            (
                Some(boxes::EgressPolicy::deny_all()),
                sandbox::config::Verdict::Deny,
                "a deny-all box",
            ),
            (
                None,
                sandbox::config::Verdict::Allow,
                "a box with no egress section",
            ),
        ] {
            let verdict = host_address_verdict(declaration.as_ref());
            assert_eq!(verdict, expected, "{why} is classified by its declaration");
            let leaf = sandbox::config::ClassifierLeaf::under(root, "a session", verdict);
            assert_eq!(
                leaf.dir().parent().and_then(std::path::Path::parent),
                Some(cohort.as_path()),
                "{why}'s leaf is one level under its subtree, one level under \
                 the cohort: {}",
                leaf.dir().display()
            );
            assert_eq!(
                leaf.dir().parent(),
                Some(match verdict {
                    sandbox::config::Verdict::Deny => deny.as_path(),
                    sandbox::config::Verdict::Allow => allow.as_path(),
                }),
                "{why}'s leaf is in the subtree its verdict picked"
            );
            assert!(
                leaf.dir().parent() != Some(cohort.as_path()),
                "no host-address leaf sits directly under the cohort: the deny \
                 rule's match is on the subtree, and a leaf beside it is \
                 outside both subtrees ({})",
                leaf.dir().display()
            );
        }

        let deny_all = sandbox::config::ClassifierLeaf::under(
            root,
            "a session",
            sandbox::config::Verdict::Deny,
        );
        assert_eq!(
            deny_all.relative_dir(),
            std::path::PathBuf::from(sandbox::classifier::BOXES_DIR)
                .join(sandbox::config::DENY_DIR)
                .join(sandbox::classifier::sanitize_box_id("a session")),
            "the leaf's in-box spelling keeps the whole subtree path"
        );
    }

    /// `host.min.internal` reaches the host's loopback for every box kind: `127.0.0.1` from `/etc/hosts` for a
    /// box sharing the native host's namespace, and the switch gateway's DNS zone for own-address boxes and for
    /// host-address boxes on a VM host.
    #[tokio::test]
    async fn host_min_internal_resolves_to_host_reach_address_per_mode() {
        let subnet = crate::net::SwitchSubnet::default();

        // Native host-address: `/etc/hosts` at the host's loopback, because the host's resolver has no
        // `min.internal.` zone.
        let native = Arc::new(Mutex::new(SwitchClient::new(
            "/usr/bin/gvproxy",
            "/run/minimal/gvproxy",
        )));
        let plan = network_for(NetworkMode::HostNet, &native, "s", None, None, None, None)
            .plan()
            .await
            .unwrap();
        assert_eq!(plan.resolver(), &Resolver::Host);
        assert_eq!(plan.hosts().len(), 1, "one static entry for the host");
        let entry = &plan.hosts()[0];
        assert_eq!(entry.name, sandbox::HOST_MIN_INTERNAL);
        assert_eq!(
            entry.address,
            std::net::Ipv4Addr::LOCALHOST,
            "the name answers at the host's loopback"
        );

        let vm = counting_switch();
        let plan = network_for(NetworkMode::HostNet, &vm, "s", None, None, None, None)
            .plan()
            .await
            .unwrap();
        assert_eq!(
            plan.resolver(),
            &Resolver::Nameservers(vec![subnet.gateway()])
        );

        // Own-address: the same gateway, whose static zone answers with the NAT'd host-alias address.
        let own = own_ip_plan(
            subnet,
            std::net::Ipv4Addr::new(100, 64, 0, 9),
            TapMechanism::InNamespace,
        );
        assert_eq!(
            own.resolver(),
            &Resolver::Nameservers(vec![subnet.gateway()])
        );
        assert!(
            own.hosts().is_empty(),
            "own-address boxes resolve the host through the zone, not /etc/hosts"
        );
    }

    /// A grant policy: a credentialed upstream with `steering`, or with no
    /// steering line, which resolves to `dns`.
    fn grant_policy(steering: Option<boxes::core::bep::Steering>) -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            credentialed_upstream: Some(boxes::CredentialedUpstream {
                bep: boxes::core::bep::BepSettings {
                    steering,
                    ..boxes::core::bep::BepSettings::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// A host-address network over `switch` for a box with `policy`, with steering seams a test can drive:
    /// port 0, `upstream` as the node's resolver, and `listener` as the proxy's listener state.
    fn host_ip_network(
        switch: &Arc<Mutex<SwitchClient>>,
        policy: Option<boxes::BoxPolicy>,
        upstream: std::net::SocketAddr,
        listener: &crate::net::dns::ProxyListenerState,
    ) -> HostIpAddressNetwork {
        HostIpAddressNetwork {
            switch: Arc::clone(switch),
            verdict: host_address_verdict(policy.as_ref().and_then(|p| p.egress.as_ref())),
            decision: None,
            steering: steering_seed("grant-box", policy.as_ref()),
            seams: SteeringSeams {
                port: 0,
                upstream: Some(upstream),
                listener: Some(listener.clone()),
                nft: stand_in_nft("nft", "cat > /dev/null\n"),
            },
            answerer: std::sync::Mutex::new(None),
        }
    }

    /// A stand-in `nft` called `name` that runs `body` as a shell script,
    /// in a scratch dir that lives as long as the test binary.
    fn stand_in_nft(name: &str, body: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        let dir = DIR.get_or_init(|| tempfile::tempdir().expect("a scratch dir"));
        let path = dir.path().join(name);
        if !path.exists() {
            let staged = dir.path().join(format!(".{name}.{}", std::process::id()));
            std::fs::write(&staged, format!("#!/bin/sh\n{body}")).unwrap();
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::rename(&staged, &path).unwrap();
        }
        path
    }

    /// The real address the stand-in for the node's resolver gives every
    /// A question.
    const REAL_GITHUB: Ipv4Addr = Ipv4Addr::new(140, 82, 112, 3);

    /// A stand-in for the node's resolver on loopback: it answers each A
    /// question with [`REAL_GITHUB`], and counts the lookups it gets.
    async fn real_resolver() -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::{RData, Record, RecordType, rdata::A};
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        crate::traced::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Ok(query) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                let mut reply = query.clone();
                reply.metadata.message_type = MessageType::Response;
                for q in &query.queries {
                    if q.query_type() == RecordType::A {
                        reply.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(REAL_GITHUB)),
                        ));
                    }
                }
                let _ = socket.send_to(&reply.to_vec().unwrap(), peer).await;
            }
        });
        (addr, asked)
    }

    async fn ask(
        server: std::net::SocketAddr,
        name: &str,
        rtype: hickory_proto::rr::RecordType,
    ) -> hickory_proto::op::Message {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket
            .send_to(&crate::net::answerer::encode_query(name, rtype), server)
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let len = tokio::time::timeout(std::time::Duration::from_secs(5), socket.recv(&mut buf))
            .await
            .expect("the resolver answers")
            .unwrap();
        hickory_proto::op::Message::from_vec(&buf[..len]).unwrap()
    }

    fn a_answers(reply: &hickory_proto::op::Message) -> Vec<Ipv4Addr> {
        reply
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                hickory_proto::rr::RData::A(a) => Some(a.0),
                _ => None,
            })
            .collect()
    }

    /// On a VM host a `host_ip` box whose own spec declares a credentialed upstream, with no steering line or
    /// with `dns` or `both`, resolves through a steering answerer of its own. The plan names the answerer's
    /// loopback address, never the gateway. The answerer gives a steered name's A lookup the proxy's address
    /// while the proxy listens, NODATA for AAAA, HTTPS and SVCB, and SERVFAIL while the proxy is down. It
    /// forwards every other name to the node's resolver. Abandoning the launch stops the answerer.
    #[tokio::test]
    async fn host_ip_grant_box_steered_names_resolve_to_proxy() {
        use boxes::core::bep::Steering;
        use hickory_proto::op::ResponseCode;
        use hickory_proto::rr::RecordType;

        let subnet = crate::net::SwitchSubnet::default();
        let proxy = subnet.box_egress_proxy_address();
        let switch = counting_switch();
        let (upstream, asked) = real_resolver().await;
        for steering in [None, Some(Steering::Dns), Some(Steering::Both)] {
            let listener = crate::net::dns::ProxyListenerState::down();
            listener.set_live(true);
            let net = host_ip_network(&switch, Some(grant_policy(steering)), upstream, &listener);
            let plan = net
                .plan()
                .await
                .expect("the steered plan starts its answerer");
            let bound = net
                .answerer
                .lock()
                .unwrap()
                .as_ref()
                .expect("the plan holds the answerer until attach")
                .bound();
            assert_eq!(
                plan.resolver(),
                &Resolver::Nameservers(vec![*bound.ip()]),
                "{steering:?}: the box resolves through its own answerer"
            );
            assert_ne!(
                *bound.ip(),
                subnet.dns_server(),
                "{steering:?}: not the gateway"
            );
            assert_eq!(
                bound.ip().octets()[..2],
                [127, 53],
                "{steering:?}: a loopback address"
            );
            let server = std::net::SocketAddr::V4(bound);

            let before = asked.load(std::sync::atomic::Ordering::SeqCst);
            for name in ["github.com.", "API.GitHub.com.", "codeload.github.com."] {
                let reply = ask(server, name, RecordType::A).await;
                assert_eq!(
                    reply.metadata.response_code,
                    ResponseCode::NoError,
                    "{name}"
                );
                assert_eq!(
                    a_answers(&reply),
                    vec![proxy],
                    "{steering:?}: {name} is the proxy"
                );
            }
            for rtype in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
                let reply = ask(server, "github.com.", rtype).await;
                assert_eq!(
                    reply.metadata.response_code,
                    ResponseCode::NoError,
                    "{rtype}"
                );
                assert!(reply.answers.is_empty(), "{rtype} is NODATA");
            }
            assert_eq!(
                asked.load(std::sync::atomic::Ordering::SeqCst),
                before,
                "{steering:?}: no steered name reaches real DNS"
            );

            listener.set_live(false);
            let reply = ask(server, "github.com.", RecordType::A).await;
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "{steering:?}: SERVFAIL while the proxy is down"
            );
            assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), before);

            let reply = ask(server, "example.com.", RecordType::A).await;
            assert_eq!(
                a_answers(&reply),
                vec![REAL_GITHUB],
                "{steering:?}: forwarded"
            );
            assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), before + 1);

            // A datagram the answerer cannot read never reaches real DNS.
            let steering_plan = crate::net::dns::SteeringPlan::new(
                "grant-box",
                ["github.com"],
                proxy,
                listener.clone(),
                upstream,
            );
            assert_eq!(
                steering_plan.verdict(b"\x00\x01not a dns message"),
                crate::net::dns::SteeringVerdict::Drop
            );
            assert_eq!(
                steering_plan.verdict(&vec![0u8; 5000]),
                crate::net::dns::SteeringVerdict::Drop
            );

            net.abandon().await;
            assert!(
                net.answerer.lock().unwrap().is_none(),
                "abandon stops the answerer"
            );
        }

        // Fail closed: an answerer that cannot be closed to other leaves
        // starts no box.
        let listener = crate::net::dns::ProxyListenerState::down();
        let mut net = host_ip_network(&switch, Some(grant_policy(None)), upstream, &listener);
        net.seams.nft = stand_in_nft("refusing", "cat > /dev/null\nexit 1\n");
        assert!(
            net.plan().await.is_err(),
            "a refused closed fence fails the plan"
        );
        assert!(net.answerer.lock().unwrap().is_none());

        // Fail closed: a fence that cannot admit the box's own leaf fails
        // the attach, and the answerer stops.
        let net = host_ip_network(&switch, Some(grant_policy(None)), upstream, &listener);
        net.plan()
            .await
            .expect("the steered plan starts its answerer");
        assert!(
            net.attach(Spawned::new(u32::MAX)).await.is_err(),
            "a process with no box leaf cannot be fenced"
        );
        assert!(
            net.answerer.lock().unwrap().is_none(),
            "a failed attach stops the answerer"
        );

        assert!(steering_seed("b", Some(&grant_policy(None))).is_some());
        let seed = steering_seed("b", Some(&grant_policy(Some(Steering::Both)))).unwrap();
        for authority in bep::module::GITHUB.hosts {
            assert!(seed.names.iter().any(|name| name == authority.host));
        }
    }

    /// A process of the shared namespace that is not a steered grant box looks a steered name up through the
    /// node's resolver and gets the real address. A `host_ip` box with no grant, one with `proxy_env` or `off`
    /// steering, and one with no policy keep the gateway and start no answerer. On a native host a grant box
    /// starts none either. The steered box's answerer is fenced to its own leaf, so no other leaf reaches it.
    #[tokio::test]
    async fn host_ip_lookup_outside_a_steered_box_resolves_real() {
        use boxes::core::bep::Steering;
        use hickory_proto::rr::RecordType;

        let subnet = crate::net::SwitchSubnet::default();
        let switch = counting_switch();
        let (upstream, _asked) = real_resolver().await;
        let listener = crate::net::dns::ProxyListenerState::down();
        listener.set_live(true);
        for (case, policy) in [
            ("no policy", None),
            ("no grant", Some(boxes::BoxPolicy::default())),
            ("proxy_env", Some(grant_policy(Some(Steering::ProxyEnv)))),
            ("off", Some(grant_policy(Some(Steering::Off)))),
        ] {
            let net = host_ip_network(&switch, policy, upstream, &listener);
            let plan = net.plan().await.expect("host-address plans do not fail");
            assert_eq!(
                plan.resolver(),
                &Resolver::Nameservers(vec![subnet.dns_server()]),
                "{case}: the node's resolver at the gateway"
            );
            assert!(
                net.answerer.lock().unwrap().is_none(),
                "{case}: no answerer"
            );
        }
        let reply = ask(upstream, "github.com.", RecordType::A).await;
        assert_eq!(a_answers(&reply), vec![REAL_GITHUB]);

        // A native host has no proxy: a grant box there keeps the host's
        // resolver and starts no answerer.
        let native = Arc::new(Mutex::new(SwitchClient::new(
            "/usr/bin/gvproxy",
            "/run/minimal/gvproxy",
        )));
        let net = host_ip_network(&native, Some(grant_policy(None)), upstream, &listener);
        let plan = net.plan().await.expect("host-address plans do not fail");
        assert_eq!(plan.resolver(), &Resolver::Host);
        assert!(
            net.answerer.lock().unwrap().is_none(),
            "native: no answerer"
        );

        let fence = crate::net::classifier::render_steering_fence(
            Ipv4Addr::new(127, 53, 0, 1),
            53,
            std::path::Path::new("minimald.slice/boxes/allow/grant"),
        );
        assert!(
            fence.contains("socket cgroupv2 level 4 \"minimald.slice/boxes/allow/grant\" return"),
            "{fence}"
        );
        assert!(
            fence.contains("reject with icmpx admin-prohibited"),
            "{fence}"
        );
    }
}
