//! Attaches an own-IP PTask to the running gvproxy switch: relays the tap descriptor's frames,
//! binds the declared ingress forwards and registers the `*.min.internal` name.
//! The gvproxy process itself belongs to `SwitchClient` or `minvmd`.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::Arc;

use sandbox::NetGuard;
use tokio::sync::Mutex;

use crate::net::dns;
use crate::net::policy::{ControlChannel, PortForwarder};
use crate::net::switch::{BoxGate, SwitchRelay};
use crate::net::{PtaskLease, SwitchClient};

/// Teardown is explicit through [`NetGuard::teardown`]. A guard dropped without it releases on the
/// current runtime, so a leaked lease never leaves a task slot busy until the daemon restarts.
pub(crate) struct OwnIpGuard {
    /// `None` once [`NetGuard::teardown`] has taken it.
    attach: Option<OwnIpAttach>,
}

struct OwnIpAttach {
    /// Held for its `Drop`, which aborts the relay tasks; never read.
    _relay: SwitchRelay,
    switch: Arc<Mutex<SwitchClient>>,
    control: ControlChannel,
    exposed: Vec<PortForwarder>,
    lease: PtaskLease,
    /// Torn down with the lease: the next spawn takes a new lease and must start with none.
    /// `None` for a task, which publishes nothing at runtime.
    runtime_ingress: Option<crate::net::provider::RuntimeIngress>,
}

impl OwnIpAttach {
    async fn release(self) {
        // Forwards come down before detach, which may stop gvproxy once the last PTask leaves.
        let Self {
            _relay: relay,
            switch,
            control,
            mut exposed,
            runtime_ingress,
            lease,
        } = self;
        if let Some(runtime_ingress) = &runtime_ingress {
            exposed.extend(runtime_ingress.detach_handed());
        }
        if !exposed.is_empty() {
            crate::net::policy::release_declared_ingress(&control, &exposed).await;
        }
        if let Some(runtime_ingress) = &runtime_ingress {
            let runtime = runtime_ingress.detach();
            if !runtime.is_empty() {
                crate::net::policy::remove_ingress(&control, &runtime).await;
            }
        }
        // The relay and forwarders hold the box's gate, so they drop before the lease goes back to the allocator.
        drop(relay);
        drop(exposed);
        if let Err(e) = switch.lock().await.detach(lease).await {
            tracing::warn!(error = %e, "detaching OwnIp PTask from switch on session end");
        }
    }
}

impl Drop for OwnIpGuard {
    fn drop(&mut self) {
        let Some(attach) = self.attach.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                tracing::debug!(
                    ip = %attach.lease.ip,
                    "own-IP attach dropped without its teardown; releasing it"
                );
                runtime.spawn(attach.release());
            }
            Err(_) => tracing::warn!(
                ip = %attach.lease.ip,
                "own-IP attach dropped off any runtime; its lease stays held \
                 until the daemon restarts"
            ),
        }
    }
}

impl OwnIpGuard {
    /// Unbinds the forwarders for `external_port` and leaves the box's other declared ports alone.
    /// Their connections end only once no forwarder to the same internal port remains.
    ///
    /// # Errors
    ///
    /// `NotFound` when no live forwarder is bound for `external_port`, or the unexpose error when a
    /// forwarder's unbind failed.
    #[allow(dead_code)] // No policy-update trigger drives this yet.
    pub(crate) async fn revoke_ingress(&self, external_port: u16) -> io::Result<()> {
        let Some(attach) = self.attach.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no forwarder bound for external port {external_port}"),
            ));
        };
        let matching: Vec<&PortForwarder> = attach
            .exposed
            .iter()
            .filter(|forwarder| !forwarder.is_revoked())
            .filter(|forwarder| {
                forwarder
                    .host_port()
                    .is_some_and(|(_, port)| port == external_port)
            })
            .collect();
        if matching.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no forwarder bound for external port {external_port}"),
            ));
        }
        // The gate refuses by internal port alone, so a port that a live forwarder of another external
        // port delivers to stays admitted. Two live forwards cannot bind the same `host:port`, so the
        // matching forwarders never share an internal port with these.
        let keep_admitted: std::collections::HashSet<u16> = attach
            .exposed
            .iter()
            .filter(|forwarder| !forwarder.is_revoked())
            .filter(|forwarder| {
                forwarder
                    .host_port()
                    .is_none_or(|(_, port)| port != external_port)
            })
            .map(|forwarder| forwarder.internal_port())
            .collect();
        let mut last_err = None;
        for forwarder in matching {
            if let Err(e) = forwarder.revoke(&attach.control, &keep_admitted).await {
                last_err = Some(e);
            }
        }
        match last_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl NetGuard for OwnIpGuard {
    fn teardown(mut self: Box<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let attach = self.attach.take();
        Box::pin(async move {
            if let Some(attach) = attach {
                attach.release().await;
            }
        })
    }
}

/// Relays `tap_fd` to the running gvproxy over `control`, then applies any static ingress.
///
/// The relay is gated by the session's policy when one is given. `lease` bounds the egress leg's
/// source address either way. A failure propagates without detaching: the launch
/// (`sandbox::PlannedLaunch`) releases the lease, and detaching here would double-decrement the
/// attach count.
///
/// `handed_from_host` says the VM host daemon allocated `lease`'s address. A task at such an address
/// registers no `*.min.internal` name.
#[expect(
    clippy::too_many_arguments,
    reason = "left positional: a single call site that has just planned the launch, so a struct would be single-use ceremony"
)]
pub(crate) async fn complete_own_ip_attach(
    switch: &Arc<Mutex<SwitchClient>>,
    tap_fd: OwnedFd,
    control: ControlChannel,
    lease: PtaskLease,
    session_name: &str,
    policy: Option<&boxes::BoxPolicy>,
    own_address: Option<&crate::net::provider::OwnAddressReporter>,
    handed_from_host: bool,
) -> io::Result<OwnIpGuard> {
    let lease_ip = lease.ip;
    tracing::debug!(
        session = session_name,
        switch_address = %lease_ip,
        handed_from_host,
        "own-address box attached to the switch"
    );
    // The subnet of this switch keys the relay's resolver carve-out and host alias, so a custom-subnet
    // switch gets its own.
    // The hostname proxy port is resolved through the serving transition, because the port the switch
    // was seeded with may be relocated while the proxy's startup driver still retries. Only a gated box
    // compiles an opening from it, so an ungated box neither waits on the proxy nor counts as stranded.
    let subnet = {
        let switch = switch.lock().await;
        switch.subnet()
    };
    let hostname_proxy_port = match policy {
        Some(_) => crate::net::hostname_proxy_serving_port(switch, Some(lease_ip)).await,
        None => None,
    };
    // The relay's legs and the ingress forwarders share one gate, so a revoked port's refusal is one state.
    // A native host has no one to ask whether the Box Egress Proxy listens, so its steered names fail closed.
    let gate = policy
        .map(|policy| {
            BoxGate::for_session_steered(
                lease_ip.to_string(),
                // Other boxes' `allow_dns_hosts` name this box by its own name.
                Some(session_name),
                lease_ip,
                policy,
                subnet,
                hostname_proxy_port,
                dns::ProxyListenerState::for_switch(&control),
            )
        })
        // Refused names are kept under the box's id for `min box show <box> --network`. A task has no
        // reporter, so no id.
        .map(|gate| match own_address {
            Some(own) => {
                gate.with_refused_name_log(crate::net::refused_names::log_for(own.session_id()))
            }
            None => gate,
        })
        .map(Arc::new);
    // A box with no policy still carries its name so other boxes' `allow_dns_hosts` can name it. A task
    // owns no name.
    let ungated_name = own_address.map(|_| session_name);
    let relay = match (&control, &gate) {
        (ControlChannel::Unix(sock), Some(gate)) => {
            crate::net::switch::attach_to_switch(
                tap_fd,
                sock,
                Some(Arc::clone(gate)),
                None,
                lease_ip,
                subnet,
            )
            .await?
        }
        (ControlChannel::Vsock { cid, port }, Some(gate)) => {
            crate::net::switch::attach_to_switch_vsock(
                tap_fd,
                *cid,
                *port,
                Some(Arc::clone(gate)),
                None,
                lease_ip,
                subnet,
            )
            .await?
        }
        (ControlChannel::Unix(sock), None) => {
            crate::net::switch::attach_to_switch(tap_fd, sock, None, ungated_name, lease_ip, subnet)
                .await?
        }
        (ControlChannel::Vsock { cid, port }, None) => {
            crate::net::switch::attach_to_switch_vsock(
                tap_fd,
                *cid,
                *port,
                None,
                ungated_name,
                lease_ip,
                subnet,
            )
            .await?
        }
    };
    finish_own_ip_attach(
        switch,
        relay,
        control,
        lease,
        session_name,
        policy.and_then(|p| p.ingress.as_ref()),
        gate.as_ref(),
        own_address,
        handed_from_host,
    )
    .await
}

/// Adopts the declared forwards a native finalize bound at the box's activation (`activated`), for
/// the box's first attach. A forward is kept, with `gate`, only if a declared mapping binds it at
/// `published` on a port the box does not yield. The publish can move between activation and attach,
/// so every other forward is unbound and each mapping no kept forward covers is bound here toward
/// `lease_ip`. A failed bind unbinds the kept forwards too.
///
/// # Errors
///
/// As [`crate::net::policy::apply_ingress_naming_holders`].
#[expect(
    clippy::too_many_arguments,
    reason = "left positional: the single call site has every one of these at hand"
)]
async fn adopt_activation_forwards(
    control: &ControlChannel,
    activated: Vec<PortForwarder>,
    published: std::net::Ipv4Addr,
    lease_ip: std::net::Ipv4Addr,
    ingress: Option<&boxes::IngressPolicy>,
    gate: Option<&Arc<BoxGate>>,
    yielded: &[crate::net::dns::SharedPortCollision],
    holder_of: &(dyn Fn(u16) -> minimald_rpc::PortHolder + Sync),
) -> io::Result<Vec<PortForwarder>> {
    let wanted: Vec<&boxes::PortMapping> = ingress
        .map(|ingress| ingress.port_mappings.as_slice())
        .unwrap_or_default()
        .iter()
        .filter(|mapping| {
            !yielded
                .iter()
                .any(|collision| collision.port == mapping.external_port)
        })
        .collect();
    let (kept, stale): (Vec<PortForwarder>, Vec<PortForwarder>) =
        activated.into_iter().partition(|forwarder| {
            wanted
                .iter()
                .any(|mapping| forwarder.is_forward_of(published, mapping))
        });
    // A forward that fails to unbind is logged and kept, so teardown unbinds it again.
    let mut stranded: Vec<PortForwarder> = Vec::new();
    for forwarder in stale {
        if let Err(e) = forwarder.unbind_moved(control).await {
            tracing::warn!(
                local = %forwarder.local(),
                error = %e,
                "unbinding a declared forward the box's activation left at an old address failed"
            );
            stranded.push(forwarder);
        }
    }
    let missing: Vec<boxes::PortMapping> = wanted
        .into_iter()
        .filter(|mapping| {
            !kept
                .iter()
                .any(|forwarder| forwarder.is_forward_of(published, mapping))
        })
        .cloned()
        .collect();
    let mut exposed: Vec<PortForwarder> = kept
        .into_iter()
        .map(|forwarder| forwarder.with_gate(gate.cloned()))
        .collect();
    exposed.extend(stranded);
    if let (Some(ingress), false) = (ingress, missing.is_empty()) {
        tracing::info!(
            address = %published,
            switch_address = %lease_ip,
            missing = missing.len(),
            "binding the declared forwards the box's activation did not bind at its current address"
        );
        let missing = boxes::IngressPolicy {
            port_mappings: missing,
            ..ingress.clone()
        };
        match crate::net::policy::apply_ingress_naming_holders(
            control, published, lease_ip, &missing, gate, yielded, holder_of,
        )
        .await
        {
            Ok(bound) => exposed.extend(bound),
            Err(e) => {
                for forwarder in &exposed {
                    if let Err(unbind) = forwarder.unbind_moved(control).await {
                        tracing::warn!(
                            local = %forwarder.local(),
                            error = %unbind,
                            "unbinding an adopted declared forward after a failed bind failed"
                        );
                    }
                }
                return Err(e);
            }
        }
    }
    Ok(exposed)
}

/// Applies the declared ingress forwards over `control`, then builds the [`OwnIpGuard`]. On a failure
/// the relay is dropped and the name finalize registered is withdrawn. The attach-count rollback stays
/// with the launch, so the count is never double-decremented.
///
/// The binds run before the DNS registration, so the name never resolves to a box whose declared port
/// is not bound. The published address is only one a creator handed (`own_address`): declared ingress
/// with none handed fails the attach instead of binding at an address nobody chose.
#[expect(
    clippy::too_many_arguments,
    reason = "left positional: the single call site has just built every one of these, so a struct would be single-use ceremony"
)]
async fn finish_own_ip_attach(
    switch: &Arc<Mutex<SwitchClient>>,
    relay: SwitchRelay,
    control: ControlChannel,
    lease: PtaskLease,
    session_name: &str,
    ingress: Option<&boxes::IngressPolicy>,
    gate: Option<&Arc<BoxGate>>,
    own_address: Option<&crate::net::provider::OwnAddressReporter>,
    handed_from_host: bool,
) -> io::Result<OwnIpGuard> {
    let lease_ip = lease.ip;
    // The forwards bind at the address a creator handed the box, read back from the registry. The daemon
    // has no default. A task has no reporter and declares no ingress.
    let published = own_address.and_then(|reporter| reporter.published_address());
    // On a native host the box's finalize already bound the declared forwards toward this lease. The
    // attach adopts those that still match the publish and gives them its gate. With no published
    // address the attach fails below and the lease's detach unbinds them.
    let adopted = match published {
        Some(_) => switch.lock().await.take_activation_forwards(lease),
        None => None,
    };
    // Ports the box yields at a shared address (first-come) are known from its publish, not failed
    // binds, so their forwards are skipped.
    let yielded = own_address
        .map(crate::net::provider::OwnAddressReporter::shared_port_collisions)
        .unwrap_or_default();
    // A taken port's refusal names its holder: the box whose publish stands there, or the host.
    let registry = own_address.map(crate::net::provider::OwnAddressReporter::registry);
    let holder_of = |port: u16| match (&registry, published) {
        (Some(registry), Some(published)) => {
            crate::net::policy::port_holder(registry, session_name, published, port)
        }
        _ => minimald_rpc::PortHolder::Host,
    };
    let exposed = match (ingress, published) {
        (_, Some(published)) if adopted.is_some() => {
            match adopt_activation_forwards(
                &control,
                adopted.into_iter().flatten().collect(),
                published,
                lease_ip,
                ingress,
                gate,
                &yielded,
                &holder_of,
            )
            .await
            {
                Ok(exposed) => {
                    tracing::debug!(
                        session = session_name,
                        address = %published,
                        switch_address = %lease_ip,
                        forwards = exposed.len(),
                        "adopted the declared forwards bound at the box's activation"
                    );
                    exposed
                }
                Err(e) => {
                    drop(relay);
                    if let Some(own_address) = own_address {
                        own_address.withdraw(session_name);
                    }
                    return Err(e);
                }
            }
        }
        (Some(ingress), _) if ingress.port_mappings.is_empty() => Vec::new(),
        (Some(ingress), Some(published)) => {
            match crate::net::policy::apply_ingress_naming_holders(
                &control, published, lease_ip, ingress, gate, &yielded, &holder_of,
            )
            .await
            {
                Ok(exposed) => exposed,
                // Each failed bind already logged its port and reason. A taken port comes back as the typed
                // refusal naming the port and its holder.
                Err(e) => {
                    drop(relay);
                    if let Some(own_address) = own_address {
                        own_address.withdraw(session_name);
                    }
                    return Err(e);
                }
            }
        }
        (Some(_), None) => {
            // Same rollback as a failed bind.
            drop(relay);
            if let Some(own_address) = own_address {
                own_address.withdraw(session_name);
            }
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no published address handed for box {session_name}"),
            ));
        }
        (None, _) => Vec::new(),
    };

    // One info line per forwarder, from `exposed` and each forward's own `local` rather than the
    // request. `session-e2e.sh`'s `published_loopback_host` parses this message text from the daemon
    // log, so reword both together.
    for forwarder in &exposed {
        match forwarder.host_port() {
            Some((host, port)) => tracing::info!(
                host,
                port,
                session = session_name,
                "exposed ingress port on the host loopback"
            ),
            // `expose_request` always builds a `local` with a host and port. Log it whole if one does not.
            None => tracing::info!(
                local = %forwarder.local(),
                session = session_name,
                "exposed ingress port on the host loopback"
            ),
        }
    }

    // Registered for every own-IP PTask, even with no ingress, and after the binds so the name never
    // resolves before its port is bound. Failures only warn. The host label is this daemon's instance
    // id, so a second daemon's `<name>.<id>` record sits beside the first's. The two-label `<name>`
    // and deprecated `local` records are shared: two VM daemons share the host gvproxy's one zone,
    // where gvproxy's newest-wins merge (`DnsZone` in `policy`) resolves to whichever registered last.
    // A task at an address the VM host handed registers no name: the host files that address as a task
    // row without a name, so its egress gate refuses the zone record and closes the request unanswered.
    // A native daemon's task registers, since its gvproxy is its own.
    let host_ids = if own_address.is_none() && handed_from_host {
        tracing::debug!(
            session = session_name,
            switch_address = %lease_ip,
            "a task run at an address the VM host handed registers no *.min.internal name"
        );
        Vec::new()
    } else {
        dns::host_ids_for(switch.lock().await.host_id())
    };
    // Success is logged too, to tell a missing record from a lost reply.
    for host_id in host_ids {
        match crate::net::policy::register_dns_name(&control, &host_id, session_name, lease_ip)
            .await
        {
            Ok(()) => tracing::debug!(
                session = session_name,
                host_id,
                switch_address = %lease_ip,
                "registered *.min.internal name on gvproxy"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                session = session_name,
                "registering *.min.internal name on gvproxy"
            ),
        }
    }

    // Reported after the forwards, so the route never leads to a box the switch cannot yet reach. A task
    // has no reporter and skips this.
    if let Some(own_address) = own_address {
        let ports = ingress.map_or_else(BTreeMap::new, |ingress| {
            ingress
                .port_mappings
                .iter()
                .map(|mapping| (mapping.external_port, mapping.internal_port))
                .collect()
        });
        own_address.report(session_name, lease_ip, ports);
    }

    let runtime_ingress =
        own_address.map(crate::net::provider::OwnAddressReporter::runtime_ingress);
    // The box's actor unbinds a forward that a publish move left at the old address, so it holds clones
    // of the attach's.
    if let Some(runtime_ingress) = &runtime_ingress {
        runtime_ingress.record_attached(&exposed);
    }
    Ok(OwnIpGuard {
        attach: Some(OwnIpAttach {
            _relay: relay,
            switch: Arc::clone(switch),
            control,
            exposed,
            lease,
            runtime_ingress,
        }),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::io::{Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::path::PathBuf;
    use std::sync::Arc;

    use sandbox::NetGuard as _;
    use switch::MacAddr;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
    use tokio::sync::{Mutex, mpsc, oneshot};

    use crate::net::PtaskLease;
    use crate::net::SwitchClient;
    use crate::net::SwitchTransport;
    use crate::net::dns;
    use crate::net::policy::{ControlChannel, register_dns_name};
    use crate::net::provider::network_for;
    use crate::test_harness::CaptureWriter;
    use boxes::BoxAddresses;

    /// Epoch 0 is never handed by an allocator, so its teardown releases nothing.
    fn lease_at(ip: Ipv4Addr) -> PtaskLease {
        PtaskLease {
            ip,
            mac: MacAddr::for_switch_ip(ip),
            epoch: 0,
        }
    }

    fn ok() -> (u16, String) {
        (200, String::new())
    }

    fn json_string_field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
        body.split(&format!("\"{key}\":\""))
            .nth(1)?
            .split('"')
            .next()
    }

    /// Reads the head, then exactly the `Content-Length` body. It never reads to EOF, because the client
    /// holds the connection open until it has drained the response.
    async fn read_request_body(sock: &mut UnixStream) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        let mut scratch = [0u8; 512];
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4) {
                break i;
            }
            let n = sock
                .read(&mut scratch)
                .await
                .expect("the fake gvproxy must receive the control request");
            assert!(n > 0, "the control client closed before sending its head");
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
                .expect("the fake gvproxy must receive the request body");
            assert!(n > 0, "the control client closed mid-body");
            buf.extend_from_slice(&scratch[..n]);
        }
        buf[head_end..head_end + len].to_vec()
    }

    fn spawn_control_channel_capturing(path: PathBuf, requests: usize) -> mpsc::Receiver<Vec<u8>> {
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, rx) = mpsc::channel(requests);
        crate::traced::spawn(async move {
            for _ in 0..requests {
                let (mut sock, _) = listener
                    .accept()
                    .await
                    .expect("the fake gvproxy must accept every publish");
                let body = read_request_body(&mut sock).await;
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .expect("the fake gvproxy must answer 200");
                tx.send(body)
                    .await
                    .expect("the test is still collecting the publish bodies");
                // Held open past its response like the real forwarder. The client reads its
                // Content-Length and closes first.
            }
        });
        rx
    }

    #[tokio::test]
    async fn instance_zone_records_stay_distinct_in_one_shared_zone() {
        let dir = tempfile::TempDir::new().unwrap();
        let sock_path = dir.path().join("gvproxy.sock");
        let mut bodies_rx = spawn_control_channel_capturing(sock_path.clone(), 4);
        let control = ControlChannel::Unix(sock_path);

        let id_a = "aaaa1";
        let id_b = "bbbb2";
        let lease_a = Ipv4Addr::new(100, 64, 1, 5);
        let lease_b = Ipv4Addr::new(100, 64, 2, 5);
        for (id, lease) in [(id_a, lease_a), (id_b, lease_b)] {
            for host_id in dns::host_ids_for(id) {
                register_dns_name(&control, &host_id, "web", lease)
                    .await
                    .expect("the fake gvproxy control channel must accept the publish");
            }
        }

        let mut bodies = Vec::with_capacity(4);
        while let Some(body) = bodies_rx.recv().await {
            bodies.push(String::from_utf8(body).expect("the zone body is ASCII JSON"));
        }

        let publishes_of = |ip: &str| -> Vec<&String> {
            bodies
                .iter()
                .filter(|body| body.contains(&format!("\"ip\":\"{ip}\"")))
                .collect()
        };
        let publishes_a = publishes_of(&lease_a.to_string());
        let publishes_b = publishes_of(&lease_b.to_string());
        assert_eq!(
            publishes_a.len(),
            2,
            "daemon A publishes its own zone and the `local` zone, got: {bodies:?}"
        );
        assert_eq!(
            publishes_b.len(),
            2,
            "daemon B publishes its own zone and the `local` zone, got: {bodies:?}"
        );

        let own_a = format!("\"name\":\"web.{id_a}\"");
        let own_b = format!("\"name\":\"web.{id_b}\"");
        assert_ne!(own_a, own_b, "two daemon instances mint two host labels");
        assert!(
            publishes_a.iter().any(|body| body.contains(&own_a)),
            "daemon A must publish its instance-scoped record, got: {bodies:?}"
        );
        assert!(
            publishes_b.iter().any(|body| body.contains(&own_b)),
            "daemon B must publish its instance-scoped record, got: {bodies:?}"
        );

        for body in &publishes_a {
            assert!(
                body.contains(&format!("\"name\":\"web\",\"ip\":\"{}\"", lease_a)),
                "daemon A's publish carries the shared two-label row at its \
                 own lease, got: {body}"
            );
        }
        for body in &publishes_b {
            assert!(
                body.contains(&format!("\"name\":\"web\",\"ip\":\"{}\"", lease_b)),
                "daemon B's publish carries the shared two-label row at its \
                 own lease, got: {body}"
            );
        }
        assert!(
            publishes_a
                .iter()
                .any(|body| body.contains("\"name\":\"web.local\"")),
            "daemon A publishes the deprecated `local` row, got: {bodies:?}"
        );
        assert!(
            publishes_b
                .iter()
                .any(|body| body.contains("\"name\":\"web.local\"")),
            "daemon B publishes the deprecated `local` row too — the same \
             shared name both daemons publish, got: {bodies:?}"
        );
    }

    #[tokio::test]
    async fn a_native_sibling_is_held_in_the_switch_zone_dns_add_body() {
        let dir = tempfile::TempDir::new().unwrap();
        let sock_path = dir.path().join("gvproxy.sock");
        let host_ids = dns::host_ids_for("aaaa1");
        let mut bodies_rx = spawn_control_channel_capturing(sock_path.clone(), 2 * host_ids.len());
        let control = ControlChannel::Unix(sock_path);

        let lease_a = Ipv4Addr::new(100, 64, 37, 9);
        let lease_b = Ipv4Addr::new(100, 64, 37, 10);
        for (name, lease) in [("e2e-nnat-a", lease_a), ("e2e-nnat-b", lease_b)] {
            for host_id in &host_ids {
                register_dns_name(&control, host_id, name, lease)
                    .await
                    .expect("the fake gvproxy control channel must accept the publish");
            }
        }

        let mut zone: Vec<(String, String)> = Vec::new();
        while let Some(body) = bodies_rx.recv().await {
            let body: serde_json_lenient::Value =
                serde_json_lenient::from_slice(&body).expect("the zone body is JSON");
            assert_eq!(
                body["name"], "min.internal.",
                "one zone for every box: {body}"
            );
            let mut records: Vec<(String, String)> = body["records"]
                .as_array()
                .expect("the zone body carries records")
                .iter()
                .map(|r| {
                    (
                        r["name"].as_str().expect("a record name").to_string(),
                        r["ip"].as_str().expect("a record ip").to_string(),
                    )
                })
                .collect();
            records.extend(zone);
            zone = records;
        }
        let answer = |question: &str| {
            let label = question
                .strip_suffix(".min.internal.")
                .expect("a zone name");
            zone.iter()
                .find(|(name, _)| name == label)
                .map(|(_, ip)| ip.clone())
        };
        let lease_b = lease_b.to_string();
        for question in [
            "e2e-nnat-b.min.internal.",
            "e2e-nnat-b.aaaa1.min.internal.",
            "e2e-nnat-b.local.min.internal.",
        ] {
            assert_eq!(
                answer(question).as_deref(),
                Some(lease_b.as_str()),
                "{question} answers the sibling's lease from the switch zone: {zone:?}"
            );
        }
        assert_eq!(
            answer("e2e-nnat-a.min.internal.").as_deref(),
            Some(lease_a.to_string().as_str()),
            "the first box's own name stays beside its sibling's: {zone:?}"
        );
    }

    fn vm_host_switch() -> Arc<Mutex<SwitchClient>> {
        Arc::new(Mutex::new(
            SwitchClient::new("/usr/bin/gvproxy", "/run/minimal/gvproxy")
                .with_host_id("aaaa1")
                .with_transport(SwitchTransport::HostShuttle {
                    cid: crate::net::VSOCK_HOST_CID,
                    port: crate::net::VSOCK_GVPROXY_SHUTTLE_PORT,
                }),
        ))
    }

    #[tokio::test]
    async fn own_ip_attach_uses_handed_address() {
        // A VM host's switch refuses every draw in production, so this one allows it to cover the reserve's
        // disjointness.
        let switch = Arc::new(Mutex::new(
            SwitchClient::new("/usr/bin/gvproxy", "/run/minimal/gvproxy")
                .with_host_id("aaaa1")
                .with_transport(SwitchTransport::HostShuttle {
                    cid: crate::net::VSOCK_HOST_CID,
                    port: crate::net::VSOCK_GVPROXY_SHUTTLE_PORT,
                })
                .allowing_self_allocation(),
        ));
        let handed_switch = Ipv4Addr::new(100, 64, 128, 9);
        let handed_loopback = Ipv4Addr::new(127, 0, 64, 9);
        let net = network_for(
            boxes::NetworkMode::OwnIp,
            &switch,
            "web",
            None,
            None,
            Some(BoxAddresses {
                switch_address: handed_switch,
                loopback_address: handed_loopback,
            }),
            None,
        );

        let plan = net.plan().await.expect("the handed attach plans");
        assert_eq!(
            switch.lock().await.attached(),
            1,
            "the handed attach counts like any other"
        );
        let handed_lease = switch.lock().await.leases().to_vec();
        assert_eq!(
            handed_lease
                .iter()
                .map(|lease| (lease.ip, lease.mac))
                .collect::<Vec<_>>(),
            [(handed_switch, MacAddr::for_switch_ip(handed_switch))],
            "the handed attach records the handed lease and selects nothing else"
        );
        let _ = plan;

        net.abandon().await;
        assert_eq!(switch.lock().await.attached(), 0, "the abandon detaches");
        assert!(
            switch.lock().await.leases().is_empty(),
            "the abandon releases the handed lease with the count"
        );

        let unregistered = network_for(
            boxes::NetworkMode::OwnIp,
            &switch,
            "other",
            None,
            None,
            None,
            None,
        );
        let _ = unregistered
            .plan()
            .await
            .expect("a self-allocated attach plans");
        let leases = switch.lock().await.leases().to_vec();
        assert_eq!(
            leases.len(),
            1,
            "the released handed lease is out of the table; one draw beside \
             it: {leases:?}"
        );
        let drawn = *leases
            .first()
            .expect("the assert above pinned exactly one lease in the table");
        assert_eq!(
            drawn.ip,
            Ipv4Addr::new(100, 64, 0, 2),
            "the self-allocation draws the reserve's first address — the \
             sub-run is disjoint from the hand-out run, so the handed \
             address is never drawn, got {leases:?}"
        );

        let colliding_reserve = network_for(
            boxes::NetworkMode::OwnIp,
            &switch,
            "third",
            None,
            None,
            Some(BoxAddresses {
                switch_address: drawn.ip,
                loopback_address: Ipv4Addr::LOCALHOST,
            }),
            None,
        );
        let err = colliding_reserve
            .plan()
            .await
            .expect_err("a handed address inside the reserve refuses");
        assert!(
            err.to_string().contains("self-allocation reserve"),
            "the refusal names the reserve: {err}"
        );
        assert_eq!(
            switch.lock().await.leases().len(),
            1,
            "the refusal added no lease to the table"
        );
        assert_eq!(
            switch.lock().await.attached(),
            1,
            "only the self-allocated attach counts; the refused one never did"
        );

        let reattached = network_for(
            boxes::NetworkMode::OwnIp,
            &switch,
            "web",
            None,
            None,
            Some(BoxAddresses {
                switch_address: handed_switch,
                loopback_address: handed_loopback,
            }),
            None,
        );
        let _ = reattached
            .plan()
            .await
            .expect("the same box re-attaching re-hands its own address");
        let leases = switch.lock().await.leases().to_vec();
        assert_eq!(
            leases.len(),
            2,
            "the re-hand records the handed lease beside the drawn one: \
             {leases:?}"
        );
        assert!(
            leases.iter().any(|lease| lease.ip == handed_switch
                && lease.mac == MacAddr::for_switch_ip(handed_switch)
                && lease.epoch > handed_lease[0].epoch),
            "the re-hand carries the same address and MAC the first attach \
             recorded, under a new epoch: {leases:?}"
        );
        assert_eq!(
            switch.lock().await.attached(),
            2,
            "the re-hand counts like any attach"
        );

        let colliding_live = network_for(
            boxes::NetworkMode::OwnIp,
            &switch,
            "fourth",
            None,
            None,
            Some(BoxAddresses {
                switch_address: handed_switch,
                loopback_address: Ipv4Addr::LOCALHOST,
            }),
            None,
        );
        let err = colliding_live
            .plan()
            .await
            .expect_err("a handed address a live attach holds refuses");
        assert!(
            err.to_string().contains("already held by a lease"),
            "the refusal names the held lease: {err}"
        );
        assert_eq!(
            switch.lock().await.leases().len(),
            2,
            "the refusal added no lease to the table"
        );
        assert_eq!(
            switch.lock().await.attached(),
            2,
            "the refused hand never counted"
        );

        // The capture reads at DEBUG because the harness's global capture reads at INFO.
        let capture = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let dir = tempfile::TempDir::new().unwrap();
        let control_path = dir.path().join("gvproxy.sock");
        // One `/connect` upgrade plus one DNS publish per host id.
        let _bodies = spawn_control_channel_capturing(control_path.clone(), 8);
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `socketpair` with a valid domain/type either returns -1
        // (checked) or fills `fds` with two fresh descriptors.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let tap_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let _box_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            tap_fd,
            ControlChannel::Unix(control_path),
            lease_at(handed_switch),
            "web",
            None,
            None,
            true,
        )
        .await
        .expect("the attach completes against the stand-in");
        drop(guard);
        let log = capture.contents();
        assert!(
            log.contains(&format!("switch_address={handed_switch}"))
                && log.contains("handed_from_host=true"),
            "the attach's debug line names the handed address and says it was \
             handed: {log}"
        );
        assert!(
            !log.contains("handed_from_host=false"),
            "this run handed every address; no self-drawn attach was logged: {log}"
        );
    }

    async fn read_request_head_and_body(
        sock: &mut UnixStream,
    ) -> std::io::Result<(String, Vec<u8>)> {
        let mut buf = Vec::with_capacity(512);
        let mut scratch = [0u8; 512];
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4) {
                break i;
            }
            let n = sock
                .read(&mut scratch)
                .await
                .expect("the fake gvproxy must receive the control request");
            assert!(n > 0, "the control client closed before sending its head");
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
                .expect("the fake gvproxy must receive the request body");
            assert!(n > 0, "the control client closed mid-body");
            buf.extend_from_slice(&scratch[..n]);
        }
        Ok((head, buf[head_end..head_end + len].to_vec()))
    }

    /// The `/connect` upgrade is hijacked like the real switch's: no response is written and the stream
    /// goes to the test as the switch side of the relay.
    fn spawn_control_channel_deciding(
        path: PathBuf,
        decide: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
        events: mpsc::Sender<(String, String)>,
        handed: mpsc::Sender<UnixStream>,
    ) -> tokio::task::JoinHandle<()> {
        let listener = UnixListener::bind(&path).unwrap();
        crate::traced::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let Ok((head, body)) = read_request_head_and_body(&mut sock).await else {
                    return;
                };
                if head.starts_with("POST /connect") {
                    handed
                        .send(sock)
                        .await
                        .expect("the test still holds the handed stream");
                    continue;
                }
                let request_path = head
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let body = String::from_utf8_lossy(&body).into_owned();
                let (status, reason_body) = decide(&request_path, &body);
                let reason = match status {
                    200..=299 => "OK",
                    403 => "Forbidden",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    _ => "Answered",
                };
                let mut response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n\r\n",
                    reason_body.len()
                )
                .into_bytes();
                response.extend_from_slice(reason_body.as_bytes());
                sock.write_all(&response)
                    .await
                    .expect("the fake gvproxy must answer");
                events
                    .send((request_path, body))
                    .await
                    .expect("the test is still collecting the control requests");
            }
        })
    }

    async fn write_framed_stream(sock: &mut UnixStream, frame: &[u8]) -> std::io::Result<()> {
        let mut framed = Vec::with_capacity(2 + frame.len());
        framed.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        framed.extend_from_slice(frame);
        sock.write_all(&framed).await
    }

    async fn read_box_end_frame(box_end: &std::fs::File) -> std::io::Result<Vec<u8>> {
        crate::net::switch::set_nonblocking(box_end.as_raw_fd())?;
        let mut buf = vec![0u8; 1600];
        for _ in 0..500 {
            match (&*box_end).read(&mut buf) {
                Ok(n) if n > 0 => return Ok(buf[..n].to_vec()),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "no frame arrived from the relay",
        ))
    }

    fn box_end_is_silent(box_end: &std::fs::File) -> bool {
        crate::net::switch::set_nonblocking(box_end.as_raw_fd()).unwrap();
        let mut probe = [0u8; 1];
        matches!(
            (&*box_end).read(&mut probe),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
        )
    }

    fn tcp_segment(
        src: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        seq: u32,
        ack: u32,
        flags: u8,
    ) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x01]); // dst MAC
        f.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.push(0x45); // IPv4, IHL 5, fragment offset 0
        f.push(0x00);
        f.extend_from_slice(&40u16.to_be_bytes()); // total length (unread)
        f.extend_from_slice(&0u16.to_be_bytes()); // identification
        f.extend_from_slice(&0u16.to_be_bytes()); // flags + fragment offset
        f.push(64); // TTL
        f.push(crate::net::switch::IPPROTO_TCP);
        f.extend_from_slice(&0u16.to_be_bytes()); // header checksum (unread)
        f.extend_from_slice(&src.0.octets());
        f.extend_from_slice(&dst.0.octets());
        f.extend_from_slice(&src.1.to_be_bytes());
        f.extend_from_slice(&dst.1.to_be_bytes());
        f.extend_from_slice(&seq.to_be_bytes());
        f.extend_from_slice(&ack.to_be_bytes());
        f.push(0x50); // data offset 5, reserved
        f.push(flags);
        f.extend_from_slice(&0u16.to_be_bytes()); // window
        f.extend_from_slice(&0u16.to_be_bytes()); // checksum
        f.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
        f
    }

    fn declared_two_ports() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![
                    boxes::PortMapping {
                        external_port: 8080,
                        internal_port: 80,
                        proto: boxes::IpProto::Tcp,
                    },
                    boxes::PortMapping {
                        external_port: 9090,
                        internal_port: 90,
                        proto: boxes::IpProto::Tcp,
                    },
                ],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    fn declared_three_ports() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![
                    boxes::PortMapping {
                        external_port: 8080,
                        internal_port: 80,
                        proto: boxes::IpProto::Tcp,
                    },
                    boxes::PortMapping {
                        external_port: 9090,
                        internal_port: 90,
                        proto: boxes::IpProto::Tcp,
                    },
                    boxes::PortMapping {
                        external_port: 7070,
                        internal_port: 70,
                        proto: boxes::IpProto::Tcp,
                    },
                ],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    struct AttachScenario {
        control_path: PathBuf,
        registry: Arc<std::sync::RwLock<dns::HostnameRegistry>>,
        reporter: crate::net::provider::OwnAddressReporter,
        tap_fd: std::os::fd::OwnedFd,
        /// Held unread for the scenario's life so the box stays reachable.
        _box_end: std::fs::File,
    }

    fn attach_scenario(dir: &tempfile::TempDir, socket: &str) -> AttachScenario {
        let control_path = dir.path().join(socket);
        let registry = Arc::new(std::sync::RwLock::new(dns::HostnameRegistry::new(
            "aaaa1", true,
        )));
        let reporter = crate::net::provider::OwnAddressReporter::new(
            Arc::clone(&registry),
            boxes::SessionId::nil(),
        );
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `socketpair` with a valid domain/type either returns -1
        // (checked) or fills `fds` with two fresh descriptors.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let tap_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let box_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        AttachScenario {
            control_path,
            registry,
            reporter,
            tap_fd,
            _box_end: box_end,
        }
    }

    async fn collect_until(
        events: &mut mpsc::Receiver<(String, String)>,
        path: &str,
        want: usize,
    ) -> Vec<(String, String)> {
        let mut seen = Vec::new();
        loop {
            let event = match tokio::time::timeout(std::time::Duration::from_secs(5), events.recv())
                .await
            {
                Ok(Some(event)) => event,
                Ok(None) => {
                    panic!("the fake gvproxy stopped before {want} {path} requests arrived")
                }
                Err(_) => panic!("no {path} request arrived within 5s; seen so far: {seen:?}"),
            };
            let hit = event.0 == path;
            seen.push(event);
            if hit && seen.iter().filter(|(p, _)| p == path).count() >= want {
                return seen;
            }
        }
    }

    fn locals_of(events: &[(String, String)], path: &str) -> Vec<String> {
        events
            .iter()
            .filter(|(p, _)| p == path)
            .filter_map(|(_, body)| {
                body.split("\"local\":\"")
                    .nth(1)
                    .and_then(|rest| rest.split('"').next())
                    .map(str::to_string)
            })
            .collect()
    }

    #[tokio::test]
    async fn declared_ports_bound_before_name_registered() {
        const HANDED: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 9);
        let dir = tempfile::TempDir::new().unwrap();
        let control_path = dir.path().join("gvproxy.sock");
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake =
            spawn_control_channel_deciding(control_path.clone(), |_, _| ok(), events_tx, handed_tx);
        let switch = vm_host_switch();
        let registry = Arc::new(std::sync::RwLock::new(dns::HostnameRegistry::new(
            "aaaa1", true,
        )));
        let reporter = crate::net::provider::OwnAddressReporter::new(
            Arc::clone(&registry),
            boxes::SessionId::nil(),
        );
        let policy = declared_two_ports();

        {
            let mut reg = registry.write().expect("registry lock");
            reg.publish_own_address(
                boxes::SessionId::nil(),
                "web",
                HANDED,
                BTreeSet::from([8080, 9090]),
            );
            reg.register_own_ip(boxes::SessionId::nil(), "web", BTreeSet::from([8080, 9090]));
        }
        let dns::ZoneEntry::Held {
            address: held_from_finalize,
            ..
        } = registry
            .read()
            .expect("registry lock")
            .zone_entry("web.min.internal", &[])
        else {
            panic!("finalize held the name before any bind")
        };
        assert_eq!(
            held_from_finalize,
            Some(HANDED),
            "the held name answers at the address the creator handed, \
             exactly as handed"
        );

        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `socketpair` with a valid domain/type either returns -1
        // (checked) or fills `fds` with two fresh descriptors.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let tap_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let _box_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };

        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            tap_fd,
            ControlChannel::Unix(control_path),
            lease_at(Ipv4Addr::new(100, 64, 0, 9)),
            "web",
            Some(&policy),
            Some(&reporter),
            false,
        )
        .await
        .expect("the attach completes against the stand-in");

        let events = collect_until(&mut events_rx, "/services/dns/add", 1).await;

        let last_expose = events
            .iter()
            .rposition(|(p, _)| p == "/services/forwarder/expose")
            .expect("the declared ports were exposed");
        let first_dns = events
            .iter()
            .position(|(p, _)| p == "/services/dns/add")
            .expect("the name was registered");
        assert!(
            last_expose < first_dns,
            "binds must precede the name: {events:?}"
        );

        let exposed = locals_of(&events, "/services/forwarder/expose");
        assert_eq!(
            exposed,
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "each declared port bound once, in declaration order: {events:?}"
        );

        let held = registry
            .read()
            .expect("registry lock")
            .zone_entry("web.min.internal", &[]);
        assert_eq!(
            held,
            dns::ZoneEntry::Held {
                owner: "web".to_string(),
                address: Some(HANDED),
            },
            "the name routes only after the binds, at the handed address: {held:?}"
        );

        Box::new(guard).teardown().await;
        let unbound = collect_until(&mut events_rx, "/services/forwarder/unexpose", 2).await;
        assert_eq!(
            locals_of(&unbound, "/services/forwarder/unexpose"),
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "teardown unbinds every forwarder it held: {unbound:?}"
        );
        fake.abort();
    }

    #[tokio::test]
    async fn native_attach_adopts_the_forwards_bound_at_activation() {
        const HANDED: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 13);
        let dir = tempfile::TempDir::new().unwrap();
        let mut native =
            SwitchClient::new(dir.path().join("gvproxy-min"), dir.path()).with_host_id("aaaa1");
        native.serve_externally();
        let control_path = native.control_socket();
        let switch = Arc::new(Mutex::new(native));
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake =
            spawn_control_channel_deciding(control_path.clone(), |_, _| ok(), events_tx, handed_tx);
        let control = ControlChannel::Unix(control_path);
        assert!(
            !control.host_unbinds_declared_forwards(),
            "the native shape: the daemon unbinds its own forwards"
        );
        let registry = Arc::new(std::sync::RwLock::new(dns::HostnameRegistry::new(
            "aaaa1", true,
        )));
        let reporter = crate::net::provider::OwnAddressReporter::new(
            Arc::clone(&registry),
            boxes::SessionId::nil(),
        );
        let policy = declared_two_ports();
        let ingress = policy.ingress.clone().expect("two declared ports");
        {
            let mut reg = registry.write().expect("registry lock");
            reg.publish_own_address(
                boxes::SessionId::nil(),
                "web",
                HANDED,
                BTreeSet::from([8080, 9090]),
            );
            reg.register_own_ip(boxes::SessionId::nil(), "web", BTreeSet::from([8080, 9090]));
        }

        let drawn = switch
            .lock()
            .await
            .draw_for_activation(boxes::SessionId::nil(), None)
            .await
            .expect("the native switch draws the box's lease");
        let forwards = crate::net::policy::bind_declared_at_publish(
            &control,
            HANDED,
            drawn.ip,
            &ingress,
            &[],
            &|_| minimald_rpc::PortHolder::Host,
        )
        .await
        .expect("the stand-in binds the declared forwards");
        switch
            .lock()
            .await
            .record_activation_forwards(boxes::SessionId::nil(), forwards);
        let bound = collect_until(&mut events_rx, "/services/forwarder/expose", 2).await;
        assert_eq!(
            locals_of(&bound, "/services/forwarder/expose"),
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "the finalize binds each declared port: {bound:?}"
        );

        let attached = switch
            .lock()
            .await
            .attach_drawn(Some(boxes::SessionId::nil()))
            .await
            .expect("the attach takes the lease the finalize drew");
        assert_eq!(attached.lease, drawn, "the attach takes the drawn lease");
        assert_eq!(
            switch.lock().await.attached(),
            1,
            "the drawn lease counts once, from the draw on"
        );
        let scenario = attach_scenario(&dir, "unused.sock");
        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            scenario.tap_fd,
            control,
            attached.lease,
            "web",
            Some(&policy),
            Some(&reporter),
            false,
        )
        .await
        .expect("the attach completes against the stand-in");
        let events = collect_until(&mut events_rx, "/services/dns/add", 1).await;
        assert!(
            locals_of(&events, "/services/forwarder/expose").is_empty(),
            "the attach binds nothing again: {events:?}"
        );
        assert!(
            switch
                .lock()
                .await
                .release_activation_bind(boxes::SessionId::nil())
                .is_none(),
            "the attach owns the forwards, so a stop has none to release"
        );

        Box::new(guard).teardown().await;
        let unbound = collect_until(&mut events_rx, "/services/forwarder/unexpose", 2).await;
        assert_eq!(
            locals_of(&unbound, "/services/forwarder/unexpose"),
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "the teardown unbinds the adopted forwards: {unbound:?}"
        );
        assert_eq!(switch.lock().await.attached(), 0, "the lease went back");
        assert!(
            switch.lock().await.leases().is_empty(),
            "the drawn lease left the table with the attach"
        );
        fake.abort();
    }

    #[tokio::test]
    async fn native_attach_adopts_the_forwards_bound_at_activation_only_from_the_same_switch() {
        const HANDED: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 17);
        let dir = tempfile::TempDir::new().unwrap();
        let mut native =
            SwitchClient::new(dir.path().join("gvproxy-min"), dir.path()).with_host_id("aaaa1");
        native.serve_externally();
        let control_path = native.control_socket();
        let switch = Arc::new(Mutex::new(native));
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake =
            spawn_control_channel_deciding(control_path.clone(), |_, _| ok(), events_tx, handed_tx);
        let control = ControlChannel::Unix(control_path);
        let registry = Arc::new(std::sync::RwLock::new(dns::HostnameRegistry::new(
            "aaaa1", true,
        )));
        let reporter = crate::net::provider::OwnAddressReporter::new(
            Arc::clone(&registry),
            boxes::SessionId::nil(),
        );
        let policy = declared_two_ports();
        let ingress = policy.ingress.clone().expect("two declared ports");
        {
            let mut reg = registry.write().expect("registry lock");
            reg.publish_own_address(
                boxes::SessionId::nil(),
                "web",
                HANDED,
                BTreeSet::from([8080, 9090]),
            );
            reg.register_own_ip(boxes::SessionId::nil(), "web", BTreeSet::from([8080, 9090]));
        }

        let drawn = switch
            .lock()
            .await
            .draw_for_activation(boxes::SessionId::nil(), None)
            .await
            .expect("the native switch draws the box's lease");
        let forwards = crate::net::policy::bind_declared_at_publish(
            &control,
            HANDED,
            drawn.ip,
            &ingress,
            &[],
            &|_| minimald_rpc::PortHolder::Host,
        )
        .await
        .expect("the stand-in binds the declared forwards");
        switch
            .lock()
            .await
            .record_activation_forwards(boxes::SessionId::nil(), forwards);
        let bound = collect_until(&mut events_rx, "/services/forwarder/expose", 2).await;
        assert_eq!(locals_of(&bound, "/services/forwarder/expose").len(), 2);

        switch.lock().await.spawns += 1;

        let attached = switch
            .lock()
            .await
            .attach_drawn(Some(boxes::SessionId::nil()))
            .await
            .expect("the attach takes the lease the finalize drew");
        assert_eq!(attached.lease, drawn, "the attach takes the drawn lease");
        let scenario = attach_scenario(&dir, "unused.sock");
        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            scenario.tap_fd,
            control,
            attached.lease,
            "web",
            Some(&policy),
            Some(&reporter),
            false,
        )
        .await
        .expect("the attach completes against the stand-in");
        let events = collect_until(&mut events_rx, "/services/dns/add", 1).await;
        assert_eq!(
            locals_of(&events, "/services/forwarder/expose"),
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "the attach binds each declared port on the new switch: {events:?}"
        );

        Box::new(guard).teardown().await;
        fake.abort();
    }

    #[tokio::test]
    async fn native_attach_binds_the_forwards_a_moved_publish_left_unbound() {
        const CURRENT: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 15);
        const OLD: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 16);
        let dir = tempfile::TempDir::new().unwrap();
        let mut native =
            SwitchClient::new(dir.path().join("gvproxy-min"), dir.path()).with_host_id("aaaa1");
        native.serve_externally();
        let control_path = native.control_socket();
        let switch = Arc::new(Mutex::new(native));
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake =
            spawn_control_channel_deciding(control_path.clone(), |_, _| ok(), events_tx, handed_tx);
        let control = ControlChannel::Unix(control_path);
        let registry = Arc::new(std::sync::RwLock::new(dns::HostnameRegistry::new(
            "aaaa1", true,
        )));
        let reporter = crate::net::provider::OwnAddressReporter::new(
            Arc::clone(&registry),
            boxes::SessionId::nil(),
        );
        let policy = declared_two_ports();
        let ingress = policy.ingress.clone().expect("two declared ports");
        let only = |port: u16| boxes::IngressPolicy {
            port_mappings: ingress
                .port_mappings
                .iter()
                .filter(|mapping| mapping.external_port == port)
                .cloned()
                .collect(),
            ..ingress.clone()
        };

        let drawn = switch
            .lock()
            .await
            .draw_for_activation(boxes::SessionId::nil(), None)
            .await
            .expect("the native switch draws the box's lease");
        let host = |_: u16| minimald_rpc::PortHolder::Host;
        let mut forwards = crate::net::policy::bind_declared_at_publish(
            &control,
            CURRENT,
            drawn.ip,
            &only(8080),
            &[],
            &host,
        )
        .await
        .expect("the stand-in binds 8080");
        forwards.extend(
            crate::net::policy::bind_declared_at_publish(
                &control,
                OLD,
                drawn.ip,
                &only(9090),
                &[],
                &host,
            )
            .await
            .expect("the stand-in binds 9090"),
        );
        switch
            .lock()
            .await
            .record_activation_forwards(boxes::SessionId::nil(), forwards);
        let bound = collect_until(&mut events_rx, "/services/forwarder/expose", 2).await;
        assert_eq!(
            locals_of(&bound, "/services/forwarder/expose"),
            vec![format!("{CURRENT}:8080"), format!("{OLD}:9090")],
            "the activation binds: {bound:?}"
        );
        {
            let mut reg = registry.write().expect("registry lock");
            reg.publish_own_address(
                boxes::SessionId::nil(),
                "web",
                CURRENT,
                BTreeSet::from([8080, 9090]),
            );
            reg.register_own_ip(boxes::SessionId::nil(), "web", BTreeSet::from([8080, 9090]));
        }

        let attached = switch
            .lock()
            .await
            .attach_drawn(Some(boxes::SessionId::nil()))
            .await
            .expect("the attach takes the lease the finalize drew");
        let scenario = attach_scenario(&dir, "unused.sock");
        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            scenario.tap_fd,
            control,
            attached.lease,
            "web",
            Some(&policy),
            Some(&reporter),
            false,
        )
        .await
        .expect("the attach completes against the stand-in");
        let events = collect_until(&mut events_rx, "/services/dns/add", 1).await;
        assert_eq!(
            locals_of(&events, "/services/forwarder/unexpose"),
            vec![format!("{OLD}:9090")],
            "the forward at the old address is unbound: {events:?}"
        );
        assert_eq!(
            locals_of(&events, "/services/forwarder/expose"),
            vec![format!("{CURRENT}:9090")],
            "only the missing port binds at the current address: {events:?}"
        );

        Box::new(guard).teardown().await;
        let unbound = collect_until(&mut events_rx, "/services/forwarder/unexpose", 2).await;
        let mut unbound = locals_of(&unbound, "/services/forwarder/unexpose");
        unbound.sort();
        assert_eq!(
            unbound,
            vec![format!("{CURRENT}:8080"), format!("{CURRENT}:9090")],
            "the teardown unbinds the adopted and the new forward"
        );
        fake.abort();
    }

    #[tokio::test]
    async fn failed_forwarder_bind_is_reported_not_substituted() {
        const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
        const HANDED: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 10);
        let capture = crate::test_harness::captured_log();
        let dir = tempfile::TempDir::new().unwrap();

        let refused = attach_scenario(&dir, "gvproxy.sock");
        let (refused_events_tx, mut refused_events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let refused_fake = spawn_control_channel_deciding(
            refused.control_path.clone(),
            |path, body| {
                if path == "/services/forwarder/expose" && body.contains(&format!("{HANDED}:7070"))
                {
                    (403, "port 7070 is not declared on this row".to_string())
                } else {
                    ok()
                }
            },
            refused_events_tx,
            handed_tx,
        );
        let refused_switch = vm_host_switch();
        let refused_policy = declared_three_ports();
        {
            let mut reg = refused.registry.write().expect("registry lock");
            reg.publish_own_address(
                boxes::SessionId::nil(),
                "web",
                HANDED,
                BTreeSet::from([8080, 9090, 7070]),
            );
            reg.register_own_ip(
                boxes::SessionId::nil(),
                "web",
                BTreeSet::from([8080, 9090, 7070]),
            );
        }
        let held_before = refused
            .registry
            .read()
            .expect("registry lock")
            .zone_entry("web.min.internal", &[]);
        assert_eq!(
            held_before,
            dns::ZoneEntry::Held {
                owner: "web".to_string(),
                address: Some(HANDED),
            },
            "finalize held the name before the binds: {held_before:?}"
        );
        let err = match crate::net::gvproxy_network::complete_own_ip_attach(
            &refused_switch,
            refused.tap_fd,
            ControlChannel::Unix(refused.control_path.clone()),
            lease_at(LEASE),
            "web",
            Some(&refused_policy),
            Some(&refused.reporter),
            false,
        )
        .await
        {
            Ok(_) => panic!("a refused bind must fail the attach like a failed one"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("7070")
                && err.to_string().contains("not declared on this row"),
            "the refusal names its port and carries the reason the gate gave: {err}"
        );

        let events = collect_until(&mut refused_events_rx, "/services/forwarder/unexpose", 2).await;
        assert_eq!(
            locals_of(&events, "/services/forwarder/expose"),
            vec![
                format!("{HANDED}:8080"),
                format!("{HANDED}:9090"),
                format!("{HANDED}:7070")
            ],
            "all three binds were attempted: {events:?}"
        );
        assert_eq!(
            locals_of(&events, "/services/forwarder/unexpose"),
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "the binds that succeeded are rolled back with the refused one: {events:?}"
        );
        assert!(
            !events.iter().any(|(p, _)| p == "/services/dns/add"),
            "a refused bind publishes no name: {events:?}"
        );
        let held = refused
            .registry
            .read()
            .expect("registry lock")
            .zone_entry("web.min.internal", &[]);
        assert_eq!(
            held,
            dns::ZoneEntry::Absent,
            "the failed bind withdrew the name finalize registered; no \
             substitute address stands in for the refused bind: {held:?}"
        );
        let log = capture.contents();
        assert!(
            log.contains("binding declared ingress port failed")
                && log.contains("port=7070")
                && log.contains("port 7070 is not declared on this row"),
            "the refused bind says its line with the port and the reason: {log}"
        );
        refused_fake.abort();

        let failed = attach_scenario(&dir, "gvproxy-2.sock");
        let (failed_events_tx, mut failed_events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let failed_fake = spawn_control_channel_deciding(
            failed.control_path.clone(),
            |path, body| {
                if path == "/services/forwarder/expose" && body.contains(&format!("{HANDED}:9090"))
                {
                    (500, String::new())
                } else {
                    ok()
                }
            },
            failed_events_tx,
            handed_tx,
        );
        let failed_switch = vm_host_switch();
        let failed_policy = declared_two_ports();
        {
            let mut reg = failed.registry.write().expect("registry lock");
            reg.publish_own_address(
                boxes::SessionId::nil(),
                "web",
                HANDED,
                BTreeSet::from([8080, 9090]),
            );
            reg.register_own_ip(boxes::SessionId::nil(), "web", BTreeSet::from([8080, 9090]));
        }
        let held_before = failed
            .registry
            .read()
            .expect("registry lock")
            .zone_entry("web.min.internal", &[]);
        assert_eq!(
            held_before,
            dns::ZoneEntry::Held {
                owner: "web".to_string(),
                address: Some(HANDED),
            },
            "finalize held the name before the binds: {held_before:?}"
        );
        let err = match crate::net::gvproxy_network::complete_own_ip_attach(
            &failed_switch,
            failed.tap_fd,
            ControlChannel::Unix(failed.control_path.clone()),
            lease_at(LEASE),
            "web",
            Some(&failed_policy),
            Some(&failed.reporter),
            false,
        )
        .await
        {
            Ok(_) => panic!("a failed bind must fail the attach"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("9090") || err.to_string().contains("500"),
            "the failure names the bind that failed: {err}"
        );

        let events = collect_until(&mut failed_events_rx, "/services/forwarder/unexpose", 1).await;
        assert_eq!(
            locals_of(&events, "/services/forwarder/expose"),
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "both binds were attempted: {events:?}"
        );
        assert_eq!(
            locals_of(&events, "/services/forwarder/unexpose"),
            vec![format!("{HANDED}:8080")],
            "the bind that succeeded is rolled back with the failed one: {events:?}"
        );
        assert!(
            !events.iter().any(|(p, _)| p == "/services/dns/add"),
            "a failed bind publishes no name: {events:?}"
        );
        let held = failed
            .registry
            .read()
            .expect("registry lock")
            .zone_entry("web.min.internal", &[]);
        assert_eq!(
            held,
            dns::ZoneEntry::Absent,
            "the failed bind withdrew the name finalize registered; no \
             substitute address stands in for the failed bind: {held:?}"
        );
        let log = capture.contents();
        assert!(
            log.contains("binding declared ingress port failed") && log.contains("port=9090"),
            "the failed bind says its line with the port: {log}"
        );
        failed_fake.abort();
    }

    #[tokio::test]
    async fn attach_without_a_handed_address_fails_rather_than_publishing_a_default() {
        const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
        let dir = tempfile::TempDir::new().unwrap();

        let bare = attach_scenario(&dir, "gvproxy.sock");
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake = spawn_control_channel_deciding(
            bare.control_path.clone(),
            |_, _| ok(),
            events_tx,
            handed_tx,
        );
        let switch = vm_host_switch();
        let policy = declared_two_ports();
        let err = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            bare.tap_fd,
            ControlChannel::Unix(bare.control_path.clone()),
            lease_at(LEASE),
            "web",
            Some(&policy),
            None,
            false,
        )
        .await
        .err()
        .expect("no address handed, no publish");
        assert_eq!(
            err.to_string(),
            "no published address handed for box web",
            "the failure says what was missing, not a default it invented: {err}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let mut seen = Vec::new();
        while let Ok(event) = events_rx.try_recv() {
            seen.push(event);
        }
        assert!(
            seen.iter().all(|(path, _)| path == "/connect"),
            "nothing but the connect: no bind, no name: {seen:?}"
        );
        assert_eq!(
            bare.registry
                .read()
                .expect("registry lock")
                .zone_entry("web.min.internal", &[]),
            dns::ZoneEntry::Absent,
            "a box nobody handed an address holds no name"
        );
        fake.abort();

        let unhand = attach_scenario(&dir, "gvproxy-2.sock");
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let unhand_fake = spawn_control_channel_deciding(
            unhand.control_path.clone(),
            |_, _| ok(),
            events_tx,
            handed_tx,
        );
        let switch = vm_host_switch();
        assert!(
            unhand
                .registry
                .write()
                .expect("registry lock")
                .register_own_ip(boxes::SessionId::nil(), "web", BTreeSet::from([8080, 9090]))
                .is_none(),
            "finalize with no hand registers no name"
        );
        let err = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            unhand.tap_fd,
            ControlChannel::Unix(unhand.control_path.clone()),
            lease_at(LEASE),
            "web",
            Some(&policy),
            Some(&unhand.reporter),
            false,
        )
        .await
        .err()
        .expect("a reporter with no hand publishes nothing either");
        assert_eq!(
            err.to_string(),
            "no published address handed for box web",
            "the same missing fact, the same failure: {err}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let mut seen = Vec::new();
        while let Ok(event) = events_rx.try_recv() {
            seen.push(event);
        }
        assert!(
            seen.iter().all(|(path, _)| path == "/connect"),
            "nothing but the connect: no bind, no name: {seen:?}"
        );
        assert_eq!(
            unhand
                .registry
                .read()
                .expect("registry lock")
                .zone_entry("web.min.internal", &[]),
            dns::ZoneEntry::Absent,
            "the attach left the name as finalize left it: absent"
        );
        unhand_fake.abort();
    }

    #[tokio::test]
    async fn attach_publishes_at_the_address_the_reporter_handed() {
        const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
        const HANDED: Ipv4Addr = Ipv4Addr::LOCALHOST;
        let dir = tempfile::TempDir::new().unwrap();
        let scenario = attach_scenario(&dir, "gvproxy.sock");
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake = spawn_control_channel_deciding(
            scenario.control_path.clone(),
            |_, _| ok(),
            events_tx,
            handed_tx,
        );
        let switch = vm_host_switch();
        let policy = declared_two_ports();

        scenario
            .registry
            .write()
            .expect("registry lock")
            .publish_own_address(
                boxes::SessionId::nil(),
                "web",
                HANDED,
                BTreeSet::from([8080, 9090]),
            );

        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            scenario.tap_fd,
            ControlChannel::Unix(scenario.control_path.clone()),
            lease_at(LEASE),
            "web",
            Some(&policy),
            Some(&scenario.reporter),
            false,
        )
        .await
        .expect("the attach completes at the handed address");
        let events = collect_until(&mut events_rx, "/services/dns/add", 1).await;
        assert_eq!(
            locals_of(&events, "/services/forwarder/expose"),
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "the forwards bind at the handed address, exactly as handed: {events:?}"
        );
        assert_eq!(
            scenario
                .registry
                .read()
                .expect("registry lock")
                .zone_entry("web.min.internal", &[]),
            dns::ZoneEntry::Held {
                owner: "web".to_string(),
                address: Some(HANDED),
            },
            "the name answers at the same handed address"
        );
        Box::new(guard).teardown().await;
        let unbound = collect_until(&mut events_rx, "/services/forwarder/unexpose", 2).await;
        assert_eq!(
            locals_of(&unbound, "/services/forwarder/unexpose"),
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "teardown unbinds what the hand addressed: {unbound:?}"
        );
        fake.abort();
    }

    #[tokio::test]
    async fn native_own_ip_published_box_port_held_until_its_forwarder_unbinds() {
        const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
        const HANDED: Ipv4Addr = Ipv4Addr::LOCALHOST;
        const TCP: u8 = 6;
        const UDP: u8 = 17;
        let dir = tempfile::TempDir::new().unwrap();
        let scenario = attach_scenario(&dir, "gvproxy.sock");
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake = spawn_control_channel_deciding(
            scenario.control_path.clone(),
            |_, _| ok(),
            events_tx,
            handed_tx,
        );
        let switch = vm_host_switch();
        // No other test binds these ports, because the listener registry is daemon-wide.
        let mapping = |external_port| boxes::PortMapping {
            external_port,
            internal_port: 80,
            proto: boxes::IpProto::Tcp,
        };
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![mapping(47180), mapping(47190)],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        scenario
            .registry
            .write()
            .expect("registry lock")
            .publish_own_address(
                boxes::SessionId::nil(),
                "web",
                HANDED,
                BTreeSet::from([47180, 47190]),
            );
        let registry = crate::net::switch::MinimalListeners::daemon();
        assert_eq!(
            registry.holder(TCP, 47180),
            None,
            "nothing holds the port yet"
        );

        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            scenario.tap_fd,
            ControlChannel::Unix(scenario.control_path.clone()),
            lease_at(LEASE),
            "web",
            Some(&policy),
            Some(&scenario.reporter),
            false,
        )
        .await
        .expect("the attach completes at the handed address");
        let _ = collect_until(&mut events_rx, "/services/dns/add", 1).await;
        for port in [47180, 47190] {
            assert_eq!(
                registry.holder(TCP, port),
                Some(crate::net::switch::PUBLISHED_BOX_PORT_LISTENER),
                "the bound forward holds {port}"
            );
        }
        assert_eq!(
            registry.holder(UDP, 47180),
            None,
            "a TCP forward holds its port for TCP only"
        );

        guard
            .revoke_ingress(47180)
            .await
            .expect("the forward of 47180 unbinds");
        assert_eq!(
            registry.holder(TCP, 47180),
            None,
            "an unbound forward holds its port no more"
        );
        assert_eq!(
            registry.holder(TCP, 47190),
            Some(crate::net::switch::PUBLISHED_BOX_PORT_LISTENER),
            "the other forward still holds its port"
        );

        Box::new(guard).teardown().await;
        assert_eq!(
            registry.holder(TCP, 47190),
            None,
            "teardown lets every port go with its forward"
        );
        fake.abort();
    }

    #[tokio::test]
    async fn a_dropped_guard_releases_its_task_slot() {
        let dir = tempfile::TempDir::new().unwrap();
        let scenario = attach_scenario(&dir, "gvproxy.sock");
        let (events_tx, _events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake = spawn_control_channel_deciding(
            scenario.control_path.clone(),
            |_, _| ok(),
            events_tx,
            handed_tx,
        );
        let switch = vm_host_switch();
        let slots = [Ipv4Addr::new(100, 64, 128, 20)];
        let attached = switch
            .lock()
            .await
            .attach_task_slot(&slots)
            .await
            .expect("the slot is free");
        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            scenario.tap_fd,
            ControlChannel::Unix(scenario.control_path.clone()),
            attached.lease,
            "web",
            None,
            None,
            false,
        )
        .await
        .expect("the task's attach completes");
        assert!(
            matches!(
                switch.lock().await.attach_task_slot(&slots).await,
                Err(crate::net::NetError::TaskSlotsBusy { slots: 1 })
            ),
            "the run holds its slot"
        );

        drop(guard);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while switch.lock().await.attached() != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the dropped guard's release never ran"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let again = switch
            .lock()
            .await
            .attach_task_slot(&slots)
            .await
            .expect("the dropped run's slot is free again");
        assert_eq!(again.lease.ip, slots[0]);
        fake.abort();
    }

    #[tokio::test]
    async fn a_task_at_a_handed_address_registers_no_name() {
        let dir = tempfile::TempDir::new().unwrap();
        for (socket, handed_from_host) in [("handed.sock", true), ("drawn.sock", false)] {
            let scenario = attach_scenario(&dir, socket);
            // Recorded before each answer is written, so every request is here once the attach returns.
            let paths = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let seen = Arc::clone(&paths);
            let (events_tx, _events_rx) = mpsc::channel(64);
            let (handed_tx, _handed_rx) = mpsc::channel(4);
            let fake = spawn_control_channel_deciding(
                scenario.control_path.clone(),
                move |path, _| {
                    seen.lock().unwrap().push(path.to_string());
                    ok()
                },
                events_tx,
                handed_tx,
            );
            let switch = vm_host_switch();
            let slots = [Ipv4Addr::new(100, 64, 128, 20)];
            let attached = switch
                .lock()
                .await
                .attach_task_slot(&slots)
                .await
                .expect("the slot is free");
            let guard = crate::net::gvproxy_network::complete_own_ip_attach(
                &switch,
                scenario.tap_fd,
                ControlChannel::Unix(scenario.control_path.clone()),
                attached.lease,
                "web-task",
                None,
                None,
                handed_from_host,
            )
            .await
            .expect("the task's attach completes");
            let registered = paths
                .lock()
                .unwrap()
                .iter()
                .any(|p| p == "/services/dns/add");
            assert_eq!(
                registered, !handed_from_host,
                "a task registers a name only where its daemon drew the address \
                 (handed from the host: {handed_from_host})"
            );
            drop(guard);
            fake.abort();
        }
    }

    #[tokio::test]
    async fn a_yielded_shared_address_port_is_skipped_and_the_attach_succeeds() {
        const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
        const SHARED: Ipv4Addr = Ipv4Addr::LOCALHOST;
        let capture = crate::test_harness::captured_log();
        let dir = tempfile::TempDir::new().unwrap();
        let scenario = attach_scenario(&dir, "gvproxy.sock");
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake = spawn_control_channel_deciding(
            scenario.control_path.clone(),
            |path, body| {
                if path == "/services/forwarder/expose" && body.contains(&format!("{SHARED}:8080"))
                {
                    (500, "proxy already running".to_string())
                } else {
                    ok()
                }
            },
            events_tx,
            handed_tx,
        );
        let switch = vm_host_switch();
        let policy = declared_two_ports();

        let holder = boxes::SessionId::parse_str("00000000-0000-0000-0000-0000000000a1")
            .expect("a valid id");
        {
            let mut reg = scenario.registry.write().expect("registry lock");
            reg.publish_own_address(holder, "holder", SHARED, BTreeSet::from([8080]));
            reg.register_own_ip(holder, "holder", BTreeSet::from([8080]));
            let collisions = reg.publish_own_address(
                boxes::SessionId::nil(),
                "web",
                SHARED,
                BTreeSet::from([8080, 9090]),
            );
            assert_eq!(
                collisions.iter().map(|c| c.port).collect::<Vec<_>>(),
                vec![8080],
                "the later box yields the held port"
            );
            reg.register_own_ip(boxes::SessionId::nil(), "web", BTreeSet::from([8080, 9090]));
        }

        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            scenario.tap_fd,
            ControlChannel::Unix(scenario.control_path.clone()),
            lease_at(LEASE),
            "web",
            Some(&policy),
            Some(&scenario.reporter),
            false,
        )
        .await
        .expect("a yielded port does not fail the attach");
        let events = collect_until(&mut events_rx, "/services/dns/add", 1).await;
        assert_eq!(
            locals_of(&events, "/services/forwarder/expose"),
            vec![format!("{SHARED}:9090")],
            "the yielded port is never asked for; the other forward binds: {events:?}"
        );
        assert_eq!(
            scenario
                .registry
                .read()
                .expect("registry lock")
                .zone_entry("web.min.internal", &[]),
            dns::ZoneEntry::Held {
                owner: "web".to_string(),
                address: Some(SHARED),
            },
            "the yielding box's name stays registered"
        );
        let log = capture.contents();
        assert!(
            log.lines().any(|line| {
                line.contains("declared ingress port not bound")
                    && line.contains("port=8080")
                    && line.contains("other=holder")
            }),
            "the skipped port is said with the box that holds it: {log}"
        );
        Box::new(guard).teardown().await;
        let unbound = collect_until(&mut events_rx, "/services/forwarder/unexpose", 1).await;
        assert_eq!(
            locals_of(&unbound, "/services/forwarder/unexpose"),
            vec![format!("{SHARED}:9090")],
            "teardown unbinds only what the attach bound: {unbound:?}"
        );
        fake.abort();
    }

    #[tokio::test]
    async fn a_port_taken_over_while_running_comes_down_with_its_spawn_and_binds_at_the_next_attach()
     {
        const FIRST_LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
        const SECOND_LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
        const SHARED: Ipv4Addr = Ipv4Addr::LOCALHOST;
        let dir = tempfile::TempDir::new().unwrap();
        let scenario = attach_scenario(&dir, "gvproxy.sock");
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake = spawn_control_channel_deciding(
            scenario.control_path.clone(),
            |_, _| ok(),
            events_tx,
            handed_tx,
        );
        let switch = vm_host_switch();
        let policy = declared_two_ports();
        let control = ControlChannel::Unix(scenario.control_path.clone());
        let holder = boxes::SessionId::parse_str("00000000-0000-0000-0000-0000000000a1")
            .expect("a valid id");
        {
            let mut reg = scenario.registry.write().expect("registry lock");
            reg.publish_own_address(holder, "holder", SHARED, BTreeSet::from([8080]));
            reg.register_own_ip(holder, "holder", BTreeSet::from([8080]));
            reg.publish_own_address(
                boxes::SessionId::nil(),
                "web",
                SHARED,
                BTreeSet::from([8080, 9090]),
            );
            reg.register_own_ip(boxes::SessionId::nil(), "web", BTreeSet::from([8080, 9090]));
        }
        let runtime = crate::net::provider::RuntimeIngress::default();
        let reporter = scenario
            .reporter
            .clone()
            .with_runtime_ingress(runtime.clone());

        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            scenario.tap_fd,
            control.clone(),
            lease_at(FIRST_LEASE),
            "web",
            Some(&policy),
            Some(&reporter),
            false,
        )
        .await
        .expect("the first spawn attaches");
        let events = collect_until(&mut events_rx, "/services/dns/add", 1).await;
        assert_eq!(
            locals_of(&events, "/services/forwarder/expose"),
            vec![format!("{SHARED}:9090")],
            "the yielded port is not asked for at the attach: {events:?}"
        );

        let (_, hand_overs) = scenario
            .registry
            .write()
            .expect("registry lock")
            .unpublish_own_address(holder);
        assert_eq!(hand_overs.len(), 1, "the box is handed the port");
        let handed = boxes::PortMapping {
            external_port: 8080,
            internal_port: 80,
            proto: boxes::IpProto::Tcp,
        };
        let bind =
            crate::net::policy::bind_handed_port(&control, SHARED, FIRST_LEASE, &handed, None)
                .await
                .expect("the hand-over's bind stands");
        let crate::net::policy::HandedBind::Bound(forwarder) = bind else {
            panic!("a native host's switch bound the forward");
        };
        let exposed = collect_until(&mut events_rx, "/services/forwarder/expose", 1).await;
        assert!(
            exposed
                .iter()
                .any(|(_, body)| body.contains(&format!("\"remote\":\"{FIRST_LEASE}:80\""))),
            "the hand-over's forward delivers to the running spawn's lease: {exposed:?}"
        );
        assert!(runtime.record_handed(forwarder).is_ok());
        assert!(runtime.holds_handed(SHARED, &handed));

        Box::new(guard).teardown().await;
        let unbound = collect_until(&mut events_rx, "/services/forwarder/unexpose", 2).await;
        let mut locals = locals_of(&unbound, "/services/forwarder/unexpose");
        locals.sort();
        assert_eq!(
            locals,
            vec![format!("{SHARED}:8080"), format!("{SHARED}:9090")],
            "the spawn's teardown unbinds both forwards: {unbound:?}"
        );
        assert!(!runtime.holds_handed(SHARED, &handed));
        assert!(runtime.is_detached());

        let second_tap = attach_scenario(&dir, "unused.sock").tap_fd;
        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            second_tap,
            control.clone(),
            lease_at(SECOND_LEASE),
            "web",
            Some(&policy),
            Some(&reporter),
            false,
        )
        .await
        .expect("the box's next attach succeeds");
        let reattached = collect_until(&mut events_rx, "/services/dns/add", 1).await;
        let mut locals = locals_of(&reattached, "/services/forwarder/expose");
        locals.sort();
        assert_eq!(
            locals,
            vec![format!("{SHARED}:8080"), format!("{SHARED}:9090")],
            "the next attach binds the port the box holds now: {reattached:?}"
        );
        assert!(
            reattached
                .iter()
                .any(|(_, body)| body.contains(&format!("\"remote\":\"{SECOND_LEASE}:80\""))),
            "toward the new spawn's lease: {reattached:?}"
        );
        Box::new(guard).teardown().await;
        fake.abort();
    }

    #[tokio::test]
    async fn runtime_forwards_come_down_with_the_spawn_they_deliver_to() {
        const FIRST_LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
        const SECOND_LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
        const PUBLISHED: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 9);
        let dir = tempfile::TempDir::new().unwrap();
        let scenario = attach_scenario(&dir, "gvproxy.sock");
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake = spawn_control_channel_deciding(
            scenario.control_path.clone(),
            |_, _| ok(),
            events_tx,
            handed_tx,
        );
        let switch = vm_host_switch();
        let policy = declared_two_ports();
        let control = ControlChannel::Unix(scenario.control_path.clone());
        scenario
            .registry
            .write()
            .expect("registry lock")
            .publish_own_address(
                boxes::SessionId::nil(),
                "web",
                PUBLISHED,
                BTreeSet::from([8080, 9090]),
            );
        let runtime = crate::net::provider::RuntimeIngress::default();
        let reporter = scenario
            .reporter
            .clone()
            .with_runtime_ingress(runtime.clone());

        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            scenario.tap_fd,
            control.clone(),
            lease_at(FIRST_LEASE),
            "web",
            Some(&policy),
            Some(&reporter),
            false,
        )
        .await
        .expect("the first spawn attaches");
        collect_until(&mut events_rx, "/services/dns/add", 1).await;
        let forwarder = crate::net::policy::expose_dynamic(
            &control,
            PUBLISHED,
            FIRST_LEASE,
            3000,
            boxes::IpProto::Tcp,
            None,
        )
        .await
        .expect("the runtime publish binds");
        let exposed = collect_until(&mut events_rx, "/services/forwarder/expose", 1).await;
        assert!(
            exposed
                .iter()
                .any(|(_, body)| body.contains(&format!("\"remote\":\"{FIRST_LEASE}:3000\""))),
            "the runtime publish delivers to the first spawn's lease: {exposed:?}"
        );
        runtime
            .record(crate::net::provider::LiveIngressForward {
                mapping: minimald_rpc::LiveMapping {
                    local: forwarder.local().to_string(),
                    internal_port: forwarder.internal_port(),
                    proto: boxes::IpProto::Tcp,
                    // No relay gate admits a gate-less publish, so it reads as reachable.
                    pending: Some(false),
                },
                forwarder,
            })
            .expect("a running spawn records the publish");

        Box::new(guard).teardown().await;
        let unbound = collect_until(&mut events_rx, "/services/forwarder/unexpose", 3).await;
        assert!(
            locals_of(&unbound, "/services/forwarder/unexpose")
                .contains(&format!("{PUBLISHED}:3000")),
            "the spawn's teardown unbinds the runtime forward: {unbound:?}"
        );
        assert!(runtime.snapshot().is_empty(), "nothing is listed as live");
        assert!(
            runtime.is_detached(),
            "the box refuses publishes while no spawn is attached"
        );

        let second_tap = attach_scenario(&dir, "unused.sock").tap_fd;
        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            second_tap,
            control.clone(),
            lease_at(SECOND_LEASE),
            "web",
            Some(&policy),
            Some(&reporter),
            false,
        )
        .await
        .expect("the second spawn attaches");
        let reattached = collect_until(&mut events_rx, "/services/dns/add", 1).await;
        assert!(
            !reattached
                .iter()
                .any(|(_, body)| body.contains(&format!("\"remote\":\"{FIRST_LEASE}:"))),
            "nothing delivers to the stale lease after the respawn: {reattached:?}"
        );
        assert!(
            runtime.snapshot().is_empty(),
            "the new spawn inherits no runtime forward"
        );
        assert!(
            !runtime.is_detached(),
            "the new spawn's attach accepts publishes again"
        );
        assert_eq!(
            scenario
                .registry
                .read()
                .expect("registry lock")
                .own_lease(boxes::SessionId::nil()),
            Some(SECOND_LEASE),
            "the registry's lease, which the next publish delivers to, is the new spawn's"
        );
        Box::new(guard).teardown().await;
        fake.abort();
    }

    /// An unexpose is answered only after the host listener is dropped, and a reset read off the relay is
    /// what closes the client's host socket. The relay and control channel are separate connections, so
    /// the stand-in cannot show their wire order.
    fn spawn_forwarder_gvproxy(
        path: PathBuf,
        events: mpsc::Sender<(String, String)>,
        switch_frames: mpsc::Sender<Vec<u8>>,
    ) -> tokio::task::JoinHandle<()> {
        // Each live forward's `local`, mapped to the channel that drops its listener.
        let forwards: Arc<std::sync::Mutex<HashMap<String, mpsc::Sender<oneshot::Sender<()>>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (accepted_tx, accepted_rx) = mpsc::channel(4);
        let mut accepted_rx = Some(accepted_rx);
        let listener = UnixListener::bind(&path).unwrap();
        crate::traced::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let Ok((head, body)) = read_request_head_and_body(&mut sock).await else {
                    return;
                };
                if head.starts_with("POST /connect") {
                    if let Some(accepted_rx) = accepted_rx.take() {
                        crate::traced::spawn(switch_side(sock, switch_frames.clone(), accepted_rx));
                    }
                    continue;
                }
                let request_path = head
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let body = String::from_utf8_lossy(&body).into_owned();
                let (status, reason_body) = match (request_path.as_str(), body.as_str()) {
                    ("/services/forwarder/expose", _) => {
                        let local = json_string_field(&body, "local").unwrap_or_default();
                        let remote = json_string_field(&body, "remote").unwrap_or_default();
                        let bind = local.rsplit_once(':').and_then(|(host, port)| {
                            Some((host.parse::<IpAddr>().ok()?, port.parse::<u16>().ok()?))
                        });
                        let target = remote.rsplit_once(':').and_then(|(ip, port)| {
                            Some((ip.parse::<Ipv4Addr>().ok()?, port.parse::<u16>().ok()?))
                        });
                        match (bind, target) {
                            (Some((host, port)), Some(target)) => {
                                match TcpListener::bind((host, port)).await {
                                    Ok(bound) => {
                                        let (stop_tx, stop_rx) = mpsc::channel(1);
                                        forwards
                                            .lock()
                                            .expect("the stand-in's forwards lock")
                                            .insert(local.to_string(), stop_tx);
                                        let accepted_tx = accepted_tx.clone();
                                        crate::traced::spawn(async move {
                                            let mut stop_rx = stop_rx;
                                            let stopped: Option<oneshot::Sender<()>> = loop {
                                                tokio::select! {
                                                    accepted = bound.accept() => {
                                                        match accepted {
                                                            Ok((socket, _)) => {
                                                                if accepted_tx
                                                                    .send((socket, target))
                                                                    .await
                                                                    .is_err()
                                                                {
                                                                    break None;
                                                                }
                                                            }
                                                            Err(_) => break None,
                                                        }
                                                    }
                                                    confirm = stop_rx.recv() => {
                                                        break confirm;
                                                    }
                                                }
                                            };
                                            drop(bound);
                                            if let Some(confirm) = stopped {
                                                let _ = confirm.send(());
                                            }
                                        });
                                        ok()
                                    }
                                    Err(_) => (500, "bind failed".to_string()),
                                }
                            }
                            _ => (500, "malformed forward request".to_string()),
                        }
                    }
                    ("/services/forwarder/unexpose", _) => {
                        let local = json_string_field(&body, "local").unwrap_or_default();
                        let stop = forwards
                            .lock()
                            .expect("the stand-in's forwards lock")
                            .remove(local);
                        match stop {
                            Some(stop) => {
                                let (confirm_tx, confirm_rx) = oneshot::channel();
                                if stop.send(confirm_tx).await.is_ok() {
                                    let _ = confirm_rx.await;
                                }
                                ok()
                            }
                            None => (404, "no forward bound for that local".to_string()),
                        }
                    }
                    _ => ok(),
                };
                let reason = match status {
                    200..=299 => "OK",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    _ => "Answered",
                };
                let mut response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n\r\n",
                    reason_body.len()
                )
                .into_bytes();
                response.extend_from_slice(reason_body.as_bytes());
                sock.write_all(&response)
                    .await
                    .expect("the forwarding stand-in must answer");
                events
                    .send((request_path, body))
                    .await
                    .expect("the test is still collecting the control requests");
            }
        })
    }

    async fn switch_side(
        mut sock: UnixStream,
        frames: mpsc::Sender<Vec<u8>>,
        mut accepted: mpsc::Receiver<(TcpStream, (Ipv4Addr, u16))>,
    ) {
        const LEG_SOURCE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 50);
        const FIRST_LEG_PORT: u16 = 40000;
        const LEG_ISN: u32 = 1000;
        const SYN: u8 = 0x02;
        const ACK: u8 = 0x10;
        const RST: u8 = 0x04;

        let mut live: HashMap<u16, TcpStream> = HashMap::new();
        let mut next_leg_port = FIRST_LEG_PORT;
        let mut buffered: Vec<u8> = Vec::new();
        let mut scratch = [0u8; 4096];
        loop {
            tokio::select! {
                accepted = accepted.recv() => {
                    let Some((socket, (remote_ip, remote_port))) = accepted else {
                        break;
                    };
                    let leg_port = next_leg_port;
                    next_leg_port += 1;
                    live.insert(leg_port, socket);
                    let syn = tcp_segment(
                        (LEG_SOURCE, leg_port),
                        (remote_ip, remote_port),
                        LEG_ISN,
                        0,
                        SYN,
                    );
                    write_framed_stream(&mut sock, &syn)
                        .await
                        .expect("the leg's SYN rides the relay");
                }
                read = sock.read(&mut scratch) => {
                    let Ok(n) = read else { break };
                    buffered.extend_from_slice(&scratch[..n]);
                    while let Some(frame) = take_framed(&mut buffered) {
                        frames
                            .send(frame.clone())
                            .await
                            .expect("the proof still collects the relay's frames");
                        let destination_port = u16::from_be_bytes([frame[36], frame[37]]);
                        if !live.contains_key(&destination_port) {
                            continue;
                        }
                        let flags = frame[47];
                        if flags & RST != 0 {
                            live.remove(&destination_port);
                            continue;
                        }
                        if flags & SYN != 0 && flags & ACK != 0 {
                            let source_ip =
                                Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]);
                            let source_port =
                                u16::from_be_bytes([frame[34], frame[35]]);
                            let sequence =
                                u32::from_be_bytes([frame[38], frame[39], frame[40], frame[41]]);
                            let ack = tcp_segment(
                                (LEG_SOURCE, destination_port),
                                (source_ip, source_port),
                                LEG_ISN + 1,
                                sequence + 1,
                                ACK,
                            );
                            write_framed_stream(&mut sock, &ack)
                                .await
                                .expect("the leg completes the handshake");
                        }
                    }
                }
            }
        }
    }

    /// A read can straddle a frame's length header, so this returns `None` until a whole frame is buffered.
    fn take_framed(buffered: &mut Vec<u8>) -> Option<Vec<u8>> {
        let len = u16::from_le_bytes([*buffered.first()?, *buffered.get(1)?]) as usize;
        let frame = buffered.get(2..2 + len)?.to_vec();
        buffered.drain(..2 + len);
        Some(frame)
    }

    #[tokio::test]
    async fn ingress_revocation_unbinds_forwarder_and_terminates_connections() {
        const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
        const HANDED: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 12);
        const LEG_SOURCE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 50);
        const LEG_PORT: u16 = 40000;
        const LEG_ISN: u32 = 1000;
        const HOST_PORT: u16 = 48080;
        const SYN: u8 = 0x02;
        const ACK: u8 = 0x10;
        const RST: u8 = 0x04;
        // Long enough that only a hang overruns it.
        const REVOCATION_BOUND: std::time::Duration = std::time::Duration::from_secs(60);

        let capture = crate::test_harness::captured_log();
        let dir = tempfile::TempDir::new().unwrap();
        let control_path = dir.path().join("gvproxy.sock");
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (frames_tx, mut frames_rx) = mpsc::channel(64);
        let fake = spawn_forwarder_gvproxy(control_path.clone(), events_tx, frames_tx);
        let switch = vm_host_switch();
        let registry = Arc::new(std::sync::RwLock::new(dns::HostnameRegistry::new(
            "aaaa1", true,
        )));
        let reporter = crate::net::provider::OwnAddressReporter::new(
            Arc::clone(&registry),
            boxes::SessionId::nil(),
        );
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![boxes::PortMapping {
                    external_port: HOST_PORT,
                    internal_port: 80,
                    proto: boxes::IpProto::Tcp,
                }],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        {
            let mut reg = registry.write().expect("registry lock");
            reg.publish_own_address(
                boxes::SessionId::nil(),
                "web",
                HANDED,
                BTreeSet::from([HOST_PORT]),
            );
            reg.register_own_ip(boxes::SessionId::nil(), "web", BTreeSet::from([HOST_PORT]));
        }

        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `socketpair` with a valid domain/type either returns -1
        // (checked) or fills `fds` with two fresh descriptors.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let tap_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let mut box_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };

        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            tap_fd,
            ControlChannel::Unix(control_path),
            lease_at(LEASE),
            "web",
            Some(&policy),
            Some(&reporter),
            false,
        )
        .await
        .expect("the attach completes against the forwarding stand-in");
        let _attach_events = collect_until(&mut events_rx, "/services/dns/add", 2).await;

        let mut client = TcpStream::connect((IpAddr::from(HANDED), HOST_PORT))
            .await
            .expect("the bound port admits a host-side client");

        let syn = read_box_end_frame(&box_end)
            .await
            .expect("the client's connection reaches the box");
        assert_eq!(
            syn,
            tcp_segment((LEG_SOURCE, LEG_PORT), (LEASE, 80), LEG_ISN, 0, SYN),
            "the forwarder's leg SYN arrives from the leg's own address"
        );

        box_end
            .write_all(&tcp_segment(
                (LEASE, 80),
                (LEG_SOURCE, LEG_PORT),
                5000,
                LEG_ISN + 1,
                SYN | ACK,
            ))
            .unwrap();
        let leg_ack = read_box_end_frame(&box_end)
            .await
            .expect("the leg completes the handshake");
        assert_eq!(
            leg_ack,
            tcp_segment((LEG_SOURCE, LEG_PORT), (LEASE, 80), LEG_ISN + 1, 5001, ACK),
            "the handshake's last leg rides the relay"
        );

        guard
            .revoke_ingress(HOST_PORT)
            .await
            .expect("the declared port's forwarder unbinds");

        let ended = tokio::time::timeout(REVOCATION_BOUND, client.read(&mut [0u8; 1]))
            .await
            .expect("the revoked port ends the client's connection within the bound");
        match ended {
            Ok(0) => {}
            Ok(n) => panic!("the revoked connection delivered {n} bytes, not an end"),
            Err(e) => assert!(
                matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ),
                "the revoked connection ended with an error that is not a reset: {e}"
            ),
        }

        let refused = TcpStream::connect((IpAddr::from(HANDED), HOST_PORT)).await;
        assert!(
            matches!(&refused, Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused),
            "a revoked port refuses new connections instead of accepting them: {refused:?}"
        );

        let reset = loop {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(5), frames_rx.recv())
                .await
                .expect("the gate's reset rides the relay")
                .expect("the switch side keeps tapping the relay's frames");
            let destination_port = u16::from_be_bytes([frame[36], frame[37]]);
            if frame[47] & RST != 0 && destination_port == LEG_PORT {
                break frame;
            }
        };
        assert_reset_terminated(
            &reset,
            (LEASE, 80),
            (LEG_SOURCE, LEG_PORT),
            5001,
            LEG_ISN + 1,
        );

        let toward_box = read_box_end_frame(&box_end)
            .await
            .expect("the revocation resets the box's half of the connection");
        assert_reset_terminated(
            &toward_box,
            (LEG_SOURCE, LEG_PORT),
            (LEASE, 80),
            LEG_ISN + 1,
            5001,
        );
        assert!(
            box_end_is_silent(&box_end),
            "the reset is the last thing either direction: nothing further \
             was forwarded"
        );

        let events = collect_until(&mut events_rx, "/services/forwarder/unexpose", 1).await;
        assert_eq!(
            locals_of(&events, "/services/forwarder/unexpose"),
            vec![format!("{HANDED}:{HOST_PORT}")],
            "the revoked port's forwarder is unbound: {events:?}"
        );

        let log = capture.contents();
        assert!(
            log.contains("unbinding ingress forwarder")
                && log.contains(&format!("port={HOST_PORT}"))
                && log.contains("terminated=1"),
            "the revocation says what it ended: {log}"
        );

        let err = guard
            .revoke_ingress(9999)
            .await
            .expect_err("an undeclared port has no forwarder to revoke");
        assert!(
            err.to_string().contains("9999"),
            "the refusal names the port it was asked for: {err}"
        );
        fake.abort();
    }

    #[tokio::test]
    async fn revoke_terminates_only_the_named_external_ports_connections() {
        const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
        const HANDED: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 13);
        const LEG_SOURCE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 50);
        const LEG_ISN: u32 = 1000;
        // Host ports no other proof claims: proofs run as parallel processes on one host and the stand-in
        // binds them for real.
        const REVOKED_PORT: u16 = 48180;
        const SIBLING_PORT: u16 = 48181;
        const INTERNAL_PORT: u16 = 80;
        const RST: u8 = 0x04;
        // Long enough that only a hang overruns it.
        const REVOCATION_BOUND: std::time::Duration = std::time::Duration::from_secs(60);
        // A withheld termination stays quiet this long, well beyond when a reset would arrive.
        const QUIET_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

        let capture = crate::test_harness::captured_log();
        let dir = tempfile::TempDir::new().unwrap();
        let control_path = dir.path().join("gvproxy.sock");
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (frames_tx, mut frames_rx) = mpsc::channel(64);
        let fake = spawn_forwarder_gvproxy(control_path.clone(), events_tx, frames_tx);
        let switch = vm_host_switch();
        let registry = Arc::new(std::sync::RwLock::new(dns::HostnameRegistry::new(
            "aaaa1", true,
        )));
        let reporter = crate::net::provider::OwnAddressReporter::new(
            Arc::clone(&registry),
            boxes::SessionId::nil(),
        );
        let policy = boxes::BoxPolicy {
            ingress: Some(boxes::IngressPolicy {
                port_mappings: vec![
                    boxes::PortMapping {
                        external_port: REVOKED_PORT,
                        internal_port: INTERNAL_PORT,
                        proto: boxes::IpProto::Tcp,
                    },
                    boxes::PortMapping {
                        external_port: SIBLING_PORT,
                        internal_port: INTERNAL_PORT,
                        proto: boxes::IpProto::Tcp,
                    },
                ],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            egress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        {
            let mut reg = registry.write().expect("registry lock");
            reg.publish_own_address(
                boxes::SessionId::nil(),
                "web",
                HANDED,
                BTreeSet::from([REVOKED_PORT, SIBLING_PORT]),
            );
            reg.register_own_ip(
                boxes::SessionId::nil(),
                "web",
                BTreeSet::from([REVOKED_PORT, SIBLING_PORT]),
            );
        }

        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `socketpair` with a valid domain/type either returns -1
        // (checked) or fills `fds` with two fresh descriptors.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let tap_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: each fd in `fds` is a fresh, valid, owned descriptor just
        // returned by socketpair.
        let box_end = unsafe { std::fs::File::from_raw_fd(fds[1]) };

        let guard = crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            tap_fd,
            ControlChannel::Unix(control_path),
            lease_at(LEASE),
            "web",
            Some(&policy),
            Some(&reporter),
            false,
        )
        .await
        .expect("the attach completes against the forwarding stand-in");
        let _attach_events = collect_until(&mut events_rx, "/services/dns/add", 2).await;

        let mut first_client = TcpStream::connect((IpAddr::from(HANDED), REVOKED_PORT))
            .await
            .expect("the first declared port admits a host-side client");
        let mut sibling_client = TcpStream::connect((IpAddr::from(HANDED), SIBLING_PORT))
            .await
            .expect("the sibling port admits a host-side client");
        let [(first_leg, first_isn), (sibling_leg, sibling_isn)] =
            complete_leg_handshakes(&box_end, LEASE, LEG_SOURCE, INTERNAL_PORT, LEG_ISN, 2)
                .await
                .try_into()
                .expect("two handshakes complete");
        assert_ne!(first_leg, sibling_leg, "each connection is its own leg");

        guard
            .revoke_ingress(REVOKED_PORT)
            .await
            .expect("the first declared port's forwarder unbinds");

        let refused = TcpStream::connect((IpAddr::from(HANDED), REVOKED_PORT)).await;
        assert!(
            matches!(&refused, Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused),
            "the revoked port's listener is gone: {refused:?}"
        );

        // Neither connection ends. The revoked port's own connection survives because the gate refuses by
        // internal port alone: ending it would end the sibling's. It ends when the last forwarder to the
        // port goes.
        for client in [&mut first_client, &mut sibling_client] {
            let quiet = tokio::time::timeout(QUIET_WINDOW, client.read(&mut [0u8; 1])).await;
            assert!(
                quiet.is_err(),
                "the first revocation terminates no connection it does not name: \
                 a reset or an end arrived within the quiet window"
            );
        }

        let mut later_client = TcpStream::connect((IpAddr::from(HANDED), SIBLING_PORT))
            .await
            .expect("the sibling's listener still admits a host-side client");
        let [(later_leg, later_isn)] =
            complete_leg_handshakes(&box_end, LEASE, LEG_SOURCE, INTERNAL_PORT, LEG_ISN, 1)
                .await
                .try_into()
                .expect("the later handshake completes");
        assert!(
            later_leg > sibling_leg,
            "the later connection is its own leg, not a reused one"
        );

        let events = collect_until(&mut events_rx, "/services/forwarder/unexpose", 1).await;
        assert_eq!(
            locals_of(&events, "/services/forwarder/unexpose"),
            vec![format!("{HANDED}:{REVOKED_PORT}")],
            "the revoked port's forwarder is unbound: {events:?}"
        );

        let log = capture.contents();
        assert!(
            log.contains("internal port still served by another forwarder")
                && log.contains(&format!("port={REVOKED_PORT}")),
            "the withheld revocation says why it terminated nothing: {log}"
        );

        guard
            .revoke_ingress(SIBLING_PORT)
            .await
            .expect("the sibling's forwarder unbinds");
        for client in [&mut first_client, &mut sibling_client, &mut later_client] {
            let ended = tokio::time::timeout(REVOCATION_BOUND, client.read(&mut [0u8; 1]))
                .await
                .expect("the last forwarder's revocation ends every connection the port holds");
            match ended {
                Ok(0) => {}
                Ok(n) => panic!("the revoked connection delivered {n} bytes, not an end"),
                Err(e) => assert!(
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ),
                    "the revoked connection ended with an error that is not a reset: {e}"
                ),
            }
        }

        let legs = [
            (first_leg, first_isn),
            (sibling_leg, sibling_isn),
            (later_leg, later_isn),
        ];
        let mut reset_legs: BTreeSet<u16> = BTreeSet::new();
        loop {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(5), frames_rx.recv())
                .await
                .expect("the gate's resets ride the relay")
                .expect("the switch side keeps tapping the relay's frames");
            if frame[47] & RST != 0 {
                let leg_port = u16::from_be_bytes([frame[36], frame[37]]);
                let &(_, box_isn) = legs
                    .iter()
                    .find(|(port, _)| *port == leg_port)
                    .unwrap_or_else(|| {
                        panic!("a reset for a leg that never connected: {leg_port}")
                    });
                assert_reset_terminated(
                    &frame,
                    (LEASE, INTERNAL_PORT),
                    (LEG_SOURCE, leg_port),
                    box_isn + 1,
                    LEG_ISN + 1,
                );
                reset_legs.insert(leg_port);
            }
            if reset_legs.len() == legs.len() {
                break;
            }
        }

        let events = collect_until(&mut events_rx, "/services/forwarder/unexpose", 1).await;
        assert_eq!(
            locals_of(&events, "/services/forwarder/unexpose"),
            vec![format!("{HANDED}:{SIBLING_PORT}")],
            "the sibling's forwarder is unbound: {events:?}"
        );

        let log = capture.contents();
        assert!(
            log.contains("terminated=3") && log.contains(&format!("port={SIBLING_PORT}")),
            "the last revocation says what it ended: {log}"
        );

        let err = guard
            .revoke_ingress(REVOKED_PORT)
            .await
            .expect_err("a revoked port has no live forwarder to revoke");
        assert!(
            err.to_string().contains("48180"),
            "the refusal names the port it was asked for: {err}"
        );

        Box::new(guard).teardown().await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            events_rx.try_recv().is_err(),
            "teardown unexposes nothing a revocation already unbound"
        );
        fake.abort();
    }

    /// Returns each completed leg's source port and the box ISN its handshake used, in completion order.
    async fn complete_leg_handshakes(
        box_end: &std::fs::File,
        lease: Ipv4Addr,
        leg_source: Ipv4Addr,
        internal_port: u16,
        leg_isn: u32,
        want: usize,
    ) -> Vec<(u16, u32)> {
        const SYN: u8 = 0x02;
        const ACK: u8 = 0x10;
        let mut answered: Vec<(u16, u32)> = Vec::new();
        let mut completed: Vec<(u16, u32)> = Vec::new();
        while completed.len() < want {
            let frame = read_box_end_frame(box_end)
                .await
                .expect("the legs' handshakes ride the relay");
            let leg_port = u16::from_be_bytes([frame[34], frame[35]]);
            let flags = frame[47];
            if flags & SYN != 0 && flags & ACK == 0 {
                assert_eq!(
                    (
                        Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]),
                        Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]),
                        u16::from_be_bytes([frame[36], frame[37]])
                    ),
                    (leg_source, lease, internal_port),
                    "the leg's SYN comes from the leg and is aimed at the box's declared port"
                );
                let box_isn = 5000 + 1000 * u32::try_from(answered.len()).unwrap();
                // `std::io::Write` is implemented for `&File`, so the box end is writable through the shared
                // borrow.
                (&*box_end)
                    .write_all(&tcp_segment(
                        (lease, internal_port),
                        (leg_source, leg_port),
                        box_isn,
                        leg_isn + 1,
                        SYN | ACK,
                    ))
                    .unwrap();
                answered.push((leg_port, box_isn));
            } else if flags & ACK != 0 {
                let &(_, box_isn) = answered
                    .iter()
                    .find(|(port, _)| *port == leg_port)
                    .unwrap_or_else(|| {
                        panic!("a completing ACK for a leg the box never answered: {leg_port}")
                    });
                assert_eq!(
                    frame,
                    tcp_segment(
                        (leg_source, leg_port),
                        (lease, internal_port),
                        leg_isn + 1,
                        box_isn + 1,
                        ACK
                    ),
                    "the handshake's last leg rides the relay"
                );
                completed.push((leg_port, box_isn));
            } else {
                panic!("an unexpected frame on the box end: {frame:02x?}");
            }
        }
        completed
    }

    #[tokio::test]
    async fn local_is_the_handed_loopback_address() {
        const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
        const HANDED: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 9);

        let dir = tempfile::TempDir::new().unwrap();
        let scenario = attach_scenario(&dir, "gvproxy.sock");
        scenario
            .registry
            .write()
            .expect("registry lock")
            .publish_own_address(
                boxes::SessionId::nil(),
                "web",
                HANDED,
                BTreeSet::from([8080u16, 9090]),
            );
        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (handed_tx, _handed_rx) = mpsc::channel(4);
        let fake = spawn_control_channel_deciding(
            scenario.control_path.clone(),
            |_, _| ok(),
            events_tx,
            handed_tx,
        );
        let switch = vm_host_switch();
        let policy = declared_two_ports();

        let guard = match crate::net::gvproxy_network::complete_own_ip_attach(
            &switch,
            scenario.tap_fd,
            ControlChannel::Unix(scenario.control_path.clone()),
            lease_at(LEASE),
            "web",
            Some(&policy),
            Some(&scenario.reporter),
            false,
        )
        .await
        {
            Ok(guard) => guard,
            Err(e) => panic!("the attach completes at the handed address: {e}"),
        };
        let events = collect_until(&mut events_rx, "/services/dns/add", 1).await;

        assert_eq!(
            locals_of(&events, "/services/forwarder/expose"),
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "every bind names the handed loopback address: {events:?}"
        );

        Box::new(guard).teardown().await;
        let unbound = collect_until(&mut events_rx, "/services/forwarder/unexpose", 2).await;
        assert_eq!(
            locals_of(&unbound, "/services/forwarder/unexpose"),
            vec![format!("{HANDED}:8080"), format!("{HANDED}:9090")],
            "teardown unbinds every forwarder at the handed address: {unbound:?}"
        );
        fake.abort();
    }

    /// `seq` is what the sender expected next from the box, and `ack` is what the box acknowledged.
    fn assert_reset_terminated(
        frame: &[u8],
        src: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        seq: u32,
        ack: u32,
    ) {
        assert_eq!(frame.len(), 14 + 20 + 20, "an Ethernet + IPv4 + TCP reset");
        assert_eq!(&frame[12..14], &0x0800u16.to_be_bytes(), "EtherType IPv4");
        assert_eq!(frame[23], crate::net::switch::IPPROTO_TCP);
        let source = (
            Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]),
            u16::from_be_bytes([frame[34], frame[35]]),
        );
        let destination = (
            Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]),
            u16::from_be_bytes([frame[36], frame[37]]),
        );
        assert_eq!(source, src, "the reset rides the connection's own tuple");
        assert_eq!(destination, dst);
        let read_seq = u32::from_be_bytes([frame[38], frame[39], frame[40], frame[41]]);
        let read_ack = u32::from_be_bytes([frame[42], frame[43], frame[44], frame[45]]);
        assert_eq!(read_seq, seq, "the reset rides the flow's sequence pair");
        assert_eq!(read_ack, ack);
        assert_eq!(frame[47], 0x14, "RST|ACK: a termination, not an answer");
        // Verified by folding the RFC 793 pseudo-header and segment, not by recomputing with the builder's
        // arithmetic, which would inherit any byte-order mistake the builder made.
        crate::net::switch::tests::assert_tcp_checksum_verifies_on_the_wire(frame);
    }
}
