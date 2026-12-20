//! A stand-in acceptor for the Box Egress Proxy's socket, for tests and e2e only.
//!
//! It binds the proxy socket path the supervisor names, answers one `source=... destination=...`
//! line for each delivered connection, and refuses and audits any connection that fails the
//! credential, token, header version or attachment checks. The supervisor starts it only when
//! `MINVMD_BEP_STUB` is set.

use std::io::{Read, Write};
// Both `peer_credentials` variants read the stream's own fd, so the import is ungated.
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc::Receiver;
use std::thread::JoinHandle;
use std::time::Duration;

use switch::bep_host::{DELIVERY_HEADER_LEN, DELIVERY_HEADER_VERSION, DeliveryHeader, TOKEN_LEN};

use crate::bep_attach::Attachments;

/// The pool writes the token and header in one go, so this bound only catches a stalling
/// connection that would otherwise hold the serving thread forever.
const PRESENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Offset in the delivery header of the box's switch address, the source of the flow. Read off the
/// wire bytes because [`DeliveryHeader`] keeps the address as the switch crate's private stack type.
const SOURCE_OCTETS_START: usize = 17;

pub struct StubStart {
    pub token: [u8; TOKEN_LEN],
    /// The host daemon's pid; on Linux a connection from any other process
    /// is refused before it presents anything.
    pub daemon_pid: u32,
    pub attachments: Attachments,
}

/// The serving thread is never joined and ends with the process. The two records are shared with
/// every connection it serves.
pub struct BepStub {
    presented: Arc<Mutex<Vec<String>>>,
    refusals: Arc<Mutex<Vec<&'static str>>>,
    _thread: JoinHandle<()>,
}

impl BepStub {
    pub fn presented(&self) -> Vec<String> {
        self.presented
            .lock()
            .expect("the presented lock is never held across a panic, so it cannot be poisoned")
            .clone()
    }

    pub fn refusals(&self) -> Vec<&'static str> {
        self.refusals
            .lock()
            .expect("the refusals lock is never held across a panic, so it cannot be poisoned")
            .clone()
    }
}

/// Binds the stand-in at `sock_path` and serves until the process exits. The bind happens on the
/// calling thread so its failure reaches the supervisor's startup error handling. The socket gets the
/// bridge-socket posture ([`crate::sock`]): a 0700 parent dir and 0600 on the socket itself.
pub fn spawn(sock_path: PathBuf, start: Receiver<StubStart>) -> std::io::Result<BepStub> {
    crate::sock::check_uds_path_len(&sock_path)?;
    crate::sock::prepare_socket_dir(&sock_path)?;
    crate::sock::remove_stale_socket(&sock_path)?;
    let listener = UnixListener::bind(&sock_path)?;
    crate::sock::enforce_socket_permissions(&sock_path)?;
    let presented: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let refusals: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let thread_presented = Arc::clone(&presented);
    let thread_refusals = Arc::clone(&refusals);
    let thread = std::thread::Builder::new()
        .name("minvmd-bep-stub".to_string())
        .spawn(move || {
            // A channel closed before the supervisor hands the start facts means the supervisor
            // went away, and there is nothing left to serve.
            let Ok(start) = start.recv() else {
                return;
            };
            let shared = Arc::new(Shared {
                token: start.token,
                daemon_pid: start.daemon_pid,
                daemon_uid: daemon_uid(),
                attachments: start.attachments,
                presented: thread_presented,
                refusals: thread_refusals,
            });
            // One thread per connection: a stalled presentation must not hold up the next box's
            // delivery.
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        let shared = Arc::clone(&shared);
                        let _conn = std::thread::Builder::new()
                            .name("minvmd-bep-stub-conn".to_string())
                            .spawn(move || serve_connection(stream, &shared));
                    }
                    Err(error) => {
                        tracing::debug!(error = %error, "box egress proxy stand-in accept failed")
                    }
                }
            }
        })?;
    Ok(BepStub {
        presented,
        refusals,
        _thread: thread,
    })
}

struct Shared {
    token: [u8; TOKEN_LEN],
    daemon_pid: u32,
    daemon_uid: u32,
    attachments: Attachments,
    presented: Arc<Mutex<Vec<String>>>,
    refusals: Arc<Mutex<Vec<&'static str>>>,
}

/// Which credential proof a connection failed, or `None`. The peer's uid is checked first, then,
/// where the kernel names the peer's process, its pid against the host daemon's, so a same-uid host
/// process is refused before it presents a byte.
fn credential_refusal(
    peer_uid: u32,
    peer_pid: Option<u32>,
    daemon_uid: u32,
    daemon_pid: u32,
) -> Option<&'static str> {
    if peer_uid != daemon_uid {
        return Some("uid");
    }
    if let Some(pid) = peer_pid
        && pid != daemon_pid
    {
        return Some("pid");
    }
    None
}

fn daemon_uid() -> u32 {
    // SAFETY: getuid() reads the calling user's real uid; it has no side
    // effects and cannot fail.
    unsafe { libc::getuid() }
}

/// Compares in time independent of where the arrays first differ: a byte-at-a-time comparison would
/// leak how many leading bytes a guess got right, through when the refusal closes the connection.
fn token_matches(presented: &[u8; TOKEN_LEN], expected: &[u8; TOKEN_LEN]) -> bool {
    let mut diff = 0u8;
    for byte in 0..TOKEN_LEN {
        diff |= presented[byte] ^ expected[byte];
    }
    diff == 0
}

fn source_octets(head: &[u8; DELIVERY_HEADER_LEN]) -> [u8; 4] {
    let mut octets = [0u8; 4];
    for (dst, src) in octets.iter_mut().zip(head.iter().skip(SOURCE_OCTETS_START)) {
        *dst = *src;
    }
    octets
}

/// `SO_PEERCRED` is decided at connect time, so nothing the peer writes can influence what this
/// reads.
#[cfg(target_os = "linux")]
fn peer_credentials(stream: &UnixStream) -> std::io::Result<(u32, Option<u32>)> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `size_of::<ucred>()` bytes into
    // `cred`, whose length is passed alongside it; the fd is the stream's
    // own and stays valid for the borrow's life.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(cred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Zero is only the placeholder this read was seeded with, and no process holds it.
    Ok((
        cred.uid,
        (cred.pid > 0).then(|| u32::try_from(cred.pid).unwrap_or(0)),
    ))
}

/// Off Linux the kernel gives only the peer's uid, through `getpeereid`, and no pid, so the pid
/// check is vacuous there.
#[cfg(not(target_os = "linux"))]
fn peer_credentials(stream: &UnixStream) -> std::io::Result<(u32, Option<u32>)> {
    let mut uid = libc::uid_t::default();
    let mut gid = libc::gid_t::default();
    // SAFETY: getpeereid writes the peer's uid and gid into the two
    // locals; the fd is the stream's own and stays valid for the
    // borrow's life.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((uid, None))
}

fn serve_connection(mut stream: UnixStream, shared: &Shared) {
    if let Err(error) = stream.set_read_timeout(Some(PRESENT_TIMEOUT)) {
        tracing::debug!(error = %error, "box egress proxy stand-in could not arm its read bound");
        return;
    }
    // The credentials are read before any byte of the presentation, so a foreign process is refused
    // on what it is, not on what it says.
    let (peer_uid, peer_pid) = match peer_credentials(&stream) {
        Ok(cred) => cred,
        Err(error) => {
            tracing::warn!(error = %error, "box egress proxy stand-in could not read peer credentials");
            audit(shared, "credentials");
            return;
        }
    };
    if let Some(reason) =
        credential_refusal(peer_uid, peer_pid, shared.daemon_uid, shared.daemon_pid)
    {
        audit(shared, reason);
        return;
    }
    let mut token = [0u8; TOKEN_LEN];
    if stream.read_exact(&mut token).is_err() {
        audit(shared, "short");
        return;
    }
    if !token_matches(&token, &shared.token) {
        audit(shared, "token");
        return;
    }
    let mut head = [0u8; DELIVERY_HEADER_LEN];
    if stream.read_exact(&mut head).is_err() {
        audit(shared, "short");
        return;
    }
    if head[0] != DELIVERY_HEADER_VERSION {
        audit(shared, "version");
        return;
    }
    let header = DeliveryHeader::parse(&head)
        .expect("the header slice is exactly DELIVERY_HEADER_LEN bytes long");
    // A delivered connection belongs to a live box the attachment table holds one for, resolved by
    // the source address. A source that resolves to nothing is refused.
    let Some(attachment) = shared.attachments.by_source(source_octets(&head)) else {
        audit(shared, "no_attachment");
        return;
    };
    // An id naming another box is refused. The mint never makes zero, so an all-zero id, which the
    // pool writes when no attachment named the box, never matches and is refused the same way.
    if header.box_id != attachment.box_id() {
        audit(shared, "box_id");
        return;
    }
    let line = format!(
        "source={} destination={}\n",
        header.source, header.destination
    );
    if stream.write_all(line.as_bytes()).is_err() {
        return;
    }
    tracing::debug!(
        source = %header.source,
        destination = %header.destination,
        "box egress proxy stand-in answered a delivered connection"
    );
    shared
        .presented
        .lock()
        .expect("the presented lock is never held across a panic, so it cannot be poisoned")
        .push(line);
}

/// Audits one refusal and closes without an answer, so it carries no bytes a caller could mistake
/// for a presented box.
fn audit(shared: &Shared, reason: &'static str) {
    tracing::warn!(
        reason,
        "box egress proxy stand-in refused a connection; nothing is presented from it"
    );
    shared
        .refusals
        .lock()
        .expect("the refusals lock is never held across a panic, so it cannot be poisoned")
        .push(reason);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::path::Path;

    use switch::SwitchSubnet;
    use switch::bep_host::test_util::{FIRST_CLIENT_PORT, State, TestLane};
    use switch::bep_host::{BepWire, DEFAULT_PER_SOURCE_CAP, PROXY_PORT};

    /// The source address a hand-made presentation claims: a box's address on the plan's lease run.
    fn claimed_source() -> Ipv4Addr {
        Ipv4Addr::from(SwitchSubnet::default().first_ptask())
    }

    /// Presents `token` and a header the way the pool's delivery writes one, and returns whatever the
    /// stand-in answered before closing. A close with no answer reads as empty however the kernel
    /// reports it: a refusal that stops reading mid-presentation resets the peer, and a refusal
    /// decided on the credentials closes at accept, so the write itself can fail with a broken pipe.
    fn present(
        sock: &Path,
        token: &[u8],
        version: u8,
        box_id: &[u8; 16],
        source: Ipv4Addr,
    ) -> Vec<u8> {
        let mut stream = UnixStream::connect(sock).expect("the stand-in's socket accepts");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("a read timeout on the presentation");
        let mut head = vec![version];
        head.extend_from_slice(box_id);
        head.extend_from_slice(&source.octets());
        head.extend_from_slice(&40_000u16.to_be_bytes());
        head.extend_from_slice(&[100, 64, 255, 252]); // the proxy's address
        head.extend_from_slice(&PROXY_PORT.to_be_bytes());
        assert_eq!(head.len(), DELIVERY_HEADER_LEN);
        let mut bytes = token.to_vec();
        bytes.extend_from_slice(&head);
        match stream.write_all(&bytes) {
            Ok(()) => {}
            // Closed at accept: nothing was answered.
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => return Vec::new(),
            Err(error) => panic!("the stand-in refused the presentation's bytes: {error}"),
        }
        let mut answer = Vec::new();
        match stream.read_to_end(&mut answer) {
            Ok(_) => answer,
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => answer,
            Err(error) => panic!("the stand-in closed its connection unexpectedly: {error}"),
        }
    }

    /// The audit is written before the connection closes, so the poll needs only the serving
    /// thread's scheduling, not a window.
    fn await_refusal(stub: &BepStub, reason: &str) {
        for _ in 0..100 {
            if stub.refusals().contains(&reason) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!(
            "no connection was refused for {reason}: {:?}",
            stub.refusals()
        );
    }

    /// A same-uid host process with a wrong token, a wrong header version, or (on Linux) a pid that
    /// is not the host daemon's is refused and audited, and never presented as a box.
    #[test]
    fn host_process_never_arrives_from_a_box_address() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("bep-stub.sock");
        let token = [0xa7u8; TOKEN_LEN];
        let (start_tx, start_rx) = std::sync::mpsc::channel();
        let stub = spawn(sock.clone(), start_rx).expect("the stand-in binds its socket");
        start_tx
            .send(StubStart {
                token,
                daemon_pid: std::process::id(),
                attachments: Attachments::new(),
            })
            .expect("the supervisor hands the start facts over the channel");

        let mode = std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(&sock).expect("socket"));
        assert_eq!(mode & 0o777, 0o600, "the stand-in's socket is mode 0600");

        let answer = present(
            &sock,
            &[0u8; TOKEN_LEN],
            DELIVERY_HEADER_VERSION,
            &crate::bep_attach::mint_box_id(),
            claimed_source(),
        );
        assert!(answer.is_empty(), "a wrong token is answered with nothing");
        await_refusal(&stub, "token");

        let answer = present(
            &sock,
            &token,
            0,
            &crate::bep_attach::mint_box_id(),
            claimed_source(),
        );
        assert!(
            answer.is_empty(),
            "a wrong version is answered with nothing"
        );
        await_refusal(&stub, "version");

        assert!(
            stub.presented().is_empty(),
            "no refused connection was presented as a box"
        );

        // `SO_PEERCRED` names the peer's process only on Linux, so this leg runs only there. The
        // stand-in claims init as the daemon, which makes this test process the foreign one.
        #[cfg(target_os = "linux")]
        {
            let foreign_sock = dir.path().join("bep-stub-foreign.sock");
            let (foreign_tx, foreign_rx) = std::sync::mpsc::channel();
            let foreign =
                spawn(foreign_sock.clone(), foreign_rx).expect("the stand-in binds its socket");
            foreign_tx
                .send(StubStart {
                    token,
                    daemon_pid: 1,
                    attachments: Attachments::new(),
                })
                .expect("the supervisor hands the start facts over the channel");
            let answer = present(
                &foreign_sock,
                &token,
                DELIVERY_HEADER_VERSION,
                &crate::bep_attach::mint_box_id(),
                claimed_source(),
            );
            assert!(
                answer.is_empty(),
                "a foreign process is answered with nothing"
            );
            await_refusal(&foreign, "pid");
            assert!(
                foreign.presented().is_empty(),
                "a foreign process was never presented as a box"
            );
        }

        // No socket on this host can be held as another user, so the uid decision is pinned directly.
        let uid = daemon_uid();
        assert_eq!(credential_refusal(uid, None, uid, std::process::id()), None);
        assert_eq!(
            credential_refusal(uid.wrapping_add(1), None, uid, std::process::id()),
            Some("uid")
        );
        assert_eq!(
            credential_refusal(uid, Some(2), uid, 3),
            Some("pid"),
            "a same-uid process that is not the daemon is refused for its pid"
        );
        assert_eq!(credential_refusal(uid, Some(3), uid, 3), None);

        // Off Linux `getpeereid` names the peer's uid and no pid.
        #[cfg(not(target_os = "linux"))]
        {
            let stream = UnixStream::connect(&sock).expect("the stand-in's socket accepts");
            let (peer_uid, peer_pid) =
                peer_credentials(&stream).expect("the kernel names the peer's uid");
            assert_eq!(
                peer_uid,
                daemon_uid(),
                "getpeereid names this process's own uid"
            );
            assert_eq!(peer_pid, None, "no pid is named off Linux");
        }
    }

    /// Two boxes deliver at once and each is named by its own address. The pool is partitioned by
    /// the box rows, so each box has the per-source cap as its share. The node namespace's row buys
    /// none: the daemon address is refused like any source no row speaks from.
    #[tokio::test]
    async fn delivered_connection_arrives_from_the_boxs_switch_address() {
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let attachments = Attachments::new();
        let registry = crate::box_registry::BoxRegistry::new(subnet)
            .feeding_proxy_attachments(attachments.clone());

        // The node's own row is registered first. It is the guest's root netns, not a box, so it
        // buys no share in the pool.
        registry.register_node_namespace(7654);
        let dir = tempfile::tempdir().expect("tempdir");
        let proxy_sock = dir.path().join("bep-stub.sock");
        let token = [0x5au8; TOKEN_LEN];
        let (start_tx, start_rx) = std::sync::mpsc::channel();
        let stub = spawn(proxy_sock.clone(), start_rx).expect("the stand-in binds its socket");
        start_tx
            .send(StubStart {
                token,
                daemon_pid: std::process::id(),
                attachments: attachments.clone(),
            })
            .expect("the supervisor hands the start facts over the channel");

        let wire = BepWire::new(proxy_sock, token);
        let cap = wire.per_source_cap();
        assert_eq!(
            wire.per_source_cap(),
            DEFAULT_PER_SOURCE_CAP,
            "the supervisor names the default per-source cap"
        );
        let boxes = Arc::new(crate::box_registry::RegisteredBoxes::new(
            registry.table(),
            attachments.clone(),
        ));
        let mut lane = TestLane::new(subnet, wire, boxes);
        drive(&mut lane, 2).await;
        assert_eq!(
            lane.pool_len(),
            0,
            "the node namespace's row is not a box: it holds no share"
        );

        let box_a = registry
            .register_client_box(crate::box_registry::ClientBoxSpec {
                name: "box-a".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has a switch address to hand out");
        let box_b = registry
            .register_client_box(crate::box_registry::ClientBoxSpec {
                name: "box-b".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has a second switch address to hand out");
        drive(&mut lane, 2).await;
        assert_eq!(
            lane.pool_len(),
            2 * cap,
            "the two boxes' rows hold one share each; the node's adds none"
        );

        lane.add_box(box_a.switch_addr());
        lane.add_box(box_b.switch_addr());
        drive(&mut lane, 1).await;
        lane.boxes_mut()[0].arp_for(proxy_ip);
        lane.boxes_mut()[1].arp_for(proxy_ip);
        drive(&mut lane, 3).await;

        let flow_a = lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        let flow_b = lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut lane, 40).await;

        let answer_a = read_flow(&mut lane, 0, flow_a, 8).await;
        let answer_b = read_flow(&mut lane, 1, flow_b, 8).await;
        let expected_a = format!(
            "source={}:{} destination={}:{}\n",
            box_a.switch_addr(),
            FIRST_CLIENT_PORT,
            proxy_ip,
            PROXY_PORT
        );
        let expected_b = format!(
            "source={}:{} destination={}:{}\n",
            box_b.switch_addr(),
            FIRST_CLIENT_PORT,
            proxy_ip,
            PROXY_PORT
        );
        assert_eq!(
            String::from_utf8_lossy(&answer_a),
            expected_a,
            "box A's connection arrived from its own switch address"
        );
        assert_eq!(
            String::from_utf8_lossy(&answer_b),
            expected_b,
            "box B's connection arrived from its own switch address"
        );

        assert!(stub.refusals().is_empty(), "no refusal was audited");
        let presented = stub.presented();
        assert_eq!(presented.len(), 2, "one answer per delivered connection");
        assert!(presented.contains(&expected_a), "box A was presented once");
        assert!(presented.contains(&expected_b), "box B was presented once");

        // A connection from the daemon address is reset: the source holds no share, so the pool's
        // screen refuses it before any listener answers.
        let daemon_ip = subnet.daemon_ip();
        lane.add_box(daemon_ip);
        drive(&mut lane, 1).await;
        lane.boxes_mut()[2].arp_for(proxy_ip);
        drive(&mut lane, 3).await;
        let from_daemon = lane.boxes_mut()[2].connect(proxy_ip, PROXY_PORT);
        drive(&mut lane, 40).await;
        assert_eq!(
            lane.boxes()[2].flow_state(from_daemon),
            State::Closed,
            "a connection from the daemon address was reset"
        );
        let presented = stub.presented();
        assert_eq!(
            presented.len(),
            2,
            "nothing from the daemon address was presented as a box"
        );
        assert_eq!(
            lane.pool_len(),
            2 * cap,
            "the refused connection took no share away from the boxes"
        );
    }

    /// A host-address box holds no row and no attachment, and its connections leave from the node's
    /// address. The pool's id lookup answers that address with the reserved cohort id while a resident
    /// host-address box declares a credentialed lane, and with nothing otherwise.
    #[test]
    fn the_node_address_is_the_cohort_only_while_a_laned_host_address_box_is_resident() {
        use switch::bep_host::BepBoxSource;

        let subnet = SwitchSubnet::default();
        let node = subnet.daemon_ip();
        let attachments = Attachments::new();
        let registry = crate::box_registry::BoxRegistry::new(subnet)
            .feeding_proxy_attachments(attachments.clone());
        registry.register_node_namespace(7654);
        let source =
            crate::box_registry::RegisteredBoxes::new(registry.table(), attachments.clone());

        assert_eq!(source.cohort_source(), None);
        assert_eq!(
            source.box_id_for_source(node),
            None,
            "with no resident box the node namespace resolves to nothing"
        );

        let laneless = boxes::SessionId::from_bytes([0x11; 16]);
        assert!(registry.admit_host_ip_box(laneless, None));
        assert_eq!(source.cohort_source(), None);
        assert_eq!(
            source.box_id_for_source(node),
            None,
            "a resident box without a lane gives the node's address no id"
        );

        let laned = boxes::SessionId::from_bytes([0x22; 16]);
        assert!(registry.admit_host_ip_box_with_lane(laned, None, true));
        assert_eq!(source.cohort_source(), Some(node));
        assert_eq!(
            source.box_id_for_source(node),
            Some(switch::bep_host::COHORT_BOX_ID),
            "a connection from the node's address is the cohort's"
        );
        assert!(
            attachments.by_source(node.octets()).is_none(),
            "the cohort is found by its route, not by an attachment"
        );

        assert!(registry.retire_host_ip_box(laned, minimald_rpc::HostIpBoxEnd::Stopped));
        assert_eq!(source.cohort_source(), None);
        assert_eq!(source.box_id_for_source(node), None);
    }

    /// The registration issues a box's attachment ahead of its row, so the proxy holds it while the
    /// pool still has no socket for the box, and the first connection is attributed by it.
    #[tokio::test]
    async fn proxy_attachment_given_before_first_connection() {
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let attachments = Attachments::new();
        let registry = crate::box_registry::BoxRegistry::new(subnet)
            .feeding_proxy_attachments(attachments.clone());

        registry.register_node_namespace(7654);
        let dir = tempfile::tempdir().expect("tempdir");
        let proxy_sock = dir.path().join("bep-stub.sock");
        let token = [0x5au8; TOKEN_LEN];
        let (start_tx, start_rx) = std::sync::mpsc::channel();
        let stub = spawn(proxy_sock.clone(), start_rx).expect("the stand-in binds its socket");
        start_tx
            .send(StubStart {
                token,
                daemon_pid: std::process::id(),
                attachments: attachments.clone(),
            })
            .expect("the supervisor hands the start facts over the channel");

        let wire = BepWire::new(proxy_sock, token);
        let cap = wire.per_source_cap();
        let boxes = Arc::new(crate::box_registry::RegisteredBoxes::new(
            registry.table(),
            attachments.clone(),
        ));
        let mut lane = TestLane::new(subnet, wire, boxes);
        drive(&mut lane, 2).await;
        assert_eq!(
            lane.pool_len(),
            0,
            "the node namespace's row is not a box: it holds no share"
        );

        let box_row = registry
            .register_client_box(crate::box_registry::ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has a switch address to hand out");

        let attachment = attachments
            .by_source(box_row.switch_addr().octets())
            .expect("the registration issued the box's attachment");
        assert_eq!(attachment.switch_addr(), box_row.switch_addr());
        assert_eq!(attachment.loopback_addr(), box_row.loopback_addr());
        assert_eq!(
            attachment.box_id(),
            box_row.box_id(),
            "the attachment carries the box's own id, the one its row holds"
        );
        assert_ne!(
            attachment.box_id(),
            [0u8; 16],
            "the attachment names the box, never the all-zero non-id"
        );
        assert_eq!(
            lane.pool_len(),
            0,
            "the pool holds no socket for the box yet: the attachment is \
             ahead of the box's first connection"
        );

        drive(&mut lane, 2).await;
        assert_eq!(
            lane.pool_len(),
            cap,
            "the box's share arrives after its attachment, by its row"
        );

        lane.add_box(box_row.switch_addr());
        drive(&mut lane, 1).await;
        lane.boxes_mut()[0].arp_for(proxy_ip);
        drive(&mut lane, 3).await;
        let flow = lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut lane, 40).await;
        let answer = read_flow(&mut lane, 0, flow, 8).await;
        assert_eq!(
            String::from_utf8_lossy(&answer),
            format!(
                "source={}:{} destination={}:{}\n",
                box_row.switch_addr(),
                FIRST_CLIENT_PORT,
                proxy_ip,
                PROXY_PORT
            ),
            "the box's first connection was delivered and answered"
        );
        assert!(
            stub.refusals().is_empty(),
            "the box's first connection was refused for nothing"
        );
    }

    /// A header's box id is cross-checked against the attachment its source resolved to: another
    /// box's id and an all-zero id are refused and audited. A source the table holds no attachment
    /// for is refused too: the node namespace is not a box, and an ended box's attachment goes with
    /// its row.
    #[test]
    fn mismatched_box_id_in_delivery_header_is_refused() {
        let subnet = SwitchSubnet::default();
        let attachments = Attachments::new();
        let registry = crate::box_registry::BoxRegistry::new(subnet)
            .feeding_proxy_attachments(attachments.clone());

        registry.register_node_namespace(7654);
        let box_row = registry
            .register_client_box(crate::box_registry::ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has a switch address to hand out");

        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("bep-stub.sock");
        let token = [0x5au8; TOKEN_LEN];
        let (start_tx, start_rx) = std::sync::mpsc::channel();
        let stub = spawn(sock.clone(), start_rx).expect("the stand-in binds its socket");
        start_tx
            .send(StubStart {
                token,
                daemon_pid: std::process::id(),
                attachments: attachments.clone(),
            })
            .expect("the supervisor hands the start facts over the channel");

        let attachment = attachments
            .by_source(box_row.switch_addr().octets())
            .expect("the box's registration issued its attachment");
        assert_eq!(
            attachment.box_id(),
            box_row.box_id(),
            "the attachment carries the box's own id, the one its row holds"
        );
        assert_ne!(
            attachment.box_id(),
            [0u8; 16],
            "the attachment names the box, never the all-zero non-id"
        );
        assert!(
            attachments.by_source(subnet.daemon_ip().octets()).is_none(),
            "the node namespace is not a box: its row buys no attachment"
        );

        let answer = present(
            &sock,
            &token,
            DELIVERY_HEADER_VERSION,
            &attachment.box_id(),
            box_row.switch_addr(),
        );
        assert!(
            String::from_utf8_lossy(&answer)
                .starts_with(&format!("source={}", box_row.switch_addr())),
            "the box's own id is answered, naming the box's address"
        );
        assert_eq!(stub.presented().len(), 1, "one answer so far");

        let mut other = attachment.box_id();
        other[0] ^= 0xff;
        let answer = present(
            &sock,
            &token,
            DELIVERY_HEADER_VERSION,
            &other,
            box_row.switch_addr(),
        );
        assert!(
            answer.is_empty(),
            "a mismatched box id is answered with nothing"
        );
        await_refusal(&stub, "box_id");
        assert_eq!(
            stub.presented().len(),
            1,
            "the mismatched header presented no box"
        );

        // An all-zero id is refused and audited like a mismatch.
        let answer = present(
            &sock,
            &token,
            DELIVERY_HEADER_VERSION,
            &[0u8; 16],
            box_row.switch_addr(),
        );
        assert!(
            answer.is_empty(),
            "an all-zero box id is answered with nothing"
        );
        assert!(
            stub.refusals()
                .iter()
                .filter(|reason| **reason == "box_id")
                .count()
                >= 2,
            "the all-zero id was audited for the box_id reason, like the mismatch: {:?}",
            stub.refusals()
        );
        assert_eq!(
            stub.presented().len(),
            1,
            "the all-zero id presented no box"
        );

        let answer = present(
            &sock,
            &token,
            DELIVERY_HEADER_VERSION,
            &attachment.box_id(),
            subnet.daemon_ip(),
        );
        assert!(
            answer.is_empty(),
            "a source with no attachment is answered with nothing"
        );
        await_refusal(&stub, "no_attachment");
        assert_eq!(
            stub.presented().len(),
            1,
            "nothing unattached was presented as a box"
        );

        // The box's attachment goes with its row, so the same presentation is refused afterwards.
        assert!(
            registry
                .withdraw_client_box("web", box_row.switch_addr(), box_row.loopback_addr(), None)
                .expect("the withdrawing client is the row's creator")
                .is_some(),
            "the row was published"
        );
        assert!(
            attachments
                .by_source(box_row.switch_addr().octets())
                .is_none(),
            "the box's end retired its attachment with its row"
        );
        let answer = present(
            &sock,
            &token,
            DELIVERY_HEADER_VERSION,
            &attachment.box_id(),
            box_row.switch_addr(),
        );
        assert!(
            answer.is_empty(),
            "an ended box's values are answered with nothing, revocation \
             recorded or not"
        );
        await_refusal(&stub, "no_attachment");
        assert_eq!(
            stub.presented().len(),
            1,
            "the ended box presented nothing more"
        );
    }

    /// A box's connection that the pool delivers reaches the `bep` binary's own listener and is
    /// admitted with the box's id. A presentation that skips the token is refused by that listener,
    /// and its warn line names the refusal.
    #[tokio::test]
    async fn proxy_tests_use_the_released_entry() {
        let (log, _guard) = crate::net::egress_gate::test_support::capture_log();
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let attachments = Attachments::new();
        let registry = crate::box_registry::BoxRegistry::new(subnet)
            .feeding_proxy_attachments(attachments.clone());
        let dir = tempfile::tempdir().expect("tempdir");
        let proxy_sock = dir.path().join("bep.sock");
        let token = [0x3cu8; TOKEN_LEN];
        let listener = crate::bep_attach::released_listener(&attachments, &proxy_sock, token)
            .expect("the proxy's listener binds its socket");
        let admitted: Arc<Mutex<Vec<bep::listener::Delivery>>> = Arc::default();
        let record = Arc::clone(&admitted);
        tokio::spawn(listener.run(move |delivery, mut stream| {
            record
                .lock()
                .expect("the admitted lock is never held across a panic")
                .push(delivery);
            async move {
                use tokio::io::AsyncWriteExt as _;
                let line = format!(
                    "source={} destination={}\n",
                    delivery.source, delivery.destination
                );
                let _ = stream.write_all(line.as_bytes()).await;
            }
        }));

        let boxes = Arc::new(crate::box_registry::RegisteredBoxes::new(
            registry.table(),
            attachments.clone(),
        ));
        let mut lane = TestLane::new(subnet, BepWire::new(proxy_sock.clone(), token), boxes);
        let box_row = registry
            .register_client_box(crate::box_registry::ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has a switch address to hand out");
        drive(&mut lane, 2).await;
        lane.add_box(box_row.switch_addr());
        drive(&mut lane, 1).await;
        lane.boxes_mut()[0].arp_for(proxy_ip);
        drive(&mut lane, 3).await;
        let flow = lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut lane, 40).await;
        let answer = read_flow(&mut lane, 0, flow, 8).await;
        assert_eq!(
            String::from_utf8_lossy(&answer),
            format!(
                "source={}:{} destination={}:{}\n",
                box_row.switch_addr(),
                FIRST_CLIENT_PORT,
                proxy_ip,
                PROXY_PORT
            ),
            "the box's connection was not answered through the proxy's listener:\n{}",
            log.contents()
        );
        let delivered = admitted
            .lock()
            .expect("the admitted lock is never held across a panic")
            .clone();
        assert_eq!(delivered.len(), 1, "{}", log.contents());
        assert_eq!(
            delivered[0].box_id,
            box_row.box_id(),
            "the listener admitted the box under its own id"
        );

        let box_id = box_row.box_id();
        let source = box_row.switch_addr();
        let sock = proxy_sock.clone();
        let skipped = tokio::task::spawn_blocking(move || {
            present(
                &sock,
                &[0u8; TOKEN_LEN],
                DELIVERY_HEADER_VERSION,
                &box_id,
                source,
            )
        })
        .await
        .expect("the presentation thread ends");
        assert!(
            skipped.is_empty(),
            "a presentation without the token was answered"
        );
        let mut refused = false;
        for _ in 0..100 {
            if log.contents().contains("token_mismatch") {
                refused = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            refused,
            "the proxy's listener logged no token refusal:\n{}",
            log.contents()
        );
        assert_eq!(
            admitted
                .lock()
                .expect("the admitted lock is never held across a panic")
                .len(),
            1,
            "the listener admitted a presentation without the token"
        );
    }

    async fn drive(lane: &mut TestLane, rounds: usize) {
        for _ in 0..rounds {
            lane.step().await;
        }
    }

    async fn read_flow(lane: &mut TestLane, box_idx: usize, flow: usize, rounds: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..rounds {
            {
                let box_stack = &mut lane.boxes_mut()[box_idx];
                let mut buf = [0u8; 4096];
                loop {
                    let n = box_stack.recv(flow, &mut buf);
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(&buf[..n]);
                }
            }
            lane.step().await;
        }
        out
    }
}
