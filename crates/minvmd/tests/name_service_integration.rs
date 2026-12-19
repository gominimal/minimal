//! The VM host daemon's table served by the name service: the daemon answers its boxes' names on
//! the hook port while no service is installed, and publishes them into the installed service once
//! it releases the port.

use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use minimald_rpc::ZoneAnswererStatus;
use minvmd::box_registry::{BoxRegistry, ClientBoxSpec};
use zoneanswerer::answerer::{self, AnswererStatus, ChannelPaths};

const WAIT: Duration = Duration::from_secs(10);

fn free_port() -> u16 {
    let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds loopback");
    probe.local_addr().expect("the probe names its port").port()
}

/// The A record `name` answers on `port`, or `None` while nothing answers it with one.
fn a_record(port: u16, name: &str) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the probe binds loopback");
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("the probe takes a timeout");
    let mut query = Message::query();
    query.add_query(Query::query(
        Name::from_utf8(name).expect("the name parses"),
        RecordType::A,
    ));
    let datagram = query.to_vec().expect("the query encodes");
    socket
        .send_to(&datagram, (Ipv4Addr::LOCALHOST, port))
        .expect("the query sends");
    let mut buf = [0u8; 4096];
    let n = socket.recv(&mut buf).ok()?;
    let reply = Message::from_vec(buf.get(..n)?).expect("the reply decodes");
    reply.answers.iter().find_map(|record| match &record.data {
        RData::A(a) => Some(a.0),
        _ => None,
    })
}

fn await_a_record(port: u16, name: &str, what: &str) -> Ipv4Addr {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(address) = a_record(port, name) {
            return address;
        }
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn await_status(status: &AnswererStatus, wanted: &ZoneAnswererStatus, what: &str) {
    let deadline = Instant::now() + WAIT;
    while status.get() != *wanted {
        assert!(
            Instant::now() < deadline,
            "{what}: the status is {:?}",
            status.get()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn vm_host_holds_the_name_service_until_one_is_installed() {
    let dir = tempfile::TempDir::new().expect("a temp dir for the channels");
    let global = dir.path().join("global.sock");
    let marker = dir.path().join("installed.marker");
    let paths = ChannelPaths::at(
        global.clone(),
        dir.path().join(answerer::INTERIM_CHANNEL_SOCK_FILE),
        marker.clone(),
    );
    let port = free_port();

    let registry = BoxRegistry::new(switch::DEFAULT_SUBNET);
    registry
        .try_register_node_namespace(7654)
        .expect("the node's namespace registers");
    let web = Ipv4Addr::new(127, 0, 64, 9);
    registry
        .register_client_box_at(
            ClientBoxSpec {
                name: "web".into(),
                ingress_ports: vec![],
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            },
            web,
        )
        .expect("the box registers at its address");
    let status = AnswererStatus::starting();
    answerer::spawn(Arc::new(registry), paths, port, status.clone())
        .expect("the name service thread spawns");

    await_status(
        &status,
        &ZoneAnswererStatus::Holder { port },
        "the VM host daemon never held the free port",
    );
    assert_eq!(
        await_a_record(
            port,
            "web.min.internal.",
            "the VM host never answered its box"
        ),
        web,
        "the VM host daemon answers its box's name"
    );

    std::fs::write(&marker, b"").expect("the install marker is written");
    let reply = status.release();
    assert!(reply.acted, "the holding daemon releases: {reply:?}");
    let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
        .expect("the port is free once the release is answered");
    let channel = UnixListener::bind(&global).expect("the installed service's channel binds");
    let stop = Arc::new(AtomicBool::new(false));
    let service_stop = Arc::clone(&stop);
    std::thread::Builder::new()
        .name("installed-name-service".to_string())
        .spawn(move || {
            // SAFETY: geteuid only reads the process's own uid.
            let expected_uid = unsafe { libc::geteuid() };
            answerer::serve_service(listener, channel, expected_uid, None, service_stop);
        })
        .expect("the installed service's thread spawns");

    await_status(
        &status,
        &ZoneAnswererStatus::ManagerHeld { port },
        "the released daemon never published to the installed service",
    );
    assert_eq!(
        await_a_record(
            port,
            "web.min.internal.",
            "the installed service never answered the box"
        ),
        web,
        "the installed service answers the box's name the daemon published"
    );
    stop.store(true, Ordering::SeqCst);
}
