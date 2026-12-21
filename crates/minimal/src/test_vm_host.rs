//! A stand-in for the VM host daemon's box control socket, for the command line's tests.
//!
//! It answers the control messages of `minimald_rpc` over a Unix socket from a small table: the
//! rows of own-address boxes, the registration names of `host_ip` boxes, and the asks a guest
//! makes. A test reads that table to check what the command line asked for, without compiling the
//! VM program. Every request it gets is kept, and a test that panics while the stand-in is alive
//! prints them on stderr.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::Ipv4Addr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use boxes::DynamicIngress;
use minimald_rpc::{
    AskAdmitOutcome, AskAnswer, AskId, AskLateEnd, AskRefused, BoxControlReply as Reply,
    BoxControlRequest as Request, BoxId, PendingAskOffer,
};

/// How long a guest's ask waits for an answer before the stand-in cancels it.
const ASK_WAIT: Duration = Duration::from_secs(30);

/// One own-address box's row, as the stand-in holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StandInRow {
    pub(crate) name: String,
    pub(crate) box_id: BoxId,
    pub(crate) switch_address: Ipv4Addr,
    pub(crate) loopback_address: Ipv4Addr,
    pub(crate) ingress_ports: Vec<u16>,
    pub(crate) dynamic_ingress: Option<DynamicIngress>,
    pub(crate) dynamic_allowed_range: Option<(u16, u16)>,
    /// The ports a guest's ask admitted, in the order they were admitted.
    pub(crate) runtime_ports: Vec<u16>,
}

struct Ask {
    offer: PendingAskOffer,
    end: Option<AskAdmitOutcome>,
}

#[derive(Default)]
struct Table {
    requests: Vec<Request>,
    rows: Vec<StandInRow>,
    /// Each `host_ip` registration name with the id its registration minted.
    host_ip_names: Vec<(String, BoxId)>,
    handed_out: u32,
    subscribers: Vec<(BoxId, UnixStream)>,
    asks: BTreeMap<AskId, Ask>,
}

impl Table {
    /// The spelling of a held name that folds to `name`, from a row or a `host_ip` registration.
    fn held_spelling(&self, name: &str) -> Option<String> {
        let folded = name.to_lowercase();
        self.rows
            .iter()
            .map(|row| &row.name)
            .chain(self.host_ip_names.iter().map(|(held, _)| held))
            .find(|held| held.to_lowercase() == folded)
            .cloned()
    }

    fn row_by_name(&self, name: &str) -> Option<&StandInRow> {
        let folded = name.to_lowercase();
        self.rows
            .iter()
            .find(|row| row.name.to_lowercase() == folded)
    }

    fn register(&mut self, request: &minimald_rpc::RegisterBoxRequest) -> Reply {
        if let Some(held) = self.held_spelling(&request.name) {
            return Reply::Error {
                error: format!("a box named {held} already exists"),
            };
        }
        let box_id = BoxId::mint();
        if request.host_ip {
            self.host_ip_names.push((request.name.clone(), box_id));
            return Reply::BoxIdMinted {
                minted_box_id: box_id,
            };
        }
        self.handed_out += 1;
        let n = self.handed_out;
        let from = |base: Ipv4Addr, offset: u32| Ipv4Addr::from(u32::from(base) + offset);
        let switch_address = from(Ipv4Addr::new(100, 64, 0, 1), n);
        let loopback_address = from(Ipv4Addr::new(127, 0, 64, 1), n);
        let slots = u32::from(request.task_slots);
        let task_addresses = (0..slots)
            .map(|slot| from(Ipv4Addr::new(100, 65, 0, 0), n * slots + slot))
            .collect();
        self.rows.push(StandInRow {
            name: request.name.clone(),
            box_id,
            switch_address,
            loopback_address,
            ingress_ports: request.ingress_ports.clone(),
            dynamic_ingress: request.dynamic_ingress,
            dynamic_allowed_range: request.dynamic_allowed_range,
            runtime_ports: Vec::new(),
        });
        Reply::Registered(minimald_rpc::RegisteredBox {
            switch_address,
            loopback_address,
            box_id,
            task_addresses,
        })
    }

    fn withdraw(&mut self, request: &minimald_rpc::WithdrawBoxRequest) -> Reply {
        let unspecified =
            request.switch_address.is_unspecified() && request.loopback_address.is_unspecified();
        if unspecified {
            if let Some(id) = request.box_id {
                let folded = request.name.to_lowercase();
                self.host_ip_names
                    .retain(|(name, held)| !(*held == id && name.to_lowercase() == folded));
            }
        } else {
            self.rows.retain(|row| {
                !(row.switch_address == request.switch_address
                    && row.loopback_address == request.loopback_address
                    && request.box_id.is_none_or(|id| id == row.box_id))
            });
        }
        Reply::Addresses(boxes::BoxAddresses {
            switch_address: request.switch_address,
            loopback_address: request.loopback_address,
        })
    }

    /// Withdraw what a lease that ended uncommitted held: the row or the `host_ip` name its
    /// registration minted `id` for.
    fn end_lease(&mut self, id: BoxId) {
        self.rows.retain(|row| row.box_id != id);
        self.host_ip_names.retain(|(_, held)| *held != id);
    }

    fn read_row(&self, name: &str) -> Reply {
        match self.row_by_name(name) {
            Some(row) => Reply::Row(minimald_rpc::BoxRow {
                name: row.name.clone(),
                box_id: row.box_id,
                switch_address: row.switch_address,
                egress_allow_list: Vec::new(),
                declared_ports: row.ingress_ports.clone(),
                runtime_ports: row.runtime_ports.clone(),
            }),
            None => Reply::NoRow {
                name: name.to_string(),
                no_row: true,
            },
        }
    }

    /// Write `reply` to every subscriber of `box_id`, and drop the subscribers that closed.
    /// Returns how many subscribers it reached.
    fn tell_subscribers(&mut self, box_id: BoxId, reply: &Reply) -> usize {
        let mut reached = 0;
        self.subscribers.retain_mut(|(subscribed, stream)| {
            if *subscribed != box_id {
                return true;
            }
            let written = write_reply(stream, reply).is_ok();
            reached += usize::from(written);
            written
        });
        reached
    }

    /// Open a guest's ask: offer it to the subscribers of the row at its switch address. Returns
    /// the ask's id, or its refusal when nothing can answer it.
    fn open_ask(&mut self, request: &minimald_rpc::AdmitAskRequest) -> Result<AskId, Reply> {
        let ask_id = AskId::from_bytes(uuid::Uuid::new_v4().into_bytes());
        let refused = |reason| {
            Reply::AskAdmit(AskAdmitOutcome::Refused {
                ask_id,
                reason,
                cause: None,
            })
        };
        let Some(row) = self
            .rows
            .iter()
            .find(|row| row.switch_address == request.switch_address)
        else {
            return Err(refused(AskRefused::NoRow));
        };
        if row.dynamic_ingress != Some(DynamicIngress::Ask) {
            return Err(refused(AskRefused::StanceNotAsk));
        }
        if row
            .dynamic_allowed_range
            .is_some_and(|(low, high)| !(low..=high).contains(&request.port))
        {
            return Err(refused(AskRefused::OutsideGrant));
        }
        let offer = PendingAskOffer {
            ask_id,
            box_id: row.box_id,
            name: row.name.clone(),
            port: request.port,
            proto: request.proto,
        };
        if self.tell_subscribers(offer.box_id, &Reply::PendingAskOffer(offer.clone())) == 0 {
            return Err(refused(AskRefused::NoClient));
        }
        self.asks.insert(ask_id, Ask { offer, end: None });
        Ok(ask_id)
    }

    fn record_answer(&mut self, request: &minimald_rpc::RecordAskAnswerRequest) -> Reply {
        let Some(ask) = self.asks.get_mut(&request.ask_id) else {
            return Reply::Error {
                error: format!("the stand-in VM host holds no ask {}", request.ask_id),
            };
        };
        let offer = ask.offer.clone();
        if let Some(end) = ask.end {
            let already_ended = match end {
                AskAdmitOutcome::Admitted { .. } => AskLateEnd::Allowed,
                AskAdmitOutcome::Refused {
                    cause: Some(cause), ..
                } => AskLateEnd::Cancelled { cause },
                AskAdmitOutcome::Refused { .. } => AskLateEnd::Denied,
            };
            return Reply::AskAlreadyEnded {
                ask_id: offer.ask_id,
                port: offer.port,
                proto: offer.proto,
                already_ended,
            };
        }
        let refused = |reason| AskAdmitOutcome::Refused {
            ask_id: offer.ask_id,
            reason,
            cause: None,
        };
        ask.end = Some(match request.answer {
            AskAnswer::Yes => AskAdmitOutcome::Admitted {
                ask_id: offer.ask_id,
                port: offer.port,
                proto: offer.proto,
            },
            AskAnswer::No => refused(AskRefused::Denied),
            AskAnswer::NoTty => refused(AskRefused::NoTty),
        });
        if request.answer == AskAnswer::Yes
            && let Some(row) = self.rows.iter_mut().find(|row| row.box_id == offer.box_id)
        {
            row.runtime_ports.push(offer.port);
        }
        self.tell_subscribers(
            offer.box_id,
            &Reply::PendingAskDismissed {
                ask_id: offer.ask_id,
                dismissed: true,
            },
        );
        Reply::AskAnswerRecorded {
            ask_id: offer.ask_id,
            recorded: true,
        }
    }

    fn answer(&mut self, request: &Request) -> Reply {
        match request {
            Request::Register(register) => self.register(register),
            Request::Withdraw(withdraw) => self.withdraw(withdraw),
            Request::ReadRow(read) => self.read_row(&read.name),
            Request::RecordAskAnswer(record) => self.record_answer(record),
            Request::HoldBoxName(hold) => Reply::NameHeld {
                name: hold.name.clone(),
                held: true,
            },
            Request::ReleaseBoxName(release) => Reply::NameHeld {
                name: release.name.clone(),
                held: false,
            },
            Request::AdmitHostIpBox(admit) => Reply::HostIpBox {
                session_id: admit.session_id,
                resident: true,
            },
            Request::RetireHostIpBox(retire) => {
                self.host_ip_names
                    .retain(|(_, held)| *held != retire.session_id);
                Reply::HostIpBox {
                    session_id: retire.session_id,
                    resident: false,
                }
            }
            other => Reply::Error {
                error: format!("the stand-in VM host does not serve {}", verb(other)),
            },
        }
    }
}

struct Shared {
    table: Mutex<Table>,
    ask_ended: Condvar,
}

impl Shared {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Open the guest's ask and wait for its end, or cancel it after [`ASK_WAIT`].
    fn admit_ask(&self, request: &minimald_rpc::AdmitAskRequest) -> Reply {
        let mut table = self.table();
        let ask_id = match table.open_ask(request) {
            Ok(ask_id) => ask_id,
            Err(refusal) => return refusal,
        };
        let (mut table, _) = self
            .ask_ended
            .wait_timeout_while(table, ASK_WAIT, |table| {
                table.asks.get(&ask_id).is_some_and(|ask| ask.end.is_none())
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(ask) = table.asks.get_mut(&ask_id) else {
            return Reply::Error {
                error: format!("the stand-in VM host lost ask {ask_id}"),
            };
        };
        let end = *ask.end.get_or_insert(AskAdmitOutcome::Refused {
            ask_id,
            reason: AskRefused::Cancelled,
            cause: Some(minimald_rpc::AskCancelCause::GuestClosed),
        });
        Reply::AskAdmit(end)
    }
}

/// The stand-in VM host, serving its control socket until it is dropped.
pub(crate) struct StandInVmHost {
    sock: PathBuf,
    shared: Arc<Shared>,
    stopping: Arc<AtomicBool>,
}

impl StandInVmHost {
    /// Binds `sock` and serves each connection to it on a thread of its own.
    ///
    /// # Panics
    ///
    /// Panics when `sock` does not bind.
    pub(crate) fn serve(sock: PathBuf) -> Self {
        let listener = UnixListener::bind(&sock).unwrap_or_else(|error| {
            panic!("the stand-in VM host binds {}: {error}", sock.display())
        });
        let shared = Arc::new(Shared {
            table: Mutex::new(Table::default()),
            ask_ended: Condvar::new(),
        });
        let stopping = Arc::new(AtomicBool::new(false));
        let (accept_shared, accept_stopping) = (Arc::clone(&shared), Arc::clone(&stopping));
        std::thread::Builder::new()
            .name("stand-in-vm-host".to_string())
            .spawn(move || {
                for stream in listener.incoming() {
                    if accept_stopping.load(Ordering::Acquire) {
                        return;
                    }
                    let Ok(stream) = stream else { continue };
                    let shared = Arc::clone(&accept_shared);
                    std::thread::spawn(move || serve_connection(stream, &shared));
                }
            })
            .expect("the stand-in VM host's accept thread starts");
        Self {
            sock,
            shared,
            stopping,
        }
    }

    /// [`Self::serve`] at the control socket the command line resolves for the default VM under
    /// `minimal_dir`, creating the VM's host dir.
    ///
    /// # Panics
    ///
    /// Panics when the host dir cannot be created or the socket does not bind.
    pub(crate) fn in_minimal_dir(minimal_dir: &Path) -> Self {
        let host_dir = minimal_dir.join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).expect("the VM's host dir");
        Self::serve(host_dir.join(vmhost::names::CONTROL_SOCK_FILE))
    }

    /// The control socket's path.
    pub(crate) fn sock(&self) -> &Path {
        &self.sock
    }

    /// The row whose name folds to `name`.
    pub(crate) fn row_by_name(&self, name: &str) -> Option<StandInRow> {
        self.shared.table().row_by_name(name).cloned()
    }

    /// The row at switch address `switch_address`.
    pub(crate) fn row_by_source(&self, switch_address: Ipv4Addr) -> Option<StandInRow> {
        self.shared
            .table()
            .rows
            .iter()
            .find(|row| row.switch_address == switch_address)
            .cloned()
    }

    /// Every row, in registration order.
    pub(crate) fn rows(&self) -> Vec<StandInRow> {
        self.shared.table().rows.clone()
    }

    /// Whether a row holds box id `id`.
    pub(crate) fn holds_row_id(&self, id: BoxId) -> bool {
        self.shared.table().rows.iter().any(|row| row.box_id == id)
    }

    /// The id the `host_ip` registration under `name` holds.
    pub(crate) fn host_ip_id_for(&self, name: &str) -> Option<BoxId> {
        self.shared
            .table()
            .host_ip_names
            .iter()
            .find(|(held, _)| held == name)
            .map(|(_, id)| *id)
    }

    /// Whether a `host_ip` registration holds box id `id`.
    pub(crate) fn holds_host_ip_id(&self, id: BoxId) -> bool {
        self.shared
            .table()
            .host_ip_names
            .iter()
            .any(|(_, held)| *held == id)
    }

    /// Every request the stand-in got, in order.
    pub(crate) fn requests(&self) -> Vec<Request> {
        self.shared.table().requests.clone()
    }

    /// The requests the stand-in got, one per line, for a failing assertion's message.
    pub(crate) fn transcript(&self) -> String {
        let requests = self.requests();
        if requests.is_empty() {
            return "the stand-in VM host got no request".to_string();
        }
        requests
            .iter()
            .map(|request| format!("{request:?}"))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl Drop for StandInVmHost {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "the stand-in VM host at {} got these requests:\n{}",
                self.sock.display(),
                self.transcript()
            );
        }
        self.stopping.store(true, Ordering::Release);
        // The accept thread is blocked in `accept`; one connection wakes it to see the stop.
        let _ = UnixStream::connect(&self.sock);
    }
}

/// The `verb` tag a request carries on the wire.
fn verb(request: &Request) -> String {
    serde_json_lenient::to_value(request)
        .ok()
        .and_then(|value| value.get("verb")?.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{request:?}"))
}

fn write_reply(stream: &mut UnixStream, reply: &Reply) -> std::io::Result<()> {
    let mut line = serde_json_lenient::to_string(reply).map_err(std::io::Error::other)?;
    line.push('\n');
    stream.write_all(line.as_bytes())
}

fn read_line(reader: &mut BufReader<UnixStream>) -> Option<String> {
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line),
    }
}

/// Serve one connection: one request line and its reply. A held registration keeps the
/// connection as its lease until the commit line, and withdraws what it registered on anything
/// else. An ask subscription keeps the connection for the offers and dismissals it is sent.
fn serve_connection(mut stream: UnixStream, shared: &Shared) {
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_half);
    let Some(line) = read_line(&mut reader) else {
        return;
    };
    let request: Request = match serde_json_lenient::from_str(line.trim()) {
        Ok(request) => request,
        Err(error) => {
            let error = format!("the stand-in VM host could not parse {line:?}: {error}");
            let _ = write_reply(&mut stream, &Reply::Error { error });
            return;
        }
    };
    shared.table().requests.push(request.clone());
    match &request {
        Request::Register(register) => {
            let reply = shared.table().register(register);
            if write_reply(&mut stream, &reply).is_err() || !register.hold {
                return;
            }
            let leased = match reply {
                Reply::Registered(registered) => registered.box_id,
                Reply::BoxIdMinted { minted_box_id } => minted_box_id,
                _ => return,
            };
            let committed = read_line(&mut reader)
                .is_some_and(|line| line.trim() == minimald_rpc::REGISTRATION_COMMIT_LINE);
            if !committed {
                shared.table().end_lease(leased);
            }
        }
        Request::SubscribeAsks(subscribe) => {
            let reply = Reply::AsksSubscribed {
                subscribed: true,
                box_id: subscribe.box_id,
            };
            if write_reply(&mut stream, &reply).is_ok() {
                shared.table().subscribers.push((subscribe.box_id, stream));
            }
        }
        Request::AdmitAsk(ask) => {
            let reply = shared.admit_ask(ask);
            let _ = write_reply(&mut stream, &reply);
        }
        Request::RecordAskAnswer(_) => {
            let reply = shared.table().answer(&request);
            shared.ask_ended.notify_all();
            let _ = write_reply(&mut stream, &reply);
        }
        other => {
            let reply = shared.table().answer(other);
            let _ = write_reply(&mut stream, &reply);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own_ip_policy() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    #[tokio::test]
    async fn stand_in_vm_host_registers_a_box() {
        use minimal_client::box_registration::{register_box_for_activation, withdraw_box_row};

        let dir = tempfile::TempDir::new().unwrap();
        let host = StandInVmHost::in_minimal_dir(dir.path());
        let mut registered = register_box_for_activation(
            paths::HostKind::Minvmd,
            Some(dir.path()),
            boxes::NetworkMode::OwnIp,
            "web",
            &own_ip_policy(),
        )
        .await
        .unwrap_or_else(|error| panic!("{error:#}\n{}", host.transcript()))
        .expect("an own-address box on a VM-backed host registers");
        let id = registered.box_id.expect("the registration minted an id");
        let row = host
            .row_by_source(registered.addresses.switch_address)
            .unwrap_or_else(|| panic!("the registration made a row\n{}", host.transcript()));
        assert_eq!(row.name, "web");
        assert_eq!(row.box_id, id, "the command line holds the row's id");
        assert_eq!(row.loopback_address, registered.addresses.loopback_address);
        assert!(
            matches!(
                host.requests().as_slice(),
                [Request::Register(register)] if register.name == "web" && register.hold
            ),
            "the command line asked for one held registration\n{}",
            host.transcript()
        );

        registered
            .lease
            .take()
            .expect("the registration is held as a lease")
            .commit()
            .await;
        withdraw_box_row(
            Some(host.sock().to_path_buf()),
            Some("web"),
            Some(registered.addresses),
            Some(id),
        )
        .await;
        assert!(
            !host.holds_row_id(id),
            "the withdrawal removed the row\n{}",
            host.transcript()
        );
    }

    #[tokio::test]
    async fn stand_in_vm_host_refuses_a_held_name() {
        use minimal_client::box_registration::{NameAlreadyHeld, register_box_for_activation};

        let dir = tempfile::TempDir::new().unwrap();
        let host = StandInVmHost::in_minimal_dir(dir.path());
        let register = |name: &'static str, network| {
            let grant = boxes::BoxPolicy {
                credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
                ..own_ip_policy()
            };
            let dir = dir.path().to_path_buf();
            async move {
                register_box_for_activation(
                    paths::HostKind::Minvmd,
                    Some(&dir),
                    network,
                    name,
                    &grant,
                )
                .await
            }
        };

        let _held = register("Proj", boxes::NetworkMode::OwnIp)
            .await
            .unwrap_or_else(|error| panic!("{error:#}\n{}", host.transcript()))
            .expect("the first box registers");
        for (name, network) in [
            ("PROJ", boxes::NetworkMode::OwnIp),
            ("proj", boxes::NetworkMode::HostNet),
        ] {
            let refused = register(name, network)
                .await
                .expect_err("a name that folds to a held one is refused");
            assert_eq!(
                refused
                    .downcast_ref::<NameAlreadyHeld>()
                    .map(|refused| refused.held.as_str()),
                Some("Proj"),
                "the refusal names the held spelling: {refused:#}\n{}",
                host.transcript()
            );
        }
        assert_eq!(host.rows().len(), 1, "{}", host.transcript());
        assert!(host.host_ip_id_for("proj").is_none());
    }
}
