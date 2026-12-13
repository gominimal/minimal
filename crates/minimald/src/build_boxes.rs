//! The build boxes of a box: where its package builds run.
//!
//! The host side's table for the box decides a build's network by spec hash. A hash the table does
//! not hold follows the box's own rules.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, OnceLock, PoisonError};

use tokio::sync::Mutex;

/// Package, spec hash in hex and listing number: two builds of one package are separate entries.
type RunningKey = (String, String, u64);

/// The entry and how many builds share it: builds with no listing number share one entry.
type RunningEntry = (minimald_rpc::RunningBuildBox, usize);

/// 0 is left for a build with no listing number.
static NEXT_LISTING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// A build box keeps no record, so this is all that lists it.
static RUNNING: LazyLock<std::sync::Mutex<HashMap<String, BTreeMap<RunningKey, RunningEntry>>>> =
    LazyLock::new(Default::default);

pub(crate) fn running_build_boxes(box_id: &str) -> Vec<minimald_rpc::RunningBuildBox> {
    RUNNING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(box_id)
        .map(|running| {
            running
                .values()
                .flat_map(|(entry, builds)| std::iter::repeat_n(entry.clone(), *builds))
                .collect()
        })
        .unwrap_or_default()
}

const BUILD_SLOTS: usize = minimald_rpc::TASK_SLOTS_PER_BOX as usize;

/// In the VM a sandbox cannot exec the running binary's path, so this is the staged copy `nsenter`
/// runs.
fn fetch_program() -> PathBuf {
    crate::nsenter::shim_exe()
        .map(std::path::Path::to_path_buf)
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("/proc/self/exe"))
}

/// Under the daemon's own state, which no box can reach.
fn table_path(state_dir: &Path, id: boxes::SessionId) -> PathBuf {
    state_dir.join("build-tables").join(format!("{id}.json"))
}

/// Written to a temp file and renamed into place, so a reader sees the old table or the new one
/// whole.
pub(crate) fn file_table(
    state_dir: &Path,
    id: boxes::SessionId,
    table: &minimald_rpc::BuildGrantTable,
) -> std::io::Result<()> {
    use std::io::Write as _;

    let path = table_path(state_dir, id);
    let dir = path.parent().unwrap_or(state_dir);
    std::fs::create_dir_all(dir)?;
    let bytes = serde_json_lenient::to_vec(table).map_err(std::io::Error::other)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    file.persist(&path).map_err(|error| error.error)?;
    Ok(())
}

fn read_table(state_dir: &Path, id: boxes::SessionId) -> Option<minimald_rpc::BuildGrantTable> {
    let path = table_path(state_dir, id);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(
                box_id = %id,
                path = %path.display(),
                %error,
                "could not read the box's build table; its builds follow its own rules"
            );
            return None;
        }
    };
    match serde_json_lenient::from_slice(&bytes) {
        Ok(table) => Some(table),
        Err(error) => {
            tracing::warn!(
                box_id = %id,
                path = %path.display(),
                %error,
                "the box's build table does not parse; its builds follow its own rules"
            );
            None
        }
    }
}

pub(crate) async fn drop_table(
    state_dir: &Path,
    id: boxes::SessionId,
    switch: &tokio::sync::Mutex<crate::net::SwitchClient>,
) {
    drop(std::fs::remove_file(table_path(state_dir, id)));
    let control = crate::box_actor::switch_control_of(switch).await;
    crate::net::listeners::drop_build_table(&control, id).await;
}

#[derive(Debug, Clone)]
struct Granted {
    /// Empty on a host with no VM, where the network ends with the process.
    row: String,
    egress: boxes::EgressPolicy,
}

#[derive(Debug)]
struct Shared {
    record: boxes::Record,
    switch: Arc<Mutex<crate::net::SwitchClient>>,
    deny_all_opt_out: bool,
    state_dir: PathBuf,
    /// Builds on the box's own rules share its task addresses, so they share one network.
    requester: OnceLock<Option<op::BuildNetwork>>,
}

#[derive(Debug)]
pub(crate) struct BoxBuildBoxes(Arc<Shared>);

impl BoxBuildBoxes {
    pub(crate) fn new(
        record: boxes::Record,
        switch: Arc<Mutex<crate::net::SwitchClient>>,
        deny_all_opt_out: bool,
        state_dir: PathBuf,
    ) -> Self {
        Self(Arc::new(Shared {
            record,
            switch,
            deny_all_opt_out,
            state_dir,
            requester: OnceLock::new(),
        }))
    }
}

impl Shared {
    fn box_name(&self) -> String {
        record_name(&self.record)
    }

    fn requester_egress(&self) -> Option<boxes::EgressPolicy> {
        crate::box_actor::effective_egress_section(
            &self.record.policy,
            self.record.network,
            boxes::EGRESS_DEFAULT_PHASE,
            self.deny_all_opt_out,
        )
    }

    /// `None` when the box's rules admit no destination, so a build that needs the network is
    /// refused before any packet.
    fn requester_network(&self) -> Option<op::BuildNetwork> {
        self.requester
            .get_or_init(|| {
                if self.record.network == boxes::NetworkMode::NoNet {
                    return None;
                }
                let egress = self.requester_egress();
                if crate::net::classifier::verdict_of(egress.as_ref())
                    == sandbox::config::Verdict::Deny
                {
                    return None;
                }
                let record = self.record.clone();
                let switch = Arc::clone(&self.switch);
                Some(op::BuildNetwork::new(BUILD_SLOTS, move || {
                    Arc::new(RequesterBuildNetwork {
                        inner: on_own_stack(
                            &switch,
                            crate::net::provider::task_network_for(
                                boxes::NetworkMode::OwnIp,
                                &switch,
                                &gate_name(&record_name(&record)),
                                egress
                                    .clone()
                                    .map(|section| boxes::BoxPolicy::new(Some(section), None)),
                                record.task_addresses.clone(),
                                None,
                                None,
                            ),
                        ),
                        record: record.clone(),
                        switch: Arc::clone(&switch),
                    }) as Arc<dyn sandbox::Network>
                }))
            })
            .clone()
    }

    async fn ask_host(&self, spec_hash: &str) -> Option<(Granted, Vec<std::net::Ipv4Addr>)> {
        let control = crate::box_actor::switch_control_of(&self.switch).await;
        match crate::net::listeners::open_build_grant(&control, self.record.id, spec_hash).await {
            crate::net::listeners::BuildGrantAnswer::Opened(opened) => Some((
                Granted {
                    row: opened.grant_row,
                    egress: opened.egress,
                },
                opened.task_addresses,
            )),
            crate::net::listeners::BuildGrantAnswer::NoGrant => None,
            crate::net::listeners::BuildGrantAnswer::NoDoor => {
                let table = read_table(&self.state_dir, self.record.id)?;
                let grant = table.get(spec_hash)?;
                let hosts = if grant.internet {
                    std::collections::BTreeSet::new()
                } else {
                    common::source_hosts(&grant.sources).await
                };
                Some((
                    Granted {
                        row: String::new(),
                        egress: minimald_rpc::build_box_egress(&hosts, grant.internet),
                    },
                    Vec::new(),
                ))
            }
        }
    }
}

/// A box name is a DNS label, so a name with `:` never matches a box's.
fn gate_name(of: &str) -> String {
    format!("build:{of}")
}

fn record_name(record: &boxes::Record) -> String {
    record.name.clone().unwrap_or_else(|| record.id.to_string())
}

#[derive(Debug)]
struct BoxReach {
    shared: Arc<Shared>,
    package: String,
    packages: Vec<String>,
    spec_hash: Option<String>,
    listing: RunningKey,
    granted: OnceLock<Granted>,
}

impl BoxReach {
    fn granted_network(
        &self,
        egress: boxes::EgressPolicy,
        addresses: Vec<std::net::Ipv4Addr>,
    ) -> op::BuildNetwork {
        let switch = Arc::clone(&self.shared.switch);
        let name = gate_name(&self.package);
        op::BuildNetwork::new(BUILD_SLOTS, move || {
            on_own_stack(
                &switch,
                crate::net::provider::task_network_for(
                    boxes::NetworkMode::OwnIp,
                    &switch,
                    &name,
                    Some(boxes::BoxPolicy::new(Some(egress.clone()), None)),
                    addresses.clone(),
                    None,
                    None,
                ),
            )
        })
    }
}

impl op::BuildReach for BoxReach {
    fn open(&self) -> op::ReachFuture<'_, Option<op::BuildNetwork>> {
        Box::pin(async move {
            let answer = match &self.spec_hash {
                Some(spec_hash) if !self.has_no_network() => self.shared.ask_host(spec_hash).await,
                _ => None,
            };
            let Some((granted, addresses)) = answer else {
                let network = self.shared.requester_network();
                let egress = if network.is_some() {
                    self.shared.requester_egress()
                } else {
                    Some(no_egress())
                };
                self.log_spec(false, egress);
                return network;
            };
            self.log_spec(true, Some(granted.egress.clone()));
            note_reach(&self.shared.record.id.to_string(), &self.listing, &granted);
            let network = self.granted_network(granted.egress.clone(), addresses);
            drop(self.granted.set(granted));
            Some(network)
        })
    }

    fn admits_source(&self, host: &str) -> bool {
        self.granted.get().is_some()
            || crate::net::dns_gate::admits_name(self.shared.requester_egress().as_ref(), host)
    }

    fn has_no_network(&self) -> bool {
        self.shared.record.network == boxes::NetworkMode::NoNet
    }

    fn close(&self) -> op::ReachFuture<'_, ()> {
        Box::pin(async move {
            note_no_network(&self.shared.record.id.to_string(), &self.listing);
            let Some(granted) = self.granted.get().filter(|granted| !granted.row.is_empty()) else {
                return;
            };
            let control = crate::box_actor::switch_control_of(&self.shared.switch).await;
            crate::net::listeners::close_build_grant(&control, &granted.row).await;
        })
    }
}

fn running_key(package: &str, spec_hash: &common::SpecHash, listing: u64) -> RunningKey {
    (
        package.to_string(),
        spec_hash.0.to_hex().to_string(),
        listing,
    )
}

fn no_egress() -> boxes::EgressPolicy {
    minimald_rpc::build_box_egress(&std::collections::BTreeSet::new(), false)
}

impl BoxReach {
    fn log_spec(&self, granted: bool, egress: Option<boxes::EgressPolicy>) {
        let spec = boxes::BuildBoxSpec::derive(
            self.shared.record.id,
            self.package.clone(),
            self.packages.clone(),
            egress,
        );
        tracing::info!(
            box_name = %self.shared.box_name(),
            granted,
            ?spec,
            "opened the network of a build box",
        );
    }
}

fn note_reach(box_id: &str, build: &RunningKey, granted: &Granted) {
    let mut all = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((running, _)) = all.get_mut(box_id).and_then(|boxes| boxes.get_mut(build)) {
        running.egress = Some(granted.egress.clone());
        running.granted = true;
    }
}

fn note_no_network(box_id: &str, build: &RunningKey) {
    let mut all = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((running, _)) = all.get_mut(box_id).and_then(|boxes| boxes.get_mut(build)) {
        running.no_network = true;
    }
}

impl op::BuildBoxes for BoxBuildBoxes {
    fn build_box(
        &self,
        package: &str,
        packages: Vec<String>,
        spec_hash: &common::SpecHash,
        look_up: bool,
    ) -> op::BuildBox {
        let number = NEXT_LISTING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let listing = running_key(package, spec_hash, number);
        op::BuildBox::new(
            fetch_program(),
            Arc::new(BoxReach {
                shared: Arc::clone(&self.0),
                package: package.to_string(),
                packages,
                spec_hash: look_up.then(|| listing.1.clone()),
                listing,
                granted: OnceLock::new(),
            }),
        )
        .listed_as(number)
    }

    fn note_running(
        &self,
        package: &str,
        spec_hash: &common::SpecHash,
        listing: u64,
        running: bool,
    ) {
        let box_id = self.0.record.id.to_string();
        let build = running_key(package, spec_hash, listing);
        let mut all = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
        if running {
            tracing::info!(box_name = %self.0.box_name(), package, "a build box started");
            all.entry(box_id)
                .or_default()
                .entry(build)
                .or_insert_with(|| {
                    let entry = minimald_rpc::RunningBuildBox {
                        package: package.to_string(),
                        egress: self.0.requester_egress(),
                        granted: false,
                        no_network: false,
                    };
                    (entry, 0)
                })
                .1 += 1;
        } else if let Some(running) = all.get_mut(&box_id) {
            if let Some((_, builds)) = running.get_mut(&build) {
                *builds -= 1;
                if *builds == 0 {
                    running.remove(&build);
                }
            }
            if running.is_empty() {
                all.remove(&box_id);
            }
        }
    }
}

fn no_build_row_refusal(box_name: &str) -> String {
    format!(
        "the build needs the network, and box {box_name} has no addresses for its builds. \
         An earlier version of min created the box, or its addresses were not registered \
         when it started. On the host, run `min box attach {box_name}` to register them, then \
         run the build again."
    )
}

/// A host that cannot be asked reads as no row, so a build never attaches at addresses no row of
/// this box holds.
async fn ensure_build_row_stands(
    record: &boxes::Record,
    switch: &Mutex<crate::net::SwitchClient>,
) -> std::io::Result<()> {
    let (None, Some(&task_address)) = (record.box_addresses, record.task_addresses.first()) else {
        return Ok(());
    };
    let control = crate::box_actor::switch_control_of(switch).await;
    if crate::net::listeners::build_row_standing(&control, task_address, record.id).await
        == Some(true)
    {
        return Ok(());
    }
    Err(std::io::Error::other(build_row_unconfirmed_refusal(
        &record_name(record),
    )))
}

fn build_row_unconfirmed_refusal(box_name: &str) -> String {
    format!(
        "the build needs the network, and the VM host daemon could not confirm the addresses \
         of box {box_name}'s builds, so the build did not run. Run the build again. If it is \
         refused again, remove the box with `min box rm --force {box_name}`, start it again \
         with the command that created it, then run the build again."
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MissingStack {
    Tun,
    Switch,
}

/// A build never falls back to the host's network, so the refusal names what is missing.
fn own_stack_refusal(missing: MissingStack, error: &str) -> String {
    match missing {
        MissingStack::Tun => "the build needs a network of its own, and the daemon finds no \
             /dev/net/tun to make one. On a host, load the tun module with `sudo modprobe \
             tun`. A daemon in a container needs the container to have the /dev/net/tun \
             device. Then run the build again."
            .to_string(),
        MissingStack::Switch => format!(
            "the build needs a network of its own, and the daemon could not set it up: \
             {error}. Run `min bug` to collect a report of the daemon's logs."
        ),
    }
}

fn on_own_stack(
    switch: &Arc<Mutex<crate::net::SwitchClient>>,
    inner: Arc<dyn sandbox::Network>,
) -> Arc<dyn sandbox::Network> {
    Arc::new(OwnStackNetwork {
        switch: Arc::clone(switch),
        inner,
    })
}

struct OwnStackNetwork {
    switch: Arc<Mutex<crate::net::SwitchClient>>,
    inner: Arc<dyn sandbox::Network>,
}

impl std::fmt::Debug for OwnStackNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnStackNetwork").finish_non_exhaustive()
    }
}

impl sandbox::Network for OwnStackNetwork {
    fn plan(&self) -> sandbox::PlanFuture<'_> {
        Box::pin(async move {
            let native =
                self.switch.lock().await.transport() == crate::net::SwitchTransport::LocalSpawn;
            if !native {
                return self.inner.plan().await;
            }
            let refuse = |missing, error: &str| {
                sandbox::NetworkError::new(std::io::Error::other(own_stack_refusal(missing, error)))
            };
            if !std::path::Path::new("/dev/net/tun").exists() {
                return Err(refuse(MissingStack::Tun, ""));
            }
            self.inner
                .plan()
                .await
                .map_err(|error| refuse(MissingStack::Switch, &error.to_string()))
        })
    }

    fn attach(&self, spawned: sandbox::Spawned) -> sandbox::AttachFuture<'_> {
        self.inner.attach(spawned)
    }

    fn abandon(&self) -> sandbox::AbandonFuture<'_> {
        self.inner.abandon()
    }
}

/// Checks before each plan that the box's host-side row still stands, so a build never attaches
/// under another box's row.
struct RequesterBuildNetwork {
    record: boxes::Record,
    switch: Arc<Mutex<crate::net::SwitchClient>>,
    inner: Arc<dyn sandbox::Network>,
}

impl std::fmt::Debug for RequesterBuildNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequesterBuildNetwork")
            .field("box_id", &self.record.id)
            .finish_non_exhaustive()
    }
}

impl sandbox::Network for RequesterBuildNetwork {
    fn plan(&self) -> sandbox::PlanFuture<'_> {
        Box::pin(async move {
            let on_vm =
                self.switch.lock().await.transport() != crate::net::SwitchTransport::LocalSpawn;
            if on_vm
                && self.record.network == boxes::NetworkMode::HostNet
                && self.record.task_addresses.is_empty()
            {
                return Err(sandbox::NetworkError::new(std::io::Error::other(
                    no_build_row_refusal(&record_name(&self.record)),
                )));
            }
            crate::exec::ensure_task_rows_stand(&self.record, &self.switch)
                .await
                .map_err(sandbox::NetworkError::new)?;
            ensure_build_row_stands(&self.record, &self.switch)
                .await
                .map_err(sandbox::NetworkError::new)?;
            self.inner.plan().await
        })
    }

    fn attach(&self, spawned: sandbox::Spawned) -> sandbox::AttachFuture<'_> {
        self.inner.attach(spawned)
    }

    fn abandon(&self) -> sandbox::AbandonFuture<'_> {
        self.inner.abandon()
    }
}

/// Body of a build box's fetch process, `minimald __build-fetch <sha256> <file>` with the URL in
/// [`op::build_box::BUILD_FETCH_URL_ENV`]. The caller checks the hash again.
pub fn fetch_main(args: Vec<std::ffi::OsString>) -> Result<(), String> {
    let [sha256, out] = args.as_slice() else {
        return Err(format!(
            "{} takes a sha256 and a file",
            op::build_box::BUILD_FETCH_SUBCOMMAND
        ));
    };
    let Some(url) = std::env::var_os(op::build_box::BUILD_FETCH_URL_ENV) else {
        return Err(format!(
            "{} needs its URL in {}",
            op::build_box::BUILD_FETCH_SUBCOMMAND,
            op::build_box::BUILD_FETCH_URL_ENV
        ));
    };
    let (Some(url), Some(sha256)) = (url.to_str(), sha256.to_str()) else {
        return Err("the URL or the sha256 is not unicode".to_string());
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime
        .block_on(common::fetch_to_file(
            url,
            sha256,
            std::path::Path::new(out),
        ))
        .map_err(|e| format!("{e:#}"))
}

#[cfg(test)]
#[path = "build_boxes/tests.rs"]
mod tests;
