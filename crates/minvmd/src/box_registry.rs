//! The host-side table of every published namespace (NET-138) — the rows the
//! VM host daemon's egress gate decides by (NET-081).
//!
//! On a VM-backed host the guest cannot be trusted to say what its boxes may
//! reach: the in-VM daemon is *inside* the escape boundary, and a process
//! that breaks out of a box into the VM controls it. The per-box,
//! source-addressed egress rules NET-081 asks for therefore live **outside**
//! the VM, in `minvmd`, applied by [`crate::net::egress_gate`] between the
//! guest's shuttle and the switch socket. This module is the table that gate
//! reads: one row per published namespace, holding its name, its addresses on
//! the switch and on the loopback, the ports it admitted, the names it
//! declared, and its compiled [`EgressRules`] — the rules the gate decides
//! every frame by, the same set the in-guest relay applies, now held where
//! nothing inside the VM can change it. The publish half of the gate
//! (NET-081's control verbs) reads the row's ports and names as the records
//! it will admit a switch publish for; the frame half reads the rules alone.
//!
//! The trust boundary is the type boundary. Rows are filled **in this
//! process**, from the host side — the host's own derivation of the guest
//! node's namespace ([`BoxRegistry::register_node_namespace`]), and the
//! client's box declarations carried over the host's control path — and never
//! from anything the guest says. The gate is handed a [`BoxTable`], the
//! read-only view whose only row operations are lookups, so the one component
//! that reads guest frames cannot add, replace, or withdraw a row. The
//! registration path that carries a client's box declarations into this
//! registry is [`crate::control`] — the host daemon's control socket, over
//! which the activating client registers a box and reads the addresses the
//! allocation hands back.
//!
//! This registry is also the proxy's attachment source (NET-133): when the
//! host hands it the attachment table
//! ([`BoxRegistry::feeding_proxy_attachments`]), every box row it publishes
//! is an attachment issued ahead of the row and every retirement takes the
//! attachment with it — the same host-side facts, the same trust boundary,
//! the one writer.
//!
//! One dimension of a row is filled from the in-VM daemon's own reports —
//! the **runtime-admitted ports** (NET-138's sanctioned exception, NET-045's
//! decisions), reported over the daemon's control channel and recorded only
//! inside the grant the row's host-side registration holds: the box's
//! dynamic-ingress stance, its allowed range, the per-row cap, and the
//! per-row admit rate ([`BoxRegistry::admit_runtime_port`]). Everything the
//! guest says still passes that check; a row's other facts stay host-sourced
//! alone.
//!
//! A row's liveness is read at the host's end of the box's attachment
//! (NET-138): a relay that carries a box's frames holds its row attached,
//! and the end of the last such relay marks the row **detached** rather than
//! withdrawing it at once. A detached row decides frames exactly as before;
//! it is withdrawn once [`DETACH_GRACE`] passes with no relay carrying it
//! again, so a box whose shuttle reconnects keeps its row. The client boxes'
//! registrations — the creator's declarations, never anything the guest said
//! — are persisted in this daemon's state dir ([`BoxRegistry::persisting_to`])
//! and reloaded under the resume bound at start — a VM's cold boot
//! outlasts the detach grace — and a creator whose box outlived its row
//! asks for the row back from that persisted record
//! ([`BoxRegistry::resume_client_box`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::Ipv4Addr;
#[cfg(test)]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use boxes::core::egress::EgressRules;
use boxes::core::zone_answer;
use boxes::{DynamicIngress, EgressPolicy, IpProto};
use switch::SwitchSubnet;

use crate::bep_attach::BoxId;
use crate::net::host_exposures::HostExposure;
use crate::net::kernel_config::{
    Diverged, KernelConfig, MemberFacts, Poisoned, RowFacts, RowShape, Unrecorded, recordable,
    unpoisoned,
};
use netcore::frame::Facts;
use netcore::ingress::Heard;
use netcore::split::IngressFor;

/// The per-row cap on runtime-admitted ports (NET-138): the row's
/// runtime-published set answers to this bound, so a report storm cannot
/// grow a row without limit — the cap is the row-state half of the grant,
/// beside the stance and range the declaration carries. An admit report a
/// row at its cap receives is refused when it names a new port; a re-admit
/// of a port the row already holds is answered as recorded and changes
/// nothing, so a client that retries a lost reply never draws a refusal for
/// a port the host holds.
pub(crate) const RUNTIME_PORT_CAP: usize = 256;

/// The per-row admit rate (NET-138): at most this many admit reports are
/// recorded per trailing second. The rate bounds the *reports*, not the
/// ports (the cap bounds the ports): a box that churns its mappings faster
/// than this is a loop, and a loop must not hold the serving thread. Only
/// reports that pass every grant check and record a new port count toward
/// it — a refusal records nothing and paces nothing, a re-admit of a held
/// port changes nothing and is not counted, and a withdrawal never counts.
pub(crate) const ROW_ADMIT_RATE_PER_SECOND: usize = 10;

/// The window the admit rate is measured over, matching
/// [`ROW_ADMIT_RATE_PER_SECOND`] one trailing second.
const ADMIT_RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);

/// The allow-list spelling of the absent egress dimension: every address,
/// the compiled rules' `None` meaning as the row's derived allow-list
/// answers it.
const ALLOW_ALL_SUBNET: &str = "0.0.0.0/0";

/// How long a detached row — one whose last carrying relay ended — stands
/// before it is withdrawn, unless a relay carries its box's frames again
/// first.
///
/// NET-138 bounds a row's withdrawal at 60 seconds from the end of the
/// box's attachment. The grace runs from the drainer's arrival of the
/// relay's end report, and the drainer sweeps expired rows every
/// [`DETACH_SWEEP_INTERVAL`], so a row is withdrawn no later than the grace
/// plus one sweep after its attachment ended; 45 seconds leaves a quarter
/// of the bound for a drainer held up behind a slow withdrawal. It is long
/// enough for a box's host to be relaunched and its shuttle to carry a
/// frame again — a terminal's respawn, a detach hook's run — without the
/// row, its addresses and its proxy attachment going and coming back.
pub const DETACH_GRACE: Duration = Duration::from_secs(45);

/// How long a row its creator resumed ([`BoxRegistry::resume_client_box`])
/// awaits its box's first frame before it is withdrawn as a detached row
/// is at its grace's end: its switch address back to the book, its
/// loopback address back to the answerer, its creation kept dormant so a
/// later resume still works.
///
/// The creator resumes before it attaches or execs, and the first frame
/// comes once the box's host is launched in the guest and its shuttle
/// carries one. After a minvmd restart that is a VM cold boot (40 to 70
/// seconds), the guest daemon's start, and the box host's launch; five
/// minutes covers several times that, so a slow boot does not lose the
/// row it was resumed for, while a resume nobody follows with an attach
/// holds its addresses no longer than this. NET-138's 60 s runs from the
/// end of an attachment, and a reinstated row has had none since it was
/// published. The bound is armed when a resume reinstates a withdrawn row
/// and when a load reinstates a standing creation
/// ([`BoxRegistry::persisting_to`]) — the same wait for the box's first
/// frame, over the same cold boot: a resume of a row that stands changes
/// nothing about its liveness, so it never stretches a detached row's
/// grace past [`NET_138_WITHDRAWAL_BOUND`] nor puts a bound on a row a
/// relay carries.
pub const RESUME_ATTACH_BOUND: Duration = Duration::from_secs(300);

/// NET-138's bound on a detached row: withdrawn no later than 60 seconds
/// from the end of its box's attachment, whatever its creator asks for in
/// between ([`BoxRegistry::resume_client_box`] leaves a standing row's
/// grace as it runs).
pub const NET_138_WITHDRAWAL_BOUND: Duration = Duration::from_secs(60);

/// How often the drainer looks for detached rows whose grace has passed.
pub const DETACH_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

const _: () = assert!(
    DETACH_GRACE.as_secs() + DETACH_SWEEP_INTERVAL.as_secs() < NET_138_WITHDRAWAL_BOUND.as_secs(),
    "a detached row must be withdrawn inside NET-138's 60 s bound"
);
const _: () = assert!(
    NET_138_WITHDRAWAL_BOUND.as_secs() == 60,
    "NET-138 bounds a detached row's withdrawal at 60 s from its attachment's end"
);

/// The file the registry persists its client boxes' registrations to, in
/// the VM host daemon's state dir ([`BoxRegistry::persisting_to`]).
pub const REGISTRY_FILE: &str = "box-registry.json";

/// The persisted registry's format version. A file of any other version is
/// not read: its rows are not reloaded, which leaves those boxes rowless —
/// the fail-closed reading of a file this build cannot vouch for.
const REGISTRY_FILE_VERSION: u32 = 1;

/// The file the registry persists its held box names to
/// ([`BoxRegistry::hold_box_name`]), beside [`REGISTRY_FILE`]. A file of
/// its own, so the registry file stays the format a daemon that predates
/// held-name persistence reads ([`RegistryFile`] denies unknown fields),
/// and a held-names file this build cannot use costs the holds alone,
/// never a creation.
pub const HELD_NAMES_FILE: &str = "box-held-names.json";

/// The persisted held names' format version. A file of any other version
/// is set aside and reloads no hold, like one that does not parse.
const HELD_NAMES_FILE_VERSION: u32 = 1;

/// The file the registry persists its minted `host_ip` box ids to, beside
/// [`REGISTRY_FILE`]: every id it minted, and the ones admitted with a
/// credentialed lane ([`HostIpIds`]). A file of its own, for the same
/// reason as [`HELD_NAMES_FILE`]. A restart then still holds each id for
/// the collision check, and still revokes a grant box's id at its destroy
/// (BEP-043).
pub const HOST_IP_IDS_FILE: &str = "box-host-ip-ids.json";

/// The persisted `host_ip` ids' format version. A file of any other
/// version is set aside and reloads no id, like one that does not parse.
const HOST_IP_IDS_FILE_VERSION: u32 = 1;

/// The file the registry persists the kind of each build row's creation
/// to ([`BuildRow`]), by box id, beside [`REGISTRY_FILE`]. A file of its
/// own, for the same reason as [`HELD_NAMES_FILE`]: a daemon that predates
/// build rows still reads the registry file, and reads a build row's
/// creation there as an ordinary box's.
pub const BUILD_ROWS_FILE: &str = "box-build-rows.json";

/// The persisted build rows' format version. A file of any other version
/// is set aside and reloads no build row, like one that does not parse.
const BUILD_ROWS_FILE_VERSION: u32 = 1;

/// The file the registry persists each held `host_ip` box's declared egress
/// policy and credentialed lane to ([`BoxRegistry::admit_host_ip_box`]),
/// beside [`HOST_IP_IDS_FILE`]. It holds every box whose rules are held,
/// resident or set aside. A restart reloads them as set-aside rules, so a
/// box the guest reports running gets its egress back from the next
/// reconcile, with no client admit. A file of its own, for the same reason
/// as [`HELD_NAMES_FILE`].
pub const HOST_IP_RULES_FILE: &str = "box-host-ip-rules.json";

/// The persisted `host_ip` rules' format version. A file of any other
/// version is set aside and reloads no rules, like one that does not parse.
const HOST_IP_RULES_FILE_VERSION: u32 = 1;

/// The file the registry persists each box that has no row to, by box id
/// with its name, beside [`REGISTRY_FILE`]: a `host_ip` or `none` box
/// ([`BoxRegistry::hold_box_name`]). An own-address box's creation is in
/// [`REGISTRY_FILE`] until its creator withdraws it. A box with no row has
/// no creation, and its name hold is not a record of the box: a hold
/// reloaded after a restart is dropped when nothing re-makes it. This file
/// keeps the box from its first hold until its destroy
/// ([`BoxRegistry::retire_host_ip_box`] with
/// [`minimald_rpc::HostIpBoxEnd::Destroyed`]), so a stopped VM's listing
/// still has a box that exited before its VM stopped (NET-152). A file of
/// its own, for the same reason as [`HELD_NAMES_FILE`].
pub const KEPT_BOXES_FILE: &str = "box-kept-boxes.json";

/// The persisted kept boxes' format version. A file of any other version
/// is set aside and reloads no box, like one that does not parse.
const KEPT_BOXES_FILE_VERSION: u32 = 1;

/// How long a hold reloaded from [`HELD_NAMES_FILE`] stands unconfirmed
/// before it is dropped ([`BoxRegistry::expire_unconfirmed_holds`]). Only
/// a host client re-makes a hold, over the host's control socket: the
/// creating client's attach or exec re-sends its session's own. The
/// in-VM daemon cannot, because the hold verbs are not served on its
/// door, so the expiry is the one thing that clears a hold whose session
/// ended with no release from the host, and dropping it gives the name
/// back to NXDOMAIN (NET-012). It also drops the hold of a live session
/// that nobody attaches to or execs into within the bound; that
/// session's next attach or exec makes the hold again. The bound is
/// [`RESUME_ATTACH_BOUND`]'s, long enough for a client that follows a
/// restart with an attach to get there through a slow boot.
pub const HELD_NAME_RECONFIRM_BOUND: Duration = RESUME_ATTACH_BOUND;

/// How long a kept box ([`KEPT_BOXES_FILE`]) may go without a record on
/// the guest before a reconcile forgets it: long enough for the in-VM
/// create that a mint precedes to file the box's record, so a create in
/// flight is never forgotten. A box whose create failed after its mint, an
/// unused mint, and a box the guest reaped on its own are forgotten at the
/// first reconcile after it (#3988, #3989).
pub const KEPT_BOX_RECONCILE_GRACE: Duration = RESUME_ATTACH_BOUND;

/// How long a `host_ip` registration name stands while no box is admitted
/// under its id ([`BoxRegistry::register_host_ip_box`]). A held
/// registration ends at its lease's close: a creator that dies between its
/// register and its commit frees the name at once
/// ([`BoxRegistry::withdraw_unadmitted_host_ip_name`]). The bound is for a
/// name nothing else withdraws: a one-shot registration from a client that
/// holds no lease, or a committed one whose box was never admitted. Past
/// this bound a new registration under the name takes it.
/// The bound is [`RESUME_ATTACH_BOUND`]'s: the in-VM create and the
/// admission that follows it come inside one slow boot.
pub const HOST_IP_UNADMITTED_NAME_BOUND: Duration = RESUME_ATTACH_BOUND;

/// What the close of an uncommitted `host_ip` registration lease did with
/// its name ([`BoxRegistry::withdraw_unadmitted_host_ip_name`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseNameWithdrawal {
    /// The name was withdrawn: a new registration under it succeeds.
    Withdrawn,
    /// A box is admitted under the id, so the name stays with that box.
    Admitted,
    /// The name no longer answers the id: the box retired, the creator
    /// withdrew it, or a later registration took it.
    NotNamed,
}

/// One relay's end, as the host reports it: the switch addresses whose
/// relayed traffic that connection carried, each with the id of the box
/// whose row it attributed them to and that row's own number
/// ([`BoxRecord::generation`]), for the registry to detach by. The id keeps
/// a late report from detaching a newer box handed the same address, and
/// the number keeps it from the same box's row reinstated since: a relay
/// that ends after its box was withdrawn and resumed under another relay
/// reports the row that is gone, never the one that stands.
/// Reported, not held — the gate has no say over what the report does to a
/// row.
type WithdrawalReport = Vec<([u8; 4], BoxId, u64)>;

/// The subscribers to row withdrawals: one sender per subscriber, each told
/// of every row the registry removes ([`RowWithdrawal`]). Shared by the
/// registry and every [`BoxTable`] it hands out.
type RowWithdrawals = Arc<Mutex<Vec<tokio::sync::mpsc::UnboundedSender<RowWithdrawal>>>>;

/// How long a client-driven registration waits for a withdrawn box's
/// revocation to release the addresses it asks for, before it is refused
/// with [`AllocationError::RevocationPending`]. A revocation that goes well
/// holds an address for one unexpose per forward, which takes milliseconds.
/// The bound is for a switch that is slow to answer, and it keeps a control
/// connection's thread from waiting on a switch that never answers.
pub const REVOCATION_WAIT: Duration = Duration::from_secs(5);

/// The addresses a withdrawn box's revocation still holds against reuse
/// (design §7.1): the switch address its forwards dial and the published
/// loopback address they listen on. Each is held from the row's withdrawal
/// until every subscriber is done with it. No row is registered at a held
/// address ([`BoxRegistry::try_register`]), so the forwards a revocation
/// unbinds, and the connections it ends, are always the withdrawn box's. A
/// new box at the same address can neither receive the old box's forwarded
/// connections nor have its own forwards unbound by the old box's end.
///
/// The holds are counted, because two of them may name one address.
#[derive(Debug, Default)]
struct Revoking {
    held: Mutex<BTreeMap<[u8; 4], usize>>,
    /// Signalled whenever a hold is released, for the registrations that
    /// wait on one ([`Revoking::wait_released`]).
    released: Condvar,
}

impl Revoking {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<[u8; 4], usize>> {
        self.held
            .lock()
            .expect("the revocation holds' lock is held only across a map update")
    }

    /// The first of `addrs` a revocation still holds, when one does.
    fn first_held(&self, addrs: &[[u8; 4]]) -> Option<[u8; 4]> {
        let held = self.lock();
        addrs.iter().find(|addr| held.contains_key(*addr)).copied()
    }

    fn hold(&self, addrs: &[[u8; 4]]) {
        let mut held = self.lock();
        for addr in addrs {
            *held.entry(*addr).or_default() += 1;
        }
    }

    fn release(&self, addrs: &[[u8; 4]]) {
        let mut held = self.lock();
        for addr in addrs {
            if let Some(count) = held.get_mut(addr) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    held.remove(addr);
                }
            }
        }
        drop(held);
        self.released.notify_all();
    }

    /// Waits up to `bound` for every one of `addrs` to be released. Returns
    /// the first address still held at the bound, or `None` once none is.
    fn wait_released(&self, addrs: &[[u8; 4]], bound: Duration) -> Option<[u8; 4]> {
        let deadline = Instant::now() + bound;
        let mut held = self.lock();
        loop {
            let still = addrs
                .iter()
                .find(|addr| held.contains_key(*addr))
                .copied()?;
            let now = Instant::now();
            if now >= deadline {
                return Some(still);
            }
            held = self
                .released
                .wait_timeout(held, deadline - now)
                .expect("the revocation holds' lock is held only across a map update")
                .0;
        }
    }
}

/// The addresses a row's revocation holds: its switch address, and its
/// published loopback address when that is one of the reserved range's
/// per-box addresses. The shared `127.0.0.1` is never held: every
/// host-address namespace publishes there, so it is no one box's to hold.
fn revocation_addrs(switch_addr: Ipv4Addr, loopback_addr: Ipv4Addr) -> Vec<[u8; 4]> {
    let mut addrs = vec![switch_addr.octets()];
    if in_reserved_local_range(loopback_addr) {
        addrs.push(loopback_addr.octets());
    }
    addrs
}

/// One withdrawn row, as a row-withdrawal subscriber receives it
/// ([`BoxTable::subscribe_row_withdrawals`]). It holds the row's addresses
/// against reuse for as long as any subscriber keeps a copy: a registration
/// at one of them is refused until every copy is dropped. The egress gate
/// keeps its copy until it has unbound the box's forwards, so no new box is
/// registered at an address an old box's forward still dials or listens on.
#[derive(Debug, Clone)]
pub struct RowWithdrawal {
    switch_addr: Ipv4Addr,
    hold: Arc<RevocationHold>,
}

impl RowWithdrawal {
    /// The withdrawn row's switch address: the address its forwards dial.
    #[must_use]
    pub fn switch_addr(&self) -> Ipv4Addr {
        self.switch_addr
    }

    /// The addresses this withdrawal holds against reuse.
    #[must_use]
    pub fn held_addrs(&self) -> &[[u8; 4]] {
        &self.hold.addrs
    }
}

/// The hold a [`RowWithdrawal`]'s copies share, released when the last copy
/// drops.
#[derive(Debug)]
struct RevocationHold {
    addrs: Vec<[u8; 4]>,
    revoking: Arc<Revoking>,
}

impl Drop for RevocationHold {
    fn drop(&mut self) {
        self.revoking.release(&self.addrs);
    }
}

/// The guest node namespace's name in the table: the in-VM daemon, whose own
/// root-netns tap [`BoxRegistry::register_node_namespace`] publishes. Read
/// from the sessions zone so the registry and the store's reserved names
/// spell the one label the zone defines.
const NODE_NAMESPACE: &str = zone_answer::NODE_ROW_LABEL;

/// The node namespace's row's name under the zone, as
/// [`BoxRegistry::zone_view`] holds it: `minimald.min.internal`, the same
/// name every VM host daemon's table holds its own node's row under. The
/// row never travels the answerer channel (`net::answerer::zone_rows`
/// excludes it): one name for every VM means a second VM's registration of
/// it is refused by the holder's first-writer rule by construction — a
/// standing clash-warn for the normal multi-VM case — so the holder's own
/// node row is the one the zone answers host-side, and inside the guest
/// the node's DNS layer keeps answering the name for its own VM.
#[must_use]
pub fn node_zone_name() -> String {
    zone_name(NODE_NAMESPACE)
}

/// The published rows, keyed by switch address in wire octets — the key the
/// gate's per-frame lookup uses, straight off the frame summary. A `BTreeMap`
/// because the row set's order escapes to diagnostics and to
/// [`BoxTable::rows`], and the same declarations must produce the same order
/// every time (a hash map's would vary run to run).
type Rows = BTreeMap<[u8; 4], Arc<BoxRecord>>;

/// One published namespace's row in the host-side table. Of what it holds,
/// two dimensions decide a frame from this namespace's address: its switch
/// address, the lease the shared verdict checks every frame's source against
/// (NET-084), and its compiled egress rules — beside which the dimensions
/// the frame rules cannot carry travel in the row too: the DNS hosts its
/// declaration named ([`Self::allow_dns_hosts`]), for the gate's DNS
/// admission table to pin the row's destinations from, and whether its box
/// declared a credentialed upstream
/// ([`Self::declares_credentialed_upstream`], NET-134), for the gate to
/// admit the proxy's address by. The rest — its name
/// (diagnostics), its loopback address, the ports it admitted, the names it
/// declared — is the declaration itself, carried for the host-side paths that
/// attach and name the namespace, and for the publish half of the gate, which
/// reads the ports and names as the records a switch publish may carry. Owned
/// outright, so no borrow of a client's declaration survives the registration
/// that built it. Not [`PartialEq`]: the row's runtime half is interior and
/// mutable ([`RowRuntime`]), so no two records the same registration built
/// stay comparable for the record's life.
#[derive(Debug)]
pub struct BoxRecord {
    /// The box's name. The one row dimension a client changes after the
    /// registration: its creator's rename moves the row to the session's
    /// new name ([`BoxRegistry::rename_client_box`], #1116), so the zone,
    /// the gate's name rules and every lookup by name follow the session.
    /// Behind its own lock, never the row lock, and held only for the
    /// clone of the [`Arc`]: no reader keeps it across another lock.
    name: RwLock<Arc<str>>,
    box_id: BoxId,
    switch_addr: Ipv4Addr,
    loopback_addr: Ipv4Addr,
    admitted_ports: Vec<u16>,
    declared_names: Vec<String>,
    egress: EgressRules,
    resolves_names: bool,
    dns_hosts: Vec<String>,
    /// Whether the declaration the host registered the row with is the
    /// deny-all shape ([`EgressPolicy::admits_nothing`]). Read off the
    /// registration's own policy, never off anything the guest reports.
    deny_all: bool,
    credentialed_upstream: bool,
    /// The box's dynamic-ingress stance (NET-045): the stance half of the
    /// grant a runtime port report is checked against. Carried from the
    /// host-side registration — the same create inputs the session record
    /// holds — never from the guest: the guest reports, the host decides.
    /// The default an absent declaration carries is [`DynamicIngress::Deny`],
    /// which admits nothing.
    dynamic_ingress: DynamicIngress,
    /// The range the stance admits runtime ports in, inclusive at both
    /// ends — the grant's range half. `None` permits nothing even under an
    /// `allow` stance, the same meaning the session policy's absent range
    /// carries.
    dynamic_range: Option<(u16, u16)>,
    /// The row's runtime-admitted ports and the admit timestamps its rate
    /// is measured by (NET-138): the one row dimension the in-VM daemon's
    /// reports fill, guarded by the grant the two fields above hold.
    /// Interior to the row because reports arrive while the row is
    /// published and shared — the gate reads the ports as the row's
    /// runtime-published set, the read-only row verb answers with them,
    /// and the row's withdrawal takes the whole set with it structurally.
    runtime_ports: Mutex<RowRuntime>,
    /// The row's egress allow-list as derived at registration: the
    /// declaration's `allow_subnets` dimension in its own spelling, or the
    /// allow-all one when the dimension is absent. Carried for the
    /// read-only row verb — a person's surface, where the strings are the
    /// policy as it was declared, not the compiled form only the gate
    /// reads.
    egress_allow_list: Vec<String>,
    /// Whether a frame of the box ever crossed the gate under this row
    /// ([`BoxTable::carry`]): set once by the relay that first
    /// attributes the row's source, never cleared. A row withdrawn before
    /// it was ever attributed returns its switch address with no
    /// quarantine ([`SwitchAddressBook`]), since nothing on the host keyed
    /// state by it. Bookkeeping, like the rate window: not compared.
    attributed: AtomicBool,
    /// Whether a relay carries the box's frames now, read at the host's
    /// end of its attachment (NET-138, [`RowLiveness`]). Bookkeeping, like
    /// the attribution mark: not compared.
    liveness: Mutex<RowLiveness>,
    /// The switch address of the box row this is a **task row** of
    /// (NET-138): a row filed with its box at registration, at one of the
    /// box's task addresses, carrying the box's id (NET-133) and its egress,
    /// with no ingress, no names and no credentialed lane. A task row stands
    /// exactly as long as its box's row: it is withdrawn with the box on
    /// every path that removes the box, never because its own relay ended,
    /// and restored with it. `None` for a box's own row.
    task_row_of: Option<Ipv4Addr>,
    /// The task addresses filed with this box ([`Self::task_row_of`]):
    /// empty for a task row, and for a box that registered none.
    task_addrs: Vec<Ipv4Addr>,
    /// This record's own number ([`record_generation`]): no other record
    /// built in this process has it. The network kernel's configuration
    /// keeps it for the row it holds at the address, so the gate can tell
    /// whether the row it reads is the one the kernel decided for.
    /// Bookkeeping: not compared.
    generation: u64,
}

/// A number no record built before it in this process has, for
/// [`BoxRecord::generation`].
fn record_generation() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// A row's liveness as the host reads it at its end of the box's
/// attachment (NET-138): how many relays are carrying the box's frames
/// right now, and, once the last of them has ended, since when the row has
/// been **detached**. A row is in one of three states:
///
/// - **awaiting** — no relay has carried it yet, and no grace runs: a
///   fresh registration stands until its box's first frame or its
///   creator's withdrawal; one its creator reinstated
///   ([`BoxRegistry::resume_client_box`]) or the load reloaded from the
///   persisted registry ([`BoxRegistry::persisting_to`]) stands until a
///   relay carries its box or one of its task rows, or until
///   [`RESUME_ATTACH_BOUND`] passes and it is withdrawn as at a grace's
///   end;
/// - **attached** — at least one relay carries it;
/// - **detached** — its last relay ended; it is withdrawn once
///   [`DETACH_GRACE`] passes unless a relay carries it again first.
///
/// A detached row decides frames exactly as an attached one does: the
/// gate's verdict reads the row's rules, never its liveness, and the row's
/// addresses stay held.
#[derive(Debug, Default)]
struct RowLiveness {
    carriers: usize,
    detached_since: Option<Instant>,
    /// The row is a host-address box's build row (NET-169): no box attaches
    /// to it between builds, so no detach grace ends it. The box's retirement
    /// does ([`BoxRegistry::withdraw_build_row`]).
    stays_detached: bool,
    /// When its creator reinstated the row, while no relay has carried it
    /// since ([`RESUME_ATTACH_BOUND`]). Never set on a row that stood when
    /// it was resumed.
    resumed_since: Option<Instant>,
}

/// Manual because the row's runtime half is interior ([`RowRuntime`]): the
/// derive cannot compare through a mutex, and equality that ignored the
/// half would call two rows with different runtime admissions equal. Two
/// records are equal when every dimension matches, the runtime set under
/// its own lock included — an instantaneous comparison, never a stable
/// ordering across concurrent reports. The set is compared through one
/// lock at a time, each side's taken and released before the other's: a
/// row compared with itself — and the table's live rows are the
/// registrations' own Arcs, so [`BoxRegistry::try_register`]'s caller holds
/// the very record the table resolves — must never take its own lock
/// twice, which a std mutex refuses. The rate window the half also holds
/// is the limiter's bookkeeping, never the row's identity, so it is not
/// compared.
impl PartialEq for BoxRecord {
    fn eq(&self, other: &Self) -> bool {
        if !(self.name() == other.name()
            && self.box_id == other.box_id
            && self.switch_addr == other.switch_addr
            && self.loopback_addr == other.loopback_addr
            && self.admitted_ports == other.admitted_ports
            && self.declared_names == other.declared_names
            && self.egress == other.egress
            && self.resolves_names == other.resolves_names
            && self.dns_hosts == other.dns_hosts
            && self.deny_all == other.deny_all
            && self.credentialed_upstream == other.credentialed_upstream
            && self.dynamic_ingress == other.dynamic_ingress
            && self.dynamic_range == other.dynamic_range
            && self.egress_allow_list == other.egress_allow_list
            && self.task_row_of == other.task_row_of
            && self.task_addrs == other.task_addrs)
        {
            return false;
        }
        let own_ports = self
            .runtime_ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ports
            .clone();
        let other_ports = other
            .runtime_ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ports
            .clone();
        own_ports == other_ports
    }
}

impl Eq for BoxRecord {}

/// A row's mutable runtime half: the ports the in-VM daemon's admit reports
/// recorded — each the port and protocol pair the report named, so one port
/// number published under two protocols is two admissions, not one — and
/// the timestamps of the admits the trailing-second rate is measured by.
/// Guarded by its own mutex, never the row lock: the ports change with the
/// box's runtime publications, while every other row dimension is
/// registration-frozen.
#[derive(Debug, Default, PartialEq, Eq)]
struct RowRuntime {
    ports: Vec<RuntimePort>,
    admits: VecDeque<Instant>,
}

/// One runtime-admitted port: the port number and the protocol it was
/// published under — the pair a report names and a withdrawal removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuntimePort {
    port: u16,
    proto: IpProto,
}

impl BoxRecord {
    /// The namespace's name — what a diagnostic names a row by. The name
    /// as it is now: a rename re-keys it in place ([`Self::rename`]).
    #[must_use]
    pub fn name(&self) -> Arc<str> {
        Arc::clone(
            &self
                .name
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Re-keys the row to `name` (#1116). Only the registry's rename
    /// calls this, under the write of the row lock that checked the name
    /// is free.
    fn rename(&self, name: &str) {
        *self
            .name
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::from(name);
    }

    /// This record's own number: equal for two reads exactly when both read
    /// this record.
    #[must_use]
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether a frame of the box ever crossed the gate under this row
    /// ([`BoxTable::carry`]).
    #[must_use]
    pub fn was_attributed(&self) -> bool {
        self.attributed.load(Ordering::Relaxed)
    }

    /// Whether the row is detached ([`RowLiveness`]): no relay carries its
    /// box's frames, and the grace it is withdrawn after is running.
    #[must_use]
    pub fn is_detached(&self) -> bool {
        self.liveness().detached_since.is_some()
    }

    /// When the row's attachment ended, if it is due its withdrawal at
    /// `now`: the instant it detached, once it has stood detached for
    /// [`DETACH_GRACE`]; or `now`, once its creator reinstated it
    /// [`RESUME_ATTACH_BOUND`] ago and no relay has carried its box since —
    /// neither the box's own address nor any of its task rows in `rows`,
    /// the one liveness unit a box and its task runs are (NET-138).
    /// A task row has no bound of its own: it goes with its box's row.
    fn past_its_bound(&self, rows: &Rows, now: Instant) -> Option<Instant> {
        if self.is_task_row() {
            return None;
        }
        let liveness = self.liveness();
        if liveness.stays_detached {
            return None;
        }
        let past = |since: Option<Instant>, bound| {
            since.filter(|since| now.saturating_duration_since(*since) >= bound)
        };
        past(liveness.detached_since, DETACH_GRACE).or_else(|| {
            (liveness.carriers == 0 && !task_rows_carried(rows, self))
                .then(|| past(liveness.resumed_since, RESUME_ATTACH_BOUND).map(|_| now))
                .flatten()
        })
    }

    /// Holds the row as a build row (NET-169): no detach grace and no resume
    /// bound ends it.
    fn hold_as_build_row(&self) {
        let mut liveness = self.liveness();
        liveness.stays_detached = true;
        liveness.resumed_since = None;
    }

    fn liveness(&self) -> MutexGuard<'_, RowLiveness> {
        self.liveness
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The switch address of the box row this is a task row of, or `None`
    /// for a box's own row ([`BoxRecord`]'s task rows, NET-138).
    #[must_use]
    pub fn task_row_of(&self) -> Option<Ipv4Addr> {
        self.task_row_of
    }

    /// Whether this is a task row: one filed with a box at one of its task
    /// addresses, rather than the box's own row.
    #[must_use]
    pub fn is_task_row(&self) -> bool {
        self.task_row_of.is_some()
    }

    /// The task addresses filed with this box, in the order they were
    /// drawn: each the key of a task row of this box's.
    #[must_use]
    pub fn task_addrs(&self) -> &[Ipv4Addr] {
        &self.task_addrs
    }

    /// The addresses this row's withdrawal holds against reuse: its switch
    /// address, and its box's published loopback address for a box's own
    /// row. A task row publishes nothing at the loopback, which its box's
    /// row holds.
    fn revocation_addrs(&self) -> Vec<[u8; 4]> {
        if self.is_task_row() {
            vec![self.switch_addr.octets()]
        } else {
            revocation_addrs(self.switch_addr, self.loopback_addr)
        }
    }

    /// The box's own id (BEP-070): minted once for this creation — by
    /// the registration that published the row, or taken from the id a
    /// re-registration presented — with its random bytes from the host's
    /// OS CSPRNG. Unique per creation, so a box recreated with the same
    /// name and addresses carries a different id, and the id never
    /// returns to use: a revocation scoped to it stays scoped forever.
    /// This is what the proxy's attachment names the box by and a
    /// delivered connection's header carries (NET-133).
    #[must_use]
    pub fn box_id(&self) -> BoxId {
        self.box_id
    }

    /// The namespace's address on the switch: the lease its frames must carry
    /// (NET-084) and the key the gate resolves a frame's source through.
    #[must_use]
    pub fn switch_addr(&self) -> Ipv4Addr {
        self.switch_addr
    }

    /// The namespace's address on the guest's loopback.
    #[must_use]
    pub fn loopback_addr(&self) -> Ipv4Addr {
        self.loopback_addr
    }

    /// The ports this namespace admitted, in the order the declaration
    /// carried them.
    ///
    /// Two readings, both of them the declaration's own and neither one the
    /// frame verdict's:
    ///
    /// * An **ingress** dimension — what may be sent *to* this namespace,
    ///   which the host attaches it by on the registration path (T66's
    ///   client-driven one, the same path that fills this table). The frame
    ///   verdict reads [`Self::egress`] alone and never this.
    /// * The **publish** dimension — the ports a switch publish at this
    ///   namespace's address may name: the host-side listener a forwarder
    ///   binds, the end the registration wire carries. A mapping's inside
    ///   end is not a record of the publish — it is the port the forwarder
    ///   dials on the target, governed by the target's own ingress
    ///   declaration inside the VM, which no row here is compiled from. The
    ///   gate's publish decision (NET-081's control verbs) reads this and
    ///   [`Self::declared_names`] as the records it admits a publish by;
    ///   nothing outside the declaration is publishable, so a row that names
    ///   no ports publishes none.
    ///
    /// It is carried in the row because NET-138's row holds a namespace's
    /// whole declaration, where both the attaching side and the publish
    /// decision reach it without a second table.
    #[must_use]
    pub fn admitted_ports(&self) -> &[u16] {
        &self.admitted_ports
    }

    /// The zone names this namespace declared, in the order the declaration
    /// carried them — the publish dimension's name half: the records a
    /// `dns/add` at this namespace's address may carry. A row that names none
    /// publishes none.
    #[must_use]
    pub fn declared_names(&self) -> &[String] {
        &self.declared_names
    }

    /// The namespace's compiled egress rules — the decision the gate applies
    /// to every frame leaving the VM from its address.
    #[must_use]
    pub fn egress(&self) -> &EgressRules {
        &self.egress
    }

    /// Whether the namespace's own declaration named DNS hosts: `true` when
    /// [`Self::allow_dns_hosts`] is non-empty. Such a row has destinations
    /// its compiled frame rules cannot carry — the addresses its declared
    /// names resolve to — so its undeclared-destination drops are decided
    /// by the host-side DNS admission table
    /// ([`crate::net::dns_pins`], NET-081 deciding NET-066's admission
    /// outside the VM) against the answers its own lookups received. `false`
    /// — no names declared — means the frame rules are the whole decision,
    /// and the table is never consulted for the row.
    #[must_use]
    pub fn resolves_names(&self) -> bool {
        self.resolves_names
    }

    /// The DNS hostnames the namespace's declaration named in
    /// `egress.allow_dns_hosts`, as the client spelled them — the one egress
    /// dimension that compiles to nothing in the frame rules, because a
    /// name is not an address: NET-066 enforces it as the addresses the
    /// box's own lookups resolved to, admitted for the shared admission
    /// window. The host-side admission table reads this — it pins only
    /// answers to a name the row declared here, so every pin it holds is an
    /// answer the box's own query received. Empty for a row that declared
    /// none: a name grant is earned by an entry, never by an absent field
    /// (the dns-gate module doc records why `None` is not allow-all names).
    #[must_use]
    pub fn allow_dns_hosts(&self) -> &[String] {
        &self.dns_hosts
    }

    /// Whether the row's egress is the deny-all shape: every `allow_*`
    /// dimension present and empty, the section
    /// [`EgressPolicy::deny_all`] materializes (NET-141's deny-all case).
    ///
    /// Derived once, at registration, from the egress policy the host
    /// registered the row with — the host-side create inputs, never a guest
    /// report — so nothing inside the VM can flip it: the runtime half the
    /// guest's reports fill ([`RowRuntime`]) is not read. A row with no
    /// egress declaration (the node namespace's among them, which carries
    /// every host-address box's frames) is never deny-all. The host-side
    /// gate's DNS refusal for a row that names nothing is the network
    /// kernel's (`Arm::RowDns`), which reads the row's declaration itself.
    #[must_use]
    pub fn is_deny_all(&self) -> bool {
        self.deny_all
    }

    /// Whether this box's declaration named a credentialed upstream
    /// (NET-134): `true` marks the Box Egress Proxy's listener as this
    /// box's infrastructure — the one destination its compiled frame rules
    /// never decide, because the credentials the proxy redeems are the
    /// lane's own and no egress rule of the box's says anything about them.
    /// `false`, the absent declaration, is no lane: the proxy's address
    /// stays under the box-to-host default-deny like any other host-side
    /// destination, whatever the box's rules would allow.
    ///
    /// The gate reads this beside the row's rules ([`crate::net::egress_gate`]),
    /// never through them: the declaration is a fact about the box, reduced
    /// from the session policy's own field at registration — nothing the
    /// guest says can add a lane to a row behind the gate's back.
    #[must_use]
    pub fn declares_credentialed_upstream(&self) -> bool {
        self.credentialed_upstream
    }

    /// The box's dynamic-ingress stance (NET-045): the stance half of the
    /// grant a runtime port report is checked against ([`Self::admit` is
    /// not this — that is the registry's]). `allow` and `ask` are the two
    /// stances that can record a report in range; `deny`, the default,
    /// admits none.
    #[must_use]
    pub fn dynamic_ingress(&self) -> DynamicIngress {
        self.dynamic_ingress
    }

    /// The range the stance admits runtime ports in, inclusive at both
    /// ends — the grant's range half. `None` permits nothing even under an
    /// `allow` stance.
    #[must_use]
    pub fn dynamic_range(&self) -> Option<(u16, u16)> {
        self.dynamic_range
    }

    /// The row's runtime-admitted port numbers recorded under `proto`, in
    /// report order: the runtime half of the set the gate admits the box's
    /// publications in that protocol by — the declared half is
    /// [`Self::admitted_ports`]. Keyed on the (port, protocol) pair the
    /// report named, so a port admitted for udp never admits its tcp twin.
    #[must_use]
    pub fn runtime_port_numbers_in(&self, proto: IpProto) -> Vec<u16> {
        let runtime = self
            .runtime_ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        runtime
            .ports
            .iter()
            .filter(|reported| reported.proto == proto)
            .map(|reported| reported.port)
            .collect()
    }

    /// The row's runtime-admitted ports, distinct port numbers in report
    /// order, across both protocols: the read-only row verb's answer's
    /// runtime dimension. The gate decides by the protocol-keyed half
    /// ([`Self::runtime_port_numbers_in`]). Reported by the in-VM daemon
    /// within the grant the registration holds
    /// ([`BoxRegistry::admit_runtime_port`]), removed by its withdrawal
    /// reports, and gone with the row itself when the row is withdrawn.
    #[must_use]
    pub fn runtime_port_numbers(&self) -> Vec<u16> {
        let runtime = self
            .runtime_ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut seen = Vec::new();
        for port in runtime.ports.iter().map(|reported| reported.port) {
            if !seen.contains(&port) {
                seen.push(port);
            }
        }
        seen
    }

    /// The row's egress allow-list, derived at registration from the same
    /// declaration the frame rules compiled from: the `allow_subnets`
    /// dimension's own spelling when the declaration named one, and the
    /// allow-all one when it did not. The read-only row verb's answer — a
    /// person's surface, so the list is the policy as it was declared, not
    /// the compiled form the gate decides by (the deny dimension stays the
    /// gate's to apply; this names what the allow dimension admits).
    #[must_use]
    pub fn egress_allow_list(&self) -> &[String] {
        &self.egress_allow_list
    }
}

/// A namespace's declaration as it arrives on the host, before any frame
/// exists: the facts a row is compiled from. Builder-shaped (the crate's
/// `VmEgressPolicy` style) because the addresses alone make a namespace and
/// everything else is optional.
#[derive(Debug, Clone)]
pub struct BoxRegistration {
    name: String,
    box_id: Option<BoxId>,
    switch_addr: Ipv4Addr,
    loopback_addr: Ipv4Addr,
    admitted_ports: Vec<u16>,
    declared_names: Vec<String>,
    egress: Option<EgressPolicy>,
    credentialed_upstream: Option<boxes::CredentialedUpstream>,
    dynamic_ingress: Option<DynamicIngress>,
    dynamic_allowed_range: Option<(u16, u16)>,
    task_addrs: Vec<Ipv4Addr>,
}

impl BoxRegistration {
    /// A declaration for the namespace `name`, addressed at `switch_addr` on
    /// the switch and `loopback_addr` on the guest's loopback. The egress
    /// policy is absent (allow-all, the shipped default) until
    /// [`with_egress_policy`](Self::with_egress_policy) declares one, and
    /// the box's id is minted at registration
    /// ([`crate::bep_attach::mint_box_id`]).
    #[must_use]
    pub fn new(name: impl Into<String>, switch_addr: Ipv4Addr, loopback_addr: Ipv4Addr) -> Self {
        Self {
            name: name.into(),
            box_id: None,
            switch_addr,
            loopback_addr,
            admitted_ports: Vec::new(),
            declared_names: Vec::new(),
            egress: None,
            credentialed_upstream: None,
            dynamic_ingress: None,
            dynamic_allowed_range: None,
            task_addrs: Vec::new(),
        }
    }

    /// The task addresses filed with the box (NET-138): one task row each,
    /// published and withdrawn with the box's own row.
    #[must_use]
    pub fn with_task_addresses(mut self, addrs: impl IntoIterator<Item = Ipv4Addr>) -> Self {
        self.task_addrs = addrs.into_iter().collect();
        self
    }

    /// The ports this namespace admitted — the ingress **and** publish
    /// dimensions [`BoxRecord::admitted_ports`] documents, not a dimension
    /// the gate's frame verdict reads.
    #[must_use]
    pub fn with_admitted_ports(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        self.admitted_ports = ports.into_iter().collect();
        self
    }

    /// The zone names this namespace declared — the name half of the publish
    /// dimension [`BoxRecord::declared_names`] documents. Names are matched
    /// exactly, as the client's own client spells them.
    #[must_use]
    pub fn with_declared_names(
        mut self,
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.declared_names = names.into_iter().map(Into::into).collect();
        self
    }

    /// The namespace's egress policy, as the client declared it at launch.
    /// Compiled at registration; the declaration itself is not retained.
    #[must_use]
    pub fn with_egress_policy(mut self, policy: EgressPolicy) -> Self {
        self.egress = Some(policy);
        self
    }

    /// The namespace's declaration of a credentialed upstream (NET-134):
    /// `Some` marks the Box Egress Proxy's listener as this box's
    /// infrastructure, so the gate admits its address beside — never
    /// through — whatever egress rules the declaration also carries. The
    /// declaration is reduced to a lane in the row; its own content is the
    /// proxy document's to extend, so nothing of it is retained here.
    #[must_use]
    pub fn with_credentialed_upstream(mut self, declaration: boxes::CredentialedUpstream) -> Self {
        self.credentialed_upstream = Some(declaration);
        self
    }

    /// The box's dynamic-ingress grant (NET-045, NET-138): the stance and
    /// the range a runtime port report is checked against — the row's own
    /// copy of the same create inputs the session record holds, carried at
    /// registration so the host decides every report against a fact the
    /// guest cannot change. `None` for the stance is the declaration's
    /// `deny` default; `None` for the range permits nothing under any
    /// stance.
    #[must_use]
    pub fn with_dynamic_ingress(
        mut self,
        stance: DynamicIngress,
        range: Option<(u16, u16)>,
    ) -> Self {
        self.dynamic_ingress = Some(stance);
        self.dynamic_allowed_range = range;
        self
    }
}

/// A box declaration as the activating client carries it over the host's
/// control socket: the facts a row is compiled from, without the addresses —
/// a client-driven registration allocates those on the host, from the
/// address plan this registry's switch serves, and hands them back with the
/// row ([`BoxRegistry::register_client_box`]).
#[derive(Debug, Clone)]
pub struct ClientBoxSpec {
    /// The box's name: what the row is named by, and the name the create
    /// request will carry — a box's id on the host is its name.
    pub name: String,
    /// The external ports the box's ingress rules admit, as the client
    /// expanded them.
    pub ingress_ports: Vec<u16>,
    /// The box's egress policy, as the client declared it. Absent compiles
    /// the egress default the registry's phase and opt-out resolve
    /// (`boxes::effective_egress`), the same meaning the create request's
    /// absent policy carries in the guest.
    pub egress: Option<EgressPolicy>,
    /// The box's declaration of a credentialed upstream (NET-134), carried
    /// from the session's policy: `Some` makes the Box Egress Proxy's
    /// listener this box's infrastructure — reachable whatever the egress
    /// rules say — while `None` is no lane, and the proxy's address stays
    /// refused under the box-to-host default-deny. The one field a client
    /// that predates NET-134 sends absent, every time.
    pub credentialed_upstream: Option<boxes::CredentialedUpstream>,
    /// The box's dynamic-ingress stance (NET-045): the stance half of the
    /// grant the row holds a runtime port report against. `None` is the
    /// declaration's `deny` default — a client that predates the grant
    /// fields registers a row that admits no runtime port, exactly as one
    /// whose declaration said `deny` does.
    pub dynamic_ingress: Option<DynamicIngress>,
    /// The range the stance admits runtime ports in, inclusive at both
    /// ends. `None` permits nothing even under an `allow` stance.
    pub dynamic_allowed_range: Option<(u16, u16)>,
}

/// What a build row is for (NET-165, NET-169). A build row is not a box: no
/// listing shows it, and no detach grace ends it. The kind persists in
/// [`BUILD_ROWS_FILE`], so a row reloaded after a restart is still known as
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildRow {
    /// The row a host-address box's own builds attach under. The box's
    /// retirement withdraws it ([`BoxRegistry::withdraw_build_row`]).
    Requester,
    /// The row of one build grant. Its grant lives only in this process, so
    /// a reload retires the row ([`BoxRegistry::persisting_to`]).
    Grant,
}

/// One client box's creation as the registry keeps it past its row and
/// persists it ([`BoxRegistry::persisting_to`]): the declaration its
/// creator registered — never a fact the guest reported (NET-138) — with
/// the addresses and the box id the registration handed back, and whether
/// a row stands for it. A creation lives from its registration until its
/// creator withdraws the box ([`BoxRegistry::withdraw_client_box`]) or a
/// new registration takes its name; a row withdrawn at the end of its
/// detach grace or its resume bound leaves the creation **dormant**
/// (`standing: false`) for its creator to resume
/// ([`BoxRegistry::resume_client_box`]). A new registration under a
/// dormant creation's name takes the name (BOX-004) and leaves the dormant
/// creation **superseded** ([`Creations`]): still kept, still resumable by
/// its box id once no live row holds the name. A creation, standing or dormant,
/// keeps its addresses reserved: its switch and task addresses stay out of
/// the hand-out book — taken again from a fresh book at reload — and its
/// published loopback address stays the answerer's
/// link for its name, so a resume finds every address its box was created
/// with. Its creator's withdrawal releases them all. At most one creation
/// per box name is the name's own; the others under it are superseded.
///
/// The file format: one JSON object per creation in
/// [`RegistryFile::boxes`], its fields named as here.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Creation {
    name: String,
    box_id: minimald_rpc::BoxId,
    switch_address: Ipv4Addr,
    loopback_address: Ipv4Addr,
    ingress_ports: Vec<u16>,
    egress: Option<EgressPolicy>,
    credentialed_upstream: Option<boxes::CredentialedUpstream>,
    dynamic_ingress: Option<DynamicIngress>,
    dynamic_allowed_range: Option<(u16, u16)>,
    /// The task addresses filed with the box (NET-138), persisted with it
    /// so a reload and a resume restore its task rows with its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    task_addresses: Vec<Ipv4Addr>,
    standing: bool,
    /// The kind of build row the creation is, when it is one. It persists
    /// in [`BUILD_ROWS_FILE`], never in the registry file.
    #[serde(skip)]
    build_row: Option<BuildRow>,
}

impl Creation {
    fn new(
        spec: &ClientBoxSpec,
        switch_address: Ipv4Addr,
        loopback_address: Ipv4Addr,
        task_addresses: Vec<Ipv4Addr>,
        id: BoxId,
    ) -> Self {
        Self {
            name: spec.name.clone(),
            box_id: minimald_rpc::BoxId::from_bytes(id),
            switch_address,
            loopback_address,
            ingress_ports: spec.ingress_ports.clone(),
            egress: spec.egress.clone(),
            credentialed_upstream: spec.credentialed_upstream.clone(),
            dynamic_ingress: spec.dynamic_ingress,
            dynamic_allowed_range: spec.dynamic_allowed_range,
            task_addresses,
            standing: true,
            build_row: None,
        }
    }

    fn id(&self) -> BoxId {
        self.box_id.to_bytes()
    }

    /// The declaration the creation was registered from, for the same
    /// compile a registration runs ([`BoxRegistry::client_registration`]).
    fn spec(&self) -> ClientBoxSpec {
        ClientBoxSpec {
            name: self.name.clone(),
            ingress_ports: self.ingress_ports.clone(),
            egress: self.egress.clone(),
            credentialed_upstream: self.credentialed_upstream.clone(),
            dynamic_ingress: self.dynamic_ingress,
            dynamic_allowed_range: self.dynamic_allowed_range,
        }
    }
}

/// The client boxes' creations ([`Creation`]) a registry keeps. Each name
/// has at most one creation of its own, keyed by the name's
/// [`canonical_box_name`] form: the map this derefs to. `superseded`
/// holds the dormant creations whose name a newer registration took
/// (BOX-004). Each keeps its addresses and its box id, so its creator can
/// resume it by that id once no live row holds the name, or withdraw it.
#[derive(Debug, Default)]
struct Creations {
    by_name: BTreeMap<String, Creation>,
    superseded: Vec<Creation>,
}

impl Creations {
    /// Every kept creation: each name's own, then the superseded ones.
    fn all(&self) -> impl Iterator<Item = &Creation> {
        self.by_name.values().chain(self.superseded.iter())
    }

    /// Whether any kept creation, superseded ones included, is under the
    /// name whose canonical form is `key`.
    fn holds_name(&self, key: &str) -> bool {
        self.by_name.contains_key(key)
            || self
                .superseded
                .iter()
                .any(|creation| canonical_box_name(&creation.name) == key)
    }
}

impl std::ops::Deref for Creations {
    type Target = BTreeMap<String, Creation>;

    fn deref(&self) -> &Self::Target {
        &self.by_name
    }
}

impl std::ops::DerefMut for Creations {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.by_name
    }
}

/// The persisted registry ([`REGISTRY_FILE`]): its format version, then
/// every creation the registry keeps, superseded ones included.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryFile {
    version: u32,
    boxes: Vec<Creation>,
}

/// The persisted held box names ([`HELD_NAMES_FILE`]): its format
/// version, then every held name mapped to the session that holds it.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HeldNamesFile {
    version: u32,
    held_names: BTreeMap<String, Option<boxes::SessionId>>,
}

/// The persisted `host_ip` box ids ([`HOST_IP_IDS_FILE`]): its format
/// version, every id the registry minted, and the minted ids admitted with
/// a credentialed lane.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HostIpIdsFile {
    version: u32,
    ids: Vec<boxes::BoxId>,
    credentialed: Vec<boxes::BoxId>,
}

/// The persisted build rows ([`BUILD_ROWS_FILE`]): its format version,
/// then each build row's box id and kind.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildRowsFile {
    version: u32,
    build_rows: Vec<BuildRowEntry>,
}

/// One build row in [`BuildRowsFile`].
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildRowEntry {
    box_id: minimald_rpc::BoxId,
    kind: BuildRow,
}

/// The persisted `host_ip` rules ([`HOST_IP_RULES_FILE`]): its format
/// version, then one entry per box whose rules are held.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HostIpRulesFile {
    version: u32,
    boxes: Vec<HostIpRulesEntry>,
}

/// One held `host_ip` box in [`HOST_IP_RULES_FILE`]: its session, the
/// policy its client declared, and whether it declares a credentialed
/// upstream. The policy is the declared one, not the effective one, so a
/// reload fills it under this run's egress default, as an admit does.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HostIpRulesEntry {
    session: boxes::SessionId,
    declared: Option<EgressPolicy>,
    credentialed_upstream: bool,
}

/// The persisted kept boxes ([`KEPT_BOXES_FILE`]): its format version,
/// then one entry per box with no row that is not yet destroyed.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeptBoxesFile {
    version: u32,
    boxes: Vec<KeptBoxEntry>,
}

/// One box in [`KEPT_BOXES_FILE`]: its id, and the name its last hold
/// named it by. `None` for a box that holds no name: one the in-VM daemon
/// minted an id for (`MintBoxId`) and that no hold named (#3988).
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeptBoxEntry {
    box_id: boxes::BoxId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

/// Writes `file` to `path` the one way any of the registry's persisted
/// files — the box registry ([`REGISTRY_FILE`]), its held names
/// ([`HELD_NAMES_FILE`]), its `host_ip` ids ([`HOST_IP_IDS_FILE`]) and its
/// build rows ([`BUILD_ROWS_FILE`]) — is ever written: to a sibling temporary file
/// created afresh with mode 0600 — what they hold names this user's boxes
/// and sessions, which is no other user's to read — synced, then renamed
/// over `path`, and the directory synced, so a crash at any point leaves
/// either the old file or the new one, whole, and never a partial one.
pub(crate) fn write_registry_file(
    path: &std::path::Path,
    file: &impl serde::Serialize,
) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let bytes = serde_json_lenient::to_vec_pretty(file).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    {
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        out.write_all(&bytes)?;
        out.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Reads the creations persisted at `path`: none when there is no file
/// yet. A file that cannot be read, does not parse, or is of another
/// version than [`REGISTRY_FILE_VERSION`] reloads no row — its boxes are
/// unregistered sources the gate drops (NET-085): fail-closed — and is set
/// aside ([`set_aside_registry_file`]) rather than written over, said as an
/// error line, so the creations it may still hold are there to recover.
/// `None` when it could not be set aside: the caller then persists
/// nothing, since the first write would replace it.
fn read_registry_file(path: &std::path::Path) -> Option<Vec<Creation>> {
    #[derive(serde::Deserialize)]
    struct Version {
        version: u32,
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(error) => return set_aside_registry_file(path, &error.to_string()),
    };
    match serde_json_lenient::from_slice::<Version>(&bytes) {
        Ok(Version { version }) if version == REGISTRY_FILE_VERSION => {}
        Ok(Version { version }) => {
            return set_aside_registry_file(
                path,
                &format!("version {version}, this build reads {REGISTRY_FILE_VERSION}"),
            );
        }
        Err(error) => return set_aside_registry_file(path, &error.to_string()),
    }
    match serde_json_lenient::from_slice::<RegistryFile>(&bytes) {
        Ok(file) => Some(file.boxes),
        Err(error) => set_aside_registry_file(path, &error.to_string()),
    }
}

/// One box a VM's persisted box records hold: its name and its box id, as
/// [`persisted_box_names`] reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedBox {
    /// The box's name, as its creator registered or last held it. `None`
    /// for a box that holds no name (#3988).
    pub name: Option<String>,
    /// The box's id.
    pub id: minimald_rpc::BoxId,
}

/// Reads the boxes a VM's state dir `state_dir` holds in its persisted box
/// records, each one's name and id, with no daemon running: what the CLI
/// reads for a stopped VM (NET-148, NET-152). Two files hold them, and
/// each keeps a box until it is destroyed: the registry ([`REGISTRY_FILE`])
/// holds each own-address box's creation, live or dormant, and
/// [`KEPT_BOXES_FILE`] holds each box with no row (`host_ip`, `none`). A
/// box that exited before its VM stopped is in one of them.
///
/// Read-only, unlike [`read_registry_file`]: a file that is missing, that
/// cannot be read, that does not parse, or that is of another version than
/// its build reads holds no boxes, and it is never written, renamed or set
/// aside. The daemon that owns the file decides what to do with it on its
/// next start. Each box id is listed once: the registry's boxes in file
/// order, then the kept boxes in id order. A build row ([`BuildRow`]) is
/// not a box and is not listed: the ids in [`BUILD_ROWS_FILE`] are left
/// out, and a build rows file that cannot be used leaves nothing out.
#[must_use]
pub fn persisted_box_names(state_dir: &std::path::Path) -> Vec<PersistedBox> {
    let build_rows: std::collections::HashSet<minimald_rpc::BoxId> =
        std::fs::read(state_dir.join(BUILD_ROWS_FILE))
            .ok()
            .and_then(|bytes| serde_json_lenient::from_slice::<BuildRowsFile>(&bytes).ok())
            .filter(|file| file.version == BUILD_ROWS_FILE_VERSION)
            .map(|file| file.build_rows.into_iter().map(|row| row.box_id).collect())
            .unwrap_or_default();
    let kept = std::fs::read(state_dir.join(KEPT_BOXES_FILE))
        .ok()
        .and_then(|bytes| parse_kept_boxes(&bytes).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|(id, name)| PersistedBox { name, id });
    let mut seen = std::collections::HashSet::new();
    persisted_creations(state_dir)
        .into_iter()
        // A build row is not a box (NET-169): no listing shows it.
        .filter(|creation| !build_rows.contains(&creation.box_id))
        .map(|creation| PersistedBox {
            name: Some(creation.name),
            id: creation.box_id,
        })
        .chain(kept)
        .filter(|held| seen.insert(held.id))
        .collect()
}

/// The creations a VM's persisted registry ([`REGISTRY_FILE`]) holds,
/// read-only: none for a file that is missing, cannot be read, does not
/// parse, or is of another version than [`REGISTRY_FILE_VERSION`].
fn persisted_creations(state_dir: &std::path::Path) -> Vec<Creation> {
    #[derive(serde::Deserialize)]
    struct Version {
        version: u32,
    }
    let Ok(bytes) = std::fs::read(state_dir.join(REGISTRY_FILE)) else {
        return Vec::new();
    };
    match serde_json_lenient::from_slice::<Version>(&bytes) {
        Ok(Version { version }) if version == REGISTRY_FILE_VERSION => {}
        _ => return Vec::new(),
    }
    serde_json_lenient::from_slice::<RegistryFile>(&bytes)
        .map(|file| file.boxes)
        .unwrap_or_default()
}

/// Renames the unusable registry file at `path` aside, to the same name
/// with an `.unusable-<unix seconds>` suffix, and says so as an error line
/// naming `why`. Returns no creations when it is set aside, and `None` —
/// persistence off for this process, said as a second error line — when
/// the rename fails.
fn set_aside_registry_file(path: &std::path::Path, why: &str) -> Option<Vec<Creation>> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".unusable-{stamp}"));
    let aside = std::path::PathBuf::from(aside);
    match std::fs::rename(path, &aside) {
        Ok(()) => {
            tracing::error!(
                path = %path.display(),
                aside = %aside.display(),
                why,
                "the persisted box registry is unusable; it is set aside and no rows are reloaded"
            );
            Some(Vec::new())
        }
        Err(error) => {
            tracing::error!(
                path = %path.display(),
                why,
                %error,
                "the persisted box registry is unusable and could not be set aside; \
                 no rows are reloaded and none are persisted by this process"
            );
            None
        }
    }
}

/// Reads the held box names persisted at `path`, each keyed by its
/// [`canonical_box_name`] form whatever spelling the file holds it under:
/// none when there is no file yet. Two spellings that fold to one name
/// reload as one hold: the spelling that sorts first by its bytes
/// (`WEB` before `web`), because the file's names parse into a sorted
/// map and the file's own order is lost. The other is said as a warn
/// line and dropped. A file that cannot be read, does not
/// parse, or is of another version than [`HELD_NAMES_FILE_VERSION`]
/// reloads no hold and is renamed aside under the same `.unusable-<unix
/// seconds>` suffix as an unusable registry file, said as an error line;
/// a rename that fails is a second error line, and the next hold writes
/// over it — the holds are an interim every session's attach re-makes,
/// never a record a resume is checked against.
fn read_held_names_file(path: &std::path::Path) -> BTreeMap<String, Option<boxes::SessionId>> {
    let why = match std::fs::read(path) {
        Ok(bytes) => match serde_json_lenient::from_slice::<HeldNamesFile>(&bytes) {
            Ok(file) if file.version == HELD_NAMES_FILE_VERSION => {
                let mut held = BTreeMap::new();
                for (name, owner) in file.held_names {
                    match held.entry(canonical_box_name(&name)) {
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(owner);
                        }
                        std::collections::btree_map::Entry::Occupied(entry) => {
                            tracing::warn!(
                                box = %name,
                                canonical = %entry.key(),
                                "the persisted held box names hold one name under two \
                                 spellings; reloading the one that sorts first only"
                            );
                        }
                    }
                }
                return held;
            }
            Ok(file) => format!(
                "version {}, this build reads {HELD_NAMES_FILE_VERSION}",
                file.version
            ),
            Err(error) => error.to_string(),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return BTreeMap::new(),
        Err(error) => error.to_string(),
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".unusable-{stamp}"));
    let aside = std::path::PathBuf::from(aside);
    match std::fs::rename(path, &aside) {
        Ok(()) => tracing::error!(
            path = %path.display(),
            aside = %aside.display(),
            why,
            "the persisted held box names are unusable; they are set aside and no hold is reloaded"
        ),
        Err(error) => tracing::error!(
            path = %path.display(),
            why,
            %error,
            "the persisted held box names are unusable and could not be set aside; \
             no hold is reloaded and the next hold writes over them"
        ),
    }
    BTreeMap::new()
}

/// Parses the kept boxes file's `bytes` ([`KEPT_BOXES_FILE`]): each box id
/// with its name. `Err` names why a file this build cannot use is
/// unusable: it does not parse, or it is of another version than
/// [`KEPT_BOXES_FILE_VERSION`].
fn parse_kept_boxes(bytes: &[u8]) -> Result<BTreeMap<boxes::BoxId, Option<String>>, String> {
    match serde_json_lenient::from_slice::<KeptBoxesFile>(bytes) {
        Ok(file) if file.version == KEPT_BOXES_FILE_VERSION => Ok(file
            .boxes
            .into_iter()
            .map(|entry| (entry.box_id, entry.name))
            .collect()),
        Ok(file) => Err(format!(
            "version {}, this build reads {KEPT_BOXES_FILE_VERSION}",
            file.version
        )),
        Err(error) => Err(error.to_string()),
    }
}

/// Reads the kept boxes persisted at `path`: none when there is no file
/// yet. A file that cannot be read, does not parse, or is of another
/// version than [`KEPT_BOXES_FILE_VERSION`] reloads no box and is renamed
/// aside under the same `.unusable-<unix seconds>` suffix as an unusable
/// registry file, said as an error line, so the boxes it may still hold
/// are there to recover. A rename that fails is a second error line, and
/// the next write replaces the file.
fn read_kept_boxes_file(path: &std::path::Path) -> BTreeMap<boxes::BoxId, Option<String>> {
    let why = match std::fs::read(path) {
        Ok(bytes) => match parse_kept_boxes(&bytes) {
            Ok(kept) => return kept,
            Err(why) => why,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return BTreeMap::new(),
        Err(error) => error.to_string(),
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".unusable-{stamp}"));
    let aside = std::path::PathBuf::from(aside);
    match std::fs::rename(path, &aside) {
        Ok(()) => tracing::error!(
            path = %path.display(),
            aside = %aside.display(),
            why,
            "the persisted kept boxes are unusable; they are set aside and no box is reloaded"
        ),
        Err(error) => tracing::error!(
            path = %path.display(),
            why,
            %error,
            "the persisted kept boxes are unusable and could not be set aside; no box is \
             reloaded and the next write replaces them"
        ),
    }
    BTreeMap::new()
}

/// Reads the `host_ip` box ids persisted at `path`: none when there is no
/// file yet. A credentialed id the file does not also list as minted is
/// minted all the same: the file is only ever written by this registry. A
/// file that cannot be read, does not parse, or is of another version than
/// [`HOST_IP_IDS_FILE_VERSION`] reloads no id and is renamed aside under
/// the same `.unusable-<unix seconds>` suffix, said as an error line.
fn read_host_ip_ids_file(path: &std::path::Path) -> HostIpIds {
    let why = match std::fs::read(path) {
        Ok(bytes) => match serde_json_lenient::from_slice::<HostIpIdsFile>(&bytes) {
            Ok(file) if file.version == HOST_IP_IDS_FILE_VERSION => {
                let credentialed: BTreeSet<BoxId> =
                    file.credentialed.iter().map(|id| id.to_bytes()).collect();
                let mut ids: BTreeSet<BoxId> = file.ids.iter().map(|id| id.to_bytes()).collect();
                ids.extend(credentialed.iter().copied());
                return HostIpIds {
                    ids,
                    credentialed,
                    ..HostIpIds::default()
                };
            }
            Ok(file) => format!(
                "version {}, this build reads {HOST_IP_IDS_FILE_VERSION}",
                file.version
            ),
            Err(error) => error.to_string(),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return HostIpIds::default(),
        Err(error) => error.to_string(),
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".unusable-{stamp}"));
    let aside = std::path::PathBuf::from(aside);
    match std::fs::rename(path, &aside) {
        Ok(()) => tracing::error!(
            path = %path.display(),
            aside = %aside.display(),
            why,
            "the persisted host_ip box ids are unusable; they are set aside and no id is reloaded"
        ),
        Err(error) => tracing::error!(
            path = %path.display(),
            why,
            %error,
            "the persisted host_ip box ids are unusable and could not be set aside; \
             no id is reloaded and the next change writes over them"
        ),
    }
    HostIpIds::default()
}

/// The build rows last written at `path`, for [`BoxRegistry::persist`] to
/// keep until the registry file no longer holds them: none when the file is
/// missing or unusable. It never sets a file aside; a start already has
/// ([`read_build_rows_file`]).
fn read_build_rows_quietly(path: &std::path::Path) -> Vec<BuildRowEntry> {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json_lenient::from_slice::<BuildRowsFile>(&bytes).ok())
        .filter(|file| file.version == BUILD_ROWS_FILE_VERSION)
        .map(|file| file.build_rows)
        .unwrap_or_default()
}

/// Reads the build rows persisted at `path`, each box id's kind: none when
/// there is no file yet. A file that cannot be read, does not parse, or is
/// of another version than [`BUILD_ROWS_FILE_VERSION`] reloads no build row
/// and is renamed aside under the same `.unusable-<unix seconds>` suffix,
/// said as an error line. Its build rows then reload as ordinary boxes.
fn read_build_rows_file(path: &std::path::Path) -> BTreeMap<BoxId, BuildRow> {
    let why = match std::fs::read(path) {
        Ok(bytes) => match serde_json_lenient::from_slice::<BuildRowsFile>(&bytes) {
            Ok(file) if file.version == BUILD_ROWS_FILE_VERSION => {
                return file
                    .build_rows
                    .into_iter()
                    .map(|row| (row.box_id.to_bytes(), row.kind))
                    .collect();
            }
            Ok(file) => format!(
                "version {}, this build reads {BUILD_ROWS_FILE_VERSION}",
                file.version
            ),
            Err(error) => error.to_string(),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return BTreeMap::new(),
        Err(error) => error.to_string(),
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".unusable-{stamp}"));
    let aside = std::path::PathBuf::from(aside);
    match std::fs::rename(path, &aside) {
        Ok(()) => tracing::error!(
            path = %path.display(),
            aside = %aside.display(),
            why,
            "the persisted build rows are unusable; they are set aside and reload as boxes"
        ),
        Err(error) => tracing::error!(
            path = %path.display(),
            why,
            %error,
            "the persisted build rows are unusable and could not be set aside; \
             they reload as boxes and the next change writes over them"
        ),
    }
    BTreeMap::new()
}

/// Reads the `host_ip` rules persisted at `path`: none when there is no
/// file yet. A file that cannot be read, does not parse, or is of another
/// version than [`HOST_IP_RULES_FILE_VERSION`] reloads no rules and is
/// renamed aside under the same `.unusable-<unix seconds>` suffix, said as
/// an error line. Losing them costs only the egress of a box the guest
/// still runs, until a client admits it again: the fail-closed reading.
fn read_host_ip_rules_file(path: &std::path::Path) -> Vec<HostIpRulesEntry> {
    let why = match std::fs::read(path) {
        Ok(bytes) => match serde_json_lenient::from_slice::<HostIpRulesFile>(&bytes) {
            Ok(file) if file.version == HOST_IP_RULES_FILE_VERSION => return file.boxes,
            Ok(file) => format!(
                "version {}, this build reads {HOST_IP_RULES_FILE_VERSION}",
                file.version
            ),
            Err(error) => error.to_string(),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => error.to_string(),
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".unusable-{stamp}"));
    let aside = std::path::PathBuf::from(aside);
    match std::fs::rename(path, &aside) {
        Ok(()) => tracing::error!(
            path = %path.display(),
            aside = %aside.display(),
            why,
            "the persisted host_ip box rules are unusable; they are set aside and no rules \
             are reloaded"
        ),
        Err(error) => tracing::error!(
            path = %path.display(),
            why,
            %error,
            "the persisted host_ip box rules are unusable and could not be set aside; \
             no rules are reloaded and the next change writes over them"
        ),
    }
    Vec::new()
}

/// The run of `subnet`'s address plan the host hands registered boxes from:
/// the PTask run's upper half, `[midpoint + 1, last_ptask]`, as an inclusive
/// `(first, last)` pair — one address more than the daemon's reserve below
/// it, a PTask run holding an odd number of addresses.
///
/// The plan's PTask run is split into two disjoint sub-runs so the two
/// allocators that draw on it cannot meet: this host hands a registered box
/// and its task addresses only from the upper half, and the lower half — the
/// run below this hand-out run — is the self-allocation reserve a native
/// daemon draws from. The daemon's half is the same midpoint rule mirrored
/// in `minimald::net::self_allocation_run`; one rule, two statements, so
/// change both together — each side's tests pin the default plan's split
/// literally.
///
/// An in-VM daemon draws nothing (NET-138): every own-address box arrives
/// handed, and so does every task run, at a task address filed with its box
/// here. The reserve stays unused under a host that registers boxes.
#[must_use]
fn hand_out_run(subnet: SwitchSubnet) -> (u32, u32) {
    let first = subnet.first_ptask();
    let last = subnet.last_ptask();
    let reserve_len = (last - first).div_ceil(2);
    (first + reserve_len, last)
}

/// How long a released hand-out address waits before it is handed again:
/// the switch crate's one quarantine, shared with the daemon's
/// self-allocation reserve ([`switch::SWITCH_ADDRESS_REUSE_QUARANTINE`]).
/// Asserted below to outlast every timer on this host that keys state by a
/// box's switch address past its row: the gate's reply-flow records (both
/// windows a replied flow lives under) and the DNS admission window a pin
/// lives under. Pins and reply flows are also retired when the relay that
/// carried them ends ([`crate::net::dns_pins`]) — the only end an
/// established pinned flow's day-long idle cap gets short of a FIN — so the
/// quarantine is the bound for a row withdrawn while its relay lives on.
const SWITCH_REUSE_QUARANTINE: Duration = switch::SWITCH_ADDRESS_REUSE_QUARANTINE;

const _: () = assert!(
    SWITCH_REUSE_QUARANTINE.as_millis()
        >= boxes::core::egress::REPLY_UDP_REPLIED_WINDOW.as_millis(),
    "the switch address quarantine must outlast a replied UDP flow's record"
);
const _: () = assert!(
    SWITCH_REUSE_QUARANTINE.as_millis() >= boxes::core::egress::REPLY_TCP_IDLE_CAP.as_millis(),
    "the switch address quarantine must outlast an idle TCP flow's record"
);
const _: () = assert!(
    SWITCH_REUSE_QUARANTINE.as_millis() >= boxes::core::egress::DNS_ADMISSION_WINDOW.as_millis(),
    "the switch address quarantine must outlast a DNS pin's admission window"
);

/// The box row `record` is a task row of, when it is one and that box
/// row stands for the same box (NET-138).
fn box_row_of<'rows>(rows: &'rows Rows, record: &BoxRecord) -> Option<&'rows Arc<BoxRecord>> {
    let parent = rows.get(&record.task_row_of()?.octets())?;
    (parent.box_id == record.box_id).then_some(parent)
}

/// Whether a relay carries any of `parent`'s task rows. Called with the
/// box row's liveness held: each task row's lock is taken after it.
fn task_rows_carried(rows: &Rows, parent: &BoxRecord) -> bool {
    parent.task_addrs().iter().any(|addr| {
        rows.get(&addr.octets())
            .filter(|task| task.box_id == parent.box_id && task.is_task_row())
            .is_some_and(|task| task.liveness().carriers > 0)
    })
}

/// How many hand-out addresses a task-slot draw always leaves for a new
/// box's own address (NET-138): task slots are best-effort, so the
/// registry stops drawing them once the book could hand fewer than this,
/// and a box is never refused because task slots took its address. Sixteen
/// keeps room for sixteen new boxes once task slots stop being handed:
/// about an eighth of a carved /24's hand-out run of 125, so the first
/// twenty-odd boxes there still get their full
/// [`minimald_rpc::TASK_SLOTS_PER_BOX`] slots each, and a rounding error
/// against the default plan's run of thousands.
pub const TASK_SLOT_FLOOR: usize = 16;

/// The hand-out run's book (NET-138, design §7.1): which of the run's
/// switch addresses are out — drawn for a row that stands or a
/// registration in flight — and which came back, when. Modeled on the
/// daemon's own self-allocation book (`minimald::net::IpAllocator`): an
/// address is reused, never shared, and never wraps.
///
/// Addresses are handed longest-free first: the run's never-drawn
/// addresses in plan order, then returned ones in return order, so the
/// quarantine is the normal case rather than the edge. A returned address
/// is handed again only once its quarantine ([`SWITCH_REUSE_QUARANTINE`])
/// has passed **and** no row and no withdrawn box's revocation still holds
/// it — the registry checks both at the draw. A row withdrawn before it
/// was ever attributed — no frame of its box ever crossed the gate — comes
/// back with no quarantine: nothing on the host keyed state by it, so an
/// activation that withdraws and re-registers (an autogen name's retry)
/// spends nothing.
///
/// A row's box id is the epoch its address carries between two hands: a
/// re-handed address is a new box with a new id (BEP-070), and a
/// withdrawal that names the old id removes nothing of the new row
/// ([`BoxRegistry::withdraw_client_box`]).
#[derive(Debug)]
struct SwitchAddressBook {
    /// The hand-out run, inclusive at both ends (`hand_out_run`).
    first: u32,
    last: u32,
    /// The next never-drawn address; `None` once the run is drawn through.
    /// Only ever advances, by a checked add, so it can never wrap.
    next: Option<u32>,
    /// The addresses drawn and not yet returned.
    out: BTreeSet<u32>,
    /// Returned addresses, oldest return first, each with the instant it
    /// becomes eligible again — its return plus the quarantine, or its
    /// return alone for a row that was never attributed — and the id of
    /// the box that returned it, the one box that may take it back inside
    /// its quarantine ([`Self::take`]).
    ///
    /// Not persisted: a minvmd restart is a VM restart, and every
    /// switch-keyed host-side state the quarantine outlasts — the gate's
    /// reply flows and DNS pins, the proxy's attachments, gvproxy's
    /// neighbour entries — lives in this process and the VM it supervises,
    /// and ends with them, so a book reloaded at start
    /// ([`BoxRegistry::persisting_to`]) holds only what reloaded rows hold.
    free: VecDeque<(u32, Instant, BoxId)>,
}

/// Where the hand-out run stands when a draw hands nothing: the counts an
/// [`AllocationError::SwitchExhausted`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandOutCounts {
    /// Addresses out: drawn for a row that stands or a registration in
    /// flight.
    pub live: usize,
    /// Addresses returned but not yet eligible — inside their quarantine,
    /// or still held by a row or a withdrawn box's revocation.
    pub quarantined: usize,
    /// Every address the hand-out run holds.
    pub capacity: u64,
    /// How long until the soonest returned address's quarantine passes,
    /// when one was returned at all.
    pub next_free_in: Option<Duration>,
}

impl std::fmt::Display for HandOutCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} of {} box addresses are in use",
            self.live, self.capacity
        )?;
        // The resting rule is named only when an address is resting.
        if self.quarantined > 0 {
            write!(
                f,
                " and {} {} released but cannot be reused yet (an address rests {} s after its \
                 release)",
                self.quarantined,
                if self.quarantined == 1 { "was" } else { "were" },
                SWITCH_REUSE_QUARANTINE.as_secs()
            )?;
        }
        if let Some(wait) = self.next_free_in {
            // Rounded up: an address that frees in 0.4 s is not free now.
            let secs = wait
                .as_secs()
                .saturating_add(u64::from(wait.subsec_nanos() > 0));
            write!(f, "; the next one frees in {} s", secs.max(1))?;
        }
        Ok(())
    }
}

impl SwitchAddressBook {
    fn new(subnet: SwitchSubnet) -> Self {
        let (first, last) = hand_out_run(subnet);
        Self {
            first,
            last,
            next: (first <= last).then_some(first),
            out: BTreeSet::new(),
            free: VecDeque::new(),
        }
    }

    /// Draws an address at `now`: a never-drawn one first, then the
    /// returned address free longest whose eligibility has passed and that
    /// `held` does not name. Hands nothing, and says where the run stands,
    /// when no address qualifies.
    fn draw(
        &mut self,
        now: Instant,
        held: impl Fn(Ipv4Addr) -> bool,
    ) -> Result<Ipv4Addr, HandOutCounts> {
        // A never-drawn address a row took by name ([`Self::take`]) is out
        // or returned already, never the cursor's to hand.
        while let Some(next) = self.next {
            self.next = next.checked_add(1).filter(|after| *after <= self.last);
            if !self.free.iter().any(|&(addr, ..)| addr == next) && self.out.insert(next) {
                return Ok(Ipv4Addr::from(next));
            }
        }
        let reusable = self
            .free
            .iter()
            .position(|&(addr, eligible, _)| now >= eligible && !held(Ipv4Addr::from(addr)));
        if let Some((addr, ..)) = reusable.and_then(|at| self.free.remove(at)) {
            self.out.insert(addr);
            return Ok(Ipv4Addr::from(addr));
        }
        Err(HandOutCounts {
            live: self.out.len(),
            quarantined: self.free.len(),
            capacity: u64::from(self.last)
                .saturating_sub(u64::from(self.first))
                .saturating_add(1),
            next_free_in: self
                .free
                .iter()
                .map(|&(_, eligible, _)| eligible.saturating_duration_since(now))
                .filter(|wait| !wait.is_zero())
                .min(),
        })
    }

    /// How many addresses draws at `now` could still hand, by the rules
    /// [`Self::draw`] keeps: the run's never-drawn addresses, and the
    /// returned ones whose eligibility has passed that `held` does not
    /// hold. The task-slot floor ([`TASK_SLOT_FLOOR`]) is measured on it.
    fn spare(&self, now: Instant, held: impl Fn(Ipv4Addr) -> bool) -> usize {
        let never_drawn = self.next.map_or(0, |next| {
            let ahead = usize::try_from(self.last - next).map_or(usize::MAX, |n| n + 1);
            let taken = self.out.range(next..).count()
                + self.free.iter().filter(|&&(addr, ..)| addr >= next).count();
            ahead.saturating_sub(taken)
        });
        let reusable = self
            .free
            .iter()
            .filter(|&&(addr, eligible, _)| now >= eligible && !held(Ipv4Addr::from(addr)))
            .count();
        never_drawn + reusable
    }

    /// Returns `addr` at `now` from the box `returned_by`, quarantined
    /// unless `quarantine` is false. Only an address this book drew and has
    /// not had back is returned: one an explicit registration brought
    /// ([`BoxRegistry::try_register`]) is not the run's to hand, and a
    /// second return is a no-op. An eligibility past the clock's range
    /// keeps the address out for good — the fail-closed reading of an
    /// overflow, never a wrap to an early one. Returns whether the address
    /// came back.
    fn give_back(
        &mut self,
        addr: Ipv4Addr,
        now: Instant,
        quarantine: bool,
        returned_by: BoxId,
    ) -> bool {
        let addr = u32::from(addr);
        let eligible = if quarantine {
            now.checked_add(SWITCH_REUSE_QUARANTINE)
        } else {
            Some(now)
        };
        let Some(eligible) = eligible else {
            return false;
        };
        if !self.out.remove(&addr) {
            return false;
        }
        self.free.push_back((addr, eligible, returned_by));
        true
    }

    /// Takes `addr` itself out for the box `taker`, at `now`: the draw a
    /// creation reloaded at start makes for its own addresses
    /// ([`BoxRegistry::persisting_to`]). An
    /// address inside the run that is not out is taken: a never-drawn one,
    /// a returned one whose eligibility has passed, or a returned one
    /// inside its quarantine when `taker` is the box that returned it —
    /// the state the quarantine guards is that box's own. Refused for an
    /// address outside the run, one already out, and one another box
    /// returned inside its quarantine. Returns whether it was taken.
    fn take(&mut self, addr: Ipv4Addr, now: Instant, taker: BoxId) -> bool {
        let addr = u32::from(addr);
        if addr < self.first || addr > self.last || self.out.contains(&addr) {
            return false;
        }
        if let Some(at) = self.free.iter().position(|&(free, ..)| free == addr) {
            let (_, eligible, returned_by) = self.free[at];
            if now < eligible && returned_by != taker {
                return false;
            }
            self.free.remove(at);
        }
        self.out.insert(addr);
        true
    }
}

/// Why a client-driven registration could not be allocated. Both runs a
/// box address comes from — the plan's switch lease run and the published
/// loopback slice — are finite; exhausting one is an answer to hand back
/// over the control socket, not a panic.
///
/// Not `Copy`: every variant that names a box carries its [`String`] name,
/// and the refusal is built once, answered with, and dropped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AllocationError {
    /// Every switch address in the hand-out run is out or not yet eligible
    /// again: held by a live row or a registration in flight, or returned
    /// and still inside its reuse quarantine ([`SwitchAddressBook`]). The
    /// counts say which, so the refusal tells an exhausted plan from one
    /// that frees an address shortly.
    #[error("{}: {}", minimald_rpc::SWITCH_PLAN_EXHAUSTED, .0)]
    SwitchExhausted(HandOutCounts),
    /// Every address in the loopback slice this subnet's switch publishes
    /// at is handed out.
    #[error(
        "{}; no published address remains",
        minimald_rpc::LOOPBACK_SLICE_EXHAUSTED
    )]
    LoopbackExhausted,
    /// The address plan does not serve this registry's subnet, so no box
    /// address can be allocated against it. An explicit registration
    /// ([`BoxRegistry::try_register`]) still works: it brings its own
    /// addresses.
    #[error("the address plan does not serve subnet {0}; no box address can be allocated")]
    UnplannedSubnet(SwitchSubnet),
    /// The id minted for the registration is already held by a live row, a
    /// kept creation, an attachment or a revocation record the Box Egress
    /// Proxy retains: one id names one box (BEP-070), so the registration
    /// is refused — never re-minted — before any address is spent, so the
    /// refusal leaves no new fact on the host.
    #[error(
        "box id {} is already in use. A running box, a stopped box that can resume, a Box \
         Egress Proxy attachment, or a revocation record of the Box Egress Proxy holds it",
        crate::bep_attach::BoxIdText(id)
    )]
    CollidingBoxId {
        /// The id a live row, a kept creation, an attachment or a retained
        /// revocation record already holds.
        id: BoxId,
    },
    /// The Box Egress Proxy answers its control socket but did not list the
    /// box ids its revocation records hold: a timeout, a refusal or a
    /// malformed reply. The check cannot show that no record holds the
    /// minted id, so the registration is refused before any address is
    /// spent (BEP-070).
    #[error(
        "the box was not created. The Box Egress Proxy did not list its revocation records, so \
         box id {} was not checked against them: {why}",
        crate::bep_attach::BoxIdText(id)
    )]
    RevocationsUnread {
        /// The minted id the check did not finish on.
        id: BoxId,
        /// Why the proxy's list was not read.
        why: String,
    },
    /// No Box Egress Proxy runs, and its audit log was not read whole: an
    /// I/O error, or a complete line that does not parse. The check cannot
    /// show that no revocation record holds the minted id, so the
    /// registration is refused before any address is spent (BEP-070).
    #[error(
        "the box was not created. Box id {} was not checked against the revocation records in \
         the Box Egress Proxy audit log in {audit}: {why}",
        crate::bep_attach::BoxIdText(id)
    )]
    AuditUnread {
        /// The minted id the check did not finish on.
        id: BoxId,
        /// The audit log's directory.
        audit: String,
        /// Why the log was not read whole.
        why: String,
    },
    /// The address is still held by a withdrawn box's revocation: the host
    /// has not finished unbinding the forwards that box published there
    /// (design §7.1). A row at the address now would receive the old box's
    /// forwarded connections, or have its own forwards unbound at the old
    /// box's end, so the registration is refused instead.
    #[error(
        "address {addr} still belongs to a box that is shutting down (its port forwards are not \
         removed yet); try again shortly"
    )]
    RevocationPending {
        /// The held address: a switch address or a published loopback one.
        addr: Ipv4Addr,
    },
    /// A withdrawal under the box's name landed while the answerer was
    /// allocating its published address: the withdrawal is ordered after
    /// the registration was read, so the registration writes no row.
    #[error("the box's registration was cancelled while its address was being assigned")]
    WithdrawnWhileAllocating,
    /// The name folds to one a live row already holds: the answerer keys
    /// an address by the name's canonical form
    /// ([`canonical_box_name`]), so two rows under
    /// folded-equal names would share one published address — one box, one
    /// address, one row. The registration is refused before any address is
    /// spent, and names the spelling the live row holds.
    ///
    /// Box names are DNS labels under `min.internal`, and DNS compares
    /// names case-insensitively (RFC 4343); the answerer already keys this
    /// way and session names are unique under the same fold, so one row per
    /// name (NET-138) means one row per folded name.
    #[error("a box named {held} already exists")]
    NameAlreadyHeld {
        /// The name the live row holds, in its registered spelling: the
        /// one the refusal reports back to the asking client.
        held: String,
    },
    /// The network kernel holds no row at the address: it is neither one
    /// the plan leases nor the node's. The registration is refused before
    /// any row changes, so the registry and the kernel's configuration
    /// never differ.
    #[error("the network gate cannot hold a box at address {addr}")]
    KernelRefusedAddress {
        /// The address the kernel cannot hold.
        addr: Ipv4Addr,
    },
    /// The box declares more DNS hosts than the network kernel's tables
    /// hold room for. The registration is refused before any row changes.
    #[error(
        "the network gate cannot hold a box declaring {names} DNS hosts; it holds at most {most}"
    )]
    KernelRefusedNames {
        /// How many DNS hosts the box declares.
        names: usize,
        /// The most a box may declare.
        most: usize,
    },
}

/// Follows the registry's removal of the row at `addr` in the network
/// kernel's configuration, leaving the first change it cannot follow in
/// `diverged`.
fn drop_kernel_row(kernel: &mut KernelConfig, addr: Ipv4Addr, diverged: &mut Option<Diverged>) {
    if let Err(cause) = kernel.drop_row(addr) {
        diverged.get_or_insert(cause);
    }
}

/// Warns, once for the registration or admit that calls it, that the
/// host-side egress gate does not enforce the entries of `policy`'s allowed
/// and denied subnets it leaves out (an IPv6 block, a prefix past 32, an
/// entry that cannot be read), naming the box by `name`, or by `session`
/// for a `host_ip` box. Nothing is refused and nothing enforced changes: the
/// rest of the policy is enforced as declared. When what is left names
/// nothing the gate enforces, read as the kernel reads the row
/// ([`crate::net::kernel_config::names_nothing`]), the line says the box
/// reaches only the box zone's names, and only then.
fn warn_unenforced_subnets(
    policy: Option<&EgressPolicy>,
    name: Option<&str>,
    session: Option<boxes::SessionId>,
    laned: bool,
) {
    let (allowed, denied) = crate::net::kernel_config::unenforced_subnets(policy);
    if allowed.is_empty() && denied.is_empty() {
        return;
    }
    let subject = name.map_or_else(
        || session.map(|id| id.to_string()).unwrap_or_default(),
        str::to_string,
    );
    let host_address = session.is_some();
    if crate::net::kernel_config::names_nothing(policy, laned, host_address, &subject) {
        tracing::warn!(
            namespace = name,
            session = session.map(tracing::field::display),
            unenforced_allowed = ?allowed,
            unenforced_denied = ?denied,
            "the host-side egress gate does not enforce these declared subnets: it enforces IPv4 \
             blocks of prefix at most 32; the rest of the egress policy is enforced as declared; \
             with no other subnet and no DNS host declared, the box reaches only names in the box \
             zone through the resolver",
        );
    } else {
        tracing::warn!(
            namespace = name,
            session = session.map(tracing::field::display),
            unenforced_allowed = ?allowed,
            unenforced_denied = ?denied,
            "the host-side egress gate does not enforce these declared subnets: it enforces IPv4 \
             blocks of prefix at most 32; the rest of the egress policy is enforced as declared",
        );
    }
}

/// Rebuilds the network kernel's configuration from `rows`, inside the write
/// section that found it different from them (`cause`), so no frame is
/// decided by a configuration the registry does not hold.
fn rebuild_kernel(kernel: &mut KernelConfig, rows: &Rows, cause: Diverged) {
    let shapes: Vec<(Ipv4Addr, Arc<str>, bool, bool, u64)> = rows
        .values()
        .map(|row| {
            (
                row.switch_addr,
                row.name(),
                row.credentialed_upstream,
                row.is_task_row(),
                row.generation,
            )
        })
        .collect();
    kernel.rebuild(
        shapes
            .iter()
            .map(|(addr, name, laned, task_row, generation)| {
                (
                    *addr,
                    RowShape {
                        name,
                        laned: *laned,
                        task_row: *task_row,
                        generation: *generation,
                    },
                )
            }),
        cause,
    );
}

/// One box name's registration bookkeeping: how many registrations of it
/// are in flight — between reading the generation and the end of their
/// turn — and how many withdrawals under the name landed while they were.
/// A registration is refused when the generation moved past the one it
/// read ([`BoxRegistry::register_client_box_since`]).
#[derive(Debug, Default)]
pub struct NameRegistrations {
    generation: u64,
    in_flight: u32,
}

fn lock_generations(
    generations: &Mutex<HashMap<String, NameRegistrations>>,
) -> MutexGuard<'_, HashMap<String, NameRegistrations>> {
    generations
        .lock()
        .expect("the withdrawal generations' lock is held only across a map read or update")
}

/// One registration of a box name in flight
/// ([`BoxRegistry::begin_registration`]). Dropping it ends the count, and
/// the name's entry goes with its last registration, so the map holds only
/// names with a registration in flight.
#[derive(Debug)]
pub struct RegistrationClaim {
    generations: Arc<Mutex<HashMap<String, NameRegistrations>>>,
    /// The box's name in [`canonical_box_name`] form: the map's key.
    key: String,
    generation: u64,
}

impl RegistrationClaim {
    /// The name's withdrawal generation when the registration began.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl Drop for RegistrationClaim {
    fn drop(&mut self) {
        let mut generations = lock_generations(&self.generations);
        if let Some(entry) = generations.get_mut(&self.key) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            if entry.in_flight == 0 {
                generations.remove(&self.key);
            }
        }
    }
}

/// Why a creator's resume of its box's row was refused
/// ([`BoxRegistry::resume_client_box`]). Every refusal leaves the table as
/// it was: no row, no spent address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResumeError {
    /// The registry keeps no creation under the name: the box was never
    /// registered on this host, or its creator withdrew it.
    #[error("no box {name:?} is registered on this host to resume")]
    NoCreation {
        /// The name the resume presented.
        name: String,
    },
    /// The creation under the name was handed another pair than the one
    /// presented: not the resuming client's box.
    #[error(
        "box {name:?} was handed switch address {held_switch} and loopback address \
         {held_loopback}, not the pair the resume presented"
    )]
    NotTheHandedPair {
        /// The name the resume presented.
        name: String,
        /// The switch address the creation holds.
        held_switch: Ipv4Addr,
        /// The loopback address the creation holds.
        held_loopback: Ipv4Addr,
    },
    /// The creation under the name is another box than the id the resume
    /// named: a newer creation took the name and its addresses.
    #[error(
        "box {name:?} is box id {}, not the {} the resume named",
        crate::bep_attach::BoxIdText(held_box_id),
        crate::bep_attach::BoxIdText(asked_box_id)
    )]
    NotTheBoxId {
        /// The name the resume presented.
        name: String,
        /// The id the creation holds.
        held_box_id: BoxId,
        /// The id the resume named.
        asked_box_id: BoxId,
    },
    /// The answerer handed the name another published address than the
    /// one the box was created with: the box's address moved while it had
    /// no row, and a row at the old one would answer for an address the
    /// box no longer holds. The address is never moved on a resume: the
    /// creator proves itself with the pair it was handed.
    #[error(
        "box {name:?} was created at loopback address {held}, but the answerer now holds \
         {allocated} for it"
    )]
    LoopbackMoved {
        /// The name the resume presented.
        name: String,
        /// The loopback address the creation holds.
        held: Ipv4Addr,
        /// The address the answerer allocated for the name now.
        allocated: Ipv4Addr,
    },
    /// The row could not be published at the box's addresses.
    #[error(transparent)]
    Allocation(#[from] AllocationError),
}

/// What a resume finds before anything is allocated for it
/// ([`BoxRegistry::resumable`]).
#[derive(Debug)]
pub enum Resumable {
    /// The creation's row stands: the resume's answer, as it stands.
    Standing(Arc<BoxRecord>),
    /// The creation is dormant: its row is reinstated under `name`, the
    /// name it was registered under, which the answerer holds its
    /// published address by.
    Dormant {
        /// The creation's own name.
        name: String,
    },
}

/// The row that stands for `creation`, when one does: the row at its
/// switch address, of its box id.
fn standing_row_of<'rows>(rows: &'rows Rows, creation: &Creation) -> Option<&'rows Arc<BoxRecord>> {
    rows.get(&creation.switch_address.octets())
        .filter(|record| record.box_id == creation.id() && !record.is_task_row())
}

/// Why a client-driven withdrawal was refused. The pair a withdrawal
/// presents is the proof that its client is the row's creator (T66), so a
/// refusal is the daemon saying the proof does not match the row the
/// switch address publishes — never a failure of the goal state, which
/// [`BoxRegistry::withdraw_client_box`] reports as `Ok(None)`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WithdrawError {
    /// A row is published at the switch address under another box's name:
    /// the requesting client is not its creator.
    #[error(
        "the row at switch address {switch_addr} is held by box {held_name:?}, \
         not by the withdrawing {asked_name:?}"
    )]
    NotTheCreatorsRow {
        /// The switch address the withdrawal named.
        switch_addr: Ipv4Addr,
        /// The name the published row carries.
        held_name: String,
        /// The name the withdrawal presented.
        asked_name: String,
    },
    /// The row at the switch address carries the requested name but another
    /// loopback address than the pair presented: not the pair the
    /// registration handed back.
    #[error(
        "the row at switch address {switch_addr} carries loopback address \
         {held_loopback}, not the {asked_loopback} the withdrawal presented"
    )]
    NotTheHandedPair {
        /// The switch address the withdrawal named.
        switch_addr: Ipv4Addr,
        /// The loopback address the published row carries.
        held_loopback: Ipv4Addr,
        /// The loopback address the withdrawal presented.
        asked_loopback: Ipv4Addr,
    },
    /// The row at the switch address carries the requested name and pair
    /// but another box id than the withdrawal named: a newer creation was
    /// handed the same name and addresses since, and the withdrawing client
    /// is the creator of the row before it, not of this one.
    #[error(
        "the row at switch address {switch_addr} is box id {}, not the {} the withdrawal \
         named; it is a newer box under the same name and addresses",
        crate::bep_attach::BoxIdText(held_box_id),
        crate::bep_attach::BoxIdText(asked_box_id)
    )]
    NotTheBoxId {
        /// The switch address the withdrawal named.
        switch_addr: Ipv4Addr,
        /// The id the published row holds.
        held_box_id: BoxId,
        /// The id the withdrawal named.
        asked_box_id: BoxId,
    },
}

/// Why a renamed session's re-key of its box was refused
/// ([`BoxRegistry::rename_client_box`], #1116). A refused rename changes
/// nothing: the box stays under the name the host held it by.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RenameError {
    /// The row at the switch address is another box's: the renaming
    /// client is not its creator.
    #[error(
        "the row at switch address {switch_addr} is box id {}, not the {} the rename named",
        crate::bep_attach::BoxIdText(held_box_id),
        crate::bep_attach::BoxIdText(asked_box_id)
    )]
    NotTheBoxId {
        /// The switch address the rename named.
        switch_addr: Ipv4Addr,
        /// The id the published row holds.
        held_box_id: BoxId,
        /// The id the rename named.
        asked_box_id: BoxId,
    },
    /// The box the id names was handed another pair than the one the
    /// rename presented.
    #[error(
        "box id {} was handed switch address {held_switch} and loopback address \
         {held_loopback}, not the {asked_switch} and {asked_loopback} the rename presented",
        crate::bep_attach::BoxIdText(box_id)
    )]
    NotTheHandedPair {
        /// The id the rename named.
        box_id: BoxId,
        /// The switch address the box holds.
        held_switch: Ipv4Addr,
        /// The loopback address the box holds.
        held_loopback: Ipv4Addr,
        /// The switch address the rename presented.
        asked_switch: Ipv4Addr,
        /// The loopback address the rename presented.
        asked_loopback: Ipv4Addr,
    },
    /// Another box's row holds the new name on this host.
    #[error("box {holder:?} holds the name {name:?} on the VM host")]
    NameHeld {
        /// The name the rename asked for.
        name: String,
        /// The name of the row that holds it, in its own spelling.
        holder: String,
    },
}

/// Why an admit report was refused against the host-held grant (NET-138):
/// the one refusal the in-VM daemon's publish unwinds by. Every variant
/// names the box whose row was asked about — except the first, which names
/// the address no row answered at, because the box is exactly what the
/// report could not prove — and the port and protocol the report carried,
/// so the refusal the guest unwinds its publish on says what was refused
/// and which check refused it, in one sentence the wire carries verbatim.
///
/// Refused reports record nothing: not the port, not a rate timestamp, not
/// a fact the host did not already hold. Not `Copy`: every variant that
/// names a box carries its [`String`] name, and the refusal is built once,
/// answered with, and dropped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortReportRefusal {
    /// No row is held at the switch address the report named — the box was
    /// never registered, its row was withdrawn, or the daemon restarted
    /// since: the guest cannot invent a row by reporting at an address.
    #[error(
        "no box row is held at switch address {switch_addr}; the reported port {port} \
         records nowhere"
    )]
    NoRow {
        /// The switch address the report named.
        switch_addr: Ipv4Addr,
        /// The port the report carried.
        port: u16,
        /// The protocol the report carried.
        proto: IpProto,
    },
    /// The row's dynamic-ingress stance is `deny` — or the declaration
    /// carried no stance, its default — which admits no runtime port.
    #[error("box {name} declared dynamic ingress deny; its runtime port reports record nothing")]
    DenyStance {
        /// The name the row was registered under.
        name: String,
        /// The port the report carried.
        port: u16,
        /// The protocol the report carried.
        proto: IpProto,
    },
    /// The row's stance is `ask`, and a guest's admit report is not the
    /// attached human's yes: an `ask` admission records only from the host
    /// side, where the answer is seen, so the guest's report records
    /// nothing under it.
    #[error(
        "box {name} declared dynamic ingress ask; ask-yes must be host-recorded, so the \
         guest's report of port {port} records nothing"
    )]
    AskNotHostRecorded {
        /// The name the row was registered under.
        name: String,
        /// The port the report carried.
        port: u16,
        /// The protocol the report carried.
        proto: IpProto,
    },
    /// The row's stance is `allow` but its declaration named no allowed
    /// range, and an absent range permits nothing.
    #[error("box {name} declared no dynamic allowed range; no runtime port is permitted")]
    NoAllowedRange {
        /// The name the row was registered under.
        name: String,
        /// The port the report carried.
        port: u16,
        /// The protocol the report carried.
        proto: IpProto,
    },
    /// The reported port is outside the row's allowed range, inclusive at
    /// both ends.
    #[error(
        "runtime port {port} is outside box {name}'s allowed range \
         {}-{}",
        range.0,
        range.1
    )]
    OutsideAllowedRange {
        /// The name the row was registered under.
        name: String,
        /// The port the report carried.
        port: u16,
        /// The protocol the report carried.
        proto: IpProto,
        /// The row's allowed range, inclusive at both ends.
        range: (u16, u16),
    },
    /// The row already holds the per-row cap of runtime-admitted ports
    /// ([`RUNTIME_PORT_CAP`]).
    #[error(
        "box {name} already holds {cap} runtime-admitted ports, its per-row cap; \
         the reported port {port} records nothing"
    )]
    RowCapReached {
        /// The name the row was registered under.
        name: String,
        /// The port the report carried.
        port: u16,
        /// The protocol the report carried.
        proto: IpProto,
        /// The cap the row reached.
        cap: usize,
    },
    /// The row is over its per-row admit rate
    /// ([`ROW_ADMIT_RATE_PER_SECOND`] per trailing second).
    #[error(
        "box {name} is over its per-row admit rate ({rate} per second); the reported \
         port {port} records nothing"
    )]
    RateExceeded {
        /// The name the row was registered under.
        name: String,
        /// The port the report carried.
        port: u16,
        /// The protocol the report carried.
        proto: IpProto,
        /// The rate the row is over.
        rate: usize,
    },
}

/// The per-row bound on pending asks (NET-045): a row's ask queue holds at
/// most this many asks — the offered one and those waiting behind it — so a
/// guest that asks in a loop cannot grow a row's ask state without limit.
/// The honest reporter asks at most once per exposure, and the queue exists
/// for the exposures that overlap the dialog a row already holds open; past
/// the bound the guest's ask is refused at once, so the exposure answers
/// its own refusal rather than waiting behind a wall of asks.
pub(crate) const PENDING_ASKS_PER_ROW: usize = 8;

/// Mints the id one pending ask is named by (NET-045): one UUIDv4 — all
/// random, no timestamp, because an ask is an event, not an entity with a
/// creation order to keep — with its bytes from the host's OS CSPRNG and
/// from nothing the guest could observe, predict or arrange. The offer
/// hands the id to the attached host client and the recorded answer
/// carries it back; an answer for an id the book does not hold pending is
/// refused, and a resolved id leaves the book for good, so no id is ever
/// answered twice.
fn mint_ask_id() -> minimald_rpc::AskId {
    minimald_rpc::AskId::from_bytes(uuid::Uuid::new_v4().into_bytes())
}

/// One pending ask's host-sourced facts (NET-045): what a dialog, a log
/// line and an audit line name the ask by. The name, the box id and the
/// switch address are copied from the host row at record time; the port
/// and the protocol are the two fields the guest's ask carries. Nothing
/// else the guest could say reaches them, so the offer's dialog text is
/// built from the host row alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AskFacts {
    /// The box's name, from the host's own row.
    pub(crate) name: String,
    /// The row's box id: the host-minted identity clients subscribe by.
    pub(crate) box_id: BoxId,
    /// The row's switch address: the ask's own row key.
    pub(crate) switch_address: Ipv4Addr,
    /// The port the exposure asks to publish.
    pub(crate) port: u16,
    /// The protocol the port would publish under.
    pub(crate) proto: IpProto,
}

impl AskFacts {
    /// The offer an attached client renders its dialog from.
    fn offer(&self, ask_id: minimald_rpc::AskId) -> minimald_rpc::BoxControlReply {
        minimald_rpc::BoxControlReply::PendingAskOffer(minimald_rpc::PendingAskOffer {
            ask_id,
            box_id: minimald_rpc::BoxId::from_bytes(self.box_id),
            name: self.name.clone(),
            port: self.port,
            proto: self.proto,
        })
    }
}

/// One pending ask as the book holds it: its facts and the sending end of
/// the guest's outcome channel. The end is sent once, by whichever of an
/// answer or a cancellation removes the ask from the book first. No timer
/// ever touches it.
struct PendingAsk {
    facts: AskFacts,
    reply: std::sync::mpsc::Sender<minimald_rpc::AskAdmitOutcome>,
}

/// One attached host client's subscription: the push channel its serving
/// thread writes to the client, keyed by an id so the client's own detach
/// removes exactly its own entry. Only the detach removes an entry; a push
/// that fails is not counted as delivered, and the client's serving thread
/// unsubscribes it on its way out.
struct AskSubscriber {
    id: u64,
    pushes: std::sync::mpsc::Sender<minimald_rpc::BoxControlReply>,
}

/// The host's record of pending asks (NET-045), held by the registry beside
/// the rows it asks about:
///
/// * the pending asks by their host-minted id; resolving an ask removes it,
///   so the first recorded answer is the only one an id ever takes;
/// * each row's queue of them in arrival order, keyed by switch address.
///   The front is the one offered: one dialog at a time per row, the rest
///   waiting behind it within [`PENDING_ASKS_PER_ROW`];
/// * the attached host clients by the box id of the row each subscribed
///   to, never a name.
///
/// Lock order: a path that reads the rows takes the row lock first and the
/// book second, and no path takes them the other way round; a recorded
/// yes takes the row's runtime lock innermost.
#[derive(Default)]
struct AskBook {
    pending: std::collections::HashMap<minimald_rpc::AskId, PendingAsk>,
    queues: std::collections::HashMap<[u8; 4], VecDeque<minimald_rpc::AskId>>,
    subscribers: std::collections::HashMap<BoxId, Vec<AskSubscriber>>,
    next_subscriber: u64,
    /// The most recent ends, oldest first, bounded at
    /// [`ENDED_ASKS_REMEMBERED`]: what a late answer for an ended ask is
    /// told instead of a bare refusal. Never consulted to admit anything.
    ended: VecDeque<EndedAsk>,
}

/// How many ended asks the book remembers for late answers (NET-045). An
/// answer that arrives after its ask's end was evicted is refused as an
/// unknown id, which admits nothing either.
pub(crate) const ENDED_ASKS_REMEMBERED: usize = 256;

/// One ended ask as the book remembers it for a late answer.
#[derive(Debug, Clone, Copy)]
struct EndedAsk {
    ask_id: minimald_rpc::AskId,
    port: u16,
    proto: IpProto,
    end: minimald_rpc::AskLateEnd,
}

/// Why a recorded answer was refused (NET-045). Neither records anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnswerRefusal {
    /// The book never minted the id, or its end has been forgotten.
    UnknownId,
    /// The ask already ended: how, and what it was about.
    AlreadyEnded {
        port: u16,
        proto: IpProto,
        end: minimald_rpc::AskLateEnd,
    },
}

/// How an outcome reads to a late answer: allowed only when admitted,
/// denied for a no or a no-tty, and every other end as the cancellation it
/// is — a yes the row could no longer take included, since its row went.
fn late_end(outcome: &minimald_rpc::AskAdmitOutcome) -> minimald_rpc::AskLateEnd {
    use minimald_rpc::{AskCancelCause, AskLateEnd, AskRefused};
    match outcome {
        minimald_rpc::AskAdmitOutcome::Admitted { .. } => AskLateEnd::Allowed,
        minimald_rpc::AskAdmitOutcome::Refused {
            reason: AskRefused::Denied | AskRefused::NoTty,
            ..
        } => AskLateEnd::Denied,
        minimald_rpc::AskAdmitOutcome::Refused { cause, .. } => AskLateEnd::Cancelled {
            cause: cause.unwrap_or(AskCancelCause::RowWithdrawn),
        },
    }
}

/// A count of live connections of one kind, with an optional cap: the ask
/// verbs' threads (NET-045) are bounded by it, and a graceful stop waits on
/// one to reach zero.
#[derive(Debug, Default)]
pub(crate) struct ConnectionGauge {
    count: Mutex<usize>,
    idle: std::sync::Condvar,
}

/// One counted connection; the count drops with the guard.
#[derive(Debug)]
pub(crate) struct GaugeGuard(Arc<ConnectionGauge>);

impl Drop for GaugeGuard {
    fn drop(&mut self) {
        let mut count = self
            .0
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.0.idle.notify_all();
        }
    }
}

impl ConnectionGauge {
    /// Count one more connection, unless `cap` are already counted.
    pub(crate) fn try_acquire(self: &Arc<Self>, cap: usize) -> Option<GaugeGuard> {
        let mut count = self
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *count >= cap {
            return None;
        }
        *count += 1;
        Some(GaugeGuard(Arc::clone(self)))
    }

    /// Wait until nothing is counted, at most `bound`; whether it emptied.
    pub(crate) fn wait_idle(&self, bound: std::time::Duration) -> bool {
        let count = self
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (count, _) = self
            .idle
            .wait_timeout_while(count, bound, |count| *count > 0)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count == 0
    }
}

/// The held connections' gauges, shared by every clone of a registry: the
/// ask verbs' (NET-045) guest-door ask connections and host subscriptions,
/// and the held registrations' lease connections
/// ([`minimald_rpc::RegisterBoxRequest::hold`]), each capped by the door,
/// and the asks whose end is not yet audited, which a graceful stop waits
/// on.
#[derive(Debug)]
pub(crate) struct AskGauges {
    pub(crate) guest_asks: Arc<ConnectionGauge>,
    pub(crate) subscriptions: Arc<ConnectionGauge>,
    pub(crate) leases: Arc<ConnectionGauge>,
    pub(crate) unaudited: Arc<ConnectionGauge>,
    guest_ask_cap: std::sync::atomic::AtomicUsize,
    subscription_cap: std::sync::atomic::AtomicUsize,
    lease_cap: std::sync::atomic::AtomicUsize,
}

impl Default for AskGauges {
    fn default() -> Self {
        Self {
            guest_asks: Arc::default(),
            subscriptions: Arc::default(),
            leases: Arc::default(),
            unaudited: Arc::default(),
            guest_ask_cap: crate::control::MAX_GUEST_ASK_CONNECTIONS.into(),
            subscription_cap: crate::control::MAX_ASK_SUBSCRIPTIONS.into(),
            lease_cap: crate::control::MAX_REGISTRATION_LEASES.into(),
        }
    }
}

impl AskGauges {
    /// The guest-door ask connection cap.
    pub(crate) fn guest_ask_cap(&self) -> usize {
        self.guest_ask_cap.load(Ordering::Relaxed)
    }

    /// The host subscription cap.
    pub(crate) fn subscription_cap(&self) -> usize {
        self.subscription_cap.load(Ordering::Relaxed)
    }

    /// Lower both caps, so a test can fill them.
    #[cfg(test)]
    pub(crate) fn set_caps(&self, guest_asks: usize, subscriptions: usize) {
        self.guest_ask_cap.store(guest_asks, Ordering::Relaxed);
        self.subscription_cap
            .store(subscriptions, Ordering::Relaxed);
    }

    /// The held registrations' lease connection cap.
    pub(crate) fn lease_cap(&self) -> usize {
        self.lease_cap.load(Ordering::Relaxed)
    }

    /// Lower the lease cap, so a test can fill it.
    #[cfg(test)]
    pub(crate) fn set_lease_cap(&self, leases: usize) {
        self.lease_cap.store(leases, Ordering::Relaxed);
    }
}

/// Counts, not contents: the reply and push channels have no useful debug
/// form, and the ids and facts are what the log lines carry.
impl std::fmt::Debug for AskBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AskBook")
            .field("pending", &self.pending.len())
            .field("rows", &self.queues.len())
            .field("subscribed_boxes", &self.subscribers.len())
            .finish()
    }
}

impl AskBook {
    /// Push `message` to the clients attached to `box_id` — every one, or
    /// only the subscriber `only` names — and answer how many took it.
    fn push(
        &self,
        box_id: &BoxId,
        message: &minimald_rpc::BoxControlReply,
        only: Option<u64>,
    ) -> usize {
        self.subscribers.get(box_id).map_or(0, |clients| {
            clients
                .iter()
                .filter(|client| only.is_none_or(|id| client.id == id))
                .filter(|client| client.pushes.send(message.clone()).is_ok())
                .count()
        })
    }

    /// Whether any client is attached to `box_id`.
    fn has_client(&self, box_id: &BoxId) -> bool {
        self.subscribers
            .get(box_id)
            .is_some_and(|clients| !clients.is_empty())
    }

    /// Offer the ask at the front of the row's queue to every attached
    /// client, when the queue holds one.
    fn offer_front(&self, switch_address: Ipv4Addr) -> Option<AskOffered> {
        let ask_id = *self.queues.get(&switch_address.octets())?.front()?;
        let facts = &self.pending.get(&ask_id)?.facts;
        let offered_to = self.push(&facts.box_id, &facts.offer(ask_id), None);
        Some(AskOffered {
            ask_id,
            facts: facts.clone(),
            offered_to,
        })
    }

    /// End one pending ask with `outcome`: remove it from the book and its
    /// row's queue, answer the guest's held reply, dismiss the dialogs still
    /// showing it, and offer the row's next queued ask when the ended one
    /// was the row's offered dialog. `None` when the book does not hold the
    /// ask: it was already answered, cancelled, or never minted.
    fn end(
        &mut self,
        ask_id: minimald_rpc::AskId,
        outcome: impl FnOnce(&AskFacts) -> minimald_rpc::AskAdmitOutcome,
    ) -> Option<AskEnded> {
        let pending = self.pending.remove(&ask_id)?;
        let key = pending.facts.switch_address.octets();
        let mut was_front = false;
        if let Some(queue) = self.queues.get_mut(&key) {
            was_front = queue.front() == Some(&ask_id);
            queue.retain(|queued| *queued != ask_id);
            if queue.is_empty() {
                self.queues.remove(&key);
            }
        }
        let outcome = outcome(&pending.facts);
        if self.ended.len() >= ENDED_ASKS_REMEMBERED {
            self.ended.pop_front();
        }
        self.ended.push_back(EndedAsk {
            ask_id,
            port: pending.facts.port,
            proto: pending.facts.proto,
            end: late_end(&outcome),
        });
        // The guest may already be gone; its connection's end is its own
        // cancellation, and there is nothing left to tell it.
        let _ = pending.reply.send(outcome);
        let dismissed = if was_front {
            self.push(
                &pending.facts.box_id,
                &minimald_rpc::BoxControlReply::PendingAskDismissed {
                    ask_id,
                    dismissed: true,
                },
                None,
            )
        } else {
            0
        };
        let offered_next = if was_front {
            self.offer_front(pending.facts.switch_address)
        } else {
            None
        };
        Some(AskEnded {
            ask_id,
            facts: pending.facts,
            outcome,
            dismissed,
            offered_next,
        })
    }

    /// How a recorded answer for an ask the book no longer holds is
    /// refused: with the ask's remembered end, or as an unknown id.
    fn late_refusal(&self, ask_id: minimald_rpc::AskId) -> AnswerRefusal {
        self.ended
            .iter()
            .rev()
            .find(|ended| ended.ask_id == ask_id)
            .map_or(AnswerRefusal::UnknownId, |ended| {
                AnswerRefusal::AlreadyEnded {
                    port: ended.port,
                    proto: ended.proto,
                    end: ended.end,
                }
            })
    }

    /// End every pending ask the predicate selects as cancelled by `cause`.
    fn cancel_where(
        &mut self,
        select: impl Fn(&AskFacts) -> bool,
        cause: minimald_rpc::AskCancelCause,
    ) -> Vec<AskEnded> {
        let ids: Vec<minimald_rpc::AskId> = self
            .pending
            .iter()
            .filter(|(_, pending)| select(&pending.facts))
            .map(|(ask_id, _)| *ask_id)
            .collect();
        ids.into_iter()
            .filter_map(|ask_id| self.end(ask_id, |_| cancelled(ask_id, cause)))
            .collect()
    }
}

/// The cancelled end of `ask_id`, by `cause`.
fn cancelled(
    ask_id: minimald_rpc::AskId,
    cause: minimald_rpc::AskCancelCause,
) -> minimald_rpc::AskAdmitOutcome {
    minimald_rpc::AskAdmitOutcome::Refused {
        ask_id,
        reason: minimald_rpc::AskRefused::Cancelled,
        cause: Some(cause),
    }
}

/// An ask offered to the clients attached to its row (NET-045): what the
/// door's log and audit lines record the offer by.
#[derive(Debug, Clone)]
pub(crate) struct AskOffered {
    /// The ask's own id.
    pub(crate) ask_id: minimald_rpc::AskId,
    /// The host-sourced facts the dialog is built from.
    pub(crate) facts: AskFacts,
    /// How many attached clients the offer reached.
    pub(crate) offered_to: usize,
}

/// An ask the book recorded pending (NET-045). `offered` is the offer when
/// the ask became the row's offered dialog at once, and `None` when it
/// waits behind the one the row already holds open; it is offered when it
/// reaches the front, by whichever path ends the ask ahead of it.
#[derive(Debug)]
pub(crate) struct AskRecorded {
    /// The ask's host-minted id.
    pub(crate) ask_id: minimald_rpc::AskId,
    /// The ask's host-sourced facts.
    pub(crate) facts: AskFacts,
    /// The offer, when the ask is the row's offered dialog.
    pub(crate) offered: Option<AskOffered>,
}

/// Why the book refused to record an ask (NET-045): the minted id the
/// refusal is audited under, the host row's facts where a row exists at the
/// named address, and the typed reason the guest's exposure is refused
/// with.
#[derive(Debug)]
pub(crate) struct AskRecordRefusal {
    /// The id minted for the refused ask; never offered, never answerable.
    pub(crate) ask_id: minimald_rpc::AskId,
    /// The host row's facts; `None` when no row is held at the address.
    pub(crate) facts: Option<AskFacts>,
    /// Why the ask was refused.
    pub(crate) reason: minimald_rpc::AskRefused,
}

/// A pending ask's end (NET-045), by a recorded answer or a cancellation:
/// the outcome the guest's held reply was answered with, how many dialogs
/// were dismissed, and the row's next ask when one was offered in its
/// place.
#[derive(Debug)]
pub(crate) struct AskEnded {
    /// The ended ask's id.
    pub(crate) ask_id: minimald_rpc::AskId,
    /// The ended ask's host-sourced facts.
    pub(crate) facts: AskFacts,
    /// The outcome the guest's held reply was answered with.
    pub(crate) outcome: minimald_rpc::AskAdmitOutcome,
    /// How many attached clients the ended dialog was dismissed from.
    pub(crate) dismissed: usize,
    /// The row's next queued ask, offered now that this one ended.
    pub(crate) offered_next: Option<AskOffered>,
}

impl BoxRegistry {
    /// Record the in-VM daemon's ask (NET-045): mint the ask's id, check the
    /// ask against the host row, queue it on the row, and offer it to every
    /// client attached to the row's box id when it is the row's front.
    /// `reply` is the sending end of the guest's outcome channel; the book
    /// sends the ask's end on it once, on the first answer or cancellation,
    /// and never on a timer.
    ///
    /// The checks, in order: a row is held at the address
    /// ([`minimald_rpc::AskRefused::NoRow`]); its stance is `ask`
    /// ([`minimald_rpc::AskRefused::StanceNotAsk`]); its range admits the
    /// port ([`minimald_rpc::AskRefused::OutsideGrant`]), so no client is
    /// asked about a publish the grant would refuse anyway; a client is
    /// attached to answer ([`minimald_rpc::AskRefused::NoClient`]); and the
    /// row's queue is inside its bound
    /// ([`minimald_rpc::AskRefused::QueueFull`]). A refusal records nothing
    /// and drops `reply` unsent: the refusal is the caller's answer.
    pub(crate) fn record_ask(
        &self,
        switch_addr: Ipv4Addr,
        port: u16,
        proto: IpProto,
        reply: std::sync::mpsc::Sender<minimald_rpc::AskAdmitOutcome>,
    ) -> Result<AskRecorded, AskRecordRefusal> {
        let ask_id = mint_ask_id();
        let refuse = |facts: Option<AskFacts>, reason| AskRecordRefusal {
            ask_id,
            facts,
            reason,
        };
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let Some(record) = rows.get(&switch_addr.octets()) else {
            return Err(refuse(None, minimald_rpc::AskRefused::NoRow));
        };
        let facts = AskFacts {
            name: record.name().to_string(),
            box_id: record.box_id(),
            switch_address: record.switch_addr(),
            port,
            proto,
        };
        if record.dynamic_ingress() != DynamicIngress::Ask {
            return Err(refuse(Some(facts), minimald_rpc::AskRefused::StanceNotAsk));
        }
        if !in_range(record.dynamic_range(), port) {
            return Err(refuse(Some(facts), minimald_rpc::AskRefused::OutsideGrant));
        }
        let mut book = self
            .asks
            .lock()
            .expect("the ask book's lock is never held across a panic");
        drop(rows);
        if !book.has_client(&facts.box_id) {
            return Err(refuse(Some(facts), minimald_rpc::AskRefused::NoClient));
        }
        let queue = book.queues.entry(switch_addr.octets()).or_default();
        if queue.len() >= PENDING_ASKS_PER_ROW {
            return Err(refuse(Some(facts), minimald_rpc::AskRefused::QueueFull));
        }
        let is_front = queue.is_empty();
        queue.push_back(ask_id);
        book.pending.insert(
            ask_id,
            PendingAsk {
                facts: facts.clone(),
                reply,
            },
        );
        let offered = if is_front {
            book.offer_front(switch_addr)
        } else {
            None
        };
        Ok(AskRecorded {
            ask_id,
            facts,
            offered,
        })
    }

    /// Record a host client's answer for one pending ask (NET-045). The ask
    /// is removed from the book before its outcome is decided, so the first
    /// answer is the only one it takes and a second finds nothing.
    ///
    /// A yes records the ask's port in the row the table holds now, inside
    /// the grant ([`record_ask_yes`]), and answers the guest's held reply
    /// [`minimald_rpc::AskAdmitOutcome::Admitted`]: that reply is the one
    /// admit the yes is consumed by. A no and a no-tty record nothing: the
    /// ask leaves the book, and nothing is stored that could later count as
    /// a yes.
    ///
    /// # Errors
    ///
    /// [`AnswerRefusal`] when the book holds no pending ask under `ask_id`:
    /// how it ended, when the book still remembers, or an unknown id.
    /// Nothing is recorded either way: a late yes never admits.
    pub(crate) fn record_ask_answer(
        &self,
        ask_id: minimald_rpc::AskId,
        answer: minimald_rpc::AskAnswer,
    ) -> Result<AskEnded, AnswerRefusal> {
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let mut book = self
            .asks
            .lock()
            .expect("the ask book's lock is never held across a panic");
        if !book.pending.contains_key(&ask_id) {
            return Err(book.late_refusal(ask_id));
        }
        book.end(ask_id, |facts| match answer {
            minimald_rpc::AskAnswer::Yes => match record_ask_yes(&rows, facts) {
                Ok(()) => minimald_rpc::AskAdmitOutcome::Admitted {
                    ask_id,
                    port: facts.port,
                    proto: facts.proto,
                },
                Err(reason) => minimald_rpc::AskAdmitOutcome::Refused {
                    ask_id,
                    reason,
                    cause: None,
                },
            },
            minimald_rpc::AskAnswer::No => minimald_rpc::AskAdmitOutcome::Refused {
                ask_id,
                reason: minimald_rpc::AskRefused::Denied,
                cause: None,
            },
            minimald_rpc::AskAnswer::NoTty => minimald_rpc::AskAdmitOutcome::Refused {
                ask_id,
                reason: minimald_rpc::AskRefused::NoTty,
                cause: None,
            },
        })
        .ok_or(AnswerRefusal::UnknownId)
    }

    /// Cancel one pending ask (NET-045): the guest withdrew it — its
    /// connection ended — so the ask leaves the book unanswered and its
    /// dialogs are dismissed. `None` when the ask already ended: a
    /// cancellation never undoes an answer.
    pub(crate) fn cancel_ask(&self, ask_id: minimald_rpc::AskId) -> Option<AskEnded> {
        self.asks
            .lock()
            .expect("the ask book's lock is never held across a panic")
            .end(ask_id, |_| {
                cancelled(ask_id, minimald_rpc::AskCancelCause::GuestClosed)
            })
    }

    /// Cancel every pending ask the row at `switch_addr` holds (NET-045):
    /// the row's withdrawal takes the grant the asks would publish under,
    /// so each ends cancelled and the guest's exposure is refused.
    fn cancel_asks_for_row(&self, switch_addr: Ipv4Addr) -> Vec<AskEnded> {
        self.asks
            .lock()
            .expect("the ask book's lock is never held across a panic")
            .cancel_where(
                |facts| facts.switch_address == switch_addr,
                minimald_rpc::AskCancelCause::RowWithdrawn,
            )
    }

    /// Subscribe an attached host client to the pending asks of the row
    /// holding `box_id` (NET-045): keyed by the host-minted box id, never a
    /// name. Answers the subscription's id, for the detach to end exactly
    /// this subscription, and the row's standing offered ask, pushed to this
    /// client alone so a client attaching mid-ask sees the open dialog.
    /// `None` when no live row holds `box_id`: there is nothing to subscribe
    /// to.
    pub(crate) fn subscribe_asks(
        &self,
        box_id: BoxId,
        pushes: std::sync::mpsc::Sender<minimald_rpc::BoxControlReply>,
    ) -> Option<(u64, Option<AskOffered>)> {
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let switch_address = rows
            .values()
            .find(|record| record.box_id == box_id && !record.is_task_row())?
            .switch_addr();
        let mut book = self
            .asks
            .lock()
            .expect("the ask book's lock is never held across a panic");
        drop(rows);
        let id = book.next_subscriber;
        book.next_subscriber += 1;
        book.subscribers
            .entry(box_id)
            .or_default()
            .push(AskSubscriber { id, pushes });
        let standing = book
            .queues
            .get(&switch_address.octets())
            .and_then(|queue| queue.front().copied())
            .and_then(|ask_id| {
                let facts = book.pending.get(&ask_id)?.facts.clone();
                let offered_to = book.push(&box_id, &facts.offer(ask_id), Some(id));
                Some(AskOffered {
                    ask_id,
                    facts,
                    offered_to,
                })
            });
        Some((id, standing))
    }

    /// End one client's subscription (NET-045). When it was the last client
    /// attached to the box, every pending ask the box holds is cancelled:
    /// nobody is left to answer, and an ask must not hold the exposure
    /// behind a dialog nobody can see. The cancelled asks come back for the
    /// caller's log lines; their audit lines are the guests' own serving
    /// threads', which receive the cancellation.
    pub(crate) fn unsubscribe_asks(&self, box_id: BoxId, subscriber: u64) -> Vec<AskEnded> {
        let mut book = self
            .asks
            .lock()
            .expect("the ask book's lock is never held across a panic");
        if let Some(clients) = book.subscribers.get_mut(&box_id) {
            clients.retain(|client| client.id != subscriber);
            if clients.is_empty() {
                book.subscribers.remove(&box_id);
            }
        }
        if book.has_client(&box_id) {
            return Vec::new();
        }
        book.cancel_where(
            |facts| facts.box_id == box_id,
            minimald_rpc::AskCancelCause::LastDetach,
        )
    }

    /// Cancel every pending ask for a graceful stop (NET-045): each ends
    /// through the same path as any cancellation, by
    /// [`minimald_rpc::AskCancelCause::MinvmdStopping`], so its guest's
    /// serving thread audits it; then wait, at most `bound`, for every
    /// ended ask's audit line to be written. Answers the ended asks.
    pub(crate) fn stop_asks(&self, bound: std::time::Duration) -> Vec<AskEnded> {
        let ended = self
            .asks
            .lock()
            .expect("the ask book's lock is never held across a panic")
            .cancel_where(|_| true, minimald_rpc::AskCancelCause::MinvmdStopping);
        if !self.ask_gauges.unaudited.wait_idle(bound) {
            tracing::warn!(
                "some cancelled asks' audit lines were not written before the stop's bound"
            );
        }
        ended
    }

    /// The ask verbs' connection gauges (NET-045).
    pub(crate) fn ask_gauges(&self) -> &AskGauges {
        &self.ask_gauges
    }

    /// How many asks the book holds pending: the tests' view that an ask
    /// ended and left nothing behind.
    #[cfg(test)]
    pub(crate) fn pending_ask_count(&self) -> usize {
        self.asks
            .lock()
            .expect("the ask book's lock is never held across a panic")
            .pending
            .len()
    }
}

/// Whether `range`, inclusive at both ends, admits `port`; an absent range
/// admits nothing.
fn in_range(range: Option<(u16, u16)>, port: u16) -> bool {
    range.is_some_and(|(low, high)| (low..=high).contains(&port))
}

/// Record an answered yes's port in the row the table holds now (NET-045):
/// the port joins the row's runtime-admitted set, the same set the in-VM
/// daemon's reports fill under `allow`, and a port the row already holds
/// is recorded already.
///
/// The row is looked up again at answer time and checked again: a row
/// withdrawn and registered anew at the address is another box the human
/// was not asked about. The report path's cap and rate bound a guest's
/// report storm (NET-138); a yes is the host's own decision at human pace,
/// bounded by the ask queue and the dialog, so neither applies.
///
/// # Errors
///
/// The row is gone or is another box ([`minimald_rpc::AskRefused::NoRow`]),
/// its stance is no longer `ask` ([`minimald_rpc::AskRefused::StanceNotAsk`]),
/// or its range no longer admits the port
/// ([`minimald_rpc::AskRefused::OutsideGrant`]). Nothing is recorded.
fn record_ask_yes(
    rows: &std::sync::RwLockReadGuard<'_, Rows>,
    facts: &AskFacts,
) -> Result<(), minimald_rpc::AskRefused> {
    let record = rows
        .get(&facts.switch_address.octets())
        .filter(|record| record.box_id == facts.box_id)
        .ok_or(minimald_rpc::AskRefused::NoRow)?;
    if record.dynamic_ingress() != DynamicIngress::Ask {
        return Err(minimald_rpc::AskRefused::StanceNotAsk);
    }
    if !in_range(record.dynamic_range(), facts.port) {
        return Err(minimald_rpc::AskRefused::OutsideGrant);
    }
    let reported = RuntimePort {
        port: facts.port,
        proto: facts.proto,
    };
    let mut runtime = record
        .runtime_ports
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !runtime.ports.contains(&reported) {
        runtime.ports.push(reported);
    }
    Ok(())
}

/// The writable half of the host-side table, held by the host process: the
/// registration surface — the host's own node-namespace row, and T66's
/// client-driven path — and the source of the read-only [`BoxTable`] the
/// gate reads.
///
/// Cheap to clone, and every clone shares the rows, the hand-out book,
/// and the withdrawal channel: the table the gate holds is the same one every
/// later registration lands in, which is how a box published after the gate
/// started is decided by its rules from that moment on, an address a
/// registration takes on one clone is never handed twice, and a report any
/// handle files reaches the one drainer. The subnet a registry is built with
/// fixes the address plan its rows compile against — the resolver the
/// carve-out is keyed to, the node address, and the runs the client-driven
/// allocation draws from — so it must be the same subnet the gate's switch
/// serves.
#[derive(Debug)]
pub struct BoxRegistry {
    subnet: SwitchSubnet,
    rows: Arc<RwLock<Rows>>,
    /// The switch addresses whose rows this daemon has marked stopped —
    /// namespaces whose declarations stay published while they are not
    /// running, keyed by the row's own key and shared by every clone.
    stopped: Arc<RwLock<BTreeSet<[u8; 4]>>>,
    /// The box names this daemon holds in the zone with no row behind them
    /// (the `host_ip` interim): a name held here answers NODATA under the
    /// zone apex where an unheld name answers NXDOMAIN. Keyed by the
    /// name's [`canonical_box_name`] form and shared by every clone; the
    /// [`Self::zone_view`] fold keeps a row's entry for a name a row
    /// publishes, so a hold never shadows a row. Each hold carries the
    /// session that made it, when its client named one, so a release
    /// frees only that session's hold, never a newer session's under the
    /// same name.
    held_names: Arc<RwLock<BTreeMap<String, Option<boxes::SessionId>>>>,
    /// The resident `host_ip` boxes' compiled egress, by session
    /// ([`Self::admit_host_ip_box`], NET-085), shared by every clone and
    /// every [`BoxTable`]: the union the gate decides a box-marked frame
    /// from the node address by.
    host_ip_boxes: Arc<RwLock<HostIpBoxes>>,
    /// The ids minted for `host_ip` boxes ([`Self::register_host_ip_box`],
    /// BEP-082), shared by every clone. A `host_ip` box has no row in the
    /// address table, so this map is the record of its id, each with the
    /// name it registered under: the collision check
    /// ([`Self::holds_box_id`]) reads it beside the rows, and the in-VM
    /// daemon's mint ask finds the id by that name
    /// ([`Self::host_ip_id_for`]). The name goes when the box retires or
    /// when a later registration takes the name, so an ended box's id never
    /// answers a new box's ask. The id itself stays until the VM host
    /// daemon restarts, for the collision check. The mint never draws the
    /// same UUIDv7 twice, so a kept id never refuses a new box.
    host_ip_ids: Arc<Mutex<HostIpIds>>,
    /// The held names reloaded from [`HELD_NAMES_FILE`] that no hold has
    /// re-made since, each with when it was reloaded: dropped once
    /// [`HELD_NAME_RECONFIRM_BOUND`] has passed
    /// ([`Self::expire_unconfirmed_holds`]). Changed only under the write
    /// of [`Self::held_names`], so a hold that re-confirms a name and the
    /// expiry that would drop it never interleave.
    unconfirmed_holds: Arc<Mutex<BTreeMap<String, Instant>>>,
    /// Every box with no row this registry learned of by a hold that named
    /// its box id ([`Self::hold_box_name`]), with the name the last hold
    /// named it by, until its destroy ([`Self::retire_host_ip_box`]).
    /// Persisted to [`KEPT_BOXES_FILE`], so a stopped VM's listing still
    /// has the box (NET-152). Shared by every clone.
    kept_boxes: Arc<Mutex<BTreeMap<boxes::BoxId, Option<String>>>>,
    /// When each kept box was kept, or reloaded at this daemon's start: a
    /// reconcile forgets a kept box the guest does not list only once
    /// [`KEPT_BOX_RECONCILE_GRACE`] has passed since. Not persisted.
    kept_since: Arc<Mutex<BTreeMap<boxes::BoxId, Instant>>>,
    /// The table's change pings: one `()` to every live subscriber whenever
    /// a row lands, goes, or is marked stopped. The host answerer
    /// ([`crate::net::answerer`]) subscribes — a daemon that does not hold
    /// the answerer port re-registers its zone rows with the one that does
    /// on every change — and the zone-table dump does
    /// ([`crate::diag`]). Senders whose subscriber is gone are pruned on
    /// the next ping, so a dead subscriber is never held past one change.
    table_pings: Arc<Mutex<Vec<std::sync::mpsc::Sender<()>>>>,
    /// The sending end of the withdrawal reports, cloned into every
    /// [`BoxTable`] this registry hands out — one channel for the whole
    /// registry, whatever handle files a report into it.
    withdrawal_reports: std::sync::mpsc::Sender<WithdrawalReport>,
    /// The receiving end, taken once — by [`Self::spawn_withdrawal_drainer`]
    /// or, in tests, by whatever wants to read the reports directly.
    withdrawal_reports_rx: Mutex<Option<std::sync::mpsc::Receiver<WithdrawalReport>>>,
    /// The row-withdrawal subscribers ([`BoxTable::subscribe_row_withdrawals`]):
    /// told the switch address of every row removed, whichever path removed
    /// it. The egress gate subscribes, to unbind a withdrawn box's forwards.
    row_withdrawals: RowWithdrawals,
    /// The addresses withdrawn boxes' revocations still hold against reuse
    /// ([`Revoking`]), shared by every clone and every [`BoxTable`].
    revoking: Arc<Revoking>,
    /// The book the client-driven allocation hands switch addresses from
    /// and returns them to ([`SwitchAddressBook`]), shared by every clone of
    /// this registry. Draws from the hand-out run — the plan run's upper
    /// half, above the daemon's self-allocation reserve (`hand_out_run`) —
    /// never from the reserve itself. A draw reads the rows while it holds
    /// the book, so the book is never taken while a row lock is held: every
    /// return lands after the row lock that removed the row is dropped.
    switch_book: Arc<Mutex<SwitchAddressBook>>,
    /// How far the tests have moved this registry's clock past the real
    /// one ([`Self::now`]), shared by every clone, so a quarantine is
    /// driven without waiting it out.
    #[cfg(test)]
    clock_skew: Arc<Mutex<Duration>>,
    /// The instant the tests stopped this registry's clock at
    /// ([`Self::freeze_clock`]), shared by every clone: [`Self::now`] reads
    /// it in place of the real clock, so only [`Self::advance_clock`] moves
    /// it.
    #[cfg(test)]
    clock_frozen_at: Arc<Mutex<Option<Instant>>>,
    /// The next published loopback address the tests' single-node
    /// allocation hands out, shared the same way. The daemon's addresses
    /// are the answerer's ([`Self::register_client_box_at`]).
    #[cfg(test)]
    next_loopback_addr: Arc<AtomicU32>,
    /// The loopback slice this subnet's switch publishes at, when the
    /// address plan serves it. A registry the plan does not serve cannot
    /// register a client box. `None` for a subnet the plan
    /// does not serve — such a registry still holds explicit registrations
    /// (the node's own row among them), it just cannot allocate for a
    /// client box.
    loopback_slice: Option<switch::LoopbackSlice>,
    /// The proxy's attachment table this registry feeds (NET-133), when the
    /// host handed one over: every box row published here is an attachment
    /// first and every row retired here retires its attachment with it.
    /// `None` for a registry that feeds no proxy — a table-less registry
    /// still publishes rows, it just gives no attachments.
    attachments: Option<crate::bep_attach::Attachments>,
    /// The record of pending asks (NET-045): the unresolved asks by their
    /// host-minted ids, each row's queue of them, and the attached host
    /// clients by the box id each subscribed to — shared by every clone,
    /// because the clients the doors register are the same clients every
    /// clone's offers must reach.
    asks: Arc<Mutex<AskBook>>,
    /// The ask verbs' connection gauges (NET-045), shared by every clone.
    ask_gauges: Arc<AskGauges>,
    /// The registrations in flight per box name, with the name's withdrawal
    /// generation ([`NameRegistrations`]), keyed by the name in
    /// [`canonical_box_name`] form: the answerer allocates per canonical
    /// name, so "Web" and "web" are one box here too. Shared by every clone, and
    /// bounded by the registrations in flight: an entry goes once its last
    /// registration ends.
    withdrawal_generations: Arc<Mutex<HashMap<String, NameRegistrations>>>,
    /// The egress default's rollout phase a client box with no `egress`
    /// section is compiled under: the gate's own phase
    /// ([`crate::net::egress_gate::UNREGISTERED_SOURCE_PHASE`]), so the row's
    /// frame half and the gate's publish half read one constant.
    egress_default_phase: boxes::EgressDefaultPhase,
    /// The operator's deny-all opt-out (NET-077), read from
    /// `MINVMD_EGRESS_DENY_ALL_OPT_OUT` by the supervisor: with it set, a
    /// client box with no `egress` section keeps the earlier allow-all in
    /// every phase — the same default the guest daemon is handed on its boot
    /// line, so the host gate never denies what the guest allows. That
    /// agreement also needs this registry's phase to match the guest's
    /// (`boxes::EGRESS_DEFAULT_PHASE`); if the two constants diverge, the
    /// stricter side wins.
    egress_deny_all_opt_out: bool,
    /// The client boxes' creations ([`Creation`]), keyed by the name's
    /// [`canonical_box_name`] form and shared by every clone: what a row
    /// is reinstated from at start and at its creator's resume. Taken
    /// inside the row lock when both are held — a creation is inserted,
    /// ended, and marked dormant under the same write of the row lock
    /// that publishes or removes its row — and never the other way round.
    creations: Arc<Mutex<Creations>>,
    /// Where the creations are persisted ([`Self::persisting_to`]), when
    /// this registry persists at all: the supervisor's does, in its VM's
    /// state dir; a test's need not.
    persisted_at: Option<Arc<std::path::PathBuf>>,
    /// The box tables and the open grants of build boxes (NET-165).
    build_grants: crate::build_grants::BuildGrants,
    /// Serializes the persisted file's writes, so the last write to land
    /// is of the newest creations, whichever handle wrote it.
    persist_turn: Arc<Mutex<()>>,
    /// The table's row epoch, shared by every clone and every [`BoxTable`]:
    /// bumped each time a row lands, so a relay that marked a source
    /// carried learns that the row there may be a new one to mark
    /// ([`BoxTable::carry`]).
    row_epoch: Arc<AtomicU64>,
    /// The Box Egress Proxy's control socket, where the destroy of a live
    /// box with a credentialed lane records its revocation
    /// ([`submit_revocation`], BEP-043). `None` sends nothing. [`Self::new`]
    /// sets `None`, and only the daemon's start path sets the socket
    /// ([`Self::with_proxy_control`]).
    proxy_control: Option<Arc<std::path::PathBuf>>,
    /// The forgets the proxy did not take, and the turn each forget and
    /// each live box list take at the control socket (#4077). Shared by
    /// every clone.
    proxy_forgets: Arc<ProxyForgets>,
    /// The node row's mirrored binds for the host-address boxes
    /// ([`NodeMirror`], NET-138), shared by every clone.
    node_mirror: Arc<NodeMirror>,
    /// The running egress gate's publish ledger, as the node mirror's
    /// binder notes its binds in it ([`BoxTable::attach_mirror_ledger`]).
    /// `None` until a gate starts. Shared by every clone and every table.
    mirror_ledger: MirrorLedgerSlot,
    /// The network kernel's configuration, kept in step with the rows and
    /// the resident `host_ip` boxes: each write section that changes either
    /// makes the matching change here before it ends, holding this lock
    /// inside the row lock or the resident set's lock, never the other way
    /// round. Shared by every clone.
    kernel: Arc<RwLock<KernelConfig>>,
    /// The instant the kernel's clock counts from: one clock for the gate
    /// this registry decides for, shared by every clone and table.
    kernel_epoch: Instant,
    /// Test builds only: how many times the kernel's clock was read, shared
    /// by every clone and table (for the check that a frame is decided at
    /// one reading).
    #[cfg(test)]
    clock_reads: Arc<std::sync::atomic::AtomicUsize>,
}

/// Where the running egress gate leaves its ledger for the node mirror's
/// binder ([`crate::net::egress_gate::MirrorLedger`]).
pub(crate) type MirrorLedgerSlot = Arc<RwLock<Option<crate::net::egress_gate::MirrorLedger>>>;

/// The Box Egress Proxy's control socket, under the home directory.
const PROXY_CONTROL_SOCKET: &str = ".minimal/bep/control.sock";

/// The Box Egress Proxy control socket under the home directory, the one the
/// daemon's registry sends revocations to ([`BoxRegistry::with_proxy_control`]).
/// `None` on a host with no home directory.
pub fn home_proxy_control() -> Option<std::path::PathBuf> {
    std::env::home_dir().map(|home| home.join(PROXY_CONTROL_SOCKET))
}

/// How long a revocation waits for the proxy, for the connect and for each
/// reply.
const PROXY_CONTROL_TIMEOUT: Duration = Duration::from_secs(2);

/// How the box whose id [`spawn_revocation`] revokes came to its end. The
/// revocation thread's warnings name it, so a log reader sees which step
/// completed without the proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BoxEnd {
    /// The destroy of an own-address box.
    Destroy,
    /// The retire of a destroyed host_ip box. Only a destroy revokes: the
    /// retire of a stopped box sends no revocation (BEP-043).
    HostIpRetire,
    /// A reconcile found a host_ip box the VM no longer lists: the in-VM
    /// daemon destroyed it with no retire from a client (BEP-043).
    HostIpGuestDestroy,
    /// The in-VM daemon reported that a box that runs to completion ended:
    /// its run returned, or its start failed. The box keeps its record.
    RunEnded,
}

impl BoxEnd {
    /// The words that open the revocation thread's warnings. The destroy
    /// keeps its text, which `scripts/session-e2e.sh` matches.
    fn completed(self) -> &'static str {
        match self {
            Self::Destroy => "the destroy completed",
            Self::HostIpRetire => "the box was destroyed",
            Self::HostIpGuestDestroy => "the VM destroyed the box",
            Self::RunEnded => "the box's run ended",
        }
    }
}

/// Every id [`spawn_revocation`] was called for, in order. A test reads it
/// to know, with no wait, that a retire decided not to revoke.
#[cfg(test)]
static REVOCATIONS_SPAWNED: Mutex<Vec<BoxId>> = Mutex::new(Vec::new());

/// Whether [`spawn_revocation`] was called for `box_id`.
#[cfg(test)]
fn revocation_spawned(box_id: BoxId) -> bool {
    REVOCATIONS_SPAWNED
        .lock()
        .expect("the spawned revocations' lock is never held across a panic")
        .contains(&box_id)
}

/// Sends the revocation of `box_id` to the proxy at `path` on a thread of its
/// own, so the end of the box does not wait for it. A failure is one warning
/// that names the step that failed.
fn spawn_revocation(
    path: std::path::PathBuf,
    forgets: Arc<ProxyForgets>,
    box_id: BoxId,
    end: BoxEnd,
) {
    #[cfg(test)]
    REVOCATIONS_SPAWNED
        .lock()
        .expect("the spawned revocations' lock is never held across a panic")
        .push(box_id);
    let spawned = std::thread::Builder::new()
        .name("bep-revocation".into())
        .spawn(move || {
            let submitted = submit_revocation(&path, &forgets, box_id);
            let id = box_id_hex(box_id);
            let completed = end.completed();
            match (submitted.revoke, submitted.forget) {
                (Ok(()), Ok(())) => {}
                (Err(revoke), Ok(())) => tracing::warn!(
                    box_id = %id,
                    error = %revoke,
                    "{completed} without a revocation from the Box Egress Proxy: \
                     the proxy forgot the box, and the withdrawn attachment refuses its values"
                ),
                (Err(revoke), Err(forget)) => tracing::warn!(
                    box_id = %id,
                    revoke_error = %revoke,
                    forget_error = %forget,
                    "{completed} without a revocation from the Box Egress Proxy \
                     and without the proxy forgetting the box: the withdrawn attachment \
                     refuses its values"
                ),
                (Ok(()), Err(forget)) => tracing::warn!(
                    box_id = %id,
                    error = %forget,
                    "the Box Egress Proxy recorded the ended box's revocation but did not \
                     forget the box"
                ),
            }
        });
    if let Err(error) = spawned {
        tracing::warn!(
            box_id = %box_id_hex(box_id),
            %error,
            "{} without a revocation: the revocation thread did not start",
            end.completed()
        );
    }
}

/// The box id as the proxy's control socket takes it: 32 lowercase hex
/// digits.
fn box_id_hex(box_id: BoxId) -> String {
    box_id.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The outcome of each of the two requests of [`submit_revocation`].
struct Submitted {
    /// The `revoke_box` request's outcome.
    revoke: std::io::Result<()>,
    /// The `forget_box` request's outcome.
    forget: std::io::Result<()>,
}

/// Records the revocation of the live box `box_id` with the proxy's control
/// socket at `path`, then forgets the box there (BEP-043, BEP-067, T41).
/// Each request has a connection of its own, so `forget_box` is sent even
/// when `revoke_box` fails: the proxy then attributes the id to no live box.
///
/// A `forget_box` the proxy does not take goes into `forgets`, in the same
/// turn as the send, so the next live box list leaves the box out and
/// sends the forget again ([`BoxRegistry::send_live_boxes`], #4077). When
/// the proxy has taken a list and still listens, it also starts the retry of
/// the pending forgets ([`retry_forgets`]), unless one already runs.
fn submit_revocation(
    path: &std::path::Path,
    forgets: &Arc<ProxyForgets>,
    box_id: BoxId,
) -> Submitted {
    let id = box_id_hex(box_id);
    let revoke = send_control(path, "revoke_box", &id);
    if revoke.is_ok() {
        tracing::info!(
            box_id = %id,
            "recorded the ended box's revocation with the Box Egress Proxy"
        );
    }
    let (forget, retry) = {
        let mut pending = forgets.turn();
        let forget = send_control(path, "forget_box", &id);
        let retry = forget.is_err() && {
            pending.insert(box_id);
            forgets.claim_retry()
        };
        (forget, retry)
    };
    if retry {
        let (path, forgets) = (path.to_path_buf(), Arc::clone(forgets));
        let spawned = std::thread::Builder::new()
            .name("bep-forgets".into())
            .spawn({
                let forgets = Arc::clone(&forgets);
                move || retry_forgets(&path, &forgets)
            });
        if let Err(error) = spawned {
            forgets.retrying.store(false, Ordering::SeqCst);
            tracing::warn!(
                %error,
                "the Box Egress Proxy's pending forgets wait for its next live box list: \
                 their retry thread did not start"
            );
        }
    }
    Submitted { revoke, forget }
}

/// Whether the proxy that last took the live box list still listens.
pub type Listening = Arc<dyn Fn() -> bool + Send + Sync>;

/// Sends the forget of each box whose forget is pending
/// ([`ProxyForgets`]) to the proxy at `path`. It sends the failed ones again
/// while the proxy that took the last list still listens, waiting longer
/// between rounds, up to [`LIVE_BOXES_RETRY_MAX`]. Until a forget reaches
/// it, the proxy keeps the ended box registered and its client key in use
/// (#4077). The caller holds the retry ([`ProxyForgets::claim_retry`]), and
/// this gives it back, in the same turn as the check that ends it, so a
/// forget that fails after that check starts a retry of its own.
fn retry_forgets(path: &std::path::Path, forgets: &ProxyForgets) {
    let mut wait = Duration::from_millis(100);
    loop {
        {
            let mut pending = forgets.turn();
            pending
                .retain(|box_id| send_control(path, "forget_box", &box_id_hex(*box_id)).is_err());
            if pending.is_empty() {
                forgets.retrying.store(false, Ordering::SeqCst);
                return;
            }
            if !forgets.listening() {
                forgets.retrying.store(false, Ordering::SeqCst);
                tracing::warn!(
                    boxes = pending.len(),
                    "the Box Egress Proxy stopped before it forgot each ended box; the \
                     next live box list leaves them out"
                );
                return;
            }
        }
        std::thread::sleep(wait);
        wait = (wait * 2).min(LIVE_BOXES_RETRY_MAX);
    }
}

/// The boxes whose `forget_box` the proxy did not take, under the lock that
/// gives each forget and each live box list its turn at the control socket
/// (#4077).
///
/// A list built before a box's destroy still names the box. Sent after a
/// forget that failed, it would register the box's kept registration again
/// at the proxy's next start. With one turn for both, a forget either
/// reaches the proxy before the list is built, or fails and leaves the box
/// here, where the list leaves it out and forgets it once it is taken, or
/// comes after a list the proxy took.
#[derive(Default)]
pub(crate) struct ProxyForgets {
    pending: Mutex<BTreeSet<BoxId>>,
    /// Whether the proxy that took the last live box list still listens.
    /// `None` until a proxy takes one.
    listening: Mutex<Option<Listening>>,
    /// Whether a retry of the pending forgets runs ([`retry_forgets`]):
    /// one at a time.
    retrying: AtomicBool,
}

impl std::fmt::Debug for ProxyForgets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyForgets")
            .field("pending", &self.pending)
            .field("retrying", &self.retrying)
            .finish_non_exhaustive()
    }
}

impl ProxyForgets {
    /// Takes the turn, and with it the boxes whose forget is pending.
    fn turn(&self) -> MutexGuard<'_, BTreeSet<BoxId>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the proxy that took the last live box list still listens.
    fn listening(&self) -> bool {
        self.listening
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|listening| listening())
    }

    /// Holds the retry of the pending forgets for the caller, when the proxy
    /// listens and no retry runs. Called in the turn.
    fn claim_retry(&self) -> bool {
        self.listening() && !self.retrying.swap(true, Ordering::SeqCst)
    }
}

/// The source that already holds a minted box id ([`BoxRegistry::holds_box_id`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum IdHolder {
    /// A published row.
    LiveRow,
    /// A kept creation, live or dormant.
    KeptCreation,
    /// The proxy's attachment table.
    Attachment,
    /// A `host_ip` box's minted id ([`BoxRegistry::register_host_ip_box`]).
    HostIpBox,
    /// A revocation record the proxy retains.
    RevocationRecord,
    /// A revocation record in the proxy's audit log, read with no proxy
    /// running: the record's line, and the log's directory.
    AuditedRevocation {
        /// The record's line, as the log holds it.
        record: String,
        /// The directory of the log that holds the record.
        audit: std::path::PathBuf,
    },
}

impl IdHolder {
    /// The source's name in a log line.
    fn as_str(&self) -> &'static str {
        match self {
            IdHolder::LiveRow => "live row",
            IdHolder::KeptCreation => "kept creation",
            IdHolder::Attachment => "attachment",
            IdHolder::HostIpBox => "host_ip box",
            IdHolder::RevocationRecord => "revocation record",
            IdHolder::AuditedRevocation { .. } => "revocation record in the audit log",
        }
    }
}

/// The directory of the audit log that the proxy serving the control
/// socket at `control` writes: `audit` beside the socket. For the home
/// socket ([`home_proxy_control`]) that is `~/.minimal/bep/audit`, the
/// directory `bep serve` writes (`bep::audit::default_dir`).
fn proxy_audit_dir(control: &std::path::Path) -> std::path::PathBuf {
    control
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""))
        .join("audit")
}

/// The revocation record of `id` in the proxy's audit log in `audit`, when
/// one is there (BEP-070). These are the records a `bep serve` start puts
/// back in force ([`bep::revoke::restore`]), read here when no proxy runs.
/// A missing directory holds none.
///
/// # Errors
///
/// [`AllocationError::AuditUnread`] when the log is not read, or when a
/// complete line in it does not parse. That line can be the revocation of
/// `id`, so the check fails closed, as a `bep serve` start does.
fn audit_revocation_holding(
    audit: &std::path::Path,
    id: BoxId,
) -> Result<Option<IdHolder>, AllocationError> {
    let unread = |why: String| {
        tracing::warn!(
            box_id = %crate::bep_attach::BoxIdText(&id),
            audit = %audit.display(),
            why = %why,
            "refused a box registration: the Box Egress Proxy's audit log was not read whole, \
             so the box id check did not finish"
        );
        AllocationError::AuditUnread {
            id,
            audit: audit.display().to_string(),
            why,
        }
    };
    let batch = bep::audit::LogReader::new(audit)
        .read_new()
        .map_err(|error| unread(error.to_string()))?;
    let hex = box_id_hex(id);
    if let Some(entry) = batch.entries.into_iter().find(|entry| {
        entry.record.kind == bep::audit::Kind::Revocation
            && entry.record.subject.eq_ignore_ascii_case(&hex)
    }) {
        return Ok(Some(IdHolder::AuditedRevocation {
            record: entry.line,
            audit: audit.to_path_buf(),
        }));
    }
    if batch.skipped > 0 {
        let segments: Vec<String> = batch
            .skipped_in
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        let lines = if batch.skipped == 1 {
            "1 line".to_owned()
        } else {
            format!("{} lines", batch.skipped)
        };
        // `bep serve --quarantine-unreadable` moves those segments aside and
        // records again the revocations it reads there (BEP-068), so the
        // refusal names it as the way out.
        return Err(unread(format!(
            "{lines} in {} did not parse, and a line that does not parse can record a destroyed \
             box. To move those segments into {} and start the proxy, run `bep serve` with \
             `--quarantine-unreadable`",
            segments.join(", "),
            audit.join(bep::audit::QUARANTINE_DIR).display()
        )));
    }
    Ok(None)
}

/// The box ids the revocations in force at the proxy's control socket at
/// `path` name, as 32 lowercase hex digits: the ones the proxy restored
/// from its audit log at start and the ones recorded since (BEP-070).
///
/// # Errors
///
/// The I/O error of the connect, the write or the read, or a refusal the
/// proxy replied with.
fn proxy_revoked_box_ids(path: &std::path::Path) -> std::io::Result<Vec<String>> {
    let reply = exchange_control(
        path,
        "revoked_box_ids",
        &serde_json::json!({ "op": "revoked_box_ids" }),
    )?;
    let reply: bep::control::RevokedBoxIdsReply =
        serde_json::from_value(reply).map_err(std::io::Error::other)?;
    Ok(reply
        .box_ids
        .into_iter()
        .map(|id| id.to_ascii_lowercase())
        .collect())
}

/// The longest wait between two sends of the live box list
/// ([`BoxRegistry::send_live_boxes`]) to a proxy that does not answer yet.
const LIVE_BOXES_RETRY_MAX: Duration = Duration::from_secs(2);

impl BoxRegistry {
    /// The id of every box this registry holds, as 32 lowercase hex
    /// digits, each once: a live row, a kept creation, a box with no row
    /// that is kept until its destroy ([`KEPT_BOXES_FILE`]), and a `host_ip`
    /// box that a live registration name answers or that holds a
    /// credentialed lane until its destroy. The proxy keeps the
    /// registration of each box in the list across its restart (#4077).
    pub fn live_box_ids(&self) -> Vec<String> {
        let mut ids: BTreeSet<String> = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned")
            .values()
            .map(|record| box_id_hex(record.box_id))
            .collect();
        ids.extend(
            self.creations()
                .all()
                .map(|creation| box_id_hex(creation.id())),
        );
        ids.extend(
            self.kept_box_set()
                .keys()
                .map(|box_id| box_id_hex(box_id.to_bytes())),
        );
        let host_ip = self.host_ip_id_set();
        ids.extend(host_ip.credentialed.iter().copied().map(box_id_hex));
        ids.extend(host_ip.by_name.values().map(|named| box_id_hex(named.id)));
        ids.into_iter().collect()
    }

    /// Names every box this registry holds to the proxy's control socket,
    /// in one `live_boxes` request from `owner`, the proxy's listener
    /// (BEP-063, #2617, #4077). The proxy then registers each box it kept
    /// from before its start that the list names, and drops each other box
    /// of `owner`'s: a box that ended with no `forget_box`. It frees the
    /// client key of each such box too. With no control socket set, it sends
    /// nothing.
    ///
    /// Until the proxy takes the list, it keeps the kept boxes' registrations
    /// held, and refuses each request from those boxes. So it sends the list
    /// again while `listening` says the proxy still listens, and waits
    /// longer between sends, up to [`LIVE_BOXES_RETRY_MAX`]. Each send builds
    /// the list again, without the boxes whose forget is pending, and then
    /// sends those forgets ([`ProxyForgets`]).
    pub fn send_live_boxes(&self, owner: Option<&str>, listening: &Listening) {
        let Some(path) = self.proxy_control.as_deref() else {
            return;
        };
        let mut wait = Duration::from_millis(100);
        loop {
            let error = {
                let pending = self.proxy_forgets.turn();
                let skipped: BTreeSet<String> = pending.iter().copied().map(box_id_hex).collect();
                let ids: Vec<String> = self
                    .live_box_ids()
                    .into_iter()
                    .filter(|id| !skipped.contains(id))
                    .collect();
                let count = ids.len();
                let mut request = serde_json::Map::new();
                request.insert("op".into(), "live_boxes".into());
                request.insert("box_ids".into(), ids.into());
                if let Some(owner) = owner {
                    request.insert("owner".into(), owner.into());
                }
                let request = serde_json::Value::Object(request);
                // The line and its newline must fit the proxy's bound.
                let length = request.to_string().len() + 1;
                if length > bep::control::MAX_LIVE_BOXES_LINE_LEN {
                    tracing::error!(
                        boxes = count,
                        bytes = length,
                        limit = bep::control::MAX_LIVE_BOXES_LINE_LEN,
                        "the live box list is longer than the Box Egress Proxy reads: until the \
                         proxy next starts, it refuses every request of each box created before \
                         its start"
                    );
                    return;
                }
                match exchange_control(path, "live_boxes", &request) {
                    Ok(_) => {
                        tracing::info!(
                            boxes = count,
                            "named the live boxes to the Box Egress Proxy"
                        );
                        // Later failed forgets retry while this proxy listens.
                        *self
                            .proxy_forgets
                            .listening
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(Arc::clone(listening));
                        let retry = !pending.is_empty() && self.proxy_forgets.claim_retry();
                        drop(pending);
                        if retry {
                            retry_forgets(path, &self.proxy_forgets);
                        }
                        return;
                    }
                    Err(error) => error,
                }
            };
            let answers_later = matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
            );
            if !listening() {
                tracing::info!(
                    %error,
                    "the Box Egress Proxy stopped before it took the live box list"
                );
                return;
            }
            if !answers_later {
                tracing::warn!(
                    %error,
                    "the Box Egress Proxy did not take the live box list: until it next starts, \
                     it refuses every request of each box created before its start, and a \
                     client key of a box that ended with no forget stays in use"
                );
                return;
            }
            std::thread::sleep(wait);
            wait = (wait * 2).min(LIVE_BOXES_RETRY_MAX);
        }
    }
}

/// Sends one `op` request for the box id `id` to the proxy's control socket
/// at `path`, and reads its reply. The protocol is one JSON object per line
/// each way.
///
/// # Errors
///
/// The I/O error of the connect, the write or the read, or a refusal the
/// proxy replied with.
fn send_control(path: &std::path::Path, op: &str, id: &str) -> std::io::Result<()> {
    exchange_control(path, op, &serde_json::json!({ "op": op, "box_id": id })).map(|_| ())
}

/// Sends the `op` request line `request` to the proxy's control socket at
/// `path`, and reads its reply.
///
/// # Errors
///
/// The I/O error of the connect, the write or the read, or a refusal the
/// proxy replied with.
fn exchange_control(
    path: &std::path::Path,
    op: &str,
    request: &serde_json::Value,
) -> std::io::Result<serde_json::Value> {
    use std::io::{BufRead as _, Write as _};

    let stream = std::os::unix::net::UnixStream::connect(path)?;
    stream.set_read_timeout(Some(PROXY_CONTROL_TIMEOUT))?;
    stream.set_write_timeout(Some(PROXY_CONTROL_TIMEOUT))?;
    let mut reader = std::io::BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    let mut line = request.to_string();
    line.push('\n');
    writer.write_all(line.as_bytes())?;
    let mut reply = String::new();
    if reader.read_line(&mut reply)? == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the proxy closed the control connection",
        ));
    }
    let reply: serde_json::Value = serde_json::from_str(&reply).map_err(std::io::Error::other)?;
    if reply.get("ok") != Some(&serde_json::Value::Bool(true)) {
        let why = reply
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("no reason given");
        return Err(std::io::Error::other(format!(
            "the proxy refused {op}: {why}"
        )));
    }
    Ok(reply)
}

/// A clone shares the live rows, the hand-out book, and the withdrawal
/// channel but not the receiver: only the registry that created the channel —
/// the one [`Self::spawn_withdrawal_drainer`] (or a test) drains — holds the
/// receiving end, so a clone can register, allocate, and file reports like
/// the original but has nothing to take.
impl Clone for BoxRegistry {
    fn clone(&self) -> Self {
        BoxRegistry {
            subnet: self.subnet,
            rows: self.rows.clone(),
            stopped: Arc::clone(&self.stopped),
            held_names: Arc::clone(&self.held_names),
            host_ip_boxes: Arc::clone(&self.host_ip_boxes),
            host_ip_ids: Arc::clone(&self.host_ip_ids),
            unconfirmed_holds: Arc::clone(&self.unconfirmed_holds),
            kept_boxes: Arc::clone(&self.kept_boxes),
            kept_since: Arc::clone(&self.kept_since),
            table_pings: Arc::clone(&self.table_pings),
            withdrawal_reports: self.withdrawal_reports.clone(),
            withdrawal_reports_rx: Mutex::new(None),
            row_withdrawals: Arc::clone(&self.row_withdrawals),
            revoking: Arc::clone(&self.revoking),
            switch_book: Arc::clone(&self.switch_book),
            #[cfg(test)]
            clock_skew: Arc::clone(&self.clock_skew),
            #[cfg(test)]
            clock_frozen_at: Arc::clone(&self.clock_frozen_at),
            #[cfg(test)]
            next_loopback_addr: Arc::clone(&self.next_loopback_addr),
            loopback_slice: self.loopback_slice,
            attachments: self.attachments.clone(),
            asks: Arc::clone(&self.asks),
            ask_gauges: Arc::clone(&self.ask_gauges),
            withdrawal_generations: Arc::clone(&self.withdrawal_generations),
            egress_default_phase: self.egress_default_phase,
            egress_deny_all_opt_out: self.egress_deny_all_opt_out,
            creations: Arc::clone(&self.creations),
            persisted_at: self.persisted_at.clone(),
            build_grants: self.build_grants.clone(),
            persist_turn: Arc::clone(&self.persist_turn),
            row_epoch: Arc::clone(&self.row_epoch),
            proxy_control: self.proxy_control.clone(),
            proxy_forgets: Arc::clone(&self.proxy_forgets),
            node_mirror: Arc::clone(&self.node_mirror),
            mirror_ledger: Arc::clone(&self.mirror_ledger),
            kernel: Arc::clone(&self.kernel),
            kernel_epoch: self.kernel_epoch,
            #[cfg(test)]
            clock_reads: Arc::clone(&self.clock_reads),
        }
    }
}

impl BoxRegistry {
    /// An empty registry for a switch serving `subnet`. Every row registered
    /// here compiles its lease from its own switch address and the resolver
    /// carve-out from this subnet, so `subnet` must be the one the switch was
    /// configured with.
    #[must_use]
    pub fn new(subnet: SwitchSubnet) -> Self {
        let (reports, reports_rx) = std::sync::mpsc::channel();
        let loopback_slice = switch::AddressPlan::default().loopback_slice_for_switch(subnet);
        Self {
            subnet,
            rows: Arc::new(RwLock::new(BTreeMap::new())),
            stopped: Arc::new(RwLock::new(BTreeSet::new())),
            held_names: Arc::new(RwLock::new(BTreeMap::new())),
            host_ip_boxes: Arc::new(RwLock::new(HostIpBoxes::default())),
            host_ip_ids: Arc::new(Mutex::new(HostIpIds::default())),
            unconfirmed_holds: Arc::new(Mutex::new(BTreeMap::new())),
            kept_boxes: Arc::new(Mutex::new(BTreeMap::new())),
            kept_since: Arc::new(Mutex::new(BTreeMap::new())),
            table_pings: Arc::new(Mutex::new(Vec::new())),
            withdrawal_reports: reports,
            withdrawal_reports_rx: Mutex::new(Some(reports_rx)),
            row_withdrawals: Arc::new(Mutex::new(Vec::new())),
            revoking: Arc::new(Revoking::default()),
            switch_book: Arc::new(Mutex::new(SwitchAddressBook::new(subnet))),
            #[cfg(test)]
            clock_skew: Arc::new(Mutex::new(Duration::ZERO)),
            #[cfg(test)]
            clock_frozen_at: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            next_loopback_addr: Arc::new(AtomicU32::new(
                loopback_slice.map_or(0, |slice| box_loopback_run(slice).0),
            )),
            loopback_slice,
            attachments: None,
            asks: Arc::new(Mutex::new(AskBook::default())),
            ask_gauges: Arc::new(AskGauges::default()),
            withdrawal_generations: Arc::new(Mutex::new(HashMap::new())),
            egress_default_phase: crate::net::egress_gate::UNREGISTERED_SOURCE_PHASE
                .into_sessions_phase(),
            egress_deny_all_opt_out: false,
            creations: Arc::new(Mutex::new(Creations::default())),
            persisted_at: None,
            build_grants: crate::build_grants::BuildGrants::default(),
            persist_turn: Arc::new(Mutex::new(())),
            row_epoch: Arc::new(AtomicU64::new(0)),
            proxy_control: None,
            proxy_forgets: Arc::default(),
            node_mirror: Arc::new(NodeMirror::new(subnet.daemon_ip())),
            mirror_ledger: Arc::new(RwLock::new(None)),
            // Every prefix a switch subnet holds is a block the kernel plans
            // (`every_switch_subnet_is_a_block_the_kernel_plans`).
            kernel: Arc::new(RwLock::new(
                KernelConfig::new(subnet)
                    .expect("every switch subnet is a block the network kernel plans"),
            )),
            kernel_epoch: Instant::now(),
            #[cfg(test)]
            clock_reads: Arc::default(),
        }
    }

    /// Sets the Box Egress Proxy control socket that a live box's destroy
    /// sends its revocation to. `None` sends none. Returns `self`, for the
    /// caller's chain.
    #[must_use]
    pub fn with_proxy_control(mut self, path: Option<std::path::PathBuf>) -> Self {
        self.proxy_control = path.map(Arc::new);
        self
    }

    /// The Box Egress Proxy control socket this registry sends a live box's
    /// revocation to, if any ([`Self::with_proxy_control`]).
    pub fn proxy_control(&self) -> Option<&std::path::Path> {
        self.proxy_control
            .as_deref()
            .map(std::path::PathBuf::as_path)
    }

    /// Sets the operator's deny-all opt-out (NET-077) this registry compiles
    /// a client box with no `egress` section under: `true` keeps the shipped
    /// allow-all whatever the phase, `false` (the default) lets the phase
    /// decide. The supervisor passes the value it read from
    /// `MINVMD_EGRESS_DENY_ALL_OPT_OUT`, the same one the VMM child hands the
    /// guest daemon. Returns `self`, for the supervisor's call chain.
    #[must_use]
    pub fn with_egress_deny_all_opt_out(mut self, opt_out: bool) -> Self {
        self.egress_deny_all_opt_out = opt_out;
        self
    }

    /// Builds this registry under a named egress default phase, for the
    /// tests that pin what an undeclared row compiles to under each arm —
    /// the announced one no build ships now as well as the in-force one.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_egress_default_phase(mut self, phase: boxes::EgressDefaultPhase) -> Self {
        self.egress_default_phase = phase;
        self
    }

    /// Start a registration of box `name`: count it in flight and read the
    /// name's withdrawal generation, before the answerer allocates its
    /// address. The claim is held until the registration's turn ends, and
    /// its drop ends the count — on success, refusal and panic alike.
    #[must_use]
    pub fn begin_registration(&self, name: &str) -> RegistrationClaim {
        let key = canonical_box_name(name);
        let mut generations = self.generations();
        let entry = generations.entry(key.clone()).or_default();
        entry.in_flight = entry.in_flight.saturating_add(1);
        let generation = entry.generation;
        RegistrationClaim {
            generations: Arc::clone(&self.withdrawal_generations),
            key,
            generation,
        }
    }

    /// Box `name`'s withdrawal generation, as an in-flight registration
    /// compares it to the one its claim read. A name with no registration
    /// in flight reads 0.
    fn withdrawal_generation(&self, name: &str) -> u64 {
        self.generations()
            .get(&canonical_box_name(name))
            .map_or(0, |entry| entry.generation)
    }

    /// Bump box `name`'s withdrawal generation. Every withdrawal path calls
    /// it under the row lock it withdraws under, so a registration's check
    /// under the same lock sees every withdrawal ordered before it. A name
    /// with no registration in flight has nobody to tell, so nothing is
    /// kept for it.
    fn bump_withdrawal_generation(&self, name: &str) {
        if let Some(entry) = self.generations().get_mut(&canonical_box_name(name)) {
            entry.generation = entry.generation.wrapping_add(1);
        }
    }

    /// Hand a refused registration's address back to the answerer, by
    /// running `release`, unless something else owns it: a live row under
    /// the claim's name, or another registration of the name still in
    /// flight — names compared in [`canonical_box_name`] form, the form the
    /// answerer holds the address under. The answerer allocates per name, so either one holds the
    /// very address a release by name would free. Decided under the row
    /// lock and the generations' lock, and `release` runs under both, so no
    /// registration of the name can start between the decision and the
    /// release. Returns whether `release` ran.
    pub fn release_unless_owned(&self, claim: &RegistrationClaim, release: impl FnOnce()) -> bool {
        self.release_unless_owned_past(&claim.key, 1, release)
    }

    /// Hand a withdrawn box's address back to the answerer, by running
    /// `release`, unless something else owns it: [`Self::release_unless_owned`]
    /// for a withdrawal, which holds no registration of its own, so every
    /// registration of the name in flight counts as another owner. Returns
    /// whether `release` ran.
    pub fn release_withdrawn_unless_owned(&self, name: &str, release: impl FnOnce()) -> bool {
        self.release_unless_owned_past(&canonical_box_name(name), 0, release)
    }

    /// The one locked decision both releases take: under the row lock and
    /// then the generations' lock, `release` runs unless a live row or a
    /// kept creation holds `key` — a dormant creation's published address
    /// stays reserved for its resume ([`Creation`]) — or more than `own`
    /// registrations of it are in flight.
    fn release_unless_owned_past(&self, key: &str, own: u32, release: impl FnOnce()) -> bool {
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let generations = self.generations();
        let row_holds = rows
            .values()
            .any(|record| canonical_box_name(&record.name()) == key);
        let others_in_flight = generations
            .get(key)
            .map_or(0, |entry| entry.in_flight.saturating_sub(own));
        if row_holds || others_in_flight > 0 || self.creations().holds_name(key) {
            return false;
        }
        release();
        true
    }

    /// Whether the registry keeps an entry for box `name`: only while a
    /// registration of it is in flight.
    #[cfg(test)]
    pub(crate) fn tracks_registrations_of(&self, name: &str) -> bool {
        self.generations().contains_key(&canonical_box_name(name))
    }

    fn generations(&self) -> MutexGuard<'_, HashMap<String, NameRegistrations>> {
        lock_generations(&self.withdrawal_generations)
    }

    /// Hands this registry the proxy's attachment table to feed
    /// (NET-133): from here on every box row it publishes is an attachment
    /// issued ahead of the row — the proxy holds the box before its first
    /// connection could arrive — and every row it retires takes the
    /// attachment with it, ahead of the row's own removal. Returns `self`,
    /// for the supervisor's call chain.
    ///
    /// The table is the host's own; feeding it is the registry's one write
    /// path, so the attachments stay sourced from the host-side creator
    /// alone: nothing the guest says reaches either table (NET-138's
    /// boundary, which NET-133 borrows for the proxy).
    #[must_use]
    pub fn feeding_proxy_attachments(
        mut self,
        attachments: crate::bep_attach::Attachments,
    ) -> Self {
        self.attachments = Some(attachments);
        self
    }

    /// Persists this registry's client-box creations at `path` — the
    /// supervisor passes [`REGISTRY_FILE`] in its VM's state dir — and
    /// reloads what a previous run persisted there first. Returns `self`,
    /// for the supervisor's call chain, and is the chain's last link: a
    /// reloaded row is compiled under the egress default and issues its
    /// proxy attachment exactly as a registration does, so both must be
    /// set before.
    ///
    /// Every creation whose row stood at the last write is reinstated at
    /// its own addresses with its own box id, compiled from its creator's
    /// declaration as a registration is, and awaits its box's first frame
    /// under [`RESUME_ATTACH_BOUND`] from this instant ([`RowLiveness`]):
    /// the VM the row's box ran in ended with the previous run, so the
    /// box's host is not launched in the new VM until the guest daemon
    /// starts, and the row is withdrawn once the bound passes unless the
    /// box's shuttle carries a frame from its address again. A resume
    /// does not extend that bound; once the row has gone, its creator's
    /// resume reinstates it ([`Self::resume_client_box`]). A requester build
    /// row's creation is reinstated the same way, held until its box retires
    /// ([`BuildRow`]). A build grant's creation is not reloaded at all: its
    /// grant ended with the previous process. Which creations are build
    /// rows, and of which kind, reloads from [`BUILD_ROWS_FILE`]. A
    /// dormant creation stays dormant. The hand-out book takes every
    /// creation's switch and task addresses, dormant ones' included, so a
    /// fresh book hands none of them to a new box; their quarantine is not
    /// persisted ([`SwitchAddressBook`]). A creation whose addresses the
    /// book will not give — an address outside the run, or one an earlier
    /// entry took — is dropped and said as a warn line; one whose row
    /// cannot be published is kept dormant, its addresses reserved. A
    /// creation at a loopback address an earlier entry already holds is
    /// dropped the same way, named with the box that holds it: two creations
    /// at one address would each answer for it when they resume.
    ///
    /// The file is written after every change to the creations: mode 0600,
    /// written to a temporary file and renamed over the last
    /// ([`write_registry_file`]), versioned ([`REGISTRY_FILE_VERSION`]).
    /// A write that fails is a warn line, and the creations stay held in
    /// this process: the rows decide frames from memory, and the file only
    /// outlives the process. A file found unusable is set aside, never
    /// written over ([`read_registry_file`]); when it cannot be, this
    /// registry persists nothing.
    ///
    /// The held box names ([`Self::hold_box_name`]) persist the same way
    /// to [`HELD_NAMES_FILE`] beside `path`, written after every change to
    /// them, and are reloaded from it here ([`read_held_names_file`]), so
    /// a restarted daemon still knows which session holds which name. A
    /// reloaded hold stands unconfirmed until a hold re-makes it, and one
    /// nothing re-makes within [`HELD_NAME_RECONFIRM_BOUND`] is dropped
    /// ([`Self::expire_unconfirmed_holds`]): a session that ended without
    /// its release does not keep its name answering NODATA for good.
    #[must_use]
    pub fn persisting_to(mut self, path: std::path::PathBuf) -> Self {
        self.build_grants = self
            .build_grants
            .persisting_to(path.with_file_name(crate::build_grants::BUILD_TABLES_FILE));
        let Some(loaded) = read_registry_file(&path) else {
            return self;
        };
        let now = self.now();
        {
            let mut held = self.held_names.write().expect(
                "the held names' lock is never held across a panic, so it cannot be poisoned",
            );
            *held = read_held_names_file(&path.with_file_name(HELD_NAMES_FILE));
            *self.unconfirmed_holds() = held.keys().map(|name| (name.clone(), now)).collect();
        }
        // A kept box is no hold: nothing expires it. It stands until the
        // box's destroy retires it.
        *self.kept_box_set() = read_kept_boxes_file(&path.with_file_name(KEPT_BOXES_FILE));
        {
            let kept: Vec<boxes::BoxId> = self.kept_box_set().keys().copied().collect();
            let mut since = self.kept_since_set();
            for box_id in kept {
                since.insert(box_id, now);
            }
        }
        {
            // BEP-043: a reloaded id is held for the collision check, and a
            // reloaded credentialed id is revoked at its box's destroy.
            let reloaded = read_host_ip_ids_file(&path.with_file_name(HOST_IP_IDS_FILE));
            tracing::info!(
                minted = reloaded.ids.len(),
                credentialed = reloaded.credentialed.len(),
                "reloaded the persisted host_ip box ids"
            );
            *self.host_ip_id_set() = reloaded;
        }
        let build_rows = read_build_rows_file(&path.with_file_name(BUILD_ROWS_FILE));
        {
            // A host_ip box's rules come back set aside: they admit nothing
            // until a reconcile finds the guest runs the box again
            // ([`Self::reconcile_host_ip_boxes`]), and a reconcile that finds
            // the guest no longer lists it forgets them.
            let reloaded = read_host_ip_rules_file(&path.with_file_name(HOST_IP_RULES_FILE));
            let mut resident = self
                .host_ip_boxes
                .write()
                .expect("the resident host_ip boxes' lock is never held across a panic");
            for entry in reloaded {
                let rules = self.host_ip_box_rules(
                    entry.session,
                    entry.declared,
                    entry.credentialed_upstream,
                );
                resident.dormant.insert(entry.session, Arc::new(rules));
            }
            tracing::info!(
                set_aside = resident.dormant.len(),
                "reloaded the persisted host_ip box rules; each rejoins the union when the VM \
                 runs its box"
            );
        }
        self.persisted_at = Some(Arc::new(path));
        let mut held_loopbacks = std::collections::BTreeMap::new();
        // The file is in name order, not registration order. A standing
        // creation's box was running at the last write, so when two
        // creations share a loopback the standing one is kept, not a
        // dormant one that sorts before it by name. The stable sort keeps
        // the file's order inside each group.
        let mut loaded = loaded;
        loaded.sort_by_key(|creation| !creation.standing);
        for mut creation in loaded {
            creation.build_row = build_rows.get(&creation.id()).copied();
            // A grant's row outlives its grant only in the file: the grant,
            // its deadline and its withdrawal lived in the previous process.
            // Its creation is not reloaded, so no row admits its egress, and
            // the write below drops it. No fetch outlives that process: a
            // registry reloads only once this supervisor holds the alive
            // lock, which the previous VM's VMM held until it exited, so no
            // guest that ran the fetch is still running. The addresses still
            // go back to the book in quarantine, as a withdrawn row's do.
            if creation.build_row == Some(BuildRow::Grant) {
                if self.take_creation_addrs(&creation, now).is_ok() {
                    self.give_back_creation_addrs(&creation);
                }
                tracing::info!(
                    row = %creation.name,
                    "retired a build grant's row left from before this start; its grant \
                     ended with the previous process, and its addresses are quarantined"
                );
                continue;
            }
            let key = canonical_box_name(&creation.name);
            // A second creation under a name is a superseded one (BOX-004)
            // when it is dormant: it is kept, resumable by its box id. Two
            // standing creations under one name cannot both have a row.
            let superseded = self.creations().contains_key(&key);
            if superseded && creation.standing {
                tracing::warn!(
                    box = %creation.name,
                    "the persisted box registry names a running box twice; reloading the first only"
                );
                continue;
            }
            // A loopback address is one creation's while its creation is
            // kept: the file is only ever written by this registry, but a
            // second creation at the same address — from an interrupted
            // moment or an older run — would put two boxes at it, and the
            // one that resumes second would find its address held by the
            // first, as a duplicate switch address would.
            // A superseded creation can share its loopback address with the
            // creation that took its name: the answerer keys that address by
            // the name, and only one of them can have a row at a time.
            if let Some(holder) = held_loopbacks
                .get(&creation.loopback_address)
                .filter(|holder: &&String| canonical_box_name(holder) != key)
            {
                tracing::warn!(
                    box = %creation.name,
                    held = %holder,
                    held_loopback = %creation.loopback_address,
                    "the persisted box registry holds a loopback address twice; \
                     reloading the standing box, or else the first, only"
                );
                continue;
            }
            // Every creation, dormant ones included, holds its switch and
            // task addresses: a fresh book hands none of them to a new box.
            if let Err(addr) = self.take_creation_addrs(&creation, now) {
                tracing::warn!(
                    box = %creation.name,
                    %addr,
                    "could not reload a persisted box: one of its switch addresses is not the \
                     hand-out run's to give it; its creation is dropped"
                );
                continue;
            }
            held_loopbacks
                .entry(creation.loopback_address)
                .or_insert_with(|| creation.name.clone());
            if superseded {
                self.creations().superseded.push(creation);
                continue;
            }
            if creation.standing {
                creation.standing = self.reinstate(&creation, now);
            }
            self.creations().insert(key, creation);
        }
        self.persist();
        self
    }

    /// Republishes a persisted standing creation's row at load, detached
    /// from `now`, its addresses already taken back from the book
    /// ([`Self::take_creation_addrs`]). Returns whether the row stands; a
    /// row that cannot be published leaves the creation dormant, its
    /// addresses still reserved for a later resume.
    fn reinstate(&self, creation: &Creation, now: Instant) -> bool {
        let registration = self.client_registration(
            creation.spec(),
            creation.switch_address,
            creation.loopback_address,
            creation.task_addresses.clone(),
            creation.id(),
        );
        match self.try_register_since(registration, None, None) {
            Ok(record) => {
                record.liveness().resumed_since = Some(now);
                // A build row awaits no frame: its box's retirement ends it.
                if creation.build_row.is_some() {
                    record.hold_as_build_row();
                }
                tracing::info!(
                    box = %record.name(),
                    switch_addr = %record.switch_addr(),
                    bound = ?RESUME_ATTACH_BOUND,
                    "reloaded a persisted box's row; it awaits its box's first frame \
                     under the resume bound and is withdrawn once that bound passes \
                     unless its box attaches again or its creator resumes it"
                );
                true
            }
            Err(error) => {
                tracing::warn!(box = %creation.name, %error, "could not reload a persisted box's row");
                false
            }
        }
    }

    /// Takes every switch address `creation` holds — its box's and each of
    /// its task addresses — from the hand-out book, all or none: on the
    /// first one the book will not give, the ones taken go back, and that
    /// address is the error.
    fn take_creation_addrs(&self, creation: &Creation, now: Instant) -> Result<(), Ipv4Addr> {
        let mut book = self.switch_book();
        let addrs =
            std::iter::once(creation.switch_address).chain(creation.task_addresses.iter().copied());
        let mut taken = Vec::new();
        for addr in addrs {
            if !book.take(addr, now, creation.id()) {
                for addr in taken {
                    book.give_back(addr, now, false, creation.id());
                }
                return Err(addr);
            }
            taken.push(addr);
        }
        Ok(())
    }

    /// Returns every switch address `creation` holds to the hand-out book:
    /// its creator withdrew a dormant box. Quarantined, as a row that was
    /// attributed returns its address: a dormant creation's row stood once.
    fn give_back_creation_addrs(&self, creation: &Creation) {
        for addr in
            std::iter::once(creation.switch_address).chain(creation.task_addresses.iter().copied())
        {
            self.give_back_switch_addr(addr, true, creation.id());
        }
    }

    fn creations(&self) -> MutexGuard<'_, Creations> {
        self.creations
            .lock()
            .expect("the creations' lock is never held across a panic")
    }

    /// The zone rows of every dormant creation — its name under the zone,
    /// and the loopback address it was created with, unanswerable until its
    /// box resumes ([`Self::resume_client_box`]). The rows the table itself
    /// publishes ([`Self::zone_view`]) hold only what stands: a creation
    /// whose row was withdrawn is invisible to them, so a restarted
    /// answerer's book would not know its address is taken and could hand
    /// it to a new box — the address this fold keeps claimed.
    #[must_use]
    pub fn dormant_creation_rows(&self) -> Vec<(String, Ipv4Addr)> {
        self.creations()
            .all()
            .filter(|creation| !creation.standing)
            .map(|creation| (zone_name(&creation.name), creation.loopback_address))
            .collect()
    }

    /// Writes the creations to the persisted file, when this registry
    /// persists ([`Self::persisting_to`]). Called after every change to
    /// them, with no row lock held; the snapshot is taken inside the
    /// write's turn, so the last write to land holds the newest creations.
    fn persist(&self) {
        let Some(path) = &self.persisted_at else {
            return;
        };
        let _turn = self
            .persist_turn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let file = RegistryFile {
            version: REGISTRY_FILE_VERSION,
            boxes: self.creations().all().cloned().collect(),
        };
        // A crash between two writes must never leave a build row the
        // registry file holds without its kind: it would reload as a box.
        // So the build rows file first gains the new rows and keeps the ones
        // already written, the registry file follows, and only once that
        // write landed does the build rows file drop the rows it no longer
        // holds. A kind the registry file does not hold reloads nothing.
        let rows_path = path.with_file_name(BUILD_ROWS_FILE);
        let mut rows = BuildRowsFile {
            version: BUILD_ROWS_FILE_VERSION,
            build_rows: file
                .boxes
                .iter()
                .filter_map(|creation| {
                    creation.build_row.map(|kind| BuildRowEntry {
                        box_id: creation.box_id,
                        kind,
                    })
                })
                .collect(),
        };
        let held = rows.build_rows.len();
        let leaving: Vec<BuildRowEntry> = read_build_rows_quietly(&rows_path)
            .into_iter()
            .filter(|written| {
                rows.build_rows
                    .iter()
                    .all(|row| row.box_id != written.box_id)
            })
            .collect();
        rows.build_rows.extend(leaving);
        let write_rows = |rows: &BuildRowsFile| {
            let written = write_registry_file(&rows_path, rows);
            if let Err(error) = &written {
                tracing::warn!(
                    path = %rows_path.display(),
                    %error,
                    "could not persist the build rows"
                );
            }
            written.is_ok()
        };
        // Without the kinds on disk, a registry file that gained a build row
        // would reload it as a box. The registry file stays as it was.
        if !write_rows(&rows) {
            tracing::warn!(
                path = %path.display(),
                "did not persist the box registry, because the build rows could not be \
                 persisted; its rows since the last write will not survive this process"
            );
            return;
        }
        if let Err(error) = write_registry_file(path, &file) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not persist the box registry; its rows will not survive this process"
            );
            return;
        }
        if rows.build_rows.len() > held {
            rows.build_rows.truncate(held);
            // A failure leaves kinds the registry file no longer holds,
            // which reload nothing.
            write_rows(&rows);
        }
    }

    /// Writes the held box names to [`HELD_NAMES_FILE`] beside the
    /// persisted registry, when this registry persists
    /// ([`Self::persisting_to`]). Called after every change to them, with
    /// the held names' lock released; the snapshot is taken inside the
    /// write's turn, so the last write to land holds the newest holds. A
    /// write that fails is a warn line, and the holds stay in this
    /// process.
    fn persist_held_names(&self) {
        let Some(path) = &self.persisted_at else {
            return;
        };
        let path = path.with_file_name(HELD_NAMES_FILE);
        let _turn = self
            .persist_turn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let file = HeldNamesFile {
            version: HELD_NAMES_FILE_VERSION,
            held_names: self
                .held_names
                .read()
                .expect(
                    "the held names' lock is never held across a panic, so it cannot be poisoned",
                )
                .clone(),
        };
        if let Err(error) = write_registry_file(&path, &file) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not persist the held box names; they will not survive this process"
            );
        }
    }

    /// The boxes with no row this registry keeps until their destroy
    /// ([`Self::kept_boxes`]'s field), locked.
    fn kept_box_set(&self) -> MutexGuard<'_, BTreeMap<boxes::BoxId, Option<String>>> {
        self.kept_boxes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keeps the box `box_id`, minted for an in-VM create with no row
    /// (`MintBoxId`), until its destroy, with no name: a hold names it if it
    /// makes one (#3988). A box kept already keeps the name it has.
    pub fn keep_minted_box(&self, box_id: boxes::BoxId) {
        let added = match self.kept_box_set().entry(box_id) {
            std::collections::btree_map::Entry::Occupied(_) => false,
            std::collections::btree_map::Entry::Vacant(vacant) => {
                vacant.insert(None);
                true
            }
        };
        if added {
            let now = self.now();
            self.kept_since_set().insert(box_id, now);
            self.persist_kept_boxes();
        }
    }

    /// When each kept box was kept ([`Self::kept_since`]'s field), locked.
    fn kept_since_set(&self) -> MutexGuard<'_, BTreeMap<boxes::BoxId, Instant>> {
        self.kept_since
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Forgets each kept box that `guest`, the guest's whole box list, does
    /// not hold and that was kept at least [`KEPT_BOX_RECONCILE_GRACE`] ago:
    /// a create that failed after its mint, an unused mint, or a box the
    /// guest reaped on its own (#3988, #3989). A stopped box is still on the
    /// guest's list, so it stays. Answers how many it forgot.
    fn forget_kept_boxes_the_guest_lacks(
        &self,
        guest: &BTreeMap<boxes::SessionId, boxes::BoxState>,
    ) -> usize {
        let now = self.now();
        let gone: Vec<boxes::BoxId> = {
            let since = self.kept_since_set();
            self.kept_box_set()
                .keys()
                .filter(|box_id| !guest.contains_key(box_id))
                // A box with no stamp yet is one a keep or a reload is still
                // adding, so it is inside its grace.
                .filter(|box_id| {
                    since.get(box_id).is_some_and(|kept| {
                        now.saturating_duration_since(*kept) >= KEPT_BOX_RECONCILE_GRACE
                    })
                })
                .copied()
                .collect()
        };
        if gone.is_empty() {
            return 0;
        }
        {
            let mut kept = self.kept_box_set();
            let mut since = self.kept_since_set();
            for box_id in &gone {
                kept.remove(box_id);
                since.remove(box_id);
            }
        }
        for box_id in &gone {
            tracing::info!(
                session = %box_id,
                "forgot a kept box the guest does not list: its create failed, its id went \
                 unused, or the guest removed it"
            );
        }
        self.persist_kept_boxes();
        gone.len()
    }

    /// Writes the kept boxes to [`KEPT_BOXES_FILE`] beside the persisted
    /// registry, when this registry persists ([`Self::persisting_to`]).
    /// Call it with no lock on the kept boxes held; the snapshot is taken
    /// inside the write's turn, so the last write to land holds the newest
    /// boxes. A write that fails is a warn line, and the boxes stay in this
    /// process.
    fn persist_kept_boxes(&self) {
        let Some(path) = &self.persisted_at else {
            return;
        };
        let path = path.with_file_name(KEPT_BOXES_FILE);
        let _turn = self
            .persist_turn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let file = KeptBoxesFile {
            version: KEPT_BOXES_FILE_VERSION,
            boxes: self
                .kept_box_set()
                .iter()
                .map(|(box_id, name)| KeptBoxEntry {
                    box_id: *box_id,
                    name: name.clone(),
                })
                .collect(),
        };
        if let Err(error) = write_registry_file(&path, &file) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not persist the kept boxes; a stopped VM's listing may miss the boxes \
                 since the last write"
            );
        }
    }

    /// Writes the minted `host_ip` box ids and the credentialed ones to
    /// [`HOST_IP_IDS_FILE`]. Call it with no lock on the id set held.
    fn persist_host_ip_ids(&self) {
        let Some(path) = &self.persisted_at else {
            return;
        };
        let path = path.with_file_name(HOST_IP_IDS_FILE);
        let _turn = self
            .persist_turn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let file = {
            let ids = self.host_ip_id_set();
            HostIpIdsFile {
                version: HOST_IP_IDS_FILE_VERSION,
                ids: ids
                    .ids
                    .iter()
                    .copied()
                    .map(boxes::BoxId::from_bytes)
                    .collect(),
                credentialed: ids
                    .credentialed
                    .iter()
                    .copied()
                    .map(boxes::BoxId::from_bytes)
                    .collect(),
            }
        };
        if let Err(error) = write_registry_file(&path, &file) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not persist the host_ip box ids; they will not survive this process"
            );
        }
    }

    /// Writes every held `host_ip` box's declared policy and lane, resident
    /// or set aside, to [`HOST_IP_RULES_FILE`]. Call it with no lock on the
    /// resident set held.
    fn persist_host_ip_rules(&self) {
        let Some(path) = &self.persisted_at else {
            return;
        };
        let path = path.with_file_name(HOST_IP_RULES_FILE);
        let _turn = self
            .persist_turn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let file = {
            let resident = self
                .host_ip_boxes
                .read()
                .expect("the resident host_ip boxes' lock is never held across a panic");
            let mut held: BTreeMap<boxes::SessionId, &HostIpBoxRules> = BTreeMap::new();
            for (session, rules) in resident.dormant.iter().chain(resident.boxes.iter()) {
                held.insert(*session, rules);
            }
            HostIpRulesFile {
                version: HOST_IP_RULES_FILE_VERSION,
                boxes: held
                    .into_iter()
                    .map(|(session, rules)| HostIpRulesEntry {
                        session,
                        declared: rules.declared.clone(),
                        credentialed_upstream: rules.credentialed_upstream,
                    })
                    .collect(),
            }
        };
        if let Err(error) = write_registry_file(&path, &file) {
            // Fail closed: an earlier file can still list a box a client
            // retired since, and a restart must not reload it. With no file,
            // the next start reloads no rules.
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(remove) if remove.kind() == std::io::ErrorKind::NotFound => {}
                Err(remove) => tracing::error!(
                    path = %path.display(),
                    error = %remove,
                    "could not remove the stale host_ip box rules file"
                ),
            }
            tracing::error!(
                path = %path.display(),
                %error,
                "could not persist the host_ip box rules; the rules file is removed and the \
                 next start reloads no rules"
            );
        }
    }

    /// Marks `record`'s creation dormant, when the record is the
    /// creation's row: its row is gone, and its addresses stay reserved
    /// for it ([`Creation`]). Called
    /// under the row lock that removed the row. Returns whether a creation
    /// changed.
    fn creation_rowless(&self, record: &BoxRecord) -> bool {
        let mut creations = self.creations();
        match creations.get_mut(&canonical_box_name(&record.name())) {
            Some(creation) if creation.id() == record.box_id && creation.standing => {
                creation.standing = false;
                true
            }
            _ => false,
        }
    }

    /// The subnet this registry's rows are addressed on.
    #[must_use]
    pub fn subnet(&self) -> SwitchSubnet {
        self.subnet
    }

    /// The instant the hand-out book draws and returns at: the real clock,
    /// moved by [`Self::advance_clock`] and stopped by
    /// [`Self::freeze_clock`] in tests.
    fn now(&self) -> Instant {
        #[cfg(test)]
        {
            let skew = *self
                .clock_skew
                .lock()
                .expect("the test clock's lock is held only across a read or an add");
            let frozen_at = *self
                .clock_frozen_at
                .lock()
                .expect("the test clock's lock is held only across a read or a set");
            frozen_at
                .unwrap_or_else(Instant::now)
                .checked_add(skew)
                .expect("a test moves the clock by minutes, never past the clock's range")
        }
        #[cfg(not(test))]
        {
            Instant::now()
        }
    }

    /// Moves this registry's clock, and every clone's, `by` past the real
    /// one: the seam that drives the hand-out quarantine in tests.
    #[cfg(test)]
    pub(crate) fn advance_clock(&self, by: Duration) {
        let mut skew = self
            .clock_skew
            .lock()
            .expect("the test clock's lock is held only across a read or an add");
        *skew = skew.saturating_add(by);
    }

    /// Stops this registry's clock, and every clone's, at the real clock's
    /// instant now: from then on only [`Self::advance_clock`] moves it, so a
    /// test drives a grace's boundary without the real clock running past
    /// it.
    #[cfg(test)]
    pub(crate) fn freeze_clock(&self) {
        let mut frozen_at = self
            .clock_frozen_at
            .lock()
            .expect("the test clock's lock is held only across a read or a set");
        frozen_at.get_or_insert_with(Instant::now);
    }

    fn switch_book(&self) -> MutexGuard<'_, SwitchAddressBook> {
        self.switch_book
            .lock()
            .expect("the hand-out book's lock is never held across a panic")
    }

    /// Draws a switch address from the hand-out book ([`SwitchAddressBook`]):
    /// a returned address only once it is eligible and no row and no
    /// withdrawn box's revocation holds it.
    fn draw_switch_addr(&self) -> Result<Ipv4Addr, AllocationError> {
        let now = self.now();
        let mut book = self.switch_book();
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        book.draw(now, |addr| {
            rows.contains_key(&addr.octets())
                || self.revoking.first_held(&[addr.octets()]).is_some()
        })
        .map_err(AllocationError::SwitchExhausted)
    }

    /// Draws a task address from the hand-out book, as [`Self::draw_switch_addr`]
    /// draws a box's, but only while the book could still hand more than
    /// [`TASK_SLOT_FLOOR`] addresses: `None` once a task slot would eat into
    /// what new boxes need, or the book hands nothing.
    fn draw_task_addr(&self) -> Option<Ipv4Addr> {
        let now = self.now();
        let mut book = self.switch_book();
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let held = |addr: Ipv4Addr| {
            rows.contains_key(&addr.octets())
                || self.revoking.first_held(&[addr.octets()]).is_some()
        };
        if book.spare(now, held) <= TASK_SLOT_FLOOR {
            return None;
        }
        book.draw(now, held).ok()
    }

    /// Returns a removed row's switch address to the hand-out book:
    /// quarantined when the row was ever attributed
    /// ([`BoxRecord::was_attributed`]), at once when no frame of its box
    /// ever crossed the gate. Called after the row lock that removed it is
    /// dropped. An address the book did not draw is not returned.
    fn give_back_switch_addr(&self, addr: Ipv4Addr, quarantine: bool, returned_by: BoxId) {
        let now = self.now();
        self.switch_book()
            .give_back(addr, now, quarantine, returned_by);
    }

    /// How many hand-out addresses are out: drawn for a row that stands or
    /// a registration in flight.
    #[cfg(test)]
    pub(crate) fn live_switch_addrs(&self) -> usize {
        self.switch_book().out.len()
    }

    /// The returned hand-out addresses, oldest return first, each with
    /// whether it is eligible to be handed again now.
    #[cfg(test)]
    pub(crate) fn returned_switch_addrs(&self) -> Vec<(Ipv4Addr, bool)> {
        let now = self.now();
        self.switch_book()
            .free
            .iter()
            .map(|&(addr, eligible, _)| (Ipv4Addr::from(addr), now >= eligible))
            .collect()
    }

    /// Publishes one namespace: compiles the declaration into a row keyed by
    /// its switch address — the lease the shared verdict checks every
    /// frame's source against (NET-084) — and returns it. Registering an
    /// address that is already published replaces that row with the newest
    /// declaration, whatever it holds: the table compares no policy against
    /// the row it holds — a rule set's absent dimensions are allow-all, so
    /// there is not even a widest one to rank against — and a re-registration
    /// can widen a namespace's reach as readily as narrow it. Whether a
    /// re-declaration may widen is the registering side's contract to enforce
    /// (T66's client-driven path, which decides whether re-declaring a live
    /// namespace is even possible); what this table enforces is NET-138's
    /// boundary — only the host process holding this registry can publish at
    /// all, so nothing inside the VM can change a row behind the gate's back.
    ///
    /// A row that declared DNS hosts carries those names in the row itself
    /// ([`BoxRecord::allow_dns_hosts`]), beside the rules: the name-based
    /// admission is decided against them, on the host, by the gate's DNS
    /// admission table ([`crate::net::dns_pins`]).
    ///
    /// # Errors
    ///
    /// [`AllocationError::RevocationPending`] when the registration's switch
    /// address, or its per-box published loopback address, is still held by
    /// a withdrawn box's revocation ([`RowWithdrawal`], design §7.1). The
    /// check and the insert happen under one write of the row lock, and a
    /// withdrawal takes its hold under the same lock, so no row can land at
    /// an address between its withdrawal and the end of its revocation. A
    /// refused registration leaves nothing behind: no row and no attachment.
    ///
    /// # Panics
    ///
    /// Never: the row lock is only ever held across this map update, never
    /// across a panic.
    pub fn try_register(
        &self,
        registration: BoxRegistration,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        self.try_register_since(registration, None, None)
    }

    /// [`Self::try_register`], refused with
    /// [`AllocationError::WithdrawnWhileAllocating`] when `generation` is
    /// given and the box name's withdrawal generation is no longer it. The
    /// check runs under the row lock every withdrawal bumps the generation
    /// under, before anything is published. `creation`, for a client box,
    /// is kept — replacing any creation under the name — under the same
    /// write of the row lock that publishes the row, and persisted after.
    fn try_register_since(
        &self,
        registration: BoxRegistration,
        generation: Option<u64>,
        creation: Option<Creation>,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        // The name-based admission lives beside the frame rules, not in
        // them: whether a row's undeclared destinations are the DNS
        // admission table's to decide is the declaration's own fact, read
        // off the policy here and carried in the row for the gate's table
        // to pin from.
        let dns_hosts = registration
            .egress
            .as_ref()
            .and_then(|policy| policy.allow_dns_hosts.as_ref())
            .cloned()
            .unwrap_or_default();
        let resolves_names = !dns_hosts.is_empty();
        let deny_all = registration
            .egress
            .as_ref()
            .is_some_and(EgressPolicy::admits_nothing);
        // The box's own id (BEP-070): the one a client-driven registration
        // minted and checked ([`Self::register_client_box_at`]), or a fresh
        // UUIDv7 minted here for this creation — never a counter, never a
        // digest of the declaration below, never one a client presented.
        // Minted once, before anything else, so the row and the attachment
        // it issues hold the one identity this registration created the
        // box with.
        let box_id = registration
            .box_id
            .unwrap_or_else(crate::bep_attach::mint_box_id);
        // The row's derived allow-list: the declaration's `allow_subnets`
        // dimension in its own spelling. `None` reaches this row only from
        // the opt-out or the announced arm (`boxes::effective_egress`
        // resolves it to present and empty in force), and there it is
        // allow-all, the meaning the compiled rules give `None`.
        let egress_allow_list = registration
            .egress
            .as_ref()
            .and_then(|policy| policy.allow_subnets.clone())
            .unwrap_or_else(|| vec![ALLOW_ALL_SUBNET.to_string()]);
        // The dynamic-ingress grant (NET-045, NET-138): the stance and range
        // the host holds every runtime port report against, from the same
        // create inputs the session record holds. Absent is deny with no
        // range — the row a pre-grant client registers admits no runtime
        // port.
        let dynamic_ingress = registration.dynamic_ingress.unwrap_or(DynamicIngress::Deny);
        let dynamic_range = registration.dynamic_allowed_range;
        // The box's task rows (NET-138), compiled from the same declaration
        // the box's row is: its id, its egress — the lease each checks is
        // the task's own address — and nothing else. No ingress, no names,
        // no dynamic grant, no credentialed lane: a task run reaches out
        // under its box's egress and is reached by nothing.
        let task_rows: Vec<Arc<BoxRecord>> = registration
            .task_addrs
            .iter()
            .map(|&task_addr| {
                Arc::new(BoxRecord {
                    name: RwLock::new(Arc::from(registration.name.as_str())),
                    box_id,
                    switch_addr: task_addr,
                    loopback_addr: registration.loopback_addr,
                    admitted_ports: Vec::new(),
                    declared_names: Vec::new(),
                    egress: EgressRules::from_policy(
                        registration.egress.as_ref(),
                        self.subnet.dns_server().octets(),
                        task_addr.octets(),
                    ),
                    resolves_names,
                    dns_hosts: dns_hosts.clone(),
                    deny_all,
                    credentialed_upstream: false,
                    dynamic_ingress: DynamicIngress::Deny,
                    dynamic_range: None,
                    runtime_ports: Mutex::new(RowRuntime::default()),
                    egress_allow_list: egress_allow_list.clone(),
                    attributed: AtomicBool::new(false),
                    generation: record_generation(),
                    liveness: Mutex::new(RowLiveness::default()),
                    task_row_of: Some(registration.switch_addr),
                    task_addrs: Vec::new(),
                })
            })
            .collect();
        let record = Arc::new(BoxRecord {
            name: RwLock::new(Arc::from(registration.name)),
            box_id,
            // The lease the compiled rules check is the row's own switch
            // address: the one source its frames may carry. The resolver the
            // carve-out is keyed to is the switch this registry was built for
            // — the resolver Minimal owns for every box on it.
            egress: EgressRules::from_policy(
                registration.egress.as_ref(),
                self.subnet.dns_server().octets(),
                registration.switch_addr.octets(),
            ),
            resolves_names,
            dns_hosts,
            deny_all,
            // NET-134: the lane is the one egress dimension that compiles
            // to nothing in the frame rules — a declaration, not a rule —
            // so it travels in the row itself, reduced to the fact the
            // gate reads beside those rules.
            credentialed_upstream: registration.credentialed_upstream.is_some(),
            dynamic_ingress,
            dynamic_range,
            // A row starts with no runtime-admitted ports: the box's
            // runtime publications are reported one by one, inside the
            // grant, and a re-registration at the same address starts the
            // set empty again — the newest declaration never inherits the
            // box it replaced's runtime facts.
            runtime_ports: Mutex::new(RowRuntime::default()),
            egress_allow_list,
            attributed: AtomicBool::new(false),
            generation: record_generation(),
            // Awaiting its box's first frame: no grace runs until a relay
            // that carried the row has ended, or the row was reloaded
            // rather than registered ([`Self::persisting_to`]).
            liveness: Mutex::new(RowLiveness::default()),
            switch_addr: registration.switch_addr,
            loopback_addr: registration.loopback_addr,
            admitted_ports: registration.admitted_ports,
            declared_names: registration.declared_names,
            task_row_of: None,
            task_addrs: registration.task_addrs,
        });
        // NET-133: the box's proxy attachment is issued from the row's own
        // host facts — the name, both addresses, and the box's own id
        // minted above — and issued **before** the row is visible, so the
        // proxy holds the box ahead of its first connection: the box-egress
        // pool's listeners are partitioned by rows, a delivered connection
        // can only exist once the row made the box a share, and the share
        // comes a pool turn after the row. The guest node's own namespace
        // is not a box: its row buys no share in the pool (the same one
        // address `RegisteredBoxes` excludes) and no attachment either —
        // the plan keeps that address outside the run every client box is
        // handed from, so excluding it names exactly the node row.
        //
        // Both happen under the row lock, after the revocation check: a
        // withdrawal takes its hold under the same lock, so an address is
        // either still a live row's or held until its revocation ends.
        #[expect(
            clippy::unwrap_in_result,
            reason = "the expect is the lock's poison guard, not this function's error \
                      handling: the row lock is never held across a panic, so it cannot be \
                      poisoned"
        )]
        let mut rows = self
            .rows
            .write()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let held_against = std::iter::once(&record)
            .chain(&task_rows)
            .flat_map(|row| row.revocation_addrs())
            .collect::<Vec<_>>();
        if let Some(held) = self.revoking.first_held(&held_against) {
            drop(rows);
            let addr = Ipv4Addr::from(held);
            tracing::warn!(
                box = %record.name(),
                %addr,
                "refused a box registration at an address a withdrawn box's revocation still holds"
            );
            return Err(AllocationError::RevocationPending { addr });
        }
        if generation.is_some_and(|read| read != self.withdrawal_generation(&record.name())) {
            drop(rows);
            return Err(AllocationError::WithdrawnWhileAllocating);
        }
        // Inside the row lock, so the rows and the network kernel's
        // configuration change in the one section. An address the registry
        // holds is restated there; a free one is registered, and one the
        // kernel cannot hold is refused before anything changes.
        let held: Vec<bool> = std::iter::once(&record)
            .chain(&task_rows)
            .map(|row| rows.contains_key(&row.switch_addr.octets()))
            .collect();
        let refused = {
            let kernel = self
                .kernel
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::iter::once(&record)
                .chain(&task_rows)
                .zip(&held)
                .find(|(row, taken)| !**taken && !kernel.may_hold(row.switch_addr))
                .map(|(row, _)| row.switch_addr)
        };
        if let Some(addr) = refused {
            drop(rows);
            tracing::warn!(
                box = %record.name(),
                %addr,
                "refused a box registration at an address the network kernel cannot hold"
            );
            return Err(AllocationError::KernelRefusedAddress { addr });
        }
        // The same for the box's tables: a declaration whose DNS table the
        // kernel cannot make is refused before anything changes.
        let names = crate::net::kernel_config::dns_names(registration.egress.as_ref()).len();
        let most = crate::net::kernel_config::most_declared_names();
        if names > most {
            drop(rows);
            tracing::warn!(
                box = %record.name(),
                names,
                most,
                "refused a box registration declaring more DNS hosts than the network kernel's \
                 tables hold room for"
            );
            return Err(AllocationError::KernelRefusedNames { names, most });
        }
        if let Some(attachments) = &self.attachments
            && record.switch_addr != self.subnet.daemon_ip()
        {
            attachments.issue(
                &record.name(),
                record.box_id(),
                record.switch_addr,
                record.loopback_addr,
                record.declares_credentialed_upstream(),
            );
        }
        rows.insert(record.switch_addr.octets(), Arc::clone(&record));
        for task in &task_rows {
            rows.insert(task.switch_addr.octets(), Arc::clone(task));
        }
        let mut kernel = self.kernel_config();
        self.keep_kernel_rows(
            &mut kernel,
            &rows,
            &record,
            &task_rows,
            registration.egress.as_ref(),
            &held,
        );
        drop(kernel);
        // Under the write that published the rows: a relay that reads the
        // new epoch finds them ([`BoxTable::carry`]).
        self.row_epoch.fetch_add(1, Ordering::Release);
        let created = creation.is_some();
        // BOX-004: a registration under a dormant creation's name takes the
        // name over. The creation it replaces is superseded, not ended: it
        // keeps its addresses and its id, so its creator can resume it by
        // that id once no live row holds the name. A superseded creation
        // that resumes is the name's own again.
        let replaced = creation.and_then(|creation| {
            let id = creation.id();
            let mut creations = self.creations();
            creations.superseded.retain(|kept| kept.id() != id);
            let old = creations
                .insert(canonical_box_name(&creation.name), creation)
                .filter(|old| old.id() != id && !old.standing)?;
            let replaced = (old.name.clone(), old.id());
            creations.superseded.push(old);
            Some(replaced)
        });
        drop(rows);
        if let Some((name, old_id)) = &replaced {
            tracing::info!(
                box = %name,
                replaced = %crate::bep_attach::BoxIdText(old_id),
                by = %crate::bep_attach::BoxIdText(&record.box_id()),
                "a new box took over a stopped box's name; the stopped box keeps its creation \
                 and its addresses, and resumes by its box id once no running box holds the name"
            );
        }
        if created {
            self.persist();
        }
        // The newest declaration is a namespace that is running: whatever
        // stopped mark the address carried is stale now, and the change is
        // a ping every subscriber re-derives from.
        self.stopped
            .write()
            .expect("the stopped set's lock is never held across a panic, so it cannot be poisoned")
            .remove(&record.switch_addr.octets());
        self.ping();
        Ok(record)
    }

    /// The network kernel's configuration, for a write section to change.
    /// Taken inside the row lock or the resident set's lock, never with
    /// either taken after it. Write sections take it even when it is
    /// poisoned: they decide nothing, and keep the configuration following
    /// the registry; a frame is never decided under a poisoned lock.
    fn kernel_config(&self) -> std::sync::RwLockWriteGuard<'_, KernelConfig> {
        self.kernel
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Follows the insert of `record` and its `task_rows` in the network
    /// kernel's configuration, under the row lock that inserted them: each
    /// address the registry held before the insert (`held`, the box's first)
    /// is restated, each other one registered, every row with `policy`. The
    /// node's row also gives the alias the hostname proxy's ports. A change
    /// the configuration cannot follow rebuilds it from `rows`.
    fn keep_kernel_rows(
        &self,
        kernel: &mut KernelConfig,
        rows: &Rows,
        record: &BoxRecord,
        task_rows: &[Arc<BoxRecord>],
        policy: Option<&EgressPolicy>,
        held: &[bool],
    ) {
        let name = record.name();
        // Said once for each policy a box's address takes: at its
        // registration, and again only when a re-registration changes it.
        if kernel.row_policy(record.switch_addr).as_ref() != Some(&policy.cloned()) {
            warn_unenforced_subnets(policy, Some(&name), None, record.credentialed_upstream);
        }
        for row in std::iter::once(record).chain(task_rows.iter().map(Arc::as_ref)) {
            kernel.note_policy(row.switch_addr, policy);
        }
        let own = RowFacts {
            name: &name,
            policy,
            laned: record.credentialed_upstream,
            task_row: false,
            generation: record.generation,
        };
        let task = RowFacts {
            laned: false,
            task_row: true,
            ..own
        };
        let mut kept = Ok(());
        for (row, &occupied) in std::iter::once(record)
            .chain(task_rows.iter().map(Arc::as_ref))
            .zip(held)
        {
            let shape = if row.is_task_row() { task } else { own };
            let facts = RowFacts {
                generation: row.generation,
                ..shape
            };
            kept = kernel.keep_row(row.switch_addr, &facts, occupied);
            if kept.is_err() {
                break;
            }
        }
        if record.switch_addr == self.subnet.daemon_ip() {
            kernel.set_hostname_proxy(record.admitted_ports());
        }
        if let Err(cause) = kept {
            rebuild_kernel(kernel, rows, cause);
        }
    }

    /// Removes the task rows filed with `record` ([`BoxRecord::task_row_of`])
    /// from `rows`, under the write of the row lock that removed `record`,
    /// and takes each one's revocation hold under the same lock: a task row
    /// is withdrawn with its box, on every path that removes the box
    /// (NET-138). A row at a task address that is not this box's task row
    /// is left alone. Hand the result to [`Self::retire_task_rows`] once
    /// the lock is dropped. Every row removed here leaves the network
    /// kernel's configuration too; the first change it cannot follow is
    /// left in `diverged`, for the caller to rebuild by.
    fn remove_task_rows(
        &self,
        rows: &mut Rows,
        kernel: &mut KernelConfig,
        diverged: &mut Option<Diverged>,
        record: &BoxRecord,
    ) -> Vec<(Arc<BoxRecord>, Option<RowWithdrawal>)> {
        let mut removed = Vec::new();
        for addr in &record.task_addrs {
            let ours = rows.get(&addr.octets()).is_some_and(|task| {
                task.task_row_of == Some(record.switch_addr) && task.box_id == record.box_id
            });
            let taken = rows.remove(&addr.octets());
            if taken.is_some() {
                drop_kernel_row(kernel, *addr, diverged);
            }
            if let Some(task) = taken.filter(|_| ours) {
                let withdrawal = self.begin_revocation(&task);
                removed.push((task, withdrawal));
            }
        }
        removed
    }

    /// Retires the task rows [`Self::remove_task_rows`] removed, as the
    /// box's own row is retired, and returns each one's switch address to
    /// the hand-out book when `give_back` says to — not for a box whose
    /// creation keeps them reserved. Called after the row lock is dropped.
    fn retire_task_rows(
        &self,
        task_rows: Vec<(Arc<BoxRecord>, Option<RowWithdrawal>)>,
        give_back: bool,
    ) {
        for (task, withdrawal) in task_rows {
            let (addr, attributed, box_id) = (task.switch_addr, task.was_attributed(), task.box_id);
            self.retired(&Some(task), withdrawal);
            if give_back {
                self.give_back_switch_addr(addr, attributed, box_id);
            }
        }
    }

    /// [`Self::try_register`] for a test that never registers at a held
    /// address.
    #[cfg(test)]
    pub fn register(&self, registration: BoxRegistration) -> Arc<BoxRecord> {
        self.try_register(registration)
            .expect("a test registration never lands at an address a revocation holds")
    }

    /// Waits up to `bound` for a withdrawn box's revocation to release
    /// `addrs` ([`RowWithdrawal`]). Returns the first address still held at
    /// the bound, or `None` once none is.
    fn wait_for_revocations(&self, addrs: &[[u8; 4]], bound: Duration) -> Option<Ipv4Addr> {
        self.revoking
            .wait_released(addrs, bound)
            .map(Ipv4Addr::from)
    }

    /// Withdraws the row published for `switch_addr`, returning it when one
    /// was held. From here on the gate holds no namespace at that address, and
    /// no rules are decided by it: withdrawing is how the host retires a
    /// namespace's declaration, never a way to leave its address attributed.
    ///
    /// What the address's frames do next is unconditional
    /// ([`crate::net::egress_gate`]): an address inside the plan's lease block
    /// is an unregistered source the gate drops (NET-085), so a withdrawal
    /// inside that block ends the address's reach at once, and outside it the
    /// frames were already an unknown source's refusal (NET-081's failure
    /// case). The row is gone either way, and a re-registration starts from
    /// the newest declaration.
    pub fn withdraw(&self, switch_addr: Ipv4Addr) -> Option<Arc<BoxRecord>> {
        // The box's end is observed here, so the withdrawal's own line
        // measures itself against this instant (NET-133's bound).
        self.withdraw_where(switch_addr, |_, _| Some(Instant::now()))
    }

    /// Withdraws the row at `switch_addr` when `ended_at` says its box
    /// ended — the instant it ended — deciding under the write of the row
    /// lock the row leaves under, so nothing that changes the row's
    /// liveness lands between the decision and the removal. The proxy
    /// attachment is retired inside the same critical section, as the
    /// creator's withdrawal retires it ([`Self::withdraw_client_box`]);
    /// the row's creation, when it is a client box's, goes dormant
    /// ([`Creation`]) and is persisted; and the switch address returns to
    /// the hand-out book, quarantined when the row was ever attributed.
    ///
    /// It sends the proxy no revocation (BEP-043). A live client row always
    /// has its standing creation, because a registration under a held name
    /// is refused. So a row this removes goes dormant, and its creator can
    /// resume it under the same box id, which a revocation refuses for good
    /// (BEP-071). Only the creator's destroy of a live box revokes it
    /// ([`Self::withdraw_client_box`]).
    fn withdraw_where(
        &self,
        switch_addr: Ipv4Addr,
        ended_at: impl FnOnce(&Rows, &BoxRecord) -> Option<Instant>,
    ) -> Option<Arc<BoxRecord>> {
        let mut rows = self
            .rows
            .write()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let box_ended = ended_at(&rows, rows.get(&switch_addr.octets())?)?;
        self.retire_proxy_attachment(switch_addr, box_ended);
        let removed = rows.remove(&switch_addr.octets());
        let mut rowless = false;
        let mut box_row = None;
        if let Some(record) = removed.as_deref().filter(|record| !record.is_task_row()) {
            self.bump_withdrawal_generation(&record.name());
            rowless = self.creation_rowless(record);
            box_row = Some(record);
        }
        // The kernel's lock is the innermost: taken after the row lock's
        // other inner locks are released.
        let mut kernel = self.kernel_config();
        let mut diverged = None;
        if removed.is_some() {
            drop_kernel_row(&mut kernel, switch_addr, &mut diverged);
        }
        let task_rows = box_row
            .map(|record| self.remove_task_rows(&mut rows, &mut kernel, &mut diverged, record))
            .unwrap_or_default();
        if let Some(cause) = diverged {
            rebuild_kernel(&mut kernel, &rows, cause);
        }
        drop(kernel);
        // The hold is taken under the same lock the row leaves under, so no
        // registration can land at the address in between.
        let withdrawal = removed
            .as_deref()
            .and_then(|record| self.begin_revocation(record));
        drop(rows);
        self.retired(&removed, withdrawal);
        // A dormant creation keeps its switch and task addresses reserved
        // ([`Creation`]): only a row no creation is kept for returns them.
        self.retire_task_rows(task_rows, !rowless);
        if let Some(record) = removed.as_ref().filter(|_| !rowless) {
            self.give_back_switch_addr(record.switch_addr, record.was_attributed(), record.box_id);
        }
        if rowless {
            self.persist();
        }
        // The node's own row ended, by any path that removes it: its
        // mirrored binds end with it (NET-138's node end).
        if removed
            .as_deref()
            .is_some_and(|record| &*record.name() == NODE_NAMESPACE && !record.is_task_row())
        {
            self.node_mirror.end_node();
        }
        removed
    }

    /// Retires the proxy attachment issued for `switch_addr`, when this
    /// registry feeds a table and one is held: the host-side half of the
    /// requirement's "the attachment is the box's row, withdrawn with it"
    /// (NET-133). Retired **before** the row it goes with, so a delivery
    /// racing the box's end finds no attachment and is refused rather than
    /// attributed to a namespace the table no longer holds.
    ///
    /// `box_ended` is the instant this process observed the box's end —
    /// the drainer's arrival of the relay's report, or the creator's
    /// withdrawal request reaching the control socket — and the one line
    /// the withdrawal logs measures itself against, so a tail can see a
    /// withdrawal that did not keep the requirement's bound.
    fn retire_proxy_attachment(&self, switch_addr: Ipv4Addr, box_ended: Instant) {
        if let Some(attachments) = &self.attachments {
            attachments.withdraw(switch_addr, box_ended);
        }
    }

    /// Registers a client box: allocates its switch address from the plan's
    /// lease run and its published loopback address from the slice this
    /// subnet's switch serves at, then fills the row from `spec` — the same
    /// compile [`Self::try_register`] does, addressed at the allocation — and
    /// returns the row, whose addresses are the ones to hand back over the
    /// control socket.
    ///
    /// The switch address comes from the hand-out book
    /// ([`SwitchAddressBook`]), shared by every clone of this registry, so
    /// no address is ever out to two rows at once. The book draws only from
    /// the hand-out run — the plan run's upper half, above the daemon's
    /// self-allocation reserve (`hand_out_run`) — so the two allocators
    /// cannot meet. The run is finite, and exhausting it is the
    /// [`AllocationError::SwitchExhausted`] the control socket hands back as
    /// the registration's failure, naming the live, quarantined and total
    /// counts.
    ///
    /// Every path that removes a row returns its switch address — the
    /// drainer's [`Self::withdraw`], the creator's
    /// [`Self::withdraw_client_box`], and a refusal after the draw — and a
    /// returned address is handed again only after its quarantine and once
    /// nothing holds it. A withdrawn address's host-side state — the gate's
    /// reply flows and DNS pins, the BEP leg's neighbour entry — is keyed
    /// by it, and the quarantine outlasts every one of those timers
    /// ([`SWITCH_REUSE_QUARANTINE`]), so a re-handed address starts clean.
    /// A row never attributed keyed nothing, and its address comes back at
    /// once.
    ///
    /// While a row this registration filled stands, the box's frames are
    /// decided by its rules; a box with **no** row — one whose registration
    /// never reached the daemon, or whose row was withdrawn — is an
    /// unregistered source the gate drops unconditionally (NET-085), so no
    /// egress default phase changes it, and this registration makes none.
    ///
    /// The published loopback address is not this registry's to pick:
    /// allocation is host-global (design §7.1), so `loopback_addr` comes from
    /// the machine's answerer — the installed service, or the interim when
    /// this daemon hosts it — which hands each node's boxes distinct
    /// addresses from the reserved range. Co-resident nodes never
    /// self-assign.
    ///
    /// The box's id is always minted here, for this creation
    /// ([`crate::bep_attach::mint_box_id`]): a spec carries none, so no
    /// client can present an id, and a re-registration under the same
    /// name and addresses is a new box with a new id. Ids are never reused.
    /// A mint that collides with an id a live row, a kept creation, an
    /// attachment or a revocation record the proxy retains already holds
    /// is refused ([`AllocationError::CollidingBoxId`], BEP-070) —
    /// never re-minted — before any address is spent, and said as one warn
    /// line naming the id. A name that folds to one a live row already
    /// holds is refused the same way ([`AllocationError::NameAlreadyHeld`]):
    /// the answerer keys a published address by the name's canonical form,
    /// so two rows under folded-equal names would share one address.
    pub fn register_client_box_at(
        &self,
        spec: ClientBoxSpec,
        loopback_addr: Ipv4Addr,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        self.register_client_box_as(
            spec,
            loopback_addr,
            0,
            crate::bep_attach::mint_box_id(),
            None,
        )
    }

    /// [`Self::register_client_box_at`] for a registration that read its
    /// name's withdrawal generation as `generation`
    /// ([`Self::begin_registration`]) before the answerer allocated
    /// `loopback_addr`. When a withdrawal under the name
    /// landed since, the registration is refused with
    /// [`AllocationError::WithdrawnWhileAllocating`]: no row, no attachment,
    /// and the caller hands the address back to the answerer unless
    /// something else owns it ([`Self::release_unless_owned`]).
    ///
    /// Up to `task_slots` task addresses are filed with the box (NET-138) —
    /// at most [`minimald_rpc::TASK_SLOTS_PER_BOX`], whatever the client
    /// asked for — each drawn from the same hand-out book as the box's own
    /// and published as a task row of it ([`BoxRecord::task_row_of`]). They
    /// are best-effort: the draw stops while the book is at
    /// [`TASK_SLOT_FLOOR`], and the box registers with however many it got,
    /// which the row's [`BoxRecord::task_addrs`] says.
    ///
    /// `build_row` names the kind of build row the registration is, if it is
    /// one ([`BuildRow`]): its creation records the kind, and no detach grace
    /// ends its row.
    pub fn register_client_box_since(
        &self,
        spec: ClientBoxSpec,
        loopback_addr: Ipv4Addr,
        task_slots: u8,
        generation: u64,
        build_row: Option<BuildRow>,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        self.register_client_box_of_kind(
            spec,
            loopback_addr,
            task_slots,
            crate::bep_attach::mint_box_id(),
            Some(generation),
            build_row,
        )
    }

    /// Mints the box id of a `host_ip` box (BEP-082): the box leaves the VM
    /// from the node's own address, so it gets no switch address and no row
    /// in the address table. The id is recorded in [`Self::host_ip_ids`].
    /// The id takes the collision check an own-address box's id takes
    /// ([`Self::holds_box_id`]): live rows, kept creations, attachments and
    /// the proxy's revocation records. A colliding mint is refused, never
    /// re-minted.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::holds_box_id`], and
    /// [`AllocationError::CollidingBoxId`] when a record holds the id, and
    /// [`AllocationError::NameAlreadyHeld`] when a live `host_ip`
    /// registration holds the name. A registration whose box is not
    /// admitted ([`Self::admit_host_ip_box_with_lane`]) is live for
    /// [`HOST_IP_UNADMITTED_NAME_BOUND`] from its register.
    pub fn register_host_ip_box(&self, name: &str) -> Result<BoxId, AllocationError> {
        self.register_host_ip_box_as(name, crate::bep_attach::mint_box_id())
    }

    /// [`Self::register_host_ip_box`] with the freshly minted `id`, split
    /// out so a test can drive a colliding mint.
    fn register_host_ip_box_as(&self, name: &str, id: BoxId) -> Result<BoxId, AllocationError> {
        if let Some(holder) = self.holds_box_id(id)? {
            tracing::warn!(
                box = %name,
                box_id = %crate::bep_attach::BoxIdText(&id),
                held_by = holder.as_str(),
                "refused a host_ip box registration whose id is already held: the check \
                 reads live rows, kept creations, attachments and the proxy's revocation \
                 records"
            );
            return Err(AllocationError::CollidingBoxId { id });
        }
        let now = self.now();
        // The resident set's read lock is taken before the ids' lock, and
        // held across the check, so an admission cannot land between the
        // check and the replace. No path takes the two the other way round.
        let resident = self
            .host_ip_boxes
            .read()
            .expect("the resident host_ip boxes' lock is never held across a panic");
        let mut ids = self.host_ip_id_set();
        // BOX-163 parity: a live registration keeps its name until its box
        // retires or its creator withdraws it. A second registration under
        // the name is refused as an own-address row's is, and it never
        // takes the name from the first. The check and the insert run under
        // one lock, so two registrations cannot both take the name.
        let asked = canonical_box_name(name);
        if let Some((held, named)) = ids
            .by_name
            .iter()
            .find(|(named, _)| canonical_box_name(named) == asked)
            .map(|(held, named)| (held.clone(), *named))
        {
            // A registration holds no connection, so a creator that died
            // before its box was admitted leaves nothing to withdraw the
            // name. Once no box is admitted under the id and the bound has
            // passed, the name is free for a new creation.
            let session = boxes::SessionId::from_bytes(named.id);
            let admitted = resident.boxes.contains_key(&session);
            let stale = !admitted
                && now.saturating_duration_since(named.since) >= HOST_IP_UNADMITTED_NAME_BOUND;
            if !stale {
                tracing::warn!(
                    asked = %name,
                    held = %held,
                    admitted,
                    "refused a host_ip box registration whose name a live registration already holds"
                );
                return Err(AllocationError::NameAlreadyHeld { held });
            }
            ids.by_name.remove(&held);
            tracing::info!(
                asked = %name,
                held = %held,
                stale_box_id = %crate::bep_attach::BoxIdText(&named.id),
                bound = ?HOST_IP_UNADMITTED_NAME_BOUND,
                "withdrew a host_ip registration name no box was admitted under within the bound"
            );
        }
        drop(resident);
        ids.ids.insert(id);
        ids.by_name
            .insert(name.to_owned(), HostIpName { id, since: now });
        drop(ids);
        self.persist_host_ip_ids();
        Ok(id)
    }

    /// The minted `host_ip` box ids and the registration names that still
    /// answer them ([`Self::host_ip_ids`]).
    fn host_ip_id_set(&self) -> MutexGuard<'_, HostIpIds> {
        self.host_ip_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `id` is a `host_ip` box id this registry minted
    /// ([`Self::register_host_ip_box`]).
    #[must_use]
    pub fn holds_host_ip_id(&self, id: BoxId) -> bool {
        self.host_ip_id_set().ids.contains(&id)
    }

    /// Whether a live `host_ip` registration name still answers `id`
    /// ([`Self::host_ip_id_for`]): the box has not retired, and its creator
    /// did not withdraw the name.
    #[must_use]
    pub fn host_ip_id_is_named(&self, id: BoxId) -> bool {
        self.host_ip_id_set()
            .by_name
            .values()
            .any(|named| named.id == id)
    }

    /// The id the live `host_ip` registration under `name` minted
    /// ([`Self::register_host_ip_box`], BEP-082), so the box's record takes
    /// the id its grants are sealed under. `None` when no live `host_ip`
    /// registration uses the name: a `host_ip` box with no credentialed
    /// upstream registers nothing, and a retired box's name is withdrawn
    /// ([`Self::retire_host_ip_box`]).
    #[must_use]
    pub fn host_ip_id_for(&self, name: &str) -> Option<BoxId> {
        self.host_ip_id_set()
            .by_name
            .get(name)
            .map(|named| named.id)
    }

    /// Withdraws the `host_ip` registration name `name` while it still
    /// answers `id`: the creator's activation failed after it registered,
    /// so no box will retire under the name ([`Self::retire_host_ip_box`]),
    /// or the box was renamed and keeps its id under its new name. The
    /// withdraw retires nothing and revokes nothing.
    /// A name a later registration took answers another id and stays. The
    /// id stays for the collision check (BEP-082). Returns whether the name
    /// was withdrawn.
    pub fn withdraw_host_ip_name(&self, name: &str, id: BoxId) -> bool {
        let mut ids = self.host_ip_id_set();
        if ids.by_name.get(name).map(|named| named.id) != Some(id) {
            return false;
        }
        ids.by_name.remove(name);
        true
    }

    /// Withdraws the `host_ip` registration name `name` while it still
    /// answers `id` and no box is admitted under `id`: the registration's
    /// lease closed before its commit, so the creator's activation ended.
    /// The name of an admitted box stays, because that box is live and its
    /// retire withdraws the name ([`Self::retire_host_ip_box`]). The id
    /// stays for the collision check (BEP-082).
    pub fn withdraw_unadmitted_host_ip_name(&self, name: &str, id: BoxId) -> LeaseNameWithdrawal {
        // The resident set's read lock is taken before the ids' lock, as
        // the registration takes them, so an admission cannot land between
        // the check and the remove.
        let resident = self
            .host_ip_boxes
            .read()
            .expect("the resident host_ip boxes' lock is never held across a panic");
        let mut ids = self.host_ip_id_set();
        if ids.by_name.get(name).map(|named| named.id) != Some(id) {
            return LeaseNameWithdrawal::NotNamed;
        }
        if resident
            .boxes
            .contains_key(&boxes::SessionId::from_bytes(id))
        {
            return LeaseNameWithdrawal::Admitted;
        }
        ids.by_name.remove(name);
        LeaseNameWithdrawal::Withdrawn
    }

    /// [`Self::register_client_box_at`] with the freshly minted `id` it
    /// creates the box as: the one door the collision checks guard, split
    /// out so a test can drive a colliding mint.
    fn register_client_box_as(
        &self,
        spec: ClientBoxSpec,
        loopback_addr: Ipv4Addr,
        task_slots: u8,
        id: BoxId,
        generation: Option<u64>,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        self.register_client_box_of_kind(spec, loopback_addr, task_slots, id, generation, None)
    }

    /// [`Self::register_client_box_as`] for a registration that is a build
    /// row of the kind `build_row`, when it is one ([`BuildRow`]).
    fn register_client_box_of_kind(
        &self,
        spec: ClientBoxSpec,
        loopback_addr: Ipv4Addr,
        task_slots: u8,
        id: BoxId,
        generation: Option<u64>,
        build_row: Option<BuildRow>,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        // One id names one box (BEP-070): the check runs before any
        // address is spent, so a refused registration leaves nothing
        // behind — no row, no share, no attachment, no spent address.
        // A colliding mint is refused, never re-minted: a collision means
        // the mint is broken, and a second draw would hide it.
        if let Some(holder) = self.holds_box_id(id)? {
            let (record, audit) = match &holder {
                IdHolder::AuditedRevocation { record, audit } => {
                    (record.as_str(), audit.display().to_string())
                }
                _ => ("", String::new()),
            };
            tracing::warn!(
                box_id = %crate::bep_attach::BoxIdText(&id),
                held_by = holder.as_str(),
                record,
                audit,
                "refused a box registration whose id is already held: the check reads live \
                 rows, kept creations, attachments and the proxy's revocation records"
            );
            return Err(AllocationError::CollidingBoxId { id });
        }
        if self.loopback_slice.is_none() {
            return Err(AllocationError::UnplannedSubnet(self.subnet));
        }
        // A withdrawal that landed while the address was being allocated
        // refuses the registration before anything is waited on or spent;
        // the check under the row lock in `try_register_since` is the one
        // that decides.
        if generation.is_some_and(|read| read != self.withdrawal_generation(&spec.name)) {
            return Err(AllocationError::WithdrawnWhileAllocating);
        }
        // The answerer keys a published address by the name's canonical
        // form, so a registration whose name folds to a live row's would
        // share that row's address: one box, one address, one row. The
        // check runs after the withdrawal-generation one — a registration
        // raced by a withdrawal answers as withdrawn while allocating —
        // and before any address is spent. The collision is decided in
        // the answerer's fold, and the refusal reports the held row's own
        // spelling, so the asking client learns which box holds the name.
        if let Some(held) = self.held_name_for(&spec.name) {
            tracing::warn!(
                asked = %spec.name,
                held = %held,
                "refused a box registration whose name a live row already holds"
            );
            return Err(AllocationError::NameAlreadyHeld { held });
        }
        // A withdrawn box's revocation may still hold the published address
        // the answerer handed back: the answerer releases a box's address at
        // its withdrawal, and the next box can draw it at once. The wait is
        // bounded, and normally the revocation is long done. It runs before a
        // switch address is drawn, so a registration refused here holds none.
        // The book never draws an address a row or a revocation holds, and
        // `try_register` still checks both.
        if let Some(addr) = self.wait_for_revocations(&[loopback_addr.octets()], REVOCATION_WAIT) {
            tracing::warn!(
                box = %spec.name,
                %addr,
                wait = ?REVOCATION_WAIT,
                "a withdrawn box's revocation still holds an address this registration needs"
            );
            return Err(AllocationError::RevocationPending { addr });
        }
        let switch_addr = self.draw_switch_addr()?;
        // The task addresses come from the same book, after the box's own,
        // best-effort: as many as the book can spare above the floor it
        // keeps for new boxes ([`TASK_SLOT_FLOOR`]), zero included. A box
        // is refused only when its own address cannot be drawn.
        let task_addrs: Vec<Ipv4Addr> = (0..task_slots.min(minimald_rpc::TASK_SLOTS_PER_BOX))
            .map_while(|_| self.draw_task_addr())
            .collect();
        if task_addrs.len() < usize::from(task_slots.min(minimald_rpc::TASK_SLOTS_PER_BOX)) {
            tracing::warn!(
                box = %spec.name,
                asked = task_slots,
                filed = task_addrs.len(),
                floor = TASK_SLOT_FLOOR,
                "the hand-out run is nearly full; the box registers with fewer task addresses \
                 than it asked for"
            );
        }
        let creation = Creation {
            build_row,
            ..Creation::new(&spec, switch_addr, loopback_addr, task_addrs.clone(), id)
        };
        // A requester row's admit is counted before its creation is visible,
        // so a reconcile that sees the creation also sees it newer than any
        // list read before it ([`Self::requester_rows_without_a_box`]).
        let requester_key =
            (build_row == Some(BuildRow::Requester)).then(|| canonical_box_name(&spec.name));
        if let Some(key) = &requester_key {
            let mut resident = self
                .host_ip_boxes
                .write()
                .expect("the resident host_ip boxes' lock is never held across a panic");
            resident.admits += 1;
            let admit = resident.admits;
            resident.requester_rows_at.insert(key.clone(), admit);
        }
        let registration =
            self.client_registration(spec, switch_addr, loopback_addr, task_addrs.clone(), id);
        // A refusal after the draw publishes no row, so no frame of the box
        // was ever attributed: the addresses go straight back, with no
        // quarantine, and the refusal spends nothing.
        self.try_register_since(registration, generation, Some(creation))
            .inspect(|record| {
                if build_row.is_some() {
                    record.hold_as_build_row();
                }
            })
            .inspect_err(|_| {
                if let Some(key) = &requester_key {
                    self.host_ip_boxes
                        .write()
                        .expect("the resident host_ip boxes' lock is never held across a panic")
                        .requester_rows_at
                        .remove(key);
                }
                for &addr in std::iter::once(&switch_addr).chain(&task_addrs) {
                    self.give_back_switch_addr(addr, false, id);
                }
            })
    }

    /// The registration a client box's declaration compiles to at its
    /// addresses, as box `id`: the one compile a registration, a reload
    /// ([`Self::persisting_to`]) and a resume ([`Self::resume_client_box`])
    /// all run, so a reinstated row is the row its declaration registers
    /// under this registry's egress default.
    fn client_registration(
        &self,
        spec: ClientBoxSpec,
        switch_addr: Ipv4Addr,
        loopback_addr: Ipv4Addr,
        task_addrs: Vec<Ipv4Addr>,
        id: BoxId,
    ) -> BoxRegistration {
        let mut registration = BoxRegistration::new(spec.name, switch_addr, loopback_addr)
            .with_admitted_ports(spec.ingress_ports)
            .with_task_addresses(task_addrs);
        // A client box is an own-address box (only those register), so an
        // absent `egress` section is the egress default's to fill, exactly as
        // the guest daemon fills it (NET-074/NET-077): deny-all once the
        // default is in force, unless the operator opted out — the shipped
        // allow-all otherwise. The row is compiled from what the box is held
        // to, so the host gate and the guest's gate agree.
        let egress = match boxes::effective_egress(
            spec.egress.as_ref(),
            boxes::NetworkMode::OwnIp,
            self.egress_default_phase,
            self.egress_deny_all_opt_out,
        ) {
            boxes::EffectiveEgress::Declared(policy) => Some(policy),
            boxes::EffectiveEgress::DenyAll => Some(EgressPolicy::deny_all()),
            boxes::EffectiveEgress::AllowAll => None,
        };
        if let Some(policy) = egress {
            registration = registration.with_egress_policy(policy);
        }
        if let Some(declaration) = spec.credentialed_upstream {
            registration = registration.with_credentialed_upstream(declaration);
        }
        // The dynamic-ingress grant rides the same registration: the
        // stance's absent default is deny, so a pre-grant client's row
        // admits no runtime port — and a range declared without a stance
        // changes nothing under it, exactly as it does inside the VM.
        if let Some(stance) = spec.dynamic_ingress {
            registration = registration.with_dynamic_ingress(stance, spec.dynamic_allowed_range);
        }
        registration.box_id = Some(id);
        registration
    }

    /// [`Self::register_client_box_at`] with the published loopback address
    /// drawn from this registry's own slice cursor — the single-node shape
    /// the registry's own tests drive, where no answerer arbitrates. The
    /// daemon never registers this way: its addresses are the answerer's.
    #[cfg(test)]
    pub fn register_client_box(
        &self,
        spec: ClientBoxSpec,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        let slice = self
            .loopback_slice
            .ok_or(AllocationError::UnplannedSubnet(self.subnet))?;
        let (first, last) = box_loopback_run(slice);
        let loopback_addr = take_next(&self.next_loopback_addr, first, last)
            .ok_or(AllocationError::LoopbackExhausted)?;
        self.register_client_box_at(spec, loopback_addr)
    }

    /// [`Self::register_client_box`] for a build row of the kind `kind`
    /// ([`BuildRow`]), as the control socket registers one.
    #[cfg(test)]
    pub(crate) fn register_build_row(
        &self,
        spec: ClientBoxSpec,
        kind: BuildRow,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        let slice = self
            .loopback_slice
            .ok_or(AllocationError::UnplannedSubnet(self.subnet))?;
        let (first, last) = box_loopback_run(slice);
        let loopback_addr = take_next(&self.next_loopback_addr, first, last)
            .ok_or(AllocationError::LoopbackExhausted)?;
        self.register_client_box_of_kind(
            spec,
            loopback_addr,
            0,
            crate::bep_attach::mint_box_id(),
            None,
            Some(kind),
        )
    }

    /// [`Self::register_client_box`] with `task_slots` task addresses filed
    /// with the box, as the control socket's registration files them
    /// ([`Self::register_client_box_since`]).
    #[cfg(test)]
    pub fn register_client_box_with_task_slots(
        &self,
        spec: ClientBoxSpec,
        task_slots: u8,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        let slice = self
            .loopback_slice
            .ok_or(AllocationError::UnplannedSubnet(self.subnet))?;
        let (first, last) = box_loopback_run(slice);
        let loopback_addr = take_next(&self.next_loopback_addr, first, last)
            .ok_or(AllocationError::LoopbackExhausted)?;
        self.register_client_box_at_with_task_slots(spec, loopback_addr, task_slots)
    }

    /// [`Self::register_client_box_with_task_slots`] at a published
    /// loopback address the test picks.
    #[cfg(test)]
    pub fn register_client_box_at_with_task_slots(
        &self,
        spec: ClientBoxSpec,
        loopback_addr: Ipv4Addr,
        task_slots: u8,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        self.register_client_box_as(
            spec,
            loopback_addr,
            task_slots,
            crate::bep_attach::mint_box_id(),
            None,
        )
    }

    /// Which record already holds `id`, if any (BEP-070): a live row, a
    /// kept creation, an attachment, or a revocation record the Box Egress
    /// Proxy retains. It is the collision check every client-driven
    /// registration runs on the id it minted. A dormant creation
    /// ([`Creation`]) is a retained box record: its id stays its box's
    /// while its creator may still resume it. A revocation record names
    /// its id for as long as the proxy keeps it, restored from its audit
    /// log at each start ([`proxy_revoked_box_ids`]). An id is never reused
    /// because no client can present one and the mint never draws the same
    /// UUIDv7 twice, not because this check remembers spent ids.
    ///
    /// # Errors
    ///
    /// [`AllocationError::RevocationsUnread`] when a proxy answers its
    /// control socket but does not list its revocations. Only a socket
    /// that is absent or refuses the connect reads as no proxy. With no
    /// proxy, the check reads the revocation records in the proxy's audit
    /// log ([`audit_revocation_holding`]), and
    /// [`AllocationError::AuditUnread`] when that log is not read whole.
    fn holds_box_id(&self, id: BoxId) -> Result<Option<IdHolder>, AllocationError> {
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        if rows.values().any(|record| record.box_id == id) {
            return Ok(Some(IdHolder::LiveRow));
        }
        drop(rows);
        if self.creations().all().any(|creation| creation.id() == id) {
            return Ok(Some(IdHolder::KeptCreation));
        }
        if self.host_ip_id_set().ids.contains(&id) {
            return Ok(Some(IdHolder::HostIpBox));
        }
        if self
            .attachments
            .as_ref()
            .is_some_and(|attachments| attachments.holds_id(id))
        {
            return Ok(Some(IdHolder::Attachment));
        }
        let Some(path) = self.proxy_control.as_deref() else {
            return Ok(None);
        };
        match proxy_revoked_box_ids(path) {
            Ok(revoked) => Ok(revoked
                .contains(&box_id_hex(id))
                .then_some(IdHolder::RevocationRecord)),
            // No proxy serves the socket, so the check reads the revocation
            // records the proxy's audit log retains: the ones its next start
            // puts back in force (BEP-068).
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                tracing::debug!(
                    %error,
                    "no Box Egress Proxy answers its control socket: the box id check reads the \
                     revocation records in its audit log"
                );
                audit_revocation_holding(&proxy_audit_dir(path), id)
            }
            // A proxy is there but its list was not read: a timeout, a
            // refusal or a malformed reply. The check cannot show that no
            // record holds the id, so it fails closed.
            Err(error) => {
                tracing::warn!(
                    box_id = %crate::bep_attach::BoxIdText(&id),
                    %error,
                    "refused a box registration: the Box Egress Proxy did not list its \
                     revocation records, so the box id check did not finish"
                );
                Err(AllocationError::RevocationsUnread {
                    id,
                    why: error.to_string(),
                })
            }
        }
    }

    /// The name a live row holds that `name` folds to, in its own
    /// spelling, or `None` when none folds to it. The answerer allocates a
    /// published address by the name's canonical form
    /// ([`canonical_box_name`]), so two live rows under folded-equal names
    /// would share one address; this is the check that keeps the live set
    /// one row per folded name. A dormant creation holds no name (BOX-004):
    /// its box stopped, and a registration under the name takes the name
    /// over ([`Self::try_register`]). The replaced creation is superseded,
    /// not ended: it keeps its addresses and its box id, so its box can
    /// still resume once no live row holds the name.
    fn held_name_for(&self, name: &str) -> Option<String> {
        let asked = canonical_box_name(name);
        self.rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned")
            .values()
            .find(|record| canonical_box_name(&record.name()) == asked)
            .map(|record| record.name().to_string())
    }

    /// The box tables and the open grants of build boxes (NET-165).
    pub fn build_grants(&self) -> &crate::build_grants::BuildGrants {
        &self.build_grants
    }

    /// Withdraws the row a host-address box's builds attach under, with its
    /// task rows, when the box retires (NET-169). Only a row registered as a
    /// build row is one: an ordinary box under the same name is left alone.
    /// A requester build row's dormant creation ends the same way, and its
    /// addresses go back. With neither, the withdrawal still counts, under
    /// the row lock, so a registration of the name in flight cannot land
    /// after it. Returns the name the row was held under and its switch
    /// address, when one was withdrawn, for the release of its published
    /// address.
    pub fn withdraw_build_row(&self, name: &str) -> Option<(String, Ipv4Addr)> {
        let (switch_addr, loopback_addr, box_id) = {
            let rows = self
                .rows
                .write()
                .expect("the row lock is never held across a panic, so it cannot be poisoned");
            let asked = canonical_box_name(name);
            let live = rows
                .values()
                .filter(|record| {
                    !record.is_task_row()
                        && record.liveness().stays_detached
                        && canonical_box_name(&record.name()) == asked
                })
                .max_by_key(|record| record.box_id())
                .map(|record| (record.switch_addr, record.loopback_addr, record.box_id));
            let found = live.or_else(|| {
                self.creations()
                    .all()
                    .filter(|creation| {
                        !creation.standing
                            && creation.build_row == Some(BuildRow::Requester)
                            && canonical_box_name(&creation.name) == asked
                    })
                    .max_by_key(|creation| creation.id())
                    .map(|creation| {
                        (
                            creation.switch_address,
                            creation.loopback_address,
                            creation.id(),
                        )
                    })
            });
            if found.is_none() {
                self.bump_withdrawal_generation(name);
            }
            found
        }?;
        match self.withdraw_client_box_held(name, switch_addr, loopback_addr, Some(box_id)) {
            Ok((_, held)) => Some((held, switch_addr)),
            Err(error) => {
                tracing::warn!(box = %name, ?error, "could not withdraw a box's build row");
                None
            }
        }
    }

    /// Withdraws the client box's row when the pair `(name, switch_addr,
    /// loopback_addr)` proves its client is the row's creator, returning the
    /// row removed — `Ok(None)` when no row is published at `switch_addr` at
    /// all: the row is already withdrawn, or the daemon restarted since the
    /// registration, and either way the goal state — nothing admits the
    /// pair's addresses by a row — already holds. Lookup, proof, and removal
    /// happen under one write of the row lock, so no registration can land
    /// between the proof and the removal.
    ///
    /// The proof is the same pair the registration handed back
    /// ([`ClientBoxSpec`]'s allocation), which only the registering session's
    /// record carries; a row published under another name or another
    /// loopback is not the requesting client's to remove and is refused with
    /// [`WithdrawError`]. The name in the proof is compared in its
    /// canonical form, the answerer's fold: a box registered under "Web"
    /// is withdrawn by its own name in any spelling that folds to it.
    ///
    /// `box_id`, when the withdrawing client knows it, is the epoch the
    /// proof is held to: the id the registration minted for the row it
    /// handed the pair with. A row at the pair under another id is a newer
    /// creation that was handed the same name and addresses — the switch
    /// address re-handed after its quarantine, or at once when the old row
    /// was never attributed, and the loopback one handed back to the same
    /// name by the answerer — so a stale creator's withdrawal is refused
    /// with [`WithdrawError::NotTheBoxId`] and removes nothing of it.
    /// `None`, from a client that predates the field, keeps the pair proof
    /// alone.
    ///
    /// A box id that is the row's own also stands in for its name (#1116):
    /// a session renamed since its registration withdraws under its new
    /// name, while the host keeps the row, its creation and its published
    /// address under the name it was registered by. The id and the pair
    /// prove the creator, as a resume finds a renamed box by its id
    /// ([`Self::resumable_creation`]), so the row and its creation end and
    /// the old name is free again. A withdrawal without the id is still
    /// held to the name.
    ///
    /// The withdrawn switch address returns to the hand-out book
    /// ([`SwitchAddressBook`]): quarantined when the row was ever
    /// attributed, at once when it never was. What the address's frames do
    /// next is the gate phase's to say ([`Self::withdraw`]). The box's
    /// proxy attachment goes with the row (NET-133), retired under the same
    /// row lock that removes it.
    ///
    /// This is the host-side half of the withdrawal a destroyed or failed
    /// activation sends over the control socket
    /// ([`crate::control::serve_request`]) — the guest daemon never asserts
    /// or withdraws address→box facts (NET-138).
    pub fn withdraw_client_box(
        &self,
        name: &str,
        switch_addr: Ipv4Addr,
        loopback_addr: Ipv4Addr,
        box_id: Option<BoxId>,
    ) -> Result<Option<Arc<BoxRecord>>, WithdrawError> {
        self.withdraw_client_box_held(name, switch_addr, loopback_addr, box_id)
            .map(|(removed, _)| removed)
    }

    /// [`Self::withdraw_client_box`], also answering the name the
    /// withdrawn box held on the host: the removed row's or the ended
    /// creation's own name, which is the presented one unless the session
    /// was renamed since its registration (#1116), and the presented one
    /// when nothing was withdrawn. The box's published address is the
    /// answerer's under that name, so it is the name the address is
    /// released by.
    pub fn withdraw_client_box_held(
        &self,
        name: &str,
        switch_addr: Ipv4Addr,
        loopback_addr: Ipv4Addr,
        box_id: Option<BoxId>,
    ) -> Result<(Option<Arc<BoxRecord>>, String), WithdrawError> {
        #[expect(
            clippy::unwrap_in_result,
            reason = "the expect is the lock's poison guard, not this function's error \
                      handling: the row lock is never held across a panic, so it cannot be \
                      poisoned"
        )]
        let mut rows = self
            .rows
            .write()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        // A task row is never withdrawn by itself: it goes with its box's
        // row, which is what the pair names (NET-138).
        let Some(record) = rows
            .get(&switch_addr.octets())
            .filter(|record| !record.is_task_row())
        else {
            // Nothing to remove, but the withdrawal still counts: a
            // registration under the name whose address is still being
            // allocated must not land after it.
            self.bump_withdrawal_generation(name);
            // A dormant creation the pair proves is the creator's ends
            // with its box: nothing can resume it from here on.
            let ended = {
                let mut creations = self.creations();
                let proves = |creation: &Creation| {
                    !creation.standing
                        && creation.switch_address == switch_addr
                        && creation.loopback_address == loopback_addr
                        && box_id.is_none_or(|asked| asked == creation.id())
                };
                // The box id finds the creation first, as a resume finds
                // it: a session renamed since its registration still ends
                // the creation kept under its old name (#1116). Without the
                // id, the presented name is the key.
                let key = box_id
                    .and_then(|asked| {
                        creations
                            .iter()
                            .find(|(_, creation)| creation.id() == asked)
                            .map(|(held, _)| held.clone())
                    })
                    .unwrap_or_else(|| canonical_box_name(name));
                if creations.get(&key).is_some_and(proves) {
                    creations.remove(&key)
                } else {
                    // A superseded creation (BOX-004) ends the same way:
                    // its creator destroyed the stopped box. The id, when
                    // presented, is the proof alone; the name otherwise.
                    let asked_key = canonical_box_name(name);
                    creations
                        .superseded
                        .iter()
                        .position(|creation| {
                            (box_id.is_some() || canonical_box_name(&creation.name) == asked_key)
                                && proves(creation)
                        })
                        .map(|at| creations.superseded.remove(at))
                }
            };
            // A registration in flight under the creation's own name must
            // not land after its end either.
            if let Some(creation) = &ended
                && canonical_box_name(&creation.name) != canonical_box_name(name)
            {
                self.bump_withdrawal_generation(&creation.name);
            }
            drop(rows);
            // Its addresses were reserved for it while it was dormant; they
            // go back with it.
            if let Some(creation) = &ended {
                self.give_back_creation_addrs(creation);
                self.persist();
            }
            let held = ended.map_or_else(|| name.to_string(), |creation| creation.name);
            return Ok((None, held));
        };
        // The row's own id proves its creator whatever the session is
        // named now (#1116); without it the name must be the row's.
        let id_proves = box_id.is_some_and(|asked| asked == record.box_id);
        if !id_proves && canonical_box_name(&record.name()) != canonical_box_name(name) {
            return Err(WithdrawError::NotTheCreatorsRow {
                switch_addr,
                held_name: record.name().to_string(),
                asked_name: name.to_string(),
            });
        }
        if record.loopback_addr() != loopback_addr {
            return Err(WithdrawError::NotTheHandedPair {
                switch_addr,
                held_loopback: record.loopback_addr(),
                asked_loopback: loopback_addr,
            });
        }
        if let Some(asked) = box_id
            && asked != record.box_id
        {
            return Err(WithdrawError::NotTheBoxId {
                switch_addr,
                held_box_id: record.box_id,
                asked_box_id: asked,
            });
        }
        // The attachment goes with the row (NET-133), retired inside the
        // same critical section that removes the row: a registration
        // landing after cannot retire the new box's attachment, and one
        // landing before is the row the proof above matched. The paths
        // that hold a row lock across the attachment table's — this one
        // and the drainer's ([`Self::withdraw_where`]) — take the row lock
        // first, and no path takes them the other way, so the order never
        // inverts.
        self.retire_proxy_attachment(switch_addr, Instant::now());
        let removed = rows.remove(&switch_addr.octets());
        // The row's own name, which is the presented one unless the
        // session was renamed since its registration.
        let held = removed
            .as_deref()
            .map_or_else(|| name.to_string(), |record| record.name().to_string());
        self.bump_withdrawal_generation(&held);
        // The creator withdrew its box: its creation ends with the row,
        // when the row is the creation's.
        let ended = removed.as_deref().is_some_and(|record| {
            let mut creations = self.creations();
            let key = canonical_box_name(&record.name());
            creations
                .get(&key)
                .is_some_and(|creation| creation.id() == record.box_id)
                && creations.remove(&key).is_some()
        });
        // The kernel's lock is the innermost: taken after the creations' lock
        // is released.
        let mut kernel = self.kernel_config();
        let mut diverged = None;
        if removed.is_some() {
            drop_kernel_row(&mut kernel, switch_addr, &mut diverged);
        }
        let task_rows = removed
            .as_deref()
            .map(|record| self.remove_task_rows(&mut rows, &mut kernel, &mut diverged, record))
            .unwrap_or_default();
        if let Some(cause) = diverged {
            rebuild_kernel(&mut kernel, &rows, cause);
        }
        drop(kernel);
        let withdrawal = removed
            .as_deref()
            .and_then(|record| self.begin_revocation(record));
        drop(rows);
        // BEP-043: the destroy of a live box with a credentialed lane
        // records a revocation of its id with the proxy. The destroy never
        // waits for it: with the proxy down, the attachment retired above
        // refuses the box's values (NET-133).
        if let (Some(record), Some(path)) = (removed.as_deref(), self.proxy_control.as_deref())
            && record.declares_credentialed_upstream()
        {
            spawn_revocation(
                path.clone(),
                Arc::clone(&self.proxy_forgets),
                record.box_id,
                BoxEnd::Destroy,
            );
        }
        self.retired(&removed, withdrawal);
        self.retire_task_rows(task_rows, true);
        if let Some(record) = &removed {
            self.give_back_switch_addr(record.switch_addr, record.was_attributed(), record.box_id);
        }
        if ended {
            self.persist();
        }
        Ok((removed, held))
    }

    /// Moves the client box `box_id` to `new_name` (#1116): a session
    /// renamed in the in-VM daemon, whose creator presents the pair and the
    /// id its registration handed back. Its row, its task rows and its
    /// creation are re-keyed to the new name under one write of the row
    /// lock, the creations are persisted, and the table pings its
    /// subscribers: the zone then answers the box's address under the new
    /// name and nothing under the old one, the gate's name rules read the
    /// new name, and a later withdrawal or resume finds the box under it.
    /// The row's identity (its id, its addresses, its liveness and its
    /// runtime ports) is untouched: a rename is not a re-registration.
    ///
    /// The id is the proof, with the pair: a row at the switch address
    /// under another id is refused ([`RenameError::NotTheBoxId`]), as is a
    /// creation of the id at another pair. A row of another box under the
    /// new name refuses the rename ([`RenameError::NameHeld`]); a dormant
    /// creation of another box under it is superseded, as a registration
    /// under its name supersedes it (BOX-004), and keeps its addresses and
    /// its id. A box with no row stands only as its creation, which is
    /// re-keyed alone.
    ///
    /// Answers the name the host held the box under before, or `None`
    /// when the host holds neither a row at the pair nor a creation of the
    /// id: the box is not this host's, or not any more, and nothing moves.
    pub fn rename_client_box(
        &self,
        new_name: &str,
        switch_addr: Ipv4Addr,
        loopback_addr: Ipv4Addr,
        box_id: BoxId,
    ) -> Result<Option<String>, RenameError> {
        #[expect(
            clippy::unwrap_in_result,
            reason = "the expect is the lock's poison guard, not this function's error \
                      handling: the row lock is never held across a panic, so it cannot be \
                      poisoned"
        )]
        let rows = self
            .rows
            .write()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let new_key = canonical_box_name(new_name);
        let row = rows
            .get(&switch_addr.octets())
            .filter(|record| !record.is_task_row())
            .map(Arc::clone);
        if let Some(record) = &row {
            if record.box_id != box_id {
                return Err(RenameError::NotTheBoxId {
                    switch_addr,
                    held_box_id: record.box_id,
                    asked_box_id: box_id,
                });
            }
            if record.loopback_addr() != loopback_addr {
                return Err(RenameError::NotTheHandedPair {
                    box_id,
                    held_switch: record.switch_addr(),
                    held_loopback: record.loopback_addr(),
                    asked_switch: switch_addr,
                    asked_loopback: loopback_addr,
                });
            }
        }
        if let Some(holder) = rows.values().find(|other| {
            !other.is_task_row()
                && other.box_id != box_id
                && canonical_box_name(&other.name()) == new_key
        }) {
            return Err(RenameError::NameHeld {
                name: new_name.to_string(),
                holder: holder.name().to_string(),
            });
        }
        let mut creations = self.creations();
        // The box's own creation, found by its id wherever it is kept: the
        // name's own, or superseded (BOX-004).
        let own_key = creations
            .iter()
            .find(|(_, creation)| creation.id() == box_id)
            .map(|(key, _)| key.clone());
        let own_superseded = creations
            .superseded
            .iter()
            .position(|creation| creation.id() == box_id);
        let own = own_key
            .as_ref()
            .and_then(|key| creations.get(key))
            .or_else(|| own_superseded.and_then(|at| creations.superseded.get(at)));
        if let Some(creation) = own
            && (creation.switch_address != switch_addr
                || creation.loopback_address != loopback_addr)
        {
            return Err(RenameError::NotTheHandedPair {
                box_id,
                held_switch: creation.switch_address,
                held_loopback: creation.loopback_address,
                asked_switch: switch_addr,
                asked_loopback: loopback_addr,
            });
        }
        let Some(held) = row
            .as_deref()
            .map(|record| record.name().to_string())
            .or_else(|| own.map(|creation| creation.name.clone()))
        else {
            return Ok(None);
        };
        if let Some(other) = creations.get(&new_key)
            && other.id() != box_id
        {
            if other.standing {
                // A standing creation's row holds the name; the check above
                // found none, so the two disagree. Refuse rather than guess.
                return Err(RenameError::NameHeld {
                    name: new_name.to_string(),
                    holder: other.name.clone(),
                });
            }
            if let Some(superseded) = creations.remove(&new_key) {
                tracing::info!(
                    box = %superseded.name,
                    by = %crate::bep_attach::BoxIdText(&box_id),
                    "a renamed box took over a stopped box's name; the stopped box keeps its \
                     creation and its addresses"
                );
                creations.superseded.push(superseded);
            }
        }
        let moved = match (own_key, own_superseded) {
            (Some(key), _) => creations.remove(&key),
            (None, Some(at)) => Some(creations.superseded.remove(at)),
            (None, None) => None,
        };
        let persist = moved.is_some();
        if let Some(mut creation) = moved {
            creation.name = new_name.to_string();
            creations.insert(new_key, creation);
        }
        drop(creations);
        if let Some(record) = &row {
            let mut kernel = self.kernel_config();
            let mut renamed = kernel.rename_row(record.switch_addr, new_name);
            record.rename(new_name);
            for addr in &record.task_addrs {
                if let Some(task) = rows.get(&addr.octets())
                    && task.task_row_of == Some(record.switch_addr)
                    && task.box_id == record.box_id
                {
                    task.rename(new_name);
                    renamed = renamed.and_then(|()| kernel.rename_row(*addr, new_name));
                }
            }
            if let Err(cause) = renamed {
                rebuild_kernel(&mut kernel, &rows, cause);
            }
        }
        drop(rows);
        if persist {
            self.persist();
        }
        self.ping();
        Ok(Some(held))
    }

    /// The creation a resume presenting `(name, switch_addr, loopback_addr)`
    /// and `box_id` proves its creator holds: looked up by the box id when
    /// the resume names one — a session renamed since its registration
    /// still finds its box — and by the name otherwise, or when no creation
    /// holds the id.
    fn resumable_creation(
        &self,
        name: &str,
        switch_addr: Ipv4Addr,
        loopback_addr: Ipv4Addr,
        box_id: Option<BoxId>,
    ) -> Result<Creation, ResumeError> {
        let creations = self.creations();
        let creation = box_id
            .and_then(|asked| creations.all().find(|creation| creation.id() == asked))
            .or_else(|| creations.get(&canonical_box_name(name)))
            .cloned();
        let superseded = creation.as_ref().is_some_and(|creation| {
            creations
                .superseded
                .iter()
                .any(|kept| kept.id() == creation.id())
        });
        drop(creations);
        let Some(creation) = creation else {
            return Err(ResumeError::NoCreation {
                name: name.to_string(),
            });
        };
        if creation.switch_address != switch_addr || creation.loopback_address != loopback_addr {
            return Err(ResumeError::NotTheHandedPair {
                name: name.to_string(),
                held_switch: creation.switch_address,
                held_loopback: creation.loopback_address,
            });
        }
        if let Some(asked) = box_id
            && asked != creation.id()
        {
            return Err(ResumeError::NotTheBoxId {
                name: name.to_string(),
                held_box_id: creation.id(),
                asked_box_id: asked,
            });
        }
        // BOX-004: a superseded creation's name went to a newer box. Its
        // box resumes only while no live row holds the name; a resume
        // now would put two running boxes under one name.
        if superseded && let Some(held) = self.held_name_for(&creation.name) {
            tracing::info!(
                box = %creation.name,
                box_id = %crate::bep_attach::BoxIdText(&creation.id()),
                "refused the resume of a stopped box: a running box holds its name"
            );
            return Err(AllocationError::NameAlreadyHeld { held }.into());
        }
        Ok(creation)
    }

    /// What a resume presenting `(name, switch_addr, loopback_addr)` and
    /// `box_id` finds, read before anything is allocated for it: the row,
    /// when it stands — the resume's whole answer, which needs no published
    /// address asked of the answerer — or the creation's own name, under
    /// which its dormant row is reinstated ([`Self::resume_client_box`]).
    ///
    /// # Errors
    ///
    /// [`ResumeError`], as [`Self::resume_client_box`] refuses.
    pub fn resumable(
        &self,
        name: &str,
        switch_addr: Ipv4Addr,
        loopback_addr: Ipv4Addr,
        box_id: Option<BoxId>,
    ) -> Result<Resumable, ResumeError> {
        let creation = self.resumable_creation(name, switch_addr, loopback_addr, box_id)?;
        self.withdraw_if_past_its_bound(&creation);
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        Ok(match standing_row_of(&rows, &creation) {
            Some(record) => Resumable::Standing(Arc::clone(record)),
            None => Resumable::Dormant {
                name: creation.name,
            },
        })
    }

    /// Withdraws `creation`'s row when it stands past its bound — its grace
    /// or its resume bound has run out, and the drainer's next sweep
    /// withdraws it ([`Self::withdraw_expired_detached`]) — so a resume
    /// racing that sweep reinstates the row rather than answering with one
    /// about to go.
    fn withdraw_if_past_its_bound(&self, creation: &Creation) {
        let now = self.now();
        self.withdraw_where(creation.switch_address, |rows, record| {
            (record.box_id == creation.id())
                .then(|| record.past_its_bound(rows, now))
                .flatten()
        });
    }

    /// Gives a creator its box's row back (NET-138): the row its creator
    /// registered as box `name`, handed the pair `(switch_addr,
    /// loopback_addr)` — and, when the creator knows it, created as
    /// `box_id` — reinstated from the registry's own creation ([`Creation`])
    /// when the row was withdrawn after its detach grace, or held as it
    /// stands when it was not. The pair is the creator's proof, as for a
    /// withdrawal ([`Self::withdraw_client_box`]), and the lookup key: every
    /// fact the row holds comes from the creation this host kept — the
    /// declaration its creator registered, compiled under this registry's
    /// egress default — never from the request, and never from the guest.
    ///
    /// A row that stands is answered as it stands ([`RowLiveness`]): a
    /// detached row's grace keeps running from its attachment's end, so a
    /// resume never holds it past [`NET_138_WITHDRAWAL_BOUND`]. A dormant
    /// creation's row is published at its own switch address and task
    /// addresses, which the creation kept reserved while it was dormant
    /// ([`Creation`]), and at the published loopback address the answerer
    /// holds for the name now, `allocated_loopback`, which must be the one
    /// the box was created with. The creation is found by `box_id` when
    /// the resume names one, so a session renamed since still resumes it. The reinstated row is awaiting, under its original id: no
    /// grace runs until a relay that carried it ends, and a row no relay
    /// carries — neither its box nor any of its task rows — within
    /// [`RESUME_ATTACH_BOUND`] is withdrawn as at a grace's end, its
    /// creation kept for a later resume.
    ///
    /// `generation` is the name's withdrawal generation read before the
    /// answerer allocated ([`Self::begin_registration`]): a withdrawal that
    /// landed since refuses the resume, as it refuses a registration.
    ///
    /// # Errors
    ///
    /// [`ResumeError`]: the registry keeps no creation under the name, the
    /// pair or the id is not the creation's, or the row cannot be
    /// published. A refusal
    /// changes nothing; the caller hands the answerer's address back unless
    /// something else owns it ([`Self::release_unless_owned`]).
    pub fn resume_client_box(
        &self,
        name: &str,
        switch_addr: Ipv4Addr,
        loopback_addr: Ipv4Addr,
        box_id: Option<BoxId>,
        allocated_loopback: Ipv4Addr,
        generation: u64,
    ) -> Result<Arc<BoxRecord>, ResumeError> {
        let creation = self.resumable_creation(name, switch_addr, loopback_addr, box_id)?;
        self.withdraw_if_past_its_bound(&creation);
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let name = creation.name.clone();
        // A row that stands is answered as it stands: its liveness is the
        // relays' to change, never the creator's. A detached row's grace
        // keeps running from its attachment's end (NET-138's 60 s), and a
        // row a relay carries, or one awaiting its first frame, takes no
        // bound from a resume.
        if let Some(record) = standing_row_of(&rows, &creation) {
            tracing::info!(
                box = %record.name(),
                switch_addr = %record.switch_addr(),
                detached = record.is_detached(),
                "its creator resumed a box whose row stands; the row is left as it stands"
            );
            return Ok(Arc::clone(record));
        }
        drop(rows);
        // The creator holds the pair it was handed and proves itself with
        // it: a row at another loopback address would leave the creator's
        // pair stale, and every later resume or withdrawal would be refused
        // as not the handed pair. So the address never moves on a resume.
        // The answerer's book keeps a dormant creation's address claimed
        // (`zone_rows` in the answerer), so a moved allocation is a box that
        // took it while no publish held it, and the resume is refused.
        if allocated_loopback != creation.loopback_address {
            return Err(ResumeError::LoopbackMoved {
                name: name.to_string(),
                held: creation.loopback_address,
                allocated: allocated_loopback,
            });
        }
        let mut addrs = revocation_addrs(creation.switch_address, creation.loopback_address);
        addrs.extend(creation.task_addresses.iter().map(|addr| addr.octets()));
        if let Some(addr) = self.wait_for_revocations(&addrs, REVOCATION_WAIT) {
            return Err(AllocationError::RevocationPending { addr }.into());
        }
        let now = self.now();
        // The box's switch and task addresses stayed reserved for its
        // creation while it was dormant ([`Creation`]), so the row and its
        // task rows are restored at them with nothing to take.
        let registration = self.client_registration(
            creation.spec(),
            creation.switch_address,
            creation.loopback_address,
            creation.task_addresses.clone(),
            creation.id(),
        );
        let build_row = creation.build_row;
        let standing = Creation {
            standing: true,
            ..creation
        };
        let record = self.try_register_since(registration, Some(generation), Some(standing))?;
        record.liveness().resumed_since = Some(now);
        if build_row.is_some() {
            record.hold_as_build_row();
        }
        tracing::info!(
            box = %record.name(),
            switch_addr = %record.switch_addr(),
            "its creator resumed a box whose row was withdrawn; the row is reinstated from \
             the host's own record of its creation"
        );
        Ok(record)
    }

    /// Marks the row at `switch_addr` carried by one relay fewer, when it
    /// is still the row the relay marked: box `box_id`'s, with the number
    /// `generation` ([`BoxRecord::generation`]). A relay that carried its
    /// frames ended ([`BoxTable::report_withdrawals`]). The last carrier's
    /// end detaches the row ([`RowLiveness`]), from this instant. A report
    /// for a box whose row has gone, whose address a newer box holds, or
    /// whose row was reinstated since the relay marked it, changes nothing:
    /// the relay was never counted on that row. The row is found and
    /// changed under one read of the row lock.
    fn detach(&self, switch_addr: [u8; 4], box_id: BoxId, generation: u64) {
        let now = self.now();
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let Some(record) = rows
            .get(&switch_addr)
            .filter(|record| record.box_id == box_id && record.generation == generation)
        else {
            return;
        };
        // A box and its task rows are one liveness unit (NET-138): a task
        // run carrying keeps its box's row standing, so the box row is
        // detached only once no relay carries the box's own address nor
        // any of its task addresses. Locks run box row, then task rows.
        let parent = match record.task_row_of() {
            None => Arc::clone(record),
            Some(_) => {
                {
                    let mut liveness = record.liveness();
                    liveness.carriers = liveness.carriers.saturating_sub(1);
                }
                let Some(parent) = box_row_of(&rows, record) else {
                    return;
                };
                Arc::clone(parent)
            }
        };
        let mut liveness = parent.liveness();
        if !record.is_task_row() {
            liveness.carriers = liveness.carriers.saturating_sub(1);
        }
        if liveness.carriers == 0
            && liveness.detached_since.is_none()
            && !task_rows_carried(&rows, &parent)
        {
            liveness.detached_since = Some(now);
            tracing::info!(
                box = %parent.name(),
                switch_addr = %parent.switch_addr(),
                grace = ?DETACH_GRACE,
                "a box's attachment and every task run's ended; its row is detached and is \
                 withdrawn with its task rows after the grace unless the box or a task run \
                 attaches again"
            );
        }
    }

    /// Withdraws every row detached for [`DETACH_GRACE`] or longer, or
    /// resumed [`RESUME_ATTACH_BOUND`] ago and not carried since, and
    /// returns them: the same withdrawal the drainer always made, at the
    /// bound's end rather than at the relay's ([`Self::withdraw_where`]).
    /// Each row's bound is decided again under the write of the row lock it
    /// leaves under, so a row a relay carried since the scan stays.
    fn withdraw_expired_detached(&self) -> Vec<Arc<BoxRecord>> {
        let now = self.now();
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let expired: Vec<Ipv4Addr> = rows
            .values()
            .filter(|record| record.past_its_bound(&rows, now).is_some())
            .map(|record| record.switch_addr)
            .collect();
        drop(rows);
        expired
            .into_iter()
            .filter_map(|addr| {
                self.withdraw_where(addr, |rows, record| record.past_its_bound(rows, now))
            })
            .collect()
    }

    /// Holds a removed row's addresses against reuse until its revocation
    /// ends ([`RowWithdrawal`]). Called under the row lock that removed it.
    /// `None`, and no hold, when nothing subscribes to withdrawals: then
    /// nothing will unbind the row's forwards, and nothing would release
    /// the hold either.
    fn begin_revocation(&self, record: &BoxRecord) -> Option<RowWithdrawal> {
        let subscribed = !self
            .row_withdrawals
            .lock()
            .expect("the withdrawal subscribers' lock is held only across pushes and sends")
            .is_empty();
        if !subscribed {
            return None;
        }
        let addrs = record.revocation_addrs();
        self.revoking.hold(&addrs);
        Some(RowWithdrawal {
            switch_addr: record.switch_addr,
            hold: Arc::new(RevocationHold {
                addrs,
                revoking: Arc::clone(&self.revoking),
            }),
        })
    }

    /// Retires a removed row's side facts: its pending asks are cancelled
    /// (NET-045), its stopped mark is stale with the row gone, the
    /// row-withdrawal subscribers are each handed a copy of `withdrawal`
    /// (design §7.1: the gate unbinds the box's forwards, holding the row's
    /// addresses until it has), and the change is a ping like any other. A
    /// subscriber that is gone drops its copy, so it holds nothing.
    fn retired(&self, removed: &Option<Arc<BoxRecord>>, withdrawal: Option<RowWithdrawal>) {
        if let Some(record) = removed {
            if let Some(withdrawal) = withdrawal {
                self.row_withdrawals
                    .lock()
                    .expect("the withdrawal subscribers' lock is held only across pushes and sends")
                    .retain(|subscriber| subscriber.send(withdrawal.clone()).is_ok());
            }
            // The row's pending asks go with it (NET-045): with no grant
            // left to publish under, each ends cancelled, and its guest's
            // serving thread audits the cancellation it receives.
            for ended in self.cancel_asks_for_row(record.switch_addr) {
                tracing::info!(
                    ask_id = %ended.ask_id,
                    box = %ended.facts.name,
                    port = ended.facts.port,
                    proto = %ended.facts.proto,
                    dismissed = ended.dismissed,
                    "cancelled a pending ask: its box's row was withdrawn"
                );
            }
            self.stopped
                .write()
                .expect(
                    "the stopped set's lock is never held across a panic, so it cannot be \
                     poisoned",
                )
                .remove(&record.switch_addr.octets());
            self.ping();
        }
    }

    /// Records the in-VM daemon's admit report of one runtime-published
    /// port (NET-138, NET-045) into the row at `switch_addr` — the one row
    /// dimension a guest's own report fills, and only within the grant the
    /// row's host-side registration holds. The checks, in order:
    ///
    /// 1. **A row exists** at the switch address the registration handed
    ///    back — a report keyed anywhere else is no row's and is refused.
    /// 2. **The stance** is `allow`: `deny`, the default an absent
    ///    declaration carries, admits nothing, and `ask` admits nothing a
    ///    guest reports — ask-yes must be host-recorded, because only the
    ///    host sees the attached human's answer.
    /// 3. **The port is inside the row's allowed range**, inclusively at
    ///    both ends; a row that declared no range permits nothing.
    /// 4. **A port the row already holds** is answered as recorded, a
    ///    no-op: the report's goal state already holds, so it spends
    ///    neither the cap nor the rate. A retry after a lost reply is this
    ///    case, and it must never be refused for a port the host holds —
    ///    a refusal is not withdrawn, so the row would keep a port its
    ///    reporter believes was refused.
    /// 5. **The row holds fewer than [`RUNTIME_PORT_CAP`] runtime ports.**
    /// 6. **The row is inside its admit rate** — at most
    ///    [`ROW_ADMIT_RATE_PER_SECOND`] recorded reports per trailing
    ///    second, counting every report that records a new port: the rate
    ///    bounds the reporting, not the ports.
    ///
    /// A report that passes records the port idempotently — the port and
    /// protocol pair the report named — and answers the row it recorded
    /// into, so the caller can name the box its line speaks for. A refusal
    /// answers [`PortReportRefusal`] naming the box where the row exists and
    /// the check that refused, and records nothing: no rate timestamp, no
    /// port, no fact the host did not hold.
    ///
    /// `now` is the instant the report arrived, injected so the rate and
    /// the cap are testable without waiting real seconds.
    ///
    /// # Errors
    ///
    /// [`PortReportRefusal`] — never a panic; the lock guards are poison
    /// guards only, and no lock is held across a panic.
    pub fn admit_runtime_port(
        &self,
        switch_addr: Ipv4Addr,
        port: u16,
        proto: IpProto,
        now: Instant,
    ) -> Result<Arc<BoxRecord>, PortReportRefusal> {
        // The rows guard is a read lock held for the whole call — the row's
        // registration-frozen facts first, then the runtime half nested
        // inside — so reports against different rows run concurrently and
        // the registration's write lock only waits out its own turn. No
        // path takes the two in the other order (a row's withdrawal drops
        // the row from the map without touching its runtime half), so the
        // nesting is acyclic.
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let record = rows
            .get(&switch_addr.octets())
            .ok_or(PortReportRefusal::NoRow {
                switch_addr,
                port,
                proto,
            })?;
        let name = record.name().to_string();
        match record.dynamic_ingress() {
            DynamicIngress::Deny => {
                return Err(PortReportRefusal::DenyStance { name, port, proto });
            }
            // `ask` records only what the attached human answered yes to
            // (NET-045), and the guest's report is not that answer: ask-yes
            // must be host-recorded, so a guest report under `ask` is
            // refused and records nothing.
            DynamicIngress::Ask => {
                return Err(PortReportRefusal::AskNotHostRecorded { name, port, proto });
            }
            DynamicIngress::Allow => {}
        }
        let range = record
            .dynamic_range()
            .ok_or_else(|| PortReportRefusal::NoAllowedRange {
                name: name.clone(),
                port,
                proto,
            })?;
        if port < range.0 || port > range.1 {
            return Err(PortReportRefusal::OutsideAllowedRange {
                name,
                port,
                proto,
                range,
            });
        }
        // The row's runtime half: a held port, then cap, then rate, then the
        // recording — one lock section, so a report that passes every check
        // is recorded in the order it arrived.
        let reported = RuntimePort { port, proto };
        let mut runtime = record
            .runtime_ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if runtime.ports.contains(&reported) {
            return Ok(Arc::clone(record));
        }
        if runtime.ports.len() >= RUNTIME_PORT_CAP {
            return Err(PortReportRefusal::RowCapReached {
                name,
                port,
                proto,
                cap: RUNTIME_PORT_CAP,
            });
        }
        // The trailing-second window: every recorded report inside it
        // counts, and a report over the rate is refused without pacing.
        while runtime
            .admits
            .front()
            .is_some_and(|at| now.duration_since(*at) >= ADMIT_RATE_WINDOW)
        {
            runtime.admits.pop_front();
        }
        if runtime.admits.len() >= ROW_ADMIT_RATE_PER_SECOND {
            return Err(PortReportRefusal::RateExceeded {
                name,
                port,
                proto,
                rate: ROW_ADMIT_RATE_PER_SECOND,
            });
        }
        runtime.admits.push_back(now);
        runtime.ports.push(reported);
        Ok(Arc::clone(record))
    }

    /// Applies the in-VM daemon's withdrawal report of one runtime-published
    /// port: the port leaves the row's runtime set, so the gate no longer
    /// admits a retraction of it and the read-only row verb no longer lists
    /// it. Never refused — the cap and the rate are the admit path's bounds,
    /// and removing a fact the row holds (or already lacks) is always the
    /// goal state — and never counted against the rate. Answers the row the
    /// port was withdrawn from, `None` when no row is held at the address:
    /// the report was accepted either way.
    pub fn withdraw_runtime_port(
        &self,
        switch_addr: Ipv4Addr,
        port: u16,
        proto: IpProto,
    ) -> Option<Arc<BoxRecord>> {
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let record = rows.get(&switch_addr.octets())?;
        let mut runtime = record
            .runtime_ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        runtime
            .ports
            .retain(|reported| !(reported.port == port && reported.proto == proto));
        Some(Arc::clone(record))
    }

    /// Revokes the credentialed lane of the box `box_id` at the Box Egress
    /// Proxy, as a destroy does, when the in-VM daemon reports that the box
    /// ran to its end (BEP-043): an own-address box whose row declares a
    /// credentialed upstream, or a `host_ip` box admitted with one. The row
    /// and the box's ids stay, for the box's later destroy. Answers whether
    /// a revocation was sent; an id this host holds no lane for sends none.
    pub fn revoke_ended_run(&self, box_id: BoxId) -> bool {
        let Some(path) = self.proxy_control.as_deref() else {
            return false;
        };
        let own_address = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned")
            .values()
            .any(|record| {
                !record.is_task_row()
                    && record.box_id() == box_id
                    && record.declares_credentialed_upstream()
            });
        let credentialed = own_address
            || {
                let session = boxes::SessionId::from_bytes(box_id);
                let resident = self
                    .host_ip_boxes
                    .read()
                    .expect("the resident host_ip boxes' lock is never held across a panic");
                resident
                    .boxes
                    .get(&session)
                    .or_else(|| resident.dormant.get(&session))
                    .is_some_and(|rules| rules.declares_credentialed_upstream())
            }
            || self.host_ip_id_set().credentialed.contains(&box_id);
        if !credentialed {
            return false;
        }
        spawn_revocation(
            path.to_path_buf(),
            Arc::clone(&self.proxy_forgets),
            box_id,
            BoxEnd::RunEnded,
        );
        true
    }

    /// The live row registered under `name` (the read-only row verb's
    /// resolution, NET-138), under the alias rule: a name is an alias,
    /// never identity — the box's identity is its id (BEP-070) — so the
    /// name resolves to the live box that holds it, and liveness is the
    /// table's own fact. A box whose row is withdrawn is gone, not
    /// archived, so a name no live row holds answers no row, never a
    /// destroyed box's last row. `None` when no live row carries the name.
    ///
    /// Exact match alone is not the rule: the table does not hold names
    /// unique. Rows are keyed by switch address; a client registration is
    /// refused while a live row holds its folded name
    /// ([`AllocationError::NameAlreadyHeld`]), but a row registered in
    /// process ([`Self::try_register`]) can sit beside an older one under
    /// the same name until the older one's withdrawal lands.
    /// While both are held, the alias resolves to the newest creation —
    /// the row with the greatest id, because every id is a UUIDv7 this
    /// process minted ([`crate::bep_attach::mint_box_id`]), and the crate
    /// orders those by creation within a process. The name is matched in
    /// its canonical form ([`canonical_box_name`]):
    /// the answerer keys the box's published address by that form, so the
    /// row table and the address hold one box to a folded-equal name.
    #[must_use]
    pub fn row_by_name(&self, name: &str) -> Option<Arc<BoxRecord>> {
        let asked = canonical_box_name(name);
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        rows.values()
            .filter(|record| !record.is_task_row() && canonical_box_name(&record.name()) == asked)
            .max_by_key(|record| record.box_id())
            .cloned()
    }

    /// Marks the namespace published at `switch_addr` stopped: its row
    /// stays — a stopped namespace is never mistaken for one that never
    /// existed, so its zone name stays held and answers NODATA rather than
    /// NXDOMAIN (NET-128) — but it answers no address while the mark
    /// stands. A registration at the same address clears the mark, because
    /// the newest declaration is a namespace that is running. Returns
    /// whether a row was published at the address: marking an address no
    /// row holds marks nothing.
    ///
    /// No production path marks a row stopped yet. A box's lifecycle lives
    /// with the guest daemon that runs it, and the host learns a box
    /// stopped when the task that carries box lifecycle over the host's
    /// control path lands; this mutator is the seam that task writes
    /// through, and the zone view and the state dump already carry the
    /// mark.
    pub fn mark_stopped(&self, switch_addr: Ipv4Addr) -> bool {
        let held = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned")
            .contains_key(&switch_addr.octets());
        if held {
            self.stopped
                .write()
                .expect(
                    "the stopped set's lock is never held across a panic, so it cannot be \
                     poisoned",
                )
                .insert(switch_addr.octets());
            self.ping();
        }
        held
    }

    /// Holds box `name`'s name in the zone with no row behind it (the
    /// `host_ip` interim): from here a lookup of `<name>.min.internal`
    /// answers NODATA where an unheld name answers NXDOMAIN. Idempotent;
    /// a name a live row publishes is the row's — the fold in
    /// [`Self::zone_view`] keeps the row's entry, so the two coexist.
    /// `owner` is the session the hold is for: a later hold of the name
    /// takes it over. Returns whether the table did not hold the name
    /// already.
    ///
    /// The hold is persisted ([`Self::persisting_to`]), so it survives a
    /// daemon restart. A hold that names its session also keeps that box
    /// in [`KEPT_BOXES_FILE`] under `name` until the box's destroy, which
    /// no expiry of the hold ends.
    pub fn hold_box_name(&self, name: &str, owner: Option<boxes::SessionId>) -> bool {
        let old = {
            let mut held = self.held_names.write().expect(
                "the held names' lock is never held across a panic, so it cannot be poisoned",
            );
            let canonical = canonical_box_name(name);
            // A hold re-confirms a reloaded one: the name has a live
            // session again, whichever session holds it now.
            self.unconfirmed_holds().remove(&canonical);
            held.insert(canonical, owner)
        };
        if old != Some(owner) {
            self.persist_held_names();
        }
        // The box is kept until its destroy, under the name it holds now:
        // a rename's hold names the new one. A hold's release is no
        // destroy, since a rename releases the old name, so it leaves the
        // box kept.
        if let Some(owner) = owner {
            let kept = self.kept_box_set().insert(owner, Some(name.to_owned()));
            let now = self.now();
            self.kept_since_set().entry(owner).or_insert(now);
            if kept.flatten().as_deref() != Some(name) {
                self.persist_kept_boxes();
            }
        }
        let inserted = old.is_none();
        if inserted {
            tracing::info!(
                box = %name,
                "held a box name in the zone with no row behind it"
            );
            self.ping();
        }
        inserted
    }

    /// The names [`Self::hold_box_name`] holds, each with the session the
    /// hold is for, in name order. The host answerer reads them to answer
    /// a running host-address box's name with its node's address (NET-129).
    #[must_use]
    pub fn held_name_owners(&self) -> Vec<(String, Option<boxes::SessionId>)> {
        self.held_names
            .read()
            .expect("the held names' lock is never held across a panic, so it cannot be poisoned")
            .iter()
            .map(|(name, owner)| (name.clone(), *owner))
            .collect()
    }

    /// Releases a name [`Self::hold_box_name`] holds: the name answers
    /// nothing again — NXDOMAIN, the pre-box state. A name no hold kept
    /// is the goal state already holding. Returns whether a hold was
    /// actually released.
    ///
    /// The release is persisted ([`Self::persisting_to`]), so it
    /// survives a daemon restart.
    ///
    /// With an `owner`, the release frees every hold that session made,
    /// under whatever name it holds now (a rename moved it), plus `name`'s
    /// hold when no session owns it; a hold another session made under
    /// `name` stays. Without one, `name`'s hold goes whoever made it.
    pub fn release_held_name(&self, name: &str, owner: Option<boxes::SessionId>) -> bool {
        let canonical = canonical_box_name(name);
        let mut held = self
            .held_names
            .write()
            .expect("the held names' lock is never held across a panic, so it cannot be poisoned");
        let before = held.len();
        match owner {
            Some(owner) => held.retain(|held_name, held_by| match held_by {
                Some(session) => *session != owner,
                None => *held_name != canonical,
            }),
            None => {
                held.remove(&canonical);
            }
        }
        let removed = held.len() != before;
        if removed {
            self.unconfirmed_holds()
                .retain(|unconfirmed, _| held.contains_key(unconfirmed));
        }
        drop(held);
        if removed {
            self.persist_held_names();
            tracing::info!(
                box = %name,
                "released a held box name; it answers nothing again"
            );
            self.ping();
        }
        removed
    }

    /// Drops every hold reloaded from [`HELD_NAMES_FILE`] that no hold has
    /// re-made within [`HELD_NAME_RECONFIRM_BOUND`] of its reload, and
    /// returns how many it dropped. No host client has asked for such a
    /// hold since the restart, so its name answers NXDOMAIN again
    /// (NET-012) rather than NODATA for good: a session that ended with no
    /// release is cleared this way, and a live session nobody attached to
    /// or exec'd into loses its hold until its next attach or exec makes
    /// it again. Each drop is
    /// decided again under the held names' write, so a hold re-made since
    /// the scan stays. Run on the withdrawal drainer's sweep
    /// ([`Self::spawn_withdrawal_drainer`]).
    pub fn expire_unconfirmed_holds(&self) -> usize {
        let now = self.now();
        let due =
            |since: &Instant| now.saturating_duration_since(*since) >= HELD_NAME_RECONFIRM_BOUND;
        if !self.unconfirmed_holds().values().any(due) {
            return 0;
        }
        let mut held = self
            .held_names
            .write()
            .expect("the held names' lock is never held across a panic, so it cannot be poisoned");
        let mut dropped = Vec::new();
        self.unconfirmed_holds().retain(|name, since| {
            if !due(since) {
                return true;
            }
            if held.remove(name).is_some() {
                dropped.push(name.clone());
            }
            false
        });
        drop(held);
        if !dropped.is_empty() {
            self.persist_held_names();
            tracing::info!(
                boxes = ?dropped,
                bound = ?HELD_NAME_RECONFIRM_BOUND,
                "dropped held box names reloaded from the last run that nothing held \
                 again; they answer nothing again"
            );
            self.ping();
        }
        dropped.len()
    }

    /// The reloaded holds no hold has re-made yet
    /// ([`Self::unconfirmed_holds`]'s field), locked.
    fn unconfirmed_holds(&self) -> MutexGuard<'_, BTreeMap<String, Instant>> {
        self.unconfirmed_holds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Subscribes to the table's change pings: one `()` per registration,
    /// withdrawal, and stopped mark, for as long as the returned receiver
    /// lives. The host answerer subscribes — a daemon that does not hold
    /// the answerer port re-registers its zone rows with the one that does
    /// on every change — and so does the zone-table dump
    /// ([`crate::diag`]); a subscriber is pruned with its receiver, and a
    /// ping to a dead one is dropped, never a registration held back. The
    /// channel is unbounded and every sender drops a refused send, so a
    /// slow registrar holds its own pings back, never the table's.
    pub fn subscribe_table_pings(&self) -> std::sync::mpsc::Receiver<()> {
        let (sender, receiver) = std::sync::mpsc::channel();
        self.table_pings
            .lock()
            .expect("the ping channels' lock is held only across pushes and pings")
            .push(sender);
        receiver
    }

    /// Files one change ping to every live subscriber, pruning the dead
    /// ones as it goes.
    fn ping(&self) {
        self.table_pings
            .lock()
            .expect("the ping channels' lock is held only across pushes and pings")
            .retain(|sender| sender.send(()).is_ok());
    }

    /// The zone view the host answerer answers the box zone from (NET-138):
    /// every published row's name under the zone apex —
    /// `<name>.min.internal`, the form the shared decision matches — with
    /// the host-answerable address a lookup may be told (NET-127) and the
    /// row's liveness (NET-128). One row per namespace, held in name
    /// order, so the view a lookup answers from and the table the state
    /// dump writes are the same rows.
    ///
    /// The address is the row's published loopback address when it is one
    /// the host may be told and `None` when it is not: a row's switch
    /// lease is inside the guest's fabric, nothing on the host OS routes
    /// to it, and a name held only there answers NODATA rather than
    /// pointing a lookup somewhere it cannot go (the same gate the native
    /// daemon's registry applies, [`is_host_answerable`]). The node's own
    /// namespace is a row like any other — its services sit at the
    /// machine's shared loopback address, which is answerable, so the row
    /// answers with it.
    ///
    /// Liveness is the table's own fact: a row is live from its
    /// registration, and [`Self::mark_stopped`] holds it NODATA while the
    /// namespace it names is not running. The view is a snapshot, built
    /// fresh by whoever asks — a lookup, a dump, a registration — so it
    /// can never hold a row the table has already let go.
    ///
    /// The names held with no row behind them ([`Self::hold_box_name`],
    /// the `host_ip` interim) fold in after the rows as address-less
    /// entries: a name a row publishes is the row's, and a name only
    /// held answers NODATA.
    #[must_use]
    pub fn zone_view(&self) -> zone_answer::ZoneView {
        // The rows lock first, the stopped set inside it — the order every
        // other path through both takes (`register`, `retired`,
        // `mark_stopped`), so the two locks never wait on each other.
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let stopped = self.stopped.read().expect(
            "the stopped set's lock is never held across a panic, so it cannot be \
                 poisoned",
        );
        let mut view = zone_answer::ZoneView::new();
        // A task row publishes no name: its box's row holds the box's.
        for record in rows.values().filter(|record| !record.is_task_row()) {
            view.hold(
                zone_name(&record.name()),
                zone_answer::ZoneRow {
                    address: is_host_answerable(record.loopback_addr())
                        .then_some(record.loopback_addr()),
                    live: !stopped.contains(&record.switch_addr.octets()),
                },
            );
        }
        drop(stopped);
        drop(rows);
        // Held names fold in after the rows: a name a row publishes keeps
        // the row's entry — replacing it would drop the address a live box
        // answers with — and a name only held answers NODATA.
        let held_names = self
            .held_names
            .read()
            .expect("the held names' lock is never held across a panic, so it cannot be poisoned");
        for name in held_names.keys() {
            let zone_name = zone_name(name);
            if view.rows().find(|(held, _)| *held == zone_name).is_none() {
                view.hold(
                    zone_name,
                    zone_answer::ZoneRow {
                        address: None,
                        live: true,
                    },
                );
            }
        }
        view
    }

    /// Publishes the guest **node's** own namespace: the in-VM daemon's
    /// root-netns tap, the plane design §5.1 names node-plane. The address is
    /// the host's own derivation from the subnet it configured the switch
    /// with ([`SwitchSubnet::daemon_ip`]) — the guest is neither asked nor
    /// able to influence what this row holds.
    ///
    /// The admitted port is the one the daemon's own setup publishes at its
    /// address: the hostname proxy's, assigned by the VM host before the VM
    /// boots ([`crate::cmd::run`] hands it to the guest on the kernel command
    /// line) and bound by the guest daemon as handed — so the publishes the
    /// daemon makes to attach it are publishes of a port this row already
    /// names, not requests for the host to open its own. The zone answerer is
    /// not the node's to admit (NET-138): on a VM-backed host the in-VM daemon
    /// starts no answerer — the host answerer serves the zone — so an
    /// answerer port on this row would be an admitted port with nothing
    /// behind it, a standing grant.
    ///
    /// The rules are the allow-all interim the absent-policy default ships:
    /// the node-plane baseline set is un-enrolled until NET-130's enumeration
    /// lands, and until then the daemon keeps the reach it had before the
    /// gate existed — its own package fetches above all, which is the
    /// VM-side shape of NET-080. NET-130 tightens this row to the categories
    /// design §5.1 enumerates.
    ///
    /// # Errors
    ///
    /// [`AllocationError::RevocationPending`] when the node's previous row
    /// was withdrawn and its revocation still holds the node's address past
    /// [`REVOCATION_WAIT`] ([`Self::try_register`]).
    pub fn try_register_node_namespace(
        &self,
        proxy_port: u16,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        let daemon_ip = self.subnet.daemon_ip();
        let _still_held = self.wait_for_revocations(
            &revocation_addrs(daemon_ip, Ipv4Addr::LOCALHOST),
            REVOCATION_WAIT,
        );
        let node = self.try_register(
            BoxRegistration::new(NODE_NAMESPACE, daemon_ip, Ipv4Addr::LOCALHOST)
                .with_admitted_ports([proxy_port]),
        )?;
        // The node's own listeners now include its hostname proxy port, so
        // the mirror leaves it out, a port it held before included
        // (NET-138: a node listener is never mirrored).
        self.node_mirror
            .set_node_own(&crate::control::guest_infrastructure_ports(self));
        Ok(node)
    }

    /// [`Self::try_register_node_namespace`] for a test whose node address
    /// no revocation holds.
    #[cfg(test)]
    pub fn register_node_namespace(&self, proxy_port: u16) -> Arc<BoxRecord> {
        self.try_register_node_namespace(proxy_port)
            .expect("a test's node address is never held by a revocation")
    }

    /// Takes the receiving end of the gate's withdrawal reports, once: every
    /// [`BoxTable`] clone holds the sending end, and the reports a relay
    /// files at its end — the switch addresses whose traffic it relayed —
    /// arrive here for the registry to withdraw by. `None` once taken; the
    /// caller that wants them drained by a thread wants
    /// [`Self::spawn_withdrawal_drainer`] instead.
    pub fn take_withdrawal_reports(&self) -> Option<std::sync::mpsc::Receiver<WithdrawalReport>> {
        self.withdrawal_reports_rx
            .lock()
            .expect("the report channel's lock is held only across this take")
            .take()
    }

    /// Spawns the thread that applies the gate's withdrawal reports and
    /// withdraws the rows they leave detached past their grace. One report
    /// — the switch addresses whose relayed traffic ended with a
    /// connection, each with the box it was attributed to — detaches each
    /// row no other relay still carries ([`RowLiveness`]), and every
    /// [`DETACH_SWEEP_INTERVAL`] the thread withdraws the rows detached for
    /// [`DETACH_GRACE`] ([`Self::withdraw_where`]): so a box whose shuttle
    /// reconnects and carries a frame from its address inside the grace
    /// keeps its row, and one whose attachment stays ended loses it no
    /// later than the grace plus one sweep after its end — inside NET-138's
    /// 60 s. The box's own shuttle connection, the one its frames travel
    /// by, is what the report rides (and a row whose traffic never ends is
    /// never detached).
    ///
    /// A withdrawn row whose creation the registry keeps leaves the
    /// creation dormant with every address reserved for it ([`Creation`]):
    /// its switch and task addresses stay out of the hand-out book, and its
    /// published loopback address stays its name's at the answerer, so its
    /// creator's resume finds them all. Any other withdrawal hands the
    /// box's published loopback address back to the machine's answerer, by
    /// running `release_address` with the row's name, unless something else
    /// owns it ([`Self::release_withdrawn_unless_owned`]: a live row or a
    /// kept creation under the name, or a registration of it in flight),
    /// and its switch address goes back to the hand-out book inside the
    /// withdrawal.
    ///
    /// The thread holds a clone of this registry, so it withdraws the same
    /// rows every other handle sees. That clone carries one of the
    /// reports' senders — the very channel the thread drains — so the
    /// senders are never all gone while the thread runs: the loop does not
    /// exit. The thread is for the process's lifetime, which is the
    /// design's intent, and nothing in teardown may rely on its exit.
    ///
    /// Idempotent by the take underneath: a second call finds no receiver
    /// and spawns nothing.
    pub fn spawn_withdrawal_drainer(&self, release_address: impl Fn(&str) + Send + 'static) {
        // Taken from this registry, never a clone: the receiver lives only
        // on the registry that created the channel, and a clone carries
        // `None` for it, so a clone's take would return `None` and spawn
        // nothing.
        let Some(reports) = self.take_withdrawal_reports() else {
            return;
        };
        let registry = self.clone();
        let spawned = std::thread::Builder::new()
            .name("box-row-withdrawals".to_string())
            .spawn(move || {
                loop {
                    match reports.recv_timeout(DETACH_SWEEP_INTERVAL) {
                        Ok(report) => {
                            for (addr, box_id, generation) in report {
                                registry.detach(addr, box_id, generation);
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                    for record in registry.withdraw_expired_detached() {
                        registry.release_withdrawn_unless_owned(&record.name(), || {
                            release_address(&record.name());
                        });
                    }
                    registry.expire_unconfirmed_holds();
                }
            });
        if let Err(error) = spawned {
            // The reports keep buffering; the rows stay held. A thread the
            // host could not spare is a host that is not running a VM long —
            // but a silent drop of the withdrawal path would leave rows
            // published past their boxes, so say so.
            tracing::warn!(
                %error,
                "could not spawn the box-row withdrawal drainer; rows will \
                 outlive their shuttle connections until it starts"
            );
        }
    }

    /// The read-only view the egress gate decides by — the same rows this
    /// registry holds, shared, so every later registration reaches the
    /// running gate. The view carries a clone of the withdrawal reports'
    /// sender with it: filing one is the view's single write-shaped act, and
    /// it is a report to this process, not a row operation — see
    /// [`BoxTable`].
    #[must_use]
    pub fn table(&self) -> BoxTable {
        BoxTable {
            rows: Arc::clone(&self.rows),
            host_ip_boxes: Arc::clone(&self.host_ip_boxes),
            subnet: self.subnet,
            withdrawal_reports: self.withdrawal_reports.clone(),
            row_withdrawals: Arc::clone(&self.row_withdrawals),
            revoking: Arc::clone(&self.revoking),
            row_epoch: Arc::clone(&self.row_epoch),
            mirror_ledger: Arc::clone(&self.mirror_ledger),
            kernel: Arc::clone(&self.kernel),
            kernel_epoch: self.kernel_epoch,
            #[cfg(test)]
            clock_reads: Arc::clone(&self.clock_reads),
        }
    }

    /// Holds a resident `host_ip` box's egress for the gate (NET-085): the
    /// session's policy, filled under this registry's egress default the
    /// way the guest daemon fills it, and compiled with the node's own
    /// address as its lease, the one source a `host_ip` box's frames carry.
    /// A second admit for the same session with rules equal to the held
    /// ones changes nothing and logs nothing: the cohort record, and so
    /// every resident box's pins and flows, stay. A second admit with other
    /// rules replaces the first. Returns `true`: the gate holds the box's
    /// rules once this returns.
    ///
    /// A real change of the resident set rebuilds the cohort record: a
    /// box admitted with new or changed rules, or a box retired
    /// ([`Self::retire_host_ip_box`]). The pin table then starts a new
    /// entry, so every resident box's name pins and retained flows go, and
    /// each box gets them back when it resolves its names again.
    ///
    /// The policy is the host-side client's, carried over the host's
    /// control socket, never anything the guest says. One info line names
    /// the session and the count of resident boxes.
    ///
    /// A client of this host retires the rules
    /// ([`Self::retire_host_ip_box`]). A reconcile against the in-VM
    /// daemon's session list ([`Self::reconcile_host_ip_boxes`]) also drops
    /// them from the union when the VM no longer runs the box: a reap, a
    /// stop no client issued, a box the in-VM daemon found with no process
    /// (BOX-154), or a box an attach left `stopped` or `exited` through
    /// Keep. Until that reconcile runs, the union can include a box that is
    /// not live. A box the VM runs again (BOX-025) rejoins the union with
    /// the rules the reconcile set aside.
    ///
    /// Each held box's declared policy and lane persist to
    /// [`HOST_IP_RULES_FILE`] beside [`HOST_IP_IDS_FILE`]
    /// ([`Self::persisting_to`]). A VM host daemon restart reloads them as
    /// set-aside rules, so a resumed `host_ip` box the guest reports
    /// running rejoins the union at the next reconcile, with no client
    /// admit. Rules a client retired are not persisted, and a box the guest
    /// no longer lists is forgotten.
    pub fn admit_host_ip_box(
        &self,
        session_id: boxes::SessionId,
        declared: Option<&EgressPolicy>,
    ) -> bool {
        self.admit_host_ip_box_with_lane(session_id, declared, false)
    }

    /// [`Self::admit_host_ip_box`] for a box that says whether it declares
    /// a credentialed upstream (BEP-083). The cohort's lane to the Box
    /// Egress Proxy's listener is open while one resident member declares
    /// one
    /// ([`HostIpBoxRules::declares_credentialed_upstream`]).
    pub fn admit_host_ip_box_with_lane(
        &self,
        session_id: boxes::SessionId,
        declared: Option<&EgressPolicy>,
        credentialed_upstream: bool,
    ) -> bool {
        let rules = self.host_ip_box_rules(session_id, declared.cloned(), credentialed_upstream);
        let mut resident = self
            .host_ip_boxes
            .write()
            .expect("the resident host_ip boxes' lock is never held across a panic");
        // Every admit, a repeated one too, is newer than any session list
        // read before it: a reconcile of that list leaves this box alone
        // ([`Self::reconcile_host_ip_boxes`]).
        resident.admits += 1;
        let admit = resident.admits;
        resident.admitted_at.insert(session_id, admit);
        // BEP-043: a minted id admitted with a credentialed lane is revoked
        // at its box's destroy, a destroy after a restart too. The resident
        // set's lock is taken before the ids' lock, as on the register path.
        let credentialed_changed = credentialed_upstream && {
            let id = session_id.to_bytes();
            let mut ids = self.host_ip_id_set();
            if ids.ids.contains(&id) {
                ids.credentialed_admit.insert(id, admit);
                ids.credentialed.insert(id)
            } else {
                false
            }
        };
        if resident
            .boxes
            .get(&session_id)
            .is_some_and(|held| **held == rules)
        {
            // An attach re-admits with the rules the set already holds. The
            // cohort record stays the same `Arc`, so the pins and flows every
            // resident box took under it stay too.
            drop(resident);
            if credentialed_changed {
                self.persist_host_ip_ids();
            }
            return true;
        }
        // A client's admit supersedes any rules a reconcile set aside for
        // the session: the client's are the ones it holds now.
        resident.dormant.remove(&session_id);
        let newly_resident = resident.boxes.insert(session_id, Arc::new(rules)).is_none();
        // Under the resident set's lock, so the kernel's members follow the
        // set in order. An admit that repeats the rules held returned above,
        // so the warning is said once for each policy a box is admitted with.
        let policy = self.host_ip_policy(declared);
        warn_unenforced_subnets(
            policy.as_ref(),
            None,
            Some(session_id),
            credentialed_upstream,
        );
        // The members and the record's generation change in one write of
        // the configuration ([`KernelConfig::keep_member`]).
        resident.cohort = HostIpBoxes::cohort_record(&resident.boxes, self.subnet);
        self.kernel_config().keep_member(
            session_id,
            &MemberFacts {
                policy: policy.as_ref(),
                laned: credentialed_upstream,
            },
            resident.cohort.as_ref().map(|cohort| cohort.generation),
        );
        let count = resident.boxes.len();
        // Under the resident set's lock, so the mirror's flag follows the
        // set in order (NET-138).
        let was_published = self
            .node_mirror
            .set_published(resident.boxes.keys().copied().collect());
        drop(resident);
        if credentialed_changed {
            self.persist_host_ip_ids();
        }
        self.persist_host_ip_rules();
        // The first box since the last one ended binds the ports the guest
        // still holds as listening (NET-138).
        if !was_published {
            self.node_mirror.bind_held();
        }
        // A resident box's held name answers its node's address, so the
        // answerer's table changed (NET-129).
        if newly_resident {
            self.ping();
        }
        // The mirror's state beside the count, so a host can read whether the
        // node's binds were mirrored when the set changed (NET-129).
        let mirrored = self
            .node_mirror
            .mirrored_address()
            .map_or_else(|| "none".to_string(), |address| address.to_string());
        tracing::info!(
            session = %session_id,
            resident_host_ip_boxes = count,
            credentialed_upstream,
            mirrored_address = %mirrored,
            "holding the host_ip box's egress rules; box-marked frames from the node \
             address are decided by the resident boxes' rules"
        );
        true
    }

    /// A `host_ip` box's rules from its client's declared policy, filled
    /// under this registry's egress default the way the guest daemon fills
    /// it, and compiled with the node's own address as its lease
    /// ([`Self::admit_host_ip_box`], and a reload in [`Self::persisting_to`]).
    fn host_ip_box_rules(
        &self,
        session_id: boxes::SessionId,
        declared: Option<EgressPolicy>,
        credentialed_upstream: bool,
    ) -> HostIpBoxRules {
        let policy = self.host_ip_policy(declared.as_ref());
        let node = self.subnet.daemon_ip().octets();
        let resolver = self.subnet.dns_server().octets();
        HostIpBoxRules {
            session_id,
            credentialed_upstream,
            egress: EgressRules::from_policy(policy.as_ref(), resolver, node),
            dns_hosts: policy
                .as_ref()
                .and_then(|policy| policy.allow_dns_hosts.clone())
                .unwrap_or_default(),
            allow_subnets: policy
                .as_ref()
                .and_then(|policy| policy.allow_subnets.clone()),
            declared,
        }
    }

    /// The network kernel's configuration built from scratch from this
    /// registry's rows and resident `host_ip` boxes, by the builders a
    /// registration uses, each row with the policy the live configuration
    /// kept for its address: what the live configuration is compared with.
    /// The policy comes from the live holder, so one noted wrongly is wrong
    /// on both sides of [`Self::assert_kernel_in_step`]; NC7's test covers
    /// it, deciding frames against the registry's own compiled rules.
    #[cfg(test)]
    pub(crate) fn kernel_from_registry(&self) -> KernelConfig {
        let rows: Vec<(Ipv4Addr, Arc<str>, bool, bool, u64)> = self
            .rows
            .read()
            .expect("the row lock is never held across a panic")
            .values()
            .map(|row| {
                (
                    row.switch_addr,
                    row.name(),
                    row.credentialed_upstream,
                    row.is_task_row(),
                    row.generation,
                )
            })
            .collect();
        let members: Vec<(boxes::SessionId, Option<EgressPolicy>, bool)> = self
            .host_ip_boxes
            .read()
            .expect("the resident host_ip boxes' lock is never held across a panic")
            .boxes
            .iter()
            .map(|(session, rules)| {
                (
                    *session,
                    self.host_ip_policy(rules.declared.as_ref()),
                    rules.credentialed_upstream,
                )
            })
            .collect();
        let policies: Vec<Option<EgressPolicy>> = {
            let live = self
                .kernel
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rows.iter()
                .map(|(addr, ..)| {
                    live.row_policy(*addr)
                        .expect("the live configuration keeps a policy for every row")
                })
                .collect()
        };
        KernelConfig::from_parts(
            self.subnet,
            rows.iter().zip(&policies).map(
                |((addr, name, laned, task_row, generation), policy)| {
                    (
                        *addr,
                        RowFacts {
                            name,
                            policy: policy.as_ref(),
                            laned: *laned,
                            task_row: *task_row,
                            generation: *generation,
                        },
                    )
                },
            ),
            members.iter().map(|(session, policy, laned)| {
                (
                    *session,
                    MemberFacts {
                        policy: policy.as_ref(),
                        laned: *laned,
                    },
                )
            }),
        )
        .expect("every row the registry holds is one the kernel holds")
    }

    /// The network kernel's configuration, to read.
    #[cfg(test)]
    pub(crate) fn kernel_for_tests(&self) -> std::sync::RwLockReadGuard<'_, KernelConfig> {
        self.kernel
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Gives out every name number the network kernel's configuration holds
    /// ([`KernelConfig::exhaust_names_for_tests`]).
    #[cfg(test)]
    pub(crate) fn kernel_exhaust_names_for_tests(&self) {
        self.kernel_config().exhaust_names_for_tests();
    }

    /// Poisons the network kernel configuration's lock: a panic while its
    /// write guard is held, caught here.
    #[cfg(test)]
    pub(crate) fn poison_kernel_for_tests(&self) {
        let kernel = Arc::clone(&self.kernel);
        let caught = std::panic::catch_unwind(move || {
            let _held = kernel
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            panic!("a panic while the configuration's write lock is held");
        });
        assert!(caught.is_err(), "the closure panicked");
        assert!(
            self.kernel.is_poisoned(),
            "the configuration's lock is poisoned"
        );
    }

    /// Panics unless the network kernel's configuration never differed from
    /// the registry and holds what a configuration built from scratch from
    /// the registry holds.
    #[cfg(test)]
    pub(crate) fn assert_kernel_in_step(&self) {
        let rebuilt = self.kernel_from_registry();
        // The node row's ports, read before the configuration's lock is
        // taken, which is never held above a registry lock.
        let node_ports: Vec<u16> = self
            .rows
            .read()
            .expect("the row lock is never held across a panic")
            .get(&self.subnet.daemon_ip().octets())
            .map(|node| node.admitted_ports().to_vec())
            .unwrap_or_default();
        // The resident host_ip boxes' record's generation, read under their
        // own lock before the configuration's lock is taken.
        let cohort = self
            .host_ip_boxes
            .read()
            .expect("the resident host_ip boxes' lock is never held across a panic")
            .cohort
            .as_ref()
            .map(|cohort| cohort.generation);
        let live = self
            .kernel
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            live.divergences(),
            0,
            "the kernel's configuration never differed from the registry"
        );
        live.assert_in_step_with(&rebuilt);
        assert_eq!(
            live.cohort_generation(),
            cohort,
            "the kernel keeps the generation of the resident host_ip boxes' record"
        );
        // The alias's exposures and baseline ports are compared with the
        // holder's own inputs, which no registry holds: this checks the
        // hostname-proxy part, taken from the node row the registry holds,
        // and the exposures rest on the test that writes an exposure file
        // and reads the kernel's arm.
        live.assert_alias_built_from(&node_ports);
        live.assert_tables_held();
    }

    /// A `host_ip` box's policy from its client's declared one, filled under
    /// this registry's egress default the way the guest daemon fills it:
    /// what its rules are compiled from, and what the network kernel's
    /// member is built from. `None` is the allow-all the default leaves.
    fn host_ip_policy(&self, declared: Option<&EgressPolicy>) -> Option<EgressPolicy> {
        match boxes::effective_egress(
            declared,
            boxes::NetworkMode::HostNet,
            self.egress_default_phase,
            self.egress_deny_all_opt_out,
        ) {
            boxes::EffectiveEgress::Declared(policy) => Some(policy),
            boxes::EffectiveEgress::DenyAll => Some(EgressPolicy::deny_all()),
            boxes::EffectiveEgress::AllowAll => None,
        }
    }

    /// The egress the build row of the `host_ip` box `session_id` registers
    /// with (NET-169): the policy its creator declared when this host
    /// admitted it, under this host's egress default. `None` when this host
    /// holds no rules for the box, resident or set aside, or when they admit
    /// nothing.
    #[must_use]
    pub fn host_ip_build_row_egress(&self, session_id: boxes::SessionId) -> Option<EgressPolicy> {
        let held = self
            .host_ip_boxes
            .read()
            .expect("the resident host_ip boxes' lock is never held across a panic");
        let rules = held
            .boxes
            .get(&session_id)
            .or_else(|| held.dormant.get(&session_id))?;
        match boxes::effective_egress(
            rules.declared.as_ref(),
            boxes::NetworkMode::HostNet,
            self.egress_default_phase,
            self.egress_deny_all_opt_out,
        ) {
            boxes::EffectiveEgress::DenyAll => None,
            boxes::EffectiveEgress::Declared(policy) if policy.admits_nothing() => None,
            boxes::EffectiveEgress::Declared(policy) => Some(policy),
            // The box's own rules allow everything. An internet grant is
            // narrower than that (NET-168), so it is not this row's.
            boxes::EffectiveEgress::AllowAll => Some(EgressPolicy {
                allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                allow_dns_hosts: Some(Vec::new()),
                allow_protocols: None,
                deny_subnets: None,
            }),
        }
    }

    /// Drops the egress [`Self::admit_host_ip_box`] holds for a session:
    /// its box stopped or was destroyed, as `end` says, so its rules admit
    /// nothing from now on. A session the set does not hold is the goal
    /// state already holding. Only a destroy revokes: a destroyed box that
    /// declared a credentialed upstream under an id this registry minted
    /// has its id revoked at the Box Egress Proxy (BEP-043). A stopped box
    /// keeps its id, because a restart brings it back. A destroy also ends
    /// the box's entry in [`KEPT_BOXES_FILE`], whatever its mode; a stop
    /// keeps it. Returns whether a box's rules were dropped.
    pub fn retire_host_ip_box(
        &self,
        session_id: boxes::SessionId,
        end: minimald_rpc::HostIpBoxEnd,
    ) -> bool {
        let mut resident = self
            .host_ip_boxes
            .write()
            .expect("the resident host_ip boxes' lock is never held across a panic");
        // Rules a reconcile set aside go too: a destroyed box is never
        // admitted again ([`Self::reconcile_host_ip_boxes`]). They still
        // decide whether the destroy revokes: a box the guest stopped holds
        // its rules there alone (BEP-043).
        let dormant_rules = resident.dormant.remove(&session_id);
        resident.admitted_at.remove(&session_id);
        let removed_rules = resident.boxes.remove(&session_id);
        let removed = removed_rules.is_some();
        let credentialed = removed_rules
            .as_deref()
            .or(dormant_rules.as_deref())
            .is_some_and(HostIpBoxRules::declares_credentialed_upstream);
        if removed {
            resident.cohort = HostIpBoxes::cohort_record(&resident.boxes, self.subnet);
            self.kernel_config().drop_member(
                session_id,
                resident.cohort.as_ref().map(|cohort| cohort.generation),
            );
        }
        let count = resident.boxes.len();
        if removed {
            // Under the resident set's lock, so the mirror's flag follows
            // the set in order (NET-138).
            self.node_mirror
                .set_published(resident.boxes.keys().copied().collect());
        }
        drop(resident);
        if removed || dormant_rules.is_some() {
            self.persist_host_ip_rules();
        }
        // The box ended, so its registration name no longer answers a mint
        // ask: a later box under the name is a new creation. The id stays
        // for the collision check (BEP-082).
        let id = session_id.to_bytes();
        let mut ids = self.host_ip_id_set();
        let named_before = ids.by_name.len();
        ids.by_name.retain(|_, named| named.id != id);
        let name_withdrawn = ids.by_name.len() != named_before;
        let minted = ids.ids.contains(&id);
        // A stop drops the rules, so a later destroy of the stopped box
        // finds none. The id set keeps whether the box was credentialed,
        // for that destroy to revoke, across a restart too.
        let (credentialed, ids_changed) = match end {
            minimald_rpc::HostIpBoxEnd::Stopped => {
                let changed = credentialed && minted && ids.credentialed.insert(id);
                (false, changed)
            }
            minimald_rpc::HostIpBoxEnd::Destroyed => {
                ids.credentialed_admit.remove(&id);
                let was = ids.credentialed.remove(&id);
                (was || credentialed, was)
            }
        };
        drop(ids);
        if ids_changed {
            self.persist_host_ip_ids();
        }
        // A destroy ends the box, so the host keeps it no longer. A stopped
        // box is still kept.
        if end == minimald_rpc::HostIpBoxEnd::Destroyed
            && self.kept_box_set().remove(&session_id).is_some()
        {
            self.kept_since_set().remove(&session_id);
            self.persist_kept_boxes();
        }
        // BEP-043: the destroy of a host_ip box with a credentialed lane
        // records a revocation of its minted id with the proxy, as the
        // destroy of an own-address box does. A stop revokes nothing. The
        // id stays in the id set, so no later mint takes it (BEP-082). The
        // retire never waits for the proxy.
        if credentialed
            && minted
            && let Some(path) = self.proxy_control.as_deref()
        {
            spawn_revocation(
                path.clone(),
                Arc::clone(&self.proxy_forgets),
                id,
                BoxEnd::HostIpRetire,
            );
        }
        if name_withdrawn {
            tracing::info!(
                session = %session_id,
                "withdrew the host_ip box's registration name"
            );
        }
        if removed {
            tracing::info!(
                session = %session_id,
                resident_host_ip_boxes = count,
                "dropped the host_ip box's egress rules"
            );
            // The last host-address box ended: no box shares the node's
            // namespace any more, so nothing the mirror binds has a
            // listener behind it (NET-138's box end). The mirror checks
            // the flag again under its own lock, so a box published since
            // keeps its binds.
            if count == 0 {
                self.node_mirror.end_binds(MirrorEnd::BoxEnd);
            }
            // The box's held name answers NODATA again (NET-128).
            self.ping();
        }
        removed
    }

    /// Brings the resident `host_ip` boxes in line with what the in-VM
    /// daemon runs (NET-085). `guest` is the in-VM daemon's session list,
    /// as each session's state. A resident box the guest does not report
    /// running leaves the union the gate decides box-marked frames by: the
    /// in-VM daemon reaped it, stopped it, or found it with no process, and
    /// no client of this host retired it. Its rules are set aside, not
    /// dropped. A set-aside box the guest reports running again (a resume)
    /// rejoins the union with those rules. A set-aside box the guest no
    /// longer lists at all is forgotten. A box the guest no longer lists
    /// was destroyed there: when it declared a credentialed upstream under
    /// an id this registry minted, its id is revoked at the Box Egress
    /// Proxy, as a client's destroy does (BEP-043). So is the id of a
    /// credentialed box that holds no rules here, a stopped one or one from
    /// before a restart, once the guest no longer lists it.
    ///
    /// Root in the VM controls the guest's list, so a guest can move the
    /// union, but only within the rules host clients admitted, never past
    /// them. A false `running` can bring back a set-aside box's rules, as a
    /// real resume in the VM does. A false absence can drop a box's rules,
    /// and revoke a grant box's id: that only takes a credential away.
    /// A box the host never admitted gains nothing. Rules a client retired
    /// are never set aside ([`Self::retire_host_ip_box`]), so no list
    /// brings them back.
    ///
    /// `mark` is [`Self::host_ip_admit_mark`], taken before the list was
    /// read. A box a client admitted after the mark keeps its rules for
    /// this pass: the list can predate the box, or its resume.
    ///
    /// One info line per box dropped or admitted again, naming the box, its
    /// state in the guest and the trigger. A pass that changes nothing logs
    /// nothing.
    pub fn reconcile_host_ip_boxes(
        &self,
        guest: &BTreeMap<boxes::SessionId, boxes::BoxState>,
        mark: HostIpAdmitMark,
        trigger: HostIpReconcileTrigger,
    ) -> HostIpReconcile {
        // Independent of the resident set: a kept box the guest does not
        // list goes, whatever else the reconcile finds (#3988, #3989).
        self.forget_kept_boxes_the_guest_lacks(guest);
        let mut outcome = HostIpReconcile::default();
        // The boxes the guest destroyed, each with whether its rules
        // declared a credentialed upstream: their registration names go,
        // and a grant box's minted id is revoked, as a destroy's retire
        // does ([`Self::retire_host_ip_box`], BEP-043).
        let mut ended: Vec<(boxes::SessionId, bool)> = Vec::new();
        let mut resident = self
            .host_ip_boxes
            .write()
            .expect("the resident host_ip boxes' lock is never held across a panic");
        let gone: Vec<boxes::SessionId> = resident
            .boxes
            .keys()
            .filter(|session| !guest.get(session).copied().is_some_and(guest_runs))
            .filter(|session| {
                resident
                    .admitted_at
                    .get(session)
                    .is_none_or(|admit| *admit <= mark.0)
            })
            .copied()
            .collect();
        for session in gone {
            if let Some(rules) = resident.boxes.remove(&session) {
                // Each step's members and the record after it change in one
                // write of the configuration ([`KernelConfig::drop_member`]).
                resident.cohort = HostIpBoxes::cohort_record(&resident.boxes, self.subnet);
                self.kernel_config().drop_member(
                    session,
                    resident.cohort.as_ref().map(|cohort| cohort.generation),
                );
                // A box the guest no longer lists is destroyed there: no
                // resume can bring it back, so nothing is set aside.
                if guest.contains_key(&session) {
                    resident.dormant.insert(session, rules);
                } else {
                    ended.push((session, rules.declares_credentialed_upstream()));
                }
                outcome.dropped.push(session);
            }
        }
        let back: Vec<boxes::SessionId> = resident
            .dormant
            .keys()
            .filter(|session| guest.get(session).copied().is_some_and(guest_runs))
            .copied()
            .collect();
        for session in back {
            if let Some(rules) = resident.dormant.remove(&session) {
                let policy = self.host_ip_policy(rules.declared.as_ref());
                let laned = rules.credentialed_upstream;
                resident.boxes.insert(session, rules);
                resident.cohort = HostIpBoxes::cohort_record(&resident.boxes, self.subnet);
                self.kernel_config().keep_member(
                    session,
                    &MemberFacts {
                        policy: policy.as_ref(),
                        laned,
                    },
                    resident.cohort.as_ref().map(|cohort| cohort.generation),
                );
                outcome.admitted.push(session);
            }
        }
        // A set-aside box the guest no longer lists was destroyed there.
        ended.extend(
            resident
                .dormant
                .iter()
                .filter(|(session, _)| !guest.contains_key(session))
                .map(|(session, rules)| (*session, rules.declares_credentialed_upstream())),
        );
        resident
            .dormant
            .retain(|session, _| guest.contains_key(session));
        let HostIpBoxes {
            boxes: held,
            dormant,
            admitted_at,
            ..
        } = &mut *resident;
        admitted_at
            .retain(|session, _| held.contains_key(session) || dormant.contains_key(session));
        let mut revoke: Vec<BoxId> = Vec::new();
        let ids_changed = {
            // The resident set's lock is taken before the ids' lock, as on
            // the register path.
            let mut ids = self.host_ip_id_set();
            let mut changed = false;
            if !ended.is_empty() {
                ids.by_name.retain(|_, named| {
                    !ended
                        .iter()
                        .any(|(session, _)| session.to_bytes() == named.id)
                });
                // The destroy is final, so the id leaves the credentialed
                // set. It stays in the id set, so no later mint takes it
                // (BEP-082).
                for (session, credentialed) in &ended {
                    let id = session.to_bytes();
                    ids.credentialed_admit.remove(&id);
                    let was = ids.credentialed.remove(&id);
                    changed |= was;
                    if (*credentialed || was) && ids.ids.contains(&id) {
                        revoke.push(id);
                    }
                }
            }
            // A credentialed id whose box holds no rules here and that the
            // guest no longer lists was destroyed there: a stopped grant
            // box, or one from before a restart. A box a client admitted
            // after the mark is left alone, as above.
            let swept: Vec<BoxId> = ids
                .credentialed
                .iter()
                .copied()
                .filter(|id| {
                    let session = boxes::SessionId::from_bytes(*id);
                    !guest.contains_key(&session)
                        && !held.contains_key(&session)
                        && !dormant.contains_key(&session)
                        && ids
                            .credentialed_admit
                            .get(id)
                            .is_none_or(|admit| *admit <= mark.0)
                })
                .collect();
            for id in swept {
                ids.credentialed.remove(&id);
                ids.credentialed_admit.remove(&id);
                ids.by_name.retain(|_, named| named.id != id);
                changed = true;
                revoke.push(id);
            }
            changed
        };
        if let Some(path) = self.proxy_control.as_deref() {
            // BEP-043: the end of a grant box revokes its id, whichever
            // side destroyed it. The pass never waits for the proxy.
            for id in revoke {
                spawn_revocation(
                    path.clone(),
                    Arc::clone(&self.proxy_forgets),
                    id,
                    BoxEnd::HostIpGuestDestroy,
                );
            }
        }
        // A box the guest destroyed leaves the persisted rules. A box set
        // aside or admitted again keeps its entry.
        let rules_changed = !ended.is_empty();
        if outcome.is_empty() {
            drop(resident);
            if ids_changed {
                self.persist_host_ip_ids();
            }
            if rules_changed {
                self.persist_host_ip_rules();
            }
            return outcome;
        }
        // The record is the one the last step above made: every dropped or
        // readmitted box changed it, with the members, in one write.
        let count = resident.boxes.len();
        // Under the resident set's lock, so the mirror's flag follows the
        // set in order (NET-138).
        let was_published = self
            .node_mirror
            .set_published(resident.boxes.keys().copied().collect());
        drop(resident);
        if ids_changed {
            self.persist_host_ip_ids();
        }
        if rules_changed {
            self.persist_host_ip_rules();
        }
        for session in &outcome.dropped {
            tracing::info!(
                session = %session,
                guest_state = guest_state_name(guest.get(session).copied()),
                trigger = %trigger,
                resident_host_ip_boxes = count,
                "dropped the host_ip box's egress rules: the VM no longer runs the box"
            );
        }
        for session in &outcome.admitted {
            tracing::info!(
                session = %session,
                guest_state = guest_state_name(guest.get(session).copied()),
                trigger = %trigger,
                resident_host_ip_boxes = count,
                "holding the host_ip box's egress rules again: the VM runs the box again"
            );
        }
        if !outcome.admitted.is_empty() && !was_published {
            self.node_mirror.bind_held();
        }
        // The resident set changed, so the held names' answers did too
        // (NET-129).
        self.ping();
        if count == 0 {
            self.node_mirror.end_binds(MirrorEnd::BoxEnd);
        }
        outcome
    }

    /// The client admits so far. Take it before reading the in-VM daemon's
    /// session list, and hand it to [`Self::reconcile_host_ip_boxes`] with
    /// that list.
    #[must_use]
    pub fn host_ip_admit_mark(&self) -> HostIpAdmitMark {
        let resident = self
            .host_ip_boxes
            .read()
            .expect("the resident host_ip boxes' lock is never held across a panic");
        HostIpAdmitMark(resident.admits)
    }

    /// Whether a client admitted any of `sessions` after `mark`, among the
    /// boxes whose rules are held, resident or set aside. The reconcile
    /// thread asks it of the boxes a pass dropped: a box a client admitted
    /// since the previous pass can be one whose resume is still starting.
    #[must_use]
    pub fn host_ip_admitted_after(
        &self,
        sessions: &[boxes::SessionId],
        mark: HostIpAdmitMark,
    ) -> bool {
        let resident = self
            .host_ip_boxes
            .read()
            .expect("the resident host_ip boxes' lock is never held across a panic");
        sessions.iter().any(|session| {
            resident
                .admitted_at
                .get(session)
                .is_some_and(|admit| *admit > mark.0)
        })
    }

    /// Whether this registry keeps a box with no row (#3988): a reconcile
    /// pass then has kept boxes to check against the guest's list, so the
    /// reconcile thread runs one (#3989).
    #[must_use]
    pub fn holds_kept_boxes(&self) -> bool {
        !self.kept_box_set().is_empty()
    }

    /// Whether any `host_ip` box's rules are held, resident or set aside,
    /// any credentialed id waits for its box's destroy to revoke it, or any
    /// requester build row waits for its box's end: a reconcile has nothing
    /// to do while this is `false`.
    #[must_use]
    pub fn holds_host_ip_boxes(&self) -> bool {
        {
            let resident = self
                .host_ip_boxes
                .read()
                .expect("the resident host_ip boxes' lock is never held across a panic");
            if !resident.boxes.is_empty() || !resident.dormant.is_empty() {
                return true;
            }
            // The ids' lock after the resident set's, as on the register path.
            if !self.host_ip_id_set().credentialed.is_empty() {
                return true;
            }
        }
        self.creations()
            .all()
            .any(|creation| creation.build_row == Some(BuildRow::Requester))
    }

    /// The requester build rows whose box the in-VM daemon no longer lists,
    /// by name (NET-169). A requester row stands until its box's
    /// retirement ([`Self::withdraw_build_row`]), and a creator that never
    /// retires the box would leave it for good. A box the guest's list
    /// leaves out was destroyed there, so its row is one to withdraw.
    ///
    /// `guest` is the in-VM daemon's session list, read after `mark`
    /// ([`Self::host_ip_admit_mark`]). A box the list names, in any state,
    /// keeps its row. So does a row registered after the mark: the list can
    /// predate its box. A row reloaded at a start has no mark, and the
    /// first list read after the start decides it.
    ///
    /// The guest controls its list, so a false absence can end a row whose
    /// box still runs. That only takes network away from the box's builds,
    /// as a false absence takes a `host_ip` box's own rules away
    /// ([`Self::reconcile_host_ip_boxes`]).
    #[must_use]
    pub fn requester_rows_without_a_box(
        &self,
        guest: &BTreeMap<boxes::SessionId, boxes::BoxState>,
        mark: HostIpAdmitMark,
    ) -> Vec<String> {
        let rows: BTreeMap<String, String> = self
            .creations()
            .all()
            .filter(|creation| creation.build_row == Some(BuildRow::Requester))
            .map(|creation| (canonical_box_name(&creation.name), creation.name.clone()))
            .collect();
        let listed: BTreeSet<String> = guest
            .keys()
            .map(|session| canonical_box_name(&minimald_rpc::requester_build_row_name(*session)))
            .collect();
        let mut resident = self
            .host_ip_boxes
            .write()
            .expect("the resident host_ip boxes' lock is never held across a panic");
        // An admit newer than the mark can be a registration whose creation
        // is not visible yet: it stays.
        resident
            .requester_rows_at
            .retain(|name, admit| rows.contains_key(name) || *admit > mark.0);
        rows.into_iter()
            .filter(|(key, _)| !listed.contains(key))
            .filter(|(key, _)| {
                resident
                    .requester_rows_at
                    .get(key)
                    .is_none_or(|admit| *admit <= mark.0)
            })
            .map(|(_, name)| name)
            .collect()
    }

    /// Sets the binder the node's mirror binds with ([`MirrorBinder`]):
    /// the host-side party that opens a listener at the node's address on
    /// the host and undoes it. Returns `self`, for the caller's chain. A
    /// registry with no binder holds every notice and binds nothing.
    #[must_use]
    pub fn with_mirror_binder(self, binder: Arc<dyn MirrorBinder>) -> Self {
        self.node_mirror.set_binder(binder);
        self
    }

    /// The node row's mirror ([`NodeMirror`]).
    pub fn node_mirror(&self) -> &NodeMirror {
        &self.node_mirror
    }

    /// Opens the node's mirror at `address`, the reserved-range address the
    /// host allocated for this node (NET-129, NET-138). The address must be
    /// in the run of the reserved local range the answerer hands out
    /// ([`switch::box_loopback_interior`]), so `127.0.0.1`, the wildcard and
    /// the answerer's own `.1` are refused, and it must not be a box row's
    /// published loopback address. A changed address undoes every bind at the old
    /// one first.
    ///
    /// # Errors
    ///
    /// [`MirrorAddressRefused`] names why the address cannot hold the
    /// node's binds. The mirror keeps its earlier address, if it had one.
    pub fn open_node_mirror(&self, address: Ipv4Addr) -> Result<(), MirrorAddressRefused> {
        // The run the answerer hands addresses out of: the range's `.1` is
        // the answerer's own, so the node's binds never open there.
        let (first, last) = switch::box_loopback_interior();
        if !(first..=last).contains(&address) {
            return Err(MirrorAddressRefused::OutsideReservedRange(address));
        }
        let held_by_a_row = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned")
            .values()
            .any(|record| record.loopback_addr() == address);
        if held_by_a_row {
            return Err(MirrorAddressRefused::HeldByAnotherNamespace(address));
        }
        self.node_mirror.open(address);
        // The resident host-address boxes' names answer at the address now
        // (NET-129).
        self.ping();
        Ok(())
    }

    /// Records the whole-range probe's verdict on the node's mirror
    /// ([`NodeMirror::set_range_probe`]) and pings the table when the
    /// mirrored address changed. A failing probe then republishes the
    /// host-address names as NODATA at once (NET-129), and a passing one
    /// republishes the node's address, never a recheck interval later.
    pub fn set_node_range_probe(&self, passes: bool) {
        let before = self.node_mirror.mirrored_address();
        self.node_mirror.set_range_probe(passes);
        let after = self.node_mirror.mirrored_address();
        if before != after {
            tracing::debug!(
                ?before,
                ?after,
                range_passes = passes,
                "the node's mirrored address changed on a range probe verdict"
            );
            self.ping();
        }
    }

    /// Takes one listen notice from the in-VM daemon ([`NodeMirror::notice`])
    /// with this node's host-address boxes' residency as the gate: while
    /// no host-address box is published, a listening notice binds nothing.
    /// A listening notice for one of the node's infrastructure ports
    /// ([`crate::control::guest_infrastructure_ports`]) is refused here, so
    /// no caller can reach a bind without that check.
    pub fn mirror_notice(&self, notice: minimald_rpc::ListenNotice) -> MirrorOutcome {
        // NET-138: the node's own listeners are never mirrored.
        let infrastructure = crate::control::guest_infrastructure_ports(self);
        self.node_mirror
            .notice(notice, &infrastructure, Instant::now())
    }
}

/// The working cap on listening notices the node's mirror takes per
/// trailing second (NET-138): 20. A stop notice is never counted or
/// refused, because it can only narrow what the host binds.
pub const MIRROR_NOTICES_PER_SECOND: usize = 20;

/// The trailing window [`MIRROR_NOTICES_PER_SECOND`] counts over.
const MIRROR_NOTICE_WINDOW: Duration = Duration::from_secs(1);

/// The working cap on the ports the node's mirror holds at once, bound or
/// waiting for its bind (NET-138): 64. A listening notice for a new port
/// past it is refused as capped.
pub const MIRRORED_BINDS_CAP: usize = 64;

/// The host-side party that makes the node's mirrored binds: it opens a
/// TCP listener at the node's address on the host that forwards to the
/// same port at the guest node, and undoes it.
pub trait MirrorBinder: Send + Sync + std::fmt::Debug {
    /// Binds `port` at `address` on the host, at that port only.
    ///
    /// # Errors
    ///
    /// [`MirrorBindError::Occupied`] when something on the host already
    /// holds the port at the address. The binder never tries another port
    /// or another address.
    fn bind(&self, address: Ipv4Addr, port: u16) -> Result<(), MirrorBindError>;

    /// Undoes the bind of `port` at `address`. When the undo stands, it
    /// also resets the connections the bind still carries, and says how
    /// many it reset.
    fn unbind(&self, address: Ipv4Addr, port: u16) -> MirrorUnbind;
}

/// What a [`MirrorBinder::unbind`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorUnbind {
    /// The bind is undone, and `connections_reset` connections it carried
    /// were reset.
    Undone {
        /// How many tracked connections the undo reset.
        connections_reset: usize,
    },
    /// The host refused the undo. The bind can still stand.
    Refused(String),
    /// The host did not answer the undo. The bind can still stand.
    Unanswered(String),
}

/// Why a [`MirrorBinder`] made no bind.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MirrorBindError {
    /// Something on the host already holds the port at the address.
    #[error("the host port is already in use")]
    Occupied,
    /// The bind failed for another reason.
    #[error("{0}")]
    Failed(String),
    /// The host did not answer the bind. The calls after it in the same
    /// change wait for the next retry, so a stalled host costs one wait.
    #[error("{0}")]
    Unanswered(String),
}

/// Why [`BoxRegistry::open_node_mirror`] refused an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MirrorAddressRefused {
    /// The address is not in the run of the reserved local range that
    /// boxes take addresses from: the wildcard, `127.0.0.1`, the range's
    /// `.1`, or any other address.
    #[error("{0} is not an address of the reserved local range that boxes use")]
    OutsideReservedRange(Ipv4Addr),
    /// A box row publishes at the address.
    #[error("{0} is the published address of a box")]
    HeldByAnotherNamespace(Ipv4Addr),
}

/// What the node's mirror did with one listen notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorOutcome {
    /// The port is bound at the node's address.
    Bound,
    /// The port is held, and binds once the range probe passes and the
    /// node's address is open.
    Waiting,
    /// The bind is undone, or was never made.
    Unbound,
    /// Something on the host already holds the port at the node's address.
    /// Nothing was bound, at that port or any other.
    Collided,
    /// The port is one the VM host provisioned for the guest's own
    /// services. Nothing was bound.
    RefusedInfrastructure,
    /// The notice rate or the bind cap refused the notice.
    Capped,
    /// No host-address box is published on the node.
    NoHostAddressBox,
    /// The binder failed for a reason other than a held port.
    BindFailed,
    /// The notice named port 0, which no listener holds. A bind there
    /// takes whatever port the host picks, so nothing was bound.
    PortZero,
}

impl MirrorOutcome {
    /// The outcome as the audit lines name it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bound => "bound",
            Self::Waiting => "waiting",
            Self::Unbound => "unbound",
            Self::Collided => "collided",
            Self::RefusedInfrastructure => "refused-infrastructure",
            Self::Capped => "capped",
            Self::NoHostAddressBox => "no-host-address-box",
            Self::BindFailed => "bind-failed",
            Self::PortZero => "port-zero",
        }
    }
}

/// What ended the node's mirrored binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorEnd {
    /// The last host-address box ended.
    BoxEnd,
    /// The node's own row ended.
    NodeEnd,
    /// The range probe stopped passing.
    RangeProbeFailed,
    /// The node's address changed.
    AddressChanged,
}

impl MirrorEnd {
    fn as_str(self) -> &'static str {
        match self {
            Self::BoxEnd => "box-end",
            Self::NodeEnd => "node-end",
            Self::RangeProbeFailed => "range-probe-failed",
            Self::AddressChanged => "address-changed",
        }
    }
}

/// The node row's mirrored binds (NET-138, NET-129). A host-address box
/// shares the guest node's namespace, so on a VM-backed host its listeners
/// are reachable on the host only when the host binds the same port at the
/// node's own reserved-range address and forwards it in. The in-VM daemon
/// tells the host which ports listen ([`minimald_rpc::ListenNotice`]): a
/// port and a state, never an address. So the host decides the address
/// alone: the node's allocated reserved-range address, never `127.0.0.1`,
/// a wildcard or another namespace's address.
///
/// The rules the mirror keeps:
///
/// * A bind is made only while the whole-range probe passes
///   ([`Self::set_range_probe`]) and the node's address is open
///   ([`BoxRegistry::open_node_mirror`]). Before that, a listening port is
///   held and bound when both hold.
/// * A port that is already in use on the host is a collision. It is
///   recorded ([`Self::collisions`]) for the surfaces that list it, and
///   never moved to another port or address.
/// * A stop notice, the last host-address box's end and the node's end
///   undo the bind. The binder resets the connections it carries. An undo
///   the host refused or did not answer is owed, and retried before every
///   later change and on every probe verdict ([`Self::set_range_probe`]).
/// * The last host-address box's end keeps the held ports: the guest
///   sends a stop notice for each one that closes. The next box's
///   publication binds the ones still held, so a port a new box listens
///   on within one guest poll is bound with no new notice.
/// * A bind that a probe pass or a new box's publication made and that
///   failed stays held, and every probe verdict retries it.
/// * A port of the node's own listeners, the ones the VM host provisioned
///   for the guest's own services and the node's hostname proxy port, is
///   never bound ([`Self::set_node_own`]). The mirror binds only the
///   host-address boxes' listeners. A port that becomes the node's own
///   after a notice held it is unbound and forgotten.
/// * Every refusal is a warn line. [`MIRROR_NOTICES_PER_SECOND`] bounds how
///   many a guest can cause.
/// * [`MIRROR_NOTICES_PER_SECOND`] and [`MIRRORED_BINDS_CAP`] bound what
///   the guest can make the host do. Each notice the rate drops counts in
///   [`Self::notices_dropped_by_rate`].
///
/// Every bind and unbind is an info line, and every refusal a warn line,
/// on the `host_table` span. Each names the node, the address, the port
/// and the outcome. A bind also names the host-address boxes published
/// on the node: they share its namespace, so the bind is theirs. Each
/// listener of the node's own that the mirror leaves out is a debug line.
#[derive(Debug)]
pub struct NodeMirror {
    /// The node's switch address: the node's name in every audit line.
    node: Ipv4Addr,
    /// Serialises every change to the mirror, with the binder calls it
    /// makes, so the binds the host holds follow the decisions in order.
    /// It is always taken before `state` and never while `state` is held.
    turn: Mutex<()>,
    /// What the mirror holds. It is held only to read or decide, and never
    /// across a binder call, so a slow switch stalls no reader and no
    /// caller that only records a fact here.
    state: Mutex<MirrorState>,
    dropped_by_rate: AtomicU64,
}

#[derive(Debug, Default)]
struct MirrorState {
    /// The node's allocated reserved-range address, once open.
    address: Option<Ipv4Addr>,
    /// Whether the whole-range probe passes.
    range_passes: bool,
    /// The host-address boxes published on the node. The registry sets
    /// them under the resident boxes' lock ([`Self::set_published`]),
    /// and a listening notice reads them under this lock, so a notice and
    /// the last box's end cannot pass each other.
    cohort: Vec<boxes::SessionId>,
    /// The ports of the node's own listeners, on the host's authority
    /// ([`crate::control::guest_infrastructure_ports`]). The mirror never
    /// binds one of them.
    node_own: BTreeSet<u16>,
    binder: Option<Arc<dyn MirrorBinder>>,
    /// The ports a listening notice holds: bound or waiting.
    wanted: BTreeSet<u16>,
    /// The ports bound at `address`.
    bound: BTreeSet<u16>,
    /// The ports whose bind collided with a holder on the host, each with
    /// the time its first collision was seen. A port leaves the map when it
    /// binds, when its listener stops, or when the binds end.
    collided: BTreeMap<u16, Instant>,
    /// The undone binds whose undo the host refused or did not answer, by
    /// port, with the address each stands at. Each is retried before the
    /// next change's calls.
    unbind_owed: BTreeMap<u16, Ipv4Addr>,
    /// When each listening notice in the trailing window arrived.
    notices: VecDeque<Instant>,
}

impl MirrorState {
    /// Whether a host-address box is published on the node.
    fn published(&self) -> bool {
        !self.cohort.is_empty()
    }

    /// The published host-address boxes, for an audit line.
    fn cohort_names(&self) -> String {
        self.cohort
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }
    /// The address and binder a bind needs now: both set and the range
    /// probe passing.
    fn bind_target(&self) -> Option<(Ipv4Addr, Arc<dyn MirrorBinder>)> {
        match (self.address, self.range_passes, self.binder.clone()) {
            (Some(address), true, Some(binder)) => Some((address, binder)),
            _ => None,
        }
    }
}

/// The binder calls one change decided, made after the state lock is
/// released and under the mirror's turn.
#[derive(Debug, Default)]
struct MirrorCalls {
    unbinds: Vec<(Arc<dyn MirrorBinder>, Ipv4Addr, u16, &'static str)>,
    binds: Vec<(Arc<dyn MirrorBinder>, Ipv4Addr, u16)>,
}

impl NodeMirror {
    fn new(node: Ipv4Addr) -> Self {
        Self {
            node,
            turn: Mutex::new(()),
            state: Mutex::new(MirrorState::default()),
            dropped_by_rate: AtomicU64::new(0),
        }
    }

    fn span(&self) -> tracing::Span {
        tracing::info_span!("host_table", node = %self.node)
    }

    fn lock(&self) -> MutexGuard<'_, MirrorState> {
        self.state
            .lock()
            .expect("the node mirror's lock is never held across a panic")
    }

    fn take_turn(&self) -> MutexGuard<'_, ()> {
        self.turn
            .lock()
            .expect("the node mirror's turn is never held across a panic")
    }

    fn set_binder(&self, binder: Arc<dyn MirrorBinder>) {
        self.lock().binder = Some(binder);
    }

    /// Records the host-address boxes published on the node, and returns
    /// whether one was before. The registry calls it under the resident
    /// boxes' lock, so the set follows the resident set in order. It makes
    /// no binder call: [`Self::bind_held`] makes them after the lock.
    fn set_published(&self, cohort: Vec<boxes::SessionId>) -> bool {
        let mut state = self.lock();
        let was = state.published();
        state.cohort = cohort;
        was
    }

    /// Records the ports of the node's own listeners, the ones the VM host
    /// provisioned for the guest's own services and the node's hostname
    /// proxy port. The mirror never binds one of them. A held one is
    /// forgotten, and a bound one is undone.
    pub fn set_node_own(&self, ports: &BTreeSet<u16>) {
        let _span = self.span().entered();
        let _turn = self.take_turn();
        let calls = self.leave_out_node_own(&mut self.lock(), ports);
        self.run(calls);
    }

    /// Records `ports` as the node's own, and forgets each held port among
    /// them. Returns the unbinds that undo the bound ones. The caller holds
    /// the turn.
    fn leave_out_node_own(&self, state: &mut MirrorState, ports: &BTreeSet<u16>) -> MirrorCalls {
        state.node_own.clone_from(ports);
        let own: Vec<u16> = state.wanted.intersection(ports).copied().collect();
        let mut calls = MirrorCalls::default();
        for port in own {
            state.wanted.remove(&port);
            state.collided.remove(&port);
            if state.bound.remove(&port)
                && let (Some(address), Some(binder)) = (state.address, state.binder.clone())
            {
                calls
                    .unbinds
                    .push((binder, address, port, "node-own-listener"));
            }
            self.debug_left_out(state, port);
        }
        calls
    }

    fn debug_left_out(&self, state: &MirrorState, port: u16) {
        tracing::debug!(
            node = %self.node,
            address = ?state.address,
            port,
            "left a listener of the node's own unmirrored at the node's address"
        );
    }

    /// Binds every held port while a host-address box is published: the
    /// first box's publication after the last one ended.
    fn bind_held(&self) {
        let _span = self.span().entered();
        let _turn = self.take_turn();
        let calls = Self::bind_wanted(&self.lock());
        self.run(calls);
    }

    /// The node's address the mirror binds at, once open.
    pub fn address(&self) -> Option<Ipv4Addr> {
        self.lock().address
    }

    /// The node's address while its binds are mirrored there: the mirror
    /// is open, the whole-range probe passes, and a binder is set. `None`
    /// otherwise, and a host-address box's name then answers NODATA
    /// (NET-129).
    pub fn mirrored_address(&self) -> Option<Ipv4Addr> {
        self.lock().bind_target().map(|(address, _)| address)
    }

    /// The ports bound at the node's address.
    pub fn bound_ports(&self) -> Vec<u16> {
        self.lock().bound.iter().copied().collect()
    }

    /// The ports whose bind collided with a holder on the host, recorded on
    /// the node and logged. The host control socket's read-only
    /// `mirror_collisions` verb answers them, and `min ls` and
    /// `min session activate` show them.
    pub fn collisions(&self) -> Vec<u16> {
        self.lock().collided.keys().copied().collect()
    }

    /// [`Self::collisions`] with the time each port's first collision was
    /// seen. A port that collides again keeps its first time.
    pub fn collisions_since(&self) -> Vec<(u16, Instant)> {
        self.lock()
            .collided
            .iter()
            .map(|(port, since)| (*port, *since))
            .collect()
    }

    /// How many listening notices the rate cap dropped on this node.
    pub fn notices_dropped_by_rate(&self) -> u64 {
        self.dropped_by_rate.load(Ordering::Relaxed)
    }

    /// Records the whole-range probe's verdict. A passing verdict binds the
    /// held ports that are not bound, a repeated pass included, so a bind
    /// that failed is retried. A failing one undoes every bind and keeps
    /// the ports held, so the next pass binds them again. Either verdict
    /// retries the owed undos first.
    pub fn set_range_probe(&self, passes: bool) {
        let _span = self.span().entered();
        let _turn = self.take_turn();
        let mut state = self.lock();
        state.range_passes = passes;
        let calls = if passes {
            Self::bind_wanted(&state)
        } else {
            Self::unbind_all(&mut state, MirrorEnd::RangeProbeFailed, false)
        };
        drop(state);
        self.run(calls);
    }

    fn open(&self, address: Ipv4Addr) {
        let _span = self.span().entered();
        let _turn = self.take_turn();
        let mut state = self.lock();
        if state.address == Some(address) {
            return;
        }
        let mut calls = Self::unbind_all(&mut state, MirrorEnd::AddressChanged, false);
        state.address = Some(address);
        calls.binds = Self::bind_wanted(&state).binds;
        drop(state);
        self.run(calls);
    }

    /// Undoes every bind. [`MirrorEnd::NodeEnd`] also forgets every held
    /// port, because the node's processes are gone. Any other end keeps
    /// them: the guest sends a stop notice for each one that closes, and
    /// the next box's publication binds the rest ([`Self::bind_held`]).
    /// For [`MirrorEnd::BoxEnd`] it does nothing when a host-address box is
    /// published again by the time it runs, because that box's binds stand.
    pub fn end_binds(&self, end: MirrorEnd) {
        let _span = self.span().entered();
        let _turn = self.take_turn();
        let mut state = self.lock();
        if end == MirrorEnd::BoxEnd && state.published() {
            return;
        }
        let calls = Self::unbind_all(&mut state, end, end == MirrorEnd::NodeEnd);
        drop(state);
        self.run(calls);
    }

    /// The node's end: every bind undone and the address closed.
    pub fn end_node(&self) {
        let _span = self.span().entered();
        let _turn = self.take_turn();
        let mut state = self.lock();
        let calls = Self::unbind_all(&mut state, MirrorEnd::NodeEnd, true);
        // The unbinds name the address they undo, so it closes now.
        state.address = None;
        drop(state);
        self.run(calls);
    }

    /// Takes one listen notice that arrived at `now`. A listening notice
    /// binds only while a host-address box is published on the node. A
    /// listening notice for a port in `infrastructure`, the ports the VM
    /// host provisioned for the guest's own services, is refused on the
    /// host's authority, whatever the notice says. Every listening notice
    /// spends the notice rate, a refused one included.
    pub fn notice(
        &self,
        notice: minimald_rpc::ListenNotice,
        infrastructure: &BTreeSet<u16>,
        now: Instant,
    ) -> MirrorOutcome {
        let _span = self.span().entered();
        let _turn = self.take_turn();
        let port = notice.port;
        let mut state = self.lock();
        // The host's own view of the node's listeners comes first, so a
        // port that became the node's own since an earlier notice is
        // undone before anything else.
        let own = self.leave_out_node_own(&mut state, infrastructure);
        if !own.unbinds.is_empty() {
            drop(state);
            self.run(own);
            state = self.lock();
        }
        if notice.state == minimald_rpc::ListenState::Stopped {
            state.wanted.remove(&port);
            state.collided.remove(&port);
            let mut calls = MirrorCalls::default();
            if state.bound.remove(&port)
                && let (Some(address), Some(binder)) = (state.address, state.binder.clone())
            {
                calls.unbinds.push((binder, address, port, "stop-notice"));
            }
            drop(state);
            self.run(calls);
            return MirrorOutcome::Unbound;
        }
        while state
            .notices
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= MIRROR_NOTICE_WINDOW)
        {
            state.notices.pop_front();
        }
        if state.notices.len() >= MIRROR_NOTICES_PER_SECOND {
            let dropped = self.dropped_by_rate.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::warn!(
                node = %self.node,
                address = ?state.address,
                port,
                outcome = MirrorOutcome::Capped.as_str(),
                reason = "notice-rate",
                notices_dropped_by_rate = dropped,
                per_second = MIRROR_NOTICES_PER_SECOND,
                "refused a mirrored bind at the node's address"
            );
            return MirrorOutcome::Capped;
        }
        state.notices.push_back(now);
        // Checked after the rate cap, so the cap bounds the warn lines a
        // guest that repeats a forged notice can cause.
        if state.node_own.contains(&port) {
            self.debug_left_out(&state, port);
            self.warn_refused(
                &state,
                port,
                MirrorOutcome::RefusedInfrastructure,
                "guest-infrastructure-port",
            );
            return MirrorOutcome::RefusedInfrastructure;
        }
        if port == 0 {
            // A bind at port 0 takes a port the host picks, which moves the
            // listener to another port. No listener holds port 0.
            self.warn_refused(&state, port, MirrorOutcome::PortZero, "port-zero");
            return MirrorOutcome::PortZero;
        }
        if !state.published() {
            self.warn_refused(&state, port, MirrorOutcome::NoHostAddressBox, "no-cohort");
            return MirrorOutcome::NoHostAddressBox;
        }
        if state.bound.contains(&port) {
            return MirrorOutcome::Bound;
        }
        if !state.wanted.contains(&port) && state.wanted.len() >= MIRRORED_BINDS_CAP {
            self.warn_refused(&state, port, MirrorOutcome::Capped, "bind-cap");
            return MirrorOutcome::Capped;
        }
        state.wanted.insert(port);
        let Some((address, binder)) = state.bind_target() else {
            self.info_waiting(&state, port);
            return MirrorOutcome::Waiting;
        };
        drop(state);
        // The owed undos go first, as in every change ([`Self::run`]).
        let outcome = if self.retry_owed(&[(address, port)]) {
            self.bind(&binder, address, port).0
        } else {
            MirrorOutcome::BindFailed
        };
        if matches!(outcome, MirrorOutcome::Collided | MirrorOutcome::BindFailed) {
            // The reply refuses the notice, so the guest holds the port as
            // owed and sends it again. The mirror does not hold it: it is
            // not counted against the cap, and a later probe pass does not
            // bind a port that no notice holds. The turn is still held, so
            // no other change ran since the bind.
            self.lock().wanted.remove(&port);
        }
        outcome
    }

    /// The binds that make every held port bound, or none while the mirror
    /// cannot bind or no host-address box is published.
    fn bind_wanted(state: &MirrorState) -> MirrorCalls {
        let mut calls = MirrorCalls::default();
        if state.published()
            && let Some((address, binder)) = state.bind_target()
        {
            calls.binds = state
                .wanted
                .difference(&state.bound)
                .filter(|port| !state.node_own.contains(port))
                .map(|port| (Arc::clone(&binder), address, *port))
                .collect();
        }
        calls
    }

    /// Forgets every bind and returns the unbinds that undo them.
    fn unbind_all(state: &mut MirrorState, end: MirrorEnd, forget: bool) -> MirrorCalls {
        let bound = std::mem::take(&mut state.bound);
        state.collided.clear();
        if forget {
            state.wanted.clear();
        }
        let mut calls = MirrorCalls::default();
        if let (Some(address), Some(binder)) = (state.address, state.binder.clone()) {
            calls.unbinds = bound
                .into_iter()
                .map(|port| (Arc::clone(&binder), address, port, end.as_str()))
                .collect();
        }
        calls
    }

    /// Makes the binder calls one change decided: the owed undos first,
    /// then the unbinds, then the binds. The caller holds the turn and not
    /// the state lock. Once the host leaves one call unanswered, the calls
    /// after it wait: an unbind is owed, and a bind stays held for the next
    /// probe verdict. So a stalled host costs one change one wait.
    fn run(&self, calls: MirrorCalls) {
        let binding: Vec<(Ipv4Addr, u16)> = calls
            .binds
            .iter()
            .map(|(_, address, port)| (*address, *port))
            .collect();
        let mut answered = self.retry_owed(&binding);
        for (binder, address, port, reason) in calls.unbinds {
            if !answered {
                self.lock().unbind_owed.insert(port, address);
                continue;
            }
            answered = self.unbind(&binder, address, port, reason);
        }
        for (binder, address, port) in calls.binds {
            if !answered {
                tracing::debug!(
                    node = %self.node,
                    %address,
                    port,
                    "left a mirrored bind for the next retry: the host did not answer an \
                     earlier call"
                );
                continue;
            }
            answered = self.bind(&binder, address, port).1;
        }
    }

    /// Retries every owed undo, except one for a bind in `binding`: that
    /// bind is wanted again, so its undo is moot. Returns `false` when the
    /// host left a call unanswered. The caller holds the turn and not the
    /// state lock.
    fn retry_owed(&self, binding: &[(Ipv4Addr, u16)]) -> bool {
        let (owed, binder) = {
            let mut state = self.lock();
            state
                .unbind_owed
                .retain(|port, address| !binding.contains(&(*address, *port)));
            let Some(binder) = state.binder.clone() else {
                return true;
            };
            (std::mem::take(&mut state.unbind_owed), binder)
        };
        let mut answered = true;
        for (port, address) in owed {
            if !answered {
                self.lock().unbind_owed.insert(port, address);
                continue;
            }
            answered = self.unbind(&binder, address, port, "retry");
        }
        answered
    }

    /// Undoes the bind of `port` at `address` and logs what the host did.
    /// An undo the host refused or did not answer is owed. Returns `false`
    /// when the host did not answer.
    fn unbind(
        &self,
        binder: &Arc<dyn MirrorBinder>,
        address: Ipv4Addr,
        port: u16,
        reason: &str,
    ) -> bool {
        match binder.unbind(address, port) {
            MirrorUnbind::Undone { connections_reset } => {
                tracing::info!(
                    node = %self.node,
                    %address,
                    port,
                    outcome = MirrorOutcome::Unbound.as_str(),
                    reason,
                    connections_reset,
                    "undid a mirrored bind at the node's address"
                );
                true
            }
            MirrorUnbind::Refused(error) => {
                self.lock().unbind_owed.insert(port, address);
                tracing::warn!(
                    node = %self.node,
                    %address,
                    port,
                    outcome = "unbind-refused",
                    reason,
                    %error,
                    "the host refused to undo a mirrored bind at the node's address; the \
                     bind can still stand, and the undo is retried"
                );
                true
            }
            MirrorUnbind::Unanswered(error) => {
                self.lock().unbind_owed.insert(port, address);
                tracing::warn!(
                    node = %self.node,
                    %address,
                    port,
                    outcome = "unbind-unanswered",
                    reason,
                    %error,
                    "the host did not answer the undo of a mirrored bind at the node's \
                     address; the bind can still stand, and the undo is retried"
                );
                false
            }
        }
    }

    /// Binds `port` at `address` and records the outcome. Returns it, and
    /// `false` when the host did not answer. The caller holds the turn and
    /// not the state lock, so the state the bind was decided under is the
    /// state it commits to.
    fn bind(
        &self,
        binder: &Arc<dyn MirrorBinder>,
        address: Ipv4Addr,
        port: u16,
    ) -> (MirrorOutcome, bool) {
        let result = binder.bind(address, port);
        let mut state = self.lock();
        match result {
            Ok(()) => {
                state.bound.insert(port);
                state.collided.remove(&port);
                let host_address_boxes = state.cohort_names();
                drop(state);
                tracing::info!(
                    node = %self.node,
                    %address,
                    port,
                    outcome = MirrorOutcome::Bound.as_str(),
                    %host_address_boxes,
                    "mirrored a host-address box's bind at the node's address"
                );
                (MirrorOutcome::Bound, true)
            }
            Err(MirrorBindError::Occupied) => {
                state.collided.entry(port).or_insert_with(Instant::now);
                self.warn_refused(&state, port, MirrorOutcome::Collided, "port-in-use");
                (MirrorOutcome::Collided, true)
            }
            Err(MirrorBindError::Failed(error)) => {
                drop(state);
                self.warn_bind_failed(address, port, &error);
                (MirrorOutcome::BindFailed, true)
            }
            Err(MirrorBindError::Unanswered(error)) => {
                // The host may have bound it all the same, so an undo is
                // owed. A later bind of the same port makes it moot
                // ([`Self::retry_owed`]).
                state.unbind_owed.insert(port, address);
                drop(state);
                self.warn_bind_failed(address, port, &error);
                (MirrorOutcome::BindFailed, false)
            }
        }
    }

    // One warn line per refusal (NET-138's observability terms). The
    // per-node notice rate cap bounds how many reach this line.
    fn warn_bind_failed(&self, address: Ipv4Addr, port: u16, error: &str) {
        tracing::warn!(
            node = %self.node,
            %address,
            port,
            outcome = MirrorOutcome::BindFailed.as_str(),
            %error,
            "could not mirror a host-address box's bind at the node's address"
        );
    }

    fn info_waiting(&self, state: &MirrorState, port: u16) {
        tracing::info!(
            node = %self.node,
            address = ?state.address,
            port,
            outcome = MirrorOutcome::Waiting.as_str(),
            range_probe_passes = state.range_passes,
            "holding a mirrored bind until the range probe passes at the node's address"
        );
    }

    /// Logs a refusal as a warn line, each time. The per-node notice rate
    /// cap bounds how many notices reach a refusal.
    fn warn_refused(&self, state: &MirrorState, port: u16, outcome: MirrorOutcome, reason: &str) {
        tracing::warn!(
            node = %self.node,
            address = ?state.address,
            port,
            outcome = outcome.as_str(),
            reason,
            "refused a mirrored bind at the node's address"
        );
    }
}

/// A [`MirrorBinder`] for the tests: it opens a real TCP listener at the
/// port it is asked for, so a port another socket holds collides as it
/// does on a host, and records every call it took with the address the
/// mirror asked for. The listener itself is on `127.0.0.1`, because a host
/// without the reserved range's aliases (a stock macOS host) cannot bind
/// the range's addresses.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct TestMirrorBinder {
    listeners: Mutex<BTreeMap<(Ipv4Addr, u16), std::net::TcpListener>>,
    pub(crate) calls: Mutex<Vec<(&'static str, Ipv4Addr, u16)>>,
}

#[cfg(test)]
impl TestMirrorBinder {
    /// The calls taken, in order: `("bind" | "unbind", address, port)`.
    pub(crate) fn calls(&self) -> Vec<(&'static str, Ipv4Addr, u16)> {
        self.calls.lock().expect("the test binder's lock").clone()
    }

    /// The listeners open now.
    pub(crate) fn open(&self) -> Vec<(Ipv4Addr, u16)> {
        self.listeners
            .lock()
            .expect("the test binder's lock")
            .keys()
            .copied()
            .collect()
    }
}

#[cfg(test)]
impl MirrorBinder for TestMirrorBinder {
    fn bind(&self, address: Ipv4Addr, port: u16) -> Result<(), MirrorBindError> {
        self.calls
            .lock()
            .expect("the test binder's lock")
            .push(("bind", address, port));
        match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(listener) => {
                self.listeners
                    .lock()
                    .expect("the test binder's lock")
                    .insert((address, port), listener);
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                Err(MirrorBindError::Occupied)
            }
            Err(error) => Err(MirrorBindError::Failed(error.to_string())),
        }
    }

    fn unbind(&self, address: Ipv4Addr, port: u16) -> MirrorUnbind {
        self.calls
            .lock()
            .expect("the test binder's lock")
            .push(("unbind", address, port));
        self.listeners
            .lock()
            .expect("the test binder's lock")
            .remove(&(address, port));
        MirrorUnbind::Undone {
            connections_reset: 0,
        }
    }
}

/// One resident `host_ip` box's egress, compiled on the host
/// ([`BoxRegistry::admit_host_ip_box`], NET-085): the rules a box-marked
/// frame from the node address is decided by, beside every other resident
/// box's.
#[derive(Debug, PartialEq, Eq)]
pub struct HostIpBoxRules {
    session_id: boxes::SessionId,
    /// Whether the box declares a credentialed upstream (BEP-083): the
    /// lane bit the cohort's lane is the union of.
    credentialed_upstream: bool,
    egress: EgressRules,
    dns_hosts: Vec<String>,
    allow_subnets: Option<Vec<String>>,
    /// The policy the box's client declared, before the egress default
    /// filled it: what [`HOST_IP_RULES_FILE`] persists.
    declared: Option<EgressPolicy>,
}

impl HostIpBoxRules {
    /// The session the box runs as.
    #[must_use]
    pub fn session_id(&self) -> boxes::SessionId {
        self.session_id
    }

    /// Whether the box declares a credentialed upstream (BEP-083).
    #[must_use]
    pub fn declares_credentialed_upstream(&self) -> bool {
        self.credentialed_upstream
    }

    /// The box's compiled egress rules, leased to the node's own address.
    #[must_use]
    pub fn egress(&self) -> &EgressRules {
        &self.egress
    }

    /// Whether the box declared DNS hosts: its undeclared destinations are
    /// then the host-side DNS admission table's to decide.
    #[must_use]
    pub fn resolves_names(&self) -> bool {
        !self.dns_hosts.is_empty()
    }
}

/// What started a reconcile of the resident `host_ip` boxes
/// ([`BoxRegistry::reconcile_host_ip_boxes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostIpReconcileTrigger {
    /// A box event the guest report door saw.
    BoxEvent,
    /// The periodic timer.
    Timer,
}

impl std::fmt::Display for HostIpReconcileTrigger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BoxEvent => "box_event",
            Self::Timer => "timer",
        })
    }
}

/// The count of client admits of `host_ip` boxes at one moment
/// ([`BoxRegistry::host_ip_admit_mark`]). A reconcile leaves alone a box a
/// client admitted after the mark its session list was read under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostIpAdmitMark(u64);

/// The boxes one reconcile changed, in session order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HostIpReconcile {
    /// The boxes whose rules left the union.
    pub dropped: Vec<boxes::SessionId>,
    /// The boxes whose rules joined the union again.
    pub admitted: Vec<boxes::SessionId>,
}

impl HostIpReconcile {
    /// Whether the reconcile changed nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.dropped.is_empty() && self.admitted.is_empty()
    }
}

/// Whether the guest's state for a box means a process can run in it:
/// `active` (the stored spelling of running), or a create still in flight.
fn guest_runs(state: boxes::BoxState) -> bool {
    match state {
        boxes::BoxState::Active | boxes::BoxState::Pending | boxes::BoxState::Materializing => true,
        boxes::BoxState::Stopped | boxes::BoxState::Exited => false,
    }
}

/// The guest's state for a box, as a reconcile's log line names it.
fn guest_state_name(state: Option<boxes::BoxState>) -> &'static str {
    match state {
        None => "absent",
        Some(boxes::BoxState::Pending) => "pending",
        Some(boxes::BoxState::Materializing) => "materializing",
        Some(boxes::BoxState::Active) => "running",
        Some(boxes::BoxState::Stopped) => "stopped",
        Some(boxes::BoxState::Exited) => "exited",
    }
}

/// The ids minted for `host_ip` boxes ([`BoxRegistry::register_host_ip_box`],
/// BEP-082). `ids` holds every id the daemon minted, for the collision
/// check. `by_name` holds the id each live registration name answers: one
/// entry for each name, withdrawn when the box retires.
///
/// `ids` never shrinks, on purpose. A `host_ip` box has no row, so after it
/// ends no live row holds its id, and a revocation record holds it only if
/// the proxy revoked a grant. The set is what keeps an ended box's id out
/// of a later mint's reach ([`BoxRegistry::holds_box_id`]). Its bound is
/// one 16-byte id for each `host_ip` registration since the VM host daemon
/// started. `ids` and `credentialed` persist to [`HOST_IP_IDS_FILE`], so a
/// restart keeps them: a million registrations cost about 16 MB in memory.
#[derive(Debug, Default)]
struct HostIpIds {
    ids: BTreeSet<BoxId>,
    by_name: BTreeMap<String, HostIpName>,
    /// The minted ids admitted with a credentialed lane, until their box
    /// is destroyed. Their destroy revokes them, though a stop or a
    /// restart dropped the rules that said so (BEP-043).
    credentialed: BTreeSet<BoxId>,
    /// The admit count at each credentialed id's latest admit, for this
    /// process only. A reconcile leaves alone an id admitted after its
    /// mark ([`BoxRegistry::reconcile_host_ip_boxes`]).
    credentialed_admit: BTreeMap<BoxId, u64>,
}

/// The id a live `host_ip` registration name answers, and when the name
/// was registered ([`HOST_IP_UNADMITTED_NAME_BOUND`]).
#[derive(Debug, Clone, Copy)]
struct HostIpName {
    id: BoxId,
    since: Instant,
}

/// The resident `host_ip` boxes ([`BoxRegistry::admit_host_ip_box`]) and the
/// one row-shaped record their declared names pin under.
#[derive(Debug, Default)]
struct HostIpBoxes {
    boxes: BTreeMap<boxes::SessionId, Arc<HostIpBoxRules>>,
    /// The rules of boxes a reconcile dropped from the union because the
    /// guest reported them stopped or exited
    /// ([`BoxRegistry::reconcile_host_ip_boxes`]). They admit nothing here.
    /// A box the guest reports running again moves back into `boxes`.
    dormant: BTreeMap<boxes::SessionId, Arc<HostIpBoxRules>>,
    /// The count of client admits so far ([`BoxRegistry::host_ip_admit_mark`]).
    admits: u64,
    /// The admit count at each held box's last client admit, resident or
    /// set aside.
    admitted_at: BTreeMap<boxes::SessionId, u64>,
    /// The admit count at each requester build row's registration, by the
    /// row's canonical name ([`BoxRegistry::requester_rows_without_a_box`]).
    /// A registration counts as an admit, so a session list read before it
    /// never ends its row.
    requester_rows_at: BTreeMap<String, u64>,
    /// The record the host-side DNS admission table pins the resident
    /// boxes' declared names under: every resident box's DNS hosts and
    /// allowed subnets, keyed to the node's own address. `None` when no
    /// resident box declared a DNS host, so nothing can pin for them.
    /// Rebuilt on every change, so a pin taken for a box that left never
    /// outlives the record it was taken under.
    cohort: Option<Arc<BoxRecord>>,
}

impl HostIpBoxes {
    /// The pin record for `boxes`: `None` when no box declared a DNS host.
    fn cohort_record(
        boxes: &BTreeMap<boxes::SessionId, Arc<HostIpBoxRules>>,
        subnet: SwitchSubnet,
    ) -> Option<Arc<BoxRecord>> {
        let mut dns_hosts: Vec<String> = Vec::new();
        let mut allow_subnets: Vec<String> = Vec::new();
        for rules in boxes.values().filter(|rules| rules.resolves_names()) {
            for host in &rules.dns_hosts {
                if !dns_hosts.contains(host) {
                    dns_hosts.push(host.clone());
                }
            }
            for subnet in rules.allow_subnets.iter().flatten() {
                if !allow_subnets.contains(subnet) {
                    allow_subnets.push(subnet.clone());
                }
            }
        }
        if dns_hosts.is_empty() {
            return None;
        }
        let node = subnet.daemon_ip();
        let policy = EgressPolicy {
            allow_subnets: Some(allow_subnets.clone()),
            allow_dns_hosts: Some(dns_hosts.clone()),
            allow_protocols: None,
            deny_subnets: None,
        };
        Some(Arc::new(BoxRecord {
            name: RwLock::new(Arc::from(HOST_IP_COHORT_NAME)),
            box_id: crate::bep_attach::mint_box_id(),
            switch_addr: node,
            loopback_addr: node,
            admitted_ports: Vec::new(),
            declared_names: Vec::new(),
            egress: EgressRules::from_policy(
                Some(&policy),
                subnet.dns_server().octets(),
                node.octets(),
            ),
            resolves_names: true,
            dns_hosts,
            deny_all: false,
            credentialed_upstream: false,
            dynamic_ingress: DynamicIngress::Deny,
            dynamic_range: None,
            runtime_ports: Mutex::new(RowRuntime::default()),
            egress_allow_list: allow_subnets,
            attributed: AtomicBool::new(false),
            generation: record_generation(),
            liveness: Mutex::new(RowLiveness::default()),
            task_row_of: None,
            task_addrs: Vec::new(),
        }))
    }
}

/// The name the resident `host_ip` boxes' pin record carries in the DNS
/// admission table's log lines.
const HOST_IP_COHORT_NAME: &str = "host_ip boxes";

/// The run of published loopback addresses a box may take inside `slice`:
/// the slice clamped to the reserved local range's interior. The range's
/// network address, `.1` and its broadcast address are never a box's — a
/// slice that starts at or ends on one of them keeps it out of a box's
/// hands too.
///
/// That interior is the answerer's own hand-out run, read from its one
/// definition ([`switch::box_loopback_interior`]) rather than restated;
/// this run is the tests' single-node cursor clamped to it, so a test box
/// never holds an address the answerer would refuse.
#[cfg(test)]
fn box_loopback_run(slice: switch::LoopbackSlice) -> (u32, u32) {
    let (box_first, box_last) = switch::box_loopback_interior();
    let first = u32::from(slice.first()).max(u32::from(box_first));
    let last = u32::from(slice.last()).min(u32::from(box_last));
    (first, last)
}

/// Takes the next unspent address from `cursor`, when `first..=last` still
/// holds one: the tests' single-node loopback cursor
/// ([`BoxRegistry::register_client_box`]); the daemon's switch addresses
/// come from the hand-out book ([`SwitchAddressBook`]). Relaxed ordering: a
/// cursor's only invariant is that no two takes return the same address,
/// which an atomic update gives on every ordering. The cursor advances by
/// a checked add, so it stops at `u32::MAX` rather than wrapping back
/// into a run it already handed out, and the run's bounds are checked on
/// the taken value, so a cursor past its run's end hands out nothing.
#[cfg(test)]
fn take_next(cursor: &AtomicU32, first: u32, last: u32) -> Option<Ipv4Addr> {
    let next = cursor
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            next.checked_add(1)
        })
        .ok()?;
    (first <= next && next <= last).then(|| Ipv4Addr::from(next))
}

/// A namespace's name under the zone apex, as the zone view holds it:
/// `<name>.min.internal`. The view normalizes what it is given, so the
/// row's name passes through exactly as the declaration spelled it.
fn zone_name(name: &str) -> String {
    format!("{name}.{}", zone_answer::ZONE_APEX)
}

/// The one form a box's registry name is compared in wherever it keys the
/// box's published address: the answerer's allocations and releases
/// ([`crate::net::answerer::box_zone_name`]), the box registry's in-flight
/// registrations ([`BoxRegistry::begin_registration`]), and its
/// live rows — the row table's name lookups
/// ([`BoxRegistry::row_by_name`]), a client
/// registration's name-collision refusal
/// ([`AllocationError::NameAlreadyHeld`]), and a
/// client withdrawal's name proof. Names are DNS labels, so the fold is
/// ASCII lower-case: "Web" and "web" are one box to the answerer, and must
/// be one to everything its hold is checked against.
pub(crate) fn canonical_box_name(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// Whether `addr` is one an A answer in the box zone may carry (NET-127):
/// the host's shared loopback address, or an address from the reserved
/// local range the address plan publishes boxes at. Anything else — a box's
/// switch lease inside the guest's fabric, an address another host holds —
/// is not one the host OS can reach, and a name held only there answers
/// NODATA rather than pointing a lookup somewhere it cannot go. The same
/// gate the native daemon's registry applies
/// (`minimald::net::dns::is_host_answerable`), restated against the range's
/// one definition in the switch crate so the two cannot drift.
pub(crate) fn is_host_answerable(addr: Ipv4Addr) -> bool {
    addr == Ipv4Addr::LOCALHOST || in_reserved_local_range(addr)
}

/// Whether `addr` falls in the reserved local range the address plan
/// publishes boxes at.
fn in_reserved_local_range(addr: Ipv4Addr) -> bool {
    let (network, prefix) = switch::RESERVED_LOCAL_RANGE;
    let host_bits = 32 - u32::from(prefix);
    // A /0 range would mean "every address"; the shift below needs a
    // network part to keep.
    if host_bits >= 32 {
        return true;
    }
    let mask = u32::MAX << host_bits;
    u32::from(network) & mask == u32::from(addr) & mask
}

/// The read-only view of the published rows the egress gate decides by: the
/// lookup a frame's source address resolves through, and nothing else that
/// touches a row. The registry hands the gate this view because its row
/// operations are lookups only — the component that reads guest frames
/// cannot add, replace, or withdraw a row (NET-138: the table is filled on
/// the host, never from the guest).
///
/// What the view carries beside the lookups is one channel: filing a
/// withdrawal report at a relay's end. It is deliberately **not** a row
/// operation — the report leaves this process as a fact the host acts on
/// ([`BoxRegistry::detach`] through the drainer, then the withdrawal once
/// the grace passes unreattributed), so the guest's
/// influence on the table is still bounded by what it can make the host
/// observe: that a connection whose relayed traffic named an address is
/// over. Which is the withdrawal NET-133 asks for, and nothing more.
///
/// Cheap to clone; every clone shares the registry's rows, carries the
/// registry's plan beside them, and files its reports into the one channel.
#[derive(Debug, Clone)]
pub struct BoxTable {
    rows: Arc<RwLock<Rows>>,
    host_ip_boxes: Arc<RwLock<HostIpBoxes>>,
    subnet: SwitchSubnet,
    withdrawal_reports: std::sync::mpsc::Sender<WithdrawalReport>,
    row_withdrawals: RowWithdrawals,
    revoking: Arc<Revoking>,
    row_epoch: Arc<AtomicU64>,
    mirror_ledger: MirrorLedgerSlot,
    /// The network kernel's configuration the registry keeps, shared.
    kernel: Arc<RwLock<KernelConfig>>,
    /// The instant the kernel's clock counts from ([`Self::kernel_now`]).
    kernel_epoch: Instant,
    /// Test builds only: the registry's count of the kernel's clock
    /// readings ([`Self::clock_reads`]).
    #[cfg(test)]
    clock_reads: Arc<std::sync::atomic::AtomicUsize>,
}

/// The registry records a kernel decision for a guest's frame was made for
/// ([`BoxTable::decide_egress`]), by generation ([`BoxRecord::generation`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AskedFor {
    /// The record of the row at the frame's source; `None` when no row
    /// holds it, or the bytes are no frame.
    pub(crate) row: Option<u64>,
    /// The resident `host_ip` boxes' record; `None` while there is none.
    pub(crate) cohort: Option<u64>,
}

/// Why [`BoxTable::kernel_question`] did not record a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotRecorded {
    /// The DNS table the question is routed to is not the one of the
    /// registry records the frame was decided for: the record there is
    /// another one.
    NotDecidedFor,
    /// The configuration's lock or the table's was poisoned by a panic.
    Poisoned,
}

/// The network kernel's reply tables, reached to end a port's records
/// where a publication is retracted. It holds the configuration alone, so
/// a holder the table itself keeps (the mirror ledger) makes no cycle.
#[derive(Clone)]
pub(crate) struct KernelPorts {
    kernel: Arc<RwLock<KernelConfig>>,
}

impl KernelPorts {
    /// Ends the kernel's reply records of the box at `addr` at its port
    /// `port` over `proto` ([`KernelConfig::end_port_at`]), under the
    /// configuration's read lock with the box's tables locked inside it.
    pub(crate) fn end_port(&self, addr: [u8; 4], proto: u8, port: u16) {
        self.kernel
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .end_port_at(addr, proto, port);
    }

    /// A configuration of its own, for a test that drives the retraction
    /// paths with tables of their own.
    #[cfg(test)]
    pub(crate) fn unattached() -> Self {
        BoxRegistry::new(switch::DEFAULT_SUBNET)
            .table()
            .kernel_ports()
    }
}

impl BoxTable {
    /// The kernel's reply tables, for ending a port's records where a
    /// publication is retracted.
    pub(crate) fn kernel_ports(&self) -> KernelPorts {
        KernelPorts {
            kernel: Arc::clone(&self.kernel),
        }
    }

    /// How many times the kernel's clock was read for this registry's gates,
    /// for the check that a frame is decided at one reading.
    #[cfg(test)]
    pub(crate) fn clock_reads(&self) -> usize {
        self.clock_reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The network kernel's configuration, to read.
    #[cfg(test)]
    pub(crate) fn kernel_for_tests(&self) -> std::sync::RwLockReadGuard<'_, KernelConfig> {
        self.kernel
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Retires the DNS entry alone, in the kernel's tables: the
    /// row's DNS table replaced by an empty one, its reply records and notes
    /// kept ([`KernelConfig::retire_row_pins`]). A relay's end empties all
    /// three.
    #[cfg(test)]
    pub(crate) fn kernel_retire_dns_for_tests(&self, addr: Ipv4Addr) {
        self.kernel
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retire_row_pins(addr);
    }

    /// Shrinks the kernel's reply table of the row at `addr` to `cap`
    /// records ([`KernelConfig::shrink_reply_cap`]), for a test that reaches
    /// the cap with few records.
    #[cfg(test)]
    pub(crate) fn kernel_shrink_reply_cap_for_tests(&self, addr: [u8; 4], cap: usize) {
        self.kernel
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shrink_reply_cap(addr, cap);
    }

    /// Shrinks the kernel's refusal-note table of the row at `addr` to `cap`
    /// notes, `per_client` from one client
    /// ([`KernelConfig::shrink_notes_cap`]).
    #[cfg(test)]
    pub(crate) fn kernel_shrink_notes_cap_for_tests(
        &self,
        addr: [u8; 4],
        cap: usize,
        per_client: usize,
    ) {
        self.kernel
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shrink_notes_cap(addr, cap, per_client);
    }

    /// Shrinks the kernel's DNS flow table of the row at `addr` to `cap`
    /// flows ([`KernelConfig::shrink_dns_flow_cap`]).
    #[cfg(test)]
    pub(crate) fn kernel_shrink_dns_flow_cap_for_tests(&self, addr: [u8; 4], cap: usize) {
        self.kernel
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shrink_dns_flow_cap(addr, cap);
    }

    /// The kernel's clock: milliseconds since the registry was made, one
    /// clock for the gate. Read once for a frame, before any lock, and handed
    /// to every kernel call for that frame.
    pub(crate) fn kernel_now(&self) -> netcore::time::Instant {
        #[cfg(test)]
        self.clock_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        netcore::time::Instant {
            ms: u64::try_from(self.kernel_epoch.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// Records a frame toward a guest in the kernel's tables of the box it
    /// is for, under the configuration's
    /// read lock with that box's tables locked inside it. Decides nothing,
    /// and records nothing past a poisoned lock ([`recordable`]).
    #[cfg(test)]
    pub(crate) fn kernel_toward_guest(
        &self,
        bytes: &[u8],
        published: bool,
        now: netcore::time::Instant,
    ) -> Option<netcore::ingress::Seen> {
        recordable(self.kernel.read())?.record_toward_guest(bytes, published, now)
    }

    /// [`Self::kernel_toward_guest`], with what the lines about the frame
    /// read and whether its destination has tables
    /// ([`crate::net::kernel_config::Toward`]): what the relay acts on, as
    /// the kernel's tables decide delivery toward a guest.
    /// [`Unrecorded`] when the configuration's lock or the box's tables' was
    /// poisoned, or the frame is for a row that has no tables: nothing is
    /// recorded, and the frame is not delivered.
    pub(crate) fn kernel_ingress(
        &self,
        bytes: &[u8],
        published: bool,
        now: netcore::time::Instant,
    ) -> Result<crate::net::kernel_config::Toward, Unrecorded> {
        unpoisoned(self.kernel.read())?.record_toward_guest_said(bytes, published, now)
    }

    /// Whether a question from `src` meets a DNS table of the kernel's that
    /// holds names ([`crate::net::kernel_config::KernelConfig::asks_names`]);
    /// `false` when the configuration's lock was poisoned, so no line is said
    /// of it.
    pub(crate) fn kernel_asks_names(&self, src: [u8; 4], marked: bool) -> bool {
        unpoisoned(self.kernel.read()).is_ok_and(|kernel| kernel.asks_names(src, marked))
    }

    /// Records a DNS question a guest sent in the kernel's DNS table its
    /// source is routed to, when that table is the one of the registry
    /// records the frame was decided for (`asked`,
    /// [`KernelConfig::asks_for`]), under the same read lock: a question is
    /// never recorded in the table of another row at the address, and that
    /// refusal is [`NotRecorded::NotDecidedFor`]. Decides nothing.
    /// [`NotRecorded::Poisoned`] when the configuration's lock or the table's
    /// was poisoned: nothing is recorded.
    #[expect(
        clippy::too_many_arguments,
        reason = "the source, the records it was decided for, its mark, where the question went, \
                  its name, id and port, and the instant are each one of the question's facts"
    )]
    pub(crate) fn kernel_question(
        &self,
        src: [u8; 4],
        asked: AskedFor,
        marked: bool,
        dst: [u8; 4],
        name: &str,
        txid: u16,
        port: u16,
        now: netcore::time::Instant,
    ) -> Result<Option<netcore::pins::Asked>, NotRecorded> {
        let kernel = unpoisoned(self.kernel.read()).map_err(|Poisoned| NotRecorded::Poisoned)?;
        if !kernel.asks_for(src, marked, asked) {
            return Err(NotRecorded::NotDecidedFor);
        }
        kernel
            .try_record_question(src, marked, dst, name, txid, port, now)
            .map_err(|Poisoned| NotRecorded::Poisoned)
    }

    /// The registry records the kernel's configuration holds now for a frame
    /// from `src` ([`AskedFor`]): for a test that records a question as the
    /// relay does, outside a decision.
    #[cfg(test)]
    pub(crate) fn asked_now(&self, src: [u8; 4]) -> AskedFor {
        let kernel = self
            .kernel
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        AskedFor {
            row: kernel.generation_at(src),
            cohort: kernel.cohort_generation(),
        }
    }

    /// Offers a DNS answer delivered toward `dst` to the kernel's DNS tables,
    /// with what the lines about it read
    /// ([`crate::net::kernel_config::Answered`]): the gate says the DNS lines
    /// from it. Decides nothing about the frame. Past a poisoned lock
    /// ([`recordable`]) no table is offered the answer, and no line is said.
    pub(crate) fn kernel_answer_said(
        &self,
        from: std::net::SocketAddrV4,
        dst: [u8; 4],
        port: u16,
        datagram: &[u8],
        now: netcore::time::Instant,
    ) -> crate::net::kernel_config::Answered {
        let Some(kernel) = recordable(self.kernel.read()) else {
            return crate::net::kernel_config::Answered {
                tables: false,
                unread: None,
                cut: false,
                taken: Vec::new(),
                row_generation: None,
                cohort_generation: None,
            };
        };
        kernel.record_answer_said(from, dst, port, datagram, now)
    }

    /// The kernel's whole decision for a frame a guest sent
    /// ([`KernelConfig::decide_egress`]), with the registry records it was
    /// made for ([`AskedFor`]), under the configuration's read lock with the
    /// box's tables locked inside it: `None` for a frame to the host alias
    /// when the configuration does not hold the exposure list `open` the
    /// frame read, for the caller to hand it over and ask again. Nothing is
    /// copied out under the lock but the decision, so no registry lock is
    /// ever taken under it. [`Poisoned`] when the configuration's lock or a
    /// table lock the decision takes was poisoned: nothing is decided.
    pub(crate) fn decide_egress(
        &self,
        frame: &[u8],
        open: Option<&Arc<[HostExposure]>>,
        now: netcore::time::Instant,
    ) -> Result<Option<crate::net::kernel_config::Decided>, Poisoned> {
        unpoisoned(self.kernel.read())?.decide_egress(frame, open, now)
    }

    /// The kernel's answer for the bytes of a frame toward a guest: what it
    /// heard, whose tables the frame belongs to, and the facts it read. The
    /// configuration's read lock is held only around the kernel's call.
    /// [`Poisoned`] when the lock is poisoned: nothing is answered.
    pub(crate) fn ingress_first(
        &self,
        frame: &[u8],
    ) -> Result<(Heard, IngressFor, Facts), Poisoned> {
        Ok(unpoisoned(self.kernel.read())?
            .config()
            .ingress_first(frame))
    }

    /// Gives the network kernel's configuration the node-plane baseline:
    /// whether it is in force, the blocks its endpoints name and its ports at
    /// the alias, taking the configuration's lock alone.
    pub(crate) fn adopt_node_baseline(&self, baseline: &crate::net::NodePlaneBaseline) {
        let endpoints = baseline
            .entries()
            .iter()
            .flat_map(|entry| entry.endpoints().iter().map(String::as_str));
        let named = baseline.named_endpoints();
        let labels: Vec<(String, String)> = named
            .iter()
            .map(|(name, categories)| {
                let label = categories
                    .iter()
                    .map(|category| category.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                (name.clone(), label)
            })
            .collect();
        let mut kernel = self
            .kernel
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kernel.adopt_baseline(
            baseline.phase() == crate::net::NodeBaselinePhase::InForce,
            endpoints,
            named.into_iter().map(|(name, _)| name).collect(),
            baseline.alias_ports(),
        );
        kernel.set_node_labels(labels);
    }

    /// Gives the network kernel's configuration the host exposures the
    /// frame path read from the exposure table (`open`, with Minimal's own
    /// listeners' ports left out). Called where the frame path reads the
    /// table, with no registry lock held: the configuration's lock is taken
    /// alone, for reading to see whether `open` is the list already given,
    /// and for writing only when it is not. Whether the configuration
    /// changed. A poisoned lock is left as it is (`false`): the frame that
    /// asks again meets it and is dropped ([`Self::decide_egress`]).
    pub(crate) fn push_exposures(&self, open: &Arc<[HostExposure]>) -> bool {
        let Ok(kernel) = unpoisoned(self.kernel.read()) else {
            return false;
        };
        if kernel.holds_exposures(open) {
            return false;
        }
        drop(kernel);
        unpoisoned(self.kernel.write()).is_ok_and(|mut kernel| kernel.set_exposures(open))
    }

    /// Leaves the egress gate's publish ledger for the node mirror's binder
    /// (NET-138). The gate calls it when it starts, and a later gate's
    /// ledger replaces an earlier one's.
    pub(crate) fn attach_mirror_ledger(&self, ledger: crate::net::egress_gate::MirrorLedger) {
        *self
            .mirror_ledger
            .write()
            .expect("the mirror ledger slot is never held across a panic") = Some(ledger);
    }

    /// The running egress gate's publish ledger, where the node mirror's
    /// binder notes each bind (NET-138). `None` while no gate runs.
    #[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
    pub(crate) fn mirror_ledger(&self) -> Option<crate::net::egress_gate::MirrorLedger> {
        self.mirror_ledger
            .read()
            .expect("the mirror ledger slot is never held across a panic")
            .clone()
    }

    /// Subscribes to row withdrawals: the receiver gets the switch address
    /// of every row the registry removes from here on, whichever path
    /// removed it (the drainer's grace sweep, [`BoxRegistry::withdraw`] or
    /// the creator's
    /// [`BoxRegistry::withdraw_client_box`]). Like the withdrawal report,
    /// this is a fact the host observed, never a row operation: the
    /// subscriber learns that a box ended and cannot add, replace or
    /// withdraw a row. The egress gate subscribes, so that it unbinds a
    /// withdrawn box's forwards and terminates their connections (design
    /// §7.1, host-side ingress revocation). A subscriber that drops its
    /// receiver is pruned on the next withdrawal.
    ///
    /// Each [`RowWithdrawal`] holds the row's addresses against reuse until
    /// the subscriber drops it, so a subscriber keeps it exactly as long as
    /// the work it does for the row's end.
    #[must_use]
    pub fn subscribe_row_withdrawals(&self) -> tokio::sync::mpsc::UnboundedReceiver<RowWithdrawal> {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        self.row_withdrawals
            .lock()
            .expect("the withdrawal subscribers' lock is held only across pushes and sends")
            .push(sender);
        receiver
    }

    /// Whether a withdrawn box's revocation still holds `addr` against
    /// reuse ([`RowWithdrawal`]): the gate refuses a publish there until
    /// the revocation ends, so that it never unbinds a forward that a later
    /// publish at the same address bound.
    #[must_use]
    pub fn revocation_pending(&self, addr: [u8; 4]) -> bool {
        self.revoking.first_held(&[addr]).is_some()
    }

    /// Marks the row at `src` attributed and carried, when one is held, and
    /// returns its box's id: a frame of its box crossed the gate on a relay
    /// that reports the address, with the id, at its end. A relay marks
    /// through [`Self::carry`], once per row it carries. Like the withdrawal
    /// report, it is a fact the host observed at its end of the box's
    /// attachment, not a row operation: it changes nothing the gate decides
    /// by, only whether the row's switch address is quarantined when the
    /// row goes ([`BoxRecord::was_attributed`]) and whether the row is
    /// attached ([`RowLiveness`]) — a detached row a relay carries again is
    /// re-attributed and stays. Both are stored under the row lock's read
    /// half, and a withdrawal decides after taking the write half, so a
    /// mark made while the row stood is always seen.
    #[cfg(test)]
    pub fn mark_attributed(&self, src: [u8; 4]) -> Option<BoxId> {
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let record = rows.get(&src)?;
        mark_row(&rows, record);
        Some(record.box_id)
    }

    /// Marks `src` carried by the relay `relay` is the record of: attributes
    /// the row at it and counts the relay as one of its carriers, once per
    /// row rather than once per source. A source the relay already marked
    /// is marked again when the row at it is a new one — its creator
    /// reinstated it while this relay carried its box (NET-138), or a row
    /// landed where none stood when the relay first attributed the source
    /// — so a live relay always counts as one carrier of the row its box's
    /// frames are decided by. A frame of a source the relay marked, while
    /// no row has landed since, costs one atomic read. `generation` is the
    /// record the frame was decided for ([`BoxRecord::generation`]): when
    /// the row at `src` is another, nothing is marked.
    pub fn carry(&self, src: [u8; 4], generation: u64, relay: &mut RelayCarry) {
        let epoch = self.row_epoch.load(Ordering::Acquire);
        let seen = relay.marked.iter().any(|(addr, _)| *addr == src);
        if seen && epoch == relay.epoch {
            return;
        }
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        if rows
            .get(&src)
            .is_none_or(|record| record.generation != generation)
        {
            return;
        }
        let stale = epoch != relay.epoch;
        relay.epoch = epoch;
        if !seen {
            relay.marked.push((src, std::sync::Weak::new()));
        }
        for (addr, marked) in &mut relay.marked {
            if !stale && *addr != src {
                continue;
            }
            let Some(record) = rows.get(addr) else {
                continue;
            };
            if std::sync::Weak::ptr_eq(marked, &Arc::downgrade(record)) {
                continue;
            }
            mark_row(&rows, record);
            *marked = Arc::downgrade(record);
            // One entry for each row marked: a row reinstated at the
            // address is another row, counted and reported by itself.
            let filed = (*addr, record.box_id, record.generation);
            if !relay.carried.contains(&filed) {
                relay.carried.push(filed);
            }
        }
    }
}

/// What one relay marked carried ([`BoxTable::carry`]): each source it
/// attributed with the row it marked there, and the sources with the box
/// ids it reports at its end ([`BoxTable::report_withdrawals`]). Bounded
/// by the rows: a source is recorded once, whatever the guest sends.
#[derive(Debug, Default)]
pub struct RelayCarry {
    /// The table's row epoch the marks were last checked against.
    epoch: u64,
    /// Each source the relay attributed, with the row it marked for it —
    /// dangling when no row stood there.
    marked: Vec<([u8; 4], std::sync::Weak<BoxRecord>)>,
    /// The rows the relay marked, each as its source, its box id and its
    /// own number: the report the relay files at its end.
    carried: WithdrawalReport,
}

impl RelayCarry {
    /// The report the relay files at its end: every row it marked, as its
    /// source, its box id and its own number.
    #[must_use]
    pub fn into_report(self) -> WithdrawalReport {
        self.carried
    }
}

/// Marks `record` attributed and carried by one relay more: the row's
/// half of [`BoxTable::carry`]. Called under the read of the row lock
/// `rows` was read through.
fn mark_row(rows: &Rows, record: &Arc<BoxRecord>) {
    record.attributed.store(true, Ordering::Relaxed);
    // A task row carried keeps its box's row standing (NET-138): the
    // box row's detach and resume bound clear as if the box carried.
    // Locks run box row, then task row, as in the drainer's detach.
    let parent = box_row_of(rows, record).unwrap_or(record);
    let mut parent_liveness = parent.liveness();
    parent_liveness.resumed_since = None;
    if parent_liveness.detached_since.take().is_some() {
        tracing::info!(
            box = %parent.name(),
            switch_addr = %parent.switch_addr(),
            task_addr = ?record.is_task_row().then(|| record.switch_addr()),
            "a detached box or one of its task runs attached again; its row stays"
        );
    }
    if record.is_task_row() {
        let mut liveness = record.liveness();
        liveness.carriers = liveness.carriers.saturating_add(1);
    } else {
        parent_liveness.carriers = parent_liveness.carriers.saturating_add(1);
    }
}

impl BoxTable {
    /// The published namespace holding the switch address `src`, when one
    /// does. This is the whole of the gate's per-frame routing: an address a
    /// row holds is decided by that row's rules, and an address no row holds
    /// is the phase's to decide ([`crate::net::egress_gate`]), never a
    /// rule's.
    #[must_use]
    pub fn by_source(&self, src: [u8; 4]) -> Option<Arc<BoxRecord>> {
        self.rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned")
            .get(&src)
            .cloned()
    }

    /// Whether the plan could ever hand `src` to a box: inside the registry's
    /// subnet, and inside the run its address plan allocates PTask leases from
    /// ([`SwitchSubnet::first_ptask`] through [`SwitchSubnet::last_ptask`]) —
    /// the one set of addresses a published row is ever keyed by, and so the
    /// one set whose rows the host-side creator will supply (T66's registration
    /// path). The run spans both of the plan's sub-runs — the daemon's
    /// self-allocation reserve included, which an in-VM daemon no longer
    /// draws from (NET-138), so a source there is an unregistered one; the
    /// host hands registered boxes and their task addresses only from the
    /// upper half (`hand_out_run`). The subnet's own infrastructure sits outside that
    /// run: the gateway the resolver carve-out is keyed to, the host alias,
    /// and the guest daemon's own tap, which the registry publishes a row for
    /// itself. The gate's unregistered drop (NET-085) refuses a source only
    /// from here, so no amount of it can borrow the plan's infrastructure as
    /// a source, and this predicate is what keeps that drop and the
    /// unknown-source refusal one address range apart.
    #[must_use]
    pub fn is_allocatable(&self, src: [u8; 4]) -> bool {
        let addr = u32::from(Ipv4Addr::from(src));
        self.subnet.first_ptask() <= addr && addr <= self.subnet.last_ptask()
    }

    /// The resident `host_ip` boxes' rules, in session order: the union a
    /// box-marked frame from the node address is decided by (NET-085).
    /// Empty when no `host_ip` box is resident, and the gate then drops
    /// every such frame.
    #[must_use]
    pub fn host_ip_boxes(&self) -> Vec<Arc<HostIpBoxRules>> {
        self.host_ip_boxes
            .read()
            .expect("the resident host_ip boxes' lock is never held across a panic")
            .boxes
            .values()
            .cloned()
            .collect()
    }

    /// The record the resident `host_ip` boxes' declared names pin under in
    /// the DNS admission table, keyed to the node's own address. `None`
    /// when no resident box declared a DNS host.
    #[must_use]
    pub fn host_ip_cohort(&self) -> Option<Arc<BoxRecord>> {
        self.host_ip_boxes
            .read()
            .expect("the resident host_ip boxes' lock is never held across a panic")
            .cohort
            .clone()
    }

    /// Every published row, in switch-address order.
    #[must_use]
    pub fn rows(&self) -> Vec<Arc<BoxRecord>> {
        self.rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned")
            .values()
            .cloned()
            .collect()
    }

    /// Whether no namespace is published.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned")
            .is_empty()
    }

    /// The plan's lease run — `first_ptask` through `last_ptask` — as the
    /// octet arrays the publish decision compares a request's switch address
    /// by. The same bounds [`Self::is_allocatable`] decides frames by; the
    /// publish decision needs them as values because its table is an owned,
    /// pure one ([`boxes::core::switch_request`]), built fresh per
    /// request.
    #[must_use]
    pub fn ptask_run(&self) -> ([u8; 4], [u8; 4]) {
        (
            Ipv4Addr::from(self.subnet.first_ptask()).octets(),
            Ipv4Addr::from(self.subnet.last_ptask()).octets(),
        )
    }

    /// The switch's own address — the plan's gateway, the address the
    /// resolver answers at ([`SwitchSubnet::dns_server`], which is the same
    /// address) — as the octet array a frame's destination is compared by.
    /// The one destination inside the fabric that is a control surface, not
    /// a destination a box's egress rules decide: the gate refuses every
    /// frame headed here but a TCP or UDP query to the resolver's port,
    /// before any row or phase is consulted — a row's admitted ports are its
    /// own ingress, never a flow to the gateway.
    #[must_use]
    pub fn gateway(&self) -> [u8; 4] {
        self.subnet.gateway().octets()
    }

    /// The subnet the rows live in — the node's own switch block, the one
    /// slice of the fabric plane a box's frames may name as local reach
    /// (a sibling, the host alias, the daemon), decided by the row's own
    /// rules and the target's ingress rather than by the gate's
    /// infrastructure rule ([`crate::net::egress_gate`]).
    #[must_use]
    pub fn subnet(&self) -> SwitchSubnet {
        self.subnet
    }

    /// Makes the kernel tables of each address the ending relay carried
    /// empty again, when the row there is still the one it marked (the same
    /// box id and the same number): the relay's end is the end of a box's
    /// records. A row withdrawn since has no tables, and one registered or
    /// reinstated since began empty and is not this relay's to empty: what
    /// its tables hold now, another relay's frames put there.
    /// Under the read of the row lock, the configuration's write taken alone
    /// beneath it; no table is read.
    fn empty_carried_tables(&self, sources: &WithdrawalReport) {
        let rows = self
            .rows
            .read()
            .expect("the row lock is never held across a panic, so it cannot be poisoned");
        let carried: Vec<Ipv4Addr> = sources
            .iter()
            .filter(|(addr, box_id, generation)| {
                rows.get(addr)
                    .is_some_and(|row| row.box_id == *box_id && row.generation == *generation)
            })
            .map(|(addr, _, _)| Ipv4Addr::from(*addr))
            .collect();
        if carried.is_empty() {
            return;
        }
        let mut kernel = self
            .kernel
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for addr in carried {
            kernel.empty_tables_at(addr);
        }
    }

    /// Files a withdrawal report: `sources` are the switch addresses whose
    /// relayed traffic the calling connection carried, each with the box id
    /// and the row's number [`Self::carry`] filed for it, and the connection is at
    /// its end — the guest closed it, it errored, or the gate refused what
    /// followed. The registry's drainer detaches each reported row no other
    /// relay still carries, and withdraws it once its grace passes with no
    /// relay carrying it again ([`BoxRegistry::spawn_withdrawal_drainer`];
    /// NET-133, NET-138: a box's row goes with its attachment).
    ///
    /// Filing is the view's one write-shaped act and never blocks: the
    /// channel is unbounded and the drainer consumes it, and a send that
    /// fails — every receiver gone, which is a host shutting down — is
    /// dropped silently, because there is nothing left to withdraw for.
    pub fn report_withdrawals(&self, sources: WithdrawalReport) {
        if sources.is_empty() {
            return;
        }
        self.empty_carried_tables(&sources);
        if let Err(_disconnected) = self.withdrawal_reports.send(sources) {
            // Every receiver is gone: the drainer was never started or the
            // host is shutting down. Nothing to withdraw for, nowhere to
            // say so that is not noise at teardown.
        }
    }
}

/// The registered boxes the proxy's pool partitions its listeners by
/// (NET-132): the box rows this registry publishes — every one a
/// host-side fact the guest never asserts — polled by the pool every
/// stack turn, so a row that lands grows its box's share within a turn
/// and a row that leaves takes its sockets with it. The box id a
/// delivery's header is filled from resolves through the same source
/// (NET-133): the attachment the source's row holds, issued by the
/// registration and withdrawn with it.
///
/// The guest node namespace's row is not one of them, so it buys no
/// share (see the [`BepBoxSource`](switch::bep_host::BepBoxSource)
/// impl) — and it holds no attachment either, so a delivery from it
/// names nothing, until the `host_ip` cohort's lane opens. The resident
/// host-address boxes send from the node address. While one of them
/// declares a credentialed upstream, the node address is the cohort's
/// source: it holds a share, and a delivered connection from it carries
/// the reserved cohort id (BEP-084).
pub struct RegisteredBoxes {
    /// The registry's live read-only view: every registration and
    /// withdrawal the table sees reaches the pool through it.
    table: BoxTable,
    /// The proxy's attachment table: what a delivery's box id resolves
    /// by, looked up through and never written — the registry is the one
    /// writer (NET-133).
    attachments: crate::bep_attach::Attachments,
}

impl RegisteredBoxes {
    /// The source over `table`'s rows and the proxy's `attachments` —
    /// the two tables one registry writes, handed to the supervisor
    /// that owns both.
    #[must_use]
    pub fn new(table: BoxTable, attachments: crate::bep_attach::Attachments) -> Self {
        Self { table, attachments }
    }
}

impl switch::bep_host::BepBoxSource for RegisteredBoxes {
    fn box_switch_addresses(&self) -> Vec<Ipv4Addr> {
        // The guest node namespace's row is the VM's own root netns, the
        // daemon's tap — never a box, and a share in its name would
        // partition the pool by a row no box ever speaks from. Its
        // address is fixed, the subnet's daemon address, which sits
        // outside the hand-out run every client box is allocated from,
        // so excluding that one address names exactly the node row.
        let node_addr = self.table.subnet().daemon_ip();
        // A task row declares no credentialed lane, so it buys no share
        // either: the pool is partitioned by the boxes that may reach it.
        self.table
            .rows()
            .iter()
            .filter(|row| !row.is_task_row())
            .map(|row| row.switch_addr())
            .filter(|addr| *addr != node_addr)
            .collect()
    }

    fn box_id_for_source(&self, source: Ipv4Addr) -> Option<crate::bep_attach::BoxId> {
        // The delivery's id is the box's own — resolved through the
        // attachment its source holds, the same host-side table the row
        // the source is keyed by came from, never a fact the flow
        // carries. A source with no attachment — the node namespace
        // above all, which holds none — names nothing, and the pool
        // aborts what it accepts from it rather than deliver a
        // connection it cannot attribute.
        //
        // BEP-084: the node address is the `host_ip` cohort's, shared by
        // every resident host-address box. While a lane member is
        // resident it answers the reserved cohort id, never a member's.
        if self.cohort_source() == Some(source) {
            return Some(switch::bep_host::COHORT_BOX_ID);
        }
        self.attachments
            .by_source(source.octets())
            .map(|attachment| attachment.box_id())
    }

    fn cohort_source(&self) -> Option<Ipv4Addr> {
        // The cohort's lane is open while one resident `host_ip` box
        // declares a credentialed upstream (BEP-083), the same count the
        // gate opens the proxy's address by.
        self.table
            .host_ip_boxes()
            .iter()
            .any(|rules| rules.declares_credentialed_upstream())
            .then(|| self.table.subnet().daemon_ip())
    }
}

#[cfg(test)]
mod tests {
    use minimald_rpc::HostIpBoxEnd;
    use std::time::Duration;

    use boxes::IpProto;
    use boxes::core::egress::FrameVerdict;
    use switch::SwitchSubnet;
    use tokio::io::AsyncWriteExt;

    use crate::net::egress_gate::test_support::{
        DEADLINE, arp_frame, expect_frame, expect_silence, gate_over, ipv4_frame, send_frame,
    };

    use super::*;

    /// The default switch subnet, the plan every registry below is built for.
    const SUBNET: SwitchSubnet = switch::DEFAULT_SUBNET;

    /// A published namespace's identity, as a comparable value: the row's
    /// whole content, flattened — what a before/after comparison of the table
    /// asserts on (see `host_table_never_sourced_from_guest`).
    fn row_identity(record: &BoxRecord) -> (Ipv4Addr, String, Ipv4Addr, Vec<u16>, EgressRules) {
        (
            record.switch_addr(),
            record.name().to_string(),
            record.loopback_addr(),
            record.admitted_ports().to_vec(),
            record.egress().clone(),
        )
    }

    /// NET-138: the host-side table holds every published namespace — one
    /// row each, keyed by the switch address the gate resolves frames by,
    /// carrying the name, both addresses, the admitted ports, and the rules
    /// compiled from the declaration; the guest node's own namespace is a row
    /// like any other; a withdrawn namespace's row is gone; and the table the
    /// gate holds is the registry's live rows, so a registration made after
    /// the table was handed out is decided by from that moment on.
    #[test]
    fn host_table_holds_every_published_namespace() {
        let registry = BoxRegistry::new(SUBNET);
        let table = registry.table();
        assert!(
            table.is_empty(),
            "a fresh registry publishes nothing until the host fills it"
        );

        // Two boxes, each with a declared policy; the node namespace beside
        // them, as run.rs publishes it.
        let web = registry.register(
            BoxRegistration::new("web", Ipv4Addr::new(100, 64, 0, 9), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![IpProto::Tcp]),
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let db = registry.register(
            BoxRegistration::new("db", Ipv4Addr::new(100, 64, 0, 10), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([5432, 5433]),
        );
        let node = registry.register_node_namespace(7654);

        // Every published namespace holds a row, resolved by the address the
        // gate's per-frame lookup uses.
        let rows = table.rows();
        assert_eq!(
            rows.iter().map(|row| row.switch_addr()).collect::<Vec<_>>(),
            [
                Ipv4Addr::new(100, 64, 0, 9),
                Ipv4Addr::new(100, 64, 0, 10),
                SUBNET.daemon_ip(),
            ],
            "every published namespace holds a row, in switch-address order"
        );
        assert_eq!(&*web.name(), "web");
        assert_eq!(web.loopback_addr(), Ipv4Addr::LOCALHOST);
        assert_eq!(web.admitted_ports(), [8080]);
        assert_eq!(&*db.name(), "db");
        assert_eq!(db.admitted_ports(), [5432, 5433]);
        assert_eq!(&*node.name(), "minimald");
        assert_eq!(node.switch_addr(), SUBNET.daemon_ip());
        assert_eq!(
            node.admitted_ports(),
            [7654],
            "the node's row names the proxy port the VM host assigned and \
             handed over — the answerer is not the node's to admit (NET-138) — \
             so the daemon's own publishes are publishes of a port the row \
             already declares"
        );

        // The table carries the plan its rows are addressed on, and the plan's
        // own answer to which addresses a box could ever hold: every row's
        // switch address is allocatable, and the subnet's infrastructure — the
        // gateway the resolver carve-out is keyed to, the host alias, the
        // daemon address the node row holds — is not, nor is anything outside
        // the subnet. That answer is what the gate's interim keys its one
        // concession on, so it is pinned here, against the plan itself.
        for row in [web.clone(), db.clone()] {
            assert!(
                table.is_allocatable(row.switch_addr().octets()),
                "a box's lease is an address the plan could hand out"
            );
        }
        for infra in [
            SUBNET.dns_server(),
            SUBNET.host_alias(),
            SUBNET.daemon_ip(),
            Ipv4Addr::new(203, 0, 113, 7),
        ] {
            assert!(
                !table.is_allocatable(infra.octets()),
                "the plan never hands out {infra}"
            );
        }
        for row in [web.clone(), db.clone(), node.clone()] {
            assert_eq!(
                table.by_source(row.switch_addr().octets()).as_deref(),
                Some(row.as_ref()),
                "the row is resolved by the address the gate looks frames up by"
            );
        }

        // The row's rules are the declaration, compiled against the registry's
        // subnet: the lease is the row's own switch address (NET-084) and the
        // resolver carve-out is keyed to the switch this registry serves —
        // and the node's interim row compiles from no declaration at all.
        let web_policy = EgressPolicy {
            allow_protocols: Some(vec![IpProto::Tcp]),
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            allow_dns_hosts: None,
            deny_subnets: None,
        };
        assert_eq!(
            web.egress(),
            &EgressRules::from_policy(
                Some(&web_policy),
                SUBNET.dns_server().octets(),
                Ipv4Addr::new(100, 64, 0, 9).octets(),
            )
        );
        assert_eq!(
            db.egress(),
            &EgressRules::from_policy(
                None,
                SUBNET.dns_server().octets(),
                db.switch_addr().octets()
            )
        );

        // Withdrawal retires the row: the address is held by no namespace and
        // no rules are decided by it. Whether its frames are dropped with it
        // is the phase's to say, not the table's — see `withdraw`'s docs.
        assert!(registry.withdraw(db.switch_addr()).is_some());
        assert!(
            table.by_source(db.switch_addr().octets()).is_none(),
            "a withdrawn namespace holds no row"
        );
        assert!(registry.withdraw(db.switch_addr()).is_none());
        assert_eq!(table.rows().len(), 2);

        // The table is the registry's live rows, shared: a registration made
        // through another handle — the shape T66's client-driven path will
        // use — is decided by from the moment it lands.
        let peer = registry.clone();
        let late = peer.register(BoxRegistration::new(
            "late",
            Ipv4Addr::new(100, 64, 0, 11),
            Ipv4Addr::LOCALHOST,
        ));
        assert_eq!(
            table.by_source(late.switch_addr().octets()).as_deref(),
            Some(late.as_ref()),
            "a registration after the table was handed out reaches it"
        );

        // Re-registering an address replaces the row with the newest
        // declaration, compared against nothing: this restatement is wider
        // than the one it replaces — no declared policy, so allow-all where
        // the first said TCP to a LAN — and the table holds it anyway,
        // because the reach a row grants is its latest registration's, and
        // whether a re-declaration may widen is the registering side's
        // contract (T66's path), not the table's.
        let restated = registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::new(100, 64, 0, 9),
            Ipv4Addr::LOCALHOST,
        ));
        let rows = table.rows();
        assert_eq!(rows.len(), 3);
        let restated_row = table
            .by_source(Ipv4Addr::new(100, 64, 0, 9).octets())
            .expect("the address is still published");
        assert_eq!(restated_row.egress(), restated.egress());
        assert!(
            restated_row.egress() != web.egress(),
            "the re-registration replaced the row the gate resolves"
        );
        // And it widens, visibly: the shared verdict — the decision the gate
        // applies — drops a frame to an address outside the LAN the first
        // declaration allowed, and admits the same frame under the row the
        // re-registration left.
        let outside = boxes::core::egress::summarize(&ipv4_frame(
            Ipv4Addr::new(100, 64, 0, 9).octets(),
            6,
            [203, 0, 113, 7],
            443,
        ));
        assert!(matches!(
            boxes::core::egress::verdict(&outside, web.egress()),
            FrameVerdict::Drop(_)
        ));
        assert!(
            matches!(
                boxes::core::egress::verdict(&outside, restated_row.egress()),
                FrameVerdict::Admit
            ),
            "the re-registration's reach is what the gate now decides by"
        );
    }

    /// NET-074/NET-077 at the host gate: a client box with no `egress`
    /// section is compiled under the egress default's phase and the
    /// operator's opt-out — the same pair the guest daemon resolves it by —
    /// so an opted-out VM host never denies at the host what the guest
    /// allows. Announced, it allows all; in force, it denies all unless the
    /// opt-out is set, when it keeps the earlier allow-all. A declared
    /// section's own lists are carried in every arm; in force without the
    /// opt-out, the destination list it left absent is resolved to present
    /// and empty (NET-074), which does not touch the address rules below.
    #[test]
    fn undeclared_row_default_follows_phase_and_opt_out() {
        use boxes::EgressDefaultPhase::{Announced, InForce};

        let reach_to = |phase, opt_out, egress: Option<EgressPolicy>, dest: [u8; 4]| {
            let registry = BoxRegistry::new(SUBNET)
                .with_egress_default_phase(phase)
                .with_egress_deny_all_opt_out(opt_out);
            let row = registry
                .register_client_box(ClientBoxSpec {
                    name: "web".to_string(),
                    ingress_ports: Vec::new(),
                    egress,
                    credentialed_upstream: None,
                    dynamic_ingress: None,
                    dynamic_allowed_range: None,
                })
                .expect("the default plan hands out a client box");
            let outside = boxes::core::egress::summarize(&ipv4_frame(
                row.switch_addr().octets(),
                6,
                dest,
                443,
            ));
            matches!(
                boxes::core::egress::verdict(&outside, row.egress()),
                FrameVerdict::Admit
            )
        };
        let reach = |phase, opt_out, egress| reach_to(phase, opt_out, egress, [203, 0, 113, 7]);

        assert!(
            reach(Announced, false, None),
            "announced, an undeclared box keeps the earlier allow-all"
        );
        assert!(
            reach(InForce, true, None),
            "in force but opted out (NET-077), an undeclared box keeps allow-all"
        );
        assert!(
            !reach(InForce, false, None),
            "in force and not opted out (NET-074), an undeclared box reaches nothing"
        );

        // A declaration is the box's own and survives every arm untouched.
        let lan_only = EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..EgressPolicy::default()
        };
        // Both directions are pinned: the declared allow is still admitted
        // (deny-all would refuse it) and the outside stays refused
        // (allow-all would admit it), so neither default can stand in.
        for (phase, opt_out) in [
            (Announced, false),
            (Announced, true),
            (InForce, false),
            (InForce, true),
        ] {
            assert!(
                reach_to(phase, opt_out, Some(lan_only.clone()), [10, 1, 2, 3]),
                "a declared LAN-only box still reaches the LAN under {phase:?}, opt-out {opt_out}"
            );
            assert!(
                !reach(phase, opt_out, Some(lan_only.clone())),
                "a declared LAN-only box stays LAN-only under {phase:?}, opt-out {opt_out}"
            );
        }
    }

    /// The host hands registered boxes only from the hand-out run — the plan
    /// run's upper half, above the daemon's self-allocation reserve — and
    /// the loopback run's exhaustion stays an explicit refusal, with no
    /// wrap. Driven on a planned carved /24, whose runs are small enough to
    /// see both edges of.
    #[test]
    fn client_boxes_hand_out_from_the_run_above_the_reserve() {
        // The plan's default subnet splits at 100.64.127.255 — pinned
        // literally, mirrored from `minimald::net::self_allocation_run`:
        // the first box takes the hand-out run's first address, never the
        // PTask run's first (that is the daemon's reserve).
        let registry = BoxRegistry::new(SUBNET);
        let first = registry
            .register_client_box(ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the default plan has hand-out addresses");
        assert_eq!(
            first.switch_addr(),
            Ipv4Addr::new(100, 64, 127, 255),
            "the first box takes the hand-out run's first address, above the \
             daemon's reserve"
        );

        // A planned carved /24: its PTask run is 100.64.1.2 through
        // 100.64.1.252, so its hand-out run starts at .127 — and its
        // loopback slice holds 32 addresses, which run out first. The
        // refusal is explicit and repeats: no wrap, no reuse.
        let carved = SwitchSubnet::new(Ipv4Addr::new(100, 64, 1, 0), 24).expect("valid");
        assert!(
            switch::AddressPlan::default()
                .loopback_slice_for_switch(carved)
                .is_some(),
            "the carved subnet is planned, so a refusal is a run's exhaustion, not the plan's absence"
        );
        let registry = BoxRegistry::new(carved);
        let first = registry
            .register_client_box(ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the carved subnet has hand-out addresses");
        assert_eq!(
            first.switch_addr(),
            Ipv4Addr::new(100, 64, 1, 127),
            "the carved /24's hand-out run also starts above its reserve"
        );
        for index in 1..32 {
            registry
                .register_client_box(ClientBoxSpec {
                    name: format!("box{index}"),
                    ingress_ports: Vec::new(),
                    egress: None,
                    credentialed_upstream: None,
                    dynamic_ingress: None,
                    dynamic_allowed_range: None,
                })
                .expect("the slice holds 32 published addresses");
        }
        for _ in 0..2 {
            assert!(
                matches!(
                    registry.register_client_box(ClientBoxSpec {
                        name: "late".to_string(),
                        ingress_ports: Vec::new(),
                        egress: None,
                        credentialed_upstream: None,
                        dynamic_ingress: None,
                        dynamic_allowed_range: None,
                    }),
                    Err(AllocationError::LoopbackExhausted)
                ),
                "exhaustion is explicit and never wraps"
            );
        }
    }

    /// Design §7.1, the loopback run a box may take: the reserved local
    /// range's `.2` to its last-but-one address, never its network
    /// address, `.1` or its broadcast — the answerer's own hand-out run
    /// ([`switch::box_loopback_interior`]), clamped to the single-node
    /// cursor's slice. Pinned on both ends: the reserved local range's
    /// default slice and its last.
    #[test]
    fn client_boxes_take_only_the_range_s_interior() {
        // The default plan's slice starts at the range's network address,
        // and a box takes none of it: its first loopback is the run's.
        let registry = BoxRegistry::new(SUBNET);
        let first = registry
            .register_client_box(ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the default plan has published addresses");
        assert_eq!(
            first.loopback_addr(),
            Ipv4Addr::new(127, 0, 64, 2),
            "the first box takes the run's first address, never the range's \
             network address nor .1"
        );

        // The last slice ends on the range's broadcast address, and a box
        // takes none of that either: its last address is the run's, and a
        // further box is refused as before.
        let last = SwitchSubnet::new(Ipv4Addr::new(100, 64, 7, 0), 24).expect("valid");
        assert!(
            switch::AddressPlan::default()
                .loopback_slice_for_switch(last)
                .is_some(),
            "the last slice's subnet is planned, so the refusal below is a \
             run's exhaustion, not the plan's absence"
        );
        let registry = BoxRegistry::new(last);
        for index in 0..30 {
            registry
                .register_client_box(ClientBoxSpec {
                    name: format!("box{index}"),
                    ingress_ports: Vec::new(),
                    egress: None,
                    credentialed_upstream: None,
                    dynamic_ingress: None,
                    dynamic_allowed_range: None,
                })
                .expect("the last slice hands out 30 addresses below its last");
        }
        assert_eq!(
            registry
                .register_client_box(ClientBoxSpec {
                    name: "last".to_string(),
                    ingress_ports: Vec::new(),
                    egress: None,
                    credentialed_upstream: None,
                    dynamic_ingress: None,
                    dynamic_allowed_range: None,
                })
                .expect("the last slice holds one more published address")
                .loopback_addr(),
            Ipv4Addr::new(127, 0, 64, 254),
            "the last box takes the run's last address, never the range's \
             broadcast"
        );
        assert!(
            matches!(
                registry.register_client_box(ClientBoxSpec {
                    name: "late".to_string(),
                    ingress_ports: Vec::new(),
                    egress: None,
                    credentialed_upstream: None,
                    dynamic_ingress: None,
                    dynamic_allowed_range: None,
                }),
                Err(AllocationError::LoopbackExhausted)
            ),
            "exhaustion stays explicit and never wraps"
        );

        // A slice inside the range touches none of its reserved ends, so
        // the clamp keeps every one of its addresses.
        let middle = switch::AddressPlan::default()
            .loopback_slice_for_switch(
                SwitchSubnet::new(Ipv4Addr::new(100, 64, 3, 0), 24).expect("valid"),
            )
            .expect("a middle slice is planned");
        assert_eq!(
            box_loopback_run(middle),
            (u32::from(middle.first()), u32::from(middle.last())),
            "a middle slice loses no address to the clamp"
        );
    }

    /// BEP-070, one id names one box, so a registration whose minted id a
    /// live row or attachment already holds is refused — never re-minted,
    /// and before any address is spent, so the refusal leaves no new fact
    /// on the host — and said as one warn line naming the id. A real mint
    /// does not collide, so the test drives the collision through the
    /// registration's own door with the id it would have minted fixed.
    #[test]
    fn colliding_box_id_refused() {
        let (log, _guard) = crate::net::egress_gate::test_support::capture_log();
        let attachments = crate::bep_attach::Attachments::new();
        let registry = BoxRegistry::new(SUBNET).feeding_proxy_attachments(attachments.clone());
        let web = registry
            .register_client_box(ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has an address for the first box");
        assert!(
            attachments.holds_id(web.box_id()),
            "the box's id is held by its row's attachment, the half of the live \
             set a source's delivery resolves through"
        );

        // A registration whose mint landed on the live row's id would name
        // the web box: refused, and the refusal names the colliding id.
        let refused = registry
            .register_client_box_as(
                ClientBoxSpec {
                    name: "impostor".to_string(),
                    ingress_ports: Vec::new(),
                    egress: None,
                    credentialed_upstream: None,
                    dynamic_ingress: None,
                    dynamic_allowed_range: None,
                },
                Ipv4Addr::from(u32::from(web.loopback_addr()) + 1),
                0,
                web.box_id(),
                None,
            )
            .expect_err("an id a live box holds is not a second box's");
        assert_eq!(
            refused,
            AllocationError::CollidingBoxId { id: web.box_id() },
            "the refusal names the colliding id, the one the registration claimed"
        );

        // The refusal spent nothing: no row was published for the impostor,
        // the live row is untouched, and the hand-out run's next address is
        // still the next registration's to take.
        let rows = registry.table().rows();
        assert_eq!(rows.len(), 1, "a refused registration publishes no row");
        assert_eq!(
            row_identity(&rows[0]),
            row_identity(&web),
            "the live row is the live box's, untouched by the refusal"
        );
        let next = registry
            .register_client_box(ClientBoxSpec {
                name: "db".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has a second hand-out address");
        assert_eq!(
            next.switch_addr(),
            Ipv4Addr::from(u32::from(web.switch_addr()) + 1),
            "the refusal spent no address: the next registration takes the \
             hand-out run's next, the address the refused one would have spent"
        );

        // One warn line names the refusal and the id it refused — the line a
        // bundle's daemon log tail reads a refused registration by.
        let logged = log.contents();
        assert_eq!(
            logged
                .matches("refused a box registration whose id is already held")
                .count(),
            1,
            "one warn line per refused registration, got: {logged}"
        );
        assert!(
            logged.contains(&format!(
                "box_id={}",
                crate::bep_attach::BoxIdText(&web.box_id())
            )),
            "the warn line names the colliding id, got: {logged}"
        );
    }

    /// A row-withdrawal subscriber is told every removed row's address,
    /// whichever path removed it: the drainer's withdrawal and the
    /// creator's. A withdrawal that removes nothing tells it nothing, and a
    /// subscriber that dropped its receiver is pruned without failing the
    /// withdrawal.
    #[test]
    fn row_withdrawals_reach_every_subscriber_by_either_path() {
        let registry = BoxRegistry::new(SUBNET);
        let spec = |name: &str| ClientBoxSpec {
            name: name.to_string(),
            ingress_ports: vec![8080],
            egress: None,
            credentialed_upstream: None,
            dynamic_ingress: None,
            dynamic_allowed_range: None,
        };
        let mut withdrawn = registry.table().subscribe_row_withdrawals();
        drop(registry.table().subscribe_row_withdrawals());
        let web = registry
            .register_client_box(spec("web"))
            .expect("the plan has an address for the first box");
        let db = registry
            .register_client_box(spec("db"))
            .expect("the plan has an address for the second box");

        assert!(registry.withdraw(web.switch_addr()).is_some());
        assert!(registry.withdraw(web.switch_addr()).is_none());
        assert!(
            registry
                .withdraw_client_box("db", db.switch_addr(), db.loopback_addr(), None)
                .expect("the withdrawing client is the row's creator")
                .is_some()
        );

        assert_eq!(
            withdrawn.try_recv().map(|w| w.switch_addr()),
            Ok(web.switch_addr())
        );
        assert_eq!(
            withdrawn.try_recv().map(|w| w.switch_addr()),
            Ok(db.switch_addr())
        );
        assert!(
            withdrawn.try_recv().is_err(),
            "a withdrawal that removed nothing told the subscriber nothing"
        );
    }

    /// The registration half of design §7.1's revocation, for a new row
    /// that arrives before the old box's revocation has run. While a
    /// subscriber holds a withdrawal, neither the row's switch address nor
    /// its per-box published address can be registered again, by any door.
    /// A row there now would receive the old box's forwarded connections,
    /// or have its own forwards unbound at the old box's end. Once the
    /// subscriber drops the withdrawal (its revocation is done), both are
    /// free.
    #[test]
    fn a_withdrawn_rows_addresses_stay_unregistrable_until_its_revocation_ends() {
        let registry = BoxRegistry::new(SUBNET);
        let mut withdrawn = registry.table().subscribe_row_withdrawals();
        let web = registry
            .register_client_box(ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: vec![8080],
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has an address for the box");
        assert!(registry.withdraw(web.switch_addr()).is_some());
        let withdrawal = withdrawn.try_recv().expect("the subscriber is told");
        assert_eq!(
            withdrawal.held_addrs(),
            [web.switch_addr().octets(), web.loopback_addr().octets()],
            "the switch address and the per-box published address are both held"
        );

        // The same switch address, under another published address.
        let other_switch = Ipv4Addr::from(u32::from(web.switch_addr()) + 7);
        assert_eq!(
            registry
                .try_register(BoxRegistration::new(
                    "again",
                    web.switch_addr(),
                    Ipv4Addr::LOCALHOST
                ))
                .map(|row| row.name().to_string()),
            Err(AllocationError::RevocationPending {
                addr: web.switch_addr()
            }),
        );
        // The same published address, at another switch address.
        assert_eq!(
            registry
                .try_register(BoxRegistration::new(
                    "again",
                    other_switch,
                    web.loopback_addr()
                ))
                .map(|row| row.name().to_string()),
            Err(AllocationError::RevocationPending {
                addr: web.loopback_addr()
            }),
        );
        assert!(
            registry
                .table()
                .by_source(web.switch_addr().octets())
                .is_none()
                && registry.table().by_source(other_switch.octets()).is_none(),
            "a refused registration leaves no row behind"
        );
        assert!(
            registry
                .table()
                .revocation_pending(web.switch_addr().octets())
        );

        drop(withdrawal);
        assert!(
            !registry
                .table()
                .revocation_pending(web.switch_addr().octets())
        );
        registry
            .try_register(BoxRegistration::new(
                "again",
                web.switch_addr(),
                web.loopback_addr(),
            ))
            .expect("the revocation is done, so the addresses are free");
    }

    /// The client door waits, bounded, for a revocation to release the
    /// published address the answerer handed back, rather than refusing a
    /// box created just after another one ended.
    #[test]
    fn a_client_registration_waits_for_the_revocation_holding_its_address() {
        let registry = BoxRegistry::new(SUBNET);
        let mut withdrawn = registry.table().subscribe_row_withdrawals();
        let spec = |name: &str| ClientBoxSpec {
            name: name.to_string(),
            ingress_ports: vec![8080],
            egress: None,
            credentialed_upstream: None,
            dynamic_ingress: None,
            dynamic_allowed_range: None,
        };
        let web = registry
            .register_client_box(spec("web"))
            .expect("the plan has an address for the box");
        // Its creator's destroy, which ends the creation and its name's
        // hold, not only the row.
        assert!(
            registry
                .withdraw_client_box("web", web.switch_addr(), web.loopback_addr(), None)
                .expect("the creator's pair")
                .is_some()
        );
        let withdrawal = withdrawn.try_recv().expect("the subscriber is told");

        let started = Instant::now();
        let revoker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(withdrawal);
        });
        let again = registry
            .register_client_box_at(spec("web"), web.loopback_addr())
            .expect("the registration waited for the revocation to end");
        revoker.join().expect("the revoker thread");
        assert_eq!(again.loopback_addr(), web.loopback_addr());
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(started.elapsed() < REVOCATION_WAIT);
    }

    /// A client registration refused because a revocation still holds its
    /// published address spends no switch address: the cursor never hands
    /// one out twice, so a retry loop against a held address would
    /// otherwise use up the plan.
    #[test]
    fn a_registration_refused_for_a_held_address_spends_no_switch_address() {
        let registry = BoxRegistry::new(SUBNET);
        let mut withdrawn = registry.table().subscribe_row_withdrawals();
        let spec = |name: &str| ClientBoxSpec {
            name: name.to_string(),
            ingress_ports: vec![8080],
            egress: None,
            credentialed_upstream: None,
            dynamic_ingress: None,
            dynamic_allowed_range: None,
        };
        let web = registry
            .register_client_box(spec("web"))
            .expect("the plan has an address for the box");
        assert!(registry.withdraw(web.switch_addr()).is_some());
        let withdrawal = withdrawn.try_recv().expect("the subscriber is told");

        assert_eq!(
            registry
                .register_client_box_at(spec("db"), web.loopback_addr())
                .map(|row| row.name().to_string()),
            Err(AllocationError::RevocationPending {
                addr: web.loopback_addr()
            }),
        );
        drop(withdrawal);
        let next = registry
            .register_client_box(spec("next"))
            .expect("the plan has an address for the next box");
        assert_eq!(
            next.switch_addr(),
            Ipv4Addr::from(u32::from(web.switch_addr()) + 1),
            "the refused registration drew no switch address"
        );
    }

    /// A planned carved /24 — its hand-out run is 100.64.1.127 through
    /// 100.64.1.251, 125 addresses — small enough to draw through, with the
    /// one loopback address every box below registers at: the answerer's
    /// half is not under test, and with no withdrawal subscriber nothing
    /// holds it.
    fn carved() -> SwitchSubnet {
        SwitchSubnet::new(Ipv4Addr::new(100, 64, 1, 0), 24).expect("a /24 is a valid plan")
    }
    const CARVED_RUN: usize = 125;
    const CARVED_LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 40);

    fn client_spec(name: &str) -> ClientBoxSpec {
        ClientBoxSpec {
            name: name.to_string(),
            ingress_ports: Vec::new(),
            egress: None,
            credentialed_upstream: None,
            dynamic_ingress: None,
            dynamic_allowed_range: None,
        }
    }

    fn register_carved(
        registry: &BoxRegistry,
        name: &str,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        registry.register_client_box_at(client_spec(name), CARVED_LOOPBACK)
    }

    /// Draws the carved run through: one row per address, each attributed
    /// as a relay that carried its frames would mark it.
    fn fill_carved_run(registry: &BoxRegistry) -> Vec<Arc<BoxRecord>> {
        (0..CARVED_RUN)
            .map(|index| {
                let row = register_carved(registry, &format!("box{index}"))
                    .expect("the carved run holds an address for every box");
                registry.table().mark_attributed(row.switch_addr().octets());
                row
            })
            .collect()
    }

    /// Files the report a relay that carried `rows`' frames files at its
    /// end: each row marked attributed as the relay's first frame from it
    /// marks it, then the relay's end reported with the ids the marks
    /// returned.
    fn relay_carried_and_ended(registry: &BoxRegistry, rows: &[&Arc<BoxRecord>]) {
        let table = registry.table();
        let carried = rows
            .iter()
            .map(|row| {
                let addr = row.switch_addr().octets();
                let box_id = table.mark_attributed(addr).expect("the row stands");
                (addr, box_id, row.generation())
            })
            .collect();
        table.report_withdrawals(carried);
    }

    /// Its creator's destroy of the client box `row` is: the creator's
    /// withdrawal, which ends the creation and returns its addresses — a
    /// row the drainer withdraws leaves them reserved ([`Creation`]).
    fn destroy(registry: &BoxRegistry, row: &BoxRecord) {
        assert!(
            registry
                .withdraw_client_box(
                    &row.name(),
                    row.switch_addr(),
                    row.loopback_addr(),
                    Some(row.box_id())
                )
                .expect("the creator's own pair")
                .is_some(),
            "the creator's destroy removes the row"
        );
    }

    /// Polls `holds` until it does, failing the test after five seconds.
    fn wait_until(holds: impl Fn() -> bool, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !holds() {
            assert!(Instant::now() < deadline, "{what}: not within 5 s");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Lets the drainer sweep at least twice, for a test that asserts a
    /// sweep withdrew nothing.
    fn let_the_drainer_sweep() {
        std::thread::sleep(DETACH_SWEEP_INTERVAL * 2 + Duration::from_millis(200));
    }

    /// NET-138: a relay's end detaches the rows it carried rather than
    /// withdrawing them. While detached a row stands as it stood — the gate
    /// resolves its source to the same row and its rules, and its switch
    /// address stays out of the hand-out book — until its grace passes.
    #[test]
    fn a_closed_shuttle_detaches_rows_until_the_grace() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        assert!(!web.is_detached(), "a fresh row awaits its box's frames");

        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches at its relay's end");
        // Short of the grace by more than the real time the sweeps take.
        registry.advance_clock(DETACH_GRACE.saturating_sub(Duration::from_secs(10)));
        let_the_drainer_sweep();

        let table = registry.table();
        let held = table
            .by_source(web.switch_addr().octets())
            .expect("a detached row stands until its grace passes");
        assert!(Arc::ptr_eq(&held, &web), "the gate decides by the same row");
        assert_eq!(held.egress(), web.egress(), "and by the same rules");
        assert_eq!(
            registry.live_switch_addrs(),
            1,
            "its switch address stays out"
        );

        registry.advance_clock(Duration::from_secs(10));
        wait_until(
            || table.by_source(web.switch_addr().octets()).is_none(),
            "the row is withdrawn once its grace passes",
        );
    }

    /// NET-138: a detached row a relay carries again — the box's shuttle
    /// reconnected and carried a frame from its address — is re-attributed
    /// and keeps its row past the grace it was detached under.
    #[test]
    fn a_reattributed_box_keeps_its_row() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches at its relay's end");

        let reconnected = registry.table().mark_attributed(web.switch_addr().octets());
        assert_eq!(
            reconnected,
            Some(web.box_id()),
            "the new relay attributes the same box"
        );
        assert!(
            !web.is_detached(),
            "a relay carrying it again re-attaches the row"
        );
        registry.advance_clock(DETACH_GRACE * 2);
        let_the_drainer_sweep();
        assert!(
            registry
                .row_by_name("web")
                .is_some_and(|row| Arc::ptr_eq(&row, &web)),
            "the re-attributed row stands past the grace"
        );
    }

    /// NET-138, design §7.1: a row detached past its grace is withdrawn,
    /// and its creation kept dormant with both addresses reserved for its
    /// resume ([`Creation`]): its published address is not handed back to
    /// the answerer, its switch address not returned to the book. The
    /// creator's destroy returns the switch address, under the quarantine
    /// its attribution earned.
    #[test]
    fn a_detached_row_is_withdrawn_after_the_grace_and_keeps_both_addresses() {
        let registry = BoxRegistry::new(SUBNET);
        let (released, releases) = std::sync::mpsc::channel();
        registry.spawn_withdrawal_drainer(move |name| {
            let _ = released.send(name.to_string());
        });
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches at its relay's end");

        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the row is withdrawn at its grace's end",
        );
        assert!(
            releases.recv_timeout(Duration::from_millis(200)).is_err(),
            "the dormant creation keeps its published address"
        );
        assert_eq!(
            registry.live_switch_addrs(),
            1,
            "and its switch address stays out"
        );
        assert!(registry.returned_switch_addrs().is_empty());

        assert_eq!(
            registry.withdraw_client_box("web", web.switch_addr(), web.loopback_addr(), None),
            Ok(None),
            "the creator's destroy ends the dormant creation"
        );
        assert_eq!(registry.live_switch_addrs(), 0);
        assert_eq!(
            registry.returned_switch_addrs(),
            vec![(web.switch_addr(), false)],
            "the switch address is back in the book, inside its quarantine"
        );
    }

    /// NET-169: a host-address box's build row outlives the relays that
    /// carry its builds, so the box's next build still has it. The box's
    /// retirement withdraws it, with its task rows.
    #[test]
    fn a_build_row_stays_detached_until_its_box_retires() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let row = registry
            .register_build_row(client_spec("build-1"), BuildRow::Requester)
            .expect("the plan has an address for the box");
        relay_carried_and_ended(&registry, &[&row]);
        wait_until(|| row.is_detached(), "the row detaches at its relay's end");

        registry.advance_clock(DETACH_GRACE);
        assert!(registry.withdraw_expired_detached().is_empty());
        assert!(registry.row_by_name("build-1").is_some());

        assert!(registry.withdraw_build_row("build-1").is_some());
        assert!(registry.row_by_name("build-1").is_none());
        assert!(registry.withdraw_build_row("build-1").is_none());
    }

    /// NET-169: a box's retirement withdraws only a build row. An ordinary
    /// box under the build row's name stays.
    #[test]
    fn a_retirement_leaves_an_ordinary_box_under_the_build_rows_name() {
        let registry = BoxRegistry::new(SUBNET);
        registry
            .register_client_box(client_spec("build-1"))
            .expect("the plan has an address for the box");
        assert!(registry.withdraw_build_row("build-1").is_none());
        assert!(registry.row_by_name("build-1").is_some());
    }

    /// NET-169: a retirement that finds no build row still counts as a
    /// withdrawal, so a registration of the row in flight cannot land after
    /// it.
    #[test]
    fn a_retirement_refuses_a_build_row_registration_in_flight() {
        let registry = BoxRegistry::new(SUBNET);
        let claim = registry.begin_registration("build-1");
        assert!(registry.withdraw_build_row("build-1").is_none());
        assert!(
            registry
                .register_client_box_since(
                    client_spec("build-1"),
                    Ipv4Addr::LOCALHOST,
                    0,
                    claim.generation(),
                    Some(BuildRow::Requester),
                )
                .is_err(),
            "the registration began before the retirement"
        );
    }

    /// NET-169: a build row is not a box. A VM's persisted records list its
    /// boxes and no build row, of either kind.
    #[test]
    fn a_build_row_never_appears_in_the_listing() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        registry
            .register_build_row(client_spec("build-web"), BuildRow::Requester)
            .expect("the plan has an address for the requester row");
        registry
            .register_build_row(client_spec("build-web-1"), BuildRow::Grant)
            .expect("the plan has an address for the grant row");
        drop(registry);

        assert_eq!(
            persisted_box_names(dir.path()),
            vec![PersistedBox {
                name: Some("web".to_string()),
                id: minimald_rpc::BoxId::from_bytes(web.box_id()),
            }],
        );
    }

    /// NET-169: the kind of a build row persists in its own file, never in
    /// the registry file, which a daemon that predates build rows reads and
    /// would set aside whole for a field it does not know.
    #[test]
    fn the_registry_file_never_holds_a_build_row_kind() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        let requester = registry
            .register_build_row(client_spec("build-web"), BuildRow::Requester)
            .expect("the plan has an address for the requester row");
        let grant = registry
            .register_build_row(client_spec("build-web-1"), BuildRow::Grant)
            .expect("the plan has an address for the grant row");
        drop(registry);

        let file = std::fs::read_to_string(dir.path().join(REGISTRY_FILE))
            .expect("the registry file reads");
        assert!(file.contains("build-web-1"), "both creations persist");
        assert!(!file.contains("build_row"), "{file}");
        let rows: BuildRowsFile = serde_json_lenient::from_slice(
            &std::fs::read(dir.path().join(BUILD_ROWS_FILE)).expect("the build rows file reads"),
        )
        .expect("the build rows file parses");
        let kinds: BTreeMap<BoxId, BuildRow> = rows
            .build_rows
            .into_iter()
            .map(|row| (row.box_id.to_bytes(), row.kind))
            .collect();
        assert_eq!(
            kinds,
            BTreeMap::from([
                (requester.box_id(), BuildRow::Requester),
                (grant.box_id(), BuildRow::Grant),
            ])
        );
    }

    /// NET-165, NET-169: a restart keeps a requester build row as one, so no
    /// resume bound ends it and its box's retirement still withdraws it. A
    /// grant's row is not reloaded: its grant ended with the previous
    /// process, so no row stands for it and its switch address is free.
    #[test]
    fn a_restart_keeps_a_requester_row_and_retires_a_grant_row() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let before = persisted_registry(&dir);
        before
            .register_build_row(client_spec("build-web"), BuildRow::Requester)
            .expect("the plan has an address for the requester row");
        let grant = before
            .register_build_row(client_spec("build-web-1"), BuildRow::Grant)
            .expect("the plan has an address for the grant row");
        drop(before);

        let after = persisted_registry(&dir);
        assert!(after.row_by_name("build-web-1").is_none(), "no grant row");
        assert_eq!(after.live_switch_addrs(), 1, "only the requester row's");
        assert!(
            after
                .returned_switch_addrs()
                .contains(&(grant.switch_addr(), false)),
            "the grant row's address is quarantined: {:?}",
            after.returned_switch_addrs()
        );
        let next = after
            .register_client_box(client_spec("api"))
            .expect("the plan has an address for another box");
        assert_ne!(
            next.switch_addr(),
            grant.switch_addr(),
            "a fetch from before the restart can still send from the grant row's address"
        );

        after.advance_clock(RESUME_ATTACH_BOUND);
        assert!(after.withdraw_expired_detached().is_empty());
        assert!(
            after.row_by_name("build-web").is_some(),
            "no resume bound ends a requester row"
        );
        assert!(after.withdraw_build_row("build-web").is_some());
        assert!(after.row_by_name("build-web").is_none());
        drop(after);
        assert!(
            persisted_registry(&dir).row_by_name("build-web").is_none(),
            "the retirement ended its creation too"
        );
    }

    /// NET-169: a build row's kind outlives its creation in the registry
    /// file. The registry write fails after the grant ends, as a crash
    /// between the two writes would leave it, and the restart still knows
    /// the creation the registry file holds as a grant's, so it never
    /// reloads as a box. Once the registry write lands, the kind goes too.
    #[test]
    fn a_failed_registry_write_never_reloads_a_build_row_as_a_box() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let before = persisted_registry(&dir);
        before
            .register_build_row(client_spec("build-web-1"), BuildRow::Grant)
            .expect("the plan has an address for the grant row");
        // The registry write cannot replace its temporary file.
        let blocker = dir.path().join(REGISTRY_FILE).with_extension("json.tmp");
        std::fs::create_dir(&blocker).expect("block the registry write");
        assert!(before.withdraw_build_row("build-web-1").is_some());
        drop(before);
        std::fs::remove_dir(&blocker).expect("unblock the registry write");
        let registry = std::fs::read_to_string(dir.path().join(REGISTRY_FILE))
            .expect("the registry file reads");
        assert!(registry.contains("build-web-1"), "the creation stays");

        let after = persisted_registry(&dir);
        assert!(after.row_by_name("build-web-1").is_none(), "no row stands");
        assert!(persisted_box_names(dir.path()).is_empty(), "no box listed");
        drop(after);
        let registry = std::fs::read_to_string(dir.path().join(REGISTRY_FILE))
            .expect("the registry file reads");
        assert!(!registry.contains("build-web-1"), "the reload dropped it");
        let rows: BuildRowsFile = serde_json_lenient::from_slice(
            &std::fs::read(dir.path().join(BUILD_ROWS_FILE)).expect("the build rows file reads"),
        )
        .expect("the build rows file parses");
        assert!(rows.build_rows.is_empty(), "{rows:?}");
    }

    /// NET-169: a requester build row's dormant creation ends at its box's
    /// retirement, and its switch address goes back.
    #[test]
    fn a_retirement_ends_a_dormant_requester_creation() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let row = persisted_registry(&dir)
            .register_build_row(client_spec("build-web"), BuildRow::Requester)
            .expect("the plan has an address for the requester row");
        // The creation as a reload that could not publish its row leaves it.
        let path = dir.path().join(REGISTRY_FILE);
        let file = std::fs::read_to_string(&path).expect("the registry file");
        let dormant = file.replace("\"standing\": true", "\"standing\": false");
        assert_ne!(dormant, file, "the creation stood");
        std::fs::write(&path, dormant).expect("write the dormant creation");

        let after = persisted_registry(&dir);
        assert!(after.row_by_name("build-web").is_none(), "it is dormant");
        assert_eq!(after.live_switch_addrs(), 1, "its address stays held");
        assert_eq!(
            after.withdraw_build_row("build-web"),
            Some(("build-web".to_string(), row.switch_addr()))
        );
        assert_eq!(after.live_switch_addrs(), 0, "its address went back");
        assert!(after.withdraw_build_row("build-web").is_none(), "it ended");
    }

    /// NET-169: a requester row whose box the guest no longer lists is one
    /// to withdraw. A box the guest lists, in any state, keeps its row, and
    /// so does a row registered after the list's mark.
    #[test]
    fn a_requester_row_ends_once_the_guest_no_longer_lists_its_box() {
        let registry = BoxRegistry::new(SUBNET);
        let (gone, stopped) = (boxes::SessionId::mint(), boxes::SessionId::mint());
        let gone_row = minimald_rpc::requester_build_row_name(gone);
        let stopped_row = minimald_rpc::requester_build_row_name(stopped);
        for row in [&gone_row, &stopped_row] {
            registry
                .register_build_row(client_spec(row), BuildRow::Requester)
                .expect("the plan has an address for the requester row");
        }
        registry
            .register_build_row(client_spec("build-grant-1"), BuildRow::Grant)
            .expect("the plan has an address for the grant row");
        registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        assert!(registry.holds_host_ip_boxes(), "a requester row waits");

        let guest = BTreeMap::from([(stopped, boxes::BoxState::Stopped)]);
        let mark = registry.host_ip_admit_mark();
        assert_eq!(
            registry.requester_rows_without_a_box(&guest, mark),
            vec![gone_row.clone()]
        );

        let late = boxes::SessionId::mint();
        let late_row = minimald_rpc::requester_build_row_name(late);
        registry
            .register_build_row(client_spec(&late_row), BuildRow::Requester)
            .expect("the plan has an address for the requester row");
        assert_eq!(
            registry.requester_rows_without_a_box(&guest, mark),
            vec![gone_row.clone()],
            "a list read before the late row's registration leaves it"
        );
        assert!(registry.withdraw_build_row(&gone_row).is_some());
        assert_eq!(
            registry.requester_rows_without_a_box(&guest, registry.host_ip_admit_mark()),
            vec![late_row],
            "a list read after it decides it"
        );
    }

    /// NET-169: a requester row reloaded at a start has no mark, so the
    /// first list read after the start decides it.
    #[test]
    fn a_reloaded_requester_row_ends_on_the_first_list_without_its_box() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let row = minimald_rpc::requester_build_row_name(boxes::SessionId::mint());
        persisted_registry(&dir)
            .register_build_row(client_spec(&row), BuildRow::Requester)
            .expect("the plan has an address for the requester row");

        let after = persisted_registry(&dir);
        assert!(after.holds_host_ip_boxes(), "the reloaded row waits");
        let mark = after.host_ip_admit_mark();
        assert_eq!(
            after.requester_rows_without_a_box(&BTreeMap::new(), mark),
            vec![row.clone()]
        );
        assert!(after.withdraw_build_row(&row).is_some());
        assert!(!after.holds_host_ip_boxes(), "nothing waits any more");
    }

    /// The registry a test persists at `dir`, under its default plan.
    fn persisted_registry(dir: &tempfile::TempDir) -> BoxRegistry {
        BoxRegistry::new(SUBNET).persisting_to(dir.path().join(REGISTRY_FILE))
    }

    /// NET-152 (#3985): a box with no row stays in a stopped VM's persisted
    /// box records from its first hold until its destroy. Its box exiting
    /// sends the host nothing, a stop keeps it, a rename keeps it under the
    /// new name, and a restart reloads it. Only a destroy ends it.
    #[test]
    fn persisted_box_names_keep_a_box_with_no_row_until_its_destroy() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let beta = boxes::SessionId::mint();
        registry.hold_box_name("beta", Some(beta));
        let listed = |name: &str, id: boxes::BoxId| PersistedBox {
            name: Some(name.to_string()),
            id,
        };
        let web_id = minimald_rpc::BoxId::from_bytes(web.box_id());
        assert_eq!(
            persisted_box_names(dir.path()),
            vec![listed("web", web_id), listed("beta", beta)],
            "the own-address box from the registry, then the box with no row"
        );

        // A stop keeps the box, and a rename keeps it under its new name.
        registry.retire_host_ip_box(beta, minimald_rpc::HostIpBoxEnd::Stopped);
        registry.release_held_name("beta", Some(beta));
        registry.hold_box_name("gamma", Some(beta));
        drop(registry);
        assert_eq!(
            persisted_box_names(dir.path()),
            vec![listed("web", web_id), listed("gamma", beta)],
        );

        // A restart reloads it. A release of its hold, as a hold's expiry
        // drops it, does not end the box.
        let registry = persisted_registry(&dir);
        registry.release_held_name("gamma", Some(beta));
        assert_eq!(
            persisted_box_names(dir.path()),
            vec![listed("web", web_id), listed("gamma", beta)],
        );

        // The destroy ends it.
        registry.retire_host_ip_box(beta, minimald_rpc::HostIpBoxEnd::Destroyed);
        assert_eq!(persisted_box_names(dir.path()), vec![listed("web", web_id)]);

        // An unusable kept boxes file holds no box and is left as it was.
        let path = dir.path().join(KEPT_BOXES_FILE);
        let unusable = br#"{"version": 99, "boxes": []}"#;
        std::fs::write(&path, unusable).expect("write the unusable file");
        assert_eq!(persisted_box_names(dir.path()), vec![listed("web", web_id)]);
        assert_eq!(std::fs::read(&path).expect("the file stays"), unusable);
    }

    /// #3988, #3989: a reconcile forgets a kept box the guest does not list,
    /// once the grace for its create has passed: an unused mint, a create
    /// that failed after it, or a box the guest removed. A mint whose create
    /// is in flight, and a box the guest lists, stopped included, stay.
    #[test]
    fn a_reconcile_forgets_a_kept_box_the_guest_does_not_list() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        let unused = boxes::SessionId::mint();
        let stopped = boxes::SessionId::mint();
        let reaped = boxes::SessionId::mint();
        registry.keep_minted_box(unused);
        registry.keep_minted_box(stopped);
        registry.hold_box_name("reaped", Some(reaped));
        let guest = BTreeMap::from([(stopped, boxes::BoxState::Stopped)]);
        let reconcile = || {
            registry.reconcile_host_ip_boxes(
                &guest,
                registry.host_ip_admit_mark(),
                HostIpReconcileTrigger::BoxEvent,
            )
        };
        let ids = || -> BTreeSet<boxes::BoxId> {
            persisted_box_names(dir.path())
                .into_iter()
                .map(|listed| listed.id)
                .collect()
        };

        // Inside the grace a create may still be filing the box's record.
        reconcile();
        assert_eq!(ids(), BTreeSet::from([unused, stopped, reaped]));

        registry.advance_clock(KEPT_BOX_RECONCILE_GRACE);
        reconcile();
        assert_eq!(
            ids(),
            BTreeSet::from([stopped]),
            "the unused mint and the box the guest removed are forgotten; the stopped box stays"
        );
    }

    /// #3988: a box the in-VM daemon minted an id for, with no row and no
    /// name hold, is kept with no name until its destroy, so a stopped VM's
    /// listing still holds it. A later hold names it, and its destroy ends it.
    #[test]
    fn persisted_box_names_keep_an_unnamed_minted_box_until_its_destroy() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        let unnamed = boxes::SessionId::mint();
        registry.keep_minted_box(unnamed);
        assert_eq!(
            persisted_box_names(dir.path()),
            vec![PersistedBox {
                name: None,
                id: unnamed
            }],
            "an unnamed box with no row is listed"
        );
        // A second mint of a kept box changes nothing, and a hold names it.
        registry.keep_minted_box(unnamed);
        registry.hold_box_name("later", Some(unnamed));
        registry.keep_minted_box(unnamed);
        assert_eq!(
            persisted_box_names(dir.path()),
            vec![PersistedBox {
                name: Some("later".to_owned()),
                id: unnamed
            }],
            "a hold names it, and a later mint keeps the name"
        );
        registry.retire_host_ip_box(unnamed, minimald_rpc::HostIpBoxEnd::Destroyed);
        assert!(
            persisted_box_names(dir.path()).is_empty(),
            "its destroy ends it"
        );
    }

    /// #3988, #3989: a reconcile that runs between a keep's two steps, after
    /// the box is kept and before its stamp, leaves the box: a box with no
    /// stamp is inside its grace.
    #[test]
    fn a_reconcile_leaves_a_kept_box_it_has_no_stamp_for() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        let fresh = boxes::SessionId::mint();
        registry.kept_box_set().insert(fresh, None);
        registry.advance_clock(KEPT_BOX_RECONCILE_GRACE);
        registry.reconcile_host_ip_boxes(
            &BTreeMap::new(),
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert!(registry.kept_box_set().contains_key(&fresh));
    }

    /// NET-148, NET-152: a VM's persisted box records read without a daemon
    /// — each box's name and id — and a file of another version, or one that
    /// does not parse, reads as no boxes and is left exactly as it was.
    #[test]
    fn persisted_box_names_read_without_a_daemon() {
        let dir = tempfile::tempdir().expect("a temp dir");
        assert!(
            persisted_box_names(dir.path()).is_empty(),
            "a VM with no file holds no boxes"
        );
        let registry = persisted_registry(&dir);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let api = registry
            .register_client_box(client_spec("api"))
            .expect("the plan has an address for another box");
        drop(registry);

        let mut read = persisted_box_names(dir.path());
        read.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(
            read,
            vec![
                PersistedBox {
                    name: Some("api".to_string()),
                    id: minimald_rpc::BoxId::from_bytes(api.box_id()),
                },
                PersistedBox {
                    name: Some("web".to_string()),
                    id: minimald_rpc::BoxId::from_bytes(web.box_id()),
                },
            ],
            "each persisted box, by name and id"
        );

        let path = dir.path().join(REGISTRY_FILE);
        for unusable in [
            r#"{"version": 99, "boxes": []}"#.as_bytes(),
            b"not json at all".as_slice(),
        ] {
            std::fs::write(&path, unusable).expect("write the unusable file");
            assert!(
                persisted_box_names(dir.path()).is_empty(),
                "an unusable file reads as no boxes"
            );
            assert_eq!(
                std::fs::read(&path).expect("the file is still there"),
                unusable,
                "and is never written or set aside"
            );
            let set_aside = std::fs::read_dir(dir.path())
                .expect("list the state dir")
                .map(|entry| entry.expect("an entry").file_name())
                .any(|name| name.to_string_lossy().contains("unusable"));
            assert!(!set_aside, "a read never sets the file aside");
        }
    }

    /// NET-138: the client boxes' registrations persist host-side, and a
    /// registry started over the file reinstates each standing row — its
    /// name, both addresses, its box id and its compiled rules — awaiting
    /// its box's first frame under the resume bound, with its switch
    /// address out of the hand-out book.
    #[test]
    fn registry_persists_and_reloads_rows_awaiting_their_boxes() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let before = persisted_registry(&dir);
        let mut spec = client_spec("web");
        spec.ingress_ports = vec![8080];
        spec.egress = Some(EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..EgressPolicy::default()
        });
        let web = before
            .register_client_box(spec)
            .expect("the plan has an address for the box");

        let after = persisted_registry(&dir);
        let reloaded = after
            .row_by_name("web")
            .expect("the standing row is reloaded");
        assert_eq!(reloaded.box_id(), web.box_id(), "under its own box id");
        assert_eq!(reloaded.switch_addr(), web.switch_addr());
        assert_eq!(reloaded.loopback_addr(), web.loopback_addr());
        assert_eq!(reloaded.admitted_ports(), web.admitted_ports());
        assert_eq!(
            reloaded.egress(),
            web.egress(),
            "compiled from its declaration"
        );
        assert!(
            !reloaded.is_detached(),
            "reloaded awaiting its box's first frame"
        );
        assert_eq!(after.live_switch_addrs(), 1, "its switch address is out");
        let api = after
            .register_client_box(client_spec("api"))
            .expect("the plan has an address for another box");
        assert_ne!(
            api.switch_addr(),
            web.switch_addr(),
            "and never handed again"
        );
    }

    /// NET-138: a reloaded row no relay carries again is withdrawn once its
    /// resume bound passes, as any row awaiting its box is, and stays
    /// withdrawn across the next reload: its creation is kept dormant, its
    /// switch address reserved for it across the reload too, so the
    /// reloaded book hands it to no other box.
    #[test]
    fn a_reloaded_row_not_reattributed_is_withdrawn() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let web = persisted_registry(&dir)
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");

        let after = persisted_registry(&dir);
        let (released, releases) = std::sync::mpsc::channel();
        after.spawn_withdrawal_drainer(move |name| {
            let _ = released.send(name.to_string());
        });
        after.advance_clock(RESUME_ATTACH_BOUND);
        wait_until(
            || after.row_by_name("web").is_none(),
            "the reloaded row is withdrawn once its bound passes",
        );
        assert!(
            releases.recv_timeout(Duration::from_millis(200)).is_err(),
            "its published address stays the dormant creation's"
        );
        assert!(after.returned_switch_addrs().is_empty());
        assert_eq!(after.live_switch_addrs(), 1, "its switch address stays out");

        // The row leaves memory before the drainer writes the file.
        wait_until(
            || matches!(persisted_creations(dir.path()).as_slice(), [web] if !web.standing),
            "the dormant creation is persisted",
        );
        let again = persisted_registry(&dir);
        assert!(
            again.row_by_name("web").is_none(),
            "a dormant creation reloads no row"
        );
        assert_eq!(
            again.live_switch_addrs(),
            1,
            "the reload reserves the dormant creation's switch address"
        );
        let api = again
            .register_client_box(client_spec("api"))
            .expect("the plan has an address for another box");
        assert_ne!(
            api.switch_addr(),
            web.switch_addr(),
            "and never hands it to another box"
        );
        assert_eq!(
            again.withdraw_client_box("web", web.switch_addr(), web.loopback_addr(), None),
            Ok(None),
            "the creator's destroy ends the dormant creation"
        );
        assert_eq!(again.live_switch_addrs(), 1, "only the new box's is out");
    }

    /// NET-138 (finding: a reload armed the detach grace): a reloaded row
    /// awaits its box's first frame under the resume bound, not the detach
    /// grace — the VM's cold boot outlasts the grace — so it stands past
    /// [`DETACH_GRACE`] and is withdrawn only once
    /// [`RESUME_ATTACH_BOUND`] passes; a frame carried within the bound
    /// stands it back up the way any attributed row stands.
    #[test]
    fn a_reloaded_row_awaits_its_box_under_the_resume_bound() {
        let dir = tempfile::tempdir().expect("a temp dir");
        persisted_registry(&dir)
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");

        let registry = persisted_registry(&dir);
        registry.spawn_withdrawal_drainer(|_| {});
        registry.advance_clock(DETACH_GRACE);
        let_the_drainer_sweep();
        assert!(
            registry.row_by_name("web").is_some(),
            "the reloaded row stands past the detach grace: its VM's cold boot \
             outlasts the grace"
        );

        registry.advance_clock(RESUME_ATTACH_BOUND.saturating_sub(DETACH_GRACE));
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the reloaded row is withdrawn at its bound",
        );
        assert_eq!(
            registry.live_switch_addrs(),
            1,
            "the dormant creation keeps its switch address reserved"
        );

        // A reload alone, no resume: the reloaded row's first frame clears
        // the bound the load armed.
        let dir = tempfile::tempdir().expect("a temp dir");
        let web = persisted_registry(&dir)
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let reloaded = persisted_registry(&dir);
        reloaded.spawn_withdrawal_drainer(|_| {});
        reloaded
            .table()
            .mark_attributed(web.switch_addr().octets())
            .expect("the reloaded row stands at its switch address");
        reloaded.advance_clock(RESUME_ATTACH_BOUND);
        let_the_drainer_sweep();
        assert!(
            reloaded.row_by_name("web").is_some(),
            "a reloaded row its box's first frame reached stands past the bound"
        );
    }

    /// NET-138: the persisted registry is its owner's alone — mode 0600,
    /// whatever a stale temporary file left behind held — written whole by
    /// a rename, versioned, and a file of another version reloads nothing.
    #[test]
    fn the_persisted_registry_is_0600_and_atomic() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("a temp dir");
        let path = dir.path().join(REGISTRY_FILE);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, b"half a file").expect("a stale temporary file");
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
            .expect("a world-readable stale file");

        let registry = persisted_registry(&dir);
        registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");

        let mode = std::fs::metadata(&path)
            .expect("the file is written")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the registry is its owner's alone");
        assert!(
            !tmp.exists(),
            "the temporary file was renamed over the registry"
        );
        let file: RegistryFile =
            serde_json_lenient::from_slice(&std::fs::read(&path).expect("the file reads"))
                .expect("the file parses whole");
        assert_eq!(file.version, REGISTRY_FILE_VERSION);
        assert_eq!(file.boxes.len(), 1);
        assert!(file.boxes[0].standing);

        let text = std::fs::read_to_string(&path).expect("the file reads");
        std::fs::write(&path, text.replacen("\"version\": 1", "\"version\": 99", 1))
            .expect("a future version's file");
        assert!(
            persisted_registry(&dir).row_by_name("web").is_none(),
            "a file of another version reloads no row"
        );
    }

    /// A held box name is persisted and reloaded, so it survives a VM host
    /// daemon restart: a hold, an owner's takeover, and a release all land
    /// in the held-names file, and the registry the restarted daemon builds
    /// from it holds exactly the names the file says.
    #[test]
    fn held_box_names_persist_and_reload() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let owner = boxes::SessionId::parse_str("00000000-0000-4000-8000-000000000001")
            .expect("a session id");
        let other = boxes::SessionId::parse_str("00000000-0000-4000-8000-000000000002")
            .expect("a session id");

        let registry = persisted_registry(&dir);
        assert!(
            registry.hold_box_name("web", Some(owner)),
            "a name nothing holds is held"
        );
        assert!(
            !registry.hold_box_name("web", Some(owner)),
            "the same owner's hold is idempotent"
        );

        let after = persisted_registry(&dir);
        assert!(
            !after.hold_box_name("web", Some(owner)),
            "the hold is reloaded, so it is not new to the restarted daemon"
        );
        assert!(
            !after.hold_box_name("web", Some(other)),
            "and another session's hold takes it over"
        );

        let third = persisted_registry(&dir);
        let file: HeldNamesFile = serde_json_lenient::from_slice(
            &std::fs::read(dir.path().join(HELD_NAMES_FILE)).expect("the file reads"),
        )
        .expect("the file parses whole");
        assert_eq!(
            file.held_names.get("web"),
            Some(&Some(other)),
            "the takeover is what the file holds"
        );
        assert!(third.release_held_name("web", Some(other)));
        assert!(
            persisted_registry(&dir).hold_box_name("web", Some(owner)),
            "the release is persisted, so the name is free again after a restart"
        );
    }

    /// A hold never changes the registry file's format: a daemon that
    /// predates held-name persistence still reads the file a hold was made
    /// beside (its [`RegistryFile`] denies unknown fields), so rolling back
    /// costs the holds, never a creation.
    #[test]
    fn a_hold_leaves_the_registry_file_in_its_older_format() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        registry
            .register_client_box(client_spec("db"))
            .expect("the plan has an address for the box");
        let owner = boxes::SessionId::parse_str("00000000-0000-4000-8000-000000000001")
            .expect("a session id");
        assert!(registry.hold_box_name("web", Some(owner)));

        let bytes = std::fs::read(dir.path().join(REGISTRY_FILE)).expect("the file reads");
        assert_eq!(
            serde_json_lenient::from_slice::<serde_json_lenient::Value>(&bytes)
                .expect("the file parses")
                .as_object()
                .expect("the file is an object")
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["boxes", "version"]),
            "the registry file carries exactly the older format's keys"
        );
        let file: RegistryFile =
            serde_json_lenient::from_slice(&bytes).expect("the file parses whole");
        assert_eq!(file.boxes.len(), 1, "and its creation");
    }

    /// The held-names file is read by each name's canonical form, so a hold
    /// the file spells another way is still the hold a release frees.
    #[test]
    fn held_box_names_reload_by_their_canonical_form() {
        let dir = tempfile::tempdir().expect("a temp dir");
        std::fs::write(
            dir.path().join(HELD_NAMES_FILE),
            br#"{"version": 1, "held_names": {"WEB": null}}"#,
        )
        .expect("a held-names file");

        let registry = persisted_registry(&dir);
        assert!(
            !registry.hold_box_name("web", None),
            "the reloaded hold is the canonical name's"
        );
        assert!(registry.release_held_name("web", None));
    }

    /// Two spellings in the held-names file that fold to one canonical name
    /// reload as one hold — the spelling that sorts first by its bytes,
    /// whatever order the file lists them in — so one release frees the
    /// name, and the next write holds it once.
    #[test]
    fn held_box_names_that_fold_together_reload_once() {
        let dir = tempfile::tempdir().expect("a temp dir");
        std::fs::write(
            dir.path().join(HELD_NAMES_FILE),
            br#"{"version": 1, "held_names": {
                "web": "00000000-0000-4000-8000-000000000002",
                "WEB": "00000000-0000-4000-8000-000000000001"
            }}"#,
        )
        .expect("a held-names file");
        let first = boxes::SessionId::parse_str("00000000-0000-4000-8000-000000000001")
            .expect("a session id");

        let registry = persisted_registry(&dir);
        assert_eq!(
            registry
                .held_names
                .read()
                .expect("the held names read")
                .clone(),
            BTreeMap::from([("web".to_string(), Some(first))]),
            "one hold, the spelling's that sorts first, though the file lists it last"
        );
        assert!(registry.release_held_name("Web", Some(first)));
        let file: HeldNamesFile = serde_json_lenient::from_slice(
            &std::fs::read(dir.path().join(HELD_NAMES_FILE)).expect("the file reads"),
        )
        .expect("the file parses whole");
        assert!(file.held_names.is_empty(), "the one release freed the name");
    }

    /// A reloaded hold nothing re-makes is dropped once
    /// [`HELD_NAME_RECONFIRM_BOUND`] has passed, in memory and in the file,
    /// so a session destroyed without its release does not keep its name
    /// answering NODATA for good; a reloaded hold a session re-makes in time
    /// stays, past the bound too.
    #[test]
    fn an_unconfirmed_reloaded_hold_expires_and_a_reconfirmed_one_stays() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let gone = boxes::SessionId::parse_str("00000000-0000-4000-8000-000000000001")
            .expect("a session id");
        let live = boxes::SessionId::parse_str("00000000-0000-4000-8000-000000000002")
            .expect("a session id");
        let before = persisted_registry(&dir);
        assert!(before.hold_box_name("old", Some(gone)));
        assert!(before.hold_box_name("web", Some(live)));

        let registry = persisted_registry(&dir);
        registry.advance_clock(HELD_NAME_RECONFIRM_BOUND.saturating_sub(Duration::from_secs(10)));
        assert_eq!(
            registry.expire_unconfirmed_holds(),
            0,
            "nothing is dropped inside the bound"
        );
        assert!(
            !registry.hold_box_name("web", Some(live)),
            "the live session re-makes its reloaded hold"
        );
        registry.advance_clock(Duration::from_secs(10));
        assert_eq!(
            registry.expire_unconfirmed_holds(),
            1,
            "the hold nothing re-made is dropped at the bound"
        );
        let held = |registry: &BoxRegistry, name: &str| {
            registry
                .zone_view()
                .rows()
                .any(|(held, _)| held == zone_name(name))
        };
        assert!(!held(&registry, "old"), "the dropped name answers nothing");
        assert!(held(&registry, "web"), "the re-made hold stands");
        registry.advance_clock(HELD_NAME_RECONFIRM_BOUND);
        assert_eq!(
            registry.expire_unconfirmed_holds(),
            0,
            "a re-made hold has no bound"
        );

        let file: HeldNamesFile = serde_json_lenient::from_slice(
            &std::fs::read(dir.path().join(HELD_NAMES_FILE)).expect("the file reads"),
        )
        .expect("the file parses whole");
        assert_eq!(
            file.held_names,
            BTreeMap::from([("web".to_string(), Some(live))]),
            "the drop is persisted"
        );
    }

    /// A held-names file this build cannot use — of another version, or not
    /// parsing — is set aside like an unusable registry file and reloads no
    /// hold, and it costs the holds alone: the registry file's creations
    /// reload as they would without it, and the next hold writes a new one.
    #[test]
    fn an_unusable_held_names_file_is_set_aside_and_keeps_the_creations() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let held = dir.path().join(HELD_NAMES_FILE);
        persisted_registry(&dir)
            .register_client_box(client_spec("db"))
            .expect("the plan has an address for the box");
        for unusable in [
            &br#"{"version": 99, "held_names": {}}"#[..],
            b"{\"version\": 1, \"held_na",
        ] {
            std::fs::write(&held, unusable).expect("an unusable file");

            let registry = persisted_registry(&dir);
            assert!(
                registry.row_by_name("db").is_some(),
                "the registry file's creation reloads"
            );
            assert!(
                registry.hold_box_name("web", None),
                "the unusable file reloads no hold"
            );

            let aside: Vec<_> = std::fs::read_dir(dir.path())
                .expect("the dir lists")
                .map(|entry| entry.expect("an entry").path())
                .filter(|entry| {
                    entry
                        .file_name()
                        .is_some_and(|name| name.to_string_lossy().starts_with(HELD_NAMES_FILE))
                        && entry.to_string_lossy().contains(".unusable-")
                })
                .collect();
            assert_eq!(aside.len(), 1, "the unusable file is set aside");
            assert_eq!(
                std::fs::read(&aside[0]).expect("the set-aside file reads"),
                unusable,
                "as it was"
            );
            std::fs::remove_file(&aside[0]).expect("the set-aside file removed");
            let file: HeldNamesFile =
                serde_json_lenient::from_slice(&std::fs::read(&held).expect("the file reads"))
                    .expect("the new file parses whole");
            assert_eq!(
                file.held_names.len(),
                1,
                "and a new file holds the new hold"
            );
        }
    }

    /// NET-138: a registry file this build cannot use — of another version,
    /// or not parsing — is set aside under a suffixed name, never written
    /// over by the next registration, so what it held is there to recover.
    #[test]
    fn an_unusable_registry_file_is_set_aside_not_overwritten() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let path = dir.path().join(REGISTRY_FILE);
        for unusable in [&br#"{"version": 99, "boxes": []}"#[..], b"not json at all"] {
            for entry in std::fs::read_dir(dir.path()).expect("the dir lists") {
                std::fs::remove_file(entry.expect("an entry").path()).expect("a file removed");
            }
            std::fs::write(&path, unusable).expect("an unusable file");

            let registry = persisted_registry(&dir);
            registry
                .register_client_box(client_spec("web"))
                .expect("the plan has an address for the box");

            let aside: Vec<_> = std::fs::read_dir(dir.path())
                .expect("the dir lists")
                .map(|entry| entry.expect("an entry").path())
                .filter(|entry| entry.to_string_lossy().contains(".unusable-"))
                .collect();
            assert_eq!(aside.len(), 1, "the unusable file is set aside");
            assert_eq!(
                std::fs::read(&aside[0]).expect("the set-aside file reads"),
                unusable,
                "as it was"
            );
            let file: RegistryFile =
                serde_json_lenient::from_slice(&std::fs::read(&path).expect("the file reads"))
                    .expect("the new file parses whole");
            assert_eq!(file.boxes.len(), 1, "and a new file holds the new creation");
        }
    }

    /// A registry file an older run could have written twice — one creation
    /// parked on a loopback an earlier line already holds — is reloaded
    /// with only the first box at that address, in the file's order: the
    /// later line is set aside, because a loopback held twice cannot serve
    /// two boxes. The file keeps no registration time, so the file's order
    /// is the only order the reload has.
    #[test]
    fn a_registry_file_holding_one_loopback_twice_reloads_the_first_box_only() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let before = persisted_registry(&dir);
        let api = before
            .register_client_box(client_spec("api"))
            .expect("the plan has an address for the box");
        let _web = before
            .register_client_box_at(client_spec("web"), api.loopback_addr())
            .expect("a second box parks itself on the first box's address");

        let after = persisted_registry(&dir);
        let reloaded = after
            .row_by_name("api")
            .expect("the first box at the address is reloaded");
        assert_eq!(reloaded.loopback_addr(), api.loopback_addr());
        assert!(
            after.row_by_name("web").is_none(),
            "the second box at the address is dropped"
        );
    }

    /// Two persisted creations at one loopback, a dormant `api` that sorts
    /// before a standing `web`: the reload keeps the standing `web`, so its
    /// creation survives the rewrite, and sets the dormant `api` aside.
    #[test]
    fn a_registry_file_holding_one_loopback_twice_keeps_the_standing_box() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let before = persisted_registry(&dir);
        before.spawn_withdrawal_drainer(|_| {});
        let api = before
            .register_client_box(client_spec("api"))
            .expect("the plan has an address for the box");
        relay_carried_and_ended(&before, &[&api]);
        wait_until(|| api.is_detached(), "the row detaches at its relay's end");
        before.advance_clock(DETACH_GRACE);
        wait_until(
            || before.row_by_name("api").is_none(),
            "the api row is withdrawn, its creation dormant",
        );
        let web = before
            .register_client_box_at(client_spec("web"), api.loopback_addr())
            .expect("a standing box parks itself on the dormant box's address");

        let file: RegistryFile = serde_json_lenient::from_slice(
            &std::fs::read(dir.path().join(REGISTRY_FILE)).expect("the file reads"),
        )
        .expect("the file parses whole");
        let names: Vec<_> = file
            .boxes
            .iter()
            .map(|c| (c.name.as_str(), c.standing))
            .collect();
        assert_eq!(
            names,
            [("api", false), ("web", true)],
            "the dormant api sorts before the standing web in the file"
        );

        let after = persisted_registry(&dir);
        let reloaded = after
            .row_by_name("web")
            .expect("the standing box at the address is reloaded");
        assert_eq!(reloaded.loopback_addr(), web.loopback_addr());
        let file: RegistryFile = serde_json_lenient::from_slice(
            &std::fs::read(dir.path().join(REGISTRY_FILE)).expect("the file reads"),
        )
        .expect("the file parses whole");
        let names: Vec<_> = file.boxes.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            ["web"],
            "the rewrite keeps web and drops the dormant api"
        );
    }

    /// NET-138: a creator resumes its box's row once the row was withdrawn
    /// after its grace — the same id, the same addresses, reinstated from
    /// the host's own record of the registration and awaiting its box's
    /// frames — and a resume whose pair or id is not the creation's is
    /// refused, changing nothing.
    #[test]
    fn a_creator_resumes_a_row_withdrawn_after_its_grace() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches at its relay's end");
        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the row is withdrawn",
        );

        let resume = |switch_addr, box_id| {
            let claim = registry.begin_registration("web");
            registry.resume_client_box(
                "web",
                switch_addr,
                web.loopback_addr(),
                box_id,
                web.loopback_addr(),
                claim.generation(),
            )
        };
        let other = Ipv4Addr::new(100, 64, 0, 200);
        assert!(
            matches!(
                resume(other, None),
                Err(ResumeError::NotTheHandedPair { .. })
            ),
            "another pair is not the creator's proof"
        );
        assert!(
            matches!(
                resume(web.switch_addr(), Some([7; 16])),
                Err(ResumeError::NotTheBoxId { .. })
            ),
            "another id is another box"
        );
        assert!(
            registry.row_by_name("web").is_none(),
            "a refusal changes nothing"
        );

        let resumed = resume(web.switch_addr(), Some(web.box_id()))
            .expect("the creator resumes its box inside the address's quarantine");
        assert_eq!(resumed.box_id(), web.box_id(), "under its own box id");
        assert_eq!(resumed.switch_addr(), web.switch_addr());
        assert_eq!(resumed.loopback_addr(), web.loopback_addr());
        assert!(
            !resumed.is_detached(),
            "awaiting its box's frames, with no grace running"
        );
        assert_eq!(
            registry.live_switch_addrs(),
            1,
            "its switch address is out again"
        );
        assert!(
            persisted_registry(&dir).row_by_name("web").is_some(),
            "the resumed row is persisted standing"
        );

        let again = resume(web.switch_addr(), None).expect("a standing row resumes as it is");
        assert!(Arc::ptr_eq(&again, &resumed), "the standing row itself");
    }

    /// NET-138: a resume keeps the box at the loopback address it was
    /// created with. An allocation at another address is refused even when
    /// no row holds the old one, and nothing is moved or persisted: the
    /// creator proves itself with the pair it was handed, so a moved pair
    /// would refuse its every later resume and withdrawal.
    #[test]
    fn a_resume_never_moves_the_creation_to_another_loopback() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        assert!(registry.withdraw(web.switch_addr()).is_some());
        assert!(registry.row_by_name("web").is_none(), "the row is gone");

        let allocated = Ipv4Addr::new(127, 0, 64, 200);
        let claim = registry.begin_registration("web");
        assert_eq!(
            registry.resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                allocated,
                claim.generation(),
            ),
            Err(ResumeError::LoopbackMoved {
                name: "web".to_string(),
                held: web.loopback_addr(),
                allocated,
            })
        );
        assert!(registry.row_by_name("web").is_none(), "nothing stands");

        let claim = registry.begin_registration("web");
        let resumed = registry
            .resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                web.loopback_addr(),
                claim.generation(),
            )
            .expect("the creator's own pair still resumes the box");
        assert_eq!(resumed.loopback_addr(), web.loopback_addr());
    }

    /// NET-138: a resume of a creation whose loopback a live row now holds
    /// is refused, changing nothing — the answerer's allocation cannot
    /// take an address already standing on another box, and the refusal is
    /// only ever the live row's, never the dormant creation's own.
    #[test]
    fn a_resume_of_a_creation_whose_loopback_a_row_holds_is_refused() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        assert!(registry.withdraw(web.switch_addr()).is_some());
        assert!(registry.row_by_name("web").is_none(), "the row is gone");
        registry
            .register_client_box_at(client_spec("peer"), web.loopback_addr())
            .expect("a fresh box takes the dormant creation's address");

        let allocated = Ipv4Addr::new(127, 0, 64, 200);
        let claim = registry.begin_registration("web");
        assert_eq!(
            registry.resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                allocated,
                claim.generation(),
            ),
            Err(ResumeError::LoopbackMoved {
                name: "web".to_string(),
                held: web.loopback_addr(),
                allocated,
            })
        );
        assert!(registry.row_by_name("web").is_none(), "nothing stands");
        assert!(
            registry.row_by_name("peer").is_some(),
            "the row holding the address is untouched"
        );
    }

    /// BOX-004: a dormant creation is a stopped box, and it holds no name.
    /// A registration under the name, in any spelling that folds to it,
    /// takes the name over: it gets a row of its own under a new id. The
    /// stopped box keeps its creation and its addresses. Its resume by its
    /// box id is refused while the new box's row stands, and is accepted
    /// once that row is withdrawn. A later zone hold of the name takes over
    /// the stopped box's hold too.
    #[test]
    fn reuse_of_a_stopped_name_takes_over_its_hold() {
        let (log, _guard) = crate::net::egress_gate::test_support::capture_log();
        let registry = BoxRegistry::new(SUBNET);
        let stopped = boxes::SessionId::parse_str("00000000-0000-4000-8000-000000000001")
            .expect("a session id");
        let reused = boxes::SessionId::parse_str("00000000-0000-4000-8000-000000000002")
            .expect("a session id");
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        assert!(registry.hold_box_name("web", Some(stopped)));
        assert!(registry.withdraw(web.switch_addr()).is_some());
        assert!(registry.row_by_name("web").is_none(), "the row is gone");

        let new = registry
            .register_client_box(client_spec("WEB"))
            .expect("a stopped box's name is free for a new box");
        assert_ne!(new.box_id(), web.box_id(), "the new box has its own id");
        assert_eq!(
            registry
                .row_by_name("web")
                .expect("the new box's row stands")
                .box_id(),
            new.box_id()
        );
        assert!(
            registry.live_box_ids().contains(&box_id_hex(web.box_id())),
            "the stopped box's creation is kept"
        );
        assert!(
            log.contents()
                .contains("a new box took over a stopped box's name"),
            "the log says the name was taken over: {}",
            log.contents()
        );

        let resume = || {
            let claim = registry.begin_registration("web");
            registry.resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                web.loopback_addr(),
                claim.generation(),
            )
        };
        assert_eq!(
            registry
                .resumable(
                    "web",
                    web.switch_addr(),
                    web.loopback_addr(),
                    Some(web.box_id())
                )
                .map(|_| ()),
            Err(ResumeError::Allocation(AllocationError::NameAlreadyHeld {
                held: "WEB".to_string()
            })),
            "the stopped box does not resume while the new box's row stands"
        );
        assert_eq!(
            resume().map(|row| row.box_id()),
            Err(ResumeError::Allocation(AllocationError::NameAlreadyHeld {
                held: "WEB".to_string()
            })),
            "the refusal names the running box that holds the name"
        );
        assert_eq!(
            registry
                .row_by_name("web")
                .expect("the new box's row is untouched")
                .box_id(),
            new.box_id()
        );

        assert!(
            !registry.hold_box_name("WEB", Some(reused)),
            "the new box's hold takes the stopped box's hold over"
        );
        assert!(
            registry.release_held_name("web", Some(reused)),
            "the hold is the new box's now"
        );

        assert!(registry.withdraw(new.switch_addr()).is_some());
        let resumed = resume().expect("the stopped box resumes once no row holds its name");
        assert_eq!(resumed.box_id(), web.box_id(), "under its own id");
        assert_eq!(resumed.switch_addr(), web.switch_addr());
        assert_eq!(resumed.loopback_addr(), web.loopback_addr());
        assert!(
            registry.live_box_ids().contains(&box_id_hex(new.box_id())),
            "the new box, stopped now, keeps its creation in turn"
        );
        assert_eq!(
            registry.withdraw_client_box("WEB", new.switch_addr(), new.loopback_addr(), None),
            Ok(None),
            "the new box's creator can destroy its stopped box"
        );
        assert!(
            !registry.live_box_ids().contains(&box_id_hex(new.box_id())),
            "the destroy ends the new box's creation"
        );
    }

    /// NET-138: a resume naming the box's id finds its creation whatever the
    /// session is called now — renamed since its registration — and answers
    /// the row under the creation's own name; without the id, a renamed
    /// session's resume finds nothing. [`BoxRegistry::resumable`] reads
    /// the same lookup, answering a standing row as itself and a dormant
    /// creation by its own name.
    #[test]
    fn a_resume_by_box_id_survives_a_rename() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let (switch, loopback) = (web.switch_addr(), web.loopback_addr());
        assert!(
            matches!(
                registry.resumable("renamed", switch, loopback, Some(web.box_id())),
                Ok(Resumable::Standing(row)) if Arc::ptr_eq(&row, &web)
            ),
            "a standing row is the resume's whole answer"
        );
        assert!(registry.withdraw(switch).is_some());
        assert!(
            matches!(
                registry.resumable("renamed", switch, loopback, Some(web.box_id())),
                Ok(Resumable::Dormant { name }) if name == "web"
            ),
            "a dormant creation is resumed under its own name"
        );
        assert!(
            matches!(
                registry.resumable("renamed", switch, loopback, None),
                Err(ResumeError::NoCreation { .. })
            ),
            "by name alone a renamed session finds nothing"
        );

        let claim = registry.begin_registration("web");
        let resumed = registry
            .resume_client_box(
                "renamed",
                switch,
                loopback,
                Some(web.box_id()),
                loopback,
                claim.generation(),
            )
            .expect("the id finds the creation");
        assert_eq!(&*resumed.name(), "web", "under the creation's own name");
        assert_eq!(resumed.box_id(), web.box_id());
    }

    /// NET-138: a resume that reinstates a withdrawn row arms its bound: the
    /// row no relay carries within it is withdrawn as a detached row is at
    /// its grace's end, its addresses still reserved for the dormant
    /// creation left behind, which a later resume reinstates again.
    #[test]
    fn an_unattributed_resume_is_withdrawn_after_its_bound() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let registry = persisted_registry(&dir);
        let released = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&released);
        registry.spawn_withdrawal_drainer(move |name| {
            sink.lock().expect("the test's lock").push(name.to_string());
        });
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches at its relay's end");
        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the row is withdrawn at its grace's end",
        );
        let resume = || {
            let claim = registry.begin_registration("web");
            registry.resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                web.loopback_addr(),
                claim.generation(),
            )
        };
        resume().expect("the creator reinstates its withdrawn row");
        registry.advance_clock(RESUME_ATTACH_BOUND.saturating_sub(Duration::from_secs(10)));
        let_the_drainer_sweep();
        assert!(
            registry.row_by_name("web").is_some(),
            "the row stands inside its bound"
        );

        registry.advance_clock(Duration::from_secs(10));
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the row is withdrawn at its bound",
        );
        assert_eq!(
            registry.live_switch_addrs(),
            1,
            "the dormant creation keeps its switch address reserved"
        );
        assert!(
            released.lock().expect("the test's lock").is_empty(),
            "and its loopback address: nothing goes back to the answerer"
        );

        let again = resume().expect("the kept creation resumes again");
        assert_eq!(again.box_id(), web.box_id(), "under its own box id");
        let table = registry.table();
        table.mark_attributed(web.switch_addr().octets());
        registry.advance_clock(RESUME_ATTACH_BOUND);
        let_the_drainer_sweep();
        assert!(
            registry.row_by_name("web").is_some(),
            "a resumed row its box attached to is no longer bound"
        );
    }

    /// NET-138 (finding: a resume extends a detached row): a resume of a
    /// row that stands — detached, its grace running — leaves the row as it
    /// stands. It neither clears the grace nor arms the longer resume
    /// bound, so the row is withdrawn at its grace's end, inside
    /// [`NET_138_WITHDRAWAL_BOUND`] of its attachment's end; and a resume
    /// of a fresh, never-attached row arms nothing either.
    #[test]
    fn a_standing_resume_leaves_the_detached_rows_grace() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let resume = || {
            let claim = registry.begin_registration("web");
            registry.resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                web.loopback_addr(),
                claim.generation(),
            )
        };
        let fresh = resume().expect("a standing row resumes as it is");
        assert!(Arc::ptr_eq(&fresh, &web), "the standing row itself");
        registry.advance_clock(RESUME_ATTACH_BOUND * 2);
        let_the_drainer_sweep();
        assert!(
            registry.row_by_name("web").is_some(),
            "a standing row's resume arms no bound"
        );

        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches at its relay's end");
        registry.advance_clock(DETACH_GRACE.saturating_sub(Duration::from_secs(10)));
        let resumed = resume().expect("a detached row resumes as it stands");
        assert!(Arc::ptr_eq(&resumed, &web), "the standing row itself");
        assert!(web.is_detached(), "its grace still runs");
        registry.advance_clock(Duration::from_secs(10));
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the row is withdrawn at its grace's end, not held to the resume bound",
        );
    }

    /// NET-138: the resume an attach makes after the in-VM daemon found the
    /// row withdrawn. The resume before the attach found the detached row
    /// standing, near its grace's end, and the grace ended before the
    /// in-VM daemon read the row. The second resume reinstates the same
    /// creation: the same box id and addresses. The registry keeps that one
    /// creation, none superseded, so no older creation keeps addresses
    /// reserved.
    #[test]
    fn a_resume_after_the_row_ended_brings_back_the_same_creation() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box_with_task_slots(client_spec("web"), 1)
            .expect("the plan has addresses for the box and its task");
        let resume = || {
            let claim = registry.begin_registration("web");
            registry.resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                web.loopback_addr(),
                claim.generation(),
            )
        };
        // The clock moves only when the test moves it, so the two resumes
        // fall on either side of the grace's end however the test is run.
        registry.freeze_clock();
        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches at its relay's end");
        registry.advance_clock(DETACH_GRACE.saturating_sub(Duration::from_secs(1)));
        let standing = resume().expect("the resume before the attach");
        assert!(Arc::ptr_eq(&standing, &web), "answered as it stands");
        registry.advance_clock(Duration::from_secs(1));
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the grace ends before the in-VM daemon reads the row",
        );

        let back = resume().expect("the resume after the attach found the row withdrawn");
        assert_eq!(back.box_id(), web.box_id(), "the same box id");
        assert_eq!(back.switch_addr(), web.switch_addr());
        assert_eq!(back.loopback_addr(), web.loopback_addr());
        assert_eq!(back.task_addrs(), web.task_addrs());
        let creations = registry.creations();
        assert_eq!(
            creations.all().map(Creation::id).collect::<Vec<_>>(),
            [web.box_id()],
            "one creation, the box's own"
        );
        assert!(
            creations.superseded.is_empty(),
            "no older creation keeps addresses reserved"
        );
    }

    /// NET-138: a resume that arrives once a detached row's grace has run
    /// out, before the drainer's sweep withdrew it, does not answer with
    /// the row about to go: the row is withdrawn and reinstated, under the
    /// resume's bound.
    #[test]
    fn a_resume_racing_the_grace_end_reinstates_the_row() {
        // No drainer: the sweep has not run yet.
        let registry = BoxRegistry::new(SUBNET);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        // A relay carried the row and ended, as the drainer detaches it.
        registry.table().mark_attributed(web.switch_addr().octets());
        registry.detach(web.switch_addr().octets(), web.box_id(), web.generation());
        assert!(web.is_detached(), "the row detaches at its relay's end");
        registry.advance_clock(DETACH_GRACE);
        assert!(
            matches!(
                registry.resumable(
                    "web",
                    web.switch_addr(),
                    web.loopback_addr(),
                    Some(web.box_id())
                ),
                Ok(Resumable::Dormant { .. })
            ),
            "a row past its grace is no standing answer"
        );
        let claim = registry.begin_registration("web");
        let resumed = registry
            .resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                web.loopback_addr(),
                claim.generation(),
            )
            .expect("the creator reinstates its row");
        assert!(!Arc::ptr_eq(&resumed, &web), "a reinstated row");
        assert!(!resumed.is_detached(), "awaiting its box under the bound");
    }

    /// NET-138: a reinstated row's bound is its unit's — a task row its
    /// task run's relay carries keeps the reinstated box row standing past
    /// the resume bound, as it keeps a detached one past the grace.
    #[test]
    fn a_reinstated_unit_a_task_run_carries_is_not_withdrawn_at_the_bound() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box_with_task_slots(client_spec("web"), 1)
            .expect("the plan has addresses for the box and its task");
        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches at its relay's end");
        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the unit is withdrawn at its grace's end",
        );

        let claim = registry.begin_registration("web");
        let resumed = registry
            .resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                web.loopback_addr(),
                claim.generation(),
            )
            .expect("the creator reinstates its withdrawn row");
        let [task] = task_rows_of(&registry, &resumed)
            .try_into()
            .expect("its task row is reinstated with it");
        let table = registry.table();
        // A task row is carried without its box's own row being marked:
        // the carrier count on the box row stays zero.
        let mut relay = RelayCarry::default();
        table.carry(task.switch_addr().octets(), task.generation(), &mut relay);
        registry.advance_clock(RESUME_ATTACH_BOUND * 2);
        let_the_drainer_sweep();
        assert!(
            registry
                .row_by_name("web")
                .is_some_and(|row| Arc::ptr_eq(&row, &resumed)),
            "a unit a relay carries stands past the resume bound"
        );
    }

    /// A relay's end names the rows it marked by their own numbers, so a
    /// report filed late changes nothing for a row reinstated since under
    /// the same box id and carried by another relay: that row keeps its
    /// carrier, stands past the grace, and detaches at its own relay's end.
    #[test]
    fn a_late_report_leaves_a_reinstated_row_another_relay_carries() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let table = registry.table();
        let src = web.switch_addr().octets();
        let mut old_relay = RelayCarry::default();
        table.carry(src, web.generation(), &mut old_relay);
        // The row goes from under the old relay, which stays open.
        assert!(registry.withdraw(web.switch_addr()).is_some());

        let claim = registry.begin_registration("web");
        let resumed = registry
            .resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                web.loopback_addr(),
                claim.generation(),
            )
            .expect("the creator reinstates its withdrawn row");
        assert_eq!(resumed.box_id(), web.box_id(), "the same box");
        assert_ne!(resumed.generation(), web.generation(), "another row");
        let mut new_relay = RelayCarry::default();
        table.carry(src, resumed.generation(), &mut new_relay);

        // The old relay ends. It marked only the row that is gone.
        table.report_withdrawals(old_relay.into_report());
        let_the_drainer_sweep();
        assert!(
            !resumed.is_detached(),
            "the old relay's end does not detach a row it never marked"
        );
        registry.advance_clock(DETACH_GRACE * 2);
        let_the_drainer_sweep();
        assert!(
            registry
                .row_by_name("web")
                .is_some_and(|row| Arc::ptr_eq(&row, &resumed)),
            "the row its own relay carries stands past the grace"
        );

        table.report_withdrawals(new_relay.into_report());
        wait_until(
            || resumed.is_detached(),
            "the row detaches at the end of the relay that carries it",
        );
    }

    /// NET-138: a relay that carried a box's source before its row was
    /// withdrawn and reinstated — the box's shuttle stayed up while the row
    /// went — counts as a carrier of the reinstated row on its next frame,
    /// so the row is attributed and its bound cleared, and the relay's end
    /// detaches it rather than leaving it to the bound alone.
    #[test]
    fn a_relay_already_carrying_a_source_re_attributes_a_reinstated_row() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let table = registry.table();
        let src = web.switch_addr().octets();
        let mut relay = RelayCarry::default();
        table.carry(src, web.generation(), &mut relay);
        // The row goes from under the live relay.
        assert!(registry.withdraw(web.switch_addr()).is_some());

        let claim = registry.begin_registration("web");
        let resumed = registry
            .resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                web.loopback_addr(),
                claim.generation(),
            )
            .expect("the creator reinstates its withdrawn row");
        assert!(!Arc::ptr_eq(&resumed, &web), "a new row at the address");
        assert!(!resumed.was_attributed(), "not yet carried");

        table.carry(src, resumed.generation(), &mut relay);
        assert!(
            resumed.was_attributed(),
            "the relay's next frame attributes the reinstated row"
        );
        registry.advance_clock(RESUME_ATTACH_BOUND * 2);
        let_the_drainer_sweep();
        assert!(
            registry.row_by_name("web").is_some(),
            "a reinstated row a relay carries is past its bound"
        );
        table.report_withdrawals(relay.into_report());
        wait_until(
            || resumed.is_detached(),
            "the relay's end detaches the reinstated row",
        );
    }

    /// A frame decided for a row that was registered again at its address
    /// before the relay marks it marks nothing: the row there is another
    /// record. The frame decided for the row there marks it.
    #[test]
    fn carry_marks_only_the_row_the_frame_was_decided_for() {
        let registry = BoxRegistry::new(SUBNET);
        let at = Ipv4Addr::new(100, 64, 0, 9);
        let first = registry.register(BoxRegistration::new("web", at, Ipv4Addr::LOCALHOST));
        let again = registry.register(BoxRegistration::new("web", at, Ipv4Addr::LOCALHOST));
        assert!(!Arc::ptr_eq(&first, &again), "a new record at the address");
        let table = registry.table();
        let mut relay = RelayCarry::default();
        table.carry(at.octets(), first.generation(), &mut relay);
        assert!(
            !again.was_attributed(),
            "a frame decided for the first record does not mark the second"
        );
        table.carry(at.octets(), again.generation(), &mut relay);
        assert!(again.was_attributed(), "the frame decided for it marks it");
    }

    /// The task rows filed with `web`, as the gate resolves them by source.
    fn task_rows_of(registry: &BoxRegistry, web: &BoxRecord) -> Vec<Arc<BoxRecord>> {
        let table = registry.table();
        web.task_addrs()
            .iter()
            .filter_map(|addr| table.by_source(addr.octets()))
            .collect()
    }

    /// NET-138, NET-133: a task row carries its box's id and its box's
    /// egress — compiled with the task's own address as its lease — and
    /// nothing else: no ingress, no names, no dynamic grant, no credentialed
    /// lane. It publishes no name and is no box to look up by one.
    #[test]
    fn task_row_carries_box_egress_and_no_credentialed_lane() {
        let registry = BoxRegistry::new(SUBNET);
        let mut spec = client_spec("web");
        spec.ingress_ports = vec![8080];
        spec.egress = Some(EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            allow_dns_hosts: Some(vec!["example.com".to_string()]),
            ..EgressPolicy::default()
        });
        spec.credentialed_upstream = Some(boxes::CredentialedUpstream::default());
        spec.dynamic_ingress = Some(DynamicIngress::Allow);
        spec.dynamic_allowed_range = Some((9000, 9100));
        let web = registry
            .register_client_box_with_task_slots(spec, 2)
            .expect("the plan has addresses for the box and its tasks");
        assert!(
            web.declares_credentialed_upstream(),
            "the box keeps its lane"
        );

        let tasks = task_rows_of(&registry, &web);
        assert_eq!(tasks.len(), 2, "one row per task address");
        for task in &tasks {
            assert_eq!(task.task_row_of(), Some(web.switch_addr()));
            assert_eq!(task.box_id(), web.box_id(), "the box's own id");
            assert_eq!(task.egress_allow_list(), web.egress_allow_list());
            assert_eq!(task.allow_dns_hosts(), web.allow_dns_hosts());
            assert_eq!(
                task.egress(),
                &EgressRules::from_policy(
                    Some(&EgressPolicy {
                        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                        allow_dns_hosts: Some(vec!["example.com".to_string()]),
                        ..EgressPolicy::default()
                    }),
                    SUBNET.dns_server().octets(),
                    task.switch_addr().octets(),
                ),
                "the box's egress, leased to the task's own address"
            );
            assert!(!task.declares_credentialed_upstream(), "no lane");
            assert!(task.admitted_ports().is_empty(), "no ingress");
            assert!(task.declared_names().is_empty(), "no names");
            assert_eq!(task.dynamic_ingress(), DynamicIngress::Deny);
            assert_eq!(task.dynamic_range(), None);
            assert!(task.task_addrs().is_empty());
        }
        assert!(
            registry
                .row_by_name("web")
                .is_some_and(|row| Arc::ptr_eq(&row, &web)),
            "the box's name finds the box's row, never a task's"
        );
        assert_eq!(
            registry.zone_view().rows().count(),
            1,
            "a task row publishes no name"
        );
    }

    /// NET-138: a task run's relay ending detaches nothing while its box's
    /// own relay carries: the task row stands as long as its box's, for the
    /// next run.
    #[test]
    fn task_row_outlives_its_attachment_ending() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box_with_task_slots(client_spec("web"), 1)
            .expect("the plan has addresses for the box and its task");
        let [task] = task_rows_of(&registry, &web)
            .try_into()
            .expect("one task row");
        registry
            .table()
            .mark_attributed(web.switch_addr().octets())
            .expect("the box's relay carries its row");

        relay_carried_and_ended(&registry, &[&task]);
        let_the_drainer_sweep();
        registry.advance_clock(DETACH_GRACE * 2);
        let_the_drainer_sweep();
        assert!(!task.is_detached(), "a task run's end detaches nothing");
        assert!(!web.is_detached(), "nor its box, whose relay carries");
        let held = registry
            .table()
            .by_source(task.switch_addr().octets())
            .expect("the task row stands past any grace");
        assert!(Arc::ptr_eq(&held, &task));
        assert_eq!(registry.live_switch_addrs(), 2, "both addresses stay out");
    }

    /// NET-138: a box and its task rows are one liveness unit. A task run
    /// whose relay carries keeps its box's row standing past the grace after
    /// the box's own relay ends; once the task's relay ends too, the box row
    /// detaches and the unit is withdrawn after the grace.
    #[test]
    fn a_running_task_keeps_its_box_row_past_the_grace() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box_with_task_slots(client_spec("web"), 1)
            .expect("the plan has addresses for the box and its task");
        let [task] = task_rows_of(&registry, &web)
            .try_into()
            .expect("one task row");
        let table = registry.table();
        let task_carried = table
            .mark_attributed(task.switch_addr().octets())
            .expect("the task's relay carries its row");

        relay_carried_and_ended(&registry, &[&web]);
        let_the_drainer_sweep();
        assert!(
            !web.is_detached(),
            "a task run carrying keeps the box attached"
        );
        registry.advance_clock(DETACH_GRACE * 2);
        let_the_drainer_sweep();
        for row in [&web, &task] {
            let held = table
                .by_source(row.switch_addr().octets())
                .expect("the box and its task row stand past the grace");
            assert!(Arc::ptr_eq(&held, row));
        }

        table.report_withdrawals(vec![(
            task.switch_addr().octets(),
            task_carried,
            task.generation(),
        )]);
        wait_until(
            || web.is_detached(),
            "the box row detaches once no relay carries the unit",
        );
        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || {
                table.by_source(web.switch_addr().octets()).is_none()
                    && table.by_source(task.switch_addr().octets()).is_none()
            },
            "the unit is withdrawn once its grace passes",
        );
        assert_eq!(
            registry.live_switch_addrs(),
            2,
            "the dormant creation keeps both addresses reserved"
        );
    }

    fn register_carved_with_task_slots(
        registry: &BoxRegistry,
        name: &str,
    ) -> Result<Arc<BoxRecord>, AllocationError> {
        registry.register_client_box_at_with_task_slots(
            client_spec(name),
            CARVED_LOOPBACK,
            minimald_rpc::TASK_SLOTS_PER_BOX,
        )
    }

    /// NET-138: task slots are best-effort. A box registers with as many as
    /// the book can spare above [`TASK_SLOT_FLOOR`] — fewer than it asked
    /// for, down to none — and is never refused for want of them.
    #[test]
    fn a_box_registers_with_fewer_task_slots_when_the_book_is_short() {
        let registry = BoxRegistry::new(carved());
        // Leave the floor and three more: the box's own address and two
        // task slots.
        for index in 0..CARVED_RUN - TASK_SLOT_FLOOR - 3 {
            register_carved(&registry, &format!("box{index}"))
                .expect("the carved run holds an address for every box");
        }

        let web = register_carved_with_task_slots(&registry, "web")
            .expect("a box is registered on its own address");
        assert_eq!(web.task_addrs().len(), 2, "two of the four task slots");
        assert_eq!(task_rows_of(&registry, &web).len(), 2);

        let api = register_carved_with_task_slots(&registry, "api")
            .expect("a box with no task slot to spare still registers");
        assert!(api.task_addrs().is_empty(), "the book is at its floor");
        assert_eq!(
            registry.live_switch_addrs(),
            CARVED_RUN - TASK_SLOT_FLOOR + 1,
            "the floor gave only the new box's own address"
        );
    }

    /// NET-138: task slots never take the addresses new boxes need. Boxes
    /// that each ask for every task slot register until the run is drawn
    /// through, and the last [`TASK_SLOT_FLOOR`] of them register with none:
    /// the floor was held for their own addresses.
    #[test]
    fn task_slots_never_starve_a_new_box() {
        let registry = BoxRegistry::new(carved());
        let mut boxes = Vec::new();
        let refusal = loop {
            match register_carved_with_task_slots(&registry, &format!("box{}", boxes.len())) {
                Ok(row) => boxes.push(row),
                Err(error) => break error,
            }
        };
        assert!(
            matches!(refusal, AllocationError::SwitchExhausted(_)),
            "only an exhausted run refuses a box: {refusal:?}"
        );
        assert_eq!(
            registry.live_switch_addrs(),
            CARVED_RUN,
            "every address out"
        );
        let slotless = boxes
            .iter()
            .rev()
            .take_while(|row| row.task_addrs().is_empty())
            .count();
        assert!(
            slotless >= TASK_SLOT_FLOOR,
            "the floor kept {slotless} addresses for new boxes, short of {TASK_SLOT_FLOOR}"
        );
        assert!(
            boxes[0].task_addrs().len() == usize::from(minimald_rpc::TASK_SLOTS_PER_BOX),
            "a box registered while the book is roomy gets every task slot"
        );
    }

    /// NET-138: a task row is withdrawn with its box on every path that
    /// removes the box — its creator's withdrawal and the end of its grace
    /// (the resume bound and an uncommitted lease end through the same two).
    /// Its address goes back to the book with its box's when the creator
    /// withdraws, and stays reserved with its box's while the creation is
    /// dormant. A withdrawal naming a task address withdraws nothing: the
    /// row goes with its box, not alone.
    #[test]
    fn task_rows_withdrawn_with_their_box() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry
            .register_client_box_with_task_slots(client_spec("web"), 2)
            .expect("the plan has addresses for the box and its tasks");
        let tasks = task_rows_of(&registry, &web);
        assert_eq!(registry.live_switch_addrs(), 3);
        assert_eq!(
            registry.withdraw_client_box("web", tasks[0].switch_addr(), web.loopback_addr(), None),
            Ok(None),
            "a task address names no row its creator withdraws"
        );
        assert_eq!(task_rows_of(&registry, &web).len(), 2, "nothing withdrawn");

        registry
            .withdraw_client_box("web", web.switch_addr(), web.loopback_addr(), None)
            .expect("the creator withdraws its box");
        assert!(
            task_rows_of(&registry, &web).is_empty(),
            "with its task rows"
        );
        assert_eq!(registry.live_switch_addrs(), 0, "every address goes back");
        assert!(registry.table().is_empty());

        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box_with_task_slots(client_spec("web"), 2)
            .expect("the plan has addresses for the box and its tasks");
        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches at its relay's end");
        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || registry.table().is_empty(),
            "the box's row and its task rows go at its grace's end",
        );
        assert_eq!(
            registry.live_switch_addrs(),
            3,
            "the dormant creation keeps every address reserved"
        );
        assert_eq!(
            registry.withdraw_client_box("web", web.switch_addr(), web.loopback_addr(), None),
            Ok(None),
            "the creator's destroy ends the dormant creation"
        );
        assert_eq!(registry.live_switch_addrs(), 0, "every address goes back");
    }

    /// NET-138: a box's task rows persist with it — reloaded with its row,
    /// and restored with it when its creator resumes a row withdrawn after
    /// its grace — at the same addresses, under the box's id.
    #[test]
    fn task_rows_restored_with_a_resumed_box() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let web = persisted_registry(&dir)
            .register_client_box_with_task_slots(client_spec("web"), 2)
            .expect("the plan has addresses for the box and its tasks");

        let registry = persisted_registry(&dir);
        let reloaded = registry.row_by_name("web").expect("the row is reloaded");
        assert_eq!(reloaded.task_addrs(), web.task_addrs());
        let tasks = task_rows_of(&registry, &reloaded);
        assert_eq!(tasks.len(), 2, "its task rows are reloaded with it");
        assert!(tasks.iter().all(|task| task.box_id() == web.box_id()));
        assert_eq!(registry.live_switch_addrs(), 3);

        registry.spawn_withdrawal_drainer(|_| {});
        registry.advance_clock(RESUME_ATTACH_BOUND);
        wait_until(
            || registry.table().is_empty(),
            "the reloaded box goes at its bound, its task rows with it",
        );
        let claim = registry.begin_registration("web");
        let resumed = registry
            .resume_client_box(
                "web",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id()),
                web.loopback_addr(),
                claim.generation(),
            )
            .expect("the creator resumes its box");
        assert_eq!(resumed.task_addrs(), web.task_addrs());
        assert_eq!(
            task_rows_of(&registry, &resumed).len(),
            2,
            "its task rows are restored with it"
        );
        assert_eq!(registry.live_switch_addrs(), 3);
    }

    /// NET-138: a box whose creator withdrew it cannot be resumed — the
    /// creation ends with the creator's withdrawal, row or no row.
    #[test]
    fn a_withdrawn_box_cannot_be_resumed() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        registry
            .withdraw_client_box("web", web.switch_addr(), web.loopback_addr(), None)
            .expect("the creator withdraws its box");
        let claim = registry.begin_registration("web");
        assert_eq!(
            registry
                .resume_client_box(
                    "web",
                    web.switch_addr(),
                    web.loopback_addr(),
                    None,
                    web.loopback_addr(),
                    claim.generation(),
                )
                .map(|row| row.box_id()),
            Err(ResumeError::NoCreation {
                name: "web".to_string()
            })
        );
    }

    /// NET-138, design §7.1: a withdrawn row's switch address goes back to
    /// the hand-out book, but is handed again only once the shared reuse
    /// quarantine has passed — not a second before — and then to a new box
    /// with a new id.
    #[test]
    fn withdrawn_switch_address_rehanded_only_after_quarantine() {
        let registry = BoxRegistry::new(carved());
        let rows = fill_carved_run(&registry);
        let gone = &rows[7];
        destroy(&registry, gone);

        assert!(
            matches!(
                register_carved(&registry, "late"),
                Err(AllocationError::SwitchExhausted(_))
            ),
            "a returned address is not handed inside its quarantine"
        );
        registry.advance_clock(SWITCH_REUSE_QUARANTINE.saturating_sub(Duration::from_secs(1)));
        assert!(
            matches!(
                register_carved(&registry, "late"),
                Err(AllocationError::SwitchExhausted(_))
            ),
            "nor a second before the quarantine ends"
        );
        registry.advance_clock(Duration::from_secs(1));
        let again = register_carved(&registry, "late").expect("the quarantine has passed");
        assert_eq!(again.switch_addr(), gone.switch_addr());
        assert_ne!(
            again.box_id(),
            gone.box_id(),
            "a re-handed address is a new box"
        );
        assert_eq!(registry.live_switch_addrs(), CARVED_RUN);
    }

    /// The book hands never-drawn addresses first, then returned ones in
    /// return order: the address free longest goes first.
    #[test]
    fn hand_out_reuses_longest_free_first() {
        let registry = BoxRegistry::new(carved());
        let rows = fill_carved_run(&registry);
        let (first_back, second_back) = (&rows[40], &rows[3]);
        destroy(&registry, first_back);
        registry.advance_clock(Duration::from_secs(10));
        destroy(&registry, second_back);
        registry.advance_clock(SWITCH_REUSE_QUARANTINE);

        let next = register_carved(&registry, "next").expect("both quarantines have passed");
        assert_eq!(
            next.switch_addr(),
            first_back.switch_addr(),
            "the longest free goes first"
        );
        let after = register_carved(&registry, "after").expect("one more address is free");
        assert_eq!(after.switch_addr(), second_back.switch_addr());
    }

    /// A registration refused after its switch address was drawn — here a
    /// withdrawal under its name that landed while it waited — returns the
    /// address at once, unquarantined: no row was published, so no frame
    /// was ever attributed to it, and the refusal spends nothing.
    #[test]
    fn refused_registration_returns_its_switch_address() {
        let registry = BoxRegistry::new(SUBNET);
        let mut withdrawn = registry.table().subscribe_row_withdrawals();
        let old = registry
            .register_client_box(client_spec("old"))
            .expect("the plan has an address for the box");
        registry.table().mark_attributed(old.switch_addr().octets());
        destroy(&registry, &old);
        // The old box's revocation holds its loopback address, so the next
        // registration at it waits — past its early checks, before its draw.
        let hold = withdrawn.try_recv().expect("the subscriber is told");
        let claim = registry.begin_registration("web");
        let generation = claim.generation();
        let loopback = old.loopback_addr();
        let waiting = registry.clone();
        let registering = std::thread::spawn(move || {
            waiting.register_client_box_since(client_spec("web"), loopback, 0, generation, None)
        });
        std::thread::sleep(Duration::from_millis(200));
        // A withdrawal under the name lands while the registration waits,
        // then the revocation ends and the registration draws and is
        // refused in its turn.
        assert_eq!(
            registry.withdraw_client_box("web", Ipv4Addr::new(100, 64, 200, 1), loopback, None),
            Ok(None)
        );
        let live_before = registry.live_switch_addrs();
        drop(hold);
        assert_eq!(
            registering
                .join()
                .expect("the registering thread")
                .map(|row| row.name().to_string()),
            Err(AllocationError::WithdrawnWhileAllocating)
        );
        drop(claim);
        assert_eq!(
            registry.live_switch_addrs(),
            live_before,
            "the refusal holds no address"
        );
        let next_never_drawn = Ipv4Addr::from(u32::from(old.switch_addr()) + 1);
        assert_eq!(
            registry.returned_switch_addrs(),
            vec![(old.switch_addr(), false), (next_never_drawn, true)],
            "the refused registration's draw came back at once, unquarantined, behind the \
             attributed old row's quarantined one"
        );
    }

    /// A row withdrawn before any frame of its box crossed the gate keyed
    /// no state by its switch address, so the address comes back with no
    /// quarantine and is handed at once; an attributed row's is not.
    #[test]
    fn unattached_withdrawal_skips_quarantine() {
        let registry = BoxRegistry::new(carved());
        let attributed = register_carved(&registry, "attributed").expect("the run is empty");
        registry
            .table()
            .mark_attributed(attributed.switch_addr().octets());
        // A row no relay ever carried a frame for.
        let never = register_carved(&registry, "never").expect("the run has room");
        for index in 2..CARVED_RUN {
            register_carved(&registry, &format!("box{index}")).expect("the run has room");
        }
        assert!(matches!(
            register_carved(&registry, "late"),
            Err(AllocationError::SwitchExhausted(_))
        ));
        destroy(&registry, &attributed);
        destroy(&registry, &never);

        let quiet = register_carved(&registry, "quiet")
            .expect("nothing was attributed to the row, so its address is free at once");
        assert_eq!(quiet.switch_addr(), never.switch_addr());
        // The creator's withdrawal of a row never attributed skips the
        // quarantine too.
        assert_eq!(
            registry.withdraw_client_box(
                "quiet",
                quiet.switch_addr(),
                quiet.loopback_addr(),
                Some(quiet.box_id())
            ),
            Ok(Some(Arc::clone(&quiet)))
        );
        let again = register_carved(&registry, "again").expect("free at once again");
        assert_eq!(again.switch_addr(), never.switch_addr());
        assert!(
            matches!(
                register_carved(&registry, "late"),
                Err(AllocationError::SwitchExhausted(_))
            ),
            "the attributed row's address is still in its quarantine"
        );
    }

    /// An exhausted hand-out run names where it stands: the live and
    /// quarantined counts, the capacity, and when the next address frees.
    #[test]
    fn switch_exhaustion_names_live_and_quarantined() {
        let registry = BoxRegistry::new(carved());
        let rows = fill_carved_run(&registry);
        destroy(&registry, &rows[0]);
        registry.advance_clock(Duration::from_secs(100));
        let error = register_carved(&registry, "late").expect_err("the run is exhausted");
        let AllocationError::SwitchExhausted(counts) = &error else {
            panic!("the refusal is the run's exhaustion, got: {error}");
        };
        assert_eq!(
            (counts.live, counts.quarantined, counts.capacity),
            (CARVED_RUN - 1, 1, CARVED_RUN as u64)
        );
        // The real clock moves under the test's skew, so the wait is a
        // hair under the 200 s left.
        let wait = counts.next_free_in.expect("one address is quarantined");
        assert!(
            Duration::from_secs(199) < wait && wait <= Duration::from_secs(200),
            "the next address frees when its quarantine ends, got {wait:?}"
        );
        let said = error.to_string();
        assert!(
            said.contains(
                "124 of 125 box addresses are in use and 1 was released but cannot be reused yet \
                 (an address rests 300 s after its release); the next one frees in 200 s"
            ),
            "the refusal names the counts, got: {said}"
        );
        assert_eq!(
            registry.live_switch_addrs(),
            CARVED_RUN - 1,
            "the refusal holds nothing"
        );
    }

    /// The exhaustion's sentence names the resting rule only when an address
    /// is resting, and counts the resting addresses in the right number.
    #[test]
    fn switch_exhaustion_words_follow_the_quarantined_count() {
        let registry = BoxRegistry::new(carved());
        let _rows = fill_carved_run(&registry);
        let error = register_carved(&registry, "late").expect_err("the run is exhausted");
        assert!(
            matches!(&error, AllocationError::SwitchExhausted(counts) if counts.quarantined == 0),
            "nothing was returned, got: {error}"
        );
        let said = error.to_string();
        assert!(
            said.ends_with("125 of 125 box addresses are in use"),
            "a run with every address live says only that, got: {said}"
        );

        let two = HandOutCounts {
            live: 123,
            quarantined: 2,
            capacity: 125,
            next_free_in: None,
        };
        assert_eq!(
            two.to_string(),
            "123 of 125 box addresses are in use and 2 were released but cannot be reused yet \
             (an address rests 300 s after its release)"
        );
    }

    /// The box id is the epoch a withdrawal is held to: once a newer box
    /// was handed the same name and both addresses, a stale creator naming
    /// the old id removes nothing; the new row's own creator, or a client
    /// predating the field, still withdraws it.
    #[test]
    fn stale_withdrawal_with_old_box_id_leaves_new_row() {
        let registry = BoxRegistry::new(carved());
        let mut rows = fill_carved_run(&registry);
        let filler = rows.pop().expect("the run is full");
        destroy(&registry, &filler);
        registry.advance_clock(SWITCH_REUSE_QUARANTINE);
        let old = register_carved(&registry, "web").expect("the address is free again");
        // The old box is destroyed; a duplicate of its creator's
        // withdrawal arrives late.
        destroy(&registry, &old);
        let new = register_carved(&registry, "web").expect("never attributed, so free at once");
        assert_eq!(
            (new.switch_addr(), new.loopback_addr()),
            (old.switch_addr(), old.loopback_addr())
        );

        assert_eq!(
            registry.withdraw_client_box(
                "web",
                old.switch_addr(),
                old.loopback_addr(),
                Some(old.box_id())
            ),
            Err(WithdrawError::NotTheBoxId {
                switch_addr: old.switch_addr(),
                held_box_id: new.box_id(),
                asked_box_id: old.box_id(),
            })
        );
        assert_eq!(
            registry.row_by_name("web").map(|row| row.box_id()),
            Some(new.box_id()),
            "the stale withdrawal left the newer row"
        );
        assert_eq!(
            registry.withdraw_client_box("web", new.switch_addr(), new.loopback_addr(), None),
            Ok(Some(Arc::clone(&new))),
            "a client predating the field keeps the pair proof alone"
        );
    }

    /// #1116: a session renamed since its registration withdraws under its
    /// new name, while the host keeps the row and its creation under the
    /// name it was registered by. The row's own id and pair prove the
    /// creator: the row and its creation end, the withdrawal names the old
    /// name, and the old name takes a new box. Without the id, or with
    /// another box's, the new name is still refused.
    #[test]
    fn renamed_creator_withdraws_its_row_by_box_id() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let api = registry
            .register_client_box(client_spec("api"))
            .expect("the plan has an address for the box");
        let refused: Result<Option<Arc<BoxRecord>>, WithdrawError> =
            Err(WithdrawError::NotTheCreatorsRow {
                switch_addr: web.switch_addr(),
                held_name: "web".to_string(),
                asked_name: "front".to_string(),
            });

        assert_eq!(
            registry.withdraw_client_box("front", web.switch_addr(), web.loopback_addr(), None),
            refused,
            "without the id the name must be the row's"
        );
        assert_eq!(
            registry.withdraw_client_box(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                Some(api.box_id())
            ),
            refused,
            "another box's id proves nothing of this row"
        );
        assert!(
            registry.row_by_name("web").is_some(),
            "the refusals removed nothing"
        );

        assert_eq!(
            registry.withdraw_client_box_held(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id())
            ),
            Ok((Some(Arc::clone(&web)), "web".to_string())),
            "the row's own id proves the renamed creator"
        );
        assert!(
            registry.row_by_name("web").is_none(),
            "the row is withdrawn"
        );
        assert!(
            registry.release_withdrawn_unless_owned("web", || {}),
            "the creation ended with the row, so nothing owns the old name"
        );
        registry
            .register_client_box(client_spec("web"))
            .expect("the old name takes a new box");
        assert!(
            registry.row_by_name("api").is_some(),
            "the other box's row stands"
        );
    }

    /// #1116 for a stopped box: the drainer withdrew the row and the
    /// creation stays dormant under the name it was registered by. Its
    /// renamed creator's destroy, by the box id, ends the creation and
    /// names the old name; the same destroy without the id keys the new
    /// name, finds no creation and ends nothing.
    #[test]
    fn renamed_creator_ends_its_dormant_creation_by_box_id() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches");
        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the row is withdrawn",
        );

        assert_eq!(
            registry.withdraw_client_box_held(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                None
            ),
            Ok((None, "front".to_string())),
            "without the id the new name keys no creation"
        );
        assert!(
            !registry.release_withdrawn_unless_owned("web", || {}),
            "the dormant creation still owns the old name"
        );
        assert_eq!(
            registry.withdraw_client_box_held(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                Some(web.box_id())
            ),
            Ok((None, "web".to_string())),
            "the id finds the creation under its old name"
        );
        assert!(
            registry.release_withdrawn_unless_owned("web", || {}),
            "the creation ended, so nothing owns the old name"
        );
    }

    /// #1116: a rename re-keys the host side. The renamed creator's
    /// request, by the row's own id and pair, moves the row and its
    /// creation to the new name: the zone answers the box's address under
    /// the new name and nothing under the old, a lookup by the new name
    /// finds the same row (its id and pair untouched), the persisted
    /// registry names the new name, and the box is withdrawn later under
    /// the new name with no id at all. Another box's id, another pair, and
    /// a name another box's row holds (in any folded spelling) are refused
    /// and move nothing.
    #[test]
    fn a_rename_re_keys_the_row_and_its_creation_by_box_id() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let registry = persisted_registry(&dir);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let api = registry
            .register_client_box(client_spec("api"))
            .expect("the plan has an address for the box");
        let answer = |name: &str| {
            registry
                .zone_view()
                .rows()
                .find(|(held, _)| *held == zone_name(name))
                .map(|(_, row)| row.address)
        };
        let before = answer("web").expect("the box's name answers");

        assert_eq!(
            registry.rename_client_box(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                api.box_id()
            ),
            Err(RenameError::NotTheBoxId {
                switch_addr: web.switch_addr(),
                held_box_id: web.box_id(),
                asked_box_id: api.box_id(),
            }),
            "another box's id proves nothing of this row"
        );
        assert!(
            matches!(
                registry.rename_client_box(
                    "front",
                    web.switch_addr(),
                    api.loopback_addr(),
                    web.box_id()
                ),
                Err(RenameError::NotTheHandedPair { .. })
            ),
            "another pair proves nothing of this row"
        );
        assert_eq!(
            registry.rename_client_box("API", web.switch_addr(), web.loopback_addr(), web.box_id()),
            Err(RenameError::NameHeld {
                name: "API".to_string(),
                holder: "api".to_string(),
            }),
            "a name another box's row holds is refused"
        );
        assert_eq!(answer("web"), Some(before), "the refusals moved nothing");
        assert_eq!(answer("front"), None);

        assert_eq!(
            registry.rename_client_box(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                web.box_id()
            ),
            Ok(Some("web".to_string())),
            "the row's own id and pair move it; the answer names the old name"
        );
        assert_eq!(
            answer("front"),
            Some(before),
            "the new name answers the box"
        );
        assert_eq!(answer("web"), None, "the old name answers nothing");
        let row = registry
            .row_by_name("front")
            .expect("the row is found by its new name");
        assert!(Arc::ptr_eq(&row, &web), "the same row, re-keyed in place");
        assert_eq!(&*web.name(), "front");
        assert!(registry.row_by_name("web").is_none());
        let persisted: Vec<_> = persisted_box_names(dir.path())
            .into_iter()
            .filter_map(|persisted| persisted.name)
            .collect();
        assert!(
            persisted.contains(&"front".to_string()) && !persisted.contains(&"web".to_string()),
            "the persisted registry names the new name: {persisted:?}"
        );
        assert!(
            registry.release_withdrawn_unless_owned("web", || {}),
            "nothing owns the old name any more"
        );
        assert_eq!(
            registry.rename_client_box(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                web.box_id()
            ),
            Ok(Some("front".to_string())),
            "a repeated rename is answered and moves nothing"
        );

        assert_eq!(
            registry.withdraw_client_box_held(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                None
            ),
            Ok((Some(Arc::clone(&web)), "front".to_string())),
            "the row is the new name's: no id is needed to withdraw it"
        );
        assert!(
            registry.release_withdrawn_unless_owned("front", || {}),
            "the creation ended with the row"
        );
        registry
            .register_client_box(client_spec("web"))
            .expect("the old name takes a new box");
        assert!(
            registry.row_by_name("api").is_some(),
            "the other box stands"
        );
    }

    /// #1116 for a stopped box: the drainer withdrew the row and the
    /// creation stays dormant under the name it was registered by. The
    /// renamed creator's request moves the creation by its id: the
    /// address-only row the answerer keeps claimed travels under the new
    /// name, the old name is free, the new one is owned, and a resume by
    /// the new name finds the box.
    #[test]
    fn a_rename_re_keys_a_dormant_creation_by_box_id() {
        let registry = BoxRegistry::new(SUBNET);
        registry.spawn_withdrawal_drainer(|_| {});
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches");
        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the row is withdrawn",
        );

        assert!(
            registry
                .rename_client_box(
                    "front",
                    web.switch_addr(),
                    web.loopback_addr(),
                    crate::bep_attach::mint_box_id()
                )
                .is_ok_and(|held| held.is_none()),
            "an id the host holds nothing for moves nothing"
        );
        assert_eq!(
            registry.rename_client_box(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                web.box_id()
            ),
            Ok(Some("web".to_string())),
            "the id finds the dormant creation under its old name"
        );
        assert_eq!(
            registry.dormant_creation_rows(),
            vec![(zone_name("front"), web.loopback_addr())],
            "the dormant creation's claimed address travels under the new name"
        );
        assert!(
            registry.release_withdrawn_unless_owned("web", || {}),
            "nothing owns the old name any more"
        );
        assert!(
            !registry.release_withdrawn_unless_owned("front", || {}),
            "the dormant creation owns the new name"
        );
        assert!(
            registry
                .resumable(
                    "front",
                    web.switch_addr(),
                    web.loopback_addr(),
                    Some(web.box_id())
                )
                .is_ok(),
            "the box resumes under its new name"
        );
    }

    /// NET-133, NET-138, design §7.1: the drainer's withdrawal of a client
    /// box — a box whose shuttle closed, once its detach grace passed —
    /// leaves its published address with the answerer: the dormant
    /// creation keeps it reserved for its resume, and only its creator's
    /// destroy hands it back.
    #[test]
    fn drainer_withdrawal_keeps_a_dormant_creations_answerer_address() {
        let registry = BoxRegistry::new(SUBNET);
        let (released, releases) = std::sync::mpsc::channel();
        registry.spawn_withdrawal_drainer(move |name| {
            let _ = released.send(name.to_string());
        });
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");

        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches");
        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the row is withdrawn",
        );
        assert!(
            releases.recv_timeout(Duration::from_millis(200)).is_err(),
            "the dormant creation owns the address, so it is not released"
        );
        assert!(
            !registry.release_withdrawn_unless_owned("web", || {}),
            "nor by any withdrawal's release while the creation is kept"
        );
        assert_eq!(
            registry.withdraw_client_box("web", web.switch_addr(), web.loopback_addr(), None),
            Ok(None)
        );
        assert!(
            registry.release_withdrawn_unless_owned("web", || {}),
            "the destroy's release hands it back"
        );
    }

    /// The loopback cursor never wraps (#1790): at `u32::MAX` it stops,
    /// so a run that spans the whole space hands nothing past its end
    /// rather than handing its first address again.
    #[test]
    fn take_next_never_wraps_its_cursor() {
        let cursor = AtomicU32::new(u32::MAX - 1);
        assert_eq!(
            take_next(&cursor, 0, u32::MAX),
            Some(Ipv4Addr::from(u32::MAX - 1))
        );
        assert_eq!(take_next(&cursor, 0, u32::MAX), None, "the cursor's end");
        assert_eq!(
            take_next(&cursor, 0, u32::MAX),
            None,
            "a cursor at its end stays there, never wrapping back to 0.0.0.0"
        );
        assert_eq!(cursor.load(Ordering::Relaxed), u32::MAX);
    }

    /// Activate-and-destroy cycles past the run's size never exhaust it: a
    /// destroyed box's switch address comes back and, once its quarantine
    /// has passed, is handed again — the leak the count-up cursor had.
    #[test]
    fn hundreds_of_activate_destroy_cycles_never_exhaust() {
        let registry = BoxRegistry::new(carved());
        for cycle in 0..CARVED_RUN * 3 {
            let row = register_carved(&registry, &format!("cycle{cycle}"))
                .unwrap_or_else(|error| panic!("cycle {cycle} found the run exhausted: {error}"));
            registry.table().mark_attributed(row.switch_addr().octets());
            destroy(&registry, &row);
            registry.advance_clock(SWITCH_REUSE_QUARANTINE);
        }
        assert_eq!(
            registry.live_switch_addrs(),
            0,
            "every destroyed box's address came back"
        );
    }

    /// An autogen name's retry — register, withdraw the unused row, re-mint
    /// and register again — leaves the live count where one activation
    /// leaves it, and the abandoned row's address free at once.
    #[test]
    fn autogen_retry_leaves_live_counts_unchanged() {
        let registry = BoxRegistry::new(SUBNET);
        let first = registry
            .register_client_box(client_spec("proj-ab12"))
            .expect("the plan has an address for the box");
        assert_eq!(registry.live_switch_addrs(), 1);
        assert!(
            registry
                .withdraw_client_box(
                    "proj-ab12",
                    first.switch_addr(),
                    first.loopback_addr(),
                    Some(first.box_id())
                )
                .expect("the creator's pair and id")
                .is_some()
        );
        registry
            .register_client_box(client_spec("proj-cd34"))
            .expect("the plan has an address for the retry");
        assert_eq!(
            registry.live_switch_addrs(),
            1,
            "the retry holds one address, not two"
        );
        assert_eq!(
            registry.returned_switch_addrs(),
            vec![(first.switch_addr(), true)],
            "the abandoned row's address is free to hand at once"
        );
    }

    /// With nothing subscribed to withdrawals, nothing would ever release a
    /// hold, so a withdrawal takes none.
    #[test]
    fn a_withdrawal_with_no_subscriber_holds_nothing() {
        let registry = BoxRegistry::new(SUBNET);
        let row = registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::from(SUBNET.first_ptask() + 1),
            Ipv4Addr::LOCALHOST,
        ));
        assert!(registry.withdraw(row.switch_addr()).is_some());
        assert!(
            !registry
                .table()
                .revocation_pending(row.switch_addr().octets())
        );
    }

    /// BEP-070: ids are never reused. A box registered, withdrawn, and
    /// registered again under the same name is a new creation with a new
    /// id — through the client-driven door, which spends fresh addresses,
    /// and through the explicit one on the very addresses the first box
    /// held — so a revocation scoped to the first id never names the
    /// second box.
    #[test]
    fn re_registration_never_reuses_an_id() {
        let attachments = crate::bep_attach::Attachments::new();
        let registry = BoxRegistry::new(SUBNET).feeding_proxy_attachments(attachments.clone());
        let spec = || ClientBoxSpec {
            name: "web".to_string(),
            ingress_ports: vec![8080],
            egress: None,
            credentialed_upstream: None,
            dynamic_ingress: None,
            dynamic_allowed_range: None,
        };
        let first = registry
            .register_client_box(spec())
            .expect("the plan has an address for the first box");
        assert!(
            registry
                .withdraw_client_box("web", first.switch_addr(), first.loopback_addr(), None)
                .expect("the withdrawing client is the row's creator")
                .is_some(),
            "the first box's row was published"
        );

        // The client-driven re-registration under the same name: a new id.
        let second = registry
            .register_client_box(spec())
            .expect("the plan has an address for the second box");
        assert_ne!(
            second.box_id(),
            first.box_id(),
            "a re-registration under the same name is a new box with a new id"
        );

        // The explicit door on the first box's own name and addresses: a
        // new id again, neither of the two before it.
        let third = registry.register(
            BoxRegistration::new("web", first.switch_addr(), first.loopback_addr())
                .with_admitted_ports([8080]),
        );
        assert_eq!(
            (third.switch_addr(), third.loopback_addr()),
            (first.switch_addr(), first.loopback_addr()),
            "the third box sits on the first box's addresses"
        );
        assert!(
            third.box_id() != first.box_id() && third.box_id() != second.box_id(),
            "a box on the same name and addresses is a new box with a new id"
        );
        assert!(
            !attachments.holds_id(first.box_id())
                && attachments.holds_id(second.box_id())
                && attachments.holds_id(third.box_id()),
            "the live attachments carry the new ids; the withdrawn id is never handed out again"
        );
    }

    /// NET-138's trust boundary: the guest never sources a row. The table the
    /// gate holds is read-only by construction — `BoxTable`'s only operations
    /// are lookups — and what that means behaviourally is that no amount of
    /// guest traffic changes it: frames driven through a live gate, hostile
    /// ones included, leave the published rows exactly as they were.
    #[tokio::test]
    async fn host_table_never_sourced_from_guest() {
        // One published box, declared as a real one is (TCP to a LAN, nothing
        // else), and the guest node beside it — the shape run.rs boots with.
        let registry = BoxRegistry::new(SUBNET);
        let lease = [100, 64, 0, 9];
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(lease), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![IpProto::Tcp]),
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        registry.register_node_namespace(7654);
        let mut harness = gate_over(registry).await;

        let before: Vec<_> = harness
            .table
            .rows()
            .iter()
            .map(|row| row_identity(row))
            .collect();

        // Guest-side traffic, hostile included: a frame the published box did
        // not declare, a frame from an address no namespace holds but the plan
        // could lease, a frame carrying the node namespace's own address, and
        // an ARP announcing a foreign address. The gate decides each against
        // the table — the undeclared frame by its row's own rules, the
        // made-up lease by the unregistered drop (NET-085), the node's by
        // its row, and the foreign ARP by rule 0 — and the marker after them
        // proves the whole lot was decided before the comparison.
        let undeclared = ipv4_frame(lease, 6, [203, 0, 113, 7], 443);
        let unknown = ipv4_frame([100, 64, 0, 99], 6, [10, 1, 2, 3], 80);
        // The node's frame is one the in-force baseline set admits: its
        // own lookup, through the resolver carve-out.
        let node_frame = ipv4_frame(
            SUBNET.daemon_ip().octets(),
            17,
            SUBNET.dns_server().octets(),
            53,
        );
        let foreign_arp = arp_frame([203, 0, 113, 7]);
        let marker = ipv4_frame(lease, 6, [10, 1, 2, 3], 80);
        for frame in [&undeclared, &unknown, &node_frame, &foreign_arp] {
            send_frame(&mut harness.guest, frame).await;
        }
        send_frame(&mut harness.guest, &marker).await;
        // What the gate admitted, in order: the node namespace's frame, then
        // the published box's marker. The undeclared frame, the foreign ARP,
        // and the made-up lease — the in-plan address no row holds — are
        // simply absent.
        assert_eq!(
            expect_frame(&mut harness.switch).await,
            node_frame,
            "the node namespace's frame is decided by the node-plane baseline set"
        );
        assert_eq!(
            expect_frame(&mut harness.switch).await,
            marker,
            "the marker arrives: everything before it was decided"
        );
        expect_silence(&mut harness.switch).await;

        let after: Vec<_> = harness
            .table
            .rows()
            .iter()
            .map(|row| row_identity(row))
            .collect();
        assert_eq!(
            before, after,
            "no guest frame published, replaced, or withdrew a row: the gate reads \
             the table, it is never sourced from the guest"
        );
        assert!(
            harness.table.by_source(lease).is_some(),
            "the published box's row survived the guest's traffic"
        );
        assert!(
            harness.table.by_source([100, 64, 0, 99]).is_none(),
            "the guest's made-up address published no row — the drop that \
             refused its frame published nothing either"
        );
    }

    /// The zone view the host answerer answers from (NET-138): every
    /// published row's name under the zone apex, the host-answerable
    /// address a lookup may be told (NET-127), and the row's liveness
    /// (NET-128) — a row live from its registration, held NODATA once it
    /// is marked stopped, and gone with its withdrawal, never NXDOMAIN for
    /// a namespace that exists.
    #[test]
    fn the_zone_view_exposes_every_row_s_name_address_and_liveness() {
        let registry = BoxRegistry::new(SUBNET);
        assert!(
            registry.zone_view().is_empty(),
            "a fresh table's zone view holds nothing"
        );

        // One published box at its own address from the reserved local
        // range, one whose declared loopback address is not one the host
        // may be told — its switch lease, inside the guest's fabric — and
        // the node's own namespace at the shared loopback.
        let web = registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::new(100, 64, 0, 9),
            Ipv4Addr::new(127, 0, 64, 9),
        ));
        registry.register(BoxRegistration::new(
            "lease-only",
            Ipv4Addr::new(100, 64, 0, 10),
            Ipv4Addr::new(100, 64, 0, 10),
        ));
        registry.register_node_namespace(7654);

        let view = registry.zone_view();
        let rows: Vec<(String, Option<Ipv4Addr>, bool)> = view
            .rows()
            .map(|(name, row)| (name.to_string(), row.address, row.live))
            .collect();
        assert_eq!(
            rows,
            [
                ("lease-only.min.internal".to_string(), None, true),
                (
                    "minimald.min.internal".to_string(),
                    Some(Ipv4Addr::LOCALHOST),
                    true
                ),
                (
                    "web.min.internal".to_string(),
                    Some(web.loopback_addr()),
                    true
                ),
            ],
            "every published row is held under its name, its host-answerable \
             address, and its liveness, in name order"
        );

        // The decision over the view answers the same shapes the native
        // daemon's registry does: an A lookup for the published address,
        // NODATA for the name held at an address the host may not be told,
        // NXDOMAIN for a name no row holds.
        let a = boxes::core::zone_answer::Lookup {
            name: "web.min.internal".to_string(),
            record: boxes::core::zone_answer::RecordType::A,
            origin: boxes::core::zone_answer::Origin::OnMachine,
        };
        assert_eq!(
            boxes::core::zone_answer::decide(&a, &view),
            boxes::core::zone_answer::Verdict::Address(web.loopback_addr()),
            "a held live name answers A with its published address"
        );
        let lease_only = boxes::core::zone_answer::Lookup {
            name: "lease-only.min.internal".to_string(),
            record: boxes::core::zone_answer::RecordType::A,
            origin: boxes::core::zone_answer::Origin::OnMachine,
        };
        assert_eq!(
            boxes::core::zone_answer::decide(&lease_only, &view),
            boxes::core::zone_answer::Verdict::Nodata,
            "a name held only at an address the host may not be told is NODATA"
        );

        // A stopped namespace keeps its name held and answers NODATA, never
        // NXDOMAIN (NET-128), and its re-registration clears the mark: the
        // newest declaration is a namespace that is running.
        assert!(registry.mark_stopped(web.switch_addr()));
        let view = registry.zone_view();
        assert_eq!(
            view.rows()
                .find(|(name, _)| *name == "web.min.internal")
                .map(|(_, row)| *row),
            Some(zone_answer::ZoneRow {
                address: Some(web.loopback_addr()),
                live: false,
            }),
            "a stopped namespace keeps its name held, live: false"
        );
        assert_eq!(
            boxes::core::zone_answer::decide(&a, &view),
            boxes::core::zone_answer::Verdict::Nodata,
            "a stopped namespace answers NODATA, held"
        );
        registry.register(BoxRegistration::new(
            "web",
            web.switch_addr(),
            web.loopback_addr(),
        ));
        assert_eq!(
            boxes::core::zone_answer::decide(&a, &registry.zone_view()),
            boxes::core::zone_answer::Verdict::Address(web.loopback_addr()),
            "a re-registration is a namespace that is running again"
        );

        // And a withdrawn namespace's name is gone with its row — held by
        // no name, so NXDOMAIN, never a stopped name held forever.
        assert!(registry.withdraw(web.switch_addr()).is_some());
        assert_eq!(
            boxes::core::zone_answer::decide(&a, &registry.zone_view()),
            boxes::core::zone_answer::Verdict::Nxdomain,
            "a withdrawn namespace's name is held by nothing"
        );
    }

    /// The `host_ip` interim: a box that shares the node's own row
    /// publishes no row of its own, so its name is held with no row
    /// behind it — NODATA, never NXDOMAIN for a box that exists — and the
    /// release ends the interim with the session that bought it.
    #[test]
    fn the_zone_view_holds_a_host_ip_box_name_with_no_row_behind_it() {
        let registry = BoxRegistry::new(SUBNET);
        let a = boxes::core::zone_answer::Lookup {
            name: "web.min.internal".to_string(),
            record: boxes::core::zone_answer::RecordType::A,
            origin: boxes::core::zone_answer::Origin::OnMachine,
        };
        assert_eq!(
            boxes::core::zone_answer::decide(&a, &registry.zone_view()),
            boxes::core::zone_answer::Verdict::Nxdomain,
            "a name nothing holds is NXDOMAIN, the pre-box state"
        );

        // The hold: NODATA, idempotent whatever the case it was asked in.
        assert!(registry.hold_box_name("web", None));
        assert!(!registry.hold_box_name("WEB", None));
        let view = registry.zone_view();
        assert_eq!(
            view.rows()
                .find(|(name, _)| *name == "web.min.internal")
                .map(|(_, row)| *row),
            Some(zone_answer::ZoneRow {
                address: None,
                live: true,
            }),
            "a held name is held with no address and live"
        );
        assert_eq!(
            boxes::core::zone_answer::decide(&a, &view),
            boxes::core::zone_answer::Verdict::Nodata,
            "a held name answers NODATA: the box exists, no address to tell"
        );

        // The release: back to the pre-box state; a repeat is the goal
        // state already holding.
        assert!(registry.release_held_name("web", None));
        assert!(!registry.release_held_name("web", None));
        assert_eq!(
            boxes::core::zone_answer::decide(&a, &registry.zone_view()),
            boxes::core::zone_answer::Verdict::Nxdomain,
            "a released name answers nothing again"
        );

        // A row's name is the row's: the hold does not shadow the address
        // the row answers with, and releasing it leaves the row standing.
        let web = registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::new(100, 64, 0, 9),
            Ipv4Addr::new(127, 0, 64, 9),
        ));
        assert!(registry.hold_box_name("web", None));
        assert_eq!(
            boxes::core::zone_answer::decide(&a, &registry.zone_view()),
            boxes::core::zone_answer::Verdict::Address(web.loopback_addr()),
            "a name a row publishes answers the row's address, hold or no hold"
        );
        assert!(registry.release_held_name("web", None));
        assert_eq!(
            boxes::core::zone_answer::decide(&a, &registry.zone_view()),
            boxes::core::zone_answer::Verdict::Address(web.loopback_addr()),
            "the row keeps answering its address once the hold is gone"
        );
    }

    /// A release that names its session frees only that session's hold: a
    /// newer session that took the name keeps its own, and a hold a rename
    /// moved to another name is freed by the session it belongs to.
    #[test]
    fn a_session_release_frees_only_that_sessions_holds() {
        let registry = BoxRegistry::new(SUBNET);
        let held = |registry: &BoxRegistry, name: &str| {
            registry
                .zone_view()
                .rows()
                .any(|(held, _)| held == zone_name(name))
        };
        let old = boxes::SessionId::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        let new = boxes::SessionId::parse_str("00000000-0000-4000-8000-000000000002").unwrap();

        // A newer session took the name: the old session's release leaves it.
        assert!(registry.hold_box_name("web", Some(old)));
        assert!(!registry.hold_box_name("web", Some(new)));
        assert!(!registry.release_held_name("web", Some(old)));
        assert!(held(&registry, "web"), "the newer session's hold stays");
        assert!(registry.release_held_name("web", Some(new)));
        assert!(!held(&registry, "web"));

        // A rename moved the hold: the session's release frees it there.
        assert!(registry.hold_box_name("api", Some(old)));
        assert!(registry.release_held_name("web", Some(old)));
        assert!(
            !held(&registry, "api"),
            "the moved hold went with its session"
        );

        // A hold no session owns goes with its name.
        assert!(registry.hold_box_name("db", None));
        assert!(registry.release_held_name("db", Some(new)));
        assert!(!held(&registry, "db"));
    }

    /// NET-133's trust boundary, on the proxy's attachments: the guest never
    /// sources one. The registry is the attachment table's one writer, and
    /// what that means behaviourally is that no amount of guest traffic
    /// changes what the proxy holds: frames driven through a live gate,
    /// hostile ones included, leave the attachments exactly as the
    /// registrations issued them — the same traffic, frame for frame, that
    /// `host_table_never_sourced_from_guest` proves leaves the rows alone.
    #[tokio::test]
    async fn proxy_attachment_never_sourced_from_guest() {
        // One published box, declared as a real one is, and the guest node
        // beside it — the shape run.rs boots with — over a registry that
        // feeds the proxy's table.
        let attachments = crate::bep_attach::Attachments::new();
        let registry = BoxRegistry::new(SUBNET).feeding_proxy_attachments(attachments.clone());
        let lease = [100, 64, 0, 9];
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(lease), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![IpProto::Tcp]),
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        registry.register_node_namespace(7654);
        let mut harness = gate_over(registry).await;

        // The host's own issuances, before any guest byte is written: the
        // published box's attachment, and no attachment for the node
        // namespace, which is not a box.
        let before = attachments.rows();
        assert_eq!(
            before.len(),
            1,
            "the registry issued one attachment: the published box's, not the \
             node namespace's"
        );
        assert!(
            attachments.by_source(SUBNET.daemon_ip().octets()).is_none(),
            "the guest node's namespace is not a box: its row buys no attachment"
        );

        // Guest-side traffic, hostile included — the same set the row
        // table's own test drives: a frame the published box did not
        // declare, a frame from an address no namespace holds but the plan
        // could lease, a frame carrying the node namespace's own address,
        // an ARP announcing a foreign address, and the marker after them
        // that proves the whole lot was decided before the comparison.
        let undeclared = ipv4_frame(lease, 6, [203, 0, 113, 7], 443);
        let unknown = ipv4_frame([100, 64, 0, 99], 6, [10, 1, 2, 3], 80);
        // The node's frame is one the in-force baseline set admits: its
        // own lookup, through the resolver carve-out.
        let node_frame = ipv4_frame(
            SUBNET.daemon_ip().octets(),
            17,
            SUBNET.dns_server().octets(),
            53,
        );
        let foreign_arp = arp_frame([203, 0, 113, 7]);
        let marker = ipv4_frame(lease, 6, [10, 1, 2, 3], 80);
        for frame in [&undeclared, &unknown, &node_frame, &foreign_arp] {
            send_frame(&mut harness.guest, frame).await;
        }
        send_frame(&mut harness.guest, &marker).await;
        // What the gate admitted, in order — the node namespace's frame by
        // its own row, and the published box's marker: everything was
        // decided. The undeclared frame, the foreign ARP, and the made-up
        // lease — the in-plan address no row holds — are simply absent.
        assert_eq!(
            expect_frame(&mut harness.switch).await,
            node_frame,
            "the node namespace's frame is decided by the node-plane baseline set"
        );
        assert_eq!(
            expect_frame(&mut harness.switch).await,
            marker,
            "the marker arrives: everything before it was decided"
        );
        expect_silence(&mut harness.switch).await;

        // The attachments are exactly what the host issued: no guest frame
        // issued, replaced, or withdrew one.
        let after = attachments.rows();
        assert_eq!(
            before, after,
            "no guest frame reached the attachment table: it is written by \
             the registry alone, and never sourced from the guest"
        );
        assert!(
            attachments.by_source(lease).is_some(),
            "the published box's attachment survived the guest's traffic"
        );
        assert!(
            attachments.by_source([100, 64, 0, 99]).is_none(),
            "the guest's made-up address bought no attachment — the drop \
             that refused its frame attached nothing either"
        );
    }

    /// NET-133: an ended box's attachment is withdrawn within the
    /// requirement's bound of its end. The event the withdrawal keys to is
    /// the same one the row's own withdrawal keys to (NET-138, the row
    /// test above): the box's own shuttle connection — the one its frames
    /// travel by — ending, reported by the relay and applied by the
    /// registry's drainer, so the attachment goes with the row. The report
    /// detaches the row, and the attachment stands with it through the
    /// detach grace ([`DETACH_GRACE`], inside the bound): the box may
    /// attach again. From the moment the grace passes the proxy attributes
    /// nothing to the box, even though the box's revocation was never
    /// recorded anywhere: the attachment that would have named it is gone.
    /// The test clock stands in for the grace, and the poll bounds the
    /// withdrawal after it at the harness's deadline.
    #[tokio::test]
    async fn proxy_attachment_withdrawn_within_60s_of_box_end() {
        let attachments = crate::bep_attach::Attachments::new();
        let registry = BoxRegistry::new(SUBNET).feeding_proxy_attachments(attachments.clone());
        let lease = [100, 64, 0, 9];
        let row = registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::from(lease),
            Ipv4Addr::LOCALHOST,
        ));
        registry.spawn_withdrawal_drainer(|_| {});
        let clock = registry.clone();
        let mut harness = gate_over(registry).await;

        // The box's attachment is held before its traffic: issued by the
        // registration, ahead of the row, carrying the box's own id — the
        // one its row holds.
        let attachment = attachments
            .by_source(lease)
            .expect("the registration issued the box's attachment");
        assert_eq!(attachment.switch_addr(), Ipv4Addr::from(lease));
        assert_eq!(
            attachment.box_id(),
            row.box_id(),
            "the attachment carries the box's own id, the one its row holds"
        );
        assert_ne!(
            attachment.box_id(),
            [0u8; 16],
            "the attachment names the box, never the all-zero non-id"
        );

        // The box's frame, admitted by its row: the traffic the
        // connection will attribute.
        let frame = ipv4_frame(lease, 6, [10, 1, 2, 3], 80);
        send_frame(&mut harness.guest, &frame).await;
        assert_eq!(
            expect_frame(&mut harness.switch).await,
            frame,
            "the box's declared frame reaches the switch"
        );
        assert!(
            row.was_attributed(),
            "the relay that carried the box's frame marked its row attributed, so its \
             switch address is quarantined at the row's withdrawal"
        );

        // The box's connection ends: the guest closes its side.
        harness
            .guest
            .shutdown()
            .await
            .expect("closing the guest's side");

        // The row detaches, and the attachment stands with it until the
        // grace passes.
        let deadline = tokio::time::Instant::now() + DEADLINE;
        while !row.is_detached() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the row did not detach at its shuttle connection's end within {DEADLINE:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            attachments.by_source(lease).is_some(),
            "a detached box keeps its attachment through the grace"
        );
        clock.advance_clock(DETACH_GRACE);

        // The attachment goes once the grace passes, and the row goes with
        // the attachment: withdrawn together, under one row lock.
        let deadline = tokio::time::Instant::now() + DEADLINE;
        while attachments.by_source(lease).is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the attachment outlived its shuttle connection past {DEADLINE:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            harness.table.by_source(lease).is_none(),
            "the row went with the attachment: the two are withdrawn together"
        );
    }

    /// NET-138, NET-045: an admit report inside the grant the host-side
    /// registration holds records into the row it named — the port and
    /// protocol pair, idempotently — and the row's derived egress allow-list
    /// answers the declaration's own spelling, the allow-all one when the
    /// declaration named no subnets.
    #[test]
    fn admit_report_recorded_within_host_grant() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry.register(
            BoxRegistration::new("web", Ipv4Addr::new(100, 64, 0, 9), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_dynamic_ingress(DynamicIngress::Allow, Some((3000, 3999)))
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![IpProto::Tcp]),
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let db = registry.register(
            BoxRegistration::new("db", Ipv4Addr::new(100, 64, 0, 10), Ipv4Addr::LOCALHOST)
                .with_dynamic_ingress(DynamicIngress::Allow, Some((5000, 5999))),
        );

        // The derived allow-list: the declaration's own spelling where the
        // declaration named one, the allow-all one where it did not — the
        // read-only row verb's answer, so a person reads the policy as it
        // was declared.
        assert_eq!(web.egress_allow_list(), ["10.0.0.0/8"]);
        assert_eq!(
            db.egress_allow_list(),
            ["0.0.0.0/0"],
            "an allow_subnets dimension still absent at registration (the opt-out or announced \
             arm hands one) is allow-all, the compiled rules' meaning of None"
        );

        // A report within the grant records, and answers the row it
        // recorded into — the row a serving line names the box by.
        let now = Instant::now();
        let recorded = registry
            .admit_runtime_port(web.switch_addr(), 3000, IpProto::Tcp, now)
            .expect("a report within the grant records");
        assert_eq!(
            &*recorded.name(),
            "web",
            "the report is answered with the row it recorded into"
        );
        assert_eq!(
            recorded.runtime_port_numbers(),
            [3000],
            "the recorded port is the row's one runtime-admitted port"
        );
        assert_eq!(
            registry
                .row_by_name("web")
                .expect("the row is live under the name the read resolves by")
                .runtime_port_numbers(),
            [3000],
            "the row the read resolves to carries the recorded port"
        );

        // Idempotent by the port and protocol pair: a report the row already
        // answered records the same fact again, not a second one.
        registry
            .admit_runtime_port(web.switch_addr(), 3000, IpProto::Tcp, now)
            .expect("a duplicate report re-records the same fact");
        assert_eq!(
            web.runtime_port_numbers(),
            [3000],
            "the same port and protocol pair records once, not twice"
        );

        // One port number under two protocols is two admissions — the pair
        // the report names is the unit — and a second `allow` row records
        // inside its own grant.
        registry
            .admit_runtime_port(web.switch_addr(), 3000, IpProto::Udp, now)
            .expect("the same port under another protocol is another admission");
        assert_eq!(
            web.runtime_port_numbers(),
            [3000],
            "the numbers stay distinct while the pair-keyed set holds two"
        );
        registry
            .admit_runtime_port(db.switch_addr(), 5000, IpProto::Tcp, now)
            .expect("an allow stance records a report inside its own grant");
        assert_eq!(db.runtime_port_numbers(), [5000]);
    }

    /// NET-045: under `ask` a guest's admit report is refused — ask-yes
    /// must be host-recorded, because only the host sees the attached
    /// human's answer — with a typed refusal naming the box, and nothing is
    /// recorded: not the port, not a rate timestamp.
    #[test]
    fn ask_admit_from_guest_refused_without_host_record() {
        let registry = BoxRegistry::new(SUBNET);
        let asked = registry.register(
            BoxRegistration::new("ask-box", Ipv4Addr::new(100, 64, 0, 9), Ipv4Addr::LOCALHOST)
                .with_dynamic_ingress(DynamicIngress::Ask, Some((3000, 3999))),
        );

        let refused = registry
            .admit_runtime_port(asked.switch_addr(), 3000, IpProto::Tcp, Instant::now())
            .expect_err("a guest report under ask is refused");
        assert_eq!(
            refused,
            PortReportRefusal::AskNotHostRecorded {
                name: "ask-box".to_string(),
                port: 3000,
                proto: IpProto::Tcp,
            }
        );
        assert!(
            refused
                .to_string()
                .contains("ask-yes must be host-recorded"),
            "the refusal's reason names the rule: {refused}"
        );
        assert!(
            asked.runtime_port_numbers().is_empty(),
            "the refused report records no port"
        );
        assert!(
            asked
                .runtime_ports
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .admits
                .is_empty(),
            "the refused report records no rate timestamp"
        );
    }

    /// NET-138: the alias rule resolves a name held by two live rows — a box
    /// recreated under its name while the old row's withdrawal is pending —
    /// to the newest creation, never the old row, whatever the switch
    /// addresses' order; once the newest row is withdrawn the old one is the
    /// name's live box, and once both are gone the name answers no row.
    #[test]
    fn row_by_name_resolves_newest_live_creation() {
        let registry = BoxRegistry::new(SUBNET);
        // The newer creation sits at the lower address, so the map's own
        // order would answer it last.
        let old = registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::new(100, 64, 0, 20),
            Ipv4Addr::LOCALHOST,
        ));
        let new = registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::new(100, 64, 0, 9),
            Ipv4Addr::LOCALHOST,
        ));
        assert!(new.box_id() > old.box_id(), "ids order by creation");
        let resolved = registry.row_by_name("web").expect("the name is live");
        assert_eq!(
            resolved.box_id(),
            new.box_id(),
            "the alias resolves to the newest creation"
        );
        let _ = registry.withdraw(new.switch_addr());
        assert_eq!(
            registry
                .row_by_name("web")
                .expect("the old row is still live")
                .box_id(),
            old.box_id()
        );
        let _ = registry.withdraw(old.switch_addr());
        assert!(registry.row_by_name("web").is_none());
        assert!(
            registry.row_by_name("Web").is_none(),
            "a withdrawn name answers no row in any folded spelling"
        );
    }

    /// The answerer keys a published address by the name's canonical
    /// form, so a client registration whose name folds to a live row's
    /// is refused — one box, one address, one row — before any address
    /// is spent, naming the spelling the live row holds; the row's own
    /// spelling is what everyone reads back.
    #[test]
    fn folded_equal_name_refused_and_the_live_row_keeps_its_spelling() {
        let (log, _guard) = crate::net::egress_gate::test_support::capture_log();
        let registry = BoxRegistry::new(SUBNET);
        let web = registry
            .register_client_box(ClientBoxSpec {
                name: "Web".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has an address for the first box");

        // A second client asks under a spelling that folds to the live
        // row's name: refused, naming the spelling the row holds.
        let refused = registry
            .register_client_box(ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect_err("one published address is one box's");
        assert_eq!(
            refused,
            AllocationError::NameAlreadyHeld {
                held: "Web".to_string()
            },
            "the refusal names the held spelling, not the asking one"
        );
        assert!(
            refused
                .to_string()
                .contains("a box named Web already exists"),
            "the refusal's sentence names the held spelling: {refused}"
        );

        // The refusal spent nothing: the live row stands untouched, in
        // its own spelling, and resolves under every folded spelling.
        let rows = registry.table().rows();
        assert_eq!(rows.len(), 1, "a refused registration publishes no row");
        assert_eq!(
            row_identity(&rows[0]),
            row_identity(&web),
            "the live row is the live box's, untouched by the refusal"
        );
        assert_eq!(
            &*registry
                .row_by_name("WEB")
                .expect("the name resolves in every folded spelling")
                .name(),
            "Web",
            "the row keeps its holder's spelling, the one its holder reads"
        );
        let next = registry
            .register_client_box(ClientBoxSpec {
                name: "db".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has a second hand-out address");
        assert_eq!(
            next.switch_addr(),
            Ipv4Addr::from(u32::from(web.switch_addr()) + 1),
            "the refusal spent no address: the next registration takes the \
             hand-out run's next, the address the refused one would have spent"
        );

        // One warn line names the refusal and both spellings — the line a
        // bundle's daemon log tail reads a refused registration by.
        let logged = log.contents();
        assert_eq!(
            logged
                .matches("refused a box registration whose name a live row already holds")
                .count(),
            1,
            "one warn line per refused registration, got: {logged}"
        );
        assert!(
            logged.contains("asked=web") && logged.contains("held=Web"),
            "the warn line names the asking and the held spelling, got: {logged}"
        );
    }

    /// A withdrawal presents the same name-folding proof the registration
    /// answers under: a box registered as "web" is withdrawn by its own
    /// creator under "WEB", and the row the matching address pair points
    /// at is removed — never refused as another box's row.
    #[test]
    fn withdraw_folds_the_asking_name() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry
            .register_client_box(ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: Vec::new(),
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has an address for the first box");
        assert!(
            registry
                .withdraw_client_box("WEB", web.switch_addr(), web.loopback_addr(), None)
                .expect("the asking name folds to the row's, so the proof stands")
                .is_some(),
            "the folded-equal name withdraws the row its pair proves"
        );
        assert!(
            registry.row_by_name("web").is_none(),
            "the row is withdrawn, not held against a folded-equal ask"
        );
    }

    /// NET-138, NET-045: every grant check refuses its own case, naming the
    /// box where a row exists and the check that refused — a report at an
    /// address no row holds, a deny stance (declared or the absent
    /// declaration's default), a stance whose declaration named no range, and
    /// a port outside the range — and a refusal records nothing: not the
    /// port, not a rate timestamp, no fact the host did not already hold.
    #[test]
    fn admit_report_refused_outside_range_or_under_deny() {
        let registry = BoxRegistry::new(SUBNET);
        let allow = registry.register(
            BoxRegistration::new(
                "allow-box",
                Ipv4Addr::new(100, 64, 0, 9),
                Ipv4Addr::LOCALHOST,
            )
            .with_dynamic_ingress(DynamicIngress::Allow, Some((3000, 3999))),
        );
        let denied = registry.register(
            BoxRegistration::new(
                "denied-box",
                Ipv4Addr::new(100, 64, 0, 10),
                Ipv4Addr::LOCALHOST,
            )
            .with_dynamic_ingress(DynamicIngress::Deny, Some((3000, 3999))),
        );
        let ungranted = registry.register(BoxRegistration::new(
            "ungranted-box",
            Ipv4Addr::new(100, 64, 0, 11),
            Ipv4Addr::LOCALHOST,
        ));
        let rangeless = registry.register(
            BoxRegistration::new(
                "rangeless-box",
                Ipv4Addr::new(100, 64, 0, 12),
                Ipv4Addr::LOCALHOST,
            )
            .with_dynamic_ingress(DynamicIngress::Allow, None),
        );

        // No row at the address the report named: the box is exactly what the
        // report could not prove.
        let refused = registry
            .admit_runtime_port(
                Ipv4Addr::new(100, 64, 0, 99),
                3000,
                IpProto::Tcp,
                Instant::now(),
            )
            .expect_err("a report at an address no row holds is refused");
        assert_eq!(
            refused,
            PortReportRefusal::NoRow {
                switch_addr: Ipv4Addr::new(100, 64, 0, 99),
                port: 3000,
                proto: IpProto::Tcp
            },
            "the refusal names the address no row answered at and the report it refused"
        );
        assert_eq!(
            refused.to_string(),
            "no box row is held at switch address 100.64.0.99; the reported port 3000 records \
             nowhere",
            "the wire carries the refusal's sentence verbatim"
        );

        // The deny stance — and the absent declaration's own default, which
        // is the same stance — admits nothing, whatever its range says.
        let refused = registry
            .admit_runtime_port(denied.switch_addr(), 3000, IpProto::Tcp, Instant::now())
            .expect_err("a report under a deny stance is refused");
        assert_eq!(
            refused,
            PortReportRefusal::DenyStance {
                name: "denied-box".to_string(),
                port: 3000,
                proto: IpProto::Tcp
            }
        );
        let refused = registry
            .admit_runtime_port(ungranted.switch_addr(), 3000, IpProto::Tcp, Instant::now())
            .expect_err("a registration that carried no grant admits nothing");
        assert_eq!(
            refused,
            PortReportRefusal::DenyStance {
                name: "ungranted-box".to_string(),
                port: 3000,
                proto: IpProto::Tcp
            },
            "an absent stance is the declaration's deny default, not a permissive one"
        );

        // A stance without a range permits nothing, and a port outside the
        // range is refused naming the range it missed — inclusive at both
        // ends, so the boundaries themselves record.
        let refused = registry
            .admit_runtime_port(rangeless.switch_addr(), 3000, IpProto::Tcp, Instant::now())
            .expect_err("a stance with no range permits nothing");
        assert_eq!(
            refused,
            PortReportRefusal::NoAllowedRange {
                name: "rangeless-box".to_string(),
                port: 3000,
                proto: IpProto::Tcp
            }
        );
        for outside in [2999, 4000] {
            let refused = registry
                .admit_runtime_port(allow.switch_addr(), outside, IpProto::Tcp, Instant::now())
                .expect_err("a report outside the range is refused");
            assert_eq!(
                refused,
                PortReportRefusal::OutsideAllowedRange {
                    name: "allow-box".to_string(),
                    port: outside,
                    proto: IpProto::Tcp,
                    range: (3000, 3999)
                },
                "the range is inclusive, so {outside} alone is outside it"
            );
            assert_eq!(
                refused.to_string(),
                format!(
                    "runtime port {outside} is outside box allow-box's allowed range 3000-3999"
                ),
                "the refusal names the port, the box and the range it missed"
            );
        }
        for boundary in [3000, 3999] {
            registry
                .admit_runtime_port(allow.switch_addr(), boundary, IpProto::Tcp, Instant::now())
                .unwrap_or_else(|refusal| panic!("the range's own ends record, got {refusal}"));
        }

        // Every refusal recorded nothing: no port a refused report named
        // sits on any row it was checked against — the allow row holds only
        // the boundaries that recorded, and the refusals paced no rate
        // timestamp the rows' later reports answer to.
        assert_eq!(
            allow.runtime_port_numbers(),
            vec![3000, 3999],
            "only the range's own ends recorded on the allow row: no refused \
             report's port joined them"
        );
        assert!(
            denied.runtime_port_numbers().is_empty()
                && ungranted.runtime_port_numbers().is_empty()
                && rangeless.runtime_port_numbers().is_empty(),
            "a refused report records no port on any row it was checked against"
        );
        let refused = registry
            .admit_runtime_port(allow.switch_addr(), 3001, IpProto::Tcp, Instant::now())
            .expect("the refusals above did not spend the row's rate");
        assert_eq!(&*refused.name(), "allow-box");
    }

    /// A re-admit of a port the row already holds — the retry after a lost
    /// reply — is answered as recorded and spends neither the rate nor the
    /// cap: a row whose window is full still answers it, a full row still
    /// answers it, and the row's set is unchanged. A withdrawal of a port the
    /// row does not hold is answered too.
    #[test]
    fn readmit_of_a_held_port_is_idempotent_and_consumes_no_budget() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry.register(
            BoxRegistration::new("web", Ipv4Addr::new(100, 64, 0, 9), Ipv4Addr::LOCALHOST)
                .with_dynamic_ingress(DynamicIngress::Allow, Some((3000, 3999))),
        );
        let at = Instant::now();
        registry
            .admit_runtime_port(web.switch_addr(), 3000, IpProto::Tcp, at)
            .expect("the first admit records");
        for _ in 0..ROW_ADMIT_RATE_PER_SECOND * 3 {
            registry
                .admit_runtime_port(web.switch_addr(), 3000, IpProto::Tcp, at)
                .expect("a re-admit of a held port is answered as recorded");
        }
        assert_eq!(
            web.runtime_port_numbers(),
            vec![3000],
            "the re-admits change nothing"
        );
        // The re-admits spent nothing: the rest of the second's rate still
        // records new ports, and only the report past it is refused.
        for port in 3001..3000 + ROW_ADMIT_RATE_PER_SECOND as u16 {
            registry
                .admit_runtime_port(web.switch_addr(), port, IpProto::Tcp, at)
                .unwrap_or_else(|refusal| panic!("port {port} records inside the rate: {refusal}"));
        }
        assert!(matches!(
            registry.admit_runtime_port(web.switch_addr(), 3999, IpProto::Tcp, at),
            Err(PortReportRefusal::RateExceeded { .. })
        ));
        // With the window full, a held port is still answered.
        registry
            .admit_runtime_port(web.switch_addr(), 3000, IpProto::Tcp, at)
            .expect("a full window still answers a re-admit of a held port");
        assert_eq!(web.runtime_port_numbers().len(), ROW_ADMIT_RATE_PER_SECOND);

        // A withdrawal of a port the row does not hold is answered.
        assert!(
            registry
                .withdraw_runtime_port(web.switch_addr(), 3998, IpProto::Tcp)
                .is_some(),
            "a withdrawal of an unheld port is the goal state already"
        );
        assert_eq!(web.runtime_port_numbers().len(), ROW_ADMIT_RATE_PER_SECOND);
    }

    /// NET-138: the per-row cap and the per-row admit rate bound what the
    /// reports can do to the host's state. A row holding
    /// [`RUNTIME_PORT_CAP`] ports refuses a report of a new port, and a row
    /// over [`ROW_ADMIT_RATE_PER_SECOND`] recorded reports in a
    /// trailing second refuses until the second passes, while a refusal paces
    /// nothing and a withdrawal never counts.
    #[test]
    fn admit_report_refused_past_row_cap_or_rate() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry.register(
            BoxRegistration::new("web", Ipv4Addr::new(100, 64, 0, 9), Ipv4Addr::LOCALHOST)
                .with_dynamic_ingress(DynamicIngress::Allow, Some((3000, 3999))),
        );

        // The cap: one report per port of a 256-port span, each a second
        // apart — past the rate window, so the cap is the only bound the
        // reports meet — and then the 257th is refused.
        let base = Instant::now();
        for (spent, port) in (3000..3000 + RUNTIME_PORT_CAP as u16).enumerate() {
            registry
                .admit_runtime_port(
                    web.switch_addr(),
                    port,
                    IpProto::Tcp,
                    base + Duration::from_secs(spent as u64),
                )
                .unwrap_or_else(|refusal| {
                    panic!("report {spent} records inside the cap, got {refusal}")
                });
        }
        assert_eq!(
            web.runtime_port_numbers().len(),
            RUNTIME_PORT_CAP,
            "the row holds the cap's worth of runtime ports"
        );
        let refused = registry
            .admit_runtime_port(
                web.switch_addr(),
                3999,
                IpProto::Tcp,
                base + Duration::from_secs(300),
            )
            .expect_err("a report past the cap is refused");
        assert_eq!(
            refused,
            PortReportRefusal::RowCapReached {
                name: "web".to_string(),
                port: 3999,
                proto: IpProto::Tcp,
                cap: RUNTIME_PORT_CAP
            }
        );
        assert_eq!(
            refused.to_string(),
            "box web already holds 256 runtime-admitted ports, its per-row cap; the reported \
             port 3999 records nothing"
        );
        registry
            .admit_runtime_port(
                web.switch_addr(),
                3000,
                IpProto::Tcp,
                base + Duration::from_secs(301),
            )
            .expect("a full row still answers a re-admit of a port it holds");

        // The rate: a fresh row's own trailing second. Ten distinct ports
        // record in one instant; the eleventh is refused, is still refused
        // half a second later, and records again once the second has passed.
        let ratebound = registry.register(
            BoxRegistration::new(
                "ratebound",
                Ipv4Addr::new(100, 64, 0, 10),
                Ipv4Addr::LOCALHOST,
            )
            .with_dynamic_ingress(DynamicIngress::Allow, Some((3000, 3999))),
        );
        let at = Instant::now();
        for port in 3000..3000 + ROW_ADMIT_RATE_PER_SECOND as u16 {
            registry
                .admit_runtime_port(ratebound.switch_addr(), port, IpProto::Tcp, at)
                .unwrap_or_else(|refusal| {
                    panic!("report {port} records inside the rate, got {refusal}")
                });
        }
        let refused = registry
            .admit_runtime_port(ratebound.switch_addr(), 3999, IpProto::Tcp, at)
            .expect_err("the eleventh report inside one second is refused");
        assert_eq!(
            refused,
            PortReportRefusal::RateExceeded {
                name: "ratebound".to_string(),
                port: 3999,
                proto: IpProto::Tcp,
                rate: ROW_ADMIT_RATE_PER_SECOND
            }
        );
        // A refused report paces nothing: the row's window still holds the
        // ten recorded reports, so the half-second mark refuses the same way.
        let refused = registry
            .admit_runtime_port(
                ratebound.switch_addr(),
                3999,
                IpProto::Tcp,
                at + Duration::from_millis(500),
            )
            .expect_err("a refused report does not spend the window it was refused in");
        assert!(
            matches!(refused, PortReportRefusal::RateExceeded { .. }),
            "the window holds recorded reports alone: got {refused}"
        );
        registry
            .admit_runtime_port(
                ratebound.switch_addr(),
                3999,
                IpProto::Tcp,
                at + Duration::from_secs(1),
            )
            .expect("the rate is a trailing second, so the second's passing records again");
        assert_eq!(
            ratebound.runtime_port_numbers().len(),
            ROW_ADMIT_RATE_PER_SECOND + 1,
            "eleven ports record across the window's passing"
        );

        // A withdrawal never counts against the rate and is never refused:
        // the eleventh report that the rate refused records the instant a
        // withdrawal answered between it and the window's edge.
        registry
            .withdraw_runtime_port(ratebound.switch_addr(), 3999, IpProto::Tcp)
            .expect("a withdrawal report is answered with the row it named");
    }

    /// NET-138: a withdrawal report removes the port and protocol pair it
    /// named — never refused by the cap or the rate — and a row's withdrawal
    /// takes its runtime set with it structurally: a re-registration at the
    /// same address starts empty, never inheriting the box it replaced's
    /// runtime facts.
    #[test]
    fn runtime_port_withdrawn_on_report_and_on_row_withdrawal() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry.register(
            BoxRegistration::new("web", Ipv4Addr::new(100, 64, 0, 9), Ipv4Addr::LOCALHOST)
                .with_dynamic_ingress(DynamicIngress::Allow, Some((3000, 3999))),
        );
        let now = Instant::now();
        registry
            .admit_runtime_port(web.switch_addr(), 3000, IpProto::Tcp, now)
            .expect("the first report records");
        registry
            .admit_runtime_port(web.switch_addr(), 3001, IpProto::Tcp, now)
            .expect("the second report records");
        registry
            .admit_runtime_port(web.switch_addr(), 3000, IpProto::Udp, now)
            .expect("the third report records");

        // The withdrawal report removes the pair it named and only that pair:
        // the same port number under the other protocol stays — the pair is
        // the unit the report names and the withdrawal removes.
        let row = registry
            .withdraw_runtime_port(web.switch_addr(), 3000, IpProto::Tcp)
            .expect("the withdrawal is answered with the row it named");
        assert_eq!(&*row.name(), "web");
        assert_eq!(
            web.runtime_port_numbers(),
            [3001, 3000],
            "the withdrawn pair is gone and the same number under the other protocol stays, \
             in report order"
        );

        // Withdrawing a pair the row no longer holds is accepted all the
        // same: the row already at the report's goal state.
        assert!(
            registry
                .withdraw_runtime_port(web.switch_addr(), 3000, IpProto::Tcp)
                .is_some(),
            "a repeated withdrawal is answered with the row, never refused"
        );
        assert!(
            registry
                .withdraw_runtime_port(web.switch_addr(), 3999, IpProto::Tcp)
                .is_some(),
            "a withdrawal of a port the row never held is accepted: the goal state already holds"
        );

        // The row's own withdrawal takes the runtime set with it: the row is
        // gone, a report at its address finds no row, and the re-registration
        // that follows starts the set empty.
        let removed = registry
            .withdraw(web.switch_addr())
            .expect("the row's withdrawal answers with the row it removed");
        assert_eq!(&*removed.name(), "web");
        assert!(
            registry.row_by_name("web").is_none(),
            "a withdrawn row is gone, not archived"
        );
        assert!(
            matches!(
                registry.admit_runtime_port(web.switch_addr(), 3000, IpProto::Tcp, now),
                Err(PortReportRefusal::NoRow { .. })
            ),
            "a report at the withdrawn row's address records nowhere"
        );
        assert!(
            registry
                .withdraw_runtime_port(web.switch_addr(), 3001, IpProto::Tcp)
                .is_none(),
            "a withdrawal report after the row's withdrawal answers no row, and is accepted"
        );
        let fresh = registry.register(
            BoxRegistration::new("web", web.switch_addr(), Ipv4Addr::LOCALHOST)
                .with_dynamic_ingress(DynamicIngress::Allow, Some((3000, 3999))),
        );
        assert!(
            fresh.runtime_port_numbers().is_empty(),
            "a re-registration starts the runtime set empty — the newest declaration never \
             inherits the row it replaced's runtime facts"
        );
    }

    /// The host-side deny-all predicate is the host-registered declaration's
    /// own fact: the deny-all shape — and only it — reads deny-all, and
    /// nothing the guest reports moves it. A runtime port report, the one
    /// row dimension the in-VM daemon fills, leaves both rows as they were.
    #[test]
    fn deny_all_predicate_reads_the_host_registration_only() {
        let registry = BoxRegistry::new(SUBNET);
        let sealed = registry.register(
            BoxRegistration::new("sealed", Ipv4Addr::new(100, 64, 0, 9), Ipv4Addr::LOCALHOST)
                .with_dynamic_ingress(DynamicIngress::Allow, Some((3000, 3999)))
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        let open = registry.register(
            BoxRegistration::new("open", Ipv4Addr::new(100, 64, 0, 10), Ipv4Addr::LOCALHOST)
                .with_dynamic_ingress(DynamicIngress::Allow, Some((3000, 3999))),
        );
        let listed = registry.register(
            BoxRegistration::new("listed", Ipv4Addr::new(100, 64, 0, 11), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(Vec::new()),
                    allow_subnets: Some(Vec::new()),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        let node = registry.register_node_namespace(7655);
        assert!(sealed.is_deny_all(), "the deny-all section reads deny-all");
        assert!(!open.is_deny_all(), "no egress declaration is not deny-all");
        assert!(!listed.is_deny_all(), "one declared name is not deny-all");
        assert!(
            !node.is_deny_all(),
            "the node namespace, which host-address boxes ride, is never deny-all"
        );

        let now = Instant::now();
        for row in [&sealed, &open] {
            registry
                .admit_runtime_port(row.switch_addr(), 3000, IpProto::Tcp, now)
                .expect("the report is inside the host's grant");
        }
        let table = registry.table();
        let sealed_now = table
            .by_source(sealed.switch_addr().octets())
            .expect("the sealed row is published");
        let open_now = table
            .by_source(open.switch_addr().octets())
            .expect("the open row is published");
        assert!(
            sealed_now.is_deny_all(),
            "a guest report never lifts the host's deny-all"
        );
        assert!(
            !open_now.is_deny_all(),
            "a guest report never makes a row deny-all"
        );
    }

    /// A control socket at `path` that answers one line on each of
    /// `replies.len()` connections with that reply, and hands back the lines.
    fn stub_control(
        path: &std::path::Path,
        replies: &'static [&'static str],
    ) -> std::thread::JoinHandle<Vec<serde_json::Value>> {
        use std::io::{BufRead as _, Write as _};

        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            replies
                .iter()
                .map(|reply| {
                    let (stream, _) = listener.accept().unwrap();
                    let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                    let mut writer = stream;
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    writer.write_all(reply.as_bytes()).unwrap();
                    serde_json::from_str(&line).unwrap()
                })
                .collect()
        })
    }

    // BEP-043: the destroy's revocation is a `revoke_box` line and then a
    // `forget_box` line, each naming the box id in 32 hex digits. With no
    // proxy listening, both requests fail, and the destroy does not wait.
    #[test]
    fn destroy_revocation_sends_revoke_then_forget() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let server = stub_control(&path, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        let id = [0xab; 16];
        let submitted = super::submit_revocation(&path, &Arc::default(), id);
        assert!(submitted.revoke.is_ok() && submitted.forget.is_ok());
        let hex = "ab".repeat(16);
        let lines = server.join().unwrap();
        assert_eq!(
            lines[0],
            serde_json::json!({"op": "revoke_box", "box_id": hex})
        );
        assert_eq!(
            lines[1],
            serde_json::json!({"op": "forget_box", "box_id": hex})
        );

        let absent = super::submit_revocation(&dir.path().join("absent.sock"), &Arc::default(), id);
        assert!(absent.revoke.is_err() && absent.forget.is_err());
    }

    // BEP-063 (#2617): the live box list names each box the registry holds,
    // in 32 hex digits, in one `live_boxes` line. A registry with no control
    // socket sends nothing.
    #[test]
    fn live_boxes_names_every_box_the_registry_holds() {
        let registry = BoxRegistry::new(SUBNET);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let db = registry
            .register_client_box(client_spec("db"))
            .expect("the plan has an address for the box");
        let mut expected = vec![super::box_id_hex(web.box_id), super::box_id_hex(db.box_id)];
        expected.sort();
        assert_eq!(registry.live_box_ids(), expected);
        registry.send_live_boxes(None, &always());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let server = stub_control(&path, &["{\"ok\":true}\n"]);
        registry
            .clone()
            .with_proxy_control(Some(path))
            .send_live_boxes(None, &always());
        assert_eq!(
            server.join().unwrap(),
            [serde_json::json!({"op": "live_boxes", "box_ids": expected})]
        );
    }

    // #4077: a host_ip box destroyed while the proxy does not answer yet
    // fails its forget. The live box list that the proxy takes next leaves
    // the box out, though the sender started before the destroy, and the
    // forget follows the list. So the proxy's start cannot register the
    // destroyed box's kept registration again.
    #[test]
    fn a_box_destroyed_before_the_proxy_answers_is_left_out_and_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let registry = BoxRegistry::new(SUBNET).with_proxy_control(Some(path.clone()));
        let kept = registry
            .register_host_ip_box_as("kept", [0x61; 16])
            .expect("no record holds the id");
        let destroyed = registry
            .register_host_ip_box_as("destroyed", [0x62; 16])
            .expect("no record holds the id");
        let session = boxes::SessionId::from_bytes(destroyed);
        assert!(registry.admit_host_ip_box_with_lane(session, None, true));

        // The proxy listens, and its control socket is not there yet.
        let sender = {
            let registry = registry.clone();
            std::thread::spawn(move || registry.send_live_boxes(Some("vm.sock"), &always()))
        };
        assert!(registry.retire_host_ip_box(session, HostIpBoxEnd::Destroyed));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !registry.proxy_forgets.turn().contains(&destroyed) {
            assert!(Instant::now() < deadline, "the failed forget was not kept");
            std::thread::sleep(Duration::from_millis(10));
        }

        let server = stub_control(&path, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        sender.join().unwrap();
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({
                    "op": "live_boxes",
                    "box_ids": [super::box_id_hex(kept)],
                    "owner": "vm.sock",
                }),
                serde_json::json!({"op": "forget_box", "box_id": "62".repeat(16)}),
            ]
        );
        assert!(registry.proxy_forgets.turn().is_empty());
    }

    /// A proxy that always listens.
    fn always() -> super::Listening {
        Arc::new(|| true)
    }

    // #4077: a forget that fails after the proxy took the list, while the
    // proxy still listens, is sent again with no new list. One retry runs
    // at a time, and it ends once the proxy takes every pending forget.
    #[test]
    fn a_forget_that_fails_after_the_list_is_sent_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let registry = BoxRegistry::new(SUBNET).with_proxy_control(Some(path.clone()));
        let server = stub_control(&path, &["{\"ok\":true}\n"]);
        registry.send_live_boxes(Some("vm.sock"), &always());
        server.join().unwrap();
        std::fs::remove_file(&path).unwrap();

        // The proxy is busy at the destroy's revoke and forget, then takes
        // the forget sent again.
        let server = stub_control(
            &path,
            &[
                "{\"ok\":false,\"error\":\"busy\"}\n",
                "{\"ok\":false,\"error\":\"busy\"}\n",
                "{\"ok\":true}\n",
            ],
        );
        let id = [0x65; 16];
        let submitted = super::submit_revocation(&path, &registry.proxy_forgets, id);
        assert!(submitted.forget.is_err());
        let forget = serde_json::json!({"op": "forget_box", "box_id": "65".repeat(16)});
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "revoke_box", "box_id": "65".repeat(16)}),
                forget.clone(),
                forget,
            ]
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while registry.proxy_forgets.retrying.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "the retry did not end");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(registry.proxy_forgets.turn().is_empty());
    }

    // #4077: no retry starts while one runs, nor once the proxy that took
    // the last list stops listening.
    #[test]
    fn a_forget_retry_starts_once_and_only_while_the_proxy_listens() {
        let forgets = super::ProxyForgets::default();
        assert!(!forgets.claim_retry(), "no proxy took a list yet");
        let listening = Arc::new(AtomicBool::new(true));
        *forgets.listening.lock().unwrap() = Some(Arc::new({
            let listening = Arc::clone(&listening);
            move || listening.load(Ordering::SeqCst)
        }));
        assert!(forgets.claim_retry());
        assert!(!forgets.claim_retry(), "a retry already runs");
        forgets.retrying.store(false, Ordering::SeqCst);
        listening.store(false, Ordering::SeqCst);
        assert!(!forgets.claim_retry(), "the proxy stopped listening");
    }

    // #4077: a pending forget the proxy refuses after it took the list is
    // sent again while the proxy listens, until the proxy takes it.
    #[test]
    fn a_refused_forget_is_sent_again_while_the_proxy_listens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let registry = BoxRegistry::new(SUBNET).with_proxy_control(Some(path.clone()));
        registry.proxy_forgets.turn().insert([0x64; 16]);
        let server = stub_control(
            &path,
            &[
                "{\"ok\":true}\n",
                "{\"ok\":false,\"error\":\"busy\"}\n",
                "{\"ok\":true}\n",
            ],
        );
        registry.send_live_boxes(Some("vm.sock"), &always());
        let forget = serde_json::json!({"op": "forget_box", "box_id": "64".repeat(16)});
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "live_boxes", "box_ids": [], "owner": "vm.sock"}),
                forget.clone(),
                forget,
            ]
        );
        assert!(registry.proxy_forgets.turn().is_empty());
    }

    // #4077: the live box list stops being sent once the proxy no longer
    // listens: its next start sends a list of its own.
    #[test]
    fn live_boxes_stops_when_the_proxy_stops_listening() {
        let dir = tempfile::tempdir().unwrap();
        let registry =
            BoxRegistry::new(SUBNET).with_proxy_control(Some(dir.path().join("absent.sock")));
        registry.keep_minted_box(boxes::BoxId::from_bytes([0x63; 16]));
        let started = Instant::now();
        let stopped: super::Listening = Arc::new(|| false);
        registry.send_live_boxes(Some("vm.sock"), &stopped);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    // #4077: a host keeps each stopped box until its destroy, so the list
    // can pass the 16 KiB bound of the proxy's other requests. It goes in
    // one line, every id in it.
    #[test]
    fn live_boxes_sends_a_list_past_the_request_bound_in_one_line() {
        let registry = BoxRegistry::new(SUBNET);
        for n in 0..600_u16 {
            let mut id = [0x70; 16];
            id[..2].copy_from_slice(&n.to_be_bytes());
            registry.keep_minted_box(boxes::BoxId::from_bytes(id));
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let server = stub_control(&path, &["{\"ok\":true}\n"]);
        registry
            .with_proxy_control(Some(path))
            .send_live_boxes(Some("vm.sock"), &always());
        let lines = server.join().unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["box_ids"].as_array().unwrap().len(), 600);
        assert!(lines[0].to_string().len() > bep::control::MAX_LINE_LEN);
    }

    // #4077: the live box list also names the boxes with no row: a
    // `host_ip` box from its registration until its destroy, a stopped
    // grant box included, and a box kept for an in-VM create. The proxy
    // drops the registration of each box the list leaves out, so a box
    // destroyed while it was down is not named.
    #[test]
    fn live_boxes_names_host_ip_boxes_until_their_destroy() {
        let registry = BoxRegistry::new(SUBNET);
        let registered = registry
            .register_host_ip_box_as("registered", [0x51; 16])
            .expect("no record holds the id");
        let stopped = registry
            .register_host_ip_box_as("stopped", [0x52; 16])
            .expect("no record holds the id");
        let stopped = boxes::SessionId::from_bytes(stopped);
        assert!(registry.admit_host_ip_box_with_lane(stopped, None, true));
        assert!(registry.retire_host_ip_box(stopped, HostIpBoxEnd::Stopped));
        let destroyed = registry
            .register_host_ip_box_as("destroyed", [0x53; 16])
            .expect("no record holds the id");
        let destroyed = boxes::SessionId::from_bytes(destroyed);
        assert!(registry.admit_host_ip_box_with_lane(destroyed, None, true));
        assert!(registry.retire_host_ip_box(destroyed, HostIpBoxEnd::Destroyed));
        registry.keep_minted_box(boxes::BoxId::from_bytes([0x54; 16]));

        assert_eq!(
            registry.live_box_ids(),
            [
                super::box_id_hex(registered),
                "52".repeat(16),
                "54".repeat(16)
            ]
        );
    }

    // T41: a refused `revoke_box` still sends `forget_box`, so the proxy
    // attributes the destroyed box's id to no live box.
    #[test]
    fn destroy_forgets_the_box_when_the_revocation_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let server = stub_control(
            &path,
            &["{\"ok\":false,\"error\":\"no\"}\n", "{\"ok\":true}\n"],
        );
        let id = [0xcd; 16];
        let submitted = super::submit_revocation(&path, &Arc::default(), id);
        let refused = submitted.revoke.unwrap_err().to_string();
        assert!(refused.contains("refused revoke_box: no"), "{refused}");
        assert!(submitted.forget.is_ok());
        let lines = server.join().unwrap();
        assert_eq!(
            lines[1],
            serde_json::json!({"op": "forget_box", "box_id": "cd".repeat(16)})
        );
    }

    // BEP-043: a registry from `new` sends no revocation, so a test's
    // registry never reaches a developer's running proxy. Only
    // `with_proxy_control` sets the socket, and a clone keeps it.
    #[test]
    fn new_registry_sends_no_revocation() {
        let registry = BoxRegistry::new(SUBNET);
        assert_eq!(registry.proxy_control(), None);
        assert_eq!(registry.clone().proxy_control(), None);

        let path = std::path::PathBuf::from("/run/test/control.sock");
        let wired = BoxRegistry::new(SUBNET).with_proxy_control(Some(path.clone()));
        assert_eq!(wired.proxy_control(), Some(path.as_path()));
        assert_eq!(wired.clone().proxy_control(), Some(path.as_path()));
    }

    // BEP-043, BEP-071: the expiry of a detached box is not its destroy. Its
    // creation goes dormant, and its creator can resume it under the same
    // box id. A revocation refuses that id for good, so the expiry sends
    // none: the withdrawn attachment refuses the box's values meanwhile
    // (NET-133).
    #[test]
    fn expired_credentialed_box_sends_no_revocation_and_stays_resumable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // The registration's id check asks the proxy for its revoked ids
        // (BEP-070) on one connection. That is the only line the stub
        // answers.
        let answered = {
            use std::io::{BufRead as _, Write as _};
            let listener = listener.try_clone().unwrap();
            std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                std::io::BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                (&stream)
                    .write_all(b"{\"ok\":true,\"box_ids\":[]}\n")
                    .unwrap();
                serde_json::from_str::<serde_json::Value>(&line).unwrap()
            })
        };
        let registry = BoxRegistry::new(SUBNET).with_proxy_control(Some(path));
        registry.spawn_withdrawal_drainer(|_| {});
        let mut spec = client_spec("web");
        spec.credentialed_upstream = Some(boxes::CredentialedUpstream::default());
        let web = registry
            .register_client_box(spec)
            .expect("the plan has an address for the box");
        assert!(web.declares_credentialed_upstream());
        assert_eq!(
            answered.join().unwrap(),
            serde_json::json!({"op": "revoked_box_ids"})
        );
        listener.set_nonblocking(true).unwrap();
        relay_carried_and_ended(&registry, &[&web]);
        wait_until(|| web.is_detached(), "the row detaches at its relay's end");

        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || registry.row_by_name("web").is_none(),
            "the row is withdrawn at its grace's end",
        );
        // A revocation thread connects at once. Give one the time to.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            listener.accept().map(|_| ()).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the expiry sends nothing to the proxy"
        );
        assert!(
            registry
                .resumable_creation(
                    "web",
                    web.switch_addr(),
                    web.loopback_addr(),
                    Some(web.box_id()),
                )
                .is_ok(),
            "the creator can resume the box under the same id"
        );
    }

    // BEP-070: a minted id that only a revocation record holds is refused.
    // The proxy wrote the record at a destroy, and its next start restored
    // it from the audit log. No row, creation or attachment holds the id,
    // so the proxy's control socket is the only source that names it.
    #[test]
    fn a_minted_id_a_revocation_holds_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let audit_dir = dir.path().join("audit");
        let id = crate::bep_attach::mint_box_id();
        let hex = super::box_id_hex(id);

        // The proxy's first run revokes the box and records it in the log.
        {
            let log = bep::audit::AuditLog::open_dir(&audit_dir, bep::audit::Rotation::default())
                .unwrap();
            let records = bep::control::Records {
                audit: Some(Arc::new(Mutex::new(log))),
                ..bep::control::Records::default()
            };
            let line = serde_json::json!({"op": "revoke_box", "box_id": hex}).to_string();
            assert!(records.handle(&line).ok);
        }

        // Its next start restores the record, and serves its control socket.
        let restored = bep::revoke::restore(&audit_dir).unwrap();
        assert_eq!(restored.box_ids, vec![hex.clone()]);
        let socket = dir.path().join("bep").join("control.sock");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let control = runtime.block_on(async {
            bep::control::Control::bind(&socket, Default::default(), Default::default())
                .unwrap()
                .with_revocations(Arc::new(RwLock::new(restored.box_ids)))
        });
        let serving = runtime.spawn(control.run());

        let registry = BoxRegistry::new(SUBNET).with_proxy_control(Some(socket));
        assert_eq!(
            registry.holds_box_id(id),
            Ok(Some(super::IdHolder::RevocationRecord)),
            "only the proxy's revocation record holds the id"
        );
        let refused = registry
            .register_client_box_as(client_spec("web"), Ipv4Addr::new(127, 0, 0, 2), 0, id, None)
            .expect_err("an id a revocation record holds is not a new box's");
        assert_eq!(refused, AllocationError::CollidingBoxId { id });
        let text = refused.to_string();
        assert!(
            text.contains(&crate::bep_attach::BoxIdText(&id).to_string()),
            "{text}"
        );
        for source in [
            "running box",
            "stopped box that can resume",
            "attachment",
            "revocation record",
        ] {
            assert!(text.contains(source), "the refusal names {source}: {text}");
        }
        assert!(
            registry.table().rows().is_empty(),
            "a refused registration publishes no row"
        );

        // A fresh mint that no record holds still registers.
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("an id no record holds registers");
        assert_ne!(web.box_id(), id);
        serving.abort();
    }

    // BEP-070: a proxy that answers its control socket but does not list
    // its revocations leaves the id check unfinished, so the mint is
    // refused rather than let through. A missing socket reads as no proxy.
    #[test]
    fn a_minted_id_a_revocation_holds_is_refused_when_the_proxy_does_not_list_them() {
        use std::io::{BufRead as _, Write as _};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let answered = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            (&stream)
                .write_all(b"{\"ok\":false,\"error\":\"unknown op\"}\n")
                .unwrap();
        });
        let registry = BoxRegistry::new(SUBNET).with_proxy_control(Some(path));
        let id = crate::bep_attach::mint_box_id();
        let refused = registry
            .register_client_box_as(client_spec("web"), Ipv4Addr::new(127, 0, 0, 2), 0, id, None)
            .expect_err("an unfinished id check refuses the registration");
        answered.join().unwrap();
        assert!(
            matches!(&refused, AllocationError::RevocationsUnread { id: refused_id, why }
                if *refused_id == id && why.contains("unknown op")),
            "got {refused:?}"
        );
        assert!(
            registry.table().rows().is_empty(),
            "a refused registration publishes no row"
        );

        // No socket at the path reads as no proxy, and the box registers.
        let absent =
            BoxRegistry::new(SUBNET).with_proxy_control(Some(dir.path().join("absent.sock")));
        absent
            .register_client_box(client_spec("web"))
            .expect("with no proxy, no revocation is in force");
    }

    // BEP-070: with no proxy running, a minted id that a revocation record
    // in the proxy's audit log holds is refused. The check reads the
    // records a `bep serve` start puts back in force, and the refusal's
    // log line names the record that holds the id.
    #[test]
    fn a_minted_id_a_revocation_holds_is_refused_with_no_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let bep_dir = dir.path().join("bep");
        let audit_dir = bep_dir.join("audit");
        let socket = bep_dir.join("control.sock");
        let id = crate::bep_attach::mint_box_id();
        let hex = super::box_id_hex(id);

        // A proxy revoked the box and recorded it in the log, then stopped.
        {
            let log = bep::audit::AuditLog::open_dir(&audit_dir, bep::audit::Rotation::default())
                .unwrap();
            let records = bep::control::Records {
                audit: Some(Arc::new(Mutex::new(log))),
                ..bep::control::Records::default()
            };
            let line = serde_json::json!({"op": "revoke_box", "box_id": hex}).to_string();
            assert!(records.handle(&line).ok);
        }
        assert!(!socket.exists(), "no proxy serves the control socket");

        let registry = BoxRegistry::new(SUBNET).with_proxy_control(Some(socket.clone()));
        match registry.holds_box_id(id) {
            Ok(Some(super::IdHolder::AuditedRevocation { record, audit })) => {
                assert!(record.contains(&hex), "the record names the id: {record}");
                assert_eq!(audit, audit_dir);
            }
            other => panic!("only the audit log's revocation record holds the id: {other:?}"),
        }
        let refused = registry
            .register_client_box_as(client_spec("web"), Ipv4Addr::new(127, 0, 0, 2), 0, id, None)
            .expect_err("an id a revocation record holds is not a new box's");
        assert_eq!(refused, AllocationError::CollidingBoxId { id });
        assert!(
            refused.to_string().contains("revocation record"),
            "{refused}"
        );
        assert!(
            registry.table().rows().is_empty(),
            "a refused registration publishes no row"
        );

        // A fresh mint that no record holds still registers.
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("an id no record holds registers");
        assert_ne!(web.box_id(), id);

        // A complete line that does not parse can be a revocation, so the
        // check fails closed and names the segment that holds it.
        let segment = bep::audit::segments(&audit_dir).unwrap().remove(0);
        let mut bytes = std::fs::read(&segment).unwrap();
        bytes.extend_from_slice(b"not a record\n");
        std::fs::write(&segment, bytes).unwrap();
        let other = crate::bep_attach::mint_box_id();
        let refused = registry
            .register_client_box_as(
                client_spec("api"),
                Ipv4Addr::new(127, 0, 0, 3),
                0,
                other,
                None,
            )
            .expect_err("an unreadable audit line refuses the registration");
        assert!(
            matches!(&refused, AllocationError::AuditUnread { id: refused_id, why, .. }
                if *refused_id == other && why.contains(&segment.display().to_string())),
            "got {refused:?}"
        );
        assert!(
            refused.to_string().contains("--quarantine-unreadable"),
            "the refusal names the way out: {refused}"
        );

        // The id the record holds is still refused: the record still reads.
        assert_eq!(
            registry
                .register_client_box_as(client_spec("db"), Ipv4Addr::new(127, 0, 0, 4), 0, id, None)
                .expect_err("the record still holds the id"),
            AllocationError::CollidingBoxId { id }
        );
    }

    /// The node's reserved-range address the mirror tests open at: a host
    /// of the reserved local range that no row publishes.
    fn mirror_address() -> Ipv4Addr {
        switch::loopback::range_hosts()
            .nth(200)
            .expect("the reserved range has more than 200 hosts")
    }

    /// A registry whose node mirror binds through a [`TestMirrorBinder`],
    /// with the node's row registered, the mirror open at
    /// [`mirror_address`], and one `host_ip` box resident.
    fn mirror_registry(range_passes: bool) -> (BoxRegistry, Arc<TestMirrorBinder>) {
        let binder = Arc::new(TestMirrorBinder::default());
        let registry = BoxRegistry::new(SUBNET)
            .with_mirror_binder(Arc::clone(&binder) as Arc<dyn MirrorBinder>);
        registry.register_node_namespace(7654);
        registry
            .open_node_mirror(mirror_address())
            .expect("a reserved-range address no row holds opens the mirror");
        registry.node_mirror().set_range_probe(range_passes);
        assert!(registry.admit_host_ip_box(mirror_session(1), None));
        (registry, binder)
    }

    fn mirror_session(n: u8) -> boxes::SessionId {
        boxes::SessionId::parse_str(&format!("00000000-0000-4000-8000-0000000000{n:02}"))
            .expect("a session id")
    }

    fn listening(port: u16) -> minimald_rpc::ListenNotice {
        minimald_rpc::ListenNotice {
            port,
            state: minimald_rpc::ListenState::Listening,
        }
    }

    fn stopped(port: u16) -> minimald_rpc::ListenNotice {
        minimald_rpc::ListenNotice {
            port,
            state: minimald_rpc::ListenState::Stopped,
        }
    }

    /// A free TCP port on this host, released before return.
    fn free_port() -> u16 {
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| listener.local_addr())
            .expect("a free port")
            .port()
    }

    /// NET-138: while a host-address box is published, the node's mirror
    /// admits a bind at any port, unfiltered by the box's declaration, at
    /// the node's own reserved-range address and nowhere else. Before any
    /// host-address box is published, and after the last one ends, a
    /// notice binds nothing. A stop notice, the last box's end and the
    /// node's end each undo the bind.
    #[test]
    fn host_address_mirrored_binds_admitted_unfiltered() {
        let (registry, binder) = mirror_registry(true);
        let node = mirror_address();
        let ports = [free_port(), free_port(), free_port()];
        for port in ports {
            assert_eq!(
                registry.mirror_notice(listening(port)),
                MirrorOutcome::Bound,
                "port {port} is admitted without a declaration naming it"
            );
        }
        let mut expected: Vec<(Ipv4Addr, u16)> = ports.iter().map(|port| (node, *port)).collect();
        expected.sort_unstable();
        assert_eq!(
            binder.open(),
            expected,
            "every bind is at the node's address"
        );
        assert!(
            binder
                .calls()
                .iter()
                .all(|(_, address, _)| *address == node),
            "the mirror never binds at another address"
        );
        // A repeated notice is the goal state holding.
        assert_eq!(
            registry.mirror_notice(listening(ports[0])),
            MirrorOutcome::Bound
        );
        assert_eq!(binder.calls().len(), ports.len());

        // A stop notice undoes the bind.
        assert_eq!(
            registry.mirror_notice(stopped(ports[0])),
            MirrorOutcome::Unbound
        );
        assert!(!binder.open().contains(&(node, ports[0])));

        // A second resident box keeps the binds when the first one ends.
        assert!(registry.admit_host_ip_box(mirror_session(2), None));
        assert!(registry.retire_host_ip_box(mirror_session(1), HostIpBoxEnd::Destroyed));
        assert_eq!(binder.open().len(), 2);
        // The last box's end undoes every bind, and a later notice binds
        // nothing while no host-address box is published.
        assert!(registry.retire_host_ip_box(mirror_session(2), HostIpBoxEnd::Destroyed));
        assert!(
            binder.open().is_empty(),
            "the last box's end undoes every bind"
        );
        assert_eq!(
            registry.mirror_notice(listening(ports[1])),
            MirrorOutcome::NoHostAddressBox
        );
        assert!(binder.open().is_empty());

        // The next box's publication binds the ports the guest still holds
        // as listening, with no new notice: a new box can listen on the same
        // port within one guest poll, and the guest then sends nothing.
        assert!(registry.admit_host_ip_box(mirror_session(1), None));
        let mut held = vec![(node, ports[1]), (node, ports[2])];
        held.sort_unstable();
        assert_eq!(binder.open(), held);

        // The node's end undoes the binds and closes the address. The row
        // leaves the way production removes it: the drainer withdraws it
        // once its relay ended and its grace passed.
        assert_eq!(
            registry.mirror_notice(listening(ports[1])),
            MirrorOutcome::Bound
        );
        registry.spawn_withdrawal_drainer(|_| {});
        let node_row = registry
            .table()
            .by_source(SUBNET.daemon_ip().octets())
            .expect("the node's row stands");
        relay_carried_and_ended(&registry, &[&node_row]);
        wait_until(|| node_row.is_detached(), "the node's row detaches");
        registry.advance_clock(DETACH_GRACE);
        wait_until(
            || binder.open().is_empty(),
            "the drainer's withdrawal of the node's row undoes every bind",
        );
        assert!(
            registry
                .table()
                .by_source(SUBNET.daemon_ip().octets())
                .is_none()
        );
        assert_eq!(registry.node_mirror().address(), None);
    }

    /// NET-138: a listener of the node's own in the host-address namespace,
    /// such as the hostname proxy or the in-VM daemon's sockets, is never
    /// mirrored at the node's address. A port the mirror held before the
    /// node claimed it is undone, and no later probe pass or box
    /// publication binds it again. A host-address box's bind stands.
    #[test]
    fn node_own_listener_never_mirrored() {
        let binder = Arc::new(TestMirrorBinder::default());
        let registry = BoxRegistry::new(SUBNET)
            .with_mirror_binder(Arc::clone(&binder) as Arc<dyn MirrorBinder>);
        registry
            .open_node_mirror(mirror_address())
            .expect("a reserved-range address no row holds opens the mirror");
        registry.node_mirror().set_range_probe(true);
        assert!(registry.admit_host_ip_box(mirror_session(1), None));
        let node = mirror_address();
        let proxy = free_port();
        let web = free_port();

        // Before the node's row stands, the host does not know the proxy
        // port is the node's own, so a notice for it binds.
        assert_eq!(
            registry.mirror_notice(listening(proxy)),
            MirrorOutcome::Bound
        );
        assert_eq!(registry.mirror_notice(listening(web)), MirrorOutcome::Bound);

        // The node's row claims the port for its hostname proxy: the bind is
        // undone, and the box's bind stands.
        registry.register_node_namespace(proxy);
        assert_eq!(binder.open(), vec![(node, web)]);
        assert_eq!(registry.node_mirror().bound_ports(), vec![web]);

        // A notice for the node's own listeners binds nothing: the hostname
        // proxy and the in-VM daemon's own sockets.
        for port in [proxy, crate::net::answerer::DEFAULT_ANSWERER_PORT] {
            assert_eq!(
                registry.mirror_notice(listening(port)),
                MirrorOutcome::RefusedInfrastructure,
                "port {port} is the node's own"
            );
        }

        // A probe pass and the next box's publication bind the held ports
        // again, and never the node's own.
        registry.node_mirror().set_range_probe(true);
        assert!(registry.retire_host_ip_box(mirror_session(1), HostIpBoxEnd::Destroyed));
        assert!(binder.open().is_empty());
        assert!(registry.admit_host_ip_box(mirror_session(2), None));
        assert_eq!(binder.open(), vec![(node, web)]);
        assert!(
            binder
                .calls()
                .iter()
                .filter(|(call, _, port)| *call == "bind" && *port == proxy)
                .count()
                == 1,
            "the proxy port was bound once, before the node claimed it: {:?}",
            binder.calls()
        );
        assert!(
            !binder.calls().iter().any(|(call, _, port)| *call == "bind"
                && *port == crate::net::answerer::DEFAULT_ANSWERER_PORT),
            "the in-VM daemon's socket is never bound"
        );
    }

    /// A [`MirrorBinder`] that reads the mirror's state from inside every
    /// call. It deadlocks if the mirror calls it with its state lock held.
    #[derive(Debug, Default)]
    struct ReentrantBinder {
        registry: std::sync::OnceLock<BoxRegistry>,
        seen: Mutex<Vec<Vec<u16>>>,
    }

    impl MirrorBinder for ReentrantBinder {
        fn bind(&self, _: Ipv4Addr, _: u16) -> Result<(), MirrorBindError> {
            let registry = self.registry.get().expect("the registry is set");
            let bound = registry.node_mirror().bound_ports();
            self.seen.lock().expect("the seen lock").push(bound);
            Ok(())
        }

        fn unbind(&self, _: Ipv4Addr, _: u16) -> MirrorUnbind {
            let registry = self.registry.get().expect("the registry is set");
            let bound = registry.node_mirror().bound_ports();
            self.seen.lock().expect("the seen lock").push(bound);
            MirrorUnbind::Undone {
                connections_reset: 0,
            }
        }
    }

    /// NET-138: the mirror makes every binder call with its state lock
    /// released, so a slow switch stalls no reader of the mirror.
    #[test]
    fn mirror_calls_the_binder_without_its_state_lock() {
        let binder = Arc::new(ReentrantBinder::default());
        let registry = BoxRegistry::new(SUBNET)
            .with_mirror_binder(Arc::clone(&binder) as Arc<dyn MirrorBinder>);
        binder
            .registry
            .set(registry.clone())
            .expect("the registry is set once");
        registry.register_node_namespace(7654);
        registry
            .open_node_mirror(mirror_address())
            .expect("the mirror opens");
        registry.node_mirror().set_range_probe(true);
        assert!(registry.admit_host_ip_box(mirror_session(1), None));
        assert_eq!(
            registry.mirror_notice(listening(18_080)),
            MirrorOutcome::Bound
        );
        assert!(registry.retire_host_ip_box(mirror_session(1), HostIpBoxEnd::Destroyed));
        assert!(registry.node_mirror().bound_ports().is_empty());
        assert_eq!(
            *binder.seen.lock().expect("the seen lock"),
            vec![Vec::<u16>::new(), Vec::<u16>::new()],
            "the bind ran before it was recorded, and the unbind after it was forgotten"
        );
    }

    /// NET-138: the node's mirror opens only at a reserved-range address
    /// that no box row publishes at: never `127.0.0.1`, never the wildcard.
    #[test]
    fn mirror_opens_only_at_the_nodes_reserved_range_address() {
        let registry = BoxRegistry::new(SUBNET);
        assert_eq!(
            registry.open_node_mirror(Ipv4Addr::LOCALHOST),
            Err(MirrorAddressRefused::OutsideReservedRange(
                Ipv4Addr::LOCALHOST
            ))
        );
        assert_eq!(
            registry.open_node_mirror(Ipv4Addr::UNSPECIFIED),
            Err(MirrorAddressRefused::OutsideReservedRange(
                Ipv4Addr::UNSPECIFIED
            ))
        );
        // The range's `.1` is the answerer's, never the node's.
        let answerer = switch::loopback::range_hosts()
            .next()
            .expect("the reserved range's first host");
        assert_eq!(
            registry.open_node_mirror(answerer),
            Err(MirrorAddressRefused::OutsideReservedRange(answerer))
        );
        let row_address = switch::loopback::range_hosts()
            .nth(3)
            .expect("a reserved-range host");
        registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::new(100, 64, 0, 9),
            row_address,
        ));
        assert_eq!(
            registry.open_node_mirror(row_address),
            Err(MirrorAddressRefused::HeldByAnotherNamespace(row_address))
        );
        assert_eq!(registry.node_mirror().address(), None);
        assert_eq!(registry.open_node_mirror(mirror_address()), Ok(()));
        assert_eq!(registry.node_mirror().address(), Some(mirror_address()));
    }

    /// NET-138: the node's mirror makes no bind until the whole-range probe
    /// passes. A notice before that holds the port, the pass binds it, and
    /// a failed probe undoes the bind until the next pass.
    #[test]
    fn mirror_binds_nothing_before_the_range_probe_passes() {
        let (registry, binder) = mirror_registry(false);
        let node = mirror_address();
        let port = free_port();
        assert_eq!(
            registry.mirror_notice(listening(port)),
            MirrorOutcome::Waiting
        );
        assert!(binder.calls().is_empty(), "no bind before the probe passes");

        registry.node_mirror().set_range_probe(true);
        assert_eq!(
            binder.open(),
            vec![(node, port)],
            "the pass binds the held port"
        );

        registry.node_mirror().set_range_probe(false);
        assert!(binder.open().is_empty(), "a failed probe undoes the bind");
        assert_eq!(
            registry.mirror_notice(listening(port)),
            MirrorOutcome::Waiting
        );
        assert!(binder.open().is_empty());

        registry.node_mirror().set_range_probe(true);
        assert_eq!(binder.open(), vec![(node, port)]);

        // A mirror with no address open binds nothing either, whatever the
        // probe says.
        let unopened = Arc::new(TestMirrorBinder::default());
        let registry = BoxRegistry::new(SUBNET)
            .with_mirror_binder(Arc::clone(&unopened) as Arc<dyn MirrorBinder>);
        registry.node_mirror().set_range_probe(true);
        assert!(registry.admit_host_ip_box(mirror_session(1), None));
        assert_eq!(
            registry.mirror_notice(listening(port)),
            MirrorOutcome::Waiting
        );
        assert!(unopened.calls().is_empty());
    }

    /// NET-138: a host port already held at the node's address is a
    /// collision. The mirror records it for the surfaces that list it, and
    /// never tries another port or another address.
    #[test]
    fn mirror_reports_an_occupied_host_port_and_never_remaps() {
        let (registry, binder) = mirror_registry(true);
        let node = mirror_address();
        // The test binder's listeners stand on `127.0.0.1`, so the holder
        // does too ([`TestMirrorBinder`]).
        let holder =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a holder on the host");
        let port = holder.local_addr().expect("the holder's address").port();

        assert_eq!(
            registry.mirror_notice(listening(port)),
            MirrorOutcome::Collided
        );
        assert_eq!(
            binder.calls(),
            vec![("bind", node, port)],
            "one bind, at the noticed port and the node's address only"
        );
        assert!(binder.open().is_empty());
        assert_eq!(registry.node_mirror().collisions(), vec![port]);
        assert!(registry.node_mirror().bound_ports().is_empty());
        // The refused notice holds nothing: a probe pass binds nothing at
        // the port, and the guest sends the notice again.
        registry.node_mirror().set_range_probe(false);
        registry.node_mirror().set_range_probe(true);
        assert_eq!(
            binder.calls().len(),
            1,
            "a refused notice is not bound later"
        );

        // Once the holder is gone, the next notice binds the same port.
        drop(holder);
        assert_eq!(
            registry.mirror_notice(listening(port)),
            MirrorOutcome::Bound
        );
        assert_eq!(binder.open(), vec![(node, port)]);
        assert!(registry.node_mirror().collisions().is_empty());

        // A bind a probe pass makes for a held port and that collides
        // stays held, and the next verdict retries it at the same port.
        let (registry, binder) = mirror_registry(false);
        let holder =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a holder on the host");
        let port = holder.local_addr().expect("the holder's address").port();
        assert_eq!(
            registry.mirror_notice(listening(port)),
            MirrorOutcome::Waiting
        );
        registry.node_mirror().set_range_probe(true);
        assert_eq!(registry.node_mirror().collisions(), vec![port]);
        assert!(binder.open().is_empty());
        drop(holder);
        registry.node_mirror().set_range_probe(true);
        assert_eq!(binder.open(), vec![(node, port)]);
        assert!(
            binder
                .calls()
                .iter()
                .all(|(_, at, held)| *at == node && *held == port),
            "the retry binds the same port at the same address"
        );
    }

    /// A [`TestMirrorBinder`] whose host refuses the first `refusals`
    /// undos, as a switch that answers an error does.
    #[derive(Debug, Default)]
    struct RefusingBinder {
        inner: TestMirrorBinder,
        refusals: AtomicU32,
    }

    impl MirrorBinder for RefusingBinder {
        fn bind(&self, address: Ipv4Addr, port: u16) -> Result<(), MirrorBindError> {
            self.inner.bind(address, port)
        }

        fn unbind(&self, address: Ipv4Addr, port: u16) -> MirrorUnbind {
            let refused = self
                .refusals
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                    left.checked_sub(1)
                })
                .is_ok();
            if refused {
                return MirrorUnbind::Refused("HTTP 500".to_string());
            }
            self.inner.unbind(address, port)
        }
    }

    /// NET-138: an undo the host refused is owed, and the mirror retries
    /// it with its next change, so the bind does not outlive its listener.
    #[test]
    fn mirror_retries_an_undo_the_host_refused() {
        let binder = Arc::new(RefusingBinder {
            refusals: AtomicU32::new(1),
            ..RefusingBinder::default()
        });
        let registry = BoxRegistry::new(SUBNET)
            .with_mirror_binder(Arc::clone(&binder) as Arc<dyn MirrorBinder>);
        registry.register_node_namespace(7654);
        registry
            .open_node_mirror(mirror_address())
            .expect("the mirror opens");
        registry.node_mirror().set_range_probe(true);
        assert!(registry.admit_host_ip_box(mirror_session(1), None));
        let port = free_port();
        assert_eq!(
            registry.mirror_notice(listening(port)),
            MirrorOutcome::Bound
        );
        assert_eq!(
            registry.mirror_notice(stopped(port)),
            MirrorOutcome::Unbound
        );
        assert_eq!(
            binder.inner.open(),
            vec![(mirror_address(), port)],
            "the refused undo leaves the bind standing"
        );
        registry.node_mirror().set_range_probe(true);
        assert!(
            binder.inner.open().is_empty(),
            "the next change retries the undo"
        );
    }

    /// NET-138: the per-node caps, at their working values. Listening
    /// notices past the rate are dropped and counted, a stop notice is
    /// never refused, and a new port past the bind cap is refused.
    #[test]
    fn mirror_caps_notices_and_binds() {
        let (registry, binder) = mirror_registry(false);
        let mirror = registry.node_mirror();
        let start = Instant::now();
        for port in 0..MIRROR_NOTICES_PER_SECOND {
            let port = 20_000 + u16::try_from(port).expect("a small count");
            assert_eq!(
                mirror.notice(listening(port), &BTreeSet::new(), start),
                MirrorOutcome::Waiting
            );
        }
        assert_eq!(
            mirror.notice(listening(30_000), &BTreeSet::new(), start),
            MirrorOutcome::Capped
        );
        assert_eq!(mirror.notices_dropped_by_rate(), 1);
        assert_eq!(
            mirror.notice(stopped(20_000), &BTreeSet::new(), start),
            MirrorOutcome::Unbound,
            "a stop notice is never refused by the rate"
        );

        let mut at = start + MIRROR_NOTICE_WINDOW;
        let mut port = 40_000;
        while mirror.notice(listening(port), &BTreeSet::new(), at) == MirrorOutcome::Waiting {
            port += 1;
            at += MIRROR_NOTICE_WINDOW;
        }
        assert_eq!(
            mirror.notice(listening(port), &BTreeSet::new(), at + MIRROR_NOTICE_WINDOW),
            MirrorOutcome::Capped,
            "a new port past the bind cap is refused"
        );
        assert_eq!(
            usize::from(port - 40_000) + MIRROR_NOTICES_PER_SECOND - 1,
            MIRRORED_BINDS_CAP
        );
        assert!(binder.calls().is_empty());
    }

    // BEP-043: the destroy of a host_ip box that declared a credentialed
    // upstream revokes the id its registration minted, as the destroy of an
    // own-address box does: a `revoke_box` line and then a `forget_box`
    // line. The id stays in the id set, so no later mint takes it.
    #[test]
    fn retiring_a_host_ip_grant_box_revokes_its_minted_id() {
        let registry = BoxRegistry::new(SUBNET);
        let id = registry
            .register_host_ip_box_as("agent", [0x5a; 16])
            .expect("no record holds the id");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let server = stub_control(&path, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        let wired = registry.clone().with_proxy_control(Some(path));
        let session = boxes::SessionId::from_bytes(id);
        assert!(wired.admit_host_ip_box_with_lane(session, None, true));

        assert!(wired.retire_host_ip_box(session, HostIpBoxEnd::Destroyed));
        let hex = "5a".repeat(16);
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "revoke_box", "box_id": hex}),
                serde_json::json!({"op": "forget_box", "box_id": hex}),
            ]
        );
        assert!(
            wired.holds_host_ip_id(id),
            "the revoked id stays in the id set"
        );
        assert_eq!(wired.host_ip_id_for("agent"), None);
    }

    // BEP-043: a stop is not a destroy. A restart brings the stopped box
    // back under the same id, so the retire of a stopped grant box sends
    // the proxy nothing and its id stays in the id set. The destroy that
    // follows the stop finds no rules, and still revokes the id.
    #[test]
    fn retiring_a_stopped_host_ip_grant_box_sends_no_revocation() {
        let registry = BoxRegistry::new(SUBNET);
        let id = registry
            .register_host_ip_box_as("paused", [0x4e; 16])
            .expect("no record holds the id");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let wired = registry.clone().with_proxy_control(Some(path.clone()));
        let session = boxes::SessionId::from_bytes(id);
        assert!(wired.admit_host_ip_box_with_lane(session, None, true));

        assert!(wired.retire_host_ip_box(session, HostIpBoxEnd::Stopped));
        assert!(
            !revocation_spawned(id),
            "the stop of a grant box revokes nothing"
        );
        assert_eq!(
            listener.accept().map(|_| ()).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the stop of a grant box sends nothing to the proxy"
        );
        assert!(wired.holds_host_ip_id(id), "the stopped box keeps its id");

        drop(listener);
        std::fs::remove_file(&path).unwrap();
        let server = stub_control(&path, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        assert!(!wired.retire_host_ip_box(session, HostIpBoxEnd::Destroyed));
        let hex = "4e".repeat(16);
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "revoke_box", "box_id": hex}),
                serde_json::json!({"op": "forget_box", "box_id": hex}),
            ],
            "the destroy of the stopped box revokes its id"
        );
    }

    // BEP-043: the guest's report that a grant box's run ended revokes the
    // box's id at the proxy, as a destroy does, and keeps its id. An id the
    // host holds no credentialed lane for sends nothing.
    #[test]
    fn an_ended_run_of_a_grant_box_revokes_its_id() {
        let registry = BoxRegistry::new(SUBNET);
        let id = registry
            .register_host_ip_box_as("ran", [0x5c; 16])
            .expect("no record holds the id");
        let plain = registry
            .register_host_ip_box_as("plain", [0x5d; 16])
            .expect("no record holds the id");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let server = stub_control(&path, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        let wired = registry.clone().with_proxy_control(Some(path));
        assert!(wired.admit_host_ip_box_with_lane(boxes::SessionId::from_bytes(id), None, true));
        assert!(wired.admit_host_ip_box_with_lane(
            boxes::SessionId::from_bytes(plain),
            None,
            false
        ));

        assert!(!wired.revoke_ended_run(plain), "a box with no lane");
        assert!(
            !wired.revoke_ended_run([0x5e; 16]),
            "an id the host never minted"
        );
        assert!(wired.revoke_ended_run(id));
        assert!(revocation_spawned(id), "the ended run revokes");
        assert!(!revocation_spawned(plain));
        let hex = "5c".repeat(16);
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "revoke_box", "box_id": hex}),
                serde_json::json!({"op": "forget_box", "box_id": hex}),
            ],
            "the ended run revokes its id"
        );
        assert!(wired.holds_host_ip_id(id), "the ended box keeps its id");
    }

    // BEP-043: a grant box the guest stopped has its rules set aside by a
    // reconcile, and a client's destroy of it still revokes its id.
    #[test]
    fn a_destroyed_dormant_grant_box_revokes_its_id() {
        let registry = BoxRegistry::new(SUBNET);
        let id = registry
            .register_host_ip_box_as("asleep", [0x3d; 16])
            .expect("no record holds the id");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let server = stub_control(&path, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        let wired = registry.clone().with_proxy_control(Some(path));
        let session = boxes::SessionId::from_bytes(id);
        assert!(wired.admit_host_ip_box_with_lane(session, None, true));
        let guest = BTreeMap::from([(session, boxes::BoxState::Stopped)]);
        let outcome = wired.reconcile_host_ip_boxes(
            &guest,
            wired.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert_eq!(outcome.dropped, vec![session], "the rules go dormant");

        assert!(!wired.retire_host_ip_box(session, HostIpBoxEnd::Destroyed));
        assert!(
            revocation_spawned(id),
            "the destroy of the dormant box revokes"
        );
        let hex = "3d".repeat(16);
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "revoke_box", "box_id": hex}),
                serde_json::json!({"op": "forget_box", "box_id": hex}),
            ],
            "the destroy of the dormant box revokes its id"
        );
    }

    // BEP-043: the stop of a grant box whose rules a reconcile set aside
    // revokes nothing, and the destroy that follows revokes its id.
    #[test]
    fn a_stopped_dormant_grant_box_revokes_at_its_destroy() {
        let registry = BoxRegistry::new(SUBNET);
        let id = registry
            .register_host_ip_box_as("dozing", [0x2e; 16])
            .expect("no record holds the id");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let wired = registry.clone().with_proxy_control(Some(path.clone()));
        let session = boxes::SessionId::from_bytes(id);
        assert!(wired.admit_host_ip_box_with_lane(session, None, true));
        let guest = BTreeMap::from([(session, boxes::BoxState::Stopped)]);
        let outcome = wired.reconcile_host_ip_boxes(
            &guest,
            wired.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert_eq!(outcome.dropped, vec![session], "the rules go dormant");

        assert!(!wired.retire_host_ip_box(session, HostIpBoxEnd::Stopped));
        assert!(
            !revocation_spawned(id),
            "the stop of a dormant grant box revokes nothing"
        );
        assert_eq!(
            listener.accept().map(|_| ()).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the stop of a dormant grant box sends nothing to the proxy"
        );

        drop(listener);
        std::fs::remove_file(&path).unwrap();
        let server = stub_control(&path, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        assert!(!wired.retire_host_ip_box(session, HostIpBoxEnd::Destroyed));
        assert!(
            revocation_spawned(id),
            "the destroy of the stopped dormant box revokes"
        );
        let hex = "2e".repeat(16);
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "revoke_box", "box_id": hex}),
                serde_json::json!({"op": "forget_box", "box_id": hex}),
            ],
            "the destroy of the stopped dormant box revokes its id"
        );
    }

    // BEP-043: a grant box the VM no longer lists was destroyed there with
    // no retire from a client. The reconcile revokes its id, for a box
    // whose rules were resident and for one whose rules were set aside.
    #[test]
    fn a_grant_box_the_vm_destroyed_revokes_its_id() {
        let registry = BoxRegistry::new(SUBNET);
        let resident = registry
            .register_host_ip_box_as("gone", [0x1c; 16])
            .expect("no record holds the id");
        let dormant = registry
            .register_host_ip_box_as("gone-later", [0x1d; 16])
            .expect("no record holds the id");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let server = stub_control(&path, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        let wired = registry.clone().with_proxy_control(Some(path.clone()));
        let first = boxes::SessionId::from_bytes(resident);
        let second = boxes::SessionId::from_bytes(dormant);
        assert!(wired.admit_host_ip_box_with_lane(first, None, true));
        assert!(wired.admit_host_ip_box_with_lane(second, None, true));
        let guest = BTreeMap::from([(second, boxes::BoxState::Stopped)]);
        let outcome = wired.reconcile_host_ip_boxes(
            &guest,
            wired.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert_eq!(outcome.dropped, vec![first, second]);
        assert!(revocation_spawned(resident), "the destroyed box revokes");
        assert!(!revocation_spawned(dormant), "the stopped box keeps its id");
        let hex = "1c".repeat(16);
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "revoke_box", "box_id": hex}),
                serde_json::json!({"op": "forget_box", "box_id": hex}),
            ]
        );
        assert!(wired.holds_host_ip_id(resident), "the revoked id stays");
        assert_eq!(wired.host_ip_id_for("gone"), None);

        std::fs::remove_file(&path).unwrap();
        let server = stub_control(&path, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        wired.reconcile_host_ip_boxes(
            &BTreeMap::new(),
            wired.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert!(revocation_spawned(dormant), "the set-aside box revokes");
        let hex = "1d".repeat(16);
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "revoke_box", "box_id": hex}),
                serde_json::json!({"op": "forget_box", "box_id": hex}),
            ]
        );
        assert_eq!(wired.host_ip_id_for("gone-later"), None);
    }

    // BEP-043: a grant box's minted id and its credentialed lane persist
    // beside the registry file. After a VM host daemon restart the destroy
    // of the box finds no rules, and still revokes its id at the proxy.
    #[test]
    fn restarted_registry_revokes_a_destroyed_grant_box_id() {
        let dir = tempfile::tempdir().unwrap();
        let before = persisted_registry(&dir);
        let id = before
            .register_host_ip_box_as("agent", [0x6a; 16])
            .expect("no record holds the id");
        let session = boxes::SessionId::from_bytes(id);
        assert!(before.admit_host_ip_box_with_lane(session, None, true));
        drop(before);

        let sock = dir.path().join("control.sock");
        let server = stub_control(&sock, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        let after = BoxRegistry::new(SUBNET)
            .with_proxy_control(Some(sock))
            .persisting_to(dir.path().join(REGISTRY_FILE));
        assert!(after.holds_host_ip_id(id), "the reloaded id is held");
        assert!(after.holds_host_ip_boxes());
        assert!(
            !after.retire_host_ip_box(session, HostIpBoxEnd::Destroyed),
            "a restart holds no rules for the box"
        );
        assert!(
            revocation_spawned(id),
            "the destroy revokes the reloaded id"
        );
        let hex = "6a".repeat(16);
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "revoke_box", "box_id": hex}),
                serde_json::json!({"op": "forget_box", "box_id": hex}),
            ]
        );
        let file: HostIpIdsFile = serde_json_lenient::from_slice(
            &std::fs::read(dir.path().join(HOST_IP_IDS_FILE)).expect("the id file reads"),
        )
        .expect("the id file parses");
        assert_eq!(file.ids, vec![boxes::BoxId::from_bytes(id)]);
        assert!(
            file.credentialed.is_empty(),
            "the destroyed box's id leaves the credentialed set"
        );
    }

    // NET-085: a host_ip box's declared policy and lane persist beside the
    // id file. After a VM host daemon restart they come back set aside, and
    // the first reconcile that finds the guest runs the box puts its rules
    // back in the union with no client admit. A box the guest does not list
    // is forgotten, and a box a client retired does not come back.
    #[test]
    fn host_ip_box_rules_survive_a_restart_and_rejoin_on_resume() {
        let dir = tempfile::tempdir().unwrap();
        let before = persisted_registry(&dir);
        let policy = EgressPolicy {
            allow_protocols: Some(vec![IpProto::Tcp]),
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            allow_dns_hosts: Some(vec!["example.com".to_string()]),
            deny_subnets: None,
        };
        let resumed = boxes::SessionId::from_bytes(
            before
                .register_host_ip_box_as("resumed", [0x7a; 16])
                .expect("no record holds the id"),
        );
        let destroyed = boxes::SessionId::from_bytes(
            before
                .register_host_ip_box_as("destroyed", [0x7b; 16])
                .expect("no record holds the id"),
        );
        let retired = boxes::SessionId::from_bytes(
            before
                .register_host_ip_box_as("retired", [0x7c; 16])
                .expect("no record holds the id"),
        );
        assert!(before.admit_host_ip_box_with_lane(resumed, Some(&policy), true));
        assert!(before.admit_host_ip_box(destroyed, None));
        assert!(before.admit_host_ip_box(retired, None));
        assert!(before.retire_host_ip_box(retired, HostIpBoxEnd::Stopped));
        let held = before.table().host_ip_boxes();
        let expected = held
            .iter()
            .find(|rules| rules.session_id() == resumed)
            .expect("the resumed box is resident")
            .clone();
        drop(held);
        drop(before);

        let after = persisted_registry(&dir);
        assert!(
            after.table().host_ip_boxes().is_empty(),
            "a reloaded box admits nothing until the VM runs it"
        );
        assert!(after.holds_host_ip_boxes(), "the reloaded rules are held");
        let mark = after.host_ip_admit_mark();
        let guest = BTreeMap::from([
            (resumed, boxes::BoxState::Active),
            (retired, boxes::BoxState::Active),
        ]);
        let outcome = after.reconcile_host_ip_boxes(&guest, mark, HostIpReconcileTrigger::Timer);
        assert_eq!(
            outcome.admitted,
            vec![resumed],
            "the resumed box rejoins the union, and the retired box does not"
        );
        assert_eq!(
            after.host_ip_admit_mark(),
            mark,
            "no client admitted the box again"
        );
        let union = after.table().host_ip_boxes();
        assert_eq!(union.len(), 1);
        assert_eq!(
            *union[0], *expected,
            "the reloaded rules equal the admitted ones, lane included"
        );
        assert!(union[0].declares_credentialed_upstream());

        let file: HostIpRulesFile = serde_json_lenient::from_slice(
            &std::fs::read(dir.path().join(HOST_IP_RULES_FILE)).expect("the rules file reads"),
        )
        .expect("the rules file parses");
        let sessions: Vec<_> = file.boxes.iter().map(|entry| entry.session).collect();
        assert_eq!(
            sessions,
            vec![resumed],
            "the box the guest no longer lists is forgotten"
        );
        assert_eq!(file.boxes[0].declared.as_ref(), Some(&policy));

        let path = dir.path().join(HOST_IP_RULES_FILE);
        std::fs::write(&path, b"not json").unwrap();
        let unusable = persisted_registry(&dir);
        let outcome = unusable.reconcile_host_ip_boxes(
            &BTreeMap::from([(resumed, boxes::BoxState::Active)]),
            unusable.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert!(
            outcome.admitted.is_empty(),
            "an unusable rules file reloads no rules"
        );
        assert!(!path.exists(), "the unusable file is moved");
    }

    // NET-085: a failed write of the rules fails closed. The earlier file
    // still lists a box a client retired since, so it is removed, and a
    // restart does not bring the retired box back.
    #[test]
    fn host_ip_box_rules_write_failure_on_retire_reloads_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let before = persisted_registry(&dir);
        let retired = boxes::SessionId::from_bytes(
            before
                .register_host_ip_box_as("retired", [0x7d; 16])
                .expect("no record holds the id"),
        );
        assert!(before.admit_host_ip_box(retired, None));
        let path = dir.path().join(HOST_IP_RULES_FILE);
        assert!(path.exists(), "the admit persists the rules");
        // A directory where the write puts its temporary file makes the
        // write fail.
        let blocker = path.with_extension("json.tmp");
        std::fs::create_dir(&blocker).unwrap();
        assert!(before.retire_host_ip_box(retired, HostIpBoxEnd::Stopped));
        assert!(!path.exists(), "a failed write removes the stale file");
        drop(before);
        std::fs::remove_dir(&blocker).unwrap();

        let after = persisted_registry(&dir);
        let outcome = after.reconcile_host_ip_boxes(
            &BTreeMap::from([(retired, boxes::BoxState::Active)]),
            after.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert!(
            outcome.admitted.is_empty(),
            "a retired box does not come back after a failed write"
        );
    }

    // BEP-082: the ids a registry minted persist, so the registry of the
    // next VM host daemon run refuses a mint that takes one of them. An
    // unusable id file is set aside and reloads no id.
    #[test]
    fn restarted_registry_never_mints_an_id_it_minted_before() {
        let dir = tempfile::tempdir().unwrap();
        let before = persisted_registry(&dir);
        let id = before
            .register_host_ip_box_as("first", [0x6b; 16])
            .expect("no record holds the id");
        drop(before);

        let after = persisted_registry(&dir);
        assert!(after.holds_host_ip_id(id), "the reloaded id is held");
        assert!(
            matches!(
                after.register_host_ip_box_as("second", id),
                Err(AllocationError::CollidingBoxId { id: refused }) if refused == id
            ),
            "a mint of an id minted before the restart is refused"
        );

        let path = dir.path().join(HOST_IP_IDS_FILE);
        std::fs::write(&path, b"not json").unwrap();
        let unusable = persisted_registry(&dir);
        assert!(
            !unusable.holds_host_ip_id(id),
            "an unusable file reloads no id"
        );
        assert!(!path.exists(), "the unusable file is moved");
        let aside = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{HOST_IP_IDS_FILE}.unusable-"))
            });
        assert!(aside, "the unusable file is set aside");
    }

    // BEP-043: a grant box a client stopped holds no rules, so a reconcile
    // that finds the VM no longer lists it revokes its id from the
    // credentialed set. A reconcile that still lists it revokes nothing.
    #[test]
    fn a_stopped_grant_box_the_vm_destroyed_revokes_its_id() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        let registry = BoxRegistry::new(SUBNET).with_proxy_control(Some(sock.clone()));
        let id = registry
            .register_host_ip_box_as("stopped", [0x6c; 16])
            .expect("no record holds the id");
        let session = boxes::SessionId::from_bytes(id);
        assert!(registry.admit_host_ip_box_with_lane(session, None, true));
        assert!(registry.retire_host_ip_box(session, HostIpBoxEnd::Stopped));
        assert!(registry.holds_host_ip_boxes());

        let guest = BTreeMap::from([(session, boxes::BoxState::Stopped)]);
        registry.reconcile_host_ip_boxes(
            &guest,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert!(
            !revocation_spawned(id),
            "a box the VM still lists keeps its id"
        );

        let server = stub_control(&sock, &["{\"ok\":true}\n", "{\"ok\":true}\n"]);
        registry.reconcile_host_ip_boxes(
            &BTreeMap::new(),
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert!(revocation_spawned(id), "the destroyed stopped box revokes");
        let hex = "6c".repeat(16);
        assert_eq!(
            server.join().unwrap(),
            [
                serde_json::json!({"op": "revoke_box", "box_id": hex}),
                serde_json::json!({"op": "forget_box", "box_id": hex}),
            ]
        );
        assert!(registry.holds_host_ip_id(id), "the revoked id stays");
    }

    // BEP-043: a box with no credentialed upstream that the VM destroyed
    // holds no grant, so the reconcile sends the proxy nothing.
    #[test]
    fn a_plain_box_the_vm_destroyed_sends_no_revocation() {
        let registry = BoxRegistry::new(SUBNET);
        let id = registry
            .register_host_ip_box_as("bare", [0x0e; 16])
            .expect("no record holds the id");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let wired = registry.clone().with_proxy_control(Some(path));
        let session = boxes::SessionId::from_bytes(id);
        assert!(wired.admit_host_ip_box_with_lane(session, None, false));
        let outcome = wired.reconcile_host_ip_boxes(
            &BTreeMap::new(),
            wired.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert_eq!(outcome.dropped, vec![session]);
        assert!(!revocation_spawned(id));
        assert_eq!(
            listener.accept().map(|_| ()).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the end of a box with no grant sends nothing to the proxy"
        );
    }

    // BEP-043: a host_ip box with no credentialed upstream holds no grant,
    // so its end sends the proxy nothing. Neither does the end of a
    // credentialed box under an id this registry did not mint.
    #[test]
    fn retiring_a_host_ip_box_with_no_grant_sends_no_revocation() {
        let registry = BoxRegistry::new(SUBNET);
        let id = registry
            .register_host_ip_box_as("plain", [0x6b; 16])
            .expect("no record holds the id");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let wired = registry.clone().with_proxy_control(Some(path));

        let plain = boxes::SessionId::from_bytes(id);
        assert!(wired.admit_host_ip_box_with_lane(plain, None, false));
        assert!(wired.retire_host_ip_box(plain, HostIpBoxEnd::Destroyed));
        let unminted = boxes::SessionId::from_bytes([0x7c; 16]);
        assert!(wired.admit_host_ip_box_with_lane(unminted, None, true));
        assert!(wired.retire_host_ip_box(unminted, HostIpBoxEnd::Destroyed));

        // The retire decides to revoke before it returns, so the record of
        // spawned revocations answers with no wait.
        assert!(!revocation_spawned(id));
        assert!(!revocation_spawned([0x7c; 16]));
        assert_eq!(
            listener.accept().map(|_| ()).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the end of a box with no grant sends nothing to the proxy"
        );
        assert!(wired.holds_host_ip_id(id));
    }

    // BEP-082: a rename withdraws the old registration name by the box's
    // id. The box stays admitted under its id, and a new grant box under
    // the old name takes a fresh id. The first id stays in the minted set,
    // so no later mint takes it.
    #[test]
    fn a_renamed_host_ip_grant_box_frees_its_old_name_for_a_fresh_id() {
        let registry = BoxRegistry::new(SUBNET);
        let first = registry
            .register_host_ip_box_as("web", [0x2f; 16])
            .expect("no record holds the id");
        let session = boxes::SessionId::from_bytes(first);
        assert!(registry.admit_host_ip_box_with_lane(session, None, true));
        assert!(
            matches!(
                registry.register_host_ip_box_as("web", [0x30; 16]),
                Err(AllocationError::NameAlreadyHeld { .. })
            ),
            "an admitted box holds its registration name"
        );

        assert!(registry.withdraw_host_ip_name("web", first));
        assert!(!revocation_spawned(first), "the withdraw revokes nothing");
        assert!(!registry.host_ip_id_is_named(first));

        let fresh = registry
            .register_host_ip_box_as("web", [0x31; 16])
            .expect("the old name is free once withdrawn");
        assert_ne!(fresh, first, "a new box under the name takes a fresh id");
        assert_eq!(registry.host_ip_id_for("web"), Some(fresh));
        assert!(
            registry.holds_host_ip_id(first),
            "the renamed box's id stays in the minted set"
        );
    }

    /// A policy that admits one documentation subnet, the reach only the
    /// box declared.
    fn one_subnet_policy() -> EgressPolicy {
        EgressPolicy {
            allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
            allow_dns_hosts: None,
            allow_protocols: None,
            deny_subnets: None,
        }
    }

    fn resident_sessions(registry: &BoxRegistry) -> Vec<boxes::SessionId> {
        registry
            .table()
            .host_ip_boxes()
            .iter()
            .map(|rules| rules.session_id())
            .collect()
    }

    /// NET-085: a `host_ip` box the in-VM daemon stops, exits or reaps,
    /// with no client of this host retiring it, leaves the union the gate
    /// decides box-marked frames by. A box the guest still runs stays.
    #[test]
    fn host_ip_rules_retired_when_guest_no_longer_runs_box() {
        let registry = BoxRegistry::new(SUBNET);
        let (stopped_box, exited_box, reaped_box, live_box) = (
            mirror_session(1),
            mirror_session(2),
            mirror_session(3),
            mirror_session(4),
        );
        for session in [stopped_box, exited_box, reaped_box, live_box] {
            assert!(registry.admit_host_ip_box(session, Some(&one_subnet_policy())));
        }
        assert!(registry.holds_host_ip_boxes());

        let guest = BTreeMap::from([
            (stopped_box, boxes::BoxState::Stopped),
            (exited_box, boxes::BoxState::Exited),
            (live_box, boxes::BoxState::Active),
        ]);
        let outcome = registry.reconcile_host_ip_boxes(
            &guest,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert_eq!(outcome.dropped, vec![stopped_box, exited_box, reaped_box]);
        assert!(outcome.admitted.is_empty());
        assert_eq!(resident_sessions(&registry), vec![live_box]);

        // The same list again changes nothing.
        assert!(
            registry
                .reconcile_host_ip_boxes(
                    &guest,
                    registry.host_ip_admit_mark(),
                    HostIpReconcileTrigger::BoxEvent
                )
                .is_empty()
        );

        // The last running box goes: the union is empty, so the gate drops
        // every box-marked frame.
        let guest = BTreeMap::from([(live_box, boxes::BoxState::Stopped)]);
        let outcome = registry.reconcile_host_ip_boxes(
            &guest,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert_eq!(outcome.dropped, vec![live_box]);
        assert!(resident_sessions(&registry).is_empty());
        assert!(registry.table().host_ip_cohort().is_none());

        // A client retire also forgets the rules a reconcile set aside.
        assert!(!registry.retire_host_ip_box(live_box, HostIpBoxEnd::Destroyed));
        assert!(!registry.holds_host_ip_boxes());

        // A list read before a client admit predates the box: that pass
        // leaves the box's rules alone, and the next list decides.
        let created = mirror_session(5);
        let mark = registry.host_ip_admit_mark();
        let stale = BTreeMap::new();
        assert!(registry.admit_host_ip_box(created, Some(&one_subnet_policy())));
        assert!(
            registry
                .reconcile_host_ip_boxes(&stale, mark, HostIpReconcileTrigger::BoxEvent)
                .is_empty(),
            "a box admitted after the list read survives that pass"
        );
        assert_eq!(resident_sessions(&registry), vec![created]);
        let outcome = registry.reconcile_host_ip_boxes(
            &stale,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert_eq!(outcome.dropped, vec![created]);
        assert!(!registry.holds_host_ip_boxes());
    }

    /// NET-085 with BOX-025: a box a reconcile dropped because it stopped
    /// rejoins the union with its own rules once the guest runs it again.
    /// A box the guest stopped listing is forgotten and never comes back.
    #[test]
    fn host_ip_box_running_again_is_readmitted() {
        let registry = BoxRegistry::new(SUBNET);
        let (resumed, reaped) = (mirror_session(1), mirror_session(2));
        assert!(registry.admit_host_ip_box(resumed, Some(&one_subnet_policy())));
        assert!(registry.admit_host_ip_box(reaped, None));
        let held = registry.table().host_ip_boxes()[0].egress().clone();

        let stopped = BTreeMap::from([(resumed, boxes::BoxState::Stopped)]);
        let outcome = registry.reconcile_host_ip_boxes(
            &stopped,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert_eq!(outcome.dropped, vec![resumed, reaped]);
        assert!(resident_sessions(&registry).is_empty());
        assert!(registry.holds_host_ip_boxes());

        let running = BTreeMap::from([
            (resumed, boxes::BoxState::Active),
            (reaped, boxes::BoxState::Active),
        ]);
        let outcome = registry.reconcile_host_ip_boxes(
            &running,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert_eq!(outcome.admitted, vec![resumed]);
        assert!(outcome.dropped.is_empty());
        assert_eq!(
            resident_sessions(&registry),
            vec![resumed],
            "a box the guest stopped listing is not admitted again on the guest's word"
        );
        assert_eq!(
            registry.table().host_ip_boxes()[0].egress(),
            &held,
            "the box rejoins with the rules the host client admitted"
        );
    }

    /// NET-085 with BOX-025: a resume admits a stopped box before the
    /// attach starts it. A pass whose mark follows that admit and whose list
    /// still says `stopped` drops the box: a stopped box keeps no egress.
    /// Its rules are set aside, and the next pass that lists it `active`
    /// admits it again with them.
    #[test]
    fn host_ip_box_running_again_is_readmitted_after_a_drop_on_a_stopped_list() {
        let registry = BoxRegistry::new(SUBNET);
        let resumed = mirror_session(1);
        let before_admit = registry.host_ip_admit_mark();
        assert!(registry.admit_host_ip_box(resumed, Some(&one_subnet_policy())));
        let held = registry.table().host_ip_boxes()[0].egress().clone();

        let stopped = BTreeMap::from([(resumed, boxes::BoxState::Stopped)]);
        let outcome = registry.reconcile_host_ip_boxes(
            &stopped,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert_eq!(
            outcome.dropped,
            vec![resumed],
            "a stopped box keeps no egress"
        );
        assert!(resident_sessions(&registry).is_empty());
        assert!(registry.holds_host_ip_boxes(), "its rules are set aside");
        assert!(
            registry.host_ip_admitted_after(&outcome.dropped, before_admit),
            "the thread runs one more pass for a box admitted since the last one"
        );

        let running = BTreeMap::from([(resumed, boxes::BoxState::Active)]);
        let outcome = registry.reconcile_host_ip_boxes(
            &running,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert_eq!(outcome.admitted, vec![resumed]);
        assert_eq!(resident_sessions(&registry), vec![resumed]);
        assert_eq!(
            registry.table().host_ip_boxes()[0].egress(),
            &held,
            "the box rejoins with the rules the host client admitted"
        );
    }

    /// NET-085 with BEP-082: a box a reconcile set aside because it stopped
    /// holds no admitted row, so a new box can take its name once the
    /// unadmitted bound passes. A resume runs under the box id, not the name.
    #[test]
    fn host_ip_rules_retired_when_guest_no_longer_runs_box_withdraws_only_an_ended_name() {
        let registry = BoxRegistry::new(SUBNET);
        let id = registry
            .register_host_ip_box("held")
            .expect("a fresh name registers");
        let session = boxes::SessionId::from_bytes(id);
        assert!(registry.admit_host_ip_box(session, Some(&one_subnet_policy())));

        let stopped = BTreeMap::from([(session, boxes::BoxState::Stopped)]);
        let outcome = registry.reconcile_host_ip_boxes(
            &stopped,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::Timer,
        );
        assert_eq!(outcome.dropped, vec![session]);
        assert_eq!(
            registry.host_ip_id_for("held"),
            Some(id),
            "a stopped box keeps its name"
        );
        registry.advance_clock(HOST_IP_UNADMITTED_NAME_BOUND);
        let fresh = registry
            .register_host_ip_box("held")
            .expect("a new box can reuse a stopped box's name");
        assert_ne!(fresh, id, "the new box gets a new id");

        let outcome = registry.reconcile_host_ip_boxes(
            &BTreeMap::new(),
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert!(
            outcome.is_empty(),
            "a set-aside box leaves no union to drop"
        );
        assert!(!registry.holds_host_ip_boxes());
        assert_eq!(
            registry.host_ip_id_for("held"),
            Some(fresh),
            "the name stays with the new registration"
        );
        assert!(
            registry.holds_host_ip_id(id),
            "the id stays for the collision check"
        );
    }

    /// The network kernel's configuration, to read.
    fn kernel_of(registry: &BoxRegistry) -> std::sync::RwLockReadGuard<'_, KernelConfig> {
        registry.kernel.read().unwrap()
    }

    /// The index of the kernel's row at `addr`, when one is registered.
    fn kernel_index(registry: &BoxRegistry, addr: Ipv4Addr) -> Option<usize> {
        kernel_of(registry)
            .config()
            .sources
            .index_of(u32::from(addr))
    }

    /// The kernel's name number of the row at `addr`, and the numbers of
    /// the box names it lists.
    fn kernel_names(registry: &BoxRegistry, addr: Ipv4Addr) -> (u32, Vec<u32>) {
        let kernel = kernel_of(registry);
        let index = kernel.config().sources.index_of(u32::from(addr)).unwrap();
        let decl = &kernel.config().decls[index];
        (decl.name_id, decl.names_boxes.clone())
    }

    /// Every row a registration adds and a withdrawal removes, task rows
    /// included, is the network kernel's row too, built from the policy the
    /// row was registered with, and the kernel's configuration never
    /// differs from the registry.
    #[test]
    fn the_kernel_follows_every_row_a_registration_and_a_withdrawal_change() {
        let registry = BoxRegistry::new(SUBNET);
        registry.assert_kernel_in_step();
        let web = Ipv4Addr::new(100, 64, 0, 9);
        let tasks = [Ipv4Addr::new(100, 64, 0, 20), Ipv4Addr::new(100, 64, 0, 21)];
        registry.register(
            BoxRegistration::new("web", web, Ipv4Addr::LOCALHOST)
                .with_task_addresses(tasks)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![IpProto::Tcp]),
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    allow_dns_hosts: Some(vec![
                        "db.min.internal".to_string(),
                        "host.min.internal".to_string(),
                    ]),
                    deny_subnets: Some(vec!["10.1.0.0/16".to_string()]),
                }),
        );
        registry.assert_kernel_in_step();
        let db = Ipv4Addr::new(100, 64, 0, 10);
        registry.register(BoxRegistration::new("db", db, Ipv4Addr::LOCALHOST));
        registry.register_node_namespace(7654);
        registry.assert_kernel_in_step();
        assert_eq!(kernel_of(&registry).config().sources.len(), 5);
        let (db_name, _) = kernel_names(&registry, db);
        assert_eq!(
            kernel_names(&registry, web).1,
            vec![db_name],
            "the listed box has the listing's number"
        );

        assert!(registry.withdraw(web).is_some());
        registry.assert_kernel_in_step();
        assert_eq!(kernel_index(&registry, web), None);
        for task in tasks {
            assert_eq!(
                kernel_index(&registry, task),
                None,
                "a task row leaves with its box"
            );
        }
        assert_eq!(kernel_of(&registry).config().sources.len(), 2);
    }

    /// A registration at an address a row holds restates the kernel's row
    /// in place: the node's port redraw keeps every other row's index, and
    /// the alias holds the new hostname proxy port in place of the old.
    #[test]
    fn a_restate_keeps_every_other_rows_index() {
        let registry = BoxRegistry::new(SUBNET);
        let rows = [Ipv4Addr::new(100, 64, 0, 9), Ipv4Addr::new(100, 64, 0, 10)];
        registry.register(BoxRegistration::new("a", rows[0], Ipv4Addr::LOCALHOST));
        registry.register_node_namespace(7654);
        registry.register(BoxRegistration::new("b", rows[1], Ipv4Addr::LOCALHOST));
        let node = SUBNET.daemon_ip();
        let before: Vec<Option<usize>> = [rows[0], node, rows[1]]
            .into_iter()
            .map(|addr| kernel_index(&registry, addr))
            .collect();
        let held = |port| netcore::alias::Holder { proto: None, port };
        assert!(
            kernel_of(&registry)
                .config()
                .alias
                .held
                .contains(&held(7654))
        );

        registry.register_node_namespace(7655);
        registry.assert_kernel_in_step();
        let after: Vec<Option<usize>> = [rows[0], node, rows[1]]
            .into_iter()
            .map(|addr| kernel_index(&registry, addr))
            .collect();
        assert_eq!(after, before, "no row's index moved");
        let kernel = kernel_of(&registry);
        let alias = &kernel.config().alias.held;
        assert!(alias.contains(&held(7655)));
        assert!(!alias.contains(&held(7654)));
    }

    /// `kernel_config::names_nothing`, which decides the warning's clause,
    /// says what the kernel's own arm says. Over a table of policies, for a
    /// row and for a resident `host_ip` box, it is true exactly when the
    /// kernel refuses an off-zone A query from that row (`RowDns`), or from
    /// the cohort (`CohortDns`), to the resolver, asked through the
    /// configuration the registry keeps. Each entry also states the value
    /// expected by reading, so a failure says which side moved. A row's
    /// policy reaches the kernel as declared; a member's as the egress
    /// default fills it, where an absent list becomes an empty one.
    #[test]
    fn names_nothing_is_true_exactly_when_the_kernel_refuses_an_off_zone_query() {
        use crate::net::kernel_config::{ZONE_APEX_WIRE, names_nothing};
        use netcore::split::{Arm, First};

        let strings = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        let policy = |subnets: Option<&[&str]>, hosts: Option<&[&str]>| EgressPolicy {
            allow_subnets: subnets.map(strings),
            allow_dns_hosts: hosts.map(strings),
            allow_protocols: None,
            deny_subnets: None,
        };
        // (what, declared policy, laned, expected for a row, for a member)
        let table: Vec<(&str, Option<EgressPolicy>, bool, bool, bool)> = vec![
            ("no policy", None, false, false, false),
            (
                "every list absent",
                Some(EgressPolicy::default()),
                false,
                false,
                true,
            ),
            (
                "both lists empty",
                Some(EgressPolicy::deny_all()),
                false,
                true,
                true,
            ),
            (
                "no subnet, the DNS-host list absent",
                Some(policy(Some(&[]), None)),
                false,
                true,
                true,
            ),
            (
                "::/0 alone",
                Some(policy(Some(&["::/0"]), None)),
                false,
                true,
                true,
            ),
            (
                "::/0 beside an IPv4 block",
                Some(policy(Some(&["::/0", "10.0.0.0/8"]), None)),
                false,
                false,
                false,
            ),
            (
                "a DNS host named",
                Some(policy(Some(&[]), Some(&["example.org"]))),
                false,
                false,
                false,
            ),
            (
                "a lane, naming nothing",
                Some(EgressPolicy::deny_all()),
                true,
                true,
                true,
            ),
            (
                "a lane, naming a DNS host",
                Some(policy(Some(&[]), Some(&["example.org"]))),
                true,
                false,
                false,
            ),
        ];
        let query_from = |src: Ipv4Addr| {
            crate::net::dns_pins::tests::udp_payload_frame(
                src,
                40000,
                SUBNET.dns_server(),
                53,
                &crate::net::dns_pins::tests::dns_query("example.org."),
            )
        };
        let arm_of = |registry: &BoxRegistry, frame: &[u8]| match registry
            .kernel_for_tests()
            .config()
            .egress_first(frame, ZONE_APEX_WIRE)
        {
            First::Frame { arm, .. } => arm,
            other => panic!("the query is a whole frame: {other:?}"),
        };
        for (what, declared, laned, row_expected, member_expected) in table {
            // A row at a lease.
            let registry = BoxRegistry::new(SUBNET);
            let lease = Ipv4Addr::new(100, 64, 0, 9);
            let mut registration = BoxRegistration::new("probe", lease, Ipv4Addr::LOCALHOST);
            if let Some(declared) = declared.clone() {
                registration = registration.with_egress_policy(declared);
            }
            if laned {
                registration =
                    registration.with_credentialed_upstream(boxes::CredentialedUpstream::default());
            }
            registry.register(registration);
            let held = registry.kernel_for_tests().row_policy(lease).flatten();
            let said = names_nothing(held.as_ref(), laned, false, "probe");
            let refused = matches!(arm_of(&registry, &query_from(lease)), Arm::RowDns(_));
            assert_eq!(said, row_expected, "{what}, a row: names_nothing");
            assert_eq!(refused, row_expected, "{what}, a row: the kernel's arm");

            // A resident host_ip box, its frames the node address's, marked.
            let registry = BoxRegistry::new(SUBNET);
            registry.register_node_namespace(7654);
            registry
                .table()
                .adopt_node_baseline(&crate::net::NodePlaneBaseline::built_in(SUBNET));
            let member = boxes::SessionId::from_bytes([0x51; 16]);
            assert!(registry.admit_host_ip_box_with_lane(member, declared.as_ref(), laned));
            let filled = registry.host_ip_policy(declared.as_ref());
            let said = names_nothing(filled.as_ref(), laned, true, &member.to_string());
            let marked = crate::net::egress_gate::test_support::box_cohort_frame(query_from(
                SUBNET.daemon_ip(),
            ));
            let refused = matches!(arm_of(&registry, &marked), Arm::CohortDns);
            assert_eq!(said, member_expected, "{what}, a member: names_nothing");
            assert_eq!(
                refused, member_expected,
                "{what}, a member: the kernel's arm"
            );
        }
    }

    /// A registration whose allowed subnets hold an entry the gate does not
    /// enforce (`::/0`) writes one warn line naming the box and the entry;
    /// re-registering the row with the same policy does not write it again,
    /// and nothing is refused. Beside an enforced IPv4 block the line says
    /// nothing more; with `::/0` alone and no DNS host, it also says the box
    /// reaches only names in the box zone.
    #[test]
    fn an_unenforced_subnet_is_said_once_at_registration() {
        const ONLY_ZONE: &str = "the box reaches only names in the box zone through the resolver";
        let (log, _guard) = crate::net::egress_gate::test_support::capture_log();
        let registry = BoxRegistry::new(SUBNET);
        let registration = |name: &str, last: u8, subnets: &[&str]| {
            BoxRegistration::new(name, Ipv4Addr::new(100, 64, 0, last), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_subnets: Some(subnets.iter().map(ToString::to_string).collect()),
                    allow_dns_hosts: None,
                    allow_protocols: None,
                    deny_subnets: None,
                })
        };
        registry.register(registration("sixes", 9, &["::/0", "10.0.0.0/8"]));
        registry.register(registration("sixes", 9, &["::/0", "10.0.0.0/8"]));
        registry.register(registration("only-six", 10, &["::/0"]));
        let logged = log.contents();
        let lines: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("does not enforce these declared subnets"))
            .collect();
        assert_eq!(lines.len(), 2, "one line for each policy: {logged}");
        let beside = lines
            .iter()
            .find(|line| line.contains("namespace=\"sixes\""))
            .expect("the line for the box beside an IPv4 block");
        assert!(
            beside.contains("::/0")
                && !beside.contains("10.0.0.0/8")
                && !beside.contains(ONLY_ZONE),
            "the line names the unenforced entry alone, and nothing more: {beside}"
        );
        let alone = lines
            .iter()
            .find(|line| line.contains("namespace=\"only-six\""))
            .expect("the line for the box with ::/0 alone");
        assert!(
            alone.contains("::/0") && alone.contains(ONLY_ZONE),
            "the line says what the box reaches: {alone}"
        );
        let table = registry.table();
        assert!(
            table.by_source([100, 64, 0, 9]).is_some()
                && table.by_source([100, 64, 0, 10]).is_some(),
            "nothing is refused"
        );
    }

    /// A question written into the DNS table of the row at `addr`, as the
    /// gate will write one, and whether the table still holds it.
    fn ask_at(registry: &BoxRegistry, addr: Ipv4Addr) {
        let asked = registry.kernel_for_tests().with_row_pins(addr, |pins| {
            pins.ask(7, 0x522a, 40000, netcore::time::Instant { ms: 1 })
        });
        assert!(asked.is_some(), "the row at {addr} has tables");
    }

    fn asked_at(registry: &BoxRegistry, addr: Ipv4Addr) -> bool {
        registry
            .kernel_for_tests()
            .with_row_pins(addr, |pins| {
                pins.asked_live(7, 0x522a, 40000, netcore::time::Instant { ms: 2 })
            })
            .unwrap_or(false)
    }

    /// A box's kernel tables exist exactly while a row holds its address:
    /// made empty at its registration, made empty again when it is
    /// registered again, and gone with its withdrawal; the node's and the
    /// cohort's stand beside them, owned as the configuration's spelling
    /// says.
    #[test]
    fn a_rows_tables_exist_exactly_while_a_row_holds_its_address() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let web = Ipv4Addr::new(100, 64, 0, 9);
        registry.register(BoxRegistration::new("web", web, Ipv4Addr::LOCALHOST));
        assert!(registry.admit_host_ip_box(boxes::SessionId::from_bytes([0x61; 16]), None));
        registry.assert_kernel_in_step();

        ask_at(&registry, web);
        assert!(asked_at(&registry, web), "the question is held");
        registry.register(BoxRegistration::new("web", web, Ipv4Addr::LOCALHOST));
        registry.assert_kernel_in_step();
        assert!(
            !asked_at(&registry, web),
            "a row registered again starts empty"
        );

        ask_at(&registry, web);
        assert!(registry.withdraw(web).is_some());
        registry.assert_kernel_in_step();
        assert!(
            registry
                .kernel_for_tests()
                .with_row_pins(web, |_| ())
                .is_none(),
            "a withdrawn row has no tables"
        );
        registry.register(BoxRegistration::new("web", web, Ipv4Addr::LOCALHOST));
        registry.assert_kernel_in_step();
        assert!(
            !asked_at(&registry, web),
            "the next registration starts empty"
        );
    }

    /// The end of a relay makes the tables of each row it carried empty
    /// again, when the row there is still the one it carried; a row whose
    /// box id differs keeps its tables.
    #[test]
    fn a_relays_end_empties_the_tables_of_the_rows_it_carried() {
        let registry = BoxRegistry::new(SUBNET);
        let web = Ipv4Addr::new(100, 64, 0, 9);
        let db = Ipv4Addr::new(100, 64, 0, 10);
        let carried = registry.register(BoxRegistration::new("web", web, Ipv4Addr::LOCALHOST));
        registry.register(BoxRegistration::new("db", db, Ipv4Addr::LOCALHOST));
        ask_at(&registry, web);
        ask_at(&registry, db);
        // A report that names the row's box under another number, as a
        // relay files for the row that stood before a resume, empties
        // nothing.
        registry.table().report_withdrawals(vec![(
            web.octets(),
            carried.box_id(),
            carried.generation() + 1,
        )]);
        assert!(
            asked_at(&registry, web),
            "a row reinstated since the relay marked it keeps its tables"
        );
        registry.table().report_withdrawals(vec![
            (web.octets(), carried.box_id(), carried.generation()),
            (db.octets(), carried.box_id(), carried.generation()),
        ]);
        assert!(
            !asked_at(&registry, web),
            "the carried row's tables are empty again"
        );
        assert!(
            asked_at(&registry, db),
            "a row of another box keeps its tables"
        );
        registry.assert_kernel_in_step();
    }

    /// A box may declare as many DNS hosts as its DNS table holds a name's
    /// quota of admissions for, and no more: the table's own maximum
    /// decides. The registration past it is refused with nothing changed.
    #[test]
    fn a_box_declares_at_most_the_dns_hosts_its_tables_hold() {
        let most = crate::net::kernel_config::most_declared_names();
        assert_eq!(most, 1023, "32,767 admissions at 32 a name");
        let declaring = |name: &str, last: u8, count: usize| {
            BoxRegistration::new(name, Ipv4Addr::new(100, 64, 0, last), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: Some(
                        (0..count).map(|i| format!("h{i}.example.org")).collect(),
                    ),
                    allow_protocols: None,
                    deny_subnets: None,
                })
        };
        let registry = BoxRegistry::new(SUBNET);
        assert!(registry.try_register(declaring("held", 9, most)).is_ok());
        registry.assert_kernel_in_step();
        assert_eq!(
            registry
                .try_register(declaring("refused", 10, most + 1))
                .map(|record| record.switch_addr()),
            Err(AllocationError::KernelRefusedNames {
                names: most + 1,
                most
            })
        );
        assert!(
            registry.table().by_source([100, 64, 0, 10]).is_none(),
            "the refused registration changed nothing"
        );
        registry.assert_kernel_in_step();
    }

    /// A registration at an address the kernel cannot hold, the box's own
    /// or a task row's, is refused before any row changes.
    #[test]
    fn a_registration_the_kernel_cannot_hold_changes_nothing() {
        let registry = BoxRegistry::new(SUBNET);
        let gateway = SUBNET.gateway();
        assert_eq!(
            registry
                .try_register(BoxRegistration::new("gw", gateway, Ipv4Addr::LOCALHOST))
                .map(|record| record.switch_addr()),
            Err(AllocationError::KernelRefusedAddress { addr: gateway })
        );
        let proxy = SUBNET.box_egress_proxy_address();
        let web = Ipv4Addr::new(100, 64, 0, 9);
        assert_eq!(
            registry
                .try_register(
                    BoxRegistration::new("web", web, Ipv4Addr::LOCALHOST)
                        .with_task_addresses([proxy]),
                )
                .map(|record| record.switch_addr()),
            Err(AllocationError::KernelRefusedAddress { addr: proxy })
        );
        assert!(registry.table().is_empty(), "no row was published");
        registry.assert_kernel_in_step();
        assert_eq!(kernel_of(&registry).config().sources.len(), 0);
    }

    /// A rename moves the kernel's row to the new name's number: a box that
    /// lists the new name before the rename matches the renamed box after
    /// it, and the configuration never differs from the registry.
    #[test]
    fn a_rename_gives_the_kernels_row_the_new_names_number() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let registry = persisted_registry(&dir);
        let web = registry
            .register_client_box(client_spec("web"))
            .expect("the plan has an address for the box");
        let api = registry
            .register_client_box(ClientBoxSpec {
                egress: Some(EgressPolicy {
                    allow_dns_hosts: Some(vec!["front.min.internal".to_string()]),
                    ..EgressPolicy::deny_all()
                }),
                ..client_spec("api")
            })
            .expect("the plan has an address for the box");
        registry.assert_kernel_in_step();
        let front = kernel_names(&registry, api.switch_addr()).1[0];
        assert_ne!(kernel_names(&registry, web.switch_addr()).0, front);

        assert_eq!(
            registry.rename_client_box(
                "front",
                web.switch_addr(),
                web.loopback_addr(),
                web.box_id()
            ),
            Ok(Some("web".to_string()))
        );
        registry.assert_kernel_in_step();
        assert_eq!(
            kernel_names(&registry, web.switch_addr()).0,
            front,
            "the renamed box has the number its name was listed by"
        );
    }

    /// The resident `host_ip` boxes are the kernel's members, in session
    /// order, through an admit, a reconcile that sets one aside and brings
    /// it back, and a retire.
    #[test]
    fn the_kernels_members_follow_admit_reconcile_and_retire() {
        let registry = BoxRegistry::new(SUBNET);
        let first = boxes::SessionId::from_bytes([1; 16]);
        let second = boxes::SessionId::from_bytes([2; 16]);
        let names = EgressPolicy {
            allow_dns_hosts: Some(vec!["github.com".to_string()]),
            ..EgressPolicy::deny_all()
        };
        assert!(registry.admit_host_ip_box(second, Some(&names)));
        assert!(registry.admit_host_ip_box_with_lane(first, None, true));
        registry.assert_kernel_in_step();
        {
            let kernel = kernel_of(&registry);
            let members = &kernel.config().members;
            assert_eq!(members.len(), 2);
            assert!(members[0].rules.get().laned, "the first session's member");
            assert!(members[1].resolves_names, "the second session's member");
        }

        let guest = BTreeMap::from([
            (first, boxes::BoxState::Active),
            (second, boxes::BoxState::Stopped),
        ]);
        let outcome = registry.reconcile_host_ip_boxes(
            &guest,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert_eq!(outcome.dropped, vec![second]);
        registry.assert_kernel_in_step();
        assert_eq!(kernel_of(&registry).config().members.len(), 1);

        let guest = BTreeMap::from([
            (first, boxes::BoxState::Active),
            (second, boxes::BoxState::Active),
        ]);
        let outcome = registry.reconcile_host_ip_boxes(
            &guest,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert_eq!(outcome.admitted, vec![second]);
        registry.assert_kernel_in_step();
        assert_eq!(kernel_of(&registry).config().members.len(), 2);

        assert!(registry.retire_host_ip_box(first, HostIpBoxEnd::Stopped));
        registry.assert_kernel_in_step();
        let kernel = kernel_of(&registry);
        assert_eq!(kernel.config().members.len(), 1);
        assert!(kernel.config().members[0].resolves_names);
    }

    /// After every change of the resident `host_ip` boxes (an admit, a
    /// reconcile's drop and its readmit, a retire), the configuration holds
    /// the generation of the record the registry holds for them, set in the
    /// write that changed the members: a new record each time the set
    /// changes, and none once no resident box declares a DNS host. The
    /// moment between the two changes cannot be observed, because no call
    /// runs between them: the test reads the state after each operation.
    #[test]
    fn the_kernels_cohort_generation_is_the_registrys_record_after_each_member_change() {
        let registry = BoxRegistry::new(SUBNET);
        let first = boxes::SessionId::from_bytes([1; 16]);
        let second = boxes::SessionId::from_bytes([2; 16]);
        let names = EgressPolicy {
            allow_dns_hosts: Some(vec!["github.com".to_string()]),
            ..EgressPolicy::deny_all()
        };
        let held = |registry: &BoxRegistry| {
            let record = registry
                .table()
                .host_ip_cohort()
                .map(|cohort| cohort.generation());
            assert_eq!(
                kernel_of(registry).cohort_generation(),
                record,
                "the configuration holds the generation of the registry's record"
            );
            record
        };
        let mut seen = Vec::new();

        assert!(registry.admit_host_ip_box(second, Some(&names)));
        seen.push(held(&registry).expect("a box that declares a DNS host makes a record"));
        assert!(registry.admit_host_ip_box_with_lane(first, None, true));
        seen.push(held(&registry).expect("the record is made again for the new set"));

        let stopped = BTreeMap::from([
            (first, boxes::BoxState::Active),
            (second, boxes::BoxState::Stopped),
        ]);
        let outcome = registry.reconcile_host_ip_boxes(
            &stopped,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert_eq!(outcome.dropped, vec![second]);
        assert_eq!(held(&registry), None, "no resident box declares a DNS host");

        let running = BTreeMap::from([
            (first, boxes::BoxState::Active),
            (second, boxes::BoxState::Active),
        ]);
        let outcome = registry.reconcile_host_ip_boxes(
            &running,
            registry.host_ip_admit_mark(),
            HostIpReconcileTrigger::BoxEvent,
        );
        assert_eq!(outcome.admitted, vec![second]);
        seen.push(held(&registry).expect("the readmitted box declares a DNS host"));

        assert!(registry.retire_host_ip_box(first, HostIpBoxEnd::Stopped));
        seen.push(held(&registry).expect("the box left declares a DNS host"));
        assert!(registry.retire_host_ip_box(second, HostIpBoxEnd::Stopped));
        assert_eq!(held(&registry), None, "no box is resident");

        let distinct: std::collections::BTreeSet<u64> = seen.iter().copied().collect();
        assert_eq!(
            distinct.len(),
            seen.len(),
            "each change made a new record: {seen:?}"
        );
        registry.assert_kernel_in_step();
    }

    /// The destination the changing member's rules admit and the resident
    /// one's do not.
    const REACHED: [u8; 4] = [198, 51, 100, 9];

    /// The world the cohort generation tests decide in: a registry with the
    /// node namespace and the built-in baseline, a resident member that
    /// names `b.example.com` and admits nothing, the changing member's
    /// session and its rules `reach` (TCP to 198.51.100.0/24), and `first`,
    /// the generation of the resident boxes' record while the changing
    /// member is absent.
    struct CohortWorld {
        registry: BoxRegistry,
        changing: boxes::SessionId,
        reach: EgressPolicy,
        first: u64,
    }

    /// Builds the [`CohortWorld`] each cohort generation test starts from.
    fn cohort_world() -> CohortWorld {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let names = EgressPolicy {
            allow_dns_hosts: Some(vec!["b.example.com".to_string()]),
            ..EgressPolicy::deny_all()
        };
        let resident = boxes::SessionId::from_bytes([0xb1; 16]);
        assert!(registry.admit_host_ip_box(resident, Some(&names)));
        let table = registry.table();
        table.adopt_node_baseline(&crate::net::NodePlaneBaseline::built_in(SUBNET));
        let first = table
            .host_ip_cohort()
            .expect("the resident member declares a DNS host")
            .generation();
        CohortWorld {
            registry,
            changing: boxes::SessionId::from_bytes([0xa1; 16]),
            reach: EgressPolicy {
                allow_protocols: Some(vec![IpProto::Tcp]),
                allow_subnets: Some(vec!["198.51.100.0/24".to_string()]),
                allow_dns_hosts: None,
                deny_subnets: None,
            },
            first,
        }
    }

    /// The cohort's frame to [`REACHED`], decided once: the generation the
    /// decision reports, and whether a member's rules admitted it.
    fn cohort_decision(table: &BoxTable) -> (Option<u64>, bool) {
        use netcore::cohort::{CohortArm, CohortJudged};
        use netcore::finish::Outcome;
        let frame = crate::net::egress_gate::test_support::box_cohort_frame(ipv4_frame(
            SUBNET.daemon_ip().octets(),
            6,
            REACHED,
            443,
        ));
        let decided = table
            .decide_egress(&frame, None, table.kernel_now())
            .expect("no lock is poisoned")
            .expect("a frame to no alias needs no exposure list");
        let admitted = matches!(
            decided.outcome,
            Some(Outcome::Cohort(CohortJudged::Cohort(CohortArm::Member)))
        );
        (decided.asked.cohort, admitted)
    }

    /// Whether `decision` pairs a generation with a verdict other than the
    /// one of the members `made` says that generation was written with.
    fn mispaired(made: &BTreeMap<u64, bool>, decision: (Option<u64>, bool)) -> bool {
        let (generation, admitted) = decision;
        generation.and_then(|held| made.get(&held)) != Some(&admitted)
    }

    /// A thread that makes one cohort decision each time it is asked
    /// ([`Reader::decide`]) and none otherwise: the asking thread picks the
    /// moment, and waits for the answer, so where a decision falls does not
    /// depend on the scheduler.
    struct Reader {
        ask: std::sync::mpsc::Sender<()>,
        replies: std::sync::mpsc::Receiver<(Option<u64>, bool)>,
        thread: std::thread::JoinHandle<()>,
    }

    impl Reader {
        fn spawn(table: BoxTable) -> Self {
            let (ask, requests) = std::sync::mpsc::channel::<()>();
            let (reply, replies) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                for () in requests {
                    if reply.send(cohort_decision(&table)).is_err() {
                        return;
                    }
                }
            });
            Self {
                ask,
                replies,
                thread,
            }
        }

        /// One decision, made on the reader's thread now.
        fn decide(&self) -> (Option<u64>, bool) {
            self.ask.send(()).expect("the reader is running");
            self.replies.recv().expect("the reader answers")
        }

        fn finish(self) {
            drop(self.ask);
            self.thread.join().expect("the reader thread");
        }
    }

    /// Admits the changing member when `present`, and retires it otherwise,
    /// through the registry: the members and the record's generation in its
    /// one write section of the configuration. The generation after it.
    fn change_by_registry(world: &CohortWorld, present: bool) -> u64 {
        if present {
            assert!(
                world
                    .registry
                    .admit_host_ip_box(world.changing, Some(&world.reach))
            );
        } else {
            assert!(
                world
                    .registry
                    .retire_host_ip_box(world.changing, HostIpBoxEnd::Stopped)
            );
        }
        world
            .registry
            .table()
            .host_ip_cohort()
            .expect("the resident member declares a DNS host")
            .generation()
    }

    /// The control's change: the changing member admitted (`present`) or
    /// dropped in one write section with the generation from before, `gap`
    /// run with no lock held, then the new generation in a second write
    /// section. The new generation, and what `gap` returned.
    fn change_apart<T>(world: &CohortWorld, present: bool, gap: impl FnOnce() -> T) -> (u64, T) {
        let before = kernel_of(&world.registry).cohort_generation();
        {
            let mut kernel = world.registry.kernel_config();
            if present {
                let facts = MemberFacts {
                    policy: Some(&world.reach),
                    laned: false,
                };
                kernel.keep_member(world.changing, &facts, before);
            } else {
                kernel.drop_member(world.changing, before);
            }
        }
        let in_gap = gap();
        let generation = record_generation();
        // A session no member has: the call writes the generation alone.
        world
            .registry
            .kernel_config()
            .drop_member(boxes::SessionId::from_bytes([0xee; 16]), Some(generation));
        (generation, in_gap)
    }

    /// The resident `host_ip` boxes' members and their record's generation
    /// change in one write of the kernel's configuration
    /// ([`KernelConfig::keep_member`], [`KernelConfig::drop_member`]): a
    /// decision made on another thread before the first change and after
    /// each admit and retire through the registry reports the generation of
    /// the record after that change, with the verdict of the members it was
    /// written with. The registry's change is one write section, so there is
    /// no point inside it where a decision could be let in: the control below
    /// shows the check sees a mismatch where such a point exists, and the
    /// concurrent test after it decides during the changes too.
    #[test]
    fn a_cohort_decision_after_each_registry_change_pairs_its_generation_with_its_members() {
        let world = cohort_world();
        let reader = Reader::spawn(world.registry.table());
        assert_eq!(
            reader.decide(),
            (Some(world.first), false),
            "with the changing member absent nothing admits the destination"
        );
        for _ in 0..5 {
            for present in [true, false] {
                let generation = change_by_registry(&world, present);
                assert_eq!(
                    reader.decide(),
                    (Some(generation), present),
                    "the decision after the change reports its generation and its members"
                );
            }
        }
        reader.finish();
    }

    /// The control, observed on every change: with the generation written in
    /// a second write section after the members, a decision made between the
    /// two sections reports the generation from before with the verdict of the
    /// new members, and the check finds it mispaired; the decision after the
    /// second section is paired again.
    #[test]
    fn a_decision_between_the_members_and_a_generation_written_apart_is_mispaired() {
        let world = cohort_world();
        let reader = Reader::spawn(world.registry.table());
        let mut made = BTreeMap::from([(world.first, false)]);
        let mut before = world.first;
        for _ in 0..5 {
            for present in [true, false] {
                let (generation, in_gap) = change_apart(&world, present, || reader.decide());
                assert_eq!(
                    in_gap,
                    (Some(before), present),
                    "between the sections the new members are read under the old generation"
                );
                assert!(mispaired(&made, in_gap), "the check finds it mispaired");
                made.insert(generation, present);
                let after = reader.decide();
                assert_eq!(after, (Some(generation), present));
                assert!(!mispaired(&made, after), "after both sections it is paired");
                before = generation;
            }
        }
        reader.finish();
    }

    /// The same through the registry with decisions made during the changes:
    /// a thread decides in a loop while this one admits and retires the
    /// changing member twenty times each, over three runs. Every decision,
    /// wherever it fell, reports a generation with the verdict of the members
    /// it was written with. The check holds for every interleaving, so the
    /// test does not fail by the scheduler; whether a run would catch a
    /// generation written apart does depend on where its decisions fall, and
    /// the test above is the one that shows the check catches it.
    #[test]
    fn a_cohort_decision_made_during_registry_changes_pairs_its_generation_with_its_members() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};
        for run in 0..3 {
            let world = cohort_world();
            let mut made = BTreeMap::from([(world.first, false)]);
            let stop = Arc::new(AtomicBool::new(false));
            let start = Arc::new(Barrier::new(2));
            let deciding = {
                let (stop, start) = (Arc::clone(&stop), Arc::clone(&start));
                let table = world.registry.table();
                std::thread::spawn(move || {
                    let mut seen = std::collections::BTreeSet::new();
                    start.wait();
                    while !stop.load(Ordering::Relaxed) {
                        seen.insert(cohort_decision(&table));
                    }
                    seen
                })
            };
            start.wait();
            for _ in 0..20 {
                for present in [true, false] {
                    made.insert(change_by_registry(&world, present), present);
                }
            }
            stop.store(true, Ordering::Relaxed);
            let seen = deciding.join().expect("the deciding thread");
            let wrong: Vec<_> = seen
                .into_iter()
                .filter(|decision| mispaired(&made, *decision))
                .collect();
            assert!(
                wrong.is_empty(),
                "run {run}: decisions pairing a generation with other members' verdict: {wrong:?}"
            );
        }
    }

    /// Every address the switch-address book can hand out, for every prefix
    /// a switch subnet accepts at a few bases, is one the network kernel may
    /// hold, and so is the node's: a row the registry registers at a drawn
    /// address is never refused by the kernel. Every address of the run is
    /// walked for prefixes 20 through 29; for wider blocks, the run's two
    /// ends and about sixty-four addresses between them.
    #[test]
    fn every_address_the_book_hands_out_is_one_the_kernel_holds() {
        let bases = [
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(100, 64, 0, 0),
            Ipv4Addr::new(192, 168, 0, 0),
        ];
        for prefix in 8..=29 {
            for base in bases {
                let subnet = SwitchSubnet::new(base, prefix).unwrap();
                let kernel = KernelConfig::new(subnet).unwrap();
                let (first, last) = hand_out_run(subnet);
                assert!(first <= last, "{subnet}: the book hands something out");
                let addrs: Vec<u32> = if prefix >= 20 {
                    (first..=last).collect()
                } else {
                    let step = usize::try_from(((last - first) / 64).max(1)).unwrap();
                    (first..=last).step_by(step).chain([last]).collect()
                };
                for addr in addrs {
                    let addr = Ipv4Addr::from(addr);
                    assert!(kernel.may_hold(addr), "{subnet}: the book's {addr}");
                }
                assert!(kernel.may_hold(subnet.daemon_ip()), "{subnet}: the node");
            }
        }
    }

    /// A whole TCP SYN from `src` to `dst`, as a guest sends it: an IPv4
    /// header with its total length and a whole TCP header.
    fn whole_syn(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut frame = vec![0x52, 0x54, 0, 0, 0, 1, 0x52, 0x54, 0, 0, 0, 2, 0x08, 0x00];
        frame.extend_from_slice(&[0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]);
        frame.extend_from_slice(&src.octets());
        frame.extend_from_slice(&dst.octets());
        frame.extend_from_slice(&40000u16.to_be_bytes());
        frame.extend_from_slice(&443u16.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
        frame
    }

    /// A row registered at the book's top address, and at one in the middle
    /// of its run, is routed as that row by the kernel's configuration: a
    /// frame it sends is decided by that row's arm, and a frame toward it is
    /// that row's, not the node's or the cohort's, with the node's baseline
    /// in force. Covered on the default subnet and on a /24 carved from it.
    #[test]
    fn a_row_at_a_book_address_is_routed_as_that_row() {
        use netcore::split::{Arm, First, IngressFor};

        const APEX: &[u8] = b"\x03min\x08internal\x00";
        let public = Ipv4Addr::new(203, 0, 113, 7);
        let slice = SwitchSubnet::new(Ipv4Addr::new(100, 64, 7, 0), 24).unwrap();
        for subnet in [SUBNET, slice] {
            let registry = BoxRegistry::new(subnet);
            registry.register_node_namespace(7654);
            registry
                .kernel_config()
                .adopt_baseline(true, std::iter::empty(), Vec::new(), &[]);
            let (first, last) = hand_out_run(subnet);
            for addr in [last, first + (last - first) / 2] {
                let addr = Ipv4Addr::from(addr);
                registry.register(BoxRegistration::new(
                    format!("at-{addr}"),
                    addr,
                    Ipv4Addr::LOCALHOST,
                ));
                registry.assert_kernel_in_step();
                let kernel = kernel_of(&registry);
                let config = kernel.config();
                let index = config
                    .sources
                    .index_of(u32::from(addr))
                    .expect("the row is registered");
                let sent = config.egress_first(&whole_syn(addr, public), APEX);
                assert!(
                    matches!(
                        sent,
                        First::Frame {
                            arm: Arm::Row(i, _) | Arm::RowDns(i),
                            ..
                        } if i == index
                    ),
                    "{subnet}: a frame from {addr} is its row's, got {sent:?}"
                );
                let (_, toward, _) = config.ingress_first(&whole_syn(public, addr));
                assert_eq!(
                    toward,
                    IngressFor::Row(index),
                    "{subnet}: a frame toward {addr} is its row's"
                );
            }
        }
    }

    /// The node-plane baseline reaches the kernel's configuration once:
    /// whether it is in force, and its ports at the alias.
    #[test]
    fn the_kernel_takes_the_node_baseline() {
        let registry = BoxRegistry::new(SUBNET);
        let blocks = |baseline: &crate::net::NodePlaneBaseline| {
            baseline.rules().allow_subnets().map_or(0, <[_]>::len)
        };
        let baseline = crate::net::NodePlaneBaseline::built_in(SUBNET);
        registry.table().adopt_node_baseline(&baseline);
        registry.assert_kernel_in_step();
        {
            let kernel = kernel_of(&registry);
            assert_eq!(
                kernel.config().sources.node_in_force(),
                baseline.phase() == crate::net::NodeBaselinePhase::InForce
            );
            assert_eq!(
                kernel.config().alias.node_ports.len(),
                baseline.alias_ports().len()
            );
            assert_eq!(
                kernel.config().baseline.len(),
                blocks(&baseline),
                "every block of the built-in baseline arrives"
            );
        }
        // Blocks beside a host name and a bare address: every block arrives,
        // the name and the address do not, as the baseline's own rules hold
        // neither.
        let mixed = crate::net::NodePlaneBaseline::built_in(SUBNET).with_registry(vec![
            "10.0.0.0/8".to_string(),
            "github.com".to_string(),
            "10.9.8.7".to_string(),
            "192.168.1.0/24".to_string(),
        ]);
        registry.table().adopt_node_baseline(&mixed);
        assert_eq!(blocks(&mixed), 2);
        assert_eq!(kernel_of(&registry).config().baseline.len(), blocks(&mixed));
    }
}
