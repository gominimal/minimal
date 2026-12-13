//! Host-address egress enforcement: the host's fact, the per-box
//! classifier leaf, and the launch gate over both.

use super::*;

/// What the launch's leaf placement means for the box's egress record: the
/// placement is the outcome the launch records — `per_box` when this launch
/// placed this host-address box in a classifier leaf of the host's tree,
/// `none` when it did not — never the node fact re-read beside it, because
/// the record is the box's own launch outcome, not the host's state as it
/// stands now. A leaf placed over a table that is not refusing still carries
/// the leaf: the reads lower it to the state the host can currently honour
/// ([`displayed_host_ip_enforcement`]), and when the table comes back the
/// box is in the leaf its launch placed it in, so the record says so without
/// a relaunch. A host-address box without a leaf ran with the host's address
/// and no verdict of its own, and any other network mode has no host address
/// to decide on at all.
///
/// The box's declaration is the placement's other half (NET-079): a leaf
/// is only an enforcement while the declaration is one the classifier can
/// enforce, so the record is derived from the placement *plus*
/// [`classifier::unenforceable_rules`] — never from the placement or the
/// node fact alone — and a placed box whose declaration names a rule the
/// loaded table cannot enforce is recorded `none`, the state it ran in, on
/// whatever host it ran on. That is the shape the launch gate above refuses
/// when the host decides per box; this derivation is what keeps the record
/// honest for the one host that cannot decide, where the box still runs and
/// the record must not promise a verdict its rules never had.
///
/// Pure over its inputs, so the mapping is pinned where it is written.
pub(super) fn host_ip_enforcement(
    network_mode: NetworkMode,
    leaf: Option<&sandbox::config::ClassifierLeaf>,
    declaration: Option<&boxes::EgressPolicy>,
) -> Option<HostIpEnforcement> {
    match network_mode {
        NetworkMode::HostNet => Some(match leaf {
            Some(_) if crate::net::classifier::unenforceable_rules(declaration).is_empty() => {
                HostIpEnforcement::PerBox
            }
            _ => HostIpEnforcement::None,
        }),
        _ => None,
    }
}

/// The daemon's one node fact about per-box egress enforcement (NET-079):
/// whether this host can decide a host-address box's egress verdict per box,
/// and — while it cannot — the cause it cannot. One fact for the whole node,
/// because nothing it rests on is a session's: the decision reads the host's
/// own cgroup tree, its mount table, and the loaded table's effect, and the
/// cause names a state of the host, not of any box on it. The daemon's
/// start-up read seeds it ([`set_host_ip_enforcement_fact`]'s caller in
/// `main`) and every host-address launch's [`re_read_classifier_fact`]
/// refreshes it, because the fact it rests on is the table's *effect*
/// (design §7.4) — a marker survives whatever emptied the table and the
/// refusal does not.
///
/// Held as a process-global rather than a field on the server's state for
/// the same reason: the start-up read that seeds it runs before any server
/// exists. It is the node's half of every surface that shows a session: the
/// create reply states it outright (no box has launched yet to have its own
/// outcome), each read surface's refusal gate answers over its cause, and
/// the listing and the runtime-facts reply lower a box's own launch record
/// by its state — never raise one to it.
///
/// `cause` rides beside the state because the two are one fact: the state a
/// display shows and the advice the create reply carries both come from the
/// one decision the probe read — the cause is `None` only while the host
/// decides — and a fact that held the state alone could not say why.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HostIpEnforcementFact {
    /// The state itself, in the enum the listing's entries carry.
    pub(crate) enforcement: minimald_rpc::HostIpEnforcement,
    /// Why the host cannot decide per box; `None` while it can, and on a
    /// fact no read has set yet (the cell's default, below), where the
    /// cause is as unread as the state.
    pub(crate) cause: Option<crate::net::classifier::Cause>,
}

impl HostIpEnforcementFact {
    /// The fact as a [`classifier::Decision`], for the gate that refuses a
    /// box over a cause. Lossless in the one direction that matters: a
    /// `per_box` state is a decided verdict with no cause, and a cause
    /// carries its own state — while a cause-less `none` state (the cell's
    /// default, before any read has set it) is not a decision at all, so it
    /// is `None`: a daemon that has not read its host refuses nothing over
    /// it, and its displays show the state without claiming a cause.
    fn decision(&self) -> Option<crate::net::classifier::Decision> {
        match (self.enforcement, self.cause) {
            (minimald_rpc::HostIpEnforcement::PerBox, _) => {
                Some(crate::net::classifier::Decision::decided())
            }
            (_, Some(cause)) => Some(crate::net::classifier::Decision::undecidable(cause)),
            (_, None) => None,
        }
    }

    /// Whether the host this fact stands for can decide a host-address
    /// box's egress verdict per box (NET-079) — the one bit of the node
    /// fact the create path reads, taking the fact exactly as the create
    /// response does rather than re-probing the host itself: a create is
    /// not a place that decides a box, and the launch that follows reads
    /// the host again for its own gate. A fact no read has set yet — the
    /// cell's default — answers `false`, so a daemon that has not read its
    /// host creates what it is handed and leaves the verdicts to its
    /// launches.
    pub(crate) fn can_decide_per_box(&self) -> bool {
        self.enforcement == minimald_rpc::HostIpEnforcement::PerBox
    }
}

/// The fact itself: the cell every surface that shows a session reads, in
/// the state the daemon's start-up read left it — `none`, with no cause, the
/// state of a daemon that has not read its host yet. Const-initializable,
/// so the one lock it sits behind is taken only by the reads and writes
/// that swap or copy a fact two machine words wide.
pub(super) static HOST_IP_ENFORCEMENT_FACT: std::sync::Mutex<HostIpEnforcementFact> =
    std::sync::Mutex::new(HostIpEnforcementFact {
        enforcement: minimald_rpc::HostIpEnforcement::None,
        cause: None,
    });

/// Sets the fact from a decision the classifier read — the one write path
/// both its writers go through: the daemon's start-up read, which owns the
/// host before any session exists, and each host-address launch's
/// [`re_read_classifier_fact`], whose re-read keeps the fact current in the
/// face of the table's own effect changing under it. `pub` because the
/// start-up read is the daemon binary's (`main`), which owns the fact before
/// any of this crate's servers exist.
pub fn set_host_ip_enforcement_fact(decision: &crate::net::classifier::Decision) {
    let mut fact = HOST_IP_ENFORCEMENT_FACT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    fact.enforcement = if decision.can_decide_per_box() {
        minimald_rpc::HostIpEnforcement::PerBox
    } else {
        minimald_rpc::HostIpEnforcement::None
    };
    fact.cause = decision.cause();
}

/// The fact as it stands, copied out for a surface that shows a session —
/// the copy is two machine words, so the lock is held for the copy alone and
/// never across a decision a re-read is making.
pub(crate) fn host_ip_enforcement_fact() -> HostIpEnforcementFact {
    *HOST_IP_ENFORCEMENT_FACT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Puts the fact back to its start-up default — no read, no cause — so a
/// test that set a fact of its own leaves the daemon it shares a process
/// with as it found it.
#[cfg(test)]
pub(crate) fn clear_host_ip_enforcement_fact() {
    let mut fact = HOST_IP_ENFORCEMENT_FACT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    fact.enforcement = minimald_rpc::HostIpEnforcement::None;
    fact.cause = None;
}

/// The per-box egress enforcement a session's display surfaces show
/// (NET-079): the box's own launch record — what the launch that produced
/// this box decided about it, `per_box` if it placed the box in a classifier
/// leaf and `none` if it did not — for a host-address box the classifier did
/// not refuse, and nothing for any other box. An own-address or none box's
/// verdict is decided on address leases, never on the host's cgroup tree, and
/// a box the classifier refused at placement has no state to show, because
/// the refusal is what its launch said.
///
/// The record is lowered by the daemon's one node fact, never raised above
/// either half: a box whose launch placed it shows `per_box` only while
/// this host can decide per box, and `none` whenever it cannot — whether
/// the table stopped deciding after the placement or had not decided when
/// the placement was made, because a leaf over a table that is not
/// refusing decides nothing until it refuses again. A box its launch left
/// unplaced stays `none` for its life, whatever a later launch of another
/// box decided, because the outcome belongs to the launch that produced
/// it, not to the node as it stands now. Only a host-address box that has
/// not launched yet — a created session, or one whose launch never minted
/// a host — shows the fact alone.
///
/// The refusal half is the launch's own gate —
/// [`refused_unenforced_host_address_box`] — so a display cannot disagree
/// with a launch over which box is refused: the gate's `placed` fact, which a
/// launch knows from its own placement, is inferred here from the fact's
/// cause ([`fact_places_a_leaf`]), because the causes are what place or
/// refuse the box natively and in the guest. A cause-less fact — the cell's
/// default — places, and its gate refuses nothing, so the state shows as it
/// stands.
///
/// Pure over its inputs, so the gate and its lowering are pinned where they
/// are written.
pub(crate) fn displayed_host_ip_enforcement(
    guest: bool,
    network_mode: NetworkMode,
    verdict: sandbox::config::Verdict,
    fact: &HostIpEnforcementFact,
    launch_record: Option<HostIpEnforcement>,
) -> Option<minimald_rpc::HostIpEnforcement> {
    if refused_unenforced_host_address_box(
        guest,
        network_mode,
        verdict,
        fact_places_a_leaf(fact.cause),
        fact.decision().as_ref(),
    )
    .is_some()
    {
        return None;
    }
    match network_mode {
        NetworkMode::HostNet => Some(match launch_record {
            // The box's own launch outcome: shown as recorded while the host
            // can still decide per box, lowered to the undecidable state the
            // host is in when it cannot — never raised above either.
            Some(recorded) => match (recorded, fact.enforcement) {
                (HostIpEnforcement::PerBox, HostIpEnforcement::PerBox) => HostIpEnforcement::PerBox,
                _ => HostIpEnforcement::None,
            },
            // No box of this session has launched yet, so there is no
            // outcome to show: the node's state is the best either half of
            // the daemon knows about a box that does not exist yet.
            None => fact.enforcement,
        }),
        _ => None,
    }
}

/// Whether a fact's cause says the step's tree is there to place a leaf in:
/// the causes that imply a box nothing places are the step's absence, the
/// mount that cannot confine and the daemon outside its own leaf, and every
/// other cause — the two probe causes,
/// the guest's unloaded table — arises only over a tree the step already
/// installed (the marker and the delegated subtrees gate the probe), which is
/// also where a decided fact's box goes. `None` — a decided fact, or the
/// cell's default — places, so a display's refusal inference reads a decided
/// host as the placement its launches make.
///
/// `pub(crate)`: the test launcher's mock models its placement's outcome
/// from the same cause the displays infer a launch's placement over, so
/// the two never disagree about which causes place.
pub(crate) fn fact_places_a_leaf(cause: Option<crate::net::classifier::Cause>) -> bool {
    !matches!(
        cause,
        Some(
            crate::net::classifier::Cause::StepNotInstalled
                | crate::net::classifier::Cause::CannotConfine
                | crate::net::classifier::Cause::DaemonNotPlaced
        )
    )
}

/// Serializes the window in which a process-global test stand-in is
/// installed, or the enforcement fact a test sets: a loopback-probe one
/// (`net::loopback`), the classifier reading's (below), or the fact a launch
/// or a test wrote — under libtest, where every test in this binary shares
/// one process, a create, launch, or listing driven by another test would
/// answer over it too. Nextest runs each test in its own process; the mutex
/// keeps the in-process runner as safe.
///
/// Lives here — the module that owns the fact and the reading stand-in — so
/// the launch tests that write the fact and the RPC tests that read it share
/// one guard.
#[cfg(test)]
pub(crate) static PROBE_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The test stand-in for the probe's reading: a `Reading` a test hands the
/// decision in place of the live probe's, so the decision logic itself still
/// runs over the facts a test laid out — the tree and mount table a test
/// spells — and the one thing a stand-in tree cannot model, a table whose
/// effect the probe reads, is the one thing a test injects. The same
/// stand-in discipline the session-host knobs use: a fact in, never an
/// answer.
#[cfg(test)]
pub(super) static CLASSIFIER_READING_STANDIN: std::sync::Mutex<
    Option<crate::net::classifier::Reading>,
> = std::sync::Mutex::new(None);

/// Points the decision's probe at `reading` for the rest of this process —
/// the stand-in state a test built. See [`CLASSIFIER_READING_STANDIN`].
///
/// The tests that use this take the probe-test mutex in this module for the
/// whole install→read→assert→clear window: the stand-in is process-global,
/// so under libtest — where the tests of one binary share a process — a
/// launch driven by another test would read it too.
#[cfg(test)]
pub(crate) fn install_classifier_reading_standin(reading: crate::net::classifier::Reading) {
    *CLASSIFIER_READING_STANDIN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(reading);
}

/// Withdraws the reading stand-in [`install_classifier_reading_standin`]
/// installed, so later reads probe the table for real again.
#[cfg(test)]
pub(crate) fn clear_classifier_reading_standin() {
    *CLASSIFIER_READING_STANDIN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

/// The probe's reading the decision answers over: the live probe, except
/// under test, where a stand-in reading may be installed over the same tree
/// facts the test laid out.
#[cfg(test)]
pub(super) fn classifier_reading(
    root: &std::path::Path,
    guest: bool,
) -> crate::net::classifier::Reading {
    let standin = CLASSIFIER_READING_STANDIN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    standin.unwrap_or_else(|| live_classifier_reading(root, guest))
}

/// The probe's reading the decision answers over: the live probe, always —
/// the non-test twin of [`classifier_reading`], spelled separately so the
/// test arm's lock is never compiled into a daemon that cannot install a
/// stand-in.
#[cfg(not(test))]
pub(super) fn classifier_reading(
    root: &std::path::Path,
    guest: bool,
) -> crate::net::classifier::Reading {
    live_classifier_reading(root, guest)
}

/// The live probe a launch reads: a guest connects to the listener its boot
/// holds, so the port the probe is refused at is one the daemon held all
/// along, never one bound for this reading (NET-079, design §7.4); a native
/// host binds a listener per reading.
pub(super) fn live_classifier_reading(
    root: &std::path::Path,
    guest: bool,
) -> crate::net::classifier::Reading {
    if guest {
        crate::net::classifier::read_held_filter(root)
    } else {
        crate::net::classifier::read_filter(root)
    }
}

/// The classifier fact every host-address launch reads the host for,
/// freshly, on the blocking pool: the mount table the tree answers over —
/// the knob's when one was set, the daemon's own, read live, when none was
/// ([`launch_mountinfo`]) — and the decision over the tree and that one
/// table (NET-079), returned together because the two are one fact: a
/// launch that decides a box over a table and then places it over another
/// has read nothing.
///
/// The launch's read — the decision the placement and the refusal answer
/// over — and the write that keeps the daemon's
/// one node fact ([`HOST_IP_ENFORCEMENT_FACT`]) current, in one move: the
/// read is fresh rather than a kept start-time reading, because the fact
/// the decision rests on is the table's *effect* (design §7.4) — a marker
/// survives whatever emptied the table and the refusal does not, and a
/// kept reading would survive it the same way — and the surfaces that show
/// a session read the fact, so they show this read's state and not one a
/// re-read has replaced.
///
/// The mount table rides back out beside the decision because the launch
/// answers its placement over the same one table the decision just read —
/// one blocking hop, so the live mount-table read never runs on the async
/// worker a session is being created on. `Err` says the read did not run
/// at all — the blocking task was lost or panicked — which is the launch's
/// own cause to name: a launch that cannot read the fact cannot place a
/// box.
pub(crate) async fn re_read_classifier_fact(
    root: std::path::PathBuf,
    mountinfo_knob: Option<String>,
    guest: bool,
) -> std::io::Result<(Option<String>, crate::net::classifier::Decision)> {
    crate::traced::spawn_blocking(move || {
        let mountinfo = launch_mountinfo(mountinfo_knob);
        // An unplaced native daemon places no box and so refuses none: its
        // unreadable probe is re-spelled as its placement, so the fact and the
        // advisory say the box runs unenforced (gominimal/minimal#3067). The
        // placement is read once, before the probe whose reading it re-spells.
        let unplaced = !guest && crate::net::classifier::daemon_unplaced(&root);
        let decision = crate::net::classifier::decide(&root, mountinfo.as_deref(), guest, || {
            classifier_reading(&root, guest)
        })
        .over_daemon_placement(guest, unplaced);
        set_host_ip_enforcement_fact(&decision);
        (mountinfo, decision)
    })
    .await
    .map_err(std::io::Error::other)
}

/// How often [`re_read_when_moved`] reads the daemon's own cgroup: one small
/// procfs read a second.
pub const OWN_CGROUP_POLL: std::time::Duration = std::time::Duration::from_secs(1);

/// gominimal/inbox#1054: the cgroup the node fact was last read in. `None`
/// until a native daemon's start-up reading records one
/// ([`read_fact_and_watch_placement`]), and always in a guest daemon, which
/// is never moved: with nothing recorded, no cgroup is a move. An async lock
/// held across a move's re-read, so a create that arrives while the watch
/// re-reads waits for that read and answers over it.
static FACT_CGROUP: tokio::sync::Mutex<Option<String>> = tokio::sync::Mutex::const_new(None);

/// Records `cgroup` as the one the node fact was read in, as a test's
/// daemon start-up would.
#[cfg(test)]
pub(crate) async fn set_fact_cgroup(cgroup: Option<String>) {
    *FACT_CGROUP.lock().await = cgroup;
}

/// The cgroup the node fact was last read in, as recorded.
#[cfg(test)]
pub(crate) async fn fact_cgroup() -> Option<String> {
    FACT_CGROUP.lock().await.clone()
}

/// Forgets the recorded cgroup, so a test that recorded one leaves the
/// daemon it shares a process with as it found it. Synchronous, for a
/// test's drop guard: a watch the test aborted may still be dropping its
/// guard on another worker, so it waits up to a second for the lock.
#[cfg(test)]
pub(crate) fn clear_fact_cgroup() {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        if let Ok(mut recorded) = FACT_CGROUP.try_lock() {
            *recorded = None;
            return;
        }
        if std::time::Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// gominimal/inbox#1054: the daemon's start-up reading of the node fact
/// (`read`), and the watch that keeps it current when the daemon is moved
/// after it. `min finalize-install` run under a running daemon installs the
/// tree and moves that daemon into its leaf, and a placement can land after
/// the start-up reading. Without a re-read, the creates that follow answer
/// with the cause read before the move, such as "the classifier's
/// privileged step is not installed".
///
/// `own_cgroup` reads the daemon's cgroup now (`/proc/self/cgroup`'s
/// unified line in the daemon). It is read before `read` runs and recorded
/// as the cgroup the fact was read in, so a placement that lands while the
/// reading runs is still a move. A native daemon then reads its cgroup
/// every `poll` for its whole life and re-reads the fact on each move
/// ([`re_read_when_moved`]); a host-address create compares the same
/// recorded cgroup itself, so it never waits a poll for a move. A guest
/// daemon (`in_guest`) mounts its own tree and is never moved, and a host
/// whose cgroup has no unified line has nothing to compare: neither records
/// a cgroup nor starts a watch, and `None` is returned.
pub async fn read_fact_and_watch_placement(
    root: std::path::PathBuf,
    mountinfo_knob: Option<String>,
    in_guest: bool,
    poll: std::time::Duration,
    own_cgroup: impl Fn() -> Option<String> + Send + 'static,
    read: impl FnOnce(),
) -> Option<tokio::task::JoinHandle<()>> {
    let at_reading = if in_guest { None } else { own_cgroup() };
    read();
    let at_reading = at_reading?;
    *FACT_CGROUP.lock().await = Some(at_reading);
    Some(crate::traced::spawn(re_read_when_moved(
        root,
        mountinfo_knob,
        poll,
        own_cgroup,
    )))
}

/// The watch [`read_fact_and_watch_placement`] starts: every `poll`, reads
/// the daemon's cgroup and re-reads the node fact when it moved
/// (`re_read_if_moved`).
pub async fn re_read_when_moved(
    root: std::path::PathBuf,
    mountinfo_knob: Option<String>,
    poll: std::time::Duration,
    own_cgroup: impl Fn() -> Option<String> + Send + 'static,
) {
    loop {
        tokio::time::sleep(poll).await;
        let now = own_cgroup();
        re_read_if_moved(
            root.clone(),
            mountinfo_knob.clone(),
            now,
            "the cgroup watch",
        )
        .await;
    }
}

/// Re-reads the node fact when `now` is a cgroup other than the one the
/// fact was last read in, records `now`, and says whether the re-read ran
/// and succeeded. An unreadable cgroup (`None`), or no recorded one, is no
/// move. Each move is one line naming both cgroups, what noticed the move
/// (`by`), and what the re-read found. A re-read that fails keeps the stored
/// fact and answers `false`, so a caller with a retry of its own (a create
/// whose stored fact says the probe could not read the table) still takes
/// it; the move is still recorded, so a lost read is not retried every poll.
pub(crate) async fn re_read_if_moved(
    root: std::path::PathBuf,
    mountinfo_knob: Option<String>,
    now: Option<String>,
    by: &'static str,
) -> bool {
    let Some(now) = now else {
        return false;
    };
    let mut recorded = FACT_CGROUP.lock().await;
    let from = match recorded.as_deref() {
        Some(from) if from != now => from.to_string(),
        _ => return false,
    };
    let reread = match re_read_classifier_fact(root, mountinfo_knob, false).await {
        Ok((_, decision)) => {
            tracing::info!(
                from = %from,
                to = %now,
                by,
                host_fact = %host_ip_enforcement_fact().enforcement.machine_str(),
                cause = decision.cause().map(crate::net::classifier::Cause::detail),
                "this daemon moved to another cgroup, so it re-read the classifier fact"
            );
            true
        }
        Err(e) => {
            tracing::warn!(
                from = %from,
                to = %now,
                by,
                error = %e,
                "this daemon moved to another cgroup, but the classifier fact could \
                 not be re-read, so it keeps the stored one"
            );
            false
        }
    };
    *recorded = Some(now);
    reread
}

/// Creates the classifier leaf this session's host-address box is placed in
/// (NET-079), under the tree the privileged step installs on a native host
/// (`scripts/install-host-classifier.sh`) and the guest daemon mounts for
/// itself, named by the session's id: the leaf belongs to a session, not to
/// a display name a person can type twice.
///
/// The tree has to be *real* first — on this host's cgroup2, and in the
/// guest with `nsdelegate` — or the leaf this function would create decides
/// nothing while looking placed; see [`refused_unenforced_host_address_box`]
/// for the guest, where that state refuses a host-address launch instead of
/// running it unenforced.
///
/// And the daemon has to be able to *place a process* in a leaf of it: a
/// real tree the daemon is not inside decides its verdicts on a join the box
/// dies making, because the kernel gates a `cgroup.procs` write on write
/// permission to the common ancestor of source and destination — the
/// root-owned mount root above the tree for a daemon still in `user.slice`.
/// [`sandbox::classifier::probe_child_placement`] performs the migration
/// with a throwaway child first, so the box's own join never runs where it
/// cannot succeed: an unplaceable session is decided here, at the launch,
/// not by a box that dies with `127` in a closure whose stderr reaches no
/// log.
///
/// `Ok(None)` means this host places no box: the tree is absent, or the
/// daemon cannot place a child in it. The session still launches, and its
/// box runs unenforced — NET-079's exception, that a host which cannot
/// decide per box never refuses the box or its connections on that ground.
///
/// `Err` means the leaf exists but cannot be this session's: another session
/// holds it, which a fresh launch of the same id cannot tolerate — two
/// sessions in one leaf would decide both their verdicts together.
pub(super) async fn create_session_leaf(
    root: &std::path::Path,
    mountinfo: Option<&str>,
    guest: bool,
    session_id: &boxes::SessionId,
    session_name: &str,
    verdict: sandbox::config::Verdict,
    can_decide_per_box: bool,
) -> io::Result<Option<sandbox::config::ClassifierLeaf>> {
    if !sandbox::classifier::tree_is_real(root, mountinfo, guest) {
        tracing::info!(
            session = session_name,
            tree = sandbox::classifier::TREE_ROOT,
            install = %sandbox::classifier::install_hint(),
            "this host has no classifier tree to place a box in; the session's \
             box runs unenforced",
        );
        return Ok(None);
    }
    // The placement the box's own join performs, tried first by a throwaway
    // child of this daemon: the proof is a migration the kernel accepted, not
    // the tree's existence. On the blocking pool, because a fork and its reap
    // do not belong on an executor thread. The probe makes its leaf in the
    // subtree this box's verdict picked, the same one its own leaf will
    // live in.
    let placement = match crate::traced::spawn_blocking({
        let root = root.to_path_buf();
        move || sandbox::classifier::probe_child_placement(&root, verdict)
    })
    .await
    {
        Ok(placement) => placement,
        Err(join) => Err(io::Error::other(join)),
    };
    if let Err(e) = placement {
        // Which step is missing decides what a person is told to do next: a
        // tree that is not there is the installer's to install, and a tree
        // that is there but refuses this daemon means the daemon is not
        // inside the delegated slice — the state the installer's `--pid`
        // step exists for, effective on the very next launch because the
        // probe is per-launch.
        let (what, hint) = match e.kind() {
            std::io::ErrorKind::NotFound => (
                "the classifier tree is not installed on this host — the \
                 placement probe cannot even make its throwaway leaf in it",
                "the installer has to install the tree",
            ),
            std::io::ErrorKind::PermissionDenied => (
                "this daemon cannot place a process in the classifier tree",
                "it is not inside the delegated slice, so the installer's \
                 --pid step or a Delegate=yes unit has to place it",
            ),
            _ => (
                "the placement probe of the classifier tree failed",
                "the probe's error is where to start",
            ),
        };
        tracing::info!(
            session = session_name,
            error = %e,
            daemon_cgroup = ?sandbox::classifier::own_cgroup_path(),
            install = %sandbox::classifier::install_hint(),
            hint,
            "{what}; {hint} — the session's box runs unenforced",
        );
        return Ok(None);
    }
    match create_or_reclaim_box_leaf(root, session_id, verdict) {
        Ok((leaf, reclaimed)) => {
            if reclaimed {
                tracing::info!(
                    session = session_name,
                    leaf = %leaf.display(),
                    "reclaimed this session's empty classifier leaf — a leftover a \
                     daemon death left behind; the kernel's rmdir emptiness test \
                     let it go, and the launch created it again for this box",
                );
            }
            // One info line per host-address box launch naming its classifier
            // identity (NET-079's observability): the subtree its declaration
            // picked, the leaf that verdict placed it in, and whether this
            // host can decide per box — the fresh fact this launch's probe
            // just read from the table's effect. A leaf placed on a host
            // whose table is not loaded decides nothing while looking
            // decided, so the line never says `per_box` for one.
            if can_decide_per_box {
                tracing::info!(
                    session = session_name,
                    classifier = verdict.dir_name(),
                    leaf = %leaf.display(),
                    host_ip_enforcement = %HostIpEnforcement::PerBox.machine_str(),
                    "the host-address box's egress verdict is decided on its \
                     classifier leaf, in the {} subtree",
                    verdict.dir_name()
                );
            } else {
                tracing::info!(
                    session = session_name,
                    classifier = verdict.dir_name(),
                    leaf = %leaf.display(),
                    host_ip_enforcement = %HostIpEnforcement::None.machine_str(),
                    "the host-address box's leaf is placed in the {} subtree, \
                     but this host's classifier table is not loaded, so its \
                     egress verdict is not decided per box",
                    verdict.dir_name()
                );
            }
            Ok(Some(sandbox::config::ClassifierLeaf::new(leaf)))
        }
        // `NotFound` is the ordinary shape of "no tree on this host": the
        // privileged step has not run. Info, not warn — it is a deployment
        // state, not a fault, and the next step on this host is to run the
        // installer, not to debug one launch.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(
                session = session_name,
                install = %sandbox::classifier::install_hint(),
                "the classifier tree is not installed on this host; \
                 the session's box runs unenforced",
            );
            Ok(None)
        }
        // A leaf named by this session's id that survives the reclaim is
        // another session's, and the refusal below says so: two sessions in
        // one leaf would decide both their verdicts together.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
        Err(e) => {
            tracing::warn!(
                session = session_name,
                error = %e,
                "creating the session's classifier leaf; the box runs unenforced",
            );
            Ok(None)
        }
    }
}

/// Creates the session's classifier leaf, reclaiming a leftover empty one.
///
/// The sweep at daemon start takes the empty leaves a daemon death leaves
/// behind, but it cannot take one made after it ran: a daemon that died
/// between creating the leaf and spawning the box into it leaves a leaf a
/// fresh launch of the same session id then finds. Whether that leaf is a
/// leftover or another session's is not for this code to guess — the
/// kernel's own emptiness test tells them apart, and it is the same
/// primitive [`sandbox::classifier::remove_box_leaf`] runs: an `rmdir`,
/// which the kernel refuses while the cgroup holds a process. A leftover
/// goes and the leaf is created again for this launch; a leaf that stays
/// belongs to a live session, and the refusal names the `rmdir` that
/// refused, so what a person reads is what would have had to be true for
/// the leaf to have been reclaimable.
///
/// Returns the leaf and whether it is a reclaimed leftover, so the launch
/// can say so. Split out of [`create_session_leaf`] so the two halves can
/// be driven over a stand-in tree: the real tree's emptiness test is the
/// kernel's, but the reclaims over a plain directory are the same code
/// paths.
pub(super) fn create_or_reclaim_box_leaf(
    root: &std::path::Path,
    session_id: &boxes::SessionId,
    verdict: sandbox::config::Verdict,
) -> io::Result<(std::path::PathBuf, bool)> {
    let id = session_id.to_string();
    match sandbox::classifier::create_box_leaf(root, &id, verdict) {
        Ok(leaf) => Ok((leaf, false)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let leftover = sandbox::classifier::box_leaf(root, &id, verdict);
            sandbox::classifier::remove_box_leaf(&leftover)
                .and_then(|()| sandbox::classifier::create_box_leaf(root, &id, verdict))
                .map(|leaf| (leaf, true))
                .map_err(|refused| {
                    io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "another session holds this one's classifier leaf \
                             ({session_id}): the leaf this launch found still exists \
                             and its rmdir — the kernel's own test that a cgroup \
                             holds no process — refused ({refused}), so the launch \
                             is refused rather than placing this box in another \
                             session's cgroup"
                        ),
                    )
                })
        }
        Err(e) => Err(e),
    }
}

/// Whether a host-address box this host cannot give a verdict of its own
/// must be refused rather than launched unenforced, and with what words:
/// the gate and the refusal are decided in one place, because the one
/// thing worse than either alone is a gate that said "refused" for words
/// that spell what the box did instead.
///
/// In the guest — this daemon being the microVM's pid 1 — the tree and the
/// table were this daemon's own boot's work, so there is no privileged step
/// a person could run to fix either half: a box that cannot be placed in a
/// leaf has no leaf to decide on at all, and a deny-all box whose table is
/// not loaded would run placed while nothing refuses its connections — a
/// verdict that looks decided and is not. The first is a broken guest
/// image; the second is the interim, guest-side classifier enforcement not
/// being available yet. Both are refused, each with the error that says
/// which it is (design §7.1). An allow box needs no verdict enforced, so a
/// guest that places it runs it.
///
/// Natively, NET-079's exception stands for every state this host can still
/// fix from itself: the step not installed, a tree no cgroup2 with
/// `nsdelegate` confines, a box that declares no verdict to enforce. Those
/// run unenforced, and the record and notice below say so. The exception
/// stops where the box's own declaration becomes the thing this host cannot
/// honour — a *placed* deny-all box over one of the two probe causes: a
/// table whose marker vouches for a refusal the probe did not read
/// (`TableNotEffective`), and a table whose effect could not be read at all
/// (`ProbeUnreadable`). Running that box would promise a refusal nothing
/// here is making, so the launch refuses it and names the cause, because
/// natively both halves are this host's to fix and the words are what tell
/// a person which one. Both causes arise only over a tree the step already
/// installed — the marker and the delegated subtrees gate the probe — so
/// the refusal is a placed box's, never an unplaced one's: a host that
/// cannot place a box has nothing decided-looking to refuse, and it keeps
/// the advisory.
///
/// Pure over its inputs, so the gate and its words are pinned where they
/// are written.
pub(super) fn refused_unenforced_host_address_box(
    guest: bool,
    network_mode: NetworkMode,
    verdict: sandbox::config::Verdict,
    placed: bool,
    decision: Option<&crate::net::classifier::Decision>,
) -> Option<String> {
    // Only a host-address box has a verdict the classifier could decide, and
    // only its launch reads a decision — the two facts are one, so the mode
    // check and the read are the same check, and a launch that read nothing
    // refuses nothing here.
    if !matches!(network_mode, NetworkMode::HostNet) {
        return None;
    }
    // The guest's unplaced box needs no decision read to refuse: there is no
    // tree to decide anything in, and that is the ground itself.
    if guest && !placed {
        return Some(
            "this guest has no classifier tree to place a host-address \
             box in: its cgroup2 is not mounted with nsdelegate, so the \
             box's verdict could not be decided and the box was refused \
             rather than run unenforced (broken guest image)"
                .to_string(),
        );
    }
    let decision = decision?;
    if guest {
        if verdict == sandbox::config::Verdict::Deny && !decision.can_decide_per_box() {
            return Some(
                "this guest has not loaded the classifier table, so a \
                 deny-all box's connections would not be refused: the box's \
                 declaration promises a verdict nothing here refuses yet, \
                 and the box was refused rather than run unenforced \
                 (guest-side classifier enforcement is not available yet)"
                    .to_string(),
            );
        }
        return None;
    }
    if placed && verdict == sandbox::config::Verdict::Deny {
        return match decision.cause() {
            Some(crate::net::classifier::Cause::TableNotEffective) => Some(format!(
                "this host's classifier table is marked loaded but its refusal \
                 is not in force, so a deny-all box's connections would not be \
                 refused: the box's declaration promises a verdict nothing here \
                 enforces, and the box was refused rather than run unenforced \
                 (the table's refusal is not in force — the marker says loaded, so \
                 {install} alone is a no-op; {install} --undo, then {install}, \
                 reloads it)",
                install = sandbox::classifier::install_hint()
            )),
            Some(crate::net::classifier::Cause::ProbeUnreadable) => Some(
                "this host's classifier table's effect could not be read, so \
                 whether a deny-all box's connections would be refused is \
                 unknown: the box's declaration promises a verdict this host \
                 cannot prove, and the box was refused rather than run \
                 unenforced (the table's effect could not be read — this \
                 daemon's log carries the probe's own failure)"
                    .to_string(),
            ),
            // A daemon outside its own leaf places no box, so this cause
            // should never meet a placed one. If it does, the probe cause
            // it was re-spelled from still stands, and the box is refused:
            // the re-spelling may change an unplaced box's words, never let
            // a placed deny-all box run where it was refused before.
            Some(crate::net::classifier::Cause::DaemonNotPlaced) => Some(format!(
                "this daemon is not in its classifier leaf, yet it placed a \
                 deny-all box over a table it could not prove in force, so the \
                 box's connections might not be refused: the box was refused \
                 rather than run unenforced (place the daemon: {install})",
                install = sandbox::classifier::install_hint()
            )),
            // Everything else natively is the state this host can still fix
            // from itself — the step not installed, a tree that cannot
            // confine — or a host that decides, whose refusal no gate makes.
            // Those keep NET-079's exception, and the record and notice
            // below say what they run instead.
            _ => None,
        };
    }
    None
}

/// Whether a launch whose host-address box was not placed in a classifier
/// leaf, or was placed on a host that cannot decide per box, advises about
/// that state.
///
/// The counterpart of [`refused_unenforced_host_address_box`]: an unenforced
/// host-address box is the advisory posture on *either* kind of host —
/// natively NET-079's exception, in the guest the interim's own state — so
/// every *session* launch whose box runs without a verdict of its own says
/// so, once per launch like the resolver advisory it is modelled on
/// (design §7.1), never once per daemon. The refusals stand untouched
/// beside it: a box the guest cannot place is refused and advises nothing
/// (the refusal is that state's surface), and so is a deny-all box on a
/// table the guest has not loaded, and natively a deny-all box over either
/// probe cause — the advisory is the *other* host-address boxes' state, the
/// ones that need no verdict enforced to run, and the ruling's ask is that
/// their state be said at every session start, not left as a daemon log
/// line alone.
///
/// The state is read from the placement and the decision, not from the
/// launch's record: the record carries the placement — `per_box` for a
/// placed box, whatever the table decides — while the advisory is the box's
/// *current* state, the one the notice names, so a leaf placed over a table
/// that is not deciding advises exactly like a box nothing placed. What
/// this predicate does not carry is the launch's audience — a launch
/// minted for lifecycle hooks advises nobody (a hook run is not a session
/// start), which the launch itself folds in over
/// [`SandboxLauncher::for_hooks`]. Pure over its inputs, so the gate is
/// pinned where it is written.
pub(super) fn advises_unenforced_placement(
    network_mode: NetworkMode,
    leaf: Option<&sandbox::config::ClassifierLeaf>,
    decision: Option<&crate::net::classifier::Decision>,
) -> bool {
    matches!(network_mode, NetworkMode::HostNet)
        && !(leaf.is_some() && decision.is_some_and(|d| d.can_decide_per_box()))
}

/// The advisory text for a launch whose host-address box runs unenforced:
/// what the state is, and what would change it — spelled for the host and
/// the state that produced it, so a person reading the log is told which
/// half of the step this host owes. The guest names no install command:
/// no privileged step exists inside a microVM, so the person to tell is the
/// image's builder, and the interim's words are all the guest has to say.
pub(super) fn unenforced_placement_notice(
    guest: bool,
    leaf: Option<&sandbox::config::ClassifierLeaf>,
) -> String {
    if guest {
        return "guest-side classifier enforcement is not available yet; \
                this host-address box runs unenforced (host_ip_enforcement=none)"
            .to_string();
    }
    match leaf {
        None => format!(
            "this host places no classifier leaf for this session: its box \
             runs with the host's address and no egress verdict of its own \
             — {}",
            sandbox::classifier::install_hint()
        ),
        Some(_) => format!(
            "this host's classifier table is not loaded, so the leaf this \
             session's box was placed in decides nothing: the box runs with \
             the host's address and no egress verdict of its own — {}",
            sandbox::classifier::install_hint()
        ),
    }
}

/// Moves the box's container supervisor into its classifier leaf, now that
/// it exists.
///
/// The supervisor is the one process of the box that never passes through the
/// sandbox's pre-exec closure: hakoniwa forks it inside `spawn()`, before the
/// program's own child runs the closure that joins the leaf and unshares the
/// cgroup namespace onto it. It is written in by the daemon, from its own
/// namespaces where the leaf is reachable — the same place the shim later
/// writes an injected process. Everything the program forks later takes the
/// leaf from its parent, so the box is in its leaf from its first process to
/// its last.
///
/// The placement is confirmed, not assumed, by the one function every
/// launch in a box's leaf uses — this one, a sandbox run's and a task's:
/// [`sandbox::classifier::place_supervisor`] writes the supervisor in and
/// reads the leaf's own `cgroup.procs` back, which must list it. The program
/// is still held at its start gate here, so the supervisor is alive for the
/// read. An `Err` means the supervisor is not in the leaf.
pub(super) fn place_box_processes(
    leaf: &sandbox::config::ClassifierLeaf,
    supervisor: u32,
) -> std::io::Result<()> {
    sandbox::classifier::place_supervisor(leaf, supervisor)
}

/// `Ok` when `members`, the text of a leaf's `cgroup.procs`, lists `pid`.
#[cfg(test)]
pub(super) use sandbox::classifier::leaf_lists_pid;

/// The error a launch fails with when the box's supervisor could not be
/// placed in its classifier leaf (NET-079: every process of a host-address
/// box stays in the cgroup its verdict is decided on). `cause` is
/// [`place_box_processes`]'s error: a leaf that is gone reads `NotFound`, a
/// move the kernel refused reads `PermissionDenied`, and anything else,
/// such as a leaf that does not list the supervisor after the move, says
/// itself. The daemon logs the full error with the leaf and the pid, which
/// a `min bug` bundle carries.
pub(super) fn supervisor_placement_refusal(cause: &std::io::Error) -> std::io::Error {
    let cause = match cause.kind() {
        std::io::ErrorKind::NotFound => "The cgroup no longer exists.".to_string(),
        std::io::ErrorKind::PermissionDenied => "The kernel refused the move.".to_string(),
        _ => format!("The move failed: {cause}."),
    };
    std::io::Error::other(format!(
        "the box did not start: Minimal could not move the box's supervisor \
         process into the cgroup that decides the box's network access. {cause} \
         If it keeps failing, run `min bug` to collect a diagnostic bundle."
    ))
}

/// Every process of one box, as a stop signals them (BOX-013): the
/// entrypoint and its descendants, every exec and its descendants, and every
/// process any of them moved to its own session with `setsid`.
///
/// The box's boundary is the PID namespace its container supervisor creates
/// for its children. Every one of those processes is in it: the entrypoint
/// is its init, a `setsid` does not leave it, and an exec joins it. Only a
/// host-address box has a cgroup of its own, and a cohort's UDP 443 block can
/// move several boxes' processes into one shared leaf, so no cgroup is the
/// box's boundary on every host.
///
/// [`BoxProcesses::signal`] reaches the namespace's init only for a signal
/// the init handles, and for SIGKILL and SIGSTOP. The kernel drops any other
/// signal that a process outside the namespace sends to its init.
///
/// A supervisor whose children share the daemon's own PID namespace (the
/// test launcher's plain process) has no namespace to scan. The box is then
/// the supervisor and its descendants.
///
/// A supervisor that is no longer this daemon's child, or whose namespace
/// cannot be read, is gone: it exited and was reaped. Its pid can belong to
/// an unrelated process by now, so the box has no processes and a stop
/// signals nothing. The daemon spawns every supervisor itself, so a process
/// with another parent is never the box's supervisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoxProcesses {
    /// The box's container supervisor.
    root: u32,
    /// Where the box's processes are.
    scope: ProcessScope,
    /// The box's PID namespace, held open, where the box has one.
    held: Option<HeldNamespace>,
    /// Set for a box whose first process is a program its spec names
    /// ([`Self::standing_in`]).
    stood_for: Option<StoodFor>,
}

/// A PID namespace, held open. The kernel gives the inode number of a
/// namespace that is gone to the next one made, and gives it to none while
/// the namespace is held: the `(device, inode)` read from this file names
/// this namespace alone for as long as the file is open.
#[derive(Debug, Clone)]
struct HeldNamespace {
    _file: std::sync::Arc<std::fs::File>,
}

impl PartialEq for HeldNamespace {
    /// The `(device, inode)` beside it names the namespace.
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for HeldNamespace {}

/// Opens the namespace `link` points at: its `(device, inode)`, read from
/// the open file, and the file that holds it.
fn hold_namespace(link: &std::path::Path) -> Option<((u64, u64), HeldNamespace)> {
    use std::os::unix::fs::MetadataExt as _;
    let file = std::fs::File::open(link).ok()?;
    let metadata = file.metadata().ok()?;
    Some((
        (metadata.dev(), metadata.ino()),
        HeldNamespace {
            _file: std::sync::Arc::new(file),
        },
    ))
}

/// The signal a stop sent a kill in the place of (`boxplan::stop`), for a
/// box of the box launcher whose first process is a program its spec names.
/// The stop writes it, and the box's reap reads it.
#[derive(Debug, Clone, Default)]
pub(crate) struct StoodFor(std::sync::Arc<std::sync::atomic::AtomicI32>);

impl PartialEq for StoodFor {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for StoodFor {}

impl StoodFor {
    fn note(&self, signal: i32) {
        self.0.store(signal, std::sync::atomic::Ordering::SeqCst);
    }

    /// The signal, once a stop has sent a kill in the place of one.
    pub(crate) fn signal(&self) -> Option<i32> {
        match self.0.load(std::sync::atomic::Ordering::SeqCst) {
            0 => None,
            signal => Some(signal),
        }
    }
}

/// Whether a stop's `signal` ends, by default, a process that has set
/// nothing for it: the signals the hakoniwa path's init passes on to a
/// named program, which a stop and a timeout send among them.
fn ends_by_default(signal: i32) -> bool {
    matches!(
        signal,
        libc::SIGTERM | libc::SIGINT | libc::SIGHUP | libc::SIGQUIT | libc::SIGUSR1 | libc::SIGUSR2
    )
}

/// The mask `field` of a `/proc/<pid>/status` text holds: `SigBlk`,
/// `SigIgn` or `SigCgt`, sixteen hex digits.
fn signal_mask(status: &str, field: &str) -> Option<u64> {
    let digits = status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))?;
    u64::from_str_radix(digits.trim(), 16).ok()
}

/// Whether `mask` holds `signal`.
fn mask_holds(mask: u64, signal: i32) -> bool {
    (1..=64).contains(&signal) && mask & (1_u64 << (signal - 1)) != 0
}

/// What a process has set for `signal`, from its `/proc/<pid>/status` text.
fn disposition_in(status: &str, signal: i32) -> Option<boxplan::stop::Disposition> {
    use boxplan::stop::Disposition;
    let ignored = signal_mask(status, "SigIgn")?;
    let caught = signal_mask(status, "SigCgt")?;
    Some(if mask_holds(caught, signal) {
        Disposition::Handled
    } else if mask_holds(ignored, signal) {
        Disposition::Ignored
    } else {
        Disposition::Default
    })
}

/// Whether the thread whose `/proc/<pid>/task/<tid>` directory is `task`
/// waits for a signal in `sigwaitinfo(2)` or `sigtimedwait(2)`. For the
/// wait the kernel takes the awaited signals out of the thread's `SigBlk`,
/// and it hands one of them to the waiter whatever the process has set for
/// it. A thread that cannot be read is taken as not waiting.
fn waits_for_a_signal(task: &std::path::Path) -> bool {
    std::fs::read_to_string(task.join("syscall"))
        .ok()
        .and_then(|syscall| {
            syscall
                .split_ascii_whitespace()
                .next()?
                .parse::<libc::c_long>()
                .ok()
        })
        == Some(libc::SYS_rt_sigtimedwait)
}

/// Whether a process with this `/proc/<pid>/status` text is one a stop
/// sends its signal as it is: a tracer holds it, and decides what a signal
/// does to it, or a SIGKILL is already ending it.
fn takes_the_signal_itself(status: &str) -> bool {
    let traced = status
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .is_some_and(|tracer| tracer.trim() != "0");
    let killed = ["SigPnd", "ShdPnd"].iter().any(|field| {
        signal_mask(status, field).is_some_and(|pending| mask_holds(pending, libc::SIGKILL))
    });
    traced || killed
}

/// How the process `pid` stands for `signal`: what it has set for it, and
/// whether every one of its threads blocks it or waits for a signal
/// ([`waits_for_a_signal`]). `None` for a process that cannot be read, and
/// for one a stop sends its signal as it is ([`takes_the_signal_itself`]).
fn standing_of(pid: i32, signal: i32) -> Option<boxplan::stop::Standing> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    if takes_the_signal_itself(&status) {
        return None;
    }
    let disposition = disposition_in(&status, signal)?;
    let mut threads = 0_usize;
    let mut blocking = 0_usize;
    for task in std::fs::read_dir(format!("/proc/{pid}/task"))
        .ok()?
        .flatten()
    {
        let Ok(status) = std::fs::read_to_string(task.path().join("status")) else {
            continue;
        };
        threads += 1;
        if mask_holds(signal_mask(&status, "SigBlk")?, signal) || waits_for_a_signal(&task.path()) {
            blocking += 1;
        }
    }
    Some(boxplan::stop::Standing {
        disposition,
        blocked: threads > 0 && blocking == threads,
    })
}

/// Whether `pid` is the first process of the PID namespace it runs in, as
/// the last number of its `NSpid` says.
fn is_first_of_its_namespace(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("NSpid:"))
                .and_then(|pids| pids.split_ascii_whitespace().last().map(|pid| pid == "1"))
        })
        .unwrap_or(false)
}

/// Where a box's processes are, as `BoxProcesses::of_container` found them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessScope {
    /// Every process in the PID namespace with this `(device, inode)`.
    Namespace((u64, u64)),
    /// The supervisor and its descendants, in the daemon's own namespace.
    Tree,
    /// No process: the supervisor is not this daemon's child, or its
    /// namespace could not be read.
    Gone,
}

impl BoxProcesses {
    /// The processes of the box whose container supervisor is `root`.
    pub(crate) fn of_container(root: u32) -> Self {
        // BOX-013: a reaped supervisor's pid can be reused. Only a child of
        // this daemon can still be the supervisor it spawned.
        if parent_of(root) != Some(std::process::id()) {
            tracing::debug!(
                container_pid = root,
                "stop: the container supervisor is no longer this daemon's child; no process to signal"
            );
            return Self {
                root,
                scope: ProcessScope::Gone,
                held: None,
                stood_for: None,
            };
        }
        let own = namespace_id(std::path::Path::new("/proc/self/ns/pid"));
        let boxed = hold_namespace(std::path::Path::new(&format!(
            "/proc/{root}/ns/pid_for_children"
        )));
        let (scope, held) = match (boxed, own) {
            (Some((boxed, held)), Some(own)) if boxed != own => {
                (ProcessScope::Namespace(boxed), Some(held))
            }
            (Some(_), Some(_)) => (ProcessScope::Tree, None),
            _ => {
                // A pid whose namespace is not confirmed is never signalled:
                // the kernel can reuse a reaped supervisor's pid.
                tracing::debug!(
                    container_pid = root,
                    "stop: the container supervisor was already reaped; no process to signal"
                );
                (ProcessScope::Gone, None)
            }
        };
        Self {
            root,
            scope,
            held,
            stood_for: None,
        }
    }

    /// Whether `pid` is still one of the box's processes, read again from
    /// `/proc` after a scan that found it: a process in the box's PID
    /// namespace, or, in the daemon's own namespace, a child of a process in
    /// `scanned`, the processes that scan found.
    fn still_holds(&self, pid: i32, scanned: &[i32]) -> bool {
        match self.scope {
            ProcessScope::Gone => false,
            ProcessScope::Namespace(namespace) => {
                namespace_id(std::path::Path::new(&format!("/proc/{pid}/ns/pid")))
                    == Some(namespace)
            }
            ProcessScope::Tree => u32::try_from(pid)
                .ok()
                .and_then(parent_of)
                .and_then(|parent| i32::try_from(parent).ok())
                .is_some_and(|parent| parent != pid && scanned.contains(&parent)),
        }
    }

    /// The processes of a box launched by the box launcher: the PID
    /// namespace its first process `first` runs in, as long as `first` is
    /// still the child of its supervisor `supervisor` (a pid the kernel gave
    /// to another process fails that check). The supervisor stays outside
    /// the namespace, so it is not one of them, and a command that joined
    /// the box from outside is. Where `first` is gone, no longer the
    /// supervisor's child, or shares this daemon's namespace, the box is
    /// what [`Self::of_container`] finds from the supervisor.
    ///
    /// The namespace is read from the first process's `ns/pid`, the one it
    /// runs in, which never changes. Its `pid_for_children` names the same
    /// namespace only until the process unshares a PID namespace for its own
    /// children, as a program that makes a nested sandbox may; from then on
    /// a stop read through it would signal what is inside the nested one and
    /// miss the rest of the box.
    pub(crate) fn of_box(first: u32, supervisor: u32) -> Self {
        let own = namespace_id(std::path::Path::new("/proc/self/ns/pid"));
        // Held first, then read as the supervisor's child: a process that
        // took a reaped first process's pid is not the supervisor's child.
        let boxed = hold_namespace(std::path::Path::new(&format!("/proc/{first}/ns/pid")))
            .filter(|_| parent_of(first) == Some(supervisor));
        match (boxed, own) {
            (Some((boxed, held)), Some(own)) if boxed != own => Self {
                root: first,
                scope: ProcessScope::Namespace(boxed),
                held: Some(held),
                stood_for: None,
            },
            _ => {
                tracing::debug!(
                    first,
                    supervisor,
                    "stop: the box's first process is gone or not its supervisor's child; \
                     the box is read from its supervisor"
                );
                Self::of_container(supervisor)
            }
        }
    }

    /// The box's live processes. A zombie has ended, so it is not one.
    pub(crate) fn pids(&self) -> Vec<i32> {
        match self.scope {
            ProcessScope::Gone => Vec::new(),
            ProcessScope::Namespace(namespace) => procfs_pids()
                .into_iter()
                .filter(|pid| {
                    namespace_id(std::path::Path::new(&format!("/proc/{pid}/ns/pid")))
                        == Some(namespace)
                })
                .filter(|pid| is_live(*pid))
                .collect(),
            ProcessScope::Tree => tree_pids_reading(self.root, children_of),
        }
    }

    /// Notes `signal` in `stood_for`, as a stop that sent a kill in its
    /// place does.
    #[cfg(test)]
    pub(crate) fn note_stood_for(stood_for: &StoodFor, signal: i32) {
        stood_for.note(signal);
    }

    /// These processes, of a box of the box launcher whose first process is
    /// a program its spec names: [`Self::signal`] then sends that process
    /// what `boxplan::stop` says, and notes in `stood_for` the signal a
    /// kill went in the place of. With `None`, these processes as they are.
    #[must_use]
    pub(crate) fn standing_in(mut self, stood_for: Option<StoodFor>) -> Self {
        self.stood_for = stood_for;
        self
    }

    /// The box's first process, for a box read from it ([`Self::of_box`]):
    /// the process the box was read from, where it runs in the box's
    /// namespace as its first process.
    fn first(&self) -> Option<i32> {
        let ProcessScope::Namespace(namespace) = self.scope else {
            return None;
        };
        let first = i32::try_from(self.root).ok()?;
        (namespace_id(std::path::Path::new(&format!("/proc/{first}/ns/pid"))) == Some(namespace)
            && is_first_of_its_namespace(first))
        .then_some(first)
    }

    /// Sends `signal` to every live process of the box. Answers how many
    /// processes it reached. A process that ends between the scan and the
    /// signal is not counted.
    ///
    /// For a box whose first process is a program its spec names
    /// ([`Self::standing_in`]), that process is signalled last, with what
    /// `boxplan::stop::send_the_first` says for how it stands: the kernel
    /// drops a signal from outside that the first process of a PID namespace
    /// has no handler for, so where the signal would have ended a process
    /// that is not first, a SIGKILL goes in its place.
    pub(crate) fn signal(&self, signal: i32) -> usize {
        let first = self
            .stood_for
            .as_ref()
            .filter(|_| signal != libc::SIGKILL)
            .and_then(|stood_for| Some((self.first()?, stood_for)));
        let pids = self.pids();
        let mut reached = pids
            .iter()
            .filter(|pid| first.is_none_or(|(first, _)| **pid != first))
            .filter(|pid| {
                // SAFETY: `kill` reads no memory of ours. A pid that is gone
                // answers ESRCH, which the count leaves out.
                unsafe { libc::kill(**pid, signal) == 0 }
            })
            .count();
        if let Some((first, stood_for)) = first
            && pids.contains(&first)
            && self.send_the_first(first, signal, stood_for)
        {
            reached += 1;
        }
        reached
    }

    /// Sends the box's first process `first` what a stop sends it for
    /// `signal`. The process is pinned, and read again as the box's and as
    /// still running, before it is read and signalled. Whether it was
    /// reached.
    fn send_the_first(&self, first: i32, signal: i32, stood_for: &StoodFor) -> bool {
        use boxplan::stop::Sent;
        let Ok(pinned) = u32::try_from(first)
            .map_err(|_| ())
            .and_then(|pid| pidfd_open(pid).map_err(|_| ()))
        else {
            return false;
        };
        if self.first() != Some(first) {
            return false;
        }
        let sent = Some(first)
            .filter(|first| is_live(*first))
            .and_then(|first| standing_of(first, signal))
            .map_or(Sent::TheSignal, |standing| {
                boxplan::stop::send_the_first(ends_by_default(signal), standing)
            });
        match sent {
            Sent::TheSignal => pidfd_send_signal(&pinned, signal),
            Sent::AKillInItsPlace => {
                tracing::info!(
                    first,
                    signal_number = signal,
                    "stop: the box's first process has set nothing for the signal; a SIGKILL \
                     ends it in the signal's place"
                );
                stood_for.note(signal);
                let reached = pidfd_send_signal(&pinned, libc::SIGKILL);
                if !reached {
                    stood_for.note(0);
                }
                reached
            }
        }
    }
}

/// The live processes of the tree under `root`, a child of this daemon,
/// with `children` reading the children of a process.
///
/// A process found in the walk can end, and its pid go to another process,
/// before its children are read. So each process is pinned with a pidfd,
/// checked to still be a child of the process the walk found it under, and
/// checked through the pidfd to still run after its children were read.
/// A process that fails a check is left out, and so are the children read
/// from it.
pub(crate) fn tree_pids_reading(root: u32, mut children: impl FnMut(i32) -> Vec<i32>) -> Vec<i32> {
    let mut tree = Vec::new();
    let mut next = vec![(i32::try_from(root).unwrap_or(i32::MAX), std::process::id())];
    while let Some((pid, parent)) = next.pop() {
        if tree.contains(&pid) {
            continue;
        }
        let Ok(pinned) = u32::try_from(pid)
            .map_err(|_| ())
            .and_then(|pid| pidfd_open(pid).map_err(|_| ()))
        else {
            continue;
        };
        if u32::try_from(pid).ok().and_then(parent_of) != Some(parent) || !is_live(pid) {
            continue;
        }
        let found = children(pid);
        if !pidfd_send_signal(&pinned, 0) || !is_live(pid) {
            continue;
        }
        tree.push(pid);
        let pid_parent = u32::try_from(pid).unwrap_or(u32::MAX);
        next.extend(found.into_iter().map(|child| (child, pid_parent)));
    }
    tree
}

/// The `(device, inode)` that names the namespace `link` points at.
fn namespace_id(link: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(link).ok().map(|m| (m.dev(), m.ino()))
}

/// The parent pid of `pid`, as `/proc/<pid>/stat` names it.
fn parent_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The state and then the parent pid follow the last `)`, which closes
    // the command name.
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_ascii_whitespace().nth(1)?.parse().ok()
}

/// Every pid `/proc` lists.
fn procfs_pids() -> Vec<i32> {
    std::fs::read_dir("/proc")
        .map(|dir| {
            dir.filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// The children of every thread of `pid`.
fn children_of(pid: i32) -> Vec<i32> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    tasks
        .filter_map(Result::ok)
        .filter_map(|task| std::fs::read_to_string(task.path().join("children")).ok())
        .flat_map(|children| {
            children
                .split_ascii_whitespace()
                .filter_map(|child| child.parse().ok())
                .collect::<Vec<i32>>()
        })
        .collect()
}

/// Whether `pid` names a process that has not ended: it exists, and its
/// state is not zombie (`Z`) or dead (`X`).
fn is_live(pid: i32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    // The state follows the last `)`, which closes the command name.
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.trim_start().chars().next())
        .is_some_and(|state| !matches!(state, 'Z' | 'X' | 'x'))
}

/// Which of a process's PID namespace links names its box's namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamespaceLink {
    /// `ns/pid_for_children`: the namespace the process's children run in.
    /// hakoniwa's supervisor stays outside the box's namespace and makes its
    /// children in it, so this link of the supervisor is the box's.
    ForChildren,
    /// `ns/pid`: the namespace the process itself runs in. The box
    /// launcher's first process is pid 1 of the box's namespace, so this link
    /// of it is the box's, and it never changes. Its `pid_for_children`
    /// would be the box's too only until the process unshared a PID
    /// namespace for its own children, as a program that makes a nested
    /// sandbox may; from then on it names that nested namespace.
    Own,
}

impl NamespaceLink {
    fn of(self, pid: u32) -> Option<(u64, u64)> {
        let link = match self {
            Self::ForChildren => "pid_for_children",
            Self::Own => "pid",
        };
        namespace_id(std::path::Path::new(&format!("/proc/{pid}/ns/{link}")))
    }
}

/// One host-address box's PID namespace, as its launch recorded it for the
/// hostname proxy's owner lookup (NET-070).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoxNamespace {
    /// The process the namespace was read from: hakoniwa's container
    /// supervisor, whose children run in the box's namespace, or the box
    /// launcher's first process of the box, which runs in it.
    process: u32,
    /// The parent `process` had when the box was launched, and must still
    /// have: this daemon for hakoniwa's supervisor, the box launcher's
    /// supervisor for the box's first process.
    parent: u32,
    /// Which of `process`'s namespace links the box's namespace was read
    /// from, and is read from again at each lookup.
    link: NamespaceLink,
    /// The `(device, inode)` of the box's PID namespace: every process of the
    /// box runs in it.
    namespace: (u64, u64),
}

impl BoxNamespace {
    /// Whether the box still runs: `process` still has the parent it had,
    /// and its namespace link still names the recorded namespace. A process
    /// that exited, or a pid the kernel gave to another process, fails one
    /// of the two checks.
    fn runs(&self) -> bool {
        parent_of(self.process) == Some(self.parent)
            && self.link.of(self.process) == Some(self.namespace)
    }
}

/// The PID namespaces of the running host-address boxes, by box (NET-070).
///
/// A host-address box shares the node's network namespace, so the hostname
/// proxy names the box behind a connection from the processes that hold its
/// socket. On a host with the classifier, a holder's classifier leaf names
/// the box. On a host without it, no box has a leaf, and the holder's PID
/// namespace is the one fact that names its box: every process of a box runs
/// in the namespace its supervisor made for it ([`BoxProcesses`]).
#[derive(Debug, Default)]
pub(crate) struct BoxNamespaces {
    by_box: BTreeMap<boxes::SessionId, BoxNamespace>,
}

impl BoxNamespaces {
    /// Records `namespace` as the PID namespace of box `id`, read from
    /// `process`'s `link`, `process` being the child of `parent`. A later
    /// launch of the same box replaces the record.
    fn record(
        &mut self,
        id: boxes::SessionId,
        process: u32,
        parent: u32,
        link: NamespaceLink,
        namespace: (u64, u64),
    ) {
        self.by_box.retain(|_, recorded| recorded.runs());
        self.by_box.insert(
            id,
            BoxNamespace {
                process,
                parent,
                link,
                namespace,
            },
        );
    }

    /// Drops the record of box `id`.
    fn forget(&mut self, id: boxes::SessionId) {
        self.by_box.remove(&id);
    }

    /// The running box whose PID namespace is `namespace`, if one is. Each
    /// record of a box that stopped is dropped first, so a namespace the
    /// kernel freed and gave to another process names no box.
    fn owner(&mut self, namespace: (u64, u64)) -> Option<boxes::SessionId> {
        self.by_box.retain(|_, recorded| recorded.runs());
        self.by_box
            .iter()
            .find_map(|(id, recorded)| (recorded.namespace == namespace).then_some(*id))
    }
}

/// The running host-address boxes' PID namespaces, for the hostname proxy's
/// owner lookup ([`host_address_box_in_namespace`]).
static HOST_ADDRESS_NAMESPACES: std::sync::Mutex<BoxNamespaces> =
    std::sync::Mutex::new(BoxNamespaces {
        by_box: BTreeMap::new(),
    });

fn host_address_namespaces() -> std::sync::MutexGuard<'static, BoxNamespaces> {
    HOST_ADDRESS_NAMESPACES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Records the PID namespace of the host-address box `id`, whose container
/// supervisor `supervisor` this daemon just spawned (NET-070). The hostname
/// proxy names the box by it when no holder of a connection runs in a
/// classifier leaf. The record drops when the box stops: a lookup checks that
/// the supervisor still runs first.
///
/// Answers whether it recorded one. A supervisor whose children share this
/// daemon's PID namespace (the test launcher's plain process) records
/// nothing, because that namespace holds every process of the host. A
/// namespace that cannot be read records nothing too.
#[cfg(test)]
pub(crate) fn record_host_address_box_namespace(id: boxes::SessionId, supervisor: u32) -> bool {
    record_host_address_box_namespace_with(
        id,
        supervisor,
        std::process::id(),
        NamespaceLink::ForChildren,
    )
}

/// Records box `id`'s namespace as `process`'s `link` names it, `process`
/// being the child of `parent`; see [`record_host_address_box_namespace`].
fn record_host_address_box_namespace_with(
    id: boxes::SessionId,
    process: u32,
    parent: u32,
    link: NamespaceLink,
) -> bool {
    let own = namespace_id(std::path::Path::new("/proc/self/ns/pid"));
    let boxed = link.of(process);
    match (boxed, own) {
        (Some(boxed), Some(own)) if boxed != own => {
            host_address_namespaces().record(id, process, parent, link, boxed);
            tracing::debug!(
                session = %id,
                process,
                parent,
                "recorded the host-address box's PID namespace for the hostname proxy's owner lookup"
            );
            true
        }
        _ => {
            host_address_namespaces().forget(id);
            tracing::debug!(
                session = %id,
                process,
                parent,
                "the host-address box has no PID namespace of its own to record"
            );
            false
        }
    }
}

/// Records the host-address box's PID namespace, or refuses the launch
/// when there is none to record (NET-070). A box the launch cannot record
/// is one the hostname proxy cannot tell from a process outside every box,
/// so the launch fails closed rather than run it unattributed.
pub(crate) fn require_host_address_box_namespace(
    id: boxes::SessionId,
    supervisor: u32,
) -> std::io::Result<()> {
    require_host_address_box_namespace_with(
        id,
        supervisor,
        std::process::id(),
        NamespaceLink::ForChildren,
    )
}

/// [`require_host_address_box_namespace`], for a box launched by the box
/// launcher: its namespace is read from its first process `first`, which
/// must still be the child of its supervisor `supervisor` at each lookup.
/// The supervisor stays outside the box's PID namespace, so none of its own
/// links is the box's. The first process is pid 1 of the box's namespace,
/// and the link read is its `ns/pid`, never its `pid_for_children`, which
/// names a nested namespace once the process unshares one for its children.
pub(crate) fn require_host_address_box_namespace_of(
    id: boxes::SessionId,
    first: u32,
    supervisor: u32,
) -> std::io::Result<()> {
    require_host_address_box_namespace_with(id, first, supervisor, NamespaceLink::Own)
}

/// Records box `id`'s namespace as `process`'s `link` names it, or refuses
/// the launch; see [`require_host_address_box_namespace`].
fn require_host_address_box_namespace_with(
    id: boxes::SessionId,
    process: u32,
    parent: u32,
    link: NamespaceLink,
) -> std::io::Result<()> {
    if record_host_address_box_namespace_with(id, process, parent, link) {
        return Ok(());
    }
    tracing::warn!(
        session = %id,
        process,
        parent,
        "refused the host-address box: no PID namespace of its own to record for the hostname proxy's owner lookup"
    );
    Err(std::io::Error::other(
        "the box did not start: Minimal cannot read the box's process namespace, \
         so the hostname proxy cannot tell which box opens a connection",
    ))
}

/// The running host-address box whose PID namespace is `namespace`, the
/// `(device, inode)` of a process's `/proc/<pid>/ns/pid` (NET-070). `None`
/// when no running host-address box runs in it.
pub(crate) fn host_address_box_in_namespace(namespace: (u64, u64)) -> Option<boxes::SessionId> {
    host_address_namespaces().owner(namespace)
}

/// The task containers of the running boxes, by box: the container a
/// `min task run` invocation runs in, spawned by this daemon beside the
/// invocation's box (BOX-013). Each entry is the box and the container's
/// supervisor pid.
///
/// A box's own PID namespace ends with the box, but a task invocation runs
/// in a container of its own, and a stop that signals only the box leaves
/// the task running. The stop takes these records so it can end the task
/// containers first. Each record holds a pidfd opened while the supervisor
/// is still this daemon's unreaped child, so a stop signals through it and
/// never reaches a process that took a reaped supervisor's pid
/// ([`TaskContainer`]).
///
/// A box in `stopping` records no new container: from the moment its stop
/// starts until that stop ends, a record is refused, and the run kills the
/// container it just spawned. So the stop's one take sees every container
/// that can run, and a multi-invocation task starts no invocation after it.
/// A task run under way when the stop starts records no container after the
/// stop ends either: its spawn may still be in flight when the stop ends,
/// and nothing would stop the container it records then.
///
/// A task run that spawned a container delivers an exit: after the
/// container is reaped, the run still tears its network down and then
/// sends the exit code to the in-box helper. `exits_pending` holds those
/// runs, from the first record until the run ends ([`TaskRun`]), so a stop
/// waits for that delivery before it signals the box's own processes, even
/// a stop that starts after the container was reaped.
#[derive(Debug, Default)]
pub(crate) struct TaskContainers {
    by_box: BTreeMap<(boxes::SessionId, u32), std::sync::Arc<std::os::fd::OwnedFd>>,
    stopping: BTreeMap<boxes::SessionId, usize>,
    /// The task runs under way, by box and run number. `true` for a run
    /// that a stop of its box overtook: it records no container again.
    runs: BTreeMap<TaskRunId, bool>,
    /// The runs among them whose container was reaped.
    exits_pending: BTreeMap<TaskRunId, ()>,
}

/// One task run of a box ([`begin_task_run`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TaskRunId {
    id: boxes::SessionId,
    run: u64,
}

impl TaskContainers {
    /// Records the task container `supervisor` of box `id`, pinned by
    /// `pidfd`. Refused, and nothing is recorded, while a stop of the box
    /// is under way, and for a run that a stop overtook.
    fn record(
        &mut self,
        run: TaskRunId,
        supervisor: u32,
        pidfd: std::sync::Arc<std::os::fd::OwnedFd>,
    ) -> Result<(), TaskContainerRefused> {
        if self.stopping.contains_key(&run.id) {
            return Err(TaskContainerRefused::BoxStopping);
        }
        if self.runs.get(&run) == Some(&true) {
            return Err(TaskContainerRefused::BoxStopped);
        }
        self.by_box.insert((run.id, supervisor), pidfd);
        // The run delivers an exit from now on, even once a stop has taken
        // this record: the stop waits for it.
        if self.runs.contains_key(&run) {
            self.exits_pending.insert(run, ());
        }
        Ok(())
    }

    /// Drops the record of task run `run`'s container `supervisor`, which
    /// was reaped. The run's exit stays pending until the run ends.
    fn forget(&mut self, run: TaskRunId, supervisor: u32) {
        self.by_box.remove(&(run.id, supervisor));
    }

    /// Ends task run `run`: its exit was delivered, or the run is gone.
    fn end_run(&mut self, run: TaskRunId) {
        self.runs.remove(&run);
        self.exits_pending.remove(&run);
    }

    /// Whether a task run of box `id` spawned a container and has not
    /// delivered its exit yet.
    fn exit_pending(&self, id: boxes::SessionId) -> bool {
        self.exits_pending.keys().any(|run| run.id == id)
    }

    /// Takes every task container record of box `id`, so the stop that
    /// signals them cannot race a second take.
    fn take(&mut self, id: boxes::SessionId) -> Vec<(u32, std::sync::Arc<std::os::fd::OwnedFd>)> {
        let mut supervisors = Vec::new();
        self.by_box.retain(|(boxed, supervisor), pidfd| {
            if *boxed == id {
                supervisors.push((*supervisor, std::sync::Arc::clone(pidfd)));
                false
            } else {
                true
            }
        });
        supervisors
    }

    /// Marks a stop of box `id` as under way. It overtakes every task run
    /// of the box under way now.
    fn begin_stop(&mut self, id: boxes::SessionId) {
        *self.stopping.entry(id).or_default() += 1;
        for (_, overtaken) in self.runs.iter_mut().filter(|(run, _)| run.id == id) {
            *overtaken = true;
        }
    }

    /// Marks a stop of box `id` as over.
    fn end_stop(&mut self, id: boxes::SessionId) {
        if let std::collections::btree_map::Entry::Occupied(mut stops) = self.stopping.entry(id) {
            *stops.get_mut() -= 1;
            if *stops.get() == 0 {
                stops.remove();
            }
        }
    }
}

/// The running boxes' task containers ([`TaskContainers`]).
static TASK_CONTAINERS: std::sync::Mutex<TaskContainers> = std::sync::Mutex::new(TaskContainers {
    by_box: BTreeMap::new(),
    stopping: BTreeMap::new(),
    runs: BTreeMap::new(),
    exits_pending: BTreeMap::new(),
});

fn task_containers() -> std::sync::MutexGuard<'static, TaskContainers> {
    TASK_CONTAINERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The record of one task container ([`record_task_container`]). Dropping it
/// drops the record, so a run that ends on any path, its future dropped
/// included, leaves no pid behind for a later stop to signal.
#[derive(Debug)]
#[must_use = "dropping the record forgets the task container at once"]
pub(crate) struct TaskContainerRecord {
    run: TaskRunId,
    supervisor: u32,
}

impl Drop for TaskContainerRecord {
    fn drop(&mut self) {
        task_containers().forget(self.run, self.supervisor);
    }
}

/// A task run of a box under way (BOX-013), from before its first
/// invocation until its exit is delivered to the in-box helper. Dropping it
/// ends the run. The run's containers are recorded against it
/// ([`record_task_container`]).
#[derive(Debug)]
#[must_use = "dropping the run ends it at once"]
pub(crate) struct TaskRun {
    key: TaskRunId,
}

impl TaskRun {
    /// The run, as its container records name it.
    pub(crate) fn id(&self) -> TaskRunId {
        self.key
    }
}

impl Drop for TaskRun {
    fn drop(&mut self) {
        task_containers().end_run(self.key);
    }
}

/// A run of box `id` that no stop waits on: no [`TaskRun`] holds it, so
/// its records mark no exit as pending. For tests of the signalling alone.
#[cfg(test)]
pub(crate) fn untracked_task_run(id: boxes::SessionId) -> TaskRunId {
    TaskRunId { id, run: u64::MAX }
}

/// Starts a task run of box `id`. Drop it once the run's exit is delivered.
/// A run started while a stop of the box is under way records no container,
/// during that stop or after it.
pub(crate) fn begin_task_run(id: boxes::SessionId) -> TaskRun {
    static NEXT_RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let key = TaskRunId {
        id,
        run: NEXT_RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    };
    // A run that begins while a stop of its box is under way is overtaken
    // from the start: the stop has taken, or will take, the box's records
    // without it.
    let mut containers = task_containers();
    let overtaken = containers.stopping.contains_key(&id);
    containers.runs.insert(key, overtaken);
    TaskRun { key }
}

/// How many task containers box `id` has recorded and no stop has taken.
#[cfg(test)]
pub(crate) fn task_containers_recorded(id: boxes::SessionId) -> usize {
    task_containers()
        .by_box
        .keys()
        .filter(|(boxed, _)| *boxed == id)
        .count()
}

/// Whether a task run of box `id` spawned a container and has not
/// delivered its exit yet ([`TaskRun`]).
pub(crate) fn task_exit_pending(id: boxes::SessionId) -> bool {
    task_containers().exit_pending(id)
}

/// A stop of a box under way ([`begin_task_stop`]). While it is held, the
/// box records no new task container. Dropping it ends that.
#[derive(Debug)]
#[must_use = "dropping the stop lets the box record task containers again at once"]
pub(crate) struct TaskStop {
    id: boxes::SessionId,
}

impl Drop for TaskStop {
    fn drop(&mut self) {
        task_containers().end_stop(self.id);
    }
}

/// Why a task container was not recorded, so it must not run.
#[derive(Debug, thiserror::Error)]
pub(crate) enum TaskContainerRefused {
    /// A stop of the box is under way.
    #[error("the box is stopping")]
    BoxStopping,
    /// The box was stopped after the run started.
    #[error("the box was stopped")]
    BoxStopped,
    /// The container could not be pinned, and a stop could not signal it
    /// safely.
    #[error(
        "the task cannot run in this box: this kernel cannot open a pidfd on its process, \
         which `min box stop` needs to stop it ({0})"
    )]
    Unpinned(std::io::Error),
}

/// Records the task container `supervisor` that task run `run` just
/// spawned (BOX-013), so `min box stop` can end it with the box. Refused
/// while a stop of the box is under way ([`begin_task_stop`]).
///
/// The caller has not reaped `supervisor` yet, so the pidfd opened here
/// names that process for as long as the record exists, even after the
/// kernel gives its pid to another process. A container with no pidfd is
/// refused: a stop could only signal it by pid, which a reaped container
/// may have left to another process.
pub(crate) fn record_task_container(
    run: TaskRunId,
    supervisor: u32,
) -> Result<TaskContainerRecord, TaskContainerRefused> {
    record_task_container_opening(run, supervisor, pidfd_open)
}

/// [`record_task_container`], pinning `supervisor` with `open`.
pub(crate) fn record_task_container_opening(
    run: TaskRunId,
    supervisor: u32,
    open: impl FnOnce(u32) -> std::io::Result<std::os::fd::OwnedFd>,
) -> Result<TaskContainerRecord, TaskContainerRefused> {
    let pidfd = open(supervisor).map_err(TaskContainerRefused::Unpinned)?;
    task_containers().record(run, supervisor, std::sync::Arc::new(pidfd))?;
    Ok(TaskContainerRecord { run, supervisor })
}

/// Opens a pidfd on `pid` (`pidfd_open(2)`).
pub(crate) fn pidfd_open(pid: u32) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    // SAFETY: pidfd_open(2) takes a pid and flags=0, reads no memory of
    // ours, and returns an fd or -1.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_pidfd_open,
            libc::c_long::from(pid),
            0 as libc::c_long,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let raw = libc::c_int::try_from(raw).map_err(std::io::Error::other)?;
    // SAFETY: `raw` is a valid fd just returned by pidfd_open, owned by
    // nothing else.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) })
}

/// Sends `signal` to the process `pidfd` names (`pidfd_send_signal(2)`).
/// `false` when it is not delivered: the process was reaped, or the call
/// failed.
pub(crate) fn pidfd_send_signal(pidfd: &std::os::fd::OwnedFd, signal: i32) -> bool {
    use std::os::fd::AsRawFd as _;
    // SAFETY: pidfd_send_signal(2) with a null siginfo and flags=0 is
    // kill(2) on the pinned process; it reads no memory of ours.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            libc::c_long::from(pidfd.as_raw_fd()),
            libc::c_long::from(signal),
            0 as libc::c_long,
            0 as libc::c_long,
        )
    };
    rc == 0
}

/// One task container a stop took ([`take_task_containers`]): its
/// processes, and the pidfd that pins its supervisor.
///
/// Every scan and every signal first asks the pidfd whether the supervisor
/// still runs. Once it was reaped, its pid can belong to another process,
/// another box's supervisor included, so the container has no process and
/// gets no further signal. The supervisor itself is signalled through the
/// pidfd.
#[derive(Debug)]
pub(crate) struct TaskContainer {
    processes: BoxProcesses,
    pidfd: std::sync::Arc<std::os::fd::OwnedFd>,
}

impl TaskContainer {
    /// The supervisor's pid, as the record names it.
    #[cfg(test)]
    pub(crate) fn supervisor(&self) -> u32 {
        self.processes.root
    }

    /// Whether the supervisor is still the process the record pinned, and
    /// has not ended. A zombie has ended.
    fn runs(&self) -> bool {
        pidfd_send_signal(&self.pidfd, 0)
            && is_live(i32::try_from(self.processes.root).unwrap_or(i32::MAX))
    }

    /// The container's live processes, none once the supervisor was reaped.
    pub(crate) fn pids(&self) -> Vec<i32> {
        if !self.runs() {
            return Vec::new();
        }
        let pids = self.processes.pids();
        // What was read from `/proc` is the pinned process's only if it
        // still runs after the read.
        if self.runs() { pids } else { Vec::new() }
    }

    /// Sends `signal` to the container's processes: the supervisor's
    /// descendants first, then the supervisor through its pidfd. Stops as
    /// soon as the supervisor is gone. Answers how many processes it
    /// reached.
    pub(crate) fn signal(&self, signal: i32) -> usize {
        self.signal_scanned(&self.pids(), signal)
    }

    /// Sends `signal` to the processes a scan found, `scanned`, then to the
    /// supervisor through its pidfd when the scan listed it or listed
    /// nothing. A scan that could not read the supervisor lists nothing, and
    /// the pidfd still names it. A container in a PID namespace of its own
    /// does not list its supervisor, which the namespace's processes are
    /// signalled without.
    ///
    /// A descendant found by the scan can be reaped, and its pid given to
    /// another process, before the signal. So each descendant is pinned
    /// with a pidfd first, then checked again against `/proc`, and signalled
    /// through that pidfd. When the pid was reused before the pin, the check
    /// reads the new process and skips it. When it was reused after the pin,
    /// the signal goes to the pinned process, which has ended.
    pub(crate) fn signal_scanned(&self, scanned: &[i32], signal: i32) -> usize {
        let root = i32::try_from(self.processes.root).unwrap_or(i32::MAX);
        let mut reached = 0;
        let mut root_seen = scanned.is_empty();
        for &pid in scanned {
            if pid == root {
                root_seen = true;
                continue;
            }
            if !self.runs() {
                return reached;
            }
            let Ok(pinned) = u32::try_from(pid)
                .map_err(|_| ())
                .and_then(|pid| pidfd_open(pid).map_err(|_| ()))
            else {
                continue;
            };
            if self.processes.still_holds(pid, scanned) && pidfd_send_signal(&pinned, signal) {
                reached += 1;
            }
        }
        if root_seen && pidfd_send_signal(&self.pidfd, signal) {
            reached += 1;
        }
        reached
    }
}

/// Starts a stop of box `id` (BOX-013): until the returned [`TaskStop`] is
/// dropped, [`record_task_container`] refuses the box.
pub(crate) fn begin_task_stop(id: boxes::SessionId) -> TaskStop {
    task_containers().begin_stop(id);
    TaskStop { id }
}

/// Takes every task container of box `id` (BOX-013): the containers
/// `min box stop` signals before the box's own processes, so the task's
/// TERM trap runs and its exit code reaches the box's record.
pub(crate) fn take_task_containers(id: boxes::SessionId) -> Vec<TaskContainer> {
    let taken = task_containers().take(id);
    taken
        .into_iter()
        .map(|(supervisor, pidfd)| TaskContainer {
            processes: BoxProcesses::of_container(supervisor),
            pidfd,
        })
        .collect()
}

/// Pins the task container `supervisor` that a run just spawned and has not
/// reaped (#4284), so the run itself can stop it, as a stop of the box does
/// ([`TaskContainer::signal`]). The caller has not reaped `supervisor` yet,
/// so the pidfd names that process for as long as the container is held.
pub(crate) fn pin_task_container(supervisor: u32) -> std::io::Result<TaskContainer> {
    let pidfd = pidfd_open(supervisor)?;
    Ok(TaskContainer {
        processes: BoxProcesses::of_container(supervisor),
        pidfd: std::sync::Arc::new(pidfd),
    })
}

/// The `(device, inode)` of process `pid`'s PID namespace, or `None` when
/// `/proc` does not show it to this daemon.
#[cfg(test)]
pub(crate) fn pid_namespace_of(pid: u32) -> Option<(u64, u64)> {
    namespace_id(std::path::Path::new(&format!("/proc/{pid}/ns/pid")))
}

/// The deepest PID namespace nesting the kernel allows, plus the daemon's own.
const MAX_PID_NAMESPACE_DEPTH: usize = 33;

/// The `(device, inode)` of process `pid`'s PID namespace and of each of its
/// parents, innermost first, up to the daemon's own (NET-070). A process in a
/// box that makes a nested PID namespace (`unshare -p`, a container in the
/// box) runs in a namespace no box recorded. Its box's namespace is one of
/// the parents, so the owner lookup checks each of them. `None` when `/proc`
/// does not show the namespace or the kernel refuses to name a parent.
pub(crate) fn pid_namespaces_of(pid: u32) -> Option<Vec<(u64, u64)>> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::fs::MetadataExt as _;
    // `_IO(0xb7, 0x2)` from `<linux/nsfs.h>`.
    const NS_GET_PARENT: u32 = 0xb702;
    let mut current = std::fs::File::open(format!("/proc/{pid}/ns/pid")).ok()?;
    let mut lineage = Vec::new();
    loop {
        let meta = current.metadata().ok()?;
        lineage.push((meta.dev(), meta.ino()));
        if lineage.len() > MAX_PID_NAMESPACE_DEPTH {
            return None;
        }
        // SAFETY: `current` is an open namespace file for the whole call,
        // and `NS_GET_PARENT` takes no argument.
        // The request is `c_ulong` on glibc and `c_int` on musl.
        let parent = unsafe { libc::ioctl(current.as_raw_fd(), NS_GET_PARENT as _) };
        if parent < 0 {
            // EPERM: the parent lies outside the daemon's own namespace, or
            // there is none. The walk is complete.
            return (std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
                .then_some(lineage);
        }
        // SAFETY: the ioctl returned a new descriptor that nothing else owns.
        current = unsafe { std::fs::File::from_raw_fd(parent) };
    }
}

#[cfg(test)]
mod namespace_tests {
    use super::*;

    #[test]
    fn a_status_says_what_a_process_set_for_a_signal() {
        use boxplan::stop::Disposition;
        // SIGINT blocked, SIGHUP ignored, SIGTERM caught.
        let status = "Name:\tsh\nSigBlk:\t0000000000000002\nSigIgn:\t0000000000000001\n\
                      SigCgt:\t0000000000004000\n";
        assert_eq!(
            disposition_in(status, libc::SIGHUP),
            Some(Disposition::Ignored)
        );
        assert_eq!(
            disposition_in(status, libc::SIGTERM),
            Some(Disposition::Handled)
        );
        assert_eq!(
            disposition_in(status, libc::SIGINT),
            Some(Disposition::Default)
        );
        let blocked = signal_mask(status, "SigBlk").unwrap();
        assert!(mask_holds(blocked, libc::SIGINT));
        assert!(!mask_holds(blocked, libc::SIGTERM));
        assert_eq!(disposition_in("Name:\tsh\n", libc::SIGTERM), None);
        assert!(!mask_holds(u64::MAX, 0));
        assert!(!mask_holds(u64::MAX, 65));
        assert!(mask_holds(1 << 63, 64));
    }

    #[test]
    fn a_traced_process_and_one_a_kill_is_ending_take_the_signal_itself() {
        let quiet = "Name:\tsh\nTracerPid:\t0\nSigPnd:\t0000000000000000\n\
                     ShdPnd:\t0000000000004000\n";
        assert!(!takes_the_signal_itself(quiet));
        assert!(takes_the_signal_itself(
            &quiet.replace("TracerPid:\t0", "TracerPid:\t41")
        ));
        // SIGKILL pending for the thread, then for the process.
        assert!(takes_the_signal_itself(&quiet.replace(
            "SigPnd:\t0000000000000000",
            "SigPnd:\t0000000000000100"
        )));
        assert!(takes_the_signal_itself(&quiet.replace(
            "ShdPnd:\t0000000000004000",
            "ShdPnd:\t0000000000004100"
        )));
    }

    #[test]
    fn a_thread_in_a_signal_wait_is_read_from_its_system_call() {
        let task = tempfile::tempdir().unwrap();
        assert!(!waits_for_a_signal(task.path()));
        let wait = libc::SYS_rt_sigtimedwait;
        std::fs::write(
            task.path().join("syscall"),
            format!("{wait} 0x7ffc 0x0 0x0 0x8\n"),
        )
        .unwrap();
        assert!(waits_for_a_signal(task.path()));
        let other = libc::SYS_nanosleep;
        std::fs::write(task.path().join("syscall"), format!("{other} 0x7ffc 0x0\n")).unwrap();
        assert!(!waits_for_a_signal(task.path()));
        std::fs::write(task.path().join("syscall"), "running\n").unwrap();
        assert!(!waits_for_a_signal(task.path()));
    }

    #[test]
    fn a_stops_signals_end_a_process_by_default_and_the_kill_is_not_among_them() {
        for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT] {
            assert!(ends_by_default(signal), "{signal}");
        }
        for signal in [libc::SIGKILL, libc::SIGCHLD, libc::SIGWINCH, 0] {
            assert!(!ends_by_default(signal), "{signal}");
        }
    }

    /// NET-070: a record names its box while the supervisor runs, and drops
    /// when the supervisor stops. A supervisor that is not this process's
    /// child names no box.
    #[test]
    fn owner_by_pid_namespace_without_classifier_leaf_drops_at_stop() {
        let id = boxes::SessionId::parse_str("00000000-0000-0000-0000-0000000000c1").unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn a stand-in supervisor");
        let namespace = namespace_id(std::path::Path::new(&format!(
            "/proc/{}/ns/pid_for_children",
            child.id()
        )))
        .expect("the child's namespace is readable");
        let mut namespaces = BoxNamespaces::default();
        namespaces.record(
            id,
            child.id(),
            std::process::id(),
            NamespaceLink::ForChildren,
            namespace,
        );
        assert_eq!(namespaces.owner(namespace), Some(id));
        assert_eq!(namespaces.owner((0, 0)), None, "another namespace");

        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(namespaces.owner(namespace), None, "the box stopped");
        assert!(namespaces.by_box.is_empty(), "the record dropped");

        // pid 1 is never this process's child.
        namespaces.record(
            id,
            1,
            std::process::id(),
            NamespaceLink::ForChildren,
            namespace,
        );
        assert_eq!(namespaces.owner(namespace), None);

        // A supervisor whose children share this process's namespace records
        // nothing.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        assert!(!record_host_address_box_namespace(id, child.id()));
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// NET-070, for the box launcher's boxes: a namespace read from a
    /// process that is not this process's child, but its child's (the box's
    /// first process, a child of the launcher's supervisor), names its box
    /// while that process keeps its parent, and drops once it is gone.
    #[test]
    fn owner_by_pid_namespace_read_from_a_grandchild_drops_at_stop() {
        use std::io::BufRead as _;

        let id = boxes::SessionId::parse_str("00000000-0000-0000-0000-0000000000c3").unwrap();
        // A stand-in supervisor whose one child stands in for the box's
        // first process; it says the child's pid and waits for it.
        let mut supervisor = std::process::Command::new("sh")
            .args(["-c", "sleep 30 & echo $!; wait"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn a stand-in supervisor");
        let mut line = String::new();
        std::io::BufReader::new(supervisor.stdout.take().expect("its stdout"))
            .read_line(&mut line)
            .expect("the grandchild's pid");
        let first: u32 = line.trim().parse().expect("a pid");
        let namespace = namespace_id(std::path::Path::new(&format!("/proc/{first}/ns/pid")))
            .expect("the grandchild's namespace is readable");
        let mut namespaces = BoxNamespaces::default();
        namespaces.record(id, first, supervisor.id(), NamespaceLink::Own, namespace);
        assert_eq!(
            namespaces.owner(namespace),
            Some(id),
            "a grandchild of this process still names its box"
        );
        assert_eq!(
            namespaces.owner(namespace),
            Some(id),
            "and at the next lookup"
        );

        // The first process ends, and its supervisor with it.
        // SAFETY: kill(2) with a pid this test spawned and SIGKILL.
        unsafe { libc::kill(first.cast_signed(), libc::SIGKILL) };
        supervisor.wait().unwrap();
        assert_eq!(namespaces.owner(namespace), None, "the box stopped");
        assert!(namespaces.by_box.is_empty(), "the record dropped");
    }

    /// A box launcher's box whose first process is gone, or is not its
    /// supervisor's child, is read from the supervisor, as a hakoniwa box is.
    #[test]
    fn of_box_falls_back_to_the_supervisor_when_the_first_process_is_not_its_child() {
        let mut supervisor = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut stranger = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        // Not the supervisor's child: the fallback.
        assert_eq!(
            BoxProcesses::of_box(stranger.id(), supervisor.id()),
            BoxProcesses::of_container(supervisor.id())
        );
        stranger.kill().unwrap();
        stranger.wait().unwrap();
        // Gone: the fallback too.
        assert_eq!(
            BoxProcesses::of_box(stranger.id(), supervisor.id()),
            BoxProcesses::of_container(supervisor.id())
        );
        supervisor.kill().unwrap();
        supervisor.wait().unwrap();
    }

    /// NET-070: a launch whose box has no PID namespace of its own to record
    /// fails, so the box never runs unattributed. A plain child shares this
    /// process's namespace, which is the case the launcher must refuse.
    #[test]
    fn owner_by_pid_namespace_without_classifier_leaf_refuses_unrecorded_launch() {
        let id = boxes::SessionId::parse_str("00000000-0000-0000-0000-0000000000c2").unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let refused = require_host_address_box_namespace(id, child.id());
        child.kill().unwrap();
        child.wait().unwrap();
        let err = refused.expect_err("an unrecorded host-address box must not start");
        assert!(
            err.to_string()
                .contains("cannot tell which box opens a connection"),
            "{err}"
        );
        assert!(
            !host_address_namespaces().by_box.contains_key(&id),
            "no record"
        );
    }
}
