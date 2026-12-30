//! Host-address egress enforcement: the host's fact, the per-box
//! classifier leaf, and the launch gate over both.

use super::*;

/// The egress record of a launch: `per_box` when this launch placed a host-address box in a
/// classifier leaf and the box's declaration holds no rule the loaded table cannot enforce
/// ([`classifier::unenforceable_rules`]), `none` otherwise, and no record for any other network
/// mode. It is the box's own launch outcome, never the node fact re-read beside it. A leaf placed
/// over a table that is not refusing still records the leaf, and the reads lower it
/// ([`displayed_host_ip_enforcement`]).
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

// The node's fact and its writer live with networking, which reads them
// without importing the part of the daemon that runs boxes.
#[cfg(test)]
pub(crate) use crate::net::clear_host_ip_enforcement_fact;
pub use crate::net::set_host_ip_enforcement_fact;
pub(crate) use crate::net::{HostIpEnforcementFact, host_ip_enforcement_fact};

/// The per-box egress enforcement a session's display surfaces show.
///
/// A host-address box the classifier did not refuse shows its launch record, lowered to `none`
/// whenever the node fact says the host cannot decide per box and never raised above either. A box
/// its launch left unplaced stays `none` for its life, because the outcome belongs to its launch.
/// A host-address box that has not launched yet shows the node fact alone. Any other network mode
/// shows nothing, and so does a box the classifier refused.
///
/// The refusal is the launch's own gate, [`refused_unenforced_host_address_box`], so a display
/// cannot disagree with a launch. The gate's `placed` input is inferred from the fact's cause
/// ([`fact_places_a_leaf`]).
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
            Some(recorded) => match (recorded, fact.enforcement) {
                (HostIpEnforcement::PerBox, HostIpEnforcement::PerBox) => HostIpEnforcement::PerBox,
                _ => HostIpEnforcement::None,
            },
            None => fact.enforcement,
        }),
        _ => None,
    }
}

/// Whether a fact's cause says the tree is there to place a leaf in. `StepNotInstalled`,
/// `CannotConfine` and `DaemonNotPlaced` imply a box nothing places. Every other cause arises only
/// over a tree the step already installed, because the marker and the delegated subtrees gate the
/// probe. `None` places.
///
/// `pub(crate)` because the test launcher's mock models its placement from the same cause.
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

/// Serializes the tests that install a process-global stand-in or set the enforcement fact. Under
/// libtest every test of the binary shares one process, so a create, launch or listing driven by
/// another test would answer over it. Nextest runs each test in its own process.
#[cfg(test)]
pub(crate) static PROBE_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The test stand-in for the probe's reading, so the decision logic still runs over the tree and
/// mount table a test lays out.
#[cfg(test)]
pub(super) static CLASSIFIER_READING_STANDIN: std::sync::Mutex<
    Option<crate::net::classifier::Reading>,
> = std::sync::Mutex::new(None);

/// Points the decision's probe at `reading` for the rest of this process. Callers hold
/// [`PROBE_TEST_MUTEX`] from install to clear.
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

/// The probe's reading the decision answers over: the live probe, or under test an installed
/// stand-in.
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

/// The live probe, always. It is separate from the test arm so that arm's lock is not compiled
/// into the daemon.
#[cfg(not(test))]
pub(super) fn classifier_reading(
    root: &std::path::Path,
    guest: bool,
) -> crate::net::classifier::Reading {
    live_classifier_reading(root, guest)
}

/// The live probe a launch reads. A guest connects to the listener its boot holds, so the port
/// the probe is refused at is one the daemon held all along. A native host binds a listener per
/// reading.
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

/// Reads the classifier fact for a host-address launch, freshly, on the blocking pool, and writes
/// it to [`host_ip_enforcement_fact`]. The read is fresh because the fact rests on the table's
/// effect, which a kept start-time reading would miss.
///
/// The mount table ([`launch_mountinfo`]) comes back beside the decision, so the launch places
/// over the same table the decision read. `Err` means the blocking task was lost or panicked.
pub(crate) async fn re_read_classifier_fact(
    root: std::path::PathBuf,
    mountinfo_knob: Option<String>,
    guest: bool,
) -> std::io::Result<(Option<String>, crate::net::classifier::Decision)> {
    crate::traced::spawn_blocking(move || {
        let mountinfo = launch_mountinfo(mountinfo_knob);
        // An unplaced native daemon places no box and so refuses none, so its unreadable probe is
        // re-spelled as its placement. The placement is read once, before the probe.
        let unplaced = !guest && crate::net::classifier::daemon_unplaced(&root);
        let resolv_conf = crate::net::classifier::host_resolv_conf();
        let decision = crate::net::classifier::decide(
            &root,
            mountinfo.as_deref(),
            guest,
            &resolv_conf,
            || classifier_reading(&root, guest),
        )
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

/// The cgroup the node fact was last read in. `None` until a native daemon's start-up reading
/// records one, and always in a guest daemon, which is never moved. An async lock held across a
/// re-read, so a create that arrives meanwhile waits and answers over it.
static FACT_CGROUP: tokio::sync::Mutex<Option<String>> = tokio::sync::Mutex::const_new(None);

#[cfg(test)]
pub(crate) async fn set_fact_cgroup(cgroup: Option<String>) {
    *FACT_CGROUP.lock().await = cgroup;
}

#[cfg(test)]
pub(crate) async fn fact_cgroup() -> Option<String> {
    FACT_CGROUP.lock().await.clone()
}

/// Synchronous, for a test's drop guard: a watch the test aborted may still be dropping its guard
/// on another worker, so it waits up to a second for the lock.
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

/// The daemon's start-up reading of the node fact (`read`), and the watch that keeps it current
/// when the daemon is moved after it. `min finalize-install` under a running daemon installs the
/// tree and moves the daemon into its leaf, so without a re-read the creates that follow answer
/// with the cause read before the move.
///
/// `own_cgroup` is read before `read` runs and recorded as the cgroup the fact was read in, so a
/// placement that lands during the reading is still a move. A guest daemon is never moved, and a
/// host whose cgroup has no unified line has nothing to compare. Neither records a cgroup or
/// starts a watch, and `None` is returned.
pub async fn read_fact_and_watch_placement(
    root: std::path::PathBuf,
    mountinfo_knob: Option<String>,
    in_guest: bool,
    poll: std::time::Duration,
    own_cgroup: impl Fn() -> Option<String> + Send + 'static,
    read: impl FnOnce(),
) -> Option<tokio::task::JoinHandle<()>> {
    let at_reading = if in_guest { None } else { own_cgroup() };
    // A guest table records no DNS servers, so comparing it with the guest's resolv.conf says nothing.
    // A native table records the host's DNS servers, so it is compared with the host's resolv.conf.
    if !in_guest {
        let resolv_conf = crate::net::classifier::host_resolv_conf();
        crate::net::classifier::log_installed_rules(&root, &resolv_conf);
    }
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

/// Re-reads the node fact when `now` is a cgroup other than the one the fact was last read in,
/// records `now`, and says whether the re-read ran and succeeded. An unreadable `now`, or no
/// recorded cgroup, is no move. A failed re-read keeps the stored fact and answers `false`, so a
/// caller with a retry of its own still takes it. The move is recorded anyway, so a lost read is
/// not retried every poll.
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

/// Creates the classifier leaf this session's host-address box is placed in, named by the
/// box's id, under the tree the privileged step installs on a native host
/// (`scripts/install-host-classifier.sh`) and the guest daemon mounts for itself.
///
/// The tree has to be real first, on the host's cgroup2 and in the guest with `nsdelegate`, or the
/// leaf decides nothing while looking placed. See [`refused_unenforced_host_address_box`] for the
/// guest.
///
/// The daemon also has to be able to place a process in a leaf. The kernel gates a `cgroup.procs`
/// write on write permission to the common ancestor of source and destination, which is the
/// root-owned mount root above the tree for a daemon still in `user.slice`.
/// [`sandbox::classifier::probe_child_placement`] performs the migration with a throwaway child
/// first, so an unplaceable box is decided at the launch and not by a box that dies with `127`
/// in a closure whose stderr reaches no log.
///
/// `Ok(None)` means this host places no box: the tree is absent, or the daemon cannot place a
/// child in it. The box then runs unenforced.
///
/// `Err` means the leaf exists but is another box's, because two boxes in one leaf would
/// decide both their verdicts together.
pub(super) async fn create_session_leaf(
    root: &std::path::Path,
    mountinfo: Option<&str>,
    guest: bool,
    box_id: &boxes::BoxId,
    box_name: &str,
    verdict: sandbox::config::Verdict,
    can_decide_per_box: bool,
) -> io::Result<Option<sandbox::config::ClassifierLeaf>> {
    if !sandbox::classifier::tree_is_real(root, mountinfo, guest) {
        tracing::info!(
            session = box_name,
            tree = sandbox::classifier::TREE_ROOT,
            install = %sandbox::classifier::install_hint(),
            "this host has no classifier tree to place a box in; the session's \
             box runs unenforced",
        );
        return Ok(None);
    }
    // The box's own join performs this placement, so a throwaway child proves it: the proof is a
    // migration the kernel accepted, not the tree's existence. It runs on the blocking pool
    // because a fork and its reap do not belong on an executor thread, in the subtree this box's
    // verdict picked.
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
        // A missing tree is the installer's to install. A tree that refuses this daemon means the
        // daemon is not inside the delegated slice, which the installer's `--pid` step fixes on
        // the very next launch because the probe is per-launch.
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
            session = box_name,
            error = %e,
            daemon_cgroup = ?sandbox::classifier::own_cgroup_path(),
            install = %sandbox::classifier::install_hint(),
            hint,
            "{what}; {hint} — the session's box runs unenforced",
        );
        return Ok(None);
    }
    match create_or_reclaim_box_leaf(root, box_id, verdict) {
        Ok((leaf, reclaimed)) => {
            if reclaimed {
                tracing::info!(
                    session = box_name,
                    leaf = %leaf.display(),
                    "reclaimed this session's empty classifier leaf — a leftover a \
                     daemon death left behind; the kernel's rmdir emptiness test \
                     let it go, and the launch created it again for this box",
                );
            }
            // A leaf on a host whose table is not loaded decides nothing, so the line says
            // `per_box` only when the host can decide per box.
            if can_decide_per_box {
                tracing::info!(
                    session = box_name,
                    classifier = verdict.dir_name(),
                    leaf = %leaf.display(),
                    host_ip_enforcement = %HostIpEnforcement::PerBox.machine_str(),
                    "the host-address box's egress verdict is decided on its \
                     classifier leaf, in the {} subtree",
                    verdict.dir_name()
                );
            } else {
                tracing::info!(
                    session = box_name,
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
        // `NotFound` means no tree on this host because the privileged step has not run. That is a
        // deployment state, not a fault, so it logs at info.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(
                session = box_name,
                install = %sandbox::classifier::install_hint(),
                "the classifier tree is not installed on this host; \
                 the session's box runs unenforced",
            );
            Ok(None)
        }
        // A leaf named by this box's id that survives the reclaim is another box's.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
        Err(e) => {
            tracing::warn!(
                session = box_name,
                error = %e,
                "creating the session's classifier leaf; the box runs unenforced",
            );
            Ok(None)
        }
    }
}

/// Creates the box's classifier leaf, reclaiming a leftover empty one.
///
/// The sweep at daemon start cannot take a leaf made after it ran, such as one left by a daemon
/// that died between creating it and spawning the box into it. The kernel's emptiness test tells a
/// leftover from another box's leaf: the `rmdir` in [`sandbox::classifier::remove_box_leaf`]
/// is refused while the cgroup holds a process.
///
/// Returns the leaf and whether it was a reclaimed leftover. Split out of [`create_session_leaf`]
/// so tests can drive it over a stand-in tree.
pub(super) fn create_or_reclaim_box_leaf(
    root: &std::path::Path,
    box_id: &boxes::BoxId,
    verdict: sandbox::config::Verdict,
) -> io::Result<(std::path::PathBuf, bool)> {
    let id = box_id.to_string();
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
                             ({box_id}): the leaf this launch found still exists \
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

/// Whether a host-address box this host cannot give a verdict of its own must be refused rather
/// than launched unenforced, and with what words.
///
/// In the guest the tree and the table are this daemon's own boot's work, so no privileged step
/// can fix either half. A box that cannot be placed in a leaf has no leaf to decide on, and a
/// deny-all box whose table is not loaded would run placed while nothing refuses its connections.
/// Both are refused. An allow box needs no verdict enforced, so a guest that places it runs it.
///
/// Natively, a box runs unenforced in every state this host can still fix from itself: the step
/// not installed, a tree no cgroup2 with `nsdelegate` confines, a box that declares no verdict to
/// enforce. The exception stops at a placed deny-all box over one of the two probe causes:
/// `TableNotEffective` (the marker vouches for a refusal the probe did not read) and
/// `ProbeUnreadable` (the table's effect could not be read). Both causes arise only over a tree
/// the step already installed, so the refusal is a placed box's, never an unplaced one's.
pub(super) fn refused_unenforced_host_address_box(
    guest: bool,
    network_mode: NetworkMode,
    verdict: sandbox::config::Verdict,
    placed: bool,
    decision: Option<&crate::net::classifier::Decision>,
) -> Option<String> {
    // Only a host-address box has a verdict the classifier could decide, and only its launch
    // reads a decision. A launch that read nothing refuses nothing here.
    if !matches!(network_mode, NetworkMode::HostNet) {
        return None;
    }
    // The guest's unplaced box is refused without a decision read, because there is no tree to
    // decide in.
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
            // A daemon outside its own leaf places no box, so this cause should not meet a
            // placed one. If it does, the box is refused: the re-spelling may change an unplaced
            // box's words, but must never let a placed deny-all box run where the probe cause
            // refused it.
            Some(crate::net::classifier::Cause::DaemonNotPlaced) => Some(format!(
                "this daemon is not in its classifier leaf, yet it placed a \
                 deny-all box over a table it could not prove in force, so the \
                 box's connections might not be refused: the box was refused \
                 rather than run unenforced (place the daemon: {install})",
                install = sandbox::classifier::install_hint()
            )),
            // Every other cause is a state this host can fix from itself, or a host that
            // decides, whose refusal no gate makes. The record and notice say what those boxes
            // run instead.
            _ => None,
        };
    }
    None
}

/// Whether a launch whose host-address box was not placed in a classifier leaf, or was placed on
/// a host that cannot decide per box, advises about that state.
///
/// It is the counterpart of [`refused_unenforced_host_address_box`]: a box that gate refuses
/// advises nothing, and every other unenforced host-address box advises once per launch. The state
/// is read from the placement and the decision, not from the launch's record, because the record
/// says `per_box` for any placed box while the advisory names the box's current state. A launch
/// minted for lifecycle hooks advises nobody, which the launch folds in over
/// [`SandboxLauncher::for_hooks`].
pub(super) fn advises_unenforced_placement(
    network_mode: NetworkMode,
    leaf: Option<&sandbox::config::ClassifierLeaf>,
    decision: Option<&crate::net::classifier::Decision>,
) -> bool {
    matches!(network_mode, NetworkMode::HostNet)
        && !(leaf.is_some() && decision.is_some_and(|d| d.can_decide_per_box()))
}

/// The advisory text for a launch whose host-address box runs unenforced, spelled for the host and
/// the state that produced it. The guest names no install command, because no privileged step
/// exists inside a microVM.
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

/// Moves the box's container supervisor into its classifier leaf.
///
/// The supervisor never passes through the sandbox's pre-exec closure: hakoniwa forks it inside
/// `spawn()`, before the program's child runs the closure that joins the leaf. The daemon writes
/// it in from its own namespaces, where the leaf is reachable, and everything the program forks
/// later takes the leaf from its parent.
///
/// [`sandbox::classifier::place_supervisor`] reads the leaf's own `cgroup.procs` back, which must
/// list the supervisor. The program is still held at its start gate, so the supervisor is alive
/// for the read. An `Err` means the supervisor is not in the leaf.
pub(super) fn place_box_processes(
    leaf: &sandbox::config::ClassifierLeaf,
    supervisor: u32,
) -> std::io::Result<()> {
    sandbox::classifier::place_supervisor(leaf, supervisor)
}

/// `Ok` when `members`, the text of a leaf's `cgroup.procs`, lists `pid`.
#[cfg(test)]
pub(super) use sandbox::classifier::leaf_lists_pid;

/// The error a launch fails with when the box's supervisor could not be placed in its classifier
/// leaf. Every process of a host-address box must stay in the cgroup its verdict is decided on, so
/// the launch fails. `cause` is [`place_box_processes`]'s error. The daemon logs the full error with the leaf
/// and the pid, which a `min bug` bundle carries.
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

/// Every process of one box, as a stop signals them: the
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

/// Where a box's processes are, as `BoxProcesses::of_container` found them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessScope {
    /// Every process in the PID namespace with this `(device, inode)`.
    Namespace((u64, u64)),
    /// The supervisor and its descendants, in the daemon's own namespace.
    Tree,
    /// The one process `root`: the shim of an in-box task run. Its command
    /// is a process of the box, which the shim ends when it is signalled.
    Alone,
    /// No process: the supervisor is not this daemon's child, or its
    /// namespace could not be read.
    Gone,
}

impl BoxProcesses {
    /// The processes of the box whose container supervisor is `root`.
    pub(crate) fn of_container(root: u32) -> Self {
        // A reaped supervisor's pid can be reused. Only a child of this daemon can still be the
        // supervisor it spawned.
        if parent_of(root) != Some(std::process::id()) {
            tracing::debug!(
                container_pid = root,
                "stop: the container supervisor is no longer this daemon's child; no process to signal"
            );
            return Self {
                root,
                scope: ProcessScope::Gone,
                held: None,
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
        Self { root, scope, held }
    }

    /// The one process `root`, a child of this daemon: the shim of an in-box
    /// task run. `/proc/<root>/ns/pid_for_children` names the box's PID
    /// namespace once the shim has joined it, so [`Self::of_container`]
    /// would take every process of the box for the shim's.
    pub(crate) fn of_shim(root: u32) -> Self {
        let scope = if parent_of(root) == Some(std::process::id()) {
            ProcessScope::Alone
        } else {
            ProcessScope::Gone
        };
        Self {
            root,
            scope,
            held: None,
        }
    }

    /// Whether `pid` is still one of the box's processes, read again from
    /// `/proc` after a scan that found it: a process in the box's PID
    /// namespace, or, in the daemon's own namespace, a child of a process in
    /// `scanned`, the processes that scan found.
    fn still_holds(&self, pid: i32, scanned: &[i32]) -> bool {
        match self.scope {
            ProcessScope::Gone | ProcessScope::Alone => false,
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
            ProcessScope::Alone => i32::try_from(self.root)
                .ok()
                .filter(|root| is_live(*root))
                .into_iter()
                .collect(),
        }
    }

    /// Sends `signal` to every live process of the box. Answers how many
    /// processes it reached. A process that ends between the scan and the
    /// signal is not counted.
    pub(crate) fn signal(&self, signal: i32) -> usize {
        self.pids()
            .into_iter()
            .filter(|pid| {
                // SAFETY: `kill` reads no memory of ours. A pid that is gone
                // answers ESRCH, which the count leaves out.
                unsafe { libc::kill(*pid, signal) == 0 }
            })
            .count()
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
/// hostname proxy's owner lookup.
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

/// The PID namespaces of the running host-address boxes, by box. A host-address box shares the
/// node's network namespace, so on a host without the classifier, where no box has a leaf, the
/// holder of a connection's socket is named by its PID namespace ([`BoxProcesses`]).
#[derive(Debug, Default)]
pub(crate) struct BoxNamespaces {
    by_box: BTreeMap<boxes::BoxId, BoxNamespace>,
}

impl BoxNamespaces {
    /// Records `namespace` as the PID namespace of box `id`, read from
    /// `process`'s `link`, `process` being the child of `parent`. A later
    /// launch of the same box replaces the record.
    fn record(
        &mut self,
        id: boxes::BoxId,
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
    fn forget(&mut self, id: boxes::BoxId) {
        self.by_box.remove(&id);
    }

    /// The running box whose PID namespace is `namespace`, if one is. Each
    /// record of a box that stopped is dropped first, so a namespace the
    /// kernel freed and gave to another process names no box.
    fn owner(&mut self, namespace: (u64, u64)) -> Option<boxes::BoxId> {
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
/// supervisor `supervisor` this daemon just spawned. The hostname
/// proxy names the box by it when no holder of a connection runs in a
/// classifier leaf. The record drops when the box stops: a lookup checks that
/// the supervisor still runs first.
///
/// Answers whether it recorded one. A supervisor whose children share this
/// daemon's PID namespace (the test launcher's plain process) records
/// nothing, because that namespace holds every process of the host. A
/// namespace that cannot be read records nothing too.
#[cfg(test)]
pub(crate) fn record_host_address_box_namespace(id: boxes::BoxId, supervisor: u32) -> bool {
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
    id: boxes::BoxId,
    process: u32,
    parent: u32,
    link: NamespaceLink,
) -> bool {
    let own = namespace_id(std::path::Path::new("/proc/self/ns/pid"));
    let boxed = link.of(process);
    match (boxed, own) {
        (Some(boxed), Some(own)) if boxed != own => {
            host_address_namespaces().record(id, process, parent, link, boxed);
            crate::net::set_box_in_namespace(host_address_box_in_namespace);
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
/// when there is none to record. A box the launch cannot record
/// is one the hostname proxy cannot tell from a process outside every box,
/// so the launch fails closed rather than run it unattributed.
pub(crate) fn require_host_address_box_namespace(
    id: boxes::BoxId,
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
    id: boxes::BoxId,
    first: u32,
    supervisor: u32,
) -> std::io::Result<()> {
    require_host_address_box_namespace_with(id, first, supervisor, NamespaceLink::Own)
}

/// Records box `id`'s namespace as `process`'s `link` names it, or refuses
/// the launch; see [`require_host_address_box_namespace`].
fn require_host_address_box_namespace_with(
    id: boxes::BoxId,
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
/// `(device, inode)` of a process's `/proc/<pid>/ns/pid`. `None`
/// when no running host-address box runs in it.
fn host_address_box_in_namespace(namespace: (u64, u64)) -> Option<boxes::BoxId> {
    host_address_namespaces().owner(namespace)
}

/// The task containers of the running boxes, by box: the container a `min task run` invocation
/// runs in, spawned by this daemon beside the invocation's box. Each entry is the box and the
/// container's supervisor pid.
///
/// A task invocation runs in a container of its own, so a stop that signals only the box leaves
/// the task running. The stop takes these records to end the task containers first. Each record
/// holds a pidfd opened while the supervisor is still this daemon's unreaped child, so a stop
/// never reaches a process that took a reaped supervisor's pid ([`TaskContainer`]).
///
/// From the moment a box's stop starts until it ends, a record is refused and the run kills the
/// container it just spawned, so the stop's one take sees every container that can run. A run
/// under way when the stop starts records no container after the stop ends either, because its
/// spawn may still be in flight and nothing would stop that container.
///
/// After its container is reaped, a run still tears its network down and sends the exit code to
/// the in-box helper. `exits_pending` holds those runs from the first record until the run ends
/// ([`TaskRun`]), so a stop waits for that delivery before it signals the box's own processes.
#[derive(Debug, Default)]
pub(crate) struct TaskContainers {
    /// By run and supervisor pid. A reaped supervisor's pid can go to a process of another run while
    /// the first run still holds its record, so the pid alone names no record.
    by_run: BTreeMap<(TaskRunId, u32), (std::sync::Arc<std::os::fd::OwnedFd>, Recorded)>,
    stopping: BTreeMap<boxes::BoxId, usize>,
    /// The task runs under way, by box and run number. `true` for a run
    /// that a stop of its box overtook: it records no container again.
    runs: BTreeMap<TaskRunId, bool>,
    /// The runs among them whose container was reaped.
    exits_pending: BTreeMap<TaskRunId, ()>,
}

/// One task run of a box ([`begin_task_run`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TaskRunId {
    id: boxes::BoxId,
    run: u64,
}

/// What a record of [`TaskContainers`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recorded {
    /// The supervisor of a container of its own.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "no run starts a task container")
    )]
    Container,
    /// The shim of a task that runs as a process of its box. A stop signals
    /// the shim alone, and the shim ends its command's process group.
    Shim,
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
        recorded: Recorded,
    ) -> Result<(), TaskContainerRefused> {
        if self.stopping.contains_key(&run.id) {
            return Err(TaskContainerRefused::BoxStopping);
        }
        if self.runs.get(&run) == Some(&true) {
            return Err(TaskContainerRefused::BoxStopped);
        }
        self.by_run.insert((run, supervisor), (pidfd, recorded));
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
        self.by_run.remove(&(run, supervisor));
    }

    /// Ends task run `run`: its exit was delivered, or the run is gone.
    fn end_run(&mut self, run: TaskRunId) {
        self.runs.remove(&run);
        self.exits_pending.remove(&run);
    }

    /// Whether a task run of box `id` spawned a container and has not
    /// delivered its exit yet.
    fn exit_pending(&self, id: boxes::BoxId) -> bool {
        self.exits_pending.keys().any(|run| run.id == id)
    }

    /// Takes every task container record of box `id`, so the stop that
    /// signals them cannot race a second take.
    fn take(
        &mut self,
        id: boxes::BoxId,
    ) -> Vec<(u32, std::sync::Arc<std::os::fd::OwnedFd>, Recorded)> {
        let mut supervisors = Vec::new();
        self.by_run.retain(|(run, supervisor), (pidfd, recorded)| {
            if run.id == id {
                supervisors.push((*supervisor, std::sync::Arc::clone(pidfd), *recorded));
                false
            } else {
                true
            }
        });
        supervisors
    }

    /// Marks a stop of box `id` as under way. It overtakes every task run
    /// of the box under way now.
    fn begin_stop(&mut self, id: boxes::BoxId) {
        *self.stopping.entry(id).or_default() += 1;
        for (_, overtaken) in self.runs.iter_mut().filter(|(run, _)| run.id == id) {
            *overtaken = true;
        }
    }

    /// Marks a stop of box `id` as over.
    fn end_stop(&mut self, id: boxes::BoxId) {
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
    by_run: BTreeMap::new(),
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

/// A task run of a box under way, from before its first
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
pub(crate) fn untracked_task_run(id: boxes::BoxId) -> TaskRunId {
    TaskRunId { id, run: u64::MAX }
}

/// Starts a task run of box `id`. Drop it once the run's exit is delivered.
/// A run started while a stop of the box is under way records no container,
/// during that stop or after it.
pub(crate) fn begin_task_run(id: boxes::BoxId) -> TaskRun {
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
pub(crate) fn task_containers_recorded(id: boxes::BoxId) -> usize {
    task_containers()
        .by_run
        .keys()
        .filter(|(run, _)| run.id == id)
        .count()
}

/// Whether a task run of box `id` spawned a container and has not
/// delivered its exit yet ([`TaskRun`]).
pub(crate) fn task_exit_pending(id: boxes::BoxId) -> bool {
    task_containers().exit_pending(id)
}

/// A stop of a box under way ([`begin_task_stop`]). While it is held, the
/// box records no new task container. Dropping it ends that.
#[derive(Debug)]
#[must_use = "dropping the stop lets the box record task containers again at once"]
pub(crate) struct TaskStop {
    id: boxes::BoxId,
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
/// spawned, so `min box stop` can end it with the box. Refused
/// while a stop of the box is under way ([`begin_task_stop`]).
///
/// The caller has not reaped `supervisor` yet, so the pidfd opened here
/// names that process for as long as the record exists, even after the
/// kernel gives its pid to another process. A container with no pidfd is
/// refused: a stop could only signal it by pid, which a reaped container
/// may have left to another process.
#[cfg(test)]
pub(crate) fn record_task_container(
    run: TaskRunId,
    supervisor: u32,
) -> Result<TaskContainerRecord, TaskContainerRefused> {
    record_task_container_opening(run, supervisor, pidfd_open)
}

/// Records `shim`, the shim of a command that task run `run` just started
/// as a process of its box, so `min box stop` ends that command
/// before the box's other processes. Refused as [`record_task_container`]
/// is.
///
/// A stop signals the shim alone, through the pidfd opened here. The shim
/// forwards the signal to its command's process group and ends that group
/// after its grace period. No other process of the box is signalled at this
/// step.
pub(crate) fn record_task_shim(
    run: TaskRunId,
    shim: u32,
) -> Result<TaskContainerRecord, TaskContainerRefused> {
    let pidfd = pidfd_open(shim).map_err(TaskContainerRefused::Unpinned)?;
    task_containers().record(run, shim, std::sync::Arc::new(pidfd), Recorded::Shim)?;
    Ok(TaskContainerRecord {
        run,
        supervisor: shim,
    })
}

/// [`record_task_container`], pinning `supervisor` with `open`.
#[cfg(test)]
pub(crate) fn record_task_container_opening(
    run: TaskRunId,
    supervisor: u32,
    open: impl FnOnce(u32) -> std::io::Result<std::os::fd::OwnedFd>,
) -> Result<TaskContainerRecord, TaskContainerRefused> {
    let pidfd = open(supervisor).map_err(TaskContainerRefused::Unpinned)?;
    task_containers().record(
        run,
        supervisor,
        std::sync::Arc::new(pidfd),
        Recorded::Container,
    )?;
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

/// Starts a stop of box `id`: until the returned [`TaskStop`] is
/// dropped, [`record_task_container`] refuses the box.
pub(crate) fn begin_task_stop(id: boxes::BoxId) -> TaskStop {
    task_containers().begin_stop(id);
    TaskStop { id }
}

/// Takes every task container of box `id`: the containers
/// `min box stop` signals before the box's own processes, so the task's
/// TERM trap runs and its exit code reaches the box's record.
pub(crate) fn take_task_containers(id: boxes::BoxId) -> Vec<TaskContainer> {
    let taken = task_containers().take(id);
    taken
        .into_iter()
        .map(|(supervisor, pidfd, recorded)| TaskContainer {
            processes: match recorded {
                Recorded::Container => BoxProcesses::of_container(supervisor),
                Recorded::Shim => BoxProcesses::of_shim(supervisor),
            },
            pidfd,
        })
        .collect()
}

/// The `(device, inode)` of process `pid`'s PID namespace, or `None` when
/// `/proc` does not show it to this daemon.
#[cfg(test)]
pub(crate) fn pid_namespace_of(pid: u32) -> Option<(u64, u64)> {
    namespace_id(std::path::Path::new(&format!("/proc/{pid}/ns/pid")))
}

#[cfg(test)]
mod namespace_tests {
    use super::*;

    #[test]
    fn owner_by_pid_namespace_without_classifier_leaf_drops_at_stop() {
        let id = boxes::BoxId::parse_str("00000000-0000-0000-0000-0000000000c1").unwrap();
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

    /// For the box launcher's boxes: a namespace read from a
    /// process that is not this process's child, but its child's (the box's
    /// first process, a child of the launcher's supervisor), names its box
    /// while that process keeps its parent, and drops once it is gone.
    #[test]
    fn owner_by_pid_namespace_read_from_a_grandchild_drops_at_stop() {
        use std::io::BufRead as _;

        let id = boxes::BoxId::parse_str("00000000-0000-0000-0000-0000000000c3").unwrap();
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

    // A reaped supervisor's pid can go to another run of the box while the first run still holds its
    // record.
    #[test]
    fn a_task_record_drops_only_its_own_runs_entry() {
        let id = boxes::BoxId::mint();
        let (first, second) = (TaskRunId { id, run: 1 }, TaskRunId { id, run: 2 });
        let pid = std::process::id();
        let mut containers = TaskContainers::default();
        for run in [first, second] {
            let pidfd = std::sync::Arc::new(pidfd_open(pid).unwrap());
            containers.record(run, pid, pidfd, Recorded::Shim).unwrap();
        }
        containers.forget(first, pid);
        assert_eq!(containers.take(id).len(), 1, "the second run's shim");
    }

    /// A plain child shares this process's namespace, which is the case the launcher must refuse.
    #[test]
    fn owner_by_pid_namespace_without_classifier_leaf_refuses_unrecorded_launch() {
        let id = boxes::BoxId::parse_str("00000000-0000-0000-0000-0000000000c2").unwrap();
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

#[cfg(test)]
mod rules_version_tests {
    use super::refused_unenforced_host_address_box;
    use crate::net::classifier::{
        Cause, Decision, InstalledRules, Reading, advisory_text, decide_over, installed_rules,
    };
    use boxes::NetworkMode;
    use sandbox::config::Verdict;

    /// A stand-in cgroup2 mount with the tree's two subtrees delegated, and its mount table line.
    fn delegated_tree() -> (tempfile::TempDir, std::path::PathBuf, String) {
        let scratch = tempfile::tempdir().expect("a temp dir standing in for the cgroup2 mount");
        let mountpoint = scratch.path().join("cgroup");
        let root = mountpoint.join("minimald.slice");
        for verdict in [Verdict::Deny, Verdict::Allow] {
            let subtree = root
                .join(sandbox::classifier::BOXES_DIR)
                .join(verdict.dir_name());
            std::fs::create_dir_all(&subtree).expect("the step makes the subtree");
            for file in ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"] {
                std::fs::write(subtree.join(file), "").expect("the step delegates the subtree");
            }
        }
        let mountinfo = format!(
            "35 30 0:26 / {} rw,relatime shared:2 - cgroup2 cgroup2 rw,nsdelegate\n",
            mountpoint.display()
        );
        (scratch, root, mountinfo)
    }

    fn launch_refusal(
        decision: &crate::net::classifier::Decision,
        verdict: Verdict,
        placed: bool,
    ) -> Option<String> {
        refused_unenforced_host_address_box(
            false,
            NetworkMode::HostNet,
            verdict,
            placed,
            Some(decision),
        )
    }

    #[test]
    fn host_address_box_starts_where_host_cannot_decide() {
        let (_scratch, root, mountinfo) = delegated_tree();

        // No table: the host cannot decide per box, and a host-address box of
        // either verdict starts unplaced, as it did before the table existed.
        assert_eq!(installed_rules(&root, ""), InstalledRules::Absent);
        let undecided = decide_over(
            &root,
            Some(&mountinfo),
            false,
            "",
            || panic!("a host without the table runs no probe"),
            || unreachable!("a native host lists no table"),
        );
        assert_eq!(undecided.cause(), Some(Cause::StepNotInstalled));
        for verdict in [Verdict::Deny, Verdict::Allow] {
            assert_eq!(
                launch_refusal(&undecided, verdict, false),
                None,
                "a host that cannot decide per box starts the {verdict:?} box"
            );
        }

        // A table installed before the rules carried a version: it still
        // decides per box, and every box starts as it did over it.
        std::fs::create_dir(root.join(sandbox::classifier::TABLE_MARKER)).expect("the marker");
        std::fs::create_dir(root.join("ct-mark-mask-0x30000000")).expect("the mask record");
        assert_eq!(
            installed_rules(&root, ""),
            InstalledRules::OutOfDate { recorded: None }
        );
        let older = decide_over(
            &root,
            Some(&mountinfo),
            false,
            "",
            || Reading::Refused(Vec::new()),
            || unreachable!("a native host lists no table"),
        );
        assert!(
            older.can_decide_per_box(),
            "an older table decides per box: {older:?}"
        );
        assert_eq!(older.cause(), Some(Cause::RulesOutOfDate));
        for verdict in [Verdict::Deny, Verdict::Allow] {
            assert_eq!(
                launch_refusal(&older, verdict, true),
                None,
                "an older table starts the placed {verdict:?} box"
            );
        }

        std::fs::create_dir(root.join(format!(
            "rules-version-{}",
            crate::net::classifier::RULES_VERSION
        )))
        .expect("the version record");
        assert_eq!(installed_rules(&root, ""), InstalledRules::Current);
    }

    #[test]
    fn older_table_is_named_at_box_create() {
        let _fact_window = crate::box_runtime::PROBE_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        struct ClearFact;
        impl Drop for ClearFact {
            fn drop(&mut self) {
                crate::net::clear_host_ip_enforcement_fact();
            }
        }
        let _clear = ClearFact;
        let (_scratch, root, mountinfo) = delegated_tree();
        std::fs::create_dir(root.join(sandbox::classifier::TABLE_MARKER)).expect("the marker");
        std::fs::create_dir(root.join("ct-mark-mask-0x30000000")).expect("the mask record");
        let older = decide_over(
            &root,
            Some(&mountinfo),
            false,
            "",
            || Reading::Refused(Vec::new()),
            || unreachable!("a native host lists no table"),
        );
        crate::net::set_host_ip_enforcement_fact(&older);
        let fact = crate::net::host_ip_enforcement_fact();

        // The create reply's advisory is built from the fact's cause, and the box still starts
        // decided per box.
        assert_eq!(fact.cause, Some(Cause::RulesOutOfDate));
        assert!(fact.can_decide_per_box());
        assert_eq!(
            super::displayed_host_ip_enforcement(
                false,
                NetworkMode::HostNet,
                Verdict::Allow,
                &fact,
                None,
            ),
            Some(minimald_rpc::HostIpEnforcement::PerBox)
        );
        let cause = fact.cause.expect("the fact carries the cause");
        assert_eq!(
            cause.install_command().as_deref(),
            Some("min finalize-install")
        );
        let allow = boxes::EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            ..boxes::EgressPolicy::deny_all()
        };
        assert_eq!(
            advisory_text(cause, &allow),
            "note: the box network rules on this machine are out of date, so this box can still \
             reach link-local addresses, such as 169.254.169.254, and 100.64.0.0/10.\n  \
             Update them: min finalize-install"
        );
        assert_eq!(
            advisory_text(cause, &boxes::EgressPolicy::deny_all()),
            "note: the box network rules on this machine are out of date.\n  \
             Update them: min finalize-install"
        );
        assert_eq!(launch_refusal(&older, Verdict::Deny, true), None);

        // A table at the current version whose recorded DNS servers no longer match is named
        // the same way, with its own reason.
        std::fs::create_dir(root.join(format!(
            "rules-version-{}",
            crate::net::classifier::RULES_VERSION
        )))
        .expect("the version record");
        let moved = Decision::decided()
            .over_installed_rules(&installed_rules(&root, "nameserver 169.254.169.253\n"));
        assert!(moved.can_decide_per_box());
        assert_eq!(moved.cause(), Some(Cause::DnsServersChanged));
        assert!(
            advisory_text(Cause::DnsServersChanged, &allow)
                .contains("Update them: min finalize-install"),
        );
    }
}
