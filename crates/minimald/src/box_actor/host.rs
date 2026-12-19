use super::*;

/// A launched host: its handle, paired with the `JoinHandle` of its runtime
/// loop so teardown can be awaited on destroy.
pub(super) type LaunchedHost = (
    box_runtime::HostHandle,
    JoinHandle<Result<box_runtime::HostExit, std::io::Error>>,
);

/// The root-owned helper the privileged step installs (BEP-018). It adds
/// one box leaf under the allow subtree to the table's set of leaves that
/// are refused UDP to port 443, or removes it, and it refuses every other
/// path. Spelled the same as `QUIC443_HELPER` in
/// `scripts/install-host-classifier.sh`, whose sudoers drop-in lets the
/// daemon's account run it with `sudo -n`.
pub(super) const QUIC443_LEAF_HELPER: &str = "/usr/local/lib/minimal/quic443-leaf";

/// Runs `helper` through `sudo` with `-n`, so it never waits for a
/// password, to `verb` (`add` or `remove`) the box leaf `leaf` in the
/// blocked-leaves set. A refusal or a failure to run is logged with what
/// the helper said, and returned. A refused add leaves the leaf
/// unrecorded and fails the launch that needed it, so the block never
/// fails open. A refused remove keeps the leaf recorded for a retry, and
/// the box keeps running.
pub(super) fn run_quic443_leaf_helper(
    sudo: &std::path::Path,
    helper: &std::path::Path,
    verb: &str,
    leaf: &std::path::Path,
) -> std::io::Result<()> {
    let ran = std::process::Command::new(sudo)
        .arg("-n")
        .arg(helper)
        .arg(verb)
        .arg(leaf)
        .stdin(std::process::Stdio::null())
        .output();
    let error = match ran {
        Ok(ran) if ran.status.success() => return Ok(()),
        Ok(ran) => std::io::Error::other(format!(
            "{} exited with {}: {}",
            helper.display(),
            ran.status,
            String::from_utf8_lossy(&ran.stderr).trim()
        )),
        Err(error) => std::io::Error::new(
            error.kind(),
            format!(
                "cannot run {} -n {}: {error}",
                sudo.display(),
                helper.display()
            ),
        ),
    };
    tracing::warn!(
        leaf = %leaf.display(),
        verb,
        helper = %helper.display(),
        %error,
        "the QUIC block helper refused a change to the set of leaves refused UDP 443; \
         a refused add fails the launch that needed it, and a refused remove is \
         tried again at the next change. scripts/install-host-classifier.sh \
         installs the helper"
    );
    Err(error)
}

/// The cgroup operations of the daemon's launch and stop paths (BEP-018):
/// the process moves of [`crate::net::classifier::KernelMoves`], and the
/// blocked-leaves set changed through [`QUIC443_LEAF_HELPER`].
pub(super) struct HostMoves;

impl crate::net::classifier::CgroupMoves for HostMoves {
    fn procs(&self, leaf: &std::path::Path) -> std::io::Result<Vec<i32>> {
        crate::net::classifier::KernelMoves.procs(leaf)
    }

    fn migrate(&self, pid: i32, to: &std::path::Path) -> std::io::Result<()> {
        crate::net::classifier::KernelMoves.migrate(pid, to)
    }

    fn parent(&self, pid: i32) -> Option<i32> {
        crate::net::classifier::KernelMoves.parent(pid)
    }

    fn add_blocked_leaf(&self, leaf: &std::path::Path) -> std::io::Result<()> {
        change_leaf_set("add", leaf)
    }

    fn remove_blocked_leaf(&self, leaf: &std::path::Path) -> std::io::Result<()> {
        change_leaf_set("remove", leaf)
    }

    // BEP-083: the lane set changes through the helper's lane verbs.
    fn add_lane_leaf(&self, leaf: &std::path::Path) -> std::io::Result<()> {
        change_leaf_set("lane-add", leaf)
    }

    fn remove_lane_leaf(&self, leaf: &std::path::Path) -> std::io::Result<()> {
        change_leaf_set("lane-remove", leaf)
    }
}

/// Changes one of the table's leaf sets for the box leaf `leaf`: `verb` is
/// the helper's `add` or `remove` for the blocked-leaves set (BEP-018), or
/// its `lane-add` or `lane-remove` for the lane set (BEP-083). A daemon
/// that does not run as root runs the helper through `sudo -n`. A daemon
/// that runs as root, as the VM guest's does, has no helper and no `sudo`
/// to run, so it hands `nft` the element the helper would.
fn change_leaf_set(verb: &str, leaf: &std::path::Path) -> std::io::Result<()> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return run_quic443_leaf_helper(
            std::path::Path::new("sudo"),
            std::path::Path::new(QUIC443_LEAF_HELPER),
            verb,
            leaf,
        );
    }
    run_leaf_set_nft(
        std::path::Path::new(crate::net::classifier::GUEST_NFT),
        std::path::Path::new(sandbox::classifier::CONVENTIONAL_CGROUP2_MOUNTPOINT),
        verb,
        leaf,
    )
}

/// The root daemon's half of [`change_leaf_set`]: runs `nft` to add or
/// delete the element for `leaf`, spelled as its path below the cgroup2
/// mount `mount`, in the set the helper's `verb` names. A refusal is logged
/// with what `nft` said, and returned.
fn run_leaf_set_nft(
    nft: &std::path::Path,
    mount: &std::path::Path,
    verb: &str,
    leaf: &std::path::Path,
) -> std::io::Result<()> {
    // The helper refuses a verb it does not know, and so does this path.
    use crate::net::classifier::{PROXY_LANE_SET, QUIC443_LEAF_SET};
    let (nft_verb, set) = match verb {
        "add" => ("add", QUIC443_LEAF_SET),
        "remove" => ("delete", QUIC443_LEAF_SET),
        "lane-add" => ("add", PROXY_LANE_SET),
        "lane-remove" => ("delete", PROXY_LANE_SET),
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{other} is not a leaf-set verb"),
            ));
        }
    };
    let rel = leaf.strip_prefix(mount).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not below {}", leaf.display(), mount.display()),
        )
    })?;
    // The helper adds only a leaf that is a real directory, and so does
    // this path. A remove still runs for a leaf that is gone.
    if nft_verb == "add" && !leaf.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a directory", leaf.display()),
        ));
    }
    let ran = std::process::Command::new(nft)
        .arg(nft_verb)
        .arg("element")
        .arg("inet")
        .arg(crate::net::classifier::TABLE_NAME)
        .arg(set)
        .arg(format!("{{ \"{}\" }}", rel.display()))
        .stdin(std::process::Stdio::null())
        .output();
    let error = match ran {
        Ok(ran) if ran.status.success() => return Ok(()),
        Ok(ran) => std::io::Error::other(format!(
            "{} exited with {}: {}",
            nft.display(),
            ran.status,
            String::from_utf8_lossy(&ran.stderr).trim()
        )),
        Err(error) => std::io::Error::new(
            error.kind(),
            format!("cannot run {}: {error}", nft.display()),
        ),
    };
    tracing::warn!(
        leaf = %leaf.display(),
        verb,
        set,
        %error,
        "nft refused a change to a set of box leaves in the guest table"
    );
    Err(error)
}

/// The `host_ip` launch's half of the cohort's QUIC stance (BEP-018): the
/// launched box joins the daemon's cohort with its resolved `quic443`
/// stance, and its processes move into the cohort's blocked leaf while any
/// member blocks. A box that is not a host-address box (no
/// `host_ip_enforcement`) shares no address and joins nothing. The box
/// joins with its lane bit (BEP-083): it declares a credentialed upstream,
/// and the lane is in effect on a host of kind `host`.
///
/// # Errors
///
/// A [`crate::net::classifier::CohortPlaceError`] when the cohort blocks
/// and a member's processes cannot all be placed in the blocked leaf. The
/// box has left the cohort again by then, so a block it alone asked for is
/// lifted, and the caller fails the launch.
pub(super) fn join_quic443_cohort(
    record: &Record,
    host_ip_enforcement: Option<minimald_rpc::HostIpEnforcement>,
    host: paths::HostKind,
    root: &std::path::Path,
    cohort: &std::sync::Mutex<crate::net::classifier::CohortQuic443>,
    moves: &dyn crate::net::classifier::CgroupMoves,
) -> Result<(), crate::net::classifier::CohortPlaceError> {
    if host_ip_enforcement.is_none() || record.network != boxes::NetworkMode::HostNet {
        return Ok(());
    }
    let box_id = record.id.to_string();
    let blocked = crate::net::classifier::resolved_quic443_blocked(&record.policy);
    let lane = record.policy.credentialed_upstream.is_some()
        && boxes::CredentialedUpstream::in_effect(record.network, host);
    let placed = crate::net::classifier::cohort_quic443_admit_over(
        cohort, root, &box_id, blocked, lane, moves,
    );
    if let Err(error) = &placed {
        tracing::warn!(
            box_id,
            %error,
            "a host-address box could not be placed under the cohort's UDP 443 block; \
             its launch fails"
        );
        crate::net::classifier::cohort_quic443_depart_over(cohort, &box_id, moves);
    }
    placed
}

/// The refusal a launch ends with when [`join_quic443_cohort`] fails.
fn quic443_placement_refused(error: &crate::net::classifier::CohortPlaceError) -> std::io::Error {
    std::io::Error::other(format!(
        "the session was stopped because QUIC (UDP to port 443) could not be blocked for it. \
         Every session that runs with the host's address gets this block while the \
         quic443 setting of one of them blocks QUIC. The cause: {error}"
    ))
}

/// The stop's half of the cohort's QUIC stance (BEP-018): the box
/// `box_id` leaves the cohort, and when it was the last blocking member
/// every other member's processes move back to their own leaves.
pub(super) fn leave_quic443_cohort(
    box_id: &str,
    cohort: &std::sync::Mutex<crate::net::classifier::CohortQuic443>,
    moves: &dyn crate::net::classifier::CgroupMoves,
) {
    crate::net::classifier::cohort_quic443_depart_over(cohort, box_id, moves);
}

/// Which launch of each box holds its `host_ip` cohort membership
/// (BEP-018). A launch takes a new number before it joins, so the runtime
/// loop of a host it replaced cannot take the new launch's membership away
/// when that loop ends late.
#[derive(Debug, Default)]
pub(super) struct Quic443Launches {
    /// The number the next launch takes.
    next: u64,
    /// The launch that holds each member's place, by box id.
    current: std::collections::BTreeMap<String, u64>,
}

impl Quic443Launches {
    /// An empty table, for the daemon's one static.
    const fn new() -> Self {
        Self {
            next: 0,
            current: std::collections::BTreeMap::new(),
        }
    }
}

/// The daemon's one table of cohort launches.
static QUIC443_LAUNCHES: std::sync::Mutex<Quic443Launches> =
    std::sync::Mutex::new(Quic443Launches::new());

/// The daemon's one table of cohort launches, for the launch and stop paths.
pub(super) fn quic443_launches() -> &'static std::sync::Mutex<Quic443Launches> {
    &QUIC443_LAUNCHES
}

fn lock_launches(
    launches: &std::sync::Mutex<Quic443Launches>,
) -> std::sync::MutexGuard<'_, Quic443Launches> {
    launches
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether a launch of `record` joins the `host_ip` cohort: a host-address
/// box that the launch placed. [`join_quic443_cohort`] joins exactly these.
pub(super) fn joins_quic443_cohort(
    record: &Record,
    host_ip_enforcement: Option<minimald_rpc::HostIpEnforcement>,
) -> bool {
    host_ip_enforcement.is_some() && record.network == boxes::NetworkMode::HostNet
}

/// Gives the box `box_id` a new launch number, before that launch joins the
/// cohort. Any earlier launch of the box stops holding its place.
pub(super) fn begin_quic443_launch(
    box_id: &str,
    launches: &std::sync::Mutex<Quic443Launches>,
) -> u64 {
    let mut launches = lock_launches(launches);
    launches.next += 1;
    let launch = launches.next;
    launches.current.insert(box_id.to_string(), launch);
    launch
}

/// The stop's departure, with the launch table: the box `box_id` leaves the
/// cohort whichever launch joined it, and no launch holds its place after.
pub(super) fn stop_quic443_launch(
    box_id: &str,
    launches: &std::sync::Mutex<Quic443Launches>,
    cohort: &std::sync::Mutex<crate::net::classifier::CohortQuic443>,
    moves: &dyn crate::net::classifier::CgroupMoves,
) {
    let mut launches = lock_launches(launches);
    launches.current.remove(box_id);
    leave_quic443_cohort(box_id, cohort, moves);
}

/// The exit path's half of the cohort's QUIC stance (BEP-018): the host
/// process of launch `launch` ended on its own, so the box `box_id` leaves
/// the cohort as a stop makes it leave. When it was the last blocking
/// member, the other members move back to their own leaves. A launch that
/// no longer holds the box's place changes nothing. Returns whether the box
/// left.
pub(super) fn exit_quic443_launch(
    box_id: &str,
    launch: u64,
    launches: &std::sync::Mutex<Quic443Launches>,
    cohort: &std::sync::Mutex<crate::net::classifier::CohortQuic443>,
    moves: &dyn crate::net::classifier::CgroupMoves,
) -> bool {
    let mut launches = lock_launches(launches);
    if launches.current.get(box_id) != Some(&launch) {
        return false;
    }
    launches.current.remove(box_id);
    leave_quic443_cohort(box_id, cohort, moves);
    let blocking: Vec<String> = cohort
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .blocking_members()
        .map(str::to_string)
        .collect();
    drop(launches);
    tracing::info!(
        box_id,
        blocking_members = ?blocking,
        "a host-address box's shell exited on its own; the box left the cohort's \
         UDP 443 stance"
    );
    true
}

/// Where a host's exit is observed for the cohort: the launch, the box and
/// the cohort it leaves.
pub(super) struct Quic443Exit {
    pub(super) box_id: String,
    pub(super) launch: u64,
    pub(super) launches: &'static std::sync::Mutex<Quic443Launches>,
    pub(super) cohort: &'static std::sync::Mutex<crate::net::classifier::CohortQuic443>,
    pub(super) moves: &'static (dyn crate::net::classifier::CgroupMoves + Sync),
}

/// Aborts the host's runtime loop when the task that watches it is
/// aborted, so an abort of the watched handle reaches the loop as before.
struct AbortLoopOnDrop(Option<tokio::task::AbortHandle>);

impl AbortLoopOnDrop {
    /// The loop ended by itself: nothing is left to abort.
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for AbortLoopOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Watches a `host_ip` box's runtime loop `task`. When the loop ends, the
/// host process exited, and the box leaves the cohort
/// ([`exit_quic443_launch`]). The handle it returns stands in for `task`:
/// it yields the loop's result, and an abort of it aborts the loop. An
/// aborted loop leaves nothing here, because the stop that aborts it leaves
/// the cohort itself.
pub(super) fn watch_quic443_exit(
    task: JoinHandle<Result<box_runtime::HostExit, std::io::Error>>,
    exit: Quic443Exit,
) -> JoinHandle<Result<box_runtime::HostExit, std::io::Error>> {
    let mut abort_loop = AbortLoopOnDrop(Some(task.abort_handle()));
    // The watcher lives as long as the loop it watches: its own root, as the
    // loop has.
    let root = tracing::info_span!(
        parent: None,
        "session.host.quic443_exit",
        box_id = %exit.box_id,
    );
    crate::traced::spawn_detached(root, async move {
        let result = task.await;
        abort_loop.disarm();
        // Leave before a panic unwinds: a loop that panicked still ends the
        // launch, and a blocking member must not keep the block in place.
        exit_quic443_launch(
            &exit.box_id,
            exit.launch,
            exit.launches,
            exit.cohort,
            exit.moves,
        );
        match result {
            Ok(result) => result,
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(error) => Err(std::io::Error::other(error)),
        }
    })
}

/// The variables a task run hands the next entrypoint launch of its box
/// (T43). `min task run` resolves a task's `env_vars` against the caller's
/// shell and sends them on the run's exec channel, so the values must reach
/// the launch that starts the box's entrypoint, the task's command. The
/// exec stages them here by box id, and the next [`BoxActor::ensure_host`]
/// of the box takes them, whether it launches or not, so no value outlives
/// the run it was sent for. The run also stages the names the client's
/// `[vars] ignore` matched (`TaskExec::drop_env`), and the launch leaves
/// them out.
///
/// Interim: a seam beside the actor, because the actor's `EnsureHost`
/// message carries no environment. The values move into that message
/// when it gains one: https://github.com/gominimal/minimal/issues/3043.
pub(crate) mod entrypoint_env {
    use std::collections::{BTreeSet, HashMap};
    use std::sync::{LazyLock, Mutex};

    /// The variables staged for one box.
    type Vars = Vec<(String, String)>;

    /// The names a task's variables lose for one box.
    pub(crate) type Drops = BTreeSet<String>;

    /// What one run stages for its box's entrypoint launch: the variables,
    /// the directory in the box where the entrypoint starts (`None` starts
    /// it at the root of the tree), and the names to drop.
    type Staged = (Vars, Option<String>, Drops);

    static STAGED: LazyLock<Mutex<HashMap<boxes::SessionId, Staged>>> =
        LazyLock::new(Mutex::default);

    /// Stages `vars`, `start_dir` and `drops` for the next entrypoint
    /// launch of box `id`, in place of any staged before. Only a task run
    /// that relays the box's entrypoint stages, so a staged entry also
    /// tells the next [`super::BoxActor::ensure_host`] that it starts the
    /// entrypoint.
    pub(crate) fn stage(id: boxes::SessionId, vars: Vars, start_dir: Option<String>, drops: Drops) {
        STAGED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, (vars, start_dir, drops));
    }

    /// Takes what is staged for box `id`: the launch's entrypoint
    /// variables (`AttachEnv::entrypoint`). A staged directory rides among
    /// the variables under [`crate::box_runtime::START_DIR_KEY`], which the
    /// launch takes out and starts the entrypoint in. A dropped name is left
    /// out of them. `None` when no run staged anything.
    pub(crate) fn take(id: &boxes::SessionId) -> Option<Vars> {
        let (mut vars, start_dir, dropped) = STAGED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id)?;
        vars.retain(|(name, _)| {
            name != crate::box_runtime::START_DIR_KEY && !dropped.contains(name)
        });
        if let Some(dir) = start_dir {
            vars.push((crate::box_runtime::START_DIR_KEY.to_string(), dir));
        }
        Some(vars)
    }

    /// Removes what is staged for box `id`. Called when the box is
    /// destroyed, so the map keeps no entry for a box that is gone.
    pub(crate) fn forget(id: &boxes::SessionId) {
        STAGED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id);
    }
}

/// Why a task run cannot start the entrypoint of a box that has its own
/// network address while a shell for its activate hooks runs (T43). The
/// run prints it after the line that names the task and the box. It
/// prints only when the VM host daemon does not confirm that the box's
/// host-side row stands, so a replaced shell would leave the box rowless.
/// No command changes that answer, so the text states the situation and
/// stops.
pub(crate) const ENTRYPOINT_BEHIND_HOOK_SHELL: &str = "The box has its own network address. \
     The task must replace the shell that ran the project's activate hooks. \
     The box's host did not confirm that the box keeps the address when that shell ends.";

/// The refusal of a task run whose entrypoint cannot start behind a hook
/// shell, as [`BoxActor::ensure_host`] returns it inside
/// [`AttachError::SpawnFailed`]. The run finds it by type, not by text,
/// and answers with [`ENTRYPOINT_BEHIND_HOOK_SHELL`].
///
/// A box with its own network address and activate hooks runs its task
/// while the VM host daemon confirms the box's host-side row stands: the
/// run replaces the hook shell and its launch rejoins that row
/// (https://github.com/gominimal/minimal/issues/3077). This refusal is
/// left for a row that the host does not confirm, which fails closed.
#[derive(Debug)]
pub(crate) struct EntrypointBehindHookShell;

impl std::fmt::Display for EntrypointBehindHookShell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(ENTRYPOINT_BEHIND_HOOK_SHELL)
    }
}

impl std::error::Error for EntrypointBehindHookShell {}

impl EntrypointBehindHookShell {
    /// Whether `error` is this refusal.
    pub(crate) fn is(error: &AttachError) -> bool {
        matches!(
            error,
            AttachError::SpawnFailed(e)
                if e.get_ref().is_some_and(|inner| inner.is::<EntrypointBehindHookShell>())
        )
    }
}

/// Why an attach or an exec cannot start the command a box runs on its
/// terminal (BOX-160) when the box has its own network address and holds a
/// shell for its activate hooks. The attach prints it after the line that
/// says it cannot attach, and the exec after the line that says its command
/// did not start. It prints only when the VM host daemon does not confirm
/// that the box's host-side row stands. A host that cannot be asked reads as
/// no row, so a later attach or exec gets the same answer: no command
/// changes it, and the text states the situation and stops, as
/// [`ENTRYPOINT_BEHIND_HOOK_SHELL`] does.
pub(crate) const COMMAND_BEHIND_HOOK_SHELL: &str = "The box has its own network address. \
     The box's command must replace the shell that ran the project's activate hooks. \
     The box's host did not confirm that the box keeps the address when that shell ends.";

/// The refusal of an attach or an exec whose box's command on its terminal
/// cannot replace the hook shell, as [`BoxActor::attach`] and
/// [`BoxActor::ensure_host`] return it inside [`AttachError::SpawnFailed`].
/// The attach and the exec find it by type and print
/// [`COMMAND_BEHIND_HOOK_SHELL`] without the spawn-failure prefix. The
/// attach fails closed, as a task run does ([`EntrypointBehindHookShell`]).
#[derive(Debug)]
pub(crate) struct CommandBehindHookShell;

impl std::fmt::Display for CommandBehindHookShell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(COMMAND_BEHIND_HOOK_SHELL)
    }
}

impl std::error::Error for CommandBehindHookShell {}

impl CommandBehindHookShell {
    /// Whether `error` is this refusal.
    pub(crate) fn is(error: &AttachError) -> bool {
        matches!(error, AttachError::SpawnFailed(e) if Self::is_io(e))
    }

    /// Whether `error`, as [`exec_start_error`] hands it to an exec, is
    /// this refusal.
    pub(crate) fn is_io(error: &std::io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|inner| inner.is::<CommandBehindHookShell>())
    }
}

/// The error an exec that needed the box's host gets for a refused
/// [`BoxActor::ensure_host`]. A [`CommandBehindHookShell`] keeps its type,
/// so the exec finds it ([`CommandBehindHookShell::is_io`]) and its text
/// carries no spawn-failure prefix. Any other refusal is its text.
pub(crate) fn exec_start_error(error: AttachError) -> std::io::Error {
    if CommandBehindHookShell::is(&error) {
        return std::io::Error::other(CommandBehindHookShell);
    }
    std::io::Error::other(format!("{error}"))
}

/// Why a restart cannot start the command of a box that has its own
/// network address and holds a shell for its activate hooks. The restart
/// prints it after the line that says the box did not start again. A
/// restart does not ask the VM host daemon whether the box's host-side row
/// stands, so replacing the shell would end that row. No command changes
/// that answer, so the text states the situation and stops. Tracked by
/// https://github.com/gominimal/minimal/issues/3231.
pub(crate) const RESTART_BEHIND_HOOK_SHELL: &str = "The box has its own network address. \
     Its command must replace the shell that ran the project's activate hooks. \
     A restart cannot keep the address when that shell ends, so the command did not start.";

/// The refusal of a restart whose command cannot start behind a hook shell,
/// as [`BoxActor::restart_launch`] returns it inside
/// [`AttachError::SpawnFailed`]. The restart finds it by type and prints
/// [`RESTART_BEHIND_HOOK_SHELL`] without the spawn-failure prefix.
#[derive(Debug)]
pub(crate) struct RestartBehindHookShell;

impl std::fmt::Display for RestartBehindHookShell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(RESTART_BEHIND_HOOK_SHELL)
    }
}

impl std::error::Error for RestartBehindHookShell {}

impl RestartBehindHookShell {
    /// Whether `error` is this refusal.
    pub(crate) fn is(error: &AttachError) -> bool {
        matches!(
            error,
            AttachError::SpawnFailed(e)
                if e.get_ref().is_some_and(|inner| inner.is::<RestartBehindHookShell>())
        )
    }
}

/// The actor's end of an [`watch_entrypoint_exit`] watch: it receives how
/// the watched host's runtime loop ended, once, when it ends with an exit.
pub(super) type EntrypointWatch = tokio::sync::oneshot::Receiver<box_runtime::HostExit>;

/// Whether a box ends when its entrypoint returns (BOX-038): its spec sets
/// `lifetime = "until_complete"`. A box with no stored spec reads as one,
/// as a spec stored without `box.lifetime` does.
pub(super) fn ends_with_entrypoint(spec: Option<&mfile::spec::BoxSpec>) -> bool {
    spec.is_none_or(|spec| spec.lifetime == mfile::spec::Lifetime::UntilComplete)
}

/// The entry a box runs as its entrypoint and ends with (T43): the spec
/// sets `lifetime = "until_complete"`, names an argv entrypoint and has no
/// terminal, so the entrypoint runs on pipes. A task run relays such a
/// box's entrypoint, and the daemon log names the entry when it returns.
/// The settings decide it, never the Box Type's name.
///
/// A box whose argv runs on its terminal (BOX-160, a start's) is not one:
/// no run relays it, it mounts no task patch, its failed setup keeps the
/// sandbox's own status, and it ends as a shell's box ends.
pub(crate) fn entry_run_as_entrypoint(spec: &mfile::spec::BoxSpec) -> Option<&str> {
    let runs = spec.lifetime == mfile::spec::Lifetime::UntilComplete
        && !spec.pty_enabled
        && matches!(spec.entrypoint, mfile::spec::Entrypoint::Exec(_));
    runs.then_some(spec.entry.as_str())
}

/// The `timeout` of a box that ends at it (BOX-037), in whole seconds: the
/// spec sets `lifetime = "until_complete"` and a timeout. A box that runs
/// until it is stopped runs past its timeout.
pub(super) fn timeout_of(spec: &mfile::spec::BoxSpec) -> Option<u64> {
    (spec.lifetime == mfile::spec::Lifetime::UntilComplete)
        .then_some(spec.timeout)
        .flatten()
}

/// Watches a host's runtime loop `task` for the box's actor. When the loop
/// ends, the watch receives its [`box_runtime::HostExit`], and the actor
/// decides from it whether the box ends.
///
/// This is the one way a box ends without a request (BOX-015, BOX-038):
/// its entrypoint returns. Nothing here, or anywhere in the daemon, ends a
/// box because it is idle or because its clients went away. A client that
/// detaches or drops leaves the entrypoint running, and the loop with it.
///
/// The handle it returns stands in for `task`, as [`watch_quic443_exit`]'s
/// does: it yields the loop's result, and an abort of it aborts the loop.
///
/// `entry` names the task a launch runs as its entrypoint (see
/// [`entry_run_as_entrypoint`]). When that entrypoint returns on its own,
/// the watch logs the box, the task and the exit code. It logs whether or
/// not a client is connected, so the daemon log names each task box's end.
pub(super) fn watch_entrypoint_exit(
    task: JoinHandle<Result<box_runtime::HostExit, std::io::Error>>,
    box_id: boxes::SessionId,
    box_name: String,
    entry: Option<String>,
) -> (
    JoinHandle<Result<box_runtime::HostExit, std::io::Error>>,
    EntrypointWatch,
) {
    let (watch_tx, watch) = tokio::sync::oneshot::channel();
    let mut abort_loop = AbortLoopOnDrop(Some(task.abort_handle()));
    let root = tracing::info_span!(
        parent: None,
        "session.host.entrypoint_exit",
        box_id = %box_id,
    );
    let watched = crate::traced::spawn_detached(root, async move {
        let result = task.await;
        abort_loop.disarm();
        if let (Ok(Ok(exit)), Some(task)) = (&result, entry.as_deref())
            && !exit.requested
        {
            let exit_code = exit
                .reason
                .as_ref()
                .and_then(|r| r.exit_code)
                .unwrap_or(exit.code);
            tracing::info!(
                box_id = %box_id,
                box_name = %box_name,
                task,
                exit_code,
                "task box ended: its entrypoint returned"
            );
        }
        #[cfg(test)]
        if let Some(hold) = super::exit_settle_seam::held(&box_id) {
            tokio::time::sleep(hold).await;
        }
        if let Ok(Ok(exit)) = &result {
            // The actor may be gone, or may hold a later launch's watch: the
            // exit is then nobody's to act on.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "an actor that dropped the watch has nothing to end"
            )]
            let _ = watch_tx.send(exit.clone());
        }
        match result {
            Ok(result) => result,
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(error) => Err(std::io::Error::other(error)),
        }
    });
    (watched, watch)
}

/// Where in the session lifecycle a host launch is happening, which decides
/// whether the launch has to wait for an `Active` record.
///
/// Only [`BoxActor::finalize`]'s launch is `Activating`. Every other
/// launch happens after the session is attachable and keeps the status gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LaunchPhase {
    /// A launch against a session that is already `Active`: an attach, or an
    /// exec's [`BoxActor::ensure_host`]. Both check the record's status
    /// themselves before getting here; the gate in [`BoxActor::context`] is
    /// their backstop.
    Attached,
    /// The pre-activation launch inside [`BoxActor::finalize`]. It runs while
    /// the record is still `Materializing` by construction — promoting to
    /// `Active` is what finalize does *after* the activation hooks this host
    /// exists to run — so it cannot take the `Active` gate without
    /// deadlocking against itself.
    Activating,
}

/// How long *all* of a teardown transition's hooks get, together.
///
/// A hook's own timeout is capped at
/// [`MAX_HOOK_TIMEOUT`](boxes::core::lifecyclehook::MAX_HOOK_TIMEOUT)
/// to keep one from holding a session open, but nothing bounds how many
/// hooks a composition may carry — so without a total, N of them at the
/// cap would hold a destroy for N×5 minutes and defeat the point. This
/// is that total. Wide enough that an honest teardown never meets it;
/// the hooks are a courtesy, and the destroy is the contract.
pub(super) const TEARDOWN_HOOK_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);

/// How long a teardown transition will wait for the sandbox it needs to
/// run its hooks in.
///
/// Nothing else about a host launch is time-bounded, because every other
/// caller is a user waiting on their own attach. A teardown is not: the
/// hooks are a courtesy and the destroy is the contract, so the launch
/// gets a deadline and the session is torn down either way. Generous
/// enough to cover a cold cache on a loaded box — this is a backstop
/// against a wedge, not a performance budget.
pub(super) const HOOK_LAUNCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Deadline for a read-only probe of a session's host — the terminal
/// attributes and the screen snapshot.
///
/// Spawning those probes off the session actor (see
/// [`BoxActor::handle_message`]) keeps the *actor* responsive, but says
/// nothing about the spawned task: against a host that never answers, an
/// unbounded probe outlives every caller that gave up on it. Nor does it
/// stay parked in the same place:
/// [`HOST_MAILBOX_CAPACITY`](crate::box_runtime::HOST_MAILBOX_CAPACITY)
/// messages in, a wedged host's mailbox is full and the probe blocks in
/// `send` rather than `recv` — still forever, and still one stranded task
/// per poll. `min dash` polls the focused session's screen on every refresh
/// tick, which makes that leak unbounded in the one case the bound exists
/// for.
///
/// So the probe is bounded here too, not only at its callers: a task that
/// cannot answer within the deadline ends, and the caller reads the same
/// `None` a session with no running host already reports.
///
/// [`crate::box_manager::BoxManager`] bounds these probes again on its own
/// mainloop. That is not redundant — this deadline covers a wedged *host*,
/// and the manager's covers a wedged *session actor*, which can be parked in
/// an inline `EnsureHost`, `Attach`, or `ConfigureLoadout` and never reach
/// the spawn at all.
pub(crate) const HOST_PROBE_TIMEOUT: std::time::Duration = minimald_rpc::HOST_PROBE_TIMEOUT;

/// Awaits a host probe under [`HOST_PROBE_TIMEOUT`], collapsing both a
/// missed deadline and a dead host to `None`.
pub(crate) async fn probe_host<T>(
    probe: impl std::future::Future<Output = Result<T, ()>>,
) -> Option<T> {
    tokio::time::timeout(HOST_PROBE_TIMEOUT, probe)
        .await
        .ok()?
        .ok()
}

/// The PTY size a host minted with nothing attached starts at. A client that
/// attaches later resizes it; until then only an unattached shell sees it.
pub(super) const UNATTACHED_WIN_SIZE: WinSize = WinSize {
    rows: 24,
    cols: 80,
    xpixel: 0,
    ypixel: 0,
};

/// Why a session host was launched.
///
/// The sandbox and the interactive shell are one spawn — the shell *is* the
/// sandbox's session leader — so a launch that only wanted the sandbox still
/// creates the shell a user may later attach to, and that shell's `environ`
/// is fixed for its lifetime. This records which case a live host is in, so
/// an attach can tell "the shell was made for a terminal" from "the shell was
/// made for a hook, and no terminal has ever described itself to it".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostOrigin {
    /// Minted by an attach, from a client with a PTY. Its environment already
    /// describes a terminal.
    Interactive,
    /// Minted by [`BoxActor::launch_host_for_hooks`] to run lifecycle hooks.
    /// Nothing of the user's runs in it: its shell waits at the launch's
    /// start gate, before it execs, until an attach releases it (see
    /// `box_runtime::Launched::start_gate`), so neither the shell nor its
    /// startup files have run when an attach arrives, and it is safe to
    /// replace. A host kept instead ([`replaces_host_for_terminal`]) starts
    /// its shell at that attach, after the activate hooks.
    Hooks,
    /// Minted by [`BoxActor::ensure_host`] to serve an exec. The command is
    /// live inside that sandbox, so replacing the shell would kill it — this
    /// one is never respawned, and the attaching terminal's facts reach it
    /// through the per-attach environment instead.
    Exec,
}

/// Whether replacing a live host for an attaching terminal is safe for the
/// box it serves. A [`HostOrigin::Hooks`] host is replaceable — nothing of
/// the user's runs in it — unless the record holds a registered host-side
/// row: on a VM-backed host, ending that host's PTask ends the shuttle
/// connection the row is tied to, and the in-VM daemon cannot re-register
/// it, so a respawn would strand the box with no row. The guard is the
/// record's handed `box_addresses`, not a VM check, so any registered box is
/// kept, native ones included: keeping costs nothing, because the terminal
/// rides the per-attach environment the host republishes, exactly as it does
/// for an [`HostOrigin::Exec`] host.
pub(super) fn replaces_host_for_terminal(
    origin: HostOrigin,
    declares_terminal: bool,
    holds_host_row: bool,
) -> bool {
    origin == HostOrigin::Hooks && declares_terminal && !holds_host_row
}

impl BoxActor {
    /// Kills `host` and stops its runtime loop `task`, bounded so a wedged
    /// host cannot park the caller. Both the kill and the wait for the loop to
    /// act on it are bounded: `HostHandle::kill`'s `send_timeout` only bounds
    /// the wait for mailbox *capacity*, so a loop parked mid-`step()` (mailbox
    /// nearly empty) queues the kill yet never processes it, and awaiting that
    /// loop unbounded would park the caller behind it forever.
    ///
    /// When the kill cannot be queued the loop is aborted. When the kill
    /// landed but the loop does not finish within `HOST_PROBE_TIMEOUT`, the
    /// task is detached rather than aborted so the `NetGuard` teardown at the
    /// end of `Host::mainloop` can still run once the loop drains.
    pub(super) async fn kill_and_stop_loop(
        host: &box_runtime::HostHandle,
        task: &mut JoinHandle<Result<box_runtime::HostExit, std::io::Error>>,
        for_shutdown: bool,
    ) {
        let killed = host.kill(for_shutdown).await.is_ok();
        if !killed {
            // The kill could not be queued — the host is wedged past the
            // mailbox-capacity deadline. Abort the loop; the NetGuard
            // teardown in mainloop is skipped, but the host was already
            // unreachable.
            task.abort();
        } else if tokio::time::timeout(HOST_PROBE_TIMEOUT, &mut *task)
            .await
            .is_err()
        {
            // The kill landed but the loop did not finish within the
            // deadline. Detach rather than abort: the task continues
            // running and will run the NetGuard teardown at the end of
            // mainloop once it drains. Dropping the JoinHandle (when the
            // caller's `task` binding goes out of scope) detaches it.
            //
            // worker-iterate: declined CodeRabbit's "keep timed-out hosts
            // owned until cleanup is coordinated" finding. The suggested
            // change — retain the timed-out JoinHandle under supervision and
            // coordinate sandbox/NetGuard teardown before Destroy deletes the
            // session or terminal-triggered replacement mints a second host —
            // is a heavy architectural lift, not a behavior-preserving patch.
            // It would restructure `BoxInner` to hold and later await the
            // detached task and thread teardown coordination through both the
            // Destroy and replacement paths, a change that cannot be validated
            // here (the wedged-host scenario is not reproducible in this
            // environment) and that risks regressing the bounded-caller
            // response (`HOST_PROBE_TIMEOUT`) this function exists to
            // preserve. The detach-on-timeout trade-off is deliberate and
            // documented; full reclamation is a tracked follow-up.
        }
    }

    /// The actor's own answer to "is a box running behind this session": an
    /// `active` session holding a live host. A stopped box's record still
    /// reads `active`, but the actor resurrected for it holds no host — so
    /// this, not the record's status, is what a publish must consult (and
    /// what `IsBusy` consults for the same reason).
    pub(super) fn has_live_host(&self) -> bool {
        matches!(
            &self.inner,
            BoxInner::Active { host: Some((h, _)), .. } if h.is_alive()
        )
    }

    /// Unbinds the declared forwards a native finalize bound for this box
    /// before any attach, and gives their lease back to the switch. An
    /// attach that adopted them owns them, and this does nothing then.
    #[cfg(target_os = "linux")]
    pub(super) async fn release_activation_forwards(&self) {
        let released = self
            .net_switch
            .lock()
            .await
            .release_activation_bind(*self.record.id());
        let Some((lease, forwards)) = released else {
            return;
        };
        if !forwards.is_empty() {
            let control = self.switch_control().await;
            crate::net::policy::release_declared_ingress(&control, &forwards).await;
        }
        if let Err(e) = self.net_switch.lock().await.detach(lease).await {
            tracing::warn!(
                session_id = %self.record.id(),
                ip = %lease.ip,
                error = %e,
                "giving back the switch lease drawn at the box's activation"
            );
        }
    }

    /// Tears down any runtime objects, such as the host or side ops. Shutdown
    /// of these objects is complete once awaited.
    ///
    /// `for_shutdown` is threaded to the host's kill so attached clients get
    /// the daemon-shutdown message (and a terminal reset) rather than a bare
    /// disconnect when the session dies because the daemon is going away.
    pub(super) async fn stop_running(&mut self, for_shutdown: bool) {
        // The session's forwards relay into its box: a session that is going
        // away takes them with it, rather than leaving live relays pointed at
        // a box that is being torn down. Both teardown paths — `Stop` and
        // `Destroy` — come through here.
        for forward in std::mem::take(&mut self.forwards) {
            forward.abort();
        }

        // The ports the box published at runtime go with it too (NET-044):
        // unbind each forward the switch accepted, so a box that stops leaves
        // no live publish behind. Best-effort, like the declared forwards'
        // teardown — `remove_ingress` logs a failed unexpose and moves on,
        // since there is no caller left to propagate to. This is the box's
        // one ingress *revocation*: it takes every runtime publication down
        // whoever published it — the expose surface's request-published
        // forwards above, the watcher's listener-published forwards in the
        // stop the host runs beside this — and the box's shared publication
        // set is revoked with them, without asking who owns what: the set
        // stops naming ports the revocation unbound, in the same turn, so a
        // publish asked in the window between this stop and the next launch
        // answers what stopped the box, not an entry whose publication came
        // down with it.
        // The declared forwards a native finalize bound before any attach
        // go with the box too, when no attach adopted them.
        #[cfg(target_os = "linux")]
        self.release_activation_forwards().await;
        let forwarders = self.live_ingress.take_all();
        self.publications.revoke_all();
        // A declared port bound for this box at a shared-address port's
        // hand-over (NET-129) goes the way the forwards its attach bound
        // go: unbound here on a native host, left for the host on a
        // VM-backed one.
        let handed = self.live_ingress.take_handed();
        if !handed.is_empty() {
            let control = self.switch_control().await;
            crate::net::policy::release_declared_ingress(&control, &handed).await;
        }
        if !forwarders.is_empty() {
            // The expose's revocation withdraws its admission at the box's
            // gate first (NET-044), so no new connection crosses the gap
            // between a port the gate still admits and a forward that is
            // coming down. A relay already gone took its gate with it.
            if let Some(gate) = self
                .reported_switch_address
                .and_then(crate::net::switch::live_gate)
            {
                for forwarder in &forwarders {
                    gate.withdraw_exposed(forwarder.internal_port());
                }
            }
            let control = self.switch_control().await;
            crate::net::policy::remove_ingress(&control, &forwarders).await;
            // The VM host daemon's row entries go with the forwards (T94,
            // NET-138): each port this box admitted against the host-held
            // grant is withdrawn once its forward is down — best-effort like
            // the unexpose beside it, because a report that fails leaves a
            // stale row entry, never a live forward, and the box's own
            // destroy clears the row whole. The revocation takes both runtime
            // surfaces' publishes down in one sweep and the runtime cell does
            // not keep which surface published what, so every withdrawal
            // rides the expose label: a withdrawal is never refused, and the
            // host removes the port whatever the label says — it is the
            // log's word, not the row's key.
            // The address the publishes were admitted under, kept from the
            // publish; the record's handed address only when no publish of
            // this surface was admitted (a listen-published port's watcher
            // withdraws its own).
            let switch_address = match self.reported_switch_address {
                Some(address) => Some(address),
                None => self.record.record().await.ok().and_then(|record| {
                    record
                        .box_addresses
                        .map(|addresses| addresses.switch_address)
                }),
            };
            if switch_address.is_none()
                && matches!(control, crate::net::policy::ControlChannel::Vsock { .. })
            {
                tracing::warn!(
                    session_id = %self.record.id(),
                    ports = forwarders.len(),
                    "no switch address to withdraw a stopped box's runtime ports from the \
                     VM host daemon; the host's row keeps them until the box is destroyed \
                     (see gominimal/inbox#914)"
                );
            }
            // The withdrawals run side by side under one shared bound: the
            // guest report door serves one connection at a time, so a door
            // that accepts and never answers would otherwise hold each
            // withdrawal's own deadline in turn. Past the bound the rest are
            // abandoned, best-effort like every withdrawal here.
            if let Some(switch_address) = switch_address {
                let withdrawals = forwarders.iter().map(|forwarder| {
                    let control = &control;
                    async move {
                        let port = forwarder.internal_port();
                        if let Err(error) = crate::net::listeners::report_withdrawn_port(
                            control,
                            switch_address,
                            port,
                            minimald_rpc::PortReportSource::Expose,
                        )
                        .await
                        {
                            tracing::warn!(
                                port,
                                reason = %error,
                                "reporting a stopped box's port withdrawal to the \
                                 VM host daemon failed; the host's row still names it"
                            );
                        }
                    }
                });
                if tokio::time::timeout(
                    crate::net::listeners::WITHDRAW_REPORT_DEADLINE,
                    futures::future::join_all(withdrawals),
                )
                .await
                .is_err()
                {
                    tracing::warn!(
                        ports = forwarders.len(),
                        "the stopped box's port withdrawals did not finish inside \
                         their shared deadline; the host's row may still name some"
                    );
                }
            }
        }

        // Runtime port-publish asks still waiting on a human (NET-045) fail
        // closed with the typed nobody-is-attached refusal: a session that is
        // going away has no attached human to answer them, and no caller can
        // be left parked on a reply that will never come. The decision is
        // audited like every other (NET-046) — and a late answer from the
        // task the ask routed through finds no ask left to answer.
        for ask in std::mem::take(&mut self.pending_asks) {
            if let Some(host_ask) = &ask.host_ask {
                host_ask.abort();
            }
            self.answer_expose(
                &ask.box_name,
                ask.port,
                boxes::DynamicIngress::Ask,
                crate::audit::DecidedBy::Daemon,
                Err(crate::net::policy::ExposeFailure::Refused(
                    crate::net::policy::ExposeRefusal::AskNeedsAnswer,
                )),
                ask.reply,
            )
            .await;
        }

        let inner = match &mut self.inner {
            BoxInner::Active { host, sops, .. } => Some((host.take(), std::mem::take(sops))),
            BoxInner::Draft { .. } => None,
        };
        // The host is out of the actor's hands now: out of the slot too, so a
        // handle that outlives a `Stop` reads no host rather than probing the
        // one being stopped.
        self.publish_host();
        if let Some((host, mut sops)) = inner {
            for s in sops.drain(..) {
                s.shutdown().await;
            }
            if let Some((host, mut task)) = host {
                // BCLI-068: a removal tells the host before the kill, so an
                // attached client is told the box was removed. Only
                // `destroy_now` cancels `destroying`, right before it calls
                // this.
                if !for_shutdown && self.destroying.is_cancelled() {
                    host.announce_end(box_runtime::BoxEnd::Removal).await;
                }
                // Signal the process to die, then stop its runtime loop so the
                // sandbox files backing its rootfs are released before the
                // caller removes the session's directory tree. The wait is
                // bounded and aborts a wedged loop rather than parking shutdown
                // behind it — see [`BoxActor::kill_and_stop_loop`].
                Self::kill_and_stop_loop(&host, &mut task, for_shutdown).await;
            }
        }
        // BEP-018: the stopped box leaves the `host_ip` cohort. When it was
        // the last blocking member, the other members move back to their
        // own leaves and send UDP 443 again. A box that never joined
        // changes nothing.
        stop_quic443_launch(
            &self.record.id().to_string(),
            quic443_launches(),
            crate::net::classifier::cohort_quic443(),
            &HostMoves,
        );
    }

    /// Launches a host for this session.
    ///
    /// The one path all callers take: [`Self::attach`], which has a client
    /// channel and passes it in as `progress` so the sandbox coming up is
    /// rendered on the client's terminal, [`Self::ensure_host`], which has
    /// no channel at all, and [`Self::launch_host_for_hooks`], which
    /// runs before the session is `Active` (hence `phase`). The channel goes
    /// in and comes back out because progress rendering borrows it for the
    /// duration; storing the result is left to the caller, since attach only
    /// keeps a host it could bind to.
    ///
    /// `for_hooks` says what the launch is *for*, which `phase` cannot say:
    /// the phase records the status-gate posture (an attach and a teardown
    /// hook launch are both `Attached`; finalize's activation launch is
    /// `Activating`), while this flag marks the launches minted only for
    /// lifecycle hooks, whose pty nobody reads. It is the launcher's to
    /// carry, so the launch-scoped decisions downstream (the
    /// unenforced-placement advisory) can tell a session start from a hook
    /// run.
    ///
    /// `run_follows` says a task run launched the host and takes the
    /// entrypoint's streams once the launch returns. The host is told so
    /// before the program's release, so the release never shortens the hold
    /// of the output for that run.
    // Left positional: three call sites, each naming every argument it means,
    // so a struct would be ceremony rather than clarity.
    #[expect(
        clippy::too_many_arguments,
        reason = "three call sites, each naming every argument it means"
    )]
    pub(super) async fn launch_host(
        &mut self,
        session_hnd: BoxHandle,
        conn_username: String,
        sz: WinSize,
        attach_env: box_runtime::AttachEnv,
        progress: Option<ChannelProgress>,
        phase: LaunchPhase,
        for_hooks: bool,
        run_follows: bool,
    ) -> Result<(Option<Channel<Msg>>, LaunchedHost), AttachError> {
        // BOX-013: a stop ended the box's processes and could not set its
        // record to `stopped`. The record still says running, so no launch
        // starts new processes in the box before the retried stop.
        // BOX-037: the same for a timeout that ended the box's processes and
        // could not set its record to `exited`.
        if let Some(ending) = self.unrecorded_exit {
            tracing::warn!(
                box_id = %self.record.id(),
                ending = ?ending,
                "launch refused: the timeout ended the box and its record is not exited yet"
            );
            return Err(AttachError::LaunchRecordUnwritable(std::io::Error::other(
                "this session ran past its timeout and ended, and its exited state is not saved yet",
            )));
        }
        if let Some(ending) = self.unrecorded_stop {
            tracing::warn!(
                box_id = %self.record.id(),
                ending = ?ending,
                "launch refused: a stop ended the box and its record is not stopped yet"
            );
            return Err(AttachError::LaunchRecordUnwritable(std::io::Error::other(
                "a stop ended this session's processes, and its stopped state is not saved yet",
            )));
        }
        // Taken first, so a confirmation never outlives the launch it was
        // read for, whichever way that launch ends.
        let rejoins_row = std::mem::take(&mut self.relaunch_row_confirmed) && !for_hooks;
        // BOX-245: a command on the terminal that an attach starts waits for
        // that attach's binding as well as for the switch, so nothing it
        // prints goes out before a client is there to read it. The attach
        // opens its gate (`Self::mint_session_host`); a launch with no
        // channel, as an exec's, opens it below as before.
        let releases_at_attach =
            progress.is_some() && !for_hooks && self.starts_command_on_terminal().await;
        // This launch's host replaces the slot's, so no earlier hold stands:
        // it is set again below when this host is the one held.
        self.program_held_for_attach = false;
        let record = self.record.record().await.unwrap();
        let paths = self.paths().await;
        // Kept before the launcher consumes `attach_env`: the launch folds
        // these into the shell's environment, and the host keeps them so it
        // can layer them onto everything it later runs in the session and
        // republish them for the shell to re-read. BEP-007: the grants'
        // sealed values join this layer here, so the shell's launch
        // environment holds them before its entrypoint runs.
        let mut attach_env = attach_env;
        // BEP-012: the proxy variables join the same layer, at the proxy's
        // address on this daemon's switch subnet.
        // BEP-085: a host_ip box gets them on a VM host only, so the
        // launch reads the host kind from the switch's transport.
        let (subnet, host_kind) = {
            let switch = self.net_switch.lock().await;
            (
                switch.subnet(),
                box_runtime::host_kind_of(switch.transport()),
            )
        };
        box_runtime::place_launch_proxy_env(
            &mut attach_env,
            &record,
            host_kind,
            &box_runtime::launch_proxy_env(&record, subnet, host_kind),
        );
        let connection_env = box_runtime::place_launch_deliveries(
            &mut attach_env,
            record.id,
            &box_runtime::launch_deliveries(&record),
        );
        // The box starts from its stored spec. The actor keeps its hold, so
        // the next launch reads the same spec. A stored spec that cannot be
        // read refuses the launch, as a resume of it is refused: the box's
        // first process cannot be decided without it.
        let spec = self.held_spec().await.map_err(|error| {
            AttachError::SpawnFailed(std::io::Error::new(
                error.kind(),
                format!(
                    "{error} Remove it with `min box rm --force {name}`, then start a new \
                     one with `min session start`.",
                    name = registry_name(&record),
                ),
            ))
        })?;
        if spec
            .as_deref()
            .is_some_and(|spec| spec.entrypoint == mfile::spec::Entrypoint::Unstartable)
        {
            let name = registry_name(&record);
            tracing::info!(
                box_id = %record.id,
                "launch refused: the stored spec names no command this release can start"
            );
            return Err(AttachError::ResumeRefused(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "box {name} cannot start. {}",
                        box_runtime::unstartable_why(&format!("min box rm --force {name}"))
                    ),
                ),
                3,
            ));
        }
        // A hook launch holds the shell. Every other launch starts the
        // spec's entrypoint, so a task box runs its task as its first
        // process, and the box ends when that process returns (BOX-038).
        let spec = box_runtime::LaunchSpec { spec, for_hooks };
        // Read before the launcher takes the spec: the host hands it to each
        // binding, which raises no shell-exit prompt for a box that ends.
        let ends_with_entrypoint = ends_with_entrypoint(spec.spec.as_deref());
        let entry = (!for_hooks)
            .then(|| spec.spec.as_deref().and_then(entry_run_as_entrypoint))
            .flatten()
            .map(str::to_string);
        // BOX-037: a launch that starts the entrypoint of an `until_complete`
        // box with a timeout arms the deadline. A hook launch starts no
        // entrypoint and leaves the deadline as it is.
        let timeout_secs = (!for_hooks)
            .then(|| spec.spec.as_deref().and_then(timeout_of))
            .flatten();
        let launcher = self
            .session_launcher(session_hnd, &record, spec, attach_env, phase, for_hooks)
            .await?;
        // Where the shell-exit prompt's save-then-delete lane archives the
        // changed files. Daemon-side and session-independent; created on
        // demand at save time.
        let archives_dir = self
            .minimal_state_dir
            .as_utf8_path()
            .as_std_path()
            .join("archives");
        // The workspace baseline is armed at finalize. An actor that did not
        // finalize the box arms it here, before its first host launches. A
        // host rebuilt on reattach reuses it rather than re-snapshotting the
        // already-modified workspace. See [`WorkspaceBaseline`].
        let delta = match &self.workspace_baseline {
            WorkspaceBaseline::Armed(delta) => delta.clone(),
            WorkspaceBaseline::Unarmed => {
                let workspace_root = paths.working.as_utf8_path().as_std_path().to_path_buf();
                let delta = self.load_or_arm_baseline(workspace_root).await;
                self.workspace_baseline = WorkspaceBaseline::Armed(delta.clone());
                delta
            }
        };
        // NET-129: the shared-address ports this box holds are the ones
        // this launch binds forwards for. Marked before the spawn binds
        // them, so no publish takes one from under the bind, and recorded
        // below so a restarted daemon gives them back to this box.
        #[cfg(target_os = "linux")]
        let bound_ports = matches!(record.network, boxes::NetworkMode::OwnIp).then(|| {
            self.hostnames
                .write()
                .expect("hostname registry lock poisoned")
                .mark_held_ports_bound(record.id)
        });
        // NET-070: a resumed box stays `stopped` until its host's loop calls
        // `mark_running`, and the launch can start its processes before that.
        // The launch mark counts the box as live from here, so the hostname
        // proxy looks up who owns a connection from the node's address.
        // The launch number guards the stop mark: a host loop that this
        // launch replaces cannot mark this launch's box stopped.
        let host_launch = self
            .hostnames
            .write()
            .expect("hostname registry lock poisoned")
            .begin_host_launch(record.id);
        let spawn = Box::pin(box_runtime::Host::spawn(
            launcher,
            box_runtime::HostParams {
                name: registry_name(&record),
                username: conn_username,
                paths,
                sz,
                channel: None,
                // Mint a handle to this session ID in the sessions actor/manager.
                control: Some(BoxControl::new(self.manager.clone(), record.id)),
                delta,
                archives_dir,
                // A registered box: its shell-exit prompt says a kept session's
                // network registration is restored on its next attach or exec
                // (NET-138).
                holds_host_row: record.box_addresses.is_some(),
                ends_with_entrypoint,
                session_id: record.id,
                // The host runs attach and detach itself: it owns the terminal
                // they write to and the process whose namespaces they join.
                composition: self.composition(),
                connection_env,
                // The host owns the box's name-lifecycle half (NET-128): its
                // `mainloop` marks the name running on the way in and stopped
                // on the way out, so a shared-address name answers NODATA while
                // no host is alive to answer it.
                #[cfg(target_os = "linux")]
                name_marker: Some(box_runtime::NameMarker::new(
                    Arc::clone(&self.hostnames),
                    record.id,
                    host_launch,
                )),
            },
        ));

        let (channel, spawned) = match progress {
            Some(progress) => {
                let (channel, spawned) = progress.run(spawn).await;
                (Some(channel), spawned)
            }
            None => (None, spawn.await),
        };
        // A program's gate stays shut in the host until the end of this
        // launch's post-spawn steps (#4184). A launch that fails or is
        // dropped before then leaves the gate with the host, which drops it
        // only after it has reaped the box.
        let (host, task, host_ip_enforcement) = spawned.map_err(|e| {
            // A failed spawn reaches no host loop, so nothing else ends the
            // launch mark (NET-070).
            self.hostnames
                .write()
                .expect("hostname registry lock poisoned")
                .end_host_launch(record.id);
            AttachError::SpawnFailed(with_userns_hint(e, userns_spawn_hint().as_deref()))
        })?;
        // The confirmation was a read, not a reservation: the VM host daemon
        // may have withdrawn the row at its grace's end between that read
        // and this launch (NET-138). Read it again now the new host is up,
        // before the slot is marked as holding it; a row gone in between
        // ends the launch as the read before it would have.
        if rejoins_row && !self.host_row_stands(&record).await {
            let _ = host.kill(false).await;
            return Err(AttachError::BoxHostRowEnded);
        }
        // Whatever this launch replaces, the slot it goes into no longer
        // holds the launch that bound the box's host-side row; only the
        // binding launch itself, below, sets this again — or a relaunch the
        // VM host daemon just confirmed its standing row for, which rejoins
        // the switch under that row.
        self.slot_holds_row =
            record.box_addresses.is_some() && record.host_row_bound && rejoins_row;
        // The first launch of a registered box binds its host-side row
        // (NET-138). Recorded on the record, so a restarted daemon knows the
        // row is gone, before anything else can fail the launch: the kill
        // below ends the switch attachment, and with it the row, so a
        // binding not yet recorded by then would let a later launch run
        // rowless. A binding that cannot be recorded fails the launch the
        // same way.
        if record.box_addresses.is_some()
            && !record.host_row_bound
            && let Err(e) = self.record_host_row_bound().await
        {
            let _ = host.kill(false).await;
            return Err(AttachError::LaunchRecordUnwritable(e));
        }
        // NET-079: the launch that just ran records its own outcome for
        // this session's box on the box's record here — the one path every
        // launch takes, so an attach, an exec, an activation and a hook run
        // all record the placement they each made. A launch that cannot
        // record its outcome does not hand its box back: the reads would
        // answer the host's state for a box that did launch, which is what
        // a record exists to outrank, so the box is killed here and the
        // attach fails — and a record with no outcome keeps meaning "never
        // launched", the state a created session's reads answer.
        if let Err(e) = self.record_launch_outcome(host_ip_enforcement).await {
            let _ = host.kill(false).await;
            return Err(AttachError::LaunchRecordUnwritable(e));
        }
        // BEP-018: a `host_ip` box joins the cohort that shares its address,
        // with its resolved `quic443` stance. One blocked member moves the
        // cohort into the leaf the table rejects UDP 443 from. The move runs
        // after the spawn, because the launcher places the first process in
        // the box's own leaf.
        // A launch whose box cannot be placed under the block fails here,
        // and its box is killed: a blocked stance never fails open.
        // The launch number is taken before the join, so the loop of a host
        // this launch replaced cannot take the new membership away.
        let box_id = record.id.to_string();
        let joins = joins_quic443_cohort(&record, host_ip_enforcement);
        let launch = joins.then(|| begin_quic443_launch(&box_id, quic443_launches()));
        // BEP-083: the lane bit is in effect for a host-address box on a VM
        // host only, so the join reads the host kind from the switch.
        let host_kind = box_runtime::host_kind_of(self.net_switch.lock().await.transport());
        if let Err(error) = join_quic443_cohort(
            &record,
            host_ip_enforcement,
            host_kind,
            std::path::Path::new(sandbox::classifier::TREE_ROOT),
            crate::net::classifier::cohort_quic443(),
            &HostMoves,
        ) {
            stop_quic443_launch(
                &box_id,
                quic443_launches(),
                crate::net::classifier::cohort_quic443(),
                &HostMoves,
            );
            let _ = host.kill(false).await;
            return Err(AttachError::SpawnFailed(quic443_placement_refused(&error)));
        }
        // BEP-018: a shell that exits on its own ends the host's loop with no
        // Stop. The box leaves the cohort then, as a stop makes it leave.
        let task = match launch {
            Some(launch) => watch_quic443_exit(
                task,
                Quic443Exit {
                    box_id,
                    launch,
                    launches: quic443_launches(),
                    cohort: crate::net::classifier::cohort_quic443(),
                    moves: &HostMoves,
                },
            ),
            None => task,
        };
        // BOX-038: the actor reads how this launch's loop ends. A later
        // launch replaces the watch, so an earlier loop never ends the box.
        let box_name = record.name.clone().unwrap_or_else(|| record.id.to_string());
        let (task, watch) = watch_entrypoint_exit(task, record.id, box_name, entry);
        self.entrypoint_watch = Some(watch);
        if let Some(secs) = timeout_secs {
            self.arm_timeout(secs);
        }
        // A write that fails costs only the restart's memory of who bound
        // the port, never this launch: said, and the box is handed back.
        #[cfg(target_os = "linux")]
        if let Some(bound_ports) = bound_ports
            && let Err(error) = self.record_bound_ports(bound_ports).await
        {
            tracing::warn!(
                session_id = %record.id,
                %error,
                "the launch could not record the shared-address ports it bound; \
                 a daemon restart may hand them to another box"
            );
        }
        // The box's lane is admitted, its cohort joined and its record
        // written: the program it runs can connect now (#4184). A host that
        // is already gone took the gate with it, and there is no program to
        // start. A command on the terminal that an attach starts is released
        // by that attach, once its binding is in place
        // (`Self::release_held_program`).
        //
        // A task run that launched the host takes the entrypoint's streams
        // after this returns and the box's record writes are done. The host
        // hears that before the release: the mailbox is in order, so the
        // release can never start a shorter hold first, however late this
        // actor or the host loop runs on a loaded machine.
        if run_follows {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a host that is gone answers the run's take as gone"
            )]
            let _ = host.hold_output_for_run().await;
        }
        if releases_at_attach {
            self.program_held_for_attach = true;
        } else {
            let _ = host.release_program().await;
        }
        #[cfg(test)]
        if let Some(delay) = super::after_release_seam::delay_for(self.record.id()) {
            tokio::time::sleep(delay).await;
        }
        Ok((channel, (host, task)))
    }

    /// Records on this session's record that a launch bound the box's
    /// host-side row, and marks the slot's coming host as that launch. See
    /// [`Self::host_row_lost`].
    pub(super) async fn record_host_row_bound(&mut self) -> Result<(), std::io::Error> {
        let mut record = self.record.record().await?;
        record.host_row_bound = true;
        self.record.write(record).await?;
        self.slot_holds_row = true;
        Ok(())
    }

    /// Whether this registered box's host-side row is gone (NET-138): the
    /// record says a launch bound it, and the slot does not hold that
    /// launch's host alive. The row lives exactly as long as the binding
    /// launch's switch attachment and the daemon never registers it again,
    /// so a box in this state must not be handed a host — every one would
    /// be rowless, and the host gate silently drops a rowless box's frames.
    /// False for a box that carries no host-handed addresses, and for a
    /// registered box no launch has bound yet: its first launch binds it.
    ///
    /// When the binding launch's host is gone, the VM host daemon is asked
    /// whether its row still stands ([`crate::net::listeners::host_row_standing`]):
    /// the host detaches a row at the end of its box's attachment and
    /// withdraws it only after a grace, and the box's creator may resume a
    /// withdrawn one, so a row that stands is the host's own word that a
    /// relaunch rejoins the switch under it. The answer is the host's
    /// table, never a fact this daemon asserts; a host that cannot be asked
    /// — a native host, or a door that does not answer — reads as no row.
    ///
    /// A row the host confirms while the slot holds no live host is left
    /// for the relaunch that follows ([`Self::relaunch_row_confirmed`]), so
    /// later attaches and execs reuse that host without asking again.
    pub(super) async fn host_row_lost(&mut self, record: &Record) -> bool {
        self.relaunch_row_confirmed = false;
        let slot_alive = matches!(
            &self.inner,
            BoxInner::Active { host: Some((h, _)), .. } if h.is_alive()
        );
        if record.box_addresses.is_none()
            || !record.host_row_bound
            || (self.slot_holds_row && slot_alive)
        {
            return false;
        }
        let standing = self.host_row_stands(record).await;
        self.relaunch_row_confirmed = standing && !slot_alive;
        !standing
    }

    /// Whether the VM host daemon says this registered box's row stands
    /// ([`crate::net::listeners::host_row_standing`]), read for the box id
    /// the record names. A record naming no box id cannot be told from
    /// another box handed its address, so it reads as no row without
    /// asking: fail-closed. A host that cannot be asked reads as no row.
    pub(super) async fn host_row_stands(&mut self, record: &Record) -> bool {
        let (Some(addresses), Some(box_id)) = (record.box_addresses, record.box_id) else {
            return false;
        };
        let control = self.switch_control().await;
        crate::net::listeners::host_row_standing(&control, addresses.switch_address, box_id).await
            == Some(true)
    }

    /// Records the launch's own placement outcome on this session's record
    /// (NET-079): `per_box` when the launch placed this session's
    /// host-address box in a classifier leaf of the host's tree, `none` when
    /// it did not. The box's record of its own launch, in the daemon-owned
    /// field the read surfaces show, rather than the host's state as it
    /// stands now — so a box launched unenforced stays `none` for its life,
    /// whatever a later launch of another box decided.
    ///
    /// The write is not best-effort: the box is running by the time this
    /// runs, but a box whose outcome cannot be recorded must not run as
    /// though it had one, so the caller kills the box this launch minted
    /// and fails the launch on `Err`. That is what keeps a record with no
    /// outcome meaning "never launched", which is the state the reads'
    /// fall-back answers for a created session
    /// (`displayed_host_ip_enforcement`).
    pub(super) async fn record_launch_outcome(
        &self,
        host_ip_enforcement: Option<minimald_rpc::HostIpEnforcement>,
    ) -> Result<(), std::io::Error> {
        let Some(enforcement) = host_ip_enforcement else {
            // Not a host-address box: its verdict is decided on address
            // leases, never on the host's cgroup tree, so there is no
            // per-box outcome to record and nothing to lower it by.
            return Ok(());
        };
        let mut record = self.record.record().await?;
        record.host_ip_enforcement = Some(enforcement);
        #[cfg(test)]
        if launch_record_seam::write_fails(self.record.id()) {
            return Err(std::io::Error::other(
                "the test seam failed this session's launch-record write",
            ));
        }
        self.record.write(record).await?;
        // NET-079's observability: one info line per host-address box launch,
        // carrying what this launch recorded in the machine spelling every
        // surface and log line share — so the bundle's tail says each box's
        // own outcome beside the launch lines that decided it. Said after
        // the write it describes, so the line's presence says the record
        // carries the outcome it names.
        tracing::info!(
            session_id = %self.record.id(),
            host_ip_enforcement = %enforcement.machine_str(),
            "the launch recorded its host-address box's egress \
             enforcement on the session record",
        );
        Ok(())
    }

    /// The spec stored beside this box's record, read by the first launch
    /// and then held by the actor. `None` for a box filed with no spec: that
    /// box starts its shell, as every box did before its spec named an
    /// entrypoint.
    ///
    /// # Errors
    ///
    /// A stored spec this daemon cannot read, or a failed read of the store.
    /// The launch is refused, and the error is not held.
    pub(super) async fn held_spec(&mut self) -> std::io::Result<Option<Arc<mfile::spec::BoxSpec>>> {
        if let Some(held) = &self.held_spec {
            return Ok(held.clone());
        }
        let stored = match self.record.object().await {
            Ok(object) => object.load_spec(),
            Err(error) => Err(error),
        };
        // An error is not held: the next launch reads the store again.
        let spec = match stored {
            Ok(Some(bytes)) => match box_runtime::stored_spec(&bytes) {
                Ok(spec) => Some(Arc::new(spec)),
                Err(error) => {
                    tracing::warn!(
                        box_id = %self.record.id(),
                        %error,
                        "launch: the stored spec cannot be read; the launch is refused"
                    );
                    return Err(error);
                }
            },
            // A box filed with no spec starts its shell.
            Ok(None) => None,
            Err(error) => {
                tracing::warn!(
                    box_id = %self.record.id(),
                    %error,
                    "launch: reading the stored spec failed; the launch is refused"
                );
                return Err(std::io::Error::new(
                    error.kind(),
                    "The settings it was created with cannot be read.",
                ));
            }
        };
        self.held_spec = Some(spec.clone());
        Ok(spec)
    }

    /// On a microVM, adds the CAs of the creating client's configuration to
    /// the VM's own trust store, so the fetches the activation makes for
    /// the box (the default blueprint's package repo, the compose's
    /// checkouts) trust them. Anything that goes wrong here is logged, and
    /// the activation goes on.
    pub(super) async fn add_trusted_cas_to_vm_store(&mut self) {
        if !crate::guest::is_microvm_daemon() {
            return;
        }
        let record = match self.record.record().await {
            Ok(record) => record,
            Err(error) => {
                tracing::warn!(
                    box_id = %self.record.id(),
                    %error,
                    "could not read the record to add the box's trusted CAs to the VM's trust store"
                );
                return;
            }
        };
        let cas = box_runtime::launch_system_cas(&record);
        if cas.is_empty() {
            return;
        }
        let box_id = self.record.id().to_string();
        if let Err(error) =
            crate::traced::spawn_blocking(move || box_runtime::add_system_cas(&box_id, &cas)).await
        {
            tracing::warn!(
                box_id = %self.record.id(),
                %error,
                "could not add the box's trusted CAs to the VM's trust store"
            );
        }
    }

    /// Hands back this session's host, launching one if none is running.
    ///
    /// Unlike [`Self::attach`] there is no channel: the host is minted with
    /// nothing bound to it, because the caller wants the *sandbox* — to run a
    /// command inside it — not a terminal. A client that attaches later reuses
    /// this host and resizes its PTY, so the placeholder size is only ever what
    /// an unattached session's shell sees.
    ///
    /// Gated on the same `Active` record status as `attach`, without its
    /// draft-session shortcut: composing a loadout is a client-driven flow, and
    /// an exec request is not the place to start one.
    pub(super) async fn ensure_host(
        &mut self,
        session_hnd: BoxHandle,
        conn_username: String,
    ) -> Result<box_runtime::HostHandle, AttachError> {
        // Taken first, so a staged value never waits for a later launch.
        let staged = entrypoint_env::take(self.record.id());
        let entrypoint_run = staged.is_some();
        let staged_env = staged.unwrap_or_default();
        let holds_host_row = {
            let record = self
                .record
                .record()
                .await
                .map_err(AttachError::LoadoutFailed)?;
            // An ended box is resumed only by an attach (BOX-025). A host
            // launched here would run its entrypoint again behind the
            // record's back. Checked before the `Active` gate below: an
            // ended box is not `Active` either, and the gate's refusal says
            // the box is still activating, which an ended box is not.
            if let Ok(
                state @ (boxes::core::record::RecordState::Stopped(_)
                | boxes::core::record::RecordState::Exited(_)),
            ) = record.state()
            {
                return Err(AttachError::ResumeRefused(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "box {} is {}. Only a running box can run a command.",
                            record
                                .name
                                .clone()
                                .unwrap_or_else(|| self.record.id().to_string()),
                            state.name()
                        ),
                    ),
                    2,
                ));
            }
            if record.status != BoxState::Active {
                return Err(AttachError::SessionPending);
            }
            // Attach's refusal, for the same reason: neither the host a
            // later launch left in the slot nor a fresh one would hold the
            // registered box's host-side row.
            if self.host_row_lost(&record).await {
                return Err(AttachError::BoxHostRowEnded);
            }
            record.box_addresses.is_some()
        };

        let running = match &self.inner {
            BoxInner::Draft { .. } => return Err(AttachError::SessionPending),
            BoxInner::Active {
                host: Some((h, _)), ..
            } if h.is_alive() => Some(h.clone()),
            BoxInner::Active { .. } => None,
        };
        if let Some(host) = running {
            // A hook launch holds the shell, never the spec's argv. A task
            // run on a box whose entrypoint is an argv, a task box,
            // replaces that shell with its entrypoint here, or the task
            // never runs. Any other caller (an exec, an attach, a resume)
            // keeps the shell: it staged no environment for the entrypoint.
            //
            // A box that holds a host-side row (NET-138) keeps that row
            // across the replacement (#3077). The VM host daemon detaches a
            // row when its host ends and withdraws it only after a grace,
            // so the launch below rejoins the row while the daemon says it
            // stands. That is asked before the hook shell ends: a row the
            // daemon does not confirm keeps the shell, and the run is
            // refused, so the box is never left rowless.
            //
            // A box that runs a command on its terminal (BOX-160) replaces
            // the hook shell for any caller, as an attach does: the command
            // is the box's own first process, not a run's, and a kept shell
            // would later start in its place.
            let replace = self.host_origin == HostOrigin::Hooks
                && if entrypoint_run {
                    self.starts_argv().await
                } else {
                    self.starts_command_on_terminal().await
                };
            let rejoins_row = replace && holds_host_row && {
                let record = self
                    .record
                    .record()
                    .await
                    .map_err(AttachError::LoadoutFailed)?;
                self.host_row_stands(&record).await
            };
            if replace && (!holds_host_row || rejoins_row) {
                tracing::info!(
                    box_id = %self.record.id(),
                    rejoins_row,
                    "replacing the hook-launched shell with the box's entrypoint"
                );
                if let BoxInner::Active {
                    host: slot @ Some(_),
                    ..
                } = &mut self.inner
                {
                    let (handle, mut join) = slot.take().expect("matched on Some");
                    Self::kill_and_stop_loop(&handle, &mut join, false).await;
                }
                // The launch below takes this and reads the row again once
                // its host is up, as a relaunch after `host_row_lost` does.
                // Set after the kill: the slot no longer holds the binding
                // launch's host, so the next launch is the one that rejoins.
                self.slot_holds_row = false;
                self.relaunch_row_confirmed = rejoins_row;
            } else {
                if replace && !entrypoint_run {
                    // BOX-245: no run exists here. An exec (or a forward)
                    // needed the box's host, and the box's command on its
                    // terminal must replace the hook shell first.
                    tracing::warn!(
                        box_id = %self.record.id(),
                        "refused the exec: the box runs a command on its terminal, which must \
                         replace the hook-launched shell, and the VM host daemon did not \
                         confirm the box's host-side row stands, so replacing the shell would \
                         leave the box rowless"
                    );
                    return Err(AttachError::SpawnFailed(std::io::Error::other(
                        CommandBehindHookShell,
                    )));
                }
                if replace {
                    // The hook shell never exits (BOX-015), so a run that
                    // relayed it would wait for a task that never starts.
                    tracing::warn!(
                        box_id = %self.record.id(),
                        "refused the run: the VM host daemon did not confirm the box's \
                         host-side row stands, so replacing the hook-launched shell would \
                         leave the box rowless"
                    );
                    return Err(AttachError::SpawnFailed(std::io::Error::other(
                        EntrypointBehindHookShell,
                    )));
                }
                if entrypoint_run {
                    self.clear_ends_with_run().await;
                }
                // Same claim as the launch below, for a host this call did
                // not mint: an exec is about to run in this sandbox, so a
                // later attach must not replace the shell out from under
                // it. Without this, a host minted for lifecycle hooks stays
                // `Hooks` through every exec that reuses it, and the first
                // interactive attach would respawn it — killing a command
                // that is still running.
                self.host_origin = HostOrigin::Exec;
                // BOX-245: a command on the terminal still held for an attach
                // whose binding never came (the attach was refused busy)
                // starts at this exec, as the first exec starts one.
                self.release_held_program(&host).await;
                return Ok(host);
            }
        }

        // The wait for a closed host's exit did not settle, so the box may
        // be ending. A launch here could run an `until_complete`
        // entrypoint a second time (BOX-038): refuse, and launch nothing.
        if self.exit_unsettled {
            tracing::warn!(
                box_id = %self.record.id(),
                "refused the exec: the box's last host ended and its exit is not known yet"
            );
            let name = self
                .record
                .record()
                .await
                .ok()
                .and_then(|record| record.name)
                .unwrap_or_else(|| self.record.id().to_string());
            return Err(AttachError::ResumeRefused(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("box {name} is ending. Only a running box can run a command."),
                ),
                2,
            ));
        }
        let launched = self
            .launch_host(
                session_hnd,
                conn_username,
                UNATTACHED_WIN_SIZE,
                box_runtime::AttachEnv {
                    inherited: Vec::new(),
                    connection: Vec::new(),
                    // For the entrypoint's process alone: a later exec in
                    // the box never sees a task run's variables.
                    entrypoint: staged_env,
                },
                None,
                LaunchPhase::Attached,
                false,
                entrypoint_run,
            )
            .await;
        let (_, launched) = match launched {
            Ok(launched) => launched,
            Err(error) => {
                if entrypoint_run {
                    self.end_on_failed_start(&error).await;
                }
                return Err(error);
            }
        };

        let host = launched.0.clone();
        // The run takes the entrypoint's streams once this returns, after
        // the record writes below. The launch told the host so before it
        // released the program, so the host holds the output until then.
        let BoxInner::Active { host: slot, .. } = &mut self.inner else {
            unreachable!("ensure_host returns early on a Draft session");
        };
        *slot = Some(launched);
        // Minted for an exec: a command is about to run in this sandbox, so a
        // later attach must not replace it. See [`HostOrigin::Exec`].
        self.host_origin = HostOrigin::Exec;
        self.publish_host();
        #[cfg(test)]
        if let Some(delay) = super::run_record_seam::delay_for(self.record.id()) {
            tokio::time::sleep(delay).await;
        }
        // BOX-040: a new host started the box's entrypoint. An ended box is
        // refused above, so no resume reaches this launch.
        self.record_started("exec").await;
        if entrypoint_run {
            self.clear_ends_with_run().await;
        }
        Ok(host)
    }

    /// Starts the box's entrypoint again for a restart (BOX-176), with no
    /// client attached. The restart already set the record to `running`
    /// from the stored spec.
    ///
    /// A host that the restart launched for `on_activate` (BOX-028) is kept
    /// when the box starts its shell, and the shell starts when a client
    /// attaches, as after an activation. It is replaced when the box starts
    /// an argv, or the entrypoint never starts. A box that holds a host-side
    /// row keeps its host, as an attach keeps it. The launch runs no
    /// lifecycle hook (BOX-177).
    pub(super) async fn restart_launch(
        &mut self,
        session_hnd: BoxHandle,
        conn_username: String,
    ) -> Result<(), AttachError> {
        let holds_host_row = self
            .record
            .record()
            .await
            .map_err(AttachError::LoadoutFailed)?
            .box_addresses
            .is_some();
        let live_hooks_host = matches!(
            &self.inner,
            BoxInner::Active { host: Some((h, _)), .. } if h.is_alive()
        ) && self.host_origin == HostOrigin::Hooks;
        if live_hooks_host {
            let starts_argv = self.starts_argv().await;
            if holds_host_row && starts_argv {
                // Replacing the hook shell ends the box's host-side row
                // here, and keeping it never starts the entrypoint
                // (BOX-176, BOX-178).
                // Known gap: a restart of such a box fails closed. Tracked by
                // https://github.com/gominimal/minimal/issues/3231. A task
                // run rejoins a standing row in `ensure_host` (#3077); a
                // restart does not do that yet.
                tracing::warn!(
                    box_id = %self.record.id(),
                    "restart: refused the start: replacing the hook-launched shell would end \
                     the box's host-side row, so the box's entrypoint cannot start"
                );
                return Err(AttachError::SpawnFailed(std::io::Error::other(
                    RestartBehindHookShell,
                )));
            }
            if !starts_argv {
                tracing::info!(
                    box_id = %self.record.id(),
                    "restart: keeping the host launched for on_activate"
                );
                return Ok(());
            }
            tracing::info!(
                box_id = %self.record.id(),
                "restart: replacing the host launched for on_activate with the box's entrypoint"
            );
        }
        // A host left in the slot runs nothing the restart keeps.
        if let BoxInner::Active {
            host: slot @ Some(_),
            ..
        } = &mut self.inner
        {
            let (handle, mut join) = slot.take().expect("matched on Some");
            Self::kill_and_stop_loop(&handle, &mut join, false).await;
        }
        #[cfg(test)]
        if restart_launch_seam::fails(self.record.id()) {
            return Err(AttachError::SpawnFailed(std::io::Error::other(
                "the test failed this launch",
            )));
        }
        let (_, launched) = self
            .launch_host(
                session_hnd,
                conn_username,
                UNATTACHED_WIN_SIZE,
                box_runtime::AttachEnv::default(),
                None,
                LaunchPhase::Attached,
                false,
                false,
            )
            .await?;
        let BoxInner::Active { host: slot, .. } = &mut self.inner else {
            return Err(AttachError::SessionPending);
        };
        *slot = Some(launched);
        // No client attached: a later attach reuses this host, as it reuses
        // one an exec launched.
        self.host_origin = HostOrigin::Exec;
        self.publish_host();
        Ok(())
    }

    /// Clears the record's `ends_with_run` mark once a task run started
    /// the box's entrypoint (T43, NET-131). Until then a daemon restart
    /// destroys the box, so a client lost before the task starts strands
    /// no box. After it, the box ends with its entrypoint and keeps its
    /// record (BOX-038). A failed write keeps the mark, and is logged.
    async fn clear_ends_with_run(&mut self) {
        let cleared = async {
            let mut record = self.record.record().await?;
            if !record.ends_with_run {
                return Ok(());
            }
            record.ends_with_run = false;
            self.record.write(record).await
        }
        .await;
        if let Err(error) = cleared {
            tracing::warn!(
                box_id = %self.record.id(),
                %error,
                "the task started, but the box's record still says a daemon restart \
                 destroys it"
            );
        }
    }

    /// Ends the box when the launch of a run's first process failed: sets
    /// the record to `stopped` with neither code nor signal and records an
    /// `exited` event, as a daemon restart does for a box it finds with no
    /// process. The box keeps its record. A failed exec of the program is
    /// not this: the process started, and exits 127 or 126.
    ///
    /// Changes nothing when the record is not running, or when a host still
    /// runs.
    async fn end_on_failed_start(&mut self, error: &AttachError) {
        let box_id = *self.record.id();
        if self.has_live_host() {
            return;
        }
        match self.record.record().await {
            Ok(record) if record.status == BoxState::Active => {}
            Ok(_) => return,
            Err(read) => {
                tracing::warn!(
                    box_id = %box_id,
                    error = %read,
                    "the run's start failed, but the record could not be read; the box is not \
                     ended"
                );
                return;
            }
        }
        self.timeout_deadline = None;
        self.stop_running(false).await;
        self.mark_name_stopped().await;
        let ending = boxes::core::record::StopEnding::AtDaemonStart;
        if let Err(write) = self.write_stopped_record(ending).await {
            tracing::warn!(
                box_id = %box_id,
                error = %write,
                "the run's start failed, but the record could not be set to stopped"
            );
            return;
        }
        // The box is kept, so a daemon restart keeps it too.
        self.clear_ends_with_run().await;
        self.started_recorded = false;
        self.start_failed_recorded = true;
        tracing::info!(
            box_id = %box_id,
            %error,
            "box stopped: the launch of its run's first process failed"
        );
        let event = match self.record.object().await {
            Ok(object) => crate::box_manager::write_box_event(
                &object,
                boxes::events::BoxEventType::Exited,
                stopped_event_data(ending),
            )
            .map(drop),
            Err(error) => Err(error),
        };
        if let Err(event) = event {
            tracing::warn!(
                box_id = %box_id,
                error = %event,
                "the record is stopped, but its exited event could not be written"
            );
        }
        self.revoke_ended_run().await;
    }

    /// Revokes the credentialed lane of a box that runs to completion once
    /// its record says it ended, as its destroy would (BEP-043): the record
    /// stays for `min task rm` and the logs, so a co-resident box must not
    /// redeem the box's sealed values until then. The VM host daemon holds
    /// the lane and decides whether the box has one. The report runs off
    /// the actor, and a box with no host-minted id has no lane to revoke.
    pub(super) async fn revoke_ended_run(&self) {
        #[cfg(test)]
        run_end_revoke_seam::observe(*self.record.id());
        let Ok(Some(box_id)) = self.record.record().await.map(|record| record.box_id) else {
            return;
        };
        let control = self.switch_control().await;
        crate::traced::spawn(async move {
            crate::net::listeners::revoke_ended_run(&control, box_id).await;
        });
    }

    /// Whether a launch of this box that is not for hooks starts an argv,
    /// not the shell: the spec names an argv entrypoint. A spec that cannot
    /// be read says no here, and the launch refuses it.
    async fn starts_argv(&mut self) -> bool {
        let Ok(spec) = self.held_spec().await else {
            return false;
        };
        let launch = box_runtime::LaunchSpec {
            spec,
            for_hooks: false,
        };
        matches!(
            launch.entrypoint(),
            Ok(box_runtime::LaunchEntrypoint::Argv { .. })
        )
    }

    /// BOX-245: opens the program gate of the slot's host `host` when its
    /// launch held it for an attach ([`Self::program_held_for_attach`]),
    /// once. Every other host opened its gate at its launch and is sent
    /// nothing, so an ordinary attach or exec, a box on pipes and a hook
    /// shell make no extra round trip to their host. The send is bounded by
    /// [`HOST_PROBE_TIMEOUT`]: a host whose mailbox stays full keeps its
    /// hold for the next attach or exec to try again. A host whose loop has
    /// ended answers at once with an error (its mailbox is closed), and its
    /// gate went with it.
    pub(super) async fn release_held_program(&mut self, host: &box_runtime::HostHandle) {
        if !std::mem::take(&mut self.program_held_for_attach) {
            return;
        }
        #[cfg(test)]
        crate::box_actor::held_release_seam::note(*self.record.id());
        if tokio::time::timeout(HOST_PROBE_TIMEOUT, host.release_program())
            .await
            .is_err()
        {
            tracing::warn!(
                box_id = %self.record.id(),
                "the box's host did not take the release of its held command in time; \
                 the next attach or exec releases it"
            );
            self.program_held_for_attach = true;
        }
    }

    /// Whether a launch of this box that is not for hooks starts a command
    /// on the box's terminal (BOX-160): the spec names an argv entrypoint
    /// and sets `io.pty_enabled`, as a start's box of an entry with a run
    /// command does. A task box's argv runs on pipes and is not one. A spec
    /// that cannot be read says no.
    pub(super) async fn starts_command_on_terminal(&mut self) -> bool {
        let on_terminal = match self.held_spec().await {
            Ok(Some(spec)) => spec.pty_enabled,
            Ok(None) | Err(_) => false,
        };
        on_terminal && self.starts_argv().await
    }

    pub(super) async fn mint_session_host(
        &mut self,
        session_hnd: BoxHandle,
        conn_username: String,
        channel: Channel<Msg>,
        sz: WinSize,
        attach_env: box_runtime::AttachEnv,
        session_keys: SessionKeys,
    ) -> Result<(), AttachError> {
        let progress = ChannelProgress::new(channel, self.tracker.clone(), (sz.cols, sz.rows));
        let (channel, launched) = self
            .launch_host(
                session_hnd,
                conn_username,
                sz,
                attach_env,
                Some(progress),
                LaunchPhase::Attached,
                false,
                false,
            )
            .await?;
        let channel = channel.expect("progress hands back the channel it was given");

        #[cfg(test)]
        let launched = mint_attach_seam::apply(*self.record.id(), launched).await;

        // Wire the channel to the freshly launched host. A failure here is
        // one of two things: the host died in the window between launch and
        // attach, or it is alive but wedged and its mailbox stayed full past
        // the attach deadline. The first is surfaced as a spawn failure rather
        // than leaving a dead, channel-less host — which is why a host whose
        // loop already ended is never stored. The second must not read as
        // death: it is the same wedged case the re-attach path refuses with
        // `SessionBusy`, and the host is stored before refusing, so a retry
        // reaches it through that path instead of minting a second host over
        // it, and teardown stops it instead of a dropped `JoinHandle`
        // detaching a live loop.
        //
        // The launch already folded this attach's connection facts into the
        // shell's environment, so nothing new is passed here: the host holds
        // them, and an empty map means "no revision", not "no terminal".
        let outcome = match launched
            .0
            .attach(channel, sz, box_runtime::ConnectionEnv::new(), session_keys)
            .await
        {
            // BOX-245: the binding is in place, so a command on the terminal
            // that the launch held for it starts now, and the client reads
            // everything it prints. The host takes the release after the
            // attach, in the order it was sent. Any other launch opened its
            // gate itself, and its host is sent nothing.
            Ok(()) => {
                self.release_held_program(&launched.0).await;
                Ok(())
            }
            // The host's loop ended before the attach could be delivered.
            Err(box_runtime::HostAttachError::Closed(..)) => {
                return Err(AttachError::SpawnFailed(spawn_failed_error(
                    userns_spawn_hint().as_deref(),
                )));
            }
            // The host is alive but its mailbox stayed full past the attach
            // deadline: the same wedged case the re-attach path refuses with
            // `SessionBusy`, and for the same reason — re-minting would abort
            // a busy-but-healthy shell. The host is still stored below.
            Err(box_runtime::HostAttachError::Timeout) => Err(AttachError::SessionBusy),
        };
        let BoxInner::Active { host, .. } = &mut self.inner else {
            unreachable!("mint_session_host is only reachable from the Active state");
        };
        // A wedged-but-alive host can reach here via attach's re-mint branch
        // (`box_runtime.rs` `SendTimeoutError::Timeout`): its loop task is
        // still running. Dropping the replaced `(HostHandle, JoinHandle)`
        // would detach that task, leaking the old sandbox process, pty master,
        // and `NetGuard` for the daemon's lifetime — one leak per attach to the
        // same wedged host. Abort the task being replaced, mirroring
        // `stop_running` (a no-op when the old loop had already exited).
        if let Some((_, task)) = host.replace(launched) {
            task.abort();
        }
        // Minted by an attach: its environment describes the terminal that is
        // here, so nothing may replace it out from under that client.
        self.host_origin = HostOrigin::Interactive;
        self.publish_host();
        // BOX-040: a new host started the box's entrypoint. On a resume,
        // `finish_resume` writes `started` after `resumed`.
        if self.resume_in_flight {
            self.resume_attach_minted = true;
        } else {
            self.record_started("attach").await;
        }
        outcome
    }

    /// True when this session's composition declares at least one script for
    /// `event`. Gates the headless host launches ([`Self::finalize`]'s and
    /// [`Self::run_detach_hooks`]'s): without it, a transition would pay for
    /// a sandbox no hook is going to use.
    pub(super) fn has_hooks_for(&self, event: crate::hooks::HookEvent) -> bool {
        let BoxInner::Active {
            composition: Some(c),
            ..
        } = &self.inner
        else {
            return false;
        };
        c.lifecycle_hooks()
            .iter()
            .any(|ph| event.script_of(ph.hook()).is_some())
    }

    /// Runs this session's hooks for `event` headlessly, minting a host
    /// first when none is running.
    ///
    /// The launch is what makes this reliable. A hook runs *inside* the
    /// session, so it needs a process whose namespaces it can join, and
    /// neither teardown transition is guaranteed one: the host slot outlives
    /// the host process, so a session whose shell has exited still holds a
    /// handle to a host that can no longer run anything, and a session that
    /// was never attached may have no host at all. Minting here — the same
    /// launch [`Self::finalize`] does for activation — covers both, and a
    /// session whose shell is still up (the ctrl-w detach, a destroy from a
    /// second terminal) reuses it rather than starting a second one.
    ///
    /// Best effort, and *bounded*: a teardown that cannot run its hooks
    /// still happens, so every failure is logged, none is propagated, and
    /// nothing here may block indefinitely — see [`HOOK_LAUNCH_TIMEOUT`].
    /// Activation is the exception and keeps its own path in
    /// [`Self::finalize`] — a failed activate hook aborts the activation
    /// rather than being logged past.
    ///
    /// Returns the outcomes of the hooks that ran, for a caller that
    /// reports them (destroy does); empty when none could.
    pub(super) async fn run_hooks_headless(
        &mut self,
        event: crate::hooks::HookEvent,
    ) -> Vec<crate::hooks::HookOutcome> {
        if !self.has_hooks_for(event) {
            return Vec::new();
        }
        // `Attached`, not `Activating`: both transitions only happen once the
        // session is `Active`, so neither has reason to skip the status gate.
        // A session torn down before it activated (an aborted finalize leaves
        // it `Materializing`) is refused here and skips its hooks — teardown
        // for setup that never completed.
        //
        // Timed out rather than simply awaited: this runs on the destroy
        // path, and building a sandbox reaches the filesystem, the package
        // cache, and (for an own-IP session) the network switch. A session
        // must always be destroyable, so a launch that wedges has to cost
        // its hooks rather than the whole teardown.
        match tokio::time::timeout(
            HOOK_LAUNCH_TIMEOUT,
            self.launch_host_for_hooks(LaunchPhase::Attached),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(
                    event = event.as_str(),
                    error = %e,
                    "launching the session to run its hooks failed; skipping them",
                );
                return Vec::new();
            }
            Err(_elapsed) => {
                tracing::warn!(
                    event = event.as_str(),
                    timeout_secs = HOOK_LAUNCH_TIMEOUT.as_secs(),
                    "launching the session to run its hooks timed out; skipping them",
                );
                return Vec::new();
            }
        }
        run_session_hooks(&self.inner, &self.record, event).await
    }

    /// Launch the session host so lifecycle hooks have namespaces to
    /// join, and keep it as the session's host.
    ///
    /// Headless: there is no client channel, no PTY negotiated, and no
    /// forwarded locale — neither the activating RPC nor a departing
    /// binding is an attach. The window size is a placeholder the first
    /// real attach replaces.
    ///
    /// A host that is still *running* (an attach raced the finalize; a
    /// ctrl-w detach left the shell up) is left alone. A dead one is
    /// replaced rather than reused: the slot outlives the process, so a
    /// session whose shell exited still holds a handle to a host that can no
    /// longer run anything — which is exactly the state a detach hook meets
    /// on the shell-exit path. Mirrors [`Self::ensure_host`]'s liveness
    /// check for the same reason.
    pub(super) async fn launch_host_for_hooks(
        &mut self,
        phase: LaunchPhase,
    ) -> Result<(), std::io::Error> {
        if matches!(
            &self.inner,
            BoxInner::Active { host: Some((h, _)), .. } if h.is_alive()
        ) {
            return Ok(());
        }
        let session_hnd = self.weak_self.upgrade().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "session actor is shutting down; cannot run lifecycle hooks",
            )
        })?;
        let username = self
            .record
            .record()
            .await?
            .username
            .unwrap_or_else(|| "user".to_string());
        let launched = self
            .launch_host(
                session_hnd,
                username,
                WinSize {
                    rows: 24,
                    cols: 80,
                    xpixel: 0,
                    ypixel: 0,
                },
                box_runtime::AttachEnv::default(),
                None,
                phase,
                // This launch exists only so the hooks have namespaces to
                // join — a hook run, not a session start. See
                // [`BoxActor::launch_host`].
                true,
                false,
            )
            .await
            .map_err(|e| {
                std::io::Error::other(format!("launching the session to run its hooks: {e}"))
            })?
            .1;
        let BoxInner::Active { host, .. } = &mut self.inner else {
            unreachable!("a headless hook launch only reaches here from the Active state");
        };
        *host = Some(launched);
        // Minted for hooks, with no terminal to describe: an interactive
        // attach may replace this shell rather than inherit its blank `TERM`.
        // See [`HostOrigin::Hooks`].
        self.host_origin = HostOrigin::Hooks;
        self.publish_host();
        Ok(())
    }
}

/// The daemon's grace period between a stop's SIGTERM and its SIGKILL
/// (BOX-013). The daemon has no setting for it yet.
pub(crate) const STOP_GRACE: std::time::Duration = minimald_rpc::STOP_GRACE;

/// How often a stop checks, inside its grace period, whether the box ended.
const STOP_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// The name of a signal a stop sends, for the log.
fn stop_signal_name(signal: i32) -> &'static str {
    match signal {
        libc::SIGTERM => "SIGTERM",
        libc::SIGKILL => "SIGKILL",
        libc::SIGHUP => "SIGHUP",
        _ => "signal",
    }
}

/// How long a graceful stop of a box whose entrypoint is its shell waits
/// after SIGTERM before it sends SIGHUP. An interactive shell ignores
/// SIGTERM and ends on SIGHUP, as on a closed terminal. A shell that ends on
/// SIGTERM inside this wait records SIGTERM.
///
/// Interim: the SIGHUP step is the short-term option (a) of
/// gominimal/arch#201. It is not part of the design's stop, which is
/// SIGTERM, the grace period, then SIGKILL. A timeout (`time_out_box`,
/// BOX-037) uses the step too. gominimal/minimal#3741 removes it, when an
/// init runs in front of the session shell.
const SHELL_HUP_AFTER: std::time::Duration = std::time::Duration::from_millis(500);

/// What a box runs as its entrypoint, as a stop reads it: the stop's
/// signals depend on it.
///
/// Interim: only the SIGHUP step of a stop and a timeout reads it. That
/// step is the short-term option (a) of gominimal/arch#201, not part of the
/// design's SIGTERM, grace period, SIGKILL stop. `time_out_box` (BOX-037)
/// uses it too. gominimal/minimal#3741 removes the step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntrypointKind {
    /// The box's login shell, a session's entrypoint, or a program the entry
    /// names on the box's terminal (BOX-160), which may be a shell itself.
    Shell,
    /// A program the spec names on pipes, such as a task box's relay.
    Program,
}

impl EntrypointKind {
    /// The kind of entrypoint a launch of `spec` starts. A box with no
    /// stored spec starts its shell, as the launch does. An argv on the
    /// box's terminal stops as the shell does: it may be an interactive
    /// shell, such as `bash --noprofile -l`, which ignores SIGTERM and ends
    /// on SIGHUP, as when its terminal hangs up.
    pub(crate) fn of_spec(spec: Option<&mfile::spec::BoxSpec>) -> Self {
        let Some(spec) = spec else {
            return Self::Shell;
        };
        match spec.entrypoint {
            mfile::spec::Entrypoint::Shell => Self::Shell,
            mfile::spec::Entrypoint::Exec(_) if spec.pty_enabled => Self::Shell,
            mfile::spec::Entrypoint::Exec(_) | mfile::spec::Entrypoint::Unstartable => {
                Self::Program
            }
        }
    }

    /// The kind of entrypoint of a box whose held spec is `held`. `None` is
    /// a spec never read: that box is a `Program`, so its stop sends no
    /// interim SIGHUP (gominimal/arch#201). `Some(None)` is a box filed with
    /// no spec, which starts its shell.
    pub(crate) fn of_held(held: Option<Option<&mfile::spec::BoxSpec>>) -> Self {
        match held {
            None => Self::Program,
            Some(spec) => Self::of_spec(spec),
        }
    }
}

/// The names of `signals`, in order, for the log and the span.
pub(super) fn signal_names(signals: &[i32]) -> Vec<&'static str> {
    signals.iter().map(|s| stop_signal_name(*s)).collect()
}

/// The grace period between the SIGTERM and the SIGKILL a timeout sends
/// (BOX-037): the stop's [`STOP_GRACE`]. A test can shorten it per box.
fn timeout_grace(box_id: &boxes::SessionId) -> std::time::Duration {
    #[cfg(test)]
    if let Some(grace) = super::timeout_grace_seam::grace(box_id) {
        return grace;
    }
    let _ = box_id;
    STOP_GRACE
}

/// What a stop's signals did to the box (BOX-013).
#[derive(Debug)]
pub(crate) struct StopOutcome {
    /// How the box ended, as its record stores it.
    pub(crate) ending: boxes::core::record::StopEnding,
    /// The signals the stop sent, in order.
    pub(crate) sent: Vec<i32>,
    /// The host's runtime loop, when it did not end inside
    /// [`HOST_PROBE_TIMEOUT`] after the last signal. The caller stops it.
    pub(crate) unfinished: Option<JoinHandle<Result<box_runtime::HostExit, std::io::Error>>>,
}

/// How long a stop that ended the box's task containers waits for the
/// entrypoint to end with them (BOX-013). A task box's relay forwards the
/// task's exit and ends within it. A session box's shell does not end, and
/// the box's own stop takes over once it passes.
pub(crate) const TASK_EXIT_RELAY_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a graceful stop waits for a task run of the box to deliver its
/// exit to the in-box helper (BOX-013), once its containers have ended. The
/// run tears the container's network down before it sends the exit, and a
/// stop that signalled the helper first would record the signal, not the
/// task's exit. A run that has not delivered by then is left behind.
pub(crate) const TASK_EXIT_DELIVERY_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// What [`stop_task_containers`] did: the stop it holds and the task
/// containers it ended.
#[derive(Debug)]
pub(crate) struct TasksEnded {
    /// Held until the box's own processes are stopped: until it drops, the
    /// box records no new task container.
    _stop: box_runtime::TaskStop,
    /// How many task containers the stop took and signalled.
    pub(crate) containers: usize,
}

/// Ends the task containers the box's invocations run in (BOX-013): the
/// containers a task run records beside the box, which the box's own PID
/// namespace does not hold. A task box's entrypoint is the in-box relay, not
/// the task: signalling only the box ends the relay and leaves the task
/// running, its TERM trap unrun. This sends the task containers the stop's
/// signals first — SIGTERM, the grace period, SIGKILL to what is left, a
/// forced stop's SIGKILL at once — while the relay stays up, so the task's
/// last output and its `exit:N` line still reach the box, and the
/// entrypoint that ends with the task is the exit status the box records.
///
/// The returned [`TasksEnded`] holds a [`box_runtime::TaskStop`] that marks the stop as under way from
/// before the take: until the caller drops it, the box records no new task
/// container, and a run that spawns one kills it and starts no later
/// invocation. So the one take holds every task container that can run.
/// The caller holds it until the box's own processes are stopped.
///
/// The grace period ends as soon as no task container is left. A graceful
/// stop then waits, for at most [`TASK_EXIT_DELIVERY_WAIT`], until every
/// task run of the box has delivered its exit: a run whose container was
/// already reaped when the stop started is waited for too. It then waits
/// for the entrypoint for at most [`TASK_EXIT_RELAY_WAIT`], never for the
/// whole grace period, because a session box's entrypoint does not end
/// with a task. A forced stop waits for neither. `entrypoint` is only read,
/// never taken: the caller's [`stop_box_processes`] still consumes it. A
/// box with no task container and no task run delivering its exit is
/// skipped at once.
pub(crate) async fn stop_task_containers(
    box_id: boxes::SessionId,
    entrypoint: &JoinHandle<Result<box_runtime::HostExit, std::io::Error>>,
    force: bool,
    grace: std::time::Duration,
    forced: &std::sync::atomic::AtomicBool,
) -> TasksEnded {
    let stop = box_runtime::begin_task_stop(box_id);
    let containers = box_runtime::take_task_containers(box_id);
    let stop = TasksEnded {
        _stop: stop,
        containers: containers.len(),
    };
    let exit_pending = || box_runtime::task_exit_pending(box_id);
    if containers.is_empty() && !exit_pending() {
        return stop;
    }
    let signal = |signal: i32| {
        let reached: usize = containers.iter().map(|c| c.signal(signal)).sum();
        tracing::info!(
            box_id = %box_id,
            signal = stop_signal_name(signal),
            signal_number = signal,
            processes = reached,
            "stop: signalled the box's task containers"
        );
    };
    let left = || containers.iter().map(|c| c.pids().len()).sum::<usize>();
    let forced_now = || forced.load(std::sync::atomic::Ordering::SeqCst);
    if force || forced_now() {
        if !containers.is_empty() {
            signal(libc::SIGKILL);
        }
        return stop;
    }
    if !containers.is_empty() {
        signal(libc::SIGTERM);
        let deadline = tokio::time::Instant::now() + grace;
        loop {
            if left() == 0 || tokio::time::Instant::now() >= deadline {
                break;
            }
            if forced_now() {
                tracing::info!(
                    box_id = %box_id,
                    "stop: a forced stop arrived; the task containers' grace period ends now"
                );
                break;
            }
            tokio::time::sleep(STOP_POLL).await;
        }
        if left() > 0 {
            signal(libc::SIGKILL);
        }
    }
    let delivery_deadline = tokio::time::Instant::now() + TASK_EXIT_DELIVERY_WAIT;
    while exit_pending() && !forced_now() && tokio::time::Instant::now() < delivery_deadline {
        tokio::time::sleep(STOP_POLL).await;
    }
    if exit_pending() && !forced_now() {
        tracing::info!(
            box_id = %box_id,
            "stop: a task run did not deliver its exit in time; the box's stop goes on"
        );
    }
    let relay_deadline = tokio::time::Instant::now() + TASK_EXIT_RELAY_WAIT;
    while !entrypoint.is_finished() && !forced_now() && tokio::time::Instant::now() < relay_deadline
    {
        tokio::time::sleep(STOP_POLL).await;
    }
    stop
}

/// Sends a stop's signals to every process in the box (BOX-013), and reads
/// how the entrypoint ended from the host loop `entrypoint`, which ends when
/// the entrypoint does.
///
/// A graceful stop sends SIGTERM, waits up to `grace` for the box to have no
/// process left, then sends SIGKILL to the processes still running. A forced
/// stop sends SIGKILL at once. A graceful stop that finds `forced` set, at
/// its start or in its grace period, ends the grace and sends SIGKILL at
/// once: a forced stop sent meanwhile sets it. The ending stores the signal
/// that the entrypoint ended after, unless the entrypoint exited with a
/// status of its own. `processes` is `None` when the host did not name its
/// container: the stop then signals nothing itself, and the caller's host
/// kill ends the box.
///
/// In a real box the entrypoint is the init of the box's PID namespace. The
/// kernel delivers a signal from the daemon's namespace to that init only
/// when the init has a handler for it. An interactive shell has no SIGTERM
/// handler: it ignores SIGTERM, but it handles SIGHUP. So when `kind` is
/// [`EntrypointKind::Shell`], a graceful stop that still finds the
/// entrypoint running [`SHELL_HUP_AFTER`] after its SIGTERM sends SIGHUP to
/// every process in the box. The shell then ends inside the grace period,
/// and the ending stores SIGHUP. An entrypoint that handles neither keeps
/// running through the grace period. The SIGKILL then ends it, and the
/// ending stores SIGKILL. BOX-013 asks for that order: SIGTERM, the grace
/// period, then SIGKILL to what still runs.
///
/// Interim: the SIGHUP step is the short-term option (a) of
/// gominimal/arch#201. It is not part of the design's SIGTERM, grace period,
/// SIGKILL stop. The timeout path (`time_out_box`, BOX-037) uses it too.
/// gominimal/minimal#3741 removes it, when an init runs in front of the
/// session shell. Then `kind` goes too.
pub(crate) async fn stop_box_processes(
    box_id: boxes::SessionId,
    processes: Option<box_runtime::BoxProcesses>,
    mut entrypoint: JoinHandle<Result<box_runtime::HostExit, std::io::Error>>,
    kind: EntrypointKind,
    force: bool,
    grace: std::time::Duration,
    forced: &std::sync::atomic::AtomicBool,
) -> StopOutcome {
    use boxes::core::record::StopEnding;

    let signal = |signal: i32| -> usize {
        let reached = processes.map_or(0, |p| p.signal(signal));
        tracing::info!(
            box_id = %box_id,
            signal = stop_signal_name(signal),
            signal_number = signal,
            processes = reached,
            "stop: signalled every process in the box"
        );
        reached
    };
    let left = || processes.map_or(0, |p| p.pids().len());

    // `Some(None)`: the entrypoint ended before the stop sent a signal.
    // `Some(Some(s))`: it ended after the signal `s`.
    let mut ended_after: Option<Option<i32>> = entrypoint.is_finished().then_some(None);
    let mut sent = Vec::new();
    let forced_now = || forced.load(std::sync::atomic::Ordering::SeqCst);
    if force || forced_now() {
        signal(libc::SIGKILL);
        sent.push(libc::SIGKILL);
    } else {
        signal(libc::SIGTERM);
        sent.push(libc::SIGTERM);
        let start = tokio::time::Instant::now();
        let deadline = start + grace;
        let mut hup_at = (kind == EntrypointKind::Shell).then(|| start + SHELL_HUP_AFTER);
        loop {
            if ended_after.is_none() && entrypoint.is_finished() {
                ended_after = Some(sent.last().copied());
            }
            if ended_after.is_none()
                && hup_at.is_some_and(|at| tokio::time::Instant::now() >= at && at < deadline)
            {
                hup_at = None;
                tracing::info!(
                    box_id = %box_id,
                    "stop: the box's shell is still running after SIGTERM; sending SIGHUP"
                );
                signal(libc::SIGHUP);
                sent.push(libc::SIGHUP);
            }
            if ended_after.is_some() && left() == 0 {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            if forced_now() {
                tracing::info!(
                    box_id = %box_id,
                    "stop: a forced stop arrived; the grace period ends now"
                );
                break;
            }
            tokio::time::sleep(STOP_POLL).await;
        }
        let still_running = left();
        tracing::info!(
            box_id = %box_id,
            grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX),
            entrypoint_ended = ended_after.is_some(),
            still_running,
            "stop: the grace period is over"
        );
        if ended_after.is_none() || still_running > 0 {
            if ended_after.is_none() && entrypoint.is_finished() {
                ended_after = Some(sent.last().copied());
            }
            signal(libc::SIGKILL);
            sent.push(libc::SIGKILL);
        }
    }

    let last = sent.last().copied().unwrap_or(libc::SIGKILL);
    let mut unfinished = None;
    // The entrypoint's own exit status, from the reaped reason. The exit
    // code alone cannot say it: `hakoniwa` reports 125 both for a signalled
    // container and for an entrypoint that exits 125 itself.
    let exit_status = match tokio::time::timeout(HOST_PROBE_TIMEOUT, &mut entrypoint).await {
        Ok(Ok(Ok(exit))) => {
            tracing::info!(
                box_id = %box_id,
                code = exit.code,
                exit_code = exit.reason.as_ref().and_then(|r| r.exit_code),
                reason = exit.reason.as_ref().map_or("", |r| r.reason.as_str()),
                "stop: the host loop reaped the entrypoint"
            );
            exit.reason.and_then(|r| r.exit_code)
        }
        Ok(Ok(Err(error))) => {
            tracing::warn!(box_id = %box_id, %error, "stop: the host loop ended on an error");
            None
        }
        Ok(Err(error)) => {
            tracing::warn!(box_id = %box_id, %error, "stop: the host loop task failed");
            None
        }
        Err(_) => {
            tracing::warn!(
                box_id = %box_id,
                "stop: the host loop did not end after the last signal; the host is killed"
            );
            unfinished = Some(entrypoint);
            None
        }
    };
    let ending = match (ended_after.unwrap_or(Some(last)), exit_status) {
        (_, Some(status)) => StopEnding::ExitedFirst { exit_code: status },
        (Some(signal), None) => StopEnding::Signalled { signal },
        // It ended before the stop, and no signal of this daemon ended it.
        (None, _) => StopEnding::AtDaemonStart,
    };
    StopOutcome {
        ending,
        sent,
        unfinished,
    }
}

/// The `data` of the `exited` event a stop records (BOX-013): the reason,
/// and the exit code or the signal the record stores.
pub(crate) fn stopped_event_data(
    ending: boxes::core::record::StopEnding,
) -> boxes::events::EventData {
    let state = boxes::core::record::RecordState::Stopped(ending);
    let mut data = boxes::events::EventData::new();
    data.insert("reason".to_string(), "stopped".into());
    if let Some(code) = state.exit_code() {
        data.insert("exit_code".to_string(), code.into());
    }
    if let Some(signal) = state.signal() {
        data.insert("signal".to_string(), signal.into());
    }
    data
}

/// The key of an `exited` event's `data` that names the ending reason of
/// the stop half of a restart (BCLI-068). Its one value is
/// [`STOPPED_BY_RESTART`]. The `reason` key stays `stopped`, as BOX-011
/// gives it for every stopped record, and a plain stop writes no such key.
/// A client that reads the box `stopped` after its attach ended reads this
/// key, so it names the restart before the restart's start runs.
pub(crate) const STOPPED_BY: &str = "stopped_by";

/// The value of [`STOPPED_BY`] for the stop half of a restart.
pub(crate) const STOPPED_BY_RESTART: &str = "restart";

/// The `data` of the `exited` event the stop that `end` names records:
/// [`stopped_event_data`], plus the `restart` ending reason for the stop
/// half of a restart.
fn ending_event_data(
    ending: boxes::core::record::StopEnding,
    end: box_runtime::BoxEnd,
) -> boxes::events::EventData {
    let mut data = stopped_event_data(ending);
    if end == box_runtime::BoxEnd::Restart {
        data.insert(STOPPED_BY.to_string(), STOPPED_BY_RESTART.into());
    }
    data
}

impl BoxActor {
    /// The kind of entrypoint the box's host runs, from the spec its launch
    /// read. A launch reads the spec before it starts a host, so a box with
    /// a host holds it. A box whose spec was never read is a `Program`: a
    /// stop that cannot decide sends the design's SIGTERM, grace period,
    /// SIGKILL and no interim SIGHUP (gominimal/arch#201). A box filed with
    /// no spec starts its shell, so it is a `Shell`.
    fn entrypoint_kind(&self) -> EntrypointKind {
        EntrypointKind::of_held(self.held_spec.as_ref().map(|spec| spec.as_deref()))
    }

    /// Stops the box and keeps its record (BOX-013): signals every process
    /// in it, tears its host down, sets the record to `stopped` with how the
    /// entrypoint ended, and records an `exited` event. One `box.stop` span
    /// covers the whole stop and carries the ending signal.
    pub(super) async fn stop_box(
        &mut self,
        force: bool,
        grace: std::time::Duration,
    ) -> Result<boxes::core::record::StopEnding, std::io::Error> {
        self.stop_box_as(box_runtime::BoxEnd::Stop, force, grace)
            .await
    }

    /// [`Self::stop_box`] for the stop half of a restart. An attached
    /// client is told of a restart, not a stop, and the `exited` event
    /// carries the `restart` ending reason before the start runs
    /// (BCLI-068).
    pub(super) async fn stop_box_for_restart(
        &mut self,
        grace: std::time::Duration,
    ) -> Result<boxes::core::record::StopEnding, std::io::Error> {
        self.stop_box_as(box_runtime::BoxEnd::Restart, false, grace)
            .await
    }

    /// [`Self::stop_box`], with `end` naming the stop to an attached
    /// client and on the `exited` event.
    async fn stop_box_as(
        &mut self,
        end: box_runtime::BoxEnd,
        force: bool,
        grace: std::time::Duration,
    ) -> Result<boxes::core::record::StopEnding, std::io::Error> {
        let box_id = *self.record.id();
        let span = tracing::info_span!(
            "box.stop",
            box_id = %box_id,
            force,
            grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX),
            restart = end == box_runtime::BoxEnd::Restart,
            ending_signal = tracing::field::Empty,
            ending_exit_code = tracing::field::Empty,
        );
        let stopped =
            tracing::Instrument::instrument(self.stop_box_inner(end, force, grace), span.clone())
                .await;
        if let Ok(ending) = &stopped {
            let state = boxes::core::record::RecordState::Stopped(*ending);
            if let Some(signal) = state.signal() {
                span.record("ending_signal", signal);
            }
            if let Some(code) = state.exit_code() {
                span.record("ending_exit_code", code);
            }
        }
        stopped
    }

    async fn stop_box_inner(
        &mut self,
        end: box_runtime::BoxEnd,
        force: bool,
        grace: std::time::Duration,
    ) -> Result<boxes::core::record::StopEnding, std::io::Error> {
        let box_id = *self.record.id();
        tracing::info!(box_id = %box_id, force, "stop: requested");
        let launched = match &mut self.inner {
            BoxInner::Active { host, .. } => host.take(),
            BoxInner::Draft { .. } => None,
        };
        self.publish_host();
        // BOX-037: the timeout ended the processes and could not write the
        // `exited` record. `launch_host` refuses while it is unrecorded, so
        // no process runs, and this stop writes the timeout's ending.
        if launched.is_none()
            && let Some(ending) = self.unrecorded_exit
        {
            return self.write_kept_exit(ending).await;
        }
        // Held until what ran beside the host is down: a task run of this
        // box starts no container meanwhile.
        let mut task_stop = None;
        let ending = match (self.unrecorded_stop, launched) {
            // An earlier stop ended the processes and could not write the
            // record. This one writes how they ended then. `launch_host`
            // refuses while that ending is unrecorded, so no host is here.
            (Some(ending), None) => {
                tracing::info!(
                    box_id = %box_id,
                    ending = ?ending,
                    "stop: the processes ended in an earlier stop; writing its record"
                );
                ending
            }
            // A host is in the slot: whether or not an earlier stop left an
            // unrecorded ending, its processes run now. This stop signals
            // them, and the record keeps how they ended.
            (_, Some((host, task))) => {
                // BCLI-068: the host knows of the stop or the restart before
                // any signal, so an attached client is told the box was
                // stopped or restarted, and sees no shell-exit prompt.
                host.announce_end(end).await;
                task_stop = Some(self.end_tasks_first(&task, force, grace, "stop").await);
                let container_pid = probe_host(host.get_attrs())
                    .await
                    .and_then(|attrs| attrs.container_pid);
                if container_pid.is_none() {
                    tracing::warn!(
                        box_id = %box_id,
                        "stop: the host did not name its container; the host kill ends the box"
                    );
                }
                let outcome = stop_box_processes(
                    box_id,
                    container_pid.map(box_runtime::BoxProcesses::of_container),
                    task,
                    self.entrypoint_kind(),
                    force,
                    grace,
                    &self.weak_self.3,
                )
                .await;
                tracing::info!(
                    box_id = %box_id,
                    signals = ?outcome
                        .sent
                        .iter()
                        .map(|s| stop_signal_name(*s))
                        .collect::<Vec<_>>(),
                    ending = ?outcome.ending,
                    "stop: the box's processes ended"
                );
                if let Some(mut task) = outcome.unfinished {
                    Self::kill_and_stop_loop(&host, &mut task, false).await;
                }
                outcome.ending
            }
            (None, None) => {
                tracing::info!(box_id = %box_id, "stop: the box has no process to signal");
                boxes::core::record::StopEnding::AtDaemonStart
            }
        };
        // The box is signalled: a forced stop that set the flag meanwhile
        // has had its effect, and the next stop starts without it.
        self.weak_self
            .3
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // The host is gone: this takes down what ran beside it, as every
        // other stop does.
        self.stop_running(false).await;
        drop(task_stop);

        // The `stopped` record is the step a stop cannot skip. A failed
        // read or write keeps the ending on the actor and returns the error,
        // and the actor keeps hosting the box for a retried stop.
        self.unrecorded_stop = Some(ending);
        if let Err(error) = self.write_stopped_record(ending).await {
            tracing::warn!(
                box_id = %box_id,
                %error,
                "stop: the processes ended, but the record could not be set to stopped"
            );
            return Err(error);
        }
        self.unrecorded_stop = None;
        let state = boxes::core::record::RecordState::Stopped(ending);
        // BOX-040: the record left `running`, so the next start writes
        // `started` again.
        self.started_recorded = false;
        tracing::info!(
            box_id = %box_id,
            exit_code = state.exit_code(),
            signal = state.signal(),
            "stop: set the record to stopped"
        );
        // The record already says `stopped`, so a failed event write is
        // logged and the stop still answers with its ending.
        let event = match self.record.object().await {
            Ok(object) => crate::box_manager::write_box_event(
                &object,
                boxes::events::BoxEventType::Exited,
                ending_event_data(ending, end),
            )
            .map(drop),
            Err(error) => Err(error),
        };
        if let Err(error) = event {
            tracing::warn!(
                box_id = %box_id,
                %error,
                "stop: the record is stopped, but its exited event could not be written"
            );
        }
        Ok(ending)
    }

    /// Ends the task containers of the box before its other processes, with
    /// the relay `entrypoint` still up, so a task's exit reaches the box and
    /// a task's TERM trap runs. A stop and a timeout both run this first.
    /// `ending` names which one, for the log. Until the caller drops the
    /// returned [`TasksEnded`], a task run of the box starts no new
    /// container.
    async fn end_tasks_first(
        &self,
        entrypoint: &JoinHandle<Result<box_runtime::HostExit, std::io::Error>>,
        force: bool,
        grace: std::time::Duration,
        ending: &'static str,
    ) -> TasksEnded {
        let box_id = *self.record.id();
        let ended = stop_task_containers(box_id, entrypoint, force, grace, &self.weak_self.3).await;
        tracing::info!(
            box_id = %box_id,
            ending,
            task_containers = ended.containers,
            "the box's tasks ended; its other processes are signalled next"
        );
        ended
    }

    /// Arms the deadline of an `until_complete` box whose spec sets a
    /// timeout of `secs` seconds (BOX-037), from now. A timeout too large
    /// for the clock arms nothing: the box never reaches it.
    pub(super) fn arm_timeout(&mut self, secs: u64) {
        let at = tokio::time::Instant::now().checked_add(std::time::Duration::from_secs(secs));
        self.timeout_deadline = at.map(|at| super::TimeoutDeadline { at, secs });
        tracing::info!(
            box_id = %self.record.id(),
            timeout_secs = secs,
            armed = self.timeout_deadline.is_some(),
            "timeout: the box's entrypoint started; the box ends when it runs past its timeout"
        );
    }

    /// Ends a box that ran past its timeout (BOX-037) as a graceful stop
    /// does: first the task containers of its task runs, then every other
    /// process in the box, execs included, each with SIGTERM, the grace
    /// period, then SIGKILL to what still runs. Then tears the host down, sets the
    /// record to `exited` with `reason = "timeout"` and no exit code, and
    /// records the `exited` event. Answers the signals sent, in order.
    ///
    /// A record write that fails returns the error. The processes are gone
    /// then, and the actor keeps hosting the box, so a `min box stop` can
    /// still set its record.
    pub(super) async fn time_out_box(
        &mut self,
        timeout_secs: u64,
    ) -> Result<Vec<i32>, std::io::Error> {
        let box_id = *self.record.id();
        tracing::info!(
            box_id = %box_id,
            timeout_secs,
            "timeout: the box ran past its timeout; ending it"
        );
        // The loop ends on these signals, and the exit is then nobody's:
        // the box ends with `reason = "timeout"`, not with the code.
        self.entrypoint_watch = None;
        let launched = match &mut self.inner {
            BoxInner::Active { host, .. } => host.take(),
            BoxInner::Draft { .. } => None,
        };
        self.publish_host();
        let grace = timeout_grace(&box_id);
        // Held until what ran beside the host is down, as a stop holds it.
        let mut task_stop = None;
        let sent = match launched {
            Some((host, task)) => {
                task_stop = Some(self.end_tasks_first(&task, false, grace, "timeout").await);
                let container_pid = probe_host(host.get_attrs())
                    .await
                    .and_then(|attrs| attrs.container_pid);
                if container_pid.is_none() {
                    tracing::warn!(
                        box_id = %box_id,
                        "timeout: the host did not name its container; the host kill ends the box"
                    );
                }
                let outcome = stop_box_processes(
                    box_id,
                    container_pid.map(box_runtime::BoxProcesses::of_container),
                    task,
                    self.entrypoint_kind(),
                    false,
                    grace,
                    &self.weak_self.3,
                )
                .await;
                if let Some(mut task) = outcome.unfinished {
                    Self::kill_and_stop_loop(&host, &mut task, false).await;
                }
                outcome.sent
            }
            None => {
                tracing::info!(box_id = %box_id, "timeout: the box has no process to signal");
                Vec::new()
            }
        };
        let task_containers = task_stop.as_ref().map_or(0, |ended| ended.containers);
        // A forced stop sent meanwhile has had its effect.
        self.weak_self
            .3
            .store(false, std::sync::atomic::Ordering::SeqCst);
        tracing::info!(
            box_id = %box_id,
            timeout_secs,
            task_containers,
            signals = ?signal_names(&sent),
            "timeout: the box's processes ended"
        );
        self.stop_running(false).await;
        drop(task_stop);
        self.mark_name_stopped().await;

        let ending = boxes::core::record::ExitEnding::Timeout;
        // Kept until the write succeeds, as a stop keeps `unrecorded_stop`.
        self.unrecorded_exit = Some(ending);
        self.write_exited_record(ending).await?;
        self.unrecorded_exit = None;
        tracing::info!(
            box_id = %box_id,
            timeout_secs,
            task_containers,
            signals = ?signal_names(&sent),
            reason = boxes::core::record::EndReason::Timeout.name(),
            "box exited: it ran past its timeout"
        );
        self.write_exited_event(ending).await;
        self.revoke_ended_run().await;
        Ok(sent)
    }

    /// Writes the `exited` record and event that a timeout (BOX-037) kept
    /// on the actor when its own write failed. On success the box is
    /// `exited`, not `stopped`, so this answers an error, and the stop's
    /// caller answers from the record that the box already exited.
    async fn write_kept_exit(
        &mut self,
        ending: boxes::core::record::ExitEnding,
    ) -> Result<boxes::core::record::StopEnding, std::io::Error> {
        let box_id = *self.record.id();
        tracing::info!(
            box_id = %box_id,
            ending = ?ending,
            "stop: the timeout ended the processes earlier; writing its exited record"
        );
        self.write_exited_record(ending).await?;
        self.unrecorded_exit = None;
        tracing::info!(
            box_id = %box_id,
            ending = ?ending,
            "box exited: it ran past its timeout"
        );
        self.write_exited_event(ending).await;
        self.revoke_ended_run().await;
        Err(std::io::Error::other(
            "the session already ended at its timeout",
        ))
    }

    /// Sets the box's record to `stopped` with `ending`.
    async fn write_stopped_record(
        &self,
        ending: boxes::core::record::StopEnding,
    ) -> Result<(), std::io::Error> {
        let mut record = self.record.record().await?;
        record.set_state(boxes::core::record::RecordState::Stopped(ending));
        self.record.write(record).await
    }
}

#[cfg(test)]
mod quic443_cohort_tests {
    use super::{join_quic443_cohort, leave_quic443_cohort, quic443_placement_refused};
    use crate::net::classifier::{CohortQuic443, StandinMoves, quic443_blocked_leaf};
    use boxes::{BoxId, HostIpEnforcement, NetworkMode, Record};
    use sandbox::config::Verdict;

    /// A launched `host_ip` box's record: `quic443` is its declared stance.
    fn host_ip_record(quic443: Option<boxes::core::bep::Quic443>) -> Record {
        Record {
            id: BoxId::mint(),
            name: Some("box".to_string()),
            username: Some("alice".to_string()),
            project_path: paths::HostAbsPath::try_new("/home/alice/proj").unwrap(),
            network: NetworkMode::HostNet,
            policy: boxes::BoxPolicy {
                quic443,
                ..Default::default()
            },
            task_addresses: Vec::new(),
            box_addresses: None,
            hooks_enabled: true,
            status: boxes::BoxState::default(),
            reason: None,
            exit_code: None,
            signal: None,
            host_ip_enforcement: Some(HostIpEnforcement::PerBox),
            box_id: None,
            host_row_bound: false,
            bound_ports: std::collections::BTreeSet::new(),
            sealed_deliveries: Vec::new(),
            infrastructure_cas: Vec::new(),
            host_trusted_cas: Vec::new(),
            ends_with_run: false,
            box_type: None,
            parent: None,
            project_root: None,
            attrs: Default::default(),
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::Written,
            created_before_0_8: false,
        }
    }

    /// BEP-083 over the launch and stop paths: on a VM host, the own leaf
    /// of a host-address box that declares a credentialed upstream is in
    /// the lane set while it runs, and a member that declares none is never
    /// in it. While the cohort blocks UDP 443, the lane member stays in its
    /// own leaf, and its own leaf is in the blocked-leaves set. The
    /// lane-less member moves into the blocked leaf. On a native host the
    /// lane is not in effect, and the set stays empty.
    #[test]
    fn lane_less_cohort_member_stays_out_of_the_proxy_lane_set() {
        use boxes::core::bep::Quic443;

        let tree = tempfile::tempdir().unwrap();
        let root = tree.path();
        std::fs::create_dir_all(
            root.join(sandbox::classifier::BOXES_DIR)
                .join(sandbox::config::ALLOW_DIR),
        )
        .unwrap();
        std::fs::create_dir(quic443_blocked_leaf(root)).unwrap();
        let blocked_leaf = quic443_blocked_leaf(root);
        let cohort = std::sync::Mutex::new(CohortQuic443::default());
        let moves = StandinMoves::default();
        let launch = |record: &Record, host: paths::HostKind, pid: i32| {
            let leaf =
                sandbox::classifier::create_box_leaf(root, &record.id.to_string(), Verdict::Allow)
                    .unwrap();
            moves.spawn_in(pid, &leaf);
            join_quic443_cohort(
                record,
                record.host_ip_enforcement,
                host,
                root,
                &cohort,
                &moves,
            )
            .expect("the box is placed");
            leaf
        };
        let mut grant = host_ip_record(None);
        grant.policy.credentialed_upstream = Some(boxes::CredentialedUpstream::default());
        let grant_leaf = launch(&grant, paths::HostKind::Minvmd, 100);
        assert_eq!(
            *moves.lane.lock().unwrap(),
            [grant_leaf.clone()].into_iter().collect(),
            "the declaring member's own leaf is in the lane set"
        );

        let plain = host_ip_record(Some(Quic443::Block));
        let plain_leaf = launch(&plain, paths::HostKind::Minvmd, 200);
        assert_eq!(
            *moves.lane.lock().unwrap(),
            [grant_leaf.clone()].into_iter().collect(),
            "the member that declares no lane is never in the lane set"
        );
        assert_eq!(
            moves.where_is(100),
            grant_leaf,
            "the lane member stays in its own leaf while the cohort blocks"
        );
        assert_eq!(
            moves.where_is(200),
            blocked_leaf,
            "the lane-less member moves into the blocked leaf"
        );
        assert_eq!(
            *moves.listed.lock().unwrap(),
            [grant_leaf.clone(), plain_leaf].into_iter().collect(),
            "both own leaves are refused UDP 443"
        );
        {
            let cohort = cohort.lock().unwrap();
            assert_eq!(cohort.injection_leaf(&grant.id.to_string()), None);
            assert_eq!(
                cohort.injection_leaf(&plain.id.to_string()),
                Some(blocked_leaf.as_path())
            );
        }

        leave_quic443_cohort(&grant.id.to_string(), &cohort, &moves);
        assert!(
            moves.lane.lock().unwrap().is_empty(),
            "the stop takes the lane member's leaf out of the lane set"
        );
        leave_quic443_cohort(&plain.id.to_string(), &cohort, &moves);

        let mut native = host_ip_record(None);
        native.policy.credentialed_upstream = Some(boxes::CredentialedUpstream::default());
        launch(&native, paths::HostKind::Minimald, 300);
        assert!(
            moves.lane.lock().unwrap().is_empty(),
            "on a native host the lane is not in effect"
        );
    }

    /// BEP-018 over the launch and stop paths: a blocking launch puts the
    /// own leaf of every host-address member in the blocked-leaves set,
    /// and its stop takes them all out again.
    #[test]
    fn cohort_flip_puts_member_leaves_in_the_blocked_set_over_launch_and_stop() {
        use boxes::core::bep::Quic443;

        let tree = tempfile::tempdir().unwrap();
        let root = tree.path();
        std::fs::create_dir_all(
            root.join(sandbox::classifier::BOXES_DIR)
                .join(sandbox::config::ALLOW_DIR),
        )
        .unwrap();
        std::fs::create_dir(quic443_blocked_leaf(root)).unwrap();
        let cohort = std::sync::Mutex::new(CohortQuic443::default());
        let moves = StandinMoves::default();
        let launch = |record: &Record, pid: i32| {
            let leaf =
                sandbox::classifier::create_box_leaf(root, &record.id.to_string(), Verdict::Allow)
                    .unwrap();
            moves.spawn_in(pid, &leaf);
            join_quic443_cohort(
                record,
                record.host_ip_enforcement,
                paths::HostKind::Minimald,
                root,
                &cohort,
                &moves,
            )
            .expect("the box is placed");
            leaf
        };
        let plain = host_ip_record(None);
        let plain_leaf = launch(&plain, 100);
        assert!(moves.listed.lock().unwrap().is_empty());

        let strict = host_ip_record(Some(Quic443::Block));
        let strict_leaf = launch(&strict, 200);
        assert_eq!(
            *moves.listed.lock().unwrap(),
            [plain_leaf.clone(), strict_leaf].into_iter().collect(),
            "the flip lists both members' own leaves"
        );

        leave_quic443_cohort(&strict.id.to_string(), &cohort, &moves);
        assert!(
            moves.listed.lock().unwrap().is_empty(),
            "the stop of the last blocker lists nothing"
        );
        assert_eq!(moves.where_is(100), plain_leaf);
    }

    /// The set changes run the helper through `sudo -n`, and a refusal
    /// comes back as an error with what the helper said, so the cohort
    /// leaves the leaf unrecorded and the box keeps running.
    #[test]
    fn cohort_flip_puts_member_leaves_in_the_blocked_set_through_sudo_n() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = tempfile::tempdir().unwrap();
        let record = scratch.path().join("argv");
        let stub = |name: &str, body: &str| {
            let path = scratch.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let sudo = stub(
            "sudo",
            &format!("printf '%s\\n' \"$@\" >'{}'\nexit 0", record.display()),
        );
        let helper = std::path::Path::new(super::QUIC443_LEAF_HELPER);
        let leaf = std::path::Path::new("/sys/fs/cgroup/minimald.slice/boxes/allow/b1");
        super::run_quic443_leaf_helper(&sudo, helper, "add", leaf).expect("the helper ran");
        assert_eq!(
            std::fs::read_to_string(&record).unwrap(),
            format!("-n\n{}\nadd\n{}\n", helper.display(), leaf.display()),
            "sudo never prompts, and runs the one helper"
        );

        let refusing = stub(
            "sudo-refusing",
            "echo 'error: refused: not a box leaf' >&2\nexit 2",
        );
        let error = super::run_quic443_leaf_helper(&refusing, helper, "remove", leaf)
            .expect_err("a refusal is an error");
        assert!(
            error.to_string().contains("refused: not a box leaf"),
            "{error}"
        );

        let missing = scratch.path().join("no-sudo");
        assert!(super::run_quic443_leaf_helper(&missing, helper, "add", leaf).is_err());
    }

    /// BEP-018 over the launch and stop paths: a cohort with one blocked
    /// member has every member's processes in the blocked leaf the table
    /// rejects UDP 443 from, and when that member stops they go back to
    /// their own leaves, where UDP 443 leaves again.
    #[test]
    fn host_ip_cohort_join_block_leave_drives_the_rule() {
        use boxes::core::bep::Quic443;

        let tree = tempfile::tempdir().unwrap();
        let root = tree.path();
        for dir in [sandbox::config::DENY_DIR, sandbox::config::ALLOW_DIR] {
            std::fs::create_dir_all(root.join(sandbox::classifier::BOXES_DIR).join(dir)).unwrap();
        }
        let blocked_leaf = quic443_blocked_leaf(root);
        std::fs::create_dir(&blocked_leaf).unwrap();
        let cohort = std::sync::Mutex::new(CohortQuic443::default());
        let moves = StandinMoves::default();
        let launch = |record: &Record, pid: i32| {
            let leaf =
                sandbox::classifier::create_box_leaf(root, &record.id.to_string(), Verdict::Allow)
                    .unwrap();
            moves.spawn_in(pid, &leaf);
            join_quic443_cohort(
                record,
                record.host_ip_enforcement,
                paths::HostKind::Minimald,
                root,
                &cohort,
                &moves,
            )
            .expect("the box is placed");
            leaf
        };

        // An `auto` box with no grant resolves to allowed: nothing moves.
        let plain = host_ip_record(None);
        let plain_leaf = launch(&plain, 100);
        assert!(!cohort.lock().unwrap().blocked());
        assert_eq!(moves.where_is(100), plain_leaf);

        // A `block` box joins: the whole cohort moves into the blocked leaf.
        let strict = host_ip_record(Some(Quic443::Block));
        launch(&strict, 200);
        assert!(cohort.lock().unwrap().blocked());
        assert_eq!(moves.where_is(100), blocked_leaf);
        assert_eq!(moves.where_is(200), blocked_leaf);

        // A box that joins a blocked cohort moves at once, and a process
        // forked while blocked is born in the blocked leaf.
        let late = host_ip_record(Some(Quic443::Allow));
        let late_leaf = launch(&late, 300);
        assert_eq!(moves.where_is(300), blocked_leaf);
        moves.fork(100, 101);
        moves.fork(101, 102);
        assert_eq!(moves.where_is(102), blocked_leaf);

        // An own-address box shares no address and joins nothing.
        let mut own = host_ip_record(Some(Quic443::Block));
        own.network = NetworkMode::OwnIp;
        own.host_ip_enforcement = None;
        join_quic443_cohort(&own, None, paths::HostKind::Minimald, root, &cohort, &moves)
            .expect("nothing to place");
        assert_eq!(
            cohort.lock().unwrap().blocking_members().count(),
            1,
            "only the host-address box blocks"
        );

        // The blocking member stops: everyone else goes home, the forked
        // processes with their box.
        moves.kill(200);
        leave_quic443_cohort(&strict.id.to_string(), &cohort, &moves);
        assert!(!cohort.lock().unwrap().blocked());
        assert_eq!(moves.where_is(100), plain_leaf);
        assert_eq!(moves.where_is(101), plain_leaf);
        assert_eq!(moves.where_is(102), plain_leaf);
        assert_eq!(moves.where_is(300), late_leaf);

        // A box that never joined changes nothing when it stops.
        leave_quic443_cohort(&own.id.to_string(), &cohort, &moves);
        assert!(!cohort.lock().unwrap().blocked());
    }

    /// BEP-018, review finding 4370595764: a launch that cannot place the
    /// cohort under its block fails, and the box that asked for the block
    /// leaves the cohort again, so nobody stays half moved.
    #[test]
    fn host_ip_cohort_join_block_leave_drives_the_rule_or_fails_the_launch() {
        use boxes::core::bep::Quic443;

        let tree = tempfile::tempdir().unwrap();
        let root = tree.path();
        for dir in [sandbox::config::DENY_DIR, sandbox::config::ALLOW_DIR] {
            std::fs::create_dir_all(root.join(sandbox::classifier::BOXES_DIR).join(dir)).unwrap();
        }
        let cohort = std::sync::Mutex::new(CohortQuic443::default());
        let moves = StandinMoves::default();
        let plain = host_ip_record(None);
        let plain_leaf =
            sandbox::classifier::create_box_leaf(root, &plain.id.to_string(), Verdict::Allow)
                .unwrap();
        moves.spawn_in(100, &plain_leaf);
        join_quic443_cohort(
            &plain,
            plain.host_ip_enforcement,
            paths::HostKind::Minimald,
            root,
            &cohort,
            &moves,
        )
        .expect("nothing to place");

        // This host's tree has no blocked leaf: the blocked box fails.
        let strict = host_ip_record(Some(Quic443::Block));
        let strict_leaf =
            sandbox::classifier::create_box_leaf(root, &strict.id.to_string(), Verdict::Allow)
                .unwrap();
        moves.spawn_in(200, &strict_leaf);
        let error = join_quic443_cohort(
            &strict,
            strict.host_ip_enforcement,
            paths::HostKind::Minimald,
            root,
            &cohort,
            &moves,
        )
        .expect_err("no leaf to place the cohort in");
        assert!(
            !cohort.lock().unwrap().blocked(),
            "the block left with its box"
        );
        let refusal = quic443_placement_refused(&error).to_string();
        assert!(
            refusal.contains("QUIC (UDP to port 443) could not be blocked")
                && refusal.contains("quic443")
                && refusal.contains("boxes/quic443-blocked"),
            "the refusal says what failed and why: {refusal}"
        );

        // The leaf is there, but the other member's process cannot move.
        let blocked_leaf = quic443_blocked_leaf(root);
        std::fs::create_dir(&blocked_leaf).unwrap();
        moves.refused.lock().unwrap().insert(100);
        join_quic443_cohort(
            &strict,
            strict.host_ip_enforcement,
            paths::HostKind::Minimald,
            root,
            &cohort,
            &moves,
        )
        .expect_err("a member that cannot move fails the launch");
        let guard = cohort.lock().unwrap();
        assert!(!guard.blocked(), "the block left with its box");
        assert_eq!(guard.blocking_members().count(), 0);
        drop(guard);
        assert_eq!(moves.where_is(100), plain_leaf, "the member stays home");
    }

    /// BEP-018 over the exit path: the only blocked member's shell exits on
    /// its own, with no Stop and no destroy. Its host's loop ends, the box
    /// leaves the cohort, and the other member's processes go home, where
    /// UDP 443 leaves again. A loop of a launch that a later launch replaced
    /// changes nothing when it ends, and an abort of the watched handle
    /// still reaches the loop.
    #[tokio::test]
    async fn host_ip_cohort_shell_exit_leaves_and_lifts_the_block() {
        use super::{
            Quic443Exit, Quic443Launches, begin_quic443_launch, joins_quic443_cohort,
            watch_quic443_exit,
        };
        use boxes::core::bep::Quic443;

        let tree = tempfile::tempdir().unwrap();
        let root = tree.path();
        for dir in [sandbox::config::DENY_DIR, sandbox::config::ALLOW_DIR] {
            std::fs::create_dir_all(root.join(sandbox::classifier::BOXES_DIR).join(dir)).unwrap();
        }
        let blocked_leaf = quic443_blocked_leaf(root);
        std::fs::create_dir(&blocked_leaf).unwrap();
        let cohort: &'static std::sync::Mutex<CohortQuic443> =
            Box::leak(Box::new(std::sync::Mutex::new(CohortQuic443::default())));
        let launches: &'static std::sync::Mutex<Quic443Launches> =
            Box::leak(Box::new(std::sync::Mutex::new(Quic443Launches::default())));
        let moves: &'static StandinMoves = Box::leak(Box::new(StandinMoves::default()));

        // A launch as `launch_host` makes it: a number, the join, and the
        // loop handed back behind its watcher. The loop ends when its
        // shell exits, which the sender stands in for.
        let launch = |record: &Record, pid: i32| {
            assert!(joins_quic443_cohort(record, record.host_ip_enforcement));
            let box_id = record.id.to_string();
            let leaf = sandbox::classifier::box_leaf(root, &box_id, Verdict::Allow);
            if !leaf.is_dir() {
                sandbox::classifier::create_box_leaf(root, &box_id, Verdict::Allow).unwrap();
            }
            moves.spawn_in(pid, &leaf);
            let number = begin_quic443_launch(&box_id, launches);
            join_quic443_cohort(
                record,
                record.host_ip_enforcement,
                paths::HostKind::Minimald,
                root,
                cohort,
                moves,
            )
            .expect("the box is placed");
            let (exit, exited) = tokio::sync::oneshot::channel::<i32>();
            // A negative code stands in for a loop that panics.
            let task = crate::traced::spawn(async move {
                let code = exited.await.unwrap_or(137);
                assert!(code >= 0, "the host loop panics");
                Ok(crate::box_runtime::HostExit {
                    code,
                    reason: None,
                    requested: false,
                })
            });
            let watched = watch_quic443_exit(
                task,
                Quic443Exit {
                    box_id,
                    launch: number,
                    launches,
                    cohort,
                    moves,
                },
            );
            (leaf, exit, watched)
        };

        let plain = host_ip_record(None);
        let (plain_leaf, _plain_exit, plain_task) = launch(&plain, 100);
        let strict = host_ip_record(Some(Quic443::Block));
        let (_, strict_exit, strict_task) = launch(&strict, 200);
        assert!(cohort.lock().unwrap().blocked());
        assert_eq!(moves.where_is(100), blocked_leaf);

        // The blocked member's shell exits on its own: its loop ends with
        // the shell's code, and the block lifts with no Stop.
        moves.kill(200);
        strict_exit.send(0).unwrap();
        assert_eq!(strict_task.await.unwrap().unwrap().code, 0);
        assert!(!cohort.lock().unwrap().blocked(), "the block lifted");
        assert_eq!(cohort.lock().unwrap().blocking_members().count(), 0);
        assert_eq!(moves.where_is(100), plain_leaf, "UDP 443 leaves again");

        // A relaunch of the blocked box replaces a loop that ends late: the
        // late end leaves the relaunch's block in place.
        let (_, stale_exit, stale_task) = launch(&strict, 300);
        moves.kill(300);
        let (_, mut relaunch_exit, relaunch_task) = launch(&strict, 400);
        assert_eq!(moves.where_is(100), blocked_leaf);
        stale_exit.send(0).unwrap();
        stale_task.await.unwrap().unwrap();
        assert!(
            cohort.lock().unwrap().blocked(),
            "the relaunch still blocks"
        );
        assert_eq!(moves.where_is(100), blocked_leaf);

        // An abort of the watched handle reaches the loop, as a stop's
        // abort did before the watcher, and leaves the cohort to the stop.
        relaunch_task.abort();
        assert!(relaunch_task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(std::time::Duration::from_secs(5), relaunch_exit.closed())
            .await
            .expect("the loop under the watcher is aborted too");
        assert!(cohort.lock().unwrap().blocked(), "the stop's to lift");

        // A loop that panics still ends the launch: the box leaves before
        // the panic reaches the watched handle, and the block lifts.
        let (_, panic_exit, panic_task) = launch(&strict, 500);
        assert_eq!(moves.where_is(100), blocked_leaf);
        moves.kill(500);
        panic_exit.send(-1).unwrap();
        assert!(panic_task.await.unwrap_err().is_panic());
        assert!(!cohort.lock().unwrap().blocked(), "the block lifted");
        assert_eq!(moves.where_is(100), plain_leaf, "UDP 443 leaves again");
        plain_task.abort();
    }

    /// BEP-018 and BEP-083 on the root daemon's path: `run_leaf_set_nft`
    /// hands `nft` the element for the leaf's path below the mount, in the
    /// lane set for a lane verb and in the blocked-leaves set for `add` and
    /// `remove`. It refuses a leaf that is not below the mount, a verb the
    /// helper does not know, and an add of a leaf that is not a directory,
    /// without running `nft`.
    #[test]
    fn root_leaf_set_change_runs_nft_on_the_named_set() {
        use crate::net::classifier::{nft_calls, recording_nft};
        let stub = tempfile::tempdir().unwrap();
        let nft = recording_nft(stub.path(), &[]);
        let mount = tempfile::tempdir().unwrap();
        let id = BoxId::mint().to_string();
        let root = mount.path().join("minimald.slice");
        let leaf = sandbox::classifier::box_leaf(&root, &id, Verdict::Allow);
        std::fs::create_dir_all(&leaf).unwrap();
        let element = format!("{{ \"minimald.slice/boxes/allow/{id}\" }}");
        let argv = |verb: &str, set: &str| -> Vec<String> {
            [verb, "element", "inet", "minimal_class", set, &element]
                .iter()
                .map(|arg| arg.to_string())
                .collect()
        };

        super::run_leaf_set_nft(&nft, mount.path(), "lane-add", &leaf).expect("lane-add runs nft");
        super::run_leaf_set_nft(&nft, mount.path(), "lane-remove", &leaf)
            .expect("lane-remove runs nft");
        super::run_leaf_set_nft(&nft, mount.path(), "add", &leaf).expect("add runs nft");
        super::run_leaf_set_nft(&nft, mount.path(), "remove", &leaf).expect("remove runs nft");
        let calls: Vec<Vec<String>> = nft_calls(stub.path())
            .into_iter()
            .map(|(argv, _)| argv)
            .collect();
        assert_eq!(
            calls,
            vec![
                argv("add", "bep_lane_leaves"),
                argv("delete", "bep_lane_leaves"),
                argv("add", "quic443_blocked_leaves"),
                argv("delete", "quic443_blocked_leaves"),
            ]
        );

        let elsewhere = tempfile::tempdir().unwrap();
        let outside = sandbox::classifier::box_leaf(elsewhere.path(), &id, Verdict::Allow);
        let refused = super::run_leaf_set_nft(&nft, mount.path(), "lane-add", &outside)
            .expect_err("a leaf outside the mount is refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            nft_calls(stub.path()).len(),
            4,
            "no nft call for the refusal"
        );

        let unknown = super::run_leaf_set_nft(&nft, mount.path(), "lane-flush", &leaf)
            .expect_err("an unknown verb is refused");
        assert_eq!(unknown.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            nft_calls(stub.path()).len(),
            4,
            "no nft call for the unknown verb"
        );

        let missing = sandbox::classifier::box_leaf(&root, "no-such-box", Verdict::Allow);
        for verb in ["add", "lane-add"] {
            let refused = super::run_leaf_set_nft(&nft, mount.path(), verb, &missing)
                .expect_err("an add of a leaf that is not a directory is refused");
            assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        }
        assert_eq!(
            nft_calls(stub.path()).len(),
            4,
            "no nft call for an add of a missing leaf"
        );
    }
}

/// Test-only: fails the launch of a restart of a box (BOX-176), once,
/// before it starts anything, so a test can see what a failed start leaves.
/// Keyed by box id, so tests running beside each other keep their own.
#[cfg(test)]
pub(crate) mod restart_launch_seam {
    use std::collections::HashSet;
    use std::sync::Mutex;

    use boxes::SessionId;

    static SEEDED: Mutex<Option<HashSet<SessionId>>> = Mutex::new(None);

    /// Makes the next restart launch of `id` fail.
    pub(crate) fn fail_next(id: SessionId) {
        SEEDED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashSet::new)
            .insert(id);
    }

    /// Whether this restart launch of `id` fails. Takes the seed.
    pub(super) fn fails(id: &SessionId) -> bool {
        SEEDED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .is_some_and(|seeded| seeded.remove(id))
    }
}

/// Records each box whose ended run [`BoxActor::revoke_ended_run`] reported.
#[cfg(test)]
pub(crate) mod run_end_revoke_seam {
    use std::sync::Mutex;

    use boxes::SessionId;

    static REVOKED: Mutex<Vec<SessionId>> = Mutex::new(Vec::new());

    pub(super) fn observe(id: SessionId) {
        REVOKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(id);
    }

    /// Whether the run of `id` was reported as ended.
    pub(crate) fn revoked(id: SessionId) -> bool {
        REVOKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&id)
    }
}
