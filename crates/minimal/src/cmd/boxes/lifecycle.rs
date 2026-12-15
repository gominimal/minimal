//! `min session destroy`, `stop` and `rename`: the box lifecycle helpers.
//! `min box stop` (BOX-013, BCLI-059), `min box rm` (BOX-019, BCLI-060,
//! BCLI-004), `min box rename` (BOX-010, BCLI-058) and `min box prune`
//! (BOX-021, BCLI-061, BCLI-005) live here too.

use super::*;

/// What the daemon's at-risk report means for the destroy gate.
///
/// The three-way split is deliberate: proven-clean destroys without a word,
/// proven-dirty gates with the listing, and unknowable gates without one —
/// an unreadable tree (an RPC failure, a failed read) cannot prove dirt, but
/// it cannot prove cleanliness either, so the gate stays conservative.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AtRiskState {
    /// Proven clean: everything committed and pushed, or nothing changed
    /// since activation. Destroy proceeds without a prompt.
    Clean,
    /// At-risk work, with the rendered listing lines to print above the
    /// confirm. `files_at_risk` is false when the only work at risk is
    /// commits that no remote has, so the refusal names commits, not files.
    Dirty {
        lines: Vec<String>,
        files_at_risk: bool,
    },
    /// The state could not be determined: gate, but without a listing.
    Unknowable,
    /// The daemon tried to check the files and said what failed: gate, and
    /// name the failure.
    Unreadable(CheckFailure),
}

/// What failed when the daemon could not check a box's files: the path it
/// could not check, and the failure in plain words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckFailure {
    pub(crate) path: String,
    pub(crate) error: String,
}

impl CheckFailure {
    /// The sentence that names the path and the failure. A control
    /// character in either is printed escaped, so a directory name cannot
    /// move the cursor or clear the warning it is printed in.
    pub(crate) fn sentence(&self) -> String {
        format!(
            "Checking {} failed: {}.",
            escape_controls(&self.path),
            escape_controls(self.error.trim_end_matches('.'))
        )
    }
}

/// `text` with each control character written as its escape (`\u{1b}`,
/// `\n`), and every other character as it is.
fn escape_controls(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let escaped: Vec<char> = if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            escaped
        })
        .collect()
}

/// Classifies the daemon's [`minimald_rpc::SessionDeltaResponse`] (or its
/// absence, on RPC failure/timeout) into the destroy gate's three-way
/// state, rendering the listing lines for the dirty arm.
pub(crate) fn assess_at_risk(resp: Option<minimald_rpc::SessionDeltaResponse>) -> AtRiskState {
    use minimald_rpc::SessionDeltaResponse as R;
    /// Cap on listing rows, matching the shell-exit prompt's.
    const ROWS_SHOWN: usize = 10;
    fn push_capped(rows: &[String], out: &mut Vec<String>) {
        // A row names a file in the box, so its control characters are
        // escaped before any surface prints it.
        for row in rows.iter().take(ROWS_SHOWN) {
            out.push(format!("  {}", escape_controls(row)));
        }
        if rows.len() > ROWS_SHOWN {
            out.push(format!("  ... and {} more", rows.len() - ROWS_SHOWN));
        }
    }
    /// The commits line, then one row per subject the daemon named, and
    /// how many more it counted. A subject is the box's text, so its
    /// control characters are escaped too.
    fn push_commits(count: u64, subjects: &[String], out: &mut Vec<String>) {
        let s = if count == 1 { "" } else { "s" };
        if subjects.is_empty() {
            out.push(format!("{count} commit{s} not pushed to any remote"));
            return;
        }
        out.push(format!("{count} commit{s} not pushed to any remote:"));
        let shown = subjects.iter().take(ROWS_SHOWN);
        let named = shown.len() as u64;
        for subject in shown {
            out.push(format!("  {}", escape_controls(subject)));
        }
        if count > named {
            out.push(format!("  ... and {} more", count - named));
        }
    }
    fn push_changed(rows: &[String], out: &mut Vec<String>) {
        let n = rows.len();
        // Honest wording for the non-VCS fallback: the activation
        // baseline cannot tell committed work from unsaved work.
        let (noun, verb) = if n == 1 {
            ("file", "differs")
        } else {
            ("files", "differ")
        };
        out.push(format!(
            "{n} {noun} {verb} from activation (may include committed work):"
        ));
        push_capped(rows, out);
    }
    match resp {
        None | Some(R::Unavailable) => AtRiskState::Unknowable,
        Some(R::Unchecked { path, error }) => AtRiskState::Unreadable(CheckFailure { path, error }),
        Some(answer) if answer.nothing_at_risk() => AtRiskState::Clean,
        Some(R::Vcs {
            uncommitted,
            unpushed_commits,
            commits,
        }) => {
            let mut lines = Vec::new();
            if !uncommitted.is_empty() {
                let n = uncommitted.len();
                let s = if n == 1 { "" } else { "s" };
                lines.push(format!("{n} file{s} with uncommitted changes:"));
                push_capped(&uncommitted, &mut lines);
            }
            if unpushed_commits > 0 {
                push_commits(unpushed_commits, &commits, &mut lines);
            }
            AtRiskState::Dirty {
                lines,
                files_at_risk: !uncommitted.is_empty(),
            }
        }
        Some(R::ChangedSinceActivation { rows }) => {
            let mut lines = Vec::new();
            push_changed(&rows, &mut lines);
            AtRiskState::Dirty {
                lines,
                files_at_risk: true,
            }
        }
        // A box that holds commits made in it that no remote has (#4179):
        // never clean, even when its files match its start.
        Some(R::ChangedWithCommits {
            rows,
            unpushed_commits,
            commits,
        }) => {
            let mut lines = Vec::new();
            if !rows.is_empty() {
                push_changed(&rows, &mut lines);
            }
            push_commits(unpushed_commits.max(1), &commits, &mut lines);
            AtRiskState::Dirty {
                lines,
                files_at_risk: !rows.is_empty(),
            }
        }
    }
}

/// How a single-session destroy proceeds past its confirmation gate.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DestroyGate {
    /// Destroy without prompting: `--force`, or the session is proven
    /// clean.
    Proceed,
    /// Prompt interactively (default No) before destroying.
    Confirm,
}

/// Decides whether a single-session destroy proceeds promptless, may
/// prompt, or must refuse — one match over (force, at-risk state,
/// interactivity).
pub(crate) fn destroy_gate(
    force: bool,
    at_risk: &AtRiskState,
    no_input: bool,
    stdin_is_terminal: bool,
) -> Result<DestroyGate, anyhow::Error> {
    let interactive = !no_input && stdin_is_terminal;
    match (force, at_risk, interactive) {
        // --force bypasses the gate; a proven-clean session has nothing to
        // lose, so no friction either — including headless.
        (true, _, _) | (false, AtRiskState::Clean, _) => Ok(DestroyGate::Proceed),
        // At-risk (or unknowable) work with a human present: ask.
        (false, _, true) => Ok(DestroyGate::Confirm),
        // The `--all` headless precedent: EOF must never read as consent.
        (false, _, false) => {
            bail!("refusing to destroy the session without confirmation; pass --force")
        }
    }
}

/// Best-effort fetch of the session's at-risk report for the destroy
/// confirm. Any failure — RPC error, timeout, a daemon predating the RPC —
/// reads as `None` (unknowable), and the confirm renders without a listing.
pub(crate) async fn box_delta(
    client: &mut client::Client,
    id: boxes::SessionId,
) -> Option<minimald_rpc::SessionDeltaResponse> {
    /// Client-side ceiling on the fetch. The daemon bounds each of its
    /// computations at 5 s; this sits just above so a slow-but-healthy
    /// answer still lands while a wedged daemon cannot stall the confirm.
    const BOX_DELTA_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6);
    use minimald_rpc::{SessionDelta, SessionDeltaRequest};
    tokio::time::timeout(
        BOX_DELTA_TIMEOUT,
        client.oneshot_rpc::<SessionDelta>(SessionDeltaRequest { id }),
    )
    .await
    .ok()?
    .ok()
}

/// Stop the VM whose state directory is `host_dir` from this machine, as
/// `minvmd stop` does, then wait until minvmd releases the VM's alive lock.
/// `retry` is the command a VM that is still booting is told to run again.
/// `min host stop --force` uses it.
pub(crate) async fn stop_vm_from_host_at(
    host_dir: PathBuf,
    quiesce_guest: bool,
    retry: String,
) -> Result<minvmd::cmd::stop::HostStop, anyhow::Error> {
    // The stop sleep-polls the VMM's exit and the wait polls the alive lock,
    // so both go on the blocking pool rather than stalling an async worker
    // (rust-coding-standards: no blocking in an async context).
    tokio::task::spawn_blocking(move || {
        let state_dir = minvmd::state::StateDir::new(host_dir.clone())
            .context("opening the VM's state dir for a host-side stop")?;
        let state = state_dir
            .effective_state()
            .context("reading the VM's state for a host-side stop")?;
        // Checked first: the VM going down on its own (or a dead supervisor's
        // stale state being repaired by the read above) since the caller's
        // liveness probe is the goal state, not a boot to wait out.
        if !state.lifecycle.is_active() {
            return Ok(minvmd::cmd::stop::HostStop::NothingSignalled);
        }
        if state.lifecycle == minvmd::lifecycle::Lifecycle::Starting || state.vmm_pid.is_none() {
            anyhow::bail!("the VM is still booting; retry `{retry}` once it is up");
        }
        let outcome = minvmd::cmd::stop::stop_at(host_dir, quiesce_guest)
            .context("stopping the VM from the host")?;
        wait_for_alive_lock_released(&state_dir, HOST_STOP_RELEASE_WAIT)?;
        Ok(outcome)
    })
    .await
    .context("the host-side stop of the VM panicked")?
}

/// What `min host stop --force` says after killing a VM whose guest did not
/// acknowledge Shutdown. The same caveat as [`UNACKNOWLEDGED_STOP_CAVEAT`],
/// for a command that names boxes, not sessions.
const HOST_UNACKNOWLEDGED_STOP_CAVEAT: &str = "The VM did not respond to shutdown, so it was killed from this machine. \
     Running boxes were killed without their stop steps, and recently written files \
     may be empty or cut short. The VM disk's filesystem itself stays consistent.";

/// How long a host-side stop waits for minvmd to release the VM's alive lock
/// once the VMM has been signalled: the supervisor has to reap the VMM child
/// and exit. The same ceiling an acknowledged shutdown is given to reach
/// `Stopped`.
const HOST_STOP_RELEASE_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

/// Wait until no minvmd (supervisor or VMM child) holds `state_dir`'s alive
/// lock, so the next `min start` can take it.
pub(crate) fn wait_for_alive_lock_released(
    state_dir: &minvmd::state::StateDir,
    timeout: std::time::Duration,
) -> Result<(), anyhow::Error> {
    let deadline = std::time::Instant::now() + timeout;
    while state_dir
        .daemon_alive()
        .context("probing the VM's alive lock after a host-side stop")?
    {
        if std::time::Instant::now() >= deadline {
            bail!(
                "the VM host daemon (minvmd) is still running {timeout:?} after the stop; \
                 the VM cannot be started again until that process exits"
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Ok(())
}

/// The line `min task run` prints when its task returns (T43). The task
/// box ended with its task and keeps its record, so the line names the box
/// and the command that removes it.
pub(crate) fn kept_box_line(name: &str) -> String {
    format!("Kept box {name}. Remove it with min box rm {name}.")
}

/// Stop the daemon of the host named `host`, over `client`, for
/// `min host stop` (BCLI-049). `vm_dir` is the VM's state directory when
/// the host is a VM host, and `None` for a native daemon.
///
/// Without `force`, the daemon gets the clean `Shutdown` that `min stop`
/// sends, with the same drain budget on a VM. The call then waits until
/// the VM is down. With `force`, the `Shutdown` skips the busy-box check and
/// the drain budget. A VM is then stopped from this machine without a wait
/// for its own shutdown. A guest that acknowledged has already drained its
/// boxes and quiesced its volume, so it is not asked again.
pub(crate) async fn shut_down_host_daemon(
    mut client: client::Client,
    host: &str,
    vm_dir: Option<PathBuf>,
    force: bool,
) -> Result<(), anyhow::Error> {
    use minimald_rpc::{Shutdown, ShutdownRequest, ShutdownResponse};
    let force_command = format!("min host stop {host} --force");
    let drain_budget = if vm_dir.is_some() && !force {
        minvmd::cmd::stop::GUEST_SHUTDOWN_TIMEOUT.saturating_sub(client::RPC_TIMEOUT)
    } else {
        std::time::Duration::ZERO
    };
    let resp = client
        .oneshot_rpc_with_hook_budget::<Shutdown>(ShutdownRequest { force }, drain_budget)
        .await
        .context("Shutdown RPC failed");
    // The daemon holds its shutdown open for a drain grace while a client is
    // still attached, and this is that client.
    drop(client);
    tracing::debug!(host, force, answer = ?resp.as_ref().ok(), "host daemon Shutdown answered");
    let busy = || {
        anyhow::anyhow!(
            "the daemon on {host} did not stop, because a box on it is still busy. \
             Run `{force_command}` to stop it anyway."
        )
    };
    let Some(vm_dir) = vm_dir else {
        return match resp? {
            ShutdownResponse::ShuttingDown => Ok(()),
            ShutdownResponse::SessionsLive => Err(busy()),
        };
    };
    if force {
        let acknowledged = matches!(resp, Ok(ShutdownResponse::ShuttingDown));
        if let Err(e) = &resp {
            tracing::debug!(
                host,
                "forced Shutdown failed, stopping the VM from this machine: {e:#}"
            );
        }
        let outcome = stop_vm_from_host_at(vm_dir, false, force_command).await?;
        if !acknowledged && outcome == minvmd::cmd::stop::HostStop::GuestUnacknowledged {
            eprintln!("{HOST_UNACKNOWLEDGED_STOP_CAVEAT}");
        }
        return Ok(());
    }
    // Stopped is written by the VM host daemon under its lifecycle lock,
    // before it exits. Waiting for the process to go too means a
    // `minvmd status` right after this stop finds the lock free.
    let stopped = || async {
        let dir = vm_dir.clone();
        tokio::task::spawn_blocking(move || {
            wait_for_vm_stopped_at(&dir, HOST_STOP_RELEASE_WAIT)
                && minvmd::state::StateDir::new(dir).is_ok_and(|state_dir| {
                    wait_for_alive_lock_released(&state_dir, HOST_STOP_RELEASE_WAIT).is_ok()
                })
        })
        .await
        .unwrap_or(false)
    };
    match resp {
        Ok(ShutdownResponse::ShuttingDown) => {
            if stopped().await {
                Ok(())
            } else {
                bail!(
                    "the VM of {host} is still shutting down after {}s. \
                     Run `{force_command}` to stop it from this machine.",
                    HOST_STOP_RELEASE_WAIT.as_secs()
                )
            }
        }
        Ok(ShutdownResponse::SessionsLive) => Err(busy()),
        // On a VM the daemon is the guest's pid-1, so a shutdown that worked
        // can take the reply down with it. A VM that is down is the goal.
        // Only a lost reply earns the wait. An error the daemon reported is
        // an answer, and its VM stays up.
        Err(rpc_err) if rpc_unanswered(&rpc_err) && stopped().await => {
            tracing::debug!(
                host,
                "the Shutdown reply was lost, but the VM stopped: {rpc_err:#}"
            );
            Ok(())
        }
        Err(rpc_err) => Err(rpc_err.context(format!(
            "the daemon on {host} did not stop. \
             Run `{force_command}` to stop its VM from this machine."
        ))),
    }
}

/// Whether the VM whose state directory is `dir` is down within `timeout`.
/// A state that cannot be read is no proof that it stopped.
fn wait_for_vm_stopped_at(dir: &std::path::Path, timeout: std::time::Duration) -> bool {
    let Ok(state_dir) = minvmd::state::StateDir::new(dir.to_path_buf()) else {
        return false;
    };
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match state_dir.effective_state() {
            Ok(state) if !state.lifecycle.is_active() => return true,
            Ok(_) => {}
            Err(e) => {
                tracing::debug!(dir = %dir.display(), "VM state not read: {e:#}");
                return false;
            }
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// The refusal of `min box rm` without `--force` (BCLI-004, BOX-019): for
/// a running box, and off a terminal for a box whose files changed or could
/// not be checked. `target` is the box as the user named it. The type keeps
/// its name because `main` maps it to exit 2 by that name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxRunningRefusal {
    pub(crate) target: String,
    cause: RmRefusalCause,
    /// The removal the person typed, `box rm` unless a typed verb such as
    /// `session rm` set it, which the text names (gominimal/minimal#4258).
    verb: &'static str,
}

/// The daemon's refusal of `min box stop` for a box whose create is still in
/// flight (#4279). `main` ends the command with [`Self::EXIT_CODE`]: the
/// box's state does not admit a stop. The text is the daemon's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxBeingCreatedRefusal {
    message: String,
}

impl BoxBeingCreatedRefusal {
    /// The exit code `min box stop` ends with on this refusal.
    pub const EXIT_CODE: u8 = 2;

    /// The refusal carrying the daemon's `message`.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for BoxBeingCreatedRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BoxBeingCreatedRefusal {}

/// Why `min box rm` without `--force` refused the box.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RmRefusalCause {
    /// The box is running.
    Running,
    /// The box has work that removing it deletes, and no person was there
    /// to confirm. Holds the at-risk lines the prompt would have shown, and
    /// whether any of them is a file rather than only unpushed commits.
    WorkAtRisk {
        lines: Vec<String>,
        files_at_risk: bool,
    },
    /// The box's files could not be checked, and no person was there to
    /// confirm. Holds what failed, when the daemon said.
    Unchecked(Option<CheckFailure>),
}

impl BoxRunningRefusal {
    /// The exit code `min box rm` ends with on this refusal.
    pub const EXIT_CODE: u8 = 2;

    /// The refusal for the running box the user named `target`.
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            cause: RmRefusalCause::Running,
            verb: "box rm",
        }
    }

    /// The refusal as the typed removal `verb`, such as `session rm`,
    /// names its command.
    #[must_use]
    pub(crate) fn typed(self, verb: &'static str) -> Self {
        Self { verb, ..self }
    }

    /// The headless refusal for the box `target`, which has the work at
    /// risk that `lines` lists. `files_at_risk` is false when that work is
    /// only commits that no remote has.
    pub(crate) fn work_at_risk(
        target: impl Into<String>,
        lines: Vec<String>,
        files_at_risk: bool,
    ) -> Self {
        Self {
            target: target.into(),
            cause: RmRefusalCause::WorkAtRisk {
                lines,
                files_at_risk,
            },
            verb: "box rm",
        }
    }

    /// The headless refusal for the box `target`, whose files could not be
    /// checked for changes. `failure` is what failed, when the daemon said.
    pub(crate) fn unchecked(target: impl Into<String>, failure: Option<CheckFailure>) -> Self {
        Self {
            target: target.into(),
            cause: RmRefusalCause::Unchecked(failure),
            verb: "box rm",
        }
    }
}

impl std::fmt::Display for BoxRunningRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let target = &self.target;
        let verb = self.verb;
        match &self.cause {
            RmRefusalCause::Running => write!(
                f,
                "{target} is running. Stop it with min box stop {target}, \
                 or remove it now with min {verb} {target} --force."
            ),
            RmRefusalCause::WorkAtRisk {
                lines,
                files_at_risk,
            } => {
                // Only unpushed commits: no file has changed, so the
                // headline names the commits.
                let what = if *files_at_risk {
                    "changed files"
                } else {
                    "commits not pushed to any remote"
                };
                writeln!(
                    f,
                    "{target} has {what}, so it was not removed. Removing it deletes them."
                )?;
                for line in lines {
                    writeln!(f, "{line}")?;
                }
                write!(f, "Run min {verb} {target} --force to remove it anyway.")
            }
            RmRefusalCause::Unchecked(failure) => {
                write!(
                    f,
                    "The files of {target} could not be checked for changes, \
                     so it was not removed. "
                )?;
                if let Some(failure) = failure {
                    write!(f, "{} ", failure.sentence())?;
                }
                write!(f, "Run min {verb} {target} --force to remove it anyway.")
            }
        }
    }
}

impl std::error::Error for BoxRunningRefusal {}

/// The daemon's text when a reap that is not forced finds the box running
/// (`box_manager`'s reap gate). The client checks the state from the
/// listing first, so this answer arrives only when the box started in
/// between.
const DAEMON_RUNNING_REAP: &str = "is running, so it was not removed.";

/// Whether a `ReapBox` error is the daemon's answer that the box is running,
/// which `min box rm` without `--force` maps to [`BoxRunningRefusal`].
fn reap_error_is_running(force: bool, error: &str) -> bool {
    !force && error.contains(DAEMON_RUNNING_REAP)
}

/// The `StopBox` request for `min box stop`: the graceful stop of BOX-013,
/// or its forced stop under `--force`.
pub(crate) fn box_stop_request(id: boxes::SessionId, force: bool) -> minimald_rpc::StopBoxRequest {
    minimald_rpc::StopBoxRequest { id, force }
}

/// The `ReapBox` request for `min box rm`: the reap of BOX-019, or its
/// forced reap under `--force`.
pub(crate) fn box_rm_request(id: boxes::SessionId, force: bool) -> minimald_rpc::ReapBoxRequest {
    minimald_rpc::ReapBoxRequest { id, force }
}

/// The error for a daemon answer to a verb on the box `target` names. A
/// box removed after its address resolved is the not-found refusal.
pub(crate) fn box_rpc_error(target: &str, error: String) -> anyhow::Error {
    if error.contains(minimald_rpc::STILL_BEING_CREATED_STOP_MARK) {
        BoxBeingCreatedRefusal::new(error).into()
    } else if error.starts_with(minimald_rpc::UNKNOWN_SESSION_ID_LEAD) {
        BoxAddressRefusal::NotFound {
            address: target.to_owned(),
        }
        .into()
    } else {
        anyhow::anyhow!("{error}")
    }
}

/// Whether `e`, the error of a oneshot RPC, means the daemon did not
/// answer: the call timed out, the connection was lost before a reply, or
/// the daemon does not serve the RPC ([`rpc_not_served`]). A refusal or a
/// failure the daemon reported is an answer, and so is a reply that did
/// not decode, unless the reply was empty.
pub(crate) fn rpc_unanswered(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        if cause.downcast_ref::<russh::Error>().is_some()
            || cause.downcast_ref::<client::RpcNotServed>().is_some()
        {
            return true;
        }
        let text = cause.to_string();
        // The client's deadline, and a channel that closed without a byte.
        text.contains(" RPC timed out after ") || text.ends_with("(daemon replied: )")
    })
}

/// Whether `e`, the error of a oneshot RPC, means the daemon does not serve
/// that RPC, as a daemon of an older release does not serve one added after
/// it: it refused the RPC's subsystem request, or closed the channel without
/// a byte. A daemon that answers nothing at all, before a deadline, is not
/// this case.
pub(crate) fn rpc_not_served(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause.downcast_ref::<client::RpcNotServed>().is_some()
            || cause.to_string().ends_with("(daemon replied: )")
    })
}

/// `min box stop <box> [--force] [--exec <id>]`, and the same under a type
/// noun: stops the box and keeps its record, or stops one exec and leaves
/// the box running (BCLI-055). `<box>` is a box address, looked up on every
/// local host among the boxes `filter` admits. `verb` is the command as
/// the person typed it, for the log.
pub async fn cmd_box_stop(
    global: &GlobalArgs,
    args: BoxStopArgs,
    filter: TypeFilter,
    verb: &'static str,
) -> Result<(), anyhow::Error> {
    ensure_daemon(global)?;
    let hosts = crate::cmd::list::local_hosts(global)?;
    let mut out = std::io::stdout().lock();
    let stopped = stop_box_on_hosts(hosts, &mut out, &args, filter, verb).await?;
    // A stopped box is not live, so the VM host daemon retires its
    // `host_ip` egress rules. The row and the name hold stay until the box
    // is removed. An attach admits the rules again. Best-effort: a box of
    // another mode has no rules, and no VM host daemon means nothing to do.
    // The retire goes to the VM that keeps the box, which need not be the
    // selected one. A stop of one exec leaves the box running.
    if let Some(stopped) = stopped {
        let control_sock = box_host_control_sock(&stopped.host);
        retire_stopped_box_with_vm_host(control_sock, stopped.box_id).await;
    }
    Ok(())
}

/// The stop over the local `hosts`. With `--exec`, stops that one command
/// and returns `None`. Else resolves the address among the boxes `filter`
/// admits, stops that box on the host that keeps it, and returns it.
pub(crate) async fn stop_box_on_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    out: &mut impl std::io::Write,
    args: &BoxStopArgs,
    filter: TypeFilter,
    verb: &'static str,
) -> Result<Option<ResolvedBox>, anyhow::Error> {
    let target = args.target.as_str();
    if let Some(exec) = args.exec.as_deref() {
        box_stop_exec_on_hosts(hosts, out, target, exec, filter, verb).await?;
        return Ok(None);
    }
    let resolved = resolve_box_over(hosts, target, filter, verb).await?;
    let mut client = gated_box_host_client(&resolved.host).await?;
    stop_named_box(&mut client, out, resolved.box_id, target, args.force).await?;
    Ok(Some(resolved))
}

/// [`stop_listed_box`] for a box the person named: a box that is already
/// stopped is not stopped again, and its line says so (#4006). The host's
/// stop answers an earlier stop as its own, so the state is read first. A
/// read that fails leaves the stop to decide.
pub(crate) async fn stop_named_box(
    client: &mut client::Client,
    out: &mut impl std::io::Write,
    id: boxes::SessionId,
    target: &str,
    force: bool,
) -> Result<bool, anyhow::Error> {
    use minimald_rpc::{Errorable, ShowBox, ShowBoxRequest};
    if let Ok(Errorable::Ok(shown)) = client.oneshot_rpc::<ShowBox>(ShowBoxRequest { id }).await
        && shown.record.state == "stopped"
    {
        crate::output::record_box_id(&id.to_string());
        tracing::info!(r#box = target, "the box was already stopped");
        writeln!(out, "{target} was already stopped.")?;
        return Ok(false);
    }
    stop_listed_box(client, out, id, target, force).await
}

/// The control socket of the VM host daemon that serves `host`, for the
/// cleanup after a stop or a removal. A native host has none.
pub(crate) fn box_host_control_sock(
    host: &crate::cmd::list::LocalHost,
) -> Option<std::path::PathBuf> {
    if host.provider == crate::cmd::list::LOCAL_MINVMD_PROVIDER {
        control_sock_beside(&host.sock)
    } else {
        None
    }
}

/// Stops the box `id`, which the address `target` resolved to, as BOX-013
/// defines, forced under `force`. Writes one line to `out`. Returns true
/// when this stop stopped the box, and false when the box had already
/// exited.
pub(crate) async fn stop_listed_box(
    client: &mut client::Client,
    out: &mut impl std::io::Write,
    id: boxes::SessionId,
    target: &str,
    force: bool,
) -> Result<bool, anyhow::Error> {
    use minimald_rpc::{Errorable, StopBox};

    crate::output::record_box_id(&id.to_string());
    let stopped = match client
        .oneshot_rpc::<StopBox>(box_stop_request(id, force))
        .await
        .context("StopBox RPC failed")?
    {
        Errorable::Ok(stopped) => stopped,
        Errorable::Err { error } => return Err(box_rpc_error(target, error)),
    };
    write_stop_line(out, target, &stopped)?;
    Ok(!stopped.already_exited)
}

/// The one line `min box stop` prints for the daemon's answer `stopped`.
fn write_stop_line(
    out: &mut impl std::io::Write,
    target: &str,
    stopped: &minimald_rpc::StopBoxResponse,
) -> std::io::Result<()> {
    if stopped.already_exited {
        tracing::info!(r#box = target, "the box exited before the stop");
        writeln!(out, "{target} was already stopped.")
    } else {
        writeln!(out, "Stopped {target}.")
    }
}

/// `min box rm <box> [--force]`, and the same under a type noun: removes
/// the box, found among the boxes `filter` admits. A running box without
/// `--force` is refused on stderr with exit 2 (BCLI-004): the refusal
/// returns as a [`BoxRunningRefusal`], and the process maps it to its exit
/// code. Without `--force`, a box whose files changed or could not be
/// checked is removed only when a person confirms it on a terminal. `verb`
/// is the command as the person typed it, for the log.
pub async fn cmd_box_rm(
    global: &GlobalArgs,
    args: BoxRmArgs,
    filter: TypeFilter,
    verb: &'static str,
) -> Result<(), anyhow::Error> {
    ensure_daemon(global)?;
    let hosts = crate::cmd::list::local_hosts(global)?;
    let mut prompt = RmPrompt {
        no_input: global.no_input,
        stdin_is_terminal: std::io::stdin().is_terminal(),
        ask: Box::new(|lines: &[String], question: &str| {
            for line in lines {
                println!("{line}");
            }
            confirm(question, false)
        }),
    };
    let (host, removed) = match rm_box_on_hosts(hosts, &args, filter, verb, &mut prompt).await {
        Ok(removed) => removed,
        Err(e) if e.is::<RmAborted>() => {
            writeln!(std::io::stdout().lock(), "{RmAborted}")?;
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    // The box is gone. Its creator withdraws the row on the VM host
    // daemon, or releases the name the zone held, as a box removal does.
    // Both are best-effort and warn on failure. Both go to the VM that
    // kept the box, which need not be the selected one.
    let control_sock = box_host_control_sock(&host);
    let name = removed.name.as_deref();
    let row_id = removed.box_addresses.and(removed.box_id);
    withdraw_box_row(control_sock.clone(), name, removed.box_addresses, row_id).await;
    release_held_box_name(control_sock, removed.id, name, removed.box_addresses).await;
    // The line goes last, so a closed stdout cannot skip the cleanup above.
    writeln!(std::io::stdout().lock(), "Removed {}.", args.target)?;
    Ok(())
}

/// How `min box rm` without `--force` asks a person before it removes a
/// box whose files changed or could not be checked.
pub(crate) struct RmPrompt<'a> {
    /// `--no-input`: never ask.
    pub(crate) no_input: bool,
    /// Whether stdin is a terminal, so a person can answer.
    pub(crate) stdin_is_terminal: bool,
    /// Shows the lines, then asks the question. Returns the answer.
    #[allow(clippy::type_complexity)]
    pub(crate) ask: Box<dyn FnMut(&[String], &str) -> Result<bool, anyhow::Error> + Send + 'a>,
}

/// The person answered no to the question of `min box rm`, so the box
/// was not removed. `min box rm` prints `Nothing was removed.` and exits 0
/// (the exit code waits for gominimal/arch#220).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RmAborted;

impl std::fmt::Display for RmAborted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Nothing was removed.")
    }
}

impl std::error::Error for RmAborted {}

/// The at-risk gate of `min box rm` for the box `target` names: proceeds
/// under `force` or for a clean box, asks through `prompt` on a terminal,
/// and refuses with [`BoxRunningRefusal`] (exit 2, naming `--force`) off
/// one. A "no" returns [`RmAborted`].
pub(crate) fn rm_gate(
    target: &str,
    force: bool,
    at_risk: &AtRiskState,
    prompt: &mut RmPrompt<'_>,
) -> Result<(), anyhow::Error> {
    match destroy_gate(force, at_risk, prompt.no_input, prompt.stdin_is_terminal) {
        Ok(DestroyGate::Proceed) => Ok(()),
        Ok(DestroyGate::Confirm) => {
            let unchecked = format!("The files of {target} could not be checked for changes.");
            let lines = match at_risk {
                AtRiskState::Dirty { lines, .. } => lines.clone(),
                AtRiskState::Unreadable(failure) => vec![unchecked, failure.sentence()],
                _ => vec![unchecked],
            };
            let question = format!("Remove {target}? This permanently deletes its files.");
            if (prompt.ask)(&lines, &question)? {
                Ok(())
            } else {
                Err(RmAborted.into())
            }
        }
        Err(_) => Err(match at_risk {
            AtRiskState::Dirty {
                lines,
                files_at_risk,
            } => BoxRunningRefusal::work_at_risk(target, lines.clone(), *files_at_risk),
            AtRiskState::Unreadable(failure) => {
                BoxRunningRefusal::unchecked(target, Some(failure.clone()))
            }
            _ => BoxRunningRefusal::unchecked(target, None),
        }
        .into()),
    }
}

/// A box that `rm_listed_box` reaped: what its creator needs to retire
/// the row or the name hold the box leaves on the VM host daemon.
#[derive(Debug)]
pub(crate) struct RemovedBox {
    pub(crate) id: boxes::SessionId,
    pub(crate) name: Option<String>,
    pub(crate) box_addresses: Option<boxes::BoxAddresses>,
    /// The id the box's registration handed back beside the pair, which
    /// the withdrawal presents so a renamed box's row is still its own.
    pub(crate) box_id: Option<boxes::BoxId>,
}

/// Resolves the address of `args` over `hosts`, among the boxes `filter`
/// admits, and reaps that box on the host that keeps it, as
/// [`rm_listed_box`] does, after [`rm_preflight`] with `prompt`. Returns
/// that host and the box it reaped. Prints nothing.
pub(crate) async fn rm_box_on_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    args: &BoxRmArgs,
    filter: TypeFilter,
    verb: &'static str,
    prompt: &mut RmPrompt<'_>,
) -> Result<(crate::cmd::list::LocalHost, RemovedBox), anyhow::Error> {
    let target = args.target.as_str();
    let ResolvedBox { host, box_id, .. } = resolve_box_over(hosts, target, filter, verb).await?;
    let removed = async {
        let mut client = gated_box_host_client(&host).await?;
        rm_preflight(&mut client, box_id, target, args.force, prompt).await?;
        rm_listed_box(&mut client, box_id, target, args.force).await
    }
    .await
    // The refusal names the removal the person typed.
    .map_err(|error| match error.downcast::<BoxRunningRefusal>() {
        Ok(refusal) => anyhow::Error::new(refusal.typed(verb)),
        Err(error) => error,
    });
    let outcome = if removed.is_ok() { "ok" } else { "error" };
    tracing::info!(verb, box_id = %box_id, outcome);
    Ok((host, removed?))
}

/// The gate every rm path runs before [`rm_listed_box`], so `min box rm`,
/// `min session rm` and `min task rm` refuse the same boxes. Without
/// `force`, a running box is refused first, and then the box's changed
/// files go through [`rm_gate`] with `prompt`. Under `force` it does
/// nothing.
pub(crate) async fn rm_preflight(
    client: &mut client::Client,
    box_id: boxes::SessionId,
    target: &str,
    force: bool,
    prompt: &mut RmPrompt<'_>,
) -> Result<(), anyhow::Error> {
    if force {
        return Ok(());
    }
    // The running refusal comes before the question: a running box is
    // never asked about.
    crate::output::record_box_id(&box_id.to_string());
    let running = list_box_records(client, None)
        .await?
        .iter()
        .any(|entry| entry.box_id == box_id && entry.state == "running");
    if running {
        return Err(BoxRunningRefusal::new(target).into());
    }
    // The daemon reads the kept tree of a box with no live host, so a
    // stopped or exited box that is unchanged reads clean here.
    let at_risk = assess_at_risk(box_delta(client, box_id).await);
    tracing::debug!(r#box = target, ?at_risk, "rm checked the box's files");
    rm_gate(target, force, &at_risk, prompt)
}

/// Reaps the box `id`, which the address `target` resolved to, as BOX-019
/// defines, forced under `force`. Without `force`, a running box is
/// refused with [`BoxRunningRefusal`]. Prints nothing on stdout: the
/// caller prints the line after its cleanup.
pub(crate) async fn rm_listed_box(
    client: &mut client::Client,
    id: boxes::SessionId,
    target: &str,
    force: bool,
) -> Result<RemovedBox, anyhow::Error> {
    use minimald_rpc::{Errorable, ReapBox};

    // The host's listing gives the running check and the box's name.
    let listing = list_box_records(client, None).await?;
    crate::output::record_box_id(&id.to_string());
    let running = listing
        .iter()
        .any(|entry| entry.box_id == id && entry.state == "running");
    let refusal = || anyhow::Error::new(BoxRunningRefusal::new(target));
    if running && !force {
        return Err(refusal());
    }
    // The record carries the pair the box's registration handed back,
    // and the box id beside it, which the withdrawal after the reap
    // presents. A record the daemon cannot answer reaps the box all the
    // same.
    let record = get_session_record(client, &id.to_string())
        .await
        .ok()
        .and_then(|resp| resp.record);
    let box_addresses = record.as_ref().and_then(|record| record.box_addresses);
    let box_id = record.as_ref().and_then(|record| record.box_id);
    let name = listing
        .iter()
        .find(|entry| entry.box_id == id)
        .and_then(|entry| entry.name.clone());
    let reaped = match client
        .oneshot_rpc::<ReapBox>(box_rm_request(id, force))
        .await
        .context("ReapBox RPC failed")?
    {
        Errorable::Ok(reaped) => reaped,
        Errorable::Err { error } if reap_error_is_running(force, &error) => {
            return Err(refusal());
        }
        Errorable::Err { error } => return Err(box_rpc_error(target, error)),
    };
    // A failed `on_destroy` hook does not stop the reap, so it is a
    // warning: the box is gone either way.
    for failure in &reaped.hook_failures {
        let (head, output) = failure.split_once('\n').unwrap_or((failure, ""));
        eprintln!("warning: on_destroy hook {head}. The box was removed anyway.");
        if !output.is_empty() {
            eprintln!("{output}");
        }
    }
    Ok(RemovedBox {
        id,
        name,
        box_addresses,
        box_id,
    })
}

/// The daemon's refusal of a rename (BOX-007, BOX-010): the name breaks
/// a naming rule, or another box on the host has it, in any state. The
/// text is the daemon's. It names the holder only when the person may read
/// that box. `min box rename` ends with [`Self::exit_code`]: 3 for a naming
/// rule, 2 for a taken name (BCLI-058).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxRenameRefusal {
    pub(crate) message: String,
    pub(crate) exit_code: u8,
}

impl BoxRenameRefusal {
    /// The exit code `min box rename` ends with when another box has the
    /// name.
    pub const EXIT_CODE: u8 = minimald_rpc::HeldNameRefusal::EXIT_CODE;

    /// The exit code `min box rename` ends with when the name breaks a
    /// naming rule (BOX-007).
    pub const NAME_RULE_EXIT_CODE: u8 = minimald_rpc::NAME_RULE_EXIT_CODE;

    /// The exit code `min box rename` ends with on this refusal.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.exit_code
    }

    /// The daemon's text of the refusal.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The refusal a `RenameSession` error carries, or `None` when the
    /// error is any other failure. The reply's text carries its exit code
    /// ([`minimald_rpc::rename_refusal_exit_code`]).
    pub(crate) fn from_error(error: &str) -> Option<Self> {
        minimald_rpc::rename_refusal_exit_code(error).map(|exit_code| Self {
            message: error.to_owned(),
            exit_code,
        })
    }
}

impl std::fmt::Display for BoxRenameRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BoxRenameRefusal {}

/// `min box rename <box> <name>`: renames the box as BOX-010 defines.
/// `<box>` is a box address, looked up on every local host.
pub async fn cmd_box_rename(global: &GlobalArgs, args: BoxRenameArgs) -> Result<(), anyhow::Error> {
    ensure_daemon(global)?;
    let hosts = crate::cmd::list::local_hosts(global)?;
    let resolved = resolve_box_on_hosts(hosts, &args.target, "box rename").await?;
    let mut client = gated_box_host_client(&resolved.host).await?;
    // The record says how the box holds its name on the VM host (a zone
    // hold or a host row), which then moves to the new name (#1116).
    let record = get_session_record(&mut client, &resolved.box_id.to_string())
        .await
        .ok()
        .and_then(|resp| resp.record);
    let mut out = std::io::stdout().lock();
    rename_listed_box(
        &mut client,
        &mut out,
        resolved.box_id,
        &args.target,
        record.as_ref().and_then(|r| r.name.as_deref()),
        &args.new_name,
    )
    .await?;
    if let Some(record) = record {
        let control_sock = box_host_control_sock(&resolved.host);
        rename_box_with_vm_host(control_sock, &record, &args.new_name).await;
    }
    Ok(())
}

/// Renames the box `id`, which the address `target` resolved to, to
/// `new_name`, as BOX-010 defines. Writes one line to `out`, which names
/// the box by `old_name`, the name its record held, and its id. The
/// daemon's refusal returns as a [`BoxRenameRefusal`].
pub(crate) async fn rename_listed_box(
    client: &mut client::Client,
    out: &mut impl std::io::Write,
    id: boxes::SessionId,
    target: &str,
    old_name: Option<&str>,
    new_name: &str,
) -> Result<(), anyhow::Error> {
    use minimald_rpc::{Errorable, RenameSession, RenameSessionRequest};

    crate::output::record_box_id(&id.to_string());
    let answer = client
        .oneshot_rpc::<RenameSession>(RenameSessionRequest {
            id,
            new_name: new_name.to_owned(),
        })
        .await
        .context("RenameSession RPC failed")?;
    match answer {
        Errorable::Ok(_) => {
            tracing::info!(verb = "box rename", box_id = %id, outcome = "renamed");
            match old_name {
                Some(old) if !old.is_empty() => {
                    writeln!(out, "Renamed box {old} ({id}) to {new_name}.")?;
                }
                _ => writeln!(out, "Renamed box {id} to {new_name}.")?,
            }
            Ok(())
        }
        Errorable::Err { error } => {
            tracing::info!(verb = "box rename", box_id = %id, outcome = "refused", "{error}");
            match BoxRenameRefusal::from_error(&error) {
                Some(refusal) => Err(refusal.into()),
                None => Err(box_rpc_error(target, error)),
            }
        }
    }
}

/// `min box restart <box>`: stops a box whose spec sets
/// `lifetime = "until_stopped"`, if it runs, and starts it again from its
/// stored spec under the same id and name (BCLI-074, BOX-176). A refusal
/// returns as a [`minimald_rpc::RestartRefusal`], and the process exits
/// with the code it carries.
pub async fn cmd_box_restart(
    global: &GlobalArgs,
    args: BoxRestartArgs,
) -> Result<(), anyhow::Error> {
    ensure_daemon(global)?;
    let hosts = crate::cmd::list::local_hosts(global)?;
    let mut out = std::io::stdout().lock();
    let here = command_project_root(global);
    let restarted = restart_box_on_hosts(hosts, &mut out, &args.target, here.as_ref()).await?;
    // NET-169: a box with no row for its builds gets one here.
    register_missing_build_row(&restarted.host, restarted.box_id).await;
    Ok(())
}

/// Resolves the address `target` over `hosts` and restarts that box on
/// the host that keeps it, as BOX-176 defines. Returns the box
/// and its host.
pub(crate) async fn restart_box_on_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    out: &mut impl std::io::Write,
    target: &str,
    here: Option<&paths::HostAbsPath>,
) -> Result<ResolvedBox, anyhow::Error> {
    restart_box_on_hosts_with(hosts, out, target, here, async |client, request| {
        client
            .oneshot_rpc::<minimald_rpc::RestartBox>(request)
            .await
    })
    .await
}

/// [`restart_box_on_hosts`], with `send` to put the `RestartBox` request
/// to the host that keeps the box.
pub(crate) async fn restart_box_on_hosts_with(
    hosts: Vec<crate::cmd::list::LocalHost>,
    out: &mut impl std::io::Write,
    target: &str,
    here: Option<&paths::HostAbsPath>,
    send: impl AsyncFnOnce(
        &mut client::Client,
        minimald_rpc::RestartBoxRequest,
    ) -> Result<RestartBoxAnswer, anyhow::Error>,
) -> Result<ResolvedBox, anyhow::Error> {
    let resolved = resolve_box_on_hosts(hosts, target, "box restart").await?;
    let mut client = gated_box_host_client(&resolved.host).await?;
    crate::output::record_box_id(&resolved.box_id.to_string());
    let request = minimald_rpc::RestartBoxRequest {
        id: resolved.box_id,
    };
    let answer = send(&mut client, request)
        .await
        .context("RestartBox RPC failed")?;
    // Only the lifetime refusal names the entry, so only it reads the record.
    let listed = match &answer {
        minimald_rpc::Errorable::Ok(minimald_rpc::RestartBoxResponse::Refused(refusal))
            if refusal.kind == minimald_rpc::RestartRefusalKind::Lifetime =>
        {
            box_entry(&mut client, resolved.box_id).await
        }
        _ => None,
    };
    let hint = RunAgain {
        entry: listed.as_ref().and_then(|l| l.entry.as_deref()),
        origin: listed.as_ref().map(|l| l.name_origin).unwrap_or_default(),
        elsewhere: root_elsewhere(listed.as_ref().and_then(|l| l.project_root.as_ref()), here),
    };
    finish_restart(
        out,
        resolved.box_id,
        target,
        resolved.name.as_deref(),
        &hint,
        answer,
    )?;
    Ok(resolved)
}

/// What a restart refusal's run-again hint is made from.
struct RunAgain<'a> {
    entry: Option<&'a str>,
    origin: boxes::NameOrigin,
    elsewhere: Option<paths::HostAbsPath>,
}

/// The daemon's answer to a `RestartBox` request.
pub(crate) type RestartBoxAnswer = minimald_rpc::Errorable<minimald_rpc::RestartBoxResponse>;

/// The hint that a box which runs to completion comes back with a new run
/// of its entry (BCLI-009, BCLI-074), for the entry its record names.
/// A box whose name was written keeps that name while it stays, and a new
/// box from the same entry would ask for it (BCLI-069), so the hint gives
/// the new run a name of its own. `None` for a box whose record names no
/// entry: no command can be named as written, so the refusal says nothing
/// more.
///
/// `elsewhere` is the box's project root when it is not the project of the
/// command that prints the hint: `-C` then runs the box's own entry, not an
/// entry of the same name in the current project.
pub(crate) fn run_again_hint(
    entry: Option<&str>,
    origin: boxes::NameOrigin,
    elsewhere: Option<&paths::HostAbsPath>,
) -> Option<String> {
    entry.map(|entry| {
        let mut command = format!("min box run {entry}");
        if origin == boxes::NameOrigin::Written {
            command.push_str(" --name <new-name>");
        }
        if let Some(root) = elsewhere {
            command.push_str(" -C ");
            command.push_str(&shell_word(root.as_str()));
        }
        format!("Run it again with {command}.")
    })
}

/// `word` as a shell reads it back: as it is when it holds only characters
/// a shell gives no meaning to, else in single quotes.
fn shell_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+@%:=,".contains(c));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// The root of the project the command runs in, for a hint that must name
/// the box's own project when it is another. `None` when no project is
/// found from the command's directory.
pub(crate) fn command_project_root(global: &GlobalArgs) -> Option<paths::HostAbsPath> {
    crate::attach::cwd_host_path(global)
        .and_then(|cwd| super::box_list_scope_quiet(cwd.as_ref()))
        .ok()
}

/// The project root `root` when it is not `here`, for [`run_again_hint`].
pub(crate) fn root_elsewhere(
    root: Option<&paths::HostAbsPath>,
    here: Option<&paths::HostAbsPath>,
) -> Option<paths::HostAbsPath> {
    root.filter(|root| here != Some(*root)).cloned()
}

/// The refusal `min box restart` prints when the daemon answers
/// `Lifetime` (BCLI-074): the box's stored spec does not set
/// `lifetime = "until_stopped"`. That includes a box with no stored spec,
/// so the text claims no more than that. It names `min box run` with the
/// box's `entry`, the hint BCLI-009 chooses by `lifetime`.
pub(crate) fn restart_lifetime_refusal(
    target: &str,
    entry: Option<&str>,
    origin: boxes::NameOrigin,
    elsewhere: Option<&paths::HostAbsPath>,
) -> minimald_rpc::RestartRefusal {
    let mut message = format!(
        "The spec of {target} does not set lifetime = \"until_stopped\", \
         so min box restart cannot restart it."
    );
    if let Some(hint) = run_again_hint(entry, origin, elsewhere) {
        message.push(' ');
        message.push_str(&hint);
    }
    minimald_rpc::RestartRefusal {
        kind: minimald_rpc::RestartRefusalKind::Lifetime,
        exit_code: 2,
        message,
    }
}

/// The entry the record of the box `id` names, and where its name came
/// from, for a refusal's hint. It reads the host's listing, which reads
/// each record and not the box's files, where a `ShowBox` of a stopped box
/// would size its retained files first. A host that does not answer, or a
/// record with no entry, gives no entry.
async fn box_entry(
    client: &mut client::Client,
    id: boxes::SessionId,
) -> Option<minimald_rpc::BoxListingEntry> {
    match client
        .oneshot_rpc::<minimald_rpc::ListBoxes>(minimald_rpc::ListBoxesRequest::default())
        .await
    {
        Ok(minimald_rpc::Errorable::Ok(listing)) => {
            listing.boxes.into_iter().find(|entry| entry.box_id == id)
        }
        _ => None,
    }
}

/// Ends a restart of the box `id`, which the address `target` resolved
/// to, on the daemon's `answer` (BOX-176). Writes one line to `out` when
/// the box runs again, naming the box by its `name` when it has one, else
/// by `target` (gominimal/minimal#4258). A refusal returns as a
/// [`minimald_rpc::RestartRefusal`]: the lifetime refusal with the
/// client's hint, any other refusal as the daemon wrote it.
fn finish_restart(
    out: &mut impl std::io::Write,
    id: boxes::SessionId,
    target: &str,
    name: Option<&str>,
    hint: &RunAgain<'_>,
    answer: RestartBoxAnswer,
) -> Result<(), anyhow::Error> {
    use minimald_rpc::{Errorable, RestartBoxResponse};

    match answer {
        Errorable::Ok(RestartBoxResponse::Restarted { was_running }) => {
            tracing::info!(verb = "box restart", box_id = %id, was_running, outcome = "restarted");
            writeln!(
                out,
                "Restarted {}.",
                crate::human_errors::printable(name.unwrap_or(target))
            )?;
            Ok(())
        }
        Errorable::Ok(RestartBoxResponse::Refused(refusal)) => {
            tracing::info!(
                verb = "box restart",
                box_id = %id,
                outcome = "refused",
                refusal = refusal.kind.name(),
                "{refusal}"
            );
            match refusal.kind {
                minimald_rpc::RestartRefusalKind::Lifetime => Err(restart_lifetime_refusal(
                    target,
                    hint.entry,
                    hint.origin,
                    hint.elsewhere.as_ref(),
                )
                .into()),
                _ => Err(refusal.into()),
            }
        }
        Errorable::Err { error } => {
            tracing::info!(verb = "box restart", box_id = %id, outcome = "failed", "{error}");
            Err(box_rpc_error(target, error))
        }
    }
}

/// The refusal of `min box prune` off a terminal without `--yes`
/// (BCLI-005). It ends the command with exit 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneNeedsYes;

impl PruneNeedsYes {
    /// The exit code `min box prune` ends with on this refusal.
    pub const EXIT_CODE: u8 = 2;
}

impl std::fmt::Display for PruneNeedsYes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Prune removes boxes. Pass --yes to confirm, or --dry-run to see what it would remove.",
        )
    }
}

impl std::error::Error for PruneNeedsYes {}

/// How `min box prune` proceeds past its confirmation gate.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PruneGate {
    /// Prune without asking: `--yes`.
    Proceed,
    /// Ask on the terminal first, default No.
    Confirm,
}

/// Decides whether `min box prune` prunes, asks, or refuses with
/// [`PruneNeedsYes`]. Off a terminal, or under `--no-input`, nothing can
/// answer the question, so only `--yes` prunes.
pub(crate) fn prune_gate(
    yes: bool,
    no_input: bool,
    stdin_is_terminal: bool,
) -> Result<PruneGate, PruneNeedsYes> {
    match (yes, !no_input && stdin_is_terminal) {
        (true, _) => Ok(PruneGate::Proceed),
        (false, true) => Ok(PruneGate::Confirm),
        (false, false) => Err(PruneNeedsYes),
    }
}

/// The `PruneBoxes` request for `min box prune`: BOX-021's `older-than`
/// selector for `--older-than`, and its `parent` selector for `--parent`,
/// which the caller resolved to the box `parent`. `force`, from `--force`,
/// also removes a box that holds work, which the prune keeps otherwise
/// (gominimal/minimal#4276).
pub(crate) fn box_prune_request(
    older_than: Option<std::time::Duration>,
    parent: Option<boxes::SessionId>,
    force: bool,
) -> minimald_rpc::PruneBoxesRequest {
    minimald_rpc::PruneBoxesRequest {
        older_than_secs: older_than.map(|age| age.as_secs()),
        parent,
        force,
    }
}

/// The lines `min box prune` prints for the boxes it kept because each
/// holds work that removing it deletes, or could not be checked
/// (gominimal/minimal#4276): a line that counts them, each box's name with
/// the lines `min box rm` shows for its work, and the commands that remove
/// them anyway, with the `selectors` and hosts of this prune. `dry_run`
/// words them as what a prune would do. After a host failed, whose boxes
/// nobody saw, the prune command it names is a dry run, not a removal.
/// None when no box was kept.
pub(crate) fn kept_lines(
    kept: &[minimald_rpc::PruneKept],
    dry_run: bool,
    selectors: PruneSelectors<'_>,
    host_failed: bool,
) -> Vec<String> {
    if kept.is_empty() {
        return Vec::new();
    }
    let n = kept.len();
    let (boxes, them) = if n == 1 {
        ("box", "it")
    } else {
        ("boxes", "them")
    };
    let verb = if dry_run { "Would keep" } else { "Kept" };
    // A box whose check could not be made may hold no work, so the count
    // says only that removing them could delete some.
    let mut lines = vec![format!(
        "{verb} {n} {boxes}, because removing {them} could delete work:"
    )];
    for entry in kept {
        let name = entry
            .record
            .name
            .as_deref()
            .map_or_else(|| entry.record.box_id.to_string(), escape_controls);
        lines.push(format!("  {name}"));
        if entry.out_of_time {
            lines.push("    The prune ran out of time before it could check this box.".to_owned());
            continue;
        }
        let work = match assess_at_risk(Some(entry.at_risk.clone())) {
            AtRiskState::Dirty { lines, .. } => lines,
            AtRiskState::Unreadable(failure) => vec![
                "Its files could not be checked for changes.".to_owned(),
                failure.sentence(),
            ],
            AtRiskState::Unknowable | AtRiskState::Clean => {
                vec!["Its files could not be checked for changes.".to_owned()]
            }
        };
        lines.extend(work.into_iter().map(|line| format!("    {line}")));
    }
    let rm_plain = |target: &str| {
        let mut command = "min ".to_owned();
        if let Some(hosts) = selectors.hosts {
            command.push_str(hosts);
            command.push(' ');
        }
        format!("{command}box rm {target}")
    };
    // Without --force, `min box rm` checks the box first. It removes a box
    // that holds no work, asks on a terminal before it removes one that
    // does, and refuses without one.
    let late: Vec<_> = kept.iter().filter(|entry| entry.out_of_time).collect();
    if !late.is_empty() {
        let target = match late.as_slice() {
            [entry] => entry.record.box_id.to_string(),
            _ => "<box>".to_owned(),
        };
        lines.push(format!(
            "Run {} to check a box that the prune ran out of time for. It removes a box \
             that holds work only if you confirm it.",
            rm_plain(&target)
        ));
    }
    let forced = PruneSelectors {
        force: true,
        ..selectors
    };
    // A forced prune would remove a box nobody checked too, so it is named
    // only when the prune checked every box it kept.
    let bulk = if host_failed {
        Some(format!(
            "Run {} to check every host again, and to see what --force removes.",
            forced.command("--dry-run")
        ))
    } else if late.is_empty() {
        Some(format!(
            "Run {} to remove {them} anyway.",
            forced.command("--yes")
        ))
    } else {
        None
    };
    let run = if bulk.is_some() { "Or run" } else { "Run" };
    lines.extend(bulk);
    // `min box rm --force` is named only for a box that was checked. The id,
    // not the name: another host can hold a box of that name.
    let rm = |target: &str| format!("{} --force", rm_plain(target));
    let checked: Vec<_> = kept
        .iter()
        .filter(|entry| !entry.out_of_time)
        .map(|entry| entry.record.box_id)
        .collect();
    let all_checked = late.is_empty();
    match (checked.as_slice(), all_checked) {
        ([], _) => {}
        ([id], true) => lines.push(format!(
            "{run} {} to remove only that box.",
            rm(&id.to_string())
        )),
        (_, true) => lines.push(format!("{run} {} to remove one of them.", rm("<box>"))),
        ([id], false) => lines.push(format!(
            "{run} {} to remove the box that the prune checked.",
            rm(&id.to_string())
        )),
        (_, false) => lines.push(format!(
            "{run} {} to remove a box that the prune checked.",
            rm("<box>")
        )),
    }
    lines
}

/// The question `min box prune` asks on a terminal. It names each
/// selector the person passed, so it never claims more than the prune
/// removes. The age prints in the largest whole unit `--older-than` takes.
pub(crate) fn prune_question(
    older_than: Option<std::time::Duration>,
    parent: Option<&str>,
) -> String {
    let what = match parent {
        Some(parent) => format!("child box of {parent}"),
        None => "box".to_owned(),
    };
    match older_than {
        Some(age) => format!(
            "Remove every {what} that stopped or exited at least {} ago?",
            age_label(age)
        ),
        None => format!("Remove every stopped or exited {what}?"),
    }
}

/// `age` in the largest whole unit `--older-than` takes: `7d`, `12h`,
/// `30m`, else seconds.
fn age_label(age: std::time::Duration) -> String {
    let secs = age.as_secs();
    let (n, unit) = [(86_400, 'd'), (3_600, 'h'), (60, 'm')]
        .into_iter()
        .find(|(size, _)| secs > 0 && secs.is_multiple_of(*size))
        .map_or((secs, 's'), |(size, unit)| (secs / size, unit));
    format!("{n}{unit}")
}

/// `age` in words, as a sentence says it: `7 days`, `1 hour`.
fn age_words(age: std::time::Duration) -> String {
    let secs = age.as_secs();
    let (n, unit) = [(86_400, "day"), (3_600, "hour"), (60, "minute")]
        .into_iter()
        .find(|(size, _)| secs > 0 && secs.is_multiple_of(*size))
        .map_or((secs, "second"), |(size, unit)| (secs / size, unit));
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// The line of a prune, or a dry run, that matched no box: `Nothing to
/// remove:` and what the selectors asked for.
pub(crate) fn nothing_to_remove_line(selectors: PruneSelectors<'_>) -> String {
    let parent = selectors
        .parent
        .map(|parent| format!(" child box of {}", escape_controls(parent)));
    match (selectors.older_than, parent) {
        (Some(age), Some(parent)) => format!(
            "Nothing to remove: no stopped{parent} is older than {}.",
            age_words(age)
        ),
        (Some(age), None) => format!(
            "Nothing to remove: no stopped box is older than {}.",
            age_words(age)
        ),
        (None, Some(parent)) => format!("Nothing to remove: no{parent} is stopped."),
        (None, None) => "Nothing to remove: no box is stopped.".to_owned(),
    }
}

/// The selectors a `min box prune` passed, as its lines name them. The
/// `--parent` value prints as the person wrote it. The `--older-than` age
/// prints in the largest whole unit it takes, as [`age_label`] gives it and
/// as the prune question names it: `--older-than 168h` prints as `7d`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PruneSelectors<'a> {
    /// The `--older-than` age, which the flag's parser already turned into
    /// a duration.
    pub older_than: Option<std::time::Duration>,
    /// The `--parent` box as the person wrote it.
    pub parent: Option<&'a str>,
    /// The id of the box `--parent` resolved to. The command a dry run
    /// suggests names it, so it removes the children the dry run listed
    /// even when another box takes the name.
    pub parent_id: Option<boxes::SessionId>,
    /// The global flags that chose the hosts the prune read, as
    /// [`prune_host_flags`] renders them, such as `--vm work`. The command
    /// a dry run suggests repeats them, so it removes only from the hosts
    /// the dry run read.
    pub hosts: Option<&'a str>,
    /// `--force`: the prune also removes the boxes that hold work. The
    /// command a dry run suggests repeats it.
    pub force: bool,
}

/// The global flags of `global` that choose which hosts a prune reads:
/// `--provider`, `--vm` and `--minimal-dir`, each with its value quoted for
/// a shell, as they go after `min`. `None` when none was passed.
pub(crate) fn prune_host_flags(global: &GlobalArgs) -> Option<String> {
    let mut flags = Vec::new();
    if let Some(provider) = global.provider {
        let name = match provider {
            crate::cli::Provider::Local | crate::cli::Provider::LocalMinimald => "local",
            crate::cli::Provider::LocalMinvmd => "local-minvmd",
        };
        flags.push(format!("--provider {name}"));
    }
    if let Some(vm) = global.vm.as_deref() {
        flags.push(format!("--vm {}", shell_word(vm)));
    }
    if let Some(dir) = global.minimal_dir.as_deref() {
        flags.push(format!(
            "--minimal-dir {}",
            shell_word(&dir.to_string_lossy())
        ));
    }
    (!flags.is_empty()).then(|| flags.join(" "))
}

impl PruneSelectors<'_> {
    /// The flags and their values, as `--older-than 7d and --parent <id>`,
    /// or `None` when the prune passed neither. `--parent` names the id it
    /// resolved to, else the box as the person wrote it.
    fn flags(&self) -> Option<String> {
        let parent = self
            .parent_id
            .map(|id| id.to_string())
            .or_else(|| self.parent.map(str::to_owned));
        let flags: Vec<String> = self
            .older_than
            .map(|age| format!("--older-than {}", age_label(age)))
            .into_iter()
            .chain(parent.map(|parent| format!("--parent {parent}")))
            .collect();
        (!flags.is_empty()).then(|| flags.join(" and "))
    }

    /// The `min box prune` command with these selectors and hosts, and
    /// `--force` when they carry it, that starts with `first`, such as
    /// `--yes`.
    fn command(&self, first: &str) -> String {
        let mut command = "min ".to_owned();
        if let Some(hosts) = self.hosts {
            command.push_str(hosts);
            command.push(' ');
        }
        command.push_str("box prune ");
        command.push_str(first);
        if self.force {
            command.push_str(" --force");
        }
        if let Some(flags) = self.flags() {
            command.push(' ');
            command.push_str(&flags.replace(" and ", " "));
        }
        command
    }
}

/// `min box prune [--older-than <d>] [--parent <box>] [--yes] [--dry-run]`:
/// removes the stopped and exited boxes that match, as BOX-021 defines.
/// With `--parent`, only the host that keeps that box is pruned. Without
/// it, every local host that is running is pruned. With `--dry-run`, it
/// lists the boxes that match with the disk each holds, and removes none
/// (BCLI-006). A dry run removes nothing, so it asks nothing.
pub async fn cmd_box_prune(global: &GlobalArgs, args: BoxPruneArgs) -> Result<(), anyhow::Error> {
    let mode = if args.dry_run {
        PruneMode::DryRun
    } else {
        PruneMode::Remove
    };
    let gate = if mode == PruneMode::DryRun {
        PruneGate::Proceed
    } else {
        prune_gate(args.yes, global.no_input, std::io::stdin().is_terminal())
            .inspect_err(|_| tracing::info!(verb = "box prune", outcome = "refused", "no --yes"))?
    };
    ensure_daemon(global)?;
    let hosts = crate::cmd::list::local_hosts(global)?;
    let (hosts, parent) = match &args.parent {
        Some(parent) => {
            let resolved = resolve_box_on_hosts(hosts, parent, "box prune").await?;
            (vec![resolved.host], Some(resolved.box_id))
        }
        None => (hosts, None),
    };
    let request = box_prune_request(args.older_than, parent, args.force);
    let host_flags = prune_host_flags(global);
    let selectors = PruneSelectors {
        older_than: args.older_than,
        parent: args.parent.as_deref(),
        parent_id: parent,
        hosts: host_flags.as_deref(),
        force: args.force,
    };
    // stdout and stderr are locked only after the last await: a lock held
    // across a host operation can block a worker that logs to stderr
    // (#4006 review).
    if gate == PruneGate::Confirm {
        // N70: ask only once something matches. A prune that would remove
        // nothing says so, and asks nothing (#4006).
        let matched = prune_hosts(
            hosts.clone(),
            parent.is_some(),
            request.clone(),
            PruneMode::DryRun,
        )
        .await?;
        if matched.reaped == 0 && matched.failed_hosts.is_empty() {
            tracing::info!(verb = "box prune", outcome = "nothing matched");
            // A box the prune keeps (#4276) is named, so a run that keeps
            // every match does not read as one that matched nothing.
            let kept_only = PruneTally {
                kept: matched.kept,
                ..PruneTally::default()
            };
            return finish_prune(
                &kept_only,
                selectors,
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            );
        }
        let question = prune_question(args.older_than, args.parent.as_deref());
        if !confirm(&question, false)? {
            tracing::info!(verb = "box prune", outcome = "declined");
            writeln!(std::io::stdout().lock(), "Nothing was removed.")?;
            return Ok(());
        }
    }
    let tally = prune_hosts(hosts, parent.is_some(), request, mode).await?;
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    for line in &tally.lines {
        writeln!(out, "{line}")?;
    }
    if mode == PruneMode::DryRun {
        tracing::info!(
            verb = "box prune",
            parent = ?parent,
            matched = tally.reaped,
            disk_bytes = tally.disk_bytes,
            unmeasured = tally.unmeasured,
            failed_hosts = tally.failed_hosts.len(),
            outcome = "dry run"
        );
        return finish_prune_dry_run(
            &tally,
            selectors,
            global.verbose,
            crate::human_output::Style::for_stdout(),
            &mut out,
            &mut err,
        );
    }
    tracing::info!(
        verb = "box prune",
        parent = ?parent,
        reaped = tally.reaped,
        failed = tally.failed,
        failed_hosts = tally.failed_hosts.len(),
        outcome = "pruned"
    );
    finish_prune(&tally, selectors, &mut out, &mut err)
}

/// Whether `min box prune` removes the boxes that match or, under
/// `--dry-run`, only lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PruneMode {
    /// Remove the boxes that match.
    Remove,
    /// List the boxes that match with the disk each holds, and remove none.
    DryRun,
}

/// What `min box prune` did across its hosts: how many boxes it removed and
/// did not, how many hosts it pruned, and each host it could not prune with
/// the reason. Under `--dry-run`, `reaped` counts the boxes that matched,
/// `disk_bytes` sums the disk they hold, and `unmeasured` counts the ones
/// whose disk the daemon did not measure.
#[derive(Debug, Default)]
pub(crate) struct PruneTally {
    pub reaped: usize,
    pub disk_bytes: u64,
    pub unmeasured: usize,
    pub failed: usize,
    pub pruned_hosts: usize,
    pub failed_hosts: Vec<(String, anyhow::Error)>,
    /// Under `--dry-run`, the boxes that matched, from every host.
    pub matched: Vec<minimald_rpc::PrunePreviewEntry>,
    /// The lines a prune that removes prints on stdout, one for each box
    /// it removed.
    pub lines: Vec<String>,
    /// The boxes the prune kept, or under `--dry-run` would keep, because
    /// each holds work (gominimal/minimal#4276), from every host.
    pub kept: Vec<minimald_rpc::PruneKept>,
}

/// Prunes each host in `hosts` with `request`. A host that fails does not
/// stop the prune: its error goes in the tally and the next host is pruned.
/// A host that is not selected is probed first, and one that is not running
/// is skipped. Only a write to `out` that fails ends the walk.
pub(crate) async fn prune_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    by_parent: bool,
    request: minimald_rpc::PruneBoxesRequest,
    mode: PruneMode,
) -> Result<PruneTally, anyhow::Error> {
    let mut tally = PruneTally::default();
    for host in hosts {
        let client = if host.selected || by_parent {
            gated_box_host_client(&host).await.map(Some)
        } else {
            match client::Client::probe(&host.sock).await {
                Ok(mut client) => client::ensure_version_match(&mut client)
                    .await
                    .map(|()| Some(client)),
                Err(client::ProbeRefusal::NotRunning) => Ok(None),
                Err(client::ProbeRefusal::Unreachable(e)) => Err(e),
            }
        };
        let pruned = match (client, mode) {
            (Ok(None), _) => continue,
            (Ok(Some(mut client)), PruneMode::Remove) => {
                prune_host(
                    &mut client,
                    &host,
                    &mut tally.lines,
                    &mut tally.kept,
                    request.clone(),
                )
                .await
            }
            (Ok(Some(mut client)), PruneMode::DryRun) => {
                preview_prune_host(&mut client, request.clone())
                    .await
                    .map(|preview| {
                        tally.kept.extend(preview.kept);
                        let matched = preview.matched;
                        for entry in &matched {
                            match entry.disk_bytes {
                                Some(bytes) => tally.disk_bytes += bytes,
                                None => tally.unmeasured += 1,
                            }
                        }
                        let count = matched.len();
                        tally.matched.extend(matched);
                        (count, 0)
                    })
            }
            (Err(e), _) => Err(e),
        };
        match pruned {
            Ok((reaped, failed)) => {
                tally.reaped += reaped;
                tally.failed += failed;
                tally.pruned_hosts += 1;
            }
            Err(e) => {
                tracing::warn!(verb = "box prune", host = %host.host, error = %format!("{e:#}"), "host prune failed");
                tally.failed_hosts.push((host.host, e));
            }
        }
    }
    Ok(tally)
}

/// Ends `min box prune` from its `tally`: one line on `err` for each host it
/// could not prune, then an error that counts the boxes and the hosts that
/// failed. With no failure and nothing removed, it says so on `out`, and
/// names the `selectors` the prune passed.
pub(crate) fn finish_prune(
    tally: &PruneTally,
    selectors: PruneSelectors<'_>,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<(), anyhow::Error> {
    for (host, e) in &tally.failed_hosts {
        writeln!(err, "Could not prune host {host}: {e:#}")?;
    }
    let plural =
        |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let mut summary = Vec::new();
    if tally.failed > 0 {
        summary.push(format!(
            "Prune could not remove {} of {}.",
            tally.failed,
            plural(tally.reaped + tally.failed, "box", "boxes")
        ));
    }
    if !tally.failed_hosts.is_empty() {
        summary.push(format!(
            "Prune failed on {} of {}.",
            tally.failed_hosts.len(),
            plural(
                tally.pruned_hosts + tally.failed_hosts.len(),
                "host",
                "hosts"
            )
        ));
    }
    for line in kept_lines(
        &tally.kept,
        false,
        selectors,
        !tally.failed_hosts.is_empty(),
    ) {
        writeln!(out, "{line}")?;
    }
    if !summary.is_empty() {
        bail!("{}", summary.join(" "));
    }
    if tally.reaped == 0 && tally.kept.is_empty() {
        writeln!(out, "{}", nothing_to_remove_line(selectors))?;
    }
    Ok(())
}

/// Ends `min box prune --dry-run` from its `tally`: one line on `err` for
/// each host it could not ask, then a summary of the boxes that matched:
/// how many, in how many projects, the disk they hold, a line for each
/// project with its first box names, the command that removes them, and,
/// dim, that `-v` lists every box. With `verbose`, every box is listed
/// under its project instead. With nothing matched and no host failed, it
/// says so. A host that failed ends it with an error.
pub(crate) fn finish_prune_dry_run(
    tally: &PruneTally,
    selectors: PruneSelectors<'_>,
    verbose: bool,
    style: crate::human_output::Style,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<(), anyhow::Error> {
    for (host, e) in &tally.failed_hosts {
        writeln!(err, "Could not check host {host}: {e:#}")?;
    }
    if tally.reaped == 0 {
        // A host that failed was not checked and can hold boxes that
        // match, so the no-match line prints only when every host answered.
        // A box the prune would keep matched, so it says so instead.
        if tally.failed_hosts.is_empty() && tally.kept.is_empty() {
            writeln!(out, "{}", nothing_to_remove_line(selectors))?;
        }
    } else {
        for line in dry_run_lines(&tally.matched, tally, selectors, verbose, style) {
            writeln!(out, "{line}")?;
        }
    }
    for line in kept_lines(&tally.kept, true, selectors, !tally.failed_hosts.is_empty()) {
        writeln!(out, "{line}")?;
    }
    if !tally.failed_hosts.is_empty() {
        let hosts = tally.pruned_hosts + tally.failed_hosts.len();
        bail!(
            "The dry run failed on {} of {hosts} {}.",
            tally.failed_hosts.len(),
            if hosts == 1 { "host" } else { "hosts" }
        );
    }
    Ok(())
}

/// A project of a dry run, its label or `None` for boxes with no project,
/// with the name and the detail of each of its boxes.
type ProjectGroup = (Option<String>, Vec<(String, String)>);

/// The most box names a project's line of a dry run shows before `+N`.
const DRY_RUN_NAMES: usize = 5;

/// The label of each project root in `roots`, in the same order, for a
/// dry run's lines: the root's folder name while no other root in `roots`
/// has that folder name, else the whole root, with the home directory
/// `home` written `~`, so two projects whose folders share a name read
/// apart.
pub(crate) fn project_labels(roots: &[&str], home: Option<&str>) -> Vec<String> {
    let folder = |root: &str| {
        std::path::Path::new(root)
            .file_name()
            .map_or_else(|| root.to_owned(), |n| n.to_string_lossy().into_owned())
    };
    roots
        .iter()
        .map(|root| {
            let name = folder(root);
            let shared = roots
                .iter()
                .any(|other| other != root && folder(other) == name);
            if !shared {
                return name;
            }
            match home.and_then(|home| root.strip_prefix(home)) {
                Some("") => "~".to_owned(),
                Some(rest) if rest.starts_with('/') => format!("~{rest}"),
                _ => (*root).to_owned(),
            }
        })
        .collect()
}

/// The lines of `min box prune --dry-run` for the boxes that `matched`.
/// Boxes are grouped by their whole project root, and the groups sort by
/// their label ([`project_labels`]). Boxes with no project come last,
/// under `(no project)`.
pub(crate) fn dry_run_lines(
    matched: &[minimald_rpc::PrunePreviewEntry],
    tally: &PruneTally,
    selectors: PruneSelectors<'_>,
    verbose: bool,
    style: crate::human_output::Style,
) -> Vec<String> {
    let home = ::dirs::home_dir().and_then(|h| h.to_str().map(str::to_owned));
    dry_run_lines_from(matched, tally, selectors, verbose, style, home.as_deref())
}

/// [`dry_run_lines`] with the home directory `home` that a project's
/// label writes `~`.
pub(crate) fn dry_run_lines_from(
    matched: &[minimald_rpc::PrunePreviewEntry],
    tally: &PruneTally,
    selectors: PruneSelectors<'_>,
    verbose: bool,
    style: crate::human_output::Style,
    home: Option<&str>,
) -> Vec<String> {
    // Each project root, with its boxes: their names, or short ids, and
    // with `verbose` the disk each holds.
    let mut by_root: std::collections::BTreeMap<Option<String>, Vec<(String, String)>> =
        std::collections::BTreeMap::new();
    for entry in matched {
        let disk = entry
            .disk_bytes
            .map_or_else(|| "disk unknown".to_owned(), format_disk);
        let record = &entry.record;
        let id = record.box_id.to_string();
        let short = id.split('-').next().unwrap_or(&id).to_owned();
        let name = record
            .name
            .as_deref()
            .map_or_else(|| short.clone(), escape_controls);
        by_root
            .entry(
                record
                    .project_root
                    .as_ref()
                    .map(|root| root.as_str().to_owned()),
            )
            .or_default()
            .push((name, format!("{short}, {disk}")));
    }
    let roots: Vec<&str> = by_root.keys().flatten().map(String::as_str).collect();
    let labels = project_labels(&roots, home);
    let mut labelled = labels.into_iter();
    let mut groups: Vec<ProjectGroup> = by_root
        .into_iter()
        .map(|(root, boxes)| {
            let label = root
                .and_then(|_| labelled.next())
                .map(|label| escape_controls(&label));
            (label, boxes)
        })
        .collect();
    // Projects in label order, and the boxes with no project at the end.
    groups.sort_by(|(a, _), (b, _)| match (a, b) {
        (Some(a), Some(b)) => a.cmp(b),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    let plural =
        |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let mut size = format_disk(tally.disk_bytes);
    if tally.unmeasured > 0 {
        size.push_str(&format!(
            ", {} not measured",
            plural(tally.unmeasured, "box", "boxes")
        ));
    }
    let mut lines = vec![format!(
        "Would remove {} in {} ({size}):",
        plural(matched.len(), "stopped box", "stopped boxes"),
        plural(groups.len(), "project", "projects"),
    )];
    let label = |root: &Option<String>| root.clone().unwrap_or_else(|| "(no project)".to_owned());
    let width = groups
        .iter()
        .map(|(root, _)| label(root).chars().count())
        .max()
        .unwrap_or(0);
    let count_width = groups
        .iter()
        .map(|(_, boxes)| boxes.len().to_string().len())
        .max()
        .unwrap_or(0);
    for (root, boxes) in &groups {
        let project = label(root);
        if verbose {
            lines.push(format!("  {project}"));
            for (name, detail) in boxes {
                lines.push(format!("    {name} ({detail})"));
            }
            continue;
        }
        let mut names: Vec<String> = boxes
            .iter()
            .take(DRY_RUN_NAMES)
            .map(|(name, _)| name.clone())
            .collect();
        if boxes.len() > DRY_RUN_NAMES {
            names.push(format!("+{}", boxes.len() - DRY_RUN_NAMES));
        }
        lines.push(format!(
            "  {project:<width$}   {count:>count_width$}   {}",
            names.join(", "),
            count = boxes.len(),
        ));
    }
    // A host that failed was not checked, and a removal could reach boxes
    // this list does not show, so the step then repeats the dry run.
    let (flag, does) = if tally.failed_hosts.is_empty() {
        ("--yes", "remove them")
    } else {
        ("--dry-run", "check every host again")
    };
    let mut steps = vec![(selectors.command(flag), does.to_owned())];
    if !verbose {
        steps.push((
            selectors.command("--dry-run -v"),
            "list every box".to_owned(),
        ));
    }
    lines.extend(style.next_steps(&steps).lines().map(str::to_owned));
    lines
}

/// Asks the host `client` serves which boxes a prune with `request`
/// removes. Removes nothing. Returns the boxes that matched.
pub(crate) async fn preview_prune_host(
    client: &mut client::Client,
    request: minimald_rpc::PruneBoxesRequest,
) -> Result<minimald_rpc::PreviewPruneResponse, anyhow::Error> {
    use minimald_rpc::{Errorable, PreviewPrune};

    // The daemon checks each box's work first, within the checks' budget.
    let preview = match client
        .oneshot_rpc_with_deadline::<PreviewPrune>(
            request,
            minimal_client::RPC_TIMEOUT + minimald_rpc::PRUNE_CHECKS_BUDGET,
        )
        .await
        .context("PreviewPrune RPC failed")?
    {
        Errorable::Ok(preview) => preview,
        Errorable::Err { error } => bail!("{error}"),
    };
    Ok(preview)
}

/// Prunes the host `client` serves with `request`, adds one line for each
/// box it removed to `out` and prints one for each it did not on stderr, and
/// retires the row or the name hold each removed box leaves on the VM host
/// daemon. Returns how many boxes it removed and how many it did not.
pub(crate) async fn prune_host(
    client: &mut client::Client,
    host: &crate::cmd::list::LocalHost,
    out: &mut Vec<String>,
    kept: &mut Vec<minimald_rpc::PruneKept>,
    request: minimald_rpc::PruneBoxesRequest,
) -> Result<(usize, usize), anyhow::Error> {
    use minimald_rpc::{Errorable, PruneBoxes};

    // The records of the boxes a prune can remove carry the pair each box's
    // registration handed back, which the withdrawal after the prune
    // presents. The prune reaps the boxes all the same without them.
    let mut addresses = std::collections::HashMap::new();
    if host.provider == crate::cmd::list::LOCAL_MINVMD_PROVIDER {
        for entry in list_box_records(client, None).await.unwrap_or_default() {
            if entry.state == "stopped" || entry.state == "exited" {
                let record = get_session_record(client, &entry.box_id.to_string())
                    .await
                    .ok()
                    .and_then(|resp| resp.record);
                addresses.insert(
                    entry.box_id,
                    (
                        record.as_ref().and_then(|r| r.box_addresses),
                        record.as_ref().and_then(|r| r.box_id),
                    ),
                );
            }
        }
    }
    // The daemon checks each box's work before its reap, within the
    // checks' budget, so the reaps keep the time they had without it.
    let pruned = match client
        .oneshot_rpc_with_deadline::<PruneBoxes>(
            request,
            minimal_client::RPC_TIMEOUT + minimald_rpc::PRUNE_CHECKS_BUDGET,
        )
        .await
        .context("PruneBoxes RPC failed")?
    {
        Errorable::Ok(pruned) => pruned,
        Errorable::Err { error } => bail!("{error}"),
    };
    let control_sock = box_host_control_sock(host);
    for entry in &pruned.reaped {
        let name = entry.name.as_deref();
        let (box_addresses, box_id) = addresses.get(&entry.box_id).copied().unwrap_or_default();
        let row_id = box_addresses.and(box_id);
        withdraw_box_row(control_sock.clone(), name, box_addresses, row_id).await;
        release_held_box_name(control_sock.clone(), entry.box_id, name, box_addresses).await;
    }
    write_prune_lines(out, &pruned);
    kept.extend(pruned.kept);
    Ok((pruned.reaped.len(), pruned.failed.len()))
}

/// The lines `min box prune` prints for one host's answer `pruned`: one on
/// `out` for each box it removed, and one on stderr for each it did not.
fn write_prune_lines(out: &mut Vec<String>, pruned: &minimald_rpc::PruneBoxesResponse) {
    for entry in &pruned.reaped {
        out.push(match &entry.name {
            Some(name) => format!("Removed {name} ({}).", entry.box_id),
            None => format!("Removed {}.", entry.box_id),
        });
    }
    for failure in &pruned.failed {
        eprintln!("Could not remove {}: {}", failure.box_id, failure.error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// N138 (gominimal/minimal#4258): a refusal of `min session rm` or
    /// `min task rm` names the removal the person typed.
    #[test]
    fn rm_refusal_names_the_typed_verb() {
        assert_eq!(
            BoxRunningRefusal::new("web")
                .typed("session rm")
                .to_string(),
            "web is running. Stop it with min box stop web, \
             or remove it now with min session rm web --force."
        );
        let at_risk = BoxRunningRefusal::work_at_risk("job", vec!["  a.txt".to_owned()], true)
            .typed("task rm")
            .to_string();
        assert!(
            at_risk.ends_with("Run min task rm job --force to remove it anyway."),
            "{at_risk}"
        );
        let unchecked = BoxRunningRefusal::unchecked("job", None)
            .typed("task rm")
            .to_string();
        assert!(
            unchecked.ends_with("Run min task rm job --force to remove it anyway."),
            "{unchecked}"
        );
        assert!(
            BoxRunningRefusal::new("web")
                .to_string()
                .ends_with("min box rm web --force."),
            "box rm keeps its own verb"
        );
    }

    /// The id of the box the host lists under `name`.
    async fn listed_id(client: &mut client::Client, name: &str) -> boxes::SessionId {
        list_box_records(client, None)
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.name.as_deref() == Some(name))
            .expect("the box is listed")
            .box_id
    }

    /// A daemon on a fresh socket, with a client connected to it, and a
    /// configured box for each name in `names`.
    async fn daemon_with_boxes(
        names: &[&str],
    ) -> (
        minimald::test_harness::TestServer,
        tempfile::TempDir,
        tempfile::TempDir,
        client::Client,
    ) {
        let dir = tempfile::TempDir::new().unwrap();
        let ssh_sock = dir.path().join("ssh.sock");
        let server = minimald::test_harness::TestServer::new().await;
        server.listen_on_uds(&ssh_sock).await;
        let project = tempfile::TempDir::new().unwrap();
        let mut daemon = server.connect().await;
        for name in names {
            minimald::test_harness::create_configured_box(
                &mut daemon,
                name,
                project.path().to_str().unwrap(),
            )
            .await;
        }
        let client = client::Client::connect(&ssh_sock).await.unwrap();
        (server, dir, project, client)
    }

    /// The state the host lists for the box named `name`, or `None` when
    /// the host keeps no box of that name.
    async fn listed_state(client: &mut client::Client, name: &str) -> Option<String> {
        list_box_records(client, None)
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.name.as_deref() == Some(name))
            .map(|entry| entry.state)
    }

    /// The daemon's log lines for the stop it served of box `id` with
    /// `force`. The daemon logs each stop it served with its `force` flag.
    fn served_stops(log: &str, id: boxes::SessionId, force: bool) -> usize {
        log.lines()
            .filter(|line| {
                line.contains("session stopped")
                    && line.contains(&format!("session_id={id}"))
                    && line.contains(&format!("force={force}"))
            })
            .count()
    }

    // BCLI-059: `min box stop` stops the box as BOX-013 defines, and asks
    // for the forced stop under `--force`.
    #[tokio::test]
    async fn box_stop_stops_as_box_013_force_forces() {
        let log = minimald::test_harness::captured_log();
        let (_server, _dir, _project, mut client) = daemon_with_boxes(&["web", "api"]).await;
        assert_eq!(
            listed_state(&mut client, "web").await.as_deref(),
            Some("running")
        );

        let mut out = Vec::new();
        let web = listed_id(&mut client, "web").await;
        stop_listed_box(&mut client, &mut out, web, "web", false)
            .await
            .expect("the graceful stop succeeds");
        assert_eq!(String::from_utf8(out).unwrap(), "Stopped web.\n");
        assert_eq!(
            listed_state(&mut client, "web").await.as_deref(),
            Some("stopped")
        );

        let mut out = Vec::new();
        let api = listed_id(&mut client, "api").await;
        stop_listed_box(&mut client, &mut out, api, "api", true)
            .await
            .expect("the forced stop succeeds");
        assert_eq!(String::from_utf8(out).unwrap(), "Stopped api.\n");
        // A stopped box keeps its record until it is removed.
        assert_eq!(
            listed_state(&mut client, "api").await.as_deref(),
            Some("stopped")
        );

        // #4006: a stop of a box the person names that is already stopped
        // says so, and sends no second stop.
        let mut out = Vec::new();
        let again = stop_named_box(&mut client, &mut out, web, "web", false)
            .await
            .expect("the second stop succeeds");
        assert!(!again);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "web was already stopped.\n"
        );

        // The daemon served a graceful stop of `web` and a forced stop of
        // `api`, and no other stop of either.
        let log = log.contents();
        assert_eq!(served_stops(&log, web, false), 1, "{log}");
        assert_eq!(served_stops(&log, web, true), 0, "{log}");
        assert_eq!(served_stops(&log, api, true), 1, "{log}");
        assert_eq!(served_stops(&log, api, false), 0, "{log}");

        // A box that exited before the stop reached it: the daemon answers
        // `already_exited`, and the line says the stop changed nothing.
        let mut out = Vec::new();
        write_stop_line(
            &mut out,
            "web",
            &minimald_rpc::StopBoxResponse {
                exit_code: Some(0),
                signal: None,
                already_exited: true,
            },
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "web was already stopped.\n"
        );
    }

    // #4279: `min box stop` of a box still being created fails with the
    // host's refusal and prints no line, while the box is `pending` and
    // while it is `materializing`. The create then finishes, the box runs,
    // and a stop stops it.
    #[tokio::test]
    async fn box_stop_of_a_box_being_created_is_refused() {
        use minimald_rpc::CreateSession;
        let (server, _dir, project, mut client) = daemon_with_boxes(&[]).await;
        // The connection that creates the box stays open: the host removes
        // a box whose create was abandoned.
        let mut daemon = server.connect().await;
        let refusal = |id: boxes::SessionId| {
            format!(
                "Box `{id}` is still being created, so it was not stopped. \
                 Run `min box stop {id}` again once `min ls` shows it running."
            )
        };

        let pending = daemon
            .call::<CreateSession>(&minimald::test_harness::create_session_req(
                "slow",
                project.path().to_str().unwrap(),
            ))
            .await
            .unwrap()
            .id;
        assert_eq!(
            listed_state(&mut client, "slow").await.as_deref(),
            Some("pending")
        );
        let mut out = Vec::new();
        let error = stop_named_box(&mut client, &mut out, pending, "slow", false)
            .await
            .expect_err("a pending box is not stopped");
        assert_eq!(error.to_string(), refusal(pending));
        assert_eq!(
            error
                .downcast_ref::<BoxBeingCreatedRefusal>()
                .map(|_| BoxBeingCreatedRefusal::EXIT_CODE),
            Some(2),
            "the refusal ends min box stop with exit 2"
        );
        assert!(out.is_empty(), "no stop line: {out:?}");

        let materializing = minimald::test_harness::create_unfinalized_box(
            &mut daemon,
            "big",
            project.path().to_str().unwrap(),
        )
        .await;
        assert_eq!(
            listed_state(&mut client, "big").await.as_deref(),
            Some("materializing")
        );
        let mut out = Vec::new();
        let error = stop_named_box(&mut client, &mut out, materializing, "big", false)
            .await
            .expect_err("a materializing box is not stopped");
        assert_eq!(error.to_string(), refusal(materializing));
        assert!(out.is_empty(), "no stop line: {out:?}");
        assert_eq!(
            listed_state(&mut client, "big").await.as_deref(),
            Some("materializing")
        );

        minimald::test_harness::finalize_configured_box(&mut daemon, materializing).await;
        assert_eq!(
            listed_state(&mut client, "big").await.as_deref(),
            Some("running")
        );
        let mut out = Vec::new();
        stop_named_box(&mut client, &mut out, materializing, "big", false)
            .await
            .expect("a running box stops");
        assert_eq!(String::from_utf8(out).unwrap(), "Stopped big.\n");
        assert_eq!(
            listed_state(&mut client, "big").await.as_deref(),
            Some("stopped")
        );
    }

    // BCLI-060: `min box rm` reaps the box as BOX-019 defines, and asks for
    // the forced reap under `--force`.
    #[tokio::test]
    async fn box_rm_reaps_as_box_019_force_forces() {
        let (_server, _dir, _project, mut client) = daemon_with_boxes(&["web", "api"]).await;

        // A stopped box is removed without `--force`.
        let web = listed_id(&mut client, "web").await;
        stop_listed_box(&mut client, &mut Vec::new(), web, "web", false)
            .await
            .expect("the stop succeeds");
        let removed = rm_listed_box(&mut client, web, "web", false)
            .await
            .expect("a stopped box is removed");
        // The caller retires the row or name hold by this name.
        assert_eq!(removed.name.as_deref(), Some("web"));
        assert_eq!(listed_state(&mut client, "web").await, None);

        // A running box is removed under `--force`.
        assert_eq!(
            listed_state(&mut client, "api").await.as_deref(),
            Some("running")
        );
        let api = listed_id(&mut client, "api").await;
        let removed = rm_listed_box(&mut client, api, "api", true)
            .await
            .expect("a forced removal of a running box succeeds");
        assert_eq!(removed.name.as_deref(), Some("api"));
        assert_eq!(listed_state(&mut client, "api").await, None);
    }

    // BCLI-004: `min box rm` of a running box without `--force` is refused
    // with exit 2, naming `--force`, and the box keeps running.
    #[tokio::test]
    async fn rm_running_box_refuses_naming_force() {
        let (_server, _dir, _project, mut client) = daemon_with_boxes(&["web"]).await;

        let id = listed_id(&mut client, "web").await;
        let err = rm_listed_box(&mut client, id, "web", false)
            .await
            .expect_err("a running box is refused without --force");
        let refusal = err
            .downcast_ref::<BoxRunningRefusal>()
            .expect("the refusal is typed");
        assert_eq!(
            refusal.to_string(),
            "web is running. Stop it with min box stop web, \
             or remove it now with min box rm web --force."
        );
        assert_eq!(
            listed_state(&mut client, "web").await.as_deref(),
            Some("running")
        );

        // A box that starts between the listing and the reap gets the
        // daemon's own answer. Send the unforced reap straight to the daemon
        // and check that the client maps that answer to the same refusal.
        let answer = client
            .oneshot_rpc::<minimald_rpc::ReapBox>(box_rm_request(id, false))
            .await
            .expect("the ReapBox RPC answers");
        let minimald_rpc::Errorable::Err { error } = answer else {
            panic!("the daemon refuses an unforced reap of a running box");
        };
        assert!(
            reap_error_is_running(false, &error),
            "the daemon's running-box answer maps to the refusal: {error}"
        );
        assert!(!reap_error_is_running(true, &error));
        assert_eq!(
            listed_state(&mut client, "web").await.as_deref(),
            Some("running")
        );
    }

    // BCLI-058: `min box rename` renames the box as BOX-010 defines. A name
    // another box holds is refused with exit 2. These boxes record no
    // creator, so the caller may not read the holder, and the refusal names
    // only the name (BOX-163). The reserved name `self` is refused too.
    #[tokio::test]
    async fn box_rename_renames_as_box_010() {
        let log = minimald::test_harness::captured_log();
        let (_server, _dir, _project, mut client) = daemon_with_boxes(&["web", "api"]).await;

        let web = listed_id(&mut client, "web").await;
        let mut out = Vec::new();
        rename_listed_box(&mut client, &mut out, web, "web", Some("web"), "front")
            .await
            .expect("the rename succeeds");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("Renamed box web ({web}) to front.\n")
        );
        assert_eq!(listed_state(&mut client, "web").await, None);
        assert_eq!(listed_id(&mut client, "front").await, web);
        assert!(
            log.contents().contains("renamed a box"),
            "{}",
            log.contents()
        );

        // The running box `front` holds the name, so `api` cannot take it.
        // Its record names no creator, so the refusal hides it.
        let api = listed_id(&mut client, "api").await;
        let mut out = Vec::new();
        let err = rename_listed_box(&mut client, &mut out, api, "api", Some("api"), "front")
            .await
            .expect_err("a held name is refused");
        let refusal = err
            .downcast_ref::<BoxRenameRefusal>()
            .unwrap_or_else(|| panic!("the refusal is typed: {err:#}"));
        assert_eq!(refusal.exit_code(), 2);
        assert_eq!(
            refusal.to_string(),
            "The name `front` is taken. Choose another name."
        );
        assert!(out.is_empty());
        assert_eq!(listed_id(&mut client, "api").await, api);

        // `self` is reserved.
        let err = rename_listed_box(
            &mut client,
            &mut Vec::new(),
            api,
            "api",
            Some("api"),
            "self",
        )
        .await
        .expect_err("`self` is refused");
        let refusal = err
            .downcast_ref::<BoxRenameRefusal>()
            .unwrap_or_else(|| panic!("the refusal is typed: {err:#}"));
        assert_eq!(refusal.exit_code(), 2, "{err:#}");

        // Any other daemon error is not the refusal.
        assert_eq!(
            BoxRenameRefusal::from_error("session is already named `api`"),
            None
        );
    }

    // BCLI-058, BOX-007: `min box rename` to a name that breaks a naming
    // rule ends with exit 2, a usage error, and the box keeps its name. The
    // daemon refuses it before it reads any other box.
    #[tokio::test]
    async fn box_rename_bad_name_exits_2() {
        let (_server, _dir, _project, mut client) = daemon_with_boxes(&["web"]).await;
        let web = listed_id(&mut client, "web").await;
        for bad in [
            "self",
            "LOCALHOST",
            "a b",
            "-web",
            "0192f3c4-5d6e-7f80-9a1b-2c3d4e5f6a7b",
        ] {
            let mut out = Vec::new();
            let err = rename_listed_box(&mut client, &mut out, web, "web", Some("web"), bad)
                .await
                .expect_err(bad);
            let refusal = err
                .downcast_ref::<BoxRenameRefusal>()
                .unwrap_or_else(|| panic!("{bad}: the refusal is typed: {err:#}"));
            assert_eq!(refusal.exit_code(), 2, "{bad}: {err:#}");
            assert_eq!(refusal.exit_code(), BoxRenameRefusal::NAME_RULE_EXIT_CODE);
            let text = refusal.to_string();
            assert!(text.starts_with("Cannot name a box `"), "{text}");
            assert!(text.ends_with(" Choose another name."), "{text}");
            assert!(out.is_empty());
        }
        assert_eq!(listed_id(&mut client, "web").await, web);
    }

    // BCLI-061: `min box prune` asks for BOX-021's prune, with the
    // `older-than` selector for `--older-than` and the `parent` selector for
    // `--parent`. A running box is never removed.
    #[tokio::test]
    async fn box_prune_flags_map_to_box_021_selectors() {
        // The flags map to the selectors.
        let parent = boxes::SessionId::from_bytes([7; 16]);
        let age = crate::cli::parse_box_age("7d").unwrap();
        assert_eq!(age.as_secs(), 7 * 86_400);
        assert_eq!(
            box_prune_request(Some(age), Some(parent), false),
            minimald_rpc::PruneBoxesRequest {
                older_than_secs: Some(7 * 86_400),
                parent: Some(parent),
                force: false,
            }
        );
        assert_eq!(
            box_prune_request(None, None, false),
            minimald_rpc::PruneBoxesRequest::default()
        );
        // The terminal question names every selector it was given.
        assert_eq!(
            prune_question(None, None),
            "Remove every stopped or exited box?"
        );
        assert_eq!(
            prune_question(None, Some("api")),
            "Remove every stopped or exited child box of api?"
        );
        assert_eq!(
            prune_question(Some(age), None),
            "Remove every box that stopped or exited at least 7d ago?"
        );
        assert_eq!(
            prune_question(crate::cli::parse_box_age("90s").ok(), Some("api")),
            "Remove every child box of api that stopped or exited at least 90s ago?"
        );
        for (arg, secs) in [("12h", 43_200), ("30m", 1_800), ("90s", 90), ("0d", 0)] {
            assert_eq!(crate::cli::parse_box_age(arg).unwrap().as_secs(), secs);
        }
        for bad in ["", "7", "d", "7y", "-1d", "1.5h"] {
            let err = crate::cli::parse_box_age(bad).expect_err(bad);
            assert!(err.contains("such as 7d, 12h, 30m or 90s"), "{err}");
        }

        let (_server, dir, _project, mut client) = daemon_with_boxes(&["web", "api", "db"]).await;
        let host = crate::cmd::list::LocalHost {
            provider: crate::cmd::list::LOCAL_PROVIDER,
            host: "local0".to_owned(),
            sock: dir.path().join("ssh.sock"),
            selected: true,
        };
        let web = listed_id(&mut client, "web").await;
        let api = listed_id(&mut client, "api").await;
        for id in [web, api] {
            stop_listed_box(&mut client, &mut Vec::new(), id, "box", false)
                .await
                .expect("the stop succeeds");
        }

        // The boxes stopped just now, so an hour's age matches none.
        let mut out = Vec::new();
        let pruned = prune_host(
            &mut client,
            &host,
            &mut out,
            &mut Vec::new(),
            box_prune_request(Some(std::time::Duration::from_secs(3_600)), None, false),
        )
        .await
        .expect("the prune succeeds");
        assert_eq!(pruned, (0, 0));
        assert!(out.is_empty());

        // No box is a child of `db`, so its parent selector matches none.
        let db = listed_id(&mut client, "db").await;
        let pruned = prune_host(
            &mut client,
            &host,
            &mut Vec::new(),
            &mut Vec::new(),
            box_prune_request(None, Some(db), false),
        )
        .await
        .expect("the prune succeeds");
        assert_eq!(pruned, (0, 0));
        assert_eq!(
            listed_state(&mut client, "web").await.as_deref(),
            Some("stopped")
        );

        // With no selector, every stopped box goes, and the running one stays.
        let mut out = Vec::new();
        let pruned = prune_host(
            &mut client,
            &host,
            &mut out,
            &mut Vec::new(),
            box_prune_request(None, None, true),
        )
        .await
        .expect("the prune succeeds");
        assert_eq!(pruned, (2, 0));
        let mut lines: Vec<String> = out;
        lines.sort();
        let mut want = vec![
            format!("Removed api ({api})."),
            format!("Removed web ({web})."),
        ];
        want.sort();
        assert_eq!(lines, want);
        assert_eq!(listed_state(&mut client, "web").await, None);
        assert_eq!(listed_state(&mut client, "api").await, None);
        assert_eq!(
            listed_state(&mut client, "db").await.as_deref(),
            Some("running")
        );
    }

    // BCLI-061: a host that `min box prune` cannot prune does not stop the
    // prune. The other hosts are still pruned, the failed host is named with
    // its reason, and the command ends with an error that counts it.
    #[tokio::test]
    async fn box_prune_goes_on_past_a_failed_host() {
        let (_server, dir, _project, mut client) = daemon_with_boxes(&["web", "db"]).await;
        let web = listed_id(&mut client, "web").await;
        stop_listed_box(&mut client, &mut Vec::new(), web, "box", false)
            .await
            .expect("the stop succeeds");

        // A host whose socket accepts and then closes: its probe fails.
        let broken_sock = dir.path().join("broken.sock");
        let listener = tokio::net::UnixListener::bind(&broken_sock).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let hosts = vec![
            crate::cmd::list::LocalHost {
                provider: crate::cmd::list::LOCAL_PROVIDER,
                host: "broken0".to_owned(),
                sock: broken_sock,
                selected: false,
            },
            crate::cmd::list::LocalHost {
                provider: crate::cmd::list::LOCAL_PROVIDER,
                host: "local0".to_owned(),
                sock: dir.path().join("ssh.sock"),
                selected: true,
            },
        ];

        let mut out = Vec::new();
        let tally = prune_hosts(
            hosts,
            false,
            box_prune_request(None, None, false),
            PruneMode::Remove,
        )
        .await
        .expect("a failed host does not end the walk");
        for line in &tally.lines {
            writeln!(out, "{line}").unwrap();
        }
        assert_eq!((tally.reaped, tally.failed, tally.pruned_hosts), (1, 0, 1));
        assert_eq!(tally.failed_hosts.len(), 1);
        assert_eq!(tally.failed_hosts[0].0, "broken0");
        assert_eq!(
            String::from_utf8(out.clone()).unwrap(),
            format!("Removed web ({web}).\n")
        );
        assert_eq!(listed_state(&mut client, "web").await, None);
        assert_eq!(
            listed_state(&mut client, "db").await.as_deref(),
            Some("running")
        );

        let mut err = Vec::new();
        let summary = finish_prune(&tally, PruneSelectors::default(), &mut out, &mut err)
            .expect_err("a host failed");
        let err = String::from_utf8(err).unwrap();
        assert!(err.starts_with("Could not prune host broken0: "), "{err}");
        assert_eq!(err.lines().count(), 1, "{err}");
        assert_eq!(summary.to_string(), "Prune failed on 1 of 2 hosts.");

        // The box count says "box" for one.
        let one_failed = PruneTally {
            failed: 1,
            pruned_hosts: 1,
            ..PruneTally::default()
        };
        let summary = finish_prune(
            &one_failed,
            PruneSelectors::default(),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect_err("a box failed");
        assert_eq!(summary.to_string(), "Prune could not remove 1 of 1 box.");
    }

    // BCLI-005: off a terminal, or under `--no-input`, `min box prune`
    // without `--yes` is refused with exit 2, naming `--yes`. On a terminal
    // it asks, and `--yes` prunes without asking.
    #[test]
    fn prune_off_tty_needs_yes() {
        assert_eq!(prune_gate(false, false, false), Err(PruneNeedsYes));
        assert_eq!(prune_gate(false, true, true), Err(PruneNeedsYes));
        assert_eq!(prune_gate(false, false, true), Ok(PruneGate::Confirm));
        assert_eq!(prune_gate(true, false, false), Ok(PruneGate::Proceed));
        assert_eq!(prune_gate(true, true, true), Ok(PruneGate::Proceed));
        assert_eq!(PruneNeedsYes::EXIT_CODE, 2);
        assert_eq!(
            PruneNeedsYes.to_string(),
            "Prune removes boxes. Pass --yes to confirm, or --dry-run to see what it would remove."
        );
    }

    /// A check failure prints a control character in its path escaped.
    #[test]
    fn check_failure_escapes_control_characters() {
        let failure = super::CheckFailure {
            path: "/s/boxes/web/tree/\u{1b}[2Jlocked".to_owned(),
            error: "permission denied".to_owned(),
        };
        assert_eq!(
            failure.sentence(),
            "Checking /s/boxes/web/tree/\\u{1b}[2Jlocked failed: permission denied."
        );
        let plain = super::CheckFailure {
            path: "/s/boxes/web/tree/my dir".to_owned(),
            error: "permission denied.".to_owned(),
        };
        assert_eq!(
            plain.sentence(),
            "Checking /s/boxes/web/tree/my dir failed: permission denied."
        );
    }
}
