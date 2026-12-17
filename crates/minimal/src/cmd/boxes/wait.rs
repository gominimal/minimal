//! `min box wait`: waits until a box ends and gives back its exit code. A box ended by its own
//! timeout and a wait that `--timeout` ran out on both end with 124.

use super::*;

const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);

/// 128 plus SIGKILL, the shell's code for a killed process.
pub(crate) const ORPHANED_STOP_EXIT_CODE: i32 = 137;

/// Ends the command with exit 124. The machine-mode `code` is `timeout` for a box's own timeout
/// and `wait_timeout` for a `--timeout` that ran out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxTimedOut {
    code: &'static str,
    message: String,
    hint: String,
    /// The command already printed this on stderr, so human mode adds no `error:` line.
    printed: bool,
    problem: Option<Box<crate::human_output::Problem>>,
    parts: Option<Box<WaitParts>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WaitParts {
    name: Option<String>,
    id: String,
    exec_id: Option<String>,
    after: String,
}

impl BoxTimedOut {
    /// The exit code, as `timeout(1)` gives it.
    pub const EXIT_CODE: u8 = 124;

    #[must_use]
    pub fn ended(target: &str) -> Self {
        Self {
            code: "timeout",
            message: format!("{target} ran for longer than its timeout and was stopped."),
            hint: String::new(),
            printed: false,
            problem: None,
            parts: None,
        }
    }

    #[must_use]
    pub fn waited(name: Option<&str>, id: &str, after: &str) -> Self {
        let named = box_label(name, id);
        Self {
            code: "wait_timeout",
            message: format!("Stopped waiting after {after}. Box {named} has not ended."),
            hint: format!(
                "Run `min box wait {id}` to wait again, or `min box stop {id}` to stop it."
            ),
            printed: false,
            problem: Some(Box::new(wait_problem(name, id, None, after, true))),
            parts: Some(Box::new(WaitParts {
                name: name.map(str::to_owned),
                id: id.to_owned(),
                exec_id: None,
                after: after.to_owned(),
            })),
        }
    }

    #[must_use]
    pub fn waited_exec(name: Option<&str>, id: &str, exec_id: &str, after: &str) -> Self {
        let named = box_label(name, id);
        Self {
            code: "wait_timeout",
            message: format!(
                "Stopped waiting after {after}. Exec {exec_id} in box {named} has not ended."
            ),
            hint: format!(
                "Run `min box wait {id} --exec {exec_id}` to wait again, \
                 or `min box stop {id} --exec {exec_id}` to stop it."
            ),
            printed: false,
            problem: Some(Box::new(wait_problem(name, id, Some(exec_id), after, true))),
            parts: Some(Box::new(WaitParts {
                name: name.map(str::to_owned),
                id: id.to_owned(),
                exec_id: Some(exec_id.to_owned()),
                after: after.to_owned(),
            })),
        }
    }

    /// The next steps name the box by its id, because its name is ambiguous across the local hosts
    /// and `min box wait <name>` would be refused.
    #[must_use]
    pub fn steps_by_id(mut self) -> Self {
        if let Some(parts) = &self.parts {
            self.problem = Some(Box::new(wait_problem(
                parts.name.as_deref(),
                &parts.id,
                parts.exec_id.as_deref(),
                &parts.after,
                false,
            )));
        }
        self
    }

    #[must_use]
    pub fn code(&self) -> &'static str {
        self.code
    }

    #[must_use]
    pub fn already_printed(mut self) -> Self {
        self.printed = true;
        self
    }

    #[must_use]
    pub fn is_printed(&self) -> bool {
        self.printed
    }

    pub fn problem(&self) -> Option<crate::human_output::Problem> {
        self.problem.as_deref().cloned()
    }

    #[must_use]
    pub fn hint(&self) -> &str {
        &self.hint
    }
}

impl std::fmt::Display for BoxTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BoxTimedOut {}

fn box_label(name: Option<&str>, id: &str) -> String {
    match name {
        Some(name) if !name.is_empty() => format!("{name} ({id})"),
        _ => id.to_owned(),
    }
}

fn wait_problem(
    name: Option<&str>,
    id: &str,
    exec_id: Option<&str>,
    after: &str,
    steps_by_name: bool,
) -> crate::human_output::Problem {
    let address = match name {
        Some(name) if !name.is_empty() => crate::human_errors::printable(name),
        _ => id.to_owned(),
    };
    let step = if steps_by_name {
        address.clone()
    } else {
        id.to_owned()
    };
    let (what, exec) = match exec_id {
        Some(exec_id) => (
            format!("exec {exec_id} in {address}"),
            format!(" --exec {exec_id}"),
        ),
        None => (address.clone(), String::new()),
    };
    crate::human_output::Problem::new(format!("{what} is still running after {after}."))
        .then(format!("min box wait {step}{exec}"), "keep waiting")
        .then(format!("min box stop {step}{exec}"), "stop it")
}

/// A lookup that fails or does not answer inside [`NAME_LOOKUP_LIMIT`] counts as ambiguous, so the
/// steps fall back to the id.
pub(crate) async fn name_addresses_only(
    hosts: Vec<crate::cmd::list::LocalHost>,
    name: Option<&str>,
    id: boxes::SessionId,
) -> bool {
    let Some(name) = name.filter(|name| !name.is_empty()) else {
        return true;
    };
    matches!(
        tokio::time::timeout(NAME_LOOKUP_LIMIT, resolve_box_on_hosts(hosts, name, "box wait")).await,
        Ok(Ok(resolved)) if resolved.box_id == id
    )
}

/// The wait's own deadline already passed, so the name lookup must not hold the exit.
const NAME_LOOKUP_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

async fn box_name_on(host: &crate::cmd::list::LocalHost, id: boxes::SessionId) -> Option<String> {
    use minimald_rpc::{Errorable, ShowBox, ShowBoxRequest};

    let lookup = async {
        let mut client = box_host_client(host).await.ok()?;
        match client.oneshot_rpc::<ShowBox>(ShowBoxRequest { id }).await {
            Ok(Errorable::Ok(shown)) => shown.record.name,
            _ => None,
        }
    };
    tokio::time::timeout(NAME_LOOKUP_LIMIT, lookup)
        .await
        .ok()
        .flatten()
}

/// A `stopped` record with neither exit code nor signal gives 137. An `exited` record with neither
/// is not one the daemon writes and gives 1.
pub(crate) fn wait_exit(
    record: &minimald_rpc::BoxListingEntry,
    target: &str,
) -> Option<Result<i32, BoxTimedOut>> {
    let stopped = match record.state.as_str() {
        "stopped" => true,
        "exited" => false,
        _ => return None,
    };
    if record.reason.as_deref() == Some(boxes::core::record::EndReason::Timeout.name()) {
        return Some(Err(BoxTimedOut::ended(target)));
    }
    Some(Ok(match (record.exit_code, record.signal) {
        (Some(code), _) => code,
        (None, Some(signal)) => 128_i32.saturating_add(signal),
        (None, None) if stopped => ORPHANED_STOP_EXIT_CODE,
        (None, None) => 1,
    }))
}

fn wait_label(after: std::time::Duration) -> String {
    if after.subsec_nanos() == 0 {
        format!("{}s", after.as_secs())
    } else {
        format!("{}ms", after.as_millis())
    }
}

async fn show_box(
    client: &mut client::Client,
    id: boxes::SessionId,
    target: &str,
) -> Result<minimald_rpc::ShowBoxResponse, anyhow::Error> {
    use minimald_rpc::{Errorable, ShowBox, ShowBoxRequest};

    match client
        .oneshot_rpc::<ShowBox>(ShowBoxRequest { id })
        .await
        .context("ShowBox RPC failed")?
    {
        Errorable::Ok(shown) => Ok(shown),
        Errorable::Err { error } if error.starts_with(minimald_rpc::UNKNOWN_SESSION_ID_LEAD) => {
            // The box was removed after the address resolved.
            tracing::info!(verb = "box wait", box_id = %id, outcome = "not found");
            Err(BoxAddressRefusal::NotFound {
                address: target.to_owned(),
            }
            .into())
        }
        Errorable::Err { error } => {
            tracing::info!(verb = "box wait", box_id = %id, outcome = "error", "{error}");
            bail!("{error}")
        }
    }
}

async fn copy_after_end(
    client: &mut client::Client,
    id: boxes::SessionId,
    shown: &minimald_rpc::ShowBoxResponse,
    ended: Result<i32, BoxTimedOut>,
    target: &str,
    here: Option<&paths::HostAbsPath>,
) -> Result<i32, BoxTimedOut> {
    // Copies only into the command's own project. A skipped export turns the code 0 of an
    // entrypoint that exited by itself into 125. `copy_box_exports` claims each export first, so a
    // later wait returns 125 only for an export with no result on the record.
    let root = shown.record.project_root.as_ref();
    let outcomes = copy_box_exports(
        client,
        id,
        shown.record.name.as_deref().unwrap_or(target),
        root.map(|root| std::path::Path::new(root.as_str())),
        here.map(|here| std::path::Path::new(here.as_str())),
        &mut std::io::stderr(),
    )
    .await;
    match ended {
        Ok(code) => {
            let exited_clean = shown.record.state == "exited" && shown.record.exit_code == Some(0);
            let code = exit_code_after_exports(code, exited_clean, &outcomes);
            tracing::info!(verb = "box wait", box_id = %id, exit_code = code, outcome = "ended");
            Ok(code)
        }
        Err(timed_out) => {
            tracing::info!(verb = "box wait", box_id = %id, outcome = "box timeout");
            Err(timed_out)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct BoxEnds {
    pub count: u64,
    /// In milliseconds since the Unix epoch.
    pub last_at: Option<u64>,
}

pub(crate) async fn box_ends(client: &mut client::Client, id: boxes::SessionId) -> Option<BoxEnds> {
    use minimald_rpc::ReadEventsUpdate;

    let mut lines = match client.read_box_events(id, false).await {
        Ok(lines) => lines,
        Err(e) => {
            tracing::info!(box_id = %id, "box ends: open the events read: {e:#}");
            return None;
        }
    };
    let mut ends = BoxEnds::default();
    loop {
        let line = match lines.next_line().await {
            Ok(Some(line)) => line,
            Ok(None) => {
                tracing::info!(box_id = %id, "box ends: the events read ended early");
                return None;
            }
            Err(e) => {
                tracing::info!(box_id = %id, "box ends: read the events: {e:#}");
                return None;
            }
        };
        match serde_json_lenient::from_str::<ReadEventsUpdate>(&line) {
            Ok(ReadEventsUpdate::Event { event }) => {
                if event.kind == boxes::events::BoxEventType::Exited {
                    ends.count += 1;
                    ends.last_at = Some(event.ts);
                }
            }
            Ok(ReadEventsUpdate::Done) => return Some(ends),
            Ok(other) => {
                tracing::info!(box_id = %id, "box ends: the events read stopped: {other:?}");
                return None;
            }
            Err(e) => {
                tracing::info!(box_id = %id, "box ends: an events line did not parse: {e}");
                return None;
            }
        }
    }
}

#[cfg(test)]
pub(crate) async fn box_wait_on_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    target: &str,
    here: Option<&paths::HostAbsPath>,
    timeout: Option<std::time::Duration>,
    poll: std::time::Duration,
) -> Result<i32, anyhow::Error> {
    let waited = box_wait_all_on_hosts(hosts, &[target.to_owned()], here, timeout, poll).await?;
    let one = waited.into_iter().next().expect("one box for one target");
    tracing::debug!(verb = "box wait", box_id = %one.box_id, "the wait ended");
    one.ended.map_err(Into::into)
}

#[derive(Debug)]
pub(crate) struct BoxWaited {
    pub box_id: boxes::SessionId,
    pub ended: Result<i32, BoxTimedOut>,
    pub record: minimald_rpc::BoxListingEntry,
}

pub(crate) const WAIT_SCHEMA: &str = "min/v1/wait";

#[derive(Debug, serde::Serialize)]
struct WaitObject<'a> {
    schema: &'static str,
    boxes: Vec<WaitedBoxObject<'a>>,
}

#[derive(Debug, serde::Serialize)]
struct WaitedBoxObject<'a> {
    box_id: String,
    name: Option<&'a str>,
    state: &'a str,
    reason: Option<&'a str>,
    exit_code: Option<i32>,
    signal: Option<i32>,
    code: i32,
}

fn waited_code(ended: &Result<i32, BoxTimedOut>) -> i32 {
    match ended {
        Ok(code) => *code,
        Err(_) => i32::from(BoxTimedOut::EXIT_CODE),
    }
}

pub(crate) fn write_wait_output(
    out: &mut impl std::io::Write,
    format: Option<BoxWaitOutputFormat>,
    waited: &[BoxWaited],
) -> std::io::Result<()> {
    let Some(BoxWaitOutputFormat::Json) = format else {
        return Ok(());
    };
    let object = WaitObject {
        schema: WAIT_SCHEMA,
        boxes: waited
            .iter()
            .map(|one| WaitedBoxObject {
                box_id: one.box_id.to_string(),
                name: one.record.name.as_deref(),
                state: &one.record.state,
                reason: one.record.reason.as_deref(),
                exit_code: one.record.exit_code,
                signal: one.record.signal,
                code: waited_code(&one.ended),
            })
            .collect(),
    };
    serde_json_lenient::to_writer(&mut *out, &object)?;
    writeln!(out)?;
    out.flush()
}

/// Exports are copied in the order the boxes ended, so the later end's file stays where two boxes
/// export one path. A wait that runs out copies nothing.
pub(crate) async fn box_wait_all_on_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    targets: &[String],
    here: Option<&paths::HostAbsPath>,
    timeout: Option<std::time::Duration>,
    poll: std::time::Duration,
) -> Result<Vec<BoxWaited>, anyhow::Error> {
    struct Waiting {
        target: String,
        id: boxes::SessionId,
        client: client::Client,
        shown: Option<(minimald_rpc::ShowBoxResponse, Result<i32, BoxTimedOut>)>,
    }

    let mut waiting = Vec::with_capacity(targets.len());
    for target in targets {
        let ResolvedBox {
            host, box_id: id, ..
        } = resolve_box_on_hosts(hosts.clone(), target, "box wait").await?;
        crate::output::record_box_id(&id.to_string());
        let client = box_host_client(&host).await?;
        waiting.push(Waiting {
            target: target.clone(),
            id,
            client,
            shown: None,
        });
    }
    let deadline = timeout.map(|after| (tokio::time::Instant::now() + after, after));
    loop {
        let mut running = None;
        for one in waiting.iter_mut().filter(|one| one.shown.is_none()) {
            let shown = show_box(&mut one.client, one.id, &one.target).await?;
            match wait_exit(&shown.record, &one.target) {
                Some(ended) => one.shown = Some((shown, ended)),
                None => {
                    running.get_or_insert((one.id, shown.record.name));
                }
            }
        }
        let Some((id, name)) = running else { break };
        let mut pause = poll;
        if let Some((at, after)) = deadline {
            let now = tokio::time::Instant::now();
            if now >= at {
                tracing::info!(verb = "box wait", box_id = %id, outcome = "wait timeout");
                let timed_out =
                    BoxTimedOut::waited(name.as_deref(), &id.to_string(), &wait_label(after));
                return Err(
                    if name_addresses_only(hosts.clone(), name.as_deref(), id).await {
                        timed_out
                    } else {
                        timed_out.steps_by_id()
                    }
                    .into(),
                );
            }
            pause = pause.min(at - now);
        }
        tokio::time::sleep(pause).await;
    }
    // A box whose events are not readable goes last, and boxes with one time keep the order of
    // `targets`.
    let several = waiting.len() > 1;
    let mut ordered = Vec::with_capacity(waiting.len());
    for mut one in waiting {
        let mut ended_at = u64::MAX;
        if several && let Some(ends) = box_ends(&mut one.client, one.id).await {
            ended_at = ends.last_at.unwrap_or(u64::MAX);
        }
        ordered.push((ended_at, one));
    }
    ordered.sort_by_key(|(ended_at, _)| *ended_at);
    let mut waited = Vec::with_capacity(ordered.len());
    for (ended_at, mut one) in ordered {
        let (shown, ended) = one.shown.take().expect("every box ended");
        tracing::info!(verb = "box wait", box_id = %one.id, ended_at, "copying exports in the order of the ends");
        let ended = copy_after_end(&mut one.client, one.id, &shown, ended, &one.target, here).await;
        waited.push(BoxWaited {
            box_id: one.id,
            ended,
            record: shown.record,
        });
    }
    Ok(waited)
}

pub(crate) async fn box_wait_exec_on_hosts<E>(
    hosts: Vec<crate::cmd::list::LocalHost>,
    target: &str,
    exec_text: &str,
    timeout: Option<std::time::Duration>,
    err: &mut E,
) -> Result<i32, anyhow::Error>
where
    E: tokio::io::AsyncWrite + Unpin,
{
    const VERB: &str = "box wait";
    let mut box_id = None;
    let result = async {
        let exec_id = exec_id_arg(target, exec_text)?;
        let resolved = resolve_box_on_hosts(hosts.clone(), target, VERB).await?;
        box_id = Some(resolved.box_id);
        crate::output::record_box_id(&resolved.box_id.to_string());
        let mut channels = exec_channels_of(&resolved, target).await?;
        let waited = wait_exec_over(&mut channels, target, &exec_id, err);
        match timeout {
            None => waited.await,
            Some(after) => match tokio::time::timeout(after, waited).await {
                Ok(waited) => waited,
                Err(_) => {
                    let name = box_name_on(&resolved.host, resolved.box_id).await;
                    let timed_out = BoxTimedOut::waited_exec(
                        name.as_deref(),
                        &resolved.box_id.to_string(),
                        exec_id.as_str(),
                        &wait_label(after),
                    );
                    Err(
                        if name_addresses_only(hosts, name.as_deref(), resolved.box_id).await {
                            timed_out
                        } else {
                            timed_out.steps_by_id()
                        }
                        .into(),
                    )
                }
            },
        }
    }
    .await;
    record_exec_id_outcome(VERB, box_id, exec_text, &result);
    result
}

pub(crate) fn wait_result_line(
    style: crate::human_output::Style,
    one: &BoxWaited,
    target: &str,
) -> Option<String> {
    let code = *one.ended.as_ref().ok()?;
    let record = &one.record;
    let name = crate::human_errors::printable(record.name.as_deref().unwrap_or(target));
    let words = match (record.state.as_str(), record.exit_code, record.signal) {
        ("stopped", _, _) => format!("{name} was stopped"),
        (_, Some(exit), _) => format!("{name} exited (code {exit})"),
        (_, None, Some(signal)) => format!("{name} ended (signal {signal})"),
        _ => format!("{name} ended"),
    };
    let status = if code == 0 {
        crate::human_output::Status::Success
    } else {
        crate::human_output::Status::Failure
    };
    Some(style.status_line(status, &words))
}

pub async fn cmd_box_wait(global: &GlobalArgs, args: BoxWaitArgs) -> Result<(), anyhow::Error> {
    ensure_daemon(global)?;
    let hosts = crate::cmd::list::local_hosts(global)?;
    let timeout = args.timeout.map(std::time::Duration::from_secs);
    let code = match &args.exec {
        Some(exec) => {
            let mut err = tokio::io::stderr();
            box_wait_exec_on_hosts(hosts, &args.target, exec, timeout, &mut err).await?
        }
        None => {
            let here = crate::attach::cwd_host_path(global)
                .and_then(|cwd| box_list_scope_quiet(cwd.as_ref()))
                .inspect_err(|e| tracing::info!("box wait: no project root here: {e:#}"))
                .ok();
            let target = [args.target.clone()];
            let waited =
                box_wait_all_on_hosts(hosts, &target, here.as_ref(), timeout, POLL_INTERVAL)
                    .await?;
            write_wait_output(&mut std::io::stdout().lock(), args.output, &waited)
                .context(OutputWriteError)?;
            if args.output.is_none() && std::io::stderr().is_terminal() {
                for one in &waited {
                    if let Some(line) = wait_result_line(
                        crate::human_output::Style::for_stderr(),
                        one,
                        &args.target,
                    ) {
                        crate::human_output::to_stderr(&format!("{line}\n"));
                    }
                }
            }
            let one = waited.into_iter().next().expect("one box for one target");
            tracing::debug!(verb = "box wait", box_id = %one.box_id, "the wait ended");
            one.ended?
        }
    };
    if code == 0 {
        Ok(())
    } else {
        Err(Handoff::Exit(code).into())
    }
}
