//! `min finalize-install`: probes each host need (the user-namespace profile, names, the
//! classifier tree, KVM group membership) and carries the missing ones in one privileged script.

use serde::Serialize;

use super::*;

pub(crate) const FINISHED: &str =
    "Every part of the install is finished on this machine; there is nothing to run.";

pub(crate) const PICKED_UP: &str = "Running boxes pick this up on their next start.";

/// A group membership is read at login, so no running process has it yet.
pub(crate) const NEEDS_LOGIN: &str = "KVM group membership starts at your next login: log out \
     and back in, or restart the daemon from a new login.";

/// The error can be `sudo`'s, before any step ran, so the line claims neither that steps ran nor
/// that they did not.
pub(crate) const RUN_FAILED: &str =
    "min finalize-install: the install script ended with an error, shown above.";

pub(crate) const SCRIPT_POINTER: &str =
    "f=$(mktemp) && min finalize-install --show --script > \"$f\" && sudo sh \"$f\"";

pub(crate) const UNDO_SCRIPT_POINTER: &str =
    "f=$(mktemp) && min finalize-install --undo --show --script > \"$f\" && sudo sh \"$f\"";

pub(crate) const CANNOT_HEADING: &str = "can't do on this machine:";

pub(crate) const WAITING: &str = "waiting on a daemon";

pub(crate) const SCHEMA: &str = "min/v1/finalize-install";

const NO_PORT: &str = "no daemon is reachable to report the port its DNS service listens on";

/// One bounded read, so a probe from the installer (`--show --script` in a shell with no timeout
/// of its own) never hangs on a daemon that accepts and does not answer.
const DAEMON_READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

pub(crate) const KVM_ID: &str = "kvm-group";

pub(crate) const TPM_NEEDS_LOGIN: &str = "TPM device group membership starts at your next login: log out and back in, or restart the \
     daemon from a new login.";

pub(crate) const TPM_ID: &str = "tpm-group";

#[cfg(any(test, target_os = "linux"))]
pub(crate) const TPM_ACCESS_NOTE: &str = "`min finalize-install --tpm` adds you to the group \
     that can open this machine's TPM. From your next login, the TPM seals the key of each \
     encrypted file store that Minimal makes, unless its owner hierarchy has a password and it \
     keeps no persistent storage key. The group lets every program you run send the TPM any \
     command, which on a TPM whose owner and lockout hierarchies have no password includes \
     clearing it, and that destroys the other keys sealed to it. The store that exists now keeps \
     its key in a file.";

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn tpm_access_note_over(item: Option<&Item>) -> Option<&'static str> {
    item.filter(|item| item.id == TPM_ID && item.state == ItemState::Missing)
        .map(|_| TPM_ACCESS_NOTE)
}

/// A unit test reads no device of the host it runs on, so it gets no note.
pub(crate) fn tpm_access_note() -> Option<&'static str> {
    #[cfg(all(target_os = "linux", not(test)))]
    {
        tpm_access_note_over(linux::tpm_item_on_this_host().as_ref())
    }
    #[cfg(not(all(target_os = "linux", not(test))))]
    {
        None
    }
}

pub(crate) fn tpm_access_sentence() -> String {
    tpm_access_note()
        .map(|note| format!(" {note}"))
        .unwrap_or_default()
}

const STEP_STATUS_START: &str = "# Each step runs on its own: a step that fails does not stop the steps after it.\n\
     minimal_status=0\n";

const STEP_STATUS_RECORD: &str = ")\n\
     minimal_step=$?\n\
     set -e\n\
     [ \"$minimal_status\" -ne 0 ] || minimal_status=$minimal_step\n";

const STEP_STATUS_END: &str = "\n# The status of the first step that failed, 0 when none did.\n\
     exit \"$minimal_status\"\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ItemState {
    Done,
    Missing,
    Cannot,
    /// Needs a daemon to report a value before the step can be written. Never blocks the other
    /// items.
    Waiting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Item {
    pub id: &'static str,
    pub label: &'static str,
    pub state: ItemState,
    pub today: Option<String>,
    /// `today` as separate lines, when it is a list. The JSON keeps `today`'s single line.
    #[serde(skip)]
    today_list: Vec<String>,
    pub step: Option<String>,
    pub cause: Option<String>,
    #[serde(skip)]
    script: Option<String>,
    /// The id of the item whose block this one runs just ahead of, while that item is missing
    /// too.
    #[serde(skip)]
    script_before: Option<&'static str>,
}

impl Item {
    fn done(id: &'static str, label: &'static str) -> Self {
        Item {
            id,
            label,
            state: ItemState::Done,
            today: None,
            today_list: Vec::new(),
            step: None,
            cause: None,
            script: None,
            script_before: None,
        }
    }

    fn missing(
        id: &'static str,
        label: &'static str,
        today: String,
        step: String,
        script: String,
    ) -> Self {
        Item {
            id,
            label,
            state: ItemState::Missing,
            today: Some(today),
            today_list: Vec::new(),
            step: Some(step),
            cause: None,
            script: Some(script),
            script_before: None,
        }
    }

    fn cannot(id: &'static str, label: &'static str, cause: String) -> Self {
        Item {
            id,
            label,
            state: ItemState::Cannot,
            today: None,
            today_list: Vec::new(),
            step: None,
            cause: Some(cause),
            script: None,
            script_before: None,
        }
    }

    fn waiting(id: &'static str, label: &'static str, cause: String) -> Self {
        Item {
            id,
            label,
            state: ItemState::Waiting,
            today: None,
            today_list: Vec::new(),
            step: None,
            cause: Some(cause),
            script: None,
            script_before: None,
        }
    }
}

#[derive(Serialize)]
struct Report<'a> {
    schema: &'static str,
    finished: bool,
    items: &'a [Item],
}

/// The one source the summary, the JSON and the script render from, so what `--show` names is
/// what a run installs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    pub items: Vec<Item>,
}

impl Plan {
    pub(crate) fn finished(&self) -> bool {
        self.items.iter().all(|item| item.state == ItemState::Done)
    }

    fn missing(&self) -> impl Iterator<Item = &Item> {
        self.items
            .iter()
            .filter(|item| item.state == ItemState::Missing)
    }

    fn cannot(&self) -> impl Iterator<Item = &Item> {
        self.items
            .iter()
            .filter(|item| item.state == ItemState::Cannot)
    }

    pub(crate) fn exit_code(&self) -> i32 {
        i32::from(!self.finished())
    }

    pub(crate) fn adds_kvm_group(&self) -> bool {
        self.missing().any(|item| item.id == KVM_ID)
    }

    pub(crate) fn adds_tpm_group(&self) -> bool {
        self.missing().any(|item| item.id == TPM_ID)
    }

    pub(crate) fn installs_other_items(&self) -> bool {
        self.missing()
            .any(|item| item.id != KVM_ID && item.id != TPM_ID)
    }

    pub(crate) fn script(&self) -> Option<String> {
        let missing: Vec<&Item> = self.missing().collect();
        if missing.is_empty() {
            return None;
        }
        let labels: Vec<&str> = missing.iter().map(|item| item.label).collect();
        let what = format!(
            "Finish the Minimal install on this host: {}",
            labels.join(", ")
        );
        let mut script = crate::resolver::script_header(&what, crate::resolver::FINALIZE_SHOWN_BY);
        let moved = |item: &Item| {
            item.script_before
                .is_some_and(|id| missing.iter().any(|other| other.id == id))
        };
        let mut ordered: Vec<&Item> = Vec::new();
        for item in missing.iter().copied().filter(|item| !moved(item)) {
            ordered.extend(
                missing
                    .iter()
                    .copied()
                    .filter(|early| early.script_before == Some(item.id)),
            );
            ordered.push(item);
        }
        // Each block runs in its own subshell under `set -e`, so a step that refuses ends its own
        // block and not the steps after it. No block reads what another one sets. A block that
        // writes into a root-owned directory checks that directory itself, so a directory one
        // step refuses is refused by every step that writes there.
        let mut body = String::from(STEP_STATUS_START);
        let mut blocks: Vec<&str> = Vec::new();
        for item in ordered {
            let block = item.script.as_deref().unwrap_or_default();
            if blocks.contains(&block) {
                continue;
            }
            blocks.push(block);
            body.push_str("\nset +e\n(\nset -e\n");
            body.push_str(block);
            if !block.ends_with('\n') {
                body.push('\n');
            }
            body.push_str(STEP_STATUS_RECORD);
        }
        body.push_str(STEP_STATUS_END);
        // Defined once at the top level, so every block's subshell inherits it.
        script.push_str(&crate::resolver::with_root_dirs_function(&body));
        Some(script)
    }

    pub(crate) fn summary(&self) -> String {
        self.render(true)
    }

    pub(crate) fn brief(&self) -> String {
        self.render(false)
    }

    fn render(&self, detail: bool) -> String {
        let today_label = if detail { "today: " } else { "" };
        if self.finished() {
            return format!("{FINISHED}\n");
        }
        let mut out = String::from("install status on this machine:\n");
        for item in self
            .items
            .iter()
            .filter(|item| item.state != ItemState::Cannot)
        {
            match item.state {
                ItemState::Done => out.push_str(&format!("  ✓ {}\n", item.label)),
                ItemState::Waiting => out.push_str(&format!(
                    "  ✗ {} — {WAITING} ({})\n",
                    item.label,
                    item.cause.as_deref().unwrap_or_default()
                )),
                _ => {
                    out.push_str(&format!("  ✗ {}\n", item.label));
                    match (&item.today, item.today_list.as_slice()) {
                        (Some(today), []) => {
                            out.push_str(&format!("      {today_label}{today}\n"));
                        }
                        (Some(_), list) => {
                            out.push_str(&format!(
                                "      {today_label}{} thing{} to fix:\n",
                                list.len(),
                                if list.len() == 1 { "" } else { "s" }
                            ));
                            for line in list {
                                out.push_str(&format!("        - {line}\n"));
                            }
                        }
                        (None, _) => {}
                    }
                    if let Some(step) = item.step.as_ref().filter(|_| detail) {
                        out.push_str(&format!("      this step: {step}\n"));
                    }
                }
            }
        }
        let cannot: Vec<&Item> = self.cannot().collect();
        if !cannot.is_empty() {
            out.push_str(CANNOT_HEADING);
            out.push('\n');
            for item in cannot {
                out.push_str(&format!(
                    "  ✗ {} — {}\n",
                    item.label,
                    item.cause.as_deref().unwrap_or_default()
                ));
            }
        }
        out
    }

    pub(crate) fn json(&self) -> String {
        serde_json_lenient::to_string(&Report {
            schema: SCHEMA,
            finished: self.finished(),
            items: &self.items,
        })
        .expect("the report serializes: strings and bools only")
    }
}

/// Without a terminal the run uses `sudo -n` and is refused when that cannot run quietly, so no
/// caller hangs on a prompt nothing answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunDecision {
    Run(Vec<&'static str>),
    Refuse { message: String, exit: i32 },
}

/// `sudo_runs_quietly` is whether `sudo -n true` succeeded, consulted only without a terminal.
pub(crate) fn run_decision(
    stdin_is_tty: bool,
    sudo_runs_quietly: bool,
    pointer: &str,
) -> RunDecision {
    if stdin_is_tty {
        RunDecision::Run(vec!["sudo", "sh"])
    } else if sudo_runs_quietly {
        RunDecision::Run(vec!["sudo", "-n", "sh"])
    } else {
        RunDecision::Refuse {
            message: format!(
                "sudo needs a password and no terminal is attached to ask on; run the \
                 step yourself: {pointer}"
            ),
            exit: 1,
        }
    }
}

pub async fn cmd_finalize_install(
    global: &GlobalArgs,
    args: FinalizeInstallArgs,
) -> Result<(), anyhow::Error> {
    if let Some(message) = undo_flags_refusal(&args) {
        use clap::CommandFactory as _;
        Cli::command()
            .error(clap::error::ErrorKind::MissingRequiredArgument, message)
            .exit();
    }
    if args.undo {
        return cmd_finalize_install_undo(args.show);
    }
    let plan = plan_for_this_host(global, args.ct_mark_mask, args.tpm).await;
    if args.json {
        println!("{}", plan.json());
        if plan.exit_code() != 0 {
            exit(plan.exit_code());
        }
        return Ok(());
    }
    if args.show {
        if args.script {
            eprint!("{}", plan.brief());
            if let Some(script) = plan.script() {
                print!("{script}");
            }
        } else {
            print!("{}", plan.summary());
        }
        return Ok(());
    }
    print!("{}", plan.brief());
    let Some(script) = plan.script() else {
        if plan.exit_code() != 0 {
            exit(plan.exit_code());
        }
        return Ok(());
    };
    // The installed service runs as one operator, and this user may not replace another's.
    if let Some(refusal) = crate::resolver::other_operator_refusal_on_this_host() {
        eprintln!("min finalize-install: {refusal}");
        exit(1);
    }
    let status = run_script_as_root(&script, SCRIPT_POINTER)?;
    if !status.success() {
        // The other blocks still ran, so the host is read again to report each item.
        let after = plan_for_this_host(global, args.ct_mark_mask, args.tpm).await;
        eprint!("{}", run_report(&plan, &after));
        exit(status.code().unwrap_or(1));
    }
    print!("{}", installed_lines(&plan));
    print!(
        "{}",
        closing_lines(
            plan.installs_other_items(),
            plan.adds_kvm_group(),
            plan.adds_tpm_group()
        )
    );
    Ok(())
}

/// The script carries every missing item and exits 0 only when every block ran to its end, so an
/// exit of 0 means each item's step ran.
pub(crate) fn installed_lines(ran: &Plan) -> String {
    ran.missing()
        .map(|item| format!("  ✓ {}: installed\n", item.label))
        .collect()
}

pub(crate) fn run_report(ran: &Plan, after: &Plan) -> String {
    let mut out = format!("{RUN_FAILED}\n");
    for item in ran.missing() {
        let done = after
            .items
            .iter()
            .any(|now| now.id == item.id && now.state == ItemState::Done);
        if done {
            out.push_str(&format!("  ✓ {}: installed\n", item.label));
        } else {
            out.push_str(&format!("  ✗ {}: not installed\n", item.label));
        }
    }
    out
}

pub(crate) fn closing_lines(
    installed_other_items: bool,
    added_kvm_group: bool,
    added_tpm_group: bool,
) -> String {
    let mut out = String::new();
    if installed_other_items {
        out.push_str(PICKED_UP);
        out.push('\n');
    }
    if added_kvm_group {
        out.push_str(NEEDS_LOGIN);
        out.push('\n');
    }
    if added_tpm_group {
        out.push_str(TPM_NEEDS_LOGIN);
        out.push('\n');
    }
    out
}

pub(crate) fn undo_flags_refusal(args: &FinalizeInstallArgs) -> Option<&'static str> {
    (args.undo && args.show && !args.script)
        .then_some("--undo takes --show only with --script: `min finalize-install --undo --show --script` prints the removal script")
}

/// The install step also refuses the ranges well-known components use, so that check stays in
/// one place.
pub(crate) fn parse_ct_mark_mask(value: &str) -> Result<u32, String> {
    let bits = value
        .strip_prefix("0x")
        .filter(|hex| !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()))
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        .ok_or("use a 0x-prefixed hex value of at most 32 bits, such as 0x0c000000")?;
    if bits == 0 || bits >> bits.trailing_zeros() != 0b11 {
        return Err("name exactly two contiguous bits, such as 0x0c000000".to_string());
    }
    Ok(bits)
}

fn cmd_finalize_install_undo(show: bool) -> Result<(), anyhow::Error> {
    let script = crate::resolver::undo_command();
    if show {
        print!("{script}");
        return Ok(());
    }
    run_as_root(&script, UNDO_SCRIPT_POINTER)
}

/// `std::process::exit` runs no destructor and a piped stdout is block-buffered, so without the
/// flush `min finalize-install --show --json > report.json` on an unfinished host would write an
/// empty file.
fn exit(code: i32) -> ! {
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code)
}

/// The file is created exclusively with mode 0600, so no other user can read or swap it.
pub(crate) fn write_private_script(script: &str) -> Result<tempfile::NamedTempFile, anyhow::Error> {
    use std::io::Write as _;
    let mut file = tempfile::Builder::new()
        .prefix("min-finalize-install-")
        .suffix(".sh")
        .tempfile()
        .context("min finalize-install: could not create a private file for the script")?;
    file.write_all(script.as_bytes())
        .and_then(|()| file.flush())
        .context("min finalize-install: could not write the script")?;
    Ok(file)
}

/// Runs the script `--show --script` prints, byte for byte.
fn run_as_root(script: &str, pointer: &str) -> Result<(), anyhow::Error> {
    let status = run_script_as_root(script, pointer)?;
    if !status.success() {
        exit(status.code().unwrap_or(1));
    }
    Ok(())
}

fn run_script_as_root(
    script: &str,
    pointer: &str,
) -> Result<std::process::ExitStatus, anyhow::Error> {
    let stdin_is_tty = std::io::stdin().is_terminal();
    let sudo_runs_quietly = !stdin_is_tty
        && std::process::Command::new("sudo")
            .args(["-n", "true"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
    let argv = match run_decision(stdin_is_tty, sudo_runs_quietly, pointer) {
        RunDecision::Run(argv) => argv,
        RunDecision::Refuse {
            message,
            exit: code,
        } => {
            eprintln!("{message}");
            exit(code);
        }
    };
    let file = write_private_script(script)?;
    let status = std::process::Command::new(argv[0])
        .args(&argv[1..])
        .arg(file.path())
        .status()
        .context("min finalize-install: could not start sudo to run the script")?;
    // Removed before the exit below, which runs no destructor.
    file.close()
        .context("min finalize-install: could not remove the script")?;
    Ok(status)
}

async fn plan_for_this_host(global: &GlobalArgs, ct_mark_mask: Option<u32>, tpm: bool) -> Plan {
    let mut items = other_items_for_this_host(global, ct_mark_mask, tpm);
    let at = items
        .iter()
        .take_while(|item| item.id == "userns-profile")
        .count();
    items.insert(at, names_item_on_this_host(global).await);
    Plan { items }
}

/// The TPM group membership lets every program of the user send the TPM any command, so that item
/// is in the plan only with `--tpm`, and the host line never asks for it. [`plan_for_this_host`]
/// and [`host_install_for_this_host`] both read these items, so the plan and the host line agree.
fn other_items_for_this_host(
    global: &GlobalArgs,
    ct_mark_mask: Option<u32>,
    tpm: bool,
) -> Vec<Item> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut items = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if !global.use_minvmd() {
            items.extend(linux::userns_item_on_this_host());
        }
        // The rule the provider default reads: a login that predates the
        // `kvm` group runs VMs through `sg`, so its item is done.
        let kvm = crate::hosts::kvm_runs_vms();
        if global.use_minvmd() {
            // The vm-users item is not offered: its drop-in names subcommands minvmd does not
            // have.
            items.push(linux::kvm_item_on_this_host(kvm));
        } else {
            items.extend(linux::classifier_items_on_this_host(global, ct_mark_mask));
            if linux::offers_native_kvm_item(global.provider.is_none(), &kvm) {
                items.push(linux::native_kvm_item(linux::kvm_item_on_this_host(kvm)));
            }
        }
        if tpm {
            items.extend(linux::tpm_item_on_this_host());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (global, ct_mark_mask, tpm);
    items
}

pub(crate) fn host_install_for_this_host(global: &GlobalArgs) -> crate::resolver::HostInstall {
    crate::resolver::HostInstall {
        // A native host's `kvm` item is an offer, not unfinished setup: the native provider runs
        // without it.
        other_items_unfinished: other_items_for_this_host(global, None, false)
            .iter()
            .filter(|item| global.use_minvmd() || item.id != KVM_ID)
            .any(|item| item.state != ItemState::Done),
        ..crate::resolver::HostInstall::default()
    }
}

const NAMES_ID: &str = "names";
const NAMES_LABEL: &str =
    "DNS names for boxes (<box>.min.internal) in every program on this machine";

pub(crate) fn names_item(verdict: crate::resolver::NamesVerdict, port: u16) -> Item {
    use crate::resolver::NamesVerdict;
    match verdict {
        NamesVerdict::Done => Item::done(NAMES_ID, NAMES_LABEL),
        NamesVerdict::Blocked { note } => Item::cannot(
            NAMES_ID,
            NAMES_LABEL,
            note.trim_start_matches("note: ")
                .trim_end_matches('.')
                .to_string(),
        ),
        NamesVerdict::Missing { facts, install } => {
            let zone = crate::resolver::ZONE;
            // The range clause closes the macOS list, so the service
            // clause joins with a comma there and with "and" on Linux,
            // where it is the last one.
            let step = if cfg!(target_os = "macos") {
                format!(
                    "sends *.{zone} lookups to Minimal's DNS service on \
                     127.0.0.1:{port}{}, and reserves the box IPs ({}) on this \
                     machine's loopback at every boot",
                    if install.is_some() {
                        ", installs that service"
                    } else {
                        ""
                    },
                    crate::resolver::range_text()
                )
            } else {
                // The boot unit is part of the step: without it the
                // setting is gone after the next restart.
                format!(
                    "configures this machine's DNS (systemd-resolved) to send \
                     *.{zone} lookups to Minimal's DNS service on \
                     127.0.0.1:{port} at every boot{}",
                    if install.is_some() {
                        " and installs that service"
                    } else {
                        ""
                    }
                )
            };
            Item {
                today_list: facts.clone(),
                ..Item::missing(
                    NAMES_ID,
                    NAMES_LABEL,
                    facts.join("; "),
                    step,
                    crate::resolver::names_steps(port, install.as_ref()),
                )
            }
        }
    }
}

/// Never starts a daemon: with none reachable, or none that reports a port, there is no port to
/// point a script at. A daemon that does not answer within [`DAEMON_READ_DEADLINE`] counts as not
/// reachable.
async fn names_item_on_this_host(global: &GlobalArgs) -> Item {
    let read = tokio::time::timeout(DAEMON_READ_DEADLINE, answerer_port_from_daemons(global)).await;
    let (answerer, held_no_channel) = match read {
        Ok(found) => found,
        Err(_) => {
            return reinstall_or_waiting(
                global,
                None,
                format!(
                    "no daemon answered within {}s",
                    DAEMON_READ_DEADLINE.as_secs()
                ),
            )
            .await;
        }
    };
    let Some((port, bound)) = answerer else {
        let cause = match held_no_channel {
            Some(port) => crate::resolver::port_held_no_channel_warning(port),
            None => NO_PORT.to_string(),
        };
        return reinstall_or_waiting(global, held_no_channel, cause).await;
    };
    let (detection, answerer_step) = crate::cmd::session::advisory_host_reads(global).await;
    // The range read the live-surface verdict makes, so the item names the
    // same missing facts the surface line reports.
    let range_present =
        crate::resolver::live_name_surface_with_range_at(&detection, Some(port), bound)
            .await
            .and_then(|verdict| verdict.range_present);
    let (hook, blocker, range_step) = &detection;
    let verdict = crate::resolver::names_verdict_at(
        hook,
        port,
        false,
        range_present,
        range_step,
        &answerer_step,
        blocker.as_deref(),
    );
    names_item(verdict, port)
}

/// When the installed DNS service is stale or not running and can be reinstalled, that service
/// holds the port (or will, once it runs), so the item offers the reinstall at that port.
/// Otherwise the item waits on a daemon, for `cause`.
async fn reinstall_or_waiting(
    global: &GlobalArgs,
    held_no_channel: Option<u16>,
    cause: String,
) -> Item {
    let (detection, answerer_step) = crate::cmd::session::advisory_host_reads(global).await;
    if answerer_step.reinstall_offered() {
        let service_port = held_no_channel.unwrap_or(zoneanswerer::answerer::DEFAULT_ANSWERER_PORT);
        let range_present =
            crate::resolver::live_name_surface_with_range_at(&detection, Some(service_port), false)
                .await
                .and_then(|verdict| verdict.range_present);
        if let Some(item) = reinstall_item(&detection, service_port, range_present, &answerer_step)
        {
            return item;
        }
    }
    Item::waiting(NAMES_ID, NAMES_LABEL, cause)
}

/// `None` when no reinstall is offered
/// ([`crate::resolver::AnswererStep::reinstall_offered`]). Pure over the reads.
pub(crate) fn reinstall_item(
    detection: &(
        crate::resolver::Hook,
        Option<String>,
        crate::resolver::RangeStep,
    ),
    port: u16,
    range_present: Option<bool>,
    answerer_step: &crate::resolver::AnswererStep,
) -> Option<Item> {
    if !answerer_step.reinstall_offered() {
        return None;
    }
    let (hook, blocker, range_step) = detection;
    let verdict = crate::resolver::names_verdict_at(
        hook,
        port,
        false,
        range_present,
        range_step,
        answerer_step,
        blocker.as_deref(),
    );
    Some(names_item(verdict, port))
}

/// Returns the answerer port the daemons report (with whether it is bound), and the port a
/// listing holds with no channel behind it.
async fn answerer_port_from_daemons(global: &GlobalArgs) -> (Option<(u16, bool)>, Option<u16>) {
    let listings = ls_listings_best_effort(global).await;
    let mut answerer = None;
    let mut held_no_channel = None;
    for listing in &listings {
        let (port, bound, held) =
            match crate::cmd::session::vm_host_answerer_status_at(listing.control_sock.clone())
                .await
            {
                Some(status) => {
                    let read = crate::resolver::host_answerer_read(status).await;
                    (read.port, read.answerer_bound, read.held_no_channel)
                }
                None => (
                    listing.resp.zone_answerer_port,
                    listing.resp.answerer_bound,
                    false,
                ),
            };
        match port {
            // A port no channel reaches is no daemon's answerer: say that
            // fact instead of a script, unless another listing reports a
            // port that answers.
            Some(port) if held => held_no_channel = held_no_channel.or(Some(port)),
            Some(port) => {
                answerer = Some((port, bound));
                break;
            }
            None => {}
        }
    }
    (answerer, held_no_channel)
}

/// The Linux-only items. Each is pure over pre-read facts, so its tests run on every platform.
#[cfg(any(test, target_os = "linux"))]
pub(crate) mod linux {
    use super::*;
    use crate::resolver::{
        ANSWERER_PROGRAM_DIR, APPARMOR_DIR, APPARMOR_PROFILE_RECORD, CLASSIFIER_PROGRAM_PATH,
        CLASSIFIER_SCRIPT, CLASSIFIER_SCRIPT_HEREDOC, CLASSIFIER_SYSTEMD_UNIT,
        CLASSIFIER_TREE_RECORD, CLASSIFIER_TREE_ROOT, CLASSIFIER_UNIT_SERVICE_PATH,
        KVM_GROUP_RECORD, LEGACY_PLACE_UNIT_PATH_PATH, LEGACY_PLACE_UNIT_SERVICE_PATH,
        PLACE_SYSTEMD_UNIT, PLACE_UNIT_SERVICE_PATH, PLACE_UNIT_SOCKET_PATH, TPM_GROUP_RECORD,
    };
    use paths::PLACE_REQUEST_SOCKET;

    /// Printed by the classifier block when a daemon was running while the step installed. That
    /// daemon read this machine before the install, and one started by an earlier release does not
    /// read it again once placed. It holds no single quote, because the block echoes it in one.
    pub(crate) const DAEMON_RUNNING_NOTE: &str = "note: a Minimal daemon is running. If a box \
         you start next still says this machine cannot enforce its egress yet, restart the daemon. Run \
         min host stop local0 --provider local, which stops each running box and then the daemon. \
         Then run min ls --provider local, which starts the daemon again.";

    /// Both commands carry `--minimal-dir`, so they stop and start the daemon the step placed, not
    /// the default one. The directory prints absolute, because a relative one would name another
    /// directory when the commands run from another working directory. No quoting is needed: the
    /// block refuses a socket path outside `[A-Za-z0-9._/-]` before it renders this note.
    pub(crate) fn daemon_running_note(minimal_dir: Option<&str>) -> String {
        match minimal_dir {
            None => DAEMON_RUNNING_NOTE.to_string(),
            Some(dir) => {
                let dir = std::path::absolute(dir)
                    .map(|abs| abs.display().to_string())
                    .unwrap_or_else(|_| dir.to_string());
                DAEMON_RUNNING_NOTE
                    .replace(
                        "min host stop local0 --provider local,",
                        &format!("min host stop local0 --provider local --minimal-dir {dir},"),
                    )
                    .replace(
                        "min ls --provider local,",
                        &format!("min ls --provider local --minimal-dir {dir},"),
                    )
            }
        }
    }

    /// What `--place-listener` prints when no process holds the daemon's socket. For any other
    /// outcome the classifier block prints [`DAEMON_RUNNING_NOTE`], on a host where it installed
    /// the socket unit that places the restarted daemon.
    pub(crate) const PLACE_NO_HOLDER: &str = "no process holds ";

    /// The `case` pattern for the lines about a holder `--place-listener` did not place. The block
    /// prints these lines from a placement that succeeded, and drops the progress lines.
    pub(crate) const PLACE_UNPLACED_LINES: &str =
        "'left '*' alone: '* | 'could not place '* | 'every holder of '*";

    pub(crate) const USERNS_ID: &str = "userns-profile";
    const USERNS_LABEL: &str = "the private sandbox every box runs in";
    pub(crate) const CLASSIFIER_ID: &str = "classifier";
    const CLASSIFIER_LABEL: &str = "deny-all egress enforcement for boxes that share this \
     machine's address (--network host_ip with --deny-all-egress)";
    const KVM_LABEL: &str = "KVM access for the Linux VM provider";
    pub(crate) const QUIC443_HELPER_ID: &str = "quic443-helper";
    const QUIC443_HELPER_LABEL: &str = "QUIC block helper";
    /// The root-owned helper minimald runs through `sudo -n` to block UDP
    /// 443 for a box. Spelled as `QUIC443_HELPER` in
    /// `scripts/install-host-classifier.sh` and `QUIC443_LEAF_HELPER` in
    /// minimald.
    pub(crate) const QUIC443_HELPER_PATH: &str = "/usr/local/lib/minimal/quic443-leaf";
    /// The sudoers drop-in that lets the daemon's account run the helper,
    /// spelled as `QUIC443_SUDOERS` in the classifier step.
    pub(crate) const QUIC443_SUDOERS_PATH: &str = "/etc/sudoers.d/minimal-quic443-leaf";

    const APPARMOR_PROFILE: &str = include_str!("../../../../packaging/apparmor/minimald");
    const APPARMOR_TUNABLE: &str = include_str!("../../../../packaging/apparmor/tunables/minimald");
    const PROFILE_HEREDOC: &str = "MINIMAL_APPARMOR_PROFILE_EOF";
    const TUNABLE_HEREDOC: &str = "MINIMAL_APPARMOR_TUNABLE_EOF";

    /// The install locations the stock tunable already attaches the
    /// profile to; a `minimald` elsewhere needs its path appended. The
    /// tunable's `@{HOME}/.local/bin/minimald` reaches only the homes
    /// AppArmor's `<tunables/home>` expands `@{HOME}` to: `/root/` and
    /// `@{HOMEDIRS}/*/`, `/home/` by default. A home elsewhere (`/srv/home`,
    /// an NFS mount) is not covered, so its daemon counts as any other path.
    fn daemon_in_stock_path(daemon: &str, home: Option<&str>) -> bool {
        daemon == "/usr/bin/minimald"
            || daemon == "/usr/local/bin/minimald"
            || home.is_some_and(|home| {
                let home = home.trim_end_matches('/');
                stock_home(home) && daemon == format!("{home}/.local/bin/minimald")
            })
    }

    /// Whether `home` is one `@{HOME}` expands to on a stock host.
    fn stock_home(home: &str) -> bool {
        let home = home.trim_end_matches('/');
        home == "/root"
            || home
                .strip_prefix("/home/")
                .is_some_and(|user| !user.is_empty() && !user.contains('/'))
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub(crate) struct UsernsFacts {
        /// `/proc/sys/kernel/apparmor_restrict_unprivileged_userns`, when readable.
        pub apparmor_restrict: Option<String>,
        /// `/proc/sys/user/max_user_namespaces`, when readable.
        pub max_user_namespaces: Option<String>,
        /// Whether `/etc/apparmor.d/minimald` exists.
        pub profile_installed: bool,
        pub tunables_name_daemon: bool,
        pub parser_present: bool,
        /// The `minimald` this host runs, absolute, when it is found beside this `min`.
        pub daemon: Option<String>,
        /// This user's home (`$HOME`), which decides whether the stock tunable's `@{HOME}` entry
        /// reaches a daemon under it.
        pub home: Option<String>,
    }

    /// `None` when the kernel does not restrict unprivileged user namespaces, so there is nothing
    /// to install.
    pub(crate) fn userns_item_over(facts: &UsernsFacts) -> Option<Item> {
        let max = facts
            .max_user_namespaces
            .as_deref()
            .and_then(|s| s.trim().parse::<u64>().ok());
        if max.is_none_or(|n| n == 0) {
            return Some(Item::cannot(
                USERNS_ID,
                USERNS_LABEL,
                "user namespaces are disabled on this machine (user.max_user_namespaces \
                 is 0 or missing), and no profile can turn them on"
                    .to_string(),
            ));
        }
        let restricted = facts
            .apparmor_restrict
            .as_deref()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .is_some_and(|v| v != 0);
        if !restricted {
            return None;
        }
        let daemon = facts.daemon.as_deref();
        let home = facts.home.as_deref();
        let attached =
            daemon.is_none_or(|d| daemon_in_stock_path(d, home) || facts.tunables_name_daemon);
        if facts.profile_installed && attached {
            return Some(Item::done(USERNS_ID, USERNS_LABEL));
        }
        if !facts.parser_present {
            return Some(Item::cannot(
                USERNS_ID,
                USERNS_LABEL,
                "this machine restricts unprivileged user namespaces but has no \
                 apparmor_parser to load the profile that allows them for minimald"
                    .to_string(),
            ));
        }
        let extra = daemon.filter(|d| !daemon_in_stock_path(d, home));
        // The path is written into an AppArmor tunable, whose values are
        // whitespace-separated and `#`-commented, and into a single-quoted
        // shell word: a path those cannot carry is a fact no script fixes.
        if extra.is_some_and(|d| d.contains(['\'', '#']) || d.contains(char::is_whitespace)) {
            return Some(Item::cannot(
                USERNS_ID,
                USERNS_LABEL,
                format!(
                    "minimald's path ({}) holds a quote, a hash or whitespace, which an \
                     AppArmor tunable cannot name; install it under a plain path",
                    extra.unwrap_or_default()
                ),
            ));
        }
        Some(Item::missing(
            USERNS_ID,
            USERNS_LABEL,
            "no box can start on this machine: it restricts unprivileged user \
             namespaces (Ubuntu 24.04+), and minimald has no profile that allows them"
                .to_string(),
            "installs an AppArmor profile that allows user namespaces for minimald \
             alone and confines nothing"
                .to_string(),
            userns_steps(extra),
        ))
    }

    fn userns_steps(extra_daemon_path: Option<&str>) -> String {
        let mut script = format!(
            "# The user-namespace profile: lets minimald create the user namespace every\n\
             # box runs in, for minimald alone, and confines nothing.\n\
             mkdir -p {APPARMOR_DIR}/tunables\n\
             cat > {APPARMOR_DIR}/tunables/minimald <<\\{TUNABLE_HEREDOC}\n\
             {APPARMOR_TUNABLE}\
             {TUNABLE_HEREDOC}\n\
             cat > {APPARMOR_DIR}/minimald <<\\{PROFILE_HEREDOC}\n\
             {APPARMOR_PROFILE}\
             {PROFILE_HEREDOC}\n\
             chmod 0644 {APPARMOR_DIR}/tunables/minimald {APPARMOR_DIR}/minimald\n"
        );
        if let Some(path) = extra_daemon_path {
            script.push_str(&format!(
                "# Attach the profile to this host's minimald too. This replaces the local\n\
                 # attachment set (what install-apparmor-profile.sh --path wrote, if anything).\n\
                 mkdir -p {APPARMOR_DIR}/tunables/minimald.d\n\
                 printf '@{{minimald_bin}} += %s\\n' '{path}' > \
                 {APPARMOR_DIR}/tunables/minimald.d/local\n"
            ));
        }
        script.push_str(&format!(
            "apparmor_parser --replace {APPARMOR_DIR}/minimald\n\
             # The record marks the profile as this step's, so --undo removes it; one\n\
             # installed another way is left alone.\n\
             mkdir -p /var/lib/minimal\n\
             : > {APPARMOR_PROFILE_RECORD}\n"
        ));
        script
    }

    pub(crate) fn userns_item_on_this_host() -> Option<Item> {
        let daemon = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("minimald")))
            .filter(|path| path.is_file())
            .and_then(|path| path.to_str().map(str::to_owned));
        let tunables_name_daemon = daemon.as_deref().is_some_and(|d| {
            [
                format!("{APPARMOR_DIR}/tunables/minimald"),
                format!("{APPARMOR_DIR}/tunables/minimald.d/local"),
            ]
            .iter()
            .any(|file| std::fs::read_to_string(file).is_ok_and(|text| text.contains(d)))
        });
        let parser_present = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
            .iter()
            .map(|dir| std::path::Path::new(dir).join("apparmor_parser"))
            .chain(
                std::env::var_os("PATH")
                    .map(|path| {
                        std::env::split_paths(&path)
                            .map(|dir| dir.join("apparmor_parser"))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default(),
            )
            .any(|candidate| candidate.is_file());
        userns_item_over(&UsernsFacts {
            apparmor_restrict: std::fs::read_to_string(
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            )
            .ok(),
            max_user_namespaces: std::fs::read_to_string("/proc/sys/user/max_user_namespaces").ok(),
            profile_installed: std::path::Path::new(&format!("{APPARMOR_DIR}/minimald")).is_file(),
            tunables_name_daemon,
            parser_present,
            daemon,
            home: std::env::var("HOME").ok(),
        })
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Cgroup2Mount {
        Absent,
        /// A box's cgroup namespace is no delegation boundary, so no leaf would hold a box for its
        /// life.
        WithoutNsdelegate,
        Delegated,
    }

    pub(crate) fn cgroup2_mount_from(mountinfo: &str) -> Cgroup2Mount {
        for line in mountinfo.lines() {
            let Some((pre, post)) = line.split_once(" - ") else {
                continue;
            };
            let mountpoint = pre.split_whitespace().nth(4);
            let mut post = post.split_whitespace();
            let fstype = post.next();
            let super_options = post.nth(1).unwrap_or_default();
            if mountpoint == Some("/sys/fs/cgroup") && fstype == Some("cgroup2") {
                return if super_options.split(',').any(|opt| opt == "nsdelegate") {
                    Cgroup2Mount::Delegated
                } else {
                    Cgroup2Mount::WithoutNsdelegate
                };
            }
        }
        Cgroup2Mount::Absent
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct ClassifierFacts {
        /// The presence marker is there with exactly one well-formed `ct-mark-mask-0x…` record
        /// beside it, the reading minimald's `table_marker_present` makes. A marker without its
        /// record is a step that did not finish.
        pub(crate) table_present: bool,
        /// Whether the box network rules the table records are the ones this step renders now.
        pub(crate) rules: BoxRules,
        /// The mask in that record, when the table is present. The step's block passes it on when
        /// `--ct-mark-mask` does not name one, so a refresh and the boot unit keep the operator's
        /// earlier choice.
        pub(crate) recorded_mask: Option<u32>,
        /// A table loaded with other bits is not done.
        pub(crate) requested_mask: Option<u32>,
        /// The copy at [`CLASSIFIER_PROGRAM_PATH`] reads as [`CLASSIFIER_SCRIPT`] byte for byte.
        /// The copy outlives an upgrade of this binary and the units run it, so one that differs
        /// is a stale step.
        pub(crate) copy_current: bool,
        /// `None` where the host has no systemctl and so is owed no units.
        pub(crate) units_enabled: Option<bool>,
        /// The uid the tree is delegated to when it is not this process's.
        pub(crate) other_owner: Option<u32>,
        /// This process runs as root: the item is the account's, not root's.
        pub(crate) root: bool,
        pub(crate) mount: Cgroup2Mount,
        /// The pid of the running daemon when it stands outside the tree's daemon leaf. No
        /// placement reached it, so it cannot decide a host-address box's egress per box until it
        /// is placed.
        pub(crate) unplaced_daemon: Option<u32>,
        /// `None` where the host has no systemctl and so is owed no placement unit. The unit file
        /// can be installed and enabled while the socket is stopped (a boot that dropped its job,
        /// or an operator's `systemctl stop`), and then no later daemon start is placed. The unit
        /// sets `RemoveOnStop=yes`, so the socket file is there exactly while the unit listens.
        pub(crate) placer_listening: Option<bool>,
    }

    #[cfg(test)]
    pub(crate) fn classifier_item_over(
        facts: &ClassifierFacts,
        operator: &str,
        socket: &str,
    ) -> Item {
        classifier_item_over_in(facts, operator, socket, None)
    }

    pub(crate) fn classifier_item_over_in(
        facts: &ClassifierFacts,
        operator: &str,
        socket: &str,
        minimal_dir: Option<&str>,
    ) -> Item {
        if let Some(uid) = facts.other_owner {
            return Item::cannot(
                CLASSIFIER_ID,
                CLASSIFIER_LABEL,
                format!(
                    "egress enforcement at {CLASSIFIER_TREE_ROOT} is installed for another \
                     account (uid {uid}), and this step would replace it; that account must \
                     run `min finalize-install --undo` first"
                ),
            );
        }
        if facts.root {
            return Item::cannot(
                CLASSIFIER_ID,
                CLASSIFIER_LABEL,
                "this command runs as root, but this step is installed for the account \
                 that runs the Minimal daemon: run it as that account (it asks for sudo \
                 itself)"
                    .to_string(),
            );
        }
        let mask_matches = facts
            .requested_mask
            .is_none_or(|mask| Some(mask) == facts.recorded_mask);
        if facts.table_present
            && facts.rules == BoxRules::Current
            && mask_matches
            && facts.copy_current
            && facts.units_enabled != Some(false)
        {
            // The step is installed, but the running daemon may be outside its leaf, or the
            // placement socket may not be listening. Each is its own state, and the remedy is only
            // what is missing.
            let placer_down = facts.placer_listening == Some(false);
            // Placing the running daemon spells both names into the root
            // block, so they pass the same check the install does. Only
            // that remedy is held to it: a healthy install read through an
            // unusual `--minimal-dir` stays done, and starting the socket
            // names neither.
            if facts.unplaced_daemon.is_some()
                && let Some(cause) = unsafe_name_cause(operator, socket)
            {
                return Item::cannot(CLASSIFIER_ID, CLASSIFIER_LABEL, cause.to_string());
            }
            let start_placer = format!(
                "# The placement socket is installed but not listening, so no daemon\n\
                 # start is placed until it is started again.\n\
                 systemctl start {PLACE_SYSTEMD_UNIT}.socket\n"
            );
            // The daemon is found again when the block runs, by the socket
            // it holds, never by the pid read now: the pid can be reused by
            // then, and --place-listener moves only a holder of this
            // account that stands outside the slice.
            let place_daemon = format!(
                "# The Minimal daemon running now is outside its egress-enforcement cgroup.\n\
                 # This moves the process that owns its socket into that cgroup.\n\
                 {CLASSIFIER_PROGRAM_PATH} --user '{operator}' --place-listener '{socket}'\n"
            );
            let placer_cause = format!(
                "the placement socket ({PLACE_SYSTEMD_UNIT}.socket) is not listening, so \
                 the next Minimal daemon start is not placed in its egress-enforcement cgroup"
            );
            let daemon_cause = |pid: u32| {
                format!(
                    "the running Minimal daemon (pid {pid}) is not placed in its \
                     egress-enforcement cgroup, so it cannot enforce egress per box for \
                     boxes that share this machine's address"
                )
            };
            return match (facts.unplaced_daemon, placer_down) {
                (None, false) => Item::done(CLASSIFIER_ID, CLASSIFIER_LABEL),
                (Some(pid), false) => Item::missing(
                    CLASSIFIER_ID,
                    CLASSIFIER_LABEL,
                    daemon_cause(pid),
                    format!(
                        "places the running Minimal daemon (pid {pid}) in its egress-enforcement cgroup"
                    ),
                    place_daemon,
                ),
                (None, true) => Item::missing(
                    CLASSIFIER_ID,
                    CLASSIFIER_LABEL,
                    placer_cause,
                    "starts the placement socket, so every Minimal daemon start is placed in \
                     its egress-enforcement cgroup"
                        .to_string(),
                    start_placer,
                ),
                (Some(pid), true) => {
                    let causes = vec![daemon_cause(pid), placer_cause];
                    Item {
                        today_list: causes.clone(),
                        ..Item::missing(
                            CLASSIFIER_ID,
                            CLASSIFIER_LABEL,
                            causes.join("; "),
                            format!(
                                "starts the placement socket and places the running Minimal \
                                 daemon (pid {pid}) in its egress-enforcement cgroup"
                            ),
                            format!("{start_placer}{place_daemon}"),
                        )
                    }
                }
            };
        }
        let cause = match facts.mount {
            Cgroup2Mount::Absent => {
                "no cgroup2 filesystem is mounted at /sys/fs/cgroup, which egress \
                 enforcement needs"
            }
            Cgroup2Mount::WithoutNsdelegate => {
                "cgroup2 is mounted without nsdelegate, which egress enforcement needs to \
                 keep a box inside its own cgroup"
            }
            Cgroup2Mount::Delegated => {
                if let Some(cause) = unsafe_name_cause(operator, socket) {
                    cause
                } else {
                    return Item::missing(
                        CLASSIFIER_ID,
                        CLASSIFIER_LABEL,
                        if !facts.table_present {
                            "deny-all egress is not enforced for boxes that share this \
                             machine's address: the step that enforces it is not \
                             installed, or did not finish"
                                .to_string()
                        } else if facts.rules == BoxRules::OlderVersion {
                            format!(
                                "the box network rules on this machine are missing their \
                                 {RULES_VERSION} version, so a box that shares this machine's \
                                 address can still reach link-local and 100.64.0.0/10 \
                                 addresses. Run min finalize-install to update them."
                            )
                        } else if facts.rules == BoxRules::DnsServersChanged {
                            format!(
                                "the DNS servers in {RESOLV_CONF} changed after the box network \
                                 rules were installed, so the rules admit DNS to the old \
                                 servers. Run min finalize-install to update them."
                            )
                        } else if !mask_matches {
                            format!(
                                "egress enforcement uses the connection-mark bits {}, and \
                                 --ct-mark-mask asks for {}",
                                mask_hex(facts.recorded_mask),
                                mask_hex(facts.requested_mask),
                            )
                        } else if !facts.copy_current {
                            "the installed copy of the step that enforces deny-all egress \
                             is missing or out of date, so this version of min's step is \
                             not what runs at boot or at daemon start"
                                .to_string()
                        } else {
                            "the step that enforces deny-all egress is installed but its \
                             systemd units are missing or not enabled, so a daemon restart \
                             can leave deny-all boxes running unenforced, and a reboot can \
                             leave deny-all egress not enforced"
                                .to_string()
                        },
                        format!(
                            "installs the cgroup tree and packet filter that enforce \
                             deny-all egress for {operator}'s daemon, and systemd units \
                             that restore them at boot and place the daemon under them on \
                             every daemon start"
                        ),
                        classifier_steps(
                            operator,
                            socket,
                            facts.requested_mask.or(facts.recorded_mask),
                            &daemon_running_note(minimal_dir),
                        ),
                    );
                }
            }
        };
        Item::cannot(CLASSIFIER_ID, CLASSIFIER_LABEL, cause.to_string())
    }

    /// The two names ride in a single-quoted shell word in a block run as root, in a unit file
    /// (systemd expands `%` specifiers everywhere and `$` in `ExecStart=`), through `awk -v`
    /// (backslash escapes), and the socket path as one whitespace-delimited field of
    /// /proc/net/unix. Only the characters none of those read are admitted.
    fn unsafe_name_cause(operator: &str, socket: &str) -> Option<&'static str> {
        if operator.is_empty() {
            Some(
                "could not read this process's user name, so there is no account to \
                 install this step for",
            )
        } else if !operator
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        {
            Some(
                "this process's user name carries a character outside [A-Za-z0-9._-], \
                 which the install script and its systemd units cannot handle",
            )
        } else if socket.is_empty() {
            Some(
                "could not work out this machine's daemon socket path, which the \
                 placement socket needs to find the daemon",
            )
        } else if !socket
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
        {
            Some(
                "this machine's daemon socket path carries a character outside \
                 [A-Za-z0-9._/-], which the install script and its systemd units \
                 cannot handle",
            )
        } else {
            None
        }
    }

    /// `mask`, when there is one, is passed to the step as `--ct-mark-mask` both now and in the
    /// boot unit: the mask's record lives in cgroupfs, which a reboot empties, so the unit is what
    /// keeps the operator's bits across one.
    fn classifier_steps(operator: &str, socket: &str, mask: Option<u32>, note: &str) -> String {
        let mask = mask
            .map(|bits| format!(" --ct-mark-mask 0x{bits:08x}"))
            .unwrap_or_default();
        format!(
            "# The egress classifier: its privileged step, from a root-owned copy of the\n\
             # bytes this binary carries, with no source identity (an un-enrolled host\n\
             # translates nothing; an association adds the reserved addresses later).\n\
             # The directory the copy lives in, and every directory on its path, must\n\
             # be root's and closed to others before anything is written there.\n\
             {root_dir}\
             # The new copy is staged under an exclusive name, then renamed into place.\n\
             classifier_new=$(mktemp \"{ANSWERER_PROGRAM_DIR}/.{CLASSIFIER_PROGRAM_NAME}.XXXXXX\")\n\
             cat > \"$classifier_new\" <<\\{CLASSIFIER_SCRIPT_HEREDOC}\n\
             {CLASSIFIER_SCRIPT}\
             {CLASSIFIER_SCRIPT_HEREDOC}\n\
             chmod 0755 \"$classifier_new\"\n\
             # The new copy stays only once its step has installed. A step that refuses\n\
             # (a connection-mark conflict, say) changes nothing, and the units below are\n\
             # not reached, so the copy they run goes back to the previous one (or away,\n\
             # when there was none) and the next boot restores what this host had. The\n\
             # previous copy waits under an exclusive name too; a .prev an earlier\n\
             # release left is removed.\n\
             rm -f {CLASSIFIER_PROGRAM_PATH}.prev\n\
             classifier_prev=\n\
             if [ -e {CLASSIFIER_PROGRAM_PATH} ]; then\n\
             \x20 classifier_prev=$(mktemp \"{ANSWERER_PROGRAM_DIR}/.{CLASSIFIER_PROGRAM_NAME}.prev.XXXXXX\")\n\
             \x20 cp -p {CLASSIFIER_PROGRAM_PATH} \"$classifier_prev\"\n\
             fi\n\
             mv -f \"$classifier_new\" {CLASSIFIER_PROGRAM_PATH}\n\
             if {CLASSIFIER_QUIET} {CLASSIFIER_PROGRAM_PATH} --user '{operator}'{mask}; then\n\
             \x20 [ -z \"$classifier_prev\" ] || rm -f \"$classifier_prev\"\n\
             else\n\
             \x20 classifier_status=$?\n\
             \x20 if [ -n \"$classifier_prev\" ]; then\n\
             \x20   mv -f \"$classifier_prev\" {CLASSIFIER_PROGRAM_PATH}\n\
             \x20 else\n\
             \x20   rm -f {CLASSIFIER_PROGRAM_PATH}\n\
             \x20 fi\n\
             \x20 exit \"$classifier_status\"\n\
             fi\n\
             # The record marks the tree as this step's, so --undo removes it; one\n\
             # installed another way is left alone.\n\
             mkdir -p /var/lib/minimal\n\
             : > {CLASSIFIER_TREE_RECORD}\n\
             # The systemd units. A boot service sets up egress enforcement again at\n\
             # every boot, because neither the cgroups nor the packet filter survive a\n\
             # reboot. The placement socket, in /run, is what each Minimal daemon start\n\
             # connects to: systemd then runs a service that moves that daemon into its\n\
             # egress-enforcement cgroup, so no daemon start needs sudo. Without systemd\n\
             # the units are skipped, and each daemon start must be placed by hand with\n\
             # the script above.\n\
             if ! command -v systemctl >/dev/null 2>&1 ; then\n\
             \x20 echo 'note: no systemctl on this host: the placement socket is not installed, so place each daemon start by hand with the install script'\n\
             \x20 place_units=no\n\
             else\n\
             cat > {CLASSIFIER_UNIT_SERVICE_PATH} <<\\MINIMAL_CLASSIFIER_SERVICE_EOF\n\
             [Unit]\n\
             Description=Install minimald's egress classifier tree and table\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             ExecStart={CLASSIFIER_PROGRAM_PATH} --user '{operator}'{mask}\n\
             \n\
             [Install]\n\
             WantedBy=multi-user.target\n\
             MINIMAL_CLASSIFIER_SERVICE_EOF\n\
             # The path pair an earlier install placed the daemon with goes first.\n\
             systemctl disable --now {PLACE_SYSTEMD_UNIT}.path 2>/dev/null || true\n\
             rm -f {LEGACY_PLACE_UNIT_PATH_PATH} {LEGACY_PLACE_UNIT_SERVICE_PATH}\n\
             # A placement waits for the boot unit's tree. The order is on the service:\n\
             # the socket sits before sockets.target, which basic.target and so the boot\n\
             # unit come after, and ordering the socket after the boot unit is a cycle.\n\
             cat > {PLACE_UNIT_SERVICE_PATH} <<\\MINIMAL_PLACE_SERVICE_EOF\n\
             [Unit]\n\
             Description=Place minimald's listener in its classifier leaf\n\
             After={CLASSIFIER_SYSTEMD_UNIT}.service\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             StandardInput=socket\n\
             StandardOutput=journal\n\
             StandardError=journal\n\
             ExecStart={CLASSIFIER_PROGRAM_PATH} --user '{operator}' --place-listener '{socket}'\n\
             MINIMAL_PLACE_SERVICE_EOF\n\
             cat > {PLACE_UNIT_SOCKET_PATH} <<\\MINIMAL_PLACE_SOCKET_EOF\n\
             [Unit]\n\
             Description=Take minimald's requests to place its listener\n\
             \n\
             [Socket]\n\
             ListenStream={PLACE_REQUEST_SOCKET}\n\
             SocketUser={operator}\n\
             SocketMode=0600\n\
             Accept=yes\n\
             MaxConnections=4\n\
             RemoveOnStop=yes\n\
             \n\
             [Install]\n\
             WantedBy=sockets.target\n\
             MINIMAL_PLACE_SOCKET_EOF\n\
             chmod 0644 {CLASSIFIER_UNIT_SERVICE_PATH} {PLACE_UNIT_SERVICE_PATH} \
             {PLACE_UNIT_SOCKET_PATH}\n\
             systemctl daemon-reload\n\
             systemctl enable --quiet {CLASSIFIER_SYSTEMD_UNIT}.service\n\
             systemctl enable --quiet --now {PLACE_SYSTEMD_UNIT}.socket\n\
             place_units=yes\n\
             fi\n\
             # The daemon that may already be listening is placed now; later starts ask\n\
             # the socket unit. A daemon that was running read this machine before the\n\
             # step installed, so the run says how to make it read the machine again: a\n\
             # restart, which the socket unit places. Without the units a restarted\n\
             # daemon stands outside its leaf, so the run does not advise one. A placement\n\
             # that fails prints what it said, and the run exits with its status. One\n\
             # that succeeds prints only the lines about a holder it did not place.\n\
             place_status=0\n\
             place_out=$({CLASSIFIER_PROGRAM_PATH} --user '{operator}' \
             --place-listener '{socket}') || place_status=$?\n\
             if [ \"$place_status\" -ne 0 ]; then\n\
             \x20 printf '%s\\n' \"$place_out\"\n\
             \x20 exit \"$place_status\"\n\
             fi\n\
             printf '%s\\n' \"$place_out\" | while IFS= read -r place_line; do\n\
             \x20 case \"$place_line\" in\n\
             \x20 {PLACE_UNPLACED_LINES}) printf '%s\\n' \"$place_line\" ;;\n\
             \x20 esac\n\
             done\n\
             case \"$place_units:$place_out\" in\n\
             no:*) ;;\n\
             *'{PLACE_NO_HOLDER}'*) ;;\n\
             *) echo '{note}' ;;\n\
             esac\n",
            root_dir =
                crate::resolver::root_dir_steps(ANSWERER_PROGRAM_DIR, "root", CLASSIFIER_WHAT),
        )
    }

    /// Reads the table's presence as minimald's `table_marker_present` does: the marker directory
    /// under `root` and exactly one well-formed `ct-mark-mask-0x…` record beside it. A marker
    /// alone, a record that does not parse, or two that disagree is a step that did not finish, and
    /// reads as not installed (`None`).
    pub(crate) fn recorded_mask(root: &std::path::Path) -> Option<u32> {
        if !root.join("classifier-table").is_dir() {
            return None;
        }
        let entries = std::fs::read_dir(root).ok()?;
        let mut mask = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(value) = name.to_str().and_then(|n| n.strip_prefix("ct-mark-mask-")) else {
                continue;
            };
            let bits = value
                .strip_prefix("0x")
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())?;
            if mask.is_some_and(|other| other != bits) {
                return None;
            }
            mask = Some(bits);
        }
        mask
    }

    /// The version of the rules the step's script renders. Must match `RULES_VERSION` in
    /// scripts/install-host-classifier.sh.
    pub(crate) const RULES_VERSION: &str = "0.9";

    /// The file the step reads the host's DNS servers from.
    pub(crate) const RESOLV_CONF: &str = "/etc/resolv.conf";

    /// Whether the box network rules a table records are the ones the step renders now.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum BoxRules {
        /// The table records [`RULES_VERSION`] and admits DNS to the servers resolv.conf names.
        Current,
        /// The table records no version, or another one: an older step loaded it, and it lacks
        /// the rules this one renders.
        OlderVersion,
        /// The table records [`RULES_VERSION`], but the DNS servers it admits in the refused
        /// ranges are not the ones resolv.conf names there now.
        DnsServersChanged,
    }

    /// Reads the box network rules the step recorded beside the table under `root`, against the
    /// resolv.conf text `resolv_conf`. The step records the version as `rules-version-<version>`
    /// and each DNS server its table admits as `dns-server-<address>`.
    pub(crate) fn box_rules(root: &std::path::Path, resolv_conf: &str) -> BoxRules {
        if !root.join(format!("rules-version-{RULES_VERSION}")).is_dir() {
            return BoxRules::OlderVersion;
        }
        let mut recorded: Vec<std::net::Ipv4Addr> = std::fs::read_dir(root)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                entry
                    .file_name()
                    .to_str()?
                    .strip_prefix("dns-server-")?
                    .parse()
                    .ok()
            })
            .collect();
        recorded.sort_unstable();
        recorded.dedup();
        let mut host = refused_range_dns_servers(resolv_conf);
        host.sort_unstable();
        if recorded == host {
            BoxRules::Current
        } else {
            BoxRules::DnsServersChanged
        }
    }

    /// The IPv4 DNS servers `resolv_conf` names that the box network rules refuse a box: those
    /// in `169.254.0.0/16`, and those in `100.64.0.0/10` outside the box network
    /// `100.64.0.0/16`. Each once. Must match `host_dns_servers` in
    /// scripts/install-host-classifier.sh.
    fn refused_range_dns_servers(resolv_conf: &str) -> Vec<std::net::Ipv4Addr> {
        let mut servers = Vec::new();
        for line in resolv_conf.lines() {
            let mut words = line.split_whitespace();
            if words.next() != Some("nameserver") {
                continue;
            }
            let Some(address) = words
                .next()
                .and_then(|word| word.parse::<std::net::Ipv4Addr>().ok())
            else {
                continue;
            };
            let [a, b, ..] = address.octets();
            let refused = (a == 169 && b == 254) || (a == 100 && b > 64 && b < 128);
            if refused && !servers.contains(&address) {
                servers.push(address);
            }
        }
        servers
    }

    fn mask_hex(mask: Option<u32>) -> String {
        mask.map_or_else(|| "0x30000000".to_string(), |bits| format!("0x{bits:08x}"))
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Quic443HelperFacts {
        pub(crate) helper_root_owned: bool,
        /// Where this account cannot look inside the directory (some distributions make
        /// `/etc/sudoers.d` root-only), `sudo -n -l` lists a NOPASSWD rule that names the helper.
        pub(crate) sudoers_root_owned: bool,
    }

    #[cfg(test)]
    pub(crate) fn quic443_helper_item_over(
        helper: Quic443HelperFacts,
        classifier: &ClassifierFacts,
        operator: &str,
        socket: &str,
    ) -> Item {
        quic443_helper_item_over_in(helper, classifier, operator, socket, None)
    }

    /// The helper carries its own block, the classifier step's helper-only mode, which runs ahead
    /// of the classifier step. A classifier step that refuses (a connection-mark conflict, say)
    /// then leaves the helper installed. The item is blocked by what blocks the classifier step.
    pub(crate) fn quic443_helper_item_over_in(
        helper: Quic443HelperFacts,
        classifier: &ClassifierFacts,
        operator: &str,
        socket: &str,
        minimal_dir: Option<&str>,
    ) -> Item {
        if helper.helper_root_owned && helper.sudoers_root_owned {
            return Item::done(QUIC443_HELPER_ID, QUIC443_HELPER_LABEL);
        }
        // The classifier item as if its table were absent: its step is the
        // one that installs the helper, so its script or its cause is ours.
        let step = classifier_item_over_in(
            &ClassifierFacts {
                table_present: false,
                ..*classifier
            },
            operator,
            socket,
            minimal_dir,
        );
        match step.script {
            Some(_) => Item {
                script_before: Some(CLASSIFIER_ID),
                ..Item::missing(
                    QUIC443_HELPER_ID,
                    QUIC443_HELPER_LABEL,
                    format!(
                        "not installed at {QUIC443_HELPER_PATH}. Run `min finalize-install` to \
                     install it."
                    ),
                    format!(
                        "installs the helper at {QUIC443_HELPER_PATH} that blocks UDP port 443 \
                     (QUIC) for boxes, and the sudoers rule at {QUIC443_SUDOERS_PATH} that \
                     lets {operator}'s daemon run it"
                    ),
                    quic443_helper_steps(operator),
                )
            },
            None => Item::cannot(
                QUIC443_HELPER_ID,
                QUIC443_HELPER_LABEL,
                step.cause.unwrap_or_default(),
            ),
        }
    }

    /// The step prints only warnings and errors under this. The placement call runs without it,
    /// because the script reads what that call prints.
    const CLASSIFIER_QUIET: &str = "MINIMAL_CLASSIFIER_QUIET=1";

    fn quic443_helper_steps(operator: &str) -> String {
        format!(
            "# The QUIC block helper and its sudoers rule, from the egress classifier's\n\
             # step in its helper-only mode. It runs ahead of the classifier step. The\n\
             # directory the step is staged in, and every directory on its path, must be\n\
             # root's and closed to others first. The staged copy is removed whether the\n\
             # step installs or fails.\n\
             {root_dir}\
             quic443_staged=$(mktemp \"{ANSWERER_PROGRAM_DIR}/.{CLASSIFIER_PROGRAM_NAME}.quic443.XXXXXX\")\n\
             cat > \"$quic443_staged\" <<\\{CLASSIFIER_SCRIPT_HEREDOC}\n\
             {CLASSIFIER_SCRIPT}\
             {CLASSIFIER_SCRIPT_HEREDOC}\n\
             chmod 0755 \"$quic443_staged\"\n\
             quic443_status=0\n\
             {CLASSIFIER_QUIET} \"$quic443_staged\" --user '{operator}' --quic443-helper-only || quic443_status=$?\n\
             rm -f \"$quic443_staged\"\n\
             exit \"$quic443_status\"\n",
            root_dir =
                crate::resolver::root_dir_steps(ANSWERER_PROGRAM_DIR, "root", QUIC443_HELPER_WHAT),
        )
    }

    const QUIC443_HELPER_WHAT: &str = "the QUIC block helper";

    const CLASSIFIER_WHAT: &str = "deny-all egress enforcement";

    const CLASSIFIER_PROGRAM_NAME: &str = "install-host-classifier.sh";

    pub(crate) fn classifier_items_on_this_host(
        global: &GlobalArgs,
        ct_mark_mask: Option<u32>,
    ) -> [Item; 2] {
        use std::os::unix::fs::MetadataExt as _;
        let (facts, operator, socket) = classifier_facts_on_this_host(global, ct_mark_mask);
        // Root-owned and writable by root alone: not a symlink, no group or
        // other write bit, and the same of the directory that holds it.
        let root_only = |meta: &std::fs::Metadata| meta.uid() == 0 && meta.mode() & 0o022 == 0;
        let root_owned_file = |path: &str| -> std::io::Result<bool> {
            let path = std::path::Path::new(path);
            let meta = std::fs::symlink_metadata(path)?;
            let parent_root_only = path
                .parent()
                .and_then(|dir| std::fs::symlink_metadata(dir).ok())
                .is_some_and(|dir| dir.is_dir() && root_only(&dir));
            Ok(meta.file_type().is_file() && root_only(&meta) && parent_root_only)
        };
        let helper_root_owned = root_owned_file(QUIC443_HELPER_PATH).unwrap_or(false);
        let helper = Quic443HelperFacts {
            helper_root_owned,
            sudoers_root_owned: match root_owned_file(QUIC443_SUDOERS_PATH) {
                Ok(owned) => owned,
                // Some distributions make `/etc/sudoers.d` root-only, so this
                // account cannot stat the drop-in. Ask sudo instead whether
                // this account may run the helper with no password: the
                // rule is NOPASSWD, so `sudo -n -l` answers without a prompt,
                // and only a rule that names the helper counts.
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    helper_root_owned && sudo_lets_this_account_run(QUIC443_HELPER_PATH)
                }
                Err(_) => false,
            },
        };
        let minimal_dir = global
            .minimal_dir
            .as_deref()
            .map(|dir| dir.display().to_string());
        let minimal_dir = minimal_dir.as_deref();
        [
            classifier_item_over_in(&facts, &operator, &socket, minimal_dir),
            quic443_helper_item_over_in(helper, &facts, &operator, &socket, minimal_dir),
        ]
    }

    /// A broad rule such as `NOPASSWD: ALL` does not count: it says nothing of the drop-in. False
    /// when sudo is absent or asks.
    fn sudo_lets_this_account_run(path: &str) -> bool {
        std::process::Command::new("sudo")
            .args(["-n", "-l"])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .is_ok_and(|out| {
                out.status.success()
                    && sudo_listing_names_nopasswd(&String::from_utf8_lossy(&out.stdout), path)
            })
    }

    pub(crate) fn sudo_listing_names_nopasswd(listing: &str, path: &str) -> bool {
        listing.lines().any(|line| {
            line.split_once("NOPASSWD:").is_some_and(|(_, commands)| {
                commands
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .any(|token| token == path)
            })
        })
    }

    /// The pid is the holder of the instance lock beside the socket, as the kernel lists it in
    /// `/proc/locks`, never the pid written into the file: the file is the account's to edit, and
    /// a lock no process holds names nothing. It counts only while `/proc/<pid>/comm` reads
    /// `minimald` and its cgroup is readable and outside the tree. A holder anywhere under `root`
    /// (a box leaf among them) is never reported, as the step's `--place-listener` never moves it.
    fn unplaced_daemon_pid(root: &std::path::Path, socket: &std::path::Path) -> Option<u32> {
        use std::os::unix::fs::MetadataExt as _;
        let lock = socket.parent()?.join(paths::MINIMALD_LOCK_FILE);
        let meta = std::fs::metadata(lock).ok()?;
        let locks = std::fs::read_to_string("/proc/locks").ok()?;
        let pid = lock_holder(
            std::path::Path::new("/proc"),
            &locks,
            meta.dev(),
            meta.ino(),
        )?;
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
        if comm.trim() != "minimald" {
            return None;
        }
        let members = std::fs::read_to_string(root.join("daemon").join("cgroup.procs")).ok()?;
        let placed = members
            .lines()
            .any(|member| member.trim().parse::<u32>() == Ok(pid));
        if placed {
            return None;
        }
        let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        (!stands_in_tree(&cgroup, std::path::Path::new("/sys/fs/cgroup"), root)?).then_some(pid)
    }

    /// `None` when the listing has no unified `0::` line, which is unknown and so never reported
    /// as outside.
    pub(crate) fn stands_in_tree(
        cgroup: &str,
        mount: &std::path::Path,
        root: &std::path::Path,
    ) -> Option<bool> {
        let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
        Some(
            mount
                .join(path.trim().trim_start_matches('/'))
                .starts_with(root),
        )
    }

    /// The listing's device is not compared: `/proc/locks` prints the superblock's, and on btrfs
    /// `stat` gives the subvolume's own anonymous device instead, so the two differ for the same
    /// file.
    pub(crate) fn lock_holder(
        proc: &std::path::Path,
        locks: &str,
        dev: u64,
        inode: u64,
    ) -> Option<u32> {
        use std::os::unix::fs::MetadataExt as _;
        lock_holders(locks, inode).into_iter().find(|pid| {
            std::fs::read_dir(proc.join(pid.to_string()).join("fd")).is_ok_and(|fds| {
                fds.flatten().any(|fd| {
                    std::fs::metadata(fd.path())
                        .is_ok_and(|meta| meta.dev() == dev && meta.ino() == inode)
                })
            })
        })
    }

    /// Matches the inode on any device in `/proc/locks` lines of the form `<n>: FLOCK ADVISORY
    /// WRITE <pid> <major>:<minor>:<inode> <start> <end>`. Blocked waiters (`->` lines) are not
    /// holders.
    pub(crate) fn lock_holders(locks: &str, inode: u64) -> Vec<u32> {
        locks
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let [_, "FLOCK", _, "WRITE", pid, id, ..] = fields.as_slice() else {
                    return None;
                };
                let mut parts = id.split(':');
                let (Some(_), Some(_), Some(ino), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return None;
                };
                if ino.parse::<u64>().ok()? == inode {
                    pid.parse().ok()
                } else {
                    None
                }
            })
            .collect()
    }

    fn classifier_facts_on_this_host(
        global: &GlobalArgs,
        ct_mark_mask: Option<u32>,
    ) -> (ClassifierFacts, String, String) {
        use std::os::unix::fs::MetadataExt as _;
        let root = std::path::Path::new(CLASSIFIER_TREE_ROOT);
        let copy_current = std::fs::read(CLASSIFIER_PROGRAM_PATH)
            .is_ok_and(|bytes| bytes == CLASSIFIER_SCRIPT.as_bytes());
        let systemctl = ["/usr/bin/systemctl", "/bin/systemctl"]
            .iter()
            .any(|path| std::path::Path::new(path).is_file());
        let units_enabled = systemctl.then(|| {
            let wants = "/etc/systemd/system/multi-user.target.wants";
            let sockets = "/etc/systemd/system/sockets.target.wants";
            [
                CLASSIFIER_UNIT_SERVICE_PATH.to_string(),
                PLACE_UNIT_SERVICE_PATH.to_string(),
                PLACE_UNIT_SOCKET_PATH.to_string(),
                format!("{wants}/{CLASSIFIER_SYSTEMD_UNIT}.service"),
                format!("{sockets}/{PLACE_SYSTEMD_UNIT}.socket"),
            ]
            .iter()
            .all(|path| std::path::Path::new(path).exists())
                // A leftover path-unit pair is a placement SELinux can stop, so an install that
                // still carries it is not done.
                && !std::path::Path::new(LEGACY_PLACE_UNIT_PATH_PATH).exists()
        });
        // The tree is delegated to one account: the step chowns the boxes
        // subtree to it, so its owner is the account the install is for.
        let me = nix::unistd::geteuid().as_raw();
        let other_owner = std::fs::metadata(root.join("boxes"))
            .ok()
            .map(|meta| meta.uid())
            .filter(|uid| *uid != me);
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let recorded = recorded_mask(root);
        let socket_path = crate::client::resolve_socket_path(global.minimal_dir.as_deref(), false);
        let unplaced_daemon = socket_path
            .as_deref()
            .ok()
            .and_then(|socket| unplaced_daemon_pid(root, socket));
        let socket = socket_path
            .map(|path| path.display().to_string())
            .unwrap_or_default();
        let placer_listening = systemctl.then(|| {
            use std::os::unix::fs::FileTypeExt as _;
            std::fs::symlink_metadata(paths::PLACE_REQUEST_SOCKET)
                .is_ok_and(|meta| meta.file_type().is_socket())
        });
        (
            ClassifierFacts {
                table_present: recorded.is_some(),
                rules: box_rules(
                    root,
                    &std::fs::read_to_string(RESOLV_CONF).unwrap_or_default(),
                ),
                recorded_mask: recorded,
                requested_mask: ct_mark_mask,
                copy_current,
                units_enabled,
                other_owner,
                root: me == 0,
                mount: cgroup2_mount_from(&mountinfo),
                unplaced_daemon,
                placer_listening,
            },
            crate::resolver::operator_name(),
            socket,
        )
    }

    /// When `already_member` is true the group database lists the operator already, so only a new
    /// login is missing and the step has nothing to add or record for `--undo` to take back.
    pub(crate) fn kvm_item_over(
        open: Result<(), std::io::Error>,
        operator: &str,
        already_member: bool,
    ) -> Item {
        match open {
            Ok(()) => Item::done(KVM_ID, KVM_LABEL),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                if operator.is_empty() {
                    return Item::cannot(
                        KVM_ID,
                        KVM_LABEL,
                        "could not read this process's user name, so there is no account \
                         to add to the kvm group"
                            .to_string(),
                    );
                }
                if already_member {
                    return Item::cannot(
                        KVM_ID,
                        KVM_LABEL,
                        format!(
                            "{operator} is in the kvm group already, but this login predates \
                             it; log out and back in (or restart the daemon from a new login) \
                             and /dev/kvm opens"
                        ),
                    );
                }
                if operator.contains(['\'', '\n', ' ']) {
                    return Item::cannot(
                        KVM_ID,
                        KVM_LABEL,
                        format!(
                            "this process's user name ({operator:?}) holds a quote, a space or \
                             a newline, which the script cannot quote; add the account to the \
                             kvm group by hand"
                        ),
                    );
                }
                Item::missing(
                    KVM_ID,
                    KVM_LABEL,
                    format!(
                        "VM boots fail with /dev/kvm: permission denied, because {operator} is \
                         not in the kvm group"
                    ),
                    format!(
                        "adds {operator} to the kvm group (it takes effect at your next login)"
                    ),
                    format!(
                        "# KVM access: the Linux VM provider drives KVM, which the kvm group may\n\
                         # open. The record names who was added, one per line, so --undo takes\n\
                         # back only those, and one user's run never drops another's name.\n\
                         usermod -aG kvm '{operator}'\n\
                         mkdir -p /var/lib/minimal\n\
                         grep -qxF '{operator}' {KVM_GROUP_RECORD} 2>/dev/null || \
                         printf '%s\\n' '{operator}' >> {KVM_GROUP_RECORD}\n"
                    ),
                )
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Item::cannot(
                KVM_ID,
                KVM_LABEL,
                "/dev/kvm is not there: the KVM module is not loaded, or this machine has no \
                 hardware virtualization"
                    .to_string(),
            ),
            Err(err) => Item::cannot(KVM_ID, KVM_LABEL, format!("opening /dev/kvm: {err}")),
        }
    }

    pub(crate) fn in_kvm_group(group: &str, operator: &str) -> bool {
        in_group(group, "kvm", operator)
    }

    pub(crate) fn in_group(group: &str, name: &str, operator: &str) -> bool {
        !operator.is_empty()
            && group.lines().any(|line| {
                let mut fields = line.split(':');
                fields.next() == Some(name)
                    && fields
                        .nth(2)
                        .is_some_and(|members| members.split(',').any(|m| m == operator))
            })
    }

    /// `defaulted` is true when no `--provider`, `MIN_PROVIDER` or `provider` key named the native
    /// provider, so the `/dev/kvm` fallback chose it.
    pub(crate) fn offers_native_kvm_item(defaulted: bool, open: &std::io::Result<()>) -> bool {
        defaulted
            && open
                .as_ref()
                .is_err_and(|err| err.kind() == std::io::ErrorKind::PermissionDenied)
    }

    pub(crate) fn native_kvm_item(mut item: Item) -> Item {
        if item.state == ItemState::Missing {
            item.today = Some(NATIVE_KVM_TODAY.to_string());
            item.step = item.step.map(|step| format!("{step}. {NATIVE_KVM_STEP}"));
        }
        item
    }

    pub(crate) const NATIVE_KVM_TODAY: &str = "min uses the native provider, not the VM \
        provider, because /dev/kvm does not open for you";

    pub(crate) const NATIVE_KVM_STEP: &str = "From then on min uses the VM provider by \
        default. Boxes you started on the native provider stay reachable with --provider \
        local, as in min --provider local ls";

    pub(crate) fn kvm_item_on_this_host(open: std::io::Result<()>) -> Item {
        let operator = crate::resolver::operator_name();
        let group = std::fs::read_to_string("/etc/group").unwrap_or_default();
        kvm_item_over(open, &operator, in_kvm_group(&group, &operator))
    }

    const TPM_LABEL: &str = "TPM access for the key of Minimal's encrypted file store";

    pub(crate) const TPM_DEVICE: &str = "/dev/tpmrm0";

    /// `None` on a host with no TPM device, which has nothing to join. `group` is the device's own
    /// group, read from the device node and never assumed.
    pub(crate) fn tpm_item_over(
        open: Result<(), std::io::Error>,
        group: Option<&str>,
        operator: &str,
        already_member: bool,
    ) -> Option<Item> {
        let cannot = |cause: String| Some(Item::cannot(TPM_ID, TPM_LABEL, cause));
        match open {
            Ok(()) => Some(Item::done(TPM_ID, TPM_LABEL)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                let Some(group) = group else {
                    return cannot(format!(
                        "{TPM_DEVICE} does not open for you, and it gives no group other than \
                         root's both read and write access, so no group membership opens it"
                    ));
                };
                if operator.is_empty() {
                    return cannot(format!(
                        "could not read this process's user name, so there is no account to \
                         add to the {group} group"
                    ));
                }
                if already_member {
                    return cannot(format!(
                        "{operator} is in the {group} group already, but this login predates \
                         it; log out and back in and {TPM_DEVICE} opens"
                    ));
                }
                if operator.contains(['\'', '\n', ' ']) {
                    return cannot(format!(
                        "this process's user name ({operator:?}) holds a quote, a space or a \
                         newline, which the script cannot quote; add the account to the \
                         {group} group by hand"
                    ));
                }
                if !group
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                {
                    return cannot(format!(
                        "the group of {TPM_DEVICE} ({group:?}) has a name the script cannot \
                         quote; add {operator} to it by hand"
                    ));
                }
                Some(Item::missing(
                    TPM_ID,
                    TPM_LABEL,
                    format!(
                        "{TPM_DEVICE} does not open for {operator}, so an encrypted file \
                         store that Minimal makes keeps its key in a file"
                    ),
                    format!(
                        "adds {operator} to the {group} group, which owns {TPM_DEVICE} (it \
                         takes effect at your next login). The TPM then seals the key of an \
                         encrypted file store that Minimal makes after that login, so a copy of \
                         your home directory does not decrypt on another machine, unless the \
                         TPM's owner hierarchy has a password and the TPM keeps no persistent \
                         storage key. A store that has its key in a file keeps it there. The \
                         group lets every program you run send the TPM any command. On a TPM \
                         whose owner and lockout hierarchies have no password, that includes \
                         clearing the TPM, which destroys other keys sealed to it, such as a \
                         disk-unlock binding"
                    ),
                    format!(
                        "# TPM access: the group of {TPM_DEVICE} may open the TPM, which seals \
                         the key\n\
                         # of Minimal's encrypted file store. The record names the group and \
                         who was\n\
                         # added, one pair per line, so --undo takes back only those. A\n\
                         # membership that is there already is not the step's, and is not\n\
                         # recorded.\n\
                         if ! id -nG '{operator}' | tr ' ' '\\n' | grep -qxF '{group}' ; then\n\
                         \x20 usermod -aG '{group}' '{operator}'\n\
                         \x20 mkdir -p /var/lib/minimal\n\
                         \x20 grep -qxF '{group} {operator}' {TPM_GROUP_RECORD} 2>/dev/null || \
                         printf '%s\\n' '{group} {operator}' >> {TPM_GROUP_RECORD}\n\
                         fi\n"
                    ),
                ))
            }
            Err(err) => cannot(format!("opening {TPM_DEVICE}: {err}")),
        }
    }

    pub(crate) fn device_group(group: &str, gid: u32, mode: u32) -> Option<&str> {
        if gid == 0 || mode & 0o060 != 0o060 {
            return None;
        }
        group.lines().find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            (fields.nth(1)?.parse() == Ok(gid) && !name.is_empty()).then_some(name)
        })
    }

    pub(crate) fn tpm_item_on_this_host() -> Option<Item> {
        use std::os::unix::fs::MetadataExt as _;
        let open = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(TPM_DEVICE)
            .map(|_| ());
        let operator = crate::resolver::operator_name();
        let group = std::fs::read_to_string("/etc/group").unwrap_or_default();
        let name = std::fs::metadata(TPM_DEVICE)
            .ok()
            .and_then(|meta| device_group(&group, meta.gid(), meta.mode()));
        let member = name.is_some_and(|name| in_group(&group, name, &operator));
        tpm_item_over(open, name, &operator, member)
    }

    pub(crate) const VM_USERS_ID: &str = "vm-users";
    const VM_USERS_LABEL: &str = "separate users for the VM and its network switch";
    pub(crate) const VMM_USER: &str = "minimal-vmm";
    /// The user gvproxy and the EGW process run as.
    pub(crate) const GVPROXY_USER: &str = "minimal-gvproxy";
    /// The sudoers drop-in. Its name has no `.`, so `sudo` reads it.
    pub(crate) const SUDOERS_DROP_IN: &str = "/etc/sudoers.d/minimal-vm";
    /// A world-readable copy of the drop-in: `/etc/sudoers.d` is not readable by the login, so the
    /// probe compares this copy. A drop-in that root deletes or edits while the copy stays reads as
    /// done, and the `sudo -n` spawn then fails and says so.
    pub(crate) const VM_USERS_RECORD: &str = "/var/lib/minimal/finalize-install-vm-users";
    /// The root-owned base of the gvproxy, gvproxy config and gate dirs.
    pub(crate) const VM_USERS_BASE: &str = "/var/lib/minimal";
    pub(crate) const EGW_SUBCOMMAND: &str = "__egw";
    pub(crate) const STOP_SUBCOMMAND: &str = "__stop-group";
    pub(crate) const VMM_SUBCOMMAND: &str = "__krun-vmm";
    /// The test that follows every `cd -P` in the script: `..` is the directory the walk was in,
    /// by device and inode. The caller ends it with the message, `" >&2; exit 1; }`.
    const CD_PARENT_CHECK: &str = "[ \"$(stat -c %d:%i ..)\" = \"$here\" ] || { echo \"";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct DirFact {
        pub uid: u32,
        pub gid: u32,
        /// The permission bits with setgid: `st_mode & 0o7777`.
        pub mode: u32,
        pub is_dir: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct VmUsersLayout {
        pub host_dir: std::path::PathBuf,
        pub vm_dir: std::path::PathBuf,
        pub gvproxy_dir: std::path::PathBuf,
        pub gvproxy_config_dir: std::path::PathBuf,
        pub gate_dir: std::path::PathBuf,
    }

    impl VmUsersLayout {
        pub(crate) fn new(host_dir: std::path::PathBuf, operator: &str, vm: &str) -> Self {
            let vm_dir = std::path::Path::new(VM_USERS_BASE).join(operator).join(vm);
            VmUsersLayout {
                host_dir,
                gvproxy_dir: vm_dir.join("gvproxy"),
                gvproxy_config_dir: vm_dir.join("gvproxy-config"),
                gate_dir: vm_dir.join("gate"),
                vm_dir,
            }
        }

        pub(crate) fn vmm_dir(&self) -> std::path::PathBuf {
            self.host_dir.join("vmm")
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct VmUsersFacts {
        pub operator: String,
        pub operator_uid: u32,
        /// `/etc/passwd`.
        pub passwd: String,
        /// `/etc/group`.
        pub group: String,
        /// The VM name the rules name.
        pub vm: String,
        pub layout: VmUsersLayout,
        pub host_dir: Option<DirFact>,
        pub vmm: Option<DirFact>,
        pub gvproxy_dir: Option<DirFact>,
        pub gvproxy_config_dir: Option<DirFact>,
        pub gate_dir: Option<DirFact>,
        /// [`VM_USERS_RECORD`], when readable.
        pub record: Option<String>,
        /// The `minvmd` the rules name, or why no rule can name it.
        pub minvmd: Result<std::path::PathBuf, String>,
        /// The gvproxy the rule names, or why no rule can name it.
        pub gvproxy: Result<std::path::PathBuf, String>,
    }

    pub(crate) fn passwd_ids(passwd: &str, user: &str) -> Option<(u32, u32)> {
        passwd.lines().find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            (fields.len() >= 4 && fields[0] == user)
                .then(|| Some((fields[2].parse().ok()?, fields[3].parse().ok()?)))
                .flatten()
        })
    }

    pub(crate) fn group_entry(group: &str, group_name: &str) -> Option<(u32, Vec<String>)> {
        group.lines().find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 4 || fields[0] != group_name {
                return None;
            }
            let members = fields[3]
                .split(',')
                .filter(|m| !m.is_empty())
                .map(str::to_string)
                .collect();
            Some((fields[2].parse().ok()?, members))
        })
    }

    /// `arg` escaped for a sudoers command line: `\`, `,`, `:` and `=`
    /// take a backslash. `None` when it holds a character no rule can carry
    /// as one literal argument: whitespace, a control character, a quote,
    /// `#`, or one of the sudoers wildcard and negation characters `*`, `?`,
    /// `[`, `]` and `!`, which make a rule match more than one command line.
    pub(crate) fn sudoers_arg(arg: &str) -> Option<String> {
        if arg.is_empty()
            || arg.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || matches!(c, '\'' | '"' | '#' | '*' | '?' | '[' | ']' | '!')
            })
        {
            return None;
        }
        let mut out = String::with_capacity(arg.len());
        for c in arg.chars() {
            if matches!(c, '\\' | ',' | ':' | '=') {
                out.push('\\');
            }
            out.push(c);
        }
        Some(out)
    }

    /// `None` when a path or a name cannot be a literal sudoers argument.
    pub(crate) fn sudoers_drop_in(
        operator: &str,
        vm: &str,
        layout: &VmUsersLayout,
        minvmd: &std::path::Path,
        gvproxy: &std::path::Path,
    ) -> Option<String> {
        let path = |p: &std::path::Path| sudoers_arg(p.to_str()?);
        let minvmd = path(minvmd)?;
        let gvproxy = path(gvproxy)?;
        let vm = sudoers_arg(vm)?;
        let config = path(&layout.gvproxy_config_dir.join("gvproxy.yaml"))?;
        let listen = sudoers_arg(&format!(
            "unix://{}",
            layout.gvproxy_dir.join("gvproxy-switch.sock").to_str()?
        ))?;
        let operator = sudoers_arg(operator)?;
        Some(format!(
            "# Written by min finalize-install. It lets {operator} start the Minimal VM as\n\
             # {VMM_USER} and its network switch as {GVPROXY_USER}, and nothing else.\n\
             Cmnd_Alias MINIMAL_GVPROXY_SPAWN = {gvproxy} -config {config} -listen {listen} -ssh-port -1\n\
             Cmnd_Alias MINIMAL_EGW_SPAWN = {minvmd} {EGW_SUBCOMMAND} {vm}\n\
             Cmnd_Alias MINIMAL_VMM_SPAWN = {minvmd} {VMM_SUBCOMMAND} {vm}\n\
             Cmnd_Alias MINIMAL_STOP = {minvmd} {STOP_SUBCOMMAND} {vm}\n\
             Defaults!MINIMAL_GVPROXY_SPAWN env_reset, !env_keep, umask=0077, umask_override\n\
             Defaults!MINIMAL_EGW_SPAWN env_reset, !env_keep, !use_pty\n\
             Defaults!MINIMAL_VMM_SPAWN env_reset, !env_keep, !use_pty\n\
             Defaults!MINIMAL_STOP env_reset, !env_keep, !use_pty\n\
             {operator} ALL = ({GVPROXY_USER}) NOPASSWD: MINIMAL_GVPROXY_SPAWN, MINIMAL_EGW_SPAWN\n\
             {operator} ALL = ({VMM_USER}) NOPASSWD: MINIMAL_VMM_SPAWN\n\
             {operator} ALL = ({GVPROXY_USER}) NOPASSWD: MINIMAL_STOP\n\
             {operator} ALL = ({VMM_USER}) NOPASSWD: MINIMAL_STOP\n"
        ))
    }

    fn dir_is(fact: Option<DirFact>, uid: u32, gid: u32, mode: u32) -> bool {
        fact.is_some_and(|f| f.is_dir && f.uid == uid && f.gid == gid && f.mode == mode)
    }

    /// The host dir and `vmm/` sit in the login's state dir, which the login can change while root
    /// works there. So root reaches them by `cd -P`, checks that `pwd -P` is the path it means and
    /// checks the owner of `.`, and changes only `.`.
    fn vm_users_script(facts: &VmUsersFacts, drop_in: &str) -> String {
        let op = &facts.operator;
        let layout = &facts.layout;
        let host_dir = layout.host_dir.display().to_string();
        let components: Vec<String> = layout
            .host_dir
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        let last = components.len();
        let mut walk = String::new();
        let mut here = String::new();
        for (i, name) in components.iter().enumerate() {
            let want = if i + 1 == last {
                "[ \"$owner\" = \"$op_uid\" ]"
            } else {
                "[ \"$owner\" = 0 ] || [ \"$owner\" = \"$op_uid\" ]"
            };
            here.push('/');
            here.push_str(name);
            // The login can swap the entry for a symlink between the `-L`
            // test and the `cd`. So the device and inode of `.` are kept
            // before the `cd`, and `..` must have them after it: the `cd`
            // went one level down from where the walk was. The physical
            // path is checked too.
            walk.push_str(&format!(
                "  [ ! -L '{name}' ] || {{ echo \"{host_dir}: a component is a symlink\" >&2; exit 1; }}\n\
                 \x20 here=$(stat -c %d:%i .)\n\
                 \x20 cd -P -- '{name}'\n\
                 \x20 {CD_PARENT_CHECK}{host_dir}: a component moved\" >&2; exit 1; }}\n\
                 \x20 [ \"$(pwd -P)\" = '{here}' ] || {{ echo \"{host_dir}: a component is a symlink\" >&2; exit 1; }}\n\
                 \x20 owner=$(stat -c %u .)\n\
                 \x20 {want} || {{ echo \"{host_dir}: a component has another owner\" >&2; exit 1; }}\n"
            ));
        }
        let base = VM_USERS_BASE;
        let login_dir = std::path::Path::new(base).join(op);
        format!(
            "# Separate users for the VM: the VMM child runs as {VMM_USER} and gvproxy as\n\
             # {GVPROXY_USER}, each started through sudo under a drop-in that permits\n\
             # only those spawns. {op} is the one login member of both groups.\n\
             getent group {VMM_USER} >/dev/null || groupadd --system {VMM_USER}\n\
             getent passwd {VMM_USER} >/dev/null || useradd --system --gid {VMM_USER} \
             --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin {VMM_USER}\n\
             getent group {GVPROXY_USER} >/dev/null || groupadd --system {GVPROXY_USER}\n\
             getent passwd {GVPROXY_USER} >/dev/null || useradd --system --gid {GVPROXY_USER} \
             --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin {GVPROXY_USER}\n\
             # Each group has one login member. Another member stops this step\n\
             # here, and nobody is removed from a group.\n\
             for group in {VMM_USER} {GVPROXY_USER}; do\n\
             \x20 members=$(getent group \"$group\" | cut -d: -f4)\n\
             \x20 [ -z \"$members\" ] || [ \"$members\" = '{op}' ] || \
             {{ echo \"group $group already has the members $members\" >&2; exit 1; }}\n\
             \x20 gpasswd -a '{op}' \"$group\" >/dev/null\n\
             done\n\
             # The provider dir and its vmm/ subdirectory, reached from / one checked\n\
             # component at a time and checked with pwd -P; only . is changed.\n\
             (\n\
             \x20 op_uid=$(id -u '{op}')\n\
             \x20 cd /\n\
             {walk}\
             \x20 chgrp {VMM_USER} .\n\
             \x20 chmod 0710 .\n\
             \x20 [ -e vmm ] || mkdir -m 0700 vmm\n\
             \x20 [ ! -L vmm ] || {{ echo \"{host_dir}/vmm is a symlink\" >&2; exit 1; }}\n\
             \x20 here=$(stat -c %d:%i .)\n\
             \x20 cd -P vmm\n\
             \x20 {CD_PARENT_CHECK}{host_dir}/vmm moved\" >&2; exit 1; }}\n\
             \x20 [ \"$(pwd -P)\" = '{here}/vmm' ] || \
             {{ echo \"{host_dir}/vmm is a symlink\" >&2; exit 1; }}\n\
             \x20 owner=$(stat -c %u .)\n\
             \x20 [ \"$owner\" = 0 ] || [ \"$owner\" = \"$(id -u {VMM_USER})\" ] || \
             {{ echo \"{host_dir}/vmm has another owner\" >&2; exit 1; }}\n\
             \x20 chown root:root .\n\
             \x20 chmod 0700 .\n\
             \x20 chown {VMM_USER}:{VMM_USER} .\n\
             \x20 chmod 0750 .\n\
             )\n\
             # The gvproxy, gvproxy config and gate dirs, under root-owned parents.\n\
             install -d -o root -g root -m 0755 {base} '{login_dir}' '{vm_dir}'\n\
             install -d -o {GVPROXY_USER} -g {GVPROXY_USER} -m 0750 '{gvproxy_dir}'\n\
             install -d -o '{op}' -g {GVPROXY_USER} -m 0750 '{config_dir}'\n\
             install -d -o {GVPROXY_USER} -g {VMM_USER} -m 0710 '{gate_dir}'\n\
             chmod 2710 '{gate_dir}'\n\
             # The drop-in, checked by visudo before it is put in place.\n\
             drop_in=$(mktemp)\n\
             cat > \"$drop_in\" <<\\MINIMAL_VM_USERS_EOF\n\
             {drop_in}\
             MINIMAL_VM_USERS_EOF\n\
             visudo -cqf \"$drop_in\"\n\
             install -o root -g root -m 0440 \"$drop_in\" {SUDOERS_DROP_IN}\n\
             install -o root -g root -m 0644 \"$drop_in\" {VM_USERS_RECORD}\n\
             rm -f \"$drop_in\"\n",
            login_dir = login_dir.display(),
            vm_dir = layout.vm_dir.display(),
            gvproxy_dir = layout.gvproxy_dir.display(),
            config_dir = layout.gvproxy_config_dir.display(),
            gate_dir = layout.gate_dir.display(),
        )
    }

    pub(crate) fn vm_users_item_over(facts: &VmUsersFacts) -> Item {
        let op = &facts.operator;
        if op.is_empty() {
            return Item::cannot(
                VM_USERS_ID,
                VM_USERS_LABEL,
                "could not read this process's user name, so there is no account to start \
                 the VM for"
                    .to_string(),
            );
        }
        if op.contains(['\'', '\n', ' ', '/']) || sudoers_arg(op).is_none() {
            return Item::cannot(
                VM_USERS_ID,
                VM_USERS_LABEL,
                format!(
                    "this process's user name ({op:?}) holds a character the script cannot \
                     quote"
                ),
            );
        }
        let minvmd = match &facts.minvmd {
            Ok(path) => path,
            Err(why) => return Item::cannot(VM_USERS_ID, VM_USERS_LABEL, why.clone()),
        };
        let gvproxy = match &facts.gvproxy {
            Ok(path) => path,
            Err(why) => return Item::cannot(VM_USERS_ID, VM_USERS_LABEL, why.clone()),
        };
        // The script prints the host dir path inside double quotes, where
        // `$`, a backtick and `\` keep a meaning to the shell. So those
        // characters are refused too.
        let paths_quotable = [&facts.layout.host_dir, &facts.layout.vm_dir]
            .iter()
            .all(|p| {
                p.to_str()
                    .is_some_and(|s| sudoers_arg(s).is_some() && !s.contains(['$', '`', '\\']))
            });
        let Some(drop_in) = sudoers_drop_in(op, &facts.vm, &facts.layout, minvmd, gvproxy)
            .filter(|_| paths_quotable)
        else {
            return Item::cannot(
                VM_USERS_ID,
                VM_USERS_LABEL,
                "a path the sudo rules or the setup script must name holds a space, a quote, \
                 a newline, a `$`, a backtick or a backslash"
                    .to_string(),
            );
        };

        // The script walks into the host dir and does not create it.
        if !facts.host_dir.is_some_and(|f| f.is_dir) {
            return Item::cannot(
                VM_USERS_ID,
                VM_USERS_LABEL,
                format!(
                    "{} does not exist yet, so there is no VM directory to set up. minvmd \
                     creates it the first time the VM starts",
                    facts.layout.host_dir.display()
                ),
            );
        }

        let vmm = passwd_ids(&facts.passwd, VMM_USER);
        let gvp = passwd_ids(&facts.passwd, GVPROXY_USER);
        let vmm_group = group_entry(&facts.group, VMM_USER);
        let gvp_group = group_entry(&facts.group, GVPROXY_USER);
        // Each group has one login member. Another member is never removed: the item refuses and
        // names it.
        for (name, entry) in [(VMM_USER, &vmm_group), (GVPROXY_USER, &gvp_group)] {
            let others: Vec<&str> = entry
                .iter()
                .flat_map(|(_, members)| members.iter())
                .map(String::as_str)
                .filter(|m| m != op)
                .collect();
            if !others.is_empty() {
                let member = match others.as_slice() {
                    [one] => *one,
                    _ => "<member>",
                };
                return Item::cannot(
                    VM_USERS_ID,
                    VM_USERS_LABEL,
                    format!(
                        "the {name} group already has other members: {}. The group can have \
                         one login member only. Remove each one with `sudo gpasswd -d {member} \
                         {name}`, then run `min finalize-install` again",
                        others.join(", ")
                    ),
                );
            }
        }
        let one_member = |entry: &Option<(u32, Vec<String>)>| {
            entry
                .as_ref()
                .is_some_and(|(_, members)| members.len() == 1 && members[0] == *op)
        };
        let done = match (vmm, gvp, &vmm_group, &gvp_group) {
            (Some((vmm_uid, _)), Some((gvp_uid, _)), Some((vmm_gid, _)), Some((gvp_gid, _))) => {
                let (vmm_gid, gvp_gid) = (*vmm_gid, *gvp_gid);
                one_member(&vmm_group)
                    && one_member(&gvp_group)
                    && facts.host_dir.is_some_and(|f| {
                        f.is_dir
                            && f.uid == facts.operator_uid
                            && f.gid == vmm_gid
                            && f.mode == 0o710
                    })
                    && dir_is(facts.vmm, vmm_uid, vmm_gid, 0o750)
                    && dir_is(facts.gvproxy_dir, gvp_uid, gvp_gid, 0o750)
                    && dir_is(facts.gvproxy_config_dir, facts.operator_uid, gvp_gid, 0o750)
                    && dir_is(facts.gate_dir, gvp_uid, vmm_gid, 0o2710)
                    && facts.record.as_deref() == Some(drop_in.as_str())
            }
            _ => false,
        };
        if done {
            return Item::done(VM_USERS_ID, VM_USERS_LABEL);
        }
        Item::missing(
            VM_USERS_ID,
            VM_USERS_LABEL,
            format!(
                "the VM and its network switch cannot start as their own users, because \
                 {VMM_USER}, {GVPROXY_USER} or the sudo rule that starts them is not set up"
            ),
            format!(
                "creates the {VMM_USER} and {GVPROXY_USER} users, adds {op} to their groups \
                 (it takes effect at your next login), and installs {SUDOERS_DROP_IN}"
            ),
            vm_users_script(facts, &drop_in),
        )
    }

    /// `path` when every component, from `/` down, is owned by root and
    /// writable by nobody else, so a sudo rule can name it. The reason
    /// otherwise.
    pub(crate) fn root_owned_binary(path: &std::path::Path) -> Result<std::path::PathBuf, String> {
        use std::os::unix::fs::MetadataExt as _;
        let real = std::fs::canonicalize(path)
            .map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
        for dir in real.ancestors() {
            let meta = std::fs::symlink_metadata(dir)
                .map_err(|e| format!("{} cannot be read: {e}", dir.display()))?;
            if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Err(format!(
                    "{} is not a root-owned binary that only root can change, so no sudo rule \
                     can start it as another user; install it under /usr/local/bin",
                    real.display()
                ));
            }
        }
        Ok(real)
    }

    fn minvmd_on_path() -> Result<std::path::PathBuf, String> {
        std::env::var_os("PATH")
            .and_then(|path| {
                std::env::split_paths(&path)
                    .map(|dir| dir.join("minvmd"))
                    .find(|candidate| candidate.is_file())
            })
            .ok_or_else(|| "minvmd is not on PATH".to_string())
    }

    fn dir_fact(path: &std::path::Path) -> Option<DirFact> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(path).ok()?;
        Some(DirFact {
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode() & 0o7777,
            is_dir: meta.file_type().is_dir(),
        })
    }

    // No caller exists until minvmd spawns through `sudo -n`.
    #[allow(dead_code)]
    pub(crate) fn vm_users_item_on_this_host() -> Item {
        let operator = crate::resolver::operator_name();
        let host_dir = paths::host_dir(&paths::minimal_state_dir(), paths::HostKind::Minvmd, 0)
            .as_utf8_path()
            .as_std_path()
            .to_path_buf();
        // The script refuses a symlink in the path, and `/home` is a
        // symlink on some hosts. So the item works on the real path.
        let host_dir = std::fs::canonicalize(&host_dir).unwrap_or(host_dir);
        let vm = paths::host_name(paths::HostKind::Minvmd, 0);
        let layout = VmUsersLayout::new(host_dir, &operator, &vm);
        let facts = VmUsersFacts {
            operator_uid: nix::unistd::getuid().as_raw(),
            passwd: std::fs::read_to_string("/etc/passwd").unwrap_or_default(),
            group: std::fs::read_to_string("/etc/group").unwrap_or_default(),
            vm,
            host_dir: dir_fact(&layout.host_dir),
            vmm: dir_fact(&layout.vmm_dir()),
            gvproxy_dir: dir_fact(&layout.gvproxy_dir),
            gvproxy_config_dir: dir_fact(&layout.gvproxy_config_dir),
            gate_dir: dir_fact(&layout.gate_dir),
            record: std::fs::read_to_string(VM_USERS_RECORD).ok(),
            minvmd: minvmd_on_path().and_then(|p| root_owned_binary(&p)),
            gvproxy: root_owned_binary(&switch::installed_gvproxy_bin()),
            layout,
            operator,
        };
        vm_users_item_over(&facts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(id: &'static str) -> Item {
        Item::done(id, "a done item")
    }

    fn missing(id: &'static str, block: &str) -> Item {
        Item::missing(
            id,
            "a missing item",
            "what it costs today".to_string(),
            "what the step changes".to_string(),
            format!("# The step: {block}.\necho {block}\n"),
        )
    }

    fn cannot(id: &'static str, cause: &str) -> Item {
        Item::cannot(id, "an unfixable item", cause.to_string())
    }

    #[test]
    fn finalize_install_finished_host_runs_nothing_and_exits_zero() {
        let plan = Plan {
            items: vec![done("names"), done("userns-profile")],
        };
        assert!(plan.finished());
        assert_eq!(plan.summary(), format!("{FINISHED}\n"));
        assert_eq!(plan.script(), None);
        assert_eq!(plan.exit_code(), 0);
        assert!(plan.json().contains("\"finished\":true"), "{}", plan.json());
    }

    #[test]
    fn finalize_install_lists_unfixable_facts_and_runs_the_rest() {
        let plan = Plan {
            items: vec![
                missing("names", "names"),
                cannot("classifier", "cgroup2 is mounted without nsdelegate"),
            ],
        };
        let summary = plan.summary();
        assert!(summary.contains(CANNOT_HEADING), "{summary}");
        assert!(
            summary.contains("✗ an unfixable item — cgroup2 is mounted without nsdelegate"),
            "{summary}"
        );
        let script = plan.script().expect("the fixable item still runs");
        assert!(script.contains("echo names"), "{script}");
        assert!(!script.contains("nsdelegate"), "{script}");
        assert_eq!(plan.exit_code(), 1);
    }

    #[test]
    fn finalize_install_all_blocked_runs_nothing_and_exits_non_zero() {
        let blocked = Plan {
            items: vec![cannot("userns-profile", "no user namespaces")],
        };
        assert_eq!(blocked.script(), None);
        assert!(!blocked.finished());
        assert_eq!(blocked.exit_code(), 1);
        let summary = blocked.summary();
        assert!(summary.contains(CANNOT_HEADING), "{summary}");
        assert!(!summary.contains(FINISHED), "{summary}");

        let done_and_cannot = Plan {
            items: vec![
                done("names"),
                cannot("userns-profile", "no user namespaces"),
            ],
        };
        assert_eq!(done_and_cannot.script(), None);
        assert_eq!(done_and_cannot.exit_code(), 1);
        let summary = done_and_cannot.summary();
        assert!(!summary.contains(FINISHED), "{summary}");
        assert!(summary.contains(CANNOT_HEADING), "{summary}");
    }

    #[test]
    fn finalize_install_without_daemon_runs_the_items_that_need_none() {
        let plan = Plan {
            items: vec![
                missing("userns-profile", "userns"),
                Item::waiting("names", "box names", "no daemon is reachable".to_string()),
            ],
        };
        let summary = plan.summary();
        assert!(
            summary.contains("  ✗ box names — waiting on a daemon (no daemon is reachable)\n"),
            "{summary}"
        );
        assert!(!summary.contains(CANNOT_HEADING), "{summary}");
        assert!(!summary.contains(FINISHED), "{summary}");
        let script = plan.script().expect("the userns item still runs");
        assert!(script.contains("echo userns"), "{script}");
        assert_eq!(plan.exit_code(), 1);
        let value: serde_json_lenient::Value = serde_json_lenient::from_str(&plan.json()).unwrap();
        assert_eq!(value["items"][1]["state"], "waiting");
        assert_eq!(value["finished"], false);

        let waiting = Plan {
            items: vec![Item::waiting("names", "box names", "no daemon".to_string())],
        };
        assert_eq!(waiting.script(), None);
        assert_eq!(waiting.exit_code(), 1);
        assert!(!waiting.summary().contains(FINISHED));
    }

    #[test]
    fn finalize_install_kvm_group_closing_line_names_a_new_login() {
        let closing = |plan: &Plan| {
            closing_lines(
                plan.installs_other_items(),
                plan.adds_kvm_group(),
                plan.adds_tpm_group(),
            )
        };
        let kvm_only = Plan {
            items: vec![done("names"), missing(KVM_ID, "kvm")],
        };
        assert!(kvm_only.adds_kvm_group() && !kvm_only.installs_other_items());
        assert_eq!(closing(&kvm_only), format!("{NEEDS_LOGIN}\n"));
        assert_eq!(
            NEEDS_LOGIN,
            "KVM group membership starts at your next login: log out and back in, or restart \
             the daemon from a new login."
        );
        let without = Plan {
            items: vec![missing("names", "names"), done(KVM_ID)],
        };
        assert!(!without.adds_kvm_group() && without.installs_other_items());
        assert_eq!(closing(&without), format!("{PICKED_UP}\n"));
        let both = Plan {
            items: vec![missing("names", "names"), missing(KVM_ID, "kvm")],
        };
        assert!(both.adds_kvm_group() && both.installs_other_items());
        assert_eq!(closing(&both), format!("{PICKED_UP}\n{NEEDS_LOGIN}\n"));
        let tpm_only = Plan {
            items: vec![done("names"), missing(TPM_ID, "tpm")],
        };
        assert!(tpm_only.adds_tpm_group() && !tpm_only.installs_other_items());
        assert_eq!(closing(&tpm_only), format!("{TPM_NEEDS_LOGIN}\n"));
        assert_eq!(
            TPM_NEEDS_LOGIN,
            "TPM device group membership starts at your next login: log out and back in, or restart \
             the daemon from a new login."
        );
        let all = Plan {
            items: vec![
                missing("names", "names"),
                missing(KVM_ID, "kvm"),
                missing(TPM_ID, "tpm"),
            ],
        };
        assert_eq!(
            closing(&all),
            format!("{PICKED_UP}\n{NEEDS_LOGIN}\n{TPM_NEEDS_LOGIN}\n")
        );
    }

    #[test]
    fn finalize_install_success_names_each_installed_item() {
        let plan = Plan {
            items: vec![
                Item::done("names", "a done item"),
                Item::missing(
                    "range",
                    "the loopback IPs boxes use",
                    String::new(),
                    String::new(),
                    String::new(),
                ),
                Item::missing(
                    KVM_ID,
                    "KVM access for the Linux VM provider",
                    String::new(),
                    String::new(),
                    String::new(),
                ),
            ],
        };
        assert_eq!(
            installed_lines(&plan),
            "  ✓ the loopback IPs boxes use: installed\n  \
             ✓ KVM access for the Linux VM provider: installed\n"
        );
        assert_eq!(
            installed_lines(&Plan {
                items: vec![done("names")]
            }),
            ""
        );
    }

    #[test]
    fn finalize_install_undo_refuses_show_without_script() {
        let args = |show, script, undo| FinalizeInstallArgs {
            show,
            script,
            json: false,
            undo,
            ct_mark_mask: None,
            tpm: false,
        };
        assert!(undo_flags_refusal(&args(true, false, true)).is_some());
        assert_eq!(undo_flags_refusal(&args(true, true, true)), None);
        assert_eq!(undo_flags_refusal(&args(false, false, true)), None);
        assert_eq!(undo_flags_refusal(&args(true, false, false)), None);
    }

    #[test]
    fn finalize_install_without_tty_exits_one_with_script_pointer() {
        assert_eq!(
            run_decision(true, false, SCRIPT_POINTER),
            RunDecision::Run(vec!["sudo", "sh"])
        );
        assert_eq!(
            run_decision(false, true, SCRIPT_POINTER),
            RunDecision::Run(vec!["sudo", "-n", "sh"])
        );
        let RunDecision::Refuse { message, exit } = run_decision(false, false, SCRIPT_POINTER)
        else {
            panic!("a prompt with no terminal is refused");
        };
        assert_eq!(exit, 1);
        assert!(message.ends_with(SCRIPT_POINTER), "{message}");
        assert_eq!(
            SCRIPT_POINTER,
            "f=$(mktemp) && min finalize-install --show --script > \"$f\" && sudo sh \"$f\""
        );
        // `--undo` points at its own script: following the pointer must remove, not install.
        let RunDecision::Refuse { message, .. } = run_decision(false, false, UNDO_SCRIPT_POINTER)
        else {
            panic!("a prompt with no terminal is refused");
        };
        assert!(message.ends_with(UNDO_SCRIPT_POINTER), "{message}");
        assert_eq!(
            UNDO_SCRIPT_POINTER,
            "f=$(mktemp) && min finalize-install --undo --show --script > \"$f\" && sudo sh \"$f\""
        );
    }

    #[test]
    fn finalize_install_run_prints_the_summary_without_the_steps() {
        let plan = Plan {
            items: vec![
                done("userns-profile"),
                missing("names", "names"),
                Item::waiting("kvm-group", "box names", "no daemon".to_string()),
            ],
        };
        assert_eq!(
            plan.brief(),
            "install status on this machine:\n  ✓ a done item\n  ✗ a missing item\n      \
             what it costs today\n  ✗ box names — waiting on a daemon (no daemon)\n"
        );
        let finished = Plan {
            items: vec![done("names")],
        };
        assert_eq!(finished.brief(), finished.summary());
    }

    #[test]
    fn finalize_install_show_names_missing_items_without_prompt() {
        let plan = Plan {
            items: vec![done("userns-profile"), missing("names", "names")],
        };
        let summary = plan.summary();
        assert!(
            summary.starts_with("install status on this machine:\n"),
            "{summary}"
        );
        assert!(summary.contains("  ✓ a done item\n"), "{summary}");
        assert!(summary.contains("  ✗ a missing item\n"), "{summary}");
        assert!(
            summary.contains("      today: what it costs today\n"),
            "{summary}"
        );
        assert!(
            summary.contains("      this step: what the step changes\n"),
            "{summary}"
        );
        assert!(!summary.contains(CANNOT_HEADING), "{summary}");
        assert!(
            !summary.contains("#!/bin/sh") && !summary.contains("sudo") && !summary.contains('?'),
            "{summary}"
        );
    }

    #[test]
    fn finalize_install_show_json_carries_stable_item_ids_and_exit_status() {
        let plan = Plan {
            items: vec![
                done("userns-profile"),
                missing("names", "names"),
                cannot("classifier", "no cgroup2 mount"),
            ],
        };
        let json = plan.json();
        let value: serde_json_lenient::Value = serde_json_lenient::from_str(&json).unwrap();
        assert_eq!(value["schema"], SCHEMA);
        assert_eq!(value["finished"], false);
        let items = value["items"].as_array().unwrap();
        let ids: Vec<&str> = items.iter().map(|i| i["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["userns-profile", "names", "classifier"]);
        assert_eq!(items[0]["state"], "done");
        assert_eq!(items[1]["state"], "missing");
        assert_eq!(items[1]["today"], "what it costs today");
        assert_eq!(items[2]["state"], "cannot");
        assert_eq!(items[2]["cause"], "no cgroup2 mount");
        assert!(
            items[1].get("script").is_none(),
            "the script is not the report's"
        );
        assert_eq!(plan.exit_code(), 1);
        assert_eq!(
            Plan {
                items: vec![done("names")]
            }
            .exit_code(),
            0
        );
    }

    #[test]
    fn finalize_install_runs_the_script_with_one_elevation() {
        use std::os::unix::fs::PermissionsExt as _;
        let plan = Plan {
            items: vec![missing("names", "names"), missing("kvm-group", "kvm")],
        };
        let shown = plan.script().unwrap();
        let file = write_private_script(&shown).unwrap();
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), shown);
        assert_eq!(
            std::fs::metadata(file.path()).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            run_decision(true, false, SCRIPT_POINTER),
            RunDecision::Run(vec!["sudo", "sh"])
        );
        assert_eq!(PICKED_UP, "Running boxes pick this up on their next start.");
    }

    #[test]
    fn finalize_install_script_is_one_header_over_the_missing_items() {
        let plan = Plan {
            items: vec![
                done("userns-profile"),
                missing("names", "names"),
                missing("kvm-group", "kvm"),
            ],
        };
        let script = plan.script().unwrap();
        let lines: Vec<&str> = script.lines().collect();
        assert_eq!(lines[0], "#!/bin/sh");
        assert_eq!(
            lines[1],
            "# Finish the Minimal install on this host: a missing item, a missing item."
        );
        assert!(
            lines[2].contains("min finalize-install --show --script")
                && lines[2].contains("it must run as root: sudo sh <this file>"),
            "{script}"
        );
        assert_eq!(lines[3], "set -eu");
        let names = script.find("echo names").unwrap();
        let kvm = script.find("echo kvm").unwrap();
        assert!(names < kvm, "{script}");
        assert_eq!(script.matches("#!/bin/sh").count(), 1, "{script}");
    }

    #[test]
    fn names_item_follows_its_verdict() {
        use crate::resolver::NamesVerdict;
        assert_eq!(names_item(NamesVerdict::Done, 15353).state, ItemState::Done);
        let blocked = names_item(
            NamesVerdict::Blocked {
                note: "note: host lookups bypass the resolver.".to_string(),
            },
            15353,
        );
        assert_eq!(blocked.state, ItemState::Cannot);
        assert_eq!(
            blocked.cause.as_deref(),
            Some("host lookups bypass the resolver")
        );
        let missing = names_item(
            NamesVerdict::Missing {
                facts: vec!["the resolver is not configured".to_string()],
                install: None,
            },
            15353,
        );
        assert_eq!(missing.state, ItemState::Missing);
        assert_eq!(missing.id, "names");
        assert_eq!(
            missing.today.as_deref(),
            Some("the resolver is not configured")
        );
        let expected_step = if cfg!(target_os = "macos") {
            "sends *.min.internal lookups to Minimal's DNS service on 127.0.0.1:15353, and \
             reserves the box IPs (127.0.64.0/24) on this machine's loopback at every boot"
        } else {
            "configures this machine's DNS (systemd-resolved) to send *.min.internal lookups \
             to Minimal's DNS service on 127.0.0.1:15353 at every boot"
        };
        assert_eq!(missing.step.as_deref(), Some(expected_step));
        assert!(NAMES_LABEL.contains(crate::resolver::ZONE), "{NAMES_LABEL}");
        let summary = Plan {
            items: vec![missing.clone()],
        }
        .summary();
        assert!(
            summary.contains(
                "      today: 1 thing to fix:\n        - the resolver is not configured\n      \
                 this step: "
            ),
            "{summary}"
        );
        let script = missing.script.unwrap();
        assert!(script.starts_with("# The resolver: "), "{script}");
        assert!(!script.contains("#!/bin/sh"), "{script}");
    }

    #[test]
    fn finalize_install_show_offers_reinstall_for_a_failing_answerer() {
        use crate::resolver::{AnswererStep, BootUnit, Hook, RangeStep, VerifiedSource};
        let port = zoneanswerer::answerer::DEFAULT_ANSWERER_PORT;
        let detection = (
            Hook {
                source: "test".to_string(),
                port: Some(port),
                detail: "routes the zone".to_string(),
                boot_unit: BootUnit::Installed { port: Some(port) },
            },
            None,
            RangeStep::not_needed(),
        );
        let verified = |service: AnswererStep| AnswererStep::SourceVerified {
            service: Box::new(service),
            source: VerifiedSource {
                path: crate::resolver::TEST_ANSWERER_SOURCE.to_string(),
                sha256: "0".repeat(64),
                bundle: Vec::new(),
                requirement: None,
            },
        };
        let daemon = zoneanswerer::answerer::CHANNEL_PROTOCOL_VERSION;
        let previous = daemon - 1;
        let behind = format!(
            "the installed DNS service speaks protocol {previous}, not this daemon's {daemon}"
        );
        for (service, fact) in [
            (
                AnswererStep::NotRunning,
                "Minimal's DNS service is installed but not running",
            ),
            (
                AnswererStep::CopyDiffers,
                "the installed DNS service runs a different minzoned than the one this version \
                 of Minimal ships",
            ),
            (
                AnswererStep::ProtocolMismatch {
                    installed: Some(previous),
                    daemon,
                },
                behind.as_str(),
            ),
        ] {
            let item = reinstall_item(&detection, port, Some(true), &verified(service))
                .expect("a failing service is offered, not left waiting");
            assert_eq!(item.state, ItemState::Missing, "{item:?}");
            let today = item.today.clone().unwrap_or_default();
            assert!(today.contains(fact), "{today}");
            let script = item.script.as_deref().expect("the item carries a script");
            assert!(script.contains(&port.to_string()), "{script}");
            let plan = Plan { items: vec![item] };
            let summary = plan.summary();
            assert!(!summary.contains(WAITING), "{summary}");
            assert!(
                summary.contains(&format!("  ✗ {NAMES_LABEL}\n")),
                "{summary}"
            );
            let shown = plan.script().expect("--show --script prints a script");
            assert!(shown.starts_with("#!/bin/sh\n"), "{shown}");
            assert!(today.contains("; this step"), "{today}");
            let group = if cfg!(target_os = "macos") {
                "wheel"
            } else {
                "root"
            };
            assert!(
                shown.contains(&format!(
                    "install -m 0755 -o root -g {group} \"{}\" \"$t\"",
                    crate::resolver::TEST_ANSWERER_SOURCE
                )),
                "the script copies the shipped minzoned: {shown}"
            );
            assert!(
                shown.contains(&format!("case \"$h\" in {}) ;;", "0".repeat(64))),
                "the script checks the copy against the pinned hash: {shown}"
            );
            assert!(
                shown.contains("mv -f \"$t\" \""),
                "the script replaces the installed copy: {shown}"
            );
        }
        for service in [AnswererStep::Installed, AnswererStep::Absent] {
            assert!(reinstall_item(&detection, port, Some(true), &verified(service)).is_none());
        }
        let unavailable = AnswererStep::SourceUnavailable {
            service: Box::new(AnswererStep::NotRunning),
            reason: "no copy of minzoned ships beside min".to_string(),
        };
        assert!(reinstall_item(&detection, port, Some(true), &unavailable).is_none());
    }

    #[test]
    fn names_item_lists_its_facts_in_the_summary_only() {
        use crate::resolver::{AnswererInstall, NamesVerdict};
        let item = names_item(
            NamesVerdict::Missing {
                facts: vec![
                    "the resolver is not configured".to_string(),
                    "the DNS service is not installed; this step installs it".to_string(),
                ],
                install: Some(AnswererInstall {
                    operator: "op".to_string(),
                    operator_uid: 1000,
                    channel: "/run/min/zone.sock".to_string(),
                    channel_dir: "/run/min".to_string(),
                    source: "/usr/local/bin/minzoned".to_string(),
                    sha256: "0".repeat(64),
                    bundle: Vec::new(),
                    requirement: None,
                    controls: Vec::new(),
                }),
            },
            15353,
        );
        let step = item.step.as_deref().unwrap();
        if cfg!(target_os = "macos") {
            assert!(
                step.contains(
                    "on 127.0.0.1:15353, installs that service, and reserves the box IPs"
                ),
                "{step}"
            );
        } else {
            assert!(
                step.ends_with("on 127.0.0.1:15353 at every boot and installs that service"),
                "{step}"
            );
        }
        let plan = Plan { items: vec![item] };
        let summary = plan.summary();
        assert!(
            summary.contains(
                "      today: 2 things to fix:\n        - the resolver is not configured\n        \
                 - the DNS service is not installed; this step installs it\n      this step: "
            ),
            "{summary}"
        );
        let value: serde_json_lenient::Value = serde_json_lenient::from_str(&plan.json()).unwrap();
        let names = &value["items"][0];
        assert_eq!(
            names["today"],
            "the resolver is not configured; the DNS service is not installed; this step \
             installs it"
        );
        assert!(names.get("today_list").is_none(), "{names}");
    }

    #[test]
    fn userns_item_table() {
        use linux::{UsernsFacts, userns_item_over};
        let restricted = UsernsFacts {
            apparmor_restrict: Some("1\n".to_string()),
            max_user_namespaces: Some("15000\n".to_string()),
            profile_installed: false,
            tunables_name_daemon: false,
            parser_present: true,
            daemon: Some("/usr/local/bin/minimald".to_string()),
            home: Some("/home/alice".to_string()),
        };
        assert_eq!(
            userns_item_over(&UsernsFacts {
                apparmor_restrict: Some("0\n".to_string()),
                ..restricted.clone()
            }),
            None
        );
        assert_eq!(
            userns_item_over(&UsernsFacts {
                apparmor_restrict: None,
                ..restricted.clone()
            }),
            None
        );
        let disabled = userns_item_over(&UsernsFacts {
            max_user_namespaces: Some("0\n".to_string()),
            ..restricted.clone()
        })
        .unwrap();
        assert_eq!(disabled.state, ItemState::Cannot);
        assert!(disabled.cause.unwrap().contains("max_user_namespaces"));
        let done = userns_item_over(&UsernsFacts {
            profile_installed: true,
            ..restricted.clone()
        })
        .unwrap();
        assert_eq!(done.state, ItemState::Done);
        let no_parser = userns_item_over(&UsernsFacts {
            parser_present: false,
            ..restricted.clone()
        })
        .unwrap();
        assert_eq!(no_parser.state, ItemState::Cannot);
        assert!(no_parser.cause.unwrap().contains("apparmor_parser"));

        let missing = userns_item_over(&restricted).unwrap();
        assert_eq!(missing.state, ItemState::Missing);
        assert_eq!(missing.id, "userns-profile");
        let script = missing.script.unwrap();
        for step in [
            "cat > /etc/apparmor.d/tunables/minimald <<\\MINIMAL_APPARMOR_TUNABLE_EOF\n",
            "cat > /etc/apparmor.d/minimald <<\\MINIMAL_APPARMOR_PROFILE_EOF\n",
            "profile minimald @{minimald_bin} flags=(unconfined) {\n",
            "apparmor_parser --replace /etc/apparmor.d/minimald\n",
            ": > /var/lib/minimal/finalize-install-apparmor-profile\n",
        ] {
            assert!(script.contains(step), "{step:?} in {script}");
        }
        assert!(!script.contains("minimald.d/local"), "{script}");

        let dev = UsernsFacts {
            daemon: Some("/opt/minimal/bin/minimald".to_string()),
            ..restricted.clone()
        };
        let script = userns_item_over(&dev).unwrap().script.unwrap();
        assert!(
            script.contains(
                "printf '@{minimald_bin} += %s\\n' '/opt/minimal/bin/minimald' > \
                 /etc/apparmor.d/tunables/minimald.d/local\n"
            ),
            "{script}"
        );
        assert_eq!(
            userns_item_over(&UsernsFacts {
                profile_installed: true,
                ..dev.clone()
            })
            .unwrap()
            .state,
            ItemState::Missing
        );
        assert_eq!(
            userns_item_over(&UsernsFacts {
                profile_installed: true,
                tunables_name_daemon: true,
                ..dev.clone()
            })
            .unwrap()
            .state,
            ItemState::Done
        );

        // `$HOME/.local/bin/minimald` is stock only where `@{HOME}` reaches: `/home/<user>` and
        // `/root`.
        for (home, stock) in [
            ("/home/alice", true),
            ("/root", true),
            ("/home/alice/", true),
            ("/srv/home/alice", false),
            ("/home/alice/nested", false),
            ("/home/", false),
        ] {
            let facts = UsernsFacts {
                daemon: Some(format!(
                    "{}/.local/bin/minimald",
                    home.trim_end_matches('/')
                )),
                home: Some(home.to_string()),
                profile_installed: true,
                ..restricted.clone()
            };
            let item = userns_item_over(&facts).unwrap();
            if stock {
                assert_eq!(item.state, ItemState::Done, "{home}");
            } else {
                assert_eq!(item.state, ItemState::Missing, "{home}");
                assert!(
                    item.script.unwrap().contains("minimald.d/local"),
                    "{home}: attached through the local tunable"
                );
            }
        }
        assert_eq!(
            userns_item_over(&UsernsFacts {
                daemon: Some("/home/bob/.local/bin/minimald".to_string()),
                profile_installed: true,
                ..restricted.clone()
            })
            .unwrap()
            .state,
            ItemState::Missing,
            "another user's home is not this user's @{{HOME}}"
        );

        for path in [
            "/opt/my minimal/minimald",
            "/opt/min#1/minimald",
            "/opt/it's/minimald",
        ] {
            let item = userns_item_over(&UsernsFacts {
                daemon: Some(path.to_string()),
                ..dev.clone()
            })
            .unwrap();
            assert_eq!(item.state, ItemState::Cannot, "{path}");
            assert!(item.cause.as_deref().unwrap().contains(path), "{item:?}");
        }
    }

    #[test]
    fn classifier_table_presence_needs_the_marker_and_one_mask_record() {
        use linux::recorded_mask;
        let root = tempfile::tempdir().expect("a temp dir");
        let root = root.path();
        assert_eq!(recorded_mask(root), None, "an empty root");
        std::fs::create_dir(root.join("classifier-table")).unwrap();
        assert_eq!(
            recorded_mask(root),
            None,
            "the marker alone is a step that did not finish"
        );
        std::fs::create_dir(root.join("ct-mark-mask-not-a-mask")).unwrap();
        assert_eq!(recorded_mask(root), None, "a record that does not parse");
        std::fs::remove_dir(root.join("ct-mark-mask-not-a-mask")).unwrap();
        std::fs::create_dir(root.join("ct-mark-mask-0x30000000")).unwrap();
        assert_eq!(
            recorded_mask(root),
            Some(0x3000_0000),
            "the marker and one record"
        );
        std::fs::create_dir(root.join("ct-mark-mask-0x0000c000")).unwrap();
        assert_eq!(recorded_mask(root), None, "two records that disagree");
        std::fs::remove_dir(root.join("ct-mark-mask-0x0000c000")).unwrap();
        std::fs::remove_dir(root.join("classifier-table")).unwrap();
        assert_eq!(recorded_mask(root), None, "a record without the marker");
    }

    #[test]
    fn finalize_install_names_the_quic_block_helper() {
        use linux::{
            Cgroup2Mount, ClassifierFacts, QUIC443_HELPER_PATH, QUIC443_SUDOERS_PATH,
            Quic443HelperFacts, classifier_item_over, quic443_helper_item_over,
            sudo_listing_names_nopasswd,
        };
        let script = crate::resolver::CLASSIFIER_SCRIPT;
        assert!(script.contains(&format!(
            "QUIC443_HELPER=${{MINIMAL_OVERRIDE_QUIC443_HELPER:-{QUIC443_HELPER_PATH}}}"
        )));
        assert!(script.contains(&format!(
            "QUIC443_SUDOERS=${{MINIMAL_OVERRIDE_QUIC443_SUDOERS:-{QUIC443_SUDOERS_PATH}}}"
        )));

        let sock = "/home/alice/.local/state/minimal/providers/local-minimald0/ssh.sock";
        let classifier = ClassifierFacts {
            table_present: true,
            rules: linux::BoxRules::Current,
            recorded_mask: Some(0x3000_0000),
            requested_mask: None,
            copy_current: true,
            units_enabled: Some(true),
            other_owner: None,
            root: false,
            mount: Cgroup2Mount::Delegated,
            unplaced_daemon: None,
            placer_listening: Some(true),
        };
        let installed = Quic443HelperFacts {
            helper_root_owned: true,
            sudoers_root_owned: true,
        };
        let item = quic443_helper_item_over(installed, &classifier, "alice", sock);
        assert_eq!(item.id, "quic443-helper");
        assert_eq!(item.label, "QUIC block helper");
        assert_eq!(item.state, ItemState::Done);

        let wanted = format!(
            "not installed at {QUIC443_HELPER_PATH}. Run `min finalize-install` to install it."
        );
        for helper in [
            Quic443HelperFacts {
                helper_root_owned: false,
                ..installed
            },
            Quic443HelperFacts {
                sudoers_root_owned: false,
                ..installed
            },
        ] {
            let item = quic443_helper_item_over(helper, &classifier, "alice", sock);
            assert_eq!(item.state, ItemState::Missing, "{helper:?}");
            assert_eq!(item.today.as_deref(), Some(wanted.as_str()));
            let step = item.step.as_deref().unwrap_or_default();
            assert!(step.contains(QUIC443_HELPER_PATH), "{step}");
            assert!(step.contains(QUIC443_SUDOERS_PATH), "{step}");
            assert!(
                item.script
                    .as_deref()
                    .is_some_and(|block| block.contains("--quic443-helper-only")),
                "the step is the classifier step's helper-only mode"
            );
            let summary = Plan {
                items: vec![item.clone()],
            }
            .summary();
            assert!(summary.contains("  ✗ QUIC block helper\n"), "{summary}");
            assert!(
                summary.contains(&format!("      today: {wanted}\n")),
                "{summary}"
            );
        }

        // Where `/etc/sudoers.d` is root-only, only a NOPASSWD rule that
        // names the helper stands in for the drop-in, not a broad one.
        let drop_in = format!(
            "User alice may run the following commands on host:\n    (root) NOPASSWD: \
             {QUIC443_HELPER_PATH}\n"
        );
        assert!(sudo_listing_names_nopasswd(&drop_in, QUIC443_HELPER_PATH));
        let among = format!("    (root) NOPASSWD: SETENV: /usr/bin/true, {QUIC443_HELPER_PATH}\n");
        assert!(sudo_listing_names_nopasswd(&among, QUIC443_HELPER_PATH));
        for broad in [
            "User alice may run the following commands on host:\n    (ALL) NOPASSWD: ALL\n",
            "    (ALL : ALL) NOPASSWD: ALL\n",
            &format!("    (root) {QUIC443_HELPER_PATH}\n"),
            &format!("    (root) NOPASSWD: {QUIC443_HELPER_PATH}.bak\n"),
        ] {
            assert!(
                !sudo_listing_names_nopasswd(broad, QUIC443_HELPER_PATH),
                "{broad}"
            );
        }

        let unmounted = ClassifierFacts {
            mount: Cgroup2Mount::Absent,
            ..classifier
        };
        let missing_helper = Quic443HelperFacts {
            helper_root_owned: false,
            sudoers_root_owned: false,
        };
        let blocked = quic443_helper_item_over(missing_helper, &unmounted, "alice", sock);
        assert_eq!(blocked.state, ItemState::Cannot);
        assert!(
            blocked
                .cause
                .as_deref()
                .is_some_and(|c| c.contains("cgroup2")),
            "{blocked:?}"
        );

        let bare = ClassifierFacts {
            table_present: false,
            recorded_mask: None,
            ..classifier
        };
        let plan = Plan {
            items: vec![
                classifier_item_over(&bare, "alice", sock),
                quic443_helper_item_over(missing_helper, &bare, "alice", sock),
            ],
        };
        let run = plan.script().expect("a script while items are missing");
        let program = format!(
            "if MINIMAL_CLASSIFIER_QUIET=1 {} --user 'alice'; then\n",
            crate::resolver::CLASSIFIER_PROGRAM_PATH
        );
        assert!(
            run.contains("QUIC block helper"),
            "the header names the item"
        );
        assert_eq!(
            run.matches(&format!("\n{program}")).count(),
            1,
            "one classifier step: {run}"
        );
    }

    /// The classifier step's staged and kept copies left in `dir`.
    fn staged_copies(dir: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                    .filter(|name| {
                        name.starts_with(".install-host-classifier.sh.")
                            || name.ends_with(".prev")
                            || name.ends_with(".new")
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn classifier_and_quic443_helper_missing(sock: &str) -> [Item; 2] {
        use linux::{
            Cgroup2Mount, ClassifierFacts, Quic443HelperFacts, classifier_item_over,
            quic443_helper_item_over,
        };
        let facts = ClassifierFacts {
            table_present: false,
            rules: linux::BoxRules::Current,
            recorded_mask: None,
            requested_mask: None,
            copy_current: false,
            units_enabled: Some(false),
            other_owner: None,
            root: false,
            mount: Cgroup2Mount::Delegated,
            unplaced_daemon: None,
            placer_listening: Some(true),
        };
        let helper = Quic443HelperFacts {
            helper_root_owned: false,
            sudoers_root_owned: false,
        };
        [
            classifier_item_over(&facts, "alice", sock),
            quic443_helper_item_over(helper, &facts, "alice", sock),
        ]
    }

    #[test]
    fn quic443_helper_installs_when_classifier_step_refuses() {
        use crate::resolver::{ANSWERER_PROGRAM_DIR, CLASSIFIER_PROGRAM_PATH, CLASSIFIER_SCRIPT};
        let root = tempfile::tempdir().expect("a temp dir");
        let lib = root.path().join("lib");
        let units = root.path().join("units");
        let var = root.path().join("var");
        let bin = root.path().join("bin");
        for dir in [&lib, &units, &var, &bin] {
            std::fs::create_dir_all(dir).expect("a scratch dir");
        }
        let sock = root.path().join("home/alice/ssh.sock");
        let plan = Plan {
            items: classifier_and_quic443_helper_missing(
                sock.to_str().expect("the temp root is UTF-8"),
            )
            .to_vec(),
        };
        let script = plan.script().expect("a script while items are missing");
        let helper_at = script
            .find("--user 'alice' --quic443-helper-only")
            .expect("the helper's own block runs the helper-only mode");
        let classifier_at = script
            .find(&format!(
                "\nif MINIMAL_CLASSIFIER_QUIET=1 {CLASSIFIER_PROGRAM_PATH} --user 'alice'; then\n"
            ))
            .expect("the classifier step");
        assert!(
            helper_at < classifier_at,
            "the helper's block runs ahead of the classifier step: {script}"
        );

        let installed = root.path().join("helper-installed");
        let stub = format!(
            "#!/bin/sh\n\
             for arg in \"$@\"; do\n\
             \x20 if [ \"$arg\" = --quic443-helper-only ]; then : > '{}'; exit 0; fi\n\
             done\n\
             echo 'error: refusing to install over another ct-mark user.' >&2\n\
             exit 1\n",
            installed.display()
        );
        let script = script
            .replace(CLASSIFIER_SCRIPT, &stub)
            .replace(ANSWERER_PROGRAM_DIR, &lib.display().to_string())
            .replace("/etc/systemd/system", &units.display().to_string())
            .replace("/var/lib/minimal", &var.display().to_string());
        let output = crate::resolver::tests::run_confined(root.path(), &bin, &script);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(1),
            "the script ends with the classifier step's status: {stderr}"
        );
        assert!(
            installed.exists(),
            "the helper is installed before the classifier step refuses: {stderr}"
        );
        assert!(
            stderr.contains("refusing to install over another ct-mark user"),
            "the classifier step ran and refused: {stderr}"
        );
        assert!(
            staged_copies(&lib).is_empty(),
            "the helper's staged copy is removed: {:?}",
            staged_copies(&lib)
        );
        assert!(
            !lib.join("install-host-classifier.sh").exists(),
            "a refused first install leaves no classifier copy"
        );
    }

    #[test]
    fn quic443_helper_failure_lets_later_blocks_run() {
        use crate::resolver::{ANSWERER_PROGRAM_DIR, CLASSIFIER_PROGRAM_PATH, CLASSIFIER_SCRIPT};
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().expect("a temp dir");
        let lib = root.path().join("lib");
        let units = root.path().join("units");
        let var = root.path().join("var");
        let bin = root.path().join("bin");
        let marks = root.path().join("marks");
        for dir in [&lib, &units, &var, &bin, &marks] {
            std::fs::create_dir_all(dir).expect("a scratch dir");
        }
        let systemctl = bin.join("systemctl");
        std::fs::write(&systemctl, "#!/bin/sh\nexit 0\n").expect("a systemctl stub");
        std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755))
            .expect("the stub is executable");
        let sock = root.path().join("home/alice/ssh.sock");
        let [classifier, helper] =
            classifier_and_quic443_helper_missing(sock.to_str().expect("the temp root is UTF-8"));
        let marked = |id: &'static str| {
            Item::missing(
                id,
                id,
                format!("{id} is missing"),
                format!("installs {id}"),
                format!("# {id}\n: > '{}'\n", marks.join(id).display()),
            )
        };
        let plan = Plan {
            items: vec![
                marked("userns-profile"),
                marked("names"),
                classifier,
                helper,
            ],
        };
        let script = plan.script().expect("a script while items are missing");
        let at = |needle: &str| {
            script
                .find(needle)
                .unwrap_or_else(|| panic!("the script carries {needle:?}: {script}"))
        };
        let helper_at = at("--user 'alice' --quic443-helper-only");
        assert!(
            at("# userns-profile\n") < helper_at && at("# names\n") < helper_at,
            "the helper's block runs after the blocks ahead of the classifier step: {script}"
        );
        assert!(
            helper_at
                < at(&format!(
                    "\nif MINIMAL_CLASSIFIER_QUIET=1 {CLASSIFIER_PROGRAM_PATH} --user 'alice'; then\n"
                )),
            "the helper's block runs ahead of the classifier step: {script}"
        );

        let stub = format!(
            "#!/bin/sh\n\
             for arg in \"$@\"; do\n\
             \x20 if [ \"$arg\" = --quic443-helper-only ]; then echo 'error: nft is missing.' >&2; exit 3; fi\n\
             done\n\
             : > '{}'\n\
             exit 0\n",
            marks.join("classifier").display()
        );
        let script = script
            .replace(CLASSIFIER_SCRIPT, &stub)
            .replace(ANSWERER_PROGRAM_DIR, &lib.display().to_string())
            .replace("/etc/systemd/system", &units.display().to_string())
            .replace("/var/lib/minimal", &var.display().to_string());
        let output = crate::resolver::tests::run_confined(root.path(), &bin, &script);
        let stderr = String::from_utf8_lossy(&output.stderr);
        for id in ["userns-profile", "names", "classifier"] {
            assert!(
                marks.join(id).exists(),
                "the {id} block ran after the helper step failed: {stderr}"
            );
        }
        assert_eq!(
            output.status.code(),
            Some(3),
            "the script ends with the helper step's status: {stderr}"
        );
        assert!(
            staged_copies(&lib).is_empty(),
            "the helper's staged copy is removed: {:?}",
            staged_copies(&lib)
        );
    }

    /// Builds the finalize-install script for the names item, the classifier step and the QUIC
    /// block helper, with every host path under `root` and `lib` as the program directory. The
    /// classifier step is stubbed: its run marks `marks/classifier`, its helper-only run `marks/quic443`.
    fn writing_blocks_script(
        root: &std::path::Path,
        lib: &std::path::Path,
        marks: &std::path::Path,
    ) -> String {
        use crate::resolver::{ANSWERER_PROGRAM_DIR, AnswererInstall, CLASSIFIER_SCRIPT};
        use sha2::Digest as _;
        let at = |path: &str| root.join(path).display().to_string();
        let source = root.join("src/minzoned");
        std::fs::create_dir_all(source.parent().unwrap()).unwrap();
        let bytes = b"the DNS service program\n";
        std::fs::write(&source, bytes).unwrap();
        let install = AnswererInstall {
            operator: "alice".to_string(),
            operator_uid: 1000,
            channel: at("run/minimal/answerer.sock"),
            channel_dir: at("run/minimal"),
            source: source.display().to_string(),
            sha256: hex::encode(sha2::Sha256::digest(bytes)),
            bundle: Vec::new(),
            requirement: None,
            controls: vec![at("state/control.sock")],
        };
        let names = names_item(
            crate::resolver::NamesVerdict::Missing {
                facts: vec!["the resolver is not configured".to_string()],
                install: Some(install),
            },
            15353,
        );
        let sock = root.join("home/alice/ssh.sock");
        let [classifier, helper] =
            classifier_and_quic443_helper_missing(sock.to_str().expect("the temp root is UTF-8"));
        let stub = format!(
            "#!/bin/sh\n\
             for arg in \"$@\"; do\n\
             \x20 if [ \"$arg\" = --quic443-helper-only ]; then : > '{}'; exit 0; fi\n\
             done\n\
             : > '{}'\n\
             exit 0\n",
            marks.join("quic443").display(),
            marks.join("classifier").display()
        );
        Plan {
            items: vec![names, classifier, helper],
        }
        .script()
        .expect("a script while items are missing")
        .replace(CLASSIFIER_SCRIPT, &stub)
        .replace(ANSWERER_PROGRAM_DIR, &lib.display().to_string())
        .replace("/etc/systemd/system", &at("units"))
        .replace("/var/lib/minimal", &at("var"))
        .replace("/sys/class/net", &at("sys"))
    }

    fn snapshot(dir: &std::path::Path) -> Vec<(String, u32, u64)> {
        use std::os::unix::fs::MetadataExt as _;
        let mut out = Vec::new();
        let mut walk = vec![dir.to_path_buf()];
        while let Some(at) = walk.pop() {
            let meta = std::fs::symlink_metadata(&at).unwrap();
            out.push((at.display().to_string(), meta.mode(), meta.len()));
            if meta.is_dir() {
                for entry in std::fs::read_dir(&at).unwrap() {
                    walk.push(entry.unwrap().path());
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn every_step_refuses_a_writable_program_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        for mode in [0o775, 0o777] {
            let root = tempfile::tempdir().expect("a temp dir");
            let base = root.path().canonicalize().expect("the temp dir resolves");
            let lib = base.join("lib");
            let marks = base.join("marks");
            let bin = base.join("bin");
            for dir in [&lib, &marks, &bin, &base.join("units"), &base.join("var")] {
                std::fs::create_dir_all(dir).unwrap();
            }
            std::fs::write(lib.join("install-host-classifier.sh"), "the copy before\n").unwrap();
            std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(mode)).unwrap();
            let script = writing_blocks_script(&base, &lib, &marks);
            let before = snapshot(&lib);
            let output = crate::resolver::tests::run_confined(&base, &bin, &script);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                snapshot(&lib),
                before,
                "no step creates, stages or writes anything in a {mode:o} directory: {stderr}"
            );
            for what in [
                "Minimal's DNS service",
                "the QUIC block helper",
                "deny-all egress enforcement",
            ] {
                assert!(
                    stderr.contains(&format!(
                        "minimal: {lib}, on the path to {lib}, is not a root-owned directory \
                         closed to group and other writes; {what} was not installed\n",
                        lib = lib.display()
                    )),
                    "the step that installs {what} refuses the {mode:o} directory: {stderr}"
                );
            }
            assert!(
                !marks.join("classifier").exists() && !marks.join("quic443").exists(),
                "neither classifier run starts: {stderr}"
            );
            assert_eq!(output.status.code(), Some(1), "{stderr}");
        }
    }

    /// Models Fedora atomic's `/usr/local -> ../var/usrlocal`: a root-owned link to a closed
    /// directory is not a refused program directory.
    #[test]
    fn every_step_accepts_a_program_directory_behind_a_root_owned_link() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().expect("a temp dir");
        let base = root.path().canonicalize().expect("the temp dir resolves");
        let real = base.join("var/usrlocal/lib/minimal");
        let marks = base.join("marks");
        let bin = base.join("bin");
        for dir in [&real, &marks, &bin, &base.join("usr"), &base.join("units")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        for dir in [
            "var",
            "var/usrlocal",
            "var/usrlocal/lib",
            "var/usrlocal/lib/minimal",
            "usr",
        ] {
            std::fs::set_permissions(base.join(dir), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        std::os::unix::fs::symlink("../var/usrlocal", base.join("usr/local")).unwrap();
        let lib = base.join("usr/local/lib/minimal");
        let script = writing_blocks_script(&base, &lib, &marks);
        let output = crate::resolver::tests::run_confined(&base, &bin, &script);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains(", on the path to "),
            "no step refuses the linked directory: {stderr}"
        );
        assert!(
            marks.join("quic443").exists(),
            "the helper installs: {stderr}"
        );
        assert!(
            marks.join("classifier").exists() && real.join("install-host-classifier.sh").exists(),
            "the classifier step installs its copy through the link: {stderr}"
        );
        assert!(
            staged_copies(&real).is_empty(),
            "{:?}",
            staged_copies(&real)
        );
    }

    #[test]
    fn deny_all_installs_after_the_dns_step_refuses() {
        use crate::resolver::{ANSWERER_PROGRAM_DIR, CLASSIFIER_SCRIPT};
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().expect("a temp dir");
        let lib = root.path().join("lib");
        let units = root.path().join("units");
        let var = root.path().join("var");
        let bin = root.path().join("bin");
        let marks = root.path().join("marks");
        for dir in [&lib, &units, &var, &bin, &marks] {
            std::fs::create_dir_all(dir).expect("a scratch dir");
        }
        let systemctl = bin.join("systemctl");
        std::fs::write(&systemctl, "#!/bin/sh\nexit 0\n").expect("a systemctl stub");
        std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755))
            .expect("the stub is executable");
        let sock = root.path().join("home/alice/ssh.sock");
        let [classifier, helper] =
            classifier_and_quic443_helper_missing(sock.to_str().expect("the temp root is UTF-8"));
        let names_mark = marks.join("names");
        let names = Item::missing(
            "names",
            "names",
            "names is missing".to_string(),
            "installs names".to_string(),
            format!(
                "# names\n\
                 echo \"minimal: {}, on the path to {}, is not a root-owned directory; \
                 Minimal's DNS service was not installed\" >&2\n\
                 false\n\
                 : > '{}'\n",
                lib.display(),
                lib.display(),
                names_mark.display()
            ),
        );
        let kvm = Item::missing(
            KVM_ID,
            "kvm",
            "kvm is missing".to_string(),
            "installs kvm".to_string(),
            format!("# kvm\n: > '{}'\n", marks.join("kvm").display()),
        );
        let plan = Plan {
            items: vec![names, classifier, helper, kvm],
        };
        let stub = format!(
            "#!/bin/sh\n\
             for arg in \"$@\"; do\n\
             \x20 if [ \"$arg\" = --quic443-helper-only ]; then exit 0; fi\n\
             done\n\
             : > '{}'\n\
             exit 0\n",
            marks.join("classifier").display()
        );
        let script = plan
            .script()
            .expect("a script while items are missing")
            .replace(CLASSIFIER_SCRIPT, &stub)
            .replace(ANSWERER_PROGRAM_DIR, &lib.display().to_string())
            .replace("/etc/systemd/system", &units.display().to_string())
            .replace("/var/lib/minimal", &var.display().to_string());
        let output = crate::resolver::tests::run_confined(root.path(), &bin, &script);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Minimal's DNS service was not installed"),
            "the DNS step refused: {stderr}"
        );
        assert!(
            !names_mark.exists(),
            "the DNS step stops at its failed statement: {stderr}"
        );
        assert!(
            marks.join("classifier").exists(),
            "the deny-all egress step ran after the DNS step refused: {stderr}"
        );
        assert!(
            marks.join("kvm").exists(),
            "the item after the deny-all egress step ran too: {stderr}"
        );
        assert_eq!(
            output.status.code(),
            Some(1),
            "the script ends with the DNS step's status: {stderr}"
        );
    }

    #[test]
    fn finalize_install_script_runs_each_block_on_its_own() {
        let plan = Plan {
            items: vec![missing("names", "names"), missing(KVM_ID, "kvm")],
        };
        let script = plan.script().unwrap();
        let body = script
            .split_once("set -eu\n")
            .expect("the header ends with set -eu")
            .1;
        let block = |name: &str| {
            format!(
                "\nset +e\n(\nset -e\n{}\
                 )\nminimal_step=$?\nset -e\n\
                 [ \"$minimal_status\" -ne 0 ] || minimal_status=$minimal_step\n",
                missing(KVM_ID, name).script.unwrap()
            )
        };
        assert_eq!(
            body,
            format!(
                "# Each step runs on its own: a step that fails does not stop the steps after \
                 it.\nminimal_status=0\n{}{}\n\
                 # The status of the first step that failed, 0 when none did.\n\
                 exit \"$minimal_status\"\n",
                block("names"),
                block("kvm")
            )
        );
    }

    #[test]
    fn summary_reports_each_item_after_classifier_refusal() {
        use linux::{Cgroup2Mount, ClassifierFacts, Quic443HelperFacts, quic443_helper_item_over};
        let sock = "/home/alice/.local/state/minimal/providers/local-minimald0/ssh.sock";
        let [classifier, helper] = classifier_and_quic443_helper_missing(sock);
        let profile = Item::done("userns-profile", "the private sandbox every box runs in");
        let ran = Plan {
            items: vec![profile.clone(), classifier.clone(), helper],
        };
        let facts = ClassifierFacts {
            table_present: false,
            rules: linux::BoxRules::Current,
            recorded_mask: None,
            requested_mask: None,
            copy_current: false,
            units_enabled: Some(false),
            other_owner: None,
            root: false,
            mount: Cgroup2Mount::Delegated,
            unplaced_daemon: None,
            placer_listening: Some(true),
        };
        let after = Plan {
            items: vec![
                profile,
                classifier,
                quic443_helper_item_over(
                    Quic443HelperFacts {
                        helper_root_owned: true,
                        sudoers_root_owned: true,
                    },
                    &facts,
                    "alice",
                    sock,
                ),
            ],
        };
        assert_eq!(
            run_report(&ran, &after),
            "min finalize-install: the install script ended with an error, shown above.\n\
             \x20 ✗ deny-all egress enforcement for boxes that share this machine's address \
             (--network host_ip with --deny-all-egress): not installed\n\
             \x20 ✓ QUIC block helper: installed\n"
        );
    }

    #[test]
    fn finalize_install_names_out_of_date_box_rules() {
        use linux::{
            BoxRules, Cgroup2Mount, ClassifierFacts, RULES_VERSION, box_rules, classifier_item_over,
        };
        let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
        assert_eq!(
            box_rules(tree.path(), ""),
            BoxRules::OlderVersion,
            "a table with no version record is out of date"
        );
        std::fs::create_dir(tree.path().join("rules-version-0.8")).unwrap();
        assert_eq!(
            box_rules(tree.path(), ""),
            BoxRules::OlderVersion,
            "a table with another version is out of date"
        );
        std::fs::create_dir(tree.path().join(format!("rules-version-{RULES_VERSION}"))).unwrap();
        assert_eq!(box_rules(tree.path(), ""), BoxRules::Current);

        // The step records each DNS server its table admits in a refused range. A resolver that
        // moved to another one reads as out of date, and one outside those ranges changes nothing.
        std::fs::create_dir(tree.path().join("dns-server-169.254.169.253")).unwrap();
        assert_eq!(
            box_rules(
                tree.path(),
                "nameserver 169.254.169.253\nnameserver 8.8.8.8\n"
            ),
            BoxRules::Current
        );
        assert_eq!(
            box_rules(tree.path(), "nameserver 169.254.0.2\n"),
            BoxRules::DnsServersChanged
        );
        assert_eq!(
            box_rules(tree.path(), "nameserver 8.8.8.8\n"),
            BoxRules::DnsServersChanged,
            "a recorded server resolv.conf no longer names is out of date"
        );

        let sock = "/home/alice/.local/state/minimal/providers/local-minimald0/ssh.sock";
        let current = ClassifierFacts {
            table_present: true,
            rules: linux::BoxRules::Current,
            recorded_mask: Some(0x3000_0000),
            requested_mask: None,
            copy_current: true,
            units_enabled: Some(true),
            other_owner: None,
            root: false,
            mount: Cgroup2Mount::Delegated,
            unplaced_daemon: None,
            placer_listening: Some(true),
        };
        assert_eq!(
            classifier_item_over(&current, "alice", sock).state,
            ItemState::Done
        );
        let older = classifier_item_over(
            &ClassifierFacts {
                rules: BoxRules::OlderVersion,
                ..current
            },
            "alice",
            sock,
        );
        assert_eq!(older.state, ItemState::Missing, "{older:?}");
        let fresh = classifier_item_over(
            &ClassifierFacts {
                table_present: false,
                ..current
            },
            "alice",
            sock,
        );
        assert_eq!(
            older.script, fresh.script,
            "a new run of the step replaces the older table"
        );
        let moved = classifier_item_over(
            &ClassifierFacts {
                rules: BoxRules::DnsServersChanged,
                ..current
            },
            "alice",
            sock,
        );
        assert_eq!(moved.state, ItemState::Missing, "{moved:?}");
        assert_eq!(
            moved.script, fresh.script,
            "a new run of the step renders the table over the servers resolv.conf names"
        );
        let show = Plan {
            items: vec![older, moved],
        }
        .summary();
        assert!(
            show.contains("the box network rules on this machine are missing their 0.9 version"),
            "{show}"
        );
        assert!(
            show.contains(
                "the DNS servers in /etc/resolv.conf changed after the box network rules were \
                 installed"
            ),
            "{show}"
        );
        assert_eq!(
            show.matches("Run min finalize-install to update them.")
                .count(),
            2,
            "{show}"
        );
    }

    #[test]
    fn classifier_item_table() {
        use linux::{Cgroup2Mount, ClassifierFacts, cgroup2_mount_from, classifier_item_over};
        assert_eq!(
            cgroup2_mount_from(
                "38 30 0:25 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 \
                 cgroup2 rw,nsdelegate,memory_recursiveprot\n"
            ),
            Cgroup2Mount::Delegated
        );
        assert_eq!(
            cgroup2_mount_from(
                "38 30 0:25 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 \
                 cgroup2 rw\n"
            ),
            Cgroup2Mount::WithoutNsdelegate
        );
        assert_eq!(
            cgroup2_mount_from("38 30 0:26 / / rw,relatime - ext4 /dev/root rw\n"),
            Cgroup2Mount::Absent
        );
        let sock = "/home/alice/.local/state/minimal/providers/local-minimald0/ssh.sock";
        let installed = ClassifierFacts {
            table_present: true,
            rules: linux::BoxRules::Current,
            recorded_mask: Some(0x3000_0000),
            requested_mask: None,
            copy_current: true,
            units_enabled: Some(true),
            other_owner: None,
            root: false,
            mount: Cgroup2Mount::Delegated,
            unplaced_daemon: None,
            placer_listening: Some(true),
        };
        let bare = ClassifierFacts {
            table_present: false,
            recorded_mask: None,
            copy_current: false,
            units_enabled: Some(false),
            ..installed
        };
        assert_eq!(
            classifier_item_over(&installed, "alice", sock).state,
            ItemState::Done
        );
        assert_eq!(
            classifier_item_over(
                &ClassifierFacts {
                    units_enabled: None,
                    ..installed
                },
                "alice",
                sock
            )
            .state,
            ItemState::Done
        );
        let outside = "carries a character outside";
        for (facts, operator, socket, word) in [
            (
                ClassifierFacts {
                    mount: Cgroup2Mount::Absent,
                    ..bare
                },
                "alice",
                sock,
                "no cgroup2 filesystem",
            ),
            (
                ClassifierFacts {
                    mount: Cgroup2Mount::WithoutNsdelegate,
                    ..bare
                },
                "alice",
                sock,
                "without nsdelegate",
            ),
            (bare, "", sock, "could not read this process's user name"),
            (bare, "al ice", sock, outside),
            (bare, "al'ice", sock, outside),
            (bare, "al%ice", sock, outside),
            (bare, "al$ice", sock, outside),
            (bare, "al\\ice", sock, outside),
            (
                bare,
                "alice",
                "",
                "could not work out this machine's daemon socket path, which the placement \
                 socket needs to find the daemon",
            ),
            (bare, "alice", "/run/it's.sock", outside),
            (bare, "alice", "/run/my dir/ssh.sock", outside),
            (bare, "alice", "/run/my\tdir/ssh.sock", outside),
            (bare, "alice", "/run/%h/ssh.sock", outside),
            (bare, "alice", "/run/$HOME/ssh.sock", outside),
            (bare, "alice", "/run/a\\b/ssh.sock", outside),
            (bare, "alice", "/run/\"q\"/ssh.sock", outside),
        ] {
            let item = classifier_item_over(&facts, operator, socket);
            assert_eq!(item.state, ItemState::Cannot, "{item:?}");
            assert_eq!(item.id, "classifier");
            assert!(item.cause.as_deref().unwrap().contains(word), "{item:?}");
        }
        let installed = ClassifierFacts {
            table_present: true,
            recorded_mask: Some(0x3000_0000),
            copy_current: true,
            units_enabled: Some(true),
            placer_listening: Some(true),
            ..bare
        };
        for placer_listening in [Some(true), Some(false)] {
            let unplaced = ClassifierFacts {
                unplaced_daemon: Some(4242),
                placer_listening,
                ..installed
            };
            for (operator, socket) in [
                ("al'ice", sock),
                ("", sock),
                ("alice", "/tmp/it's/ssh.sock"),
                ("alice", "/tmp/x'; touch /pwned; : '/ssh.sock"),
                ("alice", "/tmp/my dir/ssh.sock"),
                ("alice", ""),
            ] {
                let item = classifier_item_over(&unplaced, operator, socket);
                assert_eq!(
                    item.state,
                    ItemState::Cannot,
                    "{operator:?} {socket:?}: {item:?}"
                );
                assert_eq!(item.script, None, "{item:?}");
            }
        }
        assert_eq!(
            classifier_item_over(&installed, "alice", "/tmp/it's/ssh.sock").state,
            ItemState::Done
        );
        let placer_down = classifier_item_over(
            &ClassifierFacts {
                placer_listening: Some(false),
                ..installed
            },
            "alice",
            "/tmp/it's/ssh.sock",
        );
        assert_eq!(placer_down.state, ItemState::Missing, "{placer_down:?}");
        assert!(
            !placer_down.script.as_deref().unwrap().contains("it's"),
            "{placer_down:?}"
        );

        let item = classifier_item_over(&bare, "alice", sock);
        assert_eq!(item.state, ItemState::Missing, "{item:?}");
        assert!(item.today.as_deref().unwrap().contains("is not enforced"));
        // The label prints after a done mark too, so it names the thing, not a state.
        assert_eq!(
            item.label,
            "deny-all egress enforcement for boxes that share this machine's address \
             (--network host_ip with --deny-all-egress)"
        );
        assert!(item.step.as_deref().unwrap().contains("every daemon start"));
        let stale = classifier_item_over(
            &ClassifierFacts {
                table_present: true,
                ..bare
            },
            "alice",
            sock,
        );
        assert_eq!(stale.state, ItemState::Missing, "{stale:?}");
        assert!(
            stale
                .today
                .as_deref()
                .unwrap()
                .contains("missing or out of date"),
            "{stale:?}"
        );
        assert_eq!(
            stale.script, item.script,
            "one block installs and refreshes"
        );
        let unitless = classifier_item_over(
            &ClassifierFacts {
                units_enabled: Some(false),
                ..installed
            },
            "alice",
            sock,
        );
        assert_eq!(unitless.state, ItemState::Missing, "{unitless:?}");
        // Any one missing unit or link lands here, so the sentence says "can".
        let today = unitless.today.as_deref().unwrap();
        for words in [
            "units are missing or not enabled",
            "a daemon restart can leave deny-all boxes running unenforced",
            "a reboot can leave deny-all egress not enforced",
        ] {
            assert!(today.contains(words), "{unitless:?}");
        }
        assert_eq!(
            classifier_item_over(
                &ClassifierFacts {
                    table_present: true,
                    mount: Cgroup2Mount::Absent,
                    ..bare
                },
                "alice",
                sock
            )
            .state,
            ItemState::Cannot
        );
        for facts in [
            installed,
            bare,
            ClassifierFacts {
                table_present: true,
                mount: Cgroup2Mount::Absent,
                ..bare
            },
        ] {
            let theirs = classifier_item_over(
                &ClassifierFacts {
                    other_owner: Some(1001),
                    ..facts
                },
                "alice",
                sock,
            );
            assert_eq!(theirs.state, ItemState::Cannot, "{theirs:?}");
            let cause = theirs.cause.as_deref().unwrap();
            assert!(
                cause.contains("installed for another account (uid 1001)")
                    && cause.contains("--undo"),
                "{cause}"
            );
        }
        // Root is not the account whose daemon this is: `sudo min
        // finalize-install` would install for root and place root's daemon,
        // so it is refused before anything reads as done or missing.
        for facts in [installed, bare] {
            let as_root = classifier_item_over(
                &ClassifierFacts {
                    root: true,
                    ..facts
                },
                "root",
                sock,
            );
            assert_eq!(as_root.state, ItemState::Cannot, "{as_root:?}");
            assert!(
                as_root.cause.as_deref().unwrap().contains("runs as root"),
                "{as_root:?}"
            );
        }
    }

    #[test]
    fn classifier_boot_unit_reapplies_a_recorded_mask() {
        use crate::resolver::CLASSIFIER_PROGRAM_PATH;
        use linux::{Cgroup2Mount, ClassifierFacts, classifier_item_over};
        let sock = "/home/alice/.local/state/minimal/providers/local-minimald0/ssh.sock";
        let installed = ClassifierFacts {
            table_present: true,
            rules: linux::BoxRules::Current,
            recorded_mask: Some(0x0c00_0000),
            requested_mask: None,
            copy_current: true,
            units_enabled: Some(true),
            other_owner: None,
            root: false,
            mount: Cgroup2Mount::Delegated,
            unplaced_daemon: None,
            placer_listening: Some(true),
        };
        let stale = classifier_item_over(
            &ClassifierFacts {
                copy_current: false,
                ..installed
            },
            "alice",
            sock,
        );
        let script = stale.script.expect("a stale copy carries the block");
        assert!(
            script.contains(&format!(
                "\nif MINIMAL_CLASSIFIER_QUIET=1 {CLASSIFIER_PROGRAM_PATH} --user 'alice' \
                 --ct-mark-mask 0x0c000000; then\n"
            )),
            "the refresh runs the step with the recorded mask: {script}"
        );
        assert!(
            script.contains(&format!(
                "ExecStart={CLASSIFIER_PROGRAM_PATH} --user 'alice' --ct-mark-mask 0x0c000000\n"
            )),
            "the boot unit carries the recorded mask: {script}"
        );

        let same = ClassifierFacts {
            requested_mask: Some(0x0c00_0000),
            ..installed
        };
        assert_eq!(
            classifier_item_over(&same, "alice", sock).state,
            ItemState::Done,
            "a requested mask the table already uses is done"
        );

        let other = classifier_item_over(
            &ClassifierFacts {
                requested_mask: Some(0x0300_0000),
                ..installed
            },
            "alice",
            sock,
        );
        assert_eq!(other.state, ItemState::Missing);
        assert_eq!(
            other.today.as_deref(),
            Some(
                "egress enforcement uses the connection-mark bits 0x0c000000, and \
                 --ct-mark-mask asks for 0x03000000"
            )
        );
        let script = other.script.expect("a new mask carries the block");
        assert!(
            script.contains(&format!(
                "ExecStart={CLASSIFIER_PROGRAM_PATH} --user 'alice' --ct-mark-mask 0x03000000\n"
            )),
            "the boot unit carries the requested mask: {script}"
        );
    }

    #[test]
    fn classifier_item_names_an_unplaced_daemon() {
        use crate::resolver::CLASSIFIER_PROGRAM_PATH;
        use linux::{Cgroup2Mount, ClassifierFacts, classifier_item_over};
        let sock = "/home/alice/.local/state/minimal/providers/local-minimald0/ssh.sock";
        let installed = ClassifierFacts {
            table_present: true,
            rules: linux::BoxRules::Current,
            recorded_mask: Some(0x3000_0000),
            requested_mask: None,
            copy_current: true,
            units_enabled: Some(true),
            other_owner: None,
            root: false,
            mount: Cgroup2Mount::Delegated,
            unplaced_daemon: None,
            placer_listening: Some(true),
        };
        assert_eq!(
            classifier_item_over(&installed, "alice", sock).state,
            ItemState::Done,
            "a placed daemon, or none running, leaves the item done"
        );
        let unplaced = classifier_item_over(
            &ClassifierFacts {
                unplaced_daemon: Some(4242),
                placer_listening: Some(true),
                ..installed
            },
            "alice",
            sock,
        );
        assert_eq!(unplaced.state, ItemState::Missing);
        assert_eq!(
            unplaced.today.as_deref(),
            Some(
                "the running Minimal daemon (pid 4242) is not placed in its \
                 egress-enforcement cgroup, so it cannot enforce egress per box for boxes \
                 that share this machine's address"
            )
        );
        assert_eq!(
            unplaced.step.as_deref(),
            Some("places the running Minimal daemon (pid 4242) in its egress-enforcement cgroup")
        );
        let script = unplaced
            .script
            .expect("an unplaced daemon carries its block");
        let place_line =
            format!("\n{CLASSIFIER_PROGRAM_PATH} --user 'alice' --place-listener '{sock}'\n");
        assert!(
            script.contains(&place_line),
            "the block places the socket's holder with the step's --place-listener: {script}"
        );
        assert!(
            !script.contains("--pid") && !script.contains("4242"),
            "the block never names the pid read now, which may be reused by then: {script}"
        );
        assert!(
            !script.contains("cat >"),
            "the block writes no unit and no copy of the step: {script}"
        );
        assert!(
            !script.contains("systemctl start"),
            "a listening placer is not started again: {script}"
        );
        let placer_down = classifier_item_over(
            &ClassifierFacts {
                placer_listening: Some(false),
                ..installed
            },
            "alice",
            sock,
        );
        assert_eq!(placer_down.state, ItemState::Missing);
        assert_eq!(
            placer_down.today.as_deref(),
            Some(
                "the placement socket (minimald-place.socket) is not listening, so the next \
                 Minimal daemon start is not placed in its egress-enforcement cgroup"
            )
        );
        let script = placer_down
            .script
            .expect("a stopped placer carries its block");
        assert!(
            script.contains("\nsystemctl start minimald-place.socket\n"),
            "the block starts the placement socket: {script}"
        );
        assert!(
            !script.contains("--place-listener") && !script.contains("cat >"),
            "the block only starts the socket: {script}"
        );
        let both = classifier_item_over(
            &ClassifierFacts {
                unplaced_daemon: Some(4242),
                placer_listening: Some(false),
                ..installed
            },
            "alice",
            sock,
        );
        assert_eq!(both.state, ItemState::Missing);
        let summary = Plan {
            items: vec![both.clone()],
        }
        .summary();
        assert!(
            summary.contains(
                "      today: 2 things to fix:\n        - the running Minimal daemon (pid \
                 4242) is not placed"
            ) && summary.contains(
                "\n        - the placement socket (minimald-place.socket) is not listening"
            ),
            "each cause is its own line: {summary}"
        );
        let script = both.script.expect("both carry one block");
        let start = script
            .find("\nsystemctl start minimald-place.socket\n")
            .expect("the block starts the socket");
        let place = script
            .find(&place_line)
            .expect("the block places the daemon");
        assert!(
            start < place,
            "the socket starts before the daemon is placed: {script}"
        );
        assert_eq!(
            classifier_item_over(
                &ClassifierFacts {
                    units_enabled: None,
                    placer_listening: None,
                    ..installed
                },
                "alice",
                sock,
            )
            .state,
            ItemState::Done
        );
        let bare = classifier_item_over(
            &ClassifierFacts {
                table_present: false,
                unplaced_daemon: Some(4242),
                placer_listening: Some(true),
                ..installed
            },
            "alice",
            sock,
        );
        assert!(
            bare.script
                .is_some_and(|script| script.contains("--place-listener")),
            "the install's block places the listening daemon"
        );
    }

    /// The listing's device is the superblock's, which on btrfs differs from the `st_dev` of a
    /// `stat` on the lock file (the subvolume's anonymous device), so only the inode is matched.
    #[test]
    fn a_lock_holder_is_found_by_inode_and_confirmed_by_its_open_file() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("minimald.lock");
        let other = dir.path().join("other");
        std::fs::write(&lock, b"").unwrap();
        std::fs::write(&other, b"").unwrap();
        let meta = std::fs::metadata(&lock).unwrap();
        let (dev, ino) = (meta.dev(), meta.ino());
        let proc = dir.path().join("proc");
        for (pid, target) in [(4242, &lock), (7373, &other), (5151, &lock)] {
            let fd = proc.join(pid.to_string()).join("fd");
            std::fs::create_dir_all(&fd).unwrap();
            std::os::unix::fs::symlink(target, fd.join("3")).unwrap();
        }
        // glibc's decoding of `st_dev`. The listed major is one above it, as on a btrfs subvolume.
        let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
        let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
        let listed = format!("{:02x}:{minor:02x}", major + 1);
        let locks = format!(
            "1: FLOCK  ADVISORY  WRITE 7373 {listed}:{ino} 0 EOF\n\
             2: FLOCK  ADVISORY  WRITE 4242 {listed}:{ino} 0 EOF\n\
             2: -> FLOCK  ADVISORY  WRITE 5151 {listed}:{ino} 0 EOF\n\
             3: POSIX  ADVISORY  WRITE 6161 {listed}:{ino} 0 EOF\n"
        );
        assert_eq!(linux::lock_holders(&locks, ino), vec![7373, 4242]);
        assert_eq!(linux::lock_holder(&proc, &locks, dev, ino), Some(4242));
        assert_eq!(linux::lock_holder(&proc, &locks, dev ^ 1, ino), None);
        assert_eq!(linux::lock_holder(&proc, &locks, dev, ino + 1), None);
        let only_unreadable = format!("1: FLOCK  ADVISORY  WRITE 9999 {listed}:{ino} 0 EOF\n");
        assert_eq!(linux::lock_holder(&proc, &only_unreadable, dev, ino), None);
    }

    #[test]
    fn a_holder_under_the_tree_is_not_unplaced() {
        use std::path::Path;
        let mount = Path::new("/sys/fs/cgroup");
        let root = Path::new("/sys/fs/cgroup/minimald.slice");
        for (cgroup, wanted) in [
            ("0::/minimald.slice/daemon\n", Some(true)),
            ("0::/minimald.slice/box-17/leaf\n", Some(true)),
            (
                "0::/user.slice/user-1000.slice/session-2.scope\n",
                Some(false),
            ),
            ("0::/minimald.slice-other\n", Some(false)),
            ("1:name=systemd:/minimald.slice\n", None),
        ] {
            assert_eq!(
                linux::stands_in_tree(cgroup, mount, root),
                wanted,
                "{cgroup:?}"
            );
        }
    }

    #[test]
    fn the_restart_note_names_the_minimal_dir_it_was_given() {
        use linux::{
            Cgroup2Mount, ClassifierFacts, DAEMON_RUNNING_NOTE, classifier_item_over_in,
            daemon_running_note,
        };
        assert_eq!(daemon_running_note(None), DAEMON_RUNNING_NOTE);
        let dir = "/home/alice/m";
        let note = daemon_running_note(Some(dir));
        assert!(note.contains(
            "Run min host stop local0 --provider local --minimal-dir /home/alice/m, which"
        ));
        assert!(note.contains(
            "Then run min ls --provider local --minimal-dir /home/alice/m, which starts"
        ));
        assert!(!note.contains('\''));
        let cwd = std::env::current_dir().expect("a working directory");
        let abs = cwd.join("m").display().to_string();
        let relative = daemon_running_note(Some("m"));
        assert!(
            relative.contains(&format!(
                "min host stop local0 --provider local --minimal-dir {abs},"
            )),
            "{relative}"
        );
        assert!(
            relative.contains(&format!("min ls --provider local --minimal-dir {abs},")),
            "{relative}"
        );
        let facts = ClassifierFacts {
            table_present: false,
            rules: linux::BoxRules::Current,
            recorded_mask: None,
            requested_mask: None,
            copy_current: false,
            units_enabled: Some(false),
            other_owner: None,
            root: false,
            mount: Cgroup2Mount::Delegated,
            unplaced_daemon: None,
            placer_listening: Some(true),
        };
        let sock = "/home/alice/m/providers/local-minimald0/ssh.sock";
        let script = classifier_item_over_in(&facts, "alice", sock, Some(dir))
            .script
            .expect("a missing item carries its block");
        assert!(script.contains(&format!("echo '{note}'")), "{script}");
        assert!(!script.contains(DAEMON_RUNNING_NOTE), "{script}");
    }

    #[test]
    fn classifier_step_places_the_daemon_on_every_start() {
        use crate::resolver::{
            ANSWERER_PROGRAM_DIR, CLASSIFIER_PROGRAM_PATH, CLASSIFIER_SCRIPT,
            CLASSIFIER_SCRIPT_HEREDOC, CLASSIFIER_TREE_RECORD, CLASSIFIER_UNIT_SERVICE_PATH,
            LEGACY_PLACE_UNIT_PATH_PATH, LEGACY_PLACE_UNIT_SERVICE_PATH, PLACE_UNIT_SERVICE_PATH,
            PLACE_UNIT_SOCKET_PATH,
        };
        use linux::{
            Cgroup2Mount, ClassifierFacts, DAEMON_RUNNING_NOTE, PLACE_NO_HOLDER,
            PLACE_UNPLACED_LINES, classifier_item_over,
        };
        use paths::PLACE_REQUEST_SOCKET;
        let sock = "/home/alice/.local/state/minimal/providers/local-minimald0/ssh.sock";
        let item = classifier_item_over(
            &ClassifierFacts {
                table_present: false,
                rules: linux::BoxRules::Current,
                recorded_mask: None,
                requested_mask: None,
                copy_current: false,
                units_enabled: Some(false),
                other_owner: None,
                root: false,
                mount: Cgroup2Mount::Delegated,
                unplaced_daemon: None,
                placer_listening: Some(true),
            },
            "alice",
            sock,
        );
        let script = item.script.expect("a missing item carries its block");
        for line in [
            format!(
                "minimal_root_dirs \"{ANSWERER_PROGRAM_DIR}\" \"deny-all egress enforcement\"\n"
            ),
            format!(
                "classifier_new=$(mktemp \"{ANSWERER_PROGRAM_DIR}/.install-host-classifier.sh.\
                 XXXXXX\")\n"
            ),
            format!("cat > \"$classifier_new\" <<\\{CLASSIFIER_SCRIPT_HEREDOC}\n"),
            format!("{CLASSIFIER_SCRIPT}{CLASSIFIER_SCRIPT_HEREDOC}\n"),
            "chmod 0755 \"$classifier_new\"\n".to_string(),
            format!("mv -f \"$classifier_new\" {CLASSIFIER_PROGRAM_PATH}\n"),
            format!(
                "if MINIMAL_CLASSIFIER_QUIET=1 {CLASSIFIER_PROGRAM_PATH} --user 'alice'; then\n"
            ),
            format!(": > {CLASSIFIER_TREE_RECORD}\n"),
            format!("cat > {CLASSIFIER_UNIT_SERVICE_PATH} <<"),
            format!("ExecStart={CLASSIFIER_PROGRAM_PATH} --user 'alice'\n"),
            "systemctl disable --now minimald-place.path 2>/dev/null || true\n".to_string(),
            format!("rm -f {LEGACY_PLACE_UNIT_PATH_PATH} {LEGACY_PLACE_UNIT_SERVICE_PATH}\n"),
            format!("cat > {PLACE_UNIT_SERVICE_PATH} <<"),
            "StandardInput=socket\nStandardOutput=journal\nStandardError=journal\n".to_string(),
            format!(
                "ExecStart={CLASSIFIER_PROGRAM_PATH} --user 'alice' --place-listener '{sock}'\n"
            ),
            format!("cat > {PLACE_UNIT_SOCKET_PATH} <<"),
            format!("ListenStream={PLACE_REQUEST_SOCKET}\n"),
            "SocketUser=alice\nSocketMode=0600\nAccept=yes\n".to_string(),
            // The socket file goes with the unit, so --undo's
            // `systemctl disable --now` leaves no /run/minimald-place.sock.
            "RemoveOnStop=yes\n".to_string(),
            "WantedBy=sockets.target\n".to_string(),
            "WantedBy=multi-user.target\n".to_string(),
            "systemctl daemon-reload\n".to_string(),
            "systemctl enable --quiet minimald-classifier.service\n".to_string(),
            "systemctl enable --quiet --now minimald-place.socket\nplace_units=yes\nfi\n"
                .to_string(),
            "if ! command -v systemctl >/dev/null 2>&1 ; then\n".to_string(),
            "  place_units=no\nelse\n".to_string(),
        ] {
            assert!(script.contains(&line), "the block runs {line:?}: {script}");
        }
        assert!(
            !script.contains(&format!("cat > {CLASSIFIER_PROGRAM_PATH} <<")),
            "the copy is never rewritten in place: {script}"
        );
        // The step's own run is unconditional; only the units wait on
        // systemd, so a host without it still gets the tree and the table.
        let (step_part, unit_part) = script
            .split_once("if ! command -v systemctl")
            .expect("the unit guard splits the block");
        let step_lines = step_part.replace(CLASSIFIER_SCRIPT, "");
        assert!(
            step_lines.contains("--user 'alice'; then\n")
                && !step_lines
                    .lines()
                    .any(|line| !line.starts_with('#') && line.contains("systemctl")),
            "the step runs before and outside the systemd guard: {step_part}"
        );
        let (_, after_units) = unit_part
            .split_once("place_units=yes\nfi\n")
            .expect("the unit guard closes");
        assert!(
            after_units.starts_with(&format!(
                "# The daemon that may already be listening is placed now; later starts ask\n\
                 # the socket unit. A daemon that was running read this machine before the\n\
                 # step installed, so the run says how to make it read the machine again: a\n\
                 # restart, which the socket unit places. Without the units a restarted\n\
                 # daemon stands outside its leaf, so the run does not advise one. A placement\n\
                 # that fails prints what it said, and the run exits with its status. One\n\
                 # that succeeds prints only the lines about a holder it did not place.\n\
                 place_status=0\n\
                 place_out=$({CLASSIFIER_PROGRAM_PATH} --user 'alice' --place-listener '{sock}') \
                 || place_status=$?\n"
            )) && after_units.ends_with(&format!(
                "if [ \"$place_status\" -ne 0 ]; then\n\
                 \x20 printf '%s\\n' \"$place_out\"\n\
                 \x20 exit \"$place_status\"\n\
                 fi\n\
                 printf '%s\\n' \"$place_out\" | while IFS= read -r place_line; do\n\
                 \x20 case \"$place_line\" in\n\
                 \x20 {PLACE_UNPLACED_LINES}) printf '%s\\n' \"$place_line\" ;;\n\
                 \x20 esac\n\
                 done\n\
                 case \"$place_units:$place_out\" in\nno:*) ;;\n\
                 *'{PLACE_NO_HOLDER}'*) ;;\n*) echo '{DAEMON_RUNNING_NOTE}' ;;\nesac\n"
            )),
            "{unit_part}"
        );
        // A placement waits for the boot unit, ordered on the template
        // service alone: the socket is before sockets.target, which the boot
        // unit comes after through basic.target, so an order between the
        // socket and the boot unit closes a cycle at boot.
        let unit_body = |heredoc: &str| -> String {
            let start = script
                .find(&format!("<<\\{heredoc}\n"))
                .unwrap_or_else(|| panic!("the block writes {heredoc}: {script}"));
            let body = &script[start..];
            let body = &body[body.find('\n').unwrap() + 1..];
            body[..body.find(&format!("\n{heredoc}\n")).unwrap()].to_string()
        };
        let boot = unit_body("MINIMAL_CLASSIFIER_SERVICE_EOF");
        let place = unit_body("MINIMAL_PLACE_SERVICE_EOF");
        let socket = unit_body("MINIMAL_PLACE_SOCKET_EOF");
        assert!(
            place.contains("\nAfter=minimald-classifier.service\n"),
            "{place}"
        );
        for (name, body) in [("boot", &boot), ("socket", &socket)] {
            assert!(
                !body.contains("Before=") && !body.contains("After="),
                "the {name} unit carries no order of its own: {body}"
            );
        }
        assert!(
            !script.contains("PathChanged="),
            "no unit watches the daemon's socket: {script}"
        );
        for absent in [
            "--pid",
            "--cohort-address",
            "--node-plane-address",
            "curl",
            "raw.githubusercontent.com",
        ] {
            assert!(
                !script.replace(CLASSIFIER_SCRIPT, "").contains(absent),
                "the block's own lines never carry {absent:?}: {script}"
            );
        }
        assert!(
            !CLASSIFIER_SCRIPT
                .lines()
                .any(|line| line == CLASSIFIER_SCRIPT_HEREDOC),
            "the delimiter never occurs in the script it delimits"
        );
    }

    #[test]
    fn a_refused_classifier_step_keeps_the_installed_copy_and_units() {
        use crate::resolver::{ANSWERER_PROGRAM_DIR, CLASSIFIER_SCRIPT};
        use linux::{
            Cgroup2Mount, ClassifierFacts, DAEMON_RUNNING_NOTE, PLACE_NO_HOLDER,
            PLACE_UNPLACED_LINES, classifier_item_over,
        };
        use std::os::unix::fs::PermissionsExt;

        const OLD_COPY: &str = "#!/bin/sh\necho the previous step\n";
        const OLD_UNIT: &str = "[Unit]\nDescription=the previous unit\n";

        /// Runs the block under a fresh scratch root with the step replaced by `stub`. `installed`
        /// puts a previous copy and units in place, and without `systemd` the block takes its
        /// no-systemctl branch. Returns the root, the exit code, the scratch paths of the copy and
        /// the units directory, and what the block printed.
        fn run_block(
            stub: &str,
            installed: bool,
            systemd: bool,
        ) -> (
            tempfile::TempDir,
            Option<i32>,
            std::path::PathBuf,
            std::path::PathBuf,
            String,
        ) {
            let root = tempfile::tempdir().expect("a temp dir");
            let lib = root.path().join("lib");
            let units = root.path().join("units");
            let var = root.path().join("var");
            let bin = root.path().join("bin");
            for dir in [&lib, &units, &var, &bin] {
                std::fs::create_dir_all(dir).expect("a scratch dir");
            }
            let copy = lib.join("install-host-classifier.sh");
            if installed {
                std::fs::write(&copy, OLD_COPY).expect("the previous copy");
                for unit in ["minimald-classifier.service", "minimald-place.path"] {
                    std::fs::write(units.join(unit), OLD_UNIT).expect("a previous unit");
                }
            }
            let systemctl = bin.join("systemctl");
            std::fs::write(
                &systemctl,
                format!(
                    "#!/bin/sh\necho \"$*\" >> '{}'\n",
                    root.path().join("systemctl.log").display()
                ),
            )
            .expect("the systemctl stub");
            std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755))
                .expect("an executable stub");

            let sock = root.path().join("home/alice/ssh.sock");
            let item = classifier_item_over(
                &ClassifierFacts {
                    table_present: false,
                    rules: linux::BoxRules::Current,
                    recorded_mask: None,
                    requested_mask: None,
                    copy_current: false,
                    units_enabled: Some(false),
                    other_owner: None,
                    root: false,
                    mount: Cgroup2Mount::Delegated,
                    unplaced_daemon: None,
                    placer_listening: Some(true),
                },
                "alice",
                sock.to_str().expect("the temp root is UTF-8"),
            );
            let plan = Plan { items: vec![item] };
            let guard = "if ! command -v systemctl >/dev/null 2>&1 ; then";
            let script = plan.script().expect("a missing item carries its block");
            assert!(
                script.contains(guard),
                "the block guards its units on systemctl"
            );
            // The host's own systemctl is on the confined PATH, so the
            // no-systemctl branch is taken by rewriting the guard.
            let script = if systemd {
                script
            } else {
                script.replace(guard, "if true ; then")
            };
            let script = script
                .replace(CLASSIFIER_SCRIPT, stub)
                .replace(ANSWERER_PROGRAM_DIR, &lib.display().to_string())
                .replace("/etc/systemd/system", &units.display().to_string())
                .replace("/var/lib/minimal", &var.display().to_string());
            // The guard refuses a block that still names a host path, and
            // `bin` holds the systemctl stub ahead of the other stand-ins.
            let output = crate::resolver::tests::run_confined(root.path(), &bin, &script);
            let printed = String::from_utf8_lossy(&output.stdout).into_owned();
            (root, output.status.code(), copy, units, printed)
        }

        let refusing = "#!/bin/sh\necho 'refusing: a connection-mark conflict' >&2\nexit 3\n";
        let (root, code, copy, units, printed) = run_block(refusing, true, true);
        assert_eq!(code, Some(3), "the block exits with the step's status");
        assert_eq!(
            std::fs::read_to_string(&copy).expect("the copy is still there"),
            OLD_COPY,
            "a refused step leaves the previous copy in place"
        );
        for unit in ["minimald-classifier.service", "minimald-place.path"] {
            assert_eq!(
                std::fs::read_to_string(units.join(unit)).expect("the unit is still there"),
                OLD_UNIT,
                "a refused step leaves {unit} as it was"
            );
        }
        assert!(!units.join("minimald-place.socket").exists());
        let dir = copy.parent().expect("the copy has a directory");
        assert!(
            staged_copies(dir).is_empty(),
            "no staged or kept copy is left: {:?}",
            staged_copies(dir)
        );
        assert!(
            !root.path().join("var/finalize-install-classifier").exists(),
            "a refused step writes no record"
        );
        assert!(
            !root.path().join("systemctl.log").exists(),
            "a refused step touches no unit"
        );

        let (_fresh, code, copy, _, _) = run_block(refusing, false, true);
        assert_eq!(code, Some(3));
        assert!(
            !copy.exists(),
            "a refused first install leaves no copy that never installed"
        );

        assert!(
            !printed.contains(DAEMON_RUNNING_NOTE),
            "a refused step never reaches the placement: {printed}"
        );

        let installing = "#!/bin/sh\n[ \"${3:-}\" != --place-listener ] || \
                          echo \"placed 4242 in the daemon leaf (it holds $4)\"\nexit 0\n";
        let (root, code, copy, units, printed) = run_block(installing, true, true);
        assert!(
            !printed.contains("placed 4242 in the daemon leaf")
                && printed.contains(DAEMON_RUNNING_NOTE),
            "the restart note prints, and the placement's progress line does not: {printed}"
        );
        assert_eq!(code, Some(0));
        assert_eq!(
            std::fs::read_to_string(&copy).expect("the new copy"),
            installing,
            "an installed step replaces the copy"
        );
        let dir = copy.parent().expect("the copy has a directory");
        assert!(
            staged_copies(dir).is_empty(),
            "no kept copy is left: {:?}",
            staged_copies(dir)
        );
        assert!(
            !units.join("minimald-place.path").exists(),
            "the install goes on to the units"
        );
        assert!(root.path().join("var/finalize-install-classifier").exists());
        let log = std::fs::read_to_string(root.path().join("systemctl.log"))
            .expect("the units are enabled");
        assert!(
            log.contains("enable --quiet --now minimald-place.socket"),
            "{log}"
        );

        let nobody = "#!/bin/sh\n[ \"${3:-}\" != --place-listener ] || \
                      echo \"no process holds $4: nothing to place\"\nexit 0\n";
        let (_nobody, code, _, _, printed) = run_block(nobody, true, true);
        assert_eq!(code, Some(0));
        assert!(
            !printed.contains(PLACE_NO_HOLDER) && !printed.contains(DAEMON_RUNNING_NOTE),
            "no daemon, no restart note: {printed}"
        );
        let leaving = "#!/bin/sh\n[ \"${3:-}\" != --place-listener ] || {\n\
                       echo \"no holder of $4 was found on the first pass; scanned again\"\n\
                       echo \"left 4243 alone: it holds $4 but its cgroup could not be read\"\n\
                       echo \"could not place 4244 in the leaf: it has gone\"\n\
                       echo \"every holder of $4 was left where it stands: nothing placed\"\n\
                       }\nexit 0\n";
        let (_leaving, code, _, _, printed) = run_block(leaving, true, true);
        assert_eq!(code, Some(0));
        assert!(
            printed.contains("left 4243 alone: ")
                && printed.contains("could not place 4244 ")
                && printed.contains("every holder of ")
                && !printed.contains("scanned again"),
            "a holder left unplaced is reported: {printed}"
        );
        let failing = "#!/bin/sh\n[ \"${3:-}\" != --place-listener ] || \
                       { echo \"could not place 4242 (it holds $4)\"; exit 5; }\nexit 0\n";
        let (_failing, code, _, _, printed) = run_block(failing, true, true);
        assert_eq!(code, Some(5), "the block exits with the placement's status");
        assert!(
            printed.contains("could not place 4242") && !printed.contains(DAEMON_RUNNING_NOTE),
            "a failed placement prints its lines and no restart note: {printed}"
        );
        let (_bare, code, _, _, printed) = run_block(installing, true, false);
        assert_eq!(code, Some(0));
        assert!(
            printed.contains("the placement socket is not installed")
                && !printed.contains("placed 4242 in the daemon leaf")
                && !printed.contains(DAEMON_RUNNING_NOTE),
            "no units, no restart note: {printed}"
        );
        // The phrase the block matches is the one the step prints.
        assert!(
            CLASSIFIER_SCRIPT.contains(&format!(
                "note \"{PLACE_NO_HOLDER}$listener: nothing to place\""
            )),
            "the step still says {PLACE_NO_HOLDER:?} when no process holds the socket"
        );
        // The lines the block prints from a placement are the ones the step
        // prints about a holder it did not place.
        assert_eq!(
            PLACE_UNPLACED_LINES,
            "'left '*' alone: '* | 'could not place '* | 'every holder of '*"
        );
        for line in [
            "warn \"left $holder_pid alone: it holds $listener but ",
            "warn \"could not place $holder_pid in $procs: ",
            "warn \"every holder of $listener was left where it stands, ",
        ] {
            assert!(
                CLASSIFIER_SCRIPT.contains(line),
                "the step still prints {line:?}"
            );
        }
        assert!(
            DAEMON_RUNNING_NOTE
                .contains("restart the daemon. Run min host stop local0 --provider local,")
        );
        assert!(DAEMON_RUNNING_NOTE.contains("stops each running box and then the daemon."));
        // Not every command starts the daemon: `min host stop` on a stopped host does not.
        assert!(
            DAEMON_RUNNING_NOTE
                .contains("Then run min ls --provider local, which starts the daemon again.")
        );
        assert!(!DAEMON_RUNNING_NOTE.contains("--force"));
        assert!(!DAEMON_RUNNING_NOTE.contains("sessions survive"));
        assert!(!DAEMON_RUNNING_NOTE.contains('\''));
    }

    #[test]
    fn kvm_item_is_offered_where_kvm_is_there_but_closed() {
        use linux::{kvm_item_over, native_kvm_item, offers_native_kvm_item};
        use std::io::{Error, ErrorKind};
        let denied = || Err(Error::from(ErrorKind::PermissionDenied));
        assert!(
            !offers_native_kvm_item(true, &Ok(())),
            "a usable /dev/kvm needs no step"
        );
        assert!(
            !offers_native_kvm_item(true, &Err(Error::from(ErrorKind::NotFound))),
            "a host with no /dev/kvm has nothing to join"
        );
        assert!(
            offers_native_kvm_item(true, &denied()),
            "a /dev/kvm this user cannot open gets the kvm group step"
        );
        assert!(
            !offers_native_kvm_item(false, &denied()),
            "a native provider the user named gets no kvm step"
        );
        let item = native_kvm_item(kvm_item_over(denied(), "alice", false));
        assert_eq!(item.state, ItemState::Missing);
        assert_eq!(
            item.today.as_deref(),
            Some(
                "min uses the native provider, not the VM provider, because /dev/kvm does not \
                 open for you"
            )
        );
        assert_eq!(
            item.step.as_deref(),
            Some(
                "adds alice to the kvm group (it takes effect at your next login). From then on \
                 min uses the VM provider by default. Boxes you started on the native provider \
                 stay reachable with --provider local, as in min --provider local ls"
            )
        );
        let done = native_kvm_item(kvm_item_over(Ok(()), "alice", false));
        assert_eq!(done.today, None);
        assert_eq!(done.step, None);
    }

    #[test]
    fn kvm_item_table() {
        use linux::{in_kvm_group, kvm_item_over};
        use std::io::{Error, ErrorKind};
        let denied = || Err(Error::from(ErrorKind::PermissionDenied));
        assert_eq!(kvm_item_over(Ok(()), "alice", false).state, ItemState::Done);
        let missing = kvm_item_over(denied(), "alice", false);
        assert_eq!(missing.state, ItemState::Missing);
        assert_eq!(missing.id, "kvm-group");
        let script = missing.script.unwrap();
        assert!(script.contains("usermod -aG kvm 'alice'\n"), "{script}");
        assert!(
            script.contains(
                "grep -qxF 'alice' /var/lib/minimal/finalize-install-kvm-group 2>/dev/null || \
                 printf '%s\\n' 'alice' >> /var/lib/minimal/finalize-install-kvm-group\n"
            ),
            "the record is appended, never replaced: {script}"
        );
        assert!(missing.step.unwrap().contains("next login"));
        let absent = kvm_item_over(Err(Error::from(ErrorKind::NotFound)), "alice", false);
        assert_eq!(absent.state, ItemState::Cannot);
        assert!(absent.cause.unwrap().contains("/dev/kvm is not there"));
        let unnamed = kvm_item_over(denied(), "", false);
        assert_eq!(unnamed.state, ItemState::Cannot);
        assert!(
            unnamed
                .cause
                .unwrap()
                .contains("could not read this process's user name")
        );
        let unquotable = kvm_item_over(denied(), "al ice", false);
        assert_eq!(unquotable.state, ItemState::Cannot);
        assert!(
            unquotable
                .cause
                .unwrap()
                .contains("holds a quote, a space or a newline"),
            "a name that read but cannot be quoted is told apart from none"
        );

        // Already in the group, in a login that predates it: `/dev/kvm`
        // refuses, but there is nothing to add, so no step and no record a
        // later `--undo` would act on — a new login is what is missing.
        let relogin = kvm_item_over(denied(), "alice", true);
        assert_eq!(relogin.state, ItemState::Cannot);
        assert!(relogin.script.is_none());
        assert!(relogin.cause.unwrap().contains("log out and back in"));

        let group = "root:x:0:\nkvm:x:108:bob,alice\nalice:x:1000:\n";
        assert!(in_kvm_group(group, "alice"));
        assert!(in_kvm_group(group, "bob"));
        assert!(!in_kvm_group(group, "carol"));
        assert!(!in_kvm_group(group, "ali"));
        assert!(!in_kvm_group("kvm:x:108:\n", ""));
        assert!(!in_kvm_group("", "alice"));
    }

    #[test]
    fn tpm_item_table() {
        use linux::{device_group, tpm_item_over};
        use std::io::{Error, ErrorKind};
        let denied = || Err(Error::from(ErrorKind::PermissionDenied));
        assert_eq!(
            tpm_item_over(Err(Error::from(ErrorKind::NotFound)), None, "alice", false),
            None,
            "a host with no TPM device has no item"
        );
        let done = tpm_item_over(Ok(()), Some("tss"), "alice", false).unwrap();
        assert_eq!(done.state, ItemState::Done);
        assert_eq!(done.id, "tpm-group");
        assert_eq!(
            done.label,
            "TPM access for the key of Minimal's encrypted file store"
        );

        let missing = tpm_item_over(denied(), Some("tpmusers"), "alice", false).unwrap();
        assert_eq!(missing.state, ItemState::Missing);
        assert_eq!(
            missing.today.as_deref(),
            Some(
                "/dev/tpmrm0 does not open for alice, so an encrypted file store that Minimal \
                 makes keeps its key in a file"
            )
        );
        assert_eq!(
            missing.step.as_deref(),
            Some(
                "adds alice to the tpmusers group, which owns /dev/tpmrm0 (it takes effect at \
                 your next login). The TPM then seals the key of an encrypted file store that \
                 Minimal makes after that login, so a copy of your home directory does not \
                 decrypt on another machine, unless the TPM's owner hierarchy has a password \
                 and the TPM keeps no persistent storage key. A store that has its key in a \
                 file keeps it there. The group lets every program you run send the TPM any \
                 command. On a TPM whose owner and lockout hierarchies have no password, that \
                 includes clearing the TPM, which destroys other keys sealed to it, such as a \
                 disk-unlock binding"
            )
        );
        let script = missing.script.unwrap();
        assert!(
            script.ends_with(
                "if ! id -nG 'alice' | tr ' ' '\\n' | grep -qxF 'tpmusers' ; then\n\
                 \x20 usermod -aG 'tpmusers' 'alice'\n\
                 \x20 mkdir -p /var/lib/minimal\n\
                 \x20 grep -qxF 'tpmusers alice' /var/lib/minimal/finalize-install-tpm-group \
                 2>/dev/null || printf '%s\\n' 'tpmusers alice' >> \
                 /var/lib/minimal/finalize-install-tpm-group\n\
                 fi\n"
            ),
            "the step names the device's own group, and records only a membership it adds: \
             {script}"
        );

        let cause = |item: Option<Item>| {
            let item = item.unwrap();
            assert_eq!(item.state, ItemState::Cannot);
            assert!(item.script.is_none());
            item.cause.unwrap()
        };
        assert_eq!(
            cause(tpm_item_over(denied(), None, "alice", false)),
            "/dev/tpmrm0 does not open for you, and it gives no group other than root's both \
             read and write access, so no group membership opens it"
        );
        assert_eq!(
            cause(tpm_item_over(denied(), Some("tss"), "alice", true)),
            "alice is in the tss group already, but this login predates it; log out and back \
             in and /dev/tpmrm0 opens"
        );
        assert!(
            cause(tpm_item_over(denied(), Some("tss"), "", false))
                .contains("could not read this process's user name")
        );
        assert!(
            cause(tpm_item_over(denied(), Some("tss"), "al ice", false))
                .contains("holds a quote, a space or a newline")
        );
        assert!(
            cause(tpm_item_over(denied(), Some("t ss"), "alice", false))
                .contains("has a name the script cannot quote")
        );
        assert_eq!(
            cause(tpm_item_over(
                Err(Error::from(ErrorKind::ResourceBusy)),
                Some("tss"),
                "alice",
                false
            )),
            format!(
                "opening /dev/tpmrm0: {}",
                Error::from(ErrorKind::ResourceBusy)
            )
        );

        let group = "root:x:0:\ntss:x:111:\ntpmusers:x:977:bob\n";
        assert_eq!(device_group(group, 111, 0o020_660), Some("tss"));
        assert_eq!(device_group(group, 977, 0o020_660), Some("tpmusers"));
        assert_eq!(
            device_group(group, 0, 0o020_660),
            None,
            "never root's group"
        );
        assert_eq!(device_group(group, 111, 0o020_600), None, "no group access");
        assert_eq!(device_group(group, 111, 0o020_640), None, "no group write");
        assert_eq!(
            device_group(group, 5, 0o020_660),
            None,
            "a group with no name"
        );
    }

    #[test]
    fn tpm_access_note_is_for_a_missing_tpm_item_alone() {
        use linux::tpm_item_over;
        use std::io::{Error, ErrorKind};
        let denied = || Err(Error::from(ErrorKind::PermissionDenied));
        let note = |item: Option<Item>| tpm_access_note_over(item.as_ref());
        assert_eq!(
            note(tpm_item_over(denied(), Some("tss"), "alice", false)),
            Some(
                "`min finalize-install --tpm` adds you to the group that can open this \
                 machine's TPM. From your next login, the TPM seals the key of each encrypted \
                 file store that Minimal makes, unless its owner hierarchy has a password and it \
                 keeps no persistent storage key. The group lets every program you run send the \
                 TPM any command, which on a TPM whose owner and lockout hierarchies have no \
                 password includes clearing it, and that destroys the other keys sealed to it. \
                 The store that exists now keeps its key in a file."
            )
        );
        assert_eq!(
            note(tpm_item_over(Ok(()), Some("tss"), "alice", false)),
            None
        );
        assert_eq!(note(tpm_item_over(denied(), None, "alice", false)), None);
        assert_eq!(
            note(tpm_item_over(denied(), Some("tss"), "alice", true)),
            None
        );
        assert_eq!(
            note(tpm_item_over(
                Err(Error::from(ErrorKind::NotFound)),
                None,
                "alice",
                false
            )),
            None
        );
        assert_eq!(tpm_access_note_over(Some(&missing(KVM_ID, "kvm"))), None);
    }

    #[test]
    fn finalize_install_creates_the_split_users_dirs_and_drop_in() {
        use linux::*;
        use std::path::{Path, PathBuf};
        let layout = VmUsersLayout::new(
            PathBuf::from("/home/alice/.local/state/minimal/providers/local-minvmd0"),
            "alice",
            "local-minvmd0",
        );
        let fresh = VmUsersFacts {
            operator: "alice".to_string(),
            operator_uid: 1000,
            passwd: "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"
                .to_string(),
            group: "root:x:0:\nalice:x:1000:\n".to_string(),
            vm: "local-minvmd0".to_string(),
            layout: layout.clone(),
            host_dir: Some(DirFact {
                uid: 1000,
                gid: 1000,
                mode: 0o700,
                is_dir: true,
            }),
            vmm: None,
            gvproxy_dir: None,
            gvproxy_config_dir: None,
            gate_dir: None,
            record: None,
            minvmd: Ok(PathBuf::from("/usr/local/bin/minvmd")),
            gvproxy: Ok(PathBuf::from("/usr/local/bin/gvproxy-min")),
        };
        let item = vm_users_item_over(&fresh);
        assert_eq!(item.state, ItemState::Missing);
        assert_eq!(item.id, "vm-users");
        let script = item.script.clone().unwrap();
        for line in [
            "getent group minimal-vmm >/dev/null || groupadd --system minimal-vmm\n",
            "getent group minimal-gvproxy >/dev/null || groupadd --system minimal-gvproxy\n",
            "for group in minimal-vmm minimal-gvproxy; do\n",
            "  [ -z \"$members\" ] || [ \"$members\" = 'alice' ] || ",
            "  gpasswd -a 'alice' \"$group\" >/dev/null\n",
            "  chgrp minimal-vmm .\n  chmod 0710 .\n",
            "  chown minimal-vmm:minimal-vmm .\n  chmod 0750 .\n",
            "install -d -o minimal-gvproxy -g minimal-gvproxy -m 0750 \
             '/var/lib/minimal/alice/local-minvmd0/gvproxy'\n",
            "install -d -o 'alice' -g minimal-gvproxy -m 0750 \
             '/var/lib/minimal/alice/local-minvmd0/gvproxy-config'\n",
            "chmod 2710 '/var/lib/minimal/alice/local-minvmd0/gate'\n",
            "visudo -cqf \"$drop_in\"\n",
            "install -o root -g root -m 0440 \"$drop_in\" /etc/sudoers.d/minimal-vm\n",
        ] {
            assert!(script.contains(line), "missing {line:?} in:\n{script}");
        }
        assert!(script.contains("  [ ! -L 'home' ] ||"), "{script}");
        assert!(script.contains("  cd -P -- 'local-minvmd0'\n"), "{script}");
        assert!(
            script.contains("  [ \"$(pwd -P)\" = '/home' ] ||"),
            "{script}"
        );
        let vmm_check = "[ \"$(pwd -P)\" = \
                         '/home/alice/.local/state/minimal/providers/local-minvmd0/vmm' ] ||";
        assert!(
            script.contains(vmm_check),
            "missing {vmm_check:?} in:\n{script}"
        );
        assert!(!script.contains("chmod 0710 /home"), "{script}");
        assert!(!script.contains("gpasswd -M"), "{script}");
        // A swap between the `-L` test and the `cd -P` moves the walk out
        // of the directory it was in. Every `cd -P` keeps the inode of `.`
        // first and requires it at `..` after.
        let lines: Vec<&str> = script.lines().collect();
        let cds: Vec<usize> = (0..lines.len())
            .filter(|&i| lines[i].trim_start().starts_with("cd -P"))
            .collect();
        assert_eq!(cds.len(), 8, "seven components and vmm:\n{script}");
        for i in cds {
            assert_eq!(lines[i - 1].trim(), "here=$(stat -c %d:%i .)", "{script}");
            assert!(
                lines[i + 1]
                    .trim()
                    .starts_with("[ \"$(stat -c %d:%i ..)\" = \"$here\" ] || { echo \""),
                "no parent check after {:?} in:\n{script}",
                lines[i]
            );
            assert!(lines[i + 1].ends_with("\" >&2; exit 1; }"), "{script}");
        }

        let drop_in = sudoers_drop_in(
            "alice",
            "local-minvmd0",
            &layout,
            Path::new("/usr/local/bin/minvmd"),
            Path::new("/usr/local/bin/gvproxy-min"),
        )
        .unwrap();
        for line in [
            "Cmnd_Alias MINIMAL_GVPROXY_SPAWN = /usr/local/bin/gvproxy-min -config \
             /var/lib/minimal/alice/local-minvmd0/gvproxy-config/gvproxy.yaml -listen \
             unix\\:///var/lib/minimal/alice/local-minvmd0/gvproxy/gvproxy-switch.sock \
             -ssh-port -1\n",
            "Cmnd_Alias MINIMAL_EGW_SPAWN = /usr/local/bin/minvmd __egw local-minvmd0\n",
            "Cmnd_Alias MINIMAL_VMM_SPAWN = /usr/local/bin/minvmd __krun-vmm local-minvmd0\n",
            "Cmnd_Alias MINIMAL_STOP = /usr/local/bin/minvmd __stop-group local-minvmd0\n",
            "Defaults!MINIMAL_GVPROXY_SPAWN env_reset, !env_keep, umask=0077, umask_override\n",
            "Defaults!MINIMAL_VMM_SPAWN env_reset, !env_keep, !use_pty\n",
            "alice ALL = (minimal-gvproxy) NOPASSWD: MINIMAL_GVPROXY_SPAWN, MINIMAL_EGW_SPAWN\n",
            "alice ALL = (minimal-vmm) NOPASSWD: MINIMAL_VMM_SPAWN\n",
            "alice ALL = (minimal-gvproxy) NOPASSWD: MINIMAL_STOP\n",
            "alice ALL = (minimal-vmm) NOPASSWD: MINIMAL_STOP\n",
        ] {
            assert!(drop_in.contains(line), "missing {line:?} in:\n{drop_in}");
        }
        assert!(!drop_in.contains('*'), "no wildcard: {drop_in}");
        assert!(
            script.contains(&drop_in),
            "the script installs this drop-in"
        );

        let dir = |uid, gid, mode| {
            Some(DirFact {
                uid,
                gid,
                mode,
                is_dir: true,
            })
        };
        let finished = VmUsersFacts {
            passwd: format!(
                "{}minimal-vmm:x:990:990::/nonexistent:/usr/sbin/nologin\n\
                             minimal-gvproxy:x:991:991::/nonexistent:/usr/sbin/nologin\n",
                fresh.passwd
            ),
            group: format!(
                "{}minimal-vmm:x:990:alice\nminimal-gvproxy:x:991:alice\n",
                fresh.group
            ),
            host_dir: dir(1000, 990, 0o710),
            vmm: dir(990, 990, 0o750),
            gvproxy_dir: dir(991, 991, 0o750),
            gvproxy_config_dir: dir(1000, 991, 0o750),
            gate_dir: dir(991, 990, 0o2710),
            record: Some(drop_in.clone()),
            ..fresh.clone()
        };
        assert_eq!(vm_users_item_over(&finished).state, ItemState::Done);
        for broken in [
            VmUsersFacts {
                gate_dir: dir(991, 990, 0o710),
                ..finished.clone()
            },
            VmUsersFacts {
                host_dir: dir(1000, 1000, 0o700),
                ..finished.clone()
            },
            VmUsersFacts {
                record: Some("old".to_string()),
                ..finished.clone()
            },
        ] {
            assert_eq!(vm_users_item_over(&broken).state, ItemState::Missing);
        }
        let writable = VmUsersFacts {
            minvmd: Err("/home/alice/.local/bin/minvmd is not a root-owned binary".to_string()),
            ..fresh.clone()
        };
        let blocked = vm_users_item_over(&writable);
        assert_eq!(blocked.state, ItemState::Cannot);
        assert!(blocked.script.is_none());
        assert!(root_owned_binary(Path::new("/nonexistent/minvmd")).is_err());
        let shared = VmUsersFacts {
            group: finished
                .group
                .replace("minimal-vmm:x:990:alice", "minimal-vmm:x:990:alice,bob"),
            ..finished.clone()
        };
        let refused = vm_users_item_over(&shared);
        assert_eq!(refused.state, ItemState::Cannot);
        assert!(refused.script.is_none());
        let cause = refused.cause.unwrap();
        assert!(
            cause.contains("the minimal-vmm group already has other members: bob."),
            "{cause}"
        );
        assert!(
            cause.contains("`sudo gpasswd -d bob minimal-vmm`"),
            "{cause}"
        );
        let no_host_dir = VmUsersFacts {
            host_dir: None,
            ..fresh.clone()
        };
        let not_yet = vm_users_item_over(&no_host_dir);
        assert_eq!(not_yet.state, ItemState::Cannot);
        assert!(not_yet.script.is_none());
        // The script prints the host dir path in double quotes, so a path
        // the shell expands there is refused, and root runs nothing.
        for active in ["/home/$(id)/p", "/home/`id`/p", "/home/a\\b/p"] {
            let unsafe_path = VmUsersFacts {
                layout: VmUsersLayout::new(PathBuf::from(active), "alice", "local-minvmd0"),
                ..fresh.clone()
            };
            let refused = vm_users_item_over(&unsafe_path);
            assert_eq!(refused.state, ItemState::Cannot, "{active}");
            assert!(refused.script.is_none(), "{active}");
        }
        assert_eq!(sudoers_arg("a b"), None);
        for wild in ["/opt/m*/minvmd", "/opt/m?", "/opt/[ab]", "!minvmd"] {
            assert_eq!(sudoers_arg(wild), None, "{wild}");
        }
        assert_eq!(sudoers_arg("x=1,y:2").as_deref(), Some("x\\=1\\,y\\:2"));
    }
}
