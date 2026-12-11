//! The minimal CLI which pairs/talks-with minimald.

// The in-process daemon's async bodies are deep: rustc's default query depth (128)
// overflows computing their layout (`queries overflow the depth limit!`), as the
// daemon crates themselves already declare.
#![recursion_limit = "256"]
use std::io::IsTerminal as _;
use std::process::ExitCode;

use clap::{CommandFactory as _, Parser};
use tracing_subscriber::fmt::format::{FormatEvent, Writer};
use tracing_subscriber::fmt::{FmtContext, FormatFields};
use tracing_subscriber::{
    EnvFilter, Layer, fmt, fmt::MakeWriter, prelude::*, registry::LookupSpan,
};

/// Custom main: handle shell completion requests before launching the async world.
fn main() -> ExitCode {
    clap_complete::CompleteEnv::with_factory(minimal::Cli::command)
        .var(minimal::COMPLETE_VAR)
        .complete();

    run()
}

#[tokio::main]
async fn run() -> ExitCode {
    // True only when RUST_LOG parsed: a malformed RUST_LOG falls back to the
    // default filter and keeps the plain user-facing format.
    let (filter, rust_log_set) = match EnvFilter::try_from_default_env() {
        Ok(filter) => (filter, true),
        Err(_) => (
            EnvFilter::new("warn")
                .add_directive("topiary=off".parse().unwrap())
                .add_directive("libcgroups=off".parse().unwrap()),
            false,
        ),
    };

    // Invoked as `git-remote-min` (a symlink or copy of this binary): speak
    // the git remote-helper protocol on stdout, so logs must go to stderr.
    if minimal::git_remote::invoked_as_remote_helper() {
        tracing_subscriber::registry()
            .with(fmt::layer().with_writer(std::io::stderr))
            .with(filter)
            .init();

        let args: Vec<String> = std::env::args().skip(1).collect();
        return match minimal::git_remote::run(&args).await {
            Ok(code) => code,
            Err(e) => {
                eprintln!("error: {e:#}");
                ExitCode::FAILURE
            }
        };
    }

    // Parse before installing the subscriber, so the shell completion handler can
    // be configured to log to stderr instead of stdout.
    let cli = minimal::Cli::try_parse().unwrap_or_else(|err| {
        let args: Vec<String> = std::env::args_os()
            .skip(1)
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        // A usage mistake gets one line of help in place of the parser's
        // usage block, and the same exit code.
        if let Some(problem) = minimal::usage_problem(&err, &args) {
            minimal::human_output::to_stderr(
                &problem.render(minimal::human_output::Style::for_stderr()),
            );
            std::process::exit(i32::from(USAGE_EXIT_CODE));
        }
        minimal::with_retired_command_hint(err, &args).exit()
    });
    minimal::theme::install();

    // Publish `--vm` before any path resolution, so the socket, the state dir,
    // and any autospawn all name the same VM (NET-052).
    if let Some(code) = answer_vm_name(&cli.global_args, &mut std::io::stderr()) {
        return code;
    }

    // OTel export (opt-in: MINIMAL_TELEMETRY=1 plus an OTLP endpoint; see
    // mlog::otel): the layers are None when off and carry their own
    // info-level filter when on; the console keeps its own filter, with the
    // OTel SDK's errors silenced.
    mlog::otel::init("minimal-cli");
    // A CLI lives for one command: its exit flush is short, so a collector
    // that is down or silent never shows in a command's wall time.
    mlog::otel::set_exit_flush(mlog::otel::CLI_EXIT_FLUSH);
    let filter = mlog::otel::quiet(filter);
    let registry = tracing_subscriber::registry()
        .with(mlog::otel::span_layer())
        .with(mlog::otel::log_layer());
    // `min dash` owns the terminal (alternate screen); a log line landing on
    // stdout/stderr would corrupt the frame. Log to <state>/dash.log
    // instead, discarding if the state dir can't be written.
    if matches!(cli.command, Some(minimal::Command::Dash)) {
        // Honor `--minimal-dir` so an isolated daemon's logs stay isolated.
        let base = cli
            .global_args
            .minimal_dir
            .clone()
            .unwrap_or_else(|| paths::minimal_state_dir().as_utf8_path().into());
        // Open the log file once; MakeWriter is per-write, so the closure
        // must not re-open it per log event.
        let file = {
            let path = base.join("dash.log");
            let _ = std::fs::create_dir_all(&base);
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map(std::sync::Arc::new)
                .ok()
        };
        let log = move || -> Box<dyn std::io::Write + Send> {
            match &file {
                Some(f) => Box::new(DashLog(f.clone())),
                None => Box::new(std::io::sink()),
            }
        };
        registry
            .with(
                fmt::layer()
                    .with_writer(log)
                    .with_ansi(false)
                    .with_filter(filter),
            )
            .init();
    } else if stdout_is_data_contract(&cli.command) {
        registry
            .with(
                console_layer(
                    std::io::stderr,
                    std::io::stderr().is_terminal(),
                    !rust_log_set,
                )
                .with_filter(filter),
            )
            .init();
    } else {
        registry
            .with(
                console_layer(
                    ot::StderrWriter::new,
                    std::io::stderr().is_terminal(),
                    !rust_log_set,
                )
                .with_filter(filter),
            )
            .init();
    }
    mlog::otel::report_init();

    // The output mode the run is under, read before the CLI is consumed:
    // the error path keys on it (below), so a machine-output run answers a
    // failure with its own contract rather than a plain-text line.
    let output_mode = machine_output_mode(&cli);

    // Only `version` writes its output through a fallible writer; a broken
    // pipe from any other command (e.g. a daemon socket) is a real failure.
    let quiet_on_closed_pipe = matches!(cli.command, Some(minimal::Command::Version));

    // The daily update check (inbox#589): reads its cache, spawns the
    // detached check when one is due, prints a notice once per new release.
    // Never waits, never fails the command.
    minimal::update_check::before_command(&cli.global_args, &cli.command);

    let result = minimal::run(cli).await;
    // Flush exported telemetry (bounded; a no-op when export is off). What
    // the bound cuts off is in the spool already.
    mlog::otel::shutdown(mlog::otel::CLI_EXIT_FLUSH);
    if let Err(e) = result {
        // A reader of stdout that went away (`min type show session |
        // head -1`) is not an error worth reporting, whatever the command.
        let quiet_on_closed_pipe = quiet_on_closed_pipe || stdout_reader_gone();
        return answer_failure_styled(
            &e,
            output_mode,
            quiet_on_closed_pipe,
            minimal::hosts::failed_run_alias_hint(),
            minimal::human_output::Style::for_stderr(),
            &mut std::io::stderr(),
        );
    }
    ExitCode::SUCCESS
}

/// Publish `--vm` before the command runs. A name the naming rule refuses
/// is a usage error, so it ends with exit 2, as a command line `min` cannot
/// parse does (BCLI-034). The text is unchanged. `None` means the run goes
/// on.
#[expect(
    clippy::let_underscore_must_use,
    reason = "a closed stderr has no reader left to tell; the exit status is \
              the failure's answer either way"
)]
fn answer_vm_name(
    global_args: &minimal::GlobalArgs,
    stderr: &mut dyn std::io::Write,
) -> Option<ExitCode> {
    let e = global_args.publish_vm_name().err()?;
    let _ = writeln!(stderr, "error: {e:#}");
    Some(ExitCode::from(USAGE_EXIT_CODE))
}

/// The exit code of a usage error in the architecture's exit-code table.
const USAGE_EXIT_CODE: u8 = 2;

/// Whether stdout is a pipe whose reader has gone away, so a broken pipe
/// the run met was most likely its own output's. A daemon socket that
/// broke leaves stdout open, and that failure is still reported.
fn stdout_reader_gone() -> bool {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::os::fd::AsFd as _;
    let stdout = std::io::stdout();
    let mut fds = [PollFd::new(stdout.as_fd(), PollFlags::POLLOUT)];
    matches!(poll(&mut fds, PollTimeout::ZERO), Ok(n) if n > 0)
        && fds[0]
            .revents()
            .is_some_and(|r| r.intersects(PollFlags::POLLERR | PollFlags::POLLHUP))
}

/// [`answer_failure_styled`] with plain text, as a pipe gets it.
#[cfg(test)]
fn answer_failure(
    e: &anyhow::Error,
    machine_mode: bool,
    quiet_on_closed_pipe: bool,
    alias_hint: Option<&str>,
    stderr: &mut dyn std::io::Write,
) -> ExitCode {
    answer_failure_styled(
        e,
        machine_mode,
        quiet_on_closed_pipe,
        alias_hint,
        minimal::human_output::Style::plain(),
        stderr,
    )
}

/// How a failed run ends: the exit code, and what goes to `stderr`. The run's
/// stdout is not a parameter, so a failure writes nothing there. An error
/// that [`minimal::human_errors::problem_for`] knows prints its text for a
/// person, in `style`. Any other prints `error: {e:#}`.
#[expect(
    clippy::let_underscore_must_use,
    reason = "a closed stderr has no reader left to tell; the exit status is \
              the failure's answer either way"
)]
fn answer_failure_styled(
    e: &anyhow::Error,
    machine_mode: bool,
    quiet_on_closed_pipe: bool,
    alias_hint: Option<&str>,
    style: minimal::human_output::Style,
    stderr: &mut dyn std::io::Write,
) -> ExitCode {
    // A task's non-zero exit (`min task run`) is a status to relay, not
    // an error to print — the task's own output already streamed through
    // (the git-remote helper's ExitCode precedent).
    if let Some(&minimal::task::TaskExit(code)) = e.downcast_ref::<minimal::task::TaskExit>() {
        if let Some(hint) = alias_hint {
            let _ = writeln!(stderr, "{hint}");
        }
        return ExitCode::from(code);
    }
    // A machine-output run answers its failure with the one
    // `min/v1/error` object a client parses (BCLI-033), written by the
    // shared output writer, keyed on the output mode the run was under
    // rather than on the command. The object is the contract, so there is
    // no second, plain-text line to print for the same failure, only the
    // non-zero status.
    if machine_mode {
        return match machine_mode_answer(e) {
            MachineModeAnswer::Quiet => ExitCode::from(141),
            MachineModeAnswer::Object(failure) => {
                // BCLI-042: an old spelling's hint is the object's `hint`
                // field, with no separate line.
                let failure = match alias_hint {
                    Some(hint) => failure.with_alias_hint(hint),
                    None => failure,
                };
                emit_machine_mode_error(stderr, &failure);
                ExitCode::from(failure_exit_code(e))
            }
        };
    }
    // A reader that went away (`min version | head -1`) is not an error
    // worth reporting: exit quietly with the shell's SIGPIPE convention.
    if quiet_on_closed_pipe && is_broken_pipe(e) {
        return ExitCode::from(141);
    }
    // A run that its box's timeout ended already printed why on stderr
    // (BCLI-014): it relays 124 with no second line for the same fact.
    if let Some(timed_out) = e.downcast_ref::<minimal::BoxTimedOut>()
        && timed_out.is_printed()
    {
        if let Some(hint) = alias_hint {
            let _ = writeln!(stderr, "{hint}");
        }
        return ExitCode::from(minimal::BoxTimedOut::EXIT_CODE);
    }
    let problem = minimal::human_errors::problem_for(e);
    match &problem {
        Some(problem) => {
            let _ = write!(stderr, "{}", problem.render(style));
        }
        None => {
            let _ = writeln!(stderr, "error: {e:#}");
        }
    }
    // CFW-004, CFW-007: a client file that was not saved before the command
    // failed still gets its path, its cause and the lines to change.
    minimal::client_file::flush_deferred_into(stderr);
    // BCLI-013: a wait that its `--timeout` ended gives the next step on
    // its own line, as the machine-mode object gives it in `hint`. The
    // person's text carries its next steps already.
    if problem.is_none()
        && let Some(timed_out) = e.downcast_ref::<minimal::BoxTimedOut>()
        && !timed_out.hint().is_empty()
    {
        let _ = writeln!(stderr, "{}", timed_out.hint());
    }
    if let Some(hint) = alias_hint {
        let _ = writeln!(stderr, "{hint}");
    }
    ExitCode::from(failure_exit_code(e))
}

/// The exit code a failed run ends with, from the architecture's reserved
/// codes ("Exit codes"): 2 when a running box holds the name a create
/// asked for (`minimald_rpc::HeldNameRefusal`) or a removal without
/// `--force` finds the box running (`minimal::BoxRunningRefusal`) or a run
/// names an entry with a terminal (`minimal::task::RunNeedsTerminal`) or
/// a task with a lifetime other than `until_complete`
/// (`minimal::task::RunLifetimeRefused`) or puts one of its network flags
/// among the task's arguments (`minimal::task::RunFlagMisplaced`), 3
/// when the activation refused the box spec
/// (`boxes::core::bep::ActivationRefused`) or found the project's
/// `minimal.toml` invalid (`minimal::ProjectFileInvalid`), a run's task
/// sets a variable its box keeps (`minimal::task::RunSetsConnectionVar`)
/// or gives no command its box can start
/// (`minimal::task::TaskCommandRefused`), a client
/// `config.toml`'s `trusted_cas` invalid
/// (`minimal::config::TrustedCasConfigInvalid`), or a GitHub
/// grant undeliverable (`minimal::GrantNotDelivered`), 7 when the VM host could not
/// be reached to register or resume an own-address box's row (provider/host
/// unreachable, #1790), 8 when the host refused the registration for want
/// of addresses (insufficient resources), the code a box address refusal
/// carries (`minimal::BoxAddressRefusal`: 2 when a name matches boxes on
/// more than one host, 4 when the address names no box, 7 when a host did
/// not answer the lookup), the code a `min box exec` refusal carries
/// (`minimal::BoxExecRefusal`: 2 for `-t` without a terminal or a box that
/// is not running or stopped before the command started, 4 for a box
/// removed before the command started, 5 when its spec
/// turns exec off or its network rules could not be applied to the
/// command), the code an `--exec
/// <id>` refusal of `min box stop`, `logs` or `wait` carries
/// (`minimal::BoxExecIdRefusal`: 2 for text that is not an exec id, 4 for an
/// exec the box does not have), the code a start
/// refusal carries (`minimal::StartEntryRefusal`: 4 when the start does not
/// find the entry, 2 when it cannot pick or start it), 2 when a start needs a terminal
/// it does not have (`minimal::StartNeedsTerminal`) or asks for a held name
/// (`minimal::StartNameHeld`), 2 when an entry's attributes do not fit the
/// start or the run (`minimal::EntryVerbRefusal`), 2 when an attach cannot get its row back
/// because another box holds the name (`minimal::RowNotBack`), 124 when an exec ran past its own timeout
/// (`minimal::BoxExecTimedOut`) or a box ran past its own timeout or a
/// `min box wait --timeout` ran out (`minimal::BoxTimedOut`), and 1, the unspecified error,
/// for everything else — a refusal the host answered included. Both
/// output modes end with the same code.
fn failure_exit_code(e: &anyhow::Error) -> u8 {
    // BEP-008/009/010/017/056: a box spec refused at activation.
    if let Some(refused) = e.downcast_ref::<boxes::core::bep::ActivationRefused>() {
        return refused.exit_code();
    }
    // BEP-003 (#3276): a create refusal only the daemon made, such as a
    // non-GitHub broker grant on a host a proxy serves, keeps its exit code.
    if let Some(refused) = e.downcast_ref::<minimal::DaemonCreateRefusal>() {
        return refused.exit_code.max(1);
    }
    // BCLI-004: `min box rm` of a running box without `--force`.
    if e.downcast_ref::<minimal::BoxRunningRefusal>().is_some() {
        return minimal::BoxRunningRefusal::EXIT_CODE;
    }
    // #4279: `min box stop` of a box whose create is still in flight.
    if e.downcast_ref::<minimal::BoxBeingCreatedRefusal>()
        .is_some()
    {
        return minimal::BoxBeingCreatedRefusal::EXIT_CODE;
    }
    // BCLI-010: `min task run` or `min box run` of an entry with a terminal.
    if e.downcast_ref::<minimal::task::RunNeedsTerminal>()
        .is_some()
    {
        return minimal::task::RunNeedsTerminal::EXIT_CODE;
    }
    // BCLI-010: a run's arguments that its task's `args` schema refuses.
    if e.downcast_ref::<minimal::task::TaskArgsRefused>().is_some() {
        return minimal::task::TaskArgsRefused::EXIT_CODE;
    }
    // BCLI-010: a run whose task gives no command its box can start.
    if e.downcast_ref::<minimal::task::TaskCommandRefused>()
        .is_some()
    {
        return minimal::task::TaskCommandRefused::EXIT_CODE;
    }
    // BCLI-010: a run whose task's lifetime is not `until_complete`.
    if e.downcast_ref::<minimal::task::RunLifetimeRefused>()
        .is_some()
    {
        return minimal::task::RunLifetimeRefused::EXIT_CODE;
    }
    // BOX-243: a run whose task sets a variable its box keeps for its
    // proxy or git credential helper.
    if e.downcast_ref::<minimal::task::RunSetsConnectionVar>()
        .is_some()
    {
        return minimal::task::RunSetsConnectionVar::EXIT_CODE;
    }
    // `min task run` or `min box run` with a network flag among the task's
    // arguments: a usage error.
    if e.downcast_ref::<minimal::task::RunFlagMisplaced>()
        .is_some()
    {
        return minimal::task::RunFlagMisplaced::EXIT_CODE;
    }
    // BCLI-034: a network flag the box's network mode refuses is a usage
    // error (2). A project file, a task name, a loadout name or a local
    // host that is not there is a thing not found (4).
    if e.downcast_ref::<minimal::NetworkFlagRefusal>().is_some() {
        return minimal::NetworkFlagRefusal::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::task::ProjectFileNotFound>()
        .is_some()
    {
        return minimal::task::ProjectFileNotFound::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::task::TaskNotFound>().is_some() {
        return minimal::task::TaskNotFound::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::loadouts::LoadoutNotFound>()
        .is_some()
    {
        return minimal::loadouts::LoadoutNotFound::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::hosts::LocalHostNotFound>()
        .is_some()
    {
        return minimal::hosts::LocalHostNotFound::EXIT_CODE;
    }
    // BCLI-078: a task's `minimal.toml` that does not load exits 3.
    if e.downcast_ref::<minimal::task::TaskFileInvalid>().is_some() {
        return minimal::task::TaskFileInvalid::EXIT_CODE;
    }
    // BCLI-058: `min box rename` to a name BOX-010 refuses: 3 for a name
    // that breaks a naming rule (BOX-007), 2 for a name another box has.
    if let Some(refusal) = e.downcast_ref::<minimal::BoxRenameRefusal>() {
        return refusal.exit_code();
    }
    // BCLI-074: `min box restart` refused, such as for a box that runs to
    // completion (exit 2). The refusal carries its own code, never 0.
    if let Some(refusal) = e.downcast_ref::<minimald_rpc::RestartRefusal>() {
        return refusal.exit_code.max(1);
    }
    // BCLI-007: `min box resume --detach` refused, such as for a box with
    // no terminal (exit 2). The refusal carries its own code, never 0.
    if let Some(refusal) = e.downcast_ref::<minimald_rpc::ResumeRefusal>() {
        return refusal.exit_code.max(1);
    }
    // BCLI-005: `min box prune` off a terminal without `--yes`.
    if e.downcast_ref::<minimal::PruneNeedsYes>().is_some() {
        return minimal::PruneNeedsYes::EXIT_CODE;
    }
    // BOX-160: a start or a run of an entry whose attributes do not fit
    // the verb.
    if e.downcast_ref::<minimal::EntryVerbRefusal>().is_some() {
        return minimal::EntryVerbRefusal::EXIT_CODE;
    }
    // BCLI-029: a start off a terminal of an entry with a terminal.
    if e.downcast_ref::<minimal::StartNeedsTerminal>().is_some() {
        return minimal::StartNeedsTerminal::EXIT_CODE;
    }
    // BCLI-071, BCLI-072: a start that cannot pick or start its entry.
    if let Some(refusal) = e.downcast_ref::<minimal::StartEntryRefusal>() {
        return refusal.exit_code();
    }
    // BCLI-069: a start whose name a running box holds.
    if e.downcast_ref::<minimal::StartNameHeld>().is_some() {
        return minimal::StartNameHeld::EXIT_CODE;
    }
    // NET-138: an attach whose row did not come back; 2 when another box
    // holds the name, 1 otherwise.
    if let Some(refusal) = e.downcast_ref::<minimal::RowNotBack>() {
        return refusal.exit_code();
    }
    // BOX-163: a create under a name a running box holds.
    if e.downcast_ref::<minimald_rpc::HeldNameRefusal>().is_some() {
        return minimald_rpc::HeldNameRefusal::EXIT_CODE;
    }
    // NET-060: a project `minimal.toml` whose session entry the start
    // cannot pick refuses the activation with exit 2.
    if e.downcast_ref::<minimal::SessionEntryUndecided>().is_some() {
        return minimal::SessionEntryUndecided::EXIT_CODE;
    }
    // An invalid project `minimal.toml` refuses the activation with exit 3.
    if e.downcast_ref::<minimal::ProjectFileInvalid>().is_some() {
        return 3;
    }
    // So does a client `config.toml` whose `trusted_cas` is not valid.
    if e.downcast_ref::<minimal::config::TrustedCasConfigInvalid>()
        .is_some()
    {
        return 3;
    }
    // `min box spec` of a project whose `minimal.toml` does not load
    // exits 3, as the start does.
    if e.downcast_ref::<minimal::SpecFileInvalid>().is_some() {
        return minimal::SpecFileInvalid::EXIT_CODE;
    }
    // A `network` key a task box does not apply is the project file
    // refusing the command the same way, so it ends with exit 3 too.
    if e.downcast_ref::<minimal::TaskNetworkUnapplied>().is_some() {
        return minimal::TaskNetworkUnapplied::EXIT_CODE;
    }
    // A secret named for a library service, with rule flags of its own.
    if e.downcast_ref::<minimal::SecretRuleConflict>().is_some() {
        return minimal::SecretRuleConflict::EXIT_CODE;
    }
    // BCLI-019, BCLI-020: `min type` of a project whose box types do not
    // load exits 3, and `min type show` of a name that is no type exits 4.
    if e.downcast_ref::<minimal::BoxTypesInvalid>().is_some() {
        return minimal::BoxTypesInvalid::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::BoxTypeNotFound>().is_some() {
        return minimal::BoxTypeNotFound::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::BoxTypeUnsupported>().is_some() {
        return minimal::BoxTypeUnsupported::EXIT_CODE;
    }
    // BEP-007: a GitHub grant the box cannot receive in its environment.
    if e.downcast_ref::<minimal::GrantNotDelivered>().is_some() {
        return 3;
    }
    // BEP-108: a credential that no rule approves for the project (2), or
    // that a rule or the person denies (5).
    if let Some(refused) = e.downcast_ref::<minimal::credential_approval::CredentialRefusal>() {
        return refused.exit_code();
    }
    // BEP-106: a `[credential-rules]` table that is not valid.
    if e.downcast_ref::<boxes::credential_rules::CredentialRulesError>()
        .is_some()
    {
        return 3;
    }
    if e.downcast_ref::<minimal_client::box_registration::HostUnreachable>()
        .is_some()
    {
        return 7;
    }
    if e.downcast_ref::<minimal_client::box_registration::HostAddressesExhausted>()
        .is_some()
    {
        return 8;
    }
    // BCLI-002, BCLI-064: a box address that names no single box.
    if let Some(refused) = e.downcast_ref::<minimal::BoxAddressRefusal>() {
        return refused.exit_code();
    }
    // BCLI-068, BCLI-007, BCLI-009, BCLI-032: `min box attach`, `min box
    // resume` or `min session attach` refused, or its connection failed.
    if let Some(refused) = e.downcast_ref::<minimal::BoxAttachRefusal>() {
        return refused.exit_code();
    }
    // BCLI-053: `min box exec -t` without a terminal, or into a box that is
    // not running (2), or whose spec turns exec off (5).
    if let Some(refused) = e.downcast_ref::<minimal::BoxExecRefusal>() {
        return refused.exit_code();
    }
    // BCLI-055, BCLI-056, BCLI-057: `--exec <id>` on `min box stop`, `logs`
    // or `wait` with text that is not an exec id (2), or an exec id the box
    // does not have (4).
    if let Some(refused) = e.downcast_ref::<minimal::BoxExecIdRefusal>() {
        return refused.exit_code();
    }
    // BCLI-053: an exec that its own timeout ended.
    if e.downcast_ref::<minimal::BoxExecTimedOut>().is_some() {
        return minimal::BoxExecTimedOut::EXIT_CODE;
    }
    // BCLI-013, BCLI-014: a box that its own timeout ended, or a `min box
    // wait --timeout` that ran out.
    if e.downcast_ref::<minimal::BoxTimedOut>().is_some() {
        return minimal::BoxTimedOut::EXIT_CODE;
    }
    // BCLI-018: `min init` refused a request (2) or a type (3).
    if let Some(refusal) = e.downcast_ref::<minimal::InitRefusal>() {
        return refusal.code;
    }
    // BCLI-034, BCLI-062: `min box cp` of a file the box does not have, or
    // does not allow reading.
    if let Some(refused) = e.downcast_ref::<minimal::BoxFileRefusal>() {
        return refused.exit_code();
    }
    1
}

/// Whether the error's root cause is a broken pipe: the writer's reader
/// closed before all output was written. Rust ignores SIGPIPE by default, so
/// this surfaces as an `io::Error` of kind `BrokenPipe` instead of a signal.
fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
    })
}

/// How a machine-output run answers a failure.
#[derive(Debug, PartialEq, Eq)]
enum MachineModeAnswer {
    /// The reader of the document went away: exit 141 (the shell's SIGPIPE
    /// convention) with nothing on stderr, which nobody is reading either.
    Quiet,
    /// The one `min/v1/error` object, on stderr.
    Object(minimal::MachineModeFailure),
}

/// The machine-mode answer to a failed run, shared by every command that
/// takes `-o json`: in a machine mode every failure is the one error object
/// (or, for a reader that hung up, nothing). A walk's own failure is the
/// payload it already failed into. A broken pipe means the consumer hung
/// up, so the run exits quietly. A failure the command tagged as its own
/// document write ([`minimal::OutputWriteError`]) is `output_failed`, so a
/// script can tell it from a crash. A VM host that could not be reached is
/// `host_unreachable`, and one out of addresses `insufficient_resources`,
/// beside the exit codes [`failure_exit_code`] gives them. Anything else is
/// `unspecified`, the exit table's unspecified error, with the chain as its
/// message and no hint, because nothing about it is known to name a remedy.
fn machine_mode_answer(e: &anyhow::Error) -> MachineModeAnswer {
    if let Some(failure) = e.downcast_ref::<minimal::MachineModeFailure>() {
        return MachineModeAnswer::Object(failure.clone());
    }
    if is_broken_pipe(e) {
        return MachineModeAnswer::Quiet;
    }
    if e.downcast_ref::<minimal_client::box_registration::HostUnreachable>()
        .is_some()
    {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            "host_unreachable",
            format!("{e:#}"),
            "the VM host daemon is not answering; check that it is running (`minvmd status`)"
                .to_string(),
        ));
    }
    if e.downcast_ref::<minimal_client::box_registration::HostAddressesExhausted>()
        .is_some()
    {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            "insufficient_resources",
            format!("{e:#}"),
            "the VM host has no address left for another box; destroy a session you no \
             longer need and try again"
                .to_string(),
        ));
    }
    if let Some(refused) = e.downcast_ref::<minimal::AuditSelfUnsupportedUnenrolled>() {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            refused.code(),
            format!("{e:#}"),
            "on the host, run `min box audit <box>`".to_string(),
        ));
    }
    // BEP-003, Gatehouse §6.2: a refused activation with a defined error
    // answers with that error and its next step.
    if let Some((code, hint)) = e
        .downcast_ref::<boxes::core::bep::ActivationRefused>()
        .and_then(|refused| {
            refused
                .refusals
                .iter()
                .find_map(|refusal| Some((refusal.code()?, refusal.next_step()?)))
        })
    {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            code,
            format!("{e:#}"),
            hint,
        ));
    }
    // #3276: the same, for a refusal only the daemon made. The daemon's
    // reply carries the defined error and its next step.
    // A code this build does not define answers `unspecified` below.
    if let Some(refused) = e.downcast_ref::<minimal::DaemonCreateRefusal>()
        && let Some(code) = refused.code.as_deref().and_then(|code| {
            [
                boxes::core::bep::GATEHOUSE_UNENROLLED_NODE,
                boxes::core::bep::GITHUB_SIGN_IN_REQUIRED,
            ]
            .into_iter()
            .find(|known| *known == code)
        })
    {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            code,
            format!("{e:#}"),
            refused.hint.clone(),
        ));
    }
    // N137 (Karl, #4006): `min host show -o json` of a name no local host
    // has is `not_found`, the kind its exit code 4 stands for.
    if e.downcast_ref::<minimal::hosts::LocalHostNotFound>()
        .is_some()
    {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            "not_found",
            format!("{e:#}"),
            "run `min host list` to see the local hosts".to_string(),
        ));
    }
    // BCLI-020: `min type show` of a name that is no type is `not_found`.
    if e.downcast_ref::<minimal::BoxTypeNotFound>().is_some() {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            "not_found",
            format!("{e:#}"),
            minimal::BoxTypeNotFound::HINT.to_string(),
        ));
    }
    // BCLI-053: an exec that its own timeout ended is `timeout`.
    if let Some(timed_out) = e.downcast_ref::<minimal::BoxExecTimedOut>() {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            minimal::BoxExecTimedOut::CODE,
            format!("{e:#}"),
            timed_out.hint().to_string(),
        ));
    }
    // BCLI-013, BCLI-014: a box timeout is `timeout`, and a wait timeout is
    // `wait_timeout`.
    if let Some(timed_out) = e.downcast_ref::<minimal::BoxTimedOut>() {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            timed_out.code(),
            format!("{e:#}"),
            timed_out.hint().to_string(),
        ));
    }
    // BCLI-033: a box address refusal answers with the error kind its exit
    // code stands for: `not_found` (4), `host_unreachable` (7) or `ambiguous` (2).
    if let Some(refused) = e.downcast_ref::<minimal::BoxAddressRefusal>() {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            refused.code(),
            format!("{e:#}"),
            refused.hint().to_string(),
        ));
    }
    // N4 (Karl, #4006): `min box show --network -o yaml` names the formats
    // `--network` takes. The schema has no code for a usage error, so the
    // code stays `unspecified`.
    if let Some(refused) = e.downcast_ref::<minimal::NetworkFlagRefusal>()
        && refused.message == minimal::BOX_SHOW_NETWORK_YAML
    {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            "unspecified",
            format!("{e:#}"),
            minimal::BOX_SHOW_NETWORK_YAML_HINT.to_string(),
        ));
    }
    if e.downcast_ref::<minimal::OutputWriteError>().is_some() {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            "output_failed",
            format!("{e:#}"),
            "stdout could not be written; check the destination (a full disk, a closed \
             descriptor)"
                .to_string(),
        ));
    }
    MachineModeAnswer::Object(minimal::MachineModeFailure::new(
        "unspecified",
        format!("{e:#}"),
        String::new(),
    ))
}

/// A cheaply clonable writer over the dash log file: every clone writes
/// through the same opened file (append mode) instead of re-opening it.
struct DashLog(std::sync::Arc<std::fs::File>);

impl std::io::Write for DashLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        (&*self.0).flush()
    }
}

/// Whether the command's stdout is a data contract that tracing must not
/// pollute, so its logs go to stderr instead. The `completions` handlers emit a
/// shell shim on stdout, `box exec` carries the command's output or its exec
/// id, and `task run` / `box run` stream the task's stdout —
/// a log line in any of them would be read as content. A bare `min` (no subcommand) is
/// one too: its non-TTY twin promises an empty stdout to pipelines, and its
/// interactive activate path prints only the session id there.
fn stdout_is_data_contract(command: &Option<minimal::Command>) -> bool {
    matches!(
        command,
        None | Some(
            minimal::Command::CompleteSessionStr(_)
                | minimal::Command::Completions(_)
                | minimal::Command::Task(minimal::TaskArgs {
                    command: minimal::TaskCommand::Run(_),
                })
                | minimal::Command::Box(minimal::BoxArgs {
                    command: minimal::BoxCommand::Exec(_) | minimal::BoxCommand::Run(_),
                })
        )
    )
}

/// The console log layer. `plain` (no `RUST_LOG` in effect) renders through
/// [`PlainFormat`]: `warning:`/`error:` lines matching the rest of the CLI;
/// otherwise the full tracing format is kept for debugging.
fn console_layer<S, W>(writer: W, ansi: bool, plain: bool) -> Box<dyn Layer<S> + Send + Sync>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let layer = fmt::layer().with_writer(writer).with_ansi(ansi);
    if plain {
        layer.event_format(PlainFormat).boxed()
    } else {
        layer.boxed()
    }
}

/// The plain console format: `warning: <message>` for WARN, `error: <message>`
/// for ERROR, and the bare message for INFO and below. A message that already
/// starts with `help:` is written as a help line with no level prefix. Span
/// context is omitted on purpose: these lines are for a person, not debugging.
struct PlainFormat;

impl<S, N> FormatEvent<S, N> for PlainFormat
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut message = MessageVisitor::default();
        event.record(&mut message);

        match *event.metadata().level() {
            tracing::Level::WARN => {
                if !message.0.as_deref().is_some_and(|m| m.starts_with("help:")) {
                    write!(writer, "warning: ")?;
                }
            }
            tracing::Level::ERROR => write!(writer, "error: ")?,
            _ => {}
        }

        ctx.format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}

/// Captures the event's `message` field, so the formatter can decide whether
/// to prefix a level.
#[derive(Default)]
struct MessageVisitor(Option<String>);

impl tracing::field::Visit for MessageVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0 = Some(value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = Some(format!("{value:?}"));
        }
    }
}

/// Whether a run is under the machine output mode: the command's `-o`, the
/// flag the architecture's machine-output contract hangs on — `json` for
/// `min box show -o json` and `jsonl` for `min box audit -o jsonl`.
/// `false` for every text run, and for a command that has not taken a
/// machine `-o` yet, which is the same thing to the error path: its failure
/// is a plain-text line. The error path keys on this, so a command joins
/// the machine mode by growing an `output` flag, and nothing else about its
/// error path changes.
fn machine_output_mode(cli: &minimal::Cli) -> bool {
    match &cli.command {
        // Architecture line 379: a `-o jsonl` failure is one `min/v1/error`
        // object too.
        Some(minimal::Command::Box(minimal::BoxArgs {
            command: minimal::BoxCommand::Audit(args),
        })) => args.output == Some(minimal::BoxAuditOutputFormat::Jsonl),
        // Architecture line 383: a `min box list -o json` failure is one
        // `min/v1/error` object (BCLI-001).
        Some(minimal::Command::Box(minimal::BoxArgs {
            command: minimal::BoxCommand::List(args),
        })) => args.output() == Some(minimal::BoxListOutputFormat::Json),
        // BCLI-016: a `min box events -o jsonl` failure is one
        // `min/v1/error` object too.
        Some(minimal::Command::Box(minimal::BoxArgs {
            command: minimal::BoxCommand::Events(args),
        })) => args.output == Some(minimal::BoxEventsOutputFormat::Jsonl),
        // BCLI-033: a `min box show -o json|yaml` failure is one
        // `min/v1/error` object.
        Some(minimal::Command::Box(minimal::BoxArgs {
            command: minimal::BoxCommand::Show(args),
        })) => args.output.is_some(),
        // BCLI-013, BCLI-033: a `min box wait -o json` failure, a
        // `wait_timeout` among them, is one `min/v1/error` object.
        Some(minimal::Command::Box(minimal::BoxArgs {
            command: minimal::BoxCommand::Wait(args),
        })) => args.output.is_some(),
        // gominimal/minimal#3937: a `min host show -o json` failure is one
        // `min/v1/error` object.
        Some(minimal::Command::Host(minimal::HostArgs {
            command: minimal::HostCommand::Show(args),
        })) => args.output.is_some(),
        // gominimal/minimal#4006: a `min host list -o json` failure is one
        // `min/v1/error` object.
        Some(minimal::Command::Host(minimal::HostArgs {
            command: minimal::HostCommand::List(args),
        })) => args.output.is_some(),
        // `min ls --json` and `min ls -o json` write `min box list --all -o
        // json`'s array, so a failure is its error object too.
        Some(minimal::Command::Ls(args)) => {
            args.json || args.output == Some(minimal::BoxListOutputFormat::Json)
        }
        // BCLI-019, BCLI-020: `min type list|show -o json|yaml|toml`.
        Some(minimal::Command::Type(minimal::TypeArgs {
            command: minimal::TypeCommand::List(minimal::TypeListArgs { output }),
        })) => output.is_some(),
        Some(minimal::Command::Type(minimal::TypeArgs {
            command: minimal::TypeCommand::Show(args),
        })) => args.output.is_some(),
        _ => false,
    }
}

/// The machine-mode error object, encoded as one line by the shared output
/// writer: the `min/v1/error` stamp, the `code` a script branches on, the
/// message, and the hint — nothing else on the line, and no line beside it.
#[cfg(test)]
fn machine_mode_error_line(failure: &minimal::MachineModeFailure) -> anyhow::Result<String> {
    Ok(minimal::output::error_line(failure)?)
}

/// The machine-mode error emitter: writes the one `min/v1/error` object on
/// stderr, the only thing the mode puts there on any failure, so a client
/// parses a failure the same way it parses the document. A command that
/// takes `-o json` fails its walk into [`minimal::MachineModeFailure`] —
/// carried through the `anyhow` chain, the way [`minimal::task::TaskExit`]
/// is — and needs nothing else. `min ls --json` and its kin are untouched:
/// their failure stays the plain-text line it always was.
#[expect(
    clippy::let_underscore_must_use,
    reason = "a closed stderr has no reader left to tell; the exit status is \
              the failure's answer either way"
)]
fn emit_machine_mode_error(stderr: &mut dyn std::io::Write, failure: &minimal::MachineModeFailure) {
    // One object, one line. The exit code is non-zero either way.
    let _ = minimal::output::write_error(stderr, failure);
}

#[cfg(test)]
mod tests {
    use super::*;
    use minimal::Command;

    /// BCLI-019, BCLI-020: `min type` exits 3 when the project's box types
    /// do not load, and 4 for a name that is no type. Its `-o` forms are a
    /// machine mode, and the unknown name is `not_found` there.
    #[test]
    fn type_refusals_exit_3_and_4() {
        let parse = toml::from_str::<toml::Table>("[").unwrap_err();
        let invalid = anyhow::Error::new(minimal::BoxTypesInvalid {
            doing: "list the box types",
            cause: minimal::BoxTypesCause::Parse {
                path: "minimal.toml".into(),
                error: parse,
            },
        });
        assert_eq!(failure_exit_code(&invalid), 3);
        let not_found = anyhow::Error::new(minimal::BoxTypeNotFound {
            name: "nope".to_owned(),
        });
        assert_eq!(failure_exit_code(&not_found), 4);
        let MachineModeAnswer::Object(failure) = machine_mode_answer(&not_found) else {
            panic!("a not-found refusal is an error object");
        };
        assert_eq!(failure.code(), "not_found");

        for (output, machine) in [(Some(minimal::TypeOutputFormat::Yaml), true), (None, false)] {
            let list = minimal::Cli {
                global_args: minimal::GlobalArgs::default(),
                command: Some(Command::Type(minimal::TypeArgs {
                    command: minimal::TypeCommand::List(minimal::TypeListArgs { output }),
                })),
            };
            assert_eq!(machine_output_mode(&list), machine);
            let show = minimal::Cli {
                global_args: minimal::GlobalArgs::default(),
                command: Some(Command::Type(minimal::TypeArgs {
                    command: minimal::TypeCommand::Show(minimal::TypeShowArgs {
                        name: "session".to_owned(),
                        output,
                    }),
                })),
            };
            assert_eq!(machine_output_mode(&show), machine);
        }
    }

    /// A bare `min` (no subcommand) keeps stdout clean: the non-TTY twin
    /// promises pipelines an empty stdout, so its tracing must go to stderr.
    #[test]
    fn bare_min_is_a_stdout_contract() {
        assert!(stdout_is_data_contract(&None));
    }

    /// `min task run` streams the task's stdout, so tracing must route to
    /// stderr there like the other stdout contracts.
    #[test]
    fn task_run_is_a_stdout_contract() {
        let cmd = Some(Command::Task(minimal::TaskArgs {
            command: minimal::TaskCommand::Run(minimal::TaskRunArgs {
                task: "build".to_string(),
                name: None,
                network: None,
                egress: minimal::EgressArgs::default(),
                other: minimal::BoxOverrideArgs::default(),
                detach: false,
                args: vec![],
            }),
        }));
        assert!(stdout_is_data_contract(&cmd));
    }

    /// A `MakeWriter` that appends to a shared buffer, so tests can assert on
    /// the exact rendered log line.
    struct BufferWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Without `RUST_LOG`, a warning renders as `warning: <message>` — no
    /// timestamp and no target.
    #[test]
    fn console_layer_renders_plain_warning() {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = {
            let buf = buf.clone();
            move || BufferWriter(buf.clone())
        };
        let layer = console_layer(writer, false, true);
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(key = "value", "lifecycle_hooks is unknown");
        });
        let out = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert_eq!(out, "warning: lifecycle_hooks is unknown key=\"value\"\n");
    }

    /// A WARN event whose message already starts with `help:` renders as a
    /// bare help line, with no level prefix.
    #[test]
    fn console_layer_renders_help_line_without_level() {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = {
            let buf = buf.clone();
            move || BufferWriter(buf.clone())
        };
        let layer = console_layer(writer, false, true);
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!("help: do you need to update to a newer version of minimal?");
        });
        let out = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert_eq!(
            out,
            "help: do you need to update to a newer version of minimal?\n"
        );
    }

    /// An ERROR event renders as `error: <message>`.
    #[test]
    fn console_layer_renders_plain_error() {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = {
            let buf = buf.clone();
            move || BufferWriter(buf.clone())
        };
        let layer = console_layer(writer, false, true);
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(key = "value", "something failed");
        });
        let out = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert_eq!(out, "error: something failed key=\"value\"\n");
    }

    /// With `RUST_LOG` set, the full tracing format (timestamp and target) is
    /// kept for debugging.
    #[test]
    fn console_layer_keeps_full_format_with_rust_log() {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = {
            let buf = buf.clone();
            move || BufferWriter(buf.clone())
        };
        let layer = console_layer(writer, false, false);
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(key = "value", "lifecycle_hooks is unknown");
        });
        let out = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(out.contains("min::tests:"), "target missing: {out:?}");
        assert!(out.contains(" WARN "), "level missing: {out:?}");
        assert!(
            out.contains("lifecycle_hooks is unknown"),
            "message missing: {out:?}"
        );
        assert!(
            out.as_bytes().first().is_some_and(u8::is_ascii_digit),
            "timestamp missing: {out:?}"
        );
    }

    /// The error path's key: a `-o json` run is a machine-output run, a text
    /// run is not, and a command that has not taken `-o json` yet is not
    /// either — the same three-way split the subscriber gate makes, read
    /// before the CLI is consumed so the failed run can still be asked what
    /// mode it was in.
    /// A walk's payload, a hung-up reader, a tagged document write and any
    /// other failure each get their own machine-mode answer.
    #[test]
    fn machine_mode_answers_write_failures() {
        let walk = minimal::MachineModeFailure::new(
            "not_found",
            "no session".to_string(),
            "hint".to_string(),
        );
        assert_eq!(
            machine_mode_answer(&anyhow::Error::new(walk.clone())),
            MachineModeAnswer::Object(walk)
        );

        let hung_up = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            .context(minimal::OutputWriteError);
        assert_eq!(machine_mode_answer(&hung_up), MachineModeAnswer::Quiet);

        let full = anyhow::Error::new(std::io::Error::other("no space left on device"))
            .context(minimal::OutputWriteError);
        match machine_mode_answer(&full) {
            MachineModeAnswer::Object(failure) => {
                assert_eq!(failure.code(), "output_failed");
                assert!(
                    failure.message().contains("no space left on device"),
                    "the message carries the io chain: {}",
                    failure.message()
                );
            }
            other => panic!("a failed document write answers output_failed, got {other:?}"),
        }

        // An io error the run met elsewhere (a config read, a socket) is
        // not the document's write: it must not claim stdout failed.
        let elsewhere = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound))
            .context("reading the config");
        for unrelated in [elsewhere, anyhow::anyhow!("something else")] {
            match machine_mode_answer(&unrelated) {
                MachineModeAnswer::Object(failure) => {
                    assert_eq!(failure.code(), "unspecified", "for {unrelated:#}");
                    assert!(failure.hint().is_empty(), "no remedy is known");
                }
                other => panic!("an unmapped failure is still an object, got {other:?}"),
            }
        }
    }

    // BEP-003, Gatehouse §6.2: a refused grant box reads as its defined
    // error under `-o json`, with the refusal's next step as the hint.
    // #3276: a create refusal only the daemon made exits with the code the
    // daemon gave it, and `-o json` answers with its defined error.
    #[test]
    fn daemon_only_broker_refusal_exits_5_with_its_code() {
        let refused = |code: Option<&str>| {
            anyhow::Error::new(minimal::DaemonCreateRefusal {
                message: "Cannot create the box.".to_string(),
                code: code.map(str::to_string),
                exit_code: 5,
                hint: "remove aws from the secrets".to_string(),
            })
        };
        let err = refused(Some("gatehouse_unenrolled_node"));
        assert_eq!(failure_exit_code(&err), 5);
        match machine_mode_answer(&err) {
            MachineModeAnswer::Object(failure) => {
                assert_eq!(failure.code(), "gatehouse_unenrolled_node");
                assert_eq!(failure.hint(), "remove aws from the secrets");
                assert_eq!(failure.message(), "Cannot create the box.");
            }
            other => panic!("a refusal is an object, got {other:?}"),
        }
        // A code this build does not define keeps the exit code.
        let err = refused(Some("a_code_from_a_newer_daemon"));
        assert_eq!(failure_exit_code(&err), 5);
        match machine_mode_answer(&err) {
            MachineModeAnswer::Object(failure) => assert_eq!(failure.code(), "unspecified"),
            other => panic!("a refusal is an object, got {other:?}"),
        }
    }

    #[test]
    fn machine_mode_names_the_grant_refusal_code() {
        use boxes::core::bep::{ActivationRefused, BepRefusal, ProxyAbsence};
        let answer = |refusal: BepRefusal| match machine_mode_answer(&anyhow::Error::new(
            ActivationRefused {
                refusals: vec![refusal],
            },
        )) {
            MachineModeAnswer::Object(failure) => failure,
            other => panic!("a refusal is an object, got {other:?}"),
        };
        let grants = vec!["GH_TOKEN".to_owned()];

        let failure = answer(BepRefusal::SignInRequired {
            grants: grants.clone(),
        });
        assert_eq!(failure.code(), "github_sign_in_required");
        assert_eq!(
            failure.hint(),
            "run `min auth login`, then create the box again"
        );
        assert!(failure.message().contains("Run `min auth login`"));

        let failure = answer(BepRefusal::UnenrolledNode {
            grants,
            stored: false,
            cause: ProxyAbsence::NotInstalled { path: None },
            table: Some("[defaults.session.secrets]".into()),
        });
        assert_eq!(failure.code(), "gatehouse_unenrolled_node");
        assert_eq!(
            failure.hint(),
            "to create the box without the grant, remove GH_TOKEN from \
             [defaults.session.secrets] in minimal.toml"
        );

        // A refusal with no defined error stays `unspecified`.
        let failure = answer(BepRefusal::SteeringOffWithProxyEnv {
            table: Some("[defaults.session.network.bep]".into()),
        });
        assert_eq!(failure.code(), "unspecified");
        assert!(failure.hint().is_empty());
    }

    /// An `unspecified` object still carries the `hint` key, empty, so
    /// every error object has `code`, `message` and `hint` (BCLI-033).
    #[test]
    fn machine_mode_error_line_keeps_an_empty_hint() {
        let line = machine_mode_error_line(&minimal::MachineModeFailure::new(
            "unspecified",
            "boom".to_string(),
            String::new(),
        ))
        .unwrap();
        assert!(line.contains(r#""hint":"""#), "got {line}");
        assert!(line.contains(r#""code":"unspecified""#), "got {line}");
    }

    /// BCLI-033: a failure under a machine output mode is one `min/v1/error`
    /// object on stderr with `code`, `message` and `hint`, and no
    /// plain-text line. The text mode keeps its `error:` line. Both end
    /// with the same exit code.
    #[test]
    fn machine_mode_error_object_on_stderr() {
        let failures = [
            anyhow::Error::new(minimal::MachineModeFailure::new(
                "not_found",
                "no box matches 'gone'".to_string(),
                "`min box list` lists the boxes there are".to_string(),
            )),
            anyhow::anyhow!("the daemon went away"),
        ];
        for e in &failures {
            let mut stderr = Vec::new();
            let code = answer_failure(e, true, false, None, &mut stderr);
            assert_eq!(code, ExitCode::from(1));
            let text = String::from_utf8(stderr).unwrap();
            assert_eq!(text.lines().count(), 1, "one object, one line: {text}");
            assert!(!text.contains("error:"), "no text line beside it: {text}");
            let object: serde_json_lenient::Value = serde_json_lenient::from_str(&text).unwrap();
            assert_eq!(object["schema"], "min/v1/error", "{text}");
            for key in ["code", "message", "hint"] {
                assert!(object[key].is_string(), "{key} is present: {text}");
            }

            let mut stderr = Vec::new();
            let code = answer_failure(e, false, false, None, &mut stderr);
            assert_eq!(code, ExitCode::from(1));
            let text = String::from_utf8(stderr).unwrap();
            assert!(
                text.starts_with("error: "),
                "text mode keeps its line: {text}"
            );
        }
        let object: serde_json_lenient::Value = {
            let mut stderr = Vec::new();
            let code = answer_failure(&failures[0], true, false, None, &mut stderr);
            assert_eq!(code, ExitCode::from(1));
            serde_json_lenient::from_slice(&stderr).unwrap()
        };
        assert_eq!(object["code"], "not_found");
        assert_eq!(object["message"], "no box matches 'gone'");
        assert_eq!(object["hint"], "`min box list` lists the boxes there are");
    }

    /// BCLI-042, BCLI-046: an old spelling's hint on a failed run is the
    /// error object's `hint` field in a machine output mode, with no
    /// separate line. The text mode prints it after its `error:` line.
    #[test]
    fn alias_hint_is_the_error_objects_hint() {
        let hint = "local-minimald is now called local.";
        let e = anyhow::anyhow!("the daemon went away");
        let mut stderr = Vec::new();
        let code = answer_failure(&e, true, false, Some(hint), &mut stderr);
        assert_eq!(code, ExitCode::from(1));
        let text = String::from_utf8(stderr).unwrap();
        assert_eq!(text.lines().count(), 1, "one object, one line: {text}");
        let object: serde_json_lenient::Value = serde_json_lenient::from_str(&text).unwrap();
        assert_eq!(object["hint"], hint);

        let mut stderr = Vec::new();
        let code = answer_failure(&e, false, false, Some(hint), &mut stderr);
        assert_eq!(code, ExitCode::from(1));
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("error: the daemon went away\n{hint}\n")
        );
    }

    #[test]
    fn machine_output_mode_keys_on_the_output_flag() {
        let cli = minimal::Cli {
            global_args: minimal::GlobalArgs::default(),
            command: None,
        };
        assert!(!machine_output_mode(&cli));

        // `min ls --json` and `min ls -o json` are machine modes; the table,
        // `-o wide` included, is not.
        for (argv, machine) in [
            (&["min", "ls", "--json"][..], true),
            (&["min", "ls", "-o", "json"][..], true),
            (&["min", "ls", "-o", "wide"][..], false),
            (&["min", "ls"][..], false),
        ] {
            let cli = <minimal::Cli as clap::Parser>::try_parse_from(argv).expect("parses");
            assert_eq!(machine_output_mode(&cli), machine, "{argv:?}");
        }

        // `min box audit -o jsonl` is a machine mode, its text form is not.
        for (output, machine) in [
            (Some(minimal::BoxAuditOutputFormat::Jsonl), true),
            (None, false),
        ] {
            let cli = minimal::Cli {
                global_args: minimal::GlobalArgs::default(),
                command: Some(Command::Box(minimal::BoxArgs {
                    command: minimal::BoxCommand::Audit(minimal::BoxAuditArgs {
                        target: Some("self".to_string()),
                        parent: None,
                        output,
                        follow: false,
                    }),
                })),
            };
            assert_eq!(machine_output_mode(&cli), machine);
        }

        // `min box list -o json` and `--json` are a machine mode, its table
        // form is not.
        for (json, output, machine) in [
            (false, Some(minimal::BoxListOutputFormat::Json), true),
            (true, None, true),
            (false, None, false),
        ] {
            let cli = minimal::Cli {
                global_args: minimal::GlobalArgs::default(),
                command: Some(Command::Box(minimal::BoxArgs {
                    command: minimal::BoxCommand::List(minimal::BoxListArgs {
                        all: false,
                        box_type: None,
                        parent: None,
                        json,
                        output,
                    }),
                })),
            };
            assert_eq!(machine_output_mode(&cli), machine);
        }

        // `min box events -o jsonl` is a machine mode, its text form is not.
        for (output, machine) in [
            (Some(minimal::BoxEventsOutputFormat::Jsonl), true),
            (None, false),
        ] {
            let cli = minimal::Cli {
                global_args: minimal::GlobalArgs::default(),
                command: Some(Command::Box(minimal::BoxArgs {
                    command: minimal::BoxCommand::Events(minimal::BoxEventsArgs {
                        target: Some("web".to_string()),
                        parent: None,
                        output,
                        follow: false,
                    }),
                })),
            };
            assert_eq!(machine_output_mode(&cli), machine);
        }

        // Its defined refusal answers with its own code.
        match machine_mode_answer(&anyhow::Error::new(minimal::AuditSelfUnsupportedUnenrolled)) {
            MachineModeAnswer::Object(failure) => {
                assert_eq!(failure.code(), "audit_self_unsupported_unenrolled");
            }
            other => panic!("the refusal answers with its code, got {other:?}"),
        }
    }

    /// The one object a machine-output failure answers with: a
    /// `min/v1/error` stamp, the `code` a script branches on, the message,
    /// and the hint — one line, nothing else, so a client parses a failure
    /// the same way it parses the document. Pinned here, beside the emitter
    /// that writes it.
    #[test]
    fn machine_mode_error_object_is_one_stamped_line() {
        let failure = minimal::MachineModeFailure::new(
            "not_found",
            "No session found matching 'gone'".to_string(),
            "no session by that name or id exists; `min ls` lists the \
             sessions there are"
                .to_string(),
        );
        let line = machine_mode_error_line(&failure).unwrap();
        let document: serde_json_lenient::Value =
            serde_json_lenient::from_str(line.trim_end()).unwrap();
        assert_eq!(
            document["schema"].as_str(),
            Some("min/v1/error"),
            "the failure object carries its own schema stamp: {line}"
        );
        assert_eq!(
            document["code"].as_str(),
            Some("not_found"),
            "the failure's kind is a name, not a message to parse: {line}"
        );
        assert_eq!(
            document["message"].as_str(),
            Some("No session found matching 'gone'"),
            "the message beside it, the kind of thing that was missing: {line}"
        );
        assert_eq!(
            document["hint"].as_str(),
            Some("no session by that name or id exists; `min ls` lists the sessions there are"),
            "the hint names the remedy, and the kind of thing that was missing: {line}"
        );
        assert_eq!(
            line.lines().count(),
            1,
            "one object, one line, nothing else: {line}"
        );
    }

    /// BCLI-033: under `min box show -o json`, a box that is not found is
    /// one `min/v1/error` object on stderr. The text form is not a machine
    /// mode.
    #[test]
    fn box_show_output_json_writes_box_with_execs_refusal_as_error_object() {
        for (output, machine) in [
            (Some(minimal::BoxShowOutputFormat::Json), true),
            (Some(minimal::BoxShowOutputFormat::Yaml), true),
            (None, false),
        ] {
            let cli = minimal::Cli {
                global_args: minimal::GlobalArgs::default(),
                command: Some(Command::Box(minimal::BoxArgs {
                    command: minimal::BoxCommand::Show(minimal::BoxShowArgs {
                        target: "web".to_owned(),
                        network: false,
                        output,
                    }),
                })),
            };
            assert_eq!(machine_output_mode(&cli), machine);
        }
        let refusal = anyhow::Error::from(minimal::BoxAddressRefusal::NotFound {
            address: "web".to_owned(),
        });
        let MachineModeAnswer::Object(failure) = machine_mode_answer(&refusal) else {
            panic!("a not-found box is an error object");
        };
        let line = machine_mode_error_line(&failure).unwrap();
        let object: serde_json_lenient::Value = serde_json_lenient::from_str(&line).unwrap();
        assert_eq!(object["schema"], "min/v1/error", "{line}");
        assert_eq!(object["code"], "not_found", "{line}");
        assert!(
            object["message"].as_str().unwrap().contains("web"),
            "{line}"
        );
        assert_eq!(failure_exit_code(&refusal), 4);
    }

    #[test]
    fn box_address_refusals_exit_with_their_codes() {
        let address = |s: &str| s.to_owned();
        for (refusal, code) in [
            (
                minimal::BoxAddressRefusal::NotFound {
                    address: address("web"),
                },
                4,
            ),
            (
                minimal::BoxAddressRefusal::Unreachable {
                    address: address("web"),
                    hosts: vec![address("beta.local-minvmd0")],
                },
                7,
            ),
            (
                minimal::BoxAddressRefusal::Ambiguous {
                    name: address("web"),
                    candidates: Vec::new(),
                },
                2,
            ),
        ] {
            let err = anyhow::Error::from(refusal).context("showing the box");
            assert_eq!(failure_exit_code(&err), code, "{err:#}");
        }
    }

    #[test]
    fn box_address_refusals_answer_with_their_error_kinds() {
        let address = |s: &str| s.to_owned();
        for (refusal, kind, exit) in [
            (
                minimal::BoxAddressRefusal::NotFound {
                    address: address("web"),
                },
                "not_found",
                4,
            ),
            (
                minimal::BoxAddressRefusal::OnStoppedVm {
                    name: address("beta"),
                    vm: address("alpha"),
                },
                "not_found",
                4,
            ),
            (
                minimal::BoxAddressRefusal::Unreachable {
                    address: address("web"),
                    hosts: vec![address("beta.local-minvmd0")],
                },
                "host_unreachable",
                7,
            ),
            (
                minimal::BoxAddressRefusal::Ambiguous {
                    name: address("web"),
                    candidates: Vec::new(),
                },
                "ambiguous",
                2,
            ),
            (
                minimal::BoxAddressRefusal::AmbiguousIdStart {
                    start: address("01"),
                    candidates: Vec::new(),
                },
                "ambiguous",
                2,
            ),
        ] {
            let text = refusal.to_string();
            let hint = refusal.hint().into_owned();
            let err = anyhow::Error::from(refusal).context("showing the box");
            let MachineModeAnswer::Object(failure) = machine_mode_answer(&err) else {
                panic!("a box address refusal is an error object: {err:#}");
            };
            let line = machine_mode_error_line(&failure).unwrap();
            let object: serde_json_lenient::Value = serde_json_lenient::from_str(&line).unwrap();
            assert_eq!(object["schema"], "min/v1/error", "{line}");
            assert_eq!(object["code"], kind, "{line}");
            assert!(
                object["message"].as_str().unwrap().contains(&text),
                "{line}"
            );
            assert_eq!(object["hint"], hint, "{line}");
            assert_eq!(failure_exit_code(&err), exit, "{err:#}");
        }
    }

    /// BCLI-071, BCLI-072: a start that does not find its entry exits 4,
    /// not found. Every other start refusal exits 2.
    #[test]
    fn start_entry_refusals_exit_with_their_codes() {
        use minimal::{StartEntryRefusal, StartVerb};
        let entry = || "build".to_owned();
        for (refusal, code) in [
            (
                StartEntryRefusal::Unknown {
                    verb: StartVerb::Box,
                    entry: entry(),
                    entries: Vec::new(),
                },
                4,
            ),
            (
                StartEntryRefusal::NotSession {
                    entry: entry(),
                    box_type: Some("task".to_owned()),
                    hint: None,
                },
                4,
            ),
            (
                StartEntryRefusal::Several {
                    verb: StartVerb::Session,
                    entries: Vec::new(),
                },
                2,
            ),
            (StartEntryRefusal::DefaultBlocked { box_type: None }, 2),
        ] {
            let err = anyhow::Error::new(refusal);
            assert_eq!(failure_exit_code(&err), code, "{err:#}");
        }
    }

    /// A run with one of its network flags among the task's arguments is a
    /// usage error: it ends with 2.
    #[test]
    fn misplaced_run_flag_exits_2() {
        let err = anyhow::Error::new(minimal::task::RunFlagMisplaced::new(
            "build",
            "--deny-all-egress",
        ));
        assert_eq!(failure_exit_code(&err), 2, "{err:#}");
    }

    /// An attach whose row did not come back ends with 2 when another box
    /// holds its name, and with 1 otherwise (NET-138).
    #[test]
    fn row_not_back_exit_codes() {
        let held = anyhow::Error::new(minimal::RowNotBack::NameHeld {
            name: "web".to_string(),
            held: "Web".to_string(),
        });
        assert_eq!(failure_exit_code(&held), 2, "{held:#}");
        let not_back = anyhow::Error::new(minimal::RowNotBack::NotBack {
            name: "web".to_string(),
        });
        assert_eq!(failure_exit_code(&not_back), 1, "{not_back:#}");
    }

    /// BCLI-053: an exec that its own timeout ended ends the run with 124
    /// in both output modes, and a machine-mode run answers it with the
    /// `timeout` object. The exec refusals end with 2 and 5.
    #[test]
    fn exec_timeout_returns_124_from_exec_and_wait_exec_in_machine_mode() {
        for timed_out in [
            minimal::BoxExecTimedOut::exec("web", 30),
            minimal::BoxExecTimedOut::waited("web", "0190a3c4-0000-7000-8000-000000000000"),
        ] {
            let e = anyhow::Error::new(timed_out.clone());
            assert_eq!(failure_exit_code(&e), 124);
            match machine_mode_answer(&e) {
                MachineModeAnswer::Object(failure) => {
                    assert_eq!(failure.code(), "timeout");
                    assert_eq!(failure.message(), timed_out.to_string());
                    assert_eq!(failure.hint(), timed_out.hint());
                }
                MachineModeAnswer::Quiet => panic!("a timeout is an error object"),
            }
            let mut stderr = Vec::new();
            assert_eq!(
                answer_failure(&e, true, false, None, &mut stderr),
                ExitCode::from(124)
            );
            let line = String::from_utf8(stderr).unwrap();
            assert!(line.contains(r#""code":"timeout""#), "{line}");
        }
        let target = "web".to_string();
        for (refusal, code) in [
            (
                minimal::BoxExecRefusal::NoTerminal {
                    target: target.clone(),
                },
                2,
            ),
            (
                minimal::BoxExecRefusal::NotRunning {
                    target: target.clone(),
                    state: "stopped".to_string(),
                    resumable: true,
                    finished: None,
                },
                2,
            ),
            (
                minimal::BoxExecRefusal::ExecDisabled {
                    target: target.clone(),
                },
                5,
            ),
            (
                minimal::BoxExecRefusal::SpecUnreadable {
                    target: target.clone(),
                },
                5,
            ),
            (
                minimal::BoxExecRefusal::StoppedBeforeStart {
                    target: target.clone(),
                    resumable: false,
                },
                2,
            ),
            (
                minimal::BoxExecRefusal::RemovedBeforeStart {
                    target: target.clone(),
                },
                4,
            ),
            (
                minimal::BoxExecRefusal::NetworkRulesNotApplied {
                    target,
                    cause: "Permission denied (os error 13)".to_string(),
                },
                5,
            ),
        ] {
            assert_eq!(failure_exit_code(&anyhow::Error::new(refusal)), code);
        }
    }

    /// BCLI-013, BCLI-014: a box that its own timeout ended, and a `min box
    /// wait --timeout` that ran out, end the run with 124 in both output
    /// modes. A machine-mode run answers the first with the `timeout`
    /// object and the second with the `wait_timeout` object.
    #[test]
    fn run_verbs_and_wait_timeout_return_124_with_code_timeout() {
        for (timed_out, code) in [
            (minimal::BoxTimedOut::ended("web"), "timeout"),
            (
                minimal::BoxTimedOut::waited(
                    Some("web"),
                    "0190a3c4-0000-7000-8000-000000000000",
                    "30s",
                ),
                "wait_timeout",
            ),
        ] {
            let e = anyhow::Error::new(timed_out.clone());
            assert_eq!(failure_exit_code(&e), 124);
            match machine_mode_answer(&e) {
                MachineModeAnswer::Object(failure) => {
                    assert_eq!(failure.code(), code);
                    assert_eq!(failure.message(), timed_out.to_string());
                    assert_eq!(failure.hint(), timed_out.hint());
                }
                MachineModeAnswer::Quiet => panic!("a timeout is an error object"),
            }
            let mut stderr = Vec::new();
            assert_eq!(
                answer_failure(&e, true, false, None, &mut stderr),
                ExitCode::from(124)
            );
            let line = String::from_utf8(stderr).unwrap();
            assert!(line.contains(&format!(r#""code":"{code}""#)), "{line}");
            let mut stderr = Vec::new();
            assert_eq!(
                answer_failure(&e, false, false, None, &mut stderr),
                ExitCode::from(124)
            );
            let text = String::from_utf8(stderr).unwrap();
            // A wait that ran out prints the person's text, which names the
            // box by its name (#4006). A box its timeout ended keeps its line.
            let want = match timed_out.problem() {
                Some(problem) => problem.render(minimal::human_output::Style::plain()),
                None => format!("error: {timed_out}\n"),
            };
            assert_eq!(text, want);
        }

        // `min task run` and `min box run`: a box that its timeout ended
        // exits 124 and answers `timeout`. The run printed its own timeout
        // line, so human mode adds nothing.
        let e = minimal::task::run_outcome(Some(124), true, "web").unwrap_err();
        assert_eq!(failure_exit_code(&e), 124);
        match machine_mode_answer(&e) {
            MachineModeAnswer::Object(failure) => assert_eq!(failure.code(), "timeout"),
            MachineModeAnswer::Quiet => panic!("a timeout is an error object"),
        }
        let mut stderr = Vec::new();
        assert_eq!(
            answer_failure(&e, true, false, None, &mut stderr),
            ExitCode::from(124)
        );
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains(r#""code":"timeout""#)
        );
        let mut stderr = Vec::new();
        assert_eq!(
            answer_failure(&e, false, false, None, &mut stderr),
            ExitCode::from(124)
        );
        assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
        // An entrypoint that exits 124 by itself relays its code, with no
        // error object.
        let e = minimal::task::run_outcome(Some(124), false, "web").unwrap_err();
        assert_eq!(
            e.downcast_ref::<minimal::task::TaskExit>(),
            Some(&minimal::task::TaskExit(124))
        );
        let mut stderr = Vec::new();
        assert_eq!(
            answer_failure(&e, true, false, None, &mut stderr),
            ExitCode::from(124)
        );
        assert!(stderr.is_empty());
    }

    /// BCLI-018: `min init` ends with 2 when it gets more than one type
    /// flag, and with 3 for a type this release refuses.
    #[test]
    fn init_refusals_exit_with_their_codes() {
        for (refusal, code) in [
            (
                minimal::InitRefusal {
                    code: 2,
                    message: minimal::INIT_ONE_TYPE_FLAG.to_owned(),
                },
                2,
            ),
            (
                minimal::InitRefusal {
                    code: 3,
                    message: "min init did not add the entry worker: type agent is not \
                              supported yet."
                        .to_owned(),
                },
                3,
            ),
        ] {
            assert_eq!(failure_exit_code(&anyhow::Error::new(refusal)), code);
        }
    }

    /// BCLI-034: `min box cp` ends with 4 for a file the box does not have,
    /// and 5 for a file the box does not allow reading.
    #[test]
    fn box_file_refusals_exit_with_their_codes() {
        for (refusal, code) in [
            (
                minimal::BoxFileRefusal::NotFound {
                    address: "web".to_owned(),
                    path: "out.txt".to_owned(),
                },
                4,
            ),
            (
                minimal::BoxFileRefusal::PermissionDenied {
                    address: "web".to_owned(),
                    path: "secret.txt".to_owned(),
                },
                5,
            ),
        ] {
            let err = anyhow::Error::new(refusal).context("copying the file");
            assert_eq!(failure_exit_code(&err), code, "{err:#}");
        }
    }

    /// BCLI-007, BCLI-009, BCLI-032: the refusals of `min box resume` and
    /// `min session attach` end the run with their exit codes.
    #[test]
    fn resume_and_session_attach_refusals_map_to_exit_codes() {
        let id = boxes::SessionId::parse_str("0199f000-0000-7000-8000-000000000001").unwrap();
        for (refusal, code) in [
            (
                minimal::BoxAttachRefusal::NoTerminalToResume {
                    address: "web".to_owned(),
                    until_stopped: true,
                    entry: None,
                    name_origin: boxes::NameOrigin::Derived,
                    elsewhere: None,
                },
                2,
            ),
            (
                minimal::BoxAttachRefusal::NotResumable {
                    address: "web".to_owned(),
                    state: "running".to_owned(),
                    pty_enabled: true,
                },
                2,
            ),
            (
                minimal::BoxAttachRefusal::NotResumable {
                    address: "web".to_owned(),
                    state: "running".to_owned(),
                    pty_enabled: false,
                },
                2,
            ),
            (
                minimal::BoxAttachRefusal::NameHeld {
                    address: "web".to_owned(),
                    name: "web".to_owned(),
                    holder: id,
                    box_id: id,
                    detach: false,
                },
                2,
            ),
            (
                minimal::BoxAttachRefusal::AmbiguousSessions {
                    candidates: Vec::new(),
                },
                2,
            ),
            (minimal::BoxAttachRefusal::NoSessionCandidate, 4),
        ] {
            let err = anyhow::Error::new(refusal);
            assert_eq!(failure_exit_code(&err), code, "{err:#}");
        }
        // A refusal of `min box resume --detach` carries its own code.
        for code in [2, 3] {
            let err = anyhow::Error::new(minimald_rpc::ResumeRefusal {
                exit_code: code,
                message: "refused".to_owned(),
            });
            assert_eq!(failure_exit_code(&err), code, "{err:#}");
        }
    }

    /// #1790: a VM host that could not be reached ends the run with 7 —
    /// provider/host unreachable — found through every context the
    /// activation adds over it, and a machine-mode run answers it with the
    /// `host_unreachable` object and the same code. Any other failure stays
    /// the unspecified error, 1, in both modes.
    #[test]
    fn host_unreachable_exits_7_in_both_output_modes() {
        let unreachable = minimal_client::box_registration::HostUnreachable::over(
            std::io::Error::from(std::io::ErrorKind::NotFound),
            "connecting to the VM host daemon's box control socket at /x/control.sock",
        )
        .context("registering the box with the VM host daemon failed")
        .context("activating the session");
        assert_eq!(failure_exit_code(&unreachable), 7);
        match machine_mode_answer(&unreachable) {
            MachineModeAnswer::Object(failure) => {
                assert_eq!(failure.code(), "host_unreachable");
                assert!(
                    failure.message().contains("/x/control.sock"),
                    "the message is the chain the text mode prints: {}",
                    failure.message()
                );
            }
            MachineModeAnswer::Quiet => panic!("an unreachable host is an error object"),
        }

        let refused = anyhow::anyhow!("the VM host daemon refused the box registration: no");
        assert_eq!(failure_exit_code(&refused), 1);
        match machine_mode_answer(&refused) {
            MachineModeAnswer::Object(failure) => assert_eq!(failure.code(), "unspecified"),
            MachineModeAnswer::Quiet => panic!("a refusal is an error object"),
        }
    }

    /// BEP-008: a box spec the activation refused ends the run with exit 3,
    /// through the context the activation adds over it, and the message
    /// names each missing host. `cmd::session`'s test of the same name
    /// proves the refusal comes before the create.
    #[test]
    fn activation_refuses_grant_before_create_with_exit_3() {
        let refused = boxes::core::bep::ActivationRefused {
            refusals: vec![boxes::core::bep::BepRefusal::HostsOutsideEgress {
                missing: vec!["uploads.github.com".into(), "codeload.github.com".into()],
            }],
        };
        let e = anyhow::Error::new(refused).context("activating the session");
        assert_eq!(failure_exit_code(&e), 3);
        let text = format!("{:#}", e.root_cause());
        assert!(
            text.contains("does not allow: uploads.github.com, codeload.github.com."),
            "{text}"
        );
    }

    /// BEP-007: a GitHub grant the box cannot receive ends the run with
    /// exit 3, through the context the activation adds over it.
    #[test]
    fn an_undeliverable_grant_ends_with_exit_3() {
        let refused = minimal::GrantNotDelivered::NotSealed {
            grant: "GH_TOKEN".into(),
        };
        let e = anyhow::Error::new(refused).context("activating the session");
        assert_eq!(failure_exit_code(&e), 3);
    }

    /// BCLI-005: `min box prune` off a terminal without `--yes` ends with
    /// exit 2, and the text names `--yes`.
    #[test]
    fn prune_off_tty_needs_yes_exits_2() {
        let e = anyhow::Error::new(minimal::PruneNeedsYes);
        assert_eq!(failure_exit_code(&e), 2);
        let mut stderr = Vec::new();
        let code = answer_failure(&e, false, false, None, &mut stderr);
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "error: Prune removes boxes. Pass --yes to confirm, \
             or --dry-run to see what it would remove.\n"
        );
    }

    /// #4279: `min box stop` of a box whose create is still in flight ends
    /// with exit 2, the code for a state that does not admit the operation,
    /// and prints the daemon's refusal on stderr.
    #[test]
    fn stop_of_a_box_being_created_exits_2() {
        let message = format!(
            "Box `b` {} Run `min box stop b` again once `min ls` shows it running.",
            minimald_rpc::STILL_BEING_CREATED_STOP_MARK
        );
        let e = anyhow::Error::new(minimal::BoxBeingCreatedRefusal::new(message.clone()));
        assert_eq!(failure_exit_code(&e), 2);
        let mut stderr = Vec::new();
        let code = answer_failure(&e, false, false, None, &mut stderr);
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            format!("error: {message}\n")
        );
    }

    /// BCLI-004: `min box rm` of a running box without `--force` ends with
    /// exit 2 in both output modes. The text mode prints the refusal, which
    /// names `--force`, on stderr.
    #[test]
    fn rm_running_box_refuses_naming_force_with_exit_2() {
        let e = anyhow::Error::new(minimal::BoxRunningRefusal::new("web"));
        assert_eq!(failure_exit_code(&e), 2);

        let mut stderr = Vec::new();
        let code = answer_failure(&e, false, false, None, &mut stderr);
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "error: web is running. Stop it with min box stop web, \
             or remove it now with min box rm web --force.\n"
        );

        let mut stderr = Vec::new();
        let code = answer_failure(&e, true, false, None, &mut stderr);
        assert_eq!(code, ExitCode::from(2));
        let object: serde_json_lenient::Value = serde_json_lenient::from_slice(&stderr).unwrap();
        assert_eq!(object["schema"], "min/v1/error");
    }

    /// Exit codes: an invalid project `minimal.toml` ends the run with
    /// exit 3, through the context the activation adds over it.
    /// `cmd::session`'s test of the same name proves the refusal comes
    /// before the create and carries this type.
    #[test]
    fn activation_refuses_unloadable_project_file_before_create() {
        let invalid = minimal::ProjectFileInvalid {
            error: mfile::Error::HarnessTable(None),
        };
        let e = anyhow::Error::new(invalid).context("activating the session");
        assert_eq!(failure_exit_code(&e), 3);
    }

    /// Exit codes: a client `config.toml` whose `trusted_cas` is not valid
    /// ends the run with exit 3, through any context over it.
    #[test]
    fn invalid_client_trusted_cas_exits_3() {
        let invalid = minimal::config::TrustedCasConfigInvalid(
            boxes::client::config::ConfigError::Validation {
                path: "/etc/minimal/config.toml".into(),
                source: boxes::client::config::ValidationError::TrustedCaSources { item: 1 },
            },
        );
        let e = anyhow::Error::new(invalid).context("starting the box");
        assert_eq!(failure_exit_code(&e), 3);
    }

    /// #3252: a task's `minimal.toml` that sets a `network` key a task box
    /// does not apply refuses the run with exit 3, the code an invalid
    /// project file ends with, through the context the run adds over it.
    /// `task`'s test of the same name proves the refusal names the key, the
    /// table and the next step.
    #[test]
    fn task_network_key_a_task_does_not_apply_exits_3() {
        let e = anyhow::Error::new(minimal::TaskNetworkUnapplied {
            message: "[tasks.build] in minimal.toml sets network.quic443, which is \
                      not applied to a task box."
                .to_owned(),
        })
        .context("running the task");
        assert_eq!(
            failure_exit_code(&e),
            minimal::TaskNetworkUnapplied::EXIT_CODE
        );
        assert_eq!(failure_exit_code(&e), 3);
    }

    /// BCLI-034: `--ingress`, `--dynamic-ingress` or `--network none`
    /// refused for the box's network mode ends with exit 2, through context.
    #[test]
    fn network_flag_refusal_exits_2() {
        let e = anyhow::Error::new(minimal::NetworkFlagRefusal {
            message: "refused".to_owned(),
        })
        .context("starting the box");
        assert_eq!(failure_exit_code(&e), 2);
    }

    /// BCLI-034: `min task run` with no `minimal.toml` ends with exit 4,
    /// through context.
    #[test]
    fn project_file_not_found_exits_4() {
        let e = anyhow::Error::new(minimal::task::ProjectFileNotFound {
            message: "refused".to_owned(),
            dir: "/home/dev/notes".into(),
        })
        .context("running the task");
        assert_eq!(failure_exit_code(&e), 4);
    }

    /// BCLI-034: `min task run` of a task name that `minimal.toml` does
    /// not declare ends with exit 4, through context.
    #[test]
    fn task_not_found_exits_4() {
        let e = anyhow::Error::new(minimal::task::TaskNotFound {
            message: "refused".to_owned(),
            unknown: None,
        })
        .context("running the task");
        assert_eq!(failure_exit_code(&e), 4);
    }

    /// BCLI-034: a `--loadout` name with no loadout file ends with exit 4,
    /// through context.
    #[test]
    fn loadout_not_found_exits_4() {
        let e = anyhow::Error::new(minimal::loadouts::LoadoutNotFound {
            message: "refused".to_owned(),
        })
        .context("starting the box");
        assert_eq!(failure_exit_code(&e), 4);
    }

    /// BCLI-034: `min host start` or `stop` of a name no local host has
    /// ends with exit 4, through context.
    #[test]
    fn local_host_not_found_exits_4() {
        let e = anyhow::Error::new(minimal::hosts::LocalHostNotFound {
            message: "refused".to_owned(),
        })
        .context("starting the host");
        assert_eq!(failure_exit_code(&e), 4);
    }

    /// N137 (Karl, #4006): `min host show -o json` of a name no local host
    /// has answers the `not_found` object, and still exits 4. The bytes are
    /// pinned in a fixture of their own: this one change to machine output
    /// is deliberate.
    #[test]
    fn json_output_fixture_host_show_not_found() {
        let hosts = Vec::new();
        let e = minimal::hosts::named_host_for_tests(&hosts, "nope").expect_err("no host");
        let mut object = Vec::new();
        assert_eq!(
            answer_failure(&e, true, false, None, &mut object),
            ExitCode::from(4)
        );
        assert!(
            String::from_utf8_lossy(&object).contains(r#""code":"not_found""#),
            "{}",
            String::from_utf8_lossy(&object)
        );
        minimal::output::json_fixtures::assert_fixture("host-show-not-found.jsonl", &object);
    }

    /// N4 (Karl, #4006): `min box show --network -o yaml` answers an error
    /// object whose hint names the formats `--network` takes, and exits 2.
    /// The bytes are pinned in a fixture written by hand: this change to
    /// machine output is deliberate.
    #[test]
    fn json_output_fixture_box_show_network_yaml() {
        let e = anyhow::Error::new(minimal::NetworkFlagRefusal {
            message: minimal::BOX_SHOW_NETWORK_YAML.to_owned(),
        });
        let mut object = Vec::new();
        assert_eq!(
            answer_failure(&e, true, false, None, &mut object),
            ExitCode::from(2)
        );
        minimal::output::json_fixtures::assert_fixture("box-show-network-yaml.jsonl", &object);
    }

    /// BCLI-078: `min task run` with a `minimal.toml` that does not load
    /// ends with exit 3, through context, and prints the task text.
    #[test]
    fn task_file_invalid_exits_3() {
        let e = anyhow::Error::new(minimal::task::TaskFileInvalid {
            error: mfile::Error::HarnessTable(None),
        })
        .context("running the task");
        assert_eq!(failure_exit_code(&e), 3);
        let mut stderr = Vec::new();
        let code = answer_failure(&e, false, false, None, &mut stderr);
        let printed = String::from_utf8(stderr).unwrap();
        assert_eq!(code, ExitCode::from(3), "{printed}");
        // #4006: the person's text opens with the file. The `-o json`
        // message keeps the task text.
        assert!(
            printed.starts_with("error: minimal.toml: the `harness` key"),
            "{printed}"
        );
        assert!(
            format!("{e:#}").contains("found a broken minimal.toml while resolving tasks: "),
            "{e:#}"
        );
        assert!(!printed.contains("Cannot start the box"), "{printed}");
    }

    /// An invalid project `minimal.toml` that does not parse prints its TOML
    /// parse error once, and the run ends with exit 3.
    #[test]
    fn invalid_project_file_prints_toml_error_once() {
        let error = mfile::entry::read_entries(b"[boxes.dev\ntype = \"session\"\n")
            .expect_err("the file does not parse");
        assert!(matches!(error, mfile::Error::Format(_)), "{error:?}");
        let e = anyhow::Error::new(minimal::ProjectFileInvalid { error })
            .context("activating the session");
        let mut stderr = Vec::new();
        let code = answer_failure(&e, false, false, None, &mut stderr);
        let printed = String::from_utf8(stderr).unwrap();
        assert_eq!(code, ExitCode::from(3), "{printed}");
        // #4006: the file first, and no "does not load".
        assert!(
            printed.starts_with("error: minimal.toml: invalid TOML: TOML parse error"),
            "{printed}"
        );
        assert!(!printed.contains("does not load"), "{printed}");
        assert_eq!(printed.matches("TOML parse error").count(), 1, "{printed}");
        assert_eq!(printed.matches("invalid TOML").count(), 1, "{printed}");
        assert_eq!(printed.matches("[boxes.dev").count(), 1, "{printed}");
        assert!(!printed.contains("Cannot show the spec"), "{printed}");
    }

    /// A variable that a selected loadout sets to another value than the
    /// entry does refuses the start with exit 3. The refusal names the two
    /// layers, as the expansion's labels name them, and not that the
    /// project's `minimal.toml` does not load (#3852).
    #[test]
    fn loadout_var_conflict_does_not_say_the_project_file_does_not_load() {
        let conflict = || mfile::Error::LoadoutVarConflict {
            name: "EDITOR".to_owned(),
            first: "`[sessions.default]` in minimal.toml".to_owned(),
            second: "the loadout `mine`".to_owned(),
        };
        let want = "The variable `EDITOR` has two different values. `[sessions.default]` \
                    in minimal.toml sets one value, and the loadout `mine` sets the other.";
        for (e, lead) in [
            (
                anyhow::Error::new(minimal::ProjectFileInvalid { error: conflict() }),
                "Cannot start the box: ",
            ),
            (
                anyhow::Error::new(minimal::SpecFileInvalid { error: conflict() }),
                "Cannot show the spec: ",
            ),
        ] {
            let mut stderr = Vec::new();
            let code = answer_failure(&e, false, false, None, &mut stderr);
            let printed = String::from_utf8(stderr).unwrap();
            assert_eq!(code, ExitCode::from(3), "{printed}");
            assert!(printed.contains(&format!("{lead}{want}")), "{printed}");
            assert!(!printed.contains("does not load"), "{printed}");
        }
    }

    /// Every refusal that `is_in_project_file` places outside the project's
    /// file prints with no project-file lead, on the create and on `min box
    /// spec`, and exits 3. Each case is a variant and a layer the predicate
    /// answers false for (#3852).
    #[test]
    fn refusals_outside_the_project_file_print_no_project_file_lead() {
        let var_key = |key: &str, table: Option<&str>, file: &str| mfile::Error::RetiredVarKey {
            key: key.to_owned(),
            table: table.map(str::to_owned),
            file: file.to_owned(),
            in_project_file: false,
        };
        let var_name = |table: Option<&str>, file: &str| mfile::Error::InvalidVarName {
            name: "my.var".to_owned(),
            table: table.map(str::to_owned),
            file: file.to_owned(),
            key: "env_vars",
            in_project_file: false,
        };
        type Make = Box<dyn Fn() -> mfile::Error>;
        let cases: Vec<(&str, Make)> = vec![
            (
                "a loadout that sets loadout_mode",
                Box::new(|| mfile::Error::LoadoutSetsLoadoutMode {
                    loadout: Some("mine".to_owned()),
                }),
            ),
            (
                "--loadout on a sealed box",
                Box::new(|| mfile::Error::NamedLoadoutOnSealedBox {
                    loadouts: vec!["mine".to_owned()],
                    layer: None,
                    entry: "[sessions.default]".to_owned(),
                    held_by: None,
                }),
            ),
            (
                "a loadout variable clash",
                Box::new(|| mfile::Error::LoadoutVarConflict {
                    name: "EDITOR".to_owned(),
                    first: "`[sessions.default]` in minimal.toml".to_owned(),
                    second: "the loadout `mine`".to_owned(),
                }),
            ),
            (
                "a retired key in a loadout file",
                Box::new(move || var_key("vars", None, "the loadout file /tmp/l.toml")),
            ),
            (
                "a misnamed variable in a loadout file",
                Box::new(move || var_name(None, "the loadout file /tmp/l.toml")),
            ),
            (
                "a variable set twice in a loadout file (#3971)",
                Box::new(|| mfile::Error::VarSetTwice {
                    name: "EDITOR".to_owned(),
                    table: None,
                    file: "the loadout file /tmp/l.toml".to_owned(),
                    first: "env_vars",
                    second: "vars",
                }),
            ),
            (
                "a retired key in a built-in box type",
                Box::new(move || var_key("vars", None, "the built-in `session` box type")),
            ),
            (
                "a misnamed variable from a command-line flag",
                Box::new(move || var_name(None, "a command-line flag")),
            ),
            (
                "a spec key a loadout sets",
                Box::new(|| mfile::Error::InvalidSpecKey {
                    key: "pty_enabled".to_owned(),
                    layer: "the loadout `mine`".to_owned(),
                    problem: mfile::SpecKeyProblem::Unknown,
                    in_project_file: false,
                }),
            ),
        ];
        for (what, make) in cases {
            let error = make();
            assert!(!error.is_in_project_file(), "{what}: {error:?}");
            for (wrapped, lead) in [
                (
                    anyhow::Error::new(minimal::ProjectFileInvalid { error: make() }),
                    "Cannot start the box: ",
                ),
                (
                    anyhow::Error::new(minimal::SpecFileInvalid { error: make() }),
                    "Cannot show the spec: ",
                ),
            ] {
                let mut stderr = Vec::new();
                let code = answer_failure(&wrapped, false, false, None, &mut stderr);
                let printed = String::from_utf8(stderr).unwrap();
                assert_eq!(code, ExitCode::from(3), "{what}: {printed}");
                assert!(
                    printed.contains(&format!("{lead}{error}")),
                    "{what}: {printed}"
                );
                assert!(!printed.contains("does not load"), "{what}: {printed}");
            }
        }
    }

    /// A retired variable key refuses with the project-file lead when
    /// `minimal.toml` sets it, and without it when a loadout file does.
    #[test]
    fn retired_var_key_says_the_project_file_does_not_load_only_for_minimal_toml() {
        let printed = |file: &str, in_project_file| {
            let error = mfile::Error::RetiredVarKey {
                key: "vars".to_owned(),
                table: None,
                file: file.to_owned(),
                in_project_file,
            };
            let e = anyhow::Error::new(minimal::ProjectFileInvalid { error });
            let mut stderr = Vec::new();
            let _ = answer_failure(&e, false, false, None, &mut stderr);
            String::from_utf8(stderr).unwrap()
        };
        // #4006: a refusal in minimal.toml names the file once, first.
        let project = printed("minimal.toml", true);
        assert_eq!(
            project,
            "error: minimal.toml sets `vars` at its top level. This key is no longer read. \
             Move its variables to an `[env_vars]` table in that file.\n"
        );
        let loadout = printed("the loadout file /tmp/l.toml", false);
        assert!(
            loadout.contains(
                "Cannot start the box: the loadout file /tmp/l.toml sets `vars` at its top level."
            ),
            "{loadout}"
        );
        assert!(!loadout.contains("does not load"), "{loadout}");
    }

    /// `min box spec` of a project whose `minimal.toml` does not load says
    /// that the spec cannot show, not that the box cannot start, and the
    /// run ends with exit 3.
    #[test]
    fn invalid_project_file_for_box_spec_says_spec_cannot_show() {
        let error = mfile::entry::read_entries(b"[boxes.dev\ntype = \"session\"\n")
            .expect_err("the file does not parse");
        let e = anyhow::Error::new(minimal::SpecFileInvalid { error });
        let mut stderr = Vec::new();
        let code = answer_failure(&e, false, false, None, &mut stderr);
        let printed = String::from_utf8(stderr).unwrap();
        assert_eq!(code, ExitCode::from(3), "{printed}");
        // #4006: the person's text opens with the file, and does not say
        // that it does not load. The `-o json` message keeps the `Display`.
        assert!(
            printed.starts_with("error: minimal.toml: invalid TOML: TOML parse error"),
            "{printed}"
        );
        assert!(!printed.contains("does not load"), "{printed}");
        assert!(
            e.to_string().starts_with(
                "Cannot show the spec: the project's minimal.toml does not load: \
                 invalid TOML: TOML parse error"
            ),
            "{e}"
        );
        assert!(!printed.contains("Cannot start the box"), "{printed}");
        assert_eq!(printed.matches("TOML parse error").count(), 1, "{printed}");
    }

    /// A project `minimal.toml` that cannot be read prints its io error
    /// once, and the run ends with exit 3.
    #[test]
    fn invalid_project_file_prints_toml_error_once_for_io() {
        let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied here");
        let error = mfile::Error::IO("minimal file", "/p/minimal.toml".into(), io);
        let e = anyhow::Error::new(minimal::ProjectFileInvalid { error })
            .context("activating the session");
        let mut stderr = Vec::new();
        let code = answer_failure(&e, false, false, None, &mut stderr);
        let printed = String::from_utf8(stderr).unwrap();
        assert_eq!(code, ExitCode::from(3), "{printed}");
        assert!(printed.contains("/p/minimal.toml"), "{printed}");
        assert_eq!(
            printed.matches("access denied here").count(),
            1,
            "{printed}"
        );
    }

    /// A broken pipe anywhere in the error chain is classified as such, so
    /// `min version | head -1` can exit quietly instead of printing an error.
    #[test]
    fn broken_pipe_is_detected_through_the_chain() {
        let io = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed");
        let wrapped = anyhow::Error::new(io).context("writing version output");
        assert!(is_broken_pipe(&wrapped));

        let other = anyhow::anyhow!("something else");
        assert!(!is_broken_pipe(&other));
    }

    /// BCLI-034: each error kind ends with the exit code the exit-code
    /// table gives it, and the machine-mode object names the same kind.
    /// The [proposed] rows (8, `insufficient_resources`, and 5's provider
    /// quota) are outside the requirement, so they are not pinned here.
    #[test]
    fn exit_code_table() {
        let address = |s: &str| s.to_owned();
        let daemon = |code: &str, exit_code: u8| {
            anyhow::Error::new(minimal::DaemonCreateRefusal {
                message: "Cannot create the box.".to_string(),
                code: Some(code.to_string()),
                exit_code,
                hint: String::new(),
            })
        };
        let rows: Vec<(anyhow::Error, &str, u8)> = vec![
            (
                anyhow::Error::from(minimal::BoxAddressRefusal::Ambiguous {
                    name: address("web"),
                    candidates: Vec::new(),
                }),
                "ambiguous",
                2,
            ),
            (
                anyhow::Error::from(minimal::BoxAddressRefusal::NotFound {
                    address: address("web"),
                }),
                "not_found",
                4,
            ),
            (
                minimal_client::box_registration::HostUnreachable::error("no answer"),
                "host_unreachable",
                7,
            ),
            // `min box` on a host that is not running, and on one that did
            // not answer its probe, as `address.rs` types them.
            (
                minimal_client::box_registration::HostUnreachable::error(
                    "Host local-minvmd0 is not running.",
                ),
                "host_unreachable",
                7,
            ),
            (
                minimal_client::box_registration::HostUnreachable::over(
                    anyhow::anyhow!("connect to daemon at /x/ssh.sock: refused"),
                    "Could not reach host local-minvmd0.",
                ),
                "host_unreachable",
                7,
            ),
            (
                daemon(boxes::core::bep::GITHUB_SIGN_IN_REQUIRED, 3),
                "github_sign_in_required",
                3,
            ),
            (
                daemon(boxes::core::bep::GATEHOUSE_UNENROLLED_NODE, 5),
                "gatehouse_unenrolled_node",
                5,
            ),
            (
                anyhow::Error::new(minimal::BoxTimedOut::ended("web")),
                "timeout",
                124,
            ),
            (
                anyhow::Error::new(minimal::BoxExecTimedOut::exec("web", 30)),
                "timeout",
                124,
            ),
            (
                anyhow::Error::new(minimal::BoxTimedOut::waited(
                    Some("web"),
                    "0190a3c4-0000-7000-8000-000000000000",
                    "30s",
                )),
                "wait_timeout",
                124,
            ),
            (
                anyhow::Error::new(std::io::Error::other("no space left on device"))
                    .context(minimal::OutputWriteError),
                "output_failed",
                1,
            ),
            (anyhow::anyhow!("something else"), "unspecified", 1),
        ];
        for (err, kind, exit) in rows {
            assert_eq!(failure_exit_code(&err), exit, "{err:#}");
            let MachineModeAnswer::Object(failure) = machine_mode_answer(&err) else {
                panic!("a failure is an error object: {err:#}");
            };
            assert_eq!(failure.code(), kind, "{err:#}");
            // Both output modes end with the same code.
            for machine in [false, true] {
                assert_eq!(
                    answer_failure(&err, machine, false, None, &mut Vec::new()),
                    ExitCode::from(exit),
                    "{err:#}"
                );
            }
        }
    }

    /// BCLI-034: a `--vm` name the naming rule refuses is a usage error. It
    /// ends with 2 before the command runs, and keeps its text.
    #[test]
    fn exit_code_table_invalid_vm_name_is_usage() {
        let cli = minimal::Cli::try_parse_from(["min", "--vm=-bad", "version"])
            .expect("the flag parses, and the name is checked after");
        let mut stderr = Vec::new();
        assert_eq!(
            answer_vm_name(&cli.global_args, &mut stderr),
            Some(ExitCode::from(2))
        );
        let text = String::from_utf8(stderr).unwrap();
        assert!(text.starts_with("error: --vm: "), "{text}");
        let cli = minimal::Cli::try_parse_from(["min", "version"]).unwrap();
        assert_eq!(answer_vm_name(&cli.global_args, &mut Vec::new()), None);
    }

    /// The refusals whose text for a person #4006 rewrote, each with its
    /// exit code. Their `Display`, and so the `-o json` object, is the one
    /// they had before.
    fn reworded_refusals() -> Vec<(anyhow::Error, u8)> {
        let id = "0190a3c4-0000-7000-8000-000000000000";
        vec![
            (
                anyhow::Error::new(minimal::task::TaskNotFound {
                    message: "unknown task 'c'; declared tasks: a, job".into(),
                    unknown: Some(minimal::task::UnknownTask {
                        task: "c".into(),
                        declared: vec!["a".into(), "job".into()],
                        command: "min task run",
                    }),
                }),
                4,
            ),
            (
                anyhow::Error::new(minimal::StartEntryRefusal::Unknown {
                    verb: minimal::StartVerb::Box,
                    entry: "nope".into(),
                    entries: vec!["web".into(), "default".into()],
                }),
                4,
            ),
            (
                anyhow::Error::new(minimal::task::ProjectFileNotFound {
                    message: "no minimal.toml found at /home/dev/notes (or any parent \
                              directory); run `min init` to create one"
                        .into(),
                    dir: "/home/dev/notes".into(),
                }),
                4,
            ),
            (
                anyhow::Error::new(minimal::human_errors::NoProjectFile {
                    message: "No minimal.toml found in /home/dev/notes or its parent \
                              directories."
                        .into(),
                    dir: "/home/dev/notes".into(),
                }),
                1,
            ),
            (
                anyhow::Error::new(minimal::ProjectFileInvalid {
                    error: mfile::Error::HarnessTable(None),
                }),
                3,
            ),
            (
                anyhow::Error::new(minimal::BoxTimedOut::waited(Some("web"), id, "5s")),
                124,
            ),
            (
                anyhow::Error::new(minimal::BoxAddressRefusal::OfOtherType {
                    address: "check".into(),
                    wanted: "session".into(),
                    found: "task".into(),
                    verb: "session logs",
                }),
                4,
            ),
        ]
    }

    /// gominimal/minimal#4006: the `-o json` error object of each refusal
    /// whose text for a person changed, byte for byte. A machine-mode run
    /// keeps the object it had.
    #[test]
    fn json_output_fixture_reworded_errors() {
        const FIXTURE: &str = "errors-reworded.jsonl";
        let mut objects = Vec::new();
        for (e, code) in reworded_refusals() {
            assert_eq!(
                answer_failure(&e, true, false, None, &mut objects),
                ExitCode::from(code),
                "{e:#}"
            );
        }
        // The library's check: the variable writes a missing fixture only,
        // and a fixture that exists is always compared.
        minimal::output::json_fixtures::assert_fixture(FIXTURE, &objects);
        // A typed verb that found a box of another type answers with the
        // object of a box that is not there, as it did.
        let not_found = |e: minimal::BoxAddressRefusal| {
            let mut object = Vec::new();
            let _ = answer_failure(&anyhow::Error::new(e), true, false, None, &mut object);
            object
        };
        assert_eq!(
            not_found(minimal::BoxAddressRefusal::OfOtherType {
                address: "check".into(),
                wanted: "session".into(),
                found: "task".into(),
                verb: "session logs",
            }),
            not_found(minimal::BoxAddressRefusal::NotFound {
                address: "check".into()
            }),
        );
    }

    /// gominimal/minimal#4006: the same refusals, as a person reads them:
    /// `error:` and one sentence, then at most two next steps, with the
    /// box named by its name and the file named first.
    #[test]
    fn reworded_errors_print_one_shape_for_a_person() {
        let notes = format!(
            "error: No minimal.toml in {} or any folder above it.\n  → min init    create one here\n",
            minimal::human_output::shown_path(std::path::Path::new("/home/dev/notes"))
        );
        let texts: Vec<String> = reworded_refusals()
            .into_iter()
            .map(|(e, code)| {
                let mut stderr = Vec::new();
                assert_eq!(
                    answer_failure(&e, false, false, None, &mut stderr),
                    ExitCode::from(code)
                );
                String::from_utf8(stderr).unwrap()
            })
            .collect();
        assert_eq!(
            texts,
            [
                "error: minimal.toml has no task named c.\n  Tasks: a, job\n",
                "error: minimal.toml has no entry named nope.\n  Entries: web, default\n",
                &notes,
                &notes,
                &format!(
                    "error: minimal.toml: {}\n",
                    mfile::Error::HarnessTable(None)
                ),
                "error: web is still running after 5s.\n\
                 \x20 → min box wait web    keep waiting\n\
                 \x20 → min box stop web    stop it\n",
                "error: check is a task box, and min session logs works only on session boxes.\n\
                 \x20 → min box logs check    works on a box of every type\n",
            ]
        );
        for text in &texts {
            assert!(!text.contains("does not load"), "{text}");
            assert!(!text.contains("0190a3c4"), "names, not ids: {text}");
        }
    }

    /// gominimal/minimal#4006: a usage mistake prints one `error:` line
    /// and a next step, in place of the parser's usage block, and ends
    /// with exit 2 as the parser's refusal does.
    #[test]
    fn usage_mistakes_get_a_line_of_help() {
        let problem = |argv: &[&str]| {
            let err = minimal::Cli::try_parse_from(argv)
                .map(|_| ())
                .expect_err("the parser refuses it");
            assert_eq!(err.exit_code(), i32::from(USAGE_EXIT_CODE), "{argv:?}");
            let args: Vec<String> = argv[1..].iter().map(|a| (*a).to_owned()).collect();
            minimal::usage_problem(&err, &args)
                .map(|p| p.render(minimal::human_output::Style::plain()))
        };
        assert_eq!(
            problem(&["min", "qqqq"]).as_deref(),
            Some("error: No command qqqq.\n  → min --help    list the commands\n")
        );
        assert_eq!(
            problem(&["min", "bogus"]).as_deref(),
            Some(
                "error: No command bogus. Did you mean box?\n  → min --help    list the commands\n"
            )
        );
        assert_eq!(
            problem(&["min", "boxs"]).as_deref(),
            Some(
                "error: No command boxs. Did you mean box?\n  → min --help    list the commands\n"
            )
        );
        assert_eq!(
            problem(&["min", "box", "qqqq"]).as_deref(),
            Some("error: min box has no command qqqq.\n  → min box --help    list the commands\n")
        );
        assert_eq!(
            problem(&["min", "box", "rm", "a", "b"]).as_deref(),
            Some(
                "error: min box rm got one argument too many: b.\n\
                 \x20 → min box rm --help    show what it takes\n"
            )
        );
        assert_eq!(
            problem(&["min", "session", "start", "--path", "../api", "web"]).as_deref(),
            Some(
                "error: min session start has no --path option. -C before the command names \
                 the project folder.\n\
                 \x20 → min -C ../api session start web    run it in the project in that folder\n"
            )
        );
        assert_eq!(
            problem(&["min", "box", "exec", "web", "ls", "-la"]).as_deref(),
            Some("error: Put -- before the command:\n    min box exec web -- ls -la\n")
        );
        // #4006 review: a step is a command to paste. A folder with a space
        // stays one argument, and the `--` goes before the refused command
        // word, not before the box of the same name.
        assert_eq!(
            problem(&[
                "min",
                "session",
                "start",
                "--path",
                "/tmp/my project",
                "web"
            ])
            .as_deref(),
            Some(
                "error: min session start has no --path option. -C before the command names \
                 the project folder.\n\
                 \x20 → min -C '/tmp/my project' session start web    run it in the project in \
                 that folder\n"
            )
        );
        assert_eq!(
            problem(&["min", "box", "exec", "web", "-t", "web"]).as_deref(),
            Some("error: Put -- before the command:\n    min box exec web -t -- web\n")
        );
        assert_eq!(
            problem(&["min", "-C", "box", "box", "exec", "web", "box"]).as_deref(),
            Some("error: Put -- before the command:\n    min -C box box exec web -- box\n")
        );
        let conflict = problem(&["min", "box", "exec", "web", "-t", "--detach", "--", "ls"])
            .expect("a conflict has a line of help");
        assert!(
            conflict.starts_with("error: --detach and --tty cannot be used together.\n")
                || conflict.starts_with("error: --tty and --detach cannot be used together.\n"),
            "{conflict}"
        );
        assert!(conflict.contains("→ min box exec --help"), "{conflict}");
        // A retired spelling keeps the parser's text, with its tip.
        assert_eq!(problem(&["min", "ssh-forward"]), None);
        assert_eq!(problem(&["min", "task", "run", "--path", "x", "t"]), None);
    }
}
