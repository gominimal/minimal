//! The minimal CLI which pairs/talks-with minimald.

// The in-process daemon's async bodies are deep: rustc's default query depth (128)
// overflows computing their layout (`queries overflow the depth limit!`).
#![recursion_limit = "256"]
use std::io::IsTerminal as _;
use std::process::ExitCode;

use clap::{CommandFactory as _, Parser};
use tracing_subscriber::fmt::format::{FormatEvent, Writer};
use tracing_subscriber::fmt::{FmtContext, FormatFields};
use tracing_subscriber::{
    EnvFilter, Layer, fmt, fmt::MakeWriter, prelude::*, registry::LookupSpan,
};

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

    // The subscriber depends on the parsed command, so parse first.
    let cli = minimal::Cli::try_parse().unwrap_or_else(|err| {
        let args: Vec<String> = std::env::args_os()
            .skip(1)
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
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
    // and any autospawn all name the same VM.
    if let Some(code) = answer_vm_name(&cli.global_args, &mut std::io::stderr()) {
        return code;
    }

    // OTel export is opt-in (MINIMAL_TELEMETRY=1 plus an OTLP endpoint). The console keeps its
    // own filter, with the OTel SDK's errors silenced.
    mlog::otel::init("minimal-cli");
    // A CLI lives for one command: a short exit flush keeps a collector that is down or silent
    // out of a command's wall time.
    mlog::otel::set_exit_flush(mlog::otel::CLI_EXIT_FLUSH);
    let filter = mlog::otel::quiet(filter);
    let registry = tracing_subscriber::registry()
        .with(mlog::otel::span_layer())
        .with(mlog::otel::log_layer());
    // `min dash` owns the terminal (alternate screen), so a log line on stdout/stderr would
    // corrupt the frame. Logs go to <state>/dash.log, or nowhere if the state dir can't be
    // written.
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

    // Read before `minimal::run` consumes the CLI.
    let output_mode = machine_output_mode(&cli);

    // Only `version` writes its output through a fallible writer; a broken
    // pipe from any other command (e.g. a daemon socket) is a real failure.
    let quiet_on_closed_pipe = matches!(cli.command, Some(minimal::Command::Version));

    // Never waits, never fails the command.
    minimal::update_check::before_command(&cli.global_args, &cli.command);

    let result = minimal::run(cli).await;
    // Bounded flush. What the bound cuts off is in the spool already.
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

/// A name the naming rule refuses is a usage error, so the run ends with exit 2. `None` means the
/// run goes on.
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

/// Writes nothing to stdout. An error that [`minimal::human_errors::problem_for`] knows prints its
/// text for a person, in `style`. Any other prints `error: {e:#}`.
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
    // A task's non-zero exit (`min task run`) is a status to relay, not an error to print: the
    // task's own output already streamed through.
    if let Some(&minimal::task::TaskExit(code)) = e.downcast_ref::<minimal::task::TaskExit>() {
        if let Some(hint) = alias_hint {
            let _ = writeln!(stderr, "{hint}");
        }
        return ExitCode::from(code);
    }
    // A machine-output run answers with the one `min/v1/error` object a client parses, so no
    // plain-text line follows for the same failure, only the non-zero status.
    if machine_mode {
        return match machine_mode_answer(e) {
            MachineModeAnswer::Quiet => ExitCode::from(141),
            MachineModeAnswer::Object(failure) => {
                // An old spelling's hint goes in the object's `hint` field, not on its own line.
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
    // A run that its box's timeout ended already printed why on stderr:
    // it relays 124 with no second line for the same fact.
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
    // A client file that was not saved before the command failed still gets its path, its cause
    // and the lines to change.
    minimal::client_file::flush_deferred_into(stderr);
    // A wait that its `--timeout` ended gives the next step on its own line, unless the person's
    // text carries its next steps already.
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

/// 1, the unspecified error, is the code for any error not matched below, a refusal the host
/// answered included. Both output modes end with the same code.
fn failure_exit_code(e: &anyhow::Error) -> u8 {
    if let Some(refused) = e.downcast_ref::<boxes::core::bep::ActivationRefused>() {
        return refused.exit_code();
    }
    // A create refusal only the daemon made keeps its exit code.
    if let Some(refused) = e.downcast_ref::<minimal::DaemonCreateRefusal>() {
        return refused.exit_code.max(1);
    }
    if e.downcast_ref::<minimal::BoxRunningRefusal>().is_some() {
        return minimal::BoxRunningRefusal::EXIT_CODE;
    }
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
    if e.downcast_ref::<minimal::task::TaskArgsRefused>().is_some() {
        return minimal::task::TaskArgsRefused::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::task::TaskCommandRefused>()
        .is_some()
    {
        return minimal::task::TaskCommandRefused::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::task::RunLifetimeRefused>()
        .is_some()
    {
        return minimal::task::RunLifetimeRefused::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::task::RunSetsConnectionVar>()
        .is_some()
    {
        return minimal::task::RunSetsConnectionVar::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::task::TaskAttachmentsRefused>()
        .is_some()
    {
        return minimal::task::TaskAttachmentsRefused::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::task::RunFlagMisplaced>()
        .is_some()
    {
        return minimal::task::RunFlagMisplaced::EXIT_CODE;
    }
    // A network flag the box's network mode refuses is a usage error (2). A missing project file,
    // task, loadout or local host is not found (4).
    if e.downcast_ref::<minimal::NetworkFlagRefusal>().is_some() {
        return minimal::NetworkFlagRefusal::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::FileIngressRefusal>().is_some() {
        return minimal::FileIngressRefusal::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::AddSessionRefusal>().is_some() {
        return minimal::AddSessionRefusal::EXIT_CODE;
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
    if e.downcast_ref::<minimal::task::TaskFileInvalid>().is_some() {
        return minimal::task::TaskFileInvalid::EXIT_CODE;
    }
    // A rename to a refused name: 3 for a name that breaks a naming rule, 2 for a name another
    // box has.
    if let Some(refusal) = e.downcast_ref::<minimal::BoxRenameRefusal>() {
        return refusal.exit_code();
    }
    // The refusal carries its own code, never 0.
    if let Some(refusal) = e.downcast_ref::<minimald_rpc::RestartRefusal>() {
        return refusal.exit_code.max(1);
    }
    // The refusal carries its own code, never 0.
    if let Some(refusal) = e.downcast_ref::<minimald_rpc::ResumeRefusal>() {
        return refusal.exit_code.max(1);
    }
    if e.downcast_ref::<minimal::PruneNeedsYes>().is_some() {
        return minimal::PruneNeedsYes::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::EntryVerbRefusal>().is_some() {
        return minimal::EntryVerbRefusal::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::StartNeedsTerminal>().is_some() {
        return minimal::StartNeedsTerminal::EXIT_CODE;
    }
    if let Some(refusal) = e.downcast_ref::<minimal::StartEntryRefusal>() {
        return refusal.exit_code();
    }
    // An entry the command's type noun does not cover.
    if e.downcast_ref::<minimal::EntryExcluded>().is_some() {
        return minimal::EntryExcluded::EXIT_CODE;
    }
    // A start whose name a running box holds.
    if e.downcast_ref::<minimal::StartNameHeld>().is_some() {
        return minimal::StartNameHeld::EXIT_CODE;
    }
    // 2 when another box holds the name, 1 otherwise.
    if let Some(refusal) = e.downcast_ref::<minimal::RowNotBack>() {
        return refusal.exit_code();
    }
    if e.downcast_ref::<minimald_rpc::HeldNameRefusal>().is_some() {
        return minimald_rpc::HeldNameRefusal::EXIT_CODE;
    }
    // An invalid project `minimal.toml` refuses the activation with exit 3.
    if e.downcast_ref::<minimal::ProjectFileInvalid>().is_some() {
        return 3;
    }
    if e.downcast_ref::<minimal::config::TrustedCasConfigInvalid>()
        .is_some()
    {
        return 3;
    }
    if e.downcast_ref::<user_policy::LoadError>().is_some() {
        return 3;
    }
    if e.downcast_ref::<minimal::SpecFileInvalid>().is_some() {
        return minimal::SpecFileInvalid::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::TypeSetsRunMounts>().is_some() {
        return minimal::TypeSetsRunMounts::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::SecretRuleConflict>().is_some() {
        return minimal::SecretRuleConflict::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::BoxTypesInvalid>().is_some() {
        return minimal::BoxTypesInvalid::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::BoxTypeNotFound>().is_some() {
        return minimal::BoxTypeNotFound::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::BoxTypeUnsupported>().is_some() {
        return minimal::BoxTypeUnsupported::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::GrantNotDelivered>().is_some() {
        return 3;
    }
    // 2 when no rule approves the credential for the project, 5 when a rule or the person
    // denies it.
    if let Some(refused) = e.downcast_ref::<minimal::credential_approval::CredentialRefusal>() {
        return refused.exit_code();
    }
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
    if let Some(refused) = e.downcast_ref::<minimal::BoxAddressRefusal>() {
        return refused.exit_code();
    }
    if let Some(refused) = e.downcast_ref::<minimal::BoxAttachRefusal>() {
        return refused.exit_code();
    }
    if let Some(refused) = e.downcast_ref::<minimal::BoxExecRefusal>() {
        return refused.exit_code();
    }
    // `--exec <id>` of `min box stop`, `logs` or `wait`: 2 for text that is not an exec id,
    // 4 for an exec id the box does not have.
    if let Some(refused) = e.downcast_ref::<minimal::BoxExecIdRefusal>() {
        return refused.exit_code();
    }
    if e.downcast_ref::<minimal::BoxExecTimedOut>().is_some() {
        return minimal::BoxExecTimedOut::EXIT_CODE;
    }
    if e.downcast_ref::<minimal::BoxTimedOut>().is_some() {
        return minimal::BoxTimedOut::EXIT_CODE;
    }
    // `min init` refused a request (2) or a type (3).
    if let Some(refusal) = e.downcast_ref::<minimal::InitRefusal>() {
        return refusal.code;
    }
    // `min box cp`: 4 for a file the box does not have, 5 for one it does not allow reading.
    if let Some(refused) = e.downcast_ref::<minimal::BoxFileRefusal>() {
        return refused.exit_code();
    }
    1
}

/// Whether any cause in the chain is a broken pipe. Rust ignores SIGPIPE by default, so a closed
/// reader surfaces as an `io::Error` of kind `BrokenPipe` instead of a signal.
fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
    })
}

#[derive(Debug, PartialEq, Eq)]
enum MachineModeAnswer {
    /// The reader of the document went away: exit 141 (the shell's SIGPIPE convention) with
    /// nothing on stderr.
    Quiet,
    Object(minimal::MachineModeFailure),
}

/// A failure the command tagged as its own document write ([`minimal::OutputWriteError`]) is
/// `output_failed`. Anything unmapped is `unspecified`, with the chain as its message and no hint,
/// because nothing about it names a remedy.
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
    // A refused activation with a defined error answers with that error and its next step.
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
    // The same for a refusal only the daemon made. A code this build does not define falls
    // through to `unspecified`.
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
    // A name no local host has is `not_found`, the kind exit code 4 stands for.
    if e.downcast_ref::<minimal::hosts::LocalHostNotFound>()
        .is_some()
    {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            "not_found",
            format!("{e:#}"),
            "run `min host list` to see the local hosts".to_string(),
        ));
    }
    if e.downcast_ref::<minimal::BoxTypeNotFound>().is_some() {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            "not_found",
            format!("{e:#}"),
            minimal::BoxTypeNotFound::HINT.to_string(),
        ));
    }
    if let Some(timed_out) = e.downcast_ref::<minimal::BoxExecTimedOut>() {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            minimal::BoxExecTimedOut::CODE,
            format!("{e:#}"),
            timed_out.hint().to_string(),
        ));
    }
    // A box timeout is `timeout`, and a wait timeout is `wait_timeout`.
    if let Some(timed_out) = e.downcast_ref::<minimal::BoxTimedOut>() {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            timed_out.code(),
            format!("{e:#}"),
            timed_out.hint().to_string(),
        ));
    }
    // A box address refusal answers with the error kind its exit code stands for:
    // `not_found` (4), `host_unreachable` (7) or `ambiguous` (2).
    if let Some(refused) = e.downcast_ref::<minimal::BoxAddressRefusal>() {
        return MachineModeAnswer::Object(minimal::MachineModeFailure::new(
            refused.code(),
            format!("{e:#}"),
            refused.hint().to_string(),
        ));
    }
    // `min box show --network -o yaml` names the formats `--network` takes. The schema has no code
    // for a usage error, so the code stays `unspecified`.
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

/// A writer over the shared dash log file: each clone appends through it without re-opening.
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
/// starts with `help:` is written as a help line with no level prefix. Span context is omitted
/// because these lines are for a person.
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

/// Whether the run is under a machine output mode, from the command's `-o` or `--json`. A text run,
/// and a command with no machine mode, answers a failure with a plain-text line.
fn machine_output_mode(cli: &minimal::Cli) -> bool {
    match &cli.command {
        Some(minimal::Command::Box(minimal::BoxArgs {
            command: minimal::BoxCommand::Audit(args),
        })) => args.output == Some(minimal::BoxAuditOutputFormat::Jsonl),
        Some(minimal::Command::Box(minimal::BoxArgs {
            command: minimal::BoxCommand::List(args),
        })) => args.output() == Some(minimal::BoxListOutputFormat::Json),
        Some(minimal::Command::Box(minimal::BoxArgs {
            command: minimal::BoxCommand::Events(args),
        })) => args.output == Some(minimal::BoxEventsOutputFormat::Jsonl),
        Some(minimal::Command::Box(minimal::BoxArgs {
            command: minimal::BoxCommand::Show(args),
        })) => args.output.is_some(),
        Some(minimal::Command::Box(minimal::BoxArgs {
            command: minimal::BoxCommand::Wait(args),
        })) => args.output.is_some(),
        Some(minimal::Command::Host(minimal::HostArgs {
            command: minimal::HostCommand::Show(args),
        })) => args.output.is_some(),
        Some(minimal::Command::Host(minimal::HostArgs {
            command: minimal::HostCommand::List(args),
        })) => args.output.is_some(),
        // `min ls --json` and `-o json` write `min box list --all -o json`'s array, so a failure
        // is its error object too.
        Some(minimal::Command::Ls(args)) => {
            args.json || args.output == Some(minimal::BoxListOutputFormat::Json)
        }
        Some(minimal::Command::Type(minimal::TypeArgs {
            command: minimal::TypeCommand::List(minimal::TypeListArgs { output }),
        })) => output.is_some(),
        Some(minimal::Command::Type(minimal::TypeArgs {
            command: minimal::TypeCommand::Show(args),
        })) => args.output.is_some(),
        _ => false,
    }
}

#[cfg(test)]
fn machine_mode_error_line(failure: &minimal::MachineModeFailure) -> anyhow::Result<String> {
    Ok(minimal::output::error_line(failure)?)
}

/// Writes the one `min/v1/error` object on stderr, the only thing a machine-mode failure writes.
#[expect(
    clippy::let_underscore_must_use,
    reason = "a closed stderr has no reader left to tell; the exit status is \
              the failure's answer either way"
)]
fn emit_machine_mode_error(stderr: &mut dyn std::io::Write, failure: &minimal::MachineModeFailure) {
    let _ = minimal::output::write_error(stderr, failure);
}

#[cfg(test)]
mod tests {
    use super::*;
    use minimal::Command;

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

    #[test]
    fn bare_min_is_a_stdout_contract() {
        assert!(stdout_is_data_contract(&None));
    }

    #[test]
    fn task_run_is_a_stdout_contract() {
        let cmd = Some(Command::Task(minimal::TaskArgs {
            command: minimal::TaskCommand::Run(minimal::BoxRunArgs {
                entry: "build".to_string(),
                name: None,
                overrides: minimal::StartOverrideArgs::default(),
                detach: false,
                args: vec![],
            }),
        }));
        assert!(stdout_is_data_contract(&cmd));
    }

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

        let failure = answer(BepRefusal::SteeringOffWithProxyEnv {
            table: Some("[defaults.session.network.bep]".into()),
        });
        assert_eq!(failure.code(), "unspecified");
        assert!(failure.hint().is_empty());
    }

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

        for (argv, machine) in [
            (&["min", "ls", "--json"][..], true),
            (&["min", "ls", "-o", "json"][..], true),
            (&["min", "ls", "-o", "wide"][..], false),
            (&["min", "ls"][..], false),
        ] {
            let cli = <minimal::Cli as clap::Parser>::try_parse_from(argv).expect("parses");
            assert_eq!(machine_output_mode(&cli), machine, "{argv:?}");
        }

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

        match machine_mode_answer(&anyhow::Error::new(minimal::AuditSelfUnsupportedUnenrolled)) {
            MachineModeAnswer::Object(failure) => {
                assert_eq!(failure.code(), "audit_self_unsupported_unenrolled");
            }
            other => panic!("the refusal answers with its code, got {other:?}"),
        }
    }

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

    #[test]
    fn start_entry_refusals_exit_with_their_codes() {
        use minimal::{StartEntryRefusal, TypeFilter};
        let entry = || "build".to_owned();
        for (refusal, code) in [
            (
                StartEntryRefusal::Unknown {
                    filter: TypeFilter::ANY,
                    entry: entry(),
                    entries: Vec::new(),
                },
                4,
            ),
            (
                StartEntryRefusal::Several {
                    filter: TypeFilter::SESSION,
                    entries: Vec::new(),
                },
                2,
            ),
            (
                StartEntryRefusal::DefaultBlocked {
                    filter: TypeFilter::SESSION,
                    box_type: None,
                },
                2,
            ),
        ] {
            let err = anyhow::Error::new(refusal);
            assert_eq!(failure_exit_code(&err), code, "{err:#}");
        }
        let excluded = anyhow::Error::new(minimal::EntryExcluded {
            filter: TypeFilter::SESSION,
            action: "start",
            entry: entry(),
            box_type: Some("task".to_owned()),
            hint: None,
        });
        assert_eq!(failure_exit_code(&excluded), 4, "{excluded:#}");
    }

    #[test]
    fn misplaced_run_flag_exits_2() {
        let err = anyhow::Error::new(minimal::task::RunFlagMisplaced::new(
            "build",
            "--deny-all-egress",
        ));
        assert_eq!(failure_exit_code(&err), 2, "{err:#}");
    }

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
            let want = match timed_out.problem() {
                Some(problem) => problem.render(minimal::human_output::Style::plain()),
                None => format!("error: {timed_out}\n"),
            };
            assert_eq!(text, want);
        }

        // The run printed its own timeout line, so human mode adds nothing.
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
                minimal::BoxAttachRefusal::Ambiguous {
                    filter: minimal::TypeFilter::SESSION,
                    candidates: Vec::new(),
                },
                2,
            ),
            (
                minimal::BoxAttachRefusal::NoCandidate {
                    filter: minimal::TypeFilter::SESSION,
                },
                4,
            ),
        ] {
            let err = anyhow::Error::new(refusal);
            assert_eq!(failure_exit_code(&err), code, "{err:#}");
        }
        for code in [2, 3] {
            let err = anyhow::Error::new(minimald_rpc::ResumeRefusal {
                exit_code: code,
                message: "refused".to_owned(),
            });
            assert_eq!(failure_exit_code(&err), code, "{err:#}");
        }
    }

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

    #[test]
    fn an_undeliverable_grant_ends_with_exit_3() {
        let refused = minimal::GrantNotDelivered::NotSealed {
            grant: "GH_TOKEN".into(),
        };
        let e = anyhow::Error::new(refused).context("activating the session");
        assert_eq!(failure_exit_code(&e), 3);
    }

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

    #[test]
    fn activation_refuses_unloadable_project_file_before_create() {
        let invalid = minimal::ProjectFileInvalid {
            error: mfile::Error::HarnessTable(None),
        };
        let e = anyhow::Error::new(invalid).context("activating the session");
        assert_eq!(failure_exit_code(&e), 3);
    }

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

    #[test]
    fn upol_invalid_policy_fails_activation_with_exit_3() {
        let path = std::path::Path::new("/home/u/.config/minimal/user_policy.cedar");
        let parse = user_policy::parse(path, "permit(principal, action, resource)\n")
            .expect_err("the policy does not parse");
        assert_eq!(failure_exit_code(&anyhow::Error::new(parse)), 3);
        let read = user_policy::LoadError::Read {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        };
        assert_eq!(failure_exit_code(&anyhow::Error::new(read)), 3);
    }

    #[test]
    fn network_flag_refusal_exits_2() {
        let e = anyhow::Error::new(minimal::NetworkFlagRefusal {
            message: "refused".to_owned(),
        })
        .context("starting the box");
        assert_eq!(failure_exit_code(&e), 2);
    }

    #[test]
    fn project_file_not_found_exits_4() {
        let e = anyhow::Error::new(minimal::task::ProjectFileNotFound {
            message: "refused".to_owned(),
            dir: "/home/dev/notes".into(),
        })
        .context("running the task");
        assert_eq!(failure_exit_code(&e), 4);
    }

    #[test]
    fn task_not_found_exits_4() {
        let e = anyhow::Error::new(minimal::task::TaskNotFound {
            message: "refused".to_owned(),
            unknown: None,
        })
        .context("running the task");
        assert_eq!(failure_exit_code(&e), 4);
    }

    #[test]
    fn loadout_not_found_exits_4() {
        let e = anyhow::Error::new(minimal::loadouts::LoadoutNotFound {
            message: "refused".to_owned(),
        })
        .context("starting the box");
        assert_eq!(failure_exit_code(&e), 4);
    }

    #[test]
    fn local_host_not_found_exits_4() {
        let e = anyhow::Error::new(minimal::hosts::LocalHostNotFound {
            message: "refused".to_owned(),
        })
        .context("starting the host");
        assert_eq!(failure_exit_code(&e), 4);
    }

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

    /// A run its task's attachment entries outside `~/` refuse before the
    /// create ends with 3, the code the launch gives such an entry, so a
    /// script tells it from the task's own exit.
    #[test]
    fn a_task_attachment_refusal_exits_3() {
        // The entry is in a directory of the test's own, so nothing on the machine that runs it
        // decides how far the judge gets.
        let host = tempfile::tempdir().unwrap();
        let entry = host.path().canonicalize().unwrap().join("build-cache");
        let task = mfile::EnvAttachments {
            dir: [(
                entry.to_str().unwrap().to_string(),
                mfile::AttachmentSetting::ReadWrite,
            )]
            .into(),
            ..Default::default()
        };
        let policy = tempfile::tempdir().unwrap();
        let refusal = mfile::task_attachment_policy::judge_task_attachments(
            "cache",
            &task,
            &boxes::core::policy::UserPolicy::empty(),
            &policy.path().join("user_policy.toml"),
            policy.path(),
            None,
            &mfile::task_attachment_policy::ProcessEnv::current(),
        )
        .expect_err("no rule decides the entry and no one can be asked");
        let e = anyhow::Error::new(minimal::task::TaskAttachmentsRefused::new(refusal));
        assert_eq!(failure_exit_code(&e), 3);
        let mut stderr = Vec::new();
        let code = answer_failure(&e, false, false, None, &mut stderr);
        let printed = String::from_utf8(stderr).unwrap();
        assert_eq!(code, ExitCode::from(3), "{printed}");
        assert!(printed.contains("would require approval"), "{printed}");
        assert!(printed.contains("No box was created."), "{printed}");
    }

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

    #[test]
    fn invalid_project_file_for_box_spec_says_spec_cannot_show() {
        let error = mfile::entry::read_entries(b"[boxes.dev\ntype = \"session\"\n")
            .expect_err("the file does not parse");
        let e = anyhow::Error::new(minimal::SpecFileInvalid { error });
        let mut stderr = Vec::new();
        let code = answer_failure(&e, false, false, None, &mut stderr);
        let printed = String::from_utf8(stderr).unwrap();
        assert_eq!(code, ExitCode::from(3), "{printed}");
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

    #[test]
    fn broken_pipe_is_detected_through_the_chain() {
        let io = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed");
        let wrapped = anyhow::Error::new(io).context("writing version output");
        assert!(is_broken_pipe(&wrapped));

        let other = anyhow::anyhow!("something else");
        assert!(!is_broken_pipe(&other));
    }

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
            // A host that is not running, and one that did not answer its probe, as `address.rs`
            // types them.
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
            (
                anyhow::Error::new(minimal::AddSessionRefusal {
                    message: "min add --session is now --box. Run min add --box jq".into(),
                }),
                "unspecified",
                2,
            ),
            (anyhow::anyhow!("something else"), "unspecified", 1),
        ];
        for (err, kind, exit) in rows {
            assert_eq!(failure_exit_code(&err), exit, "{err:#}");
            let MachineModeAnswer::Object(failure) = machine_mode_answer(&err) else {
                panic!("a failure is an error object: {err:#}");
            };
            assert_eq!(failure.code(), kind, "{err:#}");
            for machine in [false, true] {
                assert_eq!(
                    answer_failure(&err, machine, false, None, &mut Vec::new()),
                    ExitCode::from(exit),
                    "{err:#}"
                );
            }
        }
    }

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

    /// The refusals whose text for a person differs from their `Display`, each with its exit code.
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
                    filter: minimal::TypeFilter::ANY,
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
        // A typed verb that found a box of another type answers with the object of a box that is
        // not there.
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
        // A step is a command to paste. A folder with a space stays one argument, and the `--`
        // goes before the refused command word, not before the box of the same name.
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
