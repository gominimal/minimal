//! Command handlers for the `min` CLI, grouped by command family.

use anyhow::{Context as _, bail};
use std::io::IsTerminal as _;
use std::io::Write as _;
use std::path::PathBuf;
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;

use minimal_client::{ensure_version_match, ensure_version_reported, version_assertion};

use crate::*;

mod admin;
mod auth;
pub(crate) mod box_audit;
mod box_spec;
// A `boxes` module here would shadow the `boxes` crate for siblings that use `super::*`.
#[path = "boxes.rs"]
mod box_verbs;
mod doctor;
mod finalize_install;
pub mod hosts;
mod list;
mod net;
pub mod output;
mod project;
mod secret;
mod session;
pub mod types;

#[cfg(test)]
pub(crate) use box_spec::box_spec_to;
pub(crate) use box_spec::one_line_string;
pub(crate) use box_verbs::{daemon_host_kind, shell_word, vm_host_control_sock, withdraw_box_row};

pub use admin::*;
pub use auth::{cmd_auth_login, cmd_auth_logout, cmd_auth_status};
pub use box_audit::AuditSelfUnsupportedUnenrolled;
pub use box_spec::SpecFileInvalid;
pub use box_verbs::*;
pub use finalize_install::*;
pub use list::*;
pub use net::*;
pub use project::*;
pub use secret::SecretRuleConflict;
pub use secret::{cmd_secret_list, cmd_secret_rm, cmd_secret_set};
pub use session::*;
pub use types::{BoxTypeNotFound, BoxTypeUnsupported, BoxTypesCause, BoxTypesInvalid};

pub async fn run(mut cli: Cli) -> Result<(), anyhow::Error> {
    // Resolved before the alias, so an old provider name in the environment or config.toml gets
    // the same hint as the flag.
    if let Err(error) = hosts::resolve_default_provider(&mut cli.global_args) {
        // Completion never fails: an unresolved provider offers no candidates.
        if matches!(cli.command, Some(Command::CompleteSessionStr(_))) {
            tracing::debug!(%error, "no provider resolved: no completions");
            return Ok(());
        }
        if provider_error_ends_run(cli.command.as_ref(), &error) {
            return Err(error);
        }
        tracing::debug!(%error, "no provider resolved: the command reads none");
    }
    // The alias hint and the native-boxes notice print after the command ends, never before an
    // attached shell. They never meet: the notice needs a provider no one named, and the old
    // name is always a named provider.
    let alias_hint = hosts::read_provider_alias(&mut cli.global_args).or_else(|| {
        shows_native_boxes_notice(cli.command.as_ref())
            .then(|| hosts::native_boxes_notice(cli.global_args.minimal_dir.as_deref()))
            .flatten()
    });
    // The `minimal.toml` deprecation hint prints at most once a day per project, once a run, and
    // never on a listing.
    crate::human_output::install_hint_gate(
        crate::human_output::DailyNotes::for_run(&cli.global_args),
        is_listing(cli.command.as_ref()),
    );
    // `box_id` stays empty until a command records the id it resolved through
    // `output::record_box_id`.
    let root = tracing::info_span!(
        "cmd",
        verb = command_verb(cli.command.as_ref()),
        box_id = tracing::field::Empty,
        outcome = tracing::field::Empty,
        trace_id = tracing::field::Empty,
        span_id = tracing::field::Empty,
        parent_span_id = tracing::field::Empty,
        otel.status_code = tracing::field::Empty,
        otel.status_description = tracing::field::Empty,
    );
    // Adopting an inbound `TRACEPARENT` as the parent is not exporting. Without an exporter the
    // ids only join this process's log lines to the caller's trace.
    let inbound = inbound_parent(std::env::var(minimald_rpc::trace::TRACEPARENT_ENV).ok());
    let ctx = root_context(&root, inbound.as_ref());
    minimal_client::init_trace_context(ctx);
    // With no tracer installed the daemon is told so on every channel and gets no `TRACEPARENT`,
    // so it records nothing of this command's requests either.
    minimal_client::set_telemetry_opted_out(!mlog::otel::exporting());
    let ctx = minimal_client::trace_context();
    root.record("trace_id", tracing::field::display(ctx.trace_id_hex()));
    root.record("span_id", tracing::field::display(ctx.span_id_hex()));
    if let Some(p) = &inbound {
        root.record("parent_span_id", tracing::field::display(p.span_id_hex()));
    }
    // Boxed: inlined, this dispatch match's deepest arm overruns rustc's
    // query depth (128) when computing the future's layout.
    let result = run_in_root(root, Box::pin(run_command(cli))).await;
    // A failed run hands the hint to the error path, which puts it in the
    // `min/v1/error` object's `hint` field in a machine output mode, so
    // stderr carries one object only.
    if let Some(hint) = alias_hint {
        if result.is_ok() {
            let _ = writeln!(std::io::stderr(), "{hint}");
        } else {
            hosts::defer_alias_hint_to_failure(hint);
        }
    }
    match result? {
        None => Ok(()),
        Some(handoff) => Err(handoff.finish()),
    }
}

/// Whether a provider that did not resolve ends the run: for a command that reads a provider, and
/// for every command when the old provider name was refused.
pub(crate) fn provider_error_ends_run(command: Option<&Command>, error: &anyhow::Error) -> bool {
    error.is::<hosts::OldProviderRefusal>() || needs_provider(command)
}

/// Whether `command` needs the provider: it talks to a host, or reports
/// the host the provider selects (`provider list`, `version`). The rest
/// run when the default provider does not resolve, so a bad `MIN_PROVIDER`
/// or config.toml blocks only the commands that would reach the wrong host.
/// `dirs` is among them, because it is how a user finds the config.toml to
/// repair.
///
/// `finalize-install` needs one, because the provider picks the host it
/// installs for. `finalize-install --undo` does not: it removes what an
/// earlier install left on this host, whichever provider that was for.
///
/// `proxy --socket` does not: ssh starts it without the parent's flags,
/// and it connects to the socket it is given.
fn needs_provider(command: Option<&Command>) -> bool {
    !matches!(
        command,
        Some(
            Command::Loadout(_)
                | Command::Type(_)
                | Command::FinalizeInstall(FinalizeInstallArgs { undo: true, .. })
                | Command::Proxy(ProxyArgs {
                    socket: Some(_),
                    ..
                })
                | Command::Dirs
                | Command::Doctor
                | Command::Bug(_)
                | Command::Diag(_)
                | Command::Auth(_)
                | Command::Secret(_)
                | Command::Login(_)
                | Command::UpdateCheck(_)
                | Command::Completions(_)
        )
    )
}

/// Whether `command` may print the native-boxes notice after it ends: it
/// reaches the provider and is not a helper that ssh, completion or the
/// spinner runs, whose stderr is not a command the person typed.
fn shows_native_boxes_notice(command: Option<&Command>) -> bool {
    needs_provider(command)
        && !matches!(
            command,
            Some(Command::Proxy(_) | Command::CompleteSessionStr(_))
        )
        && !is_debug_helper(command)
}

/// Whether `command` is a helper only a debug build has: the spinner demo
/// and the answerer-command probe.
#[cfg(debug_assertions)]
fn is_debug_helper(command: Option<&Command>) -> bool {
    matches!(
        command,
        Some(Command::Spin(_) | Command::DebugAnswererCommand)
    )
}

#[cfg(not(debug_assertions))]
fn is_debug_helper(_command: Option<&Command>) -> bool {
    false
}

fn is_listing(command: Option<&Command>) -> bool {
    let verb = command_verb(command);
    verb == "ls" || verb.ends_with(" list")
}

fn command_verb(command: Option<&Command>) -> &'static str {
    match command {
        None => "min",
        Some(Command::Ls(_)) => "ls",
        Some(Command::Session(SessionArgs { command })) => match command {
            SessionCommand::List(_) => "session list",
            SessionCommand::Start(_) => "session start",
            SessionCommand::Attach(_) => "session attach",
            SessionCommand::SetupZed(_) => "session setup-zed",
            SessionCommand::Logs(_) => "session logs",
            SessionCommand::Stop(_) => "session stop",
            SessionCommand::Rm(_) => "session rm",
        },
        Some(Command::Loadout(_)) => "loadout list",
        Some(Command::Task(TaskArgs { command })) => match command {
            TaskCommand::Run(_) => "task run",
            TaskCommand::List(_) => "task list",
            TaskCommand::Logs(_) => "task logs",
            TaskCommand::Stop(_) => "task stop",
            TaskCommand::Rm(_) => "task rm",
        },
        Some(Command::Box(BoxArgs { command })) => match command {
            BoxCommand::Spec(_) => "box spec",
            BoxCommand::Audit(_) => "box audit",
            BoxCommand::List(_) => "box list",
            BoxCommand::Start(_) => "box start",
            BoxCommand::Run(_) => "box run",
            BoxCommand::Show(_) => "box show",
            BoxCommand::Stop(_) => "box stop",
            BoxCommand::Rm(_) => "box rm",
            BoxCommand::Restart(_) => "box restart",
            BoxCommand::Attach(_) => "box attach",
            BoxCommand::Resume(_) => "box resume",
            BoxCommand::Exec(_) => "box exec",
            BoxCommand::Wait(_) => "box wait",
            BoxCommand::Events(_) => "box events",
            BoxCommand::Cp(_) => "box cp",
            BoxCommand::Rename(_) => "box rename",
            BoxCommand::Prune(_) => "box prune",
            BoxCommand::Logs(_) => "box logs",
        },
        Some(Command::Host(HostArgs { command })) => match command {
            HostCommand::List(_) => "host list",
            HostCommand::Show(_) => "host show",
            HostCommand::Stop(_) => "host stop",
        },
        Some(Command::Provider(ProviderArgs { command })) => match command {
            ProviderCommand::List(_) => "provider list",
        },
        Some(Command::Type(TypeArgs { command })) => match command {
            TypeCommand::List(_) => "type list",
            TypeCommand::Show(_) => "type show",
        },
        Some(Command::Net(_)) => "net forward",
        Some(Command::FinalizeInstall(_)) => "finalize-install",
        Some(Command::Dirs) => "dirs",
        Some(Command::Doctor) => "doctor",
        Some(Command::Bug(_)) => "bug",
        Some(Command::Diag(diag::DiagArgs { command })) => match command {
            diag::DiagCommand::Collect(_) => "diag collect",
            diag::DiagCommand::Upload(_) => "diag upload",
            diag::DiagCommand::Delete(_) => "diag delete",
        },
        #[cfg(feature = "remote-access")]
        Some(Command::Mesh(_)) => "mesh",
        Some(Command::Proxy(_)) => "proxy",
        Some(Command::Auth(AuthArgs { command })) => match command {
            AuthCommand::Login(_) => "auth login",
            AuthCommand::Status => "auth status",
            AuthCommand::Logout => "auth logout",
        },
        Some(Command::Secret(SecretArgs { command })) => match command {
            SecretCommand::Set(_) => "secret set",
            SecretCommand::List(_) => "secret list",
            SecretCommand::Rm(_) => "secret rm",
        },
        Some(Command::Login(_)) => "login",
        Some(Command::Version) => "version",
        Some(Command::UpdateCheck(_)) => "update-check",
        #[cfg(debug_assertions)]
        Some(Command::Spin(_)) => "spin",
        #[cfg(debug_assertions)]
        Some(Command::DebugAnswererCommand) => "debug-answerer-command",
        Some(Command::Init(_)) => "init",
        Some(Command::Add(_)) => "add",
        Some(Command::Update(_)) => "update",
        Some(Command::CompleteSessionStr(_)) => "complete-session-str",
        Some(Command::Completions(_)) => "completions",
        Some(Command::Dash) => "dash",
    }
}

/// Run the GitHub sign-in inside its `auth.login` span. `verb` is `login` or `auth login`.
async fn sign_in(global: &GlobalArgs, args: AuthLoginArgs, verb: &str) -> anyhow::Result<()> {
    use tracing::Instrument as _;
    cmd_auth_login(global, args)
        .instrument(tracing::info_span!("auth.login", verb))
        .await
}

/// What a command leaves for the process to do after its `cmd` span has
/// ended: exit with ssh's status, or die of the signal that stopped it.
///
/// Neither returns, so neither can run inside the span: it would never end,
/// and the spans under it would parent to one the collector never sees. A
/// command returns this as its error ([`box_via_ssh`]) and [`run`] finishes
/// it once the span has ended. It is never printed.
#[derive(Debug)]
pub(crate) enum Handoff {
    /// Exit with this status.
    Exit(i32),
    /// Die of this signal, as if nothing had caught it.
    Raise(nix::sys::signal::Signal),
}

impl std::fmt::Display for Handoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exit(code) => write!(f, "unfinished hand-off: exit {code}"),
            Self::Raise(signal) => write!(f, "unfinished hand-off: raise {signal}"),
        }
    }
}

impl std::error::Error for Handoff {}

impl Handoff {
    /// Flush exported telemetry, then exit or raise. Never returns.
    ///
    /// The flush has the bound of the normal exit path
    /// ([`mlog::otel::CLI_EXIT_FLUSH`]) and returns at once with telemetry
    /// off. On the exit path the `atexit` hook finds the flush done.
    fn finish(self) -> anyhow::Error {
        mlog::otel::shutdown(mlog::otel::CLI_EXIT_FLUSH);
        match self {
            Self::Exit(code) => std::process::exit(code),
            Self::Raise(signal) => die_of(signal),
        }
    }
}

/// End the process by `signal` as an uncaught one would: restore its default
/// action, then raise it, so a parent sees a wait status of killed by that
/// signal, with no core.
///
/// Exits with the shell's `128 + signal` only if the signal does not end the
/// process.
fn die_of(signal: nix::sys::signal::Signal) -> ! {
    use nix::sys::signal::{SigHandler, raise};
    // SAFETY: SIG_DFL installs no handler, so no code of ours can run in
    // signal context; the handler it replaces (tokio's) is never needed again
    // because the process ends here.
    let restored = unsafe { nix::sys::signal::signal(signal, SigHandler::SigDfl) };
    // raise() delivers to this thread before it returns, so with the default
    // action restored a terminating signal never comes back here.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a failure to restore or raise falls through to the exit below"
    )]
    let _ = restored.and_then(|_| raise(signal));
    std::process::exit(128_i32.saturating_add(signal as i32))
}

/// Holds the root span in [`output::set_root_span`]'s slot and empties the slot on drop.
struct RootSpanSlot;

impl RootSpanSlot {
    fn hold(root: &tracing::Span) -> Self {
        output::set_root_span(Some(root));
        Self
    }
}

impl Drop for RootSpanSlot {
    fn drop(&mut self) {
        output::set_root_span(None);
    }
}

/// Run `command` inside `root`, end `root`, and return the command's
/// [`Handoff`], if it made one. Any other error is returned as is.
///
/// `root` closes before this function returns, when the last handle on it
/// drops, so its exporter has it before a caller finishes the hand-off.
async fn run_in_root<F>(root: tracing::Span, command: F) -> Result<Option<Handoff>, anyhow::Error>
where
    F: std::future::Future<Output = Result<(), anyhow::Error>>,
{
    use tracing::Instrument as _;
    let span = root.clone();
    // The guard empties the slot on drop, so a panic or a cancelled future does not keep the
    // span open.
    let slot = RootSpanSlot::hold(&span);
    let result = command.instrument(root).await;
    let outcome = match &result {
        Ok(()) => "ok",
        Err(e) if e.is::<Handoff>() => "handoff",
        Err(_) => "error",
    };
    span.record("outcome", outcome);
    // A hand-off is not a failure.
    if let Err(e) = &result
        && outcome == "error"
    {
        span.record("otel.status_code", "ERROR");
        span.record(
            "otel.status_description",
            minimal_client::span_status_description(e).as_str(),
        );
    }
    drop(slot);
    drop(span);
    match result {
        Ok(()) => Ok(None),
        Err(e) => match e.downcast::<Handoff>() {
            Ok(handoff) => Ok(Some(handoff)),
            Err(e) => Err(e),
        },
    }
}

/// The caller's trace context from a `TRACEPARENT` value, read whether or not
/// this process exports.
fn inbound_parent(raw: Option<String>) -> Option<minimald_rpc::trace::TraceContext> {
    raw.and_then(|v| minimald_rpc::trace::TraceContext::parse_traceparent(&v))
}

/// The command's root context: the exported span's ids when exporting,
/// otherwise a child of `inbound` (or a fresh trace when there is none).
fn root_context(
    root: &tracing::Span,
    inbound: Option<&minimald_rpc::trace::TraceContext>,
) -> minimald_rpc::trace::TraceContext {
    use minimald_rpc::trace::TraceContext;
    match mlog::otel::align(root, inbound.map(TraceContext::parts)) {
        Some((t, s, f)) => TraceContext::from_parts(t, s, f),
        None => inbound.map_or_else(TraceContext::mint, TraceContext::child),
    }
}

pub(crate) async fn run_command(cli: Cli) -> Result<(), anyhow::Error> {
    // Runs before any command resolves a host dir.
    client::migrate_legacy_host_dirs(cli.global_args.minimal_dir.as_deref());
    // The log records each deletion. Nothing prints.
    let config_dir = crate::config::resolve_minimal_config_dir(&cli.global_args);
    for path in paths::remove_retired_proxy_credentials(&config_dir) {
        tracing::info!(path = %path.display(), "removed retired proxy certificate file");
    }

    match cli.command {
        None => cmd_bare(&cli.global_args).await,
        Some(Command::Ls(args)) => cmd_ls(&cli.global_args, args).await,
        // Each verb of a type noun is the `min box` verb with the
        // noun's filter.
        Some(Command::Session(SessionArgs { command })) => {
            let (global, session) = (&cli.global_args, TypeFilter::SESSION);
            match command {
                SessionCommand::List(args) => {
                    cmd_box_list(global, args.into(), session, "session list").await
                }
                SessionCommand::Start(args) => {
                    cmd_box_start(global, args, session, "min session start").await
                }
                SessionCommand::Attach(args) => cmd_box_attach(global, args.into(), session).await,
                SessionCommand::SetupZed(args) => cmd_session_setup_zed(global, args).await,
                SessionCommand::Logs(args) => {
                    cmd_box_logs_or_exec(global, args, session, "session logs").await
                }
                SessionCommand::Stop(args) => {
                    cmd_box_stop(global, args, session, "session stop").await
                }
                SessionCommand::Rm(args) => cmd_box_rm(global, args, session, "session rm").await,
            }
        }
        Some(Command::Loadout(LoadoutArgs {
            command: LoadoutCommand::List(args),
        })) => loadouts::cmd_loadout_list(args, &cli.global_args),
        Some(Command::Task(TaskArgs { command })) => {
            let (global, task) = (&cli.global_args, TypeFilter::TASK);
            match command {
                TaskCommand::Run(args) => {
                    // macOS resolves no provider and always runs boxes on a VM
                    // host, so the host kind decides, not the flag alone.
                    crate::human_errors::note_task_run(
                        &args.entry,
                        crate::client::client_host_kind(global.use_minvmd())
                            == paths::HostKind::Minvmd,
                    );
                    task::cmd_box_run(global, args, task, "min task run").await
                }
                TaskCommand::List(args) => {
                    cmd_box_list(global, args.into(), task, "task list").await
                }
                TaskCommand::Logs(args) => {
                    cmd_box_logs_or_exec(global, args, task, "task logs").await
                }
                TaskCommand::Stop(args) => cmd_box_stop(global, args, task, "task stop").await,
                TaskCommand::Rm(args) => cmd_box_rm(global, args, task, "task rm").await,
            }
        }
        Some(Command::Box(BoxArgs { command })) => match command {
            BoxCommand::Spec(args) => box_spec::cmd_box_spec(&cli.global_args, args).await,
            BoxCommand::Audit(args) => box_audit::cmd_box_audit(&cli.global_args, args).await,
            BoxCommand::List(args) => {
                cmd_box_list(&cli.global_args, args, TypeFilter::ANY, "box list").await
            }
            BoxCommand::Start(args) => {
                cmd_box_start(&cli.global_args, args, TypeFilter::ANY, "min box start").await
            }
            BoxCommand::Run(args) => {
                task::cmd_box_run(&cli.global_args, args, TypeFilter::ANY, "min box run").await
            }
            BoxCommand::Show(args) => cmd_box_show(&cli.global_args, args).await,
            BoxCommand::Stop(args) => {
                cmd_box_stop(&cli.global_args, args, TypeFilter::ANY, "box stop").await
            }
            BoxCommand::Rm(args) => {
                cmd_box_rm(&cli.global_args, args, TypeFilter::ANY, "box rm").await
            }
            BoxCommand::Restart(args) => cmd_box_restart(&cli.global_args, args).await,
            BoxCommand::Attach(args) => {
                cmd_box_attach(&cli.global_args, args, TypeFilter::ANY).await
            }
            BoxCommand::Resume(args) => cmd_box_resume(&cli.global_args, args).await,
            BoxCommand::Exec(args) => cmd_box_exec(&cli.global_args, args).await,
            BoxCommand::Wait(args) => cmd_box_wait(&cli.global_args, args).await,
            BoxCommand::Events(args) => cmd_box_events(&cli.global_args, args).await,
            BoxCommand::Cp(args) => cmd_box_cp(&cli.global_args, args).await,
            BoxCommand::Rename(args) => cmd_box_rename(&cli.global_args, args).await,
            BoxCommand::Prune(args) => cmd_box_prune(&cli.global_args, args).await,
            BoxCommand::Logs(args) => {
                cmd_box_logs_or_exec(&cli.global_args, args, TypeFilter::ANY, "box logs").await
            }
        },
        Some(Command::Host(HostArgs { command })) => match command {
            HostCommand::List(args) => {
                hosts::cmd_host_list(&cli.global_args, &args, &mut std::io::stdout()).await
            }
            HostCommand::Show(args) => {
                hosts::cmd_host_show(&cli.global_args, &args, &mut std::io::stdout()).await
            }
            HostCommand::Stop(args) => {
                hosts::cmd_host_stop(&cli.global_args, &args, &mut std::io::stdout()).await
            }
        },
        Some(Command::Provider(ProviderArgs { command })) => match command {
            ProviderCommand::List(args) => {
                hosts::cmd_provider_list(&cli.global_args, &args, &mut std::io::stdout())
            }
        },
        Some(Command::Type(TypeArgs { command })) => match command {
            TypeCommand::List(args) => {
                types::cmd_type_list(&cli.global_args, &args, &mut std::io::stdout())
            }
            TypeCommand::Show(args) => {
                types::cmd_type_show(&cli.global_args, &args, &mut std::io::stdout())
            }
        },
        Some(Command::Net(NetArgs {
            command: NetCommand::Forward(args),
        })) => cmd_net_forward(&cli.global_args, args).await,
        Some(Command::FinalizeInstall(args)) => cmd_finalize_install(&cli.global_args, args).await,
        Some(Command::Dirs) => dirs::cmd_dirs(&cli.global_args),
        Some(Command::Doctor) => doctor::cmd_doctor(),
        Some(Command::Bug(args)) => diag::cmd_bug(&cli.global_args, args).await,
        Some(Command::Diag(diag::DiagArgs { command })) => match command {
            diag::DiagCommand::Collect(args) => diag::cmd_bug(&cli.global_args, args).await,
            diag::DiagCommand::Upload(args) => diag::cmd_diag_upload(args).await,
            diag::DiagCommand::Delete(args) => diag::cmd_diag_delete(args).await,
        },
        #[cfg(feature = "remote-access")]
        Some(Command::Mesh(MeshArgs { command })) => match command {
            MeshCommand::Status => cmd_mesh_status(&cli.global_args).await,
            MeshCommand::Join(args) => cmd_mesh_join(&cli.global_args, args),
            MeshCommand::Leave => cmd_mesh_leave(&cli.global_args),
        },
        Some(Command::Proxy(args)) => cmd_proxy(&cli.global_args, args).await,
        Some(Command::Auth(AuthArgs { command })) => match command {
            AuthCommand::Login(args) => sign_in(&cli.global_args, args, "auth login").await,
            AuthCommand::Status => cmd_auth_status(&cli.global_args),
            AuthCommand::Logout => cmd_auth_logout(&cli.global_args).await,
        },
        Some(Command::Secret(SecretArgs { command })) => match command {
            SecretCommand::Set(args) => cmd_secret_set(&cli.global_args, args),
            SecretCommand::List(args) => cmd_secret_list(&cli.global_args, args),
            SecretCommand::Rm(args) => cmd_secret_rm(&cli.global_args, args),
        },
        Some(Command::Login(args)) => sign_in(&cli.global_args, args, "login").await,
        // Unlocked handle: `Stdout` takes its lock per write, so the lock is
        // not held across the daemon handshake, where a spawned task's
        // logging may need stdout too.
        Some(Command::Version) => cmd_version(&cli.global_args, &mut std::io::stdout()).await,
        Some(Command::UpdateCheck(args)) => {
            crate::update_check::cmd_update_check(&cli.global_args, args).await
        }
        #[cfg(debug_assertions)]
        Some(Command::Spin(args)) => cmd_spin(&cli.global_args, args).await,
        #[cfg(debug_assertions)]
        Some(Command::DebugAnswererCommand) => {
            println!(
                "{}",
                crate::resolver::answerer_command_for_this_host().await?
            );
            Ok(())
        }
        // An `Other` error keeps its type, so `failure_exit_code` in
        // `main.rs` finds an `InitRefusal` and exits with its code.
        Some(Command::Init(args)) => cmd_init(&cli.global_args, args).await.map_err(|e| match e {
            mctx::Error::Other(e) => e,
            e => anyhow::anyhow!("{e}"),
        }),
        Some(Command::Add(args)) => cmd_add(&cli.global_args, args)
            .await
            .map_err(crate::human_errors::from_mctx),
        Some(Command::Update(args)) => cmd_update(&cli.global_args, args)
            .await
            .map_err(crate::human_errors::from_mctx),
        Some(Command::CompleteSessionStr(args)) => {
            completion::cmd_complete_session_str(&cli.global_args, args).await
        }
        Some(Command::Completions(CompletionsArgs { command })) => match command {
            CompletionsCommand::Print(args) => completions::cmd_print(args.shell),
            CompletionsCommand::Install(args) => completions::cmd_install(&args.shells),
        },
        Some(Command::Dash) => cmd_dash(&cli.global_args).await,
    }
}

/// Connect to the daemon, resolving the socket path from global args, and
/// refuse to proceed against a daemon of a different build
/// ([`ensure_version_match`]).
///
/// Costs a `GetVersion` round trip. The activation and the attach/exec
/// hand-offs skip it and fold the assertion into the RPC they already send.
pub async fn connect_daemon(global: &GlobalArgs) -> Result<client::Client, anyhow::Error> {
    let mut client = connect_daemon_unchecked(global).await?;
    ensure_version_match(&mut client).await?;
    Ok(client)
}

/// [`connect_daemon`] without the `GetVersion` gate.
///
/// For commands that must work when the pair is skewed: `min stop` is the
/// recovery the gate's own message prescribes, so gating it would leave no way
/// out. Also for the activation path, whose `CreateSession` carries the
/// assertion itself.
pub(crate) async fn connect_daemon_unchecked(
    global: &GlobalArgs,
) -> Result<client::Client, anyhow::Error> {
    let sock = client::resolve_socket_path(global.minimal_dir.as_deref(), global.use_minvmd())
        .context("Failed to resolve daemon socket path")?;

    client::Client::connect(&sock)
        .await
        .context("Failed to connect to minimald")
}

/// A session reference parsed from a CLI string: either a UUID or a name.
pub(crate) enum SessionLookup {
    Id(boxes::SessionId),
    Name(String),
}

impl SessionLookup {
    pub(crate) fn parse(s: &str) -> Self {
        match boxes::SessionId::parse_str(s) {
            Ok(id) => Self::Id(id),
            Err(_) => Self::Name(s.to_string()),
        }
    }
}

impl From<SessionLookup> for minimald_rpc::GetSessionRecordRequest {
    fn from(l: SessionLookup) -> Self {
        match l {
            SessionLookup::Id(id) => Self::Id(id),
            SessionLookup::Name(n) => Self::Name(n),
        }
    }
}

impl From<SessionLookup> for minimald_rpc::GetSessionPolicyRequest {
    fn from(l: SessionLookup) -> Self {
        match l {
            SessionLookup::Id(id) => Self::Id(id),
            SessionLookup::Name(n) => Self::Name(n),
        }
    }
}

/// Resolve a session by UUID, unique id prefix, or session name, for the
/// paths that must refuse a version-skewed daemon.
///
/// The lookup is the first RPC `min session attach` and `min session setup-zed`
/// make, so the gate rides on its reply instead of a `GetVersion` sent ahead.
/// The skew is reported ahead of a "no session found", because against the
/// wrong daemon the name is the less useful answer.
pub(crate) async fn resolve_session_version_gated(
    client: &mut client::Client,
    session: &str,
) -> Result<boxes::Record, anyhow::Error> {
    let resp = get_session_record(client, session).await?;
    ensure_version_reported(resp.daemon_version.as_deref())?;
    named_record(resp.record, session)
}

/// The `GetSessionRecord` round trip the resolvers share.
///
/// A name lookup that finds no record falls back to matching `session` as an
/// id prefix (see [`match_id_prefix`]), so the short id `min ls` prints
/// resolves. A prefix that matches several sessions is an error naming them.
/// One that matches none returns the empty reply.
pub(crate) async fn get_session_record(
    client: &mut client::Client,
    session: &str,
) -> Result<minimald_rpc::GetSessionRecordResponse, anyhow::Error> {
    use minimald_rpc::{GetSessionRecord, GetSessionRecordRequest, ListSessions};
    let lookup = SessionLookup::parse(session);
    let by_name = matches!(lookup, SessionLookup::Name(_));
    let resp = client
        .oneshot_rpc::<GetSessionRecord>(GetSessionRecordRequest::from(lookup))
        .await
        .context("GetSessionRecord RPC failed")?;
    if resp.record.is_some() || !by_name || !is_id_prefix(session) {
        return Ok(resp);
    }
    let listing = client
        .oneshot_rpc::<ListSessions>(())
        .await
        .context("ListSessions RPC failed")?;
    match match_id_prefix(&listing.sessions, session)? {
        Some(id) => client
            .oneshot_rpc::<GetSessionRecord>(GetSessionRecordRequest::Id(id))
            .await
            .context("GetSessionRecord RPC failed"),
        None => Ok(resp),
    }
}

/// Whether `s` is shaped like a session id prefix: 4 to 32 hex digits, with
/// dashes allowed between them.
pub(crate) fn is_id_prefix(s: &str) -> bool {
    let digits = s.chars().filter(|c| *c != '-').count();
    (4..=32).contains(&digits) && s.chars().all(|c| c == '-' || c.is_ascii_hexdigit())
}

/// Match `session` against the listed sessions: an exact name first, then a
/// name that matches ignoring ASCII case (the fold names are made unique
/// under), then a unique id prefix (compared without dashes, ignoring case).
/// A case-folded name that matches several sessions resolves to none of them,
/// not to an id prefix either. `None` when nothing matches or `session` is not prefix-shaped; an
/// error naming the candidates when the prefix matches more than one session.
pub(crate) fn match_id_prefix(
    entries: &[minimald_rpc::ListSessionsEntry],
    session: &str,
) -> Result<Option<boxes::SessionId>, anyhow::Error> {
    if let Some(entry) = entries.iter().find(|e| e.name.as_deref() == Some(session)) {
        return Ok(Some(entry.id));
    }
    let mut folded = entries.iter().filter(|e| {
        e.name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(session))
    });
    match (folded.next(), folded.next()) {
        (Some(entry), None) => return Ok(Some(entry.id)),
        (Some(_), Some(_)) => return Ok(None),
        _ => {}
    }
    if !is_id_prefix(session) {
        return Ok(None);
    }
    let prefix = session.replace('-', "").to_ascii_lowercase();
    let matches: Vec<&minimald_rpc::ListSessionsEntry> = entries
        .iter()
        .filter(|e| e.id.as_ref().simple().to_string().starts_with(&prefix))
        .collect();
    match matches.as_slice() {
        [] => Ok(None),
        [entry] => Ok(Some(entry.id)),
        several => {
            // `min ls` shows sessions cut to eight digits, but sessions made
            // close together share a long UUIDv7 prefix, so the refusal names
            // each candidate at the shortest length that keeps them distinct.
            let simples: Vec<String> = several
                .iter()
                .map(|e| e.id.as_ref().simple().to_string())
                .collect();
            let cut = (8..=32)
                .find(|&n| {
                    let prefixes: Vec<&str> = simples.iter().map(|s| &s[..n]).collect();
                    let mut seen = std::collections::HashSet::new();
                    prefixes.iter().all(|p| seen.insert(*p))
                })
                .unwrap_or(32);
            // Only a shortened id gets an ellipsis; a full id is not cut.
            let ellipsis = if cut < 32 { "…" } else { "" };
            let candidates: Vec<String> = several
                .iter()
                .zip(&simples)
                .map(|(entry, simple)| {
                    let mut candidate = format!("{}{ellipsis}", &simple[..cut]);
                    if let Some(name) = entry.name.as_deref() {
                        candidate.push_str(&format!(" ({name})"));
                    }
                    candidate
                })
                .collect();
            Err(AmbiguousIdPrefix(format!(
                "'{session}' matches sessions {}; use more characters",
                candidates.join(", ")
            ))
            .into())
        }
    }
}

/// An id prefix that matches more than one session. Typed so a caller can tell it from a
/// failed RPC.
#[derive(Debug)]
pub(crate) struct AmbiguousIdPrefix(String);

impl std::fmt::Display for AmbiguousIdPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AmbiguousIdPrefix {}

pub(crate) fn named_record(
    record: Option<boxes::Record>,
    session: &str,
) -> Result<boxes::Record, anyhow::Error> {
    record.ok_or_else(|| BoxNotFound(format!("No session found matching '{session}'")).into())
}

/// A box name that resolved to no box a command can reach. Typed so a caller can tell the
/// miss from a failed RPC: the selected VM's own miss ([`named_record`]), no running VM
/// holding the name ([`no_running_vm_has_box`]), or the box on a stopped VM
/// ([`box_on_stopped_vm`]).
#[derive(Debug)]
pub(crate) struct BoxNotFound(pub(crate) String);

impl std::fmt::Display for BoxNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BoxNotFound {}

/// A box name that more than one VM holds, running or stopped, with no `--vm` to pick one.
/// Typed so a caller can tell the ambiguity from a failed RPC.
#[derive(Debug)]
pub(crate) struct AmbiguousBoxName(pub(crate) String);

impl std::fmt::Display for AmbiguousBoxName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AmbiguousBoxName {}

/// The refusal for a box name no running VM holds, on a host with more than
/// one VM. `example` is the command the user ran after `min`, such as
/// `session policy beta`.
pub(crate) fn no_running_vm_has_box(name: &str, example: &str) -> String {
    format!(
        "no running VM has a box named '{name}'. A box on another VM is named with --vm, \
         for example: min --vm <vm> {example}"
    )
}

/// The refusal for a box name only a stopped VM's persisted records hold.
/// `min --vm <vm> session attach <box>` starts that VM, because `ensure_daemon`
/// spawns the selected VM's `minvmd`.
pub(crate) fn box_on_stopped_vm(name: &str, vm: &str) -> String {
    format!(
        "box '{name}' is on VM '{vm}', which is stopped. \
         Start it with: min --vm {vm} session attach {name}"
    )
}

/// The box `name` resolved across every VM once the selected VM's daemon
/// missed it with `selected`: the VM that owns it, published as this
/// process's VM, as `--vm` would have.
///
/// No VM owns it: the selected VM's own error, unless that error is the miss
/// itself on a host with more than one VM and no `--vm`. Then the refusal
/// shows `--vm` on `example` ([`no_running_vm_has_box`]). A box only a stopped
/// VM holds is refused by the resolution itself ([`box_on_stopped_vm`]).
pub(crate) async fn resolve_box_on_another_vm(
    global: &GlobalArgs,
    name: &str,
    example: &str,
    selected: anyhow::Error,
) -> Result<crate::attach::ResolvedBoxVm, anyhow::Error> {
    if let Some(resolved) = crate::attach::resolve_box_vm(global, name).await? {
        // Everything keyed on the VM's name (the VM host control socket, the answerer beside
        // it) must be the owning VM's. The enumeration validated the name.
        let _ = client::set_vm_name(&resolved.vm);
        return Ok(resolved);
    }
    if global.vm.is_none()
        && selected.downcast_ref::<BoxNotFound>().is_some()
        && several_vms(global)
    {
        return Err(BoxNotFound(no_running_vm_has_box(name, example)).into());
    }
    Err(selected)
}

/// Refuse a hit on the selected VM when another VM holds the same name, with an
/// [`AmbiguousBoxName`]. With `--vm`, or on a host with one VM, nothing else can
/// hold the name, and no lookup runs. `selected` is the record the selected VM's
/// daemon returned.
pub(crate) async fn ensure_selected_holds_box_alone(
    global: &GlobalArgs,
    name: &str,
    selected: &boxes::Record,
) -> Result<(), anyhow::Error> {
    if global.vm.is_some() || !several_vms(global) {
        return Ok(());
    }
    match crate::attach::resolve_box_vm(global, name).await? {
        // The walk found one holder. It is the selected VM when its record is
        // the one the selected daemon returned.
        Some(resolved) if resolved.record.id != selected.id => Err(AmbiguousBoxName(format!(
            "box name '{name}' exists on more than one VM ({}, {}); \
             name the one you mean with --vm",
            client::vm_name(),
            resolved.vm
        ))
        .into()),
        // The selected VM is the only holder, or its probe in the walk did
        // not answer and no other VM holds the name.
        _ => Ok(()),
    }
}

/// Whether this host has more than one VM, running or not: only then can a
/// box be on a VM other than the selected one.
fn several_vms(global: &GlobalArgs) -> bool {
    client::enumerate_vm_sockets(global.minimal_dir.as_deref(), global.use_minvmd())
        .is_ok_and(|vms| vms.len() > 1)
}

/// `ListSessions` with the daemon's build asserted off the same reply, for the
/// paths that go on to attach or activate. See [`resolve_session_version_gated`].
pub(crate) async fn list_sessions_version_gated(
    client: &mut client::Client,
) -> Result<minimald_rpc::ListSessionsResponse, anyhow::Error> {
    use minimald_rpc::ListSessions;
    let resp = client
        .oneshot_rpc::<ListSessions>(())
        .await
        .context("ListSessions RPC failed")?;
    ensure_version_reported(resp.daemon_version.as_deref())?;
    Ok(resp)
}

pub(crate) fn ensure_daemon(global: &GlobalArgs) -> Result<(), anyhow::Error> {
    autospawn::ensure_daemon_running(global.use_minvmd(), global.minimal_dir.as_deref())
        .map_err(daemon_start_error)
}

/// A refusal of a newer box state is the whole message: it is not a daemon
/// fault, so it takes no "Failed to ensure" lead.
fn daemon_start_error(error: std::io::Error) -> anyhow::Error {
    if autospawn::is_state_refusal(&error) {
        anyhow::Error::new(error)
    } else {
        anyhow::Error::new(error).context("Failed to ensure the minimald daemon is running")
    }
}

pub(crate) fn confirm(question: &str, default: bool) -> Result<bool, anyhow::Error> {
    let prompt = if default { "[Y/n]" } else { "[y/N]" };
    eprint!("{question} {prompt} ");
    std::io::stderr().flush().ok();

    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .context("reading stdin")?;
    let trimmed = input.trim();
    Ok(if trimmed.is_empty() {
        default
    } else {
        trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
    })
}

/// The environment variable a shell sets to ask `min` for completions.
///
/// Both ends have to agree: the shim rendered by [`completions::cmd_print`]
/// sets it, and the `CompleteEnv` call in `main.rs` reads it.
pub const COMPLETE_VAR: &str = "COMPLETE";

/// Whether the operator can be prompted interactively. The prompt renders on
/// stderr and reads keypresses from stdin, so both must be terminals. With
/// either redirected the `--no-prompt` path runs, because a prompt on a pipe
/// hangs and then aborts with a less helpful error than the `--no-prompt`
/// snippet.
pub(crate) fn can_prompt_interactively() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Run the user policy and hooks over the daemon's pending items and produce
/// the wire verdict plus the final policy after any hook mutations. Does not
/// talk to the daemon.
///
/// `hooks` decides what happens when the policy cannot auto-decide an item
/// (see [`crate::prompt`]).
///
/// Split from [`submit_verdict_and_wait`] because `NoPromptHook` fake-approves
/// every item, so its verdict must be intercepted before it is submitted.
pub(crate) fn compute_verdict(
    response: boxes::wire::request::ContributionResponse,
    policy: boxes::core::policy::UserPolicy,
    options: boxes::core::compose::ComposeOptions,
    hooks: &dyn boxes::core::hooks::PolicyHooks,
) -> Result<
    (
        boxes::wire::request::ContributionVerdict,
        boxes::core::policy::UserPolicy,
    ),
    boxes::core::compose::ComposeError,
> {
    boxes::client::handler::handle_response(response, &[], policy, hooks, options, &|name| {
        std::env::var(name)
    })
}

/// Ship the verdict to the daemon and wait for `Active`. Every failure path
/// has to `send_abort` first, or the daemon stays parked in `Draft{pending}`
/// and leaks the session slot.
pub(crate) async fn submit_verdict_and_wait(
    client: &mut client::Client,
    session_id: boxes::SessionId,
    verdict: boxes::wire::request::ContributionVerdict,
) -> Result<boxes::SessionId, anyhow::Error> {
    use boxes::wire::request::BoxStep;
    use minimald_rpc::SubmitVerdict;

    let resp = match client.oneshot_rpc::<SubmitVerdict>(verdict).await {
        Ok(r) => r,
        Err(e) => {
            send_abort(client, session_id).await;
            return Err(e).context("SubmitVerdict RPC failed");
        }
    };
    let step = match resp {
        minimald_rpc::Errorable::Ok(s) => s,
        minimald_rpc::Errorable::Err { error } => {
            send_abort(client, session_id).await;
            bail!("{error}");
        }
    };
    match step {
        BoxStep::Materialized { id } => Ok(id),
        BoxStep::Fault { error } => {
            send_abort(client, session_id).await;
            bail!("{error}");
        }
    }
}

/// Gate, then submit, then return the finalized id, the policy and the approved
/// daemon-side attachments to upload. Any gating failure aborts the daemon-side
/// session before propagating.
pub(crate) async fn drive_pending_to_active(
    client: &mut client::Client,
    response: boxes::wire::request::ContributionResponse,
    policy: boxes::core::policy::UserPolicy,
    options: boxes::core::compose::ComposeOptions,
    hooks: &dyn boxes::core::hooks::PolicyHooks,
    project_dir: &camino::Utf8Path,
) -> Result<
    (
        boxes::SessionId,
        boxes::core::policy::UserPolicy,
        Vec<(std::path::PathBuf, paths::SandboxRelPath)>,
    ),
    anyhow::Error,
> {
    let session_id = response.session_id;
    let (verdict, final_policy) = match compute_verdict(response, policy, options, hooks) {
        Ok(v) => v,
        Err(e) => {
            send_abort(client, session_id).await;
            // Declining at the prompt is not a broken project: only a
            // genuine compose failure gets the directory-led message.
            use boxes::core::compose::ComposeError;
            match e {
                ComposeError::Aborted | ComposeError::Denied { .. } => bail!("{e}"),
                _ => bail!(composition_failure_message(project_dir, &e.to_string())),
            }
        }
    };
    // Taken before submit consumes the verdict, to avoid cloning the whole wire type.
    let approved_attachments: Vec<_> = approved_attachments_from_verdict(&verdict).collect();
    let id = submit_verdict_and_wait(client, session_id, verdict).await?;
    Ok((id, final_policy, approved_attachments))
}

/// The sandbox destinations of every `Approved` attachment verdict. `Ignored` and
/// `Denied` verdicts contribute nothing, so they are not uploaded.
pub(crate) fn approved_attachments_from_verdict(
    verdict: &boxes::wire::request::ContributionVerdict,
) -> impl Iterator<Item = (std::path::PathBuf, paths::SandboxRelPath)> + '_ {
    verdict.attachments.iter().filter_map(|v| match v {
        boxes::wire::policy::WireAttachmentVerdict::Approved {
            host_path,
            destination,
            ..
        } => Some((
            host_path.as_utf8_path().as_std_path().to_path_buf(),
            destination.clone(),
        )),
        boxes::wire::policy::WireAttachmentVerdict::Ignored { .. }
        | boxes::wire::policy::WireAttachmentVerdict::Denied { .. } => None,
    })
}

/// Best-effort `AbortSession` for a `Pending` session the client will not finalize.
pub(crate) async fn send_abort(client: &mut client::Client, session_id: boxes::SessionId) {
    use minimald_rpc::AbortSession;
    match client
        .oneshot_rpc::<AbortSession>(minimald_rpc::AbortSessionRequest { id: session_id })
        .await
    {
        Ok(minimald_rpc::Errorable::Ok(_)) => {}
        Ok(minimald_rpc::Errorable::Err { error }) => {
            eprintln!(
                "warning: could not cancel the unfinished session {session_id}: {error}; \
                 run `min box rm --force {session_id}` to remove it"
            );
        }
        Err(e) => {
            eprintln!(
                "warning: could not cancel the unfinished session {session_id}: {e}; \
                 run `min box rm --force {session_id}` to remove it"
            );
        }
    }
}

/// Best-effort destroy for a `Materializing` session the client could not
/// finalize. Unlike `AbortSession`, `DestroySession` works on any status past
/// `Pending`. Errors are printed, not propagated, because the caller is already
/// reporting a primary error.
///
/// Bounded by a timeout, because the conditions that caused the primary error
/// (wedged daemon, half-open SSH channel, a guest that never answers) can make
/// the RPC hang and swallow that error.
///
/// With `only_if_unfinalized` the daemon keeps a session that finished after
/// all, and the answer says which it did: see [`cleanup_after_failed_finalize`].
pub(crate) async fn best_effort_destroy(
    client: &mut client::Client,
    session_id: boxes::SessionId,
    only_if_unfinalized: bool,
) -> minimal_client::box_registration::CleanupOutcome {
    use minimal_client::box_registration::CleanupOutcome;
    if only_if_unfinalized {
        return cleanup_after_failed_finalize(client, session_id).await;
    }
    /// Well above a healthy `DestroySession` (single-digit milliseconds on a UDS).
    const DESTROY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    use minimald_rpc::DestroySession;
    let call = client.oneshot_rpc::<DestroySession>(minimald_rpc::DestroySessionRequest {
        id: session_id,
        only_if_unfinalized: false,
    });
    match tokio::time::timeout(DESTROY_TIMEOUT, call).await {
        Ok(Ok(minimald_rpc::Errorable::Ok(_))) => return CleanupOutcome::Destroyed,
        Ok(Ok(minimald_rpc::Errorable::Err { error })) => {
            eprintln!(
                "warning: could not remove the unfinished session {session_id}: {error}; \
                 run `min box rm --force {session_id}` to remove it"
            );
        }
        Ok(Err(e)) => {
            eprintln!(
                "warning: could not remove the unfinished session {session_id}: {e}; \
                 run `min box rm --force {session_id}` to remove it"
            );
        }
        Err(_) => {
            eprintln!(
                "warning: could not remove the unfinished session {session_id}: the \
                 daemon did not answer within {DESTROY_TIMEOUT:?}; the session may \
                 still exist; run `min box rm --force {session_id}` to remove it",
            );
        }
    }
    CleanupOutcome::Unknown
}

/// The cleanup after an activation the client gave up on: a conditional
/// destroy, waited for until the daemon answers. It queues behind any finalize
/// still running, which a stalled fetch can hold for minutes, and only its
/// answer says whether a box is live behind the registration's row. A timer
/// would have to guess, and a wrong guess either withdraws a live box's row or
/// leaves a removed session's row published with nothing able to withdraw it.
/// So past `NOTE_AFTER` the client says what it is waiting for, and waits on.
///
/// A Ctrl-C stops the wait, not the destroy: the daemon finishes it, keeping
/// the session if its activation completed and removing it otherwise. A
/// session with a destroy in flight is hidden from reads, so the client cannot
/// tell which, and the outcome is [`Unknown`](CleanupOutcome::Unknown): the row
/// stays and the user is told how to see what became of it.
async fn cleanup_after_failed_finalize(
    client: &mut client::Client,
    session_id: boxes::SessionId,
) -> minimal_client::box_registration::CleanupOutcome {
    use minimal_client::box_registration::CleanupOutcome;
    use minimald_rpc::DestroySession;
    const NOTE_AFTER: std::time::Duration = std::time::Duration::from_secs(30);
    /// The daemon bounds neither the finalize this destroy waits behind nor the
    /// destroy, and a client RPC's usual 60 s would turn a finalize still
    /// running into "unknown" and keep a row the daemon may then orphan. The
    /// user's Ctrl-C is the bound. This only keeps the timer finite.
    const CLEANUP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
    /// With no terminal on stdin (CI, a script) nobody presses Ctrl-C, so
    /// the wait is bounded here instead and ends unknown: the row stays, the
    /// daemon still settles the session, and the warning says how to see
    /// what became of it.
    const UNATTENDED_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15 * 60);
    let deadline = if std::io::stdin().is_terminal() {
        CLEANUP_DEADLINE
    } else {
        UNATTENDED_DEADLINE
    };
    let answer = {
        let call = client.oneshot_rpc_with_deadline::<DestroySession>(
            minimald_rpc::DestroySessionRequest {
                id: session_id,
                only_if_unfinalized: true,
            },
            deadline,
        );
        tokio::pin!(call);
        let note = tokio::time::sleep(NOTE_AFTER);
        tokio::pin!(note);
        let mut noted = false;
        loop {
            tokio::select! {
                answer = &mut call => break Some(answer),
                () = &mut note, if !noted => {
                    noted = true;
                    eprintln!(
                        "note: waiting for the daemon to finish or remove session {session_id}: \
                         its activation is still running. Press Ctrl-C to stop waiting; the \
                         daemon still finishes or removes the session on its own"
                    );
                }
                _ = tokio::signal::ctrl_c() => break None,
            }
        }
    };
    match answer {
        Some(Ok(minimald_rpc::Errorable::Ok(resp))) if resp.kept => {
            eprintln!(
                "note: the session {session_id} finished activating after this client gave \
                 up on it, so it was kept: it is live (`min ls`)"
            );
            CleanupOutcome::Kept
        }
        Some(Ok(minimald_rpc::Errorable::Ok(_))) => CleanupOutcome::Destroyed,
        // Already gone: a concurrent `min session destroy` removed it first, and nothing
        // runs behind the row. Kept, the row could never be removed.
        Some(Ok(minimald_rpc::Errorable::Err { error }))
            if error.starts_with(minimald_rpc::UNKNOWN_SESSION_ID_LEAD) =>
        {
            CleanupOutcome::Destroyed
        }
        Some(Ok(minimald_rpc::Errorable::Err { error })) => {
            eprintln!(
                "warning: could not remove the unfinished session {session_id}: {error}; \
                 check `min ls`, and run `min box rm --force {session_id}` to remove it"
            );
            CleanupOutcome::Unknown
        }
        Some(Err(e)) => {
            eprintln!(
                "warning: could not remove the unfinished session {session_id}: {e}; \
                 check `min ls`, and run `min box rm --force {session_id}` to remove it"
            );
            CleanupOutcome::Unknown
        }
        None => {
            eprintln!(
                "warning: stopped waiting for session {session_id}; the daemon is still \
                 finishing or removing it. `min ls` shows which once it is done, and `min \
                 box rm --force {session_id}` removes it if it is still there"
            );
            CleanupOutcome::Unknown
        }
    }
}

/// The collision check keys on the `--ingress` external port, so a different external port is
/// the way out.
fn shared_port_collision_warning(collision: &minimald_rpc::SharedPortCollision) -> String {
    format!(
        "warning: port {} is already used by {}, so this box does not \
         get it. To use the port, create one of the two boxes again \
         with a different external port, e.g. --ingress <other>:<internal>.",
        collision.port, collision.held_by
    )
}

/// Upload the composition's attachments and external hook scripts and finalize
/// the session. The session is `Materializing` at entry and `Active` on
/// success. On failure it is left in `Materializing` and the caller destroys it.
///
/// Both uploads precede `FinalizeSession`, which gates on each upload's
/// ready-marker, so a session is not attachable while either is missing.
///
/// `hook_budget` is the summed declared timeout of the `on_activate` hooks the
/// daemon runs inside `FinalizeSession`. It extends the call's deadline so a
/// longer hook is not cut short.
pub(crate) async fn upload_and_finalize(
    client: &mut client::Client,
    session_id: boxes::SessionId,
    attachments: &[(std::path::PathBuf, paths::SandboxRelPath)],
    hook_scripts: &[boxes::client::hookscripts::StagedScript],
    hook_budget: std::time::Duration,
) -> Result<(), anyhow::Error> {
    client
        .upload_attachments(session_id, attachments)
        .await
        .context("Failed to upload composition attachments")?;

    client
        .upload_hook_scripts(session_id, hook_scripts)
        .await
        .context("Failed to upload lifecycle hook scripts")?;

    use minimald_rpc::{FinalizeSession, FinalizeSessionRequest};
    let resp = client
        .oneshot_rpc_with_hook_budget::<FinalizeSession>(
            FinalizeSessionRequest {
                session_id,
                report_shared_port_collisions: true,
            },
            hook_budget,
        )
        .await
        .context("FinalizeSession RPC failed")?;
    match resp {
        minimald_rpc::Errorable::Ok(ok) => {
            // An activate hook runs headlessly, so without this the only trace of it is the
            // daemon log.
            for hook in &ok.activate_hooks {
                match hook.description.as_deref() {
                    Some(d) => eprintln!("Ran activation hook from {}: {d}", hook.declared_by),
                    None => eprintln!("Ran activation hook from {}", hook.declared_by),
                }
                // The description is an author-supplied label. The captured output is what the
                // hook said. It goes to stderr because stdout is reserved for the bare session id.
                if !hook.output.is_empty() {
                    eprint!("{}", hook.output);
                    if !hook.output.ends_with('\n') {
                        eprintln!();
                    }
                }
            }
            if ok.package_check_skipped {
                eprintln!(
                    "warning: this project's package names were not checked (the \
                     check timed out or could not run; the daemon log says \
                     which). The box was created; an \
                     unknown package name shows up as an error the first time a \
                     command runs in it."
                );
            }
            // Another box at the same shared loopback address holds this port, so this box
            // yields the forward. Without this line the only trace is the daemon log.
            for collision in &ok.shared_port_collisions {
                eprintln!("{}", shared_port_collision_warning(collision));
            }
            Ok(())
        }
        // The refusal can be a bare OS string from the record write or the composition
        // check, so the client names the stage.
        minimald_rpc::Errorable::Err { error } => {
            bail!("could not finish activating the session: {error}");
        }
    }
}

/// Guard that tears down a half-built session if the user interrupts the
/// activation with Ctrl-C.
///
/// At the composition-gating prompt inquire (crossterm raw mode) returns a
/// Ctrl-C as an error, so [`drive_pending_to_active`] runs its abort cleanup.
/// In the non-prompt phases a Ctrl-C is a plain SIGINT, which would kill `min`
/// before that cleanup and leave the daemon holding a `Pending` session that
/// blocks its name. [`arm_activation_interrupt`] installs a SIGINT handler that
/// best-effort `AbortSession`s the session over a fresh connection, because the
/// activation borrows the primary one, then exits. The daemon's
/// connection-close reap is the backstop.
///
/// Dropping the guard cancels the handler, so a Ctrl-C once the session is
/// `Active` does not tear it down.
pub(crate) struct ActivationInterrupt {
    task: tokio::task::JoinHandle<()>,
    /// The id a `host_ip` registration handed back, which the handler's
    /// withdrawal carries ([`Self::withdraw_host_ip_name_as`]).
    host_ip_box_id: std::sync::Arc<std::sync::OnceLock<minimald_rpc::BoxId>>,
}

impl ActivationInterrupt {
    /// Gives the handler the id a `host_ip` registration handed back. A
    /// `host_ip` record carries no address pair, so without the id a Ctrl-C
    /// withdraws nothing and the host keeps the box's name until its bound
    /// expires.
    pub(crate) fn withdraw_host_ip_name_as(&self, box_id: minimald_rpc::BoxId) {
        let _ = self.host_ip_box_id.set(box_id);
    }
}

/// The Ctrl-C handler's withdrawal for the aborted box's `record`: its row
/// by the pair off the record, or a `host_ip` box's name by the id its
/// registration handed back (`slot`). A `host_ip` record has no pair, so
/// the id is what withdraws its name.
///
/// A `host_ip` box is retired first. The handler exits the process, so the
/// activation's `HostIpResidency` never drops, and the box's rules and lane
/// declaration would stay in the host gate's union.
async fn withdraw_interrupted_box(
    control_sock: Option<PathBuf>,
    record: &boxes::Record,
    slot: &std::sync::OnceLock<minimald_rpc::BoxId>,
) {
    if record.network == boxes::NetworkMode::HostNet {
        retire_host_ip_box_with_vm_host(control_sock.clone(), record.id, HostIpBoxEnd::Destroyed)
            .await;
    }
    withdraw_box_row(
        control_sock,
        record.name.as_deref(),
        record.box_addresses,
        slot.get().copied(),
    )
    .await;
}

impl Drop for ActivationInterrupt {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) fn arm_activation_interrupt(
    global: &GlobalArgs,
    session_id: boxes::SessionId,
) -> ActivationInterrupt {
    let sock = client::resolve_socket_path(global.minimal_dir.as_deref(), global.use_minvmd());
    // Resolved here because the borrow must not cross the spawn. Keyed on the host kind, not
    // on `use_minvmd()`, which reads only the Linux provider choice: on macOS every invocation
    // is minvmd-backed with no provider chosen, so keying on the choice would leave that
    // host's box row published after a Ctrl-C.
    let control_sock =
        vm_host_control_sock(daemon_host_kind(global), global.minimal_dir.as_deref());
    let host_ip_box_id = std::sync::Arc::new(std::sync::OnceLock::new());
    let withdrawal_id = std::sync::Arc::clone(&host_ip_box_id);
    let task = tokio::spawn(async move {
        // Only the first Ctrl-C is intercepted; a second falls through to
        // the default disposition so a wedged cleanup can still be killed.
        if tokio::signal::ctrl_c().await.is_err() {
            return;
        }
        eprintln!("\nAborting activation; cleaning up session {session_id}…");
        // Not version-gated: the activation already cleared the gate, and a cleanup that
        // refuses to run orphans the session.
        if let Ok(sock) = sock
            && let Ok(mut client) = client::Client::connect(&sock).await
        {
            use minimald_rpc::{AbortSession, AbortSessionRequest};
            // The record is fetched before the abort, which may take it with the session. It
            // carries the pair whose row is withdrawn after the abort. A session that
            // registered no box (a task session, a native host) holds no pair, and the
            // withdrawal stays silent for it.
            let row = get_session_record(&mut client, &session_id.to_string())
                .await
                .ok()
                .and_then(|resp| resp.record);
            let _ = client
                .oneshot_rpc::<AbortSession>(AbortSessionRequest { id: session_id })
                .await;
            if let Some(record) = row {
                withdraw_interrupted_box(control_sock, &record, &withdrawal_id).await;
            }
        }
        std::process::exit(130);
    });
    ActivationInterrupt {
        task,
        host_ip_box_id,
    }
}

/// The user-facing text for a session that could not be composed, by either
/// route: a refused `ConfigureLoadout` or failed gating of what it sent back.
/// The underlying error often names an internal step the caller never asked
/// for (a package server, a git lock), so the directory leads and that text
/// follows. The cause may not implicate the project configuration, so the
/// remedy is conditional. Shared with `min task run` (`crate::task`).
pub(crate) fn composition_failure_message(project_dir: &camino::Utf8Path, error: &str) -> String {
    format!(
        "Cannot start a session for {project_dir}: composing a session environment from \
         that directory's project configuration failed, so no session was activated. If \
         the cause below names the project configuration, fix it there; otherwise re-run.\
         \n\ncause: {error}"
    )
}

/// The refusal for pending items a non-interactive start cannot ask about.
/// The cause is the first of `--no-prompt`, `--no-input`, then a stdin or
/// stderr that is not a terminal ([`can_prompt_interactively`]). Shared with
/// `min task run`, which has no `--no-prompt` and passes `false`.
pub(crate) fn approval_refusal_message(
    count: usize,
    no_prompt: bool,
    no_input: bool,
    policy_path: &std::path::Path,
    snippet: &str,
) -> String {
    let cause = if no_prompt {
        "--no-prompt was set"
    } else if no_input {
        "--no-input was set"
    } else {
        "stdin/stderr is not a terminal"
    };
    let s = if count == 1 { "" } else { "s" };
    format!(
        "{count} item{s} would require interactive approval, but {cause}.\n\n\
         Add the following to {}:\n\n{snippet}\n\
         Then re-run this command.",
        policy_path.display(),
    )
}

/// The text for a session-creating RPC that failed because the daemon was
/// shutting down, the `min stop` race. The raw chain beneath reads like an
/// internal error, so the race is named in plain language, without the RPC's
/// name. The debug log keeps the raw error.
///
/// The wire carries only the daemon's stderr text, so the match is exact: the
/// error must be the client's daemon-side failure for this very RPC whose
/// whole daemon message is the refusal. An error that merely ends with the same
/// words, or wraps them in other causes, is not reworded. Any other failure
/// keeps the chain.
pub(crate) fn session_rpc_failed(rpc: SessionRpc, error: anyhow::Error) -> anyhow::Error {
    if error.chain().count() == 1 && error.to_string() == shutdown_refusal_text(rpc) {
        tracing::debug!(rpc = rpc.name(), error = %format!("{error:#}"), "refused: the daemon is shutting down");
        return anyhow::anyhow!(rpc.shutdown_race_message());
    }
    error.context(format!("{} RPC failed", rpc.display_name()))
}

/// The exact error `minimal_client`'s oneshot RPC raises when the daemon
/// refuses `rpc` because it is shutting down: the client's daemon-side
/// prefix, then the daemon's `ConnectionError::Internal` rendering of
/// [`minimald_rpc::SHUTDOWN_REFUSAL`].
fn shutdown_refusal_text(rpc: SessionRpc) -> String {
    format!(
        "{} RPC failed on the daemon side: Internal error: {}",
        rpc.name(),
        minimald_rpc::SHUTDOWN_REFUSAL
    )
}

/// The two session-creating RPCs [`session_rpc_failed`] words a failure of.
/// A refused `CreateSession` created nothing, while a refused `ConfigureLoadout`
/// leaves the session created but never started, and the daemon deletes it when
/// it starts again.
#[derive(Clone, Copy)]
pub(crate) enum SessionRpc {
    CreateSession,
    ConfigureLoadout,
}

impl SessionRpc {
    /// The wire name of this RPC, from the [`minimald_rpc::OneshotSshRpc::NAME`]
    /// constant the client's `oneshot_rpc_within` uses in its `bail!`, so the
    /// match in [`shutdown_refusal_text`] cannot drift from what the client sends.
    fn name(self) -> &'static str {
        match self {
            SessionRpc::CreateSession => {
                <minimald_rpc::CreateSession as minimald_rpc::OneshotSshRpc>::NAME
            }
            SessionRpc::ConfigureLoadout => {
                <minimald_rpc::ConfigureLoadout as minimald_rpc::OneshotSshRpc>::NAME
            }
        }
    }

    /// The name for user-facing wrapping (`"… RPC failed"`), without the
    /// subsystem prefix the wire name carries.
    fn display_name(self) -> &'static str {
        self.name()
            .strip_prefix(minimald_rpc::RPC_SUBSYSTEM_PREFIX)
            .unwrap_or(self.name())
    }

    fn shutdown_race_message(self) -> &'static str {
        match self {
            SessionRpc::CreateSession => {
                "The daemon was shutting down, so no session was created. \
                 Run the command again once the daemon is running."
            }
            SessionRpc::ConfigureLoadout => {
                "The daemon was shutting down, so the session was created but not \
                 started; the daemon removes it when it starts again. \
                 Run the command again once the daemon is running."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{SessionRpc, session_rpc_failed};

    #[test]
    fn a_state_refusal_prints_without_the_daemon_lead() {
        let refusal = format!(
            "{}/home/u/.local/state/minimal. That state has format version 2. This min reads \
             format version 1 or older, and it changed nothing. Install the newer min, then \
             run your command again.",
            boxes::store::NEWER_STATE_FORMAT_LEAD
        );
        let error = super::daemon_start_error(std::io::Error::other(
            crate::autospawn::StateRefusal(refusal.clone()),
        ));
        assert_eq!(format!("{error:#}"), refusal);

        let error =
            super::daemon_start_error(std::io::Error::other("minimald run --detach failed"));
        assert_eq!(
            format!("{error:#}"),
            "Failed to ensure the minimald daemon is running: minimald run --detach failed"
        );
    }

    #[test]
    fn the_native_boxes_notice_skips_helpers() {
        use clap::Parser as _;
        let command = |args: &[&str]| {
            crate::Cli::try_parse_from(std::iter::once("min").chain(args.iter().copied()))
                .unwrap()
                .command
        };
        assert!(super::shows_native_boxes_notice(command(&["ls"]).as_ref()));
        assert!(super::shows_native_boxes_notice(
            command(&["session", "attach", "web"]).as_ref()
        ));
        assert!(!super::shows_native_boxes_notice(
            command(&["proxy"]).as_ref()
        ));
        assert!(!super::shows_native_boxes_notice(
            command(&["complete-session-str"]).as_ref()
        ));
        assert!(!super::shows_native_boxes_notice(
            command(&["dirs"]).as_ref()
        ));
        assert!(!super::needs_provider(
            command(&["proxy", "--socket", "/s"]).as_ref()
        ));
        assert!(super::needs_provider(command(&["proxy"]).as_ref()));
    }

    #[tokio::test]
    async fn interrupted_host_ip_activation_withdraws_its_name_by_id() {
        use std::io::{BufRead as _, Write as _};
        let dir = tempfile::TempDir::new().unwrap();
        let control_sock = dir.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&control_sock).unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            loop {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = std::io::BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let request: minimald_rpc::BoxControlRequest =
                    serde_json_lenient::from_str(line.trim())
                        .expect("the request is the wire type");
                let (answer, last) = match &request {
                    minimald_rpc::BoxControlRequest::RetireHostIpBox(retire) => (
                        serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::HostIpBox {
                            session_id: retire.session_id,
                            resident: false,
                        })
                        .unwrap(),
                        false,
                    ),
                    _ => (
                        "{\"switch_address\":\"0.0.0.0\",\"loopback_address\":\"0.0.0.0\"}"
                            .to_string(),
                        true,
                    ),
                };
                reader
                    .get_mut()
                    .write_all(format!("{answer}\n").as_bytes())
                    .unwrap();
                requests.push(request);
                if last {
                    return requests;
                }
            }
        });
        let minted = minimald_rpc::BoxId::from_bytes(*b"0123456789abcdef");
        let guard = super::ActivationInterrupt {
            task: tokio::spawn(async {}),
            host_ip_box_id: std::sync::Arc::new(std::sync::OnceLock::new()),
        };
        guard.withdraw_host_ip_name_as(minted);
        let record = boxes::Record {
            id: boxes::SessionId::from_bytes(minted.to_bytes()),
            name: Some("web".to_string()),
            username: None,
            project_path: paths::HostAbsPath::try_new("/p").unwrap(),
            network: boxes::NetworkMode::HostNet,
            policy: boxes::BoxPolicy {
                egress: None,
                ingress: None,
                credentialed_upstream: None,
                quic443: None,
            },
            status: boxes::BoxState::default(),
            reason: None,
            exit_code: None,
            signal: None,
            hooks_enabled: true,
            box_addresses: None,
            task_addresses: Vec::new(),
            host_ip_enforcement: None,
            box_id: None,
            host_row_bound: false,
            bound_ports: std::collections::BTreeSet::new(),
            ends_with_run: false,
            sealed_deliveries: Vec::new(),
            infrastructure_cas: Vec::new(),
            host_trusted_cas: Vec::new(),
            box_type: None,
            parent: None,
            project_root: None,
            attrs: Default::default(),
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::Written,
            created_before_0_8: false,
        };
        super::withdraw_interrupted_box(Some(control_sock), &record, &guard.host_ip_box_id).await;
        let requests = server.join().unwrap();
        let [retire, withdraw] =
            <[_; 2]>::try_from(requests).expect("the handler sends a retire, then a withdrawal");
        let minimald_rpc::BoxControlRequest::RetireHostIpBox(retire) = retire else {
            panic!("the box is retired before its name is withdrawn: {retire:?}");
        };
        assert_eq!(
            retire.session_id, record.id,
            "the retire is for the aborted box"
        );
        let minimald_rpc::BoxControlRequest::Withdraw(request) = withdraw else {
            panic!("the name goes by the withdraw verb: {withdraw:?}");
        };
        assert_eq!(request.name, "web");
        assert_eq!(
            request.box_id,
            Some(minted),
            "the withdrawal carries the id"
        );
        assert_eq!(request.switch_address, std::net::Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn a_shutdown_raced_create_names_the_lost_race() {
        let raw = anyhow::anyhow!(
            "{} RPC failed on the daemon side: Internal error: {}",
            <minimald_rpc::CreateSession as minimald_rpc::OneshotSshRpc>::NAME,
            minimald_rpc::SHUTDOWN_REFUSAL
        );
        let error = session_rpc_failed(SessionRpc::CreateSession, raw);
        assert_eq!(
            error.to_string(),
            "The daemon was shutting down, so no session was created. \
             Run the command again once the daemon is running."
        );
        assert!(error.source().is_none());
        assert!(!format!("{error:#}").contains("RPC"));
    }

    #[test]
    fn a_shutdown_raced_configure_says_the_session_was_not_started() {
        let raw = anyhow::anyhow!(
            "{} RPC failed on the daemon side: Internal error: {}",
            <minimald_rpc::ConfigureLoadout as minimald_rpc::OneshotSshRpc>::NAME,
            minimald_rpc::SHUTDOWN_REFUSAL
        );
        let error = session_rpc_failed(SessionRpc::ConfigureLoadout, raw);
        assert_eq!(
            error.to_string(),
            "The daemon was shutting down, so the session was created but not \
             started; the daemon removes it when it starts again. \
             Run the command again once the daemon is running."
        );
    }

    #[test]
    fn an_unrelated_error_ending_with_the_marker_is_not_reworded() {
        let unrelated = anyhow::anyhow!(
            "upload workspace: peer said {}",
            minimald_rpc::SHUTDOWN_REFUSAL
        );
        let error = session_rpc_failed(SessionRpc::CreateSession, unrelated);
        assert_eq!(error.to_string(), "CreateSession RPC failed");

        let other_rpc = anyhow::anyhow!(
            "{} RPC failed on the daemon side: Internal error: {}",
            <minimald_rpc::ConfigureLoadout as minimald_rpc::OneshotSshRpc>::NAME,
            minimald_rpc::SHUTDOWN_REFUSAL
        );
        let error = session_rpc_failed(SessionRpc::CreateSession, other_rpc);
        assert_eq!(error.to_string(), "CreateSession RPC failed");

        let wrapped = anyhow::anyhow!(
            "{} RPC failed on the daemon side: Internal error: {}",
            <minimald_rpc::CreateSession as minimald_rpc::OneshotSshRpc>::NAME,
            minimald_rpc::SHUTDOWN_REFUSAL
        )
        .context("something else failed");
        let error = session_rpc_failed(SessionRpc::CreateSession, wrapped);
        assert_eq!(error.to_string(), "CreateSession RPC failed");
    }

    #[test]
    fn the_shutdown_marker_inside_other_text_is_not_the_refusal() {
        let raw = anyhow::anyhow!(
            "{} RPC failed on the daemon side: Internal error: {} \
             was not expected here",
            <minimald_rpc::CreateSession as minimald_rpc::OneshotSshRpc>::NAME,
            minimald_rpc::SHUTDOWN_REFUSAL
        );
        let error = session_rpc_failed(SessionRpc::CreateSession, raw);
        assert_eq!(error.to_string(), "CreateSession RPC failed");
    }

    #[test]
    fn an_ordinary_rpc_failure_keeps_its_chain() {
        let raw = anyhow::anyhow!("the daemon exploded");
        let error = session_rpc_failed(SessionRpc::CreateSession, raw);
        assert_eq!(error.to_string(), "CreateSession RPC failed");
        assert_eq!(
            error.source().map(|source| source.to_string()),
            Some("the daemon exploded".to_string())
        );
    }

    #[test]
    fn shared_port_collision_warning_names_the_port_its_holder_and_the_way_out() {
        let line = super::shared_port_collision_warning(&minimald_rpc::SharedPortCollision {
            port: 18080,
            held_by: "first.min.internal".to_string(),
        });
        assert_eq!(
            line,
            "warning: port 18080 is already used by first.min.internal, so this \
             box does not get it. To use the port, create one of the two boxes \
             again with a different external port, e.g. --ingress \
             <other>:<internal>."
        );
    }
}

#[cfg(test)]
mod trace_forward_tests {
    use super::{inbound_parent, root_context};

    #[test]
    fn adopts_an_inbound_traceparent_without_exporting() {
        let tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        let parent = inbound_parent(Some(tp.to_string())).expect("valid traceparent");
        let root = tracing::info_span!("cmd");
        let ctx = root_context(&root, Some(&parent));
        assert!(
            !mlog::otel::exporting(),
            "the test must not install an exporter"
        );
        assert_eq!(ctx.trace_id_hex(), parent.trace_id_hex());
        assert_ne!(ctx.span_id_hex(), parent.span_id_hex());
        assert!(
            ctx.traceparent()
                .contains("0af7651916cd43dd8448eb211c80319c")
        );
    }

    #[test]
    fn a_missing_or_malformed_traceparent_starts_a_fresh_trace() {
        assert!(inbound_parent(None).is_none());
        assert!(inbound_parent(Some("junk".into())).is_none());
        let root = tracing::info_span!("cmd");
        let a = root_context(&root, None);
        assert_ne!(a.trace_id_hex(), "0af7651916cd43dd8448eb211c80319c");
    }
}

#[cfg(test)]
mod handoff_tests {
    use super::{Handoff, die_of, run_in_root};
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::{Context, SubscriberExt as _};

    #[derive(Clone, Default)]
    struct Closed(Arc<Mutex<Vec<&'static str>>>);

    impl<S> tracing_subscriber::Layer<S> for Closed
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_close(&self, id: tracing::span::Id, ctx: Context<'_, S>) {
            if let Some(span) = ctx.span(&id) {
                self.0.lock().unwrap().push(span.name());
            }
        }
    }

    fn closed_names(closed: &Closed) -> Vec<&'static str> {
        closed.0.lock().unwrap().clone()
    }

    #[derive(Clone, Default)]
    struct Statuses(Arc<Mutex<StatusLog>>);

    #[derive(Clone, Debug, Default, PartialEq)]
    struct Status {
        code: Option<String>,
        description: Option<String>,
    }

    #[derive(Default)]
    struct StatusLog {
        statuses: Vec<Status>,
        by_id: std::collections::HashMap<u64, usize>,
    }

    impl tracing::field::Visit for Status {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            match field.name() {
                "otel.status_code" => self.code = Some(value.to_owned()),
                "otel.status_description" => self.description = Some(value.to_owned()),
                _ => {}
            }
        }

        fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Statuses {
        fn on_new_span(
            &self,
            _: &tracing::span::Attributes<'_>,
            id: &tracing::span::Id,
            _: Context<'_, S>,
        ) {
            let mut log = self.0.lock().unwrap();
            let at = log.statuses.len();
            log.statuses.push(Status::default());
            log.by_id.insert(id.into_u64(), at);
        }

        fn on_record(
            &self,
            id: &tracing::span::Id,
            values: &tracing::span::Record<'_>,
            _: Context<'_, S>,
        ) {
            let mut recorded = Status::default();
            values.record(&mut recorded);
            let mut log = self.0.lock().unwrap();
            if let Some(&at) = log.by_id.get(&id.into_u64()) {
                let status = &mut log.statuses[at];
                if recorded.code.is_some() {
                    status.code = recorded.code;
                }
                if recorded.description.is_some() {
                    status.description = recorded.description;
                }
            }
        }
    }

    impl Statuses {
        fn all(&self) -> Vec<Status> {
            self.0.lock().unwrap().statuses.clone()
        }
    }

    #[tokio::test]
    async fn the_cmd_span_ends_before_a_handoff_is_finished() {
        let closed = Closed::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(closed.clone()));
        let root = tracing::info_span!("cmd");
        let handoff = run_in_root(root, async {
            tracing::info_span!("client.rpc").in_scope(|| ());
            Err(Handoff::Exit(0).into())
        })
        .await
        .unwrap();
        assert!(matches!(handoff, Some(Handoff::Exit(0))), "{handoff:?}");
        assert_eq!(closed_names(&closed), ["client.rpc", "cmd"]);
    }

    #[tokio::test]
    async fn an_exit_handoff_keeps_its_status() {
        let closed = Closed::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(closed.clone()));
        let handoff = run_in_root(tracing::info_span!("cmd"), async {
            Err(Handoff::Exit(130).into())
        })
        .await
        .unwrap();
        assert!(matches!(handoff, Some(Handoff::Exit(130))), "{handoff:?}");
        assert_eq!(closed_names(&closed), ["cmd"]);
    }

    #[tokio::test]
    async fn a_raise_handoff_comes_back_after_the_span_ends() {
        let closed = Closed::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(closed.clone()));
        let handoff = run_in_root(tracing::info_span!("cmd"), async {
            tracing::info_span!("client.rpc").in_scope(|| ());
            Err(Handoff::Raise(nix::sys::signal::Signal::SIGTERM).into())
        })
        .await
        .unwrap();
        assert!(
            matches!(
                handoff,
                Some(Handoff::Raise(nix::sys::signal::Signal::SIGTERM))
            ),
            "{handoff:?}"
        );
        assert_eq!(closed_names(&closed), ["client.rpc", "cmd"]);
    }

    /// Set in the child [`die_of_ends_the_process_by_the_signal`] spawns, to
    /// the number of the signal the child dies of.
    const DIE_OF_CHILD: &str = "MINIMAL_TEST_DIE_OF_CHILD";

    /// Runs itself in a child process, since passing means the process dies.
    #[test]
    fn die_of_ends_the_process_by_the_signal() {
        use nix::sys::signal::Signal;
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(raw) = std::env::var_os(DIE_OF_CHILD) {
            let signal = Signal::try_from(raw.to_str().unwrap().parse::<i32>().unwrap()).unwrap();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _handler = rt
                .block_on(async {
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::from_raw(
                        signal as i32,
                    ))
                })
                .unwrap();
            die_of(signal);
        }
        for signal in [Signal::SIGTERM, Signal::SIGHUP] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cmd::handoff_tests::die_of_ends_the_process_by_the_signal",
                    "--test-threads=1",
                ])
                .env(DIE_OF_CHILD, (signal as i32).to_string())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert_eq!(status.signal(), Some(signal as i32), "{signal}: {status:?}");
            assert!(!status.core_dumped(), "{signal}: {status:?}");
        }
    }

    #[tokio::test]
    async fn ordinary_outcomes_pass_through() {
        let closed = Closed::default();
        let statuses = Statuses::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::registry()
                .with(closed.clone())
                .with(statuses.clone()),
        );
        let cmd = || {
            tracing::info_span!(
                "cmd",
                otel.status_code = tracing::field::Empty,
                otel.status_description = tracing::field::Empty
            )
        };
        let ok = run_in_root(cmd(), async { Ok(()) }).await;
        assert!(matches!(ok, Ok(None)));
        let err = run_in_root(cmd(), async { Err(anyhow::anyhow!("no session found")) })
            .await
            .unwrap_err();
        assert_eq!(format!("{err:#}"), "no session found");
        let handoff = run_in_root(cmd(), async { Err(Handoff::Exit(1).into()) })
            .await
            .unwrap();
        assert!(matches!(handoff, Some(Handoff::Exit(1))), "{handoff:?}");
        assert_eq!(closed_names(&closed), ["cmd", "cmd", "cmd"]);
        let failed = Status {
            code: Some("ERROR".to_owned()),
            description: Some("no session found".to_owned()),
        };
        assert_eq!(
            statuses.all(),
            [Status::default(), failed, Status::default()]
        );
    }
}
