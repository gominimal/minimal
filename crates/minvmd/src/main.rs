//! `minvmd` CLI entry point.

use anyhow::{Context as _, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use tracing_subscriber::{EnvFilter, fmt, fmt::writer::BoxMakeWriter, prelude::*};

#[derive(Parser)]
#[command(name = "minvmd", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(
    about = "Host daemon that brings up a Linux microVM via libkrun (macOS/HVF or Linux/KVM)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Override the state dir base (default: $XDG_STATE_HOME/minimal).
    /// Runtime files live under `<dir>/providers/local-minvmd0/`.
    #[arg(long, global = true)]
    minimal_state_dir: Option<paths::CwdRelative<paths::Daemon>>,

    /// Name the VM to act on (default: `default`).
    ///
    /// A named VM keeps its own state directory, socket, and daemon under
    /// `<dir>/providers/local-minvmd0/<NAME>/`; the default VM's paths are
    /// unchanged. Names are at most 24 bytes of ASCII lowercase letters,
    /// digits and `-`, starting with a letter or digit; `guest` is reserved.
    #[arg(long = "vm", global = true, value_name = "NAME")]
    vm: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Boot the microVM and wait until the guest is up.
    Boot {
        /// Stay in the foreground until the VMM child exits.
        #[arg(long)]
        foreground: bool,
    },
    /// Generate shell completion script.
    Completions {
        /// Shell to generate completions for.
        shell: Shell,
    },
    /// Start the microVM supervisor (foreground by default).
    #[command(visible_alias = "start")]
    Run {
        /// Spawn the supervisor in the background and return once the host UDS
        /// is accepting connections.
        #[arg(long)]
        detach: bool,
        /// Timeout in seconds to wait for the host UDS when using --detach.
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Print daemon status (exit 0 if running, 1 if stopped, 2 on lock contention).
    Status {
        /// Print status as a JSON object.
        #[arg(long)]
        json: bool,
        /// Print the read-only row verb's reply for this box's row
        /// (NET-138) instead of the lifecycle report: the row's switch
        /// address, egress allow-list and declared and runtime-admitted
        /// ports while a live box holds the name, the no-row marker once
        /// none does. Exit 0 when a row answered, 1 on the no-row marker.
        #[arg(long, value_name = "NAME")]
        row: Option<String>,
    },
    /// Show or set persisted per-VM resource configuration (applied next boot).
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Stop the running daemon gracefully.
    Stop,
    /// Hidden VMM child subcommand — spawned by `boot`, not for direct use.
    #[command(name = "__krun-vmm", hide = true)]
    KrunVmm,
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Print the effective resource configuration and each value's source.
    Show {
        /// Print as a JSON object.
        #[arg(long)]
        json: bool,
    },
    /// Validate and persist resource parameters for the next boot.
    Set {
        /// Number of virtual CPUs.
        #[arg(long)]
        vcpus: Option<u8>,
        /// Guest RAM as a whole number of GB or MB, such as 32GB or 512MB.
        /// GB is 1024 MB and MB is 1024 * 1024 bytes.
        #[arg(long, value_name = "SIZE", value_parser = minvmd::cmd::config::parse_ram_size)]
        ram: Option<u32>,
        /// Guest RAM in MiB: the older spelling of `--ram`, kept for scripts.
        #[arg(long, hide = true, conflicts_with = "ram")]
        ram_mib: Option<u32>,
        /// Most connections one box can hold open to the Box Egress Proxy at once
        /// (1 to 1024).
        #[arg(long)]
        bep_per_box_cap: Option<u32>,
    },
}

fn main() -> Result<()> {
    // The state-dir override and VM name must be applied before tracing is installed, because the
    // detached log dir derives from them. A `tracing::*` call before that is silently dropped.
    let cli = Cli::parse();

    if let Some(dir) = &cli.minimal_state_dir {
        let dir = dir
            .resolve()
            .map_err(|e| anyhow::anyhow!("resolving --minimal-state-dir: {e}"))?;
        minvmd::state::set_state_dir_override(dir);
    }

    if let Some(vm) = &cli.vm {
        minvmd::state::set_vm_name(vm).map_err(|e| anyhow::anyhow!("--vm: {e}"))?;
    }

    // The VMM child hands the process to libkrun, which never returns.
    let vmm_child = matches!(cli.command, Command::KrunVmm);
    let telemetry = !vmm_child && !matches!(cli.command, Command::Completions { .. });
    if let Some(log_guard) = init_tracing(telemetry, vmm_child)? {
        minvmd::control::set_log_flusher(log_guard);
    }

    // The root span must end before the flush below, so `dispatch` ends it.
    let root = minvmd::telemetry::root_span(command_name(&cli.command));
    let result = dispatch(cli.command, root);
    mlog::otel::shutdown(std::time::Duration::from_secs(2));
    // A `run` supervisor stopped by SIGTERM or SIGINT ends by that signal so its exit status says
    // what stopped it. The log is flushed first.
    minvmd::control::die_by_received_stop_signal();
    minvmd::control::flush_log();
    match result {
        Ok(0) => Ok(()),
        Ok(code) => std::process::exit(code),
        Err(e) => Err(e),
    }
}

fn command_name(c: &Command) -> &'static str {
    match c {
        Command::Boot { .. } => "boot",
        Command::Completions { .. } => "completions",
        Command::Run { .. } => "run",
        Command::Status { .. } => "status",
        Command::Config { .. } => "config",
        Command::Stop => "stop",
        Command::KrunVmm => "__krun-vmm",
    }
}

/// `root` has ended by the time this returns. `run` takes it over and ends it once the VM is
/// ready. `Ok(code)` is the process exit code, non-zero only for `status`.
fn dispatch(command: Command, root: tracing::Span) -> Result<i32> {
    let root = root.entered();
    match command {
        Command::Boot { foreground } => minvmd::cmd::boot::run(foreground).map(|()| 0),
        Command::Completions { shell } => {
            let mut cmd = Cli::command();
            let name = cmd.get_name().to_string();
            clap_complete::generate(shell, &mut cmd, name, &mut std::io::stdout());
            Ok(0)
        }
        Command::Run { detach, timeout } => {
            minvmd::cmd::run::run(detach, timeout, root).map(|()| 0)
        }
        Command::Status { json, row } => Ok(minvmd::cmd::status::run(json, row)?.code()),
        Command::Config { action } => match action {
            ConfigAction::Show { json } => minvmd::cmd::config::run_show(json).map(|()| 0),
            ConfigAction::Set {
                vcpus,
                ram,
                ram_mib,
                bep_per_box_cap,
            } => minvmd::cmd::config::run_set(vcpus, ram.or(ram_mib), bep_per_box_cap).map(|()| 0),
        },
        Command::Stop => {
            // No stop line here: the supervisor or foreground `boot` that observes the VM die logs
            // it (see `log_stopping_vm`). A line here would log one stop twice, or log a no-op stop.
            minvmd::cmd::stop::run().map(|()| 0)
        }
        Command::KrunVmm => minvmd::cmd::vmm_child::run().map(|()| 0),
    }
}

/// Let libkrun's records through at the level `MINVMD_KRUN_LOG` names (see
/// [`minvmd::krun::log_directive`]). With it unset, libkrun logs its errors only, and `RUST_LOG`
/// can filter those out but not ask for more.
#[cfg(minvmd_libkrun)]
fn krun_log_filter(filter: EnvFilter) -> EnvFilter {
    match minvmd::krun::log_directive().and_then(|d| d.parse().ok()) {
        Some(directive) => filter.add_directive(directive),
        None => filter,
    }
}

/// The stub runs no VM, so there are no libkrun records to let through.
#[cfg(not(minvmd_libkrun))]
fn krun_log_filter(filter: EnvFilter) -> EnvFilter {
    filter
}

/// Foreground processes log to stdout. Detached supervisors ([`minvmd::DETACHED_ENV`]) write to
/// `<state_dir>/logs/minvmd.log`. Dropping the returned guard flushes pending records.
///
/// The VMM child logs to stderr, which is `run.log` under a detached supervisor. libkrun ends the
/// child with `_exit`, which would drop the records that a background writer still holds, and the
/// child's file appender would interleave with the supervisor's.
///
/// `RUST_LOG` filters the console or file layer alone. As a global filter it would also gate the
/// OTel layers, which carry their own `MINIMAL_OTEL_FILTER` (default `info`).
fn init_tracing(
    telemetry: bool,
    vmm_child: bool,
) -> Result<Option<tracing_appender::non_blocking::WorkerGuard>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let filter = mlog::otel::quiet(krun_log_filter(filter));
    if telemetry {
        mlog::otel::init("minvmd");
    }

    if vmm_child || std::env::var_os(minvmd::DETACHED_ENV).is_none() {
        // Piped output must stay plain text so `grep vm=` works.
        use std::io::IsTerminal as _;
        let (writer, ansi) = if vmm_child {
            (
                BoxMakeWriter::new(std::io::stderr),
                std::io::stderr().is_terminal(),
            )
        } else {
            (
                BoxMakeWriter::new(std::io::stdout),
                std::io::stdout().is_terminal(),
            )
        };
        tracing_subscriber::registry()
            .with(
                fmt::layer()
                    .with_writer(writer)
                    .with_ansi(ansi)
                    .with_filter(filter),
            )
            .with(mlog::otel::span_layer())
            .with(mlog::otel::log_layer())
            .init();
        mlog::otel::report_init();
        return Ok(None);
    }

    let log_dir = minvmd::state::state_base_dir()
        .as_utf8_path()
        .as_std_path()
        .join("logs");
    std::fs::create_dir_all(&log_dir)
        .with_context(|| format!("creating minvmd log directory at {}", log_dir.display()))?;
    let appender = minvmd::build_log_appender(&log_dir, "minvmd.log")
        .context("building rotating log appender")?;
    // A log that drops records under load misleads, and the supervisor's volume is far below
    // the channel bound.
    let (writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .lossy(false)
        .finish(appender);
    tracing_subscriber::registry()
        .with(mlog::json_file_layer(writer, "minvmd").with_filter(filter))
        .with(mlog::otel::span_layer())
        .with(mlog::otel::log_layer())
        .init();
    mlog::otel::report_init();
    tracing::info!(
        log_dir = %log_dir.display(),
        "detached minvmd: routing tracing output to daily-rotated log file",
    );
    Ok(Some(guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_is_an_alias_for_run() {
        let cli = Cli::try_parse_from(["minvmd", "start"]).expect("`start` should parse as `run`");
        assert!(matches!(cli.command, Command::Run { .. }));
    }
}
