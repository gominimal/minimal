//! `min task run <task>` and `min box run <entry>`: run a declared task in a box of its own.
//!
//! The run resolves the task's command and variables from the host's `minimal.toml` before it
//! creates the box. The box starts the command as its first process and ends when it returns,
//! whether or not this client is still attached.

use std::io::Read as _;

use anyhow::{Context as _, bail};
use tokio::io::AsyncWriteExt as _;
use tracing::Instrument as _;

use crate::{BoxRunArgs, GlobalArgs};

/// A task's non-zero exit status, carried as a typed error so `main.rs` can downcast it and exit
/// with the task's own code instead of printing an error. The task's output has already streamed
/// through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskExit(pub u8);

impl std::fmt::Display for TaskExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "task exited with status {}", self.0)
    }
}

impl std::error::Error for TaskExit {}

/// Maps the bridged exit status to the command result: a reported 0 is success and a reported
/// non-zero becomes the typed [`TaskExit`], clamped into `u8`. A channel that closed without
/// reporting a status, as when the daemon or transport dies mid-task, fails closed as an ordinary
/// error (printed to stderr, process exit 1) rather than defaulting to success.
pub(crate) fn exit_outcome(code: Option<u32>) -> Result<(), anyhow::Error> {
    match code {
        Some(0) => Ok(()),
        Some(code) => Err(TaskExit(u8::try_from(code).unwrap_or(1)).into()),
        None => Err(anyhow::anyhow!(
            "task ended without reporting an exit status"
        )),
    }
}

/// The exec request of a task run whose command is its box's entrypoint. The task's arguments ride
/// the entrypoint's argv, not the request. `cwd` is the invocation directory relative to the
/// uploaded tree (see [`task_run_cwd`]): the entrypoint starts there, for a task that declares
/// `inherit_cwd`.
fn entrypoint_run_request(task: &str, cwd: &str) -> minimald_rpc::exec::ExecRequest {
    minimald_rpc::exec::ExecRequest::TaskRun {
        task: task.to_string(),
        cwd: cwd.to_string(),
    }
}

/// The long flags of `min task run` and `min box run` that set the box's
/// network: `--network`, `--ingress` and the egress flags, read from their
/// definitions.
fn run_network_flags() -> Vec<String> {
    let egress = <crate::EgressArgs as clap::Args>::augment_args(clap::Command::new("run"));
    ["network", "ingress"]
        .into_iter()
        .chain(egress.get_arguments().filter_map(clap::Arg::get_long))
        .map(|long| format!("--{long}"))
        .collect()
}

/// The first task argument that names one of the run's own network flags
/// ([`run_network_flags`]), alone or as `<flag>=<value>`. Clap reads every
/// token after the task's first argument as a task argument, so such a flag
/// reaches the task and never sets the box's network. A token after a `--`
/// is the person's own task argument and is never returned.
///
/// `typed` is the command line as typed, and `args` the task arguments
/// clap read, which are its last tokens. Clap drops a `--` that comes
/// before the task's first argument, so `typed` says whether there was
/// one. A `--` among `args` came after a task argument, and clap keeps it.
pub(crate) fn misplaced_run_flag<'a>(typed: &[String], args: &'a [String]) -> Option<&'a str> {
    let before_args = typed
        .len()
        .checked_sub(args.len())
        .filter(|&start| typed[start..] == *args)
        .map(|start| &typed[..start]);
    if before_args.is_some_and(|before| before.iter().any(|token| token == "--")) {
        return None;
    }
    let flags = run_network_flags();
    args.iter()
        .take_while(|arg| *arg != "--")
        .find(|arg| {
            let name = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
            flags.iter().any(|flag| flag == name)
        })
        .map(String::as_str)
}

/// The first task argument that is `--path`, alone or as `--path=<value>`,
/// before any `--` ([`misplaced_run_flag`] reads `typed` and `args` the
/// same way). Neither `min task run` nor `min box run`
/// takes `--path`, but clap reads every token after the entry's
/// name as an argument, so a `--path` after `min box run build` parses. The
/// run refuses it, as the parser refuses `--path` before the entry's name.
pub(crate) fn removed_task_path_flag<'a>(typed: &[String], args: &'a [String]) -> Option<&'a str> {
    let before_args = typed
        .len()
        .checked_sub(args.len())
        .filter(|&start| typed[start..] == *args)
        .map(|start| &typed[..start]);
    if before_args.is_some_and(|before| before.iter().any(|token| token == "--")) {
        return None;
    }
    args.iter()
        .take_while(|arg| *arg != "--")
        .find(|arg| *arg == "--path" || arg.starts_with("--path="))
        .map(String::as_str)
}

/// Which flag a [`RunFlagMisplaced`] refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MisplacedFlag {
    Network,
    RemovedPath(&'static str),
}

/// The refusal of a run with one of its own network flags among the
/// task's arguments ([`misplaced_run_flag`]), or of a run with `--path`
/// among them ([`removed_task_path_flag`]): a usage error, which
/// `main.rs` ends with [`Self::EXIT_CODE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunFlagMisplaced {
    entry: String,
    flag: String,
    kind: MisplacedFlag,
}

impl RunFlagMisplaced {
    pub const EXIT_CODE: u8 = 2;

    /// The refusal for `arg`, a flag alone or as `<flag>=<value>`, among
    /// the arguments of `entry`.
    #[must_use]
    pub fn new(entry: &str, arg: &str) -> Self {
        Self {
            entry: entry.to_string(),
            flag: arg
                .split_once('=')
                .map_or(arg, |(name, _)| name)
                .to_string(),
            kind: MisplacedFlag::Network,
        }
    }

    /// The refusal of `<command> <entry>`, a run, with `arg`, `--path`
    /// alone or as `--path=<value>`, among its arguments.
    #[must_use]
    pub(crate) fn removed_path(command: &'static str, entry: &str, arg: &str) -> Self {
        Self {
            kind: MisplacedFlag::RemovedPath(command),
            ..Self::new(entry, arg)
        }
    }
}

impl std::fmt::Display for RunFlagMisplaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { entry, flag, kind } = self;
        match kind {
            MisplacedFlag::Network => write!(
                f,
                "Cannot run {entry}: {flag} comes after the task's first argument, so it would \
                 reach the task as an argument and not set the box's network. Put {flag} before \
                 {entry} to set the box's network, or put -- between {entry} and its arguments \
                 to pass it to the task."
            ),
            MisplacedFlag::RemovedPath(command) => {
                let with_dir = command.replacen("min ", "min -C <dir> ", 1);
                write!(
                    f,
                    "Cannot run {entry}: {command} has no {flag} flag. Run \
                     {with_dir} {entry} to run the task in the project at <dir>, or put \
                     -- between {entry} and its arguments to pass {flag} to the task."
                )
            }
        }
    }
}

impl std::error::Error for RunFlagMisplaced {}

/// Asks the daemon to run the entrypoint of task box `id`, and returns the channel that relays it:
/// the task's output, then its exit code. `task_env` holds the task's variables, resolved against
/// this shell. `cwd` is where the entrypoint starts, relative to the uploaded tree (see
/// [`task_run_cwd`]). Empty is the root.
pub(crate) async fn open_task_box_run(
    client: &mut crate::client::Client,
    id: boxes::SessionId,
    task: &str,
    cwd: &str,
    task_env: &minimald_rpc::taskenv::TaskEnv,
) -> Result<russh::Channel<russh::client::Msg>, anyhow::Error> {
    client
        .open_session_exec_channel(id, &entrypoint_run_request(task, cwd).encode(), task_env)
        .await
}

/// The invocation directory relative to the upload root, `/`-separated:
/// `sub/inner` for a run started there, empty when the user is at the root.
/// The daemon starts a task that declares `inherit_cwd` at the same place
/// inside the uploaded tree.
fn task_run_cwd(upload_root: &camino::Utf8Path, invocation_dir: &camino::Utf8Path) -> String {
    invocation_dir
        .strip_prefix(upload_root)
        .map(|rel| {
            rel.components()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default()
}

/// The refusal of a run whose entry has a terminal: `min task
/// run` and `min box run` never give a box a terminal, so the entry starts
/// with `min box start <entry>` instead. The run refuses it before it creates
/// anything, and `main.rs` ends the command with [`Self::EXIT_CODE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunNeedsTerminal {
    entry: String,
}

impl RunNeedsTerminal {
    pub const EXIT_CODE: u8 = 2;

    #[must_use]
    pub fn new(entry: &str) -> Self {
        Self {
            entry: entry.to_string(),
        }
    }
}

impl std::fmt::Display for RunNeedsTerminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let entry = &self.entry;
        write!(
            f,
            "{entry} runs with a terminal. Start it with min box start {entry}."
        )
    }
}

impl std::error::Error for RunNeedsTerminal {}

/// The refusal of a run whose task sets, in `env_vars`, a variable that its
/// box sets for its connection ([`crate::ConnectionVars`]): a proxy
/// variable of a box that points its environment at the Box Egress Proxy,
/// or a git credential helper pair of a box with a credentialed upstream.
/// The run refuses it before it creates anything, and `main.rs` ends the
/// command with [`Self::EXIT_CODE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSetsConnectionVar {
    task: String,
    name: String,
    proxy: bool,
}

impl RunSetsConnectionVar {
    pub const EXIT_CODE: u8 = 3;
}

impl std::fmt::Display for RunSetsConnectionVar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { task, name, proxy } = self;
        let why = if *proxy {
            format!(
                "Its box sends its traffic through the Box Egress Proxy, so the box sets `{name}` itself."
            )
        } else {
            format!(
                "Its box has a credentialed upstream, so the box keeps `{name}` for its git \
                 credential helper."
            )
        };
        write!(
            f,
            "Task {task} sets `{name}` in `env_vars`. {why} Remove `{name}` from the \
             `env_vars` of task {task} in minimal.toml."
        )
    }
}

impl std::error::Error for RunSetsConnectionVar {}

/// Refuses the first variable of `task_env` that the box sets for its
/// connection, as `vars` says: a proxy variable where `vars.proxy`, and a
/// git credential helper pair where `vars.git`. Any other variable passes.
/// A name the policy ignores is still declared, so it is checked as a name
/// the policy allows is.
pub(crate) fn refuse_connection_vars(
    task: &str,
    task_env: &minimald_rpc::taskenv::TaskEnv,
    vars: crate::ConnectionVars,
) -> Result<(), RunSetsConnectionVar> {
    let refused = task_env.set.keys().chain(&task_env.drop).find_map(|name| {
        if !boxes::core::bep::is_connection_var(name) {
            return None;
        }
        let proxy = boxes::core::bep::PROXY_ENV_VARIABLES.contains(&name.as_str());
        let set = if proxy { vars.proxy } else { vars.git };
        set.then(|| RunSetsConnectionVar {
            task: task.to_string(),
            name: name.clone(),
            proxy,
        })
    });
    refused.map_or(Ok(()), Err)
}

/// The refusal of a run by the judgement of its task's attachment entries
/// outside `~/` ([`gate_task_attachments`]): an entry the user's
/// `[patches]` policy denies, one no rule decides where no one can be
/// asked, one the person did not approve, or one that is neither under `~/`
/// nor an absolute path. The run refuses it before it creates anything, and
/// `main.rs` ends the command with [`Self::EXIT_CODE`], the code the box
/// host's launch gives an entry outside `~/` that no run approved.
#[derive(Debug)]
pub struct TaskAttachmentsRefused(anyhow::Error);

impl TaskAttachmentsRefused {
    pub const EXIT_CODE: u8 = 3;

    /// The refusal whose reason is `error`.
    #[must_use]
    pub fn new(error: anyhow::Error) -> Self {
        Self(error)
    }
}

impl std::fmt::Display for TaskAttachmentsRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}\nNo box was created.", self.0)
    }
}

impl std::error::Error for TaskAttachmentsRefused {}

/// What a refusal of a host entry adds when the box would run in a VM.
const HOST_ENTRY_IN_A_VM: &str = "This task's box would run in a VM, which mounts no path of this \
     machine outside ~/, so an approval would not let it start there. Drop the entry to run the task \
     in a VM.";

/// `command`, the run the person typed (`min task run` or `min box run`), as
/// the same run on the native daemon.
fn on_native_daemon(command: &str) -> String {
    command.strip_prefix("min ").map_or_else(
        || command.to_owned(),
        |verb| format!("min --provider local {verb}"),
    )
}

/// `error`, with [`HOST_ENTRY_IN_A_VM`] after it when `in_vm`. On Linux it
/// also names the other choice for task `task_name`: `command`, the run the
/// person typed, on the native daemon, which can mount the path once the
/// policy allows it. On macOS every box runs in a VM.
fn under_vm(in_vm: bool, command: &str, task_name: &str, error: anyhow::Error) -> anyhow::Error {
    if !in_vm {
        error
    } else if cfg!(target_os = "linux") {
        anyhow::anyhow!(
            "{error:#}\n{HOST_ENTRY_IN_A_VM} To keep the entry, run the task on the native daemon, \
             which can mount the path once your policy allows it: \
             `{run} {task}`.",
            run = on_native_daemon(command),
            task = crate::human_errors::printable(task_name),
        )
    } else {
        anyhow::anyhow!("{error:#}\n{HOST_ENTRY_IN_A_VM}")
    }
}

/// `error` as a [`TaskAttachmentsRefused`].
fn attachments_refused(error: anyhow::Error) -> anyhow::Error {
    anyhow::Error::new(TaskAttachmentsRefused::new(error))
}

/// The refusal of a run whose arguments do not match its task's `args`
/// schema. The run refuses it before it creates anything, and `main.rs`
/// ends the command with [`Self::EXIT_CODE`]. It prints the styled usage on
/// a terminal and the plain one otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskArgsRefused {
    plain: String,
    ansi: String,
}

impl TaskArgsRefused {
    pub const EXIT_CODE: u8 = 2;
}

impl std::fmt::Display for TaskArgsRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::io::IsTerminal as _;
        if std::io::stderr().is_terminal() {
            f.write_str(&self.ansi)
        } else {
            f.write_str(&self.plain)
        }
    }
}

impl std::error::Error for TaskArgsRefused {}

/// Why a run has no command to start for its task.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NoRunCommand {
    /// The task's action is `cmdcmd`.
    Steps,
    /// The task's `exec` names no program.
    Empty,
    /// The task's strings do not evaluate, or the entry's `args` need a
    /// value that a start does not pass.
    Evaluation(String),
    /// The task's `env_vars` sets a name its arguments set too.
    ArgVar(String),
}

/// The refusal of a run whose task gives no command its box can start. The
/// run refuses it before it creates anything, and `main.rs` ends the
/// command with [`Self::EXIT_CODE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskCommandRefused {
    task: String,
    verb: &'static str,
    reason: NoRunCommand,
    /// Whether the refused command is a start's entry's, which
    /// the text names as an entry, with no command the person did not type.
    entry: bool,
}

impl TaskCommandRefused {
    pub const EXIT_CODE: u8 = 3;
}

impl std::fmt::Display for TaskCommandRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            task,
            verb,
            reason,
            entry,
        } = self;
        if *entry {
            return fmt_entry_command_refused(f, task, reason);
        }
        match reason {
            NoRunCommand::Steps => write!(
                f,
                "Task {task} sets `cmdcmd`, which {verb} does not run. Set `exec` or `bash` \
                 for {task} in minimal.toml."
            ),
            NoRunCommand::Empty => write!(
                f,
                "Task {task} has an empty `exec`, so {verb} has no command to start. Set \
                 `exec` or `bash` for {task} in minimal.toml."
            ),
            NoRunCommand::Evaluation(error) => {
                write!(
                    f,
                    "Task {task} cannot run: {}.",
                    error.trim_end_matches('.')
                )
            }
            NoRunCommand::ArgVar(name) => write!(
                f,
                "Task {task} sets `{name}` in `env_vars`, and {verb} sets `{name}` from the \
                 task's arguments. Rename `{name}` in the `env_vars` of task {task} in \
                 minimal.toml."
            ),
        }
    }
}

impl std::error::Error for TaskCommandRefused {}

/// The text of a [`TaskCommandRefused`] for the run command of a start's
/// entry `entry`: the box runs it on its terminal, and no run
/// verb is involved, so the text names the entry and what its box lacks.
fn fmt_entry_command_refused(
    f: &mut std::fmt::Formatter<'_>,
    entry: &str,
    reason: &NoRunCommand,
) -> std::fmt::Result {
    match reason {
        NoRunCommand::Steps => write!(
            f,
            "Entry {entry} sets `cmdcmd`, which its box does not run on its terminal. Set \
             `exec` or `bash` for {entry} in minimal.toml."
        ),
        NoRunCommand::Empty => write!(
            f,
            "Entry {entry} has an empty `exec`, so its box has no command to run on its \
             terminal. Set `exec` or `bash` for {entry} in minimal.toml."
        ),
        NoRunCommand::Evaluation(error) => write!(
            f,
            "Entry {entry} cannot start: {}.",
            error.trim_end_matches('.')
        ),
        NoRunCommand::ArgVar(name) => write!(
            f,
            "Entry {entry} sets `{name}` in `env_vars`, and its run command sets `{name}` \
             from its arguments. Rename `{name}` in the `env_vars` of entry {entry} in \
             minimal.toml."
        ),
    }
}

/// The refusal of a run whose task's expanded `lifetime` is not
/// `until_complete`: the box host ends a box with its command
/// only under that lifetime. The run refuses it before it creates
/// anything, and `main.rs` ends the command with [`Self::EXIT_CODE`]. It
/// names the change to `minimal.toml` that lets the run take it. Where no
/// type of the entry's chain fixes `pty_enabled`, its first line also names
/// the change that lets a start take the entry: a start admits an entry with
/// no run command and `pty_enabled = true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunLifetimeRefused {
    /// The task entry's name.
    pub(crate) task: String,
    /// The command that refused, such as `min task run`.
    pub(crate) verb: &'static str,
    /// The lifetime the expansion gives the entry, as written.
    pub(crate) lifetime: String,
    /// The key that sets it in [`Self::layer`]: `lifetime` or
    /// `box.lifetime`.
    pub(crate) key: &'static str,
    /// The table of `minimal.toml` that sets it, such as `[defaults]`.
    pub(crate) layer: String,
    /// The entry's own table, such as `[tasks.build]`.
    pub(crate) entry_table: String,
    /// Whether removing [`Self::key`] from [`Self::layer`] leaves the
    /// entry with no other lifetime than `until_complete`.
    pub(crate) removable: bool,
    /// The action key of the entry's own table, when setting
    /// `pty_enabled = true` there lets `min box start` take the entry and
    /// run its command on the terminal. `None` when a type of the chain
    /// fixes `pty_enabled`.
    pub(crate) start_hint: Option<&'static str>,
    /// Whether `min box start` takes the entry as it is: it sets no run
    /// command and has a terminal.
    pub(crate) starts: bool,
}

impl RunLifetimeRefused {
    pub const EXIT_CODE: u8 = 2;

    /// The person's text ([`crate::human_errors`]): the refusal, and
    /// `min box start <entry>` when that command takes the entry as it is.
    pub(crate) fn problem(&self) -> Option<crate::human_output::Problem> {
        self.starts.then(|| {
            crate::human_output::Problem::new(self.to_string()).then(
                format!(
                    "min box start {}",
                    crate::human_errors::printable(&self.task)
                ),
                "start it as a box that runs until you stop it",
            )
        })
    }
}

impl std::fmt::Display for RunLifetimeRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            task,
            verb,
            lifetime,
            key,
            layer,
            entry_table,
            removable,
            start_hint,
            starts: _,
        } = self;
        write!(
            f,
            "Task {task} has lifetime \"{lifetime}\", which {layer} in minimal.toml sets."
        )?;
        match start_hint {
            Some(run_key) => writeln!(
                f,
                " To start it as a box that lasts until it is stopped and runs its {run_key} on \
                 a terminal, set pty_enabled = true in {entry_table}, and run min box start \
                 {task}."
            )?,
            None => write!(f, " ")?,
        }
        write!(
            f,
            "{verb} runs a task only with lifetime \"until_complete\", which ends the box \
             when the task's command ends. "
        )?;
        if layer == entry_table {
            write!(f, "Set {key} = \"until_complete\" in {entry_table}.")
        } else if *removable {
            write!(
                f,
                "Set lifetime = \"until_complete\" in {entry_table}, or remove {key} from \
                 {layer}."
            )
        } else {
            write!(f, "Set lifetime = \"until_complete\" in {entry_table}.")
        }
    }
}

impl std::error::Error for RunLifetimeRefused {}

/// The command the box of a run of `task` starts as its first process: the
/// declared task's argv for the typed `args`, and the variables its
/// arguments set. `verb` names the command in a refusal.
///
/// # Errors
///
/// [`TaskArgsRefused`] for arguments that do not match the task's `args`
/// schema, and [`TaskCommandRefused`] for a `cmdcmd` action, an empty
/// `exec` or strings that do not evaluate.
pub(crate) fn run_command(
    verb: &'static str,
    task: &str,
    declared: &mfile::Task,
    args: &[String],
) -> Result<mctx::RunCommand, anyhow::Error> {
    resolve_run_command(verb, task, declared, args, false)
}

/// The command the box of the entry `entry` runs as its first process,
/// as the create's spec builder resolves it for any box: its run command
/// with `args` applied, as [`run_command`] resolves a task's. A run
/// resolves its command with [`run_command`] first, so its refusals name
/// the command that was typed. This one's are worded for a start.
///
/// # Errors
///
/// [`TaskCommandRefused`] worded for the entry, when the command does not
/// resolve.
pub(crate) fn entry_run_command(
    entry: &str,
    declared: &mfile::Task,
    args: &[String],
) -> Result<mctx::RunCommand, anyhow::Error> {
    resolve_run_command("min session start", entry, declared, args, true)
}

fn resolve_run_command(
    verb: &'static str,
    task: &str,
    declared: &mfile::Task,
    args: &[String],
    entry: bool,
) -> Result<mctx::RunCommand, anyhow::Error> {
    let refused = |reason| TaskCommandRefused {
        task: task.to_string(),
        verb,
        reason,
        entry,
    };
    mctx::task_run_command(declared, verb, task, args).map_err(|error| match error {
        // The usage text names a command that takes the arguments, and no
        // command passes arguments to an entry with a terminal.
        mctx::RunCommandError::Usage { .. } if entry => refused(NoRunCommand::Evaluation(
            "it declares `args` with no `default`, and a start passes no arguments. Set a \
             `default` for each of them in minimal.toml"
                .to_string(),
        ))
        .into(),
        mctx::RunCommandError::Usage { plain, ansi } => TaskArgsRefused { plain, ansi }.into(),
        mctx::RunCommandError::Steps => refused(NoRunCommand::Steps).into(),
        mctx::RunCommandError::NoCommand => refused(NoRunCommand::Empty).into(),
        mctx::RunCommandError::Other(error) => {
            refused(NoRunCommand::Evaluation(error.to_string())).into()
        }
    })
}

/// Adds the variables `command` sets from the task's arguments to
/// `task_env`, the variables the run stages for its box's first process.
///
/// # Errors
///
/// [`TaskCommandRefused`] when the task's `env_vars` declares one of them
/// too, whether the run sets that declaration or drops it.
pub(crate) fn join_run_command_env(
    verb: &'static str,
    task: &str,
    command: &mctx::RunCommand,
    task_env: &mut minimald_rpc::taskenv::TaskEnv,
) -> Result<(), TaskCommandRefused> {
    if let Some(name) = command
        .env
        .keys()
        .find(|name| task_env.set.contains_key(*name) || task_env.drop.contains(*name))
    {
        return Err(TaskCommandRefused {
            task: task.to_string(),
            verb,
            reason: NoRunCommand::ArgVar(name.clone()),
            entry: false,
        });
    }
    task_env
        .set
        .extend(command.env.iter().map(|(k, v)| (k.clone(), v.clone())));
    Ok(())
}

/// The refusal a run of `entry` by `command` ends with when its box's
/// activation fails with `error`. A written name that a box has, refused at
/// the VM host's registration or by the daemon's create, refuses the run
/// with exit 2 and names that box to a caller who may read it.
/// Any other error is returned as it is.
pub(crate) fn run_start_refusal(
    command: &'static str,
    entry: &str,
    error: anyhow::Error,
) -> anyhow::Error {
    match error.downcast::<minimald_rpc::HeldNameRefusal>() {
        Ok(refusal) => anyhow::Error::new(crate::StartNameHeld {
            command,
            entry: entry.to_string(),
            refusal,
            verb: None,
        }),
        Err(error) => error,
    }
}

/// What a run creates its box from, whichever verb typed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunEntry {
    /// The noun the run was typed under.
    pub filter: crate::TypeFilter,
    /// The command as typed, such as `min task run`.
    pub command: &'static str,
    pub entry: String,
    pub detach: bool,
    /// The override flags, as a start takes them.
    pub overrides: crate::StartOverrideArgs,
    /// `--name`: the requested name of the box. `None` sends
    /// the entry's `[box] name`, else no name.
    pub box_name: Option<String>,
    pub args: Vec<String>,
}

impl RunEntry {
    /// The create of this run's box: the
    /// run's flags on the activation's, and the arguments typed after the
    /// entry's name. `policy` is the user policy the run gated its
    /// command's variables by, and `proxy` the host's proxy facts.
    pub(crate) fn activation(
        &self,
        policy: boxes::core::policy::UserPolicy,
        proxy: crate::ProxyHost,
    ) -> crate::BoxCreate {
        let mut args = crate::ActivateArgs::unflagged();
        args.name.clone_from(&self.box_name);
        let overrides = &self.overrides;
        args.network = overrides.network;
        args.ingress.clone_from(&overrides.ingress);
        args.egress.clone_from(&overrides.egress);
        args.loadout.clone_from(&overrides.loadout);
        let other = &overrides.other;
        args.dynamic_ingress = other.dynamic_ingress;
        args.dynamic_range = other.dynamic_range;
        args.credentialed_upstream = other.credentialed_upstream;
        args.no_loadouts = other.no_loadouts;
        args.no_hooks = other.no_hooks;
        crate::BoxCreate {
            args,
            options: crate::ActivationOptions {
                offer_scaffold: false,
                entry: Some(self.entry.clone()),
                // The settings `refuse_run_entry_verb` lets a run have.
                entry_io: Some(crate::SpecIo {
                    pty_enabled: false,
                    lifetime: mfile::spec::Lifetime::UntilComplete,
                }),
                box_name: self.box_name.clone(),
                quic443: other.quic443,
                vpn_network_names: other.vpn_network_names.clone(),
                entry_args: self.args.clone(),
                // Set by the run, from its judgement of the task's entries.
                host_task_attachments: Vec::new(),
            },
            user_policy: Some(policy),
            proxy_host: proxy,
        }
    }
}

impl RunEntry {
    /// The run that `command`, typed under the noun of `filter`, asks for
    /// with `args`.
    pub(crate) fn new(filter: crate::TypeFilter, command: &'static str, args: BoxRunArgs) -> Self {
        Self {
            filter,
            command,
            entry: args.entry,
            detach: args.detach,
            overrides: args.overrides,
            box_name: args.name,
            args: args.args,
        }
    }
}

/// Detaches a run from the box it started (`--detach`): prints
/// only the box's id on `out`, closes the box's stdin and lets the channel
/// go. The entrypoint runs on without a client, and the box's log keeps
/// its output.
///
/// The id goes out first, because the entrypoint already runs: a later
/// failure must not leave a running box whose id nobody saw. A failure to
/// close stdin or the channel after that is logged, not fatal. Dropping the
/// channel and the connection closes both anyway.
pub(crate) async fn detach_run(
    channel: russh::Channel<russh::client::Msg>,
    id: boxes::SessionId,
    out: &mut impl std::io::Write,
) -> Result<(), anyhow::Error> {
    writeln!(out, "{id}").context("write the box id")?;
    out.flush().context("write the box id")?;
    if let Err(e) = channel.eof().await {
        tracing::warn!(box_id = %id, error = %e, "detached run: closing the box's stdin failed");
    }
    if let Err(e) = channel.close().await {
        tracing::warn!(box_id = %id, error = %e, "detached run: leaving the box's run failed");
    }
    Ok(())
}

/// The text of a [`ProjectFileNotFound`] for a run in `dir`.
pub(crate) fn project_file_not_found_message(dir: &camino::Utf8Path) -> String {
    format!(
        "no {name} found at {dir} (or any parent directory); \
         run `min init` to create one",
        name = mfile::MFILE_NAME,
    )
}

/// `min task run` or `min box run` in a directory with no `minimal.toml`
/// in it or above it. The run ends with exit 4 (`main.rs`), the
/// code for a thing not found.
#[derive(Debug)]
pub struct ProjectFileNotFound {
    /// The refusal, with the command that creates the file.
    pub message: String,
    /// The folder the search started from.
    pub dir: std::path::PathBuf,
}

impl ProjectFileNotFound {
    pub const EXIT_CODE: u8 = 4;
}

impl std::fmt::Display for ProjectFileNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProjectFileNotFound {}

/// `min task run` or `min box run` with a task name that the project's
/// `minimal.toml` does not declare. The run ends with exit 4 (`main.rs`),
/// the code for a thing not found.
#[derive(Debug)]
pub struct TaskNotFound {
    /// The refusal, with the tasks the file declares.
    pub message: String,
    /// The task that was asked for and the tasks the file declares, when
    /// the file declares no task of that name. `None` for an entry that is
    /// there but does not run as a task.
    pub unknown: Option<UnknownTask>,
}

/// A task name that `minimal.toml` does not declare, and what it does
/// declare.
#[derive(Debug)]
pub struct UnknownTask {
    /// The name that was asked for.
    pub task: String,
    /// The tasks the file declares, in name order.
    pub declared: Vec<String>,
    /// The command that was typed: `min task run` or `min box run`.
    pub command: &'static str,
}

impl TaskNotFound {
    pub const EXIT_CODE: u8 = 4;

    /// The person's text ([`crate::human_errors`]): the one wording for a
    /// name that `minimal.toml` does not declare.
    pub(crate) fn problem(&self) -> Option<crate::human_output::Problem> {
        let unknown = self.unknown.as_ref()?;
        Some(crate::human_errors::not_declared(
            crate::human_errors::Lookup {
                one: "task",
                many: "tasks",
                init_flag: Some("--task"),
            },
            &unknown.task,
            &unknown.declared,
        ))
    }
}

impl std::fmt::Display for TaskNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TaskNotFound {}

/// `min task run` or `min box run` with a `minimal.toml` that does not
/// load. The run ends with exit 3 (`main.rs`), the code
/// for an invalid project file, as for `crate::ProjectFileInvalid`.
#[derive(Debug)]
pub struct TaskFileInvalid {
    /// Why the file did not load.
    pub error: mfile::Error,
}

impl TaskFileInvalid {
    pub const EXIT_CODE: u8 = 3;
}

impl std::fmt::Display for TaskFileInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The cause is in this text and `source()` returns none, so the
        // printer's `{:#}` shows it once.
        write!(
            f,
            "found a broken {name} while resolving tasks: {error}",
            name = mfile::MFILE_NAME,
            error = self.error,
        )
    }
}

impl std::error::Error for TaskFileInvalid {}

/// Look up `task` in the project's `minimal.toml`, walking up from `dir`, and return its
/// declaration. Errors name the fix: untrimmed name → the whitespace rejection; no
/// config → `min init`; unknown task → the declared list.
///
/// The declaration comes back rather than being discarded because the
/// client needs its `env_vars` to resolve them here — see
/// [`resolve_task_env`].
///
/// `command` is the run as typed, under the noun of `filter`: the
/// unknown-task list leaves out the entries the noun does not cover.
pub(crate) fn declared_task(
    dir: &camino::Utf8Path,
    task: &str,
    filter: crate::TypeFilter,
    command: &'static str,
) -> Result<mfile::Task, anyhow::Error> {
    // Rejected before any lookup: the daemon trims the task name out of the
    // exec command string, so a name with leading or trailing whitespace can
    // never round-trip into the box, even if minimal.toml declares it.
    if task.trim() != task {
        bail!(untrimmed_task_message(task));
    }
    crate::human_errors::note_project_dir(dir.as_std_path());
    let file = match crate::project_file(dir) {
        Ok(f) => f,
        Err(mfile::Error::NotFound) => {
            return Err(ProjectFileNotFound {
                dir: dir.as_std_path().to_path_buf(),
                message: project_file_not_found_message(dir),
            }
            .into());
        }
        Err(error) => return Err(TaskFileInvalid { error }.into()),
    };
    if let Some(t) = file.task(task) {
        return Ok(t);
    }
    // A `[boxes.<name>]` task entry that does not read as a task
    // is invalid configuration (exit 3), not an unknown task.
    if let Some(error) = file.task_entry_refusal(task) {
        return Err(TaskFileInvalid { error }.into());
    }
    let unlisted = crate::excluded_entries(dir, filter);
    Err(TaskNotFound {
        message: unknown_task_message(&file, task, &unlisted),
        unknown: Some(UnknownTask {
            task: task.to_owned(),
            declared: declared_task_names(&file, &unlisted),
            command,
        }),
    }
    .into())
}

/// Resolve a task's declared `env_vars` against the invoking shell, so the
/// values reach the daemon already resolved.
///
/// `{ inherit = true }` means "take this from the invoking process", and
/// the only process that can honour it is this one. The daemon runs
/// elsewhere (on macOS, inside the microVM), so its own environment never
/// holds the user's `export`.
///
/// Literal values are carried too, so the daemon applies one consistent set.
/// A variable that is declared `inherit` but unset is refused here, naming
/// the task and the variable.
///
/// # Policy
///
/// Every name goes through [`VarsPolicy::check`] with [`Source::Project`]
/// provenance, before the lookup. Resolving here reads the user's own shell,
/// so a `minimal.toml` naming `env_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }`
/// would otherwise hand a hostile project a real credential. A denied or
/// unapproved name never has its value read.
///
/// - `deny` fails the run, naming the rule's file.
/// - `ignore` drops the name.
/// - `allow` carries it.
/// - anything else is referred to `hooks`, which prompts on a terminal
///   and refuses everywhere else.
///
/// A dropped name goes into [`TaskEnv::drop`] rather than being left out. The
/// daemon applies the resolved values by insertion, so a name it is not told
/// about keeps what `minimal.toml` declared, and an `inherit` entry would
/// resolve against the daemon's own environment.
///
/// An echo task resolves to nothing, whatever it declares. The daemon answers
/// one from the declaration and returns before it builds an environment, so
/// its `env_vars` are read by no one.
///
/// [`VarsPolicy::check`]: boxes::core::policy::VarsPolicy::check
/// [`Source::Project`]: boxes::core::source::Source::Project
/// [`TaskEnv::drop`]: minimald_rpc::taskenv::TaskEnv::drop
fn resolve_task_env(
    task: &mfile::Task,
    task_name: &str,
    vars_policy: boxes::core::policy::VarsPolicy,
    policy_path: &std::path::Path,
    source: &boxes::core::source::Source,
    hooks: &dyn boxes::core::hooks::PolicyHooks,
    env: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<minimald_rpc::taskenv::TaskEnv, anyhow::Error> {
    use boxes::core::compose::NameVerdict;

    let mut resolved = minimald_rpc::taskenv::TaskEnv::default();
    if task.action.as_echo().is_some() {
        return Ok(resolved);
    }

    // The map is a `BTreeMap`, so the prompt order and the reported denial
    // follow its key order.
    let names: Vec<&str> = task.vars.keys().map(String::as_str).collect();

    // The gate the session composer runs, called with names alone so that
    // no value is read before the policy has spoken.
    let pairs: Vec<(&str, &boxes::core::source::Source)> =
        names.iter().map(|n| (*n, source)).collect();
    let (verdicts, _policy) =
        match boxes::core::compose::gate_names(&pairs, vars_policy, Some(hooks)) {
            Ok(out) => out,
            // The gate stops at the first denial. The message names the task,
            // the variable, and the file the rule lives in.
            Err(boxes::core::compose::ComposeError::Denied { what, .. }) => {
                bail!(denied_task_var_message(task_name, &what, policy_path))
            }
            Err(e) => {
                return Err(anyhow::Error::new(e))
                    .with_context(|| format!("gating `env_vars` for task '{task_name}'"));
            }
        };

    let mut approved: Vec<&str> = Vec::new();
    for (name, verdict) in names.iter().zip(verdicts) {
        match verdict {
            NameVerdict::Allowed => approved.push(name),
            NameVerdict::Ignored => {
                resolved.drop.insert((*name).to_string());
            }
        }
    }

    // Only now is anything read out of this shell.
    for name in approved {
        let value = match &task.vars[name] {
            mfile::EnvVarValue::Value(v) => v.clone(),
            mfile::EnvVarValue::Inherit => env(name).map_err(|_| {
                anyhow::anyhow!(
                    "task '{task_name}' declares `env_vars.{name} = {{ inherit = true }}`, \
                     but {name} is not set in this shell; export it before running the task"
                )
            })?,
        };
        resolved.set.insert(name.to_string(), value);
    }
    Ok(resolved)
}

/// Gate a task's `env_vars` against the user policy and resolve them
/// against this shell ([`resolve_task_env`]), in the lane the terminal
/// allows: the interactive prompt on a real terminal, the collect-and-refuse
/// [`RefuseAndRecord`] anywhere else. Returns the resolved set and the
/// policy as the prompt left it, which the interactive lane has already
/// saved.
pub(crate) fn gate_task_env(
    global: &GlobalArgs,
    declared: &mfile::Task,
    task_name: &str,
    source: &boxes::core::source::Source,
    user_policy: boxes::core::policy::UserPolicy,
    policy_path: &std::path::Path,
    env: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<
    (
        minimald_rpc::taskenv::TaskEnv,
        boxes::core::policy::UserPolicy,
    ),
    anyhow::Error,
> {
    // Resolving here reads the user's own shell, so a project naming a
    // variable is asking for its value.
    let non_interactive = global.no_input || !crate::can_prompt_interactively();
    if non_interactive {
        let hooks = RefuseAndRecord::default();
        let task_env = resolve_task_env(
            declared,
            task_name,
            user_policy.vars().clone(),
            policy_path,
            source,
            &hooks,
            env,
        );
        // Checked before the result: the hook refused, so `task_env` is
        // the abort error and the names are the useful half of it.
        let refused = hooks.into_names();
        if !refused.is_empty() {
            let count = refused.len();
            let snippet = refused_vars_snippet(&refused);
            bail!(
                "task '{task_name}' declares {count} environment variable{s} that your \
                 policy does not allow, and stdin/stderr is not a terminal.\n\n\
                 Add the following to {path}:\n\n{snippet}\n\
                 Then re-run this command.",
                path = policy_path.display(),
                s = if count == 1 { "" } else { "s" },
            );
        }
        Ok((task_env?, user_policy))
    } else {
        let hooks = crate::prompt::InteractivePrompt::new(policy_path, user_policy.clone());
        let task_env = resolve_task_env(
            declared,
            task_name,
            user_policy.vars().clone(),
            policy_path,
            source,
            &hooks,
            env,
        );
        // Persist before propagating a refusal: a rule the user chose to
        // record is theirs whether or not this run goes on to fail.
        let after = hooks.into_final_policy();
        save_amended_policy(policy_path, &user_policy, &after);
        let task_env = task_env?;
        // Print what was not saved, and fail for a write that failed.
        crate::client_file::finish_after_attach(Ok(()))?;
        Ok((task_env, after))
    }
}

/// Saves `after`, the policy a prompt left, when it differs from `before`.
/// A save that fails is deferred to [`crate::client_file::finish_after_attach`].
fn save_amended_policy(
    policy_path: &std::path::Path,
    before: &boxes::core::policy::UserPolicy,
    after: &boxes::core::policy::UserPolicy,
) {
    if after == before {
        return;
    }
    match crate::prompt::save_user_policy(policy_path, after) {
        Ok(()) => eprintln!("Updated {}", policy_path.display()),
        Err(e) => {
            crate::client_file::defer(&crate::prompt::policy_save_report(policy_path, after, &e));
        }
    }
}

/// The entries of `attachment`, task `task_name`'s table, that are not under
/// `~/`. Each names a path on this machine.
///
/// # Errors
///
/// An entry that is neither under `~/` nor an absolute path.
fn host_attachment_entries(
    task_name: &str,
    attachment: &mfile::EnvAttachments,
) -> Result<mfile::EnvAttachments, anyhow::Error> {
    let mut outside = mfile::EnvAttachments::default();
    for (kind, declared, kept) in [
        ("attachments.dir", &attachment.dir, &mut outside.dir),
        ("attachments.file", &attachment.file, &mut outside.file),
    ] {
        for (entry, setting) in declared {
            if entry.starts_with("~/") {
                continue;
            }
            if !std::path::Path::new(entry).is_absolute() {
                bail!(
                    "task '{task_name}' declares {kind}.\"{entry}\", which is neither under \
                     `~/` nor an absolute path. In the project's minimal.toml, write \
                     `~/{entry}` for a path in the box's home, or an absolute path for one on \
                     this machine. A box mounts an absolute path only once the `[patches]` \
                     section of your user policy allows it, by an `allow` rule or at the \
                     prompt, and a box in a VM cannot mount one."
                );
            }
            kept.insert(entry.clone(), setting.clone());
        }
    }
    Ok(outside)
}

/// `outside` as the box's record holds it: an entry in `kept` with the
/// setting the task declares, any other as ignored.
fn held_attachments(
    outside: &mfile::EnvAttachments,
    kept: &mfile::EnvAttachments,
) -> Vec<boxes::HostTaskAttachment> {
    use boxes::HostTaskAttachmentDecision as Decision;
    let mut held = Vec::new();
    for (file, declared, kept) in [
        (false, &outside.dir, &kept.dir),
        (true, &outside.file, &kept.file),
    ] {
        for (path, setting) in declared {
            let decision = if !kept.contains_key(path) {
                Decision::Ignored
            } else {
                match setting {
                    mfile::AttachmentSetting::ReadOnly => Decision::ReadOnly,
                    mfile::AttachmentSetting::ReadWrite => Decision::ReadWrite,
                }
            };
            held.push(boxes::HostTaskAttachment {
                path: path.clone(),
                file,
                decision,
            });
        }
    }
    held
}

/// Refuses a run whose task declares in `attachment` an entry outside `~/`,
/// while the version-skew override is set (`skew_override`,
/// [`minimal_client::SKEW_OVERRIDE_VAR`]). The override sends the create no
/// version assertion, so a daemon of another build accepts it, and one that
/// predates the approval drops it and refuses the entry only at the launch,
/// after the box exists. Refused here, no box is created. The policy's
/// decision changes nothing, so the run checks this before it judges the
/// entries, and the person is asked nothing about a run that cannot go on.
///
/// # Errors
///
/// A [`TaskAttachmentsRefused`] naming the first entry and the variable, or
/// [`host_attachment_entries`]'s for an entry that is neither under `~/` nor
/// an absolute path.
fn refuse_host_entries_under_skew(
    task_name: &str,
    attachment: &mfile::EnvAttachments,
    skew_override: bool,
) -> Result<(), anyhow::Error> {
    if !skew_override {
        return Ok(());
    }
    let outside = host_attachment_entries(task_name, attachment).map_err(attachments_refused)?;
    match outside.dir.keys().chain(outside.file.keys()).next() {
        Some(path) => Err(attachments_refused(anyhow::anyhow!(
            "task '{task_name}' declares the attachment `{path}`, which is not under `~/`, \
             and {var} is set. Under that override this run cannot tell whether the daemon \
             reads the approval, so it is not run. Unset {var} to run it.",
            path = path.escape_debug(),
            var = minimal_client::SKEW_OVERRIDE_VAR,
        ))),
        None => Ok(()),
    }
}

/// Gate a task's `attachments` entries that are not under `~/` against the
/// user's `[patches]` policy, in the lane the terminal allows: the
/// interactive prompt on a real terminal, a refusal carrying the
/// `[patches] allow` snippet anywhere else. An entry under `~/` names a path
/// in the box and is not judged here.
///
/// Returns each such entry as the policy decided it, for the box's record,
/// and the policy as the prompt left it, which the interactive lane has
/// already saved. The daemon mounts an entry outside `~/` only as the record
/// holds it, since the copy of `minimal.toml` it reads is the box's.
pub(crate) fn gate_task_attachments(
    global: &GlobalArgs,
    declared: &mfile::Task,
    task_name: &str,
    command: &'static str,
    project: &camino::Utf8Path,
    user_policy: boxes::core::policy::UserPolicy,
    policy_path: &std::path::Path,
) -> Result<
    (
        Vec<boxes::HostTaskAttachment>,
        boxes::core::policy::UserPolicy,
    ),
    anyhow::Error,
> {
    // The create picks its host by the same rule.
    let in_vm = minimal_client::client_host_kind(global.use_minvmd()) == paths::HostKind::Minvmd;
    gate_host_entries(
        in_vm,
        global,
        declared,
        task_name,
        command,
        project,
        user_policy,
        policy_path,
    )
}

/// [`gate_task_attachments`] for a box that would run in a VM (`in_vm`) or
/// on this machine. A daemon in a VM mounts no entry outside `~/`, approved
/// or not, so there the person is asked nothing and offered no rule: the run
/// goes on only when the policy ignores every such entry, and is refused
/// otherwise, saying why an approval would not help.
#[expect(
    clippy::too_many_arguments,
    reason = "the arguments of gate_task_attachments, and whether the box would run in a VM"
)]
fn gate_host_entries(
    in_vm: bool,
    global: &GlobalArgs,
    declared: &mfile::Task,
    task_name: &str,
    command: &'static str,
    project: &camino::Utf8Path,
    user_policy: boxes::core::policy::UserPolicy,
    policy_path: &std::path::Path,
) -> Result<
    (
        Vec<boxes::HostTaskAttachment>,
        boxes::core::policy::UserPolicy,
    ),
    anyhow::Error,
> {
    use mfile::task_attachment_policy as judge;

    let refused =
        |error: anyhow::Error| attachments_refused(under_vm(in_vm, command, task_name, error));

    let outside =
        host_attachment_entries(task_name, &declared.attachment).map_err(attachments_refused)?;
    if outside.dir.is_empty() && outside.file.is_empty() {
        return Ok((Vec::new(), user_policy));
    }
    let home = std::env::home_dir();
    let vars = judge::ProcessEnv::current();
    let host = HostEntryJudge {
        task_name,
        outside: &outside,
        policy_path,
        project: project.as_std_path(),
        home: home.as_deref(),
        vars: &vars,
    };
    // An allowed entry inside another one that is read-write is refused
    // before anything is reported, as a denial is.
    let report = |kept: &mfile::EnvAttachments, ignored: &[String]| {
        host.refuse_nested(kept).map_err(refused)?;
        for entry in ignored {
            eprintln!(
                "task '{task_name}': your policy ignores the attachment `{entry}`; it is not \
                 mounted"
            );
        }
        Ok::<_, anyhow::Error>(held_attachments(&outside, kept))
    };
    if in_vm {
        let first = host.entries(&user_policy).map_err(refused)?;
        let mounted = outside
            .dir
            .keys()
            .chain(outside.file.keys())
            .find(|path| !first.ignored.contains(path));
        if let Some(path) = mounted {
            return Err(refused(anyhow::anyhow!(
                "task '{task_name}' declares the attachment `{path}`, which is not under `~/`.",
                path = path.escape_debug(),
            )));
        }
        return Ok((report(&first.kept, &first.ignored)?, user_policy));
    }
    if global.no_input || !crate::can_prompt_interactively() {
        let (kept, ignored) = host.decided(&user_policy).map_err(refused)?;
        return Ok((report(&kept, &ignored)?, user_policy));
    }
    let source = boxes::core::source::Source::Project {
        path: paths::HostPath::try_new(project.to_owned()).context("Invalid project path")?,
    };
    let (kept, ignored, after) = ask_host_entries(&host, &user_policy, |asked| {
        let hooks = crate::prompt::InteractivePrompt::new(policy_path, user_policy.clone());
        let answer = hooks.on_host_entry_unapproved(&source, asked);
        (answer, hooks.into_final_policy())
    })
    .map_err(refused)?;
    if after != user_policy {
        // Print what was not saved, and fail for a write that failed.
        crate::client_file::finish_after_attach(Ok(()))?;
    }
    Ok((report(&kept, &ignored)?, after))
}

/// What judging task `task_name`'s attachment entries outside `~/`
/// (`outside`) against the user's `[patches]` policy reads.
struct HostEntryJudge<'a> {
    task_name: &'a str,
    outside: &'a mfile::EnvAttachments,
    policy_path: &'a std::path::Path,
    project: &'a std::path::Path,
    /// What `~/` expands to.
    home: Option<&'a std::path::Path>,
    vars: &'a mfile::task_attachment_policy::ProcessEnv,
}

impl HostEntryJudge<'_> {
    /// Every entry as `policy` decides it, with the paths no rule decides.
    fn entries(
        &self,
        policy: &boxes::core::policy::UserPolicy,
    ) -> anyhow::Result<mfile::task_attachment_policy::TaskAttachmentJudgement> {
        mfile::task_attachment_policy::judge_task_attachment_entries(
            self.task_name,
            self.outside,
            policy,
            self.policy_path,
            self.project,
            self.home,
            self.vars,
        )
    }

    /// The entries `policy` keeps and the declared form of each one it
    /// ignores. An entry no rule decides is refused with the
    /// `[patches] allow` lines that would approve it.
    fn decided(
        &self,
        policy: &boxes::core::policy::UserPolicy,
    ) -> anyhow::Result<(mfile::EnvAttachments, Vec<String>)> {
        mfile::task_attachment_policy::judge_task_attachments(
            self.task_name,
            self.outside,
            policy,
            self.policy_path,
            self.project,
            self.home,
            self.vars,
        )
    }

    /// Refuses an entry of `entries` inside a read-write directory entry
    /// among them, or at its path.
    fn refuse_nested(&self, entries: &mfile::EnvAttachments) -> anyhow::Result<()> {
        mfile::task_attachment_policy::refuse_entries_inside_read_write(
            self.task_name,
            entries,
            self.home,
        )
    }

    /// The entries that could be mounted: every one but those in `ignored`.
    fn mountable(&self, ignored: &[String]) -> mfile::EnvAttachments {
        let mut mountable = self.outside.clone();
        mountable.dir.retain(|path, _| !ignored.contains(path));
        mountable.file.retain(|path, _| !ignored.contains(path));
        mountable
    }
}

/// The answer of a prompt about a task's attachment entries outside `~/`,
/// and the policy it left with the rules chosen for good.
type HostEntryAnswer = (
    boxes::core::hooks::HookResult<boxes::core::policy::AttachmentsPolicy>,
    boxes::core::policy::UserPolicy,
);

/// The lane of [`gate_host_entries`] that can ask, with `ask` standing for
/// the prompt.
///
/// An entry inside a read-write entry, among those that could be mounted
/// (every entry the policy does not ignore), is refused before anyone is
/// asked: no approval would let the pair mount. `ask` is given each path no
/// rule decides, with the setting of the entry that names it, and returns
/// the answer and the policy the prompt left. That policy is saved when it
/// differs from `user_policy`, before an abort is reported. A choice made for
/// this run alone joins a copy of it that is judged once more and never
/// saved.
///
/// Returns the entries kept, the declared form of each entry ignored, and
/// the policy the prompt left, without the choices made for this run alone.
///
/// # Errors
///
/// The refusal of a pair of nested entries, of a denied entry, or of an
/// aborted prompt.
fn ask_host_entries(
    judge: &HostEntryJudge<'_>,
    user_policy: &boxes::core::policy::UserPolicy,
    ask: impl FnOnce(&[(&camino::Utf8Path, mfile::AttachmentSetting)]) -> HostEntryAnswer,
) -> Result<
    (
        mfile::EnvAttachments,
        Vec<String>,
        boxes::core::policy::UserPolicy,
    ),
    anyhow::Error,
> {
    use boxes::core::decision::ItemDecision;
    use boxes::core::hooks::HookResult;

    let first = judge.entries(user_policy)?;
    judge.refuse_nested(&judge.mountable(&first.ignored))?;
    if first.undecided.is_empty() {
        return Ok((first.kept, first.ignored, user_policy.clone()));
    }
    let asked: Vec<(&camino::Utf8Path, mfile::AttachmentSetting)> = first
        .undecided
        .iter()
        .map(|path| {
            (
                camino::Utf8Path::new(path),
                asked_setting(judge.outside, path),
            )
        })
        .collect();
    let (answer, after) = ask(&asked);
    // Persist before propagating a refusal, as `gate_task_env` does.
    save_amended_policy(judge.policy_path, user_policy, &after);
    let HookResult::Decided { decisions, .. } = answer else {
        return Err(anyhow::anyhow!(
            "task '{task_name}' was not run: an attachment it declares was not approved",
            task_name = judge.task_name,
        ));
    };
    // A choice made for this run alone joins a copy of the policy that is
    // judged once more and never saved.
    let mut allow = after.attachments().allow().to_vec();
    let mut ignore = after.attachments().ignore().to_vec();
    for ((path, _), decision) in asked.iter().zip(decisions) {
        let pattern = boxes::core::expansion::literal_policy_pattern(path.as_str());
        match decision {
            ItemDecision::AllowOnce => allow.push(pattern),
            ItemDecision::IgnoreOnce => ignore.push(pattern),
            ItemDecision::UseRule => {}
        }
    }
    let this_run = after.clone().with_attachments(
        after
            .attachments()
            .clone()
            .with_allow(allow)
            .with_ignore(ignore),
    );
    let (kept, ignored) = judge.decided(&this_run)?;
    Ok((kept, ignored, after))
}

/// The setting of the entry of `outside` that `asked` names, a path the prompt asks about:
/// the declared path, or the path it resolves to through a symbolic link. Read-write when
/// any entry that names it is, and when none does, so the question never understates
/// the access.
fn asked_setting(outside: &mfile::EnvAttachments, asked: &str) -> mfile::AttachmentSetting {
    let asked = std::path::Path::new(asked);
    let names = |declared: &str| {
        std::path::Path::new(declared) == asked
            || std::fs::canonicalize(declared).is_ok_and(|resolved| resolved == asked)
    };
    let mut setting = None;
    for (declared, declared_setting) in outside.dir.iter().chain(&outside.file) {
        if names(declared.as_str()) {
            if *declared_setting == mfile::AttachmentSetting::ReadWrite {
                return mfile::AttachmentSetting::ReadWrite;
            }
            setting = Some(mfile::AttachmentSetting::ReadOnly);
        }
    }
    setting.unwrap_or(mfile::AttachmentSetting::ReadWrite)
}

/// The non-interactive lane's hook: records what the policy could not
/// decide and then **refuses**.
///
/// [`NoPromptHook`](crate::prompt::NoPromptHook) cannot serve here. It
/// approves every unapproved item with `AllowOnce`, which is safe for a
/// caller that only submits a verdict. This caller *reads values*, and an
/// `AllowOnce` reaches the lookup, so the name's value would come out of the
/// user's shell before the summary is checked. Refusing keeps the read from
/// happening, and the caller formats the snippet from `names`.
#[derive(Default)]
struct RefuseAndRecord {
    names: std::cell::RefCell<Vec<String>>,
}

impl RefuseAndRecord {
    fn into_names(self) -> Vec<String> {
        self.names.into_inner()
    }
}

impl boxes::core::hooks::PolicyHooks for RefuseAndRecord {
    fn on_var_unapproved(
        &self,
        _policy: boxes::core::policy::VarsPolicy,
        items: &[boxes::core::hooks::Unapproved<'_, str>],
    ) -> boxes::core::hooks::HookResult<boxes::core::policy::VarsPolicy> {
        let mut names = self.names.borrow_mut();
        for item in items {
            let name = item.item().to_owned();
            if !names.contains(&name) {
                names.push(name);
            }
        }
        boxes::core::hooks::HookResult::Abort
    }

    fn on_attachment_unapproved(
        &self,
        _policy: boxes::core::policy::AttachmentsPolicy,
        _items: &[boxes::core::hooks::Unapproved<'_, camino::Utf8Path>],
    ) -> boxes::core::hooks::HookResult<boxes::core::policy::AttachmentsPolicy> {
        unreachable!("task env resolution never gates attachments")
    }
}

/// Format refused variable names as the `[vars] allow` snippet an
/// operator can paste, mirroring
/// [`UnapprovedSummary::as_toml_snippet`](crate::prompt::UnapprovedSummary::as_toml_snippet).
/// Emitted through `toml_edit` so a name needing TOML escaping still
/// produces a snippet that parses.
fn refused_vars_snippet(names: &[String]) -> String {
    let mut doc = toml_edit::DocumentMut::new();
    let mut vars = toml_edit::Table::new();
    let mut allow = toml_edit::Array::new();
    for name in names {
        allow.push(name.as_str());
    }
    vars.insert("allow", toml_edit::value(allow));
    doc.insert("vars", toml_edit::Item::Table(vars));
    doc.to_string()
}

/// The `[vars] deny` rejection body: names the task, the variable, and the
/// file the rule lives in, so the fix is reachable without guessing where
/// the policy is stored. Split out for unit tests.
fn denied_task_var_message(task_name: &str, name: &str, policy_path: &std::path::Path) -> String {
    format!(
        "task '{task_name}' declares `env_vars.{name}`, but {name} is denied by \
         `[vars] deny` in {path}; remove the declaration, or the deny rule if \
         this task should see it",
        path = policy_path.display(),
    )
}

/// The whitespace rejection body: the name is debug-quoted so the offending
/// whitespace is visible. Split out for unit tests.
fn untrimmed_task_message(task: &str) -> String {
    format!(
        "task name {task:?} has leading or trailing whitespace, which cannot \
         round-trip through the session exec channel; use {:?}",
        task.trim()
    )
}

/// The unknown-task error body: names the task and lists what IS declared,
/// in name order, so the fix is one copy-paste away. Split out for unit tests.
fn unknown_task_message(
    file: &mfile::File,
    task: &str,
    unlisted: &std::collections::BTreeSet<String>,
) -> String {
    let names = declared_task_names(file, unlisted);
    if names.is_empty() {
        format!(
            "unknown task '{task}': {} declares no tasks",
            mfile::MFILE_NAME
        )
    } else {
        format!(
            "unknown task '{task}'; declared tasks: {}",
            names.join(", ")
        )
    }
}

/// The tasks `file` declares, in name order, without the `unlisted` names:
/// the entries that the command does not search.
fn declared_task_names(
    file: &mfile::File,
    unlisted: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    file.iter_tasks()
        .map(|(name, _)| name.clone())
        .filter(|name| !unlisted.contains(name))
        .collect()
}

/// The line the first Ctrl-C of a task run prints, before the box is
/// stopped.
fn interrupt_line(box_name: &str) -> String {
    format!("\nStopping {box_name}…")
}

/// The line an interrupted task run prints once its box stopped.
fn interrupted_line(box_name: &str) -> String {
    format!("Interrupted. Stopped {box_name}.")
}

/// The line an interrupted task run prints when it cannot confirm that its
/// box stopped.
fn stop_not_confirmed_line(box_name: &str) -> String {
    format!("Box {box_name} may still be running. Run `min box stop {box_name}` to stop it.")
}

/// Guard that stops the run's box if the user interrupts the run phase.
/// The primary connection is parked in the exec bridge, so the handler
/// works over a fresh connection. The first Ctrl-C stops the box as
/// `min box stop` stops it, and the process exits 130. The box keeps its
/// record.
///
/// The stop is the daemon's graceful stop: SIGTERM, the grace period, then
/// SIGKILL to what still runs. Its leg is bounded by the grace period plus
/// the 10-second cleanup ceiling of [`crate::best_effort_destroy`]. A
/// second Ctrl-C during it abandons the stop and exits 130 at once: an
/// unresponsive daemon can delay the exit, never prevent it. A stop that
/// the daemon did not confirm prints the `min box stop` remedy. Dropping the
/// guard cancels the handler once the normal end path has run.
///
/// The SIGINT is consumed on the host. It is not relayed into the box as
/// a SIGINT; the stop sends the box SIGTERM first.
struct TaskRunInterrupt {
    task: tokio::task::JoinHandle<()>,
    /// Set once the first Ctrl-C arrived. The handler then owns the exit.
    interrupted: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl TaskRunInterrupt {
    /// Waits forever once a Ctrl-C arrived, so the handler's exit 130 is
    /// the run's exit. A stop ends the box, and the run's channel then
    /// reports that end, which the run must not exit with.
    async fn yield_to_handler(&self) {
        if self.interrupted.load(std::sync::atomic::Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
    }
}

impl Drop for TaskRunInterrupt {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn arm_task_run_interrupt(
    global: &GlobalArgs,
    box_id: boxes::SessionId,
    box_name: String,
) -> TaskRunInterrupt {
    let sock =
        crate::client::resolve_socket_path(global.minimal_dir.as_deref(), global.use_minvmd());
    let interrupted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = interrupted.clone();
    let task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_err() {
            return;
        }
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        eprintln!("{}", interrupt_line(&box_name));
        // The interrupt may well mean the daemon is already wedged, so the
        // leg is bounded, and raced against a second Ctrl-C, which abandons
        // it and exits immediately. `ctrl_c()` keeps the process-wide
        // SIGINT handler installed, so without that race a second interrupt
        // would be silently swallowed.
        const CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
        let bound = minimald_rpc::STOP_GRACE + CLEANUP_TIMEOUT;
        // A stopped box keeps its record until it is reaped, and
        // a stop that did not land leaves it running, so its name hold is
        // not released here: the stopped box's reap releases it.
        let end_box = async {
            // Runs on every version, because this is the recovery half of a
            // task run and a cleanup blocked by version skew would orphan the
            // box.
            let Ok(sock) = sock else { return false };
            let Ok(mut client) = crate::client::Client::connect(&sock).await else {
                return false;
            };
            matches!(
                client
                    .oneshot_rpc::<minimald_rpc::StopBox>(minimald_rpc::StopBoxRequest {
                        id: box_id,
                        force: false,
                    })
                    .await,
                Ok(minimald_rpc::Errorable::Ok(_))
            )
        };
        // The host was unreachable, the stop failed, it did not finish
        // within the bound, or a second Ctrl-C abandoned it.
        let stopped = tokio::select! {
            res = tokio::time::timeout(bound, end_box) => res.unwrap_or(false),
            _ = tokio::signal::ctrl_c() => false,
        };
        if stopped {
            eprintln!("{}", interrupted_line(&box_name));
        } else {
            eprintln!("{}", stop_not_confirmed_line(&box_name));
        }
        std::process::exit(130);
    });
    TaskRunInterrupt { task, interrupted }
}

/// Bridge an acked exec channel to the caller's stdio: channel data streams
/// to stdout, extended data (stream 1) to stderr, and the remote exit status
/// is captured. A channel that closes without ever reporting one yields
/// `None`, which [`exit_outcome`] fails closed rather than reading as
/// success.
///
/// This command's stdin is the box's stdin, a terminal or not:
/// it is pumped into the channel until it EOFs, and the EOF half-closes the
/// channel. The daemon's exec channel has no
/// PTY, so the bytes reach the entrypoint as typed, with no terminal of its
/// own. Interactive work belongs in `min session attach`.
async fn bridge_exec(
    channel: russh::Channel<russh::client::Msg>,
) -> Result<Option<u32>, anyhow::Error> {
    bridge_channel(
        channel,
        Some(Box::new(std::io::stdin())),
        tokio::io::stdout(),
        tokio::io::stderr(),
    )
    .await
}

/// [`bridge_exec`] over any stdio: `stdin` is pumped into the channel (or
/// the channel is half-closed at once for `None`), channel data goes to
/// `stdout` and extended data (stream 1) to `stderr`, and nothing else is
/// written to either. Returns the exit status the channel reported.
pub(crate) async fn bridge_channel<O, E>(
    mut channel: russh::Channel<russh::client::Msg>,
    stdin: Option<Box<dyn std::io::Read + Send>>,
    mut stdout: O,
    mut stderr: E,
) -> Result<Option<u32>, anyhow::Error>
where
    O: tokio::io::AsyncWrite + Unpin,
    E: tokio::io::AsyncWrite + Unpin,
{
    let pump = if let Some(mut stdin) = stdin {
        let mut to_channel = channel.make_writer();
        // Read stdin on a detached thread, not `tokio::io::stdin()`: the
        // latter parks a blocking `read(0)` on tokio's blocking pool, which
        // `pump.abort()` cannot interrupt — so a piped stdin whose writer
        // stays open would hold the runtime open forever after the task
        // exits. A detached thread is abandoned on exit instead of awaited.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        // Both results are dropped: the remote side may close
        // the channel before consuming all our input, and that surfaces
        // through the channel loop below, not here.
        Some(tokio::spawn(async move {
            while let Some(chunk) = rx.recv().await {
                if to_channel.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = to_channel.shutdown().await;
        }))
    } else {
        channel.eof().await.context("half-close task stdin")?;
        None
    };

    let mut exit_status = None;
    while let Some(msg) = channel.wait().await {
        match msg {
            russh::ChannelMsg::Data { data } => {
                stdout.write_all(&data).await.context("write task stdout")?;
                stdout.flush().await.context("flush task stdout")?;
            }
            russh::ChannelMsg::ExtendedData { data, ext: 1 } => {
                stderr.write_all(&data).await.context("write task stderr")?;
                stderr.flush().await.context("flush task stderr")?;
            }
            russh::ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
            _ => {}
        }
    }
    // The channel is closed; the pump can only be parked on an input read
    // whose result no longer matters.
    if let Some(pump) = pump {
        pump.abort();
    }
    Ok(exit_status)
}

/// `min box run <entry>`, and `min task run <entry>` under the task noun:
/// run a declared entry in a box of its own. `command` is the run as
/// typed, under the noun of `filter`.
pub async fn cmd_box_run(
    global: &GlobalArgs,
    args: BoxRunArgs,
    filter: crate::TypeFilter,
    command: &'static str,
) -> Result<(), anyhow::Error> {
    run_entry(global, RunEntry::new(filter, command, args))
        .await
        .map(drop)
}

/// The one run path of `min task run` and `min box run`:
/// create a fresh instance of the entry's box, wire
/// this command's stdin, stdout and stderr to its entrypoint, and end with
/// the entrypoint's exit code. With `--detach`, print only the box's id
/// and return. On success it returns the id of the box it created.
pub(crate) async fn run_entry(
    global: &GlobalArgs,
    args: RunEntry,
) -> Result<boxes::SessionId, anyhow::Error> {
    run_entry_with(global, args, crate::ProxyHost::this_host()).await
}

/// [`run_entry`], with `proxy` giving the host's proxy paths and keychain.
/// A test gives its own.
pub(crate) async fn run_entry_with(
    global: &GlobalArgs,
    args: RunEntry,
    proxy: crate::ProxyHost,
) -> Result<boxes::SessionId, anyhow::Error> {
    if !crate::in_one_project_reading() {
        return crate::with_one_project_reading(Box::pin(run_entry_with(global, args, proxy)))
            .await;
    }
    // A network flag typed after the task's first argument would reach the
    // task and leave the box's network unset, so the run refuses it.
    let typed = std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    if let Some(arg) = misplaced_run_flag(&typed, &args.args) {
        return Err(RunFlagMisplaced::new(&args.entry, arg).into());
    }
    // Neither `min task run` nor `min box run` takes `--path`. One typed
    // after the entry's name parses as an argument, so the run refuses it
    // here, before any box exists.
    if let Some(arg) = removed_task_path_flag(&typed, &args.args) {
        return Err(RunFlagMisplaced::removed_path(args.command, &args.entry, arg).into());
    }
    // The project is `-C`/`--repo-dir`, else the cwd.
    let effective_path = global
        .repo_dir
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let project_path = std::fs::canonicalize(&effective_path)
        .with_context(|| format!("Cannot resolve project path '{}'", effective_path.display()))?;
    let utf8_path = camino::Utf8PathBuf::from_path_buf(project_path)
        .map_err(|_| anyhow::anyhow!("Project path is not valid UTF-8"))?;

    // An entry whose attributes do not fit a run is
    // refused first, with exit 2, before the run gates its variables and
    // creates anything. A lifetime other than `until_complete` from any
    // layer of the entry's expansion is one of them. A broken file is left
    // to `declared_task`, which names it.
    match crate::project_file(&utf8_path) {
        Ok(file) => {
            // The load prints nothing. Its deprecation hints and
            // unknown-field warnings print here, on stderr, each once.
            file.print_diagnostics();
            // An entry whose type does not resolve is invalid
            // configuration, exit 3, not an unknown task. Checked first, so
            // a `[boxes.default]` of such a type is not read as the
            // implicit session.
            if file.task(&args.entry).is_none() {
                crate::refuse_unresolved_run_entry(&utf8_path, &args.entry)?;
            }
            crate::refuse_run_entry_verb(
                &utf8_path,
                Some(&file),
                &args.entry,
                args.filter,
                args.command,
            )?;
        }
        Err(mfile::Error::NotFound) => {
            crate::refuse_run_entry_verb(&utf8_path, None, &args.entry, args.filter, args.command)?;
        }
        Err(_) => {}
    }
    // A declared task is never interactive: the load refuses one.
    // It is a `[tasks.<name>]` entry, or a `[boxes.<name>]` entry whose
    // type's built-in root is `task`.
    let declared = declared_task(&utf8_path, &args.entry, args.filter, args.command)?;
    // Read before the create because the env resolution below is gated on
    // it: a malformed policy, or a variable the policy refuses, must fail
    // with no box built.
    let policy_path = crate::config::user_policy_path(global);
    let user_policy = crate::config::read_user_policy(global)?;

    // Resolve the task's `env_vars` here, against this shell, and carry the
    // values to the daemon on the exec channel. Done alongside the
    // declared-task check, before the create, so an unset inherited
    // variable also fails with no box built.
    let source = boxes::core::source::Source::Project {
        path: paths::HostPath::try_new(utf8_path.clone()).context("Invalid project path")?,
    };
    // The policy amended by the task-env gating: persisted to disk on the
    // interactive path, and carried into the create as an override, so
    // composition and the pending gate run under the approved rules even
    // when that save failed.
    let (mut task_env, amended_policy) = gate_task_env(
        global,
        &declared,
        &args.entry,
        &source,
        user_policy,
        &policy_path,
        |k| std::env::var(k),
    )?;
    // Sent only for a task that declares `inherit_cwd`; any other task
    // starts at the root of the uploaded tree.
    let inherit_cwd = declared.inherit_cwd;
    // The command the box starts as its first process, resolved from the
    // host's `minimal.toml` before anything is created: an argument the
    // task's `args` schema refuses, an empty `exec` or a string that does
    // not evaluate ends the run here. The load already refused `cmdcmd`.
    let command = run_command(args.command, &args.entry, &declared, &args.args)?;
    join_run_command_env(args.command, &args.entry, &command, &mut task_env)?;

    // Refused before the entries are judged: under the override no answer
    // lets the run go on, so nothing is asked.
    refuse_host_entries_under_skew(
        &args.entry,
        &declared.attachment,
        minimal_client::skew_override_set(),
    )?;
    // Judged before the create, as the variables are: an entry the policy
    // denies, or does not decide where no one can be asked, fails with no
    // box built.
    let (host_task_attachments, amended_policy) = gate_task_attachments(
        global,
        &declared,
        &args.entry,
        args.command,
        &utf8_path,
        amended_policy,
        &policy_path,
    )?;

    // The box is created as every box the command line starts is created.
    // Its spec has no terminal and ends with its command.
    let mut create = args.activation(amended_policy, proxy);
    create.options.host_task_attachments = host_task_attachments;
    // A variable the box sets for its proxy or git credential
    // helper is refused here, before any create or approval.
    let vars = crate::run_box_connection_vars(global, &create, &utf8_path)?;
    refuse_connection_vars(&args.entry, &task_env, vars)?;
    let active = match crate::activate_box(global, create).await {
        Ok(active) => active,
        Err(error) => {
            let mut error = run_start_refusal(args.command, &args.entry, error);
            crate::read_holder_verb(global, &mut error).await;
            return Err(error);
        }
    };
    let crate::ActiveBox {
        id,
        name,
        mut client,
        control_sock,
        numbered_line,
        project_root: upload_root,
        timeout: timeout_secs,
        box_type,
        ..
    } = active;
    // A box that took a number is announced on stderr, on an attached run
    // and on `--detach`.
    if let Some(numbered) = &numbered_line {
        crate::human_output::to_stderr(&crate::cmd::numbered_note_lines(
            crate::human_output::Style::for_stderr(),
            numbered,
        ));
    }
    // A box whose name cannot be read back goes by its id.
    let read_name = name.clone();
    let session_name = name.unwrap_or_else(|| id.to_string());
    let run_guard = arm_task_run_interrupt(global, id, session_name.clone());
    // Print what was not saved, and fail for a write that
    // failed. The box is removed, and it gives up its name hold and its
    // egress, as a run's removed box does.
    if let Err(error) = crate::client_file::finish_after_attach(Ok(())) {
        let end = remove_task_box(&mut client, id).await;
        release_task_box_holds(end, control_sock, id, &session_name).await;
        return Err(error);
    }
    let task_cwd = if inherit_cwd {
        task_run_cwd(&upload_root, &utf8_path)
    } else {
        String::new()
    };

    let span = tracing::info_span!(
        "task_run",
        verb = args.command,
        box_id = %id,
        box_name = %session_name,
        task = %args.entry,
    );
    if args.detach {
        // The box's stdin closes at its start, and
        // only the box's id goes to stdout. The box keeps running, and
        // keeps its record when its entrypoint returns.
        let detached = async {
            let channel =
                open_task_box_run(&mut client, id, &args.entry, &task_cwd, &task_env).await;
            match channel {
                Ok(channel) => detach_run(channel, id, &mut std::io::stdout()).await,
                // The exec never started, so the box is removed, and it
                // gives up its name hold and its egress as an attached
                // run's removed box does.
                Err(e) => {
                    let end = remove_task_box(&mut client, id).await;
                    release_task_box_holds(end, control_sock.clone(), id, &session_name).await;
                    Err(e)
                }
            }
        }
        .instrument(span.clone())
        .await;
        span.in_scope(|| {
            tracing::info!(outcome = ?detached.as_ref().map(|()| "detached"), "run detached");
        });
        // A start that does not attach ends with its result line on stderr,
        // as `min session start --detach` does (gominimal/minimal#4258). The
        // numbered name's note printed above, so the line does not repeat
        // it.
        if detached.is_ok() {
            crate::human_output::to_stderr(&crate::cmd::start_result_lines(
                crate::human_output::Style::for_stderr(),
                &id,
                read_name.as_deref(),
                box_type.as_deref(),
                None,
                None,
            ));
        }
        drop(run_guard);
        return detached.map(|()| id);
    }
    // The line names no Box Type, so a `box run` of a `box` entry reads
    // right.
    eprintln!(
        "{}",
        task_step_line(
            crate::human_output::Style::for_stderr(),
            &args.entry,
            &session_name
        )
    );
    let run_started = std::time::Instant::now();
    // What the run did with its box: only a box it removed gives up
    // its name hold and its egress ([`release_task_box_holds`]).
    let (outcome, end, timed_out) = async {
        match open_task_box_run(&mut client, id, &args.entry, &task_cwd, &task_env).await {
            Ok(channel) => {
                let mut outcome = bridge_exec(channel).await;
                run_guard.yield_to_handler().await;
                let mut end = TaskBoxEnd::Keep;
                let mut timed_out = false;
                if let Ok(exit) = outcome {
                    end = task_box_end(exit, || entrypoint_started(&mut client, id)).await;
                    match end {
                        TaskBoxEnd::Keep => {
                            timed_out =
                                ended_at_timeout(exit, || record_state(&mut client, id)).await;
                            let signal = if timed_out {
                                None
                            } else {
                                stopping_signal(exit, || record_state(&mut client, id)).await
                            };
                            let why = if timed_out {
                                Some(timeout_line(&args.entry, timeout_secs))
                            } else {
                                signal.map(|signal| stopped_by_line(&args.entry, signal, exit))
                            };
                            for line in kept_box_lines(
                                crate::human_output::Style::for_stderr(),
                                &args.entry,
                                exit,
                                why,
                                &session_name,
                                run_started.elapsed(),
                            ) {
                                eprintln!("{line}");
                            }
                            // An attached run copies the box's
                            // declared exports once the box ended. A
                            // `--detach` run returned above and copies
                            // nothing. The copy goes to the
                            // project root on the record, not to the
                            // folder the command ran in.
                            let outcomes = copy_ended_task_box_exports(
                                &mut client,
                                id,
                                &session_name,
                                &upload_root,
                                &mut std::io::stderr(),
                            )
                            .await;
                            // A skipped export turns
                            // a 0 end into 125, and leaves other codes.
                            outcome = Ok(exit_after_exports(exit, timed_out, &outcomes));
                        }
                        TaskBoxEnd::Remove => {
                            tracing::info!(
                                box_id = %id,
                                "the daemon did not start the task box's entrypoint; \
                                 removing the box"
                            );
                            end = remove_task_box(&mut client, id).await;
                        }
                    }
                }
                (outcome, end, timed_out)
            }
            // The exec never started, so no entrypoint ran: the box is
            // removed.
            Err(e) => (Err(e), remove_task_box(&mut client, id).await, false),
        }
    }
    .instrument(span.clone())
    .await;
    span.in_scope(|| {
        tracing::info!(
            outcome = ?outcome.as_ref().map(|exit| *exit).map_err(ToString::to_string),
            "task run ended"
        );
    });
    release_task_box_holds(end, control_sock, id, &session_name).await;
    drop(run_guard);
    run_outcome(outcome?, timed_out, &args.entry).map(|()| id)
}

/// What a task run does with its box once the run's channel closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaskBoxEnd {
    /// The box stays, with its record, or runs on.
    Keep,
    /// The daemon refused to start the entrypoint, so the box is removed.
    Remove,
}

/// Decides [`TaskBoxEnd`] from the exit status the run's channel reported.
///
/// The daemon reports a code only once the box's record keeps it, so a box
/// whose record still reads not started after a reported code never started
/// its entrypoint: the daemon refused the start, and the box is removed.
/// `started` reads the record, and only then. A channel that closed with no
/// status (a daemon or transport drop mid-run) says nothing about the
/// entrypoint, which can still run, so the box is kept and the record is
/// not read: a client that loses its run never ends the box.
async fn task_box_end<F, Fut>(exit: Option<u32>, started: F) -> TaskBoxEnd
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    match exit {
        None => TaskBoxEnd::Keep,
        Some(_) if started().await => TaskBoxEnd::Keep,
        Some(_) => TaskBoxEnd::Remove,
    }
}

/// Whether the task box's entrypoint ran: the box's record shows it ended,
/// as a box ends when its entrypoint returns. A box that is still
/// running, or still activating, never started it. A record the daemon
/// cannot read back counts as started, so the box is kept rather than
/// removed on a guess.
async fn entrypoint_started(client: &mut crate::client::Client, id: boxes::SessionId) -> bool {
    use boxes::core::record::RecordState;
    let reply = client
        .oneshot_rpc::<minimald_rpc::GetSessionRecord>(minimald_rpc::GetSessionRecordRequest::Id(
            id,
        ))
        .await;
    match reply {
        Ok(reply) => !matches!(
            reply.record.map(|record| record.state()),
            Some(Ok(RecordState::Pending
                | RecordState::Materializing
                | RecordState::Running))
        ),
        Err(error) => {
            tracing::warn!(box_id = %id, %error, "could not read the task box's state");
            true
        }
    }
}

/// The code a task run returns when its box ran past its timeout.
pub(crate) const TIMEOUT_EXIT_CODE: u32 = 124;

/// Whether a task run's box ended at its timeout: the run's code
/// is 124 and the box's record says `exited` with `reason = "timeout"`. A
/// task that exits 124 by itself leaves `reason = "exit"`, so the code alone
/// cannot say it. `state` reads the record, and only for a 124.
pub(crate) async fn ended_at_timeout<F, Fut>(exit: Option<u32>, state: F) -> bool
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Option<boxes::core::record::RecordState>>,
{
    use boxes::core::record::{ExitEnding, RecordState};
    exit == Some(TIMEOUT_EXIT_CODE)
        && state().await == Some(RecordState::Exited(ExitEnding::Timeout))
}

/// How a task box run ends, from the exit code the run bridged and whether
/// [`ended_at_timeout`] found that the box's own timeout ended it. A box
/// timeout is [`crate::BoxTimedOut`], so `min task run` and `min box run`
/// exit 124 and a machine-mode run answers `code = "timeout"`.
/// The run already printed [`timeout_line`], so a human-mode run prints
/// nothing more for it. Any other exit, a 124 from the entrypoint itself
/// included, is [`exit_outcome`].
pub fn run_outcome(exit: Option<u32>, timed_out: bool, entry: &str) -> Result<(), anyhow::Error> {
    if timed_out {
        return Err(crate::BoxTimedOut::ended(entry).already_printed().into());
    }
    exit_outcome(exit)
}

/// The exit status of an attached task run once it copied its box's
/// exports: `exit`, the status the run bridged, unless the entrypoint
/// exited 0 and an export was skipped. Then it is 125. A run
/// that its box's timeout ended keeps its status, so the command still
/// exits 124, and so does any other end.
pub(crate) fn exit_after_exports(
    exit: Option<u32>,
    timed_out: bool,
    outcomes: &[crate::cmd::ExportOutcome],
) -> Option<u32> {
    match exit {
        Some(0) => {
            let code = crate::cmd::exit_code_after_exports(0, !timed_out, outcomes);
            Some(u32::try_from(code).unwrap_or(0))
        }
        other => other,
    }
}

/// Copies the declared exports of the task box `id` after an attached
/// run, to `upload_root`: the project root that the create put on its
/// request, so the record's project root. A run
/// that starts in a folder below the project root copies to the root too.
/// A run with no exit status lost its connection, and the box can still
/// run, so the copy happens only when the record shows that the box ended.
///
/// The run sets its exit status from the outcomes with
/// [`exit_after_exports`]. The copy claims and reports each export
/// through `copy_box_exports`.
pub(crate) async fn copy_ended_task_box_exports<E: std::io::Write>(
    client: &mut crate::client::Client,
    id: boxes::SessionId,
    label: &str,
    upload_root: &camino::Utf8Path,
    err: &mut E,
) -> Vec<crate::cmd::ExportOutcome> {
    use boxes::core::record::RecordState;
    let box_ended = matches!(
        record_state(client, id).await,
        Some(RecordState::Stopped(_) | RecordState::Exited(_))
    );
    if !box_ended {
        tracing::info!(
            box_id = %id,
            "file exports: the task box has not ended; nothing was copied"
        );
        return Vec::new();
    }
    let root = upload_root.as_std_path();
    crate::cmd::copy_box_exports(client, id, label, Some(root), Some(root), err).await
}

/// The state of the box's record, or `None` when the daemon cannot read it.
async fn record_state(
    client: &mut crate::client::Client,
    id: boxes::SessionId,
) -> Option<boxes::core::record::RecordState> {
    let reply = client
        .oneshot_rpc::<minimald_rpc::GetSessionRecord>(minimald_rpc::GetSessionRecordRequest::Id(
            id,
        ))
        .await;
    match reply {
        Ok(reply) => reply.record.and_then(|record| record.state().ok()),
        Err(error) => {
            tracing::warn!(box_id = %id, %error, "could not read the task box's state");
            None
        }
    }
}

/// A timeout of `secs` seconds as `minimal.toml` can write it: in hours,
/// minutes or seconds, whichever divides it.
fn timeout_words(secs: u64) -> String {
    match secs {
        s if s >= 3600 && s % 3600 == 0 => format!("{}h", s / 3600),
        s if s >= 60 && s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// The line `min task run` prints on stderr when the task's box ran past
/// its timeout. `timeout_secs` is the task's timeout, when the
/// run knows it.
pub(crate) fn timeout_line(task: &str, timeout_secs: Option<u64>) -> String {
    let limit =
        timeout_secs.map_or_else(String::new, |secs| format!(" of {}", timeout_words(secs)));
    format!(
        "Task {task} ran past its timeout{limit}, and its processes were ended. \
         The run exits with code {TIMEOUT_EXIT_CODE}."
    )
}

/// The line a task run prints as its task starts: `▸ <task>`, dim, on a
/// terminal, where the result line names the box. Piped, `Running <task>
/// in box <box>`, so a log names the box before the task's output.
pub(crate) fn task_step_line(
    style: crate::human_output::Style,
    task: &str,
    box_name: &str,
) -> String {
    if style.symbols() {
        style.step(task)
    } else {
        style.step(&format!("{task} in box {box_name}"))
    }
}

/// How long a run took, as its result line says it: `0.1 s`, or minutes
/// and seconds from a minute on.
pub(crate) fn run_time_words(elapsed: std::time::Duration) -> String {
    let secs = elapsed.as_secs_f64();
    if secs < 60.0 {
        format!("{secs:.1} s")
    } else {
        let whole = elapsed.as_secs();
        format!("{} min {} s", whole / 60, whole % 60)
    }
}

/// The lines a task run prints on stderr when it keeps its box: its result
/// line, the whole line green or red, then dim
/// how long it ran and the box it kept. The result is `why` when the task's
/// timeout ended it or [`stopped_by_line`] when a signal stopped it, else
/// `✓ <task>` for 0 on a terminal and `<task> exited with code <n>`
/// otherwise. A run that got no exit status has no result line, only the
/// box it kept: its error says what happened.
pub(crate) fn kept_box_lines(
    style: crate::human_output::Style,
    task: &str,
    exit: Option<u32>,
    why: Option<String>,
    box_name: &str,
    elapsed: std::time::Duration,
) -> Vec<String> {
    use crate::human_output::Status;
    let result = match (why, exit) {
        (Some(why), _) => Some(style.status_line(Status::Failure, &why)),
        // On a terminal the green mark says it succeeded; piped, the words.
        (None, Some(0)) if style.symbols() => Some(style.status_line(Status::Success, task)),
        (None, Some(0)) => Some(format!("{task} exited with code 0")),
        (None, Some(code)) => {
            Some(style.status_line(Status::Failure, &format!("{task} exited with code {code}")))
        }
        (None, None) => None,
    };
    match result {
        Some(result) => vec![format!(
            "{result}  {}",
            style.dim(&format!("{} · box {box_name}", run_time_words(elapsed)))
        )],
        None => vec![crate::kept_box_line(box_name)],
    }
}

/// The signal that stopped the task's box, as its record holds it
/// (BOX-013): `Some` only for a run that ended with a code other than 0
/// whose record is `stopped` by a signal. The record is read only then. A
/// code alone names no signal, since a program can exit 143 itself
/// (gominimal/minimal#4258).
pub(crate) async fn stopping_signal<F, Fut>(exit: Option<u32>, state: F) -> Option<i32>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Option<boxes::core::record::RecordState>>,
{
    use boxes::core::record::{RecordState, StopEnding};
    match exit {
        None | Some(0) => None,
        Some(_) => match state().await {
            Some(RecordState::Stopped(StopEnding::Signalled { signal })) => Some(signal),
            _ => None,
        },
    }
}

/// The result line of a task whose box a signal stopped:
/// `<task> was stopped by SIGTERM (exit 143)`, the exit code the run
/// bridged in brackets when it got one (gominimal/minimal#4258).
pub(crate) fn stopped_by_line(task: &str, signal: i32, exit: Option<u32>) -> String {
    let name = signal_name(signal);
    match exit {
        Some(code) => format!("{task} was stopped by {name} (exit {code})"),
        None => format!("{task} was stopped by {name}"),
    }
}

/// A signal's name, such as `SIGTERM`, or `signal <n>` for one without a
/// name here.
fn signal_name(signal: i32) -> String {
    let name = match signal {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        6 => "SIGABRT",
        9 => "SIGKILL",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        other => return format!("signal {other}"),
    };
    name.to_owned()
}

/// Removes a run's box with [`crate::best_effort_destroy`], and says what
/// the run did with it: [`TaskBoxEnd::Remove`] only when the daemon
/// confirmed the destroy. A box whose destroy failed or timed out may
/// still exist, so it keeps its name hold and its egress, and
/// `min box rm --force` releases them.
async fn remove_task_box(client: &mut crate::client::Client, id: boxes::SessionId) -> TaskBoxEnd {
    match crate::best_effort_destroy(client, id, false).await {
        minimal_client::box_registration::CleanupOutcome::Destroyed => TaskBoxEnd::Remove,
        minimal_client::box_registration::CleanupOutcome::Kept
        | minimal_client::box_registration::CleanupOutcome::Unknown => TaskBoxEnd::Keep,
    }
}

/// Releases what a task box held on the VM host daemon once its run
/// ended, as `end` says: a removed box releases its name hold and its
/// `host_ip` egress ([`release_task_name_hold`]). A kept box releases
/// nothing. It may still run, because a run that lost its channel never
/// ends the box, or it ended and keeps its record until it is
/// reaped. Its reap releases both.
pub(crate) async fn release_task_box_holds(
    end: TaskBoxEnd,
    control_sock: Option<std::path::PathBuf>,
    id: boxes::SessionId,
    name: &str,
) {
    if end == TaskBoxEnd::Remove {
        release_task_name_hold(control_sock, id, name).await;
    }
}

/// Releases what a removed task run's box held on the VM host daemon,
/// best-effort: its name hold and its `host_ip` egress. A
/// `min session attach` or `min exec` into the running box re-makes a name
/// hold (`rehold_held_name_before_attach` cannot tell a task box apart),
/// and a destroy through the raw `DestroySession` RPC releases neither.
/// So a task box's run calls this after it destroyed its box itself
/// ([`release_task_box_holds`]).
/// A task box the run keeps, running or ended, keeps both until its reap
/// releases them. The release is by the box's
/// `id`, so it frees only this box's hold, and a name nothing held is the
/// goal state already holding.
pub(crate) async fn release_task_name_hold(
    control_sock: Option<std::path::PathBuf>,
    id: boxes::SessionId,
    name: &str,
) {
    crate::release_held_box_name(control_sock, id, Some(name), None).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_run_returns_the_entrypoint_exit_code() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            "[tasks.check]\nexec = [\"make\", \"check\", \"--path\", \"prod\"]\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(project.path()).unwrap();
        let spec = crate::plain_entry_box_spec(root, "check", &[]).expect("the box has a spec");
        assert!(!spec.pty_enabled, "a task's command runs on pipes");
        assert_eq!(
            spec.entrypoint,
            mfile::spec::Entrypoint::Exec(
                ["/bin/make", "check", "--path", "prod"]
                    .map(String::from)
                    .to_vec()
            )
        );
        assert_eq!(spec.state_key, None);
        assert_eq!(
            entrypoint_run_request("check", ""),
            minimald_rpc::exec::ExecRequest::TaskRun {
                task: "check".to_string(),
                cwd: String::new(),
            }
        );
        let minimald_rpc::exec::ExecRequest::TaskRun { cwd, .. } =
            entrypoint_run_request("check", "sub/inner")
        else {
            panic!("a task run request");
        };
        assert_eq!(cwd, "sub/inner");

        assert!(exit_outcome(Some(0)).is_ok());
        let err = exit_outcome(Some(7)).unwrap_err();
        assert_eq!(err.downcast_ref::<TaskExit>(), Some(&TaskExit(7)));
        assert_eq!(
            crate::kept_box_line("check-1"),
            "Kept box check-1. Remove it with min box rm check-1."
        );
    }

    #[test]
    fn unknown_task_message_lists_declared_tasks_sorted() {
        let file =
            mfile::File::from_toml_bytes(b"[tasks.b]\necho = 'x'\n\n[tasks.a]\necho = 'y'\n")
                .unwrap();
        let none_unlisted = std::collections::BTreeSet::new();
        let msg = unknown_task_message(&file, "c", &none_unlisted);
        assert!(msg.contains("unknown task 'c'"), "got: {msg}");
        assert!(msg.contains("declared tasks: a, b"), "got: {msg}");

        let none = mfile::File::from_toml_bytes(b"").unwrap();
        let msg = unknown_task_message(&none, "c", &none_unlisted);
        assert!(msg.contains("declares no tasks"), "got: {msg}");
    }

    #[test]
    fn unknown_task_message_lists_box_entries_for_box_run_only() {
        let dir = tempfile::tempdir().unwrap();
        let project = camino::Utf8Path::from_path(dir.path()).unwrap();
        for (body, for_box, for_task) in [
            (
                "[boxes.job]\nbash = \"echo hi\"\n[tasks.a]\necho = 'y'\n",
                "unknown task 'c'; declared tasks: a, job",
                "unknown task 'c'; declared tasks: a",
            ),
            (
                "[boxes.job]\nbash = \"echo hi\"\npty_enabled = false\n",
                "unknown task 'c'; declared tasks: job",
                "unknown task 'c': minimal.toml declares no tasks",
            ),
        ] {
            std::fs::write(project.join(mfile::MFILE_NAME), body).unwrap();
            for (filter, command, want) in [
                (crate::TypeFilter::ANY, "min box run", for_box),
                (crate::TypeFilter::TASK, "min task run", for_task),
            ] {
                let error = declared_task(project, "c", filter, command).expect_err("no such task");
                let not_found = error.downcast_ref::<TaskNotFound>().expect("not found");
                assert_eq!(not_found.message, want, "{body}");
            }
        }
    }

    #[test]
    fn untrimmed_task_names_are_rejected() {
        let msg = untrimmed_task_message(" build ");
        assert!(msg.contains("\" build \""), "got: {msg}");
        assert!(msg.contains("whitespace"), "got: {msg}");
        assert!(msg.contains("\"build\""), "got: {msg}");

        let err = declared_task(
            camino::Utf8Path::new("/nonexistent-task-test"),
            "build ",
            crate::TypeFilter::TASK,
            "min task run",
        )
        .expect_err("an untrimmed name must be rejected");
        assert!(err.to_string().contains("whitespace"), "got: {err}");
    }

    #[test]
    fn exit_outcome_relays_the_task_status() {
        exit_outcome(Some(0)).expect("exit 0 is success");

        let err = exit_outcome(Some(7)).unwrap_err();
        assert_eq!(err.downcast_ref::<TaskExit>(), Some(&TaskExit(7)));

        let err = exit_outcome(Some(300)).unwrap_err();
        assert_eq!(err.downcast_ref::<TaskExit>(), Some(&TaskExit(1)));
    }

    #[test]
    fn exit_outcome_fails_closed_on_a_missing_status() {
        let err = exit_outcome(None).expect_err("a missing status is never success");
        assert!(
            err.to_string()
                .contains("task ended without reporting an exit status"),
            "got: {err}"
        );
        assert!(err.downcast_ref::<TaskExit>().is_none());
    }

    #[test]
    fn an_interrupted_entrypoint_run_says_it_stops_the_box() {
        assert_eq!(interrupt_line("lint-1"), "\nStopping lint-1…");
        assert_eq!(interrupted_line("lint-1"), "Interrupted. Stopped lint-1.");
    }

    #[test]
    fn an_interrupted_run_whose_stop_fails_names_box_stop() {
        assert_eq!(
            stop_not_confirmed_line("lint-1"),
            "Box lint-1 may still be running. Run `min box stop lint-1` to stop it."
        );
    }

    #[tokio::test]
    async fn a_task_box_run_that_loses_its_channel_keeps_the_box() {
        let mut read = false;
        let end = task_box_end(None, || {
            read = true;
            std::future::ready(false)
        })
        .await;
        assert_eq!(end, TaskBoxEnd::Keep, "a dropped channel keeps the box");
        assert!(!read, "a dropped channel does not read the record");

        assert_eq!(
            task_box_end(Some(3), || std::future::ready(true)).await,
            TaskBoxEnd::Keep,
            "an entrypoint that ended keeps its box"
        );
        assert_eq!(
            task_box_end(Some(125), || std::future::ready(false)).await,
            TaskBoxEnd::Remove,
            "a refused start removes the box"
        );
    }

    #[test]
    fn task_run_cwd_is_relative_to_the_upload_root() {
        use camino::Utf8Path;

        let root = Utf8Path::new("/home/dev/project");
        assert_eq!(
            task_run_cwd(root, Utf8Path::new("/home/dev/project/sub/inner")),
            "sub/inner"
        );
        assert_eq!(task_run_cwd(root, root), "");

        let req = entrypoint_run_request(
            "ic",
            &task_run_cwd(root, Utf8Path::new("/home/dev/project/sub")),
        );
        let minimald_rpc::exec::ExecRequest::TaskRun { cwd, .. } =
            minimald_rpc::exec::ExecRequest::parse(&req.encode()).unwrap()
        else {
            panic!("a task run must parse back as a task run");
        };
        assert_eq!(cwd, "sub");
    }

    /// The empty `[vars]` policy, where nothing is denied or ignored.
    fn no_vars_policy() -> boxes::core::policy::VarsPolicy {
        boxes::core::policy::VarsPolicy::empty()
    }

    /// Stand-in for the on-disk policy path, which only ever reaches the
    /// error message.
    fn policy_path_fixture() -> std::path::PathBuf {
        std::path::PathBuf::from("/cfg/minimal/user_policy.toml")
    }

    /// A policy that allows every name. An empty policy would refer every
    /// name to the hook.
    fn allow_all() -> boxes::core::policy::VarsPolicy {
        no_vars_policy().try_with_allow(["*"]).unwrap()
    }

    /// A task's `env_vars` always carry project provenance.
    fn project_source() -> boxes::core::source::Source {
        boxes::core::source::Source::Project {
            path: paths::HostPath::try_new(camino::Utf8PathBuf::from("/home/dev/proj")).unwrap(),
        }
    }

    /// A hook that answers every referred name the same way, recording
    /// what it was asked about. Stands in for the interactive prompt.
    struct ScriptedHook {
        decision: boxes::core::decision::ItemDecision,
        asked: std::cell::RefCell<Vec<String>>,
    }

    impl ScriptedHook {
        fn new(decision: boxes::core::decision::ItemDecision) -> Self {
            Self {
                decision,
                asked: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.borrow().clone()
        }
    }

    impl boxes::core::hooks::PolicyHooks for ScriptedHook {
        fn on_var_unapproved(
            &self,
            _policy: boxes::core::policy::VarsPolicy,
            items: &[boxes::core::hooks::Unapproved<'_, str>],
        ) -> boxes::core::hooks::HookResult<boxes::core::policy::VarsPolicy> {
            self.asked
                .borrow_mut()
                .extend(items.iter().map(|i| i.item().to_string()));
            boxes::core::hooks::HookResult::decided(vec![self.decision; items.len()])
        }

        fn on_attachment_unapproved(
            &self,
            _policy: boxes::core::policy::AttachmentsPolicy,
            _items: &[boxes::core::hooks::Unapproved<'_, camino::Utf8Path>],
        ) -> boxes::core::hooks::HookResult<boxes::core::policy::AttachmentsPolicy> {
            unreachable!("task env resolution never gates attachments")
        }
    }

    /// A hook that panics if asked, for the cases where the policy must
    /// decide on its own.
    struct NeverAsked;

    impl boxes::core::hooks::PolicyHooks for NeverAsked {
        fn on_var_unapproved(
            &self,
            _policy: boxes::core::policy::VarsPolicy,
            items: &[boxes::core::hooks::Unapproved<'_, str>],
        ) -> boxes::core::hooks::HookResult<boxes::core::policy::VarsPolicy> {
            panic!("the policy should have decided alone, was asked about {items:?}");
        }

        fn on_attachment_unapproved(
            &self,
            _policy: boxes::core::policy::AttachmentsPolicy,
            _items: &[boxes::core::hooks::Unapproved<'_, camino::Utf8Path>],
        ) -> boxes::core::hooks::HookResult<boxes::core::policy::AttachmentsPolicy> {
            unreachable!("task env resolution never gates attachments")
        }
    }

    /// Build a task declaration from TOML, for the env-resolution tests.
    fn task_from_toml(toml: &str) -> mfile::Task {
        mfile::File::from_toml_bytes(toml.as_bytes())
            .unwrap()
            .task("t")
            .expect("the fixture declares task `t`")
    }

    #[test]
    fn inherit_resolves_against_the_supplied_client_env() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.ZZ_TASK_TOKEN = { inherit = true }\nexec = 'true'\n",
        );

        let out = resolve_task_env(
            &task,
            "t",
            allow_all(),
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |k| {
                assert_eq!(k, "ZZ_TASK_TOKEN");
                Ok("task-value-123".to_string())
            },
        )
        .expect("an exported variable resolves");

        assert_eq!(
            out.set.get("ZZ_TASK_TOKEN").map(String::as_str),
            Some("task-value-123")
        );
        assert!(out.drop.is_empty());
    }

    #[test]
    fn an_unset_inherited_var_fails_client_side_naming_the_fix() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.ZZ_TASK_TOKEN = { inherit = true }\nexec = 'true'\n",
        );

        let err = resolve_task_env(
            &task,
            "t",
            allow_all(),
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| Err(std::env::VarError::NotPresent),
        )
        .expect_err("an unset inherited variable must be refused");
        let msg = err.to_string();
        assert!(msg.contains("task 't'"), "names the task: {msg}");
        assert!(msg.contains("ZZ_TASK_TOKEN"), "names the variable: {msg}");
        assert!(msg.contains("export it"), "names the fix: {msg}");
    }

    /// An empty inherited value is a value, not an absence.
    #[test]
    fn literals_are_carried_and_empty_inherited_values_survive() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.LITERAL = 'fixed'\nenv_vars.EMPTY = { inherit = true }\nexec = 'true'\n",
        );

        let out = resolve_task_env(
            &task,
            "t",
            allow_all(),
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| Ok(String::new()),
        )
        .expect("resolves");
        assert_eq!(out.set.get("LITERAL").map(String::as_str), Some("fixed"));
        assert_eq!(out.set.get("EMPTY").map(String::as_str), Some(""));
    }

    #[test]
    fn a_task_without_env_vars_resolves_to_nothing() {
        let task = task_from_toml("[tasks.t]\nexec = 'true'\n");
        let out = resolve_task_env(
            &task,
            "t",
            no_vars_policy(),
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| panic!("no variable should be looked up"),
        )
        .expect("resolves");
        assert!(out.is_empty());
        assert!(out.set.is_empty() && out.drop.is_empty());
    }

    #[test]
    fn a_denied_var_fails_the_run_naming_the_policy_file() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }\nexec = 'true'\n",
        );
        let policy = no_vars_policy().try_with_deny(["AWS_*"]).unwrap();

        let err = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| panic!("a denied variable must never be read out of this shell"),
        )
        .expect_err("a denied variable must fail the run");

        let msg = err.to_string();
        assert!(msg.contains("task 't'"), "names the task: {msg}");
        assert!(
            msg.contains("AWS_SECRET_ACCESS_KEY"),
            "names the variable: {msg}"
        );
        assert!(msg.contains("[vars] deny"), "names the rule: {msg}");
        assert!(
            msg.contains("/cfg/minimal/user_policy.toml"),
            "names the policy file: {msg}"
        );
    }

    #[test]
    fn deny_beats_ignore_and_applies_to_literals() {
        let task = task_from_toml("[tasks.t]\nenv_vars.AWS_KEY = 'literal'\nexec = 'true'\n");
        let policy = no_vars_policy()
            .try_with_deny(["AWS_*"])
            .unwrap()
            .try_with_ignore(["AWS_*"])
            .unwrap();

        let err = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| panic!("no lookup happens for a literal"),
        )
        .expect_err("deny must win over ignore");
        assert!(err.to_string().contains("[vars] deny"));
    }

    #[test]
    fn an_ignored_var_is_dropped_without_being_looked_up() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.NOISY_DEBUG = { inherit = true }\n\
             env_vars.KEPT = { inherit = true }\nexec = 'true'\n",
        );
        let policy = no_vars_policy()
            .try_with_ignore(["NOISY_*"])
            .unwrap()
            .try_with_allow(["KEPT"])
            .unwrap();

        let out = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |k| {
                assert_eq!(k, "KEPT", "an ignored variable must not be looked up");
                Ok("kept-value".to_string())
            },
        )
        .expect("an unset but ignored variable is not an error");

        assert_eq!(out.set.get("KEPT").map(String::as_str), Some("kept-value"));
        assert!(!out.set.contains_key("NOISY_DEBUG"));
        assert_eq!(out.set.len(), 1);
        assert!(out.drop.contains("NOISY_DEBUG"));
        assert_eq!(out.drop.len(), 1);
    }

    #[test]
    fn an_unlisted_var_is_referred_to_the_hook_not_carried() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }\nexec = 'true'\n",
        );
        // A non-empty allow set that does not cover the name.
        let policy = no_vars_policy()
            .try_with_allow(["SOMETHING_ELSE_*"])
            .unwrap();
        let hooks = ScriptedHook::new(boxes::core::decision::ItemDecision::AllowOnce);

        let out = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &hooks,
            |_| Ok("secret".to_string()),
        )
        .expect("the hook allowed it");

        assert_eq!(
            hooks.asked(),
            vec!["AWS_SECRET_ACCESS_KEY".to_string()],
            "the unlisted name must reach the hook",
        );
        assert_eq!(
            out.set.get("AWS_SECRET_ACCESS_KEY").map(String::as_str),
            Some("secret"),
        );
    }

    #[test]
    fn an_unapproved_var_is_never_read_from_the_shell() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }\nexec = 'true'\n",
        );
        let hooks = ScriptedHook::new(boxes::core::decision::ItemDecision::IgnoreOnce);

        let out = resolve_task_env(
            &task,
            "t",
            no_vars_policy(),
            &policy_path_fixture(),
            &project_source(),
            &hooks,
            |_| panic!("an unapproved variable must never be read out of this shell"),
        )
        .expect("an ignored variable is not an error");

        assert_eq!(hooks.asked(), vec!["AWS_SECRET_ACCESS_KEY".to_string()]);
        assert!(out.set.is_empty());
        assert!(out.drop.contains("AWS_SECRET_ACCESS_KEY"));
    }

    #[test]
    fn an_empty_policy_refers_every_name() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.A = 'literal'\nenv_vars.B = { inherit = true }\nexec = 'true'\n",
        );
        let hooks = ScriptedHook::new(boxes::core::decision::ItemDecision::AllowOnce);

        resolve_task_env(
            &task,
            "t",
            no_vars_policy(),
            &policy_path_fixture(),
            &project_source(),
            &hooks,
            |_| Ok("v".to_string()),
        )
        .expect("the hook allowed both");

        assert_eq!(hooks.asked(), vec!["A".to_string(), "B".to_string()]);
    }

    /// Drives the real `RefuseAndRecord`, which the doubles above cannot
    /// stand in for.
    #[test]
    fn the_non_interactive_hook_refuses_before_anything_is_read() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }\n\
             env_vars.OTHER = { inherit = true }\nexec = 'true'\n",
        );
        let hooks = RefuseAndRecord::default();

        let err = resolve_task_env(
            &task,
            "t",
            no_vars_policy(),
            &policy_path_fixture(),
            &project_source(),
            &hooks,
            |_| panic!("no value may be read out of the shell on the refusing path"),
        )
        .expect_err("a refusing hook must fail the run");

        // `{:#}` renders the whole anyhow chain, because the gate's abort
        // arrives wrapped in this call site's context.
        let chain = format!("{err:#}");
        assert!(chain.contains("aborted"), "{chain}");
        assert!(
            chain.contains("env_vars"),
            "names the gate that failed: {chain}"
        );
        assert_eq!(
            hooks.into_names(),
            vec!["AWS_SECRET_ACCESS_KEY".to_string(), "OTHER".to_string()],
            "the refused names are what the caller's snippet is built from",
        );
    }

    #[test]
    fn the_refusal_snippet_is_pasteable_toml() {
        let snippet = refused_vars_snippet(&["DEPLOY_TARGET".to_string()]);
        assert!(snippet.contains("[vars]"), "{snippet}");
        assert!(snippet.contains("DEPLOY_TARGET"), "{snippet}");
        let parsed: toml::Value = toml::from_str(&snippet).expect("snippet must parse");
        assert!(parsed.get("vars").is_some());
    }

    /// If the hook answered for the unlisted name first, the non-interactive
    /// lane would ask to allow-list it and hide the denial.
    #[test]
    fn a_denial_is_reported_even_beside_an_unlisted_name() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.AWS_KEY = { inherit = true }\n\
             env_vars.ZZ_UNLISTED = { inherit = true }\nexec = 'true'\n",
        );
        let policy = no_vars_policy().try_with_deny(["AWS_*"]).unwrap();
        let hooks = RefuseAndRecord::default();

        let err = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &hooks,
            |_| panic!("nothing is read out of the shell"),
        )
        .expect_err("the denial must fail the run");

        let msg = err.to_string();
        assert!(msg.contains("AWS_KEY"), "names the denied variable: {msg}");
        assert!(msg.contains("[vars] deny"), "names the rule: {msg}");
        assert!(
            hooks.into_names().is_empty(),
            "the hook must not be consulted once a name is denied",
        );
    }

    #[test]
    fn an_echo_task_resolves_to_nothing_whatever_it_declares() {
        let task = task_from_toml(
            "[tasks.t]\necho = 'hi'\nenv_vars.UNSET = { inherit = true }\n\
             env_vars.AWS_KEY = 'literal'\n",
        );
        // Pinned: were the fixture to stop parsing as an echo task, every
        // assertion below would still pass for the wrong reason.
        assert_eq!(task.action.as_echo(), Some("hi"));
        let policy = no_vars_policy().try_with_deny(["AWS_*"]).unwrap();

        let out = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| panic!("an echo task looks nothing up"),
        )
        .expect("an echo task neither resolves nor denies");

        assert!(out.is_empty(), "nothing to send: {out:?}");
    }

    /// The attachment gate with no prompt, over a task that declares `dir`
    /// read-write, `~/out` and the file `file` read-only, under `policy`.
    fn gate_host_attachments(
        dir: &std::path::Path,
        file: &std::path::Path,
        policy: &str,
    ) -> Result<Vec<boxes::HostTaskAttachment>, anyhow::Error> {
        let (_dir, project) = project_with(&format!(
            "[tasks.cache]\nexec = 'true'\n\
             attachments.dir.{dir:?} = \"read-write\"\n\
             attachments.dir.\"~/out\" = \"read-write\"\n\
             attachments.file.{file:?} = \"read-only\"\n",
            dir = dir.to_str().unwrap(),
            file = file.to_str().unwrap(),
        ));
        let declared = declared_task(&project, "cache", crate::TypeFilter::TASK, "min task run")
            .expect("the task loads");
        let config = tempfile::tempdir().unwrap();
        let policy_path = config.path().join("user_policy.toml");
        std::fs::write(&policy_path, policy).unwrap();
        let user_policy = boxes::core::policy::read_user_policy_or_default(&policy_path).unwrap();
        let global = GlobalArgs {
            no_input: true,
            ..Default::default()
        };
        gate_host_entries(
            false,
            &global,
            &declared,
            "cache",
            "min task run",
            &project,
            user_policy.clone(),
            &policy_path,
        )
        .map(|(held, after)| {
            assert_eq!(after, user_policy, "no prompt, so no rule is added");
            held
        })
    }

    #[test]
    fn the_attachment_gate_holds_each_entry_outside_home_as_the_policy_decides_it() {
        use boxes::HostTaskAttachmentDecision as Decision;
        let host = tempfile::tempdir().unwrap();
        let host_dir = host.path().canonicalize().unwrap();
        let dir = host_dir.join("build-cache");
        let file = host_dir.join("token");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, "x").unwrap();
        let held =
            |path: &std::path::Path, file: bool, decision: Decision| boxes::HostTaskAttachment {
                path: path.to_str().unwrap().to_owned(),
                file,
                decision,
            };

        let both = format!("[patches]\nallow = [{dir:?}, {file:?}]\n");
        assert_eq!(
            gate_host_attachments(&dir, &file, &both).expect("both entries are allowed"),
            [
                held(&dir, false, Decision::ReadWrite),
                held(&file, true, Decision::ReadOnly),
            ],
            "an entry under `~/` is not judged and not held"
        );

        let one_ignored = format!("[patches]\nallow = [{dir:?}]\nignore = [{file:?}]\n");
        assert_eq!(
            gate_host_attachments(&dir, &file, &one_ignored).expect("no entry is refused"),
            [
                held(&dir, false, Decision::ReadWrite),
                held(&file, true, Decision::Ignored),
            ]
        );

        let undecided =
            gate_host_attachments(&dir, &file, &format!("[patches]\nallow = [{dir:?}]\n"))
                .expect_err("an entry no rule decides is refused where no one can be asked")
                .to_string();
        assert!(undecided.contains("would require approval"), "{undecided}");
        assert!(undecided.ends_with("No box was created."), "{undecided}");
        assert!(undecided.contains(file.to_str().unwrap()), "{undecided}");
        assert!(!undecided.contains("build-cache"), "{undecided}");

        let denied = gate_host_attachments(
            &dir,
            &file,
            &format!("[patches]\nallow = [{dir:?}, {file:?}]\ndeny = [{file:?}]\n"),
        )
        .expect_err("a denied entry refuses the run");
        assert!(
            denied.downcast_ref::<TaskAttachmentsRefused>().is_some(),
            "{denied:?}"
        );
        let denied = denied.to_string();
        assert!(denied.contains("attachments.file"), "{denied}");
    }

    /// The attachment gate with no prompt, over a task whose attachment lines
    /// are `entries`, under `policy`.
    fn gate_entries(
        entries: &str,
        policy: &str,
    ) -> Result<Vec<boxes::HostTaskAttachment>, anyhow::Error> {
        let (_dir, project) = project_with(&format!("[tasks.cache]\nexec = 'true'\n{entries}"));
        let declared = declared_task(&project, "cache", crate::TypeFilter::TASK, "min task run")
            .expect("the task loads");
        let config = tempfile::tempdir().unwrap();
        let policy_path = config.path().join("user_policy.toml");
        std::fs::write(&policy_path, policy).unwrap();
        let user_policy = boxes::core::policy::read_user_policy_or_default(&policy_path).unwrap();
        let global = GlobalArgs {
            no_input: true,
            ..Default::default()
        };
        gate_host_entries(
            false,
            &global,
            &declared,
            "cache",
            "min task run",
            &project,
            user_policy,
            &policy_path,
        )
        .map(|(held, _)| held)
    }

    /// An allowed entry inside an allowed read-write directory entry, or at its
    /// path, is refused before the create with exit 3, naming both; compared
    /// by component on the declared and the resolved paths. An outer entry
    /// that is read-only or ignored lets the inner one through.
    #[test]
    fn an_entry_inside_a_read_write_entry_is_refused_before_the_create() {
        let host = tempfile::tempdir().unwrap();
        let host = host.path().canonicalize().unwrap();
        let p = |path: std::path::PathBuf| path.to_str().unwrap().to_owned();
        let work = p(host.join("work"));
        let cache = format!("{work}/cache");
        let token = format!("{work}/token");
        let link = p(host.join("link"));
        let via_link = format!("{link}/cache");
        let close = p(host.join("cache"));
        let cache2 = p(host.join("cache2"));
        for dir in [&cache, &close, &cache2] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(&token, "x").unwrap();
        std::os::unix::fs::symlink(&work, &link).unwrap();
        let all = [&work, &cache, &token, &via_link, &close, &cache2];
        let allow = format!("[patches]\nallow = {all:?}\n");
        // An outer directory entry and an inner entry of `kind`.
        let pair = |outer: &str, set: &str, kind: &str, inner: &str, inner_set: &str| {
            format!(
                "attachments.dir.{outer:?} = \"{set}\"\n\
                 attachments.{kind}.{inner:?} = \"{inner_set}\"\n"
            )
        };
        let refused = |entries: String, inner: &str| {
            let refused = gate_entries(&entries, &allow).expect_err(inner);
            assert!(
                refused.downcast_ref::<TaskAttachmentsRefused>().is_some(),
                "{refused:?}"
            );
            let text = refused.to_string();
            assert!(
                text.contains(&format!("\"{inner}\" inside the read-write"))
                    && text.contains(&format!("attachments.dir.\"{work}\""))
                    && text.ends_with("No box was created."),
                "{text}"
            );
        };

        refused(
            pair(&work, "read-write", "dir", &cache, "read-only"),
            &cache,
        );
        refused(
            pair(&work, "read-write", "file", &token, "read-only"),
            &token,
        );
        // Declared elsewhere, the entry resolves inside the outer one.
        refused(
            pair(&work, "read-write", "dir", &via_link, "read-only"),
            &via_link,
        );
        // The same path as a directory and as a file: the judge refuses a directory declared as a
        // file before the pair is looked at.
        let both = gate_entries(
            &pair(&work, "read-write", "file", &work, "read-only"),
            &allow,
        )
        .expect_err("a directory declared as a file entry");
        assert!(
            both.downcast_ref::<TaskAttachmentsRefused>().is_some(),
            "{both:?}"
        );
        let both = both.to_string();
        assert!(
            both.contains("is a directory, and the entry declares a file")
                && both.ends_with("No box was created."),
            "{both}"
        );

        // The holder of a read-only mount cannot change what a path inside it names.
        gate_entries(
            &pair(&work, "read-only", "dir", &cache, "read-write"),
            &allow,
        )
        .expect("an outer read-only entry lets the inner one through");
        // An ignored entry is not mounted.
        let held = gate_entries(
            &pair(&work, "read-write", "dir", &cache, "read-write"),
            &format!("[patches]\nallow = [{cache:?}]\nignore = [{work:?}]\n"),
        )
        .expect("an ignored outer entry lets the inner one through");
        let decisions: Vec<_> = held.iter().map(|h| (h.path.as_str(), h.decision)).collect();
        assert_eq!(
            decisions,
            [
                (work.as_str(), boxes::HostTaskAttachmentDecision::Ignored),
                (cache.as_str(), boxes::HostTaskAttachmentDecision::ReadWrite),
            ]
        );
        // A sibling whose name starts with the other's is not inside it.
        gate_entries(
            &pair(&close, "read-write", "dir", &cache2, "read-write"),
            &allow,
        )
        .expect("`cache2` is not inside `cache`");
    }

    /// With input allowed but no terminal to ask on, the gate takes the
    /// headless lane: an entry no rule decides is refused with the allow
    /// lines, and nothing is asked. Where a terminal can prompt, as when the
    /// tests run in one, there is nothing to check.
    #[test]
    fn with_no_terminal_the_gate_refuses_an_undecided_entry_without_asking() {
        if crate::can_prompt_interactively() {
            return;
        }
        let host = tempfile::tempdir().unwrap();
        let dir = host.path().canonicalize().unwrap().join("build-cache");
        std::fs::create_dir(&dir).unwrap();
        let dir = dir.to_str().unwrap().to_owned();
        let (_project_dir, project) = project_with(&format!(
            "[tasks.cache]\nexec = 'true'\nattachments.dir.{dir:?} = \"read-write\"\n"
        ));
        let declared = declared_task(&project, "cache", crate::TypeFilter::TASK, "min task run")
            .expect("the task loads");
        let config = tempfile::tempdir().unwrap();
        let policy_path = config.path().join("user_policy.toml");
        let global = GlobalArgs {
            no_input: false,
            ..Default::default()
        };
        let policy = boxes::core::policy::UserPolicy::empty();
        let refused = gate_host_entries(
            false,
            &global,
            &declared,
            "cache",
            "min task run",
            &project,
            policy,
            &policy_path,
        )
        .expect_err("an entry no rule decides is refused where no one can be asked")
        .to_string();
        assert!(
            refused.contains("would require approval") && refused.contains(&dir),
            "{refused}"
        );
    }

    /// Where the box would run in a VM, a host entry that would be mounted is
    /// refused before anyone is asked, approved or not: the refusal names the
    /// entry and says that an approval would not let it start there, and it
    /// offers no rule. An entry the policy ignores does not refuse the run. On
    /// this machine the refusal of an undecided entry offers the rule and does
    /// not speak of a VM.
    #[test]
    fn a_host_entry_for_a_box_in_a_vm_is_refused_without_asking() {
        let host = tempfile::tempdir().unwrap();
        let dir = host.path().canonicalize().unwrap().join("build-cache");
        std::fs::create_dir(&dir).unwrap();
        let dir = dir.to_str().unwrap().to_owned();
        let (_project_dir, project) = project_with(&format!(
            "[tasks.cache]\nexec = 'true'\nattachments.dir.{dir:?} = \"read-write\"\n"
        ));
        let declared = declared_task(&project, "cache", crate::TypeFilter::TASK, "min task run")
            .expect("the task loads");
        let config = tempfile::tempdir().unwrap();
        let policy_path = config.path().join("user_policy.toml");
        let policy = |text: &str| {
            std::fs::write(&policy_path, text).unwrap();
            boxes::core::policy::read_user_policy_or_default(&policy_path).unwrap()
        };
        // Input is allowed, so on this machine a terminal would be asked.
        let global = GlobalArgs::default();
        let gate = |in_vm: bool, rules: &str| {
            gate_host_entries(
                in_vm,
                &global,
                &declared,
                "cache",
                "min task run",
                &project,
                policy(rules),
                &policy_path,
            )
        };
        let refusal = |rules: &str| {
            let refused = gate(true, rules).expect_err("a VM mounts no such entry");
            assert!(
                refused.downcast_ref::<TaskAttachmentsRefused>().is_some(),
                "{refused:?}"
            );
            refused.to_string()
        };

        for rules in ["", &format!("[patches]\nallow = [{dir:?}]\n")] {
            let in_vm = refusal(rules);
            assert!(
                in_vm.contains(&format!("`{dir}`, which is not under `~/`"))
                    && in_vm.contains(HOST_ENTRY_IN_A_VM)
                    && in_vm.ends_with("No box was created."),
                "{in_vm}"
            );
            assert!(
                !in_vm.contains("would require approval") && !in_vm.contains("[patches]"),
                "{in_vm}"
            );
            // On Linux the native daemon is the other choice; on macOS every box runs in a VM.
            assert_eq!(
                in_vm.contains("run the task on the native daemon")
                    && in_vm.contains("`min --provider local task run cache`"),
                cfg!(target_os = "linux"),
                "{in_vm}"
            );
        }
        // The other choice is the run the person typed, on the native daemon.
        if cfg!(target_os = "linux") {
            let typed = gate_host_entries(
                true,
                &global,
                &declared,
                "cache",
                "min box run",
                &project,
                policy(""),
                &policy_path,
            )
            .expect_err("a VM mounts no such entry")
            .to_string();
            assert!(
                typed.contains("`min --provider local box run cache`"),
                "{typed}"
            );
        }
        let (held, _) = gate(true, &format!("[patches]\nignore = [{dir:?}]\n"))
            .expect("an ignored entry is not mounted, so it does not refuse the run");
        assert_eq!(
            held,
            [boxes::HostTaskAttachment {
                path: dir.clone(),
                file: false,
                decision: boxes::HostTaskAttachmentDecision::Ignored,
            }]
        );

        // The provider decides which of the two a run is.
        let by_provider = |provider: crate::Provider| {
            let global = GlobalArgs {
                no_input: true,
                provider: Some(provider),
                ..Default::default()
            };
            gate_task_attachments(
                &global,
                &declared,
                "cache",
                "min task run",
                &project,
                policy(""),
                &policy_path,
            )
            .expect_err("an entry no rule decides is refused where no one can be asked")
            .to_string()
        };
        assert!(
            by_provider(crate::Provider::LocalMinvmd).contains(HOST_ENTRY_IN_A_VM),
            "the VM provider"
        );
        if !cfg!(target_os = "macos") {
            let native = by_provider(crate::Provider::Local);
            assert!(
                native.contains("would require approval") && !native.contains(HOST_ENTRY_IN_A_VM),
                "{native}"
            );
        }
    }

    /// Under the version-skew override a run whose task declares an entry
    /// outside `~/` is refused before the entries are judged, with exit 3,
    /// naming the entry and the variable. Without the override, or with no
    /// such entry, it goes on.
    #[test]
    fn a_host_entry_under_the_skew_override_is_refused_before_the_create() {
        let entries = |dirs: &[&str]| mfile::EnvAttachments {
            dir: dirs
                .iter()
                .map(|dir| ((*dir).to_string(), mfile::AttachmentSetting::ReadWrite))
                .collect(),
            ..Default::default()
        };
        let declared = entries(&["~/.cache", "/work/build-cache"]);
        let refused = refuse_host_entries_under_skew("cache", &declared, true)
            .expect_err("the override cannot tell whether the daemon reads the approval");
        assert!(
            refused.downcast_ref::<TaskAttachmentsRefused>().is_some(),
            "{refused:?}"
        );
        let text = refused.to_string();
        assert!(
            text.contains("`/work/build-cache`")
                && text.contains(minimal_client::SKEW_OVERRIDE_VAR)
                && text.ends_with("No box was created."),
            "{text}"
        );
        assert!(refuse_host_entries_under_skew("cache", &declared, false).is_ok());
        assert!(refuse_host_entries_under_skew("cache", &entries(&["~/.cache"]), true).is_ok());
        assert!(refuse_host_entries_under_skew("cache", &entries(&[]), true).is_ok());
    }

    /// The prompt asks about a path with the setting of the entry that names it, as declared or
    /// through a symbolic link, and as read-write when no entry or a read-write one does.
    #[test]
    fn the_prompt_asks_with_the_setting_of_the_entry_that_names_the_path() {
        use mfile::AttachmentSetting::{ReadOnly, ReadWrite};
        let host = tempfile::tempdir().unwrap();
        let host = host.path().canonicalize().unwrap();
        let target = host.join("target");
        let link = host.join("link");
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let p = |path: &std::path::Path| path.to_str().unwrap().to_owned();
        let mut outside = mfile::EnvAttachments::default();
        outside.dir.insert(p(&link), ReadOnly);
        outside.dir.insert("/no/such/rw".to_owned(), ReadWrite);
        assert_eq!(asked_setting(&outside, &p(&link)), ReadOnly);
        assert_eq!(
            asked_setting(&outside, &p(&target)),
            ReadOnly,
            "the link's target"
        );
        assert_eq!(asked_setting(&outside, "/no/such/rw"), ReadWrite);
        assert_eq!(
            asked_setting(&outside, "/elsewhere"),
            ReadWrite,
            "no entry names it"
        );
        outside.file.insert(p(&target), ReadWrite);
        assert_eq!(
            asked_setting(&outside, &p(&target)),
            ReadWrite,
            "a read-write entry names it too"
        );
    }

    /// What a [`HostEntryJudge`] borrows: a project, a policy file that does
    /// not exist yet, and the task's directory entries outside `~/`.
    struct HostEntryFixture {
        _project_dir: tempfile::TempDir,
        project: std::path::PathBuf,
        _config: tempfile::TempDir,
        policy_path: std::path::PathBuf,
        outside: mfile::EnvAttachments,
        home: Option<std::path::PathBuf>,
        vars: mfile::task_attachment_policy::ProcessEnv,
    }

    impl HostEntryFixture {
        fn new(dirs: &[(&str, mfile::AttachmentSetting)]) -> Self {
            let project_dir = tempfile::tempdir().unwrap();
            let project = project_dir.path().canonicalize().unwrap();
            let config = tempfile::tempdir().unwrap();
            let policy_path = config.path().join("user_policy.toml");
            let mut outside = mfile::EnvAttachments::default();
            for (path, setting) in dirs {
                outside.dir.insert((*path).to_owned(), setting.clone());
            }
            Self {
                _project_dir: project_dir,
                project,
                _config: config,
                policy_path,
                outside,
                home: std::env::home_dir(),
                vars: mfile::task_attachment_policy::ProcessEnv::current(),
            }
        }

        fn judge(&self) -> HostEntryJudge<'_> {
            HostEntryJudge {
                task_name: "cache",
                outside: &self.outside,
                policy_path: &self.policy_path,
                project: &self.project,
                home: self.home.as_deref(),
                vars: &self.vars,
            }
        }

        fn saved(&self) -> boxes::core::policy::UserPolicy {
            boxes::core::policy::read_user_policy_or_default(&self.policy_path).unwrap()
        }
    }

    /// A policy whose `[patches]` holds `allow` and `ignore`.
    fn patches(allow: &[&str], ignore: &[&str]) -> boxes::core::policy::UserPolicy {
        let literal = |paths: &[&str]| -> Vec<String> {
            paths
                .iter()
                .map(|path| boxes::core::expansion::literal_policy_pattern(path))
                .collect()
        };
        boxes::core::policy::UserPolicy::empty().with_attachments(
            boxes::core::policy::AttachmentsPolicy::empty()
                .with_allow(literal(allow))
                .with_ignore(literal(ignore)),
        )
    }

    /// Two fresh directories, `a` and `b`, under a canonical temporary one.
    fn two_host_dirs() -> (tempfile::TempDir, String, String) {
        let host = tempfile::tempdir().unwrap();
        let root = host.path().canonicalize().unwrap();
        let [a, b] = ["a", "b"].map(|name| {
            let dir = root.join(name);
            std::fs::create_dir(&dir).unwrap();
            dir.to_str().unwrap().to_owned()
        });
        (host, a, b)
    }

    /// Allow once and ignore once decide this run: the entry allowed once is
    /// kept with its setting, the one ignored once is ignored, and neither
    /// choice is in the policy returned or saved.
    #[test]
    fn a_one_time_choice_decides_this_run_and_is_never_saved() {
        use boxes::core::decision::ItemDecision;
        use boxes::core::hooks::HookResult;
        use mfile::AttachmentSetting::{ReadOnly, ReadWrite};
        let (_host, a, b) = two_host_dirs();
        let fixture = HostEntryFixture::new(&[(a.as_str(), ReadWrite), (b.as_str(), ReadOnly)]);
        let before = boxes::core::policy::UserPolicy::empty();
        let (kept, ignored, after) = ask_host_entries(&fixture.judge(), &before, |asked| {
            assert_eq!(
                asked,
                [
                    (camino::Utf8Path::new(&a), ReadWrite),
                    (camino::Utf8Path::new(&b), ReadOnly),
                ]
            );
            let decisions = asked
                .iter()
                .map(|(path, _)| {
                    if path.as_str() == a {
                        ItemDecision::AllowOnce
                    } else {
                        ItemDecision::IgnoreOnce
                    }
                })
                .collect();
            (HookResult::decided(decisions), before.clone())
        })
        .expect("both entries are decided for this run");
        assert_eq!(kept.dir.keys().collect::<Vec<_>>(), [&a]);
        assert_eq!(kept.dir[&a], ReadWrite);
        assert!(kept.file.is_empty());
        assert_eq!(ignored.as_slice(), std::slice::from_ref(&b));
        assert_eq!(
            after, before,
            "a one-time choice is not in the policy returned"
        );
        assert!(
            !fixture.policy_path.exists(),
            "a one-time choice is not saved"
        );
    }

    /// A rule the prompt added for good is saved and returned, and the entry
    /// it allows is kept.
    #[test]
    fn a_rule_chosen_at_the_prompt_is_saved_and_returned() {
        use boxes::core::decision::ItemDecision;
        use boxes::core::hooks::HookResult;
        let (_host, a, _) = two_host_dirs();
        let fixture = HostEntryFixture::new(&[(a.as_str(), mfile::AttachmentSetting::ReadOnly)]);
        let before = boxes::core::policy::UserPolicy::empty();
        let rule = patches(&[a.as_str()], &[]);
        let (kept, ignored, after) = ask_host_entries(&fixture.judge(), &before, |asked| {
            assert_eq!(asked.len(), 1);
            (
                HookResult::decided(vec![ItemDecision::UseRule]),
                rule.clone(),
            )
        })
        .expect("the rule allows the entry");
        assert!(kept.dir.contains_key(&a), "{kept:?}");
        assert!(ignored.is_empty(), "{ignored:?}");
        assert_eq!(after, rule);
        assert_eq!(
            fixture.saved().attachments().allow(),
            rule.attachments().allow()
        );
    }

    /// An aborted prompt refuses the run, and a rule chosen for good before
    /// the abort is saved first.
    #[test]
    fn an_aborted_prompt_saves_the_rules_chosen_before_it_refuses() {
        use boxes::core::hooks::HookResult;
        use mfile::AttachmentSetting::{ReadOnly, ReadWrite};
        let (_host, a, b) = two_host_dirs();
        let fixture = HostEntryFixture::new(&[(a.as_str(), ReadWrite), (b.as_str(), ReadOnly)]);
        let before = boxes::core::policy::UserPolicy::empty();
        let rule = patches(&[], &[b.as_str()]);
        let refused = ask_host_entries(&fixture.judge(), &before, |_| {
            (HookResult::abort(), rule.clone())
        })
        .expect_err("an aborted prompt refuses the run")
        .to_string();
        assert!(refused.contains("was not approved"), "{refused}");
        assert_eq!(
            fixture.saved().attachments().ignore(),
            rule.attachments().ignore()
        );
    }

    /// An entry inside a read-write entry that could be mounted is refused
    /// before anyone is asked. With the outer entry ignored by the policy,
    /// the inner one is asked about.
    #[test]
    fn a_nested_pair_is_refused_before_anyone_is_asked() {
        use boxes::core::decision::ItemDecision;
        use boxes::core::hooks::HookResult;
        use mfile::AttachmentSetting::{ReadOnly, ReadWrite};
        let (_host, work, _) = two_host_dirs();
        let cache = format!("{work}/cache");
        std::fs::create_dir(&cache).unwrap();
        let fixture =
            HostEntryFixture::new(&[(work.as_str(), ReadWrite), (cache.as_str(), ReadOnly)]);
        let refused = ask_host_entries(
            &fixture.judge(),
            &boxes::core::policy::UserPolicy::empty(),
            |_| panic!("no one is asked about a pair that cannot mount"),
        )
        .expect_err("the pair is refused")
        .to_string();
        assert!(
            refused.contains(&format!("\"{cache}\" inside the read-write")),
            "{refused}"
        );
        assert!(!fixture.policy_path.exists());

        let outer_ignored = patches(&[], &[work.as_str()]);
        let (kept, ignored, _) = ask_host_entries(&fixture.judge(), &outer_ignored, |asked| {
            assert_eq!(asked, [(camino::Utf8Path::new(&cache), ReadOnly)]);
            (
                HookResult::decided(vec![ItemDecision::AllowOnce]),
                outer_ignored.clone(),
            )
        })
        .expect("an ignored outer entry is not mounted");
        assert!(kept.dir.contains_key(&cache), "{kept:?}");
        assert_eq!(ignored.as_slice(), std::slice::from_ref(&work));
    }

    #[test]
    fn the_attachment_gate_judges_nothing_for_a_task_that_stays_under_home() {
        let (_dir, project) = project_with(
            "[tasks.p]\nexec = 'true'\nattachments.dir.\"~/out\" = \"read-write\"\n\n\
             [tasks.rel]\nexec = 'true'\nattachments.dir.\"out\" = \"read-write\"\n",
        );
        let global = GlobalArgs {
            no_input: true,
            ..Default::default()
        };
        // A policy file that does not exist: nothing reads it.
        let policy_path = project.as_std_path().join("no-policy.toml");
        let policy = boxes::core::policy::UserPolicy::empty();
        let declared = declared_task(&project, "p", crate::TypeFilter::TASK, "min task run")
            .expect("the task loads");
        let (held, _) = gate_host_entries(
            false,
            &global,
            &declared,
            "p",
            "min task run",
            &project,
            policy.clone(),
            &policy_path,
        )
        .expect("an entry under `~/` needs no approval");
        assert!(held.is_empty());

        let declared = declared_task(&project, "rel", crate::TypeFilter::TASK, "min task run")
            .expect("the task loads");
        let refused = gate_host_entries(
            false,
            &global,
            &declared,
            "rel",
            "min task run",
            &project,
            policy,
            &policy_path,
        )
        .expect_err("a relative entry names no path");
        assert!(
            refused.downcast_ref::<TaskAttachmentsRefused>().is_some(),
            "{refused:?}"
        );
        let refused = refused.to_string();
        assert!(
            refused.contains("neither under `~/` nor an absolute path")
                && refused.contains("`[patches]`")
                && refused.contains("a box in a VM cannot mount one"),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn task_run_rejects_an_undeclared_task_client_side() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            b"[tasks.build]\necho = 'x'\n",
        )
        .unwrap();

        let global = GlobalArgs {
            repo_dir: Some(project.path().to_path_buf()),
            no_input: true,
            ..Default::default()
        };
        let args = BoxRunArgs {
            entry: "deploy".into(),
            name: None,
            overrides: crate::StartOverrideArgs {
                network: None,
                egress: crate::EgressArgs::default(),
                other: crate::cli::BoxOverrideArgs::default(),
                ..crate::StartOverrideArgs::default()
            },
            detach: false,
            args: vec![],
        };

        let err = cmd_box_run(&global, args, crate::TypeFilter::TASK, "min task run")
            .await
            .expect_err("an undeclared task must be rejected before the daemon");
        let msg = err.to_string();
        assert!(msg.contains("unknown task 'deploy'"), "got: {msg}");
        assert!(msg.contains("declared tasks: build"), "got: {msg}");
    }

    #[tokio::test]
    async fn task_run_refuses_an_unapproved_inherited_var_client_side() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            b"[tasks.build]\nexec = 'true'\nenv_vars.ZZ_TASK_TOKEN = { inherit = true }\n",
        )
        .unwrap();

        // An empty `[vars]` policy, isolated from the developer's real
        // config, so the variable is always unapproved and the run always
        // reaches the refusal asserted below rather than the inherited
        // lookup a permissive developer policy would allow.
        let config = tempfile::tempdir().unwrap();
        let minimal_dir = config.path().join("minimal");
        std::fs::create_dir_all(&minimal_dir).unwrap();
        std::fs::write(minimal_dir.join("user_policy.toml"), "[vars]\n").unwrap();

        let global = GlobalArgs {
            repo_dir: Some(project.path().to_path_buf()),
            config_dir: Some(config.path().to_path_buf()),
            no_input: true,
            ..Default::default()
        };
        let args = BoxRunArgs {
            entry: "build".into(),
            name: None,
            overrides: crate::StartOverrideArgs {
                network: None,
                egress: crate::EgressArgs::default(),
                other: crate::cli::BoxOverrideArgs::default(),
                ..crate::StartOverrideArgs::default()
            },
            detach: false,
            args: vec![],
        };

        let err = cmd_box_run(&global, args, crate::TypeFilter::TASK, "min task run")
            .await
            .expect_err("an unapproved inherited variable must be refused before the daemon");
        let msg = err.to_string();
        assert!(msg.contains("task 'build'"), "names the task: {msg}");
        assert!(
            msg.contains("1 environment variable"),
            "names the count: {msg}"
        );
        assert!(
            msg.contains("policy does not allow"),
            "names the gate: {msg}"
        );
    }

    #[tokio::test]
    async fn task_run_rejects_an_unset_inherited_var_client_side() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            b"[tasks.build]\nexec = 'true'\nenv_vars.ZZ_MINIMAL_TASK_RUN_UNSET_INHERITED = { inherit = true }\n",
        )
        .unwrap();

        // A policy that allows the variable, so the gate does not refuse it
        // and the unset-inherited lookup is what fails.
        let config = tempfile::tempdir().unwrap();
        let minimal_dir = config.path().join("minimal");
        std::fs::create_dir_all(&minimal_dir).unwrap();
        std::fs::write(
            minimal_dir.join("user_policy.toml"),
            "[vars]\nallow = [\"ZZ_MINIMAL_TASK_RUN_UNSET_INHERITED\"]\n",
        )
        .unwrap();

        let global = GlobalArgs {
            repo_dir: Some(project.path().to_path_buf()),
            config_dir: Some(config.path().to_path_buf()),
            no_input: true,
            ..Default::default()
        };
        let args = BoxRunArgs {
            entry: "build".into(),
            name: None,
            overrides: crate::StartOverrideArgs {
                network: None,
                egress: crate::EgressArgs::default(),
                other: crate::cli::BoxOverrideArgs::default(),
                ..crate::StartOverrideArgs::default()
            },
            detach: false,
            args: vec![],
        };

        let err = cmd_box_run(&global, args, crate::TypeFilter::TASK, "min task run")
            .await
            .expect_err("an unset inherited variable must be rejected before the daemon");
        let msg = err.to_string();
        assert!(msg.contains("task 'build'"), "names the task: {msg}");
        assert!(
            msg.contains("ZZ_MINIMAL_TASK_RUN_UNSET_INHERITED"),
            "names the variable: {msg}"
        );
        assert!(msg.contains("export it"), "names the fix: {msg}");
    }

    /// A project directory whose `minimal.toml` is `body`.
    fn project_with(body: &str) -> (tempfile::TempDir, camino::Utf8PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(mfile::MFILE_NAME), body).unwrap();
        let path = camino::Utf8PathBuf::from_path_buf(dir.path().to_path_buf())
            .expect("temp path is UTF-8");
        (dir, path)
    }

    /// The network of the box that a run of task `task` by `verb`, with
    /// `network` and `flags`, creates on a host of kind `kind`
    /// ([`crate::tests::run_network`]).
    fn run_network(
        project: &camino::Utf8Path,
        task: &str,
        filter: crate::TypeFilter,
        network: Option<crate::CliNetworkMode>,
        flags: &crate::EgressArgs,
        kind: paths::HostKind,
    ) -> Result<crate::tests::RunNetwork, anyhow::Error> {
        let run = RunEntry {
            filter,
            command: crate::tests::run_command_of(filter),
            entry: task.to_owned(),
            detach: false,
            overrides: crate::StartOverrideArgs {
                network,
                egress: flags.clone(),
                ..crate::StartOverrideArgs::default()
            },
            box_name: None,
            args: Vec::new(),
        };
        crate::tests::run_network(project, &run, kind)
    }

    /// [`run_network`] of `min task run` on a native host.
    fn box_network(
        project: &camino::Utf8Path,
        task: &str,
        network: Option<crate::CliNetworkMode>,
        flags: &crate::EgressArgs,
    ) -> Result<crate::tests::RunNetwork, anyhow::Error> {
        run_network(
            project,
            task,
            crate::TypeFilter::TASK,
            network,
            flags,
            paths::HostKind::Minimald,
        )
    }

    #[test]
    fn task_box_network_unchanged_without_flags_or_declaration() {
        let (_dir, project) = project_with("[tasks.build]\nexec = 'true'\n");
        let net = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect("a task with no network declaration runs");
        assert_eq!(net.mode, boxes::NetworkMode::HostNet);
        assert_eq!(net.policy, boxes::BoxPolicy::default());
        assert!(net.hints.is_empty());
        assert_eq!(net.mode_layer, None);
        // The same on a VM host, where `host_ip` is the default too.
        let net = run_network(
            &project,
            "build",
            crate::TypeFilter::ANY,
            None,
            &crate::EgressArgs::default(),
            paths::HostKind::Minvmd,
        )
        .unwrap();
        assert_eq!(
            (net.mode, net.policy),
            (boxes::NetworkMode::HostNet, boxes::BoxPolicy::default())
        );
    }

    #[test]
    fn task_box_network_resolves_the_services_it_uses() {
        let (_dir, project) = project_with(
            "[tasks.build]\nexec = 'true'\nnetwork = { mode = \"own_ip\", uses = [\"claude-ai-connectors\"] }\n",
        );
        let net = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect("the task runs");
        assert_eq!(
            net.policy.egress.and_then(|e| e.allow_dns_hosts),
            Some(vec!["mcp-proxy.anthropic.com".to_owned()])
        );
        let (_dir, project) = project_with(
            "[tasks.build]\nexec = 'true'\nnetwork = { uses = [\"claude-ai-connectors\"] }\n",
        );
        let net = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect("the task runs");
        assert_eq!(net.mode, boxes::NetworkMode::HostNet);
        assert_eq!(net.policy, boxes::BoxPolicy::default());

        let uses_linear = "[tasks.build]\nexec = 'true'\nnetwork = { mode = \"own_ip\", uses = [\"linear-api-key\"] }\n";
        let (_dir, project) = project_with(uses_linear);
        let net = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect("the run leaves the secret out");
        assert_eq!(
            net.policy.egress.and_then(|e| e.allow_dns_hosts),
            Some(vec!["api.linear.app".to_owned()])
        );
        let (_dir, project) = project_with(&format!(
            "{uses_linear}\n[tasks.build.secrets.LINEAR_API_KEY]\nsource = \"store\"\n\
             store = \"keychain\"\nid = \"linear-api-key\"\n"
        ));
        let error = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect_err("the service's secret needs a box DNS resolver");
        let refused = error
            .downcast_ref::<boxes::core::bep::ActivationRefused>()
            .unwrap_or_else(|| panic!("{error:#}"));
        assert_eq!(refused.exit_code(), 3, "{error:#}");
    }

    /// `min task run --network none` clears the egress and the ingress that
    /// the task inherits, and is not refused. Without the flag, a task box
    /// applies no file ingress, so `ingress` in `[defaults]` refuses the run.
    /// An egress flag on a `none` box is still refused.
    #[test]
    fn network_none_flag_drops_file_egress_and_ingress_on_task_run() {
        let (_dir, project) = project_with(
            "[defaults.network]\nmode = \"own_ip\"\n\
             egress = { allow_dns_hosts = [\"a.example\"] }\n\
             ingress = [{ port = 8080 }]\n\n\
             [tasks.build]\nexec = 'true'\n",
        );
        let net = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect("the run takes the [defaults] ingress");
        assert_eq!(net.mode, boxes::NetworkMode::OwnIp);
        assert_eq!(
            net.policy
                .ingress
                .map(|ingress| ingress.port_mappings.len()),
            Some(1),
            "the box publishes the port of [defaults]"
        );

        let net = box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::NoNet),
            &crate::EgressArgs::default(),
        )
        .expect("--network none is not refused");
        assert_eq!(net.mode, boxes::NetworkMode::NoNet);
        assert_eq!(net.policy.egress, None);
        assert_eq!(net.policy.ingress, None);

        let flags = crate::EgressArgs {
            allow_dns_hosts: vec!["b.example".to_owned()],
            ..crate::EgressArgs::default()
        };
        box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::NoNet),
            &flags,
        )
        .expect_err("an egress flag on a none box is refused");
    }

    /// A more specific `mode = "none"` clears the `ingress` of an earlier
    /// layer, so that ingress does not refuse the run. An `ingress` with no
    /// such mode still refuses.
    #[test]
    fn task_none_mode_clears_inherited_ingress() {
        let (_dir, project) = project_with(
            "[defaults.network]\nmode = \"own_ip\"\ningress = [{ port = 8080 }]\n\n\
             [tasks.offline]\nexec = 'true'\n\n[tasks.offline.network]\nmode = \"none\"\n\n\
             [tasks.online]\nexec = 'true'\n",
        );
        let offline = box_network(&project, "offline", None, &crate::EgressArgs::default())
            .expect("none clears the inherited ingress");
        assert_eq!(offline.mode, boxes::NetworkMode::NoNet);
        assert_eq!(offline.policy.ingress, None);
        let online = box_network(&project, "online", None, &crate::EgressArgs::default())
            .expect("the run takes the inherited ingress");
        assert_eq!(
            online
                .policy
                .ingress
                .map(|ingress| ingress.port_mappings.len()),
            Some(1)
        );
    }

    #[test]
    fn task_box_network_takes_the_entry_mode_without_a_flag() {
        let (_dir, project) = project_with(
            "[tasks.coder]\nexec = 'true'\n\n\
             [tasks.coder.network]\nmode = \"own_ip\"\n\n\
             [tasks.coder.network.egress]\nallow_dns_hosts = [\"github.com\"]\n",
        );
        declared_task(&project, "coder", crate::TypeFilter::TASK, "min task run")
            .expect("a task entry may declare its network");
        let net = box_network(&project, "coder", None, &crate::EgressArgs::default())
            .expect("an own_ip task runs on a native host");
        assert_eq!(net.mode, boxes::NetworkMode::OwnIp);
        assert_eq!(net.mode_layer.as_deref(), Some("[tasks.coder]"));
        assert_eq!(
            net.policy.egress,
            Some(boxes::EgressPolicy {
                allow_dns_hosts: Some(vec!["github.com".into()]),
                ..boxes::EgressPolicy::default()
            })
        );

        let net = box_network(
            &project,
            "coder",
            Some(crate::CliNetworkMode::HostNet),
            &crate::EgressArgs::default(),
        )
        .unwrap();
        assert_eq!(net.mode, boxes::NetworkMode::HostNet);
        assert_eq!(net.mode_layer, None);

        // A mode in `[defaults.task]` names that table as its layer.
        let (_dir, defaults) = project_with(
            "[defaults.task.network]\nmode = \"own_ip\"\n\n[tasks.lint]\nexec = 'true'\n",
        );
        let net = box_network(&defaults, "lint", None, &crate::EgressArgs::default()).unwrap();
        assert_eq!(net.mode, boxes::NetworkMode::OwnIp);
        assert_eq!(net.mode_layer.as_deref(), Some("[defaults.task]"));

        // On a host that runs boxes in a VM, a box with no terminal and no
        // written name refuses the file's own_ip.
        let refusal = run_network(
            &project,
            "coder",
            crate::TypeFilter::ANY,
            None,
            &crate::EgressArgs::default(),
            paths::HostKind::Minvmd,
        )
        .expect_err("an unnamed own_ip run is refused on a VM host");
        assert_eq!(
            refusal.to_string(),
            "Cannot run coder: [tasks.coder] in minimal.toml sets network.mode = \"own_ip\", \
             which needs a written box name on a host that runs boxes in a VM, because the \
             host can add a number to a name it derives. Run `min box run coder --name \
             <name>`, or set the entry's `[box] name` in minimal.toml."
        );
    }

    /// A project whose `[boxes.check]` entry has the type `ci`, which
    /// extends `task` and sets a package and an egress default.
    const CI_TASK_PROJECT: &str = "[box_types.ci]\nextends = \"task\"\n\n\
        [box_types.ci.defaults]\npackages = [\"make\"]\n\n\
        [box_types.ci.defaults.network.egress]\nallow_dns_hosts = [\"t.example\"]\n\n\
        [boxes.check]\ntype = \"ci\"\nexec = \"make check\"\n";

    #[test]
    fn task_type_entry_run_takes_its_type_network() {
        let (_dir, project) = project_with(CI_TASK_PROJECT);
        let mut specs = Vec::new();
        for verb in [crate::TypeFilter::TASK, crate::TypeFilter::ANY] {
            let net = run_network(
                &project,
                "check",
                verb,
                None,
                &crate::EgressArgs::default(),
                paths::HostKind::Minimald,
            )
            .expect("the entry's network resolves");
            let egress = Some(vec!["t.example".to_owned()]);
            assert_eq!(
                net.policy
                    .egress
                    .as_ref()
                    .and_then(|e| e.allow_dns_hosts.clone()),
                egress,
                "{verb:?}: the type's egress is the box's policy"
            );
            let mut request = minimald_rpc::CreateSessionRequest::new(
                String::new(),
                paths::HostAbsPath::try_new(project.clone()).unwrap(),
                net.mode,
                net.policy,
            );
            let expanded = crate::box_entry_expansion(
                &project,
                Some("check"),
                true,
                &crate::SelectedLoadouts::default(),
            )
            .expect("the entry expands")
            .expect("the project declares the entry");
            assert_eq!(
                expanded.wire.packages.as_deref(),
                Some(&["make".to_owned()][..]),
                "{verb:?}: the type's packages are the box's"
            );
            crate::stamp_box_spec_with(
                &mut request,
                &project,
                Some("check"),
                None,
                None,
                &crate::SelectedLoadouts::default(),
                &[],
            )
            .expect("the spec encodes");
            let stored: mfile::spec::BoxSpec =
                serde_json_lenient::from_value(request.spec.clone().expect("a spec"))
                    .expect("the spec reads");
            assert_eq!(stored.entry, "check", "{verb:?}");
            // The stored spec names the entry's own type and the
            // built-in root it extends.
            assert_eq!(stored.box_type, "ci", "{verb:?}");
            assert_eq!(stored.root(), boxes::TASK_BOX_TYPE, "{verb:?}");
            assert!(
                !stored.pty_enabled,
                "{verb:?}: the task root has no terminal"
            );
            assert_eq!(stored.lifetime, mfile::spec::Lifetime::UntilComplete);
            assert_eq!(
                stored.entrypoint,
                mfile::spec::Entrypoint::Exec(vec!["/bin/make".into(), "check".into()]),
                "{verb:?}"
            );
            assert_eq!(
                stored
                    .network
                    .policy
                    .egress
                    .as_ref()
                    .and_then(|e| e.allow_dns_hosts.clone()),
                egress,
                "{verb:?}: the stored spec carries the type's egress"
            );
            specs.push(stored);
        }
        assert_eq!(specs[0], specs[1], "both verbs store the same spec");

        let (_dir, project) = project_with("[boxes.build]\ntype = \"task\"\nexec = \"make\"\n");
        declared_task(&project, "build", crate::TypeFilter::TASK, "min task run")
            .expect("a [boxes] task entry is a task");
        assert!(
            crate::box_entry_expansion(
                &project,
                Some("build"),
                true,
                &crate::SelectedLoadouts::default(),
            )
            .expect("the entry expands")
            .is_some()
        );
    }

    #[test]
    fn run_spec_exec_keeps_each_word_as_written() {
        let (_dir, project) = project_with(
            "[tasks.p]\nargs.word = \"string\"\nargs.phrase = \"string\"\n\
             exec = [\"printf\", \"[%s]\\n\", \"%{word}\", \"%{phrase}\"]\n",
        );
        let args = ["--word", "a\tb\r\n", "--phrase", " b  c "].map(str::to_string);
        let net = box_network(&project, "p", None, &crate::EgressArgs::default())
            .expect("the task's network resolves");
        let mut request = minimald_rpc::CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(project.clone()).unwrap(),
            net.mode,
            net.policy,
        );
        crate::stamp_box_spec_with(
            &mut request,
            &project,
            Some("p"),
            None,
            None,
            &crate::SelectedLoadouts::default(),
            &args,
        )
        .expect("the spec encodes");
        let spec = request.spec.expect("a spec");
        assert_eq!(
            spec["execution"]["exec"],
            serde_json_lenient::json!(["/bin/printf", "[%s]\n", "a\tb\r\n", " b  c "]),
            "{spec}"
        );
    }

    #[test]
    fn task_type_entry_default_without_action_is_refused_for_its_command() {
        let (_dir, project) = project_with("[boxes.default]\ntype = \"task\"\n");
        let file = mfile::File::from_dir_recursive(project.as_std_path()).expect("loads");
        let error = crate::refuse_run_entry_verb(
            &project,
            Some(&file),
            "default",
            crate::TypeFilter::TASK,
            "min task run",
        )
        .expect_err("no run command");
        assert!(
            error.downcast_ref::<crate::EntryVerbRefusal>().is_some(),
            "{error:#}"
        );
        assert_eq!(
            error.to_string(),
            "Cannot run default. `[boxes.default]` in minimal.toml sets no run command. min \
             task run runs only an entry that sets one of `exec`, `bash` or `echo`. Set one of \
             them in `[boxes.default]`."
        );
        // A project with no task named `default` keeps the terminal refusal.
        let (_dir, project) = project_with("[tasks.build]\nexec = \"true\"\n");
        let file = mfile::File::from_dir_recursive(project.as_std_path()).expect("loads");
        let error = crate::refuse_run_entry_verb(
            &project,
            Some(&file),
            "default",
            crate::TypeFilter::TASK,
            "min task run",
        )
        .expect_err("a terminal");
        assert!(
            error.downcast_ref::<RunNeedsTerminal>().is_some(),
            "{error:#}"
        );
    }

    #[test]
    fn a_run_takes_every_network_key_of_its_layers() {
        let ci =
            "[box_types.ci]\nextends = \"task\"\n\n[boxes.check]\ntype = \"ci\"\nexec = \"true\"\n";
        let network = "mode = \"own_ip\"\ningress = [{ proto = \"tcp\", port = 3000 }]\n\
                       quic443 = \"block\"\ndynamic_ingress = \"allow\"\n\
                       bep = { no_proxy = [\"registry.internal\"] }\n";
        for toml in [
            format!("[tasks.check]\nexec = 'true'\n\n[tasks.check.network]\n{network}"),
            format!("{ci}\n[box_types.ci.defaults.network]\n{network}"),
            format!("{ci}\n[defaults.ci.network]\n{network}"),
            format!("{ci}\n[defaults.network]\n{network}"),
        ] {
            let (_dir, project) = project_with(&toml);
            let run = RunEntry {
                filter: crate::TypeFilter::TASK,
                command: "min task run",
                entry: "check".to_owned(),
                detach: false,
                overrides: crate::StartOverrideArgs {
                    other: crate::cli::BoxOverrideArgs {
                        credentialed_upstream: true,
                        ..crate::cli::BoxOverrideArgs::default()
                    },
                    ..crate::StartOverrideArgs::default()
                },
                box_name: None,
                args: Vec::new(),
            };
            let net = crate::tests::run_network(&project, &run, paths::HostKind::Minimald)
                .unwrap_or_else(|error| panic!("{toml}: {error:#}"));
            assert_eq!(net.mode, boxes::NetworkMode::OwnIp, "{toml}");
            let ingress = net.policy.ingress.unwrap_or_default();
            assert_eq!(
                ingress
                    .port_mappings
                    .iter()
                    .map(|mapping| mapping.internal_port)
                    .collect::<Vec<_>>(),
                [3000],
                "{toml}"
            );
            assert_eq!(ingress.dynamic_ingress, None, "{toml}");
            assert_eq!(
                net.policy.quic443,
                Some(boxes::core::bep::Quic443::Block),
                "{toml}"
            );
            let upstream = net
                .policy
                .credentialed_upstream
                .unwrap_or_else(|| panic!("{toml}: the flag declares the upstream"));
            assert_eq!(upstream.bep.no_proxy, ["registry.internal"], "{toml}");
        }
    }

    #[test]
    fn a_run_refuses_the_mount_table_of_its_type() {
        let ci = "[box_types.ci]\nextends = \"task\"\n\n\
                  [boxes.check]\ntype = \"ci\"\nexec = \"true\"\n";
        for (layer, key, toml) in [
            (
                "[box_types.ci.defaults]",
                "attachment",
                format!("{ci}\n[box_types.ci.defaults.attachment.file]\n\"~/fixture\" = \"ro\"\n"),
            ),
            (
                "[defaults.ci]",
                "attachments",
                format!("{ci}\n[defaults.ci.attachments.file]\n\"~/fixture\" = \"ro\"\n"),
            ),
        ] {
            let (_dir, project) = project_with(&toml);
            for verb in [crate::TypeFilter::TASK, crate::TypeFilter::ANY] {
                let refusal = run_network(
                    &project,
                    "check",
                    verb,
                    None,
                    &crate::EgressArgs::default(),
                    paths::HostKind::Minimald,
                )
                .expect_err("the type's table would mount nothing");
                assert!(
                    refusal.downcast_ref::<crate::TypeSetsRunMounts>().is_some(),
                    "{refusal:#}"
                );
                assert_eq!(crate::TypeSetsRunMounts::EXIT_CODE, 3);
                assert_eq!(
                    refusal.to_string(),
                    format!(
                        "{layer} in minimal.toml sets the {key} table, which the box reads \
                         only from the entry that runs the command. Move it to [boxes.check]."
                    ),
                    "{verb:?}"
                );
            }
        }
        for toml in [
            format!("{ci}\n[box_types.ci.defaults]\nenv_vars = {{ FOO = \"1\" }}\n"),
            format!("{ci}\n[defaults.ci]\nenv_vars = {{ FOO = \"1\" }}\n"),
            format!(
                "{ci}\n[box_types.ci.defaults]\n\
                 attachments = [{{ source = \"a\", dest = \"b\" }}]\n"
            ),
            format!(
                "{ci}env_vars = {{ FOO = \"1\" }}\n\n[boxes.check.attachment.file]\n\
                 \"~/fixture\" = \"ro\"\n"
            ),
        ] {
            let (_dir, project) = project_with(&toml);
            box_network(&project, "check", None, &crate::EgressArgs::default())
                .unwrap_or_else(|error| panic!("{toml}: {error:#}"));
        }
    }

    #[test]
    fn task_type_entry_run_refuses_a_broken_box_type() {
        let (_dir, project) = project_with(
            "[box_types.ci]\nextends = \"task\"\n\n[box_types.loop]\nextends = \"loop\"\n\n\
             [boxes.check]\ntype = \"ci\"\nexec = \"true\"\n\n[tasks.build]\nexec = \"true\"\n",
        );
        let error = crate::refuse_unresolved_run_entry(&project, "check")
            .expect_err("a broken [box_types] refuses the entry");
        let invalid = error
            .downcast_ref::<crate::ProjectFileInvalid>()
            .unwrap_or_else(|| panic!("an invalid minimal.toml: {error:#}"));
        assert!(
            matches!(invalid.error, mfile::Error::BoxType(_)),
            "{error:#}"
        );
        assert_eq!(invalid.error.exit_code(), Some(3));
        assert_eq!(
            invalid.to_string(),
            "Cannot start the box: the project's minimal.toml does not load: \
             `[box_types.loop]` extends itself through `loop` -> `loop`. Change one \
             `extends` so that the chain ends at a built-in type."
        );
        crate::refuse_unresolved_run_entry(&project, "build").expect("a built-in type resolves");
        declared_task(&project, "build", crate::TypeFilter::TASK, "min task run")
            .expect("the [tasks] entry still runs");

        // A task entry with no run command leaves the file loading, and its run refuses it for the
        // command it lacks.
        let (_dir, project) = project_with(
            "[box_types.ci]\nextends = \"task\"\n\n[boxes.check]\ntype = \"ci\"\n\n\
             [tasks.build]\nexec = \"true\"\n",
        );
        let file = mfile::File::from_dir_recursive(project.as_std_path()).expect("loads");
        let error = crate::refuse_run_entry_verb(
            &project,
            Some(&file),
            "check",
            crate::TypeFilter::TASK,
            "min task run",
        )
        .expect_err("no run command");
        assert_eq!(
            error.to_string(),
            "Cannot run check. `[boxes.check]` in minimal.toml sets no run command. min task \
             run runs only an entry that sets one of `exec`, `bash` or `echo`. Set one of them \
             in `[boxes.check]`."
        );
        declared_task(&project, "build", crate::TypeFilter::TASK, "min task run")
            .expect("the other task still runs");
    }

    /// The network flag and the egress flags reach the create request, and
    /// the task's stored spec holds them.
    #[test]
    fn task_box_network_flags_reach_the_create_request() {
        let (_dir, project) = project_with("[tasks.build]\nexec = 'true'\n");
        let flags = crate::EgressArgs {
            allow_service: Vec::new(),
            allow_subnets: vec!["10.0.0.1/8".into()],
            allow_dns_hosts: vec!["github.com".into()],
            allow_protocols: vec!["tcp".into()],
            deny_subnets: vec!["169.254.169.254/32".into()],
            deny_all_egress: false,
        };
        let net = box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::OwnIp),
            &flags,
        )
        .expect("an own_ip task box with egress flags runs on a native host");
        let expected = boxes::EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".into()]),
            allow_dns_hosts: Some(vec!["github.com".into()]),
            allow_protocols: Some(vec![boxes::IpProto::Tcp]),
            deny_subnets: Some(vec!["169.254.169.254/32".into()]),
        };

        let request = minimald_rpc::CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(project.clone()).unwrap(),
            net.mode,
            net.policy,
        );
        assert_eq!(request.config.network, boxes::NetworkMode::OwnIp);
        assert_eq!(request.config.policy.egress.as_ref(), Some(&expected));
        let spec =
            crate::entry_box_spec(&request, &project, "build", &[]).expect("the run has a spec");
        assert_eq!(spec.network.mode, boxes::NetworkMode::OwnIp);
        assert_eq!(spec.network.policy.egress, Some(expected));

        // `--deny-all-egress` is the deny-all section on its own.
        let deny_all = crate::EgressArgs {
            deny_all_egress: true,
            ..crate::EgressArgs::default()
        };
        let net = box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::OwnIp),
            &deny_all,
        )
        .unwrap();
        assert_eq!(net.policy.egress, Some(boxes::EgressPolicy::deny_all()));
    }

    /// The egress the project's `minimal.toml` declares for the task reaches
    /// the box policy, read from `[defaults]`, `[defaults.task]` and the
    /// task's entry, a later layer replacing an earlier one. A session
    /// entry's egress is not the task's.
    #[test]
    fn task_box_network_reads_the_task_egress_from_minimal_toml() {
        let (_dir, project) = project_with(
            "[defaults.network.egress]\n\
             allow_dns_hosts = [\"defaults.example\"]\n\
             deny_subnets = [\"169.254.169.254/32\"]\n\n\
             [defaults.task.network.egress]\n\
             allow_protocols = [\"tcp\"]\n\n\
             [sessions.default.network.egress]\n\
             allow_dns_hosts = [\"session.example\"]\n\n\
             [tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network.egress]\n\
             allow_dns_hosts = [\"build.example\"]\n\n\
             [tasks.lint]\nexec = 'true'\n",
        );
        let egress_of = |task: &str| {
            box_network(
                &project,
                task,
                Some(crate::CliNetworkMode::OwnIp),
                &crate::EgressArgs::default(),
            )
            .expect("the project file loads")
            .policy
            .egress
        };
        // The task entry's egress table replaces the defaults' table.
        assert_eq!(
            egress_of("build"),
            Some(boxes::EgressPolicy {
                allow_dns_hosts: Some(vec!["build.example".into()]),
                ..boxes::EgressPolicy::default()
            })
        );
        // A task with no table of its own takes `[defaults.task]` over
        // `[defaults]`, and never the session entry's.
        assert_eq!(
            egress_of("lint"),
            Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                ..boxes::EgressPolicy::default()
            })
        );

        // A bad egress value in the task's table is an invalid
        // `minimal.toml`, refused before the daemon.
        let (_bad_dir, bad) = project_with(
            "[tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network.egress]\nallow_protocols = [\"carrier-pigeon\"]\n",
        );
        let refusal = box_network(&bad, "build", None, &crate::EgressArgs::default())
            .expect_err("an unknown protocol refuses the run");
        assert!(
            refusal
                .downcast_ref::<crate::ProjectFileInvalid>()
                .is_some(),
            "{refusal:?}"
        );
    }

    /// A `network` key that a task box does not apply,
    /// declared in the task's own table, `[defaults.task]` or `[defaults]`,
    /// refuses the run and names the key, the table and the next step. A
    /// key in `[defaults.session]` is no layer of a task and does not
    /// refuse it.
    #[test]
    fn task_box_network_reads_only_the_layers_of_its_entry() {
        let (_dir, applied) = project_with(
            "[defaults.session.network]\nquic443 = \"block\"\n\n\
             [tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network]\nmode = \"own_ip\"\n\
             egress = { allow_dns_hosts = [\"build.example\"] }\n\n\
             [tasks.lint]\nexec = 'true'\n",
        );
        let net = box_network(&applied, "build", None, &crate::EgressArgs::default())
            .expect("mode and egress are applied");
        assert_eq!(net.mode, boxes::NetworkMode::OwnIp);
        let net = box_network(&applied, "lint", None, &crate::EgressArgs::default())
            .expect("a [defaults.session] key does not reach a task");
        assert_eq!(net.mode, boxes::NetworkMode::HostNet);
    }

    /// A list egress flag adds to the file's list, the file's
    /// values first and each value once, and `--allow-protocols` replaces
    /// the file's list.
    #[test]
    fn task_box_network_list_flag_adds_to_the_file_list() {
        let (_dir, project) = project_with(
            "[tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network.egress]\n\
             allow_dns_hosts = [\"file.example\"]\n\
             allow_protocols = [\"udp\"]\n\
             deny_subnets = [\"169.254.169.254/32\"]\n",
        );
        let run = |flags: crate::EgressArgs| {
            box_network(
                &project,
                "build",
                Some(crate::CliNetworkMode::OwnIp),
                &flags,
            )
            .unwrap()
            .policy
            .egress
        };
        assert_eq!(
            run(crate::EgressArgs {
                allow_dns_hosts: vec!["flag.example".into(), "file.example".into()],
                allow_protocols: vec!["tcp".into()],
                ..crate::EgressArgs::default()
            }),
            Some(boxes::EgressPolicy {
                allow_dns_hosts: Some(vec!["file.example".into(), "flag.example".into()]),
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                deny_subnets: Some(vec!["169.254.169.254/32".into()]),
                ..boxes::EgressPolicy::default()
            })
        );
    }

    /// `--deny-subnets` adds to the file's deny ranges, so a flag
    /// meant to deny can never drop a range the file denies.
    #[test]
    fn task_box_network_deny_subnets_flag_keeps_the_file_denies() {
        let (_dir, project) = project_with(
            "[tasks.coder]\nexec = 'true'\n\n\
             [tasks.coder.network.egress]\n\
             allow_subnets = [\"0.0.0.0/0\"]\n\
             deny_subnets = [\"169.254.169.254/32\", \"10.0.0.0/8\"]\n",
        );
        let net = box_network(
            &project,
            "coder",
            Some(crate::CliNetworkMode::OwnIp),
            &crate::EgressArgs {
                deny_subnets: vec!["192.168.0.0/16".into()],
                ..crate::EgressArgs::default()
            },
        )
        .unwrap();
        assert_eq!(
            net.policy.egress.and_then(|egress| egress.deny_subnets),
            Some(vec![
                "169.254.169.254/32".into(),
                "10.0.0.0/8".into(),
                "192.168.0.0/16".into()
            ])
        );
    }

    /// `--deny-all-egress` only narrows. It empties the
    /// file's `allow_subnets` and `allow_dns_hosts`, `--allow-protocols`
    /// replaces the protocols, and the file's `deny_subnets` stays with the
    /// flag's added.
    #[test]
    fn task_box_network_deny_all_only_narrows() {
        let (_dir, project) = project_with(
            "[tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network.egress]\n\
             allow_subnets = [\"0.0.0.0/0\"]\n\
             allow_dns_hosts = [\"file.example\"]\n\
             deny_subnets = [\"169.254.169.254/32\"]\n",
        );
        let run = |flags: crate::EgressArgs| {
            box_network(
                &project,
                "build",
                Some(crate::CliNetworkMode::OwnIp),
                &flags,
            )
            .unwrap()
            .policy
            .egress
        };
        assert_eq!(
            run(crate::EgressArgs {
                deny_all_egress: true,
                allow_protocols: vec!["tcp".into()],
                deny_subnets: vec!["10.0.0.0/8".into()],
                ..crate::EgressArgs::default()
            }),
            Some(boxes::EgressPolicy {
                allow_subnets: Some(vec![]),
                allow_dns_hosts: Some(vec![]),
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                deny_subnets: Some(vec!["169.254.169.254/32".into(), "10.0.0.0/8".into()]),
            })
        );
        // Alone, it is the deny-all section with the file's deny ranges.
        assert_eq!(
            run(crate::EgressArgs {
                deny_all_egress: true,
                ..crate::EgressArgs::default()
            }),
            Some(boxes::EgressPolicy {
                deny_subnets: Some(vec!["169.254.169.254/32".into()]),
                ..boxes::EgressPolicy::deny_all()
            })
        );
    }

    /// A `none` box refuses an egress flag before the daemon, in
    /// the daemon's own words, naming the flags. `--network none`
    /// clears the egress that `[defaults]`, `[defaults.task]` or the task's
    /// entry sets, so that egress alone does not refuse. With no egress it
    /// runs.
    #[test]
    fn task_box_network_none_refuses_egress() {
        let daemon = "egress rules need network mode own_ip or host_ip (this box is none): a \
                      none box has no network to apply them to.";
        let (_dir, project) = project_with("[tasks.build]\nexec = 'true'\n");
        let refusal = |project: &camino::Utf8Path, flags: crate::EgressArgs| {
            box_network(project, "build", Some(crate::CliNetworkMode::NoNet), &flags)
                .expect_err("--network none refuses egress")
                .to_string()
        };
        assert_eq!(
            refusal(
                &project,
                crate::EgressArgs {
                    deny_subnets: vec!["10.0.0.0/8".into()],
                    deny_all_egress: true,
                    ..crate::EgressArgs::default()
                }
            ),
            format!(
                "{daemon} The box's egress rules come from --deny-subnets and \
                 --deny-all-egress. Run it with --network host_ip or --network own_ip, or \
                 without --deny-subnets and --deny-all-egress."
            )
        );
        // `--allow-service` is an egress flag, and the
        // refusal names it.
        assert_eq!(
            refusal(
                &project,
                crate::EgressArgs {
                    allow_service: vec!["github".into()],
                    ..crate::EgressArgs::default()
                }
            ),
            format!(
                "{daemon} The box's egress rules come from --allow-service. Run it with \
                 --network host_ip or --network own_ip, or without --allow-service."
            )
        );
        for (body, layer) in [
            (
                "[defaults.network.egress]\nallow_dns_hosts = [\"github.com\"]\n\n\
                 [tasks.build]\nexec = 'true'\n",
                "[defaults]",
            ),
            (
                "[defaults.task.network.egress]\nallow_dns_hosts = [\"github.com\"]\n\n\
                 [tasks.build]\nexec = 'true'\n",
                "[defaults.task]",
            ),
            (
                "[tasks.build]\nexec = 'true'\n\n\
                 [tasks.build.network.egress]\nallow_dns_hosts = [\"github.com\"]\n",
                "[tasks.build]",
            ),
        ] {
            // `--network none` clears the egress that {layer}
            // sets, so the box runs with no egress.
            let (_file_dir, declared) = project_with(body);
            let net = box_network(
                &declared,
                "build",
                Some(crate::CliNetworkMode::NoNet),
                &crate::EgressArgs::default(),
            )
            .unwrap_or_else(|e| panic!("--network none clears the egress of {layer}: {e}"));
            assert_eq!(net.policy.egress, None, "{layer}");
            // An egress flag is still refused, and only the flag is named.
            assert_eq!(
                refusal(
                    &declared,
                    crate::EgressArgs {
                        deny_all_egress: true,
                        ..crate::EgressArgs::default()
                    }
                ),
                format!(
                    "{daemon} The box's egress rules come from --deny-all-egress. Run it with \
                     --network host_ip or --network own_ip, or without --deny-all-egress."
                )
            );
        }

        let net = box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::NoNet),
            &crate::EgressArgs::default(),
        )
        .expect("a none box with no egress runs");
        assert_eq!(net.mode, boxes::NetworkMode::NoNet);
        assert_eq!(net.policy, boxes::BoxPolicy::default());
    }

    /// An `own_ip` task box with no egress sends no section, so the
    /// daemon resolves it to the deny-all default, as it does for an
    /// activation's own-address box. On a host that runs boxes in a VM, a
    /// run with no written name refuses the mode.
    #[test]
    fn task_box_network_own_ip_without_egress_gets_the_deny_all_default() {
        let (_dir, project) = project_with("[tasks.build]\nexec = 'true'\n");
        let net = box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::OwnIp),
            &crate::EgressArgs::default(),
        )
        .unwrap();
        assert_eq!(net.mode, boxes::NetworkMode::OwnIp);
        assert_eq!(net.policy.egress, None);
        assert_eq!(
            boxes::effective_egress(
                net.policy.egress.as_ref(),
                net.mode,
                boxes::EGRESS_DEFAULT_PHASE,
                false,
            ),
            boxes::EffectiveEgress::DenyAll
        );

        let refusal = run_network(
            &project,
            "build",
            crate::TypeFilter::TASK,
            Some(crate::CliNetworkMode::OwnIp),
            &crate::EgressArgs::default(),
            paths::HostKind::Minvmd,
        )
        .expect_err("an unnamed own_ip run is refused on a VM host");
        assert!(
            refusal
                .to_string()
                .starts_with("Cannot run build: --network own_ip needs a written box name"),
            "{refusal:#}"
        );
    }

    /// A network or egress flag typed after the task's first argument is
    /// found, alone or with `=value`, unless a `--` came before it.
    #[test]
    fn misplaced_run_flag_finds_a_flag_after_a_task_argument() {
        let line = |typed: &[&str]| typed.iter().map(ToString::to_string).collect::<Vec<_>>();
        // Clap's task arguments are the line's last tokens.
        let check = |typed: &[&str], args: &[&str]| {
            misplaced_run_flag(&line(typed), &line(args)).map(str::to_owned)
        };
        assert_eq!(
            check(
                &["min", "task", "run", "build", "foo", "--deny-all-egress"],
                &["foo", "--deny-all-egress"]
            )
            .as_deref(),
            Some("--deny-all-egress")
        );
        assert_eq!(
            check(
                &["min", "box", "run", "build", "foo", "--network=none"],
                &["foo", "--network=none"]
            )
            .as_deref(),
            Some("--network=none")
        );
        assert_eq!(
            check(
                &["min", "box", "run", "build", "foo", "--ingress", "8080:80"],
                &["foo", "--ingress", "8080:80"]
            )
            .as_deref(),
            Some("--ingress")
        );
        // After a `--` that clap dropped, before the first task argument.
        assert_eq!(
            check(
                &["min", "task", "run", "build", "--", "foo", "--network", "x"],
                &["foo", "--network", "x"]
            ),
            None
        );
        // After a `--` that clap kept, among the task arguments.
        assert_eq!(
            check(
                &[
                    "min",
                    "task",
                    "run",
                    "build",
                    "foo",
                    "--",
                    "--allow-subnets"
                ],
                &["foo", "--", "--allow-subnets"]
            ),
            None
        );
        // A flag of another tool is the task's own.
        assert_eq!(
            check(
                &["min", "task", "run", "build", "-v", "--quiet"],
                &["-v", "--quiet"]
            ),
            None
        );
        let error = RunFlagMisplaced::new("build", "--network=none");
        assert_eq!(RunFlagMisplaced::EXIT_CODE, 2);
        assert_eq!(
            error.to_string(),
            "Cannot run build: --network comes after the task's first argument, so it would \
             reach the task as an argument and not set the box's network. Put --network before \
             build to set the box's network, or put -- between build and its arguments to pass \
             it to the task."
        );
    }
}
