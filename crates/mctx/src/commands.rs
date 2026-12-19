//! The requests a `min` inside a box sends to the host, and the kinds of box
//! that offer each one.
//!
//! The `min` helper in a box writes `<method>%<data>` to the box's socket.
//! Every dispatcher reads the method through [`parse`], so a request that a
//! kind of box serves is one this list offers in that kind. A request that
//! every kind serves is listed once, with the one `min` command that each
//! kind's helper accepts.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write as _};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use mfile::EnvVarValue;

use crate::Error;

/// A kind of box that answers in-box `min` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoxKind {
    /// A box that a person starts and works in, hosted by the daemon.
    Session,
    /// The sandbox a task runs in.
    Task,
}

/// One in-box request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InBoxCommand {
    /// Install packages for this box and record them where the box keeps its own.
    AddSession,
    /// Install packages and record them as build packages.
    AddBuild,
    /// Install packages and record them as runtime packages.
    AddRuntime,
    /// Install packages and record them on the running task.
    AddTask,
    /// Install packages without recording them.
    AddTransient,
    /// List the packages whose names are closest to a query.
    Search,
    /// Check the project's packages and stacks.
    Check,
    /// Rebuild one package against cached dependencies.
    PatchedPkg,
    /// Run a task from the project.
    Run,
    /// Build packages from their specs.
    Build,
    /// Write a declared output to a path in the box.
    Materialize,
    /// Publish a port of the box to the host.
    NetExpose,
    /// Publish a port of the box publicly, which this host refuses.
    NetExposePublic,
}

/// The kinds of box that serve an in-box request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offered {
    /// Every kind of box serves the request, and its `min` helper accepts the
    /// same flags and prints the same usage for it.
    Every,
    /// Only this kind of box serves the request.
    Only(BoxKind),
}

/// Where one in-box request is offered, and the `min` command that asks for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InBoxListing {
    /// The request.
    pub command: InBoxCommand,
    /// The method name the helper writes before the first `%`.
    pub method: &'static str,
    /// The kinds of box that serve it.
    pub offered: Offered,
    /// The `min` command a person types for it, the same in every kind that
    /// serves it. `None` when no `min` command offers it as a working command.
    pub typed: Option<&'static str>,
}

impl InBoxListing {
    /// Whether a box of `kind` serves this request.
    #[must_use]
    pub const fn offered_in(&self, kind: BoxKind) -> bool {
        match self.offered {
            Offered::Every => true,
            Offered::Only(only) => matches!(
                (only, kind),
                (BoxKind::Session, BoxKind::Session) | (BoxKind::Task, BoxKind::Task)
            ),
        }
    }

    /// The `min` command a person types for this request in a box of `kind`.
    #[must_use]
    pub const fn typed_in(&self, kind: BoxKind) -> Option<&'static str> {
        if self.offered_in(kind) {
            self.typed
        } else {
            None
        }
    }
}

const fn listing(
    command: InBoxCommand,
    method: &'static str,
    offered: Offered,
    typed: Option<&'static str>,
) -> InBoxListing {
    InBoxListing {
        command,
        method,
        offered,
        typed,
    }
}

const SESSION: Offered = Offered::Only(BoxKind::Session);
const TASK: Offered = Offered::Only(BoxKind::Task);

/// Every in-box request, in the order a box lists them.
pub const IN_BOX_COMMANDS: &[InBoxListing] = &[
    listing(
        InBoxCommand::AddSession,
        "add-session",
        Offered::Every,
        Some("min add --box <pkg>..."),
    ),
    listing(
        InBoxCommand::AddBuild,
        "add-build",
        Offered::Every,
        Some("min add --build <pkg>..."),
    ),
    listing(
        InBoxCommand::AddRuntime,
        "add-runtime",
        Offered::Every,
        Some("min add --runtime <pkg>..."),
    ),
    listing(
        InBoxCommand::AddTask,
        "add-task",
        TASK,
        Some("min add --task <pkg>..."),
    ),
    listing(InBoxCommand::AddTransient, "add-transient", SESSION, None),
    listing(
        InBoxCommand::Search,
        "search",
        Offered::Every,
        Some("min package search <query>"),
    ),
    listing(
        InBoxCommand::Check,
        "check",
        Offered::Every,
        Some("min check [--fix] [--packages] [--stacks] [<name>...]"),
    ),
    listing(
        InBoxCommand::PatchedPkg,
        "patched-pkg",
        Offered::Every,
        Some("min package patched-build <pkg>"),
    ),
    listing(
        InBoxCommand::Run,
        "run",
        Offered::Every,
        Some("min task run <task> [args]"),
    ),
    listing(
        InBoxCommand::Build,
        "build",
        SESSION,
        Some("min package build [--rebuild] [--verbose] <pkg>..."),
    ),
    listing(
        InBoxCommand::Materialize,
        "materialize",
        SESSION,
        Some("min materialize -o <path> [--arch <arch>] <output>"),
    ),
    listing(
        InBoxCommand::NetExpose,
        "net-expose",
        SESSION,
        Some("min net expose <port>"),
    ),
    listing(
        InBoxCommand::NetExposePublic,
        "net-expose-public",
        SESSION,
        None,
    ),
];

/// The `min` commands that every kind of box offers, in list order.
pub fn shared() -> impl Iterator<Item = &'static str> {
    IN_BOX_COMMANDS
        .iter()
        .filter(|listing| listing.offered == Offered::Every)
        .filter_map(|listing| listing.typed)
}

/// The `min` helper script installed in every kind of box, before the host
/// fills in its release and its kind of box.
pub const MIN_HELPER: &str = include_str!("min_helper.sh");

/// The line of each in-box `min` helper that [`helper_for_release`] fills in.
pub const REFUSES_OLD_SPELLINGS_LINE: &str =
    "__min_refuses_old_spellings=__MIN_REFUSES_OLD_SPELLINGS__\n";

/// The in-box `min` helper `script` for `release`: from the release that refuses the old
/// spellings on, the helper refuses `min add --session` with the `min add --box` command to run.
#[must_use]
pub fn helper_for_release(script: &str, release: &str) -> String {
    let refuses = u8::from(mfile::legacy::past_grace(release));
    script.replacen(
        REFUSES_OLD_SPELLINGS_LINE,
        &format!("__min_refuses_old_spellings={refuses}\n"),
        1,
    )
}

impl InBoxCommand {
    /// This request's entry in [`IN_BOX_COMMANDS`].
    ///
    /// # Panics
    ///
    /// Panics if the request has no entry, which the list's own test rules out.
    #[must_use]
    pub fn listing(self) -> &'static InBoxListing {
        IN_BOX_COMMANDS
            .iter()
            .find(|listing| listing.command == self)
            .expect("every in-box command is in IN_BOX_COMMANDS")
    }
}

/// The method names a box of `kind` serves, in list order.
pub fn methods(kind: BoxKind) -> impl Iterator<Item = &'static str> {
    IN_BOX_COMMANDS
        .iter()
        .filter(move |listing| listing.offered_in(kind))
        .map(|listing| listing.method)
}

/// The method names that a `min` helper script writes to the box's socket,
/// in the order the script names them. A method the script builds from a
/// variable is not read.
#[must_use]
pub fn methods_sent_by(script: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for line in script.lines() {
        let line = line.trim();
        let quoted = line
            .strip_prefix("__min_rpc \"")
            .or_else(|| line.split_once("prefix=\"").map(|(_, rest)| rest));
        if let Some((method, _)) = quoted.and_then(|rest| rest.split_once('"'))
            && !method.is_empty()
            && method.chars().all(|c| c.is_ascii_lowercase() || c == '-')
        {
            found.push(method);
        }
    }
    found
}

/// Reads one `<method>%<data>` request line for a box of `kind`.
///
/// # Errors
///
/// Returns the error line to send back when the line has no `%`, or names a
/// method that a box of `kind` does not serve. The line names the commands
/// that box offers.
pub fn parse(line: &str, kind: BoxKind) -> Result<(InBoxCommand, &str), String> {
    line.split_once('%')
        .and_then(|(method, data)| {
            IN_BOX_COMMANDS
                .iter()
                .find(|listing| listing.method == method && listing.offered_in(kind))
                .map(|listing| (listing.command, data))
        })
        .ok_or_else(|| unknown_command(line, kind))
}

/// The error line for a request that a box of `kind` does not serve. It names
/// the `min` commands that box offers.
#[must_use]
pub fn unknown_command(line: &str, kind: BoxKind) -> String {
    let asked = line.split_once('%').map_or(line, |(method, _)| method);
    let offered = IN_BOX_COMMANDS
        .iter()
        .filter_map(|listing| listing.typed_in(kind))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "error: this box has no min command for '{}'. Commands in this box: {offered}",
        asked.escape_debug()
    )
}

// The `run` request, which every kind of box serves in the same way.

/// Separates the groups of a `run` request: the caller's directory, the
/// task with its argv, and the caller's environment. Each `min` helper
/// (`__min_run_request`) writes it.
pub const RUN_GROUP_SEP: char = '\u{1e}';
/// Separates the items inside one group of a `run` request.
pub const RUN_ITEM_SEP: char = '\u{1f}';
/// The flag in a `run` request's fourth group that says the helper
/// forwards its stdin to the task.
pub const RUN_STDIN_FLAG: &str = "stdin";
/// How long a run that forwarded its stdin waits, after its last line,
/// for the helper to close the connection. The channel answers one request
/// at a time, so a helper that never closes must not hold it.
pub const FORWARDED_STDIN_CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The task arguments of a `run` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskRunArgs {
    /// A helper from before the argv form: the rest of the line after the
    /// task name, split by shell rules. Such a helper reads no `exit:` line.
    Line(String),
    /// The caller's argv after the task name, one item per argument.
    Argv(Vec<String>),
}

/// What the in-box `min task run` asks of the channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRunRequest {
    pub task: String,
    pub args: TaskRunArgs,
    /// The caller's `$PWD` inside the box. `None` from an older helper.
    pub cwd: Option<String>,
    /// The caller's exported environment.
    pub env: BTreeMap<String, String>,
    /// The names in `env` whose value held a byte that is not valid UTF-8.
    pub invalid_env: BTreeSet<String>,
    /// Whether an argument after the task name held such a byte.
    pub invalid_arg: bool,
    /// Whether the helper forwards its stdin to the task: a fourth group
    /// that names `stdin`. It sends that stdin on the connection
    /// after the channel's `stdin:` line, up to its EOF.
    pub stdin: bool,
}

impl TaskRunRequest {
    /// Parses the data after `run%`. A request with no group separator is
    /// the older `<task> <args>` form.
    pub fn parse(request: &str) -> Self {
        let Some((cwd, rest)) = request.split_once(RUN_GROUP_SEP) else {
            let (task, args) = request.split_once(' ').unwrap_or((request, ""));
            return Self {
                task: task.to_string(),
                args: TaskRunArgs::Line(args.to_string()),
                cwd: None,
                env: BTreeMap::new(),
                invalid_env: BTreeSet::new(),
                invalid_arg: false,
                stdin: false,
            };
        };
        let (argv, env) = rest.split_once(RUN_GROUP_SEP).unwrap_or((rest, ""));
        let (env, flags) = env.split_once(RUN_GROUP_SEP).unwrap_or((env, ""));
        let stdin = flags.split(RUN_ITEM_SEP).any(|flag| flag == RUN_STDIN_FLAG);
        let mut argv = argv.split(RUN_ITEM_SEP).map(unescape_run_item);
        let task = argv.next().unwrap_or_default();
        let env = env
            .split(RUN_ITEM_SEP)
            .filter(|item| !item.is_empty())
            .filter_map(|item| {
                let item = unescape_run_item(item);
                let (name, value) = item.split_once('=')?;
                Some((name.to_string(), value.to_string()))
            })
            .collect();
        Self {
            task,
            args: TaskRunArgs::Argv(argv.collect()),
            cwd: Some(unescape_run_item(cwd)),
            env,
            invalid_env: BTreeSet::new(),
            invalid_arg: false,
            stdin,
        }
    }

    /// Records which args and env values held a byte that is not valid
    /// UTF-8. `data` is the raw form of the data [`TaskRunRequest::parse`]
    /// read. The separators and escapes are ASCII, so an item is invalid
    /// exactly when its raw bytes are.
    pub fn mark_invalid_bytes(&mut self, data: &[u8]) {
        if !self.relays_exit() {
            return;
        }
        let group_sep = RUN_GROUP_SEP as u8;
        let item_sep = RUN_ITEM_SEP as u8;
        let mut groups = data.splitn(4, |b| *b == group_sep);
        let _cwd = groups.next();
        let argv = groups.next().unwrap_or_default();
        let env = groups.next().unwrap_or_default();
        self.invalid_arg = argv
            .split(|b| *b == item_sep)
            .skip(1)
            .any(|item| std::str::from_utf8(item).is_err());
        for item in env.split(|b| *b == item_sep) {
            if std::str::from_utf8(item).is_ok() {
                continue;
            }
            let item = unescape_run_item(&String::from_utf8_lossy(item));
            if let Some((name, _)) = item.split_once('=') {
                self.invalid_env.insert(name.to_string());
            }
        }
    }

    /// Whether the helper that sent this reads an `exit:` line.
    pub fn relays_exit(&self) -> bool {
        matches!(self.args, TaskRunArgs::Argv(_))
    }
}

/// The refusal for an `inherit` variable the caller does not set, or sets
/// to a value that is not valid UTF-8. The laptop's `min task run` prints
/// the same text for both (`crates/minimal/src/task.rs`).
pub fn inherit_refusal(task: &str, name: &str) -> String {
    let task = one_line(task);
    let name = one_line(name);
    format!(
        "error: task '{task}' declares `env_vars.{name} = {{ inherit = true }}`, \
         but {name} is not set in this shell; export it before running the task"
    )
}

/// The refusal for an argument that is not valid UTF-8.
pub fn invalid_arg_refusal(task: &str) -> String {
    format!(
        "error: an argument for task '{}' is not valid UTF-8, so the task did not run",
        one_line(task)
    )
}

/// Reverses the helper's escapes: `\\`, `\n` (newline), `\c` (carriage
/// return), `\u` and `\r` (the two separators).
pub fn unescape_run_item(item: &str) -> String {
    let mut out = String::with_capacity(item.len());
    let mut chars = item.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('c') => out.push('\r'),
            Some('u') => out.push(RUN_ITEM_SEP),
            Some('r') => out.push(RUN_GROUP_SEP),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// `text` with each control character escaped (`\n`, `\r`, `\u{1b}`), for
/// a name or a path that the channel echoes. A newline in it would start a
/// protocol line of its own, such as `exit:0`.
pub fn one_line(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.chars().any(char::is_control) {
        return text.into();
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out.into()
}

/// Gives each `inherit` variable of a task the caller's value. The host's
/// own environment never fills one. `Err(name)` names the first
/// `inherit` variable the caller does not set, or sets to a value in
/// `invalid` (one that held a byte that is not valid UTF-8), as the laptop
/// refuses both. A name in `invalid` that the task does not declare is
/// ignored.
pub fn inherit_from_caller(
    vars: &mut BTreeMap<String, EnvVarValue>,
    caller: &BTreeMap<String, String>,
    invalid: &BTreeSet<String>,
) -> Result<(), String> {
    for (name, value) in vars.iter_mut() {
        if !matches!(value, EnvVarValue::Inherit) {
            continue;
        }
        match caller.get(name) {
            Some(caller_value) if !invalid.contains(name) => {
                *value = EnvVarValue::Value(caller_value.clone());
            }
            _ => return Err(name.clone()),
        }
    }
    Ok(())
}

/// The code `min task run` exits with when the task does not exist.
pub const EXIT_NOT_FOUND: u8 = 4;
/// The code `min task run` exits with when it refuses the task's arguments
/// or an interactive task.
pub const EXIT_USAGE: u8 = 2;
/// The code `min task run` exits with when `min` itself fails, before or
/// around the task.
pub const EXIT_MIN_FAILURE: u8 = 125;
/// The code `min task run` exits with when the project configuration
/// (`minimal.toml` or a package file) is not valid.
pub const EXIT_CONFIG: u8 = 3;

/// The code a refused run exits with for the error that refused it: a
/// configuration error (a package layer included) is [`EXIT_CONFIG`], a
/// missing package, profile or stack is [`EXIT_NOT_FOUND`], and any other
/// error is a failure of `min` itself.
pub fn refusal_exit_code(e: &Error) -> u8 {
    match e {
        Error::Config(_) | Error::Format(_) | Error::MFile(_) => EXIT_CONFIG,
        Error::Graph(g) => match **g {
            graph::Error::Decode(_)
            | graph::Error::ConflictingPackage { .. }
            | graph::Error::ConflictingProfile { .. }
            | graph::Error::ConflictingStack { .. }
            | graph::Error::ConflictingContainer { .. }
            | graph::Error::UpstreamNotPinned { .. }
            | graph::Error::LinkRefused { .. }
            | graph::Error::NoSuchOutput { .. } => EXIT_CONFIG,
            graph::Error::NoSuchPkg { .. }
            | graph::Error::NoSuchProfile { .. }
            | graph::Error::NoSuchStack { .. } => EXIT_NOT_FOUND,
            graph::Error::Fetch(_) => EXIT_MIN_FAILURE,
        },
        _ => EXIT_MIN_FAILURE,
    }
}

/// Ends a refused run with `exit:<code>` for a helper that relays exit
/// codes. An older helper stops at the `error:` line and gets nothing more.
pub fn relay_refusal_exit(stream: &mut UnixStream, relays: bool, task: &str, code: u8) {
    if relays {
        tracing::info!(
            task = %task,
            exit_code = code,
            "relaying a refused task run's exit code to the in-box min helper",
        );
        let _ = writeln!(stream, "exit:{code}");
    }
}

/// The code `min task run` exits with for a run's result: 0 for a run that
/// passed, and the failing invocation's code for one that failed. A code
/// outside 1 to 255 becomes 1. `None` for an error that is not the task's
/// own exit, which the channel reports as an error.
pub fn relayed_exit_code(result: &Result<(), Error>) -> Option<u8> {
    match result {
        Ok(()) => Some(0),
        Err(Error::Execution { code, .. }) => {
            Some(u8::try_from(*code).ok().filter(|c| *c != 0).unwrap_or(1))
        }
        Err(_) => None,
    }
}

/// The stdin that the in-box `min task run` forwards over its minenv
/// connection, as it goes to the task's stdin pipe.
///
/// A thread copies the connection to the pipe and closes the pipe at the
/// connection's EOF, so the task reads EOF. When the task closes its stdin
/// or ends first, the thread reads on and drops the rest until the helper
/// closes its side. So the helper's writes never fail, and the run's last
/// lines (its `exit:` line among them) reach it. While the pipe is full, the
/// thread waits for room or for the connection to close.
pub struct ForwardedStdin {
    connection: std::os::unix::net::UnixStream,
    done: std::sync::mpsc::Receiver<io::Result<()>>,
    ended: bool,
    task_ended: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ForwardedStdin {
    /// Starts the copy of `connection` to `task_stdin`.
    ///
    /// # Errors
    ///
    /// Returns the error when the pipe cannot be made non-blocking, the
    /// connection cannot be cloned or the copy's thread cannot start.
    pub fn start(
        connection: &std::os::unix::net::UnixStream,
        task_stdin: impl io::Write + std::os::fd::AsFd + Send + 'static,
    ) -> io::Result<Self> {
        set_nonblocking(task_stdin.as_fd())?;
        let reader = connection.try_clone()?;
        let connection = connection.try_clone()?;
        let (tx, done) = std::sync::mpsc::channel();
        let task_ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ended_flag = task_ended.clone();
        std::thread::Builder::new()
            .name("task-stdin".to_string())
            .spawn(move || {
                let _ = tx.send(copy_forwarded_stdin(&reader, task_stdin, &ended_flag));
            })?;
        Ok(Self {
            connection,
            done,
            ended: false,
            task_ended,
        })
    }

    /// Records that the task ended. A read of the connection that fails
    /// after this is not an error: the task no longer reads its stdin.
    pub fn task_ended(&self) {
        self.task_ended
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Waits for the copy to end, and keeps its result for [`Self::failure`].
    pub fn wait_for_copy_end(&mut self) {
        let result = self.done.recv().unwrap_or(Ok(()));
        let (tx, done) = std::sync::mpsc::channel();
        let _ = tx.send(result);
        self.done = done;
    }

    /// The error that stopped the copy while the task still read its
    /// stdin, if the copy ended with one. Does not wait.
    pub fn failure(&mut self) -> Option<io::Error> {
        match self.done.try_recv() {
            Ok(Err(error)) => {
                self.ended = true;
                Some(error)
            }
            Ok(Ok(())) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.ended = true;
                None
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
        }
    }

    /// Waits, up to `wait`, for the helper to close its side once the run
    /// sent its last line. Past `wait`, the connection closes, which ends
    /// the copy, also one that waits on a full pipe: a process the task left
    /// behind can hold that pipe open without reading it. Blocks, so call it
    /// off the runtime.
    pub fn finish(self, wait: Duration) {
        if self.ended {
            return;
        }
        if self.done.recv_timeout(wait).is_err() {
            tracing::warn!(
                wait_secs = wait.as_secs(),
                "the in-box min task run did not close its forwarded stdin; closed it"
            );
            let _ = self.connection.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Copies `from` to `to` until `from` ends, and closes `to` then. A write
/// that fails means the task closed its stdin or ended. The copy then
/// drops the rest of `from` and reads on to its end. Only a read that
/// fails while the task reads its stdin is an error. A read that fails
/// once `task_ended` is set is not.
fn copy_forwarded_stdin(
    mut from: &std::os::unix::net::UnixStream,
    to: impl io::Write + std::os::fd::AsFd,
    task_ended: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    let mut to = Some(to);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match io::Read::read(&mut from, &mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if to.is_some() && !task_ended.load(std::sync::atomic::Ordering::SeqCst) => {
                return Err(e);
            }
            Err(_) => return Ok(()),
        };
        if let Some(pipe) = to.as_mut()
            && write_while_connected(pipe, &buf[..n], from).is_err()
        {
            to = None;
        }
    }
}

/// Writes all of `buf` to `pipe`, which does not block. A full pipe waits
/// until it takes more.
///
/// # Errors
///
/// A write that fails, and a pipe that is still full when `connection` is
/// closed in both directions. A helper that closes only its sending side, at
/// the end of its stdin, does not stop the write.
fn write_while_connected(
    pipe: &mut (impl io::Write + std::os::fd::AsFd),
    mut buf: &[u8],
    connection: &std::os::unix::net::UnixStream,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    while !buf.is_empty() {
        match pipe.write(buf) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // `POLLHUP` is reported without being asked for, so no event
                // is requested of the connection.
                let mut fds = [
                    libc::pollfd {
                        fd: pipe.as_fd().as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: connection.as_raw_fd(),
                        events: 0,
                        revents: 0,
                    },
                ];
                // SAFETY: two valid `pollfd`s on descriptors that the borrows
                // keep open. The call writes only their `revents`.
                let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
                if ready < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                } else if fds[0].revents == 0 {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Makes writes to `pipe` return at once when it is full. The flag is the
/// write end's alone: the task's read end still blocks.
fn set_nonblocking(pipe: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    let flags = OFlag::from_bits_retain(fcntl(pipe, FcntlArg::F_GETFL)?);
    fcntl(pipe, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    Ok(())
}

/// Writes `e` to an in-box `min` as `<tag>:` lines, then the `error:` line
/// that ends the request: `err:` for a helper that prints them on stderr.
pub fn write_error_tagged(e: &Error, stream: &mut UnixStream, tag: &str) {
    for line in e.to_string().split('\n') {
        let _ = writeln!(stream, "{tag}:{line}");
    }
    let _ = writeln!(stream, "error: sandbox command failed.");
}

/// Sends the end of a task run: its exit code for a relaying helper,
/// or the error that ended it. `Ok(false)` is a run whose refusal is
/// already sent.
pub fn end_task_run(
    stream: &mut UnixStream,
    relays: bool,
    note_tag: &str,
    task_name: &str,
    result: Result<bool, Error>,
    forwarded: Option<&mut ForwardedStdin>,
) {
    if matches!(result, Ok(false)) {
        return;
    }
    let mut result = result.map(|_| ());
    // A stdin that stopped before its end, while the task read it, fails
    // a run that passed: the task did not get all of its input. A run
    // that failed keeps its own error, so the task's exit code stays.
    if let Some(error) = forwarded.and_then(|f| f.failure()) {
        tracing::warn!(task = %task_name, %error, "the forwarded stdin stopped before its end");
        if result.is_ok() {
            result = Err(forwarded_stdin_error(&error));
        }
    }
    if relays && let Some(code) = relayed_exit_code(&result) {
        // The helper exits with this code, so a box whose entrypoint is
        // the run ends with the task's own status.
        tracing::info!(
            task = %task_name,
            exit_code = code,
            "relaying a task's exit code to the in-box min helper",
        );
        let _ = writeln!(stream, "exit:{code}");
        return;
    }
    if let Err(e) = result {
        write_error_tagged(&e, stream, note_tag);
        relay_refusal_exit(stream, relays, task_name, refusal_exit_code(&e));
    }
}

/// The failure of a run whose stdin could not reach its task.
pub fn forwarded_stdin_error(e: &std::io::Error) -> Error {
    Error::Other(anyhow::anyhow!(
        "min task run could not pass its stdin to the task: {e}"
    ))
}

/// The refusal for a task that the project does not declare.
#[must_use]
pub fn no_such_task(task: &str) -> String {
    format!("error: no such task '{}'", one_line(task))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[InBoxCommand] = &[
        InBoxCommand::AddSession,
        InBoxCommand::AddBuild,
        InBoxCommand::AddRuntime,
        InBoxCommand::AddTask,
        InBoxCommand::AddTransient,
        InBoxCommand::Search,
        InBoxCommand::Check,
        InBoxCommand::PatchedPkg,
        InBoxCommand::Run,
        InBoxCommand::Build,
        InBoxCommand::Materialize,
        InBoxCommand::NetExpose,
        InBoxCommand::NetExposePublic,
    ];

    /// Names every variant without a wildcard, so a new variant does not
    /// compile until it is named here and so in `ALL`.
    fn is_in_all(command: InBoxCommand) -> bool {
        match command {
            InBoxCommand::AddSession
            | InBoxCommand::AddBuild
            | InBoxCommand::AddRuntime
            | InBoxCommand::AddTask
            | InBoxCommand::AddTransient
            | InBoxCommand::Search
            | InBoxCommand::Check
            | InBoxCommand::PatchedPkg
            | InBoxCommand::Run
            | InBoxCommand::Build
            | InBoxCommand::Materialize
            | InBoxCommand::NetExpose
            | InBoxCommand::NetExposePublic => ALL.contains(&command),
        }
    }

    #[test]
    fn every_in_box_command_is_in_the_list() {
        for command in ALL {
            assert_eq!(command.listing().command, *command);
            let line = format!("{}%x", command.listing().method);
            for kind in [BoxKind::Session, BoxKind::Task] {
                match parse(&line, kind) {
                    Ok((parsed, data)) => {
                        assert!(command.listing().offered_in(kind));
                        assert_eq!((parsed, data), (*command, "x"));
                    }
                    Err(_) => assert!(!command.listing().offered_in(kind)),
                }
            }
        }
        assert_eq!(IN_BOX_COMMANDS.len(), ALL.len());
        for command in ALL {
            assert!(is_in_all(*command));
            assert_eq!(
                IN_BOX_COMMANDS
                    .iter()
                    .filter(|listing| listing.command == *command)
                    .count(),
                1,
                "{command:?} must have exactly one entry in IN_BOX_COMMANDS"
            );
        }

        let sent = methods_sent_by(MIN_HELPER);
        assert!(sent.contains(&"search"), "{sent:?}");
        for method in &sent {
            assert!(
                methods(BoxKind::Task)
                    .chain(methods(BoxKind::Session))
                    .any(|m| m == *method),
                "the min helper sends '{method}', which the list offers in no kind of box"
            );
        }
    }

    #[test]
    fn an_unknown_request_names_the_commands_the_box_offers() {
        let task = parse("garbage-input", BoxKind::Task).unwrap_err();
        assert!(task.starts_with("error: this box has no min command for 'garbage-input'."));
        assert!(task.contains("min add --task <pkg>"), "{task}");
        assert!(task.contains("min add --box <pkg>"), "{task}");
        assert!(!task.contains("--session"), "{task}");
        assert!(!task.contains("min net expose"), "{task}");

        let session = parse("build%x", BoxKind::Task).unwrap_err();
        assert!(session.contains("for 'build'"), "{session}");

        let session = parse("add-task%x", BoxKind::Session).unwrap_err();
        assert!(session.contains("min net expose <port>"), "{session}");
        assert!(session.contains("min add --box <pkg>"), "{session}");
        assert!(!session.contains("--task"), "{session}");
        assert!(!session.contains("--session"), "{session}");
    }
}
