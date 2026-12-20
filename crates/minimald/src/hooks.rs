//! Runs a box's lifecycle hooks inside the running box's sandbox.
//!
//! A hook joins the box process's namespaces (see [`crate::nsenter`]) instead of getting a new
//! sandbox. A new one has its own `/tmp`, `/dev` and network namespace, and on an own-IP session
//! its netns has no tap, so a hook that fetches anything would fail there.
//!
//! Scripts reach the interpreter on stdin because the staged-scripts directory is on the daemon
//! filesystem and is not mounted in the sandbox. The script occupies stdin, so a hook cannot read
//! the user's keystrokes from an attached terminal.

use std::collections::BTreeMap;
use std::fmt;
use std::process::Stdio;
use std::time::Duration;

use boxes::BoxId;
use boxes::core::compose::Composition;
use boxes::core::lifecyclehook::{HookScript, HookScriptBody, staged_script_path};
use boxes::core::source::{Provenanced, ProvenancedHook, Source};
use paths::DaemonAbsPath;

/// The transition a hook is running for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HookEvent {
    Activate,
    Destroy,
    Attach,
    Detach,
}

impl HookEvent {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Activate => "on_activate",
            Self::Destroy => "on_destroy",
            Self::Attach => "on_attach",
            Self::Detach => "on_detach",
        }
    }

    pub(crate) fn is_teardown(self) -> bool {
        matches!(self, Self::Destroy | Self::Detach)
    }

    pub(crate) fn script_of(
        self,
        hook: &boxes::core::lifecyclehook::LifecycleHook,
    ) -> Option<&HookScript> {
        match self {
            Self::Activate => hook.on_activate(),
            Self::Destroy => hook.on_destroy(),
            Self::Attach => hook.on_attach(),
            Self::Detach => hook.on_detach(),
        }
    }
}

/// Builds commands that run inside a box's sandbox.
///
/// Tests substitute an implementation that returns a plain host command.
pub(crate) trait BoxCommands {
    fn command(
        &self,
        program: &str,
        args: &[&str],
        extra_env: BTreeMap<String, String>,
    ) -> impl std::future::Future<Output = std::io::Result<std::process::Command>> + Send;
}

/// A [`BoxCommands`] that owns what it needs to build an injection.
///
/// A hook run happens inside the host's message loop, so going through the host handle would
/// deadlock. Owning the data also keeps a `&Host` off the stack across an await, because `Host`
/// holds a non-`Sync` `dyn NetGuard` that would make the session future non-`Send`.
pub(crate) struct InjectedCommands {
    pub(crate) leader_pid: u32,
    pub(crate) cwd: String,
    pub(crate) vars: BTreeMap<String, String>,
    /// Reinstall the none-box socket-family filter after joining the namespaces. An injected hook
    /// does not inherit the launch-time filter, so without this a `--network none` hook could
    /// open sockets, `AF_VSOCK` to the host included.
    pub(crate) seal_none_box: bool,
    pub(crate) box_id: String,
    /// Joined before the namespaces so the hook never runs in the daemon's own leaf.
    /// `None` for a box this host placed in no leaf.
    pub(crate) leaf: Option<sandbox::config::ClassifierLeaf>,
    pub(crate) host_ip_enforced: bool,
    pub(crate) cohort: &'static std::sync::Mutex<crate::net::classifier::CohortQuic443>,
}

/// How a hook's output is routed.
pub(crate) enum HookOutput {
    /// Open this terminal fresh for each hook, so the hook's stdout is a tty.
    ///
    /// A path rather than a retained descriptor: while any slave fd of a PTY is open its master
    /// never sees EOF, so holding one would stop the host from observing the shell exit.
    Tty(std::path::PathBuf),
    Capture,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HookOutcome {
    pub(crate) event: &'static str,
    pub(crate) declared_by: String,
    pub(crate) description: Option<String>,
    pub(crate) status: HookStatus,
    /// Empty for [`HookOutput::Tty`], which writes straight to the terminal.
    pub(crate) output: String,
}

impl HookOutcome {
    pub(crate) fn failed(&self) -> bool {
        !matches!(self.status, HookStatus::Ok)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HookStatus {
    Ok,
    /// Exited non-zero, or was killed by a signal (`code` absent).
    Failed {
        code: Option<i32>,
    },
    /// `after` is what the hook got, which on a budgeted run can be less than it asked for.
    /// `budgeted` says when it was, so a 60s hook reported as timing out after 4s is not read as a broken
    /// timeout.
    TimedOut {
        after: Duration,
        budgeted: bool,
    },
    NotRun {
        reason: String,
    },
}

impl fmt::Display for HookStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => write!(f, "succeeded"),
            Self::Failed { code: Some(code) } => write!(f, "exited with status {code}"),
            Self::Failed { code: None } => write!(f, "was killed by a signal"),
            Self::TimedOut { after, budgeted } => {
                // A teardown budget can leave a fraction, which `as_secs` would truncate to a
                // misleading "0s".
                if after.subsec_nanos() == 0 {
                    write!(f, "timed out after {}s", after.as_secs())?;
                } else if after.as_secs() == 0 {
                    write!(f, "timed out after {}ms", after.as_millis())?;
                } else {
                    write!(f, "timed out after {:.1}s", after.as_secs_f64())?;
                }
                if *budgeted {
                    write!(f, " (teardown budget)")?;
                }
                Ok(())
            }
            Self::NotRun { reason } => write!(f, "did not run: {reason}"),
        }
    }
}

const OUTPUT_TAIL_BYTES: usize = 4096;

/// Runs every hook in `composition` that declares a script for `event`.
///
/// Setup events run in composition order and teardown events in reverse. A hook that could not
/// run gives a [`HookStatus::NotRun`] outcome rather than an error, so the caller gets one outcome
/// per hook that declared a script.
///
/// `budget` is a deadline across the whole run. Each hook gets the smaller of its own timeout and
/// the time left, and hooks reached after it is spent are reported [`HookStatus::NotRun`].
/// Collecting a hook's output can add up to [`TAIL_JOIN_BUDGET`] after its deadline.
///
/// Teardown passes a budget because nothing limits how many hooks a composition carries, so
/// per-script caps of [`MAX_HOOK_TIMEOUT`] alone would not bound a destroy. Setup passes `None`,
/// because truncating `on_activate` would half-configure a box instead of failing it.
///
/// [`MAX_HOOK_TIMEOUT`]: boxes::core::lifecyclehook::MAX_HOOK_TIMEOUT
pub(crate) async fn run_hooks<C: BoxCommands>(
    commands: &C,
    ctx: &HookContext<'_>,
    event: HookEvent,
    mut output: HookOutput,
    budget: Option<Duration>,
) -> Vec<HookOutcome> {
    let ordered: Vec<&ProvenancedHook> = if event.is_teardown() {
        ctx.composition.lifecycle_hooks_teardown().collect()
    } else {
        ctx.composition.lifecycle_hooks().iter().collect()
    };
    let running: Vec<&ProvenancedHook> = ordered
        .into_iter()
        .filter(|ph| event.script_of(ph.hook()).is_some())
        .collect();

    let deadline = budget.map(|b| tokio::time::Instant::now() + b);
    let mut outcomes = Vec::with_capacity(running.len());
    for (index, ph) in running.iter().enumerate() {
        let script = event
            .script_of(ph.hook())
            .expect("filtered to hooks with a script for this event");
        let allowed = match deadline {
            None => script.timeout(),
            Some(d) => {
                let left = d.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    outcomes.push(not_run_over_budget(event, ph, budget));
                    continue;
                }
                script.timeout().min(left)
            }
        };
        outcomes.push(
            run_one(
                commands,
                ctx,
                event,
                ph,
                script,
                allowed,
                index,
                running.len(),
                &mut output,
            )
            .await,
        );
    }
    outcomes
}

fn not_run_over_budget(
    event: HookEvent,
    ph: &ProvenancedHook,
    budget: Option<Duration>,
) -> HookOutcome {
    HookOutcome {
        event: event.as_str(),
        declared_by: ph.source().to_string(),
        description: ph.hook().description().map(str::to_owned),
        status: HookStatus::NotRun {
            reason: format!(
                "the {} budget of {}s was spent by earlier hooks",
                event.as_str(),
                budget.unwrap_or_default().as_secs(),
            ),
        },
        output: String::new(),
    }
}

/// The program and arguments a hook body is fed to: POSIX `sh` unless the body starts with a
/// shebang.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Interpreter {
    program: String,
    args: Vec<String>,
}

impl Interpreter {
    fn posix_shell() -> Self {
        Self {
            program: "sh".to_string(),
            args: vec!["-s".to_string()],
        }
    }

    /// The interpreter `body` names in a shebang, or POSIX `sh`.
    ///
    /// The body reaches the interpreter on stdin, so the kernel never reads the shebang. This
    /// parses it as the kernel would:
    ///
    /// - The interpreter is the first whitespace-delimited word, so a path with spaces cannot be
    ///   named.
    /// - Everything after it is one argument (`execve(2)`), so `#!/usr/bin/env -S python3 -u`
    ///   hands `env` the string `-S python3 -u` for it to split.
    ///
    /// A relative interpreter path resolves against the daemon's working directory, not the
    /// session's. The shebang line stays in the body so line numbers match the author's file.
    fn for_script(body: &[u8]) -> Self {
        let Some(rest) = body.strip_prefix(b"#!") else {
            return Self::posix_shell();
        };
        let line = rest.split(|b| *b == b'\n').next().unwrap_or_default();
        let Ok(line) = std::str::from_utf8(line) else {
            return Self::posix_shell();
        };
        // `trim` rather than `trim_start`: it also takes the `\r` a CRLF
        // checkout leaves on the line, which is otherwise part of the last
        // argument (or of the interpreter's own path, when it is alone).
        let line = line.trim();
        let (program, arg) = match line.split_once(char::is_whitespace) {
            Some((program, arg)) => (program, arg.trim()),
            None => (line, ""),
        };
        if program.is_empty() {
            return Self::posix_shell();
        }
        Self {
            program: program.to_string(),
            args: if arg.is_empty() {
                Vec::new()
            } else {
                vec![arg.to_string()]
            },
        }
    }

    fn program(&self) -> &str {
        &self.program
    }

    fn args(&self) -> Vec<&str> {
        self.args.iter().map(String::as_str).collect()
    }
}

pub(crate) struct HookContext<'a> {
    pub(crate) box_id: BoxId,
    pub(crate) box_name: &'a str,
    pub(crate) composition: &'a Composition,
    pub(crate) hooks_dir: DaemonAbsPath,
    pub(crate) workspace: DaemonAbsPath,
}

#[allow(clippy::too_many_arguments)]
async fn run_one<C: BoxCommands>(
    commands: &C,
    ctx: &HookContext<'_>,
    event: HookEvent,
    ph: &ProvenancedHook,
    script: &HookScript,
    // The script's timeout, or less when a budgeted run has less left.
    timeout: Duration,
    index: usize,
    count: usize,
    output: &mut HookOutput,
) -> HookOutcome {
    let declared_by = ph.source().to_string();
    let description = ph.hook().description().map(str::to_owned);
    let outcome = |status| HookOutcome {
        event: event.as_str(),
        declared_by: declared_by.clone(),
        description: description.clone(),
        status,
        output: String::new(),
    };

    let body = match read_script(ctx, ph.source(), script) {
        Ok(b) => b,
        Err(reason) => return outcome(HookStatus::NotRun { reason }),
    };

    let env = metadata_env(ctx, event, ph.source(), index, count);
    let interpreter = Interpreter::for_script(&body);
    let built = match commands
        .command(interpreter.program(), &interpreter.args(), env)
        .await
    {
        Ok(c) => c,
        Err(e) => {
            return outcome(HookStatus::NotRun {
                reason: format!("building the command for `{}`: {e}", interpreter.program()),
            });
        }
    };

    let mut cmd = tokio::process::Command::from(built);
    cmd.stdin(Stdio::piped());
    let capturing = match output {
        HookOutput::Capture => {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            true
        }
        HookOutput::Tty(path) => {
            let open = |p: &std::path::Path| std::fs::OpenOptions::new().write(true).open(p);
            let (out, err) = match (open(path), open(path)) {
                (Ok(o), Ok(e)) => (o, e),
                _ => {
                    return outcome(HookStatus::NotRun {
                        reason: format!("opening the session terminal `{}` failed", path.display()),
                    });
                }
            };
            cmd.stdout(Stdio::from(out)).stderr(Stdio::from(err));
            false
        }
    };
    cmd.kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            // A shebang naming an interpreter the box lacks is an ordinary mistake, and a bare
            // ENOENT would look like the hook script was missing.
            return outcome(HookStatus::NotRun {
                reason: format!("spawning `{}`: {e}", interpreter.program()),
            });
        }
    };

    // The pipes are drained on their own tasks because `wait_with_output` drops the bytes it has
    // already read when the deadline drops its future, leaving `TimedOut` with no output. The
    // readers start before the script is written: `sh -s` runs commands as it reads them, so a
    // body larger than the stdin pipe whose early commands fill stdout would block both pipes
    // until the deadline.
    let mut readers = capturing.then(|| {
        (
            spawn_tail_reader(child.stdout.take()),
            spawn_tail_reader(child.stderr.take()),
        )
    });

    // Bounded by the run's deadline: an interpreter that never reads stdin blocks this write once
    // the body outgrows the pipe buffer, and that would sit before the timeout below and defeat
    // it, the teardown budget included.
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt as _;
        let written = tokio::time::timeout(timeout, stdin.write_all(&body)).await;
        let failed = match written {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(format!("writing the script to stdin: {e}")),
            Err(_elapsed) => Some(format!(
                "the interpreter did not read its script within {}s",
                timeout.as_secs(),
            )),
        };
        if let Some(reason) = failed {
            let _ = child.start_kill();
            let _ = child.wait().await;
            let mut o = outcome(HookStatus::NotRun { reason });
            o.output = joined_tail(&mut readers).await;
            return o;
        }
        drop(stdin);
    }

    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            let mut o = outcome(if status.success() {
                HookStatus::Ok
            } else {
                HookStatus::Failed {
                    code: status.code(),
                }
            });
            o.output = joined_tail(&mut readers).await;
            o
        }
        Ok(Err(e)) => outcome(HookStatus::NotRun {
            reason: format!("waiting: {e}"),
        }),
        Err(_elapsed) => {
            // The signal reaches the interpreter (the shim relays it via `PR_SET_PDEATHSIG`) but
            // not anything it backgrounded, because no process group is set. The session's PID
            // namespace takes those when its shell exits.
            let _ = child.start_kill();
            let _ = child.wait().await;
            let mut o = outcome(HookStatus::TimedOut {
                after: timeout,
                budgeted: timeout < script.timeout(),
            });
            o.output = joined_tail(&mut readers).await;
            o
        }
    }
}

/// Joins the pipe readers for at most [`TAIL_JOIN_BUDGET`]. A backgrounded grandchild can hold a
/// pipe open forever, so whatever arrived is read.
async fn joined_tail(readers: &mut Option<ReaderPair>) -> String {
    let Some((mut stdout, mut stderr)) = readers.take() else {
        return String::new();
    };
    let _ = tokio::time::timeout(
        TAIL_JOIN_BUDGET,
        futures::future::join(&mut stdout.join, &mut stderr.join),
    )
    .await;
    let (out, err) = (
        &*stdout.tail.lock().unwrap_or_else(|p| p.into_inner()),
        &*stderr.tail.lock().unwrap_or_else(|p| p.into_inner()),
    );
    tail_of(out, err)
}

type ReaderPair = (TailReader, TailReader);

struct TailReader {
    tail: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    join: tokio::task::JoinHandle<()>,
}

/// Dropping a `JoinHandle` detaches its task, so a reader blocked on a pipe that a grandchild
/// holds open would outlive the run. Aborting here covers every path out of a run.
impl Drop for TailReader {
    fn drop(&mut self) {
        self.join.abort();
    }
}

/// How long a run waits for its pipe readers once the child is reaped. It is outside the hook's
/// timeout.
const TAIL_JOIN_BUDGET: Duration = Duration::from_secs(1);

fn spawn_tail_reader(
    pipe: Option<impl tokio::io::AsyncRead + Unpin + Send + 'static>,
) -> TailReader {
    use tokio::io::AsyncReadExt as _;
    let tail = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let buf = tail.clone();
    let join = crate::traced::spawn(async move {
        let Some(mut pipe) = pipe else {
            return;
        };
        let mut chunk = [0u8; 4096];
        loop {
            match pipe.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    // The guard lives only for the push, never across
                    // the read's await.
                    let mut buf = buf.lock().unwrap_or_else(|p| p.into_inner());
                    buf.extend_from_slice(&chunk[..n]);
                    let excess = buf.len().saturating_sub(OUTPUT_TAIL_BYTES);
                    if excess > 0 {
                        buf.drain(..excess);
                        // The cut is a raw byte offset; drop the rest of
                        // a UTF-8 sequence it split, so the tail does not
                        // open on a replacement character.
                        let split = buf
                            .iter()
                            .take(3)
                            .take_while(|b| (**b & 0xC0) == 0x80)
                            .count();
                        buf.drain(..split);
                    }
                }
            }
        }
    });
    TailReader { tail, join }
}

fn contained_relative_path(p: &std::path::Path) -> bool {
    !p.is_absolute()
        && !p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn read_script(
    ctx: &HookContext<'_>,
    source: &Source,
    script: &HookScript,
) -> Result<Vec<u8>, String> {
    match script.body() {
        HookScriptBody::Inline(body) => Ok(body.clone().into_bytes()),
        HookScriptBody::External(rel) => {
            let staged = staged_script_path(source, rel)
                .ok_or_else(|| "this source cannot declare hook scripts".to_string())?;
            // `staged_script_path` and `ConfigRelPath` refuse `..` in these wire-derived paths.
            // This checks again where the file is read.
            if !contained_relative_path(staged.as_std_path())
                || !contained_relative_path(rel.as_utf8_path().as_std_path())
            {
                return Err(format!(
                    "hook script path `{staged}` escapes the session's staged-hooks directory"
                ));
            }
            let staged_path = ctx.hooks_dir.as_utf8_path().join(&staged);
            match std::fs::read(staged_path.as_std_path()) {
                Ok(b) => return Ok(b),
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!("reading `{staged_path}`: {e}"));
                }
                Err(_) => {}
            }
            if matches!(source, Source::Project { .. }) {
                let in_tree = ctx.workspace.as_utf8_path().join(rel.as_utf8_path());
                return std::fs::read(in_tree.as_std_path()).map_err(|e| {
                    format!(
                        "script not staged, and reading `{in_tree}` from the workspace \
                         failed: {e}"
                    )
                });
            }
            Err(format!(
                "no staged script at `{staged_path}` (was the hook-script upload skipped?)"
            ))
        }
    }
}

fn metadata_env(
    ctx: &HookContext<'_>,
    event: HookEvent,
    source: &Source,
    index: usize,
    count: usize,
) -> BTreeMap<String, String> {
    // Kind and name are separate variables so a hook can branch on one and print the other. The
    // catch-all arm covers new variants of the `#[non_exhaustive]` `Source`.
    let (kind, name) = match source {
        Source::UserLoadout { name } => ("loadout", name.clone()),
        Source::Project { path } => ("project", path.as_utf8_path().to_string()),
        Source::Package { name } => ("package", name.clone()),
        other => ("other", other.to_string()),
    };
    BTreeMap::from([
        ("MINIMAL_SESSION_ID".to_string(), ctx.box_id.to_string()),
        ("MINIMAL_SESSION_NAME".to_string(), ctx.box_name.to_string()),
        ("MINIMAL_HOOK_EVENT".to_string(), event.as_str().to_string()),
        ("MINIMAL_HOOK_SOURCE_KIND".to_string(), kind.to_string()),
        ("MINIMAL_HOOK_SOURCE_NAME".to_string(), name),
        // 1-based, because people read these.
        ("MINIMAL_HOOK_INDEX".to_string(), (index + 1).to_string()),
        ("MINIMAL_HOOK_COUNT".to_string(), count.to_string()),
    ])
}

/// Last [`OUTPUT_TAIL_BYTES`] of the two streams, stderr after stdout.
fn tail_of(stdout: &[u8], stderr: &[u8]) -> String {
    let mut joined = String::from_utf8_lossy(stdout).into_owned();
    if !stderr.is_empty() {
        if !joined.is_empty() && !joined.ends_with('\n') {
            joined.push('\n');
        }
        joined.push_str(&String::from_utf8_lossy(stderr));
    }
    if joined.len() <= OUTPUT_TAIL_BYTES {
        return joined;
    }
    let start = joined
        .char_indices()
        .rev()
        .map(|(i, _)| i)
        .find(|i| joined.len() - i >= OUTPUT_TAIL_BYTES)
        .unwrap_or(0);
    joined[start..].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxes::core::lifecyclehook::LifecycleHook;

    struct HostCommands;

    impl BoxCommands for HostCommands {
        fn command(
            &self,
            program: &str,
            args: &[&str],
            extra_env: BTreeMap<String, String>,
        ) -> impl std::future::Future<Output = std::io::Result<std::process::Command>> + Send
        {
            let mut cmd = std::process::Command::new(program);
            cmd.args(args);
            cmd.env_clear();
            cmd.envs(extra_env);
            async move { Ok(cmd) }
        }
    }

    struct DeadBox;

    impl BoxCommands for DeadBox {
        async fn command(
            &self,
            _program: &str,
            _args: &[&str],
            _extra_env: BTreeMap<String, String>,
        ) -> std::io::Result<std::process::Command> {
            Err(std::io::Error::other("no session leader"))
        }
    }

    fn loadout(name: &str) -> Source {
        Source::UserLoadout {
            name: name.to_string(),
        }
    }

    fn project() -> Source {
        Source::Project {
            path: paths::HostPath::try_new("/repo").unwrap(),
        }
    }

    fn composition_of(hooks: Vec<ProvenancedHook>) -> Composition {
        use boxes::wire::primitives::WireProvenancedHook;
        use boxes::wire::request::{COMPOSITION_SNAPSHOT_VERSION, WireComposition};
        let wire = WireComposition {
            version: COMPOSITION_SNAPSHOT_VERSION,
            vars: Vec::new(),
            attachments: Vec::new(),
            packages: Vec::new(),
            lifecycle_hooks: hooks.into_iter().map(WireProvenancedHook::from).collect(),
            orientation: Default::default(),
        };
        Composition::try_from(wire).expect("hooks with at least one script convert back")
    }

    fn ctx<'a>(composition: &'a Composition, dir: &camino::Utf8Path) -> HookContext<'a> {
        HookContext {
            box_id: BoxId::nil(),
            box_name: "test",
            composition,
            hooks_dir: DaemonAbsPath::try_new(dir.join("hooks")).unwrap(),
            workspace: DaemonAbsPath::try_new(dir.join("tree")).unwrap(),
        }
    }

    fn inline_hook(event: HookEvent, body: &str, source: Source) -> ProvenancedHook {
        let script = HookScript::inline(body);
        let b = LifecycleHook::builder();
        let b = match event {
            HookEvent::Activate => b.with_on_activate(script),
            HookEvent::Destroy => b.with_on_destroy(script),
            HookEvent::Attach => b.with_on_attach(script),
            HookEvent::Detach => b.with_on_detach(script),
        };
        ProvenancedHook::new(b.build().unwrap(), source)
    }

    /// `staged_script_path` and `ConfigRelPath` refuse escaping paths today, so nothing reaches
    /// this check through them. It is the backstop if either loosens.
    #[test]
    fn contained_relative_path_rejects_anything_that_could_climb_out() {
        use std::path::Path;
        for bad in [
            "/etc/shadow",
            "../etc/shadow",
            "loadout/../../../etc/shadow",
            "a/b/..",
            "..",
        ] {
            assert!(
                !contained_relative_path(Path::new(bad)),
                "{bad:?} should be refused",
            );
        }
        for good in [
            "loadout/dev/activate.sh",
            "project/scripts/setup.sh",
            "a",
            "./a/b",
        ] {
            assert!(
                contained_relative_path(Path::new(good)),
                "{good:?} should be allowed",
            );
        }
    }

    #[test]
    fn a_script_without_a_shebang_runs_under_posix_sh() {
        let i = Interpreter::for_script(b"echo hello\n");
        assert_eq!(i.program(), "sh");
        assert_eq!(i.args(), vec!["-s"]);
        assert_eq!(i, Interpreter::for_script(b""));
    }

    #[test]
    fn a_shebang_names_the_interpreter_and_one_argument() {
        let cases: [(&[u8], &str, Vec<&str>); 5] = [
            (b"#!/bin/fish\necho hi\n", "/bin/fish", vec![]),
            (
                b"#!/usr/bin/env python3\nprint(1)\n",
                "/usr/bin/env",
                vec!["python3"],
            ),
            (
                b"#!/usr/bin/env -S python3 -u\nprint(1)\n",
                "/usr/bin/env",
                vec!["-S python3 -u"],
            ),
            (b"#!/bin/sh -e\ntrue\n", "/bin/sh", vec!["-e"]),
            (b"#!/bin/fish", "/bin/fish", vec![]),
        ];
        for (body, program, args) in cases {
            let i = Interpreter::for_script(body);
            assert_eq!(
                i.program(),
                program,
                "body: {:?}",
                String::from_utf8_lossy(body)
            );
            assert_eq!(i.args(), args, "body: {:?}", String::from_utf8_lossy(body));
        }
    }

    #[test]
    fn a_shebang_tolerates_padding_and_crlf() {
        let i = Interpreter::for_script(b"#!  /usr/bin/env  fish  \r\nls\n");
        assert_eq!(i.program(), "/usr/bin/env");
        assert_eq!(i.args(), vec!["fish"]);
    }

    #[test]
    fn an_unusable_shebang_falls_back_to_posix_sh() {
        for body in [
            &b"#!\necho hi\n"[..],
            &b"#!   \n"[..],
            &b"#!/bin/\xff\n"[..],
        ] {
            assert_eq!(
                Interpreter::for_script(body),
                Interpreter::for_script(b"echo hi"),
                "body: {:?}",
                String::from_utf8_lossy(body),
            );
        }
    }

    #[test]
    fn a_shebang_below_the_first_line_is_only_a_comment() {
        let i = Interpreter::for_script(b"echo hi\n#!/bin/fish\n");
        assert_eq!(i.program(), "sh");
    }

    #[tokio::test]
    async fn a_shebang_script_is_run_by_the_interpreter_it_names() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let body = "#!/bin/cat\n<<< not shell >>>\n";
        let comp = composition_of(vec![inline_hook(HookEvent::Activate, body, loadout("dev"))]);

        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert_eq!(outcomes[0].status, HookStatus::Ok, "{:?}", outcomes[0]);
        assert!(
            outcomes[0].output.contains("<<< not shell >>>"),
            "the script did not reach `cat`: {:?}",
            outcomes[0],
        );
        assert!(
            outcomes[0].output.contains("#!/bin/cat"),
            "{:?}",
            outcomes[0]
        );
    }

    /// The code each part runs outside its tests, which is what joins a
    /// module to the daemon's import graph.
    fn outside_tests(source: &str) -> &str {
        source
            .split_once("#[cfg(test)]\nmod tests")
            .map_or(source, |(code, _)| code)
    }

    /// A hook runs and a decision is recorded and reported through stand-ins
    /// for the box and its control channel, and neither part names the code
    /// that creates, runs or ends boxes.
    #[tokio::test]
    async fn audit_and_hooks_run_without_a_box_host() {
        use crate::audit::{
            DecidedBy, DecisionOutcome, DecisionRecord, HostReportKey, HostReporter,
        };

        static REPORTED: std::sync::Mutex<Vec<(String, u16, Option<u8>)>> =
            std::sync::Mutex::new(Vec::new());
        struct Channel(u8);
        impl HostReporter for Channel {
            fn report(record: &DecisionRecord, host: &HostReportKey<Self>) {
                REPORTED.lock().unwrap().push((
                    record.box_name.clone(),
                    record.port,
                    host.control.as_ref().map(|c| c.0),
                ));
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let comp = composition_of(vec![inline_hook(
            HookEvent::Activate,
            "echo hook ran\n",
            loadout("dev"),
        )]);
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].status, HookStatus::Ok, "{:?}", outcomes[0]);
        assert!(outcomes[0].output.contains("hook ran"), "{:?}", outcomes[0]);

        let record = DecisionRecord {
            ts: chrono::Utc::now().to_rfc3339(),
            box_name: "web".to_string(),
            port: 3000,
            decision: boxes::DynamicIngress::Allow,
            decided_by: DecidedBy::BoxPolicy,
            outcome: DecisionOutcome::Published,
            reason: None,
        };
        let host = HostReportKey {
            box_id: Some(BoxId::nil()),
            control: Some(Channel(7)),
        };
        crate::audit::try_append(tmp.path(), &record, &host)
            .await
            .unwrap();
        let logged = std::fs::read_to_string(crate::audit::log_path(tmp.path())).unwrap();
        let line: serde_json_lenient::Value =
            serde_json_lenient::from_str(logged.lines().next().unwrap()).unwrap();
        assert_eq!(line["box"], "web");
        assert_eq!(line["port"], 3000);
        assert_eq!(line["decided_by"], "box-policy");
        assert_eq!(line["outcome"], "published");
        assert_eq!(
            REPORTED.lock().unwrap().as_slice(),
            [("web".to_string(), 3000, Some(7))]
        );

        let box_host = [
            "box_runtime",
            "box_actor",
            "box_manager",
            "box_ops",
            "nsenter",
        ];
        let hooks = code_identifiers(outside_tests(include_str!("hooks.rs")));
        for named in box_host {
            assert!(!hooks.contains(&named), "the hook part names `{named}`");
        }
        let audit = code_identifiers(outside_tests(include_str!("audit.rs")));
        for named in box_host.iter().chain(&["net"]) {
            assert!(!audit.contains(named), "the audit part names `{named}`");
        }
    }

    /// Every identifier on the lines that are not comments, so a module
    /// counts as named however the path to it is spelled: `crate::m::x`,
    /// `super::m`, `use crate::m;` or `use crate::{m, ..}`.
    fn code_identifiers(source: &str) -> std::collections::HashSet<&str> {
        source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(|line| line.split(|c: char| !(c.is_alphanumeric() || c == '_')))
            .filter(|word| !word.is_empty())
            .collect()
    }

    #[tokio::test]
    async fn a_missing_interpreter_is_reported_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let comp = composition_of(vec![inline_hook(
            HookEvent::Activate,
            "#!/definitely/not/an/interpreter\ntrue\n",
            loadout("dev"),
        )]);

        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        let HookStatus::NotRun { reason } = &outcomes[0].status else {
            panic!("expected NotRun, got {:?}", outcomes[0].status);
        };
        assert!(
            reason.contains("/definitely/not/an/interpreter"),
            "the failure should name the interpreter: {reason}"
        );
    }

    #[tokio::test]
    async fn inline_hook_runs_and_reports_success() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let comp = composition_of(vec![inline_hook(
            HookEvent::Activate,
            "echo hello",
            loadout("dev"),
        )]);
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].status, HookStatus::Ok);
        assert!(!outcomes[0].failed());
        assert!(outcomes[0].output.contains("hello"), "{:?}", outcomes[0]);
        assert_eq!(outcomes[0].declared_by, "user loadout `dev`");
    }

    #[tokio::test]
    async fn failing_hook_reports_its_exit_code() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let comp = composition_of(vec![inline_hook(
            HookEvent::Activate,
            "echo oops >&2; exit 3",
            loadout("dev"),
        )]);
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert_eq!(outcomes[0].status, HookStatus::Failed { code: Some(3) });
        assert!(outcomes[0].failed());
        assert!(outcomes[0].output.contains("oops"));
    }

    #[test]
    fn hook_status_displays_as_words() {
        assert_eq!(HookStatus::Ok.to_string(), "succeeded");
        assert_eq!(
            HookStatus::Failed { code: Some(3) }.to_string(),
            "exited with status 3"
        );
        assert_eq!(
            HookStatus::Failed { code: None }.to_string(),
            "was killed by a signal"
        );
        assert_eq!(
            HookStatus::TimedOut {
                after: Duration::from_secs(30),
                budgeted: false,
            }
            .to_string(),
            "timed out after 30s"
        );
        assert_eq!(
            HookStatus::TimedOut {
                after: Duration::from_secs(4),
                budgeted: true,
            }
            .to_string(),
            "timed out after 4s (teardown budget)"
        );
        assert_eq!(
            HookStatus::TimedOut {
                after: Duration::from_millis(250),
                budgeted: true,
            }
            .to_string(),
            "timed out after 250ms (teardown budget)"
        );
        assert_eq!(
            HookStatus::TimedOut {
                after: Duration::from_millis(2500),
                budgeted: true,
            }
            .to_string(),
            "timed out after 2.5s (teardown budget)"
        );
        assert_eq!(
            HookStatus::NotRun {
                reason: "no shell".to_string(),
            }
            .to_string(),
            "did not run: no shell"
        );
    }

    #[tokio::test]
    async fn hook_exceeding_its_timeout_is_killed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let script = HookScript::inline("sleep 30")
            .with_timeout(Duration::from_secs(1))
            .unwrap();
        let hook = LifecycleHook::builder()
            .with_on_activate(script)
            .build()
            .unwrap();
        let comp = composition_of(vec![ProvenancedHook::new(hook, loadout("dev"))]);

        let started = std::time::Instant::now();
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert!(
            matches!(
                outcomes[0].status,
                HookStatus::TimedOut {
                    budgeted: false,
                    ..
                }
            ),
            "{:?}",
            outcomes[0],
        );
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the runner must not wait out the script it killed",
        );
    }

    #[tokio::test]
    async fn hook_that_times_out_keeps_what_it_printed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let script = HookScript::inline("echo before-hang; sleep 30")
            .with_timeout(Duration::from_secs(3))
            .unwrap();
        let hook = LifecycleHook::builder()
            .with_on_activate(script)
            .build()
            .unwrap();
        let comp = composition_of(vec![ProvenancedHook::new(hook, loadout("dev"))]);

        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert!(
            matches!(outcomes[0].status, HookStatus::TimedOut { .. }),
            "{:?}",
            outcomes[0],
        );
        assert!(
            outcomes[0].output.contains("before-hang"),
            "the pre-hang line is the report; got {:?}",
            outcomes[0].output,
        );
    }

    #[tokio::test]
    async fn hook_timing_out_behind_a_held_pipe_still_reports() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let script = HookScript::inline("echo held; sleep 30 & sleep 30")
            .with_timeout(Duration::from_secs(3))
            .unwrap();
        let hook = LifecycleHook::builder()
            .with_on_activate(script)
            .build()
            .unwrap();
        let comp = composition_of(vec![ProvenancedHook::new(hook, loadout("dev"))]);

        let started = std::time::Instant::now();
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert!(
            matches!(outcomes[0].status, HookStatus::TimedOut { .. }),
            "{:?}",
            outcomes[0],
        );
        assert!(
            outcomes[0].output.contains("held"),
            "the pre-hang line arrived before the bound; got {:?}",
            outcomes[0].output,
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "a held pipe must not stretch the report: {:?}",
            started.elapsed(),
        );
    }

    #[tokio::test]
    async fn a_dropped_tail_reader_stops_reading_a_held_pipe() {
        let (_held, pipe) = tokio::io::duplex(64);
        let reader = spawn_tail_reader(Some(pipe));
        let tail = reader.tail.clone();
        drop(reader);
        tokio::time::timeout(Duration::from_secs(10), async {
            while std::sync::Arc::strong_count(&tail) > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the reader task outlived its handle");
    }

    #[tokio::test]
    async fn tail_reader_does_not_keep_a_split_utf8_sequence() {
        use tokio::io::AsyncWriteExt as _;
        let (mut writer, pipe) = tokio::io::duplex(64 * 1024);
        let mut reader = spawn_tail_reader(Some(pipe));
        // One byte plus 2049 two-byte chars: 4099 bytes, so the raw
        // cut of 3 lands inside the first `é`.
        let mut data = b"a".to_vec();
        data.extend_from_slice("é".repeat(OUTPUT_TAIL_BYTES / 2 + 1).as_bytes());
        writer.write_all(&data).await.unwrap();
        drop(writer);
        (&mut reader.join).await.unwrap();
        let buf = reader.tail.lock().unwrap().clone();
        let tail = tail_of(&buf, &[]);
        assert!(
            tail.starts_with('é') && !tail.contains('\u{FFFD}'),
            "{:?}",
            &tail[..8.min(tail.len())],
        );
    }

    #[tokio::test]
    async fn large_script_that_prints_early_is_not_stalled_on_its_pipes() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let mut body = String::from("head -c 262144 /dev/zero | tr '\\0' x; echo\n");
        for _ in 0..8192 {
            body.push_str("# padding to outgrow the stdin pipe buffer\n");
        }
        body.push_str("echo finished\n");
        let script = HookScript::inline(&body)
            .with_timeout(Duration::from_secs(30))
            .unwrap();
        let hook = LifecycleHook::builder()
            .with_on_activate(script)
            .build()
            .unwrap();
        let comp = composition_of(vec![ProvenancedHook::new(hook, loadout("dev"))]);

        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert!(
            matches!(outcomes[0].status, HookStatus::Ok),
            "{:?}",
            outcomes[0].status,
        );
        assert!(outcomes[0].output.contains("finished"));
    }

    #[tokio::test]
    async fn teardown_runs_in_reverse_of_setup() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();

        let setup = composition_of(vec![
            inline_hook(HookEvent::Activate, "true", project()),
            inline_hook(HookEvent::Activate, "true", loadout("dev")),
        ]);
        let order: Vec<String> = run_hooks(
            &HostCommands,
            &ctx(&setup, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await
        .into_iter()
        .map(|o| o.declared_by)
        .collect();
        assert_eq!(order, vec!["project `/repo`", "user loadout `dev`"]);

        let teardown = composition_of(vec![
            inline_hook(HookEvent::Destroy, "true", project()),
            inline_hook(HookEvent::Destroy, "true", loadout("dev")),
        ]);
        let order: Vec<String> = run_hooks(
            &HostCommands,
            &ctx(&teardown, dir),
            HookEvent::Destroy,
            HookOutput::Capture,
            None,
        )
        .await
        .into_iter()
        .map(|o| o.declared_by)
        .collect();
        assert_eq!(order, vec!["user loadout `dev`", "project `/repo`"]);
    }

    #[tokio::test]
    async fn only_hooks_declaring_this_event_run_and_are_numbered() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let comp = composition_of(vec![
            inline_hook(HookEvent::Detach, "true", loadout("other")),
            inline_hook(
                HookEvent::Activate,
                "echo $MINIMAL_HOOK_INDEX/$MINIMAL_HOOK_COUNT",
                loadout("dev"),
            ),
        ]);
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert_eq!(outcomes.len(), 1, "the detach-only hook must not run");
        assert!(outcomes[0].output.contains("1/1"), "{:?}", outcomes[0]);
    }

    #[tokio::test]
    async fn hook_receives_its_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let comp = composition_of(vec![inline_hook(
            HookEvent::Attach,
            "echo $MINIMAL_HOOK_EVENT $MINIMAL_HOOK_SOURCE_KIND $MINIMAL_HOOK_SOURCE_NAME",
            loadout("dev"),
        )]);
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Attach,
            HookOutput::Capture,
            None,
        )
        .await;

        assert!(
            outcomes[0].output.contains("on_attach loadout dev"),
            "{:?}",
            outcomes[0],
        );
    }

    #[tokio::test]
    async fn external_script_is_read_from_the_staged_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let staged = dir.join("hooks").join("loadout").join("dev");
        std::fs::create_dir_all(staged.as_std_path()).unwrap();
        std::fs::write(staged.join("a.sh").as_std_path(), "echo from-staged\n").unwrap();

        let hook = LifecycleHook::builder()
            .with_on_activate(HookScript::try_external("a.sh").unwrap())
            .build()
            .unwrap();
        let comp = composition_of(vec![ProvenancedHook::new(hook, loadout("dev"))]);
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert_eq!(outcomes[0].status, HookStatus::Ok, "{:?}", outcomes[0]);
        assert!(outcomes[0].output.contains("from-staged"));
    }

    #[tokio::test]
    async fn project_script_falls_back_to_the_workspace_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let tree = dir.join("tree").join("scripts");
        std::fs::create_dir_all(tree.as_std_path()).unwrap();
        std::fs::write(tree.join("s.sh").as_std_path(), "echo from-tree\n").unwrap();

        let hook = LifecycleHook::builder()
            .with_on_activate(HookScript::try_external("scripts/s.sh").unwrap())
            .build()
            .unwrap();
        let comp = composition_of(vec![ProvenancedHook::new(hook, project())]);
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert_eq!(outcomes[0].status, HookStatus::Ok, "{:?}", outcomes[0]);
        assert!(outcomes[0].output.contains("from-tree"));
    }

    #[tokio::test]
    async fn missing_external_script_reports_not_run() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let hook = LifecycleHook::builder()
            .with_on_activate(HookScript::try_external("nope.sh").unwrap())
            .build()
            .unwrap();
        let comp = composition_of(vec![ProvenancedHook::new(hook, loadout("dev"))]);
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert!(
            matches!(&outcomes[0].status, HookStatus::NotRun { reason } if reason.contains("nope.sh")),
            "{:?}",
            outcomes[0],
        );
        assert!(outcomes[0].failed());
    }

    #[tokio::test]
    async fn dead_box_reports_not_run_per_hook() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let comp = composition_of(vec![inline_hook(
            HookEvent::Destroy,
            "true",
            loadout("dev"),
        )]);
        let outcomes = run_hooks(
            &DeadBox,
            &ctx(&comp, dir),
            HookEvent::Destroy,
            HookOutput::Capture,
            None,
        )
        .await;

        assert_eq!(outcomes.len(), 1);
        assert!(matches!(outcomes[0].status, HookStatus::NotRun { .. }));
    }

    #[tokio::test]
    async fn a_teardown_budget_is_shared_across_all_of_its_hooks() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let slow = || {
            let script = HookScript::inline("sleep 30")
                .with_timeout(Duration::from_secs(10))
                .unwrap();
            ProvenancedHook::new(
                LifecycleHook::builder()
                    .with_on_destroy(script)
                    .build()
                    .unwrap(),
                loadout("dev"),
            )
        };
        let comp = composition_of(vec![slow(), slow(), slow()]);

        let started = std::time::Instant::now();
        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Destroy,
            HookOutput::Capture,
            Some(Duration::from_secs(2)),
        )
        .await;
        let elapsed = started.elapsed();

        assert_eq!(outcomes.len(), 3, "every hook is accounted for");
        // Unbudgeted this would be 3 × 10s; the budget caps the whole run.
        assert!(
            elapsed < Duration::from_secs(8),
            "the budget did not bound the run: took {elapsed:?}",
        );
        assert!(
            matches!(
                outcomes[0].status,
                HookStatus::TimedOut { budgeted: true, .. }
            ),
            "{:?}",
            outcomes[0],
        );
        let over_budget = outcomes[1..]
            .iter()
            .filter(
                |o| matches!(&o.status, HookStatus::NotRun { reason } if reason.contains("budget")),
            )
            .count();
        assert!(
            over_budget >= 1,
            "a hook the budget left no time for should report why: {:?}",
            &outcomes[1..],
        );
    }

    #[tokio::test]
    async fn an_unbudgeted_run_lets_every_hook_have_its_own_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let quick = |body: &str| {
            ProvenancedHook::new(
                LifecycleHook::builder()
                    .with_on_activate(HookScript::inline(body))
                    .build()
                    .unwrap(),
                loadout("dev"),
            )
        };
        let comp = composition_of(vec![quick("echo one"), quick("echo two")]);

        let outcomes = run_hooks(
            &HostCommands,
            &ctx(&comp, dir),
            HookEvent::Activate,
            HookOutput::Capture,
            None,
        )
        .await;

        assert_eq!(outcomes.len(), 2);
        assert!(
            outcomes.iter().all(|o| o.status == HookStatus::Ok),
            "{outcomes:?}",
        );
    }

    #[tokio::test]
    async fn no_hooks_is_a_no_op() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = camino::Utf8Path::from_path(tmp.path()).unwrap();
        let comp = composition_of(Vec::new());
        assert!(
            run_hooks(
                &DeadBox,
                &ctx(&comp, dir),
                HookEvent::Activate,
                HookOutput::Capture,
                None,
            )
            .await
            .is_empty()
        );
    }

    #[test]
    fn output_tail_keeps_the_end_and_stays_utf8() {
        let long = "é".repeat(OUTPUT_TAIL_BYTES);
        let tail = tail_of(long.as_bytes(), b"");
        assert!(tail.len() <= OUTPUT_TAIL_BYTES + 2);
        assert!(long.ends_with(&tail));
    }

    async fn injected_argv(
        seal_none_box: bool,
        leaf: Option<sandbox::config::ClassifierLeaf>,
    ) -> Vec<String> {
        // A plain host process shares every namespace with us, so the join set
        // is empty and nothing privileged is asked of the runner.
        let mut hold = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawning a stand-in session leader");
        let commands = InjectedCommands {
            leader_pid: hold.id(),
            cwd: String::new(),
            vars: BTreeMap::new(),
            seal_none_box,
            box_id: "b".to_string(),
            leaf,
            host_ip_enforced: false,
            cohort: crate::net::classifier::cohort_quic443(),
        };
        let built = commands
            .command("/bin/true", &[], BTreeMap::new())
            .await
            .expect("building the injected hook command");
        let _ = hold.kill();
        let _ = hold.wait();
        argv_of(&built)
    }

    fn argv_of(command: &std::process::Command) -> Vec<String> {
        command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    fn leaf_on(argv: &[String]) -> Option<&str> {
        let at = argv.iter().position(|arg| arg == "--classifier-leaf")?;
        argv.get(at + 1).map(String::as_str)
    }

    #[tokio::test]
    async fn a_none_box_hook_injection_carries_the_socket_seal() {
        assert!(
            injected_argv(true, None)
                .await
                .contains(&"--seal-none-box".to_string()),
            "a sealing session must pass --seal-none-box to the hook's shim",
        );
    }

    #[tokio::test]
    async fn a_networked_box_hook_injection_is_not_sealed() {
        assert!(
            !injected_argv(false, None)
                .await
                .contains(&"--seal-none-box".to_string()),
            "only a none box may pass --seal-none-box to the hook's shim",
        );
    }

    #[tokio::test]
    async fn a_hook_injection_joins_the_box_leaf() {
        let leaf =
            sandbox::config::ClassifierLeaf::new("/sys/fs/cgroup/minimald.slice/boxes/deny/b");
        let argv = injected_argv(false, Some(leaf.clone())).await;
        assert_eq!(
            leaf_on(&argv),
            Some(leaf.dir().to_string_lossy().as_ref()),
            "a placed box's hook names its leaf to the shim: {argv:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hook_into_a_host_address_box_takes_the_udp_443_check() {
        use crate::net::classifier::{CohortQuic443, StandinMoves, quic443_blocked_leaf};
        use sandbox::config::ClassifierLeaf;

        let tree = tempfile::tempdir().expect("a stand-in classifier tree");
        let blocked = quic443_blocked_leaf(tree.path());
        std::fs::create_dir_all(&blocked).expect("the stand-in blocked leaf");
        let own = ClassifierLeaf::new(tree.path().join("b"));
        let moves = StandinMoves::default();
        let cohort: &'static std::sync::Mutex<CohortQuic443> =
            Box::leak(Box::new(std::sync::Mutex::new(CohortQuic443::default())));
        {
            let mut guard = cohort.lock().unwrap();
            guard.learn_blocked_leaf(blocked.clone());
            guard
                .admit("b", Some(own.dir().to_path_buf()), false, &moves)
                .expect("the box joins the cohort");
            guard
                .admit("grant", None, true, &moves)
                .expect("a blocking box joins the cohort");
        }

        let mut hold = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("spawning a stand-in session leader");
        let commands = InjectedCommands {
            leader_pid: hold.id(),
            cwd: String::new(),
            vars: BTreeMap::new(),
            seal_none_box: false,
            box_id: "b".to_string(),
            leaf: Some(own.clone()),
            host_ip_enforced: true,
            cohort,
        };
        let mut built = commands
            .command("/bin/true", &[], BTreeMap::new())
            .await
            .expect("building the injected hook command");
        let argv = argv_of(&built);
        assert_eq!(
            leaf_on(&argv),
            Some(blocked.to_string_lossy().as_ref()),
            "a hook injected while the cohort blocks joins the blocked leaf: {argv:?}"
        );

        // The shim here is this test binary, which refuses the shim's
        // arguments and exits. Its pid still reaches the check.
        let mut shim = built
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawning the hook's shim");
        let pid = i32::try_from(shim.id()).expect("a pid");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !cohort.lock().unwrap().records("b", pid) {
            assert!(
                std::time::Instant::now() < deadline,
                "the hook's shim is recorded under the box"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let _ = shim.wait();
        let _ = hold.kill();
        let _ = hold.wait();
    }
}
