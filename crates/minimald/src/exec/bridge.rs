//! The bridge between a running [`Process`] and its SSH channel: stdin
//! pumping with held-input bounds, stdout and stderr relay, and exit
//! reporting.

use super::*;

/// An async task which binds some program execution to an ssh channel.
///
/// The `exec` field carries every parameter the process needs (argv,
/// cwd, env); `ExecTask` itself is just the wiring that connects it to
/// the SSH channel.
#[derive(Debug)]
#[allow(dead_code)]
pub(super) struct ExecTask<S: Exec> {
    pub(super) channel_id: ChannelId,
    pub(super) exec: S,

    pub(super) serv: ServerStateHandle,
    pub(super) conn: ConnectionHandle,
    pub(super) session: BoxHandle,
}

impl<S: Exec> ExecTask<S> {
    /// Drives the exec to completion over the channel and reports the
    /// SSH-encoded exit code it ended with. The status is on the wire and
    /// the channel is closed once this returns — the point at which a box
    /// created for the run can end (NET-131).
    pub async fn run(self, channel: Channel<Msg>) -> u32 {
        let (rs, ws) = channel.split();
        // SSH_EXTENDED_DATA_STDERR (RFC 4254 §5.2) — selects the stderr
        // stream on the same channel as a separate extended-data type.
        // Every write to either goes through `ChannelOut`, which writes
        // nothing more to a writer whose write was given up part way.
        let mut w = ChannelOut::new(ws.make_writer());
        let mut e = ChannelOut::new(ws.make_writer_ext(Some(1)));

        // Drive `rs.wait()` directly rather than `rs.make_reader()` so we
        // see `ChannelMsg::Close` and `None` (sender dropped) — the signals
        // that the SSH client is gone. `make_reader()` reduces the read half
        // to a bare `AsyncRead`, which only surfaces `ChannelMsg::Data` and
        // `ChannelMsg::Eof`; a lost client then looks like a normal stdin
        // EOF, and a silent child (sleep, quiet build) keeps running
        // indefinitely (gominimal/inbox#813).
        // An in-memory pipe: unlike pipe(2) it cannot fail (no fds to run
        // out of), and dropping the pump's half still gives the bridge EOF.
        let held = HeldInput::new(HeldInputLimits::for_daemon());
        let mut stdin_r = HeldInputReader(Arc::clone(&held));
        let (end_tx, end_rx) = watch::channel(None);
        let unread = self.exec.unread_stdin();

        let msgs = Box::pin(stream::unfold(rs, |mut rs| async move {
            rs.wait().await.map(|msg| (msg, rs))
        }));
        let pump = spawn(pump_channel_input(msgs, held, end_tx));

        let stream = self.exec.exec(self.session.clone());
        let mngr = self.serv.sessions_manager().await;
        let (exit_status, late_start) = bridge_noting_reason(
            self.channel_id,
            stream,
            &mut stdin_r,
            &mut w,
            &mut e,
            end_rx.clone(),
            unread,
            destroy_signal::<S>(|| self.session.destroy_signal()),
            || mngr.is_shutting_down(),
        )
        .await;

        pump.abort();
        // Awaited to its end, so no push of the pump's is still in flight
        // when the reader is dropped and the held input is cleared; an
        // aborted task joins as cancelled, which is the expected outcome.
        if let Err(err) = pump.await
            && !err.is_cancelled()
        {
            tracing::warn!(error = %err, "exec: the input pump ended abnormally");
        }
        // The notice names the bound; a command that happened to finish on
        // its own in the same instant still gets it, which is the rarer
        // wrong of the two (the other being no notice for an ended exec).
        let notice = match *end_rx.borrow() {
            Some(ExecEnd::InputHeldOver(bound)) => Some(held_input_notice(bound)),
            Some(ExecEnd::InputHeldUnstarted(bound)) => Some(unstarted_input_notice(bound)),
            Some(ExecEnd::ClientClosed | ExecEnd::ClientLost) | None => None,
        };
        if let Some(notice) = notice {
            write_end_notice(&mut e, &notice).await;
        }
        let _ = w.flush().await;
        let _ = e.flush().await;

        drop(stdin_r);
        let _ = ws.eof().await;
        let _ = ws.exit_status(exit_status).await; // otherwise considered -1
        let _ = ws.close().await; // needed to release the remote
        // An exec that ended while its command was still starting has
        // answered its client already; the command that start yields, if it
        // ever does, is ended here rather than left running unbridged.
        if let Some(mut late) = late_start {
            reap_late_start(&mut late).await;
        }
        exit_status
    }
}

/// Ends the command a start already in flight yields, once it does: the exec
/// it was for ended while it was starting ([`bridge_until_end`]). Takes one
/// item only, the start that was pending, so no further command of a
/// sequence is started. A start that never returns keeps this waiting, with
/// the client already answered and its channel closed.
pub(super) async fn reap_late_start<S, P>(stream: &mut S)
where
    P: Process,
    S: Stream<Item = io::Result<P>> + Unpin,
{
    if let Some(Ok(mut process)) = stream.next().await {
        tracing::info!("exec: a command started after its exec had ended; ending it");
        let _ = process.start_kill();
        let _ = process.wait().await;
    }
}

/// The line an exec the daemon's shutdown ended leaves on stderr, so the
/// client is told why its command stopped rather than handed a bare 137.
pub(super) const SHUTDOWN_NOTICE: &[u8] =
    b"the daemon is shutting down, so the command was stopped\n";

/// A refusal that ends an exec with an exit status of its own, rather than
/// the 1 of a process that failed to spawn. An exec's stream yields it
/// inside the `io::Error` it fails with, and the bridge reads the status
/// back with [`spawn_failure_exit`].
#[derive(Debug)]
pub(crate) struct RefusedWith {
    pub(crate) exit: u32,
    pub(crate) message: String,
}

impl Display for RefusedWith {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RefusedWith {}

/// The exit status an exec ends with when the next process of its sequence
/// fails to spawn: a [`RefusedWith`]'s own, and 1 for any other error.
pub(super) fn spawn_failure_exit(err: &io::Error) -> u32 {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<RefusedWith>())
        .map_or(1, |refused| refused.exit)
}

/// The line an exec leaves on stderr when the next process of its sequence
/// fails to spawn.
pub(super) fn spawn_failed_notice(err: &impl Display) -> String {
    format!("failed to spawn process: {err}\n")
}

/// The line an exec leaves on stderr when the next process of its sequence
/// does not start: `error: ` and the refusal for a [`RefusedWith`], as the
/// task-box path prints one, since no process failed to spawn, and
/// [`spawn_failed_notice`]'s line for any other error.
pub(super) fn no_start_notice(err: &io::Error) -> String {
    match err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<RefusedWith>())
    {
        Some(refused) => format!("error: {refused}\n"),
        None => spawn_failed_notice(err),
    }
}

/// The line an exec the session's destroy ended leaves on stderr, for the
/// same reason: the client is told why its command stopped, not handed a
/// bare 137 with nothing on the wire to explain it.
pub(super) const DESTROYED_NOTICE: &[u8] = b"the session was destroyed; the command was stopped\n";

/// The destroy token the bridge watches for an exec of kind `S`.
///
/// Only an exec whose process the destroy ends gets one
/// ([`Exec::ENDED_BY_BOX_DESTROY`]). A process outside the box outlives the
/// destroy, so the bridge does not stop it and does not name the destroy.
pub(super) fn destroy_signal<S: Exec>(
    token: impl FnOnce() -> CancellationToken,
) -> Option<CancellationToken> {
    S::ENDED_BY_BOX_DESTROY.then(token)
}

/// The notice an exec leaves on stderr when it ends.
///
/// A daemon shutdown comes first. It names a command that ended with a
/// kill-shaped status. The destroy notice names only a command that the
/// bridge stopped because the destroy token fired.
pub(super) fn exit_notice(
    shutting_down: bool,
    exit_status: u32,
    stopped_by_destroy: bool,
) -> Option<&'static [u8]> {
    if shutting_down && exit_status >= KILLED_STATUS_MIN {
        Some(SHUTDOWN_NOTICE)
    } else if stopped_by_destroy {
        Some(DESTROYED_NOTICE)
    } else {
        None
    }
}

/// The lowest exit status that is kill-shaped: `128 + signo` is how a
/// signal-terminated command reports, in the shell convention.
pub(super) const KILLED_STATUS_MIN: u32 = 128;

/// A [`Process`] that the bridge stops when the box's destroy starts.
///
/// `wait` races the inner process against the destroy token. When the
/// token fires first, it calls `start_kill` and sets `stopped`. Then it
/// waits for the inner process to end. A process that already ended wins
/// the race, so a command that exits on its own never sets `stopped`.
pub(super) struct StoppedOnDestroy<P> {
    pub(super) inner: P,
    /// `None` for a process the destroy does not stop: `wait` is then the
    /// inner wait, and `stopped` is never set.
    pub(super) destroyed: Option<CancellationToken>,
    pub(super) stopped: Arc<AtomicBool>,
}

impl<P: Process> Process for StoppedOnDestroy<P> {
    type Stdin = P::Stdin;
    type Stdout = P::Stdout;
    type Stderr = P::Stderr;

    fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
        self.inner.take_stdio()
    }

    // Cancel-safe: the inner `wait` is, and `stopped` is set before the
    // next await point.
    async fn wait(&mut self) -> io::Result<Option<i32>> {
        if let Some(destroyed) = &self.destroyed
            && !self.stopped.load(Ordering::SeqCst)
        {
            tokio::select! {
                biased;
                status = self.inner.wait() => return status,
                () = destroyed.cancelled() => {
                    self.stopped.store(true, Ordering::SeqCst);
                    tracing::info!("exec: session destroy started; stopping the command");
                    if let Err(err) = self.inner.start_kill() {
                        tracing::warn!(error = %err, "exec: failed to stop the command for the destroy");
                    }
                }
            }
        }
        self.inner.wait().await
    }

    fn start_kill(&mut self) -> io::Result<()> {
        self.inner.start_kill()
    }

    fn exit_notice(&mut self) -> Option<String> {
        self.inner.exit_notice()
    }
}

/// Runs [`bridge`] and writes the notice for why the command ended to `e`
/// before it returns the exit status. The status always passes through.
///
/// `destroyed` is the box's destroy token, for an exec whose process the
/// destroy ends. When it fires while a command runs, the bridge stops the
/// command and notes the destroy. A command that exits on its own, with
/// any status, gets no destroy notice.
///
/// `shutting_down` is asked once the bridge returns, and only for a
/// kill-shaped status (128 or more, the shell convention for a signal).
/// The sessions manager sets its shutdown state before it stops any box.
#[expect(
    clippy::too_many_arguments,
    reason = "the channel's three halves, the three ways an exec ends, and the shutdown probe"
)]
pub(super) async fn bridge_noting_reason<C, S, P, R, W, E, F>(
    channel_id: C,
    stream: S,
    r: &mut R,
    w: &mut ChannelOut<W>,
    e: &mut ChannelOut<E>,
    client_lost: watch::Receiver<Option<ExecEnd>>,
    unread: UnreadStdin,
    destroyed: Option<CancellationToken>,
    shutting_down: F,
) -> (
    u32,
    Option<impl Stream<Item = io::Result<StoppedOnDestroy<P>>> + Unpin + use<C, S, P, R, W, E, F>>,
)
where
    C: Display + Clone,
    F: FnOnce() -> bool,
    P: Process,
    S: Stream<Item = io::Result<P>> + Unpin,
    R: ExecInput,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let stopped = Arc::new(AtomicBool::new(false));
    // Every process is wrapped, with or without a token, so the stream the
    // bridge hands back for a late start has one type either way.
    let stream = {
        let stopped = Arc::clone(&stopped);
        stream.map(move |process| {
            process.map(|inner| StoppedOnDestroy {
                inner,
                destroyed: destroyed.clone(),
                stopped: Arc::clone(&stopped),
            })
        })
    };
    // Kept for the notice below: a client lost while the notice waits on it
    // ends the wait, as it ends the bridge's other channel writes.
    let end = client_lost.clone();
    let (exit_status, late_start) =
        bridge_until_end(channel_id, stream, r, w, e, client_lost, unread).await;
    // A shutdown stops a command only by tearing down what runs it: a
    // box exec is SIGKILLed with the container and the injection shim
    // reports `128 + signo`, and a task exec is killed through its
    // handle. A command that ends on its own during a shutdown — a
    // graceful exit, a failure — was not stopped by it, so only a
    // kill-shaped status (see `KILLED_STATUS_MIN`) gets the notice.
    // Nothing the shutdown stops is silenced: every exec kind it stops
    // reports a status of 128 or more. (The host-side git exec is
    // signalled by nothing here — a signal-terminated `TokioProcess`
    // maps to 1 — and it is the one kind the shutdown never stops.)
    let shutting_down = exit_status >= KILLED_STATUS_MIN && shutting_down();
    if let Some(notice) = exit_notice(shutting_down, exit_status, stopped.load(Ordering::SeqCst)) {
        let _ = write_unless_lost(e, notice, &end).await;
    }
    (exit_status, late_start)
}

/// How much of an exec's input the daemon holds for a command that is not
/// reading it, before the exec is ended instead (gominimal/inbox#1089, the
/// second half of #866; Eugeny/russh#730).
///
/// russh grants the client's send window on receipt and gives the server
/// no way to hold it back, so the client is never slowed down from here:
/// what the command has not read is held in the daemon or the connection
/// hangs. At this much the pump stops taking from the channel, which parks
/// the connection for a bounded time: until the command starts (at most
/// [`EXEC_INPUT_UNSTARTED`]), and then
/// for at most [`EXEC_INPUT_STALL`] without it reading a byte, after which
/// the exec ends with a notice on its stderr ([`held_input_notice`]), an
/// active reject rather than a hang.
pub(super) const EXEC_INPUT_HELD_MAX: usize = 256 * 1024 * 1024;

/// How long a running command may leave its held input at a bound without
/// reading any of it before the exec ends. While the pump waits it takes
/// nothing from the channel, so the connection is parked for at most this
/// long per bound hit. A command that reads at least a byte within each
/// such window releases it and is never ended; one that reads nothing for
/// a whole window is. The window counts this exec's own reads only: another
/// exec's release never restarts it. At the daemon bound an exec holding
/// input of its own is the one ended; one that holds nothing waits for the
/// others, up to [`EXEC_INPUT_STARVED`].
pub(super) const EXEC_INPUT_STALL: Duration = Duration::from_secs(10);

/// How long an exec that holds no input of its own waits at the daemon bound
/// for the execs that do. Each of those is ended within its own stall unless
/// it reads, so the wait is normally short; but execs that each read a byte
/// per window keep the budget full forever, and the waiting exec's channel —
/// with the connection behind it — would be parked as long. Past this the
/// waiting exec ends with the daemon-bound notice instead.
pub(super) const EXEC_INPUT_STARVED: Duration = Duration::from_secs(60);

/// How long the pump waits at a bound for a command that has not started.
/// A fast client puts the cap in flight before a cold box has spawned the
/// command, and that wait normally ends with the start; this bounds it for
/// a spawn that never returns. Past it the held input is released, the pump
/// lets go of the channel (so the connection is no longer parked), and the
/// exec is ended with [`ExecEnd::InputHeldUnstarted`] at once: the bridge
/// races each start against the exec's end ([`bridge_until_end`]), and the
/// command a late start yields is ended when it comes ([`reap_late_start`]).
pub(super) const EXEC_INPUT_UNSTARTED: Duration = Duration::from_secs(300);

/// The most unread exec input this daemon holds across all its execs. The
/// per-exec cap alone would let N stalled execs hold N times it in a guest
/// with bounded memory; past this total the exec that would cross it ends,
/// the same way, and the others are untouched.
pub(super) const EXEC_INPUT_HELD_DAEMON_MAX: usize = 512 * 1024 * 1024;

/// Unread exec input held across this daemon's execs, in bytes.
pub(super) static EXEC_INPUT_HELD_DAEMON: AtomicUsize = AtomicUsize::new(0);

/// Woken whenever any exec releases held input: a pump waiting at the
/// daemon bound is waiting on other execs, so their releases must reach it.
pub(super) static EXEC_INPUT_PROGRESS: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// How much of what it holds a command at a bound must read per stall
/// window for the window to restart: a share, not a byte. A real reader
/// clears it by orders of magnitude; a command that reads one byte per
/// window used to keep an exec at its cap alive forever, holding its share
/// of the daemon's budget from every other exec (#2238). An exec that holds
/// less than this must read everything it holds.
pub(super) const EXEC_INPUT_DRAIN_QUANTUM: usize = EXEC_INPUT_HELD_MAX / 64;

/// Every live exec's held input with the handle that ends it, so a pump
/// starved at the daemon bound can end the holder that is not draining
/// rather than itself (#2238). Entries are weak: a gone exec is skipped on
/// the next walk, and each pump removes its own entry when it returns.
pub(super) type ExecRegistry = std::sync::Mutex<Vec<RegisteredExec>>;

/// One registry entry: the exec's held input and the sender the bridge
/// watches for how the exec is to end.
pub(super) struct RegisteredExec {
    pub(super) held: std::sync::Weak<HeldInput>,
    pub(super) end: Arc<watch::Sender<Option<ExecEnd>>>,
}

pub(super) static EXEC_INPUT_REGISTRY: ExecRegistry = std::sync::Mutex::new(Vec::new());

/// Which bound an exec's held input crossed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeldBound {
    /// The exec's own cap ([`EXEC_INPUT_HELD_MAX`]).
    Exec,
    /// The daemon's total ([`EXEC_INPUT_HELD_DAEMON_MAX`]).
    Daemon,
}

/// Why the bridge ends an exec before its command is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecEnd {
    /// The SSH client closed the channel (an SSH channel close) while the
    /// command still ran: the client chose to leave.
    ClientClosed,
    /// The SSH client's connection ended with no channel close: the channel's
    /// sender dropped with the connection, as it does when the client is
    /// killed or the transport fails.
    ClientLost,
    /// Input held for a command that was not reading it crossed a bound.
    InputHeldOver(HeldBound),
    /// Input reached a bound before the command started, and the command
    /// had still not started when [`EXEC_INPUT_UNSTARTED`] ran out.
    InputHeldUnstarted(HeldBound),
}

impl ExecEnd {
    /// The level the bridge logs this end at ([`log_exec_end`], and the end
    /// of an exec whose command is still starting, [`bridge_until_end`]).
    ///
    /// A client that closed its channel left on purpose, and its command
    /// ending with it is the contract (gominimal/inbox#813), so that is info.
    /// A connection that ended with no close, and an input bound that ran
    /// out, are warnings.
    pub(super) fn log_level(self) -> tracing::Level {
        match self {
            Self::ClientClosed => tracing::Level::INFO,
            Self::ClientLost | Self::InputHeldOver(_) | Self::InputHeldUnstarted(_) => {
                tracing::Level::WARN
            }
        }
    }
}

/// One log line at `$level`, which is info or a warning: `tracing`'s macros
/// take their level as a constant, so the two are spelled out here once.
macro_rules! info_or_warn {
    ($level:expr, $($line:tt)*) => {
        if $level == tracing::Level::INFO {
            tracing::info!($($line)*)
        } else {
            tracing::warn!($($line)*)
        }
    };
}

/// Logs why the bridge is ending the exec on `channel_id`, at the level
/// [`ExecEnd::log_level`] gives.
pub(super) fn log_exec_end(channel_id: &impl Display, end: ExecEnd) {
    let level = end.log_level();
    match end {
        ExecEnd::ClientClosed | ExecEnd::ClientLost => info_or_warn!(
            level,
            %channel_id,
            channel_closed = matches!(end, ExecEnd::ClientClosed),
            "exec: ssh client disconnected; killing child",
        ),
        ExecEnd::InputHeldOver(bound) => info_or_warn!(
            level,
            %channel_id, ?bound,
            "exec: the command's unread input crossed a bound; ending the exec",
        ),
        ExecEnd::InputHeldUnstarted(bound) => info_or_warn!(
            level,
            %channel_id, ?bound,
            "exec: the command started after its wait at an input bound ran out; ending the exec",
        ),
    }
}

/// What the bridge does with input that arrives while the current command
/// has closed its stdin: for a single program there is nobody else to read
/// it, so it is read and dropped (it is not held against the command); for
/// a sequence it is kept for the next command, and a command that closes
/// its stdin and runs on while input keeps coming is bounded like any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnreadStdin {
    Discard,
    Keep,
}

/// The bounds on input held for a command that is not reading it: one for
/// the exec, one for the daemon as a whole (shared through `daemon_held`).
#[derive(Clone, Copy)]
pub(super) struct HeldInputLimits {
    pub(super) per_exec: usize,
    pub(super) daemon: usize,
    pub(super) daemon_held: &'static AtomicUsize,
    /// Woken on every release into `daemon_held`, by any exec.
    pub(super) daemon_progress: &'static tokio::sync::Notify,
    /// The stall a running command is allowed at a bound.
    pub(super) stall: Duration,
    /// The wait an exec holding nothing is allowed at the daemon bound.
    pub(super) starved: Duration,
    /// The wait at a bound for a command that has not started.
    pub(super) unstarted: Duration,
    /// What a command at a bound must read per `stall` window for the window
    /// to restart ([`EXEC_INPUT_DRAIN_QUANTUM`]), or everything it holds if
    /// that is less.
    pub(super) quantum: usize,
    /// The daemon's live execs, for the holder-ending walk at the daemon bound.
    pub(super) registry: &'static ExecRegistry,
}

impl HeldInputLimits {
    pub(super) fn for_daemon() -> Self {
        Self {
            per_exec: EXEC_INPUT_HELD_MAX,
            daemon: EXEC_INPUT_HELD_DAEMON_MAX,
            daemon_held: &EXEC_INPUT_HELD_DAEMON,
            daemon_progress: &EXEC_INPUT_PROGRESS,
            stall: EXEC_INPUT_STALL,
            starved: EXEC_INPUT_STARVED,
            unstarted: EXEC_INPUT_UNSTARTED,
            quantum: EXEC_INPUT_DRAIN_QUANTUM,
            registry: &EXEC_INPUT_REGISTRY,
        }
    }

    pub(super) fn registry(&self) -> std::sync::MutexGuard<'_, Vec<RegisteredExec>> {
        self.registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The line an exec gets on its stderr when its command had not started by
/// the end of the wait at a bound ([`ExecEnd::InputHeldUnstarted`]).
pub(super) fn unstarted_input_notice(bound: HeldBound) -> String {
    let mib = |n: usize| n / (1024 * 1024);
    let waited = EXEC_INPUT_UNSTARTED.as_secs();
    match bound {
        HeldBound::Exec => format!(
            "this command had not started {waited} s after its input reached the {} MiB \
             the daemon holds for one exec, so the exec was ended\n",
            mib(EXEC_INPUT_HELD_MAX)
        ),
        HeldBound::Daemon => format!(
            "this command had not started {waited} s after unread exec input across \
             this daemon's execs reached {} MiB, so the exec was ended\n",
            mib(EXEC_INPUT_HELD_DAEMON_MAX)
        ),
    }
}

/// The line an exec whose held input crossed a bound gets on its stderr;
/// the numbers are the caps themselves, so a retuned cap cannot leave the
/// notice behind.
pub(super) fn held_input_notice(bound: HeldBound) -> String {
    let mib = |n: usize| n / (1024 * 1024);
    match bound {
        HeldBound::Exec => format!(
            "{} MiB of this command's input was still unread; the daemon holds no more \
             than that for one exec, so the exec was ended\n",
            mib(EXEC_INPUT_HELD_MAX)
        ),
        HeldBound::Daemon => format!(
            "unread exec input across this daemon's execs reached {} MiB and stayed \
             there, so this exec could take no more of its input and was ended\n",
            mib(EXEC_INPUT_HELD_DAEMON_MAX)
        ),
    }
}

/// Input taken off the SSH channel and not yet read by the command. The
/// pump pushes as packets arrive; the bridge reads through
/// [`HeldInputReader`]; every byte is charged to the exec's and the daemon's
/// held counts from push to read (or to [`HeldInput::clear`]), so the counts
/// are the memory this holds, in `Vec`s rather than russh's power-of-two
/// locked buffers.
pub(super) struct HeldInput {
    pub(super) inner: std::sync::Mutex<HeldInner>,
    pub(super) waker: futures::task::AtomicWaker,
    pub(super) held: AtomicUsize,
    /// Bytes ever released from `held`, monotonic: what a window's drain is
    /// measured against.
    pub(super) released: AtomicUsize,
    pub(super) limits: HeldInputLimits,
    /// Set once nothing will read what arrives: pushes are dropped uncharged.
    pub(super) discarding: std::sync::atomic::AtomicBool,
    /// Set once the command is running: a bound is then a stall, not a wait.
    pub(super) started: std::sync::atomic::AtomicBool,
    /// Woken when bytes are released, the queue is cleared, or the command
    /// starts: what a pump waiting at a bound needs to try again.
    pub(super) progress: tokio::sync::Notify,
}

pub(super) struct HeldInner {
    pub(super) chunks: VecDeque<Vec<u8>>,
    /// Bytes of the front chunk already read.
    pub(super) offset: usize,
    /// No more pushes: the reader reports EOF once the chunks are read.
    pub(super) eof: bool,
}

impl HeldInput {
    pub(super) fn new(limits: HeldInputLimits) -> Arc<Self> {
        Arc::new(Self {
            inner: std::sync::Mutex::new(HeldInner {
                chunks: VecDeque::new(),
                offset: 0,
                eof: false,
            }),
            waker: futures::task::AtomicWaker::new(),
            held: AtomicUsize::new(0),
            released: AtomicUsize::new(0),
            limits,
            discarding: std::sync::atomic::AtomicBool::new(false),
            started: std::sync::atomic::AtomicBool::new(false),
            progress: tokio::sync::Notify::new(),
        })
    }

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, HeldInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Charges and queues `data`, or refuses it (charging nothing) with the
    /// bound it would cross. Once the rest is to be discarded it is dropped
    /// here, uncharged.
    pub(super) fn push(&self, data: &[u8]) -> Result<(), HeldBound> {
        let n = data.len();
        if n == 0 || self.discarding.load(Ordering::Acquire) {
            return Ok(());
        }
        let exec_total = self.held.fetch_add(n, Ordering::AcqRel) + n;
        let daemon_total = self.limits.daemon_held.fetch_add(n, Ordering::AcqRel) + n;
        let over = if exec_total > self.limits.per_exec {
            Some(HeldBound::Exec)
        } else if daemon_total > self.limits.daemon {
            Some(HeldBound::Daemon)
        } else {
            None
        };
        if let Some(bound) = over {
            // Undo the charge only: nothing was read, so this is not a
            // release (a refused push must not count as the window's drain,
            // nor wake a pump as a read would).
            self.held.fetch_sub(n, Ordering::AcqRel);
            self.limits.daemon_held.fetch_sub(n, Ordering::AcqRel);
            return Err(bound);
        }
        self.lock().chunks.push_back(data.to_vec());
        self.waker.wake();
        Ok(())
    }

    pub(super) fn release(&self, n: usize) {
        self.held.fetch_sub(n, Ordering::AcqRel);
        self.released.fetch_add(n, Ordering::AcqRel);
        self.limits.daemon_held.fetch_sub(n, Ordering::AcqRel);
        self.progress.notify_waiters();
        self.limits.daemon_progress.notify_waiters();
    }

    /// Bytes this exec holds unread.
    pub(super) fn held_bytes(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }

    /// Bytes ever released from this exec's held input.
    pub(super) fn released_bytes(&self) -> usize {
        self.released.load(Ordering::Acquire)
    }

    /// What this exec must release over a window that starts now for the
    /// window to count as drained: the quantum, or all it holds if less.
    pub(super) fn drain_due(&self) -> usize {
        self.limits.quantum.min(self.held_bytes())
    }

    /// The command is running: from here a bound is a stall, not a wait for
    /// the start. The permit is stored, so a pump that reaches the bound
    /// first is not missed.
    pub(super) fn command_started(&self) {
        self.started.store(true, Ordering::Release);
        self.progress.notify_one();
    }

    pub(super) fn started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    /// No more input will arrive; what is queued is still read, then EOF.
    pub(super) fn close(&self) {
        self.lock().eof = true;
        self.waker.wake();
    }

    /// Drops everything queued, releasing it from both counts at once, and
    /// closes: the reader sees EOF.
    pub(super) fn clear(&self) {
        // From here nothing is read: a push that races this (the pump is
        // aborted, not awaited to its end) must not be charged either.
        self.discarding.store(true, Ordering::Release);
        let dropped = {
            let mut g = self.lock();
            let queued: usize = g.chunks.iter().map(Vec::len).sum();
            let dropped = queued.saturating_sub(g.offset);
            g.chunks.clear();
            g.offset = 0;
            g.eof = true;
            dropped
        };
        self.release(dropped);
        self.waker.wake();
    }

    /// Nothing will read what arrives from here on: what is queued is
    /// dropped and released, later pushes are dropped uncharged, and the
    /// reader sees EOF. A single program that closed its stdin is not held
    /// to input it will never read, however fast the client sends it.
    pub(super) fn discard_rest(&self) {
        self.discarding.store(true, Ordering::Release);
        self.clear();
    }

    #[cfg(test)]
    pub(super) fn discarding(&self) -> bool {
        self.discarding.load(Ordering::Acquire)
    }
}

impl std::fmt::Debug for HeldInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldInput")
            .field("held", &self.held_bytes())
            .field("released", &self.released_bytes())
            .finish_non_exhaustive()
    }
}

impl Drop for HeldInput {
    /// Whatever this exec still counts leaves the daemon's total with it:
    /// no path may leave the shared budget overstated.
    fn drop(&mut self) {
        let left = self.held.swap(0, Ordering::AcqRel);
        if left > 0 {
            self.limits.daemon_held.fetch_sub(left, Ordering::AcqRel);
            self.limits.daemon_progress.notify_waiters();
        }
    }
}

/// Where the bridge reads a command's input from.
pub(super) trait ExecInput: AsyncRead + Unpin {
    /// The command is running and can read from here on.
    fn command_started(&mut self) {}
    /// Nothing will read what arrives from here on; stop holding it.
    fn discard_rest(&mut self) {}
}

impl ExecInput for HeldInputReader {
    fn command_started(&mut self) {
        self.0.command_started();
    }
    fn discard_rest(&mut self) {
        self.0.discard_rest();
    }
}

#[cfg(test)]
impl ExecInput for tokio::io::DuplexStream {}

/// The bridge's stdin: reads the held input in order, releasing each byte
/// from the counts as it is read; EOF once the pump has closed the input
/// (or cleared it) and the queue is empty. Dropping it clears what is left.
pub(super) struct HeldInputReader(pub(super) Arc<HeldInput>);

impl AsyncRead for HeldInputReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let held = &self.0;
        let mut g = held.lock();
        let offset = g.offset;
        let taken = g.chunks.front().map(|front| {
            let avail = front.get(offset..).unwrap_or_default();
            let n = avail.len().min(buf.remaining());
            buf.put_slice(avail.get(..n).unwrap_or_default());
            (n, offset + n >= front.len())
        });
        let read = if let Some((n, done)) = taken {
            if done {
                g.chunks.pop_front();
                g.offset = 0;
            } else {
                g.offset += n;
            }
            Some(n)
        } else if g.eof {
            Some(0)
        } else {
            // Registered under the lock, so a push that lands after the
            // check cannot slip between it and the registration.
            held.waker.register(cx.waker());
            None
        };
        drop(g);
        match read {
            Some(n) => {
                held.release(n);
                std::task::Poll::Ready(Ok(()))
            }
            None => std::task::Poll::Pending,
        }
    }
}

impl Drop for HeldInputReader {
    fn drop(&mut self) {
        self.0.clear();
    }
}

/// Takes the SSH channel's read half off the channel as it arrives into
/// `held` (the bridge reads it from there) and reports how the exec is to
/// end, if the client goes or the held input crosses a bound.
///
/// The channel is read without ever waiting on the command. russh delivers
/// each packet by awaiting a bounded per-channel queue, and a session loop
/// parked on that queue delivers nothing to *any* channel, including this
/// command's own output, whose draining is what lets the command read its
/// stdin again (gominimal/inbox#1089, Eugeny/russh#730). So `Data` is
/// queued, bounded per exec and for the daemon as a whole
/// ([`HeldInputLimits`]): past either, the queue is cleared (its bytes
/// released at once), the command sees EOF, and `end` carries the bound so
/// the bridge ends the exec under that reason. The pump then goes on reading
/// the channel, dropping its data, so a client lost after the bound is still
/// seen: the bound does not give up a write of output under way, and the
/// loss is what does ([`until_client_lost`]). A loss replaces the bound.
/// A command that never started when its wait at a bound ran out
/// ([`ExecEnd::InputHeldUnstarted`]) has no write under way, and there the
/// pump returns, letting go of the channel.
///
/// `Eof` closes the held input (the command sees EOF once it has read what
/// is queued) but keeps watching the channel: `min task run` from a
/// terminal half-closes stdin straight away, so a disconnect almost always
/// arrives *after* EOF and must still be seen. `Close` (the client closed
/// its channel) sends [`ExecEnd::ClientClosed`]; the end of `msgs` with no
/// `Close` (the channel's sender dropped with the connection) sends
/// [`ExecEnd::ClientLost`]. Either returns.
pub(super) async fn pump_channel_input<M>(
    mut msgs: M,
    held: Arc<HeldInput>,
    end: watch::Sender<Option<ExecEnd>>,
) where
    M: Stream<Item = russh::ChannelMsg> + Unpin,
{
    let end = Arc::new(end);
    let _registered = Registered::new(&held, &end);
    // The wait at a bound, kept across channel chunks: a client that feeds
    // one byte per chunk while the command reads one byte per window would
    // otherwise get every chunk in after one read and a fresh window for
    // the next, and an exec at its cap would never be ended (#2238's
    // trickle, in small chunks). The wait begins at the first chunk refused
    // and ends only when a quantum has drained since it began.
    let mut wait: Option<BoundWait> = None;
    let mut open = true;
    loop {
        match msgs.next().await {
            Some(russh::ChannelMsg::Data { data }) => {
                if !open {
                    continue;
                }
                // At a bound the pump stops taking from the channel, which
                // parks the connection behind russh's buffer, for a bounded
                // time: until the command starts (a fast client puts the cap
                // in flight before a command spawns), up to `unstarted`, and once it runs, for
                // at most `stall` without this exec reading a byte, or, for
                // an exec that holds nothing at the daemon bound, `starved`.
                // The window restarts only on this exec's own reads; another
                // exec's release wakes the pump to retry, at the daemon bound
                // only, and leaves the window where it was.
                loop {
                    let bound = match held.push(&data) {
                        Ok(()) => {
                            // A chunk that fits ends the wait only once a
                            // quantum has drained since it began; a byte
                            // read per chunk keeps the window where it is,
                            // paused: the window counts time at the bound,
                            // not the gap until the client's next chunk.
                            match wait.as_mut() {
                                Some(w) if w.window.drained(&held) => wait = None,
                                Some(w) => w.paused = Some(tokio::time::Instant::now()),
                                None => {}
                            }
                            break;
                        }
                        Err(bound) => bound,
                    };
                    let w = wait.get_or_insert_with(|| BoundWait::begin(&held));
                    if let Some(paused) = w.paused.take() {
                        // Back at the bound: the time away does not count
                        // against the window, and a starved wait's holders
                        // are looked at afresh.
                        w.since += paused.elapsed();
                        w.holders = None;
                    }
                    let since = w.since;
                    // The unstarted grace runs from the first refusal and is
                    // not moved by wake-ups: another exec's release wakes
                    // this wait, and must not keep an unstarted command's
                    // exec alive past its grace.
                    let unstarted_from = w.began;
                    if !held.started() {
                        tokio::select! {
                            _ = held.progress.notified() => {}
                            _ = held.limits.daemon_progress.notified() => {}
                            () = tokio::time::sleep_until(unstarted_from + held.limits.unstarted) => {
                                tracing::warn!(
                                    ?bound,
                                    waited_ms = u64::try_from(held.limits.unstarted.as_millis())
                                        .unwrap_or(u64::MAX),
                                    "exec: the command had not started when the wait at an input bound ran out; ending the exec",
                                );
                                held.clear();
                                end.send_replace(Some(ExecEnd::InputHeldUnstarted(bound)));
                                return;
                            }
                        }
                        let began = w.began;
                        *w = BoundWait::begin(&held);
                        w.began = began;
                        continue;
                    }
                    let daemon_bound = matches!(bound, HeldBound::Daemon);
                    // The daemon's budget is full of other execs' input and
                    // this one holds nothing: it is not the one not reading,
                    // and it waits for them, up to `starved`.
                    let starved = daemon_bound && held.held_bytes() == 0;
                    if starved && !w.starved_warned {
                        w.starved_warned = true;
                        tracing::warn!(
                            daemon = held.limits.daemon,
                            "exec: the daemon's input budget is held by other execs; this one waits for it",
                        );
                    }
                    let allowed = if starved {
                        if w.holders.is_none() {
                            w.holders = Some(HolderAtWindow::snapshot(&held));
                        }
                        held.limits.starved
                    } else {
                        held.limits.stall
                    };
                    tokio::select! {
                        _ = held.progress.notified() => {
                            // The window restarts on a quantum, not a byte:
                            // a read that drains less keeps the window where
                            // it was, and the retry below still happens.
                            if w.window.drained(&held) {
                                *w = BoundWait::begin(&held);
                            }
                            continue;
                        }
                        _ = held.limits.daemon_progress.notified(), if daemon_bound => continue,
                        () = tokio::time::sleep_until(since + allowed) => {}
                    }
                    // Starved by holders that are not draining: the largest
                    // of them is the one ended, not this exec, and the wait
                    // goes on with a fresh window. Only when every holder
                    // is draining (a genuinely busy daemon) does the wait
                    // end this exec, as the ceiling always did.
                    if starved
                        && let Some(victim) =
                            w.holders.take().and_then(HolderAtWindow::not_draining)
                    {
                        tracing::warn!(
                            held = victim.held.held_bytes(),
                            waited_ms = u64::try_from(allowed.as_millis()).unwrap_or(u64::MAX),
                            "exec: the daemon's input budget is held by an exec that read none of it for the whole window; ending that exec, not this one",
                        );
                        victim.held.clear();
                        end_at_the_daemon_bound(&victim.end);
                        *w = BoundWait::begin(&held);
                        continue;
                    }
                    tracing::warn!(
                        ?bound,
                        starved,
                        per_exec = held.limits.per_exec,
                        daemon = held.limits.daemon,
                        waited_ms = u64::try_from(allowed.as_millis()).unwrap_or(u64::MAX),
                        "exec: the command's input stayed at a bound for the whole window; ending the exec",
                    );
                    held.clear();
                    end.send_replace(Some(ExecEnd::InputHeldOver(bound)));
                    // The channel is still watched, as after `Eof`: a write
                    // of output under way when the bound came finishes for a
                    // live client, and only a loss seen here gives it up if
                    // the client goes instead. What arrives is dropped.
                    open = false;
                    break;
                }
            }
            Some(russh::ChannelMsg::Eof) => {
                open = false;
                held.close();
            }
            msg @ (Some(russh::ChannelMsg::Close) | None) => {
                // Released at once, as the bound-over path does: nothing of
                // a gone client's is held against the daemon's budget while
                // its command is still being ended. russh hands the channel
                // a `Close` when the client sent one, before the stream
                // ends; a stream that ends with none is a connection lost.
                held.clear();
                let gone = if msg.is_some() {
                    ExecEnd::ClientClosed
                } else {
                    ExecEnd::ClientLost
                };
                end.send_replace(Some(gone));
                return;
            }
            Some(_) => {}
        }
    }
}

/// Ends another exec at the daemon bound ([`ExecEnd::InputHeldOver`] with
/// [`HeldBound::Daemon`]), unless its end is already set. Returns whether
/// this set it.
///
/// The victim's own pump may have sent the client's close or loss since the
/// starved wait chose it. A watch keeps only its latest value, so replacing
/// that loss would hide it from the victim's parked output write
/// ([`until_client_lost`]), which would then wait on a client that is gone.
/// The check and the set are one step under the watch's lock, so a loss
/// sent at the same time is either kept or sent after, never overwritten.
pub(super) fn end_at_the_daemon_bound(end: &watch::Sender<Option<ExecEnd>>) -> bool {
    end.send_if_modified(|value| {
        if value.is_some() {
            return false;
        }
        *value = Some(ExecEnd::InputHeldOver(HeldBound::Daemon));
        true
    })
}

/// Where an exec's drain stood when its stall window began, and what it
/// owed: the window counts as drained once the exec has released that much
/// since ([`HeldInput::drain_due`]).
pub(super) struct DrainWindow {
    pub(super) released_at_start: usize,
    pub(super) due: usize,
}

impl DrainWindow {
    pub(super) fn begin(held: &HeldInput) -> Self {
        Self {
            released_at_start: held.released_bytes(),
            due: held.drain_due(),
        }
    }

    pub(super) fn drained(&self, held: &HeldInput) -> bool {
        held.released_bytes().saturating_sub(self.released_at_start) >= self.due
    }
}

/// The pump's wait at a bound, kept across channel chunks until a quantum
/// drains ([`DrainWindow`]): when it began, the drain it is owed, the
/// holders a starved wait is waiting on (taken once per window) and whether
/// the starved warning went out.
pub(super) struct BoundWait {
    /// When the wait first hit a bound; the unstarted grace runs from here.
    pub(super) began: tokio::time::Instant,
    pub(super) since: tokio::time::Instant,
    pub(super) window: DrainWindow,
    pub(super) holders: Option<Vec<HolderAtWindow>>,
    pub(super) starved_warned: bool,
    /// Set while the last chunk fit and no quantum has drained: the window
    /// is paused, and the time until the next refusal is not counted.
    pub(super) paused: Option<tokio::time::Instant>,
}

impl BoundWait {
    pub(super) fn begin(held: &HeldInput) -> Self {
        let now = tokio::time::Instant::now();
        Self {
            began: now,
            since: now,
            window: DrainWindow::begin(held),
            holders: None,
            starved_warned: false,
            paused: None,
        }
    }
}

/// A holder of the daemon's budget as a starved wait found it: the exec,
/// its end handle, and the drain it owes over the wait's window.
pub(super) struct HolderAtWindow {
    pub(super) held: Arc<HeldInput>,
    pub(super) end: Arc<watch::Sender<Option<ExecEnd>>>,
    pub(super) window: DrainWindow,
}

impl HolderAtWindow {
    /// Every other live exec holding input right now, whose command is
    /// running. One whose command has not started holds input it cannot read
    /// yet and is under its own `unstarted` grace, which ends it on its own
    /// terms; it is not a holder another exec may end.
    ///
    /// The registry spans every session of this daemon, and the daemon
    /// serves one user (`rpc.rs` refuses any peer whose uid is not the
    /// daemon's own, and the socket is mode 0600): every exec here is that
    /// user's, so ending the one
    /// that is not reading is a fairness rule among their own commands, not
    /// a boundary between tenants.
    pub(super) fn snapshot(waiter: &Arc<HeldInput>) -> Vec<Self> {
        waiter
            .limits
            .registry()
            .iter()
            .filter_map(|entry| {
                let held = entry.held.upgrade()?;
                if Arc::ptr_eq(&held, waiter) || held.held_bytes() == 0 || !held.started() {
                    return None;
                }
                let window = DrainWindow::begin(&held);
                Some(Self {
                    held,
                    end: Arc::clone(&entry.end),
                    window,
                })
            })
            .collect()
    }

    /// The largest holder that did not drain what it owed over the window,
    /// if any did not.
    pub(super) fn not_draining(seen: Vec<Self>) -> Option<Self> {
        seen.into_iter()
            .filter(|holder| holder.held.held_bytes() > 0 && !holder.window.drained(&holder.held))
            .max_by_key(|holder| holder.held.held_bytes())
    }
}

/// An exec's entry in its daemon's [`ExecRegistry`] for as long as its pump
/// runs; removed when the pump returns.
pub(super) struct Registered {
    pub(super) held: std::sync::Weak<HeldInput>,
    pub(super) registry: &'static ExecRegistry,
}

impl Registered {
    pub(super) fn new(held: &Arc<HeldInput>, end: &Arc<watch::Sender<Option<ExecEnd>>>) -> Self {
        held.limits.registry().push(RegisteredExec {
            held: Arc::downgrade(held),
            end: Arc::clone(end),
        });
        Self {
            held: Arc::downgrade(held),
            registry: held.limits.registry,
        }
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        self.registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|entry| !std::sync::Weak::ptr_eq(&entry.held, &self.held));
    }
}

/// Bridges a [`Stream`] of [`Process`]es with the SSH channel halves,
/// running each child to completion before pulling the next.
///
/// The SSH channel reader/writers (`r`, `w`, `e`) are borrowed across
/// the whole sequence; only child stdio is re-grabbed per step. If the
/// SSH client sends stdin EOF mid-sequence, subsequent children get
/// immediate EOF on their stdin without us having to keep reading.
///
/// `client_lost` is a watch receiver set to `true` when the SSH client
/// disconnects (channel close or sender drop). The bridge kills the
/// current child and stops the sequence when it fires, whatever exit
/// code that child reports.
///
/// On any non-zero exit the sequence stops and that code is returned —
/// matching `set -e` shell semantics for chained task invocations. If
/// the stream yields an `Err` item (e.g. setup failed in the producer),
/// the message is written to the SSH stderr stream and the bridge
/// returns exit 1.
///
/// Returns the SSH-encoded exit code of the last process run (or 0 if
/// the stream was empty).
#[cfg(test)]
pub(super) async fn bridge<S, P, R, W, E>(
    channel_id: impl Display + Clone,
    stream: S,
    r: &mut R,
    w: &mut W,
    e: &mut E,
    client_lost: watch::Receiver<Option<ExecEnd>>,
    unread: UnreadStdin,
) -> u32
where
    P: Process,
    S: Stream<Item = io::Result<P>> + Unpin,
    R: ExecInput,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let mut w = ChannelOut::new(w);
    let mut e = ChannelOut::new(e);
    bridge_until_end(channel_id, stream, r, &mut w, &mut e, client_lost, unread)
        .await
        .0
}

/// Resolves once the exec's end is set; never, if its sender is gone with
/// none set. Reads with `borrow`, not `borrow_and_update`, so the end stays
/// unseen for the `changed()` of [`bridge_one`] in the race where a command
/// starts in the same instant.
pub(super) async fn until_ended(end: &mut watch::Receiver<Option<ExecEnd>>) {
    loop {
        if end.borrow().is_some() {
            return;
        }
        if end.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// [`bridge`], and the stream back when the exec's end came while a command
/// was still starting. The wait for each command's start is raced against
/// the end ([`ExecEnd`]), so an exec whose client goes, or whose input's
/// wait at a bound runs out ([`ExecEnd::InputHeldUnstarted`]), ends at once
/// rather than once a spawn that may never return does. It reports exit 1,
/// as a spawn that fails does unless the failure is a [`RefusedWith`]. The
/// start in flight lives in the stream, not in the abandoned `next()`, so
/// the caller can finish it later and end what it yields
/// ([`reap_late_start`]): dropping it instead could orphan a task's
/// sandboxed child.
pub(super) async fn bridge_until_end<S, P, R, W, E>(
    channel_id: impl Display + Clone,
    mut stream: S,
    r: &mut R,
    w: &mut ChannelOut<W>,
    e: &mut ChannelOut<E>,
    mut client_lost: watch::Receiver<Option<ExecEnd>>,
    unread: UnreadStdin,
) -> (u32, Option<S>)
where
    P: Process,
    S: Stream<Item = io::Result<P>> + Unpin,
    R: ExecInput,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let mut stdin_open = true;
    let mut last_exit: u32 = 0;
    loop {
        let next = tokio::select! {
            // A command that starts in the same instant as the end is
            // bridged, and `bridge_one` ends it at once.
            biased;
            next = stream.next() => next,
            () = until_ended(&mut client_lost) => {
                // The level is the end's own: a client that closed its
                // channel while its command was starting left on purpose.
                let end = *client_lost.borrow();
                info_or_warn!(
                    end.map_or(tracing::Level::WARN, ExecEnd::log_level),
                    %channel_id,
                    ?end,
                    "exec: ended while its command was starting; the start is ended when it returns",
                );
                return (1, Some(stream));
            }
        };
        let process = match next {
            Some(Ok(p)) => p,
            None => break,
            Some(Err(err)) => {
                last_exit = spawn_failure_exit(&err);
                tracing::warn!(
                    %channel_id, error = %err, exit = last_exit,
                    "exec: failed to spawn next process in sequence; reporting its exit",
                );
                let notice = no_start_notice(&err);
                let _ = write_unless_lost(e, notice.as_bytes(), &client_lost).await;
                break;
            }
        };
        r.command_started();
        last_exit = bridge_one(
            channel_id.clone(),
            process,
            r,
            w,
            e,
            &mut stdin_open,
            &mut client_lost,
            unread,
        )
        .await;
        // `changed()` fires once per transition, so a later step would
        // never see a disconnect an earlier step already consumed: a child
        // that exits 0 just as the client goes must still end the sequence.
        if last_exit != 0 || client_lost.borrow().is_some() {
            break;
        }
    }
    (last_exit, None)
}

/// Drives one [`Process`] to completion: pumps `r → child stdin` and
/// `child stdout/stderr → w/e` concurrently, and returns the
/// SSH-encoded exit code once **the child exits** — not once its pipes
/// close (gominimal/inbox#566).
///
/// The two are usually the same event: when the child exits the kernel
/// closes its stdio fds and our read side sees EOF. They come apart
/// when the child forks a grandchild that inherits stdout/stderr and
/// outlives it — `sh -c 'sleep 20 & echo STARTED'`. The write ends stay
/// open, so waiting for EOF would hold the caller for as long as the
/// grandchild lives. Note that the direct child here is the `nsenter`
/// shim, which itself blocks in `Child::wait` on the session shell, so
/// "the child exited" already means "the user's command finished";
/// pipelines and foreground jobs are waited on by that shell and are
/// unaffected.
///
/// So the loop ends on the *first* of: both output streams at EOF, the
/// child exiting, the SSH client disconnecting, or an SSH-channel write
/// failing. On child exit we then, in order:
///
/// 1. **Drain what is already buffered** ([`drain_ready`]): everything
///    the child wrote before exiting is sitting in the pipe and still
///    belongs to the caller. Reads stop the moment a pipe would block,
///    so this costs nothing when there is no grandchild.
/// 2. **Return the exit code.**
/// 3. **Hand any still-open read end to a detached drain-and-discard
///    task** ([`spawn_pipe_drain`]). Dropping it instead would leave
///    the grandchild writing into a pipe with no reader — EPIPE, and
///    SIGPIPE, which kills a detached service on its first log line.
///
/// The trade is that a grandchild's output after we return is silently
/// discarded; `nohup cmd >/dev/null 2>&1 &` is the way to detach
/// cleanly (documented in `docs/reference/cli-min.md`). A `nohup`'d job
/// stays in the exec's process group, which a client lost mid-exec ends
/// (see `nsenter::GROUP_GRACE`), so a job that must survive the client
/// going away is started with `setsid`: `setsid nohup cmd >/dev/null 2>&1 &`.
///
/// Polling the I/O sources in a single `select!` lets a slow consumer
/// on one side apply backpressure without starving the others, which is
/// why the branches stay unbiased rather than ranking `process.wait()`
/// last. The cost is that `wait` can win a race against readable
/// output; step 1 is what makes that harmless. Nothing is lost to the
/// branches `select!` cancels either way: `read` and the child-stdin
/// `write` are cancel-safe, and the SSH-channel writes live in branch
/// *handlers*, which run after the `select!` has already resolved.
///
/// A handler's channel write waits for as long as the client takes to read,
/// and while it waits the `select!` polls nothing. So the write itself
/// watches two things the loop would ([`relay_output`]): the client's loss,
/// which gives the write up and ends the command as a loss seen between
/// writes does, and the process, whose exit is recorded and ends the loop
/// once the write is done. A client that has gone without a word (a russh
/// writer at zero window waits on a window grant that a dead session never
/// sends) cannot keep its command running. An input bound is not raced: it
/// ends the exec once the write is done.
///
/// On an SSH-channel write failure or client disconnect we stop and
/// `start_kill` the child: with no one reading its output the pipe
/// buffer would fill, the child would block on write, and `wait` would
/// never resolve.
///
/// `stdin_open` is threaded by `&mut` so once the SSH client closes
/// stdin (EOF or read error), every subsequent child in the sequence
/// sees immediate EOF on its stdin without re-reading from `r`.
#[expect(
    clippy::too_many_arguments,
    reason = "the channel's three halves, the sequence's stdin state, and the two ways an exec ends"
)]
pub(super) async fn bridge_one<P, R, W, E>(
    channel_id: impl Display,
    mut process: P,
    r: &mut R,
    w: &mut ChannelOut<W>,
    e: &mut ChannelOut<E>,
    stdin_open: &mut bool,
    client_lost: &mut watch::Receiver<Option<ExecEnd>>,
    unread: UnreadStdin,
) -> u32
where
    P: Process,
    R: ExecInput,
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let (stdin, mut child_stdout, mut child_stderr) = process
        .take_stdio()
        .expect("freshly spawned Process must yield stdio on first take_stdio");
    // If the SSH client already sent EOF in an earlier step, drop the
    // child's stdin straight away so it sees EOF immediately.
    let mut child_stdin = if *stdin_open { Some(stdin) } else { None };

    let mut stdin_buf = vec![0u8; 8 * 1024];
    let mut stdout_buf = vec![0u8; 8 * 1024];
    let mut stderr_buf = vec![0u8; 8 * 1024];

    let mut stdout_open = true;
    let mut stderr_open = true;
    // Set when a write to the SSH channel fails. The channel is gone,
    // so there is nothing left to relay and the child has to be killed
    // rather than left to block on a pipe nobody drains.
    let mut ssh_write_failed = false;
    // `Some` once the child has been reaped; also the loop's exit
    // signal, since anything still holding the pipes open past this
    // point is a grandchild we do not wait for.
    let mut child_exit: Option<io::Result<Option<i32>>> = None;
    // Cleared once the client-loss sender is dropped without signalling:
    // `changed()` would then resolve `Err` on every poll and spin the loop.
    let mut client_watch_open = true;
    // A stdin read parked behind a full child pipe. The bytes are copied
    // out of `stdin_buf` because the read branch borrows it on the next
    // iteration. Cleared by the write branch as it drains the slice.
    let mut pending: Option<(Vec<u8>, usize)> = None;

    while (stdout_open || stderr_open) && !ssh_write_failed && child_exit.is_none() {
        tokio::select! {
            // Gated on `child_stdin.is_some()`: if the current child's
            // stdin pipe broke mid-step (write failure below) we stop
            // reading from `r` for the rest of this step, but leave
            // `*stdin_open` set so the next child in the sequence picks
            // up where we left off. Gated on a drained `pending` so at
            // most one chunk the child has not accepted is ever queued.
            // `select!` evaluates every gate before it builds any branch
            // future, so a gate may borrow what a future later holds.
            // With `UnreadStdin::Discard` the held input is told to drop
            // the rest once the command's stdin is found closed (the write
            // branch), and the read goes on only to see the EOF that gives:
            // a single program has no other reader, and input it never
            // reads must not be held against it.
            read_res = r.read(&mut stdin_buf), if *stdin_open && pending.is_none()
                && (child_stdin.is_some() || unread == UnreadStdin::Discard) => {
                match read_res {
                    Ok(0) => {
                        *stdin_open = false;
                        // Dropping the write half closes the pipe so
                        // the child sees EOF on its stdin.
                        child_stdin = None;
                    }
                    Err(err) => {
                        tracing::warn!(
                            %channel_id, error = %err,
                            "exec: failed to read stdin from ssh channel; closing child stdin",
                        );
                        *stdin_open = false;
                        child_stdin = None;
                    }
                    Ok(n) => {
                        if child_stdin.is_some() {
                            pending = Some((stdin_buf.get(..n).unwrap_or_default().to_vec(), 0));
                        }
                    }
                }
            }
            // Drives a parked stdin write to the child from inside the
            // select, so a slow child cannot keep the loop from polling
            // the child's stdout and stderr. `write` is cancel-safe: a
            // branch that loses the select loses nothing the child has
            // not already accepted, which the offset below accounts for.
            write_res = async {
                match (child_stdin.as_mut(), pending.as_mut()) {
                    (Some(cs), Some((data, offset))) => cs.write(&data[*offset..]).await,
                    _ => std::future::pending::<io::Result<usize>>().await,
                }
            }, if pending.is_some() && child_stdin.is_some() => {
                match write_res {
                    Ok(0) => {
                        tracing::warn!(
                            %channel_id,
                            "exec: child accepted zero bytes of stdin; closing child stdin",
                        );
                        child_stdin = None;
                        pending = None;
                        if unread == UnreadStdin::Discard {
                            r.discard_rest();
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            %channel_id, error = %err,
                            "exec: failed to write stdin to child; closing child stdin",
                        );
                        child_stdin = None;
                        pending = None;
                        if unread == UnreadStdin::Discard {
                            r.discard_rest();
                        }
                    }
                    Ok(n) => {
                        let (data, offset) = pending.as_mut().expect("gated on a pending write");
                        *offset += n;
                        if *offset >= data.len() {
                            pending = None;
                        }
                    }
                }
            }
            read_res = child_stdout.read(&mut stdout_buf), if stdout_open => {
                match read_res {
                    Ok(0) => stdout_open = false,
                    Err(err) => {
                        tracing::warn!(
                            %channel_id, error = %err,
                            "exec: failed to read child stdout; treating as eof",
                        );
                        stdout_open = false;
                    }
                    Ok(n) => {
                        let chunk = stdout_buf.get(..n).unwrap_or_default();
                        let relayed =
                            relay_output(w, chunk, client_lost, &mut process, &mut child_exit)
                                .await;
                        match relayed {
                            Relayed::Written => {}
                            Relayed::Failed(err) => {
                                tracing::warn!(
                                    %channel_id, error = %err,
                                    "exec: failed to forward child stdout to ssh channel; killing child",
                                );
                                ssh_write_failed = true;
                            }
                            // Cut: an earlier write was given up, so the exec
                            // is already ending, and this ends it the same way.
                            Relayed::Lost | Relayed::Cut => {
                                if let Some(end) = *client_lost.borrow() {
                                    log_exec_end(&channel_id, end);
                                }
                                ssh_write_failed = true;
                            }
                        }
                    }
                }
            }
            read_res = child_stderr.read(&mut stderr_buf), if stderr_open => {
                match read_res {
                    Ok(0) => stderr_open = false,
                    Err(err) => {
                        tracing::warn!(
                            %channel_id, error = %err,
                            "exec: failed to read child stderr; treating as eof",
                        );
                        stderr_open = false;
                    }
                    Ok(n) => {
                        let chunk = stderr_buf.get(..n).unwrap_or_default();
                        let relayed =
                            relay_output(e, chunk, client_lost, &mut process, &mut child_exit)
                                .await;
                        match relayed {
                            Relayed::Written => {}
                            Relayed::Failed(err) => {
                                tracing::warn!(
                                    %channel_id, error = %err,
                                    "exec: failed to forward child stderr to ssh channel; killing child",
                                );
                                ssh_write_failed = true;
                            }
                            // Cut: an earlier write was given up, so the exec
                            // is already ending, and this ends it the same way.
                            Relayed::Lost | Relayed::Cut => {
                                if let Some(end) = *client_lost.borrow() {
                                    log_exec_end(&channel_id, end);
                                }
                                ssh_write_failed = true;
                            }
                        }
                    }
                }
            }
            // Lowest-value branch but deliberately unbiased: `select!`
            // picks at random among ready branches, so this can win a
            // race with pending output. That is what the post-loop
            // `drain_ready` covers. No other branch future touches
            // `process`, so the `&mut process` this future holds is
            // uncontended; the output handlers that wait on it
            // ([`relay_output`]) run once this future is dropped.
            status = process.wait() => child_exit = Some(status),

            // The SSH client disconnected (channel close or sender
            // drop). Kill the child and stop — same path as a failed
            // SSH write (gominimal/inbox#813).
            res = client_lost.changed(), if client_watch_open => {
                if res.is_err() {
                    client_watch_open = false;
                } else if let Some(end) = *client_lost.borrow() {
                    log_exec_end(&channel_id, end);
                    ssh_write_failed = true;
                }
            }
        }
    }
    // Stdin still in `pending` when the child exits or both output pipes
    // close is dropped here, as bytes left unread in the child's pipe are.

    // Nobody is reading the child's output any more, so it would wedge
    // on a full pipe and never be reapable. Kill, then fall through to
    // the `wait` below. A child whose exit a parked channel write already
    // recorded ([`relay_output`]) is not signalled: it is gone, and its
    // status is the one it exited with.
    if ssh_write_failed && child_exit.is_none() {
        // A `--detach` exec, if one is ever added, must not reach this client-loss kill.
        let _ = process.start_kill();
    }

    // The child is gone but a grandchild may still hold the write ends.
    // Everything the child itself wrote is already in the pipe buffer
    // and still belongs to the caller — take it before returning, unless
    // the channel failed or the client was lost while a write waited, in
    // which case there is no one left to take it.
    if child_exit.is_some() && !ssh_write_failed {
        let relayed = drain_ready(
            &channel_id,
            &mut child_stdout,
            &mut stdout_open,
            w,
            client_lost,
            &mut stdout_buf,
            "stdout",
        )
        .await;
        // A dead SSH channel takes stderr with it; skip the second
        // drain rather than log the same failure twice. Neither flag is
        // cleared — a pipe we stopped reading is exactly the one the
        // background drain below has to keep alive.
        if relayed {
            drain_ready(
                &channel_id,
                &mut child_stderr,
                &mut stderr_open,
                e,
                client_lost,
                &mut stderr_buf,
                "stderr",
            )
            .await;
        }
    }

    // Let anything still attached see EOF on its stdin; `*stdin_open`
    // is untouched, so the next child in the sequence still reads `r`.
    drop(child_stdin);

    // Hand off before returning: an orphan writing into a pipe whose
    // read end we dropped takes SIGPIPE and dies. See `spawn_pipe_drain`.
    spawn_pipe_drain(
        channel_id.to_string(),
        stdout_open.then_some(child_stdout),
        stderr_open.then_some(child_stderr),
    );

    let status = match child_exit {
        Some(status) => status,
        // Already killed, or no disconnect signal left to watch.
        None if ssh_write_failed || !client_watch_open => process.wait().await,
        // The loop also ends when the child closes stdout and stderr but
        // keeps running; a disconnect from then on must still kill it.
        None => {
            tokio::select! {
                status = process.wait() => status,
                // Copied out of the `watch::Ref` in the branch: the `Ref`
                // is not `Send` and must not live across the wait.
                end = async {
                    client_lost
                        .wait_for(|end| end.is_some())
                        .await
                        .ok()
                        .and_then(|end| *end)
                } => {
                    if let Some(end) = end {
                        log_exec_end(&channel_id, end);
                        // A `--detach` exec, if one is ever added, must not reach this
                        // client-loss kill.
                        let _ = process.start_kill();
                    }
                    process.wait().await
                }
            }
        }
    };
    // A task whose sandbox failed may have written nothing, so the reason
    // goes on stderr ahead of the status. A client that stops reading holds
    // the write, so the wait for it is bounded and the status still returns;
    // a client lost during that wait ends it at once. A notice given up
    // either way leaves `e` cut ([`ChannelOut`]): nothing more goes to it.
    if let Some(notice) = process.exit_notice() {
        let write = write_unless_lost(e, notice.as_bytes(), client_lost);
        let written = tokio::time::timeout(EXIT_NOTICE_BOUND, write).await;
        match written {
            Ok(Relayed::Written) => {}
            Ok(Relayed::Failed(_)) => {
                tracing::debug!(%channel_id, "exec: the exit notice was not written; the client is gone");
            }
            Ok(Relayed::Lost) => tracing::debug!(
                %channel_id,
                "exec: the exit notice was not written; the client was lost while it waited",
            ),
            Ok(Relayed::Cut) => tracing::debug!(
                %channel_id,
                "exec: the exit notice was not written; an earlier write was given up",
            ),
            Err(_) => tracing::debug!(
                %channel_id,
                bound = ?EXIT_NOTICE_BOUND,
                "exec: the exit notice was not written; the client did not take it in time",
            ),
        }
    }
    match status {
        Ok(code) => code.unwrap_or(1) as u32,
        Err(err) => {
            tracing::warn!(
                %channel_id, error = %err,
                "exec: failed to wait for child; reporting exit status 1",
            );
            1
        }
    }
}

/// How long a notice waits to be written to a client that is not reading,
/// before the exec goes on without it: a process's exit notice
/// ([`bridge_one`]), and the notice that names an input bound
/// ([`write_end_notice`]).
pub(super) const EXIT_NOTICE_BOUND: Duration = Duration::from_secs(5);

/// Writes the notice that names the input bound an exec ended at, to the
/// client's stderr, waiting no longer than [`EXIT_NOTICE_BOUND`].
///
/// The input pump is stopped by the time this runs, so nothing signals a
/// lost client here, and a russh writer at zero window waits for a window
/// grant that a dead session never sends. The bound is what ends that wait:
/// the exit status, the channel's close and the end of a command still
/// starting all follow this write. A notice given up leaves `e` cut
/// ([`ChannelOut`]).
pub(super) async fn write_end_notice<W>(e: &mut ChannelOut<W>, notice: &str)
where
    W: AsyncWrite + Unpin,
{
    match tokio::time::timeout(EXIT_NOTICE_BOUND, e.write(notice.as_bytes())).await {
        Ok(Relayed::Written) => {}
        Ok(Relayed::Cut) => tracing::debug!(
            "exec: the held-input notice was not written; an earlier write was given up",
        ),
        Ok(Relayed::Failed(_) | Relayed::Lost) => {
            tracing::debug!("exec: the held-input notice was not written; the client is gone",)
        }
        Err(_) => tracing::debug!(
            bound = ?EXIT_NOTICE_BOUND,
            "exec: the held-input notice was not written; the client did not take it in time",
        ),
    }
}

/// How long [`drain_ready`] waits for a pipe to produce something after
/// the child has been reaped, before concluding that whatever still
/// holds the write end is a grandchild whose output we do not owe the
/// caller.
///
/// Only paid when a grandchild really is holding the pipe: in the
/// ordinary case EOF is already pending and the read returns at once.
pub(super) const DRAIN_GRACE: Duration = Duration::from_millis(100);

/// Relays whatever `src` already has buffered to `sink`, stopping once
/// `src` goes quiet for [`DRAIN_GRACE`].
///
/// Called once the child has been reaped, when a grandchild may be
/// holding the write end open: the bytes the child wrote before exiting
/// are still owed to the caller, but there is nothing beyond them worth
/// waiting for.
///
/// The stopping condition is a short timeout rather than a single
/// `now_or_never` poll, and that distinction is load-bearing. Tokio
/// learns a pipe is readable from a reactor turn, so a lone poll issued
/// on the turn where `wait()` resolved can report "would block" for a
/// pipe that already holds the child's output — silently truncating the
/// common `min session exec echo hi` case. Waiting for readiness
/// instead of guessing at it costs nothing when EOF is already pending
/// (the overwhelmingly common shape) and at most one [`DRAIN_GRACE`]
/// when a grandchild really is holding the write end open.
///
/// Each write to `sink` is raced against the client's loss
/// ([`write_unless_lost`]): the process is gone, so a write is all that
/// holds the drain, and a client lost while it waits ends the drain rather
/// than holding the bridge. An input bound set by then does not stop the
/// drain: a bound ends a command that is still running, and this one has
/// exited, so what it wrote is still the caller's. A live client gets it as
/// a slow client gets any output, and a client lost after the bound is still
/// seen ([`pump_channel_input`] keeps reading the channel past a bound).
///
/// Sets `*open = false` on EOF or a read error. Returns `false` if a
/// write to the SSH channel failed, or the client was lost while one
/// waited, so the caller can stop relaying.
pub(super) async fn drain_ready<S, W>(
    channel_id: &impl Display,
    src: &mut S,
    open: &mut bool,
    sink: &mut ChannelOut<W>,
    end: &watch::Receiver<Option<ExecEnd>>,
    buf: &mut [u8],
    stream_name: &'static str,
) -> bool
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Bound the drain: a grandchild writing faster than we relay could
    // otherwise keep every read succeeding forever and reintroduce the
    // very hang this function exists to end. 64 rounds of an 8 KiB
    // buffer is many times a pipe's capacity, so a real backlog always
    // fits.
    const MAX_ROUNDS: usize = 64;

    for _ in 0..MAX_ROUNDS {
        if !*open {
            return true;
        }
        // An elapsed timeout means the pipe went quiet: whatever is
        // still holding the write end is not the child we just reaped,
        // so its output is not ours to relay. `read` is cancel-safe, so
        // losing the race here drops no bytes.
        let Ok(read_res) = tokio::time::timeout(DRAIN_GRACE, src.read(buf)).await else {
            return true;
        };
        match read_res {
            Ok(0) => *open = false,
            Err(err) => {
                tracing::warn!(
                    %channel_id, error = %err, stream = stream_name,
                    "exec: failed to read child output while draining; treating as eof",
                );
                *open = false;
            }
            Ok(n) => {
                let chunk = buf.get(..n).unwrap_or_default();
                let relayed = write_unless_lost(sink, chunk, end).await;
                match relayed {
                    Relayed::Written => {}
                    Relayed::Failed(err) => {
                        tracing::warn!(
                            %channel_id, error = %err, stream = stream_name,
                            "exec: failed to forward drained child output to ssh channel",
                        );
                        return false;
                    }
                    Relayed::Lost | Relayed::Cut => {
                        tracing::warn!(
                            %channel_id, stream = stream_name,
                            "exec: the client was lost while drained child output waited on it",
                        );
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// How a write of the bridge's to the client's channel came out.
#[derive(Debug)]
pub(super) enum Relayed {
    /// The channel took every byte.
    Written,
    /// The channel refused the write: it is closed.
    Failed(io::Error),
    /// The client went ([`ExecEnd::ClientClosed`] or [`ExecEnd::ClientLost`]) while the write waited
    /// on it, and the write was given up, part written or none.
    Lost,
    /// Not written: an earlier write to this channel was given up part way,
    /// and nothing is written to it after that ([`ChannelOut`]).
    Cut,
}

/// A writer of the client's channel that is not written to again once a
/// write to it has been given up part way.
///
/// A russh channel writer cannot be left in the middle of a write. When a
/// write finds room in the window but the session's queue full, the writer
/// takes a chunk of the bytes off the window and keeps it, with the send
/// that waits for the queue. The next write to that writer finishes the
/// kept send, whatever bytes it was given, and reports the kept chunk's
/// length as written (russh `ChannelTx::poll_write`). Its own bytes are
/// lost, old ones go out in their place, and a length longer than its
/// bytes makes `write_all` panic.
///
/// So every write the bridge makes to the client goes through here. A write
/// counts as given up from its first poll until it returns. One the
/// client's loss gave up, or one dropped part way (by the bound on the exit
/// notice), leaves the writer cut: every later write returns
/// [`Relayed::Cut`] and does not touch the writer.
pub(super) struct ChannelOut<W> {
    sink: W,
    cut: bool,
}

impl<W> ChannelOut<W>
where
    W: AsyncWrite + Unpin,
{
    pub(super) fn new(sink: W) -> Self {
        Self { sink, cut: false }
    }

    /// Whether a write to this channel was given up part way.
    #[cfg(test)]
    pub(super) fn is_cut(&self) -> bool {
        self.cut
    }

    /// Writes all of `bytes`, for as long as the client takes.
    pub(super) async fn write(&mut self, bytes: &[u8]) -> Relayed {
        self.write_until(bytes, std::future::pending::<()>()).await
    }

    /// Flushes the writer, unless the channel is cut.
    pub(super) async fn flush(&mut self) -> io::Result<()> {
        if self.cut {
            return Ok(());
        }
        self.sink.flush().await
    }

    /// Writes all of `bytes` unless `give_up` resolves while the write
    /// waits. The write is polled first, so bytes the channel can take at
    /// once still go out after `give_up` has resolved; only a write that
    /// would wait is given up, and that cuts the channel.
    async fn write_until(&mut self, bytes: &[u8], give_up: impl Future<Output = ()>) -> Relayed {
        if self.cut {
            return Relayed::Cut;
        }
        // Left set if this write is dropped before it returns.
        self.cut = true;
        let relayed = tokio::select! {
            biased;
            res = self.sink.write_all(bytes) => match res {
                Ok(()) => Relayed::Written,
                Err(err) => Relayed::Failed(err),
            },
            () = give_up => Relayed::Lost,
        };
        self.cut = matches!(relayed, Relayed::Lost);
        relayed
    }
}

/// Writes all of `bytes` to the client's channel unless the client is lost
/// first ([`until_client_lost`]).
///
/// A russh channel writer at zero window waits for a window grant, and a
/// session that has died sends none and wakes nothing, so the write alone
/// would wait forever on a client that is gone. Racing it against the loss,
/// which the input pump signals in `end`, bounds every such wait by it. A
/// client that is only slow is never cut off: until it is lost the write
/// waits for as long as it takes. The write is polled first, so bytes the
/// channel can take now still go out after the loss; only a write that
/// would wait is given up.
pub(super) async fn write_unless_lost<W>(
    out: &mut ChannelOut<W>,
    bytes: &[u8],
    end: &watch::Receiver<Option<ExecEnd>>,
) -> Relayed
where
    W: AsyncWrite + Unpin,
{
    out.write_until(bytes, until_client_lost(end)).await
}

/// The loss of the client of a channel that the daemon writes to and takes
/// no input from: a build, a check, or an answer to a request. Its
/// [`end`](Self::end) is [`ExecEnd::ClientClosed`] once the channel's close
/// comes, or [`ExecEnd::ClientLost`] once its sender is dropped with the
/// connection, and every write to
/// the channel goes through [`write_unless_lost`] with it. A write that waits
/// for a window grant a dead session never sends then ends when the
/// connection does, and a client that is only slow is waited for.
///
/// A task reads the channel's messages, so the session's sends to the
/// channel never wait on a reader. Dropping this ends the task.
pub(super) struct ClientLoss {
    end: watch::Receiver<Option<ExecEnd>>,
    reader: JoinHandle<()>,
}

impl ClientLoss {
    /// Watches the read half `rs` of a client's channel.
    pub(super) fn of(rs: russh::ChannelReadHalf) -> Self {
        Self::watch(Box::pin(stream::unfold(rs, |mut rs| async move {
            rs.wait().await.map(|msg| (msg, rs))
        })))
    }

    /// Watches `msgs`, the messages of a client's channel. Input, an EOF and
    /// anything else but the close are read and dropped.
    pub(super) fn watch<M>(mut msgs: M) -> Self
    where
        M: Stream<Item = russh::ChannelMsg> + Unpin + Send + 'static,
    {
        let (end_tx, end) = watch::channel(None);
        let reader = spawn(async move {
            // A close the client sent, or the end of its messages with the
            // connection: the two ends [`pump_channel_input`] tells apart.
            let mut gone = ExecEnd::ClientLost;
            while let Some(msg) = msgs.next().await {
                if matches!(msg, russh::ChannelMsg::Close) {
                    gone = ExecEnd::ClientClosed;
                    break;
                }
            }
            let _ = end_tx.send(Some(gone));
        });
        Self { end, reader }
    }

    /// The client's loss, for [`write_unless_lost`] and [`until_client_lost`].
    pub(super) fn end(&self) -> &watch::Receiver<Option<ExecEnd>> {
        &self.end
    }
}

impl Drop for ClientLoss {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// [`write_unless_lost`] for the output of a process still being waited
/// on: while the write waits on the client, the process is waited on too.
///
/// Everything [`bridge_one`] does on the process's behalf happens inside
/// `wait`: an exit is seen there, and a destroy, an exec timeout or a stop
/// ends the process from there. A write parked behind a client that does
/// not read would otherwise hold all of that up. An exit seen here is put
/// in `child_exit` and does not stop the write: the output still belongs to
/// the client, and a live client gets every byte before the status. Once
/// `child_exit` is set the process is not waited on again.
///
/// What this does not do: a command that a destroy, timeout or stop ended
/// here has its status recorded, but the status, and the notice that names
/// the destroy, reach the client only once this write is done. A client
/// that is alive and not reading holds them until it reads or is lost.
pub(super) async fn relay_output<W, P>(
    out: &mut ChannelOut<W>,
    bytes: &[u8],
    end: &watch::Receiver<Option<ExecEnd>>,
    process: &mut P,
    child_exit: &mut Option<io::Result<Option<i32>>>,
) -> Relayed
where
    W: AsyncWrite + Unpin,
    P: Process,
{
    // Polled after the write (`write_until`); in it the process comes
    // before the loss, so an exit that comes with the loss is kept as the
    // status rather than lost to a kill of a process already gone.
    let lost = async {
        if child_exit.is_none() {
            tokio::select! {
                biased;
                status = process.wait() => *child_exit = Some(status),
                () = until_client_lost(end) => return,
            }
        }
        until_client_lost(end).await;
    };
    out.write_until(bytes, lost).await
}

/// Resolves once the client is gone, by its close of the channel
/// ([`ExecEnd::ClientClosed`]) or the loss of its connection
/// ([`ExecEnd::ClientLost`]); never, if the end's sender is gone without
/// either.
///
/// The one end a channel write is given up for. An input bound
/// ([`ExecEnd::InputHeldOver`], [`ExecEnd::InputHeldUnstarted`]) ends the
/// exec between writes: the client is still there, so a write under way
/// finishes and the client then gets the notice that names the bound. Waits
/// on a clone of `end`, so an end it passes over is still unseen for the
/// `changed()` in [`bridge_one`]'s loop.
pub(super) async fn until_client_lost(end: &watch::Receiver<Option<ExecEnd>>) {
    let mut end = end.clone();
    let lost = end
        .wait_for(|value| matches!(value, Some(ExecEnd::ClientClosed | ExecEnd::ClientLost)))
        .await
        .is_ok();
    if !lost {
        std::future::pending::<()>().await;
    }
}

/// Reads and discards a grandchild's inherited stdio for as long as it
/// holds the write end open.
///
/// Handed the read ends of an exited child's stdout/stderr once
/// [`bridge_one`] has stopped relaying. Simply dropping them would
/// point the orphan's next write at a pipe with no reader: EPIPE, and
/// SIGPIPE, whose default disposition kills the process — turning a
/// visible hang into a backgrounded service that dies on its first log
/// line. Draining costs two fds and one task for the orphan's life,
/// which is what the blocking bridge held anyway.
///
/// Does nothing (and spawns nothing) when both handles are `None`, the
/// case for every child that closes its pipes on exit.
pub(super) fn spawn_pipe_drain<O, E>(channel_id: String, stdout: Option<O>, stderr: Option<E>)
where
    O: AsyncRead + Unpin + Send + 'static,
    E: AsyncRead + Unpin + Send + 'static,
{
    if stdout.is_none() && stderr.is_none() {
        return;
    }
    tracing::debug!(
        %channel_id,
        "exec: child exited with its stdio still held open; draining in the background",
    );
    // Detached: a grandchild holding the pipes can keep this draining for
    // as long as it likes, and the exec's span must not stay open for it.
    let drain = tracing::info_span!(parent: None, "exec.drain", %channel_id);
    crate::traced::spawn_detached(drain, async move {
        async fn discard<S: AsyncRead + Unpin>(src: Option<S>) {
            let Some(mut src) = src else { return };
            let mut buf = [0u8; 8 * 1024];
            while let Ok(n) = src.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        }
        tokio::join!(discard(stdout), discard(stderr));
        tracing::debug!(%channel_id, "exec: background stdio drain finished");
    });
}

/// Why an exec ended (BOX-149), as its `exec_exited` event spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecExitReason {
    /// The command exited on its own, or a signal from outside ended it.
    Exited,
    /// The exec's own timeout ran out and the daemon stopped it.
    Timeout,
}

impl ExecExitReason {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Exited => "exited",
            Self::Timeout => "timeout",
        }
    }
}

/// The exit status of an exec that its own timeout ended, as `timeout(1)`
/// gives it (BOX-149).
pub(crate) const TIMEOUT_STATUS: i32 = 124;

/// How an exec ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecExit {
    /// The exit code. `None` when a signal ended the command.
    pub(crate) code: Option<i32>,
    pub(crate) reason: ExecExitReason,
}

impl ExecExit {
    /// The exit status a client gets for this end, the same as an attached
    /// exec's bridge reports: [`TIMEOUT_STATUS`] for an exec that its own
    /// timeout ended, else its code, or 1 when a signal ended it.
    pub(crate) fn status(self) -> u32 {
        if self.reason == ExecExitReason::Timeout {
            return TIMEOUT_STATUS as u32;
        }
        self.code.unwrap_or(1) as u32
    }
}

/// What a tty exec's terminal writes, as an attached client follows it.
type TerminalFollow = tokio::sync::broadcast::Receiver<Vec<u8>>;

/// The live half of a tty exec's terminal: what it writes, for attached
/// clients, and what they type. Dropped when the exec ends.
#[derive(Debug)]
pub(crate) struct TerminalLive {
    output: tokio::sync::broadcast::Sender<Vec<u8>>,
    /// What clients typed and the terminal has not taken yet, bounded as an
    /// attached exec's unread input is ([`HeldInputLimits`]). `None` once
    /// the exec has exited.
    input: Option<Arc<HeldInput>>,
}

/// A tty exec's terminal, shared by its pump and its attached clients.
///
/// The lock orders the pump's writes against an attach's replay: the pump
/// writes a chunk to the transcript and sends it to the live clients under
/// it, and an attach reads the transcript and subscribes under it. So an
/// attach sees every byte once, from the replay or live.
#[derive(Debug, Clone)]
pub(crate) struct ExecTerminal(Arc<std::sync::Mutex<Option<TerminalLive>>>);

/// The chunks a slow attached client can fall behind by before it skips
/// some. The transcript keeps every byte, up to its cap.
const TERMINAL_BACKLOG: usize = 1024;

impl ExecTerminal {
    /// A terminal, and the reader its feed writes from. What clients type
    /// is held for the terminal within `limits`: the exec's own cap and the
    /// daemon's total, the same bounds an attached exec's input has.
    pub(super) fn new(limits: HeldInputLimits) -> (Self, HeldInputReader) {
        let (output, _) = tokio::sync::broadcast::channel(TERMINAL_BACKLOG);
        let held = HeldInput::new(limits);
        // The terminal takes input from its start.
        held.command_started();
        let typed = HeldInputReader(Arc::clone(&held));
        (
            Self(Arc::new(std::sync::Mutex::new(Some(TerminalLive {
                output,
                input: Some(held),
            })))),
            typed,
        )
    }
}

/// One exec the daemon started under an id (BOX-149), for a wait, an
/// output read or an attach by that id.
#[derive(Debug)]
pub(crate) struct ExecEntry {
    pub(crate) id: ExecId,
    /// The box the exec runs in. A request from another box does not find it.
    pub(crate) box_id: SessionId,
    pub(crate) mode: ExecMode,
    /// The exec's argv as the client sent it, the same argv its
    /// `exec_started` event records (BOX-152). A box read lists it (BOX-159).
    pub(crate) argv: Vec<String>,
    /// Where the exec's output is captured, beside the box's record.
    pub(crate) transcript: camino::Utf8PathBuf,
    terminal: Option<ExecTerminal>,
    /// Set at the first input the terminal could not hold, so the log says
    /// it once per exec, not once per chunk.
    input_dropped: std::sync::atomic::AtomicBool,
    exit: watch::Sender<Option<ExecExit>>,
}

impl ExecEntry {
    pub(crate) fn new(
        id: ExecId,
        box_id: SessionId,
        mode: ExecMode,
        argv: Vec<String>,
        transcript: camino::Utf8PathBuf,
        terminal: Option<ExecTerminal>,
    ) -> Self {
        Self {
            id,
            box_id,
            mode,
            argv,
            transcript,
            terminal,
            input_dropped: std::sync::atomic::AtomicBool::new(false),
            exit: watch::channel(None).0,
        }
    }

    /// Writes a chunk of an exec's output to its transcript and, for a tty
    /// exec, to its
    /// attached clients. An exec without a terminal has no clients, so its
    /// chunk goes to the transcript only.
    pub(crate) fn record_output(&self, transcript: &mut CappedTranscript, chunk: &[u8]) {
        let Some(terminal) = &self.terminal else {
            if let Err(error) = transcript.write(chunk) {
                tracing::warn!(exec_id = %self.id, %error, "exec: could not write the transcript");
            }
            return;
        };
        let live = terminal.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(error) = transcript.write(chunk) {
            tracing::warn!(exec_id = %self.id, %error, "exec: could not write the transcript");
        }
        if let Some(live) = live.as_ref() {
            // No receiver is no client attached; the transcript has it.
            let _ = live.output.send(chunk.to_vec());
        }
    }

    /// Passes what a client typed to a tty exec's terminal. False once the
    /// exec has ended.
    ///
    /// A program that does not read its terminal leaves the input held here.
    /// Past the exec's cap or the daemon's total the chunk is dropped, and
    /// the log says so: a terminal has no channel to push back on, and
    /// russh gives the client its send window back on receipt.
    pub(crate) fn send_input(&self, bytes: &[u8]) -> bool {
        let Some(terminal) = &self.terminal else {
            return false;
        };
        let held = {
            let live = terminal.0.lock().unwrap_or_else(|e| e.into_inner());
            match live.as_ref().and_then(|live| live.input.as_ref()) {
                Some(held) => Arc::clone(held),
                None => return false,
            }
        };
        if let Err(bound) = held.push(bytes)
            && !self.input_dropped.swap(true, Ordering::AcqRel)
        {
            tracing::warn!(
                exec_id = %self.id,
                bytes = bytes.len(),
                held = held.held_bytes(),
                ?bound,
                "exec: the terminal is not reading its input; dropping what clients type past the bound"
            );
        }
        true
    }

    /// Bytes typed into a tty exec's terminal that it has not taken yet.
    #[cfg(test)]
    pub(crate) fn held_input(&self) -> usize {
        self.terminal
            .as_ref()
            .and_then(|terminal| {
                let live = terminal.0.lock().unwrap_or_else(|e| e.into_inner());
                live.as_ref()
                    .and_then(|live| live.input.as_ref())
                    .map(|held| held.held_bytes())
            })
            .unwrap_or(0)
    }

    /// Ends the terminal's input once the exec has exited, so its feed ends.
    /// What the terminal did not take is dropped, and leaves the counts.
    pub(crate) fn close_input(&self) {
        if let Some(terminal) = &self.terminal {
            // The output stays until `finish`: the pump can still copy the
            // terminal's last output to an attached client.
            let mut live = terminal.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(held) = live.as_mut().and_then(|live| live.input.take()) {
                held.clear();
            }
        }
    }

    /// Whether the exec ended and its box was reaped since. A box's delete
    /// removes its whole directory, the transcripts' directory with it.
    pub(crate) fn is_reaped(&self) -> bool {
        self.exit.borrow().is_some() && self.transcript.parent().is_none_or(|dir| !dir.exists())
    }

    /// Records the exec's end, which every waiter and attached client sees.
    pub(crate) fn finish(&self, exit: ExecExit) {
        if let Some(terminal) = &self.terminal {
            terminal.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
        self.exit.send_replace(Some(exit));
    }

    /// Waits for the exec to end, and returns how it ended.
    pub(crate) async fn wait(&self) -> ExecExit {
        let mut exit = self.exit.subscribe();
        loop {
            if let Some(end) = *exit.borrow_and_update() {
                return end;
            }
            if exit.changed().await.is_err() {
                // The entry holds the sender, so this cannot close while
                // `self` lives; read the last value regardless.
                if let Some(end) = *exit.borrow() {
                    return end;
                }
            }
        }
    }

    /// The transcript so far, and a receiver for what the terminal writes
    /// after it. `None` for an exec without a terminal, or one that ended:
    /// then the transcript is all there is.
    ///
    /// The lock is held only to open the transcript and to subscribe. The
    /// replay reads the opened file later, up to its length at the open.
    fn replay_and_follow(&self) -> io::Result<(TranscriptRead, Option<TerminalFollow>)> {
        let Some(terminal) = &self.terminal else {
            return Ok((TranscriptRead::open(&self.transcript)?, None));
        };
        let live = terminal.0.lock().unwrap_or_else(|e| e.into_inner());
        let replay = TranscriptRead::open(&self.transcript)?;
        Ok((replay, live.as_ref().map(|live| live.output.subscribe())))
    }
}

/// The most bytes an exec's transcript holds on disk: 8 MiB. A command
/// that writes more keeps running. Its transcript then drops the oldest
/// bytes and keeps the newest, so a command that writes without end does
/// not fill the disk of the box state directory.
pub(crate) const TRANSCRIPT_CAP: u64 = 8 * 1024 * 1024;

/// The first line of a transcript that dropped its oldest bytes.
const TRANSCRIPT_DROPPED: &[u8] = b"[older output was dropped. Only the newest output is kept.]\n";

/// The size of one read of a transcript, for an output read or a replay.
const TRANSCRIPT_READ_CHUNK: usize = 64 * 1024;

/// Opens a new transcript file at `path`, for appends, readable only by
/// the daemon's user.
fn create_transcript_file(path: &camino::Utf8Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    std::fs::OpenOptions::new()
        .create_new(true)
        .append(true)
        .mode(0o600)
        .open(path)
}

/// An exec's transcript, as its pump writes it: never more than
/// [`TRANSCRIPT_CAP`] bytes.
///
/// A write that takes the file past the cap replaces the file with
/// [`TRANSCRIPT_DROPPED`] and the newest half of the cap. The new file is
/// written beside the old one and renamed over it, so a read that has the
/// old file open still reads a whole transcript.
#[derive(Debug)]
pub(crate) struct CappedTranscript {
    path: camino::Utf8PathBuf,
    file: std::fs::File,
    len: u64,
    cap: u64,
}

impl CappedTranscript {
    /// Creates the transcript at `path`. An existing file is an error.
    pub(crate) fn create(path: &camino::Utf8Path) -> io::Result<Self> {
        Ok(Self {
            path: path.to_owned(),
            file: create_transcript_file(path)?,
            len: 0,
            cap: TRANSCRIPT_CAP,
        })
    }

    /// Appends `chunk`, and drops the oldest bytes if the file then passes
    /// the cap.
    pub(crate) fn write(&mut self, chunk: &[u8]) -> io::Result<()> {
        use std::io::Write as _;

        let chunk_len = chunk.len() as u64;
        if self.len + chunk_len <= self.cap {
            self.file.write_all(chunk)?;
            self.len += chunk_len;
            return Ok(());
        }
        self.drop_oldest(chunk)
    }

    /// Replaces the file with the mark and the newest bytes of the file and
    /// `chunk` together, half the cap in all.
    fn drop_oldest(&mut self, chunk: &[u8]) -> io::Result<()> {
        use std::io::{Read as _, Seek as _, Write as _};

        let keep = (self.cap / 2).saturating_sub(TRANSCRIPT_DROPPED.len() as u64);
        let from_chunk = (chunk.len() as u64).min(keep);
        let from_file = (keep - from_chunk).min(self.len);
        let mut tail = Vec::with_capacity(TRANSCRIPT_DROPPED.len() + keep as usize);
        tail.extend_from_slice(TRANSCRIPT_DROPPED);
        if from_file > 0 {
            let mut old = std::fs::File::open(&self.path)?;
            old.seek(io::SeekFrom::Start(self.len - from_file))?;
            old.take(from_file).read_to_end(&mut tail)?;
        }
        // `from_chunk` is at most `chunk.len()`, so the cast is exact.
        tail.extend_from_slice(&chunk[chunk.len() - from_chunk as usize..]);

        let next_path = self.path.with_extension("log.next");
        match std::fs::remove_file(&next_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut next = create_transcript_file(&next_path)?;
        next.write_all(&tail)?;
        std::fs::rename(&next_path, &self.path)?;
        tracing::debug!(
            transcript = %self.path,
            dropped_after = self.len + chunk.len() as u64,
            kept = tail.len(),
            "exec: the transcript reached its cap and dropped its oldest bytes"
        );
        self.file = next;
        self.len = tail.len() as u64;
        Ok(())
    }
}

/// An exec's transcript, opened for a read, and its length at the open. A
/// read stops at that length, so it ends even while the exec still writes.
#[derive(Debug)]
pub(crate) struct TranscriptRead {
    file: std::fs::File,
    len: u64,
}

impl TranscriptRead {
    /// Opens the transcript at `path` and notes its length.
    pub(crate) fn open(path: &camino::Utf8Path) -> io::Result<Self> {
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }

    /// Copies the transcript to `out` in chunks of
    /// [`TRANSCRIPT_READ_CHUNK`] bytes.
    pub(crate) async fn copy_to<W: AsyncWrite + Unpin>(self, out: &mut W) -> io::Result<()> {
        let mut file = tokio::fs::File::from_std(self.file).take(self.len);
        let mut buf = vec![0u8; TRANSCRIPT_READ_CHUNK];
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            out.write_all(&buf[..n]).await?;
        }
    }

    /// [`copy_to`](Self::copy_to) for the client's channel `out`: each chunk
    /// is raced against the client's loss in `end` ([`write_unless_lost`]),
    /// so a client that reads slowly gets the whole transcript, and one lost
    /// while a chunk waits on it ends the copy. Returns how the last write
    /// came out; any but [`Relayed::Written`] ends the copy.
    pub(super) async fn relay_to<W: AsyncWrite + Unpin>(
        self,
        out: &mut ChannelOut<W>,
        end: &watch::Receiver<Option<ExecEnd>>,
    ) -> io::Result<Relayed> {
        let mut file = tokio::fs::File::from_std(self.file).take(self.len);
        let mut buf = vec![0u8; TRANSCRIPT_READ_CHUNK];
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                return Ok(Relayed::Written);
            }
            let chunk = buf.get(..n).unwrap_or_default();
            let relayed = write_unless_lost(out, chunk, end).await;
            if !matches!(relayed, Relayed::Written) {
                return Ok(relayed);
            }
        }
    }
}

/// Every exec started under an id, by its id. An entry is small once its
/// exec has ended: its terminal is dropped, and its output is in the
/// transcript file.
static EXECS: std::sync::LazyLock<std::sync::Mutex<BTreeMap<ExecId, Arc<ExecEntry>>>> =
    std::sync::LazyLock::new(Default::default);

pub(crate) fn register_exec(entry: Arc<ExecEntry>) {
    let mut execs = EXECS.lock().unwrap_or_else(|e| e.into_inner());
    execs.retain(|_, entry| !entry.is_reaped());
    execs.insert(entry.id.clone(), entry);
}

/// Each exec of the box `box_id` that this daemon started and that has not
/// ended, in id order, for a read of the box's record (BOX-159). An exec
/// leaves the list when it ends.
pub(crate) fn live_execs(box_id: SessionId) -> Vec<minimald_rpc::LiveExec> {
    EXECS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|entry| entry.box_id == box_id && entry.exit.borrow().is_none())
        .map(|entry| minimald_rpc::LiveExec {
            id: entry.id.as_str().to_owned(),
            argv: entry.argv.clone(),
            mode: entry.mode,
        })
        .collect()
}

/// The exec `id` of the box `box_id`, if this daemon started it.
pub(crate) fn find_exec(box_id: SessionId, id: &ExecId) -> Option<Arc<ExecEntry>> {
    EXECS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(id)
        .filter(|entry| entry.box_id == box_id && !entry.is_reaped())
        .cloned()
}

/// Reads the output the exec `id` captured in the box whose state directory
/// is `box_dir`. `None` when the box has no transcript for that id. The
/// transcript stays until the box is reaped, so this read works after the
/// exec ended and after a daemon restart.
pub(crate) fn read_exec_output(
    box_dir: &camino::Utf8Path,
    id: &ExecId,
) -> io::Result<Option<TranscriptRead>> {
    match TranscriptRead::open(&boxes::store::exec_transcript_path(box_dir, id.as_str())) {
        Ok(read) => Ok(Some(read)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// How an attach to a tty exec ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachEnd {
    /// The exec ended. The client gets its status.
    Exited(ExecExit),
    /// The client went away. The exec keeps running for a later attach.
    ClientGone,
    /// The client typed the detach keys. The exec keeps running for a later
    /// attach, and the client's channel ends with status 0.
    Detached,
}

/// How long a chord prefix the matcher holds (a lone `ESC`) waits for the
/// next keystroke before it goes to the terminal as typed. The box's own
/// terminal waits the same.
const CHORD_FLUSH_IDLE: std::time::Duration = std::time::Duration::from_millis(50);

/// What an exec attach prints on its terminal when the client detaches.
fn detached_notice(id: &ExecId) -> String {
    format!("\r\nDetached from exec {id}. It keeps running.\r\n")
}

/// How long a detach waits for its client to take the detach notice. The
/// box's own terminal bounds its detach the same.
const DETACH_NOTICE_BOUND: Duration = crate::box_actor::HOST_PROBE_TIMEOUT;

/// Writes `bytes` to the client of the exec attach `id`, for at most
/// `bound`. A client that does not read, or a write that fails, skips the
/// bytes: the caller goes on without them.
async fn write_bounded<W>(out: &mut W, bytes: &[u8], id: &ExecId, bound: Duration)
where
    W: AsyncWrite + Unpin,
{
    let write = async {
        out.write_all(bytes).await?;
        out.flush().await
    };
    match tokio::time::timeout(bound, write).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::debug!(exec_id = %id, %error, "exec: a key notice to the attached client failed");
        }
        Err(_) => {
            tracing::debug!(exec_id = %id, "exec: the attached client did not read a key notice");
        }
    }
}

/// Rings the bell on the client of the exec attach `id`, without a wait.
/// The bell goes only when the client has room for it now. An awaited
/// write would park the relay loop behind a client that does not read, as
/// the box's own terminal notes for its bell.
fn ring_bell<W>(out: &mut W, id: &ExecId)
where
    W: AsyncWrite + Unpin,
{
    use futures::FutureExt as _;
    match out.write(b"\x07").now_or_never() {
        Some(Ok(_)) => {
            // The flush gets one poll too. The bell is a hint, and a
            // client that is behind can do without it.
            let _ = out.flush().now_or_never();
        }
        Some(Err(error)) => {
            tracing::debug!(exec_id = %id, %error, "exec: the leader bell to the attached client failed");
        }
        None => {
            tracing::debug!(exec_id = %id, "exec: the attached client had no room for the leader bell");
        }
    }
}

/// Resumes a tty exec's terminal for one client: the transcript so far,
/// then what the terminal writes, while what the client types goes to the
/// terminal. Returns when the exec ends or the client goes away. The exec
/// keeps running when the client goes away.
#[cfg(test)]
pub(crate) async fn relay_terminal<M, W>(
    entry: &ExecEntry,
    msgs: M,
    out: &mut W,
) -> io::Result<AttachEnd>
where
    M: Stream<Item = russh::ChannelMsg> + Unpin,
    W: AsyncWrite + Unpin,
{
    relay_terminal_keyed(entry, msgs, out, None).await
}

/// [`relay_terminal`], with the session keys the client negotiated. With
/// `keys`, what the client types goes through the same leader and detach
/// state machine as a box's own terminal: the leader is swallowed, the
/// detach key ends the attach as [`AttachEnd::Detached`], and the forward
/// key sends one leader byte to the terminal. The exec keeps running after
/// a detach (BCLI-068). Without `keys`, every byte goes to the terminal.
pub(crate) async fn relay_terminal_keyed<M, W>(
    entry: &ExecEntry,
    mut msgs: M,
    out: &mut W,
    keys: Option<boxes::keys::SessionKeys>,
) -> io::Result<AttachEnd>
where
    M: Stream<Item = russh::ChannelMsg> + Unpin,
    W: AsyncWrite + Unpin,
{
    use boxes::keys::{ChordMatcher, FeedOutcome, KeyAction};
    let (replay, live) = entry.replay_and_follow()?;
    replay.copy_to(out).await?;
    out.flush().await?;
    let Some(mut live) = live else {
        return Ok(AttachEnd::Exited(entry.wait().await));
    };
    let mut exit = entry.exit.subscribe();
    let mut typing = true;
    let mut chords = keys.map(ChordMatcher::new);
    let mut flush_at: Option<tokio::time::Instant> = None;
    loop {
        let deadline = flush_at;
        tokio::select! {
            biased;
            chunk = live.recv() => match chunk {
                Ok(chunk) => {
                    out.write_all(&chunk).await?;
                    out.flush().await?;
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::debug!(exec_id = %entry.id, skipped, "exec: an attached client fell behind");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    return Ok(AttachEnd::Exited(entry.wait().await));
                }
            },
            // Reduced to a copy in the branch: the `watch::Ref` it yields is
            // not `Send` and must not live across the writes below.
            ended = async { exit.wait_for(Option::is_some).await.ok().and_then(|end| *end) } => {
                // Copy what the pump sent before the end.
                while let Ok(chunk) = live.try_recv() {
                    out.write_all(&chunk).await?;
                }
                out.flush().await?;
                let end = match ended {
                    Some(end) => end,
                    None => entry.wait().await,
                };
                return Ok(AttachEnd::Exited(end));
            }
            msg = msgs.next(), if typing => match msg {
                Some(russh::ChannelMsg::Data { data }) => {
                    let Some(matcher) = chords.as_mut() else {
                        entry.send_input(&data);
                        continue;
                    };
                    let mut forward = Vec::new();
                    let mut detach = false;
                    for outcome in matcher.feed(&data) {
                        match outcome {
                            FeedOutcome::Forward(bytes) => forward.extend_from_slice(&bytes),
                            FeedOutcome::Action(KeyAction::Swallow) => {}
                            FeedOutcome::Action(KeyAction::EnterCommandMode) => {
                                // The bell goes to the client, never to the
                                // terminal, as on a box's own terminal.
                                if matcher.keys().bell_on_leader {
                                    ring_bell(out, &entry.id);
                                }
                            }
                            FeedOutcome::Action(KeyAction::Detach) => {
                                detach = true;
                                break;
                            }
                            FeedOutcome::Action(KeyAction::ForwardLeader) => {
                                forward.push(matcher.keys().leader.plain_byte());
                            }
                        }
                    }
                    if !forward.is_empty() {
                        entry.send_input(&forward);
                    }
                    if detach {
                        // The detach keys are how a person leaves a stalled
                        // attach, so the notice holds the detach for at
                        // most its short bound.
                        write_bounded(
                            out,
                            detached_notice(&entry.id).as_bytes(),
                            &entry.id,
                            DETACH_NOTICE_BOUND,
                        )
                        .await;
                        return Ok(AttachEnd::Detached);
                    }
                    // A chunk that leaves a chord prefix held (a lone `ESC`)
                    // must not hold it until the next keystroke.
                    flush_at = matcher
                        .has_pending()
                        .then(|| tokio::time::Instant::now() + CHORD_FLUSH_IDLE);
                }
                // The client sends no more input, but it still reads.
                Some(russh::ChannelMsg::Eof) => typing = false,
                Some(russh::ChannelMsg::Close) | None => return Ok(AttachEnd::ClientGone),
                Some(_) => {}
            },
            () = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {
                flush_at = None;
                if let Some(matcher) = chords.as_mut() {
                    let held = matcher.flush();
                    if !held.is_empty() {
                        entry.send_input(&held);
                    }
                }
            }
        }
    }
}

/// Answers an exec request on its channel: `stdout` and `stderr`, then
/// `status`, then the close. A client lost while the answer waits on it
/// ([`write_answer`]) gets the status and the close without the rest.
pub(crate) async fn answer_exec(channel: Channel<Msg>, stdout: &[u8], stderr: &[u8], status: u32) {
    let (rs, ws) = channel.split();
    let loss = ClientLoss::of(rs);
    let mut w = ChannelOut::new(ws.make_writer());
    let mut e = ChannelOut::new(ws.make_writer_ext(Some(1)));
    write_answer(&mut w, &mut e, stdout, stderr, loss.end()).await;
    let _ = w.flush().await;
    let _ = e.flush().await;
    let _ = ws.eof().await;
    let _ = ws.exit_status(status).await;
    let _ = ws.close().await;
}

/// Writes an answer's `stdout` to `w` and its `stderr` to `e`, each raced
/// against the client's loss in `end` ([`write_unless_lost`]).
pub(super) async fn write_answer<W, E>(
    w: &mut ChannelOut<W>,
    e: &mut ChannelOut<E>,
    stdout: &[u8],
    stderr: &[u8],
    end: &watch::Receiver<Option<ExecEnd>>,
) where
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    let _ = write_unless_lost(w, stdout, end).await;
    let _ = write_unless_lost(e, stderr, end).await;
}

/// The exit status of a refusal to run a command in a box that is not
/// running (BOX-149).
pub(crate) const NOT_RUNNING_STATUS: u32 = 2;

/// The state word `min ls` prints for a box in `status`.
pub(crate) fn box_state_word(status: boxes::BoxState) -> &'static str {
    match status {
        boxes::BoxState::Pending => "pending",
        boxes::BoxState::Materializing => "materializing",
        boxes::BoxState::Active => "running",
        boxes::BoxState::Stopped => "stopped",
        boxes::BoxState::Exited => "exited",
    }
}

/// The refusal for a command sent to a box that is not running.
pub(crate) fn not_running_message(box_label: &str, status: boxes::BoxState) -> String {
    format!(
        "box {box_label} is {}. Only a running box can run a command.\n",
        box_state_word(status)
    )
}

/// Answers `min://exec/output` with the transcript `output` on stdout,
/// read in chunks, then status 0. A read or a write that fails part way
/// ends the output there, with status 1, and so does a client lost while a
/// chunk waits on it ([`TranscriptRead::relay_to`]).
async fn answer_exec_output(channel: Channel<Msg>, output: TranscriptRead, id: &ExecId) {
    let (rs, ws) = channel.split();
    let loss = ClientLoss::of(rs);
    let mut w = ChannelOut::new(ws.make_writer());
    let status = match output.relay_to(&mut w, loss.end()).await {
        Ok(Relayed::Written) => 0,
        Err(error) | Ok(Relayed::Failed(error)) => {
            tracing::warn!(exec_id = %id, %error, "exec: could not send the exec's output");
            1
        }
        Ok(Relayed::Lost | Relayed::Cut) => {
            tracing::debug!(exec_id = %id, "exec: the client was lost while the exec's output waited on it");
            1
        }
    };
    let _ = w.flush().await;
    let _ = ws.eof().await;
    let _ = ws.exit_status(status).await;
    let _ = ws.close().await;
}

/// Serves `min://exec/output`: the exec's captured output on stdout.
pub(crate) async fn serve_exec_output(channel: Channel<Msg>, session: BoxHandle, id: ExecId) {
    let read = match ExecBox::of(&session).await {
        Ok(exec_box) => read_exec_output(&exec_box.dir, &id),
        Err(e) => Err(e),
    };
    match read {
        Ok(Some(output)) => answer_exec_output(channel, output, &id).await,
        Ok(None) => answer_exec(channel, b"", no_exec_message(&id).as_bytes(), 1).await,
        Err(error) => {
            tracing::warn!(exec_id = %id, %error, "exec: could not read the exec's output");
            let message = format!("the output of exec {id} could not be read: {error}\n");
            answer_exec(channel, b"", message.as_bytes(), 1).await;
        }
    }
}

/// Serves `min://exec/wait`: waits for the exec to end and exits with its
/// status. A client that goes away ends the wait, not the exec.
///
/// An exec this daemon holds no entry for, one that a daemon before a
/// restart started, answers from its stored `exec_exited` event.
pub(crate) async fn serve_exec_wait(channel: Channel<Msg>, session: BoxHandle, id: ExecId) {
    let exec_box = match ExecBox::of(&session).await {
        Ok(exec_box) => exec_box,
        Err(error) => {
            tracing::warn!(exec_id = %id, %error, "exec: could not read the box for a wait");
            answer_exec(channel, b"", unknown_exit_message(&id).as_bytes(), 1).await;
            return;
        }
    };
    let Some(entry) = find_exec(exec_box.record.id, &id) else {
        match stored_exec_exit(&exec_box.dir, &id) {
            Some(exit) => {
                tracing::info!(exec_id = %id, "exec: a wait read the exec's stored exit");
                let message = if exit.reason == ExecExitReason::Timeout {
                    timeout_message(&id)
                } else {
                    String::new()
                };
                answer_exec(channel, b"", message.as_bytes(), exit.status()).await;
            }
            None => {
                answer_exec(channel, b"", unknown_exit_message(&id).as_bytes(), 1).await;
            }
        }
        return;
    };
    let (rs, ws) = channel.split();
    let loss = ClientLoss::of(rs);
    tokio::select! {
        exit = entry.wait() => {
            if exit.reason == ExecExitReason::Timeout {
                let mut e = ChannelOut::new(ws.make_writer_ext(Some(1)));
                let notice = timeout_message(&id);
                let _ = write_unless_lost(&mut e, notice.as_bytes(), loss.end()).await;
                let _ = e.flush().await;
            }
            let _ = ws.eof().await;
            let _ = ws.exit_status(exit.status()).await;
            let _ = ws.close().await;
        }
        () = until_client_lost(loss.end()) => {
            tracing::debug!(exec_id = %id, "exec: a wait's client went away; the exec runs on");
        }
    }
}

/// The exit status of an attach to a tty exec that the box's end ended: a
/// stop, a removal, or the end of its entrypoint. It is the status a bare
/// box attach gets when the daemon ends it, so `min box attach --exec` reads
/// the box again and says why.
pub(crate) const BOX_ENDED_ATTACH_STATUS: u32 = 254;

/// Whether the box `session` is ending: a removal started, or a stop or the
/// end of the entrypoint took its host. Both happen before the box's
/// processes end, so an exec that this ends sees it.
pub(crate) fn box_is_ending(session: &BoxHandle) -> bool {
    session.is_destroying() || !session.has_host()
}

/// The status an attach to a tty exec ends with when the exec ended with
/// `exit`. The exec's own end gives its status. An exec that ended in a box
/// that is ending gives [`BOX_ENDED_ATTACH_STATUS`]. The exec's records
/// keep its own status either way.
pub(crate) fn attach_end_status(exit: ExecExit, box_ending: bool) -> u32 {
    if box_ending {
        BOX_ENDED_ATTACH_STATUS
    } else {
        exit.status()
    }
}

/// Resumes a tty exec's terminal for one client, as [`relay_terminal`]
/// does, and returns the exit status for the client's channel. `None` when
/// the client went away.
#[cfg(test)]
pub(crate) async fn attach_terminal<M, W>(
    entry: &ExecEntry,
    session: &BoxHandle,
    msgs: M,
    out: &mut W,
) -> io::Result<Option<u32>>
where
    M: Stream<Item = russh::ChannelMsg> + Unpin,
    W: AsyncWrite + Unpin,
{
    attach_terminal_keyed(entry, session, msgs, out, None).await
}

/// [`attach_terminal`], with the session keys the client negotiated
/// ([`relay_terminal_keyed`]). A detach gives status 0, as a detach from a
/// box's own terminal does, and the exec keeps running.
pub(crate) async fn attach_terminal_keyed<M, W>(
    entry: &ExecEntry,
    session: &BoxHandle,
    msgs: M,
    out: &mut W,
    keys: Option<boxes::keys::SessionKeys>,
) -> io::Result<Option<u32>>
where
    M: Stream<Item = russh::ChannelMsg> + Unpin,
    W: AsyncWrite + Unpin,
{
    match relay_terminal_keyed(entry, msgs, out, keys).await? {
        AttachEnd::Exited(exit) => {
            let ending = box_is_ending(session);
            let status = attach_end_status(exit, ending);
            if ending {
                tracing::info!(
                    exec_id = %entry.id,
                    exec_status = exit.status(),
                    status,
                    "exec: the box's end ended the attached exec"
                );
            }
            Ok(Some(status))
        }
        AttachEnd::ClientGone => Ok(None),
        AttachEnd::Detached => {
            tracing::info!(exec_id = %entry.id, "exec: the attached client detached; the exec runs on");
            Ok(Some(0))
        }
    }
}

/// Serves `min://exec/attach`: resumes a tty exec's terminal on the channel.
/// `keys` are the session keys the channel negotiated. Their detach key ends
/// the channel with status 0 and leaves the exec running (BCLI-068).
pub(crate) async fn serve_exec_attach(
    channel: Channel<Msg>,
    session: BoxHandle,
    box_id: SessionId,
    id: ExecId,
    keys: boxes::keys::SessionKeys,
) {
    let Some(entry) = find_exec(box_id, &id) else {
        answer_exec(channel, b"", unknown_exit_message(&id).as_bytes(), 1).await;
        return;
    };
    if entry.mode != ExecMode::Tty {
        let message = format!(
            "exec {id} has no terminal to attach to. Read its output with min://exec/output {id}.\n"
        );
        answer_exec(channel, b"", message.as_bytes(), 1).await;
        return;
    }
    let (rs, ws) = channel.split();
    let msgs = Box::pin(stream::unfold(rs, |mut rs| async move {
        rs.wait().await.map(|msg| (msg, rs))
    }));
    let mut w = ws.make_writer();
    tracing::info!(exec_id = %id, "exec: a client attached to the exec's terminal");
    match attach_terminal_keyed(&entry, &session, msgs, &mut w, Some(keys)).await {
        Ok(Some(status)) => {
            let _ = w.flush().await;
            let _ = ws.eof().await;
            let _ = ws.exit_status(status).await;
            let _ = ws.close().await;
        }
        Ok(None) => {
            tracing::info!(exec_id = %id, "exec: the attached client went away; the exec runs on");
        }
        Err(error) => {
            tracing::debug!(exec_id = %id, %error, "exec: the attached client could not be written");
        }
    }
}

/// How exec `id` ended, as the last `exec_exited` event about it in the
/// events file of the box at `box_dir` records it. `None` when the file has
/// no such event, or cannot be read.
pub(crate) fn stored_exec_exit(box_dir: &camino::Utf8Path, id: &ExecId) -> Option<ExecExit> {
    let path = box_dir.join(boxes::events::EVENTS_FILE);
    let buf = match std::fs::read(&path) {
        Ok(buf) => buf,
        Err(error) => {
            if error.kind() != io::ErrorKind::NotFound {
                tracing::warn!(exec_id = %id, %error, "exec: could not read the box's events");
            }
            return None;
        }
    };
    boxes::events::decode_lines(&buf, 0)
        .events
        .into_iter()
        .rev()
        .find(|event| {
            event.kind == boxes::events::BoxEventType::ExecExited
                && event.data.get("exec_id").and_then(|v| v.as_str()) == Some(id.as_str())
        })
        .map(|event| ExecExit {
            code: event
                .data
                .get("exit_code")
                .and_then(serde_json_lenient::Value::as_i64)
                .and_then(|code| i32::try_from(code).ok()),
            reason: match event.data.get("reason").and_then(|v| v.as_str()) {
                Some("timeout") => ExecExitReason::Timeout,
                _ => ExecExitReason::Exited,
            },
        })
}

/// The refusal for an exec id the box does not have.
fn no_exec_message(id: &ExecId) -> String {
    format!("this box has no exec {id}.\n")
}

/// The refusal for an exec id this daemon holds no exit for, and the box's
/// events record no end for.
fn unknown_exit_message(id: &ExecId) -> String {
    format!(
        "this daemon did not start exec {id} in this box, so it has no exit code or terminal for it.\n"
    )
}

/// The line a wait prints for an exec that its own timeout ended.
fn timeout_message(id: &ExecId) -> String {
    format!("exec {id} ran past its timeout and was stopped.\n")
}

#[cfg(test)]
mod detach_tests {
    use super::*;

    /// A tty exec's entry with a live terminal and an empty transcript, as
    /// the daemon registers one, without a process behind it. The reader is
    /// the terminal's side of the input, which holds what clients type.
    fn live_tty_entry(dir: &tempfile::TempDir) -> (Arc<ExecEntry>, HeldInputReader) {
        let id = crate::exec::process::mint_exec_id();
        let transcript =
            camino::Utf8PathBuf::from_path_buf(dir.path().join(id.as_str())).expect("a UTF-8 path");
        std::fs::write(&transcript, b"").expect("the transcript is written");
        let (terminal, typed) = ExecTerminal::new(HeldInputLimits::for_daemon());
        let entry = Arc::new(ExecEntry::new(
            id,
            SessionId::mint(),
            ExecMode::Tty,
            vec!["sh".to_owned(), "-i".to_owned()],
            transcript,
            Some(terminal),
        ));
        register_exec(Arc::clone(&entry));
        (entry, typed)
    }

    fn msg_stream() -> (
        tokio::sync::mpsc::UnboundedSender<russh::ChannelMsg>,
        std::pin::Pin<Box<dyn futures::Stream<Item = russh::ChannelMsg> + Send>>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let msgs = Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|m| (m, rx))
        }));
        (tx, msgs)
    }

    fn typed(bytes: &[u8]) -> russh::ChannelMsg {
        russh::ChannelMsg::Data {
            data: bytes.to_vec().into(),
        }
    }

    /// BCLI-068: the detach keys end an exec attach as a box attach ends,
    /// with status 0 on the channel and a line that says the exec runs on.
    /// The leader and the detach key never reach the exec's terminal. The
    /// exec keeps running, and a second attach reaches it.
    #[tokio::test]
    async fn serve_exec_attach_detach_key_ends_channel_exec_runs() {
        use tokio::io::AsyncReadExt as _;

        let session = crate::box_actor::WeakBoxHandle::answering(Vec::new())
            .upgrade()
            .expect("the stand-in actor lives");
        session.put_host_for_test(crate::box_runtime::HostHandle::answering_attrs());
        let dir = tempfile::tempdir().unwrap();
        let (entry, _terminal_input) = live_tty_entry(&dir);
        let keys = boxes::keys::SessionKeys::default();

        // First attach: `ab`, then Ctrl-] d.
        let (tx, msgs) = msg_stream();
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let first = crate::traced::spawn({
            let entry = Arc::clone(&entry);
            let session = session.clone();
            async move { attach_terminal_keyed(&entry, &session, msgs, &mut server, Some(keys)).await }
        });
        tx.send(typed(b"ab\x1dd")).unwrap();
        let status = tokio::time::timeout(std::time::Duration::from_secs(10), first)
            .await
            .expect("the detach ends the attach")
            .unwrap()
            .unwrap();
        assert_eq!(status, Some(0), "a detach ends the channel with status 0");
        let mut seen = Vec::new();
        client.read_to_end(&mut seen).await.unwrap();
        let seen = String::from_utf8_lossy(&seen);
        assert!(
            seen.contains(&format!(
                "Detached from exec {}. It keeps running.",
                entry.id
            )),
            "{seen:?}"
        );
        assert_eq!(
            entry.held_input(),
            2,
            "only `ab` reaches the terminal, not the keys"
        );
        assert!(entry.exit.borrow().is_none(), "the exec keeps running");
        assert!(find_exec(entry.box_id, &entry.id).is_some());

        // Second attach: it takes input, and ends with the exec.
        let (tx, msgs) = msg_stream();
        let (_client, mut server) = tokio::io::duplex(1 << 16);
        let second = crate::traced::spawn({
            let entry = Arc::clone(&entry);
            let session = session.clone();
            async move { attach_terminal_keyed(&entry, &session, msgs, &mut server, Some(keys)).await }
        });
        tx.send(typed(b"hi")).unwrap();
        let reached = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while entry.held_input() != 4 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(reached.is_ok(), "the second attach reaches the exec");
        entry.finish(ExecExit {
            code: Some(3),
            reason: ExecExitReason::Exited,
        });
        let status = tokio::time::timeout(std::time::Duration::from_secs(10), second)
            .await
            .expect("the exec's end ends the attach")
            .unwrap()
            .unwrap();
        assert_eq!(status, Some(3), "the second attach ends with the exec");
    }

    /// BCLI-068: the detach keys end an exec attach whose client does not
    /// read. The notice waits at most its bound, and the channel still ends
    /// with status 0 while the exec runs on.
    #[tokio::test(start_paused = true)]
    async fn serve_exec_attach_detach_key_ends_channel_exec_runs_for_a_client_that_does_not_read() {
        let session = crate::box_actor::WeakBoxHandle::answering(Vec::new())
            .upgrade()
            .expect("the stand-in actor lives");
        session.put_host_for_test(crate::box_runtime::HostHandle::answering_attrs());
        let dir = tempfile::tempdir().unwrap();
        let (entry, _terminal_input) = live_tty_entry(&dir);
        let keys = boxes::keys::SessionKeys::default();

        let (tx, msgs) = msg_stream();
        // One byte of room, and the client never reads it.
        let (_client, mut server) = tokio::io::duplex(1);
        let attach = crate::traced::spawn({
            let entry = Arc::clone(&entry);
            let session = session.clone();
            async move { attach_terminal_keyed(&entry, &session, msgs, &mut server, Some(keys)).await }
        });
        tx.send(typed(b"\x1dd")).unwrap();
        let status = tokio::time::timeout(EXIT_NOTICE_BOUND * 4, attach)
            .await
            .expect("the detach ends the attach")
            .unwrap()
            .unwrap();
        assert_eq!(status, Some(0), "a detach ends the channel with status 0");
        assert!(entry.exit.borrow().is_none(), "the exec keeps running");
    }

    /// BCLI-068: the leader bell never parks the relay behind a client that
    /// does not read. What the client types after the leader presses goes
    /// to the exec at once, and the detach then ends the attach within its
    /// short bound.
    #[tokio::test(start_paused = true)]
    async fn serve_exec_attach_detach_key_ends_channel_exec_runs_bell_never_stalls() {
        let session = crate::box_actor::WeakBoxHandle::answering(Vec::new())
            .upgrade()
            .expect("the stand-in actor lives");
        session.put_host_for_test(crate::box_runtime::HostHandle::answering_attrs());
        let dir = tempfile::tempdir().unwrap();
        let (entry, _terminal_input) = live_tty_entry(&dir);
        let keys = boxes::keys::SessionKeys {
            bell_on_leader: true,
            ..boxes::keys::SessionKeys::default()
        };

        let (tx, msgs) = msg_stream();
        // One byte of room, and the client never reads it.
        let (_client, mut server) = tokio::io::duplex(1);
        let started = tokio::time::Instant::now();
        let attach = crate::traced::spawn({
            let entry = Arc::clone(&entry);
            let session = session.clone();
            async move { attach_terminal_keyed(&entry, &session, msgs, &mut server, Some(keys)).await }
        });
        // Three leader presses, each with an unbound key, then `ab`.
        tx.send(typed(b"\x1dx\x1dx\x1dxab")).unwrap();
        while entry.held_input() != 2 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            started.elapsed() < EXIT_NOTICE_BOUND,
            "the bells held the input for {:?}",
            started.elapsed()
        );
        tx.send(typed(b"\x1dd")).unwrap();
        let status = tokio::time::timeout(DETACH_NOTICE_BOUND * 2, attach)
            .await
            .expect("the detach ends the attach within its bound")
            .unwrap()
            .unwrap();
        assert_eq!(status, Some(0), "a detach ends the channel with status 0");
        assert!(entry.exit.borrow().is_none(), "the exec keeps running");
    }
}
