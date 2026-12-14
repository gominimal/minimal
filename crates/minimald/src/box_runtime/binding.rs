//! A binding: one SSH channel attached to a box's terminal, and the
//! shell-exit and publish prompts it shows.

use super::*;

/// Header of the prompt shown when a session's shell process exits. Tests await it in the
/// channel output before answering.
pub(crate) const SHELL_EXIT_PROMPT: &str =
    "Session shell process exited. What would you like to do with this session?";

/// How long a held chord-matcher split candidate (a lone `ESC`, a strict prefix of every kitty
/// form) waits before being flushed to the PTY as data. Long enough that a chord split across
/// SSH chunks still resolves, short enough that a bare `ESC` is imperceptible.
pub(super) const CHORD_FLUSH_IDLE: std::time::Duration = std::time::Duration::from_millis(50);

pub(crate) const SHELL_EXIT_NO_CHANGES: &str = "No files changed since activation.";

/// The shell-exit prompt's Delete item for a box that holds nothing a
/// removal deletes.
pub(crate) const SHELL_EXIT_DELETE_CLEAN: &str =
    "Delete, all in-session files permanently deleted — nothing will be lost";

/// The shell-exit prompt's Delete item for a box whose changed files it
/// lists, beside the item that saves them first.
pub(crate) const SHELL_EXIT_DELETE: &str = "Delete, all in-session files permanently deleted";

/// The shell-exit prompt's Delete item for a box that holds work the prompt
/// lists and cannot save, such as commits that no remote has (#4309). It
/// opens [`SHELL_EXIT_CONFIRM_LOSING`], as `min box rm` refuses such a box
/// unless `--force` is given.
pub(crate) const SHELL_EXIT_DELETE_LOSING: &str = "Delete, losing the work listed above";

/// The shell-exit prompt's Delete item for a box whose files could not be
/// checked (#4309). It opens [`SHELL_EXIT_CONFIRM_UNCHECKED`].
pub(crate) const SHELL_EXIT_DELETE_UNCHECKED: &str = "Delete, although work in it may be lost";

/// The question a [`SHELL_EXIT_DELETE_LOSING`] choice asks before it
/// deletes anything.
pub(crate) const SHELL_EXIT_CONFIRM_LOSING: &str =
    "Delete it anyway? The work listed above cannot be recovered.";

/// The question a [`SHELL_EXIT_DELETE_UNCHECKED`] choice asks before it
/// deletes anything.
pub(crate) const SHELL_EXIT_CONFIRM_UNCHECKED: &str =
    "Delete it anyway? Work in it cannot be recovered.";

/// The confirmation's first item, which Enter takes: the box is kept.
pub(crate) const SHELL_EXIT_CONFIRM_KEEP: &str = "No, keep it";

/// The confirmation's item that deletes the box.
pub(crate) const SHELL_EXIT_CONFIRM_DELETE: &str = "Yes, delete it";

/// The shell-exit prompt's Keep item.
pub(crate) const SHELL_EXIT_KEEP: &str =
    "Exit, leaving the session filesystem in place and recoverable";

/// The Keep item for a registered box, whose host-side row ends with its shell. The client
/// resumes the row before its next attach or exec.
pub(crate) const SHELL_EXIT_KEEP_REGISTERED: &str = "Exit, keeping the session's files. Its \
     network registration ends with the shell and is restored when you attach or exec into \
     the session again.";

/// Header of the dialog that asks the attached human whether the box may publish a port. Tests
/// await it like [`SHELL_EXIT_PROMPT`].
pub(crate) const ASK_PROMPT: &str = "Allow the publish to the host?";

/// How much session output one ask dialog parks while the human thinks. Past it the mailbox
/// fills as it does for any client that stopped keeping up, and [`OUTPUT_STALL_TIMEOUT`]
/// decides the binding's fate. It is a memory bound, so a chatty box cannot hold an unbounded
/// buffer hostage to an answer.
pub(super) const ASK_HELD_OUTPUT: usize = 4 * 1024 * 1024;

/// What the attached human answered to the ask dialog.
///
/// Every answer short of an explicit allow is [`Refused`](Self::Refused), so an ask never
/// publishes unconfirmed. A client that went away mid-prompt gives no answer at all. The `None`
/// around it is the daemon's fail-closed refusal, not the human's, and the audit says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AskAnswer {
    Allowed,
    Refused,
}

/// The ask dialog's input, wrapped so [`Binding::ask_prompt`] can tell an input EOF from a keyed
/// cancel, which `Selection::Cancelled` both reports. A keyed cancel is the human's own deny. An
/// input EOF means the client's channel or connection went away with the dialog standing (under
/// a raw `ssh -tt` tty no keystroke produces it), so the ask was never answered.
pub(super) struct AskDialogInput<R> {
    inner: R,
    eof: bool,
}

impl<R> AskDialogInput<R> {
    pub(super) fn new(inner: R) -> Self {
        Self { inner, eof: false }
    }

    fn input_eof(&self) -> bool {
        self.eof
    }
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for AskDialogInput<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let filled = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            // `AsyncRead` allows a zero-byte read only at EOF.
            Poll::Ready(Ok(())) if buf.filled().len() == filled => {
                this.eof = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

/// How many changed-file rows the shell-exit prompt lists before folding the rest into an "and N
/// more" line, to stay readable on a 24-row terminal.
pub(super) const DELTA_ROWS_SHOWN: usize = 10;

/// Why the binding's mainloop ended. Declared at module scope because the ask dialog at the
/// loop's head can end it too, through [`Binding::render_farewell`].
#[derive(Debug, PartialEq, Eq)]
pub(super) enum MainloopExitReason {
    HostGone,
    Detach,
    /// The box was stopped, restarted or removed while attached. The attach ends from the
    /// daemon's side: no shell-exit prompt, and no line of the binding's own.
    BoxEnded(BoxEnd),
    /// The client closed its channel or its connection dropped, without a detach.
    ClientLost,
    Superceded,
    /// The session process ended. The shell-exit prompt follows only for a box that outlives its
    /// entrypoint.
    ProcessExited,
    Shutdown,
    /// The host shed this binding because its mailbox stopped taking session output within
    /// [`OUTPUT_STALL_TIMEOUT`].
    Shed,
}

impl MainloopExitReason {
    /// The exit status `min session attach` exits with. An end the user chose is 0. An end the
    /// daemon imposed is not, so a script can tell the two apart.
    pub(super) fn exit_status(&self) -> u32 {
        match self {
            // Nobody reads the status of a lost client; 0 as for a detach.
            Self::Detach | Self::ClientLost | Self::ProcessExited => 0,
            Self::HostGone | Self::Superceded | Self::Shutdown | Self::BoxEnded(_) => {
                DAEMON_ENDED_EXIT_STATUS
            }
            Self::Shed => SHED_EXIT_STATUS,
        }
    }

    /// The exit status a binding sends its client, where an entrypoint
    /// that returned `ends_box` when the box ends with it (BOX-038). That
    /// end is the caller's, but it is not a detach: the client is told
    /// with [`minimald_rpc::ATTACH_ENTRYPOINT_ENDED_EXIT_STATUS`], since
    /// the record that says so can come after the attach ends (#4278).
    pub(super) fn attach_exit_status(&self, ends_box: bool) -> u32 {
        match self {
            Self::ProcessExited if ends_box => minimald_rpc::ATTACH_ENTRYPOINT_ENDED_EXIT_STATUS,
            _ => self.exit_status(),
        }
    }
}

/// What a binding told to end itself renders, shared by the mainloop arm and the ask dialog a
/// teardown interrupts, so both say the same farewell.
pub(super) enum Farewell {
    ProcessExit {
        cause: TeardownCause,
        unwind_codes: Vec<u8>,
    },
    Superceded(Vec<u8>),
    DaemonShutdown(Vec<u8>),
    Detach(Vec<u8>),
    BoxEnded(BoxEnd, Vec<u8>),
}

/// Why the daemon ends a box that a client can be attached to. The host records it before the
/// stop or removal signals the box's processes, so the binding knows the end is the daemon's and
/// raises no shell-exit prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoxEnd {
    /// `min box stop`.
    Stop,
    /// `min box rm`.
    Removal,
    /// The stop half of `min box restart`. It records the `restart` ending reason on its
    /// `exited` event, so a client that reads the box between the stop and the start still names
    /// the restart.
    Restart,
}

pub(super) enum BindingMsg {
    Stdin(Vec<u8>),
    /// Ask the attached human whether the box may publish `port` at runtime. See
    /// [`Binding::ask_prompt`].
    AskExpose {
        port: u16,
        reply: oneshot::Sender<AskAnswer>,
    },
    /// The session was renamed, so the save-then-delete archive carries the new name rather than
    /// the one cloned in at [`Binding::spawn`].
    Rename(String),
    /// The session process ended. See [`TeardownCause`] for what the binding surfaces.
    ///
    /// Carries unwind codes like every other teardown. The notices and the shell-exit prompt are
    /// written into the terminal the dead process left behind, so without them both render
    /// through its mouse and keypad modes and the user's shell inherits them.
    TeardownDueToProcessExit {
        cause: TeardownCause,
        unwind_codes: Vec<u8>,
    },
    TeardownDueToSuperceded(Vec<u8>),
    TeardownDueToDetach(Vec<u8>),
    TeardownDueToDaemonShutdown(Vec<u8>),
    /// The box was stopped or removed while attached. The binding writes the unwind codes and
    /// nothing else, and ends with
    /// [`DAEMON_ENDED_EXIT_STATUS`]. The client names the cause itself.
    TeardownDueToBoxEnd(BoxEnd, Vec<u8>),
}

/// The `errno` every exiting shell produces when the last slave fd closes and the master reports
/// `EIO`. It is never surfaced on its own: see [`TeardownCause::notices`].
pub(super) const EIO_ON_EXIT: i32 = libc::EIO;

/// Whether a pty-master failure means the shell is already gone, so the host can block on the
/// reap before telling the binding why it is going away.
///
/// `EIO` is the last slave fd closing, so `wait` returns at once and reports whether the shell
/// exited or was killed. Every other failure (an `EINTR` the read loop treats as fatal, an
/// io-reactor readiness error) can leave a live process behind, and blocking on `wait` would hang
/// the teardown on a shell that may never exit.
pub(super) fn shell_is_already_gone(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(EIO_ON_EXIT)
}

/// Why a host is tearing its attached binding down, assembled after the process is reaped. The
/// pty error says how the host found out, and the exit reason says what became of the shell.
#[derive(Debug)]
pub(super) struct TeardownCause {
    /// The master failure that unwound the host. `None` when the reap won the race. The expected
    /// `EIO`-on-exit is carried here but not shown.
    pub(super) pty_err: Option<std::io::Error>,
    /// How the process ended, once reaped. `None` only if the reap failed.
    pub(super) exit: Option<ExitReason>,
}

impl TeardownCause {
    /// What to tell the user above the shell-exit prompt. Empty for a shell that exited under
    /// its own control, because [`SHELL_EXIT_PROMPT`] already speaks for it. Non-empty when the
    /// master failed for a reason other than the shell exiting, or when the shell was killed:
    /// that also arrives as [`EIO_ON_EXIT`], and the prompt would pass a killed session for a
    /// clean exit.
    pub(super) fn notices(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(e) = self
            .pty_err
            .as_ref()
            .filter(|e| e.raw_os_error() != Some(EIO_ON_EXIT))
        {
            out.push(format!("Error reading stdout: {e}"));
        }
        if let Some(r) = self.exit.as_ref().filter(|r| r.is_abnormal()) {
            out.push(format!("Session ended abnormally: {}", r.reason));
        }
        out
    }
}

/// Which pty-master operation produced the error that tore a host down. It exists only for the
/// log line, because every one unwinds the host the same way.
#[derive(Debug, Clone, Copy)]
pub(super) enum PtyOp {
    /// The io reactor failed to report read readiness.
    Readable,
    Read,
    /// The io reactor failed to report write readiness.
    Writable,
    Write,
}

impl PtyOp {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Readable => "readable",
            Self::Read => "read",
            Self::Writable => "writable",
            Self::Write => "write",
        }
    }
}

/// The level a pty-master failure is logged at.
///
/// A `read(2)` failing with [`EIO_ON_EXIT`] is how a session ends on Linux, whether the shell
/// exited or was killed, so it is debug and the reap says which ([`pty_reap_log_level`]). Every
/// other failure is a warning, because it can leave a live process behind.
pub(super) fn pty_err_log_level(op: PtyOp, e: &std::io::Error) -> tracing::Level {
    if matches!(op, PtyOp::Read) && shell_is_already_gone(e) {
        tracing::Level::DEBUG
    } else {
        tracing::Level::WARN
    }
}

/// The level of the reap that follows a pty or step error the daemon did not ask for.
///
/// Info when a `read(2)` on the master failed with [`EIO_ON_EXIT`] (the one failure
/// [`pty_err_log_level`] logs at debug) and the process exited on its own. A warning for any
/// other error, a write or readiness wait failing with `EIO` included, for an end on a signal or
/// a container failure, and for a failed reap.
pub(super) fn pty_reap_log_level(
    pty_err: Option<(PtyOp, &std::io::Error)>,
    exit: Option<&ExitReason>,
) -> tracing::Level {
    let terminal_closed =
        pty_err.is_some_and(|(op, e)| pty_err_log_level(op, e) == tracing::Level::DEBUG);
    let ended_on_its_own = exit.is_some_and(|exit| !exit.is_abnormal());
    if terminal_closed && ended_on_its_own {
        tracing::Level::INFO
    } else {
        tracing::Level::WARN
    }
}

/// A message from the binding to the shell process or host.
///
/// Every message tags the generation of the [`Binding`] that sent it. The host bumps its
/// generation on every attach, before the superseded binding has shut down, and discards a
/// queued message with a stale generation. Input typed at the old channel predates the attach
/// that installed the current session keys, so the new channel's chord or size would be applied
/// to the old channel's keystrokes.
pub(super) struct StdinMsg {
    pub(super) generation: u64,
    pub(super) kind: StdinMsgKind,
}

impl StdinMsg {
    pub(super) fn new(generation: u64, kind: StdinMsgKind) -> Self {
        Self { generation, kind }
    }
}

pub(super) enum StdinMsgKind {
    Bytes(bytes::Bytes),
    TerminalUpdate(RequestedPty),
    WindowChange {
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
    },
}

/// Queues bytes for the PTY master after the unwritten remainder of what is already queued.
/// Buffered bytes are older in stream order than a fresh chunk, so replacing the buffer would
/// drop keystrokes. One chunk `x`+`ESC` forwards `x` and holds `ESC` as a split chord candidate,
/// and a pty still unwritable at the idle-flush deadline would overwrite the queued `x` with
/// `ESC`.
pub(super) fn queue_stdin(buf: &mut Option<(bytes::Bytes, usize)>, bytes: Vec<u8>) {
    let mut next = match buf.take() {
        Some((pending, written)) => pending[written..].to_vec(),
        None => Vec::with_capacity(bytes.len()),
    };
    next.extend_from_slice(&bytes);
    *buf = Some((bytes::Bytes::from(next), 0));
}

/// A connection between a [`Host`] and an SSH channel.
pub(super) struct Binding {
    channel: Channel<Msg>,
    /// Stamped on every [`StdinMsg`] so the host can discard the queue once the binding is
    /// superseded.
    generation: u64,
    stdin_tx: mpsc::Sender<StdinMsg>,
    receiver: mpsc::Receiver<BindingMsg>,
    /// Destroys the owning session when the user picks "delete" on the shell-exit prompt. `None`
    /// for hosts spawned without a manager (tests), where "delete" degrades to a detach.
    control: Option<BoxControl>,
    /// Shared from the owning [`Host`]. `None` when the baseline snapshot could not be taken.
    delta: Option<Arc<DeltaSource>>,
    /// Names the archive of the save-then-delete lane.
    name: String,
    /// Created on demand at save time.
    archives_dir: std::path::PathBuf,
    /// See [`HostParams::holds_host_row`]. The shell-exit prompt's Keep item says the
    /// registration comes back.
    holds_host_row: bool,
    /// See [`HostParams::ends_with_entrypoint`]. The daemon then ends the box, so a shell exit
    /// raises no shell-exit prompt.
    ends_with_entrypoint: bool,
    /// Cancelled by the host when it sheds this binding (see [`Host::shed_binding`]). It is not
    /// a [`BindingMsg`], because a binding is shed exactly when its mailbox is full. It is raced
    /// against every await that can park on a stalled client, so the binding still closes the
    /// channel.
    shed: CancellationToken,
    /// Where this binding records `detached`. `None` for a host whose workspace is not in the
    /// box store (tests).
    box_dir: Option<boxes::store::BoxDir>,
}

/// How many inbound channel messages a binding holds for the host before it stops reading its
/// channel (see `to_host` in [`Binding::run`]). A flooding client is then bounded by its ssh
/// window.
const DRAIN_STASH: usize = 256;

type SlotWait = std::pin::Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<StdinMsg>, mpsc::error::SendError<()>>> + Send,
    >,
>;

/// What the host keeps of an attached binding: its mailbox, its task, and
/// the token that sheds it.
pub(super) type BindingSlot = (mpsc::Sender<BindingMsg>, JoinHandle<()>, CancellationToken);

/// The line a shed binding leaves on the terminal before its channel closes.
pub(super) const SHED_NOTICE: &[u8] =
    b"\r\nDisconnecting - the terminal stopped keeping up with session output; \
      re-attach with `min session attach`\r\n";

/// The exit status a shed binding reports, ssh's own "connection failed" status. The client
/// restores the terminal itself only on this status (see `client_must_unwind` in the `min` CLI),
/// and after a shed it must, because the output was cut mid-flight with no unwind codes.
pub(super) const SHED_EXIT_STATUS: u32 = 255;

/// The exit status of an attach the daemon ended: the session went away, another connection took
/// it over, or the daemon is shutting down. Non-zero so a script does not read it as a detach,
/// and not 255, because these ends send their own unwind codes or none are owed, so the client's
/// blind unwind (see [`SHED_EXIT_STATUS`]) stays off.
pub(super) const DAEMON_ENDED_EXIT_STATUS: u32 = 254;

/// The line a binding whose host went away leaves on the terminal, since the host has no
/// farewell to render.
pub(super) const HOST_GONE_NOTICE: &[u8] = b"\r\nDisconnecting - the session is gone\r\n";

/// Hands a departing binding its teardown message and waits for it to finish, so its farewell
/// lands first.
///
/// The wait is bounded because this runs inside the host loop. A binding whose client stopped
/// draining can neither take the message nor finish, and past
/// [`HOST_PROBE_TIMEOUT`](crate::box_actor::HOST_PROBE_TIMEOUT) it is shed, which still closes
/// its channel.
pub(super) async fn retire_binding((tx, mut task, shed): BindingSlot, msg: BindingMsg) {
    let orderly = async {
        let _ = tx.send(msg).await;
        let _ = (&mut task).await;
    };
    if tokio::time::timeout(crate::box_actor::HOST_PROBE_TIMEOUT, orderly)
        .await
        .is_err()
    {
        tracing::warn!("departing binding did not finish its teardown in time; shedding it");
        shed.cancel();
    }
}

impl Binding {
    /// Spawns a new binding task for a given channel, returning objects
    /// which the owning [`Host`] should own to communicate with it.
    #[expect(
        clippy::too_many_arguments,
        reason = "one call site, which hands over the host's per-binding facts by name"
    )]
    pub(crate) async fn spawn(
        channel: Channel<Msg>,
        stdin_tx: mpsc::Sender<StdinMsg>,
        generation: u64,
        control: Option<BoxControl>,
        delta: Option<Arc<DeltaSource>>,
        name: String,
        archives_dir: std::path::PathBuf,
        holds_host_row: bool,
        ends_with_entrypoint: bool,
        box_dir: Option<boxes::store::BoxDir>,
    ) -> BindingSlot {
        let (tx, rx) = mpsc::channel(4);
        let shed = CancellationToken::new();

        let binding = Self {
            channel,
            generation,
            stdin_tx,
            receiver: rx,
            control,
            delta,
            name,
            archives_dir,
            holds_host_row,
            ends_with_entrypoint,
            shed: shed.clone(),
            box_dir,
        };

        // The channel id correlates these lines with the connection's `accepted connection` and
        // `closed` lines, and the name says which session a report is about.
        //
        // A root of its own, because a binding lives as long as its channel, past the attach
        // that asked for it.
        let span = tracing::info_span!(
            parent: None,
            "binding",
            channel = %binding.channel.id(),
            session = %binding.name,
        );
        (tx, crate::traced::spawn_detached(span, binding.run()), shed)
    }

    /// Hands what `to_host` still holds to the host's stdin queue in order when the client is
    /// lost, within one second in all. A client that sends and closes at once (a paste piped in,
    /// then EOF) has its last chunk queued while `select!` picks the close as readily as the
    /// slot, and dropping it with the loop lost it about half the time. The bound is for a host
    /// that stopped reading.
    async fn drain_queued_stdin(
        tx: &mpsc::Sender<StdinMsg>,
        generation: u64,
        to_host: &mut VecDeque<StdinMsgKind>,
    ) {
        let drain = async {
            while !to_host.is_empty() {
                let Ok(permit) = tx.reserve().await else {
                    break;
                };
                let Some(kind) = to_host.pop_front() else {
                    break;
                };
                permit.send(StdinMsg::new(generation, kind));
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), drain).await;
    }

    /// What a channel message means to the host's stdin, if anything: keystrokes, a pty request,
    /// a resize. Window adjusts and duplicates of pre-attach requests the connection handler
    /// already answered (russh buffers them into the taken channel) mean nothing here.
    fn stdin_kind(msg: russh::ChannelMsg) -> Option<StdinMsgKind> {
        match msg {
            russh::ChannelMsg::Data { data } => Some(StdinMsgKind::Bytes(data)),
            russh::ChannelMsg::RequestPty {
                want_reply: _,
                term,
                col_width,
                row_height,
                pix_width,
                pix_height,
                terminal_modes,
            } => Some(StdinMsgKind::TerminalUpdate(RequestedPty {
                char_sizes: (col_width, row_height),
                pixel_sizes: (pix_width, pix_height),
                term: term.to_string(),
                modes: terminal_modes.to_vec(),
            })),
            russh::ChannelMsg::WindowChange {
                col_width,
                row_height,
                pix_width,
                pix_height,
            } => Some(StdinMsgKind::WindowChange {
                col_width,
                row_height,
                pix_width,
                pix_height,
            }),
            russh::ChannelMsg::WindowAdjusted { .. } => None,
            _ => {
                tracing::debug!("ignoring channel request on attached binding: {:?}", msg);
                None
            }
        }
    }

    async fn run(mut self) {
        tracing::info!("binding attached to session channel");
        let (mut rs, ws) = self.channel.split();
        let mut w = ws.make_writer();

        // Stashed by the select arm below because a dialog needs the channel halves the select's
        // own futures are borrowing.
        let mut pending_asks: VecDeque<(u16, oneshot::Sender<AskAnswer>)> = VecDeque::new();
        // Input on its way to the host. The binding never awaits the host's stdin queue outside
        // a select that also drains its own mailbox. The host takes input only while the pty
        // accepts it, the pty only while the shell reads, a shell blocked on output reads
        // nothing, and the host reads output only while this mailbox has room. A binding parked
        // on `stdin_tx.send` with a full mailbox closes that loop, and only the shed would open
        // it.
        let mut to_host: VecDeque<StdinMsgKind> = VecDeque::new();
        // Kept across turns: a future made fresh each turn would lose its place in the queue
        // whenever another arm fires first, and under a flood of output the mailbox arm fires
        // every turn.
        let mut slot: Option<SlotWait> = None;
        // Set once the host has dropped its stdin receiver. Input stops, but the mailbox is still
        // drained to its end, because the host queues its teardown before the receiver goes.
        let mut input_closed = false;
        let exit_reason = loop {
            if slot.is_none() && !to_host.is_empty() && !input_closed {
                slot = Some(Box::pin(self.stdin_tx.clone().reserve_owned()));
            }
            if let Some((port, reply)) = pending_asks.pop_front() {
                tracing::info!(
                    port,
                    "asking the attached client to allow a runtime port publish"
                );
                // A rename mid-dialog does not change a lead-in already on the screen.
                let dialog_name = self.name.clone();
                // Session output that arrives while the human thinks, flushed once the terminal
                // is the relay's again.
                let mut held: Vec<u8> = Vec::new();
                // A teardown cannot wait for a human. The one that arrives mid-dialog is taken
                // aside and rendered through [`Self::render_farewell`] after the dialog ends.
                let mut farewell: Option<Farewell> = None;
                // A dialog that ends without the human's choice (the shed, a teardown, the host
                // going away, a terminal that could not carry it) is the daemon's refusal: the
                // reply sender drops unsent and `resume_ask` records the daemon as the decider.
                let mut answer: Option<AskAnswer> = None;
                // Whether the dialog's last write was cut short. Every way out of the select
                // below except completion drops the dialog future mid-write. russh's `ChannelTx`
                // keeps an interrupted write's state and answers the next `write_all` with the
                // interrupted write's byte count, which can run past a shorter buffer's end and
                // panic tokio's `write_all` (`split_at`: mid > len). The shed notice and every
                // farewell are shorter buffers, so the binding would die mid-epilogue and leave
                // the client hanging. The state is per-writer, so the writer is replaced.
                let mut interrupted_write = true;
                {
                    // Pinned outside the loop: a dialog re-created per parked chunk would
                    // re-render from scratch under the human's hands.
                    let dialog = Self::ask_prompt(&dialog_name, port, rs.make_reader(), &mut w);
                    tokio::pin!(dialog);
                    loop {
                        tokio::select! {
                            // Raced against the shed: the host has already discarded this
                            // binding, so the ask fails closed and the next iteration's shed arm
                            // closes the channel.
                            answered = &mut dialog => {
                                answer = answered;
                                // All its writes drained, so the writer beneath it is clean.
                                interrupted_write = false;
                                break;
                            }
                            () = self.shed.cancelled() => break,
                            // The host stops reading the pty while this mailbox is full, so a
                            // dialog that let it fill would wedge the box and shed the human
                            // after [`OUTPUT_STALL_TIMEOUT`]. The output parks in `held`
                            // instead, bounded by [`ASK_HELD_OUTPUT`].
                            msg = self.receiver.recv(), if held.len() < ASK_HELD_OUTPUT => {
                                match msg {
                                    Some(BindingMsg::Stdin(b)) => held.extend_from_slice(&b),
                                    Some(BindingMsg::Rename(name)) => self.name = name,
                                    Some(BindingMsg::AskExpose { port, reply }) => {
                                        pending_asks.push_back((port, reply));
                                    }
                                    Some(BindingMsg::TeardownDueToProcessExit { cause, unwind_codes }) => {
                                        farewell = Some(Farewell::ProcessExit { cause, unwind_codes });
                                        break;
                                    }
                                    Some(BindingMsg::TeardownDueToSuperceded(unwind_codes)) => {
                                        farewell = Some(Farewell::Superceded(unwind_codes));
                                        break;
                                    }
                                    Some(BindingMsg::TeardownDueToDaemonShutdown(unwind_codes)) => {
                                        farewell = Some(Farewell::DaemonShutdown(unwind_codes));
                                        break;
                                    }
                                    Some(BindingMsg::TeardownDueToDetach(unwind_codes)) => {
                                        farewell = Some(Farewell::Detach(unwind_codes));
                                        break;
                                    }
                                    Some(BindingMsg::TeardownDueToBoxEnd(end, unwind_codes)) => {
                                        farewell = Some(Farewell::BoxEnded(end, unwind_codes));
                                        break;
                                    }
                                    None => break,
                                }
                            }
                        }
                    }
                }
                if interrupted_write {
                    // The interrupted writer may still hold a write the select dropped
                    // mid-send. The cost is that chunk alone, at most `max_packet_size` bytes,
                    // and only on a client that stopped reading.
                    w = ws.make_writer();
                }
                // Raced against the shed like every other write, so a client that stopped reading
                // cannot park the binding in its own flush.
                if !held.is_empty() {
                    let flushed = tokio::select! {
                        _ = w.write_all(&held) => true,
                        () = self.shed.cancelled() => false,
                    };
                    if !flushed {
                        // The flush may have been dropped mid-send, and the shed notice is a
                        // shorter buffer that would trip the stale byte count.
                        w = ws.make_writer();
                        // The answer exists only if the dialog completed before the shed.
                        if let Some(answer) = answer {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "the asker may be gone; its reply's fate was always its own"
                            )]
                            let _ = reply.send(answer);
                        }
                        break MainloopExitReason::Shed;
                    }
                }
                // A dialog that ended without an answer drops the sender, which the host turns
                // into the daemon's own fail-closed refusal.
                if let Some(answer) = answer {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the asker may be gone; its reply's fate was always its own"
                    )]
                    let _ = reply.send(answer);
                }
                if let Some(farewell) = farewell {
                    break Self::render_farewell(farewell, &mut w).await;
                }
                // The drain may have taken another ask, and nothing more arrives to wake the
                // select below, so the next dialog renders off this turn.
                continue;
            }
            let mut slot_used = false;
            tokio::select! {
                // An EOF from the client ends its input only. The loop reads on to forward stdout
                // and to see the close. Past `DRAIN_STASH` queued entries the channel is left
                // unread.
                res = rs.wait(), if to_host.len() < DRAIN_STASH => match res {
                    // russh forwards a close as `Close` and then ends the stream. Only this binding
                    // ends. The box keeps running.
                    None | Some(russh::ChannelMsg::Close) => break MainloopExitReason::ClientLost,
                    // Past the host's EOF nothing drains `to_host`, so what arrives is dropped.
                    // Otherwise the queue would fill to `DRAIN_STASH` and stop this arm reading,
                    // starving a teardown write.
                    Some(msg) => if !input_closed && let Some(kind) = Self::stdin_kind(msg) {
                        to_host.push_back(kind);
                    },
                },
                // The select picks among ready arms fairly, so this arm and the output arm below
                // never starve each other.
                permit = async { slot.as_mut().expect("guarded").await }, if slot.is_some() => {
                    slot_used = true;
                    match permit {
                        Ok(permit) => { permit.send(StdinMsg::new(self.generation, to_host.pop_front().expect("a slot is waited for only with input queued"))); }
                        Err(_) => {
                            input_closed = true;
                            to_host.clear();
                        }
                    }
                },
                () = self.shed.cancelled() => break MainloopExitReason::Shed,
                // A closed mailbox means the host is gone.
                msg = self.receiver.recv() => {
                    let Some(msg) = msg else { break MainloopExitReason::HostGone; };
                    match msg {
                        BindingMsg::Stdin(b) => {
                            // Raced against the shed: this is where a client that stopped
                            // draining parks the binding.
                            //
                            // The read half is drained meanwhile. A long write (an attach redraw
                            // runs to megabytes) otherwise leaves the inbound queue unread,
                            // russh's session loop blocks on that queue when the client types,
                            // and a blocked loop applies no more window adjusts, so the write
                            // starves on credit the client already granted. What arrives joins
                            // `to_host`, bounded by `DRAIN_STASH`.
                            let mut write = std::pin::pin!(w.write_all(&b));
                            let ended = loop {
                                tokio::select! {
                                    _ = &mut write => break None,
                                    () = self.shed.cancelled() => break Some(MainloopExitReason::Shed),
                                    res = rs.wait(), if to_host.len() < DRAIN_STASH => match res {
                                        None | Some(russh::ChannelMsg::Close) => break Some(MainloopExitReason::ClientLost),
                                        Some(msg) => if !input_closed && let Some(kind) = Self::stdin_kind(msg) {
                                            to_host.push_back(kind);
                                        },
                                    },
                                    permit = async { slot.as_mut().expect("guarded").await }, if slot.is_some() => {
                                        slot = None;
                                        match permit {
                                            Ok(permit) => { permit.send(StdinMsg::new(self.generation, to_host.pop_front().expect("a slot is waited for only with input queued"))); }
                                            Err(_) => {
                                                input_closed = true;
                                                to_host.clear();
                                            }
                                        }
                                    },
                                }
                                if slot.is_none() && !to_host.is_empty() && !input_closed {
                                    slot = Some(Box::pin(self.stdin_tx.clone().reserve_owned()));
                                }
                            };
                            if let Some(reason) = ended {
                                // Dropped mid-send like the dialog and the held flush, so the
                                // writer is replaced.
                                w = ws.make_writer();
                                break reason;
                            }
                        },
                        BindingMsg::AskExpose { port, reply } => {
                            // Stashed because the select's arms borrow the channel halves and
                            // the dialog needs both. The next iteration's head renders it, one
                            // at a time, front to back.
                            pending_asks.push_back((port, reply));
                        },
                        BindingMsg::Rename(name) => self.name = name,
                        BindingMsg::TeardownDueToProcessExit { cause, unwind_codes } => {
                            break Self::render_farewell(
                                Farewell::ProcessExit { cause, unwind_codes },
                                &mut w,
                            ).await;
                        }
                        BindingMsg::TeardownDueToSuperceded(unwind_codes) => {
                            break Self::render_farewell(Farewell::Superceded(unwind_codes), &mut w).await;
                        }
                        BindingMsg::TeardownDueToDaemonShutdown(unwind_codes) => {
                            break Self::render_farewell(Farewell::DaemonShutdown(unwind_codes), &mut w).await;
                        }
                        BindingMsg::TeardownDueToDetach(unwind_codes) => {
                            break Self::render_farewell(Farewell::Detach(unwind_codes), &mut w).await;
                        }
                        BindingMsg::TeardownDueToBoxEnd(end, unwind_codes) => {
                            break Self::render_farewell(Farewell::BoxEnded(end, unwind_codes), &mut w).await;
                        }
                    };

                }
            }
            if slot_used {
                slot = None;
            }
        };

        tracing::info!(reason = ?exit_reason, "binding leaving mainloop");

        // The slot wait is dropped first because it belongs to the loop's turn.
        drop(slot);
        if matches!(exit_reason, MainloopExitReason::ClientLost) && !to_host.is_empty() {
            Self::drain_queued_stdin(&self.stdin_tx, self.generation, &mut to_host).await;
        }

        // Whether the session outlives this binding, and so should run its `on_detach` hooks. A
        // shell exit resolved as "delete" flows into destruction, which runs its own hooks.
        let session_outlives_us = match exit_reason {
            MainloopExitReason::HostGone => false,
            // The entrypoint returned and the daemon ends the box whether or not a client is
            // attached, so no prompt asks and no detach hook runs.
            MainloopExitReason::ProcessExited if self.ends_with_entrypoint => {
                tracing::info!(
                    session = %self.name,
                    "the box's entrypoint returned; the box ends, so no shell-exit prompt"
                );
                false
            }
            MainloopExitReason::ProcessExited => {
                let disposition = Self::shell_exit_prompt(
                    self.delta.as_ref(),
                    self.control.as_ref(),
                    &self.archives_dir,
                    &self.name,
                    self.holds_host_row,
                    rs.make_reader(),
                    &mut w,
                )
                .await;
                tracing::info!(?disposition, "shell-exit prompt answered");
                disposition == ExitDisposition::Kept
            }
            MainloopExitReason::Detach => true,
            // As a detach does, so the hooks agree with the `detached` event below. Unlike a
            // shed, the hooks write to no client terminal.
            MainloopExitReason::ClientLost => true,
            // Not on supercede. `Host::attach` sends the teardown and awaits this binding's join
            // handle from inside the host's message loop, so anything here that needs the host
            // deadlocks: `detached()` reaches the session actor, which reaches back into the host
            // to build the hook's command. The session is also still attached, by someone else.
            MainloopExitReason::Superceded => false,
            // Not on daemon shutdown. Detach hooks reach the sessions manager, which brings a
            // session's actor up from disk and would mint a fresh sandbox, racing the teardown
            // in flight. The session is suspended, not left.
            MainloopExitReason::Shutdown => false,
            // Nobody chose to leave, and the terminal a hook would write to stopped reading.
            MainloopExitReason::Shed => false,
            // A stop or a removal ends the box, so no prompt asks and no detach hook runs.
            MainloopExitReason::BoxEnded(end) => {
                tracing::info!(
                    session = %self.name,
                    ?end,
                    "the box was stopped, restarted or removed; the attach ends with no shell-exit prompt"
                );
                false
            }
        };

        // Asked of the session actor because on the shell-exit path the departing shell is
        // already gone, so the actor mints a host for the hook as activation does. Awaited so
        // the hooks do not race this binding's teardown.
        if session_outlives_us && let Some(control) = self.control.as_ref() {
            control.detached().await;
        }

        // A client that left a box that runs on is recorded as `detached`, whether it left, went
        // away, or was shed.
        if matches!(
            exit_reason,
            MainloopExitReason::Detach | MainloopExitReason::ClientLost | MainloopExitReason::Shed
        ) {
            Self::record_detached(self.box_dir.as_ref(), &exit_reason);
        }

        let notice = match exit_reason {
            MainloopExitReason::Shed => Some(SHED_NOTICE),
            MainloopExitReason::HostGone => Some(HOST_GONE_NOTICE),
            _ => None,
        };
        if let Some(notice) = notice {
            // Bounded: after a shed the client stopped draining, so this write can park as the
            // one that got the binding shed did. The notice is lost then, but the close below
            // still goes out. The mainloop replaces the writer at every race it drops, because
            // russh's writer would answer this short buffer with the interrupted write's byte
            // count and `write_all` would panic.
            let _ = tokio::time::timeout(crate::box_actor::HOST_PROBE_TIMEOUT, w.write_all(notice))
                .await;
        }

        let _ = ws.eof().await;
        let _ = ws
            .exit_status(exit_reason.attach_exit_status(self.ends_with_entrypoint))
            .await;
        let _ = ws.close().await; // needed to release the remote
    }

    /// Writes the box's `detached` event and logs it with the reason the client left. A box whose
    /// record is gone has nothing to record into. An associated fn because [`Self::run`] has
    /// moved the channel out of `self`.
    fn record_detached(dir: Option<&boxes::store::BoxDir>, reason: &MainloopExitReason) {
        let Some(dir) = dir else {
            return;
        };
        match dir.append_event(boxes::events::BoxEventType::Detached) {
            Ok(event) => tracing::info!(
                box_id = %event.box_id,
                parent = %event.parent.map_or_else(|| "none".to_string(), |p| p.to_string()),
                event_type = event.kind.name(),
                ts = event.ts,
                reason = ?reason,
                events_path = %dir.events_path().as_str(),
                "wrote a box event"
            ),
            Err(e) => tracing::warn!(
                reason = ?reason,
                events_path = %dir.events_path().as_str(),
                error = %e,
                "could not write the box's detached event"
            ),
        }
    }

    /// The save half of the save-then-delete lane: re-walks the workspace and archives the added
    /// and modified files to `dest`. It returns before anything is destroyed on any failure, so
    /// the caller can keep the session and re-render the prompt. An associated fn because
    /// [`Self::run`] has already split `self.channel`.
    async fn save_changes<W>(
        delta: Option<&Arc<DeltaSource>>,
        dest: &std::path::Path,
        w: &mut W,
    ) -> io::Result<()>
    where
        W: tokio::io::AsyncWrite + Unpin,
    {
        let delta =
            delta.ok_or_else(|| io::Error::other("workspace change detection is unavailable"))?;
        let files = delta
            .changed_paths()
            .await
            .ok_or_else(|| io::Error::other("the workspace could not be re-walked"))?;
        let n = files.len();
        let plural = if n == 1 { "" } else { "s" };
        let _ = w
            .write_all(
                format!(
                    "\r\nSaving {n} changed file{plural} -> {}\r\n",
                    dest.display()
                )
                .as_bytes(),
            )
            .await;
        delta.archive_changed(files, dest.to_path_buf()).await
    }

    /// Renders a farewell, unwind codes first, and names the mainloop exit it ends in. An
    /// associated fn taking the writer piecewise, like [`Self::ask_prompt`], because
    /// [`Self::run`] holds the channel halves as locals.
    pub(super) async fn render_farewell<W>(farewell: Farewell, w: &mut W) -> MainloopExitReason
    where
        W: tokio::io::AsyncWrite + Unpin,
    {
        match farewell {
            Farewell::ProcessExit {
                cause,
                unwind_codes,
            } => {
                // Before the notices and the shell-exit prompt, which render into the terminal
                // the process just left, possibly with mouse reporting on.
                let _ = w.write_all(&unwind_codes).await;
                let notices = cause.notices();
                let errno = cause
                    .pty_err
                    .as_ref()
                    .and_then(std::io::Error::raw_os_error);
                tracing::info!(
                    cause = if cause.pty_err.is_some() { "pty-error" } else { "process-reaped" },
                    ?errno,
                    abnormal = cause.exit.as_ref().is_some_and(ExitReason::is_abnormal),
                    exit_reason = cause.exit.as_ref().map_or("", |r| r.reason.as_str()),
                    exit_code = ?cause.exit.as_ref().map(|r| r.code),
                    shown = !notices.is_empty(),
                    "the session process ended; tearing the attach down",
                );
                // `\r\n`: the remote terminal is in raw mode, so a bare
                // newline stair-steps off the right margin.
                if !notices.is_empty() {
                    let _ = w.write_all(b"\r\n").await;
                    for notice in &notices {
                        let _ = w.write_all(format!("{notice}\r\n").as_bytes()).await;
                    }
                }
                MainloopExitReason::ProcessExited
            }
            // No line for a takeover or a daemon shutdown: the client prints one on stderr.
            Farewell::Superceded(unwind_codes) => {
                let _ = w.write_all(&unwind_codes).await;
                MainloopExitReason::Superceded
            }
            Farewell::DaemonShutdown(unwind_codes) => {
                let _ = w.write_all(&unwind_codes).await;
                MainloopExitReason::Shutdown
            }
            Farewell::Detach(unwind_codes) => {
                let _ = w.write_all(&unwind_codes).await;
                let _ = w.write_all(b"\r\nDetaching from session.\r\n").await;
                MainloopExitReason::Detach
            }
            // No line here: the client prints one on stderr after it restores the terminal.
            Farewell::BoxEnded(end, unwind_codes) => {
                let _ = w.write_all(&unwind_codes).await;
                MainloopExitReason::BoxEnded(end)
            }
        }
    }

    /// Asks the attached human whether a runtime port publish may proceed. Deny is offered first
    /// so a reflexive Enter fails the request closed. Returns `None` when the dialog could not be
    /// carried (an I/O failure or an input EOF), which is no answer rather than a deny, so the
    /// daemon owns the refusal. An associated fn taking the facts piecewise, like
    /// [`Self::shell_exit_prompt`], because [`Self::run`] holds the channel halves as locals.
    async fn ask_prompt<R, W>(name: &str, port: u16, r: R, mut w: W) -> Option<AskAnswer>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        // `\r\n`: the remote terminal is in raw mode, so a bare newline
        // stair-steps off the right margin.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a client that cannot take the lead-in line cannot take the dialog either; \
                      the dialog's own result is the answer to relay"
        )]
        // The same frame as `minimal_client::ask_dialog`: a runtime publish is TCP, and the
        // question leads with `? `.
        let _ = w
            .write_all(format!("\r\n{name} asks to publish port {port}/tcp.\r\n").as_bytes())
            .await;
        let select = async_dialog::Select::new()
            .with_prompt(format!("? {ASK_PROMPT}"))
            .items(["Deny", "Allow"])
            // Deny stands highlighted so nothing publishes because someone held Enter.
            .default(0);
        // `Selection::Cancelled` says both a keyed cancel and an input EOF.
        let mut r = AskDialogInput::new(r);
        let outcome = select.interact(&mut r, &mut w).await;
        match outcome {
            Ok(async_dialog::Selection::At(1)) => Some(AskAnswer::Allowed),
            // An explicit deny, or a keyed cancel (Ctrl-C, `q`, Escape), is the human's own deny.
            Ok(_) if !r.input_eof() => Some(AskAnswer::Refused),
            // An input EOF or an I/O failure is the daemon's refusal, not the human's deny. The
            // dropped reply makes `resume_ask` record the daemon as the decider.
            _ => None,
        }
    }

    /// The shell-exit prompt, run after the session process ends: lists the files changed since
    /// activation when `delta` is available, then offers keep, save-then-delete or delete and
    /// drives the choice through `control`. An associated fn because `run` has already moved the
    /// channel out of `self`.
    pub(super) async fn shell_exit_prompt<R, W>(
        delta: Option<&Arc<DeltaSource>>,
        control: Option<&BoxControl>,
        archives_dir: &std::path::Path,
        name: &str,
        holds_host_row: bool,
        r: R,
        mut w: W,
    ) -> ExitDisposition
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        // A shell exit is often an absent-minded ctrl-d, so ask rather than destroy the session.
        let _ = w.write_all(b"\r\n").await;

        // Lead with what a "delete" would lose, read as `min box rm` reads
        // it (#4309): changed files and commits that no remote has. A box
        // with no baseline, or whose check failed, is treated as holding
        // work, as `min box rm` refuses it.
        let at_risk = match delta {
            Some(delta) => delta.at_risk().await,
            None => minimald_rpc::SessionDeltaResponse::Unavailable,
        };
        // A registered box's host-side row ends with its shell (NET-138); the
        // client resumes it before the next attach or exec, so the Keep item
        // says the registration comes back rather than that nothing does.
        let keep_item = if holds_host_row {
            SHELL_EXIT_KEEP_REGISTERED
        } else {
            SHELL_EXIT_KEEP
        };
        // Destination for the save-then-delete lane, fixed while the prompt
        // is up so the rendered path is the path written — including across
        // a failed-write re-render.
        let archive_dest = archives_dir.join(format!(
            "{}-{}.tar.zst",
            name,
            chrono::Utc::now().format("%Y%m%dT%H%M%SZ"),
        ));
        let plan = exit_prompt_plan(&at_risk, name, keep_item, &archive_dest);
        for line in &plan.lines {
            let _ = w.write_all(format!("{line}\r\n").as_bytes()).await;
        }
        if !plan.lines.is_empty() {
            let _ = w.write_all(b"\r\n").await;
        }
        let delete = Self::chosen_delete(plan, delta, &archive_dest, r, &mut w).await;
        // User selected delete (directly or via a confirmed save): ask the
        // manager to tear the whole session down (kill the host, remove the
        // on-disk record) before we close the channel. Awaiting is
        // deadlock-free here — the destroy cascade waits on the host
        // runtime loop (already exiting now that the process has ended),
        // never on this binding task.
        if delete {
            match control {
                Some(control) => {
                    let _ = w.write_all(b"\r\nDeleting session...\r\n").await;
                    match control.destroy().await {
                        // Its own hooks have run, and no session is left to detach from.
                        Ok(()) => return ExitDisposition::Destroyed,
                        Err(e) => {
                            tracing::warn!(error = %e, "session delete failed");
                            let _ = w
                                .write_all(format!("Failed to delete session: {e}\r\n").as_bytes())
                                .await;
                        }
                    }
                }
                // No manager wired (test harness): degrade to a detach.
                None => tracing::warn!("delete selected but no session control available"),
            }
        }
        ExitDisposition::Kept
    }

    /// Shows `plan`'s question and items, and answers whether the box is to
    /// be deleted: a Delete, a confirmed one, or a save that succeeded to
    /// `archive_dest`. Keep, a cancel, a no to a confirmation, and a dialog
    /// that failed all keep the box.
    pub(super) async fn chosen_delete<R, W>(
        plan: ExitPromptPlan,
        delta: Option<&Arc<DeltaSource>>,
        archive_dest: &std::path::Path,
        mut r: R,
        mut w: W,
    ) -> bool
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let (items, choices): (Vec<String>, Vec<ExitChoice>) = plan.items.into_iter().unzip();

        let select = async_dialog::Select::new()
            .with_prompt(SHELL_EXIT_PROMPT)
            .items(items);
        // Loops only while a save attempt fails: the session is left
        // intact and the prompt re-renders so the user can still pick keep
        // or delete explicitly. Cancel/EOF always exits as a keep, so the
        // exit path can never block permanently.
        loop {
            match select.interact(&mut r, &mut w).await {
                Ok(Selection::At(i)) => match choices[i] {
                    // User selected detach, keep going to disconnect
                    ExitChoice::Keep => break false,
                    ExitChoice::Delete => break true,
                    // A box with work this prompt cannot save asks again,
                    // with keeping it first: Enter keeps, and only an
                    // explicit yes deletes (#4309).
                    ExitChoice::ConfirmThenDelete(question) => {
                        let confirm =
                            async_dialog::Select::new()
                                .with_prompt(question)
                                .items(vec![
                                    SHELL_EXIT_CONFIRM_KEEP.to_owned(),
                                    SHELL_EXIT_CONFIRM_DELETE.to_owned(),
                                ]);
                        match confirm.interact(&mut r, &mut w).await {
                            Ok(Selection::At(1)) => break true,
                            Ok(_) => break false,
                            Err(e) => {
                                tracing::warn!(error = %e, "session-exit confirmation failed");
                                break false;
                            }
                        }
                    }
                    // Delete only ever follows a confirmed save: a failed
                    // archive write keeps the session and re-prompts.
                    ExitChoice::SaveThenDelete => {
                        match Self::save_changes(delta, archive_dest, &mut w).await {
                            Ok(()) => break true,
                            Err(e) => {
                                tracing::warn!(error = %e, "saving session changes failed");
                                let _ = w
                                    .write_all(
                                        format!("Failed to save changes: {e}\r\n\r\n").as_bytes(),
                                    )
                                    .await;
                            }
                        }
                    }
                },
                // User cancelled selection, safest option is to detach
                Ok(Selection::Cancelled) => break false,
                Err(e) => {
                    tracing::warn!(error = %e, "session-exit prompt failed");
                    break false;
                }
            }
        }
    }
}

/// What a shell-exit prompt item does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExitChoice {
    /// Leave the box and its files.
    Keep,
    /// Save the changed files to the archive, then delete the box.
    SaveThenDelete,
    /// Delete the box.
    Delete,
    /// Ask this question, with keeping the box first, and delete the box
    /// only on an explicit yes: the box holds work that the prompt lists
    /// or could not check, and cannot save.
    ConfirmThenDelete(&'static str),
}

/// What the shell-exit prompt shows above its question, and the items it
/// offers, in order, with what each does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExitPromptPlan {
    /// The lines above the question, without line ends.
    pub(super) lines: Vec<String>,
    /// Each item's text and what it does. Keep is first, so Enter keeps.
    pub(super) items: Vec<(String, ExitChoice)>,
}

/// The shell-exit prompt for box `name`, whose work reads `at_risk` (#4309).
/// A box that holds nothing a removal deletes says so, and its Delete says
/// nothing is lost. A box with changed files lists them and offers to save
/// them to `archive_dest` first. A box that holds commits that no remote
/// has lists them, as `min box rm` does, and offers no save: the save writes
/// files, not commits. Its Delete says the listed work is lost, and asks
/// again before it deletes, as `min box rm` refuses the box without
/// `--force`. A box whose work could not be checked says so, and its Delete
/// asks again the same way. Keep stays first in every case, and is
/// `keep_item`.
pub(super) fn exit_prompt_plan(
    at_risk: &minimald_rpc::SessionDeltaResponse,
    name: &str,
    keep_item: &str,
    archive_dest: &std::path::Path,
) -> ExitPromptPlan {
    use minimald_rpc::SessionDeltaResponse as R;
    let mut lines = Vec::new();
    let mut items = vec![(keep_item.to_owned(), ExitChoice::Keep)];
    if at_risk.nothing_at_risk() {
        lines.push(SHELL_EXIT_NO_CHANGES.to_owned());
        items.push((SHELL_EXIT_DELETE_CLEAN.to_owned(), ExitChoice::Delete));
        return ExitPromptPlan { lines, items };
    }
    match at_risk {
        R::ChangedSinceActivation { rows } => {
            push_changed_files(rows, &mut lines);
            items.push((
                format!("Save changes to {}, then delete", archive_dest.display()),
                ExitChoice::SaveThenDelete,
            ));
            items.push((SHELL_EXIT_DELETE.to_owned(), ExitChoice::Delete));
        }
        R::ChangedWithCommits {
            rows,
            unpushed_commits,
            commits,
        } => {
            if !rows.is_empty() {
                push_changed_files(rows, &mut lines);
            }
            push_commits(*unpushed_commits, commits, &mut lines);
            items.push((
                SHELL_EXIT_DELETE_LOSING.to_owned(),
                ExitChoice::ConfirmThenDelete(SHELL_EXIT_CONFIRM_LOSING),
            ));
        }
        R::Vcs {
            uncommitted,
            unpushed_commits,
            commits,
        } => {
            if !uncommitted.is_empty() {
                push_changed_files(uncommitted, &mut lines);
            }
            if *unpushed_commits > 0 {
                push_commits(*unpushed_commits, commits, &mut lines);
            }
            items.push((
                SHELL_EXIT_DELETE_LOSING.to_owned(),
                ExitChoice::ConfirmThenDelete(SHELL_EXIT_CONFIRM_LOSING),
            ));
        }
        R::Unchecked { path, error } => {
            lines.push(format!(
                "The files of {} could not be checked for changes. Checking {} failed: {}.",
                escape_controls(name),
                escape_controls(path),
                escape_controls(error.trim_end_matches('.')),
            ));
            items.push((
                SHELL_EXIT_DELETE_UNCHECKED.to_owned(),
                ExitChoice::ConfirmThenDelete(SHELL_EXIT_CONFIRM_UNCHECKED),
            ));
        }
        R::Unavailable => {
            lines.push(format!(
                "The files of {} could not be checked for changes.",
                escape_controls(name)
            ));
            items.push((
                SHELL_EXIT_DELETE_UNCHECKED.to_owned(),
                ExitChoice::ConfirmThenDelete(SHELL_EXIT_CONFIRM_UNCHECKED),
            ));
        }
    }
    ExitPromptPlan { lines, items }
}

/// The changed-files lines: a count, then at most [`DELTA_ROWS_SHOWN`]
/// rows, and how many more.
fn push_changed_files(rows: &[String], lines: &mut Vec<String>) {
    let n = rows.len();
    let plural = if n == 1 { "" } else { "s" };
    lines.push(format!("{n} file{plural} changed since activation:"));
    for row in rows.iter().take(DELTA_ROWS_SHOWN) {
        lines.push(format!("  {}", escape_controls(row)));
    }
    if n > DELTA_ROWS_SHOWN {
        lines.push(format!("  ... and {} more", n - DELTA_ROWS_SHOWN));
    }
}

/// The commits lines, as `min box rm` prints them: a count, then the
/// subjects the check named, and how many more it counted.
fn push_commits(count: u64, subjects: &[String], lines: &mut Vec<String>) {
    let s = if count == 1 { "" } else { "s" };
    if subjects.is_empty() {
        lines.push(format!("{count} commit{s} not pushed to any remote"));
        return;
    }
    lines.push(format!("{count} commit{s} not pushed to any remote:"));
    let shown = subjects.iter().take(DELTA_ROWS_SHOWN);
    let named = shown.len() as u64;
    for subject in shown {
        lines.push(format!("  {}", escape_controls(subject)));
    }
    if count > named {
        lines.push(format!("  ... and {} more", count - named));
    }
}

/// `text` with each control character written as its escape, so a file
/// name or a commit subject from the box cannot move the cursor of the
/// terminal the prompt is drawn on.
fn escape_controls(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let escaped: Vec<char> = if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            escaped
        })
        .collect()
}

/// What the shell-exit prompt settled on, which decides whether the session
/// is still there to run `on_detach`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExitDisposition {
    Kept,
    /// The session was torn down, running its `on_destroy` hooks on the way.
    Destroyed,
}
