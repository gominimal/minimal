//! The handle to a running host: the actor's mailbox and the screen
//! snapshots it answers with.

use super::*;

pub(super) enum Message {
    Kill(bool),
    /// A stop or a removal of the box is under way. The host records it and answers on the sender,
    /// so the attached binding ends without a shell-exit prompt.
    BoxEnding(BoxEnd, oneshot::Sender<()>),
    Rename(String),
    /// The [`ConnectionEnv`] rides along on every attach because it describes the terminal on the
    /// other end of this channel.
    Attach(Channel<Msg>, WinSize, ConnectionEnv, SessionKeys),
    GetAttrs(oneshot::Sender<HostAttrs>),
    /// Open the gate the box's program waits at, once the box actor has admitted its proxy lane.
    /// A launch that fails first drops the gate only with the host, after the box is reaped.
    ReleaseProgram(oneshot::Sender<()>),
    GetAtRisk(oneshot::Sender<minimald_rpc::SessionDeltaResponse>),
    /// Build a command that runs `program` inside this box's sandbox. The host builds it
    /// because only the host holds the box process and the guard.
    CommandInBox {
        program: std::ffi::OsString,
        args: Vec<std::ffi::OsString>,
        /// Layered over the box's own variables, replacing on a
        /// shared key. Empty for callers that want the box
        /// environment verbatim.
        extra_env: std::collections::BTreeMap<String, String>,
        /// The directory in the box the command starts in. `None` is the
        /// session's own.
        cwd: Option<String>,
        reply: oneshot::Sender<Result<std::process::Command, crate::nsenter::NsenterError>>,
    },

    /// Answered straight off the parser, with no PTY resize and no I/O relay.
    GetScreen(oneshot::Sender<minimald_rpc::ScreenSnapshot>),

    TakeEntrypointIo(oneshot::Sender<EntrypointIoTake>),

    /// The task run that launched the host takes the entrypoint's streams
    /// next (T43): hold its output until the run takes it, and answer on the
    /// sender.
    HoldOutputForRun(oneshot::Sender<()>),

    /// Ask the attached human whether the box may publish `port` at runtime:
    /// the box's `dynamic_ingress` is `ask`, so the bound client
    /// decides. Answered with the answer the human gave, or `None` when
    /// nobody is attached — a box outlives its client, and an unanswered ask
    /// is a refusal, never a publish.
    AskExpose {
        port: u16,
        reply: oneshot::Sender<Option<AskAnswer>>,
    },

    SetTitleCallback(String),
    VisualBellCallback,
    AudibleBellCallback,
    /// The bound lives on the host, not the binding, so a test whose host was built inside a
    /// box reaches it through its [`HostHandle`].
    #[cfg(test)]
    SetOutputStallTimeout(std::time::Duration),
    /// Feed bytes into the session's pty as though a client had typed them, bypassing the ssh
    /// channel, whose reader an ask dialog holds. The bytes queue into the pty's write buffer (see
    /// [`queue_stdin`]) without being awaited, so the loop keeps serving.
    #[cfg(test)]
    FeedStdin(Vec<u8>),
}

/// Renders a vt100 cell color into the string form the
/// [`minimald_rpc::ScreenCell`] wire type uses: `"idx:<n>"` for an ANSI-256
/// palette index, `"#rrggbb"` for truecolor, `None` for the terminal default.
pub(super) fn wire_color(color: vt100::Color) -> Option<String> {
    match color {
        vt100::Color::Default => None,
        vt100::Color::Idx(n) => Some(format!("idx:{n}")),
        vt100::Color::Rgb(r, g, b) => Some(format!("#{r:02x}{g:02x}{b:02x}")),
    }
}

/// Wide-glyph continuation cells are dropped, not emitted as spaces: consumers flatten cells into
/// width-aware text, so a placeholder would add a phantom column per wide glyph.
pub(super) fn screen_to_snapshot(screen: &vt100::Screen) -> minimald_rpc::ScreenSnapshot {
    use minimald_rpc::{ScreenCell, ScreenRow, ScreenSnapshot};
    let (rows, cols) = screen.size();
    let lines = (0..rows)
        .map(|row| ScreenRow {
            cells: (0..cols)
                .filter_map(|col| match screen.cell(row, col) {
                    Some(cell) if cell.is_wide_continuation() => None,
                    Some(cell) => Some(ScreenCell {
                        // A cell's contents can be wider than one char
                        // (wide glyphs); the wire type is a single char,
                        // so keep the first.
                        ch: cell.contents().chars().next().unwrap_or(' '),
                        fg: wire_color(cell.fgcolor()),
                        bg: wire_color(cell.bgcolor()),
                        bold: cell.bold(),
                        italic: cell.italic(),
                        underline: cell.underline(),
                        reverse: cell.inverse(),
                    }),
                    None => Some(ScreenCell {
                        ch: ' ',
                        fg: None,
                        bg: None,
                        bold: false,
                        italic: false,
                        underline: false,
                        reverse: false,
                    }),
                })
                .collect(),
        })
        .collect();
    let (cursor_row, cursor_col) = match screen.hide_cursor() {
        true => (None, None),
        false => {
            let (row, col) = screen.cursor_position();
            (Some(row), Some(col))
        }
    };
    ScreenSnapshot {
        rows,
        cols,
        cursor_row,
        cursor_col,
        lines,
    }
}

pub(super) struct ParserEventHandler(pub(super) WeakHostHandle);
impl vt100::Callbacks for ParserEventHandler {
    fn set_window_title(&mut self, _: &mut vt100::Screen, title: &[u8]) {
        self.0.set_title_cb(title);
    }
    fn audible_bell(&mut self, _: &mut vt100::Screen) {
        self.0.audible_bell_cb();
    }
    fn visual_bell(&mut self, _: &mut vt100::Screen) {
        self.0.visual_bell_cb();
    }
}

#[derive(Debug, Clone)]
pub(super) struct WeakHostHandle {
    sender: mpsc::WeakSender<Message>,
}

impl WeakHostHandle {
    fn set_title_cb(&mut self, title: &[u8]) {
        let title = match String::from_utf8(title.to_vec()) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("Ignoring non-utf8 terminal title: {e}");
                return;
            }
        };

        if let Some(sender) = self.sender.upgrade()
            && let Err(e) = sender.try_send(Message::SetTitleCallback(title))
        {
            tracing::warn!("Dropping title update: {e}");
        }
    }
    fn audible_bell_cb(&mut self) {
        if let Some(sender) = self.sender.upgrade()
            && let Err(e) = sender.try_send(Message::AudibleBellCallback)
        {
            tracing::warn!("Dropping audible bell: {e}");
        }
    }
    fn visual_bell_cb(&mut self) {
        if let Some(sender) = self.sender.upgrade()
            && let Err(e) = sender.try_send(Message::VisualBellCallback)
        {
            tracing::warn!("Dropping visual bell: {e}");
        }
    }
}

/// A wedged host fills this in a handful of polls, after which a probe blocks in `send` rather
/// than `recv`, so both need a deadline. See
/// [`HOST_PROBE_TIMEOUT`](crate::box_actor::HOST_PROBE_TIMEOUT).
pub(crate) const HOST_MAILBOX_CAPACITY: usize = 8;

/// How long an attached binding may take no session output before the host sheds it. A binding
/// that falls behind meanwhile gets backpressure: the host stops reading the pty while its
/// mailbox is full. The bound is far longer than
/// [`HOST_PROBE_TIMEOUT`](crate::box_actor::HOST_PROBE_TIMEOUT) because the probe asks whether
/// the host is alive and this asks whether the client has stopped reading altogether.
pub(crate) const OUTPUT_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct HostHandle {
    pub(super) sender: mpsc::Sender<Message>,
}

pub enum HostAttachError {
    /// The host's mailbox is full and did not drain before the deadline.
    /// The host is still alive; the caller should retry or report busy.
    Timeout,
    /// The host's runtime loop has ended. The caller should mint a new host.
    Closed(Channel<Msg>, WinSize),
}

/// The mailbox of a [`HostHandle::wedged`] host, opaque so [`Message`] stays private. Dropping it
/// turns the handle into a dead host, which answers immediately.
#[cfg(test)]
pub(crate) struct WedgedMailbox(
    // Never read — held only so the channel stays open and undrained.
    #[allow(dead_code)] mpsc::Receiver<Message>,
);

#[cfg(test)]
impl HostHandle {
    /// Accepts messages and never answers one, like a loop parked mid-attach or mid-teardown. The
    /// mailbox is the production size, so a test can queue past it and block in `send`.
    pub(crate) fn wedged() -> (Self, WedgedMailbox) {
        let (sender, receiver) = mpsc::channel(HOST_MAILBOX_CAPACITY);
        (Self { sender }, WedgedMailbox(receiver))
    }

    /// Resolves once the host's loop has dropped its mailbox. Awaiting an aborted loop task is not
    /// always enough: the task a caller holds can be a watcher that stands in for the loop
    /// (`box_actor`'s `watch_quic443_exit`), and aborting the watcher only asks the loop to abort.
    pub(crate) async fn closed(&self) {
        self.sender.closed().await;
    }

    /// Answers every attrs probe at once with default attrs and ignores everything else.
    pub(crate) fn answering_attrs() -> Self {
        let (sender, mut receiver) = mpsc::channel(HOST_MAILBOX_CAPACITY);
        crate::traced::spawn(async move {
            while let Some(message) = receiver.recv().await {
                if let Message::GetAttrs(reply) = message {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "a prober that went away needs no answer"
                    )]
                    let _ = reply.send(HostAttrs::default());
                }
            }
        });
        Self { sender }
    }
}

impl HostHandle {
    pub(super) fn make_weak(&self) -> WeakHostHandle {
        WeakHostHandle {
            sender: self.sender.downgrade(),
        }
    }

    // `Err(())` means one thing on every HostHandle method: the host's loop is
    // gone or wedged (a teardown race), which callers discard or read as
    // unavailable. A named error type would be better; until then, allowed.
    #[allow(clippy::result_unit_err)]
    pub async fn kill(&self, for_shutdown: bool) -> Result<(), ()> {
        match self
            .sender
            .send_timeout(
                Message::Kill(for_shutdown),
                crate::box_actor::HOST_PROBE_TIMEOUT,
            )
            .await
        {
            Ok(()) => Ok(()),
            // A closed channel, or a wedged loop that never drains its mailbox
            // so the send cannot be queued before the deadline: either way the
            // kill did not land, and the caller must not block awaiting a loop
            // that will never observe it.
            Err(_e) => Err(()),
        }
    }

    /// Tells the host that a stop or removal of its box is under way and waits until the host has
    /// recorded it. Called before the processes are signalled, so the host knows the cause when it
    /// sees a process end and the attached binding ends with no shell-exit prompt. Best-effort and
    /// bounded: a dead or wedged host answers nothing.
    pub(crate) async fn announce_end(&self, end: BoxEnd) {
        let (reply, answered) = oneshot::channel();
        let sent = self
            .sender
            .send_timeout(
                Message::BoxEnding(end, reply),
                crate::box_actor::HOST_PROBE_TIMEOUT,
            )
            .await;
        let recorded = sent.is_ok()
            && tokio::time::timeout(crate::box_actor::HOST_PROBE_TIMEOUT, answered)
                .await
                .is_ok_and(|answer| answer.is_ok());
        if !recorded {
            tracing::info!(
                ?end,
                "the host did not record the stop or removal; an attached client can see the shell-exit prompt"
            );
        }
    }

    /// Republishes `MINIMAL_SESSION_NAME` through the per-attach environment channel, so the
    /// running shell picks it up at its next prompt. Best-effort: a dead or wedged host drops the
    /// message.
    pub async fn rename(&self, new_name: String) {
        let _ = self
            .sender
            .send_timeout(
                Message::Rename(new_name),
                crate::box_actor::HOST_PROBE_TIMEOUT,
            )
            .await;
    }

    /// `connection` is merged into the host's stored facts on every attach, so a client attaching
    /// from another terminal updates `TERM` for everything the session spawns from then on. A
    /// `TERM` the attach does not declare leaves the last known value standing: OpenSSH sends an
    /// empty pty-req term string when the client's own `TERM` is unset, which says nothing about
    /// the terminal.
    pub async fn attach(
        &self,
        c: Channel<Msg>,
        sz: WinSize,
        connection: ConnectionEnv,
        keys: SessionKeys,
    ) -> Result<(), HostAttachError> {
        match self
            .sender
            .send_timeout(
                Message::Attach(c, sz, connection, keys),
                crate::box_actor::HOST_PROBE_TIMEOUT,
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(SendTimeoutError::Timeout(Message::Attach(_, _, _, _))) => {
                Err(HostAttachError::Timeout)
            }
            Err(SendTimeoutError::Closed(Message::Attach(c, sz, _, _))) => {
                Err(HostAttachError::Closed(c, sz))
            }
            Err(e) => unreachable!("{:?}", e),
        }
    }

    pub fn same_host(&self, other: &Self) -> bool {
        self.sender.same_channel(&other.sender)
    }

    pub fn is_alive(&self) -> bool {
        !self.sender.is_closed()
    }

    /// Builds a command that runs `program` inside this box's sandbox. The returned command
    /// has no stdio configured. See [`Host::command_in_box`].
    pub async fn command_in_box<I, S>(
        &self,
        program: impl AsRef<std::ffi::OsStr>,
        args: I,
    ) -> io::Result<std::process::Command>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.command_in_box_env(program, args, std::collections::BTreeMap::new())
            .await
    }

    /// [`Self::command_in_box`], with `extra_env` layered over the box's own variables.
    /// Merging is host-side because [`crate::nsenter::Injection::with_env`] replaces the
    /// environment outright.
    pub async fn command_in_box_env<I, S>(
        &self,
        program: impl AsRef<std::ffi::OsStr>,
        args: I,
        extra_env: std::collections::BTreeMap<String, String>,
    ) -> io::Result<std::process::Command>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.command_in_box_at(program, args, extra_env, None).await
    }

    /// [`Self::command_in_box_env`], started in the directory `cwd` of
    /// the box when it is `Some`.
    pub async fn command_in_box_at<I, S>(
        &self,
        program: impl AsRef<std::ffi::OsStr>,
        args: I,
        extra_env: std::collections::BTreeMap<String, String>,
        cwd: Option<String>,
    ) -> io::Result<std::process::Command>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let (reply, recv) = oneshot::channel();
        let message = Message::CommandInBox {
            program: program.as_ref().to_os_string(),
            args: args
                .into_iter()
                .map(|a| a.as_ref().to_os_string())
                .collect(),
            extra_env,
            cwd,
            reply,
        };
        let dead = || io::Error::other("session host stopped before the command could be built");
        self.sender.send(message).await.map_err(|_| dead())?;
        recv.await.map_err(|_| dead())?.map_err(io::Error::other)
    }

    /// `Err(())` when the host is gone, and with it the gate.
    #[allow(clippy::result_unit_err)]
    pub async fn release_program(&self) -> Result<(), ()> {
        let (send, recv) = oneshot::channel();
        match self.sender.send(Message::ReleaseProgram(send)).await {
            Ok(()) => recv.await.map_err(|_| ()),
            Err(SendError(Message::ReleaseProgram(_))) => Err(()),
            Err(e) => unreachable!("{:?}", e),
        }
    }

    /// A host that goes away between the send and the reply reads as `Err(())` rather than a
    /// panic: the loop can drop a queued responder on its way out, a teardown race.
    #[allow(clippy::result_unit_err)]
    pub async fn get_attrs(&self) -> Result<HostAttrs, ()> {
        let (send, recv) = oneshot::channel();
        match self.sender.send(Message::GetAttrs(send)).await {
            Ok(()) => recv.await.map_err(|_| ()),
            Err(SendError(Message::GetAttrs(_))) => Err(()),
            Err(e) => unreachable!("{:?}", e),
        }
    }

    /// A dead host reads as `Err(())`, matching [`Self::get_attrs`].
    #[allow(clippy::result_unit_err)]
    pub async fn get_screen(&self) -> Result<minimald_rpc::ScreenSnapshot, ()> {
        let (send, recv) = oneshot::channel();
        match self.sender.send(Message::GetScreen(send)).await {
            Ok(()) => recv.await.map_err(|_| ()),
            Err(SendError(Message::GetScreen(_))) => Err(()),
            Err(e) => unreachable!("{:?}", e),
        }
    }

    /// An entrypoint that ended before the call keeps what it wrote for the call, while the host
    /// holds its output.
    pub(crate) async fn take_entrypoint_io(&self) -> EntrypointIoTake {
        let (send, recv) = oneshot::channel();
        if self
            .sender
            .send(Message::TakeEntrypointIo(send))
            .await
            .is_err()
        {
            return EntrypointIoTake::HostGone;
        }
        recv.await.unwrap_or(EntrypointIoTake::HostGone)
    }

    /// Tells the host that the task run that launched it takes the
    /// entrypoint's streams next (T43). A host on pipes then holds the
    /// output until the run takes it, for at most `RUN_WAIT` (60 s), so the
    /// launch's record writes before the take do not end the hold. A host
    /// whose hold ended, or whose entrypoint has a terminal, changes
    /// nothing. `Err(())` when the host is gone.
    #[allow(clippy::result_unit_err)]
    pub(crate) async fn hold_output_for_run(&self) -> Result<(), ()> {
        let (send, recv) = oneshot::channel();
        match self.sender.send(Message::HoldOutputForRun(send)).await {
            Ok(()) => recv.await.map_err(|_| ()),
            Err(SendError(Message::HoldOutputForRun(_))) => Err(()),
            Err(e) => unreachable!("{:?}", e),
        }
    }

    /// Returns what a destroy of the box's workspace would lose: the
    /// VCS-exact at-risk report when the workspace is a git repository, the
    /// changed-since-activation rows otherwise, and `Unavailable` when
    /// neither can be computed or the host is gone (a dead host reads as
    /// `Unavailable`, not a panic, because callers race teardown). The
    /// computation runs off the host's runtime loop, bounded per
    /// [`crate::workspace_delta::assess`].
    pub async fn at_risk(&self) -> minimald_rpc::SessionDeltaResponse {
        let (send, recv) = oneshot::channel();
        if self.sender.send(Message::GetAtRisk(send)).await.is_err() {
            return minimald_rpc::SessionDeltaResponse::Unavailable;
        }
        recv.await
            .unwrap_or(minimald_rpc::SessionDeltaResponse::Unavailable)
    }

    /// `None` when nobody is attached (no binding, a binding that cannot take the ask, or a host
    /// that went away before answering): the caller's fail-closed case, not an error. Unbounded,
    /// because the human's answer is the only bound an ask has, so callers that must not park on it
    /// await this off the actor the request belongs to (see how [`crate::box_actor`] routes the
    /// ask).
    pub(crate) async fn ask_expose(&self, port: u16) -> Option<AskAnswer> {
        let (send, recv) = oneshot::channel();
        if self
            .sender
            .send(Message::AskExpose { port, reply: send })
            .await
            .is_err()
        {
            return None;
        }
        // A dropped answer means the host tore its binding down mid-prompt:
        // nobody is attached to answer any more.
        recv.await.ok().flatten()
    }

    #[cfg(test)]
    pub(crate) async fn set_output_stall_timeout(&self, timeout: std::time::Duration) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the host may already be gone; the test's own bound then decides"
        )]
        let _ = self
            .sender
            .send(Message::SetOutputStallTimeout(timeout))
            .await;
    }

    #[cfg(test)]
    pub(crate) async fn feed_stdin(&self, bytes: Vec<u8>) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the host may already be gone; the test's own bounds then decide"
        )]
        let _ = self.sender.send(Message::FeedStdin(bytes)).await;
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HostAttrs {
    pub(crate) title: Option<(String, SystemTime)>,
    pub(crate) audible_bell: (usize, Option<SystemTime>),
    pub(crate) visual_bell: (usize, Option<SystemTime>),

    pub(crate) stdout_last: Option<SystemTime>,
    pub(crate) stdin_last: Option<SystemTime>,

    /// The launch's placement outcome for this box's host-address box: `PerBox` when the box
    /// was placed in a classifier leaf of its own, `None` when it ran with the host's address and
    /// no leaf. Read surfaces show it lowered by the host's current fact
    /// ([`displayed_host_ip_enforcement`]). Nothing for a none box or an own-IP box.
    pub(crate) host_ip_enforcement: Option<HostIpEnforcement>,

    /// The pid of the box's container supervisor, which a stop signals the
    /// box's processes from. `None` only for attrs no host
    /// reported.
    pub(crate) container_pid: Option<u32>,

    /// The box's first process and the supervisor that must still be its
    /// parent, for a box launched by the box launcher, whose supervisor
    /// stays outside the box's PID namespace: a stop reads the namespace from
    /// the first process ([`BoxProcesses::of_box`]). `None` for a hakoniwa
    /// box, whose stop reads it from [`Self::container_pid`].
    pub(crate) box_init: Option<(u32, u32)>,
}
