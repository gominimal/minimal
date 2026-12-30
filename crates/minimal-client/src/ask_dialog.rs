//! A raw-mode Allow/Deny selector drawn on the real terminal while the attach's relay is
//! suspended.
//!
//! The selector waits on the terminal and the subscription at once, because a prompt library that
//! owns its read loop cannot be torn down when another attach answers first. [`TtyDialogIo`]
//! restores the termios when dropped, on every exit path.

use std::io::{IsTerminal as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use nix::fcntl::OFlag;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::stat::Mode;
use nix::sys::termios::{SetArg, Termios, cfmakeraw, tcgetattr, tcsetattr};

/// The ask dialog's question. It must match `minimald::box_runtime::ASK_PROMPT`, which the e2e pty
/// driver looks for.
pub const ASK_DIALOG_PROMPT: &str = "Allow the publish to the host?";

const ASK_DIALOG_HELP: &str = "[Enter picks; Esc or Ctrl-C denies]";

/// How long the reader waits for the rest of a split escape sequence. A raw-mode read returns as
/// soon as any byte is queued, so an arrow key's `\x1b[B` can arrive as a lone ESC and then its
/// tail. A real Escape press has nothing behind it, so this window tells the two apart.
const ESCAPE_BURST_WINDOW_MS: u16 = 100;
/// The most bytes joined into one event while waiting out an escape sequence's tail. A longer
/// sequence is not a key.
const ESCAPE_BURST_WINDOW_BYTES: usize = 64;

/// How a dialog ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskDialogEnd {
    Answered(minimald_rpc::AskAnswer),
    /// The host took the ask away first, so nothing is recorded.
    Dismissed,
}

/// One thing the dialog waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogEvent {
    /// One read's bytes, with the tail of a split escape sequence joined on when it arrived inside
    /// [`ESCAPE_BURST_WINDOW_MS`].
    Keys(Vec<u8>),
    Dismissed,
    InputClosed,
}

/// The dialog's terminal and dismissal source.
pub trait DialogIo {
    /// Block until the next event. Keys come before a dismissal that is ready at the same time,
    /// because an Enter already pressed is an answer.
    ///
    /// # Errors
    ///
    /// Reading the terminal or the subscription failed.
    fn next_event(&mut self) -> std::io::Result<DialogEvent>;

    /// Write `bytes` to the terminal.
    ///
    /// # Errors
    ///
    /// Writing the terminal failed.
    fn draw(&mut self, bytes: &[u8]) -> std::io::Result<()>;
}

/// Deny is listed first and highlighted initially, in the native dialog's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Choice {
    #[default]
    Deny,
    Allow,
}

impl Choice {
    const ALL: [Self; 2] = [Self::Deny, Self::Allow];

    fn label(self) -> &'static str {
        match self {
            Self::Deny => "Deny",
            Self::Allow => "Allow",
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Deny => Self::Allow,
            Self::Allow => Self::Deny,
        }
    }

    fn answer(self) -> minimald_rpc::AskAnswer {
        match self {
            Self::Deny => minimald_rpc::AskAnswer::No,
            Self::Allow => minimald_rpc::AskAnswer::Yes,
        }
    }
}

/// Tracks which choice is highlighted.
#[derive(Debug, Default)]
pub struct AskSelector {
    highlighted: Choice,
}

impl AskSelector {
    /// Feed the bytes of one terminal read. `Some` is the answer the keys end the dialog with:
    /// Enter picks the highlighted choice, and Ctrl-C, Ctrl-D and a lone Escape deny. The reader
    /// joins split sequences, so an ESC alone here is a pressed Escape. Arrow keys move the
    /// highlight and other keys are ignored.
    #[must_use]
    pub fn feed(&mut self, keys: &[u8]) -> Option<minimald_rpc::AskAnswer> {
        match keys {
            [] => None,
            [b'\r' | b'\n', ..] => Some(self.highlighted.answer()),
            [0x03 | 0x04, ..] | [0x1b] => Some(minimald_rpc::AskAnswer::No),
            // An arrow key, CSI or SS3 form: with two choices every direction toggles.
            [0x1b, b'[' | b'O', b'A'..=b'D', rest @ ..] => {
                self.highlighted = self.highlighted.other();
                self.feed(rest)
            }
            [_, rest @ ..] => self.feed(rest),
        }
    }

    fn frame(&self, lead_in: &str) -> String {
        let choices = Choice::ALL.map(|choice| {
            let marker = if choice == self.highlighted { ">" } else { " " };
            format!("{marker} {}", choice.label())
        });
        [
            lead_in.to_string(),
            format!("? {ASK_DIALOG_PROMPT}"),
            choices.join("\r\n"),
            ASK_DIALOG_HELP.to_string(),
        ]
        .join("\r\n")
    }
}

/// Erase a frame with `lines` line breaks, drawn with the cursor at the end of its last line,
/// leaving the cursor at the start of its first line.
fn erase(lines: usize) -> String {
    match lines {
        0 => "\r\x1b[J".to_string(),
        up => format!("\r\x1b[{up}A\x1b[J"),
    }
}

fn breaks(frame: &str) -> usize {
    frame.matches('\n').count()
}

/// Run the selector over `io` until it is answered or dismissed. A closed input is a no.
///
/// # Errors
///
/// The terminal or the subscription failed. The frame is erased on a best-effort basis first.
pub fn run_selector(io: &mut impl DialogIo, lead_in: &str) -> std::io::Result<AskDialogEnd> {
    let mut selector = AskSelector::default();
    let mut frame = selector.frame(lead_in);
    io.draw(format!("\r\n{frame}").as_bytes())?;
    loop {
        let event = match io.next_event() {
            Ok(event) => event,
            Err(error) => {
                // Already failing: the read error is the one worth
                // reporting, so a failed erase is not.
                let _ = io.draw(erase(breaks(&frame)).as_bytes());
                return Err(error);
            }
        };
        let answer = match event {
            DialogEvent::Dismissed => {
                io.draw(erase(breaks(&frame)).as_bytes())?;
                return Ok(AskDialogEnd::Dismissed);
            }
            DialogEvent::InputClosed => Some(minimald_rpc::AskAnswer::No),
            DialogEvent::Keys(keys) => selector.feed(&keys),
        };
        let next = match answer {
            Some(answer) => {
                let chosen = match answer {
                    minimald_rpc::AskAnswer::Yes => Choice::Allow,
                    _ => Choice::Deny,
                };
                format!("{lead_in}\r\n? {ASK_DIALOG_PROMPT} {}\r\n", chosen.label())
            }
            None => selector.frame(lead_in),
        };
        io.draw(format!("{}{next}", erase(breaks(&frame))).as_bytes())?;
        if let Some(answer) = answer {
            return Ok(AskDialogEnd::Answered(answer));
        }
        frame = next;
    }
}

/// Watches the subscription for the dismissal of one ask. Every other line read is held, in order,
/// for the serving loop.
pub struct AskWatch<'a> {
    ask_id: minimald_rpc::AskId,
    subscription: &'a mut std::io::BufReader<std::os::unix::net::UnixStream>,
    held: &'a mut std::collections::VecDeque<String>,
}

impl<'a> AskWatch<'a> {
    pub(crate) fn new(
        ask_id: minimald_rpc::AskId,
        subscription: &'a mut std::io::BufReader<std::os::unix::net::UnixStream>,
        held: &'a mut std::collections::VecDeque<String>,
    ) -> Self {
        Self {
            ask_id,
            subscription,
            held,
        }
    }

    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        use std::os::fd::AsFd as _;
        self.subscription.get_ref().as_fd()
    }

    /// Whether bytes already read off the socket are waiting. A poll of the socket would not see
    /// them.
    pub(crate) fn has_buffered(&self) -> bool {
        !self.subscription.buffer().is_empty()
    }

    /// Read one line. `true` when it ends this dialog: the dismissal of this ask, or the
    /// subscription ending. Any other line is held.
    pub(crate) fn take_line(&mut self) -> bool {
        use std::io::BufRead as _;
        let mut line = String::new();
        match self.subscription.read_line(&mut line) {
            Ok(0) | Err(_) => return true,
            Ok(_) => {}
        }
        if is_dismissal_of(&line, self.ask_id) {
            return true;
        }
        self.held.push_back(line);
        false
    }

    /// Block until the host dismisses this ask or the subscription ends.
    pub fn wait_dismissed(&mut self) {
        while !self.take_line() {}
    }
}

pub(crate) fn is_dismissal_of(line: &str, ask_id: minimald_rpc::AskId) -> bool {
    matches!(
        serde_json_lenient::from_str(line.trim()),
        Ok(minimald_rpc::BoxControlReply::PendingAskDismissed { ask_id: id, .. }) if id == ask_id
    )
}

/// The real terminal in raw mode, plus the ask's subscription. Dropping it restores the termios
/// it found.
pub struct TtyDialogIo<'w, 'a> {
    input: OwnedFd,
    output: std::fs::File,
    saved: Termios,
    watch: &'w mut AskWatch<'a>,
}

impl<'w, 'a> TtyDialogIo<'w, 'a> {
    /// Put `input` into raw mode, draw on `output`, and watch `watch` for the ask's dismissal.
    ///
    /// # Errors
    ///
    /// `input` is not a terminal, or its termios could not be set.
    pub fn new(
        input: OwnedFd,
        output: OwnedFd,
        watch: &'w mut AskWatch<'a>,
    ) -> Result<Self, nix::Error> {
        let saved = tcgetattr(&input)?;
        let mut raw = saved.clone();
        cfmakeraw(&mut raw);
        tcsetattr(&input, SetArg::TCSANOW, &raw)?;
        Ok(Self {
            input,
            output: std::fs::File::from(output),
            saved,
            watch,
        })
    }

    /// Picks the terminal by the same rule as crossterm and the relay.
    fn real_fds() -> Option<(OwnedFd, OwnedFd)> {
        let input = if std::io::stdin().is_terminal() {
            std::io::stdin().as_fd().try_clone_to_owned().ok()?
        } else {
            nix::fcntl::open(
                "/dev/tty",
                OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .ok()?
        };
        let output = if std::io::stderr().is_terminal() {
            std::io::stderr().as_fd().try_clone_to_owned().ok()?
        } else {
            input.try_clone().ok()?
        };
        Some((input, output))
    }

    /// Wait out [`ESCAPE_BURST_WINDOW_MS`] for the tail of a split escape sequence. `true` when
    /// the terminal has bytes by the window's end. A dismissal that lands inside the window stays
    /// queued, so an answer in the keys already read is still recorded.
    fn wait_out_escape_burst(&mut self) -> bool {
        let mut fds = [PollFd::new(self.input.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, ESCAPE_BURST_WINDOW_MS) {
            Ok(_) | Err(nix::Error::EINTR) => {}
            // A failed poll leaves the bytes already read as the event.
            Err(_) => return false,
        }
        fds[0]
            .revents()
            .is_some_and(|r| r.intersects(PollFlags::POLLIN))
    }

    /// Finish a read that ended inside an escape sequence by waiting the burst window for the
    /// rest. A tail that never comes leaves the bytes read as the event, so a lone ESC is a deny.
    fn finish_escape_head(&mut self, mut keys: Vec<u8>) -> std::io::Result<DialogEvent> {
        while keys.len() < ESCAPE_BURST_WINDOW_BYTES && self.wait_out_escape_burst() {
            let mut tail = [0u8; 64];
            match nix::unistd::read(&self.input, &mut tail) {
                Ok(m) if m > 0 => {
                    keys.extend(keep(&tail, m));
                    if !ends_in_escape_sequence(&keys) {
                        return Ok(DialogEvent::Keys(keys));
                    }
                }
                // A closed input has nothing behind what was read.
                Ok(_) | Err(nix::Error::EIO) => break,
                // The window closed, a signal landed, or a spurious wake:
                // the bytes already read are the honest event.
                Err(nix::Error::EINTR | nix::Error::EAGAIN) => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(DialogEvent::Keys(keys))
    }
}

/// The first `n` bytes of `buf`, without the panic of `&buf[..n]`.
fn keep(buf: &[u8], n: usize) -> Vec<u8> {
    buf.iter().take(n).copied().collect()
}

/// Whether a read ended inside an escape sequence: it holds an ESC whose final byte has not
/// arrived.
fn ends_in_escape_sequence(keys: &[u8]) -> bool {
    // The ESC that matters is the last one: a key before it is already complete.
    let Some(esc) = keys.iter().rposition(|&byte| byte == 0x1b) else {
        return false;
    };
    let mut after = keys.iter().skip(esc + 1);
    match after.next() {
        None => true,
        // CSI or SS3: collecting while every byte after the introducer is a parameter or
        // intermediate one (0x20..=0x3f). The final byte (0x40..=0x7e) ends the sequence.
        Some(b'[' | b'O') => after.all(|byte| matches!(byte, 0x20..=0x3f)),
        // Any other ESC is complete the moment it is read.
        Some(_) => false,
    }
}

impl Drop for TtyDialogIo<'_, '_> {
    fn drop(&mut self) {
        if let Err(error) = tcsetattr(&self.input, SetArg::TCSANOW, &self.saved) {
            tracing::warn!(%error, "the ask dialog could not restore the terminal's termios");
        }
    }
}

impl DialogIo for TtyDialogIo<'_, '_> {
    fn next_event(&mut self) -> std::io::Result<DialogEvent> {
        loop {
            // Lines already read off the socket never wake a poll.
            if self.watch.has_buffered() {
                if self.watch.take_line() {
                    return Ok(DialogEvent::Dismissed);
                }
                continue;
            }
            let (keys_ready, watch_ready) = {
                let ready = PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR;
                let mut fds = [
                    PollFd::new(self.input.as_fd(), PollFlags::POLLIN),
                    PollFd::new(self.watch.as_fd(), PollFlags::POLLIN),
                ];
                match poll(&mut fds, PollTimeout::NONE) {
                    Ok(_) => {}
                    Err(nix::Error::EINTR) => continue,
                    Err(error) => return Err(error.into()),
                }
                let is_ready = |fd: &PollFd<'_>| fd.revents().is_some_and(|r| r.intersects(ready));
                (is_ready(&fds[0]), is_ready(&fds[1]))
            };
            if keys_ready {
                let mut buf = [0u8; 64];
                match nix::unistd::read(&self.input, &mut buf) {
                    Ok(0) => return Ok(DialogEvent::InputClosed),
                    Ok(n) => {
                        let keys = keep(&buf, n);
                        if ends_in_escape_sequence(&keys) {
                            return self.finish_escape_head(keys);
                        }
                        return Ok(DialogEvent::Keys(keys));
                    }
                    Err(nix::Error::EINTR | nix::Error::EAGAIN) => continue,
                    // A pty whose other end closed reads EIO.
                    Err(nix::Error::EIO) => return Ok(DialogEvent::InputClosed),
                    Err(error) => return Err(error.into()),
                }
            }
            if watch_ready && self.watch.take_line() {
                return Ok(DialogEvent::Dismissed);
            }
        }
    }

    fn draw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.output.write_all(bytes)?;
        self.output.flush()
    }
}

/// The dialog's lead-in line. Control characters are dropped from the box name so it cannot drive
/// the terminal.
#[must_use]
pub fn ask_dialog_lead_in(offer: &minimald_rpc::PendingAskOffer) -> String {
    let name: String = offer.name.chars().filter(|c| !c.is_control()).collect();
    format!(
        "{name} asks to publish port {}/{}.",
        offer.port, offer.proto
    )
}

/// Render the ask dialog on the real terminal until it is answered or `watch` sees the ask
/// dismissed. No terminal at all is recorded as no-tty, and a terminal that fails mid-dialog is a
/// no.
#[must_use]
pub fn render_ask_dialog(
    offer: &minimald_rpc::PendingAskOffer,
    watch: &mut AskWatch<'_>,
) -> AskDialogEnd {
    let Some((input, output)) = TtyDialogIo::real_fds() else {
        return AskDialogEnd::Answered(minimald_rpc::AskAnswer::NoTty);
    };
    let mut io = match TtyDialogIo::new(input, output, watch) {
        Ok(io) => io,
        Err(error) => {
            tracing::warn!(%error, "the ask dialog could not take the terminal");
            return AskDialogEnd::Answered(minimald_rpc::AskAnswer::NoTty);
        }
    };
    run_selector(&mut io, &ask_dialog_lead_in(offer)).unwrap_or_else(|error| {
        tracing::warn!(%error, "the ask dialog failed; treated as no");
        AskDialogEnd::Answered(minimald_rpc::AskAnswer::No)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use minimald_rpc::AskAnswer;
    use std::collections::VecDeque;
    use std::io::Read as _;

    struct Scripted {
        events: VecDeque<DialogEvent>,
        screen: Vec<u8>,
    }

    impl Scripted {
        fn new(events: impl IntoIterator<Item = DialogEvent>) -> Self {
            Self {
                events: events.into_iter().collect(),
                screen: Vec::new(),
            }
        }

        fn screen(&self) -> String {
            String::from_utf8_lossy(&self.screen).into_owned()
        }
    }

    impl DialogIo for Scripted {
        fn next_event(&mut self) -> std::io::Result<DialogEvent> {
            self.events
                .pop_front()
                .ok_or_else(|| std::io::Error::other("the script ran out"))
        }

        fn draw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
            self.screen.extend_from_slice(bytes);
            Ok(())
        }
    }

    const DOWN: &[u8] = b"\x1b[B";
    const LEAD_IN: &str = "web asks to publish port 3000/tcp.";

    #[test]
    fn keys_map_to_answers() {
        let answer = |keys: &[u8]| AskSelector::default().feed(keys);
        assert_eq!(
            answer(b"\r"),
            Some(AskAnswer::No),
            "Deny is highlighted first"
        );
        assert_eq!(answer(b"\x1b[B\r"), Some(AskAnswer::Yes));
        assert_eq!(answer(b"\x1bOB\r"), Some(AskAnswer::Yes), "SS3 arrows move");
        assert_eq!(answer(b"\x1b[B\x1b[A\r"), Some(AskAnswer::No));
        assert_eq!(answer(b"\x03"), Some(AskAnswer::No), "Ctrl-C denies");
        assert_eq!(answer(b"\x04"), Some(AskAnswer::No), "Ctrl-D denies");
        assert_eq!(answer(b"\x1b"), Some(AskAnswer::No), "Escape denies");
        assert_eq!(answer(b"\x1b[B"), None, "a move alone answers nothing");
        assert_eq!(answer(b"yx"), None, "other keys are ignored");
    }

    #[test]
    fn reads_ending_inside_an_escape_sequence() {
        let ends = |keys: &[u8]| ends_in_escape_sequence(keys);
        assert!(ends(b"\x1b"), "a lone ESC waits for a tail");
        assert!(ends(b"\x1b["), "CSI waits for its final byte");
        assert!(ends(b"\x1bO"), "SS3 waits for its final byte");
        assert!(ends(b"\x1b[1;"), "parameters wait for the final byte");
        assert!(ends(b"a\x1b"), "only the last ESC matters");
        assert!(!ends(b"\x1b[B"), "a complete arrow key waits for nothing");
        assert!(!ends(b"\x1bOB"), "a complete SS3 key waits for nothing");
        assert!(!ends(b""), "an empty read waits for nothing");
        assert!(!ends(b"a"), "a plain key waits for nothing");
        assert!(
            ends(b"\x1b\x1b"),
            "the last ESC is a head, and waits for its tail"
        );
        assert!(
            !ends(b"\x1b\x1b[B"),
            "an earlier ESC does not hold a complete key open"
        );
    }

    #[test]
    fn answered_dialog_leaves_the_chosen_line() {
        let mut io = Scripted::new([
            DialogEvent::Keys(DOWN.to_vec()),
            DialogEvent::Keys(b"\r".to_vec()),
        ]);
        let end = run_selector(&mut io, LEAD_IN).unwrap();
        assert_eq!(end, AskDialogEnd::Answered(AskAnswer::Yes));
        let screen = io.screen();
        assert!(
            screen.contains("> Allow"),
            "the move redrew the highlight: {screen:?}"
        );
        assert!(
            screen.ends_with(&format!(
                "\x1b[J{LEAD_IN}\r\n? {ASK_DIALOG_PROMPT} Allow\r\n"
            )),
            "the frame is replaced by the answer: {screen:?}"
        );
    }

    #[test]
    fn answer_read_before_a_dismissal_stands() {
        let mut io = Scripted::new([DialogEvent::Keys(b"\r".to_vec()), DialogEvent::Dismissed]);
        assert_eq!(
            run_selector(&mut io, LEAD_IN).unwrap(),
            AskDialogEnd::Answered(AskAnswer::No)
        );
    }

    #[test]
    fn closed_input_is_a_no() {
        let mut io = Scripted::new([DialogEvent::InputClosed]);
        assert_eq!(
            run_selector(&mut io, LEAD_IN).unwrap(),
            AskDialogEnd::Answered(AskAnswer::No)
        );
    }

    #[test]
    fn dismissal_before_an_answer_erases_the_dialog() {
        let mut io = Scripted::new([DialogEvent::Keys(DOWN.to_vec()), DialogEvent::Dismissed]);
        assert_eq!(
            run_selector(&mut io, LEAD_IN).unwrap(),
            AskDialogEnd::Dismissed
        );
        let screen = io.screen();
        // The frame is five lines: lead-in, question, two choices, help.
        assert!(
            screen.ends_with("\r\x1b[4A\x1b[J"),
            "the last thing drawn erases the whole frame: {screen:?}"
        );
    }

    #[test]
    fn failed_read_erases_the_dialog() {
        let mut io = Scripted::new([]);
        assert!(run_selector(&mut io, LEAD_IN).is_err());
        assert!(io.screen().ends_with("\r\x1b[4A\x1b[J"));
    }

    /// A pty pair standing in for the user's terminal.
    struct Pty {
        master: std::fs::File,
        slave: OwnedFd,
        screen: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl Pty {
        fn new() -> Self {
            let pty = nix::pty::openpty(None, None).unwrap();
            let master = std::fs::File::from(pty.master);
            let screen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut reader = master.try_clone().unwrap();
            let sink = std::sync::Arc::clone(&screen);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = reader.read(&mut buf)
                    && n > 0
                {
                    sink.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            });
            Self {
                master,
                slave: pty.slave,
                screen,
            }
        }

        fn type_bytes(&self, bytes: &[u8]) {
            (&self.master).write_all(bytes).unwrap();
        }

        fn termios(&self) -> Termios {
            tcgetattr(&self.slave).unwrap()
        }

        fn dialog(
            &self,
            ask_id: minimald_rpc::AskId,
            subscription: std::os::unix::net::UnixStream,
        ) -> std::io::Result<AskDialogEnd> {
            let mut subscription = std::io::BufReader::new(subscription);
            let mut held = VecDeque::new();
            let mut watch = AskWatch::new(ask_id, &mut subscription, &mut held);
            let mut io = TtyDialogIo::new(
                self.slave.try_clone().unwrap(),
                self.slave.try_clone().unwrap(),
                &mut watch,
            )
            .unwrap();
            run_selector(&mut io, LEAD_IN)
        }
    }

    fn dismissal(ask_id: minimald_rpc::AskId) -> Vec<u8> {
        let mut line =
            serde_json_lenient::to_string(&minimald_rpc::BoxControlReply::PendingAskDismissed {
                ask_id,
                dismissed: true,
            })
            .unwrap();
        line.push('\n');
        line.into_bytes()
    }

    fn ask_id() -> minimald_rpc::AskId {
        serde_json_lenient::from_str("\"9f1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e\"").unwrap()
    }

    /// The local modes the dialog sets and restores. `PENDIN` is left out because the kernel
    /// raises it when input typed in one mode is still queued at a mode change.
    fn lflags(t: &Termios) -> nix::sys::termios::LocalFlags {
        t.local_flags - nix::sys::termios::LocalFlags::PENDIN
    }

    #[test]
    fn tty_answer_restores_termios() {
        let pty = Pty::new();
        let before = pty.termios();
        let (_host, subscription) = std::os::unix::net::UnixStream::pair().unwrap();
        pty.type_bytes(b"\x1b[B\r");
        let end = pty.dialog(ask_id(), subscription).unwrap();
        assert_eq!(end, AskDialogEnd::Answered(AskAnswer::Yes));
        assert_eq!(lflags(&pty.termios()), lflags(&before), "termios restored");
    }

    #[test]
    fn tty_dismissal_before_answer_tears_down() {
        let pty = Pty::new();
        let before = pty.termios();
        let (mut host, subscription) = std::os::unix::net::UnixStream::pair().unwrap();
        let id = ask_id();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            host.write_all(&dismissal(id)).unwrap();
            host
        });
        let end = pty.dialog(id, subscription).unwrap();
        assert_eq!(end, AskDialogEnd::Dismissed);
        assert_eq!(lflags(&pty.termios()), lflags(&before), "termios restored");
        drop(writer.join());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !String::from_utf8_lossy(&pty.screen.lock().unwrap()).ends_with("\x1b[J") {
            assert!(
                std::time::Instant::now() < deadline,
                "the erase reached the screen"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn tty_answer_racing_dismissal_is_kept() {
        let pty = Pty::new();
        let (mut host, subscription) = std::os::unix::net::UnixStream::pair().unwrap();
        let id = ask_id();
        host.write_all(&dismissal(id)).unwrap();
        pty.type_bytes(b"\x1b[B\r");
        // Both are queued before the dialog first polls.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let end = pty.dialog(id, subscription).unwrap();
        assert_eq!(end, AskDialogEnd::Answered(AskAnswer::Yes));
    }

    #[test]
    fn tty_arrow_key_split_across_reads_still_moves() {
        let pty = std::sync::Arc::new(Pty::new());
        let (_host, subscription) = std::os::unix::net::UnixStream::pair().unwrap();
        let typist = {
            let sh = std::sync::Arc::clone(&pty);
            std::thread::spawn(move || {
                sh.type_bytes(b"\x1b");
                std::thread::sleep(std::time::Duration::from_millis(30));
                sh.type_bytes(b"[B\r");
            })
        };
        let end = pty.dialog(ask_id(), subscription).unwrap();
        assert_eq!(
            end,
            AskDialogEnd::Answered(AskAnswer::Yes),
            "the split arrow reached Allow and Enter answered"
        );
        drop(typist.join());
    }

    #[test]
    fn tty_lone_escape_denies_after_the_burst_window() {
        let pty = Pty::new();
        let (_host, subscription) = std::os::unix::net::UnixStream::pair().unwrap();
        pty.type_bytes(b"\x1b");
        let start = std::time::Instant::now();
        let end = pty.dialog(ask_id(), subscription).unwrap();
        let took = start.elapsed();
        assert_eq!(end, AskDialogEnd::Answered(AskAnswer::No));
        assert!(
            took >= std::time::Duration::from_millis(u64::from(ESCAPE_BURST_WINDOW_MS)),
            "the window was waited out before the deny: {took:?}"
        );
        assert!(
            took < std::time::Duration::from_millis(10 * u64::from(ESCAPE_BURST_WINDOW_MS)),
            "the deny did not wait a second window: {took:?}"
        );
    }

    #[test]
    fn other_asks_dismissal_is_held() {
        let other: minimald_rpc::AskId =
            serde_json_lenient::from_str("\"0123456789abcdef0123456789abcdef\"").unwrap();
        let (mut host, subscription) = std::os::unix::net::UnixStream::pair().unwrap();
        host.write_all(&dismissal(other)).unwrap();
        host.write_all(&dismissal(ask_id())).unwrap();
        let mut subscription = std::io::BufReader::new(subscription);
        let mut held = VecDeque::new();
        let mut watch = AskWatch::new(ask_id(), &mut subscription, &mut held);
        assert!(
            !watch.take_line(),
            "another ask's dismissal is not this one's"
        );
        assert!(watch.take_line(), "this ask's dismissal ends the dialog");
        assert_eq!(held.len(), 1);
    }
}
