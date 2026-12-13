//! The pipes of an entrypoint that runs without a terminal (see
//! [`super::LaunchSpec::runs_on_pipes`]), and the relay of their output to a task run.

use super::*;

/// How long the host leaves output in the pipes for the first task run to take, so the run
/// gets every byte.
pub(super) const FIRST_RELAY_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// A pipe gives no hangup when the process ends while another process holds its write end, so
/// the host loop polls for the entrypoint's exit.
pub(super) const PIPE_EXIT_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// A full relay stops the host reading the pipe, so the entrypoint waits on its own write.
const RELAY_CHUNKS: usize = 16;

const DRAIN_SEND_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) struct EntrypointIo {
    /// Only the first run that takes the streams gets it. Dropping it closes the entrypoint's
    /// stdin.
    pub(crate) stdin: Option<std::fs::File>,
    pub(crate) stdout: mpsc::Receiver<Vec<u8>>,
    pub(crate) stderr: mpsc::Receiver<Vec<u8>>,
}

pub(crate) enum EntrypointIoTake {
    Taken(EntrypointIo),
    OnTerminal,
    /// Another run still reads the streams. Only one run at a time takes them.
    Relayed,
    HostGone,
}

struct PipeRelay {
    stdout: mpsc::Sender<Vec<u8>>,
    stderr: mpsc::Sender<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PipeStream {
    Stdout,
    Stderr,
}

/// The host's side of the pipes. The stdout pipe is the host's `master`, so it is not here.
pub(super) struct HostPipes {
    stdin: Option<std::fs::File>,
    stderr: Option<AsyncFd<std::fs::File>>,
    pub(super) stdout_eof: bool,
    relay: Option<PipeRelay>,
    pub(super) first_relay_deadline: Option<tokio::time::Instant>,
}

impl HostPipes {
    /// # Errors
    ///
    /// When the stderr pipe cannot be set non-blocking or registered.
    pub(super) fn new(pipes: EntrypointPipes) -> io::Result<Self> {
        set_nonblocking(pipes.stderr.as_raw_fd())?;
        // SAFETY: the `AsyncFd` owns the `File` for its whole life, and
        // nothing reaches the `File` through it to close or replace its fd,
        // so the fd names the same pipe until it is dropped.
        let stderr = unsafe { AsyncFd::register(std::fs::File::from(pipes.stderr)) }?;
        Ok(Self {
            stdin: Some(std::fs::File::from(pipes.stdin)),
            stderr: Some(stderr),
            stdout_eof: false,
            relay: None,
            first_relay_deadline: Some(tokio::time::Instant::now() + FIRST_RELAY_WAIT),
        })
    }

    pub(super) fn holds_output(&self) -> bool {
        self.first_relay_deadline.is_some()
    }

    /// The relay's sender that has no free slot, if any. The host reads no pipe until a slot
    /// frees.
    pub(super) fn full_relay(&self) -> Option<mpsc::Sender<Vec<u8>>> {
        let relay = self.relay.as_ref()?;
        [&relay.stdout, &relay.stderr]
            .into_iter()
            .find(|tx| tx.capacity() == 0)
            .cloned()
    }

    pub(super) fn reads(&self) -> bool {
        !self.holds_output() && self.full_relay().is_none()
    }

    pub(super) fn stderr_to_read(&self) -> Option<&AsyncFd<std::fs::File>> {
        self.stderr.as_ref().filter(|_| self.reads())
    }

    pub(super) fn stderr_ended(&mut self) {
        self.stderr = None;
    }

    /// Closes the entrypoint's stdin when no run took the streams in time.
    pub(super) fn first_relay_missed(&mut self, session: &str) {
        self.first_relay_deadline = None;
        if self.relay.is_none() {
            self.stdin = None;
            tracing::info!(
                session,
                "no task run took the entrypoint's streams; its output goes to the box log only"
            );
        }
    }

    /// A run that went away closed its streams, and a later run takes them in its place.
    pub(super) fn take_io(&mut self) -> EntrypointIoTake {
        if self
            .relay
            .as_ref()
            .is_some_and(|relay| !relay.stdout.is_closed() || !relay.stderr.is_closed())
        {
            return EntrypointIoTake::Relayed;
        }
        let (stdout_tx, stdout) = mpsc::channel(RELAY_CHUNKS);
        let (stderr_tx, stderr) = mpsc::channel(RELAY_CHUNKS);
        self.relay = Some(PipeRelay {
            stdout: stdout_tx,
            stderr: stderr_tx,
        });
        self.first_relay_deadline = None;
        EntrypointIoTake::Taken(EntrypointIo {
            stdin: self.stdin.take(),
            stdout,
            stderr,
        })
    }

    /// The caller reads only while the relay has a free slot ([`Self::reads`]), so the send
    /// never waits.
    pub(super) fn relay(&mut self, stream: PipeStream, bytes: &[u8]) {
        let Some(relay) = self.relay.as_ref() else {
            return;
        };
        let tx = match stream {
            PipeStream::Stdout => &relay.stdout,
            PipeStream::Stderr => &relay.stderr,
        };
        if tx.try_send(bytes.to_vec()).is_err() {
            tracing::debug!("the task run stopped reading the entrypoint's output");
            self.relay = None;
        }
    }

    pub(super) fn relay_gone(&mut self) {
        self.relay = None;
    }

    /// Reads reach EOF or stop where a pipe has nothing more, because a process the entrypoint
    /// left behind can hold a write end.
    pub(super) async fn drain(&mut self, stdout: &AsyncFd<std::fs::File>, log: &mut BoxOutputLog) {
        let mut buf = vec![0u8; 8 * 1024];
        for stream in [PipeStream::Stdout, PipeStream::Stderr] {
            loop {
                let fd = match stream {
                    PipeStream::Stdout if !self.stdout_eof => stdout,
                    PipeStream::Stderr => match self.stderr.as_ref() {
                        Some(fd) => fd,
                        None => break,
                    },
                    PipeStream::Stdout => break,
                };
                let n = match fd.get_ref().read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                log.write(&buf[..n]);
                if let Some(relay) = self.relay.as_ref() {
                    let tx = match stream {
                        PipeStream::Stdout => &relay.stdout,
                        PipeStream::Stderr => &relay.stderr,
                    };
                    if tx
                        .send_timeout(buf[..n].to_vec(), DRAIN_SEND_WAIT)
                        .await
                        .is_err()
                    {
                        self.relay = None;
                    }
                }
            }
        }
        self.relay = None;
        self.stdin = None;
    }
}

/// `Ok` with no bytes is EOF.
pub(super) async fn read_ready(fd: &AsyncFd<std::fs::File>) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 8 * 1024];
    loop {
        let mut guard = fd.readable().await?;
        match guard.try_io(|fd| fd.get_ref().read(&mut buf)) {
            Ok(Ok(n)) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Ok(Err(e)) => return Err(e),
            Err(_would_block) => {}
        }
    }
}
