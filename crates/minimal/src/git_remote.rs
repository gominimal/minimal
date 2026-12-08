//! `git-remote-min`: the git remote-helper mode of the `min` binary.
//!
//! When the binary is invoked with the basename `git-remote-min` (a symlink
//! to, or copy of, `min`), it speaks the [gitremote-helpers] line protocol on
//! stdio instead of the normal CLI, letting `git push min://<session>` reach
//! a session's workspace. Only the `connect` capability is supported: on
//! `connect <service>` we open an SSH exec channel to minimald over its UDS —
//! the same `russh` transport every other CLI codepath uses — and bridge
//! git's pack-protocol conversation across it, with no external `ssh` or
//! `socat` involved.
//!
//! [gitremote-helpers]: https://git-scm.com/docs/gitremote-helpers

use std::process::ExitCode;

use anyhow::{Context as _, bail};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf,
};

/// Whether this process was invoked as the git remote helper: argv[0]'s
/// basename is `git-remote-min`.
pub fn invoked_as_remote_helper() -> bool {
    std::env::args_os()
        .next()
        .is_some_and(|argv0| is_remote_helper_name(std::path::Path::new(&argv0)))
}

fn is_remote_helper_name(argv0: &std::path::Path) -> bool {
    argv0.file_name() == Some(std::ffi::OsStr::new("git-remote-min"))
}

/// Run the remote helper. `args` are the process arguments after argv[0]:
/// git invokes helpers as `git-remote-min <remote-name> <url>`, so the URL
/// (`min://<session>`) is the second argument.
///
/// Returns the exit code to terminate with — for a `connect`ed service,
/// the remote process's exit status.
pub async fn run(args: &[String]) -> Result<ExitCode, anyhow::Error> {
    let url = args
        .get(1)
        .map(String::as_str)
        .context("usage: git-remote-min <remote-name> <url>")?;

    let mut input = tokio::io::BufReader::new(open_input(std::io::stdin(), spawn_input_thread)?);
    let mut output = tokio::io::stdout();

    let Some(service) = drive_protocol(&mut input, &mut output).await? else {
        return Ok(ExitCode::SUCCESS);
    };
    connect_and_bridge(&service, url, input, output).await
}

/// A boxed body for the thread that reads the helper's input.
type InputThread = Box<dyn FnOnce() + Send + 'static>;

/// Starts the thread that reads the helper's input.
fn spawn_input_thread(body: InputThread) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("git-remote-min-input".into())
        .spawn(body)
        .map(drop)
}

/// [`read_on_thread`] for `run`, with the error git's user sees if the
/// thread cannot start. Without the thread the helper has no input at all,
/// so it must fail rather than read that as git closing the conversation.
fn open_input<S, F>(source: S, spawn: F) -> Result<ThreadReader, anyhow::Error>
where
    S: std::io::Read + Send + 'static,
    F: FnOnce(InputThread) -> std::io::Result<()>,
{
    read_on_thread(source, spawn).context("git-remote-min could not start reading git's input")
}

/// Reads `source` on a thread of its own and hands the bytes to async code.
///
/// Not `tokio::io::stdin()`: that reads on the runtime's blocking pool, where
/// a read cannot be cancelled, and the runtime's shutdown waits for it. When
/// the daemon ends a channel before git has sent anything (a fetch, clone or
/// `ls-remote` of a session that has no repository), git keeps our stdin open
/// while it waits for our stdout to close, so a pool read never returns and
/// the helper never exits: the command hangs after the notice is printed. A
/// plain thread is not waited for, so the process ends when `main` returns.
///
/// `spawn` starts the thread ([`spawn_input_thread`] outside tests). If it
/// fails, so does this: the reader would otherwise report end of file at once.
fn read_on_thread<S, F>(mut source: S, spawn: F) -> std::io::Result<ThreadReader>
where
    S: std::io::Read + Send + 'static,
    F: FnOnce(InputThread) -> std::io::Result<()>,
{
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let reader = move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let chunk = match source.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => Ok(buf[..n].to_vec()),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => Err(e),
            };
            let failed = chunk.is_err();
            // The receiver is gone once the helper is done with its input.
            if tx.blocking_send(chunk).is_err() || failed {
                break;
            }
        }
    };
    spawn(Box::new(reader))?;
    Ok(ThreadReader {
        rx,
        pending: Vec::new(),
        pos: 0,
    })
}

/// The async end of [`read_on_thread`]: end of file when the thread ends.
struct ThreadReader {
    rx: tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    pending: Vec<u8>,
    pos: usize,
}

impl AsyncRead for ThreadReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.pos == this.pending.len() {
            match std::task::ready!(this.rx.poll_recv(cx)) {
                Some(Ok(chunk)) => {
                    this.pending = chunk;
                    this.pos = 0;
                }
                Some(Err(e)) => return std::task::Poll::Ready(Err(e)),
                None => return std::task::Poll::Ready(Ok(())),
            }
        }
        let n = out.remaining().min(this.pending.len() - this.pos);
        out.put_slice(&this.pending[this.pos..this.pos + n]);
        this.pos += n;
        std::task::Poll::Ready(Ok(()))
    }
}

/// Drive the line-oriented phase of the helper protocol until git either
/// finishes (EOF or a blank line) or asks to `connect`. Returns the
/// requested service name on `connect <service>`, `None` on an orderly
/// finish without a connect.
async fn drive_protocol<R, W>(
    input: &mut R,
    output: &mut W,
) -> Result<Option<String>, anyhow::Error>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let n = input
            .read_line(&mut line)
            .await
            .context("read remote-helper command")?;
        if n == 0 {
            return Ok(None);
        }
        match line.trim_end_matches(['\r', '\n']) {
            "capabilities" => {
                output
                    .write_all(b"connect\n\n")
                    .await
                    .context("write capabilities")?;
                output.flush().await.context("flush capabilities")?;
            }
            "" => return Ok(None),
            cmd => match cmd.strip_prefix("connect ") {
                Some(service) => return Ok(Some(service.to_string())),
                None => bail!("unsupported remote-helper command {cmd:?} (only `connect`)"),
            },
        }
    }
}

/// Open an exec channel to minimald for `<service> <url>` and bridge git's
/// stdio conversation across it, per the `connect` contract: a blank line
/// acknowledges the established connection, then stdio carries the pack
/// protocol until the remote service exits.
async fn connect_and_bridge<R, W>(
    service: &str,
    url: &str,
    input: R,
    mut output: W,
) -> Result<ExitCode, anyhow::Error>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    // git only ever asks a `connect` helper for the two pack services;
    // refuse anything else rather than forward an arbitrary command string.
    if !matches!(service, "git-upload-pack" | "git-receive-pack") {
        bail!("unsupported connect service {service:?}");
    }

    // Same daemon path as the normal CLI — autospawn if it isn't running,
    // then connect. git invokes the helper without any of our flags, so the
    // no-flags `GlobalArgs` are the right ones, with the provider every
    // flagless `min` command resolves.
    let mut global = crate::GlobalArgs::default();
    crate::hosts::resolve_default_provider(&mut global)?;
    crate::hosts::read_provider_alias(&mut global);
    crate::ensure_daemon(&global)?;
    let mut client = crate::connect_daemon(&global).await?;
    let channel = client
        .open_exec_channel(&format!("{service} {url}"))
        .await
        .with_context(|| format!("start {service} for {url} (does the session exist?)"))?;

    // Blank line: connection established. From here on stdio belongs to
    // git's pack-protocol conversation with the remote service.
    output.write_all(b"\n").await.context("ack connect")?;
    output.flush().await.context("ack connect")?;

    let exit_status = bridge(channel, input, output).await?;
    Ok(ExitCode::from(u8::try_from(exit_status).unwrap_or(1)))
}

/// Bridge stdio to an exec channel: `input` streams into the channel (with
/// EOF half-closing it so the remote service sees end-of-input), while
/// channel data and extended data stream to `output` and stderr. Returns
/// the remote exit status, or 0 if the server reported none.
async fn bridge<R, W>(
    mut channel: russh::Channel<russh::client::Msg>,
    mut input: R,
    mut output: W,
) -> Result<u32, anyhow::Error>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let mut to_channel = channel.make_writer();
    // Both results are deliberately dropped: the remote side may close the
    // channel before consuming all our input (e.g. an early pack-protocol
    // error), and that surfaces through the channel loop below, not here.
    let pump = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut input, &mut to_channel).await;
        let _ = to_channel.shutdown().await;
    });

    let mut stderr = tokio::io::stderr();
    let mut exit_status = 0;
    while let Some(msg) = channel.wait().await {
        match msg {
            russh::ChannelMsg::Data { data } => {
                output
                    .write_all(&data)
                    .await
                    .context("write remote stdout")?;
                output.flush().await.context("flush remote stdout")?;
            }
            russh::ChannelMsg::ExtendedData { data, ext: 1 } => {
                stderr
                    .write_all(&data)
                    .await
                    .context("write remote stderr")?;
                stderr.flush().await.context("flush remote stderr")?;
            }
            russh::ChannelMsg::ExitStatus { exit_status: code } => exit_status = code,
            _ => {}
        }
    }
    // The channel is closed; the pump can only be parked on an input read
    // whose result no longer matters.
    pump.abort();
    Ok(exit_status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_name_matches_symlink_and_copy_basenames() {
        assert!(is_remote_helper_name(std::path::Path::new(
            "git-remote-min"
        )));
        assert!(is_remote_helper_name(std::path::Path::new(
            "/usr/local/bin/git-remote-min"
        )));
        assert!(!is_remote_helper_name(std::path::Path::new("min")));
        assert!(!is_remote_helper_name(std::path::Path::new(
            "/usr/local/bin/min"
        )));
        assert!(!is_remote_helper_name(std::path::Path::new(
            "git-remote-minx"
        )));
    }

    #[tokio::test]
    async fn capabilities_advertises_connect_only() {
        let mut input = &b"capabilities\n\n"[..];
        let mut output = Vec::new();
        let service = drive_protocol(&mut input, &mut output).await.unwrap();
        assert_eq!(service, None);
        assert_eq!(output, b"connect\n\n");
    }

    #[tokio::test]
    async fn connect_returns_the_requested_service() {
        let mut input = &b"capabilities\nconnect git-receive-pack\n"[..];
        let mut output = Vec::new();
        let service = drive_protocol(&mut input, &mut output).await.unwrap();
        assert_eq!(service.as_deref(), Some("git-receive-pack"));
    }

    #[tokio::test]
    async fn eof_without_connect_finishes_cleanly() {
        let mut input = &b""[..];
        let mut output = Vec::new();
        let service = drive_protocol(&mut input, &mut output).await.unwrap();
        assert_eq!(service, None);
        assert!(output.is_empty());
    }

    #[tokio::test]
    async fn unsupported_command_is_an_error() {
        let mut input = &b"list\n"[..];
        let mut output = Vec::new();
        let err = drive_protocol(&mut input, &mut output)
            .await
            .expect_err("`list` is not a supported command");
        assert!(
            err.to_string()
                .contains("unsupported remote-helper command")
        );
    }

    /// A read of git's end that never returns (git holds the pipe open while
    /// it waits for our stdout) must not keep the runtime, and so the
    /// helper, from ending. The control does the same read on the runtime's
    /// blocking pool, as `tokio::io::stdin()` does, and shows that shutdown
    /// waits for it.
    #[test]
    fn a_pending_input_read_does_not_hold_the_helper_open() {
        use tokio::io::AsyncReadExt as _;

        /// Whether dropping `rt` finishes within `limit`.
        fn drops_within(rt: tokio::runtime::Runtime, limit: std::time::Duration) -> bool {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                drop(rt);
                let _ = done_tx.send(());
            });
            done_rx.recv_timeout(limit).is_ok()
        }
        fn runtime() -> tokio::runtime::Runtime {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap()
        }
        let settle = std::time::Duration::from_millis(100);

        let (reader, writer) = std::io::pipe().unwrap();
        let rt = runtime();
        rt.block_on(async {
            let mut input = read_on_thread(reader, spawn_input_thread).unwrap();
            tokio::spawn(async move {
                let mut byte = [0u8; 1];
                let _ = input.read(&mut byte).await;
            });
            tokio::time::sleep(settle).await;
        });
        assert!(
            drops_within(rt, std::time::Duration::from_secs(10)),
            "shutdown waited for a read of the helper's input"
        );
        drop(writer);

        // Control: the blocking-pool read holds shutdown until the pipe ends.
        let (mut reader, writer) = std::io::pipe().unwrap();
        let rt = runtime();
        rt.block_on(async {
            tokio::task::spawn_blocking(move || {
                let mut byte = [0u8; 1];
                let _ = std::io::Read::read(&mut reader, &mut byte);
            });
            tokio::time::sleep(settle).await;
        });
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(rt);
            let _ = done_tx.send(());
        });
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_millis(500))
                .is_err(),
            "control: shutdown did not wait for a blocking-pool read"
        );
        drop(writer);
        done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("control: shutdown ends once the pipe closes");
    }

    /// Bytes reach the async side in order, then end of file.
    #[tokio::test]
    async fn read_on_thread_passes_bytes_then_eof() {
        use tokio::io::AsyncReadExt as _;
        let mut input = read_on_thread(
            std::io::Cursor::new(b"capabilities\n\n".to_vec()),
            spawn_input_thread,
        )
        .unwrap();
        let mut got = Vec::new();
        input.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"capabilities\n\n");
    }

    /// If the input thread cannot start, `run`'s input fails with a plain
    /// message and the OS error, instead of a reader at end of file (which
    /// `drive_protocol` takes as git finishing, so the helper exited 0).
    /// The spawner stands in for `std::thread::Builder::spawn` failing.
    #[test]
    fn input_thread_that_cannot_start_is_an_error() {
        let refuse = |_body: InputThread| -> std::io::Result<()> {
            Err(std::io::Error::other("thread limit reached"))
        };
        let Err(err) = open_input(std::io::Cursor::new(b"capabilities\n\n".to_vec()), refuse)
        else {
            panic!("a reader without its thread was returned");
        };
        let shown = format!("{err:#}");
        assert!(
            shown.contains("could not start reading git's input"),
            "{shown}"
        );
        assert!(shown.contains("thread limit reached"), "{shown}");
    }

    /// `connect` with a service outside the two git pack services must be
    /// refused before anything is sent to the daemon.
    #[tokio::test]
    async fn arbitrary_connect_service_is_refused() {
        let err = connect_and_bridge("rm -rf /", "min://x", tokio::io::empty(), Vec::new())
            .await
            .expect_err("non-git service must be refused");
        assert!(err.to_string().contains("unsupported connect service"));
    }
}
