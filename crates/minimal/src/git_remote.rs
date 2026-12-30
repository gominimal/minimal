//! `git-remote-min`: the git remote-helper mode of the `min` binary.
//!
//! Invoked with the basename `git-remote-min`, the binary speaks the [gitremote-helpers] line
//! protocol on stdio instead of the normal CLI. Only the `connect` capability is supported: it
//! opens an SSH exec channel to minimald over its UDS and bridges git's pack protocol across it.
//!
//! [gitremote-helpers]: https://git-scm.com/docs/gitremote-helpers

use std::process::ExitCode;

use anyhow::{Context as _, bail};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _};

use crate::thread_reader::{ReaderThread, ThreadReader, read_on_thread, spawn_named};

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

/// git invokes helpers as `git-remote-min <remote-name> <url>`, so the URL (`min://<session>`) is
/// the second argument.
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

/// Starts the thread that reads the helper's input.
fn spawn_input_thread(body: ReaderThread) -> std::io::Result<()> {
    spawn_named("git-remote-min-input", body)
}

/// [`read_on_thread`] for `run`, with the error git's user sees if the
/// thread cannot start. Without the thread the helper has no input at all,
/// so it must fail rather than read that as git closing the conversation.
fn open_input<S, F>(source: S, spawn: F) -> Result<ThreadReader, anyhow::Error>
where
    S: std::io::Read + Send + 'static,
    F: FnOnce(ReaderThread) -> std::io::Result<()>,
{
    read_on_thread(source, spawn).context("git-remote-min could not start reading git's input")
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

/// Per the `connect` contract, a blank line acknowledges the established connection, then stdio
/// carries the pack protocol until the remote service exits.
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
    // git asks a `connect` helper only for the two pack services. Anything else is refused rather
    // than forwarded as an arbitrary command string.
    if !matches!(service, "git-upload-pack" | "git-receive-pack") {
        bail!("unsupported connect service {service:?}");
    }

    // git invokes the helper without any of our flags, so the no-flags `GlobalArgs` apply.
    let mut global = crate::GlobalArgs::default();
    crate::hosts::resolve_default_provider(&mut global)?;
    crate::hosts::read_provider_alias(&mut global);
    crate::ensure_daemon(&global)?;
    let mut client = crate::connect_daemon(&global).await?;
    let channel = client
        .open_exec_channel(&format!("{service} {url}"))
        .await
        .with_context(|| format!("start {service} for {url} (does the session exist?)"))?;

    output.write_all(b"\n").await.context("ack connect")?;
    output.flush().await.context("ack connect")?;

    let exit_status = bridge(channel, input, output).await?;
    Ok(ExitCode::from(u8::try_from(exit_status).unwrap_or(1)))
}

/// EOF on `input` half-closes the channel so the remote service sees end-of-input. Returns the
/// remote exit status, or 0 if the server reported none.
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
    // Both results are dropped: the remote side may close the channel before consuming all input
    // (an early pack-protocol error), and that surfaces through the channel loop below.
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
    // The pump can only be parked on an input read whose result no longer matters.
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

    /// If the input thread cannot start, `run`'s input fails with a plain
    /// message and the OS error, instead of a reader at end of file (which
    /// `drive_protocol` takes as git finishing, so the helper exited 0).
    /// The spawner stands in for `std::thread::Builder::spawn` failing.
    #[test]
    fn input_thread_that_cannot_start_is_an_error() {
        let refuse = |_body: ReaderThread| -> std::io::Result<()> {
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
