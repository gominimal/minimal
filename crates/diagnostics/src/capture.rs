//! Runs a command with a timeout and keeps only the most recent bytes of each output stream.
//!
//! On timeout the child is killed and the output captured so far returns inside the error.

use std::collections::VecDeque;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use tokio::io::AsyncReadExt as _;
use tokio::process::Command;

/// The output and exit status of a command.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct Capture {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Bytes dropped from the front of `stdout` because it exceeded the size cap.
    pub stdout_dropped: u64,
    pub stderr_dropped: u64,
    /// `None` when the child was killed before exiting (timeout).
    pub status: Option<ExitStatus>,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaptureError {
    #[error("spawning `{cmd}`")]
    Spawn {
        cmd: String,
        #[source]
        source: std::io::Error,
    },
    #[error("reading `{cmd}` output")]
    Io {
        cmd: String,
        #[source]
        source: std::io::Error,
    },
    /// The command outlived its deadline and was killed.
    #[error("`{cmd}` timed out after {timeout:?}")]
    Timeout {
        cmd: String,
        timeout: Duration,
        partial: Capture,
    },
    /// The command exited non-zero and wrote nothing to stdout.
    #[error("`{cmd}` exited unsuccessfully with no output")]
    NonZero { cmd: String },
}

/// Default per-stream size cap for [`command_capture`].
const DEFAULT_CAPTURE_CAP: usize = 8 * 1024 * 1024;

/// Retains only the most recent `cap` bytes and counts the bytes dropped. A [`VecDeque`] makes
/// eviction a front pop, where `Vec::drain(..excess)` would memmove the retained tail on every
/// chunk. The tail is kept because the collectors that need the cap filter for the newest lines.
struct Tail {
    cap: usize,
    buf: VecDeque<u8>,
    dropped: u64,
}

impl Tail {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            buf: VecDeque::new(),
            dropped: 0,
        }
    }

    fn extend(&mut self, bytes: &[u8]) {
        self.buf.extend(bytes);
        if self.buf.len() > self.cap {
            let excess = self.buf.len() - self.cap;
            self.buf.drain(..excess);
            self.dropped += excess as u64;
        }
    }
}

/// Runs `cmd args…` with stdin closed and captures its output, each stream bounded at
/// [`DEFAULT_CAPTURE_CAP`]. A child still running at `timeout` is killed, and `kill_on_drop`
/// kills it if this future is dropped first.
pub async fn command_capture(
    cmd: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Capture, CaptureError> {
    command_capture_capped(cmd, args, timeout, DEFAULT_CAPTURE_CAP).await
}

/// Like [`command_capture`] with `cap` bytes per stream.
pub async fn command_capture_capped(
    cmd: &str,
    args: &[&str],
    timeout: Duration,
    cap: usize,
) -> Result<Capture, CaptureError> {
    let spawn_err = |source| CaptureError::Spawn {
        cmd: cmd.to_string(),
        source,
    };
    let io_err = |source| CaptureError::Io {
        cmd: cmd.to_string(),
        source,
    };

    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(spawn_err)?;
    let mut stdout_pipe = child.stdout.take().expect("stdout was piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr was piped");

    let mut stdout = Tail::new(cap);
    let mut stderr = Tail::new(cap);
    let mut out_buf = [0u8; 8192];
    let mut err_buf = [0u8; 8192];
    let (mut out_done, mut err_done) = (false, false);
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    let status = loop {
        tokio::select! {
            _ = &mut deadline => {
                let _ = child.start_kill();
                return Err(CaptureError::Timeout {
                    cmd: cmd.to_string(),
                    timeout,
                    partial: Capture {
                        stdout: Vec::from(stdout.buf),
                        stderr: Vec::from(stderr.buf),
                        stdout_dropped: stdout.dropped,
                        stderr_dropped: stderr.dropped,
                        status: None,
                    },
                });
            }
            n = stdout_pipe.read(&mut out_buf), if !out_done => {
                let n = n.map_err(io_err)?;
                if n == 0 { out_done = true; } else { stdout.extend(&out_buf[..n]); }
            }
            n = stderr_pipe.read(&mut err_buf), if !err_done => {
                let n = n.map_err(io_err)?;
                if n == 0 { err_done = true; } else { stderr.extend(&err_buf[..n]); }
            }
            status = child.wait(), if out_done && err_done => {
                break status.map_err(io_err)?;
            }
        }
    };
    Ok(Capture {
        stdout: Vec::from(stdout.buf),
        stderr: Vec::from(stderr.buf),
        stdout_dropped: stdout.dropped,
        stderr_dropped: stderr.dropped,
        status: Some(status),
    })
}

/// stdout of `cmd args…` after a clean exit, or after a non-zero exit that still wrote to
/// stdout, as `lsof` and `ss` do. A silent non-zero exit is [`NonZero`](CaptureError::NonZero).
pub async fn command_stdout(
    cmd: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, CaptureError> {
    let capture = command_capture(cmd, args, timeout).await?;
    if capture.status.is_some_and(|s| s.success()) || !capture.stdout.is_empty() {
        Ok(String::from_utf8_lossy(&capture.stdout).into_owned())
    } else {
        Err(CaptureError::NonZero {
            cmd: cmd.to_string(),
        })
    }
}

/// First line of `cmd args…` stdout, or `None` when the command cannot run, fails or times out.
pub async fn first_stdout_line(cmd: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let capture = command_capture(cmd, args, timeout).await.ok()?;
    capture.status.is_some_and(|s| s.success()).then(|| {
        String::from_utf8_lossy(&capture.stdout)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn captures_stdout_stderr_and_status() {
        let cap = command_capture(
            "sh",
            &["-c", "echo out; echo err >&2; exit 3"],
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert_eq!(cap.stdout, b"out\n");
        assert_eq!(cap.stderr, b"err\n");
        assert_eq!(cap.status.unwrap().code(), Some(3));
    }

    #[tokio::test]
    async fn timeout_kills_the_child_and_retains_partial_output() {
        let err = command_capture(
            "sh",
            &["-c", "echo partial; sleep 30"],
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
        let CaptureError::Timeout { partial, .. } = err else {
            panic!("expected timeout, got: {err}");
        };
        assert_eq!(partial.stdout, b"partial\n", "pre-timeout output retained");
        assert_eq!(partial.status, None, "killed child has no exit status");
    }

    #[tokio::test]
    async fn size_cap_keeps_the_tail_and_reports_the_drop() {
        let cap = command_capture_capped(
            "sh",
            &["-c", "printf '0123456789%.0s' $(seq 1 100)"],
            Duration::from_secs(10),
            100,
        )
        .await
        .unwrap();
        assert_eq!(
            cap.stdout,
            b"0123456789".repeat(10),
            "kept the newest bytes"
        );
        assert_eq!(cap.stdout_dropped, 900, "reported the discarded bytes");
    }

    #[tokio::test]
    async fn size_cap_bounds_a_large_multi_read_stream_to_the_tail() {
        let cap = command_capture_capped(
            "sh",
            &["-c", "printf '0123456789%.0s' $(seq 1 20000)"],
            Duration::from_secs(10),
            5000,
        )
        .await
        .unwrap();
        assert_eq!(
            cap.stdout,
            b"0123456789".repeat(500),
            "kept the newest bytes"
        );
        assert_eq!(cap.stdout_dropped, 195_000, "reported the discarded bytes");
    }

    #[tokio::test]
    async fn missing_binary_is_a_spawn_error() {
        let err = command_capture("definitely-not-a-real-binary", &[], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CaptureError::Spawn { .. }), "got: {err}");
    }

    #[tokio::test]
    async fn command_stdout_keeps_output_from_a_nonzero_exit() {
        let out = command_stdout(
            "sh",
            &["-c", "echo listing; exit 1"],
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert_eq!(out, "listing\n");

        let err = command_stdout("sh", &["-c", "exit 1"], Duration::from_secs(10))
            .await
            .unwrap_err();
        assert!(matches!(err, CaptureError::NonZero { .. }), "got: {err}");
    }

    #[tokio::test]
    async fn first_stdout_line_takes_line_one_and_maps_failure_to_none() {
        let line = first_stdout_line(
            "sh",
            &["-c", "echo first; echo second"],
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(line.as_deref(), Some("first"));

        let failed = first_stdout_line("sh", &["-c", "exit 1"], Duration::from_secs(10)).await;
        assert_eq!(failed, None, "non-zero exit is None, not empty");
        let missing =
            first_stdout_line("definitely-not-a-real-binary", &[], Duration::from_secs(1)).await;
        assert_eq!(missing, None);
    }
}
