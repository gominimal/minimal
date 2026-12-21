//! The client for the network switch's HTTP control API (`/services/forwarder/*`,
//! `/services/dns/*`), over any byte stream: a unix control socket on the host, or the vsock
//! shuttle from inside a VM.
//!
//! One request runs on one fresh connection. The request carries no `Connection: close`, and the
//! client reads the answer framed by its `Content-Length` instead of reading to EOF, then drops
//! the stream. On the KVM libkrun `add_vsock_port2(listen=false)` shuttle a server-initiated close
//! drops the answer bytes still buffered, so the server must never be the side that closes first.

use std::future::Future;
use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Upper bound on the bytes buffered from one answer. An answer is a status line, a few headers
/// and a short body, so 64 KiB is far above any legitimate one.
pub const MAX_ANSWER: usize = 64 * 1024;

/// One answer from the switch: its HTTP status and the body its `Content-Length` framed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The HTTP status code.
    pub status: u16,
    /// The body bytes, at most [`MAX_ANSWER`] of them.
    pub body: Vec<u8>,
}

impl Answer {
    /// Whether the status is 2xx.
    #[must_use]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The body as text, with invalid UTF-8 replaced and surrounding whitespace trimmed.
    #[must_use]
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).trim().to_owned()
    }
}

/// The bytes of a `POST` of the JSON `body` to `path`.
#[must_use]
pub fn request_bytes(path: &str, body: &[u8]) -> Vec<u8> {
    build_request(path, body, "")
}

/// The bytes of a `POST` of the JSON `body` to `path` whose head asks the server to close the
/// connection after its answer. Use it only on a stream where a server close keeps the answer,
/// such as the switch's unix control socket on the host, never on the vsock shuttle.
#[must_use]
pub fn closing_request_bytes(path: &str, body: &[u8]) -> Vec<u8> {
    build_request(path, body, "Connection: close\r\n")
}

fn build_request(path: &str, body: &[u8], extra_headers: &str) -> Vec<u8> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n{extra_headers}\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
}

/// Opens a connection with `connect`, posts the JSON `body` to `path` on it, and reads the
/// answer. `bound` limits the whole exchange, the connect included, so a switch that accepts the
/// connection and then stalls cannot hold the caller.
///
/// A non-2xx status is an [`Answer`], not an error: the caller decides what each refusal means.
///
/// # Errors
///
/// Returns [`io::ErrorKind::TimedOut`] when no whole answer arrived within `bound`, and the
/// error of [`exchange`] or of `connect` otherwise.
pub async fn post<S, C>(connect: C, path: &str, body: &[u8], bound: Duration) -> io::Result<Answer>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: Future<Output = io::Result<S>>,
{
    let request = request_bytes(path, body);
    tokio::time::timeout(bound, async {
        let mut stream = connect.await?;
        exchange(&mut stream, &request).await
    })
    .await
    .map_err(|_elapsed| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("the switch did not answer POST {path} within {bound:?}"),
        )
    })?
}

/// Writes `request` to `stream` and reads one whole answer from it.
///
/// It neither shuts the write side down nor reads to EOF: either one waits on, or prompts, a
/// server close, which loses the buffered answer on the vsock shuttle.
///
/// # Errors
///
/// Returns the stream's I/O error, or an error when the stream closed before any byte came
/// back, the head outgrew [`MAX_ANSWER`], or the status line is malformed.
pub async fn exchange<S>(stream: &mut S, request: &[u8]) -> io::Result<Answer>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request).await?;
    read_answer(stream).await
}

/// Reads one answer from `stream`: the head, then the body its `Content-Length` names. A body
/// longer than [`MAX_ANSWER`] is cut at that size.
///
/// # Errors
///
/// Returns the stream's I/O error, or an error when the stream closed before any byte came
/// back, the head outgrew [`MAX_ANSWER`], or the status line is malformed.
pub async fn read_answer<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Answer> {
    let mut answer = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    let head_end = loop {
        if let Some(at) = answer.windows(4).position(|window| window == b"\r\n\r\n") {
            break Some(at + 4);
        }
        if answer.len() >= MAX_ANSWER {
            return Err(io::Error::other(
                "the switch's answer exceeded the size cap before its head ended",
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            // A VM host's egress gate refuses a request it does not admit by closing with no
            // answer, the same as a switch that went away.
            if answer.is_empty() {
                return Err(io::Error::other(
                    "the control connection closed before any answer came back",
                ));
            }
            break None;
        }
        answer.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    let status = status_code(&answer)?;
    let Some(head_end) = head_end else {
        return Ok(Answer {
            status,
            body: Vec::new(),
        });
    };
    let length = content_length(answer.get(..head_end).unwrap_or_default())
        .unwrap_or(0)
        .min(MAX_ANSWER);
    let body_end = head_end + length;
    while answer.len() < body_end {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        answer.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    let body = answer
        .get(head_end..body_end.min(answer.len()))
        .unwrap_or_default()
        .to_vec();
    Ok(Answer { status, body })
}

fn status_code(answer: &[u8]) -> io::Result<u16> {
    let line = answer
        .split(|&byte| byte == b'\r' || byte == b'\n')
        .next()
        .unwrap_or_default();
    std::str::from_utf8(line)
        .ok()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            io::Error::other(format!(
                "malformed switch status line: {:?}",
                String::from_utf8_lossy(line)
            ))
        })
}

fn content_length(head: &[u8]) -> Option<usize> {
    std::str::from_utf8(head).ok()?.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serves `chunks` one write at a time on the far end of a duplex stream, after reading the
    /// request, and keeps the stream open until the client drops its end.
    fn serve(chunks: Vec<&'static [u8]>) -> tokio::io::DuplexStream {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut request = vec![0u8; 1024];
            let _ = server.read(&mut request).await;
            for chunk in chunks {
                server.write_all(chunk).await.unwrap();
                server.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
            let mut rest = [0u8; 64];
            while server.read(&mut rest).await.is_ok_and(|n| n > 0) {}
        });
        client
    }

    #[tokio::test]
    async fn control_request_reads_one_whole_answer() {
        let stream = serve(vec![
            b"HTTP/1.1 500 Internal Server Error\r\nconte",
            b"nt-length:  14\r\n\r\nalready ",
            b"bound!",
            b"TRAILING BYTES",
        ]);
        let answer = post(
            async { Ok(stream) },
            "/services/forwarder/expose",
            b"{}",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(answer.status, 500);
        assert_eq!(answer.body, b"already bound!");
        assert!(!answer.is_success());
    }

    #[tokio::test]
    async fn control_request_reads_a_success_with_no_body() {
        let stream = serve(vec![b"HTTP/1.1 200 OK\r\n\r\n"]);
        let answer = post(async { Ok(stream) }, "/x", b"{}", Duration::from_secs(5))
            .await
            .unwrap();
        assert!(answer.is_success());
        assert!(answer.body.is_empty());
    }

    #[tokio::test]
    async fn control_request_says_the_connection_closed_before_an_answer() {
        let (mut client, server) = tokio::io::duplex(4096);
        drop(server);
        let error = read_answer(&mut client).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "the control connection closed before any answer came back"
        );
    }

    #[tokio::test]
    async fn control_request_rejects_a_malformed_status_line() {
        let stream = serve(vec![b"not http\r\n\r\n"]);
        let error = post(async { Ok(stream) }, "/x", b"{}", Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("malformed switch status line"));
    }

    #[tokio::test]
    async fn control_request_times_out_on_a_switch_that_never_answers() {
        let (client, _server) = tokio::io::duplex(4096);
        let error = post(
            async { Ok(client) },
            "/services/forwarder/expose",
            b"{}",
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            error.to_string(),
            "the switch did not answer POST /services/forwarder/expose within 50ms"
        );
    }

    #[test]
    fn request_bytes_carry_the_length_and_no_close() {
        let request = String::from_utf8(request_bytes("/p", b"{\"a\":1}")).unwrap();
        assert!(request.starts_with("POST /p HTTP/1.1\r\n"));
        assert!(request.contains("Content-Length: 7\r\n"));
        assert!(!request.to_ascii_lowercase().contains("connection: close"));
        assert!(request.ends_with("\r\n\r\n{\"a\":1}"));
    }

    #[test]
    fn control_request_closing_head_differs_only_by_its_close_header() {
        let closing = String::from_utf8(closing_request_bytes("/p", b"{\"a\":1}")).unwrap();
        assert_eq!(
            closing,
            "POST /p HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: 7\r\nConnection: close\r\n\r\n{\"a\":1}"
        );
        let plain = String::from_utf8(request_bytes("/p", b"{\"a\":1}")).unwrap();
        assert_eq!(closing.replace("Connection: close\r\n", ""), plain);
    }
}
