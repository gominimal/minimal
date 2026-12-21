//! The mirror collisions read on the VM host daemon's control socket: the request, the reply and
//! the client that the CLI uses to ask for the node's mirrored ports that collided with a holder
//! on the host.

use std::path::Path;
use std::time::Duration;

/// The host control socket's reads that the shared verb set does not carry. Each request line is
/// its verb alone.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum HostReadRequest {
    /// The node's mirrored ports that collided with a holder on the host.
    /// The reply is a [`MirrorCollisionsReply`].
    MirrorCollisions,
}

/// The reply to [`HostReadRequest::MirrorCollisions`]: the node's mirrored
/// ports that collided with a holder on the host, in ascending order. It
/// carries ports only, and no address, path or box name.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct MirrorCollisionsReply {
    /// The collided ports, in ascending order.
    pub mirror_collisions: Vec<u16>,
}

/// How long [`read_mirror_collisions`] waits for the whole exchange.
pub const MIRROR_COLLISIONS_TIMEOUT: Duration = Duration::from_secs(2);

/// Reads the node's collided mirror ports from the VM host daemon's control socket at
/// `sock_path`.
///
/// `None` when the socket is not there, the exchange fails or passes [`MIRROR_COLLISIONS_TIMEOUT`],
/// or the daemon answers with a refusal because it predates the verb.
pub async fn read_mirror_collisions(sock_path: &Path) -> Option<Vec<u16>> {
    use minimald_rpc::lines::{MAX_REPLY_LINE_BYTES, read_line, write_json_line};
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
    let exchange = async {
        let mut stream = tokio::net::UnixStream::connect(sock_path).await.ok()?;
        let mut request = Vec::new();
        write_json_line(&mut request, &HostReadRequest::MirrorCollisions).ok()?;
        stream.write_all(&request).await.ok()?;
        // One byte past the bound lets the shared reader tell a long line from a full one.
        let mut reply = Vec::new();
        tokio::io::BufReader::new((&mut stream).take(MAX_REPLY_LINE_BYTES as u64 + 1))
            .read_until(b'\n', &mut reply)
            .await
            .ok()?;
        let reply = read_line(&mut reply.as_slice(), MAX_REPLY_LINE_BYTES).ok()??;
        serde_json_lenient::from_str::<MirrorCollisionsReply>(reply.trim())
            .ok()
            .map(|reply| reply.mirror_collisions)
    };
    tokio::time::timeout(MIRROR_COLLISIONS_TIMEOUT, exchange)
        .await
        .ok()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    /// Serves one connection on `sock`: reads the request line, sends it back on the returned
    /// channel, and answers with `reply` unless it is `None`, in which case it holds the
    /// connection open without answering.
    fn serve_once(
        sock: &Path,
        reply: Option<&'static str>,
    ) -> tokio::sync::oneshot::Receiver<String> {
        let listener = tokio::net::UnixListener::bind(sock).expect("binds the test socket");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accepts");
            let mut stream = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            stream
                .read_line(&mut line)
                .await
                .expect("reads the request");
            let _ = tx.send(line);
            match reply {
                Some(reply) => stream
                    .get_mut()
                    .write_all(reply.as_bytes())
                    .await
                    .expect("writes the reply"),
                None => tokio::time::sleep(MIRROR_COLLISIONS_TIMEOUT * 2).await,
            }
        });
        rx
    }

    #[tokio::test]
    async fn mirror_read_sends_the_verb_and_returns_the_ports() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let sock = dir.path().join("control.sock");
        let request = serve_once(&sock, Some("{\"mirror_collisions\":[80,8080]}\n"));
        assert_eq!(read_mirror_collisions(&sock).await, Some(vec![80, 8080]));
        assert_eq!(
            request.await.expect("the server saw a request").trim(),
            "{\"verb\":\"mirror_collisions\"}"
        );
    }

    #[tokio::test]
    async fn mirror_read_is_none_without_a_socket() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        assert_eq!(
            read_mirror_collisions(&dir.path().join("absent.sock")).await,
            None
        );
    }

    #[tokio::test]
    async fn mirror_read_is_none_for_a_refusal() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let sock = dir.path().join("control.sock");
        let _request = serve_once(&sock, Some("{\"error\":\"unknown verb\"}\n"));
        assert_eq!(read_mirror_collisions(&sock).await, None);
    }

    #[tokio::test]
    async fn mirror_read_is_none_when_the_daemon_does_not_answer() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let sock = dir.path().join("control.sock");
        let _request = serve_once(&sock, None);
        let started = std::time::Instant::now();
        assert_eq!(read_mirror_collisions(&sock).await, None);
        assert!(started.elapsed() >= MIRROR_COLLISIONS_TIMEOUT);
    }
}
