//! Reading a blocking source, such as this process's stdin, on a thread of
//! its own, so that async code can end while a read of it is still pending.

use tokio::io::{AsyncRead, ReadBuf};

/// A boxed body for a reader thread.
pub(crate) type ReaderThread = Box<dyn FnOnce() + Send + 'static>;

/// Starts a reader thread named `name`.
pub(crate) fn spawn_named(name: &str, body: ReaderThread) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(body)
        .map(drop)
}

/// Reads `source` on a thread of its own and hands the bytes to async code.
///
/// Not `tokio::io::stdin()`: that reads on the runtime's blocking pool, where
/// a read cannot be cancelled, and the runtime's shutdown waits for it. When
/// the daemon ends a channel before git has sent anything (a fetch, clone or
/// `ls-remote` of a session that has no repository), git keeps our stdin open
/// while it waits for our stdout to close, so a pool read never returns and
/// the helper never exits: the command hangs after the notice is printed.
/// `min proxy` is in the same place when the daemon closes the socket or the
/// proxy's owner is gone: ssh holds its stdin open and silent until the
/// proxy's stdout closes. A plain thread is not waited for, so the process
/// ends when `main` returns.
///
/// `spawn` starts the thread (usually [`spawn_named`]). If it
/// fails, so does this: the reader would otherwise report end of file at once.
pub(crate) fn read_on_thread<S, F>(mut source: S, spawn: F) -> std::io::Result<ThreadReader>
where
    S: std::io::Read + Send + 'static,
    F: FnOnce(ReaderThread) -> std::io::Result<()>,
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
            // The receiver is gone once the reader's owner is done with it.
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
pub(crate) struct ThreadReader {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_spawn(body: ReaderThread) -> std::io::Result<()> {
        spawn_named("thread-reader-test", body)
    }

    /// A read that never returns (the writer holds the pipe open while it
    /// waits for our stdout, as git and ssh do) must not keep the runtime,
    /// and so the process, from ending. The control does the same read on the runtime's
    /// blocking pool, as `tokio::io::stdin()` does, and shows that shutdown
    /// waits for it.
    #[test]
    fn a_pending_read_does_not_hold_runtime_shutdown() {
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
            let mut input = read_on_thread(reader, test_spawn).unwrap();
            tokio::spawn(async move {
                let mut byte = [0u8; 1];
                let _ = input.read(&mut byte).await;
            });
            tokio::time::sleep(settle).await;
        });
        assert!(
            drops_within(rt, std::time::Duration::from_secs(10)),
            "shutdown waited for a pending read"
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
            test_spawn,
        )
        .unwrap();
        let mut got = Vec::new();
        input.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"capabilities\n\n");
    }
}
