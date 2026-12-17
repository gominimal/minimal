//! Sends the records `mlog` queues for forwarding to the VM host over AF_VSOCK (CID 2), to the
//! port `MINIMAL_OTEL_FORWARD=vsock:<port>` names, because inside a microVM the daemon has no
//! network for telemetry.
//!
//! One dedicated thread owns the connection and writes each burst as length-delimited frames (a
//! 4-byte big-endian length, then the line). Nothing on the daemon's request paths waits on it:
//! the queue is bounded, and while the host is away records are dropped and counted. The spool
//! is written before any of this and is never affected.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

pub const RETRY_EVERY: Duration = Duration::from_secs(5);

/// A write that blocks this long is a host that stopped reading, and the connection is remade.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

const BURST_LINES: usize = 64;

static TAKEN: AtomicU64 = AtomicU64::new(0);
static SENT: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);
/// Of [`DROPPED`], the lines no frame could carry.
static UNFRAMEABLE: AtomicU64 = AtomicU64::new(0);
static CONNECTS: AtomicU64 = AtomicU64::new(0);

/// Start the sender, once, after `mlog::otel::init`. A no-op when that init forwards nothing or
/// the sender already runs.
pub fn start() {
    let Some(rx) = mlog::otel::take_forward_receiver() else {
        return;
    };
    let Some(mlog::otel::ForwardDestination::Vsock { port }) =
        std::env::var(mlog::otel::FORWARD_ENV)
            .ok()
            .and_then(|v| mlog::otel::ForwardDestination::parse(&v))
    else {
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("otel-forward".into())
        .spawn(move || run(rx, move || connect_vsock(port), RETRY_EVERY));
    match spawned {
        Ok(_) => tracing::info!(port, "telemetry forward: sending records to the VM host"),
        Err(error) => tracing::warn!(
            %error,
            "telemetry forward: cannot start the sender thread; records are not forwarded"
        ),
    }
}

/// Wait up to `timeout` for the sender to settle every record queued so far, so the daemon's
/// last spans are written before the VM goes down. Waits on settled, not taken, because the
/// sender counts a burst as taken before its write, and the `reboot(2)` after a drain on the
/// taken count would cut that write. Returns whether the queue drained.
pub fn drain(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let queued = mlog::otel::forward_queued();
        if settled() >= queued {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn settled() -> u64 {
    SENT.load(Ordering::Relaxed) + DROPPED.load(Ordering::Relaxed)
}

pub fn sent() -> u64 {
    SENT.load(Ordering::Relaxed)
}

/// Lines this sender dropped. The queue's own drops are `mlog::otel::forward_dropped`.
pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

fn connect_vsock(port: u32) -> io::Result<Box<dyn Write + Send>> {
    let stream = vsock::VsockStream::connect_with_cid_port(libc::VMADDR_CID_HOST, port)?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    Ok(Box::new(stream))
}

/// Returns when the queue's writers are gone. `connect` is a parameter so the loop is tested over
/// a socket pair.
pub(crate) fn run(
    rx: Receiver<String>,
    mut connect: impl FnMut() -> io::Result<Box<dyn Write + Send>>,
    retry: Duration,
) {
    let mut conn: Option<Box<dyn Write + Send>> = None;
    let mut next_try = Instant::now();
    let mut warned = false;
    while let Ok(first) = rx.recv() {
        let mut burst = vec![first];
        while burst.len() < BURST_LINES
            && let Ok(more) = rx.try_recv()
        {
            burst.push(more);
        }
        let n = burst.len() as u64;
        TAKEN.fetch_add(n, Ordering::Relaxed);
        if conn.is_none() && Instant::now() >= next_try {
            match connect() {
                Ok(c) => {
                    conn = Some(c);
                    warned = false;
                    let connects = CONNECTS.fetch_add(1, Ordering::Relaxed) + 1;
                    tracing::info!(
                        connects,
                        dropped = DROPPED.load(Ordering::Relaxed),
                        sent = SENT.load(Ordering::Relaxed),
                        "telemetry forward: connected to the VM host"
                    );
                }
                Err(error) => {
                    next_try = Instant::now() + retry;
                    if !warned {
                        warned = true;
                        tracing::warn!(
                            %error,
                            "telemetry forward: cannot reach the VM host; records are dropped \
                             until it answers (retried every {} s)",
                            retry.as_secs()
                        );
                    }
                }
            }
        }
        match conn.as_mut() {
            Some(w) => match write_frames(w, &burst) {
                Ok(skipped) => {
                    let skipped = skipped as u64;
                    SENT.fetch_add(n - skipped, Ordering::Relaxed);
                    if skipped > 0 {
                        DROPPED.fetch_add(skipped, Ordering::Relaxed);
                        let before = UNFRAMEABLE.fetch_add(skipped, Ordering::Relaxed);
                        if before == 0 {
                            tracing::warn!(
                                max_bytes = mlog::otel::FORWARD_MAX_FRAME_BYTES,
                                "telemetry forward: a record too long for one frame was dropped \
                                 (it stays in the guest's spool; later ones are counted only)"
                            );
                        }
                    }
                }
                Err(error) => {
                    conn = None;
                    next_try = Instant::now() + retry;
                    DROPPED.fetch_add(n, Ordering::Relaxed);
                    tracing::warn!(
                        %error,
                        connects = CONNECTS.load(Ordering::Relaxed),
                        dropped = DROPPED.load(Ordering::Relaxed),
                        "telemetry forward: the VM host connection failed; reconnecting in {} s",
                        retry.as_secs()
                    );
                }
            },
            None => {
                DROPPED.fetch_add(n, Ordering::Relaxed);
            }
        }
    }
}

/// Write `lines` as frames in one write. A line longer than `mlog::otel::FORWARD_MAX_FRAME_BYTES`
/// or empty is left out, because the host ends the connection on such a frame, which would cost
/// the burst and a [`RETRY_EVERY`] of records. Returns how many lines were left out.
pub(crate) fn write_frames(w: &mut impl Write, lines: &[String]) -> io::Result<usize> {
    let mut buf = Vec::with_capacity(lines.iter().map(|l| l.len() + 4).sum());
    let mut skipped = 0;
    for line in lines {
        let line = line.trim_end_matches(['\n', '\r']);
        let len = match u32::try_from(line.len()) {
            Ok(len) if !line.is_empty() && line.len() <= mlog::otel::FORWARD_MAX_FRAME_BYTES => len,
            _ => {
                skipped += 1;
                continue;
            }
        };
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(line.as_bytes());
    }
    if !buf.is_empty() {
        w.write_all(&buf)?;
        w.flush()?;
    }
    Ok(skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc::sync_channel;

    fn frames(mut bytes: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let (len, rest) = bytes.split_at(4);
            let n = u32::from_be_bytes(len.try_into().unwrap()) as usize;
            let (line, rest) = rest.split_at(n);
            out.push(String::from_utf8(line.to_vec()).unwrap());
            bytes = rest;
        }
        out
    }

    #[test]
    fn frames_are_length_prefixed_lines_without_the_newline() {
        let mut buf = Vec::new();
        let skipped = write_frames(
            &mut buf,
            &["{\"a\":1}\n".to_string(), "{\"b\":2}".to_string()],
        )
        .unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(buf[..4], 7u32.to_be_bytes());
        assert_eq!(frames(&buf), vec!["{\"a\":1}", "{\"b\":2}"]);
    }

    #[test]
    fn a_record_over_the_frame_bound_is_dropped_not_sent() {
        let max = mlog::otel::FORWARD_MAX_FRAME_BYTES;
        let at_bound = "x".repeat(max);
        let mut buf = Vec::new();
        let skipped = write_frames(
            &mut buf,
            &[
                "{\"a\":1}".to_string(),
                "y".repeat(max + 1),
                String::new(),
                "\n".to_string(),
                at_bound.clone(),
                "{\"b\":2}".to_string(),
            ],
        )
        .unwrap();
        assert_eq!(skipped, 3);
        assert_eq!(
            frames(&buf),
            vec!["{\"a\":1}".to_string(), at_bound, "{\"b\":2}".to_string()]
        );

        let mut buf = Vec::new();
        assert_eq!(write_frames(&mut buf, &["z".repeat(max + 1)]).unwrap(), 1);
        assert!(buf.is_empty());
    }

    #[test]
    fn the_sender_drops_while_the_host_is_away_and_reconnects() {
        let (tx, rx) = sync_channel::<String>(16);
        let (mut host, guest) = UnixStream::pair().unwrap();
        let (mut host2, guest2) = UnixStream::pair().unwrap();
        let ends = std::sync::Mutex::new(vec![Some(guest2), Some(guest)]);
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let (sent_before, dropped_before) = (sent(), dropped());
        std::thread::scope(|s| {
            s.spawn(|| {
                run(
                    rx,
                    || {
                        let n = attempts.fetch_add(1, Ordering::Relaxed);
                        if n == 0 {
                            return Err(io::Error::other("no host"));
                        }
                        let end = ends.lock().unwrap().pop().flatten();
                        end.map(|e| Box::new(e) as Box<dyn Write + Send>)
                            .ok_or_else(|| io::Error::other("no more ends"))
                    },
                    Duration::ZERO,
                );
            });
            tx.send("lost".into()).unwrap();
            while TAKEN.load(Ordering::Relaxed) == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            tx.send("one".into()).unwrap();
            let mut buf = [0u8; 7];
            host.read_exact(&mut buf).unwrap();
            assert_eq!(frames(&buf), vec!["one"]);
            drop(host);
            tx.send("two".into()).unwrap();
            while dropped() - dropped_before < 2 {
                std::thread::sleep(Duration::from_millis(5));
            }
            tx.send("three".into()).unwrap();
            let mut buf = [0u8; 9];
            host2.read_exact(&mut buf).unwrap();
            assert_eq!(frames(&buf), vec!["three"]);
            drop(tx);
        });
        assert_eq!(sent() - sent_before, 2);
        assert_eq!(dropped() - dropped_before, 2);
    }
}
