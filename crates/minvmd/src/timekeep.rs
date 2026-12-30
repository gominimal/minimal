//! Host half of `minimald`'s `guest::run_timekeep_listener`: a thread that writes the host wall
//! clock to the guest over a vsock stream so a host suspend does not leave the guest clock frozen.
//!
//! libkrun's timesync worker sends AF_VSOCK datagrams, which the generic upstream guest kernel
//! cannot receive, so the guest listens on a stream and the host dials in. libkrun registers vsock
//! ports only by UDS path before `krun_start_enter`, so the channel is a socket file on disk.
//! The registration is `listen = true`: libkrun binds the host UDS and bridges each accepted
//! connection to the guest listener.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Duplicates `minimald`'s `guest::TIMEKEEP_PORT`, because minvmd does not depend on that crate.
/// Keep the two in step.
pub const VSOCK_TIMEKEEP_PORT: u32 = 7351;

/// The guest ignores an update it is already within 80 ms of.
const HEARTBEAT: Duration = Duration::from_secs(60);

/// Bounds how long a guest stays frozen after the host wakes, and is the retry interval while the
/// bridge or guest listener is not up.
const TICK: Duration = Duration::from_secs(5);

const CLOCK_JUMP_THRESHOLD: Duration = Duration::from_secs(1);

/// The socket sits beside the minimald bridge socket, in a dir [`crate::sock::prepare_socket_dir`]
/// creates with mode 0700.
///
/// # Errors
///
/// Propagates [`crate::sock::resolve_uds_path`]'s error.
pub fn resolve_timekeep_sock() -> io::Result<PathBuf> {
    Ok(timekeep_sock_beside(&crate::sock::resolve_uds_path()?))
}

fn timekeep_sock_beside(uds: &Path) -> PathBuf {
    uds.parent()
        .unwrap_or_else(|| Path::new("."))
        .join("timekeep.sock")
}

/// On macOS [`Instant`] is `mach_absolute_time`, which does not advance while the machine sleeps,
/// so a suspend shows up as a large wall delta against a near-zero monotonic one.
fn clock_jumped(monotonic: Duration, wall: Duration) -> bool {
    wall.abs_diff(monotonic) > CLOCK_JUMP_THRESHOLD
}

/// A clock jump is detected from one tick's deltas, so if the send that follows it fails, the next
/// tick sees no jump. `jump_pending` keeps the post-wake correction retrying instead of waiting
/// for the next heartbeat.
fn update_due(last_sent: Option<Instant>, now: Instant, jump_pending: bool) -> bool {
    jump_pending || last_sent.is_none_or(|sent| now.duration_since(sent) >= HEARTBEAT)
}

/// Nanoseconds since the Unix epoch, as the guest decodes it with `u64::from_le_bytes`. `None`
/// for a clock before the epoch or past year 2554.
fn stamp_nanos(now: SystemTime) -> Option<u64> {
    u64::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_nanos()).ok()
}

/// Spawn this before `krun_start_enter`, which never returns. The thread finds no socket for the
/// first tens of seconds and retries every [`TICK`]. It runs until libkrun `exit()`s the process,
/// so the returned handle is safe to drop.
///
/// # Errors
///
/// Propagates the OS error if the thread cannot be spawned.
pub fn spawn(sock: PathBuf) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("timekeep".to_string())
        .spawn(move || run(&sock))
}

/// A dead connection can cost one update, because libkrun accepts on the host UDS before it knows
/// whether the guest port is listening. Updates carry absolute time, so the next one repairs it.
fn run(sock: &Path) {
    let mut conn: Option<std::os::unix::net::UnixStream> = None;
    let mut last_monotonic = Instant::now();
    let mut last_wall = SystemTime::now();
    // `None` until the guest has taken an update, so every tick is due until then.
    let mut last_sent: Option<Instant> = None;
    // Stays set until an update is delivered (see `update_due`).
    let mut jump_pending = false;
    let mut announced = false;

    loop {
        std::thread::sleep(TICK);
        let (monotonic, wall) = (Instant::now(), SystemTime::now());
        // A wall clock that ran backwards is a jump.
        let jumped = match wall.duration_since(last_wall) {
            Ok(elapsed_wall) => {
                clock_jumped(monotonic.duration_since(last_monotonic), elapsed_wall)
            }
            Err(_) => true,
        };
        (last_monotonic, last_wall) = (monotonic, wall);
        jump_pending |= jumped;

        if !update_due(last_sent, monotonic, jump_pending) {
            continue;
        }
        let Some(stamp) = stamp_nanos(wall) else {
            tracing::warn!("host wall clock is not representable; skipping the time update");
            continue;
        };

        if conn.is_none() {
            match std::os::unix::net::UnixStream::connect(sock) {
                // A bridge that accepts but never drains would otherwise block `write_all` for
                // the life of the VM.
                Ok(stream) => match stream.set_write_timeout(Some(TICK)) {
                    Ok(()) => conn = Some(stream),
                    Err(e) => {
                        tracing::debug!(error = %e, "cannot bound the timekeep send; redialling");
                        continue;
                    }
                },
                Err(e) => {
                    tracing::debug!(sock = %sock.display(), error = %e, "timekeep bridge not up yet");
                    continue;
                }
            }
        }
        let stream = conn.as_mut().expect("connected just above");

        use std::io::Write as _;
        match stream
            .write_all(&stamp.to_le_bytes())
            .and_then(|()| stream.flush())
        {
            Ok(()) => {
                last_sent = Some(monotonic);
                jump_pending = false;
                if !announced {
                    announced = true;
                    tracing::info!(sock = %sock.display(), "sending host time updates to the guest");
                } else {
                    tracing::trace!(stamp, jumped, "sent a host time update");
                }
            }
            Err(e) => {
                tracing::debug!(error = %e, "timekeep connection failed; redialling");
                conn = None;
                announced = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timekeep_port_is_distinct_from_the_other_vsock_ports() {
        assert_ne!(VSOCK_TIMEKEEP_PORT, crate::cmd::VSOCK_MARKER_PORT);
        assert_ne!(VSOCK_TIMEKEEP_PORT, crate::sock::VSOCK_BRIDGE_PORT);
        assert_ne!(VSOCK_TIMEKEEP_PORT, crate::net::VSOCK_GVPROXY_SHUTTLE_PORT);
    }

    #[test]
    fn timekeep_sock_sits_beside_the_bridge_socket() {
        let uds = std::path::Path::new("/run/user/1000/minimal/ssh.sock");
        assert_eq!(
            timekeep_sock_beside(uds),
            PathBuf::from("/run/user/1000/minimal/timekeep.sock")
        );
    }

    #[test]
    fn a_tick_where_both_clocks_advanced_together_is_not_a_jump() {
        assert!(!clock_jumped(TICK, TICK));
        assert!(!clock_jumped(TICK, TICK + Duration::from_millis(200)));
        assert!(!clock_jumped(TICK + Duration::from_millis(200), TICK));
    }

    #[test]
    fn a_wall_clock_that_outran_the_monotonic_one_is_a_jump() {
        assert!(clock_jumped(
            Duration::from_millis(20),
            Duration::from_secs(3600)
        ));
        assert!(clock_jumped(
            Duration::from_secs(3600),
            Duration::from_millis(20)
        ));
    }

    #[test]
    fn an_update_is_due_on_the_heartbeat_and_while_a_jump_is_outstanding() {
        let now = Instant::now();
        let recent = now.checked_sub(TICK).expect("an instant a tick ago");
        let stale = now
            .checked_sub(HEARTBEAT)
            .expect("an instant a heartbeat ago");

        assert!(update_due(None, now, false));
        assert!(!update_due(Some(recent), now, false));
        assert!(update_due(Some(stale), now, false));

        assert!(update_due(Some(recent), now, true));
    }

    #[test]
    fn the_stamp_is_little_endian_nanoseconds_since_the_epoch() {
        let at = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789);
        let stamp = stamp_nanos(at).expect("a 2023 timestamp is representable");
        assert_eq!(stamp, 1_700_000_000_123_456_789);
        assert_eq!(u64::from_le_bytes(stamp.to_le_bytes()), stamp);

        assert_eq!(stamp_nanos(UNIX_EPOCH), Some(0));
        assert_eq!(stamp_nanos(UNIX_EPOCH - Duration::from_secs(1)), None);
    }
}
