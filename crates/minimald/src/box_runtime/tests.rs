use paths::DaemonAbsPath;

use super::*;
use std::time::Duration;

use crate::box_actor::tests::{fake_forwarder, fake_report_door, finalize_dynamic_ingress_box};
use crate::test_harness::{TestServer, captured_log};

const DEFAULT_SIZE: WinSize = WinSize {
    rows: 24,
    cols: 80,
    xpixel: 0,
    ypixel: 0,
};

/// Hosts here never attach a binding, so the active binding generation stays 0.
fn stdin_bytes(b: impl Into<bytes::Bytes>) -> StdinMsg {
    StdinMsg::new(0, StdinMsgKind::Bytes(b.into()))
}

fn exited(code: i32) -> ExitReason {
    ExitReason {
        code,
        exit_code: Some(code),
        reason: format!("process(/usr/bin/bash) exited with code {code}"),
    }
}

/// A death `hakoniwa` attributes to a signal: `new_failure` leaves `exit_code` `None` and stamps
/// code 125, as a container-level SIGKILL arrives.
fn signalled(reason: &str) -> ExitReason {
    ExitReason {
        code: 125,
        exit_code: None,
        reason: reason.to_string(),
    }
}

fn eio() -> Option<std::io::Error> {
    Some(std::io::Error::from_raw_os_error(EIO_ON_EXIT))
}

#[test]
fn a_clean_exit_says_nothing_beyond_the_prompt() {
    let cause = TeardownCause {
        pty_err: eio(),
        exit: Some(exited(0)),
    };
    assert!(
        cause.notices().is_empty(),
        "a clean exit must stay silent: {:?}",
        cause.notices(),
    );
}

/// A SIGKILLed container reaches the binding as the same `EIO` a clean exit does.
#[test]
fn a_signalled_container_is_named_not_silently_passed_off_as_an_exit() {
    let cause = TeardownCause {
        pty_err: eio(),
        exit: Some(signalled("container received signal SIGKILL")),
    };
    assert_eq!(
        cause.notices(),
        vec!["Session ended abnormally: container received signal SIGKILL"],
        "a signalled container must say so, despite the expected EIO",
    );
}

#[test]
fn a_non_zero_exit_is_still_a_normal_exit() {
    let cause = TeardownCause {
        pty_err: eio(),
        exit: Some(exited(1)),
    };
    assert!(
        cause.notices().is_empty(),
        "a non-zero exit is not abnormal: {:?}",
        cause.notices(),
    );
}

#[test]
fn an_unexpected_master_error_is_surfaced() {
    let cause = TeardownCause {
        pty_err: Some(std::io::Error::from_raw_os_error(libc::EINTR)),
        exit: Some(exited(0)),
    };
    let notices = cause.notices();
    assert_eq!(notices.len(), 1, "expected one notice: {notices:?}");
    assert!(
        notices[0].starts_with("Error reading stdout:"),
        "got: {notices:?}",
    );
}

#[test]
fn both_halves_are_reported_together() {
    let cause = TeardownCause {
        pty_err: Some(std::io::Error::from_raw_os_error(libc::EINTR)),
        exit: Some(signalled("process(/usr/bin/bash) received signal SIGSEGV")),
    };
    let notices = cause.notices();
    assert_eq!(notices.len(), 2, "expected both notices: {notices:?}");
    assert!(notices[0].starts_with("Error reading stdout:"));
    assert_eq!(
        notices[1],
        "Session ended abnormally: process(/usr/bin/bash) received signal SIGSEGV",
    );
}

#[test]
fn a_missing_exit_reason_falls_back_to_the_pty_error() {
    let cause = TeardownCause {
        pty_err: eio(),
        exit: None,
    };
    assert!(
        cause.notices().is_empty(),
        "an unknown end is not evidence of an abnormal one: {:?}",
        cause.notices(),
    );
}

/// Only `EIO` guarantees a reap that returns. Blocking on any other error risks waiting on a live
/// shell.
#[test]
fn only_eio_promises_the_shell_is_already_gone() {
    assert!(
        shell_is_already_gone(&std::io::Error::from_raw_os_error(EIO_ON_EXIT)),
        "EIO is the last slave fd closing — the shell is gone",
    );
    for errno in [libc::EINTR, libc::EBADF, libc::ENXIO] {
        assert!(
            !shell_is_already_gone(&std::io::Error::from_raw_os_error(errno)),
            "errno {errno} can leave a live process; the host must not block on the reap",
        );
    }
}

fn watch_binding<P: BoxProcess, G: BoxGuard>(host: &mut Host<P, G>) -> mpsc::Receiver<BindingMsg> {
    let (tx, rx) = mpsc::channel(16);
    host.remote = Some((tx, crate::traced::spawn(async {}), CancellationToken::new()));
    rx
}

fn teardown_from(rx: &mut mpsc::Receiver<BindingMsg>) -> Option<(TeardownCause, Vec<u8>)> {
    std::iter::from_fn(|| rx.try_recv().ok()).find_map(|msg| match msg {
        BindingMsg::TeardownDueToProcessExit {
            cause,
            unwind_codes,
        } => Some((cause, unwind_codes)),
        _ => None,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shell_exit_reaches_the_binding_with_the_reaped_exit_reason() {
    let (mut host, _handle) = Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");
    let mut rx = watch_binding(&mut host);
    let stdin = host.remote_tx.clone();
    let task = crate::traced::spawn(host.mainloop());

    stdin
        .send(stdin_bytes(format!("{MOCK_EXIT_LINE}\n").into_bytes()))
        .await
        .expect("failed to send exit line");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("mainloop should terminate after the shell exits")
        .expect("host task should not panic during teardown")
        .expect("mainloop should return the reaped exit status");

    let (cause, _) = teardown_from(&mut rx).expect("the binding must be told the shell exited");
    assert!(
        cause.notices().is_empty(),
        "a clean exit stays silent: {:?}",
        cause.notices(),
    );
    let exit = cause
        .exit
        .as_ref()
        .expect("the teardown must carry the reap's account of the end");
    assert!(
        !exit.is_abnormal(),
        "a shell that exited on its own is not abnormal: {exit:?}",
    );
}

/// A full binding mailbox must not park the host loop: the host stops reading the pty while it is
/// full and sheds the binding once the stall bound passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_binding_does_not_wedge_the_host_loop() {
    let (mut host, handle) = Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");

    // A binding at the production mailbox size, filled to capacity and never drained, so the next
    // forwarded pty read cannot be queued.
    let (tx, _rx_never_drained) = mpsc::channel(4);
    for _ in 0..4 {
        tx.try_send(BindingMsg::Stdin(Vec::new()))
            .expect("pre-fill stays within the mailbox capacity");
    }
    host.remote = Some((tx, crate::traced::spawn(async {}), CancellationToken::new()));
    host.output_stall_timeout = Duration::from_millis(200);

    let stdin = host.remote_tx.clone();
    let task = crate::traced::spawn(host.mainloop());

    stdin
        .send(stdin_bytes(b"ping\n".to_vec()))
        .await
        .expect("failed to send line");

    // An unbounded forward-send would park the loop and this probe would hang until the outer
    // deadline.
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let attrs = handle
                .get_attrs()
                .await
                .expect("host must keep answering its mailbox");
            if attrs.stdout_last.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a stalled binding must not wedge the host loop");

    // The shed bumped the binding generation, so input stamped with the old one is discarded.
    stdin
        .send(stdin_bytes(format!("{MOCK_EXIT_LINE}\n").into_bytes()))
        .await
        .expect("failed to send stale exit line");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !task.is_finished(),
        "input from the shed generation must not reach the shell",
    );

    stdin
        .send(StdinMsg::new(
            1,
            StdinMsgKind::Bytes(bytes::Bytes::from(
                format!("{MOCK_EXIT_LINE}\n").into_bytes(),
            )),
        ))
        .await
        .expect("failed to send exit line");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("mainloop should terminate after the shell exits")
        .expect("host task should not panic during teardown")
        .expect("mainloop should return the reaped exit status");
}

struct ChannelCatcher(mpsc::UnboundedSender<Channel<Msg>>);

impl russh::server::Handler for ChannelCatcher {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let _ = self.0.send(channel);
        reply.accept().await;
        Ok(())
    }
}

struct TrustingClient;

impl russh::client::Handler for TrustingClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

struct FloodedAttach {
    handle: HostHandle,
    task: JoinHandle<Result<i32, std::io::Error>>,
    channel: russh::Channel<russh::client::Msg>,
    feeder: JoinHandle<()>,
    // Held so the ssh connection stays up.
    _client: russh::client::Handle<TrustingClient>,
}

impl FloodedAttach {
    /// The client's receive window and channel buffer are tiny, so a client that stops reading
    /// stops the server within a few tens of KiB where the defaults would let megabytes through.
    async fn start(output_stall_timeout: Duration) -> Self {
        Self::start_with(output_stall_timeout, DEFAULT_SIZE, &[]).await
    }

    /// [`Self::start`] at size `sz`, with `screen` fed to the host's screen model before the loop
    /// starts.
    async fn start_with(output_stall_timeout: Duration, sz: WinSize, screen: &[u8]) -> Self {
        let (mut host, handle) = Host::build(
            MockLauncher::default(),
            HostParams {
                name: "test-session".to_string(),
                username: "user".to_string(),
                paths: test_paths(),
                sz,
                channel: None,
                control: None,
                delta: None,
                archives_dir: std::env::temp_dir(),
                holds_host_row: false,
                ends_with_entrypoint: false,
                box_id: boxes::BoxId::nil(),
                composition: None,
                connection_env: ConnectionEnv::new(),
                #[cfg(target_os = "linux")]
                name_marker: None,
            },
        )
        .await
        .expect("failed to build host");
        host.output_stall_timeout = output_stall_timeout;
        host.parser.process(screen);
        let stdin = host.remote_tx.clone();
        let task = crate::traced::spawn(host.mainloop());

        let (server_side, client_side) = tokio::net::UnixStream::pair().unwrap();
        let key = russh::keys::PrivateKey::random(
            &mut russh::keys::key::safe_rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let server_config = Arc::new(russh::server::Config {
            keys: vec![key],
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let client_config = Arc::new(russh::client::Config {
            window_size: 16 * 1024,
            channel_buffer_size: 1,
            ..Default::default()
        });
        let (caught_tx, mut caught) = mpsc::unbounded_channel();
        // The server reads the client's ssh id before it returns, so both halves must be driven
        // together.
        let (server, client) = tokio::join!(
            russh::server::run_stream(server_config, server_side, ChannelCatcher(caught_tx)),
            russh::client::connect_stream(client_config, client_side, TrustingClient),
        );
        crate::traced::spawn(server.expect("ssh server handshake"));
        let mut client = client.expect("ssh client handshake");
        let auth = client.authenticate_none("test").await.unwrap();
        assert!(auth.success(), "the test server accepts anyone");
        let channel = client.channel_open_session().await.unwrap();
        let server_channel = caught.recv().await.expect("the server caught the channel");

        assert!(
            handle
                .attach(
                    server_channel,
                    sz,
                    ConnectionEnv::new(),
                    SessionKeys::default(),
                )
                .await
                .is_ok(),
            "the host must take the attach",
        );

        // Stamped with the generation the attach installs. Lines that reach the host before it
        // processes the attach, or after a shed, are dropped as stale.
        let line = format!("{}\n", "x".repeat(2000));
        let feeder = crate::traced::spawn(async move {
            while stdin
                .send(StdinMsg::new(
                    1,
                    StdinMsgKind::Bytes(bytes::Bytes::from(line.clone())),
                ))
                .await
                .is_ok()
            {}
        });

        Self {
            handle,
            task,
            channel,
            feeder,
            _client: client,
        }
    }

    async fn stop(self) {
        self.feeder.abort();
        let _ = self.handle.kill(false).await;
        let _ = tokio::time::timeout(Duration::from_secs(10), self.task).await;
    }
}

/// A shed must close the client's channel so `min` exits and the user can re-attach. Aborting the
/// binding task drops the channel halves, and russh sends no close for those.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shedding_a_stalled_binding_closes_the_client_channel() {
    let mut attach = FloodedAttach::start(Duration::from_millis(200)).await;

    tokio::time::sleep(Duration::from_secs(3)).await;

    let (mut eof, mut exit_status, mut closed) = (false, None, false);
    let drained = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(msg) = attach.channel.wait().await {
            match msg {
                russh::ChannelMsg::Eof => eof = true,
                russh::ChannelMsg::ExitStatus { exit_status: s } => exit_status = Some(s),
                russh::ChannelMsg::Close => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
    })
    .await;
    assert!(
        drained.is_ok() && closed,
        "the shed binding left the client's channel open (eof: {eof}, exit status: {exit_status:?})",
    );
    assert!(eof, "the channel must see EOF before it closes");
    assert_eq!(
        exit_status,
        Some(SHED_EXIT_STATUS),
        "a shed reports the status that has the client restore the terminal",
    );

    assert!(
        !attach.task.is_finished(),
        "a shed must not end the session"
    );
    tokio::time::timeout(Duration::from_secs(5), attach.handle.get_attrs())
        .await
        .expect("the host keeps answering after a shed")
        .expect("the host is still running");

    attach.stop().await;
}

const BIG_SIZE: WinSize = WinSize {
    rows: 200,
    cols: 400,
    xpixel: 0,
    ypixel: 0,
};

fn truecolor_screen(sz: WinSize) -> Vec<u8> {
    let mut out = Vec::new();
    for r in 0..sz.rows {
        out.extend_from_slice(format!("\x1b[{};1H", r + 1).as_bytes());
        for c in 0..sz.cols {
            let (r8, c8) = (r % 256, c % 256);
            out.extend_from_slice(
                format!(
                    "\x1b[38;2;{r8};{c8};{};48;2;{c8};{r8};{}m#",
                    (r + c) % 256,
                    (r * 7 + c) % 256,
                )
                .as_bytes(),
            );
        }
    }
    out.extend_from_slice(b"\x1b[0m\x1b[H");
    out
}

/// russh parks a write while the client's window is spent. A redraw written on the host loop would
/// stop the loop for good when the client never reads, so it is written on the binding's own task
/// and raced against the shed like stdout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_redraw_the_client_never_reads_does_not_wedge_the_host_loop() {
    let screen = truecolor_screen(BIG_SIZE);
    let mut model = vt100::Parser::new(BIG_SIZE.rows, BIG_SIZE.cols, 0);
    model.process(&screen);
    let redraw = model.screen().state_formatted().len();
    assert!(
        redraw > 1024 * 1024,
        "the redraw must dwarf the client's 16 KiB window and buffers: {redraw} bytes",
    );

    let mut attach = FloodedAttach::start_with(Duration::from_millis(200), BIG_SIZE, &screen).await;

    // The probe queues behind the attach in the host's mailbox. A redraw written on the host loop
    // never returns, and this times out.
    tokio::time::timeout(Duration::from_secs(10), attach.handle.get_attrs())
        .await
        .expect("an unread attach redraw wedged the host loop")
        .expect("the host is still running");

    for _ in 0..10 {
        tokio::time::timeout(
            crate::box_actor::HOST_PROBE_TIMEOUT * 2,
            attach.handle.get_attrs(),
        )
        .await
        .expect("a binding parked on its redraw must not stop the host answering probes")
        .expect("the host is still running");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let (mut eof, mut exit_status, mut closed) = (false, None, false);
    let drained = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(msg) = attach.channel.wait().await {
            match msg {
                russh::ChannelMsg::Eof => eof = true,
                russh::ChannelMsg::ExitStatus { exit_status: s } => exit_status = Some(s),
                russh::ChannelMsg::Close => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
    })
    .await;
    assert!(
        drained.is_ok() && closed,
        "the binding parked on its redraw was never shed (eof: {eof}, exit status: {exit_status:?})",
    );
    assert_eq!(
        exit_status,
        Some(SHED_EXIT_STATUS),
        "the attach ends as a shed",
    );
    assert!(
        !attach.task.is_finished(),
        "a shed must not end the session"
    );

    attach.stop().await;
}

/// A client that reads at full speed and types mid-redraw must get the rest of the redraw and see
/// the shell answer. russh queues window adjusts in a bounded inbound queue and, once it is full,
/// blocks its session loop on the keystroke, which starves the write of credit. The binding must
/// keep draining the read half while a write is in flight and never park on the host's stdin queue
/// with its own mailbox unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keystroke_typed_mid_redraw_does_not_wedge_the_binding() {
    let screen = truecolor_screen(BIG_SIZE);
    let mut model = vt100::Parser::new(BIG_SIZE.rows, BIG_SIZE.cols, 0);
    model.process(&screen);
    let redraw = model.screen().state_formatted().len();
    // The server's inbound queue holds 100 messages (russh's default) and the client's 16 KiB
    // window sends at most one adjust per 16 KiB, so the queue is full after 1.6 MiB. The
    // keystroke goes in well past that.
    let type_at = redraw * 9 / 10;
    assert!(
        type_at > 100 * 16 * 1024 * 5 / 4,
        "the keystroke must land after the server's inbound queue has filled with window adjusts: {redraw}-byte redraw",
    );

    // The feeder keeps the shell printing. With the binding busy on the redraw its mailbox fills,
    // the host stops reading the pty, the shell blocks on output, and the host's stdin queue fills
    // behind it. The keystroke must still get through once the client reads.
    let mut attach = FloodedAttach::start_with(Duration::from_secs(30), BIG_SIZE, &screen).await;

    // Read at full speed and type at nine tenths of the redraw, when the inbound queue is already
    // full of window adjusts. Done once the full redraw and the shell's `got:` line have arrived.
    let needle = b"ping-643b";
    let (mut got, mut typed, mut tail) = (0usize, false, Vec::new());
    let mut seen = Seen::default();
    let outcome = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(msg) = attach.channel.wait().await {
            if let russh::ChannelMsg::Data { data } = msg {
                got += data.len();
                let answered = saw_answer(&mut tail, needle, &data, &mut seen);
                if !typed && got >= type_at {
                    typed = true;
                    attach.channel.data(&b"ping-643b\n"[..]).await.unwrap();
                }
                if got >= redraw && answered {
                    return;
                }
            }
        }
        panic!("the channel closed after {got} of {redraw} redraw bytes (typed: {typed})");
    })
    .await;
    assert!(
        outcome.is_ok(),
        "a keystroke typed mid-redraw wedged the binding: {got} of {redraw} redraw bytes arrived (typed: {typed}), and the shell never answered ({seen:?})",
    );
    assert!(
        !attach.task.is_finished(),
        "the session must outlive a keystroke typed mid-redraw"
    );

    attach.stop().await;
}

/// Scans streamed output line by line for the keystroke coming back (`tail` carries the unfinished
/// last line between chunks). It comes back as the tty's echo and in the shell's `got:` line, but
/// with the shell printing throughout the echo's newline can cut the shell's line in two. The
/// shell has answered when a line carries `got:` before the keystroke, or the keystroke has come
/// back twice.
fn saw_answer(tail: &mut Vec<u8>, needle: &[u8], data: &[u8], seen: &mut Seen) -> bool {
    tail.extend_from_slice(data);
    while let Some(nl) = tail.iter().position(|&b| b == b'\n') {
        let line: Vec<u8> = tail.drain(..=nl).collect();
        seen.lines += 1;
        let at = line.windows(needle.len()).position(|w| w == needle);
        if let Some(at) = at {
            seen.carrying += 1;
            if line[..at].windows(4).any(|w| w == b"got:") {
                seen.answered = true;
            }
        }
    }
    seen.answered || seen.carrying >= 2
}

#[derive(Default, Debug)]
struct Seen {
    lines: usize,
    carrying: usize,
    answered: bool,
}

/// A takeover and a daemon shutdown leave only the unwind codes on the terminal. The client prints
/// the one line that names the cause, so a line from the binding would be a second one.
#[tokio::test]
async fn takeover_and_shutdown_write_no_disconnecting_line() {
    let codes = b"\x1b[?1000l".to_vec();
    for (farewell, reason) in [
        (
            Farewell::Superceded(codes.clone()),
            MainloopExitReason::Superceded,
        ),
        (
            Farewell::DaemonShutdown(codes.clone()),
            MainloopExitReason::Shutdown,
        ),
    ] {
        let mut written = Vec::new();
        let ended = Binding::render_farewell(farewell, &mut written).await;
        assert_eq!(ended, reason);
        assert_eq!(ended.exit_status(), DAEMON_ENDED_EXIT_STATUS);
        assert_eq!(
            written,
            codes,
            "{reason:?} writes only the unwind codes, not {:?}",
            String::from_utf8_lossy(&written)
        );
    }
}

#[test]
fn daemon_ended_attaches_report_a_non_zero_exit_status() {
    for reason in [
        MainloopExitReason::Shutdown,
        MainloopExitReason::HostGone,
        MainloopExitReason::Superceded,
    ] {
        assert_eq!(
            reason.exit_status(),
            DAEMON_ENDED_EXIT_STATUS,
            "{reason:?} must report the daemon-ended status",
        );
    }
    assert_ne!(DAEMON_ENDED_EXIT_STATUS, 0);
    assert_ne!(
        DAEMON_ENDED_EXIT_STATUS, SHED_EXIT_STATUS,
        "the daemon-ended status must not arm the client's blind unwind",
    );
    assert_eq!(MainloopExitReason::Detach.exit_status(), 0);
    assert_eq!(MainloopExitReason::ProcessExited.exit_status(), 0);
    assert_eq!(MainloopExitReason::Shed.exit_status(), SHED_EXIT_STATUS);
}

#[test]
fn an_entrypoint_that_ends_its_box_tells_the_attached_client() {
    assert_eq!(
        MainloopExitReason::ProcessExited.attach_exit_status(true),
        minimald_rpc::ATTACH_ENTRYPOINT_ENDED_EXIT_STATUS
    );
    assert_eq!(
        MainloopExitReason::ProcessExited.attach_exit_status(false),
        0
    );
    for reason in [
        MainloopExitReason::Detach,
        MainloopExitReason::ClientLost,
        MainloopExitReason::Shutdown,
        MainloopExitReason::HostGone,
        MainloopExitReason::Superceded,
        MainloopExitReason::Shed,
        MainloopExitReason::BoxEnded(BoxEnd::Stop),
    ] {
        for ends_box in [false, true] {
            assert_eq!(
                reason.attach_exit_status(ends_box),
                reason.exit_status(),
                "{reason:?}"
            );
        }
    }
    for taken in [
        0,
        DAEMON_ENDED_EXIT_STATUS,
        SHED_EXIT_STATUS,
        minimald_rpc::ATTACH_ROW_ENDED_EXIT_STATUS,
    ] {
        assert_ne!(minimald_rpc::ATTACH_ENTRYPOINT_ENDED_EXIT_STATUS, taken);
    }
}

/// A terminal that falls behind is slowed down, not dropped: the host stops reading the pty while
/// the binding catches up, keeps answering probes, and the attach carries on once the client
/// reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_reader_is_held_back_not_shed() {
    let mut attach = FloodedAttach::start(OUTPUT_STALL_TIMEOUT).await;

    let stall = tokio::time::Instant::now() + 2 * crate::box_actor::HOST_PROBE_TIMEOUT;
    while tokio::time::Instant::now() < stall {
        tokio::time::timeout(
            crate::box_actor::HOST_PROBE_TIMEOUT,
            attach.handle.get_attrs(),
        )
        .await
        .expect("a backed-up binding must not stop the host answering probes")
        .expect("the host is still running");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let mut received = 0usize;
    let flowing = tokio::time::timeout(Duration::from_secs(30), async {
        while received < 1024 * 1024 {
            match attach.channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => received += data.len(),
                Some(russh::ChannelMsg::Eof | russh::ChannelMsg::Close) | None => {
                    panic!("a slow reader was shed after {received} bytes");
                }
                Some(_) => {}
            }
        }
    })
    .await;
    assert!(
        flowing.is_ok(),
        "output stopped after {received} bytes once the client read again",
    );

    attach.stop().await;
}

/// Reads forwarded stdout off the binding channel until `needle` shows up. The host feeds its
/// parser from the same read it forwards, in that order, so seeing the bytes here proves the
/// screen has absorbed them.
async fn await_forwarded(rx: &mut mpsc::Receiver<BindingMsg>, needle: &[u8]) {
    let mut seen: Vec<u8> = Vec::new();
    let wait = async {
        while let Some(msg) = rx.recv().await {
            if let BindingMsg::Stdin(b) = msg {
                seen.extend_from_slice(&b);
                if seen.windows(needle.len()).any(|w| w == needle) {
                    return;
                }
            }
        }
        panic!("the binding channel closed before the session echoed {needle:?}");
    };
    tokio::time::timeout(Duration::from_secs(10), wait)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for the session to echo {needle:?}"));
}

/// The exit notices and the shell-exit prompt render into the terminal the user keeps, so a
/// process that dies with mouse reporting on must hand the binding the codes that turn it off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shell_exit_hands_the_binding_the_codes_that_leave_mouse_mode() {
    let (mut host, _handle) = Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");
    let mut rx = watch_binding(&mut host);
    let stdin = host.remote_tx.clone();
    let task = crate::traced::spawn(host.mainloop());

    // The mock shell echoes each line, which drives the host's screen into the state a full-screen
    // app leaves behind: any-motion mouse tracking on.
    const MOUSE_ON: &[u8] = b"\x1b[?1003h";
    const MOUSE_OFF: &[u8] = b"\x1b[?1003l";
    let mut line = MOUSE_ON.to_vec();
    line.push(b'\n');
    stdin
        .send(stdin_bytes(line))
        .await
        .expect("failed to send the mouse-enable line");
    await_forwarded(&mut rx, MOUSE_ON).await;

    stdin
        .send(stdin_bytes(format!("{MOCK_EXIT_LINE}\n").into_bytes()))
        .await
        .expect("failed to send exit line");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("mainloop should terminate after the shell exits")
        .expect("host task should not panic during teardown")
        .expect("mainloop should return the reaped exit status");

    let (_, unwind) = teardown_from(&mut rx).expect("the binding must be told the shell exited");
    assert!(
        unwind.windows(MOUSE_OFF.len()).any(|w| w == MOUSE_OFF),
        "the teardown must leave mouse mode: {unwind:?}",
    );
}

/// The host emits only the unwind codes for modes this box set. `\x1b[?1049l` is not inert on
/// a terminal in the normal buffer, so it stays off the wire for a session that never left it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unwind_codes_narrow_to_what_the_screen_actually_set() {
    let (host, _handle) = Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");

    let codes = host.unwind_codes();
    let rendered = String::from_utf8_lossy(&codes).into_owned();
    assert!(
        !rendered.contains(boxes::terminal::LEAVE_ALT_SCREEN),
        "rmcup must not be sent for a session that never left the normal buffer: {rendered:?}",
    );
    assert!(
        !rendered.contains(boxes::terminal::SHOW_CURSOR),
        "the cursor was never hidden, so nothing should unhide it: {rendered:?}",
    );
    assert_eq!(
        rendered,
        format!(
            "{}{}",
            boxes::terminal::SGR_RESET,
            boxes::terminal::FOCUS_REPORTING_OFF
        ),
        "a clean screen unwinds to the two blind resets and nothing else",
    );
}

/// `Message::Kill` returns `Err` from `step` exactly as a pty failure does, so only the absence of
/// a stashed pty error keeps a deliberate kill from raising a shell-exit prompt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kill_tells_the_binding_nothing() {
    let (mut host, handle) = Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");
    let mut rx = watch_binding(&mut host);
    let task = crate::traced::spawn(host.mainloop());

    handle
        .kill(false)
        .await
        .expect("kill should reach the host");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("host mainloop should terminate after kill")
        .expect("host task should not panic during teardown")
        .expect("mainloop should return the reaped exit status");

    assert!(
        teardown_from(&mut rx).is_none(),
        "a kill is not a shell exit and must raise no prompt",
    );
}

/// Named so a test can pick its own lines out of the process-wide log capture.
async fn reap_log_host(name: &str) -> (Host<MockProcess, ()>, HostHandle) {
    Host::build(
        MockLauncher::default(),
        HostParams {
            name: name.to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host")
}

fn reap_lines(capture: &crate::test_harness::CaptureWriter, name: &str) -> Vec<String> {
    let field = format!("session={name} ");
    capture
        .contents()
        .lines()
        .filter(|l| l.contains(&field) && l.contains("session process reaped"))
        .map(str::to_string)
        .collect()
}

/// A destroy kills the leader, and the reap reports the same SIGKILL an OOM kill does. The kill
/// was requested, so the reap logs at info, not the warn of a real abnormal death.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_requested_kill_logs_its_reap_at_info() {
    let capture = captured_log();
    let (host, handle) = reap_log_host("reap-requested").await;
    let task = crate::traced::spawn(host.mainloop());

    handle
        .kill(false)
        .await
        .expect("kill should reach the host");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("host mainloop should terminate after kill")
        .expect("host task should not panic during teardown")
        .expect("mainloop should return the reaped exit status");

    let lines = reap_lines(&capture, "reap-requested");
    assert_eq!(lines.len(), 1, "exactly one reap line: {lines:?}");
    let line = &lines[0];
    assert!(
        line.contains(" INFO ") && line.contains("session process reaped after requested teardown"),
        "a requested kill reaps at info: {line}",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrequested_kill_still_warns_abnormal() {
    let capture = captured_log();
    let (mut host, _handle) = reap_log_host("reap-unrequested").await;
    let pid = host.container_pid();
    let mut rx = watch_binding(&mut host);
    let stdin = host.remote_tx.clone();
    let task = crate::traced::spawn(host.mainloop());

    // Kill only once the loop is parked in `step`, as for a live session. Killed before its first
    // `try_wait`, the shell is reaped there and never reaches the pty/step path.
    stdin
        .send(stdin_bytes(b"ready\n".to_vec()))
        .await
        .expect("failed to send a line to the shell");
    let mut seen = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !String::from_utf8_lossy(&seen).contains("got:ready") {
            match rx.recv().await {
                Some(BindingMsg::Stdin(b)) => seen.extend_from_slice(&b),
                Some(_) => {}
                None => panic!("the binding closed before the shell echoed"),
            }
        }
    })
    .await
    .expect("the shell should echo before it is killed");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let pid = libc::pid_t::try_from(pid).expect("pid fits in pid_t");
    // SAFETY: `kill` takes plain integers; `pid` is the mock shell this test
    // spawned, which has not been reaped yet.
    let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
    assert_eq!(rc, 0, "failed to SIGKILL the mock shell");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("host mainloop should terminate after the shell dies")
        .expect("host task should not panic during teardown")
        .expect("mainloop should return the reaped exit status");

    let lines = reap_lines(&capture, "reap-unrequested");
    assert_eq!(lines.len(), 1, "exactly one reap line: {lines:?}");
    let line = &lines[0];
    assert!(
        line.contains(" WARN ")
            && line.contains("session process reaped after pty/step error")
            && line.contains("abnormal=true"),
        "an unrequested SIGKILL reaps as an abnormal warn: {line}",
    );
}

/// On Linux a master read fails with `EIO` once the last slave fd closes, the ordinary end of a
/// session. Writes, readiness errors and other errnos stay warnings.
#[test]
fn eio_on_a_master_read_is_not_a_warning() {
    let eio = std::io::Error::from_raw_os_error(EIO_ON_EXIT);
    assert_eq!(pty_err_log_level(PtyOp::Read, &eio), tracing::Level::DEBUG);
    for op in [PtyOp::Readable, PtyOp::Writable, PtyOp::Write] {
        assert_eq!(
            pty_err_log_level(op, &eio),
            tracing::Level::WARN,
            "{}",
            op.as_str()
        );
    }
    let eintr = std::io::Error::from_raw_os_error(libc::EINTR);
    assert_eq!(pty_err_log_level(PtyOp::Read, &eintr), tracing::Level::WARN);
}

/// A reap still blocked at its notice is reported once. A reap that returns first is not
/// reported, and the notice never changes what the reap returns.
#[test]
fn a_reap_still_blocked_at_its_notice_is_reported_once() {
    let (fired_tx, fired_rx) = std::sync::mpsc::channel::<()>();
    let reaped = reap_with_slow_notice(
        Duration::from_millis(20),
        move || fired_tx.send(()).expect("the reap is still waiting"),
        // Blocks until the notice fires, as `wait` does on a process that keeps running with its
        // terminal closed.
        || fired_rx.recv_timeout(Duration::from_secs(10)).is_ok(),
    );
    assert!(reaped, "the notice fired while the reap was blocked");

    let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&fired);
    let code = reap_with_slow_notice(
        Duration::from_secs(30),
        move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        },
        || 7,
    );
    assert_eq!(code, 7);
    assert_eq!(
        fired.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a reap that returned before its notice is not reported",
    );
}

#[test]
fn the_reap_after_eio_and_an_own_exit_is_info() {
    let eio = std::io::Error::from_raw_os_error(EIO_ON_EXIT);
    let eintr = std::io::Error::from_raw_os_error(libc::EINTR);
    let sigkill = signalled("container received signal SIGKILL");
    assert_eq!(
        pty_reap_log_level(Some((PtyOp::Read, &eio)), Some(&exited(0))),
        tracing::Level::INFO
    );
    assert_eq!(
        pty_reap_log_level(Some((PtyOp::Read, &eio)), Some(&exited(1))),
        tracing::Level::INFO
    );
    assert_eq!(
        pty_reap_log_level(Some((PtyOp::Read, &eio)), Some(&sigkill)),
        tracing::Level::WARN
    );
    assert_eq!(
        pty_reap_log_level(Some((PtyOp::Read, &eio)), None),
        tracing::Level::WARN
    );
    assert_eq!(
        pty_reap_log_level(Some((PtyOp::Read, &eintr)), Some(&exited(0))),
        tracing::Level::WARN
    );
    // A write into the pty can fail with `EIO` when the process exits with input still buffered.
    // That error warns on its own line, so the reap after it warns too.
    for op in [PtyOp::Readable, PtyOp::Writable, PtyOp::Write] {
        assert_eq!(
            pty_reap_log_level(Some((op, &eio)), Some(&exited(0))),
            tracing::Level::WARN,
            "{}",
            op.as_str()
        );
    }
    assert_eq!(
        pty_reap_log_level(None, Some(&exited(0))),
        tracing::Level::WARN
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shell_that_exits_on_its_own_logs_no_warning() {
    let capture = captured_log();
    let (mut host, _handle) = reap_log_host("reap-own-exit").await;
    let _rx = watch_binding(&mut host);
    let stdin = host.remote_tx.clone();
    let task = crate::traced::spawn(host.mainloop());

    stdin
        .send(stdin_bytes(format!("{MOCK_EXIT_LINE}\n").into_bytes()))
        .await
        .expect("failed to send the exit line");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("host mainloop should terminate after the shell exits")
        .expect("host task should not panic during teardown")
        .expect("mainloop should return the reaped exit status");

    let warned: Vec<String> = capture
        .contents()
        .lines()
        .filter(|l| l.contains("session=reap-own-exit ") && l.contains(" WARN "))
        .map(str::to_string)
        .collect();
    assert!(
        warned.is_empty(),
        "a session that ended the ordinary way logs no warning: {warned:?}"
    );
}

/// A box the daemon killed reaps with the same SIGKILL account an out-of-memory kill gives, so
/// only the kill the daemon sent turns it into a debug line.
#[test]
fn a_box_the_daemon_killed_logs_its_exit_at_debug() {
    let sigkill = signalled("container received signal SIGKILL");
    assert_eq!(exit_log_level(&sigkill, true), tracing::Level::DEBUG);
    assert_eq!(exit_log_level(&sigkill, false), tracing::Level::WARN);
    assert_eq!(exit_log_level(&exited(0), false), tracing::Level::INFO);
    assert_eq!(exit_log_level(&exited(0), true), tracing::Level::INFO);
}

#[test]
fn a_non_zero_exit_the_command_made_itself_logs_at_info() {
    for code in [1, 2, 127, 130] {
        assert_eq!(
            exit_log_level(&exited(code), false),
            tracing::Level::INFO,
            "exit {code}"
        );
        assert_eq!(
            exit_log_level(&exited(code), true),
            tracing::Level::INFO,
            "exit {code} after a kill was sent"
        );
    }
}

#[test]
fn only_a_kill_through_the_handle_marks_the_exit_as_requested() {
    let spawn = || {
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("failed to spawn sleep");
        MockProcess::new(MockBackend { child })
    };

    let mut requested = spawn();
    requested.kill().expect("kill through the handle");
    requested.wait().expect("reap the killed process");
    let reason = requested.exit_reason().expect("reaped");
    assert_eq!(
        exit_log_level(&reason, requested.killed),
        tracing::Level::DEBUG
    );

    let mut unrequested = spawn();
    let pid = libc::pid_t::try_from(unrequested.container_pid()).expect("pid fits in pid_t");
    // SAFETY: `kill` takes plain integers; `pid` is the child this test
    // spawned, which has not been reaped yet.
    let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
    assert_eq!(rc, 0, "failed to SIGKILL the child");
    unrequested.wait().expect("reap the killed process");
    let reason = unrequested.exit_reason().expect("reaped");
    assert!(
        reason.is_abnormal(),
        "a SIGKILL is an abnormal end: {reason:?}"
    );
    assert_eq!(
        exit_log_level(&reason, unrequested.killed),
        tracing::Level::WARN
    );
}

/// A process that an outside SIGKILL ended but nobody reaped still accepts kill(2). The handle's
/// kill then finds the exit first and sends nothing, so the exit stays unrequested.
#[test]
fn a_kill_after_an_unreaped_outside_kill_leaves_the_exit_unrequested() {
    let child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("failed to spawn sleep");
    let mut process = MockProcess::new(MockBackend { child });
    let pid = libc::pid_t::try_from(process.container_pid()).expect("pid fits in pid_t");
    // SAFETY: `kill` takes plain integers; `pid` is the child this test
    // spawned, which has not been reaped yet.
    let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
    assert_eq!(rc, 0, "failed to SIGKILL the child");

    // Wait for the death without reaping it (`WNOWAIT`), so the child is a zombie when the
    // handle's kill runs.
    // SAFETY: `siginfo_t` is a plain C struct, valid when all zeros.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a live `siginfo_t` the call writes through, and `pid`
    // is this test's own unreaped child.
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            libc::id_t::try_from(pid).expect("pid fits in id_t"),
            &raw mut info,
            libc::WEXITED | libc::WNOWAIT,
        )
    };
    assert_eq!(rc, 0, "failed to wait for the child's death");
    assert!(
        process.exit_reason().is_none(),
        "the death is not reaped yet"
    );

    process.kill().expect("a kill through the handle");
    assert!(!process.killed, "a process already ended was not killed");
    let reason = process
        .exit_reason()
        .expect("the kill reaps an exit it finds");
    assert!(
        reason.is_abnormal(),
        "a SIGKILL is an abnormal end: {reason:?}"
    );
    process.wait().expect("the reap returns the cached status");
    assert_eq!(
        exit_log_level(&reason, process.killed),
        tracing::Level::WARN
    );
}

/// Layers in increasing precedence: baseline, inherited, composition, connection.
#[test]
fn layer_box_env_precedence() {
    let sv = |k: &str, v: &str| (k.to_string(), v.to_string());
    let env = layer_box_env(
        vec![sv("LANG", "C"), sv("NAME", "box-1")],
        vec![sv("LANG", "de_DE.UTF-8"), sv("TZ", "Europe/Berlin")],
        vec![
            sv("LANG", "fr_FR.UTF-8"),
            sv("TERM", "dumb"),
            sv("EDITOR", "hx"),
        ],
        vec![sv("TERM", "xterm-256color")],
    );

    assert_eq!(env.get("LANG").map(String::as_str), Some("fr_FR.UTF-8")); // composition > inherited > baseline
    assert_eq!(env.get("NAME").map(String::as_str), Some("box-1")); // baseline-only survives
    assert_eq!(env.get("TZ").map(String::as_str), Some("Europe/Berlin")); // inherited-only survives
    assert_eq!(env.get("TERM").map(String::as_str), Some("xterm-256color")); // connection > composition
    assert_eq!(env.get("EDITOR").map(String::as_str), Some("hx")); // composition-only survives
    assert_eq!(env.len(), 5);
}

/// Nothing but a composition sets `SHELL` in the layered map. The sandbox's `/usr/bin/bash`
/// default lives below it, in `sandbox`'s `command_env`, so its absence means no shell was asked
/// for.
#[test]
fn a_composed_shell_reaches_the_layered_env() {
    let sv = |k: &str, v: &str| (k.to_string(), v.to_string());
    let without = layer_box_env(
        box_baseline_env("box-1", None),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(
        without.get("SHELL"),
        None,
        "nothing but a composition may name the session's shell",
    );

    let with = layer_box_env(
        box_baseline_env("box-1", None),
        Vec::new(),
        vec![sv("SHELL", "/usr/bin/fish")],
        Vec::new(),
    );
    assert_eq!(with.get("SHELL").map(String::as_str), Some("/usr/bin/fish"));
}

/// Values are quoted so a terminal name with shell metacharacters is data, not code. An empty map
/// writes nothing, so an attach with no facts leaves the last known ones standing.
#[tokio::test]
async fn write_connection_env_renders_every_form() {
    let tmp = tempfile::tempdir().unwrap();
    let home =
        DaemonAbsPath::try_new(camino::Utf8PathBuf::try_from(tmp.path().to_path_buf()).unwrap())
            .unwrap();
    let sh = home.sub_path_unchecked(ATTACH_ENV_SH_REL);
    let fish = home.sub_path_unchecked(ATTACH_ENV_FISH_REL);
    let json = home.sub_path_unchecked(ATTACH_ENV_JSON_REL);

    write_connection_env(home.clone(), ConnectionEnv::new()).await;
    for path in [&sh, &json] {
        assert!(
            !std::fs::exists(path.as_str()).unwrap(),
            "an empty attach has nothing to publish"
        );
    }

    let env: ConnectionEnv = [
        ("TERM".to_string(), "xterm-256color".to_string()),
        ("ODD".to_string(), "it's \\ odd".to_string()),
    ]
    .into_iter()
    .collect();
    write_connection_env(home, env).await;

    let sh = std::fs::read_to_string(sh.as_str()).unwrap();
    assert!(sh.contains("export TERM='xterm-256color'"), "{sh}");
    // POSIX has no escape inside single quotes: close, escape, reopen.
    assert!(sh.contains(r"export ODD='it'\''s \ odd'"), "{sh}");

    let fish = std::fs::read_to_string(fish.as_str()).unwrap();
    assert!(fish.contains("set -gx TERM 'xterm-256color'"), "{fish}");
    // fish does take a backslash escape, and escapes the backslash too.
    assert!(fish.contains(r"set -gx ODD 'it\'s \\ odd'"), "{fish}");

    // The JSON form carries nothing but the variables, since every key in it becomes one.
    let json = std::fs::read_to_string(json.as_str()).unwrap();
    let back: ConnectionEnv = serde_json_lenient::from_str(&json).expect("{json}");
    assert_eq!(back.get("TERM").map(String::as_str), Some("xterm-256color"));
    assert_eq!(back.get("ODD").map(String::as_str), Some("it's \\ odd"));
    assert_eq!(back.len(), 2, "{json}");
}

#[test]
fn layer_box_env_seeds_baseline_banner() {
    let env = layer_box_env(
        box_baseline_env("api-server-4f2a", Some("default")),
        vec![],
        vec![],
        vec![],
    );

    assert_eq!(
        env.get("MINIMAL_SESSION_NAME").map(String::as_str),
        Some("api-server-4f2a")
    );
    assert_eq!(
        env.get("MINIMAL_LOADOUTS").map(String::as_str),
        Some("default")
    );
    let pc = env.get("PROMPT_COMMAND").expect("baseline PROMPT_COMMAND");
    assert!(pc.contains(r#"eval "$MINIMAL_MOTD""#));
    assert!(pc.contains("unset PROMPT_COMMAND MINIMAL_MOTD"));
    // `MINIMAL_ATTACH_ENV` stays out of `PROMPT_COMMAND`: the variable is composed, so a loadout
    // could replace it, and the MOTD recipe unsets it. The refresh lives in the shell hooks
    // `crate::env` installs into the rootfs.
    assert!(
        !pc.contains("MINIMAL_ATTACH_ENV"),
        "the refresh must not ride on a composed variable: {pc}"
    );

    // The paths are named in the environment for scripts. The hooks do not read them.
    assert_eq!(
        env.get("MINIMAL_ATTACH_ENV").map(String::as_str),
        Some("/home/.local/state/minimal/attach-env.sh")
    );
    assert_eq!(
        env.get("MINIMAL_ATTACH_ENV_FISH").map(String::as_str),
        Some("/home/.local/state/minimal/attach-env.fish")
    );
    assert_eq!(
        env.get("MINIMAL_ATTACH_ENV_JSON").map(String::as_str),
        Some("/home/.local/state/minimal/attach-env.json")
    );
    // A plain `sh` reads no startup hook but `ENV`, so the baseline names the daemon-owned file.
    assert_eq!(
        env.get("ENV").map(String::as_str),
        Some("/usr/share/minimal/attach-env-posix.sh")
    );

    let motd = env.get("MINIMAL_MOTD").expect("baseline MINIMAL_MOTD");
    assert!(motd.starts_with("[ -t 1 ]"), "banner must be TTY-gated");
    assert!(motd.contains("${MINIMAL_SESSION_NAME:-"));
    assert!(motd.contains("${MINIMAL_LOADOUTS:-"));
    assert!(motd.contains("detach: %s"));
    assert!(motd.contains("${MINIMAL_DETACH_HINT:-ctrl-] then d}"));
    assert!(motd.contains("[ -f /workbench/minimal.toml ]"));
    assert!(motd.contains("[ -f /workbench/.minimal/minimal.toml ]"));
    assert!(
        !motd.contains("MINIMAL_BLUEPRINT"),
        "blueprint is a session-filesystem fact, not an env var"
    );
    assert!(motd.contains("min init"));
    assert!(motd.contains("████"), "the mark");
    assert!(motd.contains("min add --box <pkg>"), "the add pointer");
    assert!(motd.contains("min search <query>"), "the search pointer");
    assert!(!motd.contains("built-in"), "{motd}");
}

/// The daemon seeds `MINIMAL_DETACH_HINT` from the channel's key env vars at attach, so the banner
/// shows the negotiated chord rather than the default.
#[test]
fn connection_layer_seeds_negotiated_detach_hint() {
    let env = layer_box_env(
        box_baseline_env("box-1", None),
        vec![],
        vec![],
        vec![(
            "MINIMAL_DETACH_HINT".to_string(),
            "ctrl-^ then x".to_string(),
        )],
    );
    assert_eq!(
        env.get("MINIMAL_DETACH_HINT").map(String::as_str),
        Some("ctrl-^ then x"),
    );
}

/// A missing loadout display leaves `MINIMAL_LOADOUTS` unset so the templates' own `${…:-}`
/// fallbacks render.
#[test]
fn baseline_env_omits_loadouts_var_when_display_unknown() {
    let env = layer_box_env(box_baseline_env("box-1", None), vec![], vec![], vec![]);
    assert!(!env.contains_key("MINIMAL_LOADOUTS"));
    assert!(env.contains_key("MINIMAL_SESSION_NAME"));
}

#[test]
fn composed_prompt_command_overrides_baseline_banner() {
    let env = layer_box_env(
        box_baseline_env("box-1", Some("helix, fish")),
        vec![],
        vec![(
            "PROMPT_COMMAND".to_string(),
            r#"eval "$MY_MOTD""#.to_string(),
        )],
        vec![],
    );

    assert_eq!(
        env.get("PROMPT_COMMAND").map(String::as_str),
        Some(r#"eval "$MY_MOTD""#)
    );
    assert_eq!(
        env.get("MINIMAL_SESSION_NAME").map(String::as_str),
        Some("box-1")
    );
    assert_eq!(
        env.get("MINIMAL_LOADOUTS").map(String::as_str),
        Some("helix, fish")
    );
}

#[test]
fn open_and_get_fds() {
    let pty = Pty::open(DEFAULT_SIZE).expect("failed to open pty");
    assert!(pty.master_fd() >= 0);
    assert!(pty.slave_fd() >= 0);
    assert_ne!(pty.master_fd(), pty.slave_fd());
}

/// The snapshot emits no placeholder space for a wide glyph's continuation cell, so the flattened
/// row keeps the display width.
#[test]
fn screen_snapshot_drops_wide_continuation_cells() {
    let mut parser = vt100::Parser::new(2, 10, 0);
    parser.process("abあcd".as_bytes());
    let snapshot = screen_to_snapshot(parser.screen());
    let text: String = snapshot.lines[0].cells.iter().map(|c| c.ch).collect();
    assert_eq!(text.trim_end(), "abあcd");
}

#[test]
fn hvp_positions_like_cup() {
    // btop positions exclusively with HVP (`f`), which must behave like CUP. Guards the
    // HVP support in the gominimal/vt100-rust fork.
    let mut parser = vt100::Parser::new(5, 10, 0);
    parser.process("\u{1b}[3;7fX\u{1b}[fY".as_bytes());
    assert_eq!(parser.screen().cell(2, 6).unwrap().contents(), "X");
    assert_eq!(parser.screen().cell(0, 0).unwrap().contents(), "Y");
    assert_eq!(parser.screen().cursor_position(), (0, 1));
}

#[test]
fn open_sets_initial_size() {
    let size = WinSize {
        rows: 40,
        cols: 120,
        xpixel: 0,
        ypixel: 0,
    };
    let pty = Pty::open(size).expect("failed to open pty");

    let got = pty.get_size().expect("failed to get size");
    assert_eq!(got.rows, 40);
    assert_eq!(got.cols, 120);
}

#[test]
fn dup_fd_produces_independent_fd() {
    let pty = Pty::open(DEFAULT_SIZE).expect("failed to open pty");
    let (master, _slave) = pty.into_fds();
    let duped = dup_fd(&master).expect("failed to dup fd");
    assert!(duped.as_raw_fd() >= 0);
    assert_ne!(master.as_raw_fd(), duped.as_raw_fd());
}

#[test]
fn win_size_from_requested_pty_clamps_oversized() {
    let requested = RequestedPty {
        char_sizes: (u32::MAX, u32::MAX),
        pixel_sizes: (0, 0),
        term: String::new(),
        modes: Vec::new(),
    };
    let size = WinSize::from(&requested);
    assert_eq!(size.cols, u16::MAX);
    assert_eq!(size.rows, u16::MAX);
}

#[test]
fn set_and_get_size() {
    let pty = Pty::open(DEFAULT_SIZE).expect("failed to open pty");

    let size = WinSize {
        rows: 50,
        cols: 200,
        xpixel: 0,
        ypixel: 0,
    };
    pty.set_size(size).expect("failed to set size");

    let got = pty.get_size().expect("failed to get size");
    assert_eq!(got.rows, 50);
    assert_eq!(got.cols, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_attrs_tracks_title_and_io_times() {
    let (host, handle) = Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: BoxPaths {
                working: DaemonAbsPath::root(),
                cache: DaemonAbsPath::root(),
                home: DaemonAbsPath::root(),
                attachments: DaemonAbsPath::root(),
                hooks: DaemonAbsPath::root(),
            },
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");
    let stdin = host.remote_tx.clone();
    crate::traced::spawn(host.mainloop());

    // OSC "set window title" (ESC ] 0 ; <title> BEL) as one line. The trailing newline makes the
    // mock's `read` return and echo via `printf`, carrying the escape bytes through unmangled.
    let title = "hello-title";
    let osc = format!("\x1b]0;{title}\x07\n");
    stdin
        .send(stdin_bytes(osc.into_bytes()))
        .await
        .expect("failed to send stdin");

    let attrs = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let attrs = handle.get_attrs().await.unwrap();
            if attrs.title.is_some() {
                break attrs;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for the terminal title to be recorded");

    let (got_title, _when) = attrs.title.expect("title should be set");
    assert_eq!(
        got_title, title,
        "the parsed title should match what was set"
    );

    assert!(
        attrs.stdin_last.is_some(),
        "stdin_last should be stamped after feeding stdin",
    );
    assert!(
        attrs.stdout_last.is_some(),
        "stdout_last should be stamped after the echo arrived",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_tears_down_host_and_reaps_process() {
    let (host, handle) = Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: BoxPaths {
                working: DaemonAbsPath::root(),
                cache: DaemonAbsPath::root(),
                home: DaemonAbsPath::root(),
                attachments: DaemonAbsPath::root(),
                hooks: DaemonAbsPath::root(),
            },
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");
    let task = crate::traced::spawn(host.mainloop());

    handle
        .kill(false)
        .await
        .expect("kill should reach the host");

    let outcome = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("host mainloop should terminate after kill")
        .expect("host task should not panic during teardown");
    assert!(
        outcome.is_ok(),
        "mainloop should return the reaped exit status, got: {outcome:?}",
    );
}

/// A send to a mailbox that is never drained must give up on its own deadline, or `min stop` and
/// `min session attach` hang on a wedged host.
#[tokio::test(start_paused = true)]
async fn kill_to_a_wedged_host_gives_up_instead_of_parking() {
    let (host, _mailbox) = HostHandle::wedged();

    // Fill the mailbox so the next send has to block.
    for _ in 0..HOST_MAILBOX_CAPACITY {
        host.kill(false)
            .await
            .expect("queuing into an open mailbox should succeed");
    }

    // Far longer than the send's own deadline, so under the paused clock the send's timeout fires
    // first.
    let outcome = tokio::time::timeout(Duration::from_secs(600), host.kill(false))
        .await
        .expect("a bounded kill must return on its own deadline, not park forever");
    assert!(
        outcome.is_err(),
        "a kill that cannot be queued before the deadline must report failure",
    );
}

/// A [`sandbox::NetGuard`] that records whether its teardown ran.
struct RecordingNetGuard {
    torn_down: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl sandbox::NetGuard for RecordingNetGuard {
    fn teardown(
        self: Box<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        self.torn_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {})
    }
}

fn test_paths() -> BoxPaths {
    BoxPaths {
        working: DaemonAbsPath::root(),
        cache: DaemonAbsPath::root(),
        home: DaemonAbsPath::root(),
        attachments: DaemonAbsPath::root(),
        hooks: DaemonAbsPath::root(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exit_releases_the_network() {
    let torn_down = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (host, _handle) = Host::build(
        MockLauncher::with_net_guard(Box::new(RecordingNetGuard {
            torn_down: torn_down.clone(),
        })),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");
    let stdin = host.remote_tx.clone();
    let task = crate::traced::spawn(host.mainloop());

    assert!(
        !torn_down.load(std::sync::atomic::Ordering::SeqCst),
        "network must not be torn down while the shell is running",
    );

    stdin
        .send(stdin_bytes(format!("{MOCK_EXIT_LINE}\n").into_bytes()))
        .await
        .expect("failed to send exit line");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("mainloop should terminate after the shell exits")
        .expect("host task should not panic during teardown")
        .expect("mainloop should return the reaped exit status");
    assert!(
        torn_down.load(std::sync::atomic::Ordering::SeqCst),
        "network must be torn down once the shell exits",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detach_keystroke_holds_the_box_and_network() {
    let torn_down = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (host, handle) = Host::build(
        MockLauncher::with_net_guard(Box::new(RecordingNetGuard {
            torn_down: torn_down.clone(),
        })),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");
    let stdin = host.remote_tx.clone();
    let task = crate::traced::spawn(host.mainloop());

    // The default detach chord is `ctrl-]` (0x1d) then `d`. The host has no binding, so the detach
    // is a no-op on the channel. What matters is that neither byte reaches the shell.
    stdin
        .send(stdin_bytes(vec![0x1d]))
        .await
        .expect("failed to send leader");
    stdin
        .send(stdin_bytes(b"d".to_vec()))
        .await
        .expect("failed to send detach key");

    stdin
        .send(stdin_bytes(b"ping\n".to_vec()))
        .await
        .expect("failed to send line after detach");
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let attrs = handle.get_attrs().await.unwrap();
            if attrs.stdout_last.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("echo should arrive, proving the shell survived the detach keystroke");
    assert!(
        !torn_down.load(std::sync::atomic::Ordering::SeqCst),
        "detach must not tear down the network while the shell is still running",
    );

    handle.kill(true).await.expect("kill should reach the host");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("mainloop should terminate after kill")
        .expect("host task should not panic during teardown")
        .expect("mainloop should return the reaped exit status");
    assert!(
        torn_down.load(std::sync::atomic::Ordering::SeqCst),
        "kill/destroy must release the network",
    );
}

/// Bytes queued later land after anything already buffered, so an idle chord-candidate flush
/// never overwrites forwarded input waiting on an unwritable pty.
#[test]
fn queue_stdin_appends_after_unwritten_remainder() {
    // Two bytes of a queued chunk written, three pending. The flush must not resurrect the
    // written prefix or drop either remainder.
    let mut buf = Some((bytes::Bytes::from_static(b"abcde"), 2));
    queue_stdin(&mut buf, vec![0x1b]);
    let (pending, written) = buf.as_ref().unwrap();
    assert_eq!(*written, 0);
    assert_eq!(&pending[..], b"cde\x1b");

    let mut buf = None;
    queue_stdin(&mut buf, vec![0x1d, 0x64]);
    let (pending, written) = buf.as_ref().unwrap();
    assert_eq!(*written, 0);
    assert_eq!(&pending[..], b"\x1d\x64");
}

/// A superseded binding can leave input queued in the shared stdin channel with a stale
/// generation. No binding attaches here, so the active generation stays 0 and a generation-1
/// message stands in for the leftovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_binding_generation_input_is_discarded() {
    let (host, _handle) = Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");
    let stdin = host.remote_tx.clone();
    let mut task = crate::traced::spawn(host.mainloop());

    // If the exit sentinel reached the shell the mainloop would reap the process and the task
    // would complete.
    stdin
        .send(StdinMsg::new(
            1,
            StdinMsgKind::Bytes(bytes::Bytes::from(
                format!("{MOCK_EXIT_LINE}\n").into_bytes(),
            )),
        ))
        .await
        .expect("failed to send stale stdin");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !task.is_finished(),
        "stale-generation input must not reach the shell",
    );

    stdin
        .send(stdin_bytes(format!("{MOCK_EXIT_LINE}\n").into_bytes()))
        .await
        .expect("failed to send stdin");
    tokio::time::timeout(Duration::from_secs(10), &mut task)
        .await
        .expect("mainloop should terminate after the shell exits")
        .expect("host task should not panic during teardown")
        .expect("mainloop should return the reaped exit status");
}

/// [`Host::hook_plan`] needs a composition to exist before it plans a hook run. The plan runs no
/// hook script, so an empty one is enough.
fn bare_composition() -> Arc<boxes::core::compose::Composition> {
    use boxes::wire::request::{COMPOSITION_SNAPSHOT_VERSION, WireComposition};
    Arc::new(
        boxes::core::compose::Composition::try_from(WireComposition {
            version: COMPOSITION_SNAPSHOT_VERSION,
            vars: Vec::new(),
            attachments: Vec::new(),
            packages: Vec::new(),
            lifecycle_hooks: Vec::new(),
            orientation: Default::default(),
        })
        .expect("an empty composition snapshot converts back"),
    )
}

/// Reports the given none-box seal and runs a stand-in shell with exactly one child, so
/// [`Host::session_leader_pid`] resolves as it does behind a real session.
struct SealingMockLauncher {
    seal_injection: bool,
}

impl BoxLauncher for SealingMockLauncher {
    type Process = MockProcess;
    type Guard = ();

    fn entrypoint(&self) -> io::Result<LaunchEntrypoint> {
        Ok(LaunchEntrypoint::Shell)
    }

    async fn launch(
        self,
        _guest: bool,
        _box_id: boxes::BoxId,
        _name: String,
        _username: String,
        _paths: BoxPaths,
        sz: WinSize,
    ) -> io::Result<Launched<MockProcess, ()>> {
        let pty = Pty::open(sz)?;
        // The `&` forces a fork, so the shell stays alive holding exactly one
        // child for `session_leader_pid` to resolve.
        let mut command = std::process::Command::new("/bin/sh");
        command.arg("-c").arg("sleep 30 & wait");
        command.stdin(std::process::Stdio::from(pty.dup_slave_fd()?));
        command.stdout(std::process::Stdio::from(pty.dup_slave_fd()?));
        let tty_path = pty.slave_path().to_path_buf();
        let (master, slave) = pty.into_fds();
        command.stderr(std::process::Stdio::from(slave));

        let process = command.spawn()?;

        Ok(Launched {
            master,
            process: MockProcess::new(MockBackend { child: process }),
            guard: (),
            net_guard: None,
            tty_path,
            seal_injection: self.seal_injection,
            leaf: None,
            host_ip_enforcement: None,
            listen_plan: None,
            start_gate: None,
            shell_held: false,
            program_gate: None,
            pipes: None,
        })
    }
}

/// Hands back a shut program gate at `gate`, as the real launcher does for a program the spec
/// names.
struct GatedMockLauncher {
    gate: std::path::PathBuf,
}

impl BoxLauncher for GatedMockLauncher {
    type Process = MockProcess;
    type Guard = ();

    fn entrypoint(&self) -> io::Result<LaunchEntrypoint> {
        Ok(LaunchEntrypoint::Shell)
    }

    async fn launch(
        self,
        _guest: bool,
        _box_id: boxes::BoxId,
        _name: String,
        _username: String,
        _paths: BoxPaths,
        sz: WinSize,
    ) -> io::Result<Launched<MockProcess, ()>> {
        let pty = Pty::open(sz)?;
        let mut command = std::process::Command::new("/bin/sh");
        command.arg("-c").arg("sleep 30");
        command.stdin(std::process::Stdio::from(pty.dup_slave_fd()?));
        command.stdout(std::process::Stdio::from(pty.dup_slave_fd()?));
        let tty_path = pty.slave_path().to_path_buf();
        let (master, slave) = pty.into_fds();
        command.stderr(std::process::Stdio::from(slave));
        let process = command.spawn()?;
        Ok(Launched {
            master,
            process: MockProcess::new(MockBackend { child: process }),
            guard: (),
            net_guard: None,
            tty_path,
            seal_injection: false,
            leaf: None,
            host_ip_enforcement: None,
            listen_plan: None,
            start_gate: None,
            shell_held: false,
            program_gate: Some(sandbox::StartGate::create(self.gate).map_err(io::Error::other)?),
            pipes: None,
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_holds_a_program_s_gate_until_asked_to_release_it() {
    let dir = tempfile::tempdir().unwrap();
    let params = || HostParams {
        name: "test-session".to_string(),
        username: "user".to_string(),
        paths: test_paths(),
        sz: DEFAULT_SIZE,
        channel: None,
        control: None,
        delta: None,
        archives_dir: std::env::temp_dir(),
        holds_host_row: false,
        ends_with_entrypoint: false,
        box_id: boxes::BoxId::nil(),
        composition: Some(bare_composition()),
        connection_env: ConnectionEnv::new(),
        #[cfg(target_os = "linux")]
        name_marker: None,
    };

    let released = dir.path().join("released");
    let (handle, task, _) = Host::spawn(
        GatedMockLauncher {
            gate: released.clone(),
        },
        params(),
    )
    .await
    .expect("host");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(released.exists(), "the host holds the gate after the spawn");
    handle.release_program().await.expect("the host answers");
    assert!(!released.exists(), "the release opened the gate");
    handle.kill(false).await.expect("the host takes the kill");
    let _ = task.await;

    let killed = dir.path().join("killed");
    let (handle, task, _) = Host::spawn(
        GatedMockLauncher {
            gate: killed.clone(),
        },
        params(),
    )
    .await
    .expect("host");
    handle.kill(false).await.expect("the host takes the kill");
    let _ = task.await;
    assert!(!killed.exists(), "a host that ended took its gate with it");
}

/// Its program waits at a shut program gate at `gate`, as the real launcher's program does, then
/// runs `body` (a shell command) and exits at once.
struct GatedTerminalLauncher {
    gate: std::path::PathBuf,
    body: &'static str,
}

impl BoxLauncher for GatedTerminalLauncher {
    type Process = MockProcess;
    type Guard = ();

    fn entrypoint(&self) -> io::Result<LaunchEntrypoint> {
        Ok(LaunchEntrypoint::Argv {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), self.script()],
        })
    }

    async fn launch(
        self,
        _guest: bool,
        _box_id: boxes::BoxId,
        _name: String,
        _username: String,
        _paths: BoxPaths,
        sz: WinSize,
    ) -> io::Result<Launched<MockProcess, ()>> {
        let program_gate =
            Some(sandbox::StartGate::create(self.gate.clone()).map_err(io::Error::other)?);
        let pty = Pty::open(sz)?;
        let mut command = std::process::Command::new("/bin/sh");
        command.arg("-c").arg(self.script());
        command.stdin(std::process::Stdio::from(pty.dup_slave_fd()?));
        command.stdout(std::process::Stdio::from(pty.dup_slave_fd()?));
        let tty_path = pty.slave_path().to_path_buf();
        let (master, slave) = pty.into_fds();
        command.stderr(std::process::Stdio::from(slave));
        let process = command.spawn()?;
        drop(command);
        Ok(Launched {
            master,
            process: MockProcess::new(MockBackend { child: process }),
            guard: (),
            net_guard: None,
            tty_path,
            seal_injection: false,
            leaf: None,
            host_ip_enforcement: None,
            listen_plan: None,
            start_gate: None,
            shell_held: false,
            program_gate,
            pipes: None,
        })
    }
}

impl GatedTerminalLauncher {
    fn script(&self) -> String {
        format!(
            "while [ -e '{}' ]; do sleep 0.01; done; {}; exit 0",
            self.gate.display(),
            self.body
        )
    }
}

/// A command on the terminal that an attach starts is released after the attach's binding is in
/// place, as the box actor releases it (`mint_box_host`). The host reads the terminal before
/// it reports the end, so a program that prints and exits at once still reaches the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_terminal_program_released_after_the_attach_reaches_the_client() {
    let stored = StoredBox::new();
    let gate = stored._tmp.path().join("program-gate");
    let (host, handle) = Host::build(
        GatedTerminalLauncher {
            gate: gate.clone(),
            body: "printf 'GATED-MARK\\n'",
        },
        stored.params(),
    )
    .await
    .expect("failed to build host");
    let task = crate::traced::spawn(host.mainloop());
    let (mut channel, _client) = ssh_attach(&handle).await;
    handle.release_program().await.expect("the host answers");
    let mut seen = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while !String::from_utf8_lossy(&seen).contains("GATED-MARK") {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => seen.extend_from_slice(&data),
                Some(_) => {}
                None => break,
            }
        }
    })
    .await;
    assert!(
        String::from_utf8_lossy(&seen).contains("GATED-MARK"),
        "the attached client reads what the program printed before it exited: {:?}",
        String::from_utf8_lossy(&seen)
    );
    assert!(
        stored.log().contains("GATED-MARK"),
        "the box's log has it too: {:?}",
        stored.log()
    );
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
}

/// The loop reads what the terminal's master holds before it reports the end, so output from a
/// program that exits before the first read reaches the box's log, and an attached binding by the
/// same path. Without `Host::read_terminal_rest` the first poll reaps the process and ends, and
/// the log stays empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_terminal_program_that_exits_before_the_loop_reads_keeps_its_output() {
    use mfile::spec::{BoxSpec, Entrypoint, SpecFlags};

    let stored = StoredBox::new();
    let mut spec = BoxSpec::from_entry(mfile::spec::EntrySource::default(), SpecFlags::default());
    spec.pty_enabled = true;
    spec.entrypoint = Entrypoint::Exec(vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "printf 'FAST-EXIT-MARK\\n'; exit 0".to_string(),
    ]);
    let launcher = MockLauncher::default().and_spec(LaunchSpec {
        spec: Some(Arc::new(spec)),
        for_hooks: false,
    });
    let (host, _handle) = Host::build(launcher, stored.params())
        .await
        .expect("failed to build host");
    // The program prints and exits before the loop runs at all, so the
    // loop's first poll reaps it before any read of the terminal.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let code = tokio::time::timeout(Duration::from_secs(10), host.mainloop())
        .await
        .expect("the host ends with its program")
        .expect("the loop ends cleanly");
    assert_eq!(code, 0, "the program's own exit code");
    assert!(
        stored.log().contains("FAST-EXIT-MARK"),
        "the box's log keeps what the program printed before the reap: {:?}",
        stored.log()
    );
}

/// At the reap the host waits for the binding's mailbox instead of shedding a binding that is only
/// behind. The mailbox has the production size (four messages) and is full at the reap, and
/// nothing reads it until after. The program prints 12 KiB, more than one of the host's 8 KiB
/// reads and less than a pty holds unread (about 17 KiB on Linux 7.3), so it exits before the loop
/// reads. What was queued, then every byte printed, then the end must arrive in that order. With
/// the reap's sends as `try_send` the first finds the mailbox full and neither the bytes nor the
/// end arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reap_hands_a_full_binding_every_byte_then_the_end() {
    use mfile::spec::{BoxSpec, Entrypoint, SpecFlags};

    const PRINTED: usize = 12 * 1024;
    let stored = StoredBox::new();
    let mut spec = BoxSpec::from_entry(mfile::spec::EntrySource::default(), SpecFlags::default());
    spec.pty_enabled = true;
    spec.entrypoint = Entrypoint::Exec(vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!("head -c {PRINTED} /dev/zero | tr '\\0' x; exit 0"),
    ]);
    let launcher = MockLauncher::default().and_spec(LaunchSpec {
        spec: Some(Arc::new(spec)),
        for_hooks: false,
    });
    let (mut host, _handle) = Host::build(launcher, stored.params())
        .await
        .expect("failed to build host");
    let (tx, mut rx) = mpsc::channel(4);
    for _ in 0..4 {
        tx.try_send(BindingMsg::Stdin(b"QUEUED".to_vec()))
            .expect("the mailbox has room for four");
    }
    host.remote = Some((tx, crate::traced::spawn(async {}), CancellationToken::new()));
    // The program prints and exits before the loop runs, and the full
    // mailbox keeps the loop from reading the terminal meanwhile.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let task = crate::traced::spawn(host.mainloop());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut queued = 0;
    let mut printed = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(msg) = rx.recv().await {
            match msg {
                BindingMsg::Stdin(b) if b == b"QUEUED" && printed.is_empty() => queued += 1,
                BindingMsg::Stdin(b) => printed.extend_from_slice(&b),
                BindingMsg::TeardownDueToProcessExit { .. } => return true,
                _ => {}
            }
        }
        false
    })
    .await
    .expect("the binding's mailbox is handed everything within the bound");
    assert!(ended, "the end reaches the binding, after the bytes");
    assert_eq!(
        queued, 4,
        "what was queued before the reap still comes first"
    );
    assert_eq!(
        printed.iter().filter(|&&b| b == b'x').count(),
        PRINTED,
        "every byte the program printed comes before the end"
    );
    let code = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the host ends with its program")
        .expect("the host task does not panic")
        .expect("the loop ends cleanly");
    assert_eq!(code, 0, "the program's own exit code");
    assert!(
        stored.log().matches('x').count() >= PRINTED,
        "the box's log has every byte too"
    );
}

/// The attached client reads every byte a released program printed before it reads the program's
/// end. The 40 KiB output exceeds what the binding's four-message mailbox holds in the host's
/// 8 KiB reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_released_terminal_program_s_output_reaches_the_client_before_its_end() {
    let stored = StoredBox::new();
    let gate = stored._tmp.path().join("program-gate");
    let mut params = stored.params();
    // A command on the terminal ends its box, so no shell-exit prompt follows its output: the
    // client's channel ends with the exit.
    params.ends_with_entrypoint = true;
    let (host, handle) = Host::build(
        GatedTerminalLauncher {
            gate: gate.clone(),
            body: "head -c 40960 /dev/zero | tr '\\0' %",
        },
        params,
    )
    .await
    .expect("failed to build host");
    let task = crate::traced::spawn(host.mainloop());
    let (mut channel, _client) = ssh_attach(&handle).await;
    handle.release_program().await.expect("the host answers");
    let mut xs = 0;
    let mut at_end = None;
    let _ = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    xs += data.iter().filter(|&&b| b == b'%').count();
                }
                Some(russh::ChannelMsg::ExitStatus { .. } | russh::ChannelMsg::Eof) => {
                    if at_end.is_none() {
                        at_end = Some(xs);
                    }
                }
                Some(russh::ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
    })
    .await;
    assert_eq!(
        at_end,
        Some(40960),
        "the client reads all 40 KiB, then the end; it read {xs} bytes in all"
    );
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
}

/// A backend that holds its program itself, as the box launcher's does at
/// the launch's held gate, and notes when it is told to let it start.
struct HeldProgramBackend {
    child: MockBackend,
    released: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// What the backend answers when the host reads whether the program
    /// started.
    started: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Set once this backend has answered that the program started.
    start_read: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ProcessBackend for HeldProgramBackend {
    fn container_pid(&self) -> u32 {
        self.child.container_pid()
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitReport>> {
        self.child.try_wait()
    }

    fn wait(&mut self) -> io::Result<ExitReport> {
        self.child.wait()
    }

    fn kill(&mut self) -> io::Result<()> {
        self.child.kill()
    }

    fn release_program(&mut self) {
        self.released
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn program_start_read(&mut self) -> bool {
        let started = self.started.load(std::sync::atomic::Ordering::SeqCst);
        if started {
            self.start_read
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        started
    }
}

/// A launcher whose box's program is held by its process and by no gate of
/// the launch's.
struct HeldProgramLauncher {
    released: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    started: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Set once the host has read the start.
    start_read: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The program is a shell held for its first attach
    /// ([`Launched::shell_held`]).
    shell_held: bool,
}

impl BoxLauncher for HeldProgramLauncher {
    type Process = HostProcess<HeldProgramBackend>;
    type Guard = ();

    fn entrypoint(&self) -> io::Result<LaunchEntrypoint> {
        Ok(LaunchEntrypoint::Shell)
    }

    async fn launch(
        self,
        _guest: bool,
        _session_id: boxes::BoxId,
        _name: String,
        _username: String,
        _paths: BoxPaths,
        sz: WinSize,
    ) -> io::Result<Launched<Self::Process, ()>> {
        let pty = Pty::open(sz)?;
        let mut command = std::process::Command::new("/bin/sh");
        command.arg("-c").arg("sleep 30");
        command.stdin(std::process::Stdio::from(pty.dup_slave_fd()?));
        command.stdout(std::process::Stdio::from(pty.dup_slave_fd()?));
        let tty_path = pty.slave_path().to_path_buf();
        let (master, slave) = pty.into_fds();
        command.stderr(std::process::Stdio::from(slave));
        let child = command.spawn()?;
        Ok(Launched {
            master,
            process: HostProcess::new(HeldProgramBackend {
                child: MockBackend { child },
                released: self.released,
                started: self.started,
                start_read: self.start_read,
            }),
            guard: (),
            net_guard: None,
            tty_path,
            seal_injection: false,
            leaf: None,
            host_ip_enforcement: None,
            listen_plan: None,
            start_gate: None,
            shell_held: self.shell_held,
            program_gate: None,
            pipes: None,
        })
    }
}

/// A box whose launcher holds the program at a gate of the launch's own
/// hands back no [`Launched::program_gate`]: the host tells the process to
/// let the program start when the box actor asks, and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_tells_a_process_that_holds_its_program_when_to_start_it() {
    let released = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (handle, task, _) = Host::spawn(
        HeldProgramLauncher {
            released: released.clone(),
            started: std::sync::Arc::new(true.into()),
            start_read: std::sync::Arc::default(),
            shell_held: false,
        },
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: Some(bare_composition()),
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("host");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let told = || released.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(told(), 0, "the host held the program after the spawn");
    handle.release_program().await.expect("the host answers");
    assert_eq!(told(), 1, "the release reached the process");
    handle.kill(false).await.expect("the host takes the kill");
    let _ = task.await;
    assert_eq!(told(), 1, "a host that ends tells nothing more");
}

/// The host answers a release once the program's start is read, and leaves
/// the thread to other tasks until then. The runtime has one worker, so the
/// task that marks the start runs only if the host lets go of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn the_wait_for_a_released_programs_start_holds_no_worker() {
    use std::sync::atomic::Ordering::SeqCst;
    let released = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let start_read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (handle, task, _) = Host::spawn(
        HeldProgramLauncher {
            released: released.clone(),
            started: started.clone(),
            start_read: start_read.clone(),
            shell_held: false,
        },
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: Some(bare_composition()),
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("host");
    let starter = crate::traced::spawn({
        let (released, started) = (released.clone(), started.clone());
        async move {
            while released.load(SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            started.store(true, SeqCst);
        }
    });
    handle.release_program().await.expect("the host answers");
    assert!(
        start_read.load(SeqCst),
        "the host answered before it read the program's start"
    );
    starter.await.expect("the task that marks the start");
    handle.kill(false).await.expect("the host takes the kill");
    let _ = task.await;
}

/// A launch minted only for hooks under the box launcher holds its shell at
/// the launch's own gate ([`Launched::shell_held`]). The box actor's release
/// after the launch leaves it there, and the first attach opens it, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_holds_a_hook_launchs_shell_for_its_first_attach() {
    let released = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (handle, task, _) = Host::spawn(
        HeldProgramLauncher {
            released: released.clone(),
            started: std::sync::Arc::new(true.into()),
            start_read: std::sync::Arc::default(),
            shell_held: true,
        },
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: Some(bare_composition()),
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("host");
    let told = || released.load(std::sync::atomic::Ordering::SeqCst);
    handle.release_program().await.expect("the host answers");
    assert_eq!(told(), 0, "the shell waits for an attach, not the launch");
    // Each release after an attach is answered after that attach is done,
    // and reaches the process itself once the shell is no longer held.
    let (_channel, _client) = ssh_attach(&handle).await;
    handle.release_program().await.expect("the host answers");
    assert_eq!(told(), 2, "the first attach started the shell");
    let (_second, _second_client) = ssh_attach(&handle).await;
    handle.release_program().await.expect("the host answers");
    assert_eq!(told(), 3, "a later attach starts nothing");
    handle.kill(false).await.expect("the host takes the kill");
    let _ = task.await;
}

/// A hook joins the box's namespaces rather than being forked from the filtered shell, so
/// without the none-box seal it would be unfiltered and could open sockets, `AF_VSOCK` to the host
/// included, from inside a sealed box. `hook_plan` is where the seal has to arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hook_injections_carry_the_box_s_none_box_seal() {
    for (sealing, expected) in [(true, true), (false, false)] {
        let (mut host, _handle) = Host::build(
            SealingMockLauncher {
                seal_injection: sealing,
            },
            HostParams {
                name: "test-session".to_string(),
                username: "user".to_string(),
                paths: test_paths(),
                sz: DEFAULT_SIZE,
                channel: None,
                control: None,
                delta: None,
                archives_dir: std::env::temp_dir(),
                holds_host_row: false,
                ends_with_entrypoint: false,
                box_id: boxes::BoxId::nil(),
                composition: Some(bare_composition()),
                connection_env: ConnectionEnv::new(),
                #[cfg(target_os = "linux")]
                name_marker: None,
            },
        )
        .await
        .expect("failed to build host");

        // The stand-in shell forks its child a moment after `spawn` returns, so the leader may not
        // exist on the first ask. A real session runs hooks long after launch. The wait is bounded
        // so a box that can never plan fails instead of hanging.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let plan = loop {
            if let Some(plan) = host.hook_plan(crate::hooks::HookEvent::Attach) {
                break plan;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "a live session with a composition never planned a hook run",
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let _ = host.process.kill();
        assert_eq!(
            plan.commands.seal_none_box, expected,
            "the hook injection must carry the session's none-box seal",
        );
    }
}

/// The files the kernel makes with a cgroup, modelled empty over a stand-in tree. The installer's
/// tree has them in its delegated directories, so the entry has only the migration left to make.
const CGROUP_KERNEL_FILES: [&str; 3] = ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"];

fn model_cgroup_files(dir: &std::path::Path) {
    for name in CGROUP_KERNEL_FILES {
        std::fs::write(dir.join(name), "")
            .unwrap_or_else(|e| panic!("modeling {name} in {}: {e}", dir.display()));
    }
}

/// The daemon's leaf `<root>/daemon` is a sibling of every box leaf. It is not the tree root,
/// where enabling a controller would make the box leaves unusable and the daemon's fetches could
/// not be told apart from a box's, and not inside `boxes/`, which holds boxes and nothing else.
///
/// The placement is this process's pid written to its leaf's `cgroup.procs`. It is asserted over a
/// stand-in tree because the test host may have no cgroup2. Only the guest's pid 1 builds the
/// tree, on the cgroup2 it mounted.
#[test]
fn daemon_enters_its_own_leaf() {
    let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
    let root = tree.path();

    // The installer's tree: both directories made, with the kernel's files modelled into the
    // daemon's leaf because nothing behind the stand-in makes them at `mkdir`.
    std::fs::create_dir_all(sandbox::classifier::daemon_leaf(root))
        .expect("the installer makes the daemon's leaf");
    std::fs::create_dir_all(root.join(sandbox::classifier::BOXES_DIR))
        .expect("the installer makes the box cohort");
    model_cgroup_files(&sandbox::classifier::daemon_leaf(root));

    sandbox::classifier::enter_daemon_leaf(root)
        .expect("the daemon enters its own leaf in the installer's tree");

    let daemon = sandbox::classifier::daemon_leaf(root);
    let procs = daemon.join("cgroup.procs");
    assert_eq!(
        std::fs::read_to_string(&procs).expect("reading the daemon leaf's procs file"),
        format!("{}\n", std::process::id()),
        "the daemon is placed by writing its own pid to its leaf's cgroup.procs"
    );
    assert_eq!(
        daemon,
        root.join(sandbox::classifier::DAEMON_LEAF),
        "the daemon's leaf is one component under the tree root"
    );
    let cohort = root.join(sandbox::classifier::BOXES_DIR);
    assert!(
        cohort.is_dir(),
        "the cohort directory exists for the boxes to come"
    );

    // A box leaf carries a `memory.max` only when the cgroup above it carries the memory
    // controller. `boxes/` holds no process, so enabling it breaks no internal-process rule.
    assert_eq!(
        std::fs::read_to_string(cohort.join("cgroup.subtree_control"))
            .expect("the daemon enables the memory controller on the cohort"),
        "+memory\n",
        "the leaf must carry the limit a reader would look for in it"
    );
    // The installer made the tree root, so the entry asks nothing of it: natively this process is
    // still a member of the root until placed, and a controller enabled on a cgroup that holds a
    // process makes its children `domain invalid`.
    assert!(
        !root.join("cgroup.subtree_control").exists(),
        "the entry leaves a root it found made to the installer"
    );

    let a_box =
        sandbox::classifier::create_box_leaf(root, "a session", sandbox::config::Verdict::Deny)
            .expect("creating a box's leaf in the same tree");
    assert_eq!(
        a_box.parent(),
        Some(
            root.join(sandbox::classifier::BOXES_DIR)
                .join(sandbox::config::DENY_DIR)
                .as_path()
        ),
        "a box's leaf lives in its verdict's subtree, one level under the \
         cohort — never directly under the cohort, where the refusing rule's \
         match would silently miss it: {}",
        a_box.display()
    );
    assert_ne!(
        a_box.parent(),
        daemon.parent(),
        "a box's leaf and the daemon's are siblings' subtrees apart, never the \
         same directory"
    );

    // Re-entering is harmless: a restarted daemon stays one member, and on a real tree the second
    // write is a no-op.
    sandbox::classifier::enter_daemon_leaf(root).expect("re-entering the daemon's leaf");
    let members = std::fs::read_to_string(&procs).expect("re-reading the daemon leaf's procs");
    assert!(
        members
            .lines()
            .any(|member| member == std::process::id().to_string()),
        "the daemon is still a member of its own leaf: {members:?}"
    );

    // The guest's pid 1 builds the whole tree itself on the cgroup2 it mounted, so the root is a
    // path that does not exist yet. An entry that made only the levels below the root would fail
    // on the first and leave the guest with no tree. The stand-in has no kernel to make the
    // `cgroup.procs` the entry writes into, so the write reports the leaf as missing, which over a
    // real tree it never does.
    let bare = tempfile::tempdir().expect("a bare stand-in tree, nothing installed in it");
    let slice = std::path::Path::new(sandbox::classifier::TREE_ROOT)
        .file_name()
        .expect("the tree root is a path with a name");
    let root = bare.path().join(slice);
    let entry = sandbox::classifier::enter_daemon_leaf(&root)
        .expect_err("over a bare stand-in no kernel made the daemon leaf's cgroup.procs");
    assert_eq!(
        entry.kind(),
        std::io::ErrorKind::NotFound,
        "the entry's write is a migration into a leaf that must already hold \
         its kernel-made files: a missing one is a missing leaf"
    );
    let cohort = root.join(sandbox::classifier::BOXES_DIR);
    for (dir, level) in [
        (root.as_path(), "the tree root"),
        (cohort.as_path(), "the cohort the subtrees live in"),
        (
            cohort.join(sandbox::config::DENY_DIR).as_path(),
            "the deny subtree",
        ),
        (
            cohort.join(sandbox::config::ALLOW_DIR).as_path(),
            "the allow subtree",
        ),
    ] {
        assert!(
            dir.is_dir(),
            "the pid-1 entry builds {level} where it has the privilege to: {}",
            dir.display()
        );
    }
    assert!(
        sandbox::classifier::daemon_leaf(&root).is_dir(),
        "the pid-1 entry builds its own leaf where it has the privilege to"
    );
    // The root this entry made holds nothing, so the memory controller is enabled on it and on the
    // cgroup above it (the guest's mount root, which the kernel exempts from the internal-process
    // rule). Without both, the cohort's own `+memory` is refused and a box leaf carries no
    // `memory.max`.
    for (dir, level) in [
        (bare.path(), "the cgroup above the root the entry made"),
        (root.as_path(), "the root the entry made"),
        (cohort.as_path(), "the cohort"),
    ] {
        assert_eq!(
            std::fs::read_to_string(dir.join("cgroup.subtree_control"))
                .ok()
                .as_deref(),
            Some("+memory\n"),
            "the pid-1 entry asks for the memory controller on {level}: {}",
            dir.display()
        );
    }
}

/// Which undecided host-address boxes a launch refuses, and with what words. In the guest a
/// missing or undelegated cgroup2 tree is a broken image, so a box that would speak with the VM's
/// address and no verdict of its own is refused rather than run unenforced. So is a deny-all box
/// whose table is not loaded, because in an undecided leaf it would look refused while nothing
/// refuses its connections. An allow box needs no verdict enforced, so a guest that places it runs
/// it.
///
/// Natively only a placed deny-all box refuses, when the table's marker vouches for a refusal the
/// probe did not read or its effect could not be read at all. Every other native state is one a
/// person can fix from this host and stays advisory. The words name the cause and the command that
/// ends it. A stand-in tree cannot produce a placed box, so this test carries that case.
#[test]
fn which_undecided_host_address_boxes_are_refused_and_with_what_words() {
    use crate::net::classifier::{Cause, Decision};
    use boxes::NetworkMode;
    use sandbox::config::Verdict;

    const BROKEN_IMAGE: &str = "(broken guest image)";
    const INTERIM: &str = "(guest-side classifier enforcement is not available yet)";
    let table_not_in_force: &str = "the table's refusal is not in force";

    // The guest's unplaceable box, either verdict: no leaf means no verdict, whatever the
    // declaration picked.
    for verdict in [Verdict::Deny, Verdict::Allow] {
        let refusal = refused_unenforced_host_address_box(
            true,
            NetworkMode::HostNet,
            verdict,
            false,
            Some(&Decision::undecidable(Cause::CannotConfine)),
        )
        .expect("a guest that cannot place a host-address box refuses it");
        assert!(
            refusal.contains(BROKEN_IMAGE),
            "the unplaceable box names the broken image it is: {refusal}"
        );
    }
    assert!(
        refused_unenforced_host_address_box(
            true,
            NetworkMode::HostNet,
            Verdict::Deny,
            true,
            Some(&Decision::decided())
        )
        .is_none(),
        "a guest that placed a deny-all box in a loaded tree runs it, refused \
         by the table rather than by the launch"
    );
    // An allow box needs no verdict enforced, table loaded or not, on either kind of host and over
    // every undecided cause.
    for cause in [
        Cause::GuestTableNotLoaded,
        Cause::StepNotInstalled,
        Cause::CannotConfine,
        Cause::TableNotEffective,
        Cause::ProbeUnreadable,
    ] {
        let undecidable = Decision::undecidable(cause);
        for guest in [true, false] {
            assert!(
                refused_unenforced_host_address_box(
                    guest,
                    NetworkMode::HostNet,
                    Verdict::Allow,
                    true,
                    Some(&undecidable),
                )
                .is_none(),
                "an allow box needs no verdict enforced, so {guest} runs it over \
                 {cause:?}"
            );
        }
    }
    // A deny-all box placed on a guest whose table is not loaded is refused for the interim, and
    // so is every undecidable cause on a guest, because the image owns all of them.
    for cause in [
        Cause::GuestTableNotLoaded,
        Cause::StepNotInstalled,
        Cause::CannotConfine,
        Cause::TableNotEffective,
        Cause::ProbeUnreadable,
    ] {
        let refusal = refused_unenforced_host_address_box(
            true,
            NetworkMode::HostNet,
            Verdict::Deny,
            true,
            Some(&Decision::undecidable(cause)),
        )
        .expect("a guest that places a deny-all box while undecided refuses it");
        assert!(
            refusal.contains(INTERIM),
            "the guest's placed deny-all refusal names the interim, over {cause:?} \
             as over every undecided cause: {refusal}"
        );
    }
    // Natively, the two probe causes refuse the placed deny-all box, each naming its own cause.
    // The table's cause names the command that reloads it.
    let ineffective = refused_unenforced_host_address_box(
        false,
        NetworkMode::HostNet,
        Verdict::Deny,
        true,
        Some(&Decision::undecidable(Cause::TableNotEffective)),
    )
    .expect("a native deny-all box whose marker outlived its table is refused");
    assert!(
        ineffective.contains(table_not_in_force)
            && ineffective.contains(&sandbox::classifier::install_hint()),
        "the native TableNotEffective refusal names the cause and the command \
         that ends it: {ineffective}"
    );
    let unreadable = refused_unenforced_host_address_box(
        false,
        NetworkMode::HostNet,
        Verdict::Deny,
        true,
        Some(&Decision::undecidable(Cause::ProbeUnreadable)),
    )
    .expect("a native deny-all box whose probe could not read the table is refused");
    assert!(
        unreadable.contains("could not be read"),
        "the native ProbeUnreadable refusal names the unreadable effect it \
         refused on: {unreadable}"
    );
    // A probe cause re-spelled DaemonNotPlaced still refuses a box that was placed.
    let unplaced_daemon = refused_unenforced_host_address_box(
        false,
        NetworkMode::HostNet,
        Verdict::Deny,
        true,
        Some(&Decision::undecidable(Cause::DaemonNotPlaced)),
    )
    .expect("a placed deny-all box over an unplaced daemon's cause is refused");
    assert!(
        unplaced_daemon.contains("not in its classifier leaf")
            && unplaced_daemon.contains(&sandbox::classifier::install_hint()),
        "the DaemonNotPlaced refusal names the daemon's placement and its \
         command: {unplaced_daemon}"
    );
    // The rest of the native matrix stays advisory: causes this host can fix from itself, the
    // unplaced box, and the decided host all run, enforced where the tree and table allow and
    // unenforced with a log line otherwise.
    for (cause, placed, decided, why) in [
        (
            Cause::StepNotInstalled,
            true,
            false,
            "a native host without the step keeps the advisory posture",
        ),
        (
            Cause::CannotConfine,
            true,
            false,
            "a native host that cannot confine a box keeps the advisory posture",
        ),
        (Cause::TableNotEffective, false, false, "the unplaced box"),
        (Cause::ProbeUnreadable, false, false, "the unplaced box"),
        (Cause::StepNotInstalled, false, false, "the unplaced box"),
        (Cause::CannotConfine, false, false, "the unplaced box"),
        (Cause::DaemonNotPlaced, false, false, "the unplaced box"),
        (Cause::GuestTableNotLoaded, true, true, "the decided host"),
    ] {
        let decision = if decided {
            Decision::decided()
        } else {
            Decision::undecidable(cause)
        };
        assert!(
            refused_unenforced_host_address_box(
                false,
                NetworkMode::HostNet,
                Verdict::Deny,
                placed,
                Some(&decision),
            )
            .is_none(),
            "natively {why} is never refused, over {cause:?}"
        );
    }
    // No other network mode is the box the refusal is for, on either host: a none box claims no
    // address, and an own-IP box's address is the switch's to decide.
    for (guest, mode, why) in [
        (
            true,
            NetworkMode::NoNet,
            "a none box claims no address to speak with",
        ),
        (
            true,
            NetworkMode::OwnIp,
            "an own-IP box's address is the switch's to decide, not the cgroup's",
        ),
        (false, NetworkMode::NoNet, "a native none box, likewise"),
        (false, NetworkMode::OwnIp, "a native own-IP box, likewise"),
    ] {
        for cause in [
            Some(Decision::undecidable(Cause::TableNotEffective)),
            Some(Decision::undecidable(Cause::CannotConfine)),
            Some(Decision::decided()),
            None,
        ] {
            assert!(
                refused_unenforced_host_address_box(
                    guest,
                    mode,
                    Verdict::Deny,
                    true,
                    cause.as_ref(),
                )
                .is_none(),
                "{why}: the mode is not the box the refusal is for"
            );
        }
    }
}

/// A leaf a fresh launch finds is either a leftover from a daemon death the start sweep could not
/// have seen (the daemon died between creating the leaf and spawning the box into it) or another
/// box's. The `rmdir` in [`sandbox::classifier::remove_box_leaf`] tells them apart: a cgroup
/// holding a process cannot be removed, so a leftover that goes was nobody's and one that stays
/// belongs to a box the daemon no longer knows. Over a stand-in tree the modelled kernel files
/// stand in for the members.
#[test]
fn a_leftover_leaf_is_reclaimed_but_a_held_one_refuses_the_launch() {
    let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
    let cohort = tree.path().join(sandbox::classifier::BOXES_DIR);
    let subtree = cohort.join(sandbox::config::DENY_DIR);
    std::fs::create_dir_all(&subtree).expect("the cohort directory and its subtree");
    let id = boxes::BoxId::nil();
    // One verdict for the whole proof: the reclaim is the same code path in
    // either subtree, and a box's verdict is fixed at create.
    let verdict = sandbox::config::Verdict::Deny;
    let named = sandbox::classifier::box_leaf(tree.path(), &id.to_string(), verdict);

    let (leaf, reclaimed) = super::create_or_reclaim_box_leaf(tree.path(), &id, verdict)
        .expect("the fresh launch creates its leaf");
    assert!(!reclaimed, "a fresh launch reclaims nothing");
    assert_eq!(
        leaf, named,
        "the leaf is named by the session that holds it, in its verdict's subtree"
    );

    // The leftover is empty, as a launch that never reached its spawn leaves it. The launch
    // recreates the leaf for this box rather than reusing the directory.
    let (leaf, reclaimed) = super::create_or_reclaim_box_leaf(tree.path(), &id, verdict)
        .expect("an empty leftover is reclaimed");
    assert!(
        reclaimed,
        "an empty leftover is reclaimed: the launch tried its rmdir, the \
         kernel's own test that a cgroup holds no process, and it went"
    );
    assert_eq!(
        leaf, named,
        "the reclaimed leaf is this session's, recreated"
    );

    // Over a real tree the kernel refuses the rmdir while the cgroup holds a process. Over this
    // stand-in the modelled procs file stands in for the members. The launch is refused rather
    // than placing this box in another box's cgroup.
    model_cgroup_files(&leaf);
    let held = super::create_or_reclaim_box_leaf(tree.path(), &id, verdict)
        .expect_err("a leaf another session holds is not taken over");
    assert_eq!(
        held.kind(),
        std::io::ErrorKind::AlreadyExists,
        "the held leaf surfaces as the collision it is, not as a leftover"
    );
    for named in [
        "its rmdir",
        "another session holds this one's classifier leaf",
    ] {
        assert!(
            held.to_string().contains(named),
            "the refusal says what would have had to be true for the leaf to \
             have been reclaimable: {held}"
        );
    }
    assert!(
        leaf.is_dir(),
        "the held leaf outlives the launch that would have taken it over"
    );
}

/// The launch records its own outcome, never the node fact re-read beside it. A host-address box
/// with a leaf is recorded `per_box` whatever the table is doing, because the reads lower it to
/// what the host can currently honour (`displayed_host_ip_enforcement`), but only while the
/// classifier can enforce the declaration: a placed box whose rules no per-box verdict enforces is
/// recorded `none`. A host-address box without a leaf is recorded `none` for its life. A none box
/// or an own-IP box has no host address to decide on.
#[test]
fn host_ip_enforcement_says_what_the_launch_decided() {
    use boxes::NetworkMode;

    let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
    std::fs::create_dir_all(
        tree.path()
            .join(sandbox::classifier::BOXES_DIR)
            .join(sandbox::config::DENY_DIR),
    )
    .expect("the cohort directory and its subtree");
    let leaf = sandbox::config::ClassifierLeaf::new(
        sandbox::classifier::create_box_leaf(
            tree.path(),
            "a placed box",
            sandbox::config::Verdict::Deny,
        )
        .expect("the leaf the launch places its box in"),
    );
    let deny_all = boxes::EgressPolicy::deny_all();
    let placed = |mode,
                  leaf: Option<sandbox::config::ClassifierLeaf>,
                  declaration: Option<&boxes::EgressPolicy>| {
        super::host_ip_enforcement(mode, leaf.as_ref(), declaration)
    };

    assert_eq!(
        placed(NetworkMode::HostNet, Some(leaf.clone()), Some(&deny_all)),
        Some(super::HostIpEnforcement::PerBox),
        "a host-address box its launch placed is recorded `per_box` — the \
         leaf is the outcome, and the reads lower it to the state the host \
         can currently honour, never raise a placement the tree did not make"
    );
    assert_eq!(
        placed(NetworkMode::HostNet, Some(leaf.clone()), None),
        Some(super::HostIpEnforcement::PerBox),
        "a placed box with no egress section is recorded `per_box` too — no \
         section is the allow-all it is, and every verdict the classifier \
         could decide for it is one the leaf enforces"
    );
    assert_eq!(
        placed(NetworkMode::HostNet, None, Some(&deny_all)),
        Some(super::HostIpEnforcement::None),
        "a host-address box its launch left unplaced is recorded `none` — it \
         ran with the host's address and no verdict of its own, and no \
         later host state is that launch's to raise it with"
    );
    for (mode, why) in [
        (NetworkMode::NoNet, "a none box has no traffic to decide"),
        (
            NetworkMode::OwnIp,
            "an own-IP box's verdict is its own, on the address it holds",
        ),
    ] {
        for leaf in [Some(leaf.clone()), None] {
            assert_eq!(
                placed(mode, leaf, Some(&deny_all)),
                None,
                "{why}: there is no host address to decide on, leaf or no leaf"
            );
        }
    }
}

/// The record derives from the placement plus the declaration's rules, so a placed box whose
/// declaration names a rule no per-box verdict enforces is recorded `none`, whatever the host's
/// own fact said. The host that decides per box refuses such a box at launch, so a placed one
/// reaches this derivation only on a host that cannot decide, and there the record must not
/// promise a verdict the rules never had.
#[test]
fn launch_record_never_per_box_for_unenforceable_declaration() {
    use boxes::NetworkMode;

    let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
    std::fs::create_dir_all(
        tree.path()
            .join(sandbox::classifier::BOXES_DIR)
            .join(sandbox::config::ALLOW_DIR),
    )
    .expect("the cohort directory and its subtree");
    let leaf = sandbox::config::ClassifierLeaf::new(
        sandbox::classifier::create_box_leaf(
            tree.path(),
            "a placed box whose rules are unenforced",
            sandbox::config::Verdict::Allow,
        )
        .expect("the leaf the launch places its box in"),
    );
    let deny_all = boxes::EgressPolicy::deny_all();
    // Narrowing shapes the classifier cannot enforce: a denied range over an allow-all, and an
    // allow list that narrows one.
    let deny_a_range = boxes::EgressPolicy {
        deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
        ..Default::default()
    };
    let allow_a_subnet = boxes::EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        ..deny_all.clone()
    };
    for (declaration, why) in [
        (Some(&deny_a_range), "a denied range over an allow-all"),
        (Some(&allow_a_subnet), "a narrowing allow list"),
    ] {
        assert_eq!(
            super::host_ip_enforcement(NetworkMode::HostNet, Some(&leaf), declaration),
            Some(super::HostIpEnforcement::None),
            "a placed box is recorded `none` while it is {why}: no per-box \
             verdict enforces these rules, so the placement is not an \
             enforcement of anything the box declared"
        );
        assert_eq!(
            super::host_ip_enforcement(NetworkMode::HostNet, None, declaration),
            Some(super::HostIpEnforcement::None),
            "{why}: an unplaced box was never decided, whatever it declared"
        );
    }
    // The shapes the classifier can enforce stay `per_box` when placed, so the record is not
    // narrower than its vocabulary.
    for (declaration, why) in [
        (None, "no egress section at all"),
        (Some(&deny_all), "the deny-all shape"),
    ] {
        assert_eq!(
            super::host_ip_enforcement(NetworkMode::HostNet, Some(&leaf), declaration),
            Some(super::HostIpEnforcement::PerBox),
            "{why} is enforced by the leaf, so the placement is the record"
        );
    }
}

/// A torn-down box's leaf goes when the box's cgroup stops refusing its removal, not when the
/// first `rmdir` lands: a SIGKILLed box's cgroup answers `EBUSY` for a few milliseconds after the
/// reap while the kernel empties it. Over this stand-in tree the modelled `cgroup.procs` is the
/// obstruction, and the seam's pause callback clears it between two attempts. An obstruction that
/// never goes gives up after the attempts it was given, with the `rmdir`'s own refusal.
#[test]
fn a_torn_down_boxs_leaf_removal_outlasts_its_last_moments() {
    let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
    std::fs::create_dir_all(
        tree.path()
            .join(sandbox::classifier::BOXES_DIR)
            .join(sandbox::config::DENY_DIR),
    )
    .expect("the cohort directory and its subtree");
    let leaf = sandbox::classifier::create_box_leaf(
        tree.path(),
        "a torn-down box",
        sandbox::config::Verdict::Deny,
    )
    .expect("the box's leaf, as its teardown finds it");
    model_cgroup_files(&leaf);

    let outcome = super::remove_box_leaf_patiently(&leaf, 5, |attempt| {
        if attempt == 2 {
            for name in CGROUP_KERNEL_FILES {
                std::fs::remove_file(leaf.join(name))
                    .unwrap_or_else(|e| panic!("clearing {name} in {}: {e}", leaf.display()));
            }
        }
    });
    assert!(
        outcome.is_ok(),
        "the leaf went on the attempt after the box's cgroup stopped \
         refusing its removal: {outcome:?}"
    );
    assert!(
        !leaf.exists(),
        "a leaf whose refusal was only the box's last moments does not \
         outlive the box"
    );

    // The attempts are spent and the caller warns with the `rmdir`'s ENOTEMPTY over the modelled
    // file, the kernel's own test that the cgroup still holds a process.
    let held = sandbox::classifier::create_box_leaf(
        tree.path(),
        "a box still dying",
        sandbox::config::Verdict::Deny,
    )
    .expect("the leaf of a box whose teardown could not remove it");
    model_cgroup_files(&held);
    let refused =
        super::remove_box_leaf_patiently(&held, 3, |_| ()).expect_err("the obstruction stays");
    assert_eq!(
        refused.raw_os_error(),
        Some(libc::ENOTEMPTY),
        "the warn a teardown raises names the rmdir's own refusal, not a \
         retry's: {refused}"
    );
    assert!(
        held.is_dir(),
        "a leaf that keeps refusing outlives the teardown that owes it, to \
         be reclaimed by the same session's next launch"
    );
}

/// A `failed` line is written by the closure's own exit path and nothing follows it, so the fate
/// is known when it is read. A `cover` line is written while the closure is still heading for its
/// exec, and a line the daemon does not read settles nothing.
#[test]
fn a_failed_closure_line_settles_the_boxs_fate_a_cover_line_does_not() {
    assert!(
        !super::say_closure_line("cover cgroup2", "a session"),
        "a cover line leaves the closure still heading for its exec, so the \
         file has to stay for the failure that can still replace it"
    );
    assert!(
        !super::say_closure_line("cover tmpfs-fallback errno 22", "a session"),
        "the recorded fallback is as non-terminal as the design's cover"
    );
    assert!(
        !super::say_closure_line("devpts max=1024 errno 22", "a session"),
        "a devpts remount refusal is recorded but non-terminal: the box still \
         runs on the shared PTY pool"
    );
    assert!(
        !super::say_closure_line("cover cgroup2; devpts max=1024 errno 22", "a session"),
        "a devpts refusal carried on the cover line is as non-terminal as both parts"
    );
    assert!(
        !super::say_closure_line(
            "cover tmpfs-fallback errno 22; devpts max=1024 errno 1",
            "a session"
        ),
        "the fallback cover keeps its errno when a devpts refusal rides on it"
    );
    assert!(
        super::say_closure_line(
            "failed covering the bound classifier tree errno 1",
            "a session"
        ),
        "a failed line is the closure's own exit path — nothing follows it, \
         so the fate is known and the tree is owed its removal"
    );
    assert!(
        !super::say_closure_line("lo-down errno 1", "a session"),
        "a box whose loopback stayed down still heads for its exec — the \
         warn is the whole of it"
    );
    assert!(
        !super::say_closure_line("a line this daemon does not read", "a session"),
        "an unknown line settles nothing: the watch owes the file to the end \
         of its window"
    );
}

/// A `failed` line is terminal, so the file goes the moment it is read. A `cover` line is not: a
/// closure that covered and then died replaces its line with the diagnosis a bare `127` would
/// lose, and removing the file on the first read would drop that line into a file nobody reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_closure_report_is_removed_only_once_the_boxs_fate_is_known() {
    let dir = tempfile::tempdir().expect("a temp dir for the closure reports");
    let failed = dir.path().join("a-failed-closure");
    std::fs::write(
        &failed,
        "failed joining the box's classifier leaf errno 1\n",
    )
    .expect("the closure's dying line");

    super::report_box_closure(
        failed.clone(),
        "a session".to_string(),
        Duration::from_secs(10),
    )
    .await;
    assert!(
        !failed.exists(),
        "a failed line settles the fate: the removal is owed the moment it \
         is read, not ten seconds later"
    );

    let covered = dir.path().join("a-covered-closure");
    std::fs::write(&covered, "cover cgroup2\n").expect("the cover the closure took");
    let watching = crate::traced::spawn(super::report_box_closure(
        covered.clone(),
        "a session".to_string(),
        Duration::from_millis(300),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        covered.exists(),
        "a cover line does not settle the fate, so the report stays for the \
         failure that can still replace it"
    );
    watching.await.expect("the watch ends on its own");
    assert!(
        !covered.exists(),
        "the watch's window is the fate known by default: the removal is \
         owed at the end of it, and only then"
    );
}

/// A `lo-down` line below the cover line is said in its own right, and a terminal line behind it
/// still settles the fate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_line_of_a_multi_line_closure_report_is_read() {
    let dir = tempfile::tempdir().expect("a temp dir for the closure report");
    let report = dir.path().join("a-closure-with-two-findings");
    std::fs::write(
        &report,
        "cover cgroup2\nlo-down errno 1\nfailed exec /bin/sh errno 2\n",
    )
    .expect("the closure's lines");
    super::report_box_closure(
        report.clone(),
        "a session".to_string(),
        Duration::from_secs(10),
    )
    .await;
    assert!(
        !report.exists(),
        "the failed line on the report's last line settles the fate on the \
         first read, which only a line-by-line read reaches"
    );
}

/// A launcher for the launch-path test: the fakerepo context the channel tests use, a switch
/// client pointed at a binary that is not there, and no composition, so a launch reaches its own
/// decisions and nothing can fetch or build. The state dir travels out with the launcher because
/// the context reads it long after this returns.
fn sandbox_launcher(network_mode: boxes::NetworkMode) -> (SandboxLauncher, tempfile::TempDir) {
    let state = tempfile::tempdir().expect("a state dir for the launcher's context");
    (launcher_in(network_mode, state.path()), state)
}

/// The same launcher over a given state dir, so a test that drives several launches can hold one
/// daemon's state under all of them.
fn launcher_in(network_mode: boxes::NetworkMode, state_path: &std::path::Path) -> SandboxLauncher {
    launcher_with(network_mode, state_path, boxes::BoxPolicy::default())
}

fn launcher_with(
    network_mode: boxes::NetworkMode,
    state_path: &std::path::Path,
    policy: boxes::BoxPolicy,
) -> SandboxLauncher {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let config = mctx::ConfigBuilder::new()
        .with_state_dir(state_path.to_path_buf())
        .with_repo_dir(manifest_dir.join("../mctx/testdata/fakerepo"))
        .with_stdlib_dir(manifest_dir.join("../stdlib/minimal-ncl"))
        .with_no_fetch(true)
        .build()
        .expect("the fakerepo context builds");
    SandboxLauncher {
        ctx: mctx::Context::new(config).expect("the fakerepo context loads"),
        attach_env: AttachEnv::default(),
        network_mode,
        net_switch: std::sync::Arc::new(tokio::sync::Mutex::new(crate::net::SwitchClient::new(
            "/nonexistent/gvproxy",
            state_path.to_path_buf(),
        ))),
        policy,
        own_address: None,
        box_addresses: None,
        composition: None,
        box_handle: crate::box_actor::WeakBoxHandle::dangling(),
        for_hooks: false,
        // A launch over a stand-in tree overrides both of these: the host's own mount table covers
        // no stand-in tree, so over it every stand-in reads as unconfined.
        classifier_root: std::path::PathBuf::from(sandbox::classifier::TREE_ROOT),
        classifier_mountinfo: None,
        publications: Default::default(),
        state_dir: state_path.to_path_buf(),
        trust_cas: Vec::new(),
        system_cas: Vec::new(),
        host_task_attachments: Vec::new(),
        spec: LaunchSpec::default(),
        box_launcher: sandbox::config::BoxLauncherChoice::Hakoniwa,
    }
}

// `allow`, not `expect`: on a host whose tree can place a child this test returns before
// its first await, so the lint may never fire.
#[allow(
    clippy::await_holding_lock,
    reason = "the guard spans the launches because each host-address one \
              re-reads the process-global classifier fact"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_launch_refuses_only_the_unplaced_host_address_box() {
    use boxes::NetworkMode;

    // On a host where the daemon can place a child in the classifier tree, the guest's
    // host-address launch gets a leaf and the refusal never fires.
    if sandbox::classifier::probe_child_placement(
        std::path::Path::new(sandbox::classifier::TREE_ROOT),
        sandbox::config::Verdict::Deny,
    )
    .is_ok()
    {
        eprintln!(
            "skipping guest_launch_refuses_only_the_unplaced_host_address_box: this \
             daemon can place a child in its classifier tree, so a guest \
             host-address launch gets a leaf here and is not refused; the refusal \
             is proved on a host with no placeable tree"
        );
        return;
    }

    // Host-address launches re-read the process-global classifier fact, so hold this for the
    // whole test.
    let _fact_window = super::PROBE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    const REFUSAL: &str = "this guest has no classifier tree to place a host-address box in";
    for (guest, mode, refused, why) in [
        (
            true,
            NetworkMode::HostNet,
            true,
            "a guest's host-address box",
        ),
        (true, NetworkMode::NoNet, false, "a guest's none box"),
        (true, NetworkMode::OwnIp, false, "a guest's own-IP box"),
        (
            false,
            NetworkMode::HostNet,
            false,
            "a native host-address box",
        ),
    ] {
        let (launcher, _state) = sandbox_launcher(mode);
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            launcher.launch(
                guest,
                boxes::BoxId::nil(),
                "refusal-proof".to_string(),
                "guest".to_string(),
                test_paths(),
                DEFAULT_SIZE,
            ),
        )
        .await
        .expect("the launch decides within its timeout")
        .map(|launched| {
            drop(launched);
        });
        match (outcome, refused) {
            (Err(e), true) => {
                eprintln!("{why}: refused with {e}");
                assert!(
                    e.to_string().contains(REFUSAL),
                    "{why} is refused with the named error, not: {e}"
                );
            }
            (Err(e), false) => {
                eprintln!("{why}: launches past the classifier gate, and stops at {e}");
                assert!(
                    !e.to_string().contains(REFUSAL),
                    "{why} is not a host-address box this guest cannot place, so \
                     it is not refused on that ground: {e}"
                );
            }
            (Ok(()), false) => eprintln!("{why}: launched"),
            (Ok(()), true) => panic!("{why} must be refused, and was launched"),
        }
    }
}

/// An unset mountinfo knob must resolve to the daemon's live mount table. A guest mounts the
/// `nsdelegate` cgroup2 its tree sits on at boot, and a launch answering over no table reads that
/// real tree as not real and refuses every host-address box as a broken image.
#[test]
fn a_none_mountinfo_knob_answers_over_the_daemons_own_mount_table() {
    let live = sandbox::classifier::own_mountinfo();
    if live.is_none() {
        eprintln!(
            "skipping a_none_mountinfo_knob_answers_over_the_daemons_own_mount_table: \
             this host's mount table cannot be read, so the live resolution cannot \
             be told apart from a dropped one here"
        );
        return;
    }
    assert_eq!(
        super::launch_mountinfo(None),
        live,
        "a launch with no stand-in answers over the daemon's own, live mount table"
    );
    assert_eq!(
        super::launch_mountinfo(Some("stand-in table".to_string())).as_deref(),
        Some("stand-in table"),
        "a stand-in table is answered over as itself"
    );
}

/// On a native host that cannot decide per box, a host-address box runs unenforced whatever it
/// declared: the gate is the host's decision, never the box's declaration. The stand-in tree is a
/// half-installed step, both subtrees delegated and the table's marker absent.
#[expect(
    clippy::await_holding_lock,
    reason = "the guard spans the launches because each host-address one \
              re-reads the process-global classifier fact"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unenforcing_native_host_runs_host_ip_box_unenforced() {
    use boxes::NetworkMode;
    use sandbox::config::Verdict;

    // Host-address launches re-read the process-global classifier fact, so hold this for the
    // whole test.
    let _fact_window = super::PROBE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    let scratch = tempfile::tempdir().expect("a scratch dir for the stand-in mount");
    let mountpoint = scratch.path().join("cgroup");
    let root = mountpoint.join(
        std::path::Path::new(sandbox::classifier::TREE_ROOT)
            .file_name()
            .expect("the tree root is a slice below the cgroup2 mount root"),
    );
    for verdict in [Verdict::Deny, Verdict::Allow] {
        let subtree = root
            .join(sandbox::classifier::BOXES_DIR)
            .join(verdict.dir_name());
        std::fs::create_dir_all(&subtree).expect("the step makes the subtree");
        model_cgroup_files(&subtree);
    }
    assert!(
        !root.join(sandbox::classifier::TABLE_MARKER).exists(),
        "the stand-in models the step's half missing: no marker, so no \
         loaded table"
    );
    let mountinfo = format!(
        "35 30 0:26 / {} rw,relatime shared:2 - cgroup2 cgroup2 rw,nsdelegate\n",
        mountpoint.display(),
    );

    let stand_in = crate::net::classifier::decide(
        &root,
        Some(&mountinfo),
        false,
        "",
        // A refusal the probe never read. The facts gate the probe, so this decides nothing here.
        || crate::net::classifier::Reading::Refused(Vec::new()),
    );
    assert!(
        !stand_in.can_decide_per_box(),
        "a host with the subtrees but no loaded table decides nothing per box"
    );
    assert_eq!(
        stand_in.cause(),
        Some(crate::net::classifier::Cause::StepNotInstalled),
        "the marker is the step's half too: subtrees alone decide nothing"
    );

    assert_eq!(
        crate::net::classifier::verdict_of(Some(&boxes::EgressPolicy::deny_all())),
        Verdict::Deny,
        "the deny-all declaration still picks the deny subtree"
    );
    for (placed, decision, why) in [
        (
            false,
            crate::net::classifier::Decision::undecidable(
                crate::net::classifier::Cause::StepNotInstalled,
            ),
            "a native host never refuses an unplaced box, whatever it decided",
        ),
        (
            true,
            crate::net::classifier::Decision::undecidable(
                crate::net::classifier::Cause::StepNotInstalled,
            ),
            "a native host without the step keeps the advisory posture",
        ),
        (
            true,
            crate::net::classifier::Decision::undecidable(
                crate::net::classifier::Cause::CannotConfine,
            ),
            "a native host that cannot confine a box keeps the advisory posture",
        ),
        (
            true,
            crate::net::classifier::Decision::decided(),
            "a native host never refuses a decided box",
        ),
    ] {
        assert!(
            super::refused_unenforced_host_address_box(
                false,
                NetworkMode::HostNet,
                Verdict::Deny,
                placed,
                Some(&decision),
            )
            .is_none(),
            "{why}"
        );
    }
    assert_eq!(
        super::host_ip_enforcement(NetworkMode::HostNet, None, None),
        Some(super::HostIpEnforcement::None),
        "a host-address box with no leaf is recorded unenforced, whatever it \
         declared"
    );

    let capture = crate::test_harness::captured_log();
    const REFUSALS: [&str; 2] = [
        "has no classifier tree to place a host-address box in",
        "has not loaded the classifier table",
    ];
    const RECORD: &str = "the session's host-address box runs unenforced on this host";
    const MACHINE_FIELD: &str = "host_ip_enforcement=none";
    let section = boxes::EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        ..boxes::EgressPolicy::deny_all()
    };
    let state = tempfile::tempdir().expect("a state dir for the daemon's context");
    for (label, name, egress) in [
        (
            "a deny-all box",
            "unenforced-proof-deny-all",
            boxes::EgressPolicy::deny_all(),
        ),
        (
            "a box carrying an egress section",
            "unenforced-proof-section",
            section,
        ),
    ] {
        let mut launcher = launcher_with(
            NetworkMode::HostNet,
            state.path(),
            boxes::BoxPolicy::new(Some(egress), None),
        );
        launcher.classifier_root = root.clone();
        launcher.classifier_mountinfo = Some(mountinfo.clone());
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            launcher.launch(
                false,
                boxes::BoxId::nil(),
                name.to_string(),
                "user".to_string(),
                test_paths(),
                DEFAULT_SIZE,
            ),
        )
        .await
        .expect("the launch decides within its timeout");
        // The launch may stop later for reasons of its own, because the baseline packages are
        // not materializable in a unit test. Only a classifier refusal is excluded.
        if let Err(e) = &outcome {
            for refusal in REFUSALS {
                assert!(
                    !e.to_string().contains(refusal),
                    "{label} is never refused on the classifier's ground: {e}"
                );
            }
        }
        drop(outcome);

        let logged = capture.contents();
        let record = logged
            .lines()
            .find(|line| line.contains(RECORD) && line.contains(&format!("session={name}")))
            .unwrap_or_else(|| {
                panic!("no unenforced record for the {label} launch, got: {logged}")
            });
        assert!(
            record.contains(MACHINE_FIELD),
            "the record carries the decision in the machine spelling: {record}"
        );
    }

    let fact = super::host_ip_enforcement_fact();
    assert_eq!(
        fact.enforcement,
        minimald_rpc::HostIpEnforcement::None,
        "a launch over a tree missing the step's half leaves the fact's state \
         `none` — the re-read's own answer"
    );
    assert_eq!(
        fact.cause,
        Some(crate::net::classifier::Cause::StepNotInstalled),
        "the cause the re-read read is the fact's own, so the reads that \
         derive from it name the ground they answer on"
    );
}

/// Over either probe cause a placed deny-all box is refused, but a stand-in tree cannot place a
/// box, so only the unplaced advisory path runs here. The placed refusal is pinned in
/// `which_undecided_host_address_boxes_are_refused_and_with_what_words`.
#[expect(
    clippy::await_holding_lock,
    reason = "the guard spans the launches because each host-address one \
              re-reads the process-global classifier fact"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_native_launch_over_either_probe_cause_runs_records_none_and_advises() {
    use boxes::NetworkMode;
    use sandbox::config::Verdict;

    // Host-address launches re-read the process-global classifier fact, so hold this for the
    // whole test.
    let _fact_window = super::PROBE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    let scratch = tempfile::tempdir().expect("a scratch dir for the stand-in mount");
    let mountpoint = scratch.path().join("cgroup");
    let root = mountpoint.join(
        std::path::Path::new(sandbox::classifier::TREE_ROOT)
            .file_name()
            .expect("the tree root is a slice below the cgroup2 mount root"),
    );
    for verdict in [Verdict::Deny, Verdict::Allow] {
        let subtree = root
            .join(sandbox::classifier::BOXES_DIR)
            .join(verdict.dir_name());
        std::fs::create_dir_all(&subtree).expect("the step makes the subtree");
        model_cgroup_files(&subtree);
    }
    std::fs::create_dir_all(root.join(sandbox::classifier::TABLE_MARKER))
        .expect("the step writes the marker");
    std::fs::create_dir_all(root.join("ct-mark-mask-0x30000000"))
        .expect("the step records the ct-mark mask beside the marker");
    let mountinfo = format!(
        "35 30 0:26 / {} rw,relatime shared:2 - cgroup2 cgroup2 rw,nsdelegate\n",
        mountpoint.display(),
    );
    // Squatting the probe's throwaway leaf with a plain file makes its `mkdir` fail, so the
    // reading is inconclusive.
    let squatted = sandbox::classifier::box_leaf(
        &root,
        &format!("filter-probe-{}", std::process::id()),
        Verdict::Deny,
    );

    let capture = crate::test_harness::captured_log();
    const RECORD: &str = "the session's host-address box runs unenforced on this host";
    const MACHINE_FIELD: &str = "host_ip_enforcement=none";
    const NO_LEAF: &str = "this host places no classifier leaf for this session";
    const REFUSAL: &str = "was refused rather than run unenforced";
    let section = boxes::EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        ..boxes::EgressPolicy::deny_all()
    };
    let state = tempfile::tempdir().expect("a state dir for the daemon's context");
    for (cause, probe_read, name, egress) in [
        (
            "TableNotEffective",
            "the table did not refuse the probe",
            "probe-cause-proof-ineffective",
            boxes::EgressPolicy::deny_all(),
        ),
        (
            "TableNotEffective",
            "the table did not refuse the probe",
            "probe-cause-proof-ineffective-section",
            section.clone(),
        ),
        (
            "ProbeUnreadable",
            "the table's effect could not be read",
            "probe-cause-proof-unreadable",
            boxes::EgressPolicy::deny_all(),
        ),
        (
            "ProbeUnreadable",
            "the table's effect could not be read",
            "probe-cause-proof-unreadable-section",
            section,
        ),
    ] {
        if cause == "ProbeUnreadable" {
            std::fs::write(&squatted, b"").expect("the probe's leaf is squatted with a file");
        } else {
            let _ = std::fs::remove_file(&squatted);
        }
        let mut launcher = launcher_with(
            NetworkMode::HostNet,
            state.path(),
            boxes::BoxPolicy::new(Some(egress), None),
        );
        launcher.classifier_root = root.clone();
        launcher.classifier_mountinfo = Some(mountinfo.clone());
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            launcher.launch(
                false,
                boxes::BoxId::nil(),
                name.to_string(),
                "user".to_string(),
                test_paths(),
                DEFAULT_SIZE,
            ),
        )
        .await
        .expect("the launch decides within its timeout");
        if let Err(e) = &outcome {
            assert!(
                !e.to_string().contains(REFUSAL),
                "an unplaced box over {cause} keeps the exception, whatever it \
                 declared: {e}"
            );
        }
        drop(outcome);

        let logged = capture.contents();
        assert!(
            logged.contains(probe_read),
            "the launch over {cause} read the probe's {cause} answer, got: {logged}"
        );
        let record = logged
            .lines()
            .find(|line| line.contains(RECORD) && line.contains(&format!("session={name}")))
            .unwrap_or_else(|| {
                panic!("no unenforced record for the {cause} launch, got: {logged}")
            });
        assert!(
            record.contains(MACHINE_FIELD) && record.contains(NO_LEAF),
            "the {cause} record carries the decision and the notice: {record}"
        );
    }
    let _ = std::fs::remove_file(&squatted);
}

/// A box created while the host could not decide per box can reach a launch after the host loads
/// a refusing table. The launch re-reads the host and refuses before allocating the leaf, with the
/// create's typed error and words, so both map to the same machine-mode code.
#[expect(
    clippy::await_holding_lock,
    reason = "the guard spans the launches because each host-address one \
              re-reads the process-global classifier fact"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launch_refuses_unenforceable_host_ip_declaration_after_host_gains_per_box() {
    use boxes::NetworkMode;
    use sandbox::config::Verdict;

    // Host-address launches re-read the process-global classifier fact, so hold this for the
    // whole test.
    let _fact_window = super::PROBE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    let scratch = tempfile::tempdir().expect("a scratch dir for the stand-in mount");
    let mountpoint = scratch.path().join("cgroup");
    let root = mountpoint.join(
        std::path::Path::new(sandbox::classifier::TREE_ROOT)
            .file_name()
            .expect("the tree root is a slice below the cgroup2 mount root"),
    );
    for verdict in [Verdict::Deny, Verdict::Allow] {
        let subtree = root
            .join(sandbox::classifier::BOXES_DIR)
            .join(verdict.dir_name());
        std::fs::create_dir_all(&subtree).expect("the step makes the subtree");
        model_cgroup_files(&subtree);
    }
    std::fs::create_dir_all(root.join(sandbox::classifier::TABLE_MARKER))
        .expect("the step writes the marker");
    std::fs::create_dir_all(root.join("ct-mark-mask-0x30000000"))
        .expect("the step records the ct-mark mask beside the marker");
    let mountinfo = format!(
        "35 30 0:26 / {} rw,relatime shared:2 - cgroup2 cgroup2 rw,nsdelegate\n",
        mountpoint.display(),
    );

    let capture = crate::test_harness::captured_log();
    const REFUSAL: &str = "with --network host_ip this machine can only block all network access";
    let narrowing = boxes::BoxPolicy::new(
        Some(boxes::EgressPolicy {
            deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            ..Default::default()
        }),
        None,
    );
    let state = tempfile::tempdir().expect("a state dir for the daemon's context");
    let box_id = boxes::BoxId::parse_str("e2ea79c1-0000-4000-8000-000000000001")
        .expect("a session id the proof names its box by");

    super::set_host_ip_enforcement_fact(&crate::net::classifier::Decision::undecidable(
        crate::net::classifier::Cause::StepNotInstalled,
    ));

    let mut launcher = launcher_with(NetworkMode::HostNet, state.path(), narrowing.clone());
    launcher.classifier_root = root.clone();
    launcher.classifier_mountinfo = Some(mountinfo.clone());
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        launcher.launch(
            false,
            box_id,
            "race-proof-before".to_string(),
            "user".to_string(),
            test_paths(),
            DEFAULT_SIZE,
        ),
    )
    .await
    .expect("the launch decides within its timeout");
    if let Err(e) = &outcome {
        assert!(
            !e.to_string().contains(REFUSAL),
            "a host that cannot decide per box runs the box, whatever it \
             declared: {e}"
        );
    }
    drop(outcome);

    super::install_classifier_reading_standin(crate::net::classifier::Reading::Refused(Vec::new()));
    let mut launcher = launcher_with(NetworkMode::HostNet, state.path(), narrowing);
    launcher.classifier_root = root.clone();
    launcher.classifier_mountinfo = Some(mountinfo.clone());
    let refused = tokio::time::timeout(
        Duration::from_secs(30),
        launcher.launch(
            false,
            box_id,
            "race-proof-after".to_string(),
            "user".to_string(),
            test_paths(),
            DEFAULT_SIZE,
        ),
    )
    .await
    .expect("the launch decides within its timeout");
    let (refusal, refusal_kind) = match refused {
        Err(e) => (e.to_string(), e.kind()),
        Ok(launched) => {
            drop(launched);
            panic!(
                "a host that gained per-box enforcement refuses the same \
                    box it ran, got a launch"
            );
        }
    };
    assert!(
        refusal.contains("deny_subnets 0.0.0.0/0"),
        "the launch's refusal names the rule it refused over: {refusal}"
    );
    assert!(
        refusal.contains("to apply them"),
        "the launch's refusal says own-address boxes enforce these rules, \
         the same words the create's would have said: {refusal}"
    );
    assert!(
        refusal.contains("Remove them"),
        "the launch's refusal ends with what to do, the same remedy the \
         create's would have named: {refusal}"
    );
    assert_eq!(
        refusal_kind,
        std::io::ErrorKind::InvalidInput,
        "the launch's refusal is typed the way the create's is, so both \
         map to the same machine-mode code: {refusal}"
    );

    assert!(
        !sandbox::classifier::box_leaf(&root, &box_id.to_string(), Verdict::Allow).exists(),
        "the refused launch allocated no leaf for the box: {}",
        root.display()
    );

    let logged = capture.contents();
    assert!(
        logged.lines().any(|line| {
            line.contains("refusing a host-address box whose declaration names rules")
                && line.contains("session=race-proof-after")
                && line.contains("network_mode=host_ip")
                && line.contains("host_ip_enforcement=per_box")
                && line.contains("deny_subnets 0.0.0.0/0")
        }),
        "the refused launch logged the box, the per-box value, and the rule \
         it refused over, got: {logged}"
    );

    let mut launcher = launcher_with(
        NetworkMode::HostNet,
        state.path(),
        boxes::BoxPolicy::default(),
    );
    launcher.classifier_root = root.clone();
    launcher.classifier_mountinfo = Some(mountinfo.clone());
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        launcher.launch(
            false,
            boxes::BoxId::nil(),
            "race-proof-plain".to_string(),
            "user".to_string(),
            test_paths(),
            DEFAULT_SIZE,
        ),
    )
    .await
    .expect("the launch decides within its timeout");
    if let Err(e) = &outcome {
        assert!(
            !e.to_string().contains(REFUSAL),
            "a box with no egress section is enforceable, so no per-box \
             host refuses it: {e}"
        );
    }
    drop(outcome);

    super::clear_classifier_reading_standin();
    super::clear_host_ip_enforcement_fact();
}

// `allow`, not `expect`: on a host whose tree can place a child this test returns before
// its first await, so the lint may never fire.
#[allow(
    clippy::await_holding_lock,
    reason = "the guard spans the launches because each host-address one \
              re-reads the process-global classifier fact"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_unenforced_record_fires_on_every_launch_and_carries_the_field() {
    use boxes::NetworkMode;

    // On a host where the daemon can place a child in the classifier tree, the native launch
    // gets a leaf and the record never fires.
    if sandbox::classifier::probe_child_placement(
        std::path::Path::new(sandbox::classifier::TREE_ROOT),
        sandbox::config::Verdict::Deny,
    )
    .is_ok()
    {
        eprintln!(
            "skipping the_unenforced_record_fires_on_every_launch_and_carries_the_field: \
             this daemon can place a child in its classifier tree, so a native \
             host-address launch gets a leaf here and the record never fires; \
             the record is proved on a host with no placeable tree"
        );
        return;
    }

    // Host-address launches re-read the process-global classifier fact, so hold this for the
    // whole test.
    let _fact_window = super::PROBE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    let capture = crate::test_harness::captured_log();
    const NOTICE: &str = "this host places no classifier leaf for this session";
    const RECORD: &str = "the session's host-address box runs unenforced on this host";
    const MACHINE_FIELD: &str = "host_ip_enforcement=none";

    let state = tempfile::tempdir().expect("a state dir for the daemon's context");
    for (label, name) in [
        ("first", "notice-proof-first"),
        ("second", "notice-proof-second"),
    ] {
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            launcher_in(NetworkMode::HostNet, state.path()).launch(
                // Native, because a guest's unplaced host-address box is refused, not advised.
                false,
                boxes::BoxId::nil(),
                name.to_string(),
                "user".to_string(),
                test_paths(),
                DEFAULT_SIZE,
            ),
        )
        .await
        .expect("the launch decides within its timeout");
        // The record fires at the placement decision, before the env build fails on this
        // unit-test graph, so the launch need not complete.
        drop(outcome);

        let logged = capture.contents();
        let record = logged
            .lines()
            .find(|line| line.contains(RECORD) && line.contains(&format!("session={name}")))
            .unwrap_or_else(|| {
                panic!("no unenforced-placement record for the {label} launch, got: {logged}")
            });
        assert!(
            record.contains(NOTICE),
            "the record carries the placement's own words: {record}"
        );
        assert!(
            record.contains(MACHINE_FIELD),
            "the record carries the decision in the machine spelling: {record}"
        );
    }
}

/// The banner's write sits after the env build, which fails in this unit-test graph before any pty
/// opens, so the advisory record is the only form of the advisory this test can observe.
#[expect(
    clippy::await_holding_lock,
    reason = "the guard spans the launches because each host-address one \
              re-reads the process-global classifier fact"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_launch_does_not_advise_unenforced_placement() {
    use boxes::NetworkMode;

    // Host-address launches re-read the process-global classifier fact, so hold this for the
    // whole test.
    let _fact_window = super::PROBE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    let capture = crate::test_harness::captured_log();
    const RECORD: &str = "the session's host-address box runs unenforced on this host";
    // Over a root no mount covers the tree is not real, so this is the one note either launch
    // records.
    const HOOK_UNGATED_NOTE: &str = "this host has no classifier tree to place a box in";
    const SESSION: &str = "advice-proof-session";
    const HOOK: &str = "advice-proof-hook";

    let state = tempfile::tempdir().expect("a state dir for the daemon's context");
    // A path no mount table line covers, so `tree_is_real` reads it as absent on every host.
    let tree_root = state.path().join("minimald.slice");
    let tree_less = |launcher: &mut SandboxLauncher| {
        launcher.classifier_root = tree_root.clone();
        launcher.classifier_mountinfo = Some(String::new());
    };

    let mut box_launcher = launcher_in(NetworkMode::HostNet, state.path());
    tree_less(&mut box_launcher);
    let box_launch = tokio::time::timeout(
        Duration::from_secs(30),
        box_launcher.launch(
            false,
            boxes::BoxId::nil(),
            SESSION.to_string(),
            "user".to_string(),
            test_paths(),
            DEFAULT_SIZE,
        ),
    )
    .await
    .expect("the launch decides within its timeout");
    drop(box_launch);
    let logged = capture.contents();
    assert!(
        logged
            .lines()
            .any(|line| line.contains(RECORD) && line.contains(&format!("session={SESSION}"))),
        "the session's own launch records the advisory, got: {logged}"
    );

    let mut hook_launcher = launcher_in(NetworkMode::HostNet, state.path());
    hook_launcher.for_hooks = true;
    tree_less(&mut hook_launcher);
    let hook_launch = tokio::time::timeout(
        Duration::from_secs(30),
        hook_launcher.launch(
            false,
            boxes::BoxId::nil(),
            HOOK.to_string(),
            "user".to_string(),
            test_paths(),
            DEFAULT_SIZE,
        ),
    )
    .await
    .expect("the launch decides within its timeout");
    drop(hook_launch);

    let logged = capture.contents();
    assert!(
        logged.lines().any(|line| {
            // That note's field is logged as a borrowed string, which
            // tracing quotes (`session="…"`), unlike the advisory's
            // `Display` field this test's other asserts match on.
            line.contains(HOOK_UNGATED_NOTE) && line.contains(&format!("session=\"{HOOK}\""))
        }),
        "the hook launch reached the placement decision, got: {logged}"
    );
    assert!(
        !logged
            .lines()
            .any(|line| line.contains(RECORD) && line.contains(&format!("session={HOOK}"))),
        "a hook launch is not a session start and records no advisory, got: {logged}"
    );
}

/// The advisory gate keys on placement and decision, and the guest's refusal predicate keys on
/// placement and declaration, so a refused box never reaches the advisory. The guest notice names
/// no command because no installer exists inside a microVM.
#[test]
fn the_guests_unenforced_host_address_box_advises_with_the_interim() {
    use boxes::NetworkMode;
    use sandbox::config::Verdict;
    use std::path::Path;

    let undecidable = crate::net::classifier::Decision::undecidable(
        crate::net::classifier::Cause::GuestTableNotLoaded,
    );
    let decided = crate::net::classifier::Decision::decided();
    let leaf = sandbox::config::ClassifierLeaf::under(
        Path::new(sandbox::classifier::TREE_ROOT),
        "a session",
        Verdict::Allow,
    );
    assert!(
        super::advises_unenforced_placement(NetworkMode::HostNet, None, Some(&undecidable)),
        "a box nothing placed runs unenforced and says so"
    );
    assert!(
        super::advises_unenforced_placement(NetworkMode::HostNet, Some(&leaf), Some(&undecidable)),
        "the guest's own state: a leaf placed over a table that is not \
         deciding runs unenforced now, and that is what the notice names"
    );
    assert!(
        !super::advises_unenforced_placement(NetworkMode::HostNet, Some(&leaf), Some(&decided)),
        "a placed box on a host that decides per box runs enforced, and has \
         no unenforced state to say"
    );
    assert!(
        !super::advises_unenforced_placement(NetworkMode::OwnIp, Some(&leaf), Some(&undecidable)),
        "a box with no host address has no unenforced state to advise about"
    );
    assert_eq!(
        super::host_ip_enforcement(NetworkMode::HostNet, None, None),
        Some(super::HostIpEnforcement::None),
        "a box the launch left unplaced is recorded unenforced — the state \
         the guest's unplaced boxes share with the native host's"
    );

    let notice = super::unenforced_placement_notice(true, None);
    assert!(
        notice.contains("guest-side classifier enforcement is not available yet"),
        "the notice names the interim, not a command: {notice}"
    );
    assert!(
        notice.contains("this host-address box runs unenforced"),
        "the notice says what the box does: {notice}"
    );
    assert!(
        notice.contains("host_ip_enforcement=none"),
        "the notice carries the machine spelling of the state: {notice}"
    );
    assert!(
        !notice.contains("sudo") && !notice.contains("min finalize-install"),
        "the guest's notice names no installer: {notice}"
    );
    assert_eq!(
        super::unenforced_placement_notice(true, Some(&leaf)),
        notice,
        "the guest's notice is the interim's words whatever its leaf is"
    );
    assert!(
        super::unenforced_placement_notice(false, None).contains("min finalize-install"),
        "an unplaced native box is told to finish the install"
    );
    assert!(
        super::unenforced_placement_notice(false, Some(&leaf)).contains("min finalize-install"),
        "a placed native box on a host that cannot decide is told to \
         finish the install too"
    );
}

// `allow`, not `expect`: on a host whose tree can place a child this test returns before
// its first await, so the lint may never fire.
#[allow(
    clippy::await_holding_lock,
    reason = "the guard spans the launches because each host-address one \
              re-reads the process-global classifier fact"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guests_refused_host_address_box_is_refused_and_not_advised() {
    use boxes::NetworkMode;

    // On a host whose tree can place a child, a guest's host-address launch is not refused, so
    // there is nothing to measure.
    if sandbox::classifier::probe_child_placement(
        std::path::Path::new(sandbox::classifier::TREE_ROOT),
        sandbox::config::Verdict::Deny,
    )
    .is_ok()
    {
        eprintln!(
            "skipping a_guests_refused_host_address_box_is_refused_and_not_advised: \
             this daemon can place a child in its classifier tree, so a guest \
             host-address launch gets a leaf here and is not refused; the \
             silence of a refused launch is proved on a host with no \
             placeable tree"
        );
        return;
    }

    // Host-address launches re-read the process-global classifier fact, so hold this for the
    // whole test.
    let _fact_window = super::PROBE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    let capture = crate::test_harness::captured_log();
    const REFUSALS: [&str; 2] = [
        "has no classifier tree to place a host-address box in",
        "has not loaded the classifier table",
    ];
    const RECORD: &str = "the session's host-address box runs unenforced on this host";
    let section = boxes::EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        ..boxes::EgressPolicy::deny_all()
    };
    let state = tempfile::tempdir().expect("a state dir for the daemon's context");
    for (label, name, egress) in [
        (
            "a deny-all box",
            "guest-silent-proof-deny-all",
            boxes::EgressPolicy::deny_all(),
        ),
        (
            "a box carrying an egress section",
            "guest-silent-proof-section",
            section,
        ),
    ] {
        let launcher = launcher_with(
            NetworkMode::HostNet,
            state.path(),
            boxes::BoxPolicy::new(Some(egress), None),
        );
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            launcher.launch(
                true,
                boxes::BoxId::nil(),
                name.to_string(),
                "user".to_string(),
                test_paths(),
                DEFAULT_SIZE,
            ),
        )
        .await
        .expect("the launch decides within its timeout");
        match outcome {
            Err(refusal) => assert!(
                REFUSALS
                    .iter()
                    .any(|ground| refusal.to_string().contains(ground)),
                "{label} is refused on the classifier's ground, not: {refusal}"
            ),
            Ok(launched) => {
                drop(launched);
                panic!("{label} is refused by its guest, and was launched instead");
            }
        }
        let logged = capture.contents();
        assert!(
            !logged
                .lines()
                .any(|line| line.contains(RECORD) && line.contains(&format!("session={name}"))),
            "{label} is refused, and a refused box advises nobody, got: {logged}"
        );
    }
}

// A launch-driven placed guest box needs the kernel to create `cgroup.procs` at `mkdir`, which
// a stand-in tree cannot do, so this test checks the decisions the launch makes directly.
#[test]
fn a_guests_placed_unenforced_host_address_box_advises_at_its_start() {
    use boxes::NetworkMode;
    use sandbox::config::Verdict;

    let leaf = sandbox::config::ClassifierLeaf::new(
        std::path::Path::new(sandbox::classifier::TREE_ROOT)
            .join("boxes/allow/a-guests-placed-proof"),
    );
    let undecidable = crate::net::classifier::Decision::undecidable(
        crate::net::classifier::Cause::GuestTableNotLoaded,
    );

    let recorded = super::host_ip_enforcement(
        NetworkMode::HostNet,
        Some(&leaf),
        Some(&boxes::EgressPolicy::deny_all()),
    );
    assert_eq!(
        recorded,
        Some(super::HostIpEnforcement::PerBox),
        "a box placed on a guest that has not loaded its table is recorded \
         by its placement — the leaf is the outcome, never the node fact \
         re-read beside it"
    );
    let shown = super::displayed_host_ip_enforcement(
        true,
        NetworkMode::HostNet,
        Verdict::Allow,
        &super::HostIpEnforcementFact {
            enforcement: super::HostIpEnforcement::None,
            cause: Some(crate::net::classifier::Cause::GuestTableNotLoaded),
        },
        recorded,
    );
    assert_eq!(
        shown,
        Some(super::HostIpEnforcement::None),
        "the reads lower the placed box's record to the state its host can \
         currently honour: unenforced, never `per_box` over a refusal that \
         is not there"
    );
    assert_eq!(
        shown.map(super::HostIpEnforcement::machine_str),
        Some("none"),
        "the record and the banner carry the state in the machine spelling"
    );
    assert!(
        super::advises_unenforced_placement(NetworkMode::HostNet, Some(&leaf), Some(&undecidable)),
        "the placed box's unenforced state is said at its own session start"
    );

    let refusal = super::refused_unenforced_host_address_box(
        true,
        NetworkMode::HostNet,
        Verdict::Deny,
        true,
        Some(&undecidable),
    )
    .unwrap_or_else(|| {
        panic!("the guest refuses a placed deny-all box over a table it has not loaded")
    });
    assert!(
        refusal.contains("has not loaded the classifier table")
            && refusal.contains("guest-side classifier enforcement is not available yet"),
        "the refusal names the interim that produced it: {refusal}"
    );
    assert!(
        super::refused_unenforced_host_address_box(
            true,
            NetworkMode::HostNet,
            Verdict::Allow,
            true,
            Some(&undecidable),
        )
        .is_none(),
        "a box carrying an egress section promises no verdict, so the \
         interim lets it run: exactly the deny-all sibling is refused"
    );

    let notice = super::unenforced_placement_notice(true, Some(&leaf));
    assert!(
        notice.contains("guest-side classifier enforcement is not available yet")
            && notice.contains("host_ip_enforcement=none")
            && !notice.contains("min finalize-install"),
        "the start-up record is the interim's words, not a command: {notice}"
    );

    let enforced = super::displayed_host_ip_enforcement(
        true,
        NetworkMode::HostNet,
        Verdict::Allow,
        &super::HostIpEnforcementFact {
            enforcement: super::HostIpEnforcement::PerBox,
            cause: None,
        },
        recorded,
    );
    assert_eq!(
        enforced,
        Some(super::HostIpEnforcement::PerBox),
        "a placed box on a host that decided per box runs enforced"
    );
    assert!(!super::advises_unenforced_placement(
        NetworkMode::HostNet,
        Some(&leaf),
        Some(&crate::net::classifier::Decision::decided())
    ));
}

const ASK_SWITCH: std::net::Ipv4Addr = std::net::Ipv4Addr::new(100, 64, 128, 21);
const ASK_LOOPBACK: std::net::Ipv4Addr = std::net::Ipv4Addr::new(127, 0, 64, 21);

async fn dynamic_ingress_box(
    server: &TestServer,
    client: &mut crate::test_harness::TestClient,
    name: &str,
    mode: Option<boxes::DynamicIngress>,
    range: Option<(u16, u16)>,
) -> (boxes::BoxId, crate::box_actor::BoxHandle) {
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    let id =
        finalize_dynamic_ingress_box(client, name, ASK_SWITCH, ASK_LOOPBACK, mode, range).await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("the {name} box should resolve"));
    (id, handle)
}

async fn audit_records(state_dir: &DaemonAbsPath) -> Vec<serde_json_lenient::Value> {
    let logged = tokio::fs::read_to_string(crate::audit::log_path(
        state_dir.as_utf8_path().as_std_path(),
    ))
    .await
    .expect("a decision should have been audited");
    logged
        .lines()
        .map(|line| {
            serde_json_lenient::from_str(line)
                .unwrap_or_else(|e| panic!("one audit line is one record: {e} in {logged}"))
        })
        .collect()
}

async fn answer_ask_on(channel: &mut russh::Channel<russh::client::Msg>, accept: bool) -> Vec<u8> {
    let mut seen = Vec::new();
    let drained = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    seen.extend_from_slice(&data);
                    if String::from_utf8_lossy(&seen).contains(ASK_PROMPT) {
                        // Deny is highlighted first, so accepting moves down once before Enter.
                        let keys = if accept {
                            b"\x1b[B\r".to_vec()
                        } else {
                            b"\r".to_vec()
                        };
                        channel.data_bytes(keys).await.unwrap();
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the ask dialog rendered"),
            }
        }
    })
    .await;
    assert!(
        drained.is_ok(),
        "the ask dialog never rendered: {}",
        String::from_utf8_lossy(&seen),
    );
    seen
}

async fn await_ask_prompt(channel: &mut russh::Channel<russh::client::Msg>) -> Vec<u8> {
    let mut seen = Vec::new();
    let rendered = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    seen.extend_from_slice(&data);
                    if String::from_utf8_lossy(&seen).contains(ASK_PROMPT) {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the ask dialog rendered"),
            }
        }
    })
    .await;
    assert!(
        rendered.is_ok(),
        "the ask dialog never rendered: {}",
        String::from_utf8_lossy(&seen),
    );
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ask_human_deny_refused() {
    let capture = captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mut channel = client.open_shell(web).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut live = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    live.extend_from_slice(&data);
                    if String::from_utf8_lossy(&live).contains("got:hello") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the shell came up"),
            }
        }
    })
    .await
    .expect("the attached shell should echo within the bound");

    // Ask off the test's own task: the reply waits on the human.
    let asked = crate::traced::spawn(async move { handle.expose_dynamic(3000).await });

    let rendered = answer_ask_on(&mut channel, false).await;
    let rendered = String::from_utf8_lossy(&rendered);
    assert!(
        rendered.contains("web asks to publish port 3000"),
        "the dialog's lead-in names the box and the port: {rendered}"
    );

    let refused = tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("the ask should be answered once the human answers")
        .expect("the spawned request should not panic")
        .expect_err("the human's deny refuses the publish");
    match refused {
        crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::DeniedByHuman,
        ) => {}
        other => panic!("the denial is the typed deny error: {other:?}"),
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "a denied request asks the switch nothing: {:?}",
        served.lock().expect("served lock"),
    );

    let log = capture.contents();
    assert!(
        log.contains("asking the attached client to allow a runtime port publish"),
        "the prompt the human saw says its line: {log}"
    );
    assert!(
        log.contains("the attached client answered the runtime port publish ask"),
        "the answer says its line: {log}"
    );
    assert!(
        log.contains("outcome=\"refused\"") && log.contains("decided_by=attached-human"),
        "the refusal is logged as the human's own decision: {log}"
    );

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 1, "one ask is one decision: {records:?}");
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["port"], 3000);
    assert_eq!(records[0]["decision"], "ask");
    assert_eq!(
        records[0]["decided_by"], "attached-human",
        "the human's deny is the decision: {records:?}"
    );
    assert_eq!(records[0]["outcome"], "refused");
    assert_eq!(
        records[0]["reason"], "dynamic ingress is denied for this box",
        "the audit record carries the typed error the caller read: {records:?}"
    );
}

/// The ask dialog holds the binding off its own mailbox, so it must drain that mailbox beside
/// itself. Otherwise a session printing more than the mailbox holds wedges the pty feed, the stall
/// bound sheds the client, and the ask is answered as the human's refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ask_answered_after_the_stall_bound_publishes() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mut channel = client.open_shell(web).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut live = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    live.extend_from_slice(&data);
                    if String::from_utf8_lossy(&live).contains("got:hello") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the shell came up"),
            }
        }
    })
    .await
    .expect("the attached shell should echo within the bound");

    // A short stall bound, so a shed fires in half a second instead of thirty.
    let host = handle
        .ensure_host("user".to_string())
        .await
        .expect("the attached box has a live host");
    host.set_output_stall_timeout(Duration::from_millis(500))
        .await;

    let asked = crate::traced::spawn(async move { handle.expose_dynamic(3000).await });

    let rendered = await_ask_prompt(&mut channel).await;
    let rendered = String::from_utf8_lossy(&rendered);
    assert!(
        rendered.contains("web asks to publish port 3000"),
        "the dialog's lead-in names the box and the port: {rendered}"
    );

    // Fed into the pty rather than the channel, because the dialog holds the channel's reader.
    host.feed_stdin(format!("{}\n", "x".repeat(120)).repeat(2000).into_bytes())
        .await;

    tokio::time::sleep(Duration::from_millis(1500)).await;

    // A shed here would have closed the channel; the keys go nowhere then, so
    // the ask's own answer below carries the assertion.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a shed binding may refuse the write; the ask's answer names the failure"
    )]
    let _ = channel.data_bytes(b"\x1b[B\r".to_vec()).await;
    let mapping = tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("the ask should be answered once the human answers")
        .expect("the spawned request should not panic")
        .expect("the human's allow publishes the port");
    assert_eq!(
        mapping,
        minimald_rpc::LiveMapping {
            local: format!("{}:3000", ASK_LOOPBACK),
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
            pending: Some(false),
        },
        "the publish the human allowed is the one an allow box's takes"
    );
    forwarder.abort();
    {
        let served = served.lock().expect("served lock");
        assert_eq!(
            served.len(),
            1,
            "the allowed ask publishes exactly once: {served:?}"
        );
        assert!(
            served[0].starts_with("POST /services/forwarder/expose "),
            "the allowed ask rides the forwarder's expose verb: {served:?}"
        );
    }

    let mut flushed = 0usize;
    let mut shed = None;
    let mut closed = false;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    flushed += data.len();
                    if flushed > 64 * 1024 {
                        return;
                    }
                }
                Some(russh::ChannelMsg::Eof) => shed = Some("eof".to_string()),
                Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                    shed = Some(format!("exit status {exit_status}"));
                }
                Some(russh::ChannelMsg::Close) => {
                    closed = true;
                    return;
                }
                Some(_) => {}
                None => {
                    closed = true;
                    return;
                }
            }
        }
    })
    .await
    .expect("the output that printed during the dialog should flush back");
    assert!(
        shed.is_none() && !closed,
        "the dialog must not cost the human their attach (shed: {shed:?}, closed: {closed})",
    );
    assert!(
        flushed > 64 * 1024,
        "the output that printed while the human thought reaches them: {flushed} bytes",
    );

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 1, "one ask is one decision: {records:?}");
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["port"], 3000);
    assert_eq!(records[0]["decision"], "ask");
    assert_eq!(
        records[0]["decided_by"], "attached-human",
        "the human's late answer is the decision: {records:?}"
    );
    assert_eq!(records[0]["outcome"], "published");
    assert!(records[0].get("reason").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ask_shed_mid_dialog_is_the_daemons_refusal() {
    let capture = captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mut channel = client.open_shell(web).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut live = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    live.extend_from_slice(&data);
                    if String::from_utf8_lossy(&live).contains("got:hello") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the shell came up"),
            }
        }
    })
    .await
    .expect("the attached shell should echo within the bound");

    // A short stall bound, so a shed fires in half a second instead of thirty.
    let host = handle
        .ensure_host("user".to_string())
        .await
        .expect("the attached box has a live host");
    host.set_output_stall_timeout(Duration::from_millis(500))
        .await;

    // Ask off the test's own task: the reply waits on the human.
    let asked = crate::traced::spawn(async move { handle.expose_dynamic(3000).await });

    let rendered = await_ask_prompt(&mut channel).await;
    let rendered = String::from_utf8_lossy(&rendered);
    assert!(
        rendered.contains("web asks to publish port 3000"),
        "the dialog's lead-in names the box and the port: {rendered}"
    );

    host.feed_stdin(format!("{}\n", "x".repeat(120)).repeat(30000).into_bytes())
        .await;

    let refused = tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("a dialog its binding was shed from must end the ask, not park it")
        .expect("the spawned request should not panic")
        .expect_err("a shed mid-dialog fails the ask closed");
    match refused {
        crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::AskNeedsAnswer,
        ) => {}
        other => panic!("the shed's refusal is the typed nobody-is-attached error: {other:?}"),
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "an ask nobody answered asks the switch nothing"
    );

    let (mut eof, mut exit_status, mut closed, mut drained) = (false, None, false, Vec::new());
    tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => drained.extend_from_slice(&data),
                russh::ChannelMsg::Eof => eof = true,
                russh::ChannelMsg::ExitStatus { exit_status: s } => exit_status = Some(s),
                russh::ChannelMsg::Close => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("the shed binding's channel should close within the bound");
    assert!(eof, "the channel must see EOF before it closes");
    assert_eq!(
        exit_status,
        Some(SHED_EXIT_STATUS),
        "a shed reports the status that has the client restore the terminal",
    );
    assert!(closed, "the channel should close after the shed");

    // The shed notice must survive the write the shed dropped mid-send: russh's channel writer
    // keeps an interrupted write's state and answers a shorter buffer with that write's byte
    // count, which makes tokio's `write_all` panic and leaves the client on a channel that never
    // closes.
    let tail = String::from_utf8_lossy(&drained[drained.len().saturating_sub(400)..]);
    assert!(
        tail.contains("the terminal stopped keeping up with session output"),
        "the shed notice should still reach the client after the flood; \
         the channel's last bytes: {tail}"
    );

    let log = capture.contents();
    assert!(
        log.contains("asking the attached client to allow a runtime port publish"),
        "the prompt the human saw says its line: {log}"
    );
    assert!(
        log.contains("outcome=\"refused\"") && log.contains("decided_by=daemon"),
        "the refusal is logged as the daemon's fail-closed decision: {log}"
    );

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 1, "one ask is one decision: {records:?}");
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["port"], 3000);
    assert_eq!(records[0]["decision"], "ask");
    assert_eq!(
        records[0]["decided_by"], "daemon",
        "a dialog nobody answered is the daemon's decision: {records:?}"
    );
    assert_eq!(records[0]["outcome"], "refused");
    assert_eq!(
        records[0]["reason"], "dynamic ingress is set to ask and nobody is attached to answer",
        "the audit record carries the typed error the caller read: {records:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ask_superseded_mid_dialog_is_the_daemons_refusal() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mut channel = client.open_shell(web).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut live = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    live.extend_from_slice(&data);
                    if String::from_utf8_lossy(&live).contains("got:hello") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the shell came up"),
            }
        }
    })
    .await
    .expect("the attached shell should echo within the bound");

    // Ask off the test's own task: the reply waits on the human.
    let asked = crate::traced::spawn(async move { handle.expose_dynamic(3000).await });

    let rendered = await_ask_prompt(&mut channel).await;
    let rendered = String::from_utf8_lossy(&rendered);
    assert!(
        rendered.contains("web asks to publish port 3000"),
        "the dialog's lead-in names the box and the port: {rendered}"
    );

    let mut second = client.open_shell(web).await;

    let refused = tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("a dialog its binding was superseded from must end the ask, not park it")
        .expect("the spawned request should not panic")
        .expect_err("a teardown mid-dialog fails the ask closed");
    match refused {
        crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::AskNeedsAnswer,
        ) => {}
        other => panic!("the supersede's refusal is the typed nobody-is-attached error: {other:?}"),
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "an ask nobody answered asks the switch nothing"
    );

    // The binding writes no line of its own for a takeover: the client names the cause.
    let (mut superseded, mut closed) = (false, false);
    let mut seen = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => seen.extend_from_slice(&data),
                Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                    if exit_status == DAEMON_ENDED_EXIT_STATUS {
                        superseded = true;
                    }
                }
                Some(_) => {}
                None => {
                    closed = true;
                    return;
                }
            }
        }
    })
    .await
    .expect("the superseded binding's channel should close within the bound");
    assert!(
        superseded,
        "the first client saw the daemon-ended status: {}",
        String::from_utf8_lossy(&seen)
    );
    assert!(
        !String::from_utf8_lossy(&seen).contains("Disconnecting"),
        "a takeover writes no Disconnecting line into the PTY: {}",
        String::from_utf8_lossy(&seen)
    );
    assert!(closed, "the channel should close after the supersede");

    second.data_bytes(b"still-here\n".to_vec()).await.unwrap();
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match second.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    echoed.extend_from_slice(&data);
                    if String::from_utf8_lossy(&echoed).contains("got:still-here") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the new shell echoed"),
            }
        }
    })
    .await
    .expect("the superseding client should hold a live shell");

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 1, "one ask is one decision: {records:?}");
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["port"], 3000);
    assert_eq!(records[0]["decision"], "ask");
    assert_eq!(
        records[0]["decided_by"], "daemon",
        "a dialog torn down mid-thought is the daemon's decision: {records:?}"
    );
    assert_eq!(records[0]["outcome"], "refused");
    assert_eq!(
        records[0]["reason"], "dynamic ingress is set to ask and nobody is attached to answer",
        "the audit record carries the typed error the caller read: {records:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ask_client_eof_mid_dialog_is_the_daemons_refusal() {
    let capture = captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mut channel = client.open_shell(web).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut live = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    live.extend_from_slice(&data);
                    if String::from_utf8_lossy(&live).contains("got:hello") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the shell came up"),
            }
        }
    })
    .await
    .expect("the attached shell should echo within the bound");

    // Ask off the test's own task: the reply waits on the human.
    let asked = crate::traced::spawn(async move { handle.expose_dynamic(3000).await });

    let rendered = await_ask_prompt(&mut channel).await;
    let rendered = String::from_utf8_lossy(&rendered);
    assert!(
        rendered.contains("web asks to publish port 3000"),
        "the dialog's lead-in names the box and the port: {rendered}"
    );

    // Under a raw `ssh -tt` tty no keystroke produces channel EOF, so EOF means the client went
    // away.
    channel.eof().await.unwrap();

    let refused = tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("a dialog whose client went away must end the ask, not park it")
        .expect("the spawned request should not panic")
        .expect_err("an input EOF mid-dialog fails the ask closed");
    match refused {
        crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::AskNeedsAnswer,
        ) => {}
        other => panic!("the EOF's refusal is the typed nobody-is-attached error: {other:?}"),
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "an ask nobody answered asks the switch nothing"
    );

    let log = capture.contents();
    assert!(
        log.contains("asking the attached client to allow a runtime port publish"),
        "the prompt the human saw says its line: {log}"
    );
    assert!(
        log.contains("outcome=\"refused\"") && log.contains("decided_by=daemon"),
        "the refusal is logged as the daemon's fail-closed decision: {log}"
    );

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 1, "one ask is one decision: {records:?}");
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["port"], 3000);
    assert_eq!(records[0]["decision"], "ask");
    assert_eq!(
        records[0]["decided_by"], "daemon",
        "a dialog whose client went away is the daemon's decision: {records:?}"
    );
    assert_eq!(records[0]["outcome"], "refused");
    assert_eq!(
        records[0]["reason"], "dynamic ingress is set to ask and nobody is attached to answer",
        "the audit record carries the typed error the caller read: {records:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ask_after_detaching_is_refused_by_the_live_host() {
    let capture = captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mut channel = client.open_shell(web).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut live = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    live.extend_from_slice(&data);
                    if String::from_utf8_lossy(&live).contains("got:hello") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the shell came up"),
            }
        }
    })
    .await
    .expect("the attached shell should echo within the bound");
    channel.data_bytes(vec![0x1d]).await.unwrap();
    channel.data_bytes(vec![b'd']).await.unwrap();
    let mut detached = Vec::new();
    let mut closed = false;
    while let Ok(msg) = tokio::time::timeout(Duration::from_secs(5), channel.wait()).await {
        match msg {
            Some(russh::ChannelMsg::Data { data }) => detached.extend_from_slice(&data),
            Some(_) => {}
            None => {
                closed = true;
                break;
            }
        }
    }
    let detached = String::from_utf8_lossy(&detached);
    assert!(
        detached.contains("Detaching from session."),
        "the detach says its line: {detached:?}"
    );
    assert!(closed, "the channel should close after the detach chord");

    // A dead host would take the box's no-host shortcut and answer the same words, so check
    // the host is live.
    tokio::time::timeout(Duration::from_secs(5), handle.get_attrs())
        .await
        .expect("the detached box's host probe should answer within its own bound")
        .expect("the host that served the detach is still live, nobody attached to it");

    let refused = tokio::time::timeout(Duration::from_secs(30), handle.expose_dynamic(3000))
        .await
        .expect("an ask nobody can answer must be refused, not parked")
        .expect_err("nobody being attached fails the ask closed");
    match refused {
        crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::AskNeedsAnswer,
        ) => {}
        other => panic!("the refusal is the typed nobody-is-attached error: {other:?}"),
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "a refused request asks the switch nothing"
    );

    let log = capture.contents();
    assert!(
        log.contains("dynamic ingress is set to ask and nobody is attached to answer"),
        "the refusal names why, with the typed error's own words: {log}"
    );
    assert!(
        log.contains("outcome=\"refused\"") && log.contains("decided_by=daemon"),
        "the refusal is logged as the daemon's fail-closed decision: {log}"
    );
    // The live host's own nobody-attached branch logs this line and the no-host shortcut never
    // does. The captured log is shared by every test in the process, so match this box's line.
    log.lines()
        .find(|line| {
            line.contains("refusing the runtime port publish ask for want of a client to answer it")
                && line.contains("session=web")
                && line.contains("port=3000")
        })
        .unwrap_or_else(|| panic!("the live host should name the box and port it refused: {log}"));

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 1, "one request is one decision: {records:?}");
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["port"], 3000);
    assert_eq!(records[0]["decision"], "ask");
    assert_eq!(records[0]["decided_by"], "daemon");
    assert_eq!(records[0]["outcome"], "refused");
    assert_eq!(
        records[0]["reason"], "dynamic ingress is set to ask and nobody is attached to answer",
        "the audit record carries the typed error the caller read: {records:?}"
    );

    let mut again = client.open_shell(web).await;
    again.data_bytes(b"still-here\n".to_vec()).await.unwrap();
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match again.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    echoed.extend_from_slice(&data);
                    if String::from_utf8_lossy(&echoed).contains("got:still-here") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the reattached shell echoed"),
            }
        }
    })
    .await
    .expect("the detached box should still be alive to reattach to");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ask_answers_reach_their_own_ask_on_a_shared_port() {
    let capture = captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mut channel = client.open_shell(web).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut live = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    live.extend_from_slice(&data);
                    if String::from_utf8_lossy(&live).contains("got:hello") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the shell came up"),
            }
        }
    })
    .await
    .expect("the attached shell should echo within the bound");

    let asked_first = crate::traced::spawn({
        let handle = handle.clone();
        async move { handle.expose_dynamic(3000).await }
    });
    let first_parked = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let parked = handle.pending_ask_ids().await;
            if parked.len() == 1 {
                return parked;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the first ask on the shared port should park");
    let [(first, first_port)] = first_parked
        .try_into()
        .expect("exactly one ask parks first");
    assert_eq!(first_port, 3000, "the first ask is for the shared port");

    let rendered = await_ask_prompt(&mut channel).await;
    let rendered = String::from_utf8_lossy(&rendered);
    assert!(
        rendered.contains("web asks to publish port 3000"),
        "the first dialog's lead-in names the box and the port: {rendered}"
    );

    // The second ask is sent only once the first's dialog stands, so the parked order is the
    // dialog order.
    let asked_second = crate::traced::spawn({
        let handle = handle.clone();
        async move { handle.expose_dynamic(3000).await }
    });
    let parked = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let parked = handle.pending_ask_ids().await;
            if parked.len() == 2 {
                return parked;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("both asks on the shared port should park");
    let (second, second_port) = parked
        .last()
        .copied()
        .expect("the second ask parks beside the first");
    assert_eq!(
        second_port, 3000,
        "the second ask is for the shared port too"
    );
    assert_ne!(
        first, second,
        "two asks on one port park under their own keys"
    );

    // Delivered through the same handle the routed task uses, so only the interleaving is forged.
    handle.ask_answered(second, 3000, None).await;

    let refused = tokio::time::timeout(Duration::from_secs(30), asked_second)
        .await
        .expect("the ask whose hand-off failed should be refused, not parked")
        .expect("the spawned request should not panic")
        .expect_err("the failed hand-off fails the second ask closed");
    match refused {
        crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::AskNeedsAnswer,
        ) => {}
        other => {
            panic!("the second ask's refusal is the typed nobody-is-attached error: {other:?}")
        }
    }
    let still_parked = handle.pending_ask_ids().await;
    assert_eq!(
        still_parked,
        vec![(first, 3000)],
        "the fail-closed answer must not have popped the ask whose dialog is still up: {still_parked:?}",
    );

    channel.data_bytes(b"\x1b[B\r".to_vec()).await.unwrap();
    let mapping = tokio::time::timeout(Duration::from_secs(30), asked_first)
        .await
        .expect("the ask whose dialog was answered should publish, not park")
        .expect("the spawned request should not panic")
        .expect("the human's allow publishes the port their dialog was for");
    assert_eq!(
        mapping,
        minimald_rpc::LiveMapping {
            local: format!("{}:3000", ASK_LOOPBACK),
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
            pending: Some(false),
        },
        "the publish is the one an allow box's request takes"
    );
    forwarder.abort();
    {
        let served = served.lock().expect("served lock");
        assert_eq!(
            served.len(),
            1,
            "only the answered ask publishes: {served:?}"
        );
        assert!(
            served[0].starts_with("POST /services/forwarder/expose "),
            "the answered ask rides the forwarder's expose verb: {served:?}"
        );
    }

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 2, "two asks are two decisions: {records:?}");
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["port"], 3000);
    assert_eq!(records[0]["decision"], "ask");
    assert_eq!(records[0]["decided_by"], "daemon");
    assert_eq!(records[0]["outcome"], "refused");
    assert_eq!(
        records[0]["reason"], "dynamic ingress is set to ask and nobody is attached to answer",
        "the failed hand-off carries the typed error its caller read: {records:?}"
    );
    assert_eq!(records[1]["box"], "web");
    assert_eq!(records[1]["port"], 3000);
    assert_eq!(records[1]["decision"], "ask");
    assert_eq!(records[1]["decided_by"], "attached-human");
    assert_eq!(records[1]["outcome"], "published");
    assert!(records[1].get("reason").is_none());

    // The dialog answered above redraws its own prompt on the way out, so the lead-in, not the
    // prompt line, says a fresh dialog is standing.
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut seen = Vec::new();
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    seen.extend_from_slice(&data);
                    if String::from_utf8_lossy(&seen).contains("web asks to publish port 3000") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the ended ask's dialog rendered"),
            }
        }
    })
    .await
    .expect("the ended ask's dialog should render too");
    channel.data_bytes(b"\r".to_vec()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if capture
                .contents()
                .contains("a runtime port-publish answer arrived with no ask waiting for it")
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the late answer for the ended ask should say its line");
    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(
        records.len(),
        2,
        "a late answer for an ended ask fabricates no decision: {records:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ask_prompts_attached_human() {
    let capture = captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let mut channel = client.open_shell(web).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut live = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    live.extend_from_slice(&data);
                    if String::from_utf8_lossy(&live).contains("got:hello") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the shell came up"),
            }
        }
    })
    .await
    .expect("the attached shell should echo within the bound");

    // Ask off the test's own task: the reply waits on the human.
    let asked = crate::traced::spawn(async move { handle.expose_dynamic(3000).await });

    let rendered = answer_ask_on(&mut channel, true).await;
    let rendered = String::from_utf8_lossy(&rendered);
    // The frame matches the VM-backed host's dialog, the protocol on the lead-in and `? ` before
    // the question, because the e2e pty driver keys its answer on that frame on either host.
    assert!(
        rendered.contains("web asks to publish port 3000/tcp."),
        "the dialog's lead-in names the box, the port and the protocol: {rendered}"
    );
    assert!(
        rendered.contains(&format!("? {ASK_PROMPT}")),
        "the question leads with the `? ` the VM-backed dialog draws: {rendered}"
    );

    let mapping = tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("the ask should be answered once the human answers")
        .expect("the spawned request should not panic")
        .expect("the human's allow publishes the port");
    assert_eq!(
        mapping,
        minimald_rpc::LiveMapping {
            local: format!("{}:3000", ASK_LOOPBACK),
            internal_port: 3000,
            proto: boxes::IpProto::Tcp,
            pending: Some(false),
        },
        "the publish the human allowed is the one an allow box's takes"
    );
    forwarder.abort();
    {
        let served = served.lock().expect("served lock");
        assert_eq!(
            served.len(),
            1,
            "the allowed ask publishes exactly once: {served:?}"
        );
        assert!(
            served[0].starts_with("POST /services/forwarder/expose "),
            "the allowed ask rides the forwarder's expose verb: {served:?}"
        );
    }

    let log = capture.contents();
    assert!(
        log.contains("asking the attached client to allow a runtime port publish"),
        "the prompt the human saw says its line: {log}"
    );
    assert!(
        log.contains("the attached client answered the runtime port publish ask"),
        "the answer says its line: {log}"
    );

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 1, "one ask is one decision: {records:?}");
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["port"], 3000);
    assert_eq!(records[0]["decision"], "ask");
    assert_eq!(
        records[0]["decided_by"], "attached-human",
        "the human's answer is the decision: {records:?}"
    );
    assert_eq!(records[0]["outcome"], "published");
    assert!(records[0].get("reason").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ask_yes_admits_the_port_at_the_box_gate() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    // An address no other test's box uses: the live-gate table is
    // process-wide.
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 92);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "askgate",
        switch,
        std::net::Ipv4Addr::new(127, 0, 64, 92),
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the asking box resolves");
    let gate = std::sync::Arc::new(crate::net::switch::BoxGate::for_box(
        "askgate".to_string(),
        switch,
        &boxes::BoxPolicy::default(),
        crate::net::SwitchSubnet::default(),
        None,
    ));
    crate::net::switch::register_live_gate_for_test(switch, &gate);
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, _served) = fake_forwarder(sock, 200).await;

    let mut channel = client.open_shell(web).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut live = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    live.extend_from_slice(&data);
                    if String::from_utf8_lossy(&live).contains("got:hello") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the shell came up"),
            }
        }
    })
    .await
    .expect("the attached shell should echo within the bound");

    assert!(!gate.admits_tcp(3000), "nothing is published yet");
    let asked = crate::traced::spawn(async move { handle.expose_dynamic(3000).await });
    answer_ask_on(&mut channel, true).await;
    tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("the ask should be answered once the human answers")
        .expect("the spawned request should not panic")
        .expect("the human's allow publishes the port");
    forwarder.abort();

    assert!(
        gate.admits_tcp(3000),
        "the port the human allowed is admitted at the box's relay gate"
    );
    assert!(
        !gate.admits_tcp(3001),
        "a port nobody published stays refused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_ask_without_client_refused() {
    let capture = captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (_web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let refused = tokio::time::timeout(Duration::from_secs(30), handle.expose_dynamic(3000))
        .await
        .expect("an ask nobody can answer must be refused, not parked")
        .expect_err("nobody being attached fails the ask closed");
    match refused {
        crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::AskNeedsAnswer,
        ) => {}
        other => panic!("the refusal is the typed nobody-is-attached error: {other:?}"),
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "a refused request asks the switch nothing"
    );

    let log = capture.contents();
    assert!(
        log.contains("dynamic ingress is set to ask and nobody is attached to answer"),
        "the refusal names why, with the typed error's own words: {log}"
    );
    assert!(
        log.contains("outcome=\"refused\"") && log.contains("decided_by=daemon"),
        "the refusal is logged as the daemon's fail-closed decision: {log}"
    );

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 1, "one request is one decision: {records:?}");
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["port"], 3000);
    assert_eq!(records[0]["decision"], "ask");
    assert_eq!(records[0]["decided_by"], "daemon");
    assert_eq!(records[0]["outcome"], "refused");
    assert_eq!(
        records[0]["reason"], "dynamic ingress is set to ask and nobody is attached to answer",
        "the audit record carries the typed error the caller read: {records:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_unenrolled_decision_audited() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (_web, web_handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let (_db, db_handle) = dynamic_ingress_box(&server, &mut client, "db", None, None).await;
    // A publish needs a running box, so the allowing box launches its host first.
    web_handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = web_handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, _served) = fake_forwarder(sock.clone(), 200).await;
    // On a VM host each decision is also reported to the VM host daemon. Both boxes' audit routes
    // go to one stand-in door, each under its own row key.
    let web_row = std::net::Ipv4Addr::new(100, 64, 128, 201);
    let db_row = std::net::Ipv4Addr::new(100, 64, 128, 202);
    let door_sock = sock.with_file_name("audit-door.sock");
    let (door, mut reports, replies) = fake_report_door(&door_sock).await;
    crate::net::listeners::seed_host_audit_route_for_tests("web", web_row, &door_sock);
    crate::net::listeners::seed_host_audit_route_for_tests("db", db_row, &door_sock);

    web_handle
        .expose_dynamic(3000)
        .await
        .expect("the allowing box publishes");
    match db_handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::DeniedByPolicy,
        )) => {}
        other => panic!("the deny-all default refuses the request: {other:?}"),
    }

    let mut host_reports = Vec::new();
    for _ in 0..2 {
        let report = tokio::time::timeout(Duration::from_secs(10), reports.recv())
            .await
            .expect("each decision is reported to the VM host daemon")
            .expect("the report door stand-in lives");
        replies
            .send(minimald_rpc::BoxControlReply::Audited { audited: true })
            .expect("the report door stand-in lives");
        match report {
            minimald_rpc::BoxControlRequest::ReportExposeDecision(report) => {
                host_reports.push(report);
            }
            other => panic!("a decision is reported as an expose decision: {other:?}"),
        }
    }
    host_reports.sort_by_key(|report| report.switch_address);
    assert_eq!(
        host_reports,
        vec![
            minimald_rpc::ExposeDecisionReport {
                switch_address: Some(web_row),
                box_id: None,
                port: 3000,
                decision: boxes::DynamicIngress::Allow,
                decided_by: minimald_rpc::ExposeDecidedBy::BoxPolicy,
                outcome: minimald_rpc::ExposeDecisionOutcome::Published,
            },
            minimald_rpc::ExposeDecisionReport {
                switch_address: Some(db_row),
                box_id: None,
                port: 3000,
                decision: boxes::DynamicIngress::Deny,
                decided_by: minimald_rpc::ExposeDecidedBy::BoxPolicy,
                outcome: minimald_rpc::ExposeDecisionOutcome::Refused,
            },
        ],
        "the host hears each decision the local log records"
    );

    crate::net::listeners::seed_host_audit_route_for_tests(
        "db",
        db_row,
        sock.with_file_name("no-door.sock"),
    );
    match db_handle.expose_dynamic(3001).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::DeniedByPolicy,
        )) => {}
        other => panic!("the deny-all default refuses the request: {other:?}"),
    }
    forwarder.abort();
    door.abort();
    crate::net::listeners::clear_host_audit_route_for_tests("web", web_row);
    crate::net::listeners::clear_host_audit_route_for_tests("db", db_row);

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 3, "each decision is one record: {records:?}");
    assert_eq!(records[2]["box"], "db");
    assert_eq!(
        records[2]["port"], 3001,
        "a decision the host cannot hear is still recorded locally: {records:?}"
    );
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["port"], 3000);
    assert_eq!(records[0]["decision"], "allow");
    assert_eq!(records[0]["decided_by"], "box-policy");
    assert_eq!(records[0]["outcome"], "published");
    assert!(
        records[0].get("reason").is_none(),
        "a publish has no refusal to name: {records:?}"
    );
    assert_eq!(records[1]["box"], "db");
    assert_eq!(records[1]["port"], 3000);
    assert_eq!(records[1]["decision"], "deny");
    assert_eq!(records[1]["decided_by"], "box-policy");
    assert_eq!(records[1]["outcome"], "refused");
    assert_eq!(
        records[1]["reason"], "dynamic ingress is denied for this box",
        "the refusal carries the typed error's own words: {records:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_unrecordable_allow_is_refused_and_deny_still_refuses() {
    let capture = captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let manager = server.state.box_manager().await;
    manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
    // An address no other test's box uses: the live-gate table is
    // process-wide, and this test's point is the gate's own state.
    let switch = std::net::Ipv4Addr::new(100, 64, 128, 93);
    let web = finalize_dynamic_ingress_box(
        &mut client,
        "web",
        switch,
        std::net::Ipv4Addr::new(127, 0, 64, 93),
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    let web_handle = manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
        .await
        .unwrap()
        .expect("the allowing box resolves");
    let (_db, db_handle) = dynamic_ingress_box(&server, &mut client, "db", None, None).await;
    let gate = std::sync::Arc::new(crate::net::switch::BoxGate::for_box(
        "web".to_string(),
        switch,
        &boxes::BoxPolicy::default(),
        crate::net::SwitchSubnet::default(),
        None,
    ));
    crate::net::switch::register_live_gate_for_test(switch, &gate);
    web_handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = web_handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock, 200).await;

    let state_dir = server.state.minimal_state_dir().await;
    let state_dir = state_dir.as_utf8_path().as_std_path();
    let planted = state_dir.join("planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::os::unix::fs::symlink(&planted, state_dir.join("audit")).unwrap();

    // Samples the gate throughout the refused publish: admission waits on the record, so an
    // allow the log refuses is never admitted, even briefly.
    let ever_admitted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampling = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let sampler = {
        let gate = std::sync::Arc::clone(&gate);
        let ever_admitted = std::sync::Arc::clone(&ever_admitted);
        let sampling = std::sync::Arc::clone(&sampling);
        crate::traced::spawn(async move {
            while sampling.load(std::sync::atomic::Ordering::SeqCst) {
                if gate.admits_tcp(3000) {
                    ever_admitted.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                tokio::task::yield_now().await;
            }
        })
    };
    match web_handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Publish { port: 3000, source }) => assert!(
            source.to_string().contains("audit log"),
            "the failure says the decision could not be recorded: {source}"
        ),
        other => panic!("an allow that cannot be audited is refused: {other:?}"),
    }
    sampling.store(false, std::sync::atomic::Ordering::SeqCst);
    sampler.await.unwrap();
    assert!(
        !ever_admitted.load(std::sync::atomic::Ordering::SeqCst),
        "an allow whose record the log refused is never admitted at the relay gate"
    );
    assert!(
        !gate.admits_tcp(3000),
        "the unaudited allow is not admitted at the relay gate"
    );
    assert!(
        web_handle
            .live_ingress()
            .await
            .expect("the actor answers")
            .exposed
            .is_empty(),
        "the withdrawn publish leaves no live mapping"
    );
    assert!(
        served
            .lock()
            .expect("served lock")
            .iter()
            .any(|line| line.starts_with("POST /services/forwarder/unexpose ")),
        "the forward the publish bound is unbound again"
    );
    match db_handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::DeniedByPolicy,
        )) => {}
        other => panic!("an unrecordable deny still refuses: {other:?}"),
    }

    std::fs::remove_file(state_dir.join("audit")).unwrap();
    web_handle
        .expose_dynamic(3000)
        .await
        .expect("an auditable allow publishes again");
    assert!(
        gate.admits_tcp(3000),
        "the republished allow is admitted at the box's relay gate"
    );
    forwarder.abort();

    let log = capture.contents();
    assert!(
        log.contains("the dynamic ingress allow could not be audited"),
        "the refused allow is said in the daemon's log: {log}"
    );
    assert!(
        log.contains("the dynamic ingress decision could not be audited"),
        "the unrecordable refusals are warned about, not silent: {log}"
    );
    assert!(
        !planted.join("decisions.log").exists(),
        "the planted link's target is untouched"
    );
}

async fn unaudited_vm_withdrawal(mode: boxes::DynamicIngress) -> minimald_rpc::BoxControlRequest {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (_web, handle) =
        dynamic_ingress_box(&server, &mut client, "web", Some(mode), Some((3000, 3999))).await;
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served, door, mut requests, replies) = vm_backed_ask_box(&handle).await;

    let state_dir = server.state.minimal_state_dir().await;
    let state_dir = state_dir.as_utf8_path().as_std_path();
    let planted = state_dir.join("planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::os::unix::fs::symlink(&planted, state_dir.join("audit")).unwrap();

    let exposing = handle.clone();
    let expose = crate::traced::spawn(async move { exposing.expose_dynamic(3000).await });
    let admit = tokio::time::timeout(Duration::from_secs(10), requests.recv())
        .await
        .expect("the publish reaches the VM host daemon's door")
        .expect("the report door stand-in lives");
    let admitted = if mode == boxes::DynamicIngress::Ask {
        assert!(
            matches!(admit, minimald_rpc::BoxControlRequest::AdmitAsk(_)),
            "an ask is raised with the host first: {admit:?}"
        );
        host_end(minimald_rpc::AskAdmitOutcome::Admitted {
            ask_id: host_ask_id(),
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
    } else {
        assert!(
            matches!(admit, minimald_rpc::BoxControlRequest::AdmitPort(_)),
            "an allow reports the port before it binds: {admit:?}"
        );
        minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        }
    };
    replies
        .send(admitted)
        .expect("the report door stand-in lives");
    let withdrawal = tokio::time::timeout(Duration::from_secs(10), requests.recv())
        .await
        .expect("the unaudited publish withdraws its row entry")
        .expect("the report door stand-in lives");
    {
        let served = served.lock().expect("served lock");
        assert!(
            served
                .iter()
                .any(|line| line.starts_with("POST /services/forwarder/unexpose ")),
            "the forward is unbound before the row entry is withdrawn: {served:?}"
        );
    }
    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");
    assert!(
        matches!(
            expose.await.expect("the expose task should not panic"),
            Err(crate::net::policy::ExposeFailure::Publish { port: 3000, .. })
        ),
        "an allow that cannot be audited is refused"
    );
    forwarder.abort();
    door.abort();
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    withdrawal
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unaudited_allow_withdraws_the_vm_row_under_its_source() {
    for (mode, source) in [
        (
            boxes::DynamicIngress::Allow,
            minimald_rpc::PortReportSource::Expose,
        ),
        (
            boxes::DynamicIngress::Ask,
            minimald_rpc::PortReportSource::Ask,
        ),
    ] {
        assert_eq!(
            unaudited_vm_withdrawal(mode).await,
            minimald_rpc::BoxControlRequest::WithdrawPort(minimald_rpc::WithdrawPortRequest {
                switch_address: ASK_SWITCH,
                port: 3000,
                proto: boxes::IpProto::Tcp,
                source,
            }),
            "the {mode} publish's row entry is withdrawn under its own source"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unaudited_allow_keeps_a_forward_the_switch_would_not_unbind() {
    let capture = captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (_web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    // VM-backed, so the publish is admitted at a report door the test owns
    // and the withdrawal would report back to it.
    let door_sock = sock.with_file_name("report-door.sock");
    let (door, mut requests, replies) = fake_report_door(&door_sock).await;
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);
    let (forwarder, served) =
        crate::box_actor::tests::scripted_forwarder(sock.clone(), vec![200, 500]).await;

    // Every append is refused: the audit directory is a planted link.
    let state_dir = server.state.minimal_state_dir().await;
    let state_dir = state_dir.as_utf8_path().as_std_path();
    let planted = state_dir.join("planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::os::unix::fs::symlink(&planted, state_dir.join("audit")).unwrap();

    let exposing = handle.clone();
    let expose = crate::traced::spawn(async move { exposing.expose_dynamic(3000).await });
    let admit = tokio::time::timeout(Duration::from_secs(10), requests.recv())
        .await
        .expect("the publish reaches the VM host daemon's door")
        .expect("the report door stand-in lives");
    assert!(
        matches!(admit, minimald_rpc::BoxControlRequest::AdmitPort(_)),
        "an allow reports the port before it binds: {admit:?}"
    );
    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");
    match expose.await.expect("the expose task should not panic") {
        Err(crate::net::policy::ExposeFailure::Publish { port: 3000, source }) => assert!(
            source.to_string().contains("audit log"),
            "the failure says the decision could not be recorded: {source}"
        ),
        other => panic!("an allow that cannot be audited is refused: {other:?}"),
    }

    let live = handle
        .live_ingress()
        .await
        .expect("the actor answers")
        .exposed;
    assert_eq!(
        live.len(),
        1,
        "the forward the switch would not unbind stays recorded for the \
         box's stop to ask for again: {live:?}"
    );
    assert_eq!(
        live[0].internal_port, 3000,
        "the recorded forward is the unaudited publish's own"
    );
    assert_eq!(
        live[0].pending,
        Some(true),
        "the gate refuses the retained forward, so its row reads pending, \
         never reachable"
    );
    let served = served.lock().expect("served lock").clone();
    assert_eq!(
        served.len(),
        2,
        "the publish's bind and the withdrawal's refused unexpose: {served:?}"
    );
    assert!(
        served[1].starts_with("POST /services/forwarder/unexpose "),
        "the withdrawal did ask the switch to unbind: {served:?}"
    );
    match tokio::time::timeout(Duration::from_millis(200), requests.recv()).await {
        Err(_) => {}
        Ok(received) => {
            panic!("the row entry is held back with the forward it names: {received:?}")
        }
    }
    let log = capture.contents();
    assert!(
        log.contains("the unaudited publish's forward could not be unbound"),
        "the refused unexpose is said, not silent: {log}"
    );
    forwarder.abort();
    door.abort();
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
}

/// The retention above has one case it cannot keep: the box's spawn ends
/// while the refused unexpose is in flight, so the guard that would unbind
/// the forward has already swept the cell, and the cell refuses it back. The
/// withdrawal then unbinds it once more, best-effort, and gives the port back
/// the way every detached publish does — the publication-set entry released
/// and the VM host daemon's row entry withdrawn, after the unexposes — since
/// no sweep is left that would ever retry them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unaudited_allow_whose_spawn_ends_mid_unbind_gives_the_port_back() {
    use tokio::io::AsyncWriteExt;
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (_web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Allow),
        Some((3000, 3999)),
    )
    .await;
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the allowing box launches its host");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let door_sock = sock.with_file_name("report-door.sock");
    let (door, mut requests, replies) = fake_report_door(&door_sock).await;
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);
    let (runtime_ingress, publications) = handle.ingress_cells().await.expect("the actor answers");

    // The switch accepts the bind and refuses every unexpose, and the box's
    // spawn ends while the first of them is in flight: the stand-in empties
    // the cell the way the spawn's guard does before it answers.
    if let Some(parent) = sock.parent() {
        std::fs::create_dir_all(parent).expect("create the switch state dir");
    }
    let listener = tokio::net::UnixListener::bind(&sock).expect("bind the control socket");
    let served = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let forwarder = {
        let served = served.clone();
        let runtime_ingress = runtime_ingress.clone();
        crate::traced::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let Some(request) =
                    crate::box_actor::tests::read_control_request(&mut stream).await
                else {
                    continue;
                };
                let status = if request.starts_with("POST /services/forwarder/unexpose ") {
                    // The guard's sweep is what is simulated; what it took
                    // is not this test's concern.
                    drop(runtime_ingress.detach());
                    "500 Internal Server Error"
                } else {
                    "200 OK"
                };
                served.lock().expect("served lock").push(request);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the answer's fate is not what the stand-in records; the request is"
                )]
                let _ = stream
                    .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                    .await;
            }
        })
    };

    // Every append is refused: the audit directory is a planted link.
    let state_dir = server.state.minimal_state_dir().await;
    let state_dir = state_dir.as_utf8_path().as_std_path();
    let planted = state_dir.join("planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::os::unix::fs::symlink(&planted, state_dir.join("audit")).unwrap();

    let exposing = handle.clone();
    let expose = crate::traced::spawn(async move { exposing.expose_dynamic(3000).await });
    let admit = tokio::time::timeout(Duration::from_secs(10), requests.recv())
        .await
        .expect("the publish reaches the VM host daemon's door")
        .expect("the report door stand-in lives");
    assert!(
        matches!(admit, minimald_rpc::BoxControlRequest::AdmitPort(_)),
        "an allow reports the port before it binds: {admit:?}"
    );
    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");

    // The row entry is withdrawn, under the expose's own source, and only
    // after the switch was asked to unbind: the refused unexpose, then the
    // best-effort one the detached forward gets.
    let withdrawal = tokio::time::timeout(Duration::from_secs(10), requests.recv())
        .await
        .expect("the detached publish withdraws its row entry")
        .expect("the report door stand-in lives");
    assert_eq!(
        withdrawal,
        minimald_rpc::BoxControlRequest::WithdrawPort(minimald_rpc::WithdrawPortRequest {
            switch_address: ASK_SWITCH,
            port: 3000,
            proto: boxes::IpProto::Tcp,
            source: minimald_rpc::PortReportSource::Expose,
        }),
        "the row entry is withdrawn once no sweep is left to retry it"
    );
    {
        let served = served.lock().expect("served lock");
        let unexposes = served
            .iter()
            .filter(|line| line.starts_with("POST /services/forwarder/unexpose "))
            .count();
        assert_eq!(
            unexposes, 2,
            "the refused unexpose and the detached forward's best-effort one both \
             precede the withdrawal: {served:?}"
        );
    }
    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");
    assert!(
        matches!(
            expose.await.expect("the expose task should not panic"),
            Err(crate::net::policy::ExposeFailure::Publish { port: 3000, .. })
        ),
        "an allow that cannot be audited is refused"
    );
    assert!(
        publications.held_by(3000).is_none(),
        "the publication-set entry is given back with the row entry"
    );
    assert!(
        handle
            .live_ingress()
            .await
            .expect("the actor answers")
            .exposed
            .is_empty(),
        "the cell the spawn's end emptied does not take the forward back"
    );
    forwarder.abort();
    door.abort();
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ask_expose_without_a_binding_answers_no_one() {
    let (host, handle) = Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");
    let task = crate::traced::spawn(host.mainloop());

    let answer = tokio::time::timeout(Duration::from_secs(5), handle.ask_expose(3000))
        .await
        .expect("an ask with nobody attached must answer, not park on a dialog nobody can see");
    assert_eq!(
        answer, None,
        "no binding means nobody is attached to answer the ask"
    );

    #[expect(
        clippy::let_underscore_must_use,
        reason = "the host this test minted is not the fact under test; a kill that lands is enough"
    )]
    let _ = handle.kill(false).await;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the ask already answered is the fact; the loop may outlive the test's bound"
    )]
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
}

#[test]
#[serial_test::serial]
fn per_launch_guest_reading_uses_the_held_listener() {
    crate::net::classifier::clear_probe_listeners();
    super::clear_classifier_reading_standin();
    let root = tempfile::tempdir().expect("a temp tree");

    match super::classifier_reading(root.path(), true) {
        crate::net::classifier::Reading::Inconclusive { because } => assert!(
            because.contains("holds no loopback listener"),
            "the guest's launch reads over its boot's held listener: {because}"
        ),
        other => panic!("a guest with no held listener reads as unknown, not {other:?}"),
    }
    if let crate::net::classifier::Reading::Inconclusive { because } =
        super::classifier_reading(root.path(), false)
    {
        assert!(
            !because.contains("holds no loopback listener"),
            "a native host binds its own listener per reading: {because}"
        );
    }
}

async fn attach_live_shell(
    client: &mut crate::test_harness::TestClient,
    web: boxes::BoxId,
) -> russh::Channel<russh::client::Msg> {
    let mut channel = client.open_shell(web).await;
    channel.data_bytes(b"hello\n".to_vec()).await.unwrap();
    let mut live = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    live.extend_from_slice(&data);
                    if String::from_utf8_lossy(&live).contains("got:hello") {
                        return;
                    }
                }
                Some(_) => {}
                None => panic!("the channel closed before the shell came up"),
            }
        }
    })
    .await
    .expect("the attached shell should echo within the bound");
    channel
}

async fn vm_backed_ask_box(
    handle: &crate::box_actor::BoxHandle,
) -> (
    tokio::task::JoinHandle<()>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedReceiver<minimald_rpc::BoxControlRequest>,
    tokio::sync::mpsc::UnboundedSender<minimald_rpc::BoxControlReply>,
) {
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let (forwarder, served) = fake_forwarder(sock.clone(), 200).await;
    let door_sock = sock.with_file_name("report-door.sock");
    let (door, requests, replies) = fake_report_door(&door_sock).await;
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);
    (forwarder, served, door, requests, replies)
}

async fn expect_admit_ask(
    requests: &mut tokio::sync::mpsc::UnboundedReceiver<minimald_rpc::BoxControlRequest>,
) {
    let request = tokio::time::timeout(Duration::from_secs(10), requests.recv())
        .await
        .expect("the ask reaches the VM host daemon's report door")
        .expect("the report door stand-in lives");
    assert_eq!(
        request,
        minimald_rpc::BoxControlRequest::AdmitAsk(minimald_rpc::AdmitAskRequest {
            switch_address: ASK_SWITCH,
            port: 3000,
            proto: boxes::IpProto::Tcp,
        }),
        "the ask carries the row key, the port and the protocol, and nothing else"
    );
}

fn host_end(outcome: minimald_rpc::AskAdmitOutcome) -> minimald_rpc::BoxControlReply {
    minimald_rpc::BoxControlReply::AskAdmit(outcome)
}

fn host_ask_id() -> minimald_rpc::AskId {
    minimald_rpc::AskId::from_bytes([5; 16])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_ask_prompt_not_rendered_on_vm_host() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let (forwarder, served, _door, mut requests, replies) = vm_backed_ask_box(&handle).await;
    let mut channel = attach_live_shell(&mut client, web).await;

    let asking = handle.clone();
    let asked = crate::traced::spawn(async move { asking.expose_dynamic(3000).await });
    expect_admit_ask(&mut requests).await;

    let mut seen = Vec::new();
    let _quiet = tokio::time::timeout(Duration::from_secs(1), async {
        while let Some(message) = channel.wait().await {
            if let russh::ChannelMsg::Data { data } = message {
                seen.extend_from_slice(&data);
            }
        }
    })
    .await;
    assert!(
        !String::from_utf8_lossy(&seen).contains(ASK_PROMPT),
        "the guest binding renders no ask dialog on a VM-backed host: {}",
        String::from_utf8_lossy(&seen)
    );
    assert!(
        !asked.is_finished(),
        "the expose waits on the host's answer"
    );
    assert!(served.lock().expect("served lock").is_empty());

    replies
        .send(host_end(minimald_rpc::AskAdmitOutcome::Admitted {
            ask_id: host_ask_id(),
            port: 3000,
            proto: boxes::IpProto::Tcp,
        }))
        .expect("the report door stand-in lives");
    let mapping = tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("the ask is answered once the host answers")
        .expect("the spawned request should not panic")
        .expect("the host's admitted ask publishes the port");
    assert_eq!(mapping.internal_port, 3000);
    forwarder.abort();
    assert_eq!(served.lock().expect("served lock").len(), 1);
    assert!(
        requests.try_recv().is_err(),
        "the answered ask is not reported to the host again"
    );
    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["decided_by"], "attached-human");
    assert_eq!(records[0]["outcome"], "published");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_ask_prompt_still_renders() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    let mut channel = attach_live_shell(&mut client, web).await;
    let asked = crate::traced::spawn(async move { handle.expose_dynamic(3000).await });
    let rendered = answer_ask_on(&mut channel, false).await;
    assert!(
        String::from_utf8_lossy(&rendered).contains("web asks to publish port 3000"),
        "the native binding renders the dialog: {}",
        String::from_utf8_lossy(&rendered)
    );
    let refused = tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("the ask is answered")
        .expect("the spawned request should not panic");
    assert!(
        matches!(
            refused,
            Err(crate::net::policy::ExposeFailure::Refused(
                crate::net::policy::ExposeRefusal::DeniedByHuman
            ))
        ),
        "the human's deny refuses the request: {refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ask_no_or_no_tty_records_nothing() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (_web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    // No guest binding: on a VM-backed host the host puts the ask to its attached client.
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the ask box launches its host");
    let (forwarder, served, _door, mut requests, replies) = vm_backed_ask_box(&handle).await;

    for (reason, expected) in [
        (
            minimald_rpc::AskRefused::Denied,
            crate::net::policy::ExposeRefusal::DeniedByHuman,
        ),
        (
            minimald_rpc::AskRefused::NoTty,
            crate::net::policy::ExposeRefusal::AskNoTerminal,
        ),
    ] {
        let asking = handle.clone();
        let asked = crate::traced::spawn(async move { asking.expose_dynamic(3000).await });
        expect_admit_ask(&mut requests).await;
        replies
            .send(host_end(minimald_rpc::AskAdmitOutcome::Refused {
                ask_id: host_ask_id(),
                reason,
                cause: None,
            }))
            .expect("the report door stand-in lives");
        let refused = tokio::time::timeout(Duration::from_secs(30), asked)
            .await
            .expect("the ask is answered")
            .expect("the spawned request should not panic");
        assert!(
            matches!(&refused, Err(crate::net::policy::ExposeFailure::Refused(r)) if *r == expected),
            "{reason:?} refuses the expose with {expected:?}: {refused:?}"
        );
    }
    forwarder.abort();
    assert!(
        served.lock().expect("served lock").is_empty(),
        "nothing was asked of the switch"
    );
    assert!(
        requests.try_recv().is_err(),
        "nothing was reported to the host past the asks"
    );
    assert_eq!(
        handle.live_ingress().await.expect("the session answers"),
        crate::box_actor::LiveIngressRows::default(),
        "no mapping stands"
    );
    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[0]["decided_by"], "attached-human");
    assert_eq!(records[1]["decided_by"], "daemon");
    assert!(records.iter().all(|record| record["outcome"] == "refused"));
}

async fn vm_ask_ended_by_host(
    outcome: minimald_rpc::AskAdmitOutcome,
) -> Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure> {
    vm_ask_ended_by_host_audited(outcome).await.0
}

async fn vm_ask_ended_by_host_audited(
    outcome: minimald_rpc::AskAdmitOutcome,
) -> (
    Result<minimald_rpc::LiveMapping, crate::net::policy::ExposeFailure>,
    Vec<serde_json_lenient::Value>,
) {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (_web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the ask box launches its host");
    let (forwarder, served, _door, mut requests, replies) = vm_backed_ask_box(&handle).await;
    let asking = handle.clone();
    let asked = crate::traced::spawn(async move { asking.expose_dynamic(3000).await });
    expect_admit_ask(&mut requests).await;
    replies
        .send(host_end(outcome))
        .expect("the report door stand-in lives");
    let result = tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("the ask is answered")
        .expect("the spawned request should not panic");
    forwarder.abort();
    if result.is_err() {
        assert!(
            served.lock().expect("served lock").is_empty(),
            "a refused ask asks the switch nothing"
        );
    }
    let records = audit_records(&server.state.minimal_state_dir().await).await;
    (result, records)
}

fn host_refused(
    reason: minimald_rpc::AskRefused,
    cause: Option<minimald_rpc::AskCancelCause>,
) -> minimald_rpc::AskAdmitOutcome {
    minimald_rpc::AskAdmitOutcome::Refused {
        ask_id: host_ask_id(),
        reason,
        cause,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vm_ask_no_client_is_nobody_attached() {
    let result = vm_ask_ended_by_host(host_refused(minimald_rpc::AskRefused::NoClient, None)).await;
    assert!(
        matches!(
            result,
            Err(crate::net::policy::ExposeFailure::Refused(
                crate::net::policy::ExposeRefusal::AskNeedsAnswer
            ))
        ),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vm_ask_no_tty_is_denied() {
    let capture = captured_log();
    let (result, records) =
        vm_ask_ended_by_host_audited(host_refused(minimald_rpc::AskRefused::NoTty, None)).await;
    assert!(
        matches!(
            result,
            Err(crate::net::policy::ExposeFailure::Refused(
                crate::net::policy::ExposeRefusal::AskNoTerminal
            ))
        ),
        "{result:?}"
    );
    assert!(
        capture
            .contents()
            .contains("the attached client could not show the prompt; treated as no"),
        "the no-tty end says why it was treated as no"
    );
    assert_eq!(records.len(), 1, "one ask is one decision: {records:?}");
    assert_eq!(records[0]["outcome"], "refused");
    assert_eq!(records[0]["decided_by"], "daemon");
    assert_eq!(
        records[0]["reason"], "the attached client could not show the prompt; treated as no",
        "the audit says the client could not show the prompt, not a plain deny"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vm_ask_cancelled_is_a_publish_failure_with_its_cause() {
    for (cause, says) in [
        (
            minimald_rpc::AskCancelCause::LastDetach,
            "nobody is attached any more",
        ),
        (
            minimald_rpc::AskCancelCause::RowWithdrawn,
            "row was withdrawn",
        ),
        (
            minimald_rpc::AskCancelCause::GuestClosed,
            "guest connection closed",
        ),
        (
            minimald_rpc::AskCancelCause::MinvmdStopping,
            "minvmd is stopping",
        ),
    ] {
        let result = vm_ask_ended_by_host(host_refused(
            minimald_rpc::AskRefused::Cancelled,
            Some(cause),
        ))
        .await;
        match result {
            Err(crate::net::policy::ExposeFailure::Publish { port: 3000, source }) => assert!(
                source.to_string().contains(says),
                "{cause:?} says {says}: {source}"
            ),
            other => panic!("{cause:?} is a publish failure, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vm_ask_host_refusals_are_publish_failures() {
    for (reason, says) in [
        (
            minimald_rpc::AskRefused::QueueFull,
            "already waiting for an answer",
        ),
        (
            minimald_rpc::AskRefused::OutsideGrant,
            "outside this box's --dynamic-range",
        ),
        (minimald_rpc::AskRefused::StanceNotAsk, "set to ask"),
        (
            minimald_rpc::AskRefused::NoRow,
            "not registered on the host",
        ),
    ] {
        let result = vm_ask_ended_by_host(host_refused(reason, None)).await;
        match result {
            Err(crate::net::policy::ExposeFailure::Publish { port: 3000, source }) => assert!(
                source.to_string().contains(says),
                "{reason:?} says {says}: {source}"
            ),
            other => panic!("{reason:?} is a publish failure, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ask_yes_publish_withdraws_on_unexpose() {
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let (_web, handle) = dynamic_ingress_box(
        &server,
        &mut client,
        "web",
        Some(boxes::DynamicIngress::Ask),
        Some((3000, 3999)),
    )
    .await;
    handle
        .ensure_host("tester".to_string())
        .await
        .expect("the ask box launches its host");
    let (forwarder, served, _door, mut requests, replies) = vm_backed_ask_box(&handle).await;
    let asking = handle.clone();
    let asked = crate::traced::spawn(async move { asking.expose_dynamic(3000).await });
    expect_admit_ask(&mut requests).await;
    replies
        .send(host_end(minimald_rpc::AskAdmitOutcome::Admitted {
            ask_id: host_ask_id(),
            port: 3000,
            proto: boxes::IpProto::Tcp,
        }))
        .expect("the report door stand-in lives");
    tokio::time::timeout(Duration::from_secs(30), asked)
        .await
        .expect("the ask is answered")
        .expect("the spawned request should not panic")
        .expect("the host's yes publishes");

    let stopping = handle.clone();
    let stop = crate::traced::spawn(async move { stopping.stop().await });
    let withdrawal = tokio::time::timeout(Duration::from_secs(10), requests.recv())
        .await
        .expect("the stop reports a withdrawal")
        .expect("the report door stand-in lives");
    assert!(
        matches!(
            withdrawal,
            minimald_rpc::BoxControlRequest::WithdrawPort(minimald_rpc::WithdrawPortRequest {
                switch_address: ASK_SWITCH,
                port: 3000,
                ..
            })
        ),
        "the ask-yes port is withdrawn from the host row: {withdrawal:?}"
    );
    assert!(
        served
            .lock()
            .expect("served lock")
            .iter()
            .any(|line| line.starts_with("POST /services/forwarder/unexpose ")),
        "the switch's unexpose precedes the withdrawal"
    );
    replies
        .send(minimald_rpc::BoxControlReply::PortRecorded {
            port: 3000,
            proto: boxes::IpProto::Tcp,
        })
        .expect("the report door stand-in lives");
    tokio::time::timeout(Duration::from_secs(30), stop)
        .await
        .expect("the stop finishes")
        .expect("the stop task should not panic");
    forwarder.abort();
}

async fn rendered_shell_exit_prompt(holds_host_row: bool) -> String {
    let mut out: Vec<u8> = Vec::new();
    let disposition = Binding::shell_exit_prompt(
        None,
        None,
        &std::env::temp_dir(),
        "box",
        holds_host_row,
        &b"\r"[..],
        &mut out,
    )
    .await;
    assert_eq!(
        disposition,
        ExitDisposition::Kept,
        "Enter takes the Keep item"
    );
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn shell_exit_keep_item_names_the_restored_registration_for_a_registered_box() {
    let registered = rendered_shell_exit_prompt(true).await;
    assert!(
        registered.contains(
            "Exit, keeping the session's files. Its network registration ends with the \
             shell and is restored when you attach or exec into the session again."
        ),
        "the registered box's Keep item; got: {registered:?}"
    );
    assert!(
        !registered.contains(SHELL_EXIT_KEEP),
        "the recoverable wording is not offered to a registered box; got: {registered:?}"
    );

    let unregistered = rendered_shell_exit_prompt(false).await;
    assert!(
        unregistered.contains("Exit, leaving the session filesystem in place and recoverable"),
        "an unregistered box keeps its Keep item; got: {unregistered:?}"
    );
    assert!(
        !unregistered.contains("network registration ends"),
        "an unregistered box's prompt is unchanged; got: {unregistered:?}"
    );
    // No baseline: the box's work cannot be checked, so its Delete says so.
    let delete = "Delete, although work in it may be lost";
    assert!(
        registered.contains(delete) && unregistered.contains(delete),
        "both prompts keep the Delete item"
    );
}

/// The shell-exit prompt names what a delete loses, read as
/// `min box rm` reads it. A box that holds nothing says so. A box with
/// changed files lists them and offers to save them. A box with commits
/// that no remote has lists them, never says nothing is lost, offers no
/// save, and asks again before it deletes. So does a box whose work could
/// not be checked.
#[test]
fn the_shell_exit_prompt_names_the_work_a_delete_loses() {
    use minimald_rpc::SessionDeltaResponse as R;
    let dest = std::path::Path::new("/archives/box-1.tar.zst");
    let plan = |at_risk: R| exit_prompt_plan(&at_risk, "box", SHELL_EXIT_KEEP, dest);
    let texts = |plan: &ExitPromptPlan| -> Vec<String> {
        plan.items.iter().map(|(text, _)| text.clone()).collect()
    };
    let choices = |plan: &ExitPromptPlan| -> Vec<ExitChoice> {
        plan.items.iter().map(|(_, choice)| *choice).collect()
    };
    let losing = ExitChoice::ConfirmThenDelete(
        "Delete it anyway? The work listed above cannot be recovered.",
    );
    let unchecked =
        ExitChoice::ConfirmThenDelete("Delete it anyway? Work in it cannot be recovered.");

    let clean = plan(R::ChangedSinceActivation { rows: Vec::new() });
    assert_eq!(clean.lines, ["No files changed since activation."]);
    assert_eq!(
        texts(&clean),
        [
            SHELL_EXIT_KEEP,
            "Delete, all in-session files permanently deleted — nothing will be lost"
        ]
    );
    assert_eq!(choices(&clean), [ExitChoice::Keep, ExitChoice::Delete]);

    let files = plan(R::ChangedSinceActivation {
        rows: vec!["A notes.md".to_owned()],
    });
    assert_eq!(
        files.lines,
        ["1 file changed since activation:", "  A notes.md"]
    );
    assert_eq!(
        texts(&files),
        [
            SHELL_EXIT_KEEP,
            "Save changes to /archives/box-1.tar.zst, then delete",
            "Delete, all in-session files permanently deleted"
        ]
    );
    assert_eq!(
        choices(&files),
        [
            ExitChoice::Keep,
            ExitChoice::SaveThenDelete,
            ExitChoice::Delete
        ]
    );

    // The issue's box: no changed file, one commit that no remote has.
    let commits = plan(R::ChangedWithCommits {
        rows: Vec::new(),
        unpushed_commits: 1,
        commits: vec!["precious".to_owned()],
    });
    assert_eq!(
        commits.lines,
        ["1 commit not pushed to any remote:", "  precious"]
    );
    assert_eq!(
        texts(&commits),
        [SHELL_EXIT_KEEP, "Delete, losing the work listed above"]
    );
    assert_eq!(choices(&commits), [ExitChoice::Keep, losing]);

    // Changed files beside commits: both listed, and no save, which would
    // keep the files and still lose the commits.
    let both = plan(R::ChangedWithCommits {
        rows: vec!["M a.txt".to_owned()],
        unpushed_commits: 3,
        commits: vec!["two".to_owned(), "one".to_owned()],
    });
    assert_eq!(
        both.lines,
        [
            "1 file changed since activation:",
            "  M a.txt",
            "3 commits not pushed to any remote:",
            "  two",
            "  one",
            "  ... and 1 more"
        ]
    );
    assert_eq!(choices(&both), [ExitChoice::Keep, losing]);

    let vcs = plan(R::Vcs {
        uncommitted: Vec::new(),
        unpushed_commits: 1,
        commits: Vec::new(),
    });
    assert_eq!(vcs.lines, ["1 commit not pushed to any remote"]);
    assert_eq!(choices(&vcs), [ExitChoice::Keep, losing]);

    let unread = plan(R::Unchecked {
        path: "/w/.git/refs".to_owned(),
        error: "the repository's refs cannot be read safely".to_owned(),
    });
    assert_eq!(
        unread.lines,
        [
            "The files of box could not be checked for changes. Checking /w/.git/refs failed: \
          the repository's refs cannot be read safely."
        ]
    );
    assert_eq!(
        texts(&unread),
        [SHELL_EXIT_KEEP, "Delete, although work in it may be lost"]
    );
    assert_eq!(choices(&unread), [ExitChoice::Keep, unchecked]);

    let unavailable = plan(R::Unavailable);
    assert_eq!(
        unavailable.lines,
        ["The files of box could not be checked for changes."]
    );
    assert_eq!(choices(&unavailable), [ExitChoice::Keep, unchecked]);

    for plan in [&commits, &both, &vcs, &unread, &unavailable] {
        assert!(
            !plan.lines.iter().any(|line| line == SHELL_EXIT_NO_CHANGES)
                && !texts(plan)
                    .iter()
                    .any(|item| item.contains("nothing will be lost")),
            "a box with work never reads as empty: {plan:?}"
        );
    }
}

/// Keys typed at a terminal: each read yields the next chunk, so a dialog
/// sees only the keys sent for it, as a person answering one dialog at a
/// time is read. Then end of input.
struct Keystrokes(std::collections::VecDeque<&'static [u8]>);

impl Keystrokes {
    fn new(chunks: &[&'static [u8]]) -> Self {
        Self(chunks.iter().copied().collect())
    }
}

impl tokio::io::AsyncRead for Keystrokes {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(chunk) = self.0.pop_front() {
            buf.put_slice(chunk);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

/// A box whose only work is a commit that no
/// remote has. Its shell-exit prompt lists the commit. Down then Enter takes
/// Delete, which asks again with keeping it first, so a further Enter keeps
/// the box. Only an explicit yes deletes it.
#[tokio::test]
async fn the_shell_exit_prompt_keeps_a_box_whose_only_work_is_a_commit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("workbench");
    std::fs::create_dir(&root).unwrap();
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .is_ok_and(|out| out.status.success())
    };
    if !git(&["init", "-q", "-b", "main"]) {
        eprintln!("skipping: git is not available");
        return;
    }
    std::fs::write(root.join("tracked.txt"), "v1").unwrap();
    assert!(git(&["add", "-A"]));
    assert!(git(&["commit", "-qm", "initial"]));
    let delta = DeltaSource::arm(root.clone())
        .await
        .expect("an armed baseline");
    // The box's work: one commit, and no file changed.
    assert!(git(&["commit", "-q", "--allow-empty", "-m", "precious"]));

    let mut out: Vec<u8> = Vec::new();
    let disposition = Binding::shell_exit_prompt(
        Some(&delta),
        None,
        dir.path(),
        "keepme",
        false,
        Keystrokes::new(&[b"\x1b[B\r", b"\r"]),
        &mut out,
    )
    .await;
    assert_eq!(disposition, ExitDisposition::Kept);
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("1 commit not pushed to any remote:\r\n  precious\r\n"),
        "the prompt lists the commit; got: {text:?}"
    );
    assert!(
        !text.contains(SHELL_EXIT_NO_CHANGES) && !text.contains("nothing will be lost"),
        "a box with a commit is not read as empty; got: {text:?}"
    );
    assert!(
        text.contains("Delete, losing the work listed above")
            && text.contains("Delete it anyway? The work listed above cannot be recovered."),
        "Delete asks again before it deletes; got: {text:?}"
    );

    // The choice itself, without a manager to carry a delete out.
    let plan = exit_prompt_plan(
        &delta.at_risk().await,
        "keepme",
        SHELL_EXIT_KEEP,
        &dir.path().join("keepme.tar.zst"),
    );
    let dest = dir.path().join("keepme.tar.zst");
    let chosen = |keys: &[&'static [u8]]| {
        let plan = plan.clone();
        let delta = Arc::clone(&delta);
        let dest = dest.clone();
        let keys = Keystrokes::new(keys);
        async move { Binding::chosen_delete(plan, Some(&delta), &dest, keys, Vec::new()).await }
    };
    assert!(
        !chosen(&[b"\x1b[B\r", b"\r"]).await,
        "Delete, then Enter on the question: the box is kept"
    );
    assert!(!chosen(&[b"\r"]).await, "Enter on the prompt keeps the box");
    assert!(
        chosen(&[b"\x1b[B\r", b"\x1b[B\r"]).await,
        "Delete, then yes: the box is deleted"
    );
}

/// A grant's sealed value is placed in the grant's environment
/// variable, over any value the session's environment held there, and is
/// the only value the variable holds: in the published per-attach files the
/// shell re-reads before every command, and in what the host runs in the
/// box. A box with no grant gets no such variable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sealed_value_is_placed_in_its_grant_variable_only() {
    const SEALED: &str = "v1.sealed-to-this-host";
    const PLAINTEXT: &str = "ghp_plaintexttoken";
    let tmp = tempfile::tempdir().unwrap();
    let home =
        DaemonAbsPath::try_new(camino::Utf8PathBuf::try_from(tmp.path().to_path_buf()).unwrap())
            .unwrap();
    let paths = BoxPaths {
        home: home.clone(),
        ..test_paths()
    };
    // Places the deliveries before the host is built, as `launch_host` does.
    let mut attach_env = AttachEnv {
        inherited: vec![],
        connection: vec![
            ("TERM".to_string(), "xterm-256color".to_string()),
            ("GH_TOKEN".to_string(), PLAINTEXT.to_string()),
        ],
        entrypoint: vec![],
    };
    let connection_env = place_launch_deliveries(
        &mut attach_env,
        boxes::BoxId::nil(),
        &[boxes::SealedDelivery {
            variable: "GH_TOKEN".to_string(),
            sealed: SEALED.to_string(),
        }],
    );
    let (host, _handle) = Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths,
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env,
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");

    let json = std::fs::read_to_string(home.sub_path_unchecked(ATTACH_ENV_JSON_REL).as_str())
        .expect("the build publishes the per-attach environment");
    let published: ConnectionEnv = serde_json_lenient::from_str(&json).expect("{json}");
    assert_eq!(published.get("GH_TOKEN").map(String::as_str), Some(SEALED));
    assert_eq!(
        published.get("TERM").map(String::as_str),
        Some("xterm-256color")
    );
    assert_eq!(published.len(), 2, "nothing else is placed: {published:?}");
    for rel in [ATTACH_ENV_SH_REL, ATTACH_ENV_FISH_REL, ATTACH_ENV_JSON_REL] {
        let body = std::fs::read_to_string(home.sub_path_unchecked(rel).as_str()).unwrap();
        assert!(body.contains(SEALED), "{rel}: {body}");
        assert!(
            !body.contains(PLAINTEXT),
            "{rel} holds the plaintext: {body}"
        );
    }

    let output = host
        .command_in_box("sh", ["-c", "printenv GH_TOKEN"], Default::default(), None)
        .expect("a host-side command under test")
        .output()
        .expect("printenv runs");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim_end(), SEALED);

    let mut env = ConnectionEnv::new();
    place_sealed_deliveries(&mut env, boxes::BoxId::nil(), &[]);
    assert!(env.is_empty(), "{env:?}");

    // A name that is not a variable name places nothing: it would be
    // shell code in the file the box's shell sources.
    place_sealed_deliveries(
        &mut env,
        boxes::BoxId::nil(),
        &[boxes::SealedDelivery {
            variable: "X=1; touch /tmp/owned #".to_string(),
            sealed: SEALED.to_string(),
        }],
    );
    assert!(env.is_empty(), "{env:?}");
}

/// The connection layer sits above the composition, so a sealed value wins over a composition
/// value in the same variable.
#[test]
fn sealed_value_reaches_the_shell_launch_environment() {
    const SEALED: &str = "v1.sealed-to-this-host";
    let mut attach_env = AttachEnv {
        inherited: vec![("LANG".to_string(), "C.UTF-8".to_string())],
        connection: vec![("TERM".to_string(), "xterm-256color".to_string())],
        entrypoint: vec![],
    };
    let kept = place_launch_deliveries(
        &mut attach_env,
        boxes::BoxId::nil(),
        &[boxes::SealedDelivery {
            variable: "GH_TOKEN".to_string(),
            sealed: SEALED.to_string(),
        }],
    );
    assert_eq!(kept.get("GH_TOKEN").map(String::as_str), Some(SEALED));
    assert_eq!(attach_env.connection_env(), kept);
    assert!(
        attach_env
            .connection
            .contains(&("GH_TOKEN".to_string(), SEALED.to_string())),
        "{:?}",
        attach_env.connection
    );
    let env = layer_box_env(
        box_baseline_env("box-1", None),
        attach_env.inherited.clone(),
        vec![("GH_TOKEN".to_string(), "from-the-composition".to_string())],
        attach_env.connection.clone(),
    );
    assert_eq!(env.get("GH_TOKEN").map(String::as_str), Some(SEALED));
    assert_eq!(env.get("TERM").map(String::as_str), Some("xterm-256color"));
    assert_eq!(env.get("LANG").map(String::as_str), Some("C.UTF-8"));

    let mut plain = AttachEnv {
        inherited: vec![],
        connection: vec![("TERM".to_string(), "xterm-256color".to_string())],
        entrypoint: vec![],
    };
    let kept = place_launch_deliveries(&mut plain, boxes::BoxId::nil(), &[]);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(
        plain.connection,
        vec![("TERM".to_string(), "xterm-256color".to_string())]
    );
}

/// Builds the environment in the order `launch_host` and `SandboxLauncher::launch` do, because a
/// real launch needs packages the unit-test host cannot build.
fn argv_entrypoint_env(
    record: &boxes::Record,
    mut attach_env: AttachEnv,
    composition_vars: Vec<(String, String)>,
    home: &std::path::Path,
) -> std::collections::BTreeMap<String, String> {
    place_launch_proxy_env(
        &mut attach_env,
        record,
        paths::HostKind::Minvmd,
        &launch_proxy_env(record, switch::DEFAULT_SUBNET, paths::HostKind::Minvmd),
    );
    place_launch_deliveries(&mut attach_env, record.id, &launch_deliveries(record));
    let mut connection = attach_env.connection;
    let first = composition_vars
        .iter()
        .chain(&connection)
        .rev()
        .find(|(key, _)| key == "GIT_CONFIG_COUNT")
        .map_or(0, |(_, value)| value.parse::<usize>().unwrap());
    let sealed = connection
        .iter()
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>();
    let git_env = crate::box_actor::bep_git_helper::launch_git_config_env(home, first, sealed);
    connection.extend(git_env);
    let entrypoint = without_connection_names(attach_env.entrypoint, &connection);
    let mut env = layer_box_env(
        box_baseline_env("box-1", None),
        attach_env.inherited,
        composition_vars,
        connection,
    )
    .into_iter()
    .collect::<std::collections::BTreeMap<_, _>>();
    layer_trust_env(&mut env, !record.infrastructure_cas.is_empty(), true);
    for (key, value) in entrypoint {
        env.insert(key, value);
    }
    env
}

#[test]
fn a_runs_failed_setup_step_exits_125() {
    use mfile::spec::{BoxSpec, SpecFlags};
    use std::sync::Arc;

    let run = BoxSpec::from_entry(
        mfile::spec::EntrySource {
            root: boxes::TASK_BOX_TYPE,
            entry: "ci",
            settings: mfile::spec::EntrySettings::None,
            run: Some(vec!["/bin/e2e-no-such-program".to_string()]),
            terminal: false,
        },
        SpecFlags::default(),
    );
    let launch = |spec: &BoxSpec, for_hooks: bool| {
        let launch = LaunchSpec {
            spec: Some(Arc::new(spec.clone())),
            for_hooks,
        };
        let entrypoint = launch.entrypoint().unwrap();
        launch.unstarted_program_code(&entrypoint)
    };
    assert_eq!(launch(&run, false), Some(125));
    assert_eq!(launch(&run, true), None, "a hook launch starts the shell");
    let mut stays = run.clone();
    stays.lifetime = mfile::spec::Lifetime::UntilStopped;
    assert_eq!(launch(&stays, false), None);
    assert_eq!(
        LaunchSpec::default().unstarted_program_code(&LaunchEntrypoint::Shell),
        None
    );
}

#[test]
fn a_launch_runs_a_command_on_the_terminal_when_the_spec_has_one() {
    use mfile::spec::{BoxSpec, SpecFlags};
    use std::sync::Arc;

    let spec = Arc::new(BoxSpec::from_entry(
        mfile::spec::EntrySource {
            entry: "dev",
            run: Some(vec![
                "bash".to_string(),
                "--noprofile".to_string(),
                "-l".to_string(),
            ]),
            terminal: true,
            ..mfile::spec::EntrySource::default()
        },
        SpecFlags::default(),
    ));
    let launch = |for_hooks: bool| LaunchSpec {
        spec: Some(spec.clone()),
        for_hooks,
    };
    let entrypoint = launch(false).entrypoint().unwrap();
    assert_eq!(
        entrypoint,
        LaunchEntrypoint::Argv {
            program: "/usr/bin/bash".to_string(),
            args: vec!["--noprofile".to_string(), "-l".to_string()],
        }
    );
    assert!(!launch(false).runs_on_pipes(&entrypoint), "on the terminal");
    assert!(releases_after_attach(&entrypoint));
    assert!(gates_program_start(NetworkMode::OwnIp, &entrypoint, false));
    assert_eq!(launch(false).unstarted_program_code(&entrypoint), None);
    assert_eq!(
        launch(true).entrypoint().unwrap(),
        LaunchEntrypoint::Shell,
        "a hook launch holds the shell"
    );
    let mut run = (*spec).clone();
    run.pty_enabled = false;
    let on_pipes = LaunchSpec {
        spec: Some(Arc::new(run)),
        for_hooks: false,
    };
    assert!(on_pipes.runs_on_pipes(&entrypoint));
    assert_eq!(on_pipes.unstarted_program_code(&entrypoint), Some(125));

    // The program on the terminal starts without the box's default prompt
    // and banner, the daemon's values only; a run's program on pipes and the
    // login shell keep them.
    let withheld = super::launcher::withheld_vars;
    assert_eq!(
        withheld(&entrypoint, false),
        [
            ("PS1", sandbox::SESSION_PS1),
            ("PROMPT_COMMAND", super::launcher::BASELINE_PROMPT_COMMAND),
        ]
    );
    assert!(withheld(&entrypoint, true).is_empty());
    assert!(withheld(&LaunchEntrypoint::Shell, false).is_empty());
}

#[test]
fn an_argv_entrypoint_gets_the_box_connection_environment() {
    use crate::box_actor::entrypoint_env;
    use mfile::spec::{BoxSpec, SpecFlags};
    use std::sync::Arc;

    const SEALED: &str = "v1.sealed-to-this-host";
    let spec = BoxSpec::from_entry(
        mfile::spec::EntrySource {
            root: boxes::TASK_BOX_TYPE,
            entry: "ci",
            settings: mfile::spec::EntrySettings::None,
            run: Some(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "env".to_string(),
            ]),
            terminal: false,
        },
        SpecFlags::default(),
    );
    assert_eq!(spec.lifetime, mfile::spec::Lifetime::UntilComplete);
    let launch = LaunchSpec {
        spec: Some(Arc::new(spec)),
        for_hooks: false,
    };
    let entrypoint = launch.entrypoint().unwrap();
    assert!(launch.runs_on_pipes(&entrypoint), "{entrypoint:?}");
    let LaunchEntrypoint::Argv { program, args } = entrypoint else {
        panic!("an argv entrypoint: {entrypoint:?}");
    };

    let mut record = super::proxy_env_tests::record(
        boxes::NetworkMode::OwnIp,
        Some(super::proxy_env_tests::steering(
            boxes::core::bep::Steering::ProxyEnv,
        )),
    );
    let delivery = boxes::SealedDelivery {
        variable: "GH_TOKEN".to_string(),
        sealed: SEALED.to_string(),
    };
    record.sealed_deliveries = vec![delivery.clone()];
    record.infrastructure_cas = vec!["anchor".to_string()];
    let home = tempfile::tempdir().unwrap();
    crate::box_actor::bep_git_helper::install(home.path(), &[delivery]).unwrap();

    let id = boxes::BoxId::mint();
    entrypoint_env::stage(
        id,
        vec![
            ("RUN_VAR".to_string(), "from-the-run".to_string()),
            (
                "HTTPS_PROXY".to_string(),
                "http://from-the-run:1".to_string(),
            ),
            ("GH_TOKEN".to_string(), "from-the-run".to_string()),
            ("GIT_CONFIG_COUNT".to_string(), "0".to_string()),
            ("STACK_VAR".to_string(), "from-the-run".to_string()),
        ],
        None,
        std::collections::BTreeSet::from(["STACK_VAR".to_string()]),
    );
    let run_vars = entrypoint_env::take(&id).expect("the run staged its variables");
    assert!(!run_vars.iter().any(|(name, _)| name == "STACK_VAR"));
    let env = argv_entrypoint_env(
        &record,
        AttachEnv {
            inherited: vec![("LANG".to_string(), "C.UTF-8".to_string())],
            connection: vec![],
            entrypoint: run_vars,
        },
        vec![("STACK_VAR".to_string(), "from-the-stack".to_string())],
        home.path(),
    );

    let output = std::process::Command::new(&program)
        .args(&args)
        .env_clear()
        .envs(&env)
        .output()
        .expect("the argv runs");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let seen = |name: &str| {
        stdout
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .map(str::to_string)
    };

    assert_eq!(seen("GH_TOKEN").as_deref(), Some(SEALED), "{stdout}");
    assert_eq!(seen("SSL_CERT_FILE").as_deref(), Some(BOX_CA_BUNDLE));
    assert_eq!(seen("NODE_EXTRA_CA_CERTS").as_deref(), Some(BOX_CAS));
    assert_eq!(
        seen("HTTP_PROXY").as_deref(),
        Some("http://100.64.255.252:8118")
    );
    assert_eq!(seen("NODE_USE_ENV_PROXY").as_deref(), Some("1"));
    let hosts = crate::box_actor::bep_git_helper::grant_hosts();
    assert_eq!(
        seen("GIT_CONFIG_COUNT"),
        Some((hosts.len() * 2).to_string()),
        "{stdout}"
    );
    assert!(seen("GIT_CONFIG_KEY_0").is_some(), "{stdout}");
    assert!(seen("GIT_CONFIG_VALUE_0").is_some(), "{stdout}");
    assert_eq!(seen("LANG").as_deref(), Some("C.UTF-8"));
    assert_eq!(seen("RUN_VAR").as_deref(), Some("from-the-run"));

    assert_eq!(
        seen("HTTPS_PROXY").as_deref(),
        Some("http://100.64.255.252:8118"),
        "{stdout}"
    );
    assert_eq!(seen("STACK_VAR").as_deref(), Some("from-the-stack"));
}

#[test]
fn trust_env_points_at_bundle_and_cas() {
    let vars = launch_trust_env(true, true);
    let names: Vec<&str> = vars.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, boxes::core::bep::TRUST_ENV_VARIABLES);
    let get = |name: &str| {
        vars.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get("SSL_CERT_FILE"), Some(BOX_CA_BUNDLE));
    assert_eq!(get("REQUESTS_CA_BUNDLE"), Some(BOX_CA_BUNDLE));
    assert_eq!(get("NODE_EXTRA_CA_CERTS"), Some(BOX_CAS));
    assert!(BOX_CA_BUNDLE.starts_with(BOX_CA_DIR));
    assert!(BOX_CAS.starts_with(BOX_CA_DIR));

    assert_eq!(
        launch_trust_env(true, false),
        vec![("NODE_EXTRA_CA_CERTS".to_string(), BOX_CAS.to_string())],
        "with no bundle only the CA file is named"
    );
    assert!(launch_trust_env(false, true).is_empty());
    assert!(launch_trust_env(false, false).is_empty());
}

// The trust variables sit below the composed environment, so a box spec that sets one keeps its
// own value and the others still reach the box.
#[test]
fn trust_env_keeps_a_spec_value() {
    let mut env = layer_box_env(
        box_baseline_env("box", None),
        Vec::new(),
        vec![("SSL_CERT_FILE".to_string(), "/spec/roots.pem".to_string())],
        Vec::new(),
    )
    .into_iter()
    .collect::<std::collections::BTreeMap<_, _>>();
    layer_trust_env(&mut env, true, true);
    assert_eq!(env["SSL_CERT_FILE"], "/spec/roots.pem");
    assert_eq!(env["REQUESTS_CA_BUNDLE"], BOX_CA_BUNDLE);
    assert_eq!(env["NODE_EXTRA_CA_CERTS"], BOX_CAS);
}

#[test]
fn launch_cas_come_from_the_stored_spec() {
    use mfile::spec::{BoxSpec, SpecCa, SpecFlags};
    let ca = |pem: &str| SpecCa {
        pem: pem.to_owned(),
    };
    let plain = BoxSpec::from_entry(mfile::spec::EntrySource::default(), SpecFlags::default());
    let trusting = BoxSpec {
        trusted_cas: Some(vec![ca("trusted")]),
        ..plain.clone()
    };
    let anchored = BoxSpec {
        infrastructure_cas: Some(vec![ca("anchor")]),
        ..trusting.clone()
    };

    let mut record = stored_record(boxes::BoxId::nil());
    assert!(launch_trust_cas(&record, None).is_empty());
    assert!(launch_trust_cas(&record, Some(&plain)).is_empty());
    let cas = launch_trust_cas(&record, Some(&trusting));
    assert_eq!(cas, ["trusted"]);
    assert_eq!(
        launch_trust_env(!cas.is_empty(), false),
        vec![("NODE_EXTRA_CA_CERTS".to_string(), BOX_CAS.to_string())]
    );
    assert_eq!(
        launch_trust_cas(&record, Some(&anchored)),
        ["trusted", "anchor"]
    );
    // The anchor a record holds joins the launch of a box with no spec,
    // and of a record written while the anchor was `root_certificate`, only
    // while the box has a credentialed upstream that steering does not
    // turn off. An older record kept the root for every box.
    use boxes::core::bep::{BepSettings, Steering};
    let grant = |steering: Steering| boxes::BoxPolicy {
        credentialed_upstream: Some(boxes::CredentialedUpstream {
            bep: BepSettings {
                steering: Some(steering),
                ..BepSettings::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    record.infrastructure_cas = vec![ca("anchor").pem];
    assert!(launch_trust_cas(&record, None).is_empty(), "no grant");
    record.policy = grant(Steering::Off);
    assert!(launch_trust_cas(&record, None).is_empty(), "steering off");
    assert_eq!(
        launch_trust_cas(&record, Some(&trusting)),
        ["trusted"],
        "steering off"
    );
    record.policy = grant(Steering::ProxyEnv);
    assert_eq!(launch_trust_cas(&record, None), ["anchor"]);
    assert_eq!(launch_trust_cas(&record, Some(&plain)), ["anchor"]);
    assert_eq!(
        launch_trust_cas(&record, Some(&trusting)),
        ["trusted", "anchor"]
    );
    record.infrastructure_cas.clear();

    // Only the client configuration's CAs reach the VM's own store: never
    // a CA that only the spec's `trusted_cas` names, which a project or a
    // loadout can add, and never the anchor.
    record.host_trusted_cas = vec![ca("client").pem];
    record.infrastructure_cas = vec![ca("anchor").pem];
    assert!(
        launch_system_cas(&record).is_empty(),
        "a nested box adds nothing around itself"
    );
    record.parent = None;
    assert_eq!(launch_system_cas(&record), ["client"]);
    record.host_trusted_cas.clear();
    assert!(launch_system_cas(&record).is_empty());
}

#[test]
fn an_admit_between_injection_leaf_and_the_join_ends_in_the_blocked_leaf() {
    use crate::net::classifier::{CohortQuic443, StandinMoves, quic443_blocked_leaf};
    use sandbox::config::ClassifierLeaf;

    let tree = tempfile::tempdir().unwrap();
    let blocked = quic443_blocked_leaf(tree.path());
    std::fs::create_dir_all(&blocked).unwrap();
    let own = ClassifierLeaf::new(tree.path().join("plain"));
    let moves = StandinMoves::default();
    let cohort = std::sync::Mutex::new(CohortQuic443::default());
    {
        let mut guard = cohort.lock().unwrap();
        guard.learn_blocked_leaf(blocked.clone());
        guard
            .admit("plain", Some(own.dir().to_path_buf()), false, &moves)
            .unwrap();
    }

    let (leaf, adopt) = injection_leaf("plain", Some(own.clone()), &cohort);
    assert_eq!(leaf.as_ref().map(ClassifierLeaf::dir), Some(own.dir()));
    assert!(!adopt);

    cohort
        .lock()
        .unwrap()
        .admit("grant", None, true, &moves)
        .unwrap();

    let (shim, program) = (4100, 4101);
    moves.spawn_in(shim, own.dir());
    moves.fork(shim, program);
    assert!(wait_for_injection_join(
        shim,
        &[own.dir(), blocked.as_path()],
        &moves,
        || true,
        Duration::from_secs(5),
    ));

    let capture = crate::test_harness::CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let moved = tracing::subscriber::with_default(subscriber, || {
        settle_injection("plain", shim, adopt, true, own.dir(), &cohort, &moves)
    })
    .expect("the shim and its program move into the blocked leaf");
    assert_eq!(moved, 2);
    assert_eq!(moves.where_is(shim), blocked);
    assert_eq!(moves.where_is(program), blocked);
    let log = capture.contents();
    for pid in [shim, program] {
        assert!(
            log.lines().any(|l| l.contains("DEBUG")
                && l.contains("UDP 443 blocked leaf")
                && l.contains(&format!("pid={pid} "))),
            "one debug line names {pid}: {log}"
        );
    }

    cohort.lock().unwrap().depart("grant", &moves);
    assert_eq!(moves.where_is(shim), own.dir());
    assert_eq!(moves.where_is(program), own.dir());

    cohort
        .lock()
        .unwrap()
        .admit("grant", None, true, &moves)
        .unwrap();
    let late = 4200;
    moves.spawn_in(late, own.dir());
    moves.refused.lock().unwrap().insert(late);
    let refused = settle_injection("plain", late, false, true, own.dir(), &cohort, &moves)
        .expect_err("a process that cannot move refuses the injection");
    assert_eq!(refused.pid, late);
    assert_eq!(
        refused.stranded,
        vec![late],
        "the caller stops what stays in own"
    );
    assert_eq!(moves.where_is(late), own.dir());
    moves.kill(late);

    // A shim that did not join its own leaf in time while the cohort
    // blocks is refused: a move now is undone by its later join.
    let slow = 4250;
    let refused = settle_injection("plain", slow, false, false, own.dir(), &cohort, &moves)
        .expect_err("a shim that did not join in time refuses the injection");
    assert_eq!(refused.pid, slow);
    assert_eq!(refused.error.kind(), std::io::ErrorKind::TimedOut);
    assert!(refused.stranded.is_empty());

    struct Storm<'a> {
        moves: &'a StandinMoves,
        own: &'a std::path::Path,
        next: std::sync::atomic::AtomicI32,
    }
    impl crate::net::classifier::CgroupMoves for Storm<'_> {
        fn procs(&self, leaf: &std::path::Path) -> std::io::Result<Vec<i32>> {
            self.moves.procs(leaf)
        }
        fn migrate(&self, pid: i32, to: &std::path::Path) -> std::io::Result<()> {
            self.moves.migrate(pid, to)?;
            let child = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.moves.spawn_in(child, self.own);
            Ok(())
        }
        fn parent(&self, pid: i32) -> Option<i32> {
            self.moves.parent(pid)
        }
    }
    let storm = Storm {
        moves: &moves,
        own: own.dir(),
        next: std::sync::atomic::AtomicI32::new(5000),
    };
    let forker = 4900;
    moves.spawn_in(forker, own.dir());
    let refused = settle_injection("plain", forker, false, true, own.dir(), &cohort, &storm)
        .expect_err("an own leaf still full after the last pass refuses the injection");
    assert!(!refused.stranded.is_empty());
    for pid in &refused.stranded {
        assert_eq!(&moves.where_is(*pid), own.dir());
    }
    assert_eq!(refused.pid, refused.stranded[0]);
    for pid in refused.stranded {
        moves.kill(pid);
    }

    // The caller stops a stranded process through a pidfd, and only while
    // the own leaf still holds that pid.
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let real = i32::try_from(child.id()).unwrap();
    assert!(stop_stranded(&[real], own.dir(), &moves).is_empty());
    moves.spawn_in(real, own.dir());
    assert_eq!(stop_stranded(&[real], own.dir(), &moves), vec![real]);
    let status = child.wait().unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGKILL)
    );
    moves.kill(real);

    // Only `ESRCH` says a process is gone. `/proc` says whether a process
    // that could not be pinned for another reason still runs. A zombie, an
    // exited child not yet reaped, does not.
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let live = i32::try_from(child.id()).unwrap();
    assert!(proc_alive(live));
    assert!(pin_pid(live).is_ok());
    child.kill().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while proc_alive(live) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(!proc_alive(live), "a zombie is not alive");
    child.wait().unwrap();
    assert!(!proc_alive(live));
    assert_eq!(
        pin_pid(live).map(drop).unwrap_err().raw_os_error(),
        Some(libc::ESRCH)
    );

    cohort.lock().unwrap().depart("grant", &moves);
    let calm = 4300;
    moves.spawn_in(calm, own.dir());
    assert_eq!(
        settle_injection("plain", calm, false, true, own.dir(), &cohort, &moves).unwrap(),
        0
    );
    assert_eq!(moves.where_is(calm), own.dir());
}

/// The join check takes an unpinned shim as gone only when its `/proc/<pid>/stat` is missing or
/// names a zombie. A read error such as `EMFILE`, which also fails the pin, leaves a live shim
/// alive.
#[test]
fn a_shim_stat_read_says_gone_only_for_a_zombie_or_a_missing_file() {
    let stat = |state: &str| Ok(format!("42 (sh (x) y) {state} 1 42 42 0 -1"));
    assert!(!stat_alive(stat("Z")), "a zombie is gone");
    assert!(!stat_alive(stat("X")), "a dead process is gone");
    assert!(stat_alive(stat("R")), "a running process is alive");
    assert!(stat_alive(stat("S")), "a sleeping process is alive");
    assert!(
        !stat_alive(Err(std::io::Error::from(std::io::ErrorKind::NotFound))),
        "a missing stat file says the process is gone"
    );
    assert!(
        stat_alive(Err(std::io::Error::from_raw_os_error(libc::EMFILE))),
        "a read error says nothing about the process"
    );
}

fn read_pty_until(master: OwnedFd, want: &'static str) -> std::sync::mpsc::Receiver<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut file = std::fs::File::from(master);
        let mut seen = String::new();
        let mut buf = [0u8; 1024];
        loop {
            match file.read(&mut buf) {
                // EIO when the last slave closes: the process is gone.
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    seen.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if seen.contains(want) {
                        break;
                    }
                }
            }
        }
        let _ = tx.send(seen);
    });
    rx
}

// An argument can carry a secret, so the launch log names an argv entrypoint by its program and
// argument count only.
#[test]
fn launcher_starts_session_and_task_entrypoints_from_spec_without_logging_args() {
    let secret = "--token=s3cr3t-VALUE-0042";
    let entrypoint = LaunchEntrypoint::Argv {
        program: "/usr/bin/min".to_string(),
        args: vec!["task".to_string(), "run".to_string(), secret.to_string()],
    };
    let capture = crate::test_harness::CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::FULL)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let span = launch_span(boxes::BoxId::nil(), "dev", &entrypoint);
        let _entered = span.enter();
        tracing::info!("inside the launch");
    });
    let log = capture.contents();
    assert!(
        log.lines().any(|l| l.contains("INFO")
            && l.contains("launching the box's entrypoint from its spec")
            && l.contains("entrypoint=\"/usr/bin/min\"")
            && l.contains("args=3")),
        "the info event names the program and the argument count: {log}"
    );
    assert!(log.contains("box.launch"), "the span is in the log: {log}");
    for word in [secret, "s3cr3t", "task run"] {
        assert!(!log.contains(word), "no argument is logged ({word}): {log}");
    }

    assert_eq!(LaunchEntrypoint::Shell.log_name(), "login shell");
    assert_eq!(LaunchEntrypoint::Shell.arg_count(), 0);
}

#[derive(Clone, Debug, Default, PartialEq)]
struct LaunchSpanSeen {
    code: Option<String>,
    description: Option<String>,
    closed: bool,
}

#[derive(Clone, Default)]
struct LaunchSpans(std::sync::Arc<std::sync::Mutex<LaunchSpanLog>>);

#[derive(Default)]
struct LaunchSpanLog {
    spans: Vec<LaunchSpanSeen>,
    by_id: std::collections::HashMap<u64, usize>,
}

impl LaunchSpans {
    fn all(&self) -> Vec<LaunchSpanSeen> {
        self.0.lock().unwrap().spans.clone()
    }
}

#[derive(Default)]
struct LaunchStatusFields {
    code: Option<String>,
    description: Option<String>,
}

impl tracing::field::Visit for LaunchStatusFields {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "otel.status_code" => self.code = Some(value.to_owned()),
            "otel.status_description" => self.description = Some(value.to_owned()),
            _ => {}
        }
    }

    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
}

impl<S> tracing_subscriber::Layer<S> for LaunchSpans
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        _: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if attrs.metadata().name() == "box.launch" {
            let mut log = self.0.lock().unwrap();
            let at = log.spans.len();
            log.spans.push(LaunchSpanSeen::default());
            log.by_id.insert(id.into_u64(), at);
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        _: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = LaunchStatusFields::default();
        values.record(&mut fields);
        let mut log = self.0.lock().unwrap();
        if let Some(&at) = log.by_id.get(&id.into_u64()) {
            let seen = &mut log.spans[at];
            if fields.code.is_some() {
                seen.code = fields.code;
            }
            if fields.description.is_some() {
                seen.description = fields.description;
            }
        }
    }

    fn on_close(&self, id: tracing::span::Id, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut log = self.0.lock().unwrap();
        if let Some(at) = log.by_id.remove(&id.into_u64()) {
            log.spans[at].closed = true;
        }
    }
}

// The span has closed by the time the launch returns, so its duration excludes the binding setup
// and attach hooks the caller runs next.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_launch_marks_and_explains_its_span_and_the_span_closes_with_the_launch() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let spans = LaunchSpans::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(spans.clone()));
    let entrypoint = LaunchEntrypoint::Shell;

    let ok = launch_in_span(
        launch_span(boxes::BoxId::nil(), "dev", &entrypoint),
        async { Ok::<_, io::Error>(7) },
    )
    .await;
    assert_eq!(ok.unwrap(), 7);
    assert_eq!(
        spans.all(),
        [LaunchSpanSeen {
            code: None,
            description: None,
            closed: true,
        }],
        "a launch that succeeds sets no status and its span has closed"
    );

    let failed = launch_in_span(
        launch_span(boxes::BoxId::nil(), "dev", &entrypoint),
        async { Err::<(), _>(io::Error::other("no such file: /usr/bin/bash")) },
    )
    .await;
    let err = failed.expect_err("the launch's error goes up unchanged");
    assert_eq!(err.to_string(), "no such file: /usr/bin/bash");
    assert_eq!(
        spans.all()[1],
        LaunchSpanSeen {
            code: Some("ERROR".to_owned()),
            description: Some("no such file: /usr/bin/bash".to_owned()),
            closed: true,
        },
        "a failed launch's span carries the code and the reason, and has closed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launcher_starts_session_and_task_entrypoints_from_spec() {
    use mfile::spec::{BoxSpec, Entrypoint, SpecFlags};
    use std::sync::Arc;

    let session = Arc::new(BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        SpecFlags::default(),
    ));
    let task = Arc::new(BoxSpec::from_entry(
        mfile::spec::EntrySource {
            root: boxes::TASK_BOX_TYPE,
            entry: "lint",
            settings: mfile::spec::EntrySettings::None,
            run: Some(vec!["make".to_string(), "lint".to_string()]),
            terminal: false,
        },
        SpecFlags::default(),
    ));
    let launch = |spec: Option<Arc<BoxSpec>>, for_hooks: bool| LaunchSpec { spec, for_hooks };

    assert_eq!(
        launch(Some(session.clone()), false).entrypoint().unwrap(),
        LaunchEntrypoint::Shell
    );
    assert_eq!(
        launch(Some(task.clone()), false).entrypoint().unwrap(),
        LaunchEntrypoint::Argv {
            program: "/usr/bin/make".to_string(),
            args: vec!["lint".to_string()],
        },
        "a bare program word names the program under /usr/bin"
    );
    assert_eq!(
        launch(Some(task.clone()), true).entrypoint().unwrap(),
        LaunchEntrypoint::Shell,
        "a hook launch holds the shell, so the task does not run before its hooks"
    );
    assert_eq!(
        launch(None, false).entrypoint().unwrap(),
        LaunchEntrypoint::Shell,
        "a box filed with no spec starts its shell"
    );
    let mut empty = (*task).clone();
    empty.entrypoint = Entrypoint::Exec(Vec::new());
    assert_eq!(
        launch(Some(Arc::new(empty)), false)
            .entrypoint()
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );

    let launched = MockLauncher::default()
        .and_spec(launch(Some(session), false))
        .launch(
            false,
            boxes::BoxId::nil(),
            "dev".to_string(),
            "user".to_string(),
            test_paths(),
            DEFAULT_SIZE,
        )
        .await
        .expect("the session launches");
    let mut process = launched.process;
    let mut input = std::fs::File::from(launched.master.try_clone().unwrap());
    let output = read_pty_until(launched.master, "got:hello");
    input.write_all(b"hello\n").unwrap();
    let seen = output
        .recv_timeout(Duration::from_secs(10))
        .expect("the shell answers");
    assert!(seen.contains("got:hello"), "{seen:?}");
    input
        .write_all(format!("{MOCK_EXIT_LINE}\n").as_bytes())
        .unwrap();
    assert_eq!(process.wait().unwrap(), 0);

    let mut echo = (*task).clone();
    echo.entrypoint = Entrypoint::Exec(vec!["/bin/echo".to_string(), "task-ran".to_string()]);
    let launched = MockLauncher::default()
        .and_spec(launch(Some(Arc::new(echo)), false))
        .launch(
            false,
            boxes::BoxId::nil(),
            "lint".to_string(),
            "user".to_string(),
            test_paths(),
            DEFAULT_SIZE,
        )
        .await
        .expect("the task launches");
    let mut process = launched.process;
    let output = read_pty_until(launched.master, "task-ran");
    let seen = output
        .recv_timeout(Duration::from_secs(10))
        .expect("the entrypoint prints");
    assert!(seen.contains("task-ran"), "{seen:?}");
    assert_eq!(
        process.wait().unwrap(),
        0,
        "the entrypoint returns on its own"
    );
}

async fn until_complete_host() -> (Host<MockProcess, ()>, HostHandle) {
    Host::build(
        MockLauncher::default(),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: true,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn until_complete_ends_on_entrypoint_return_without_client() {
    let (host, _handle) = until_complete_host().await;
    assert!(host.remote.is_none(), "no client is bound to the host");
    let stdin = host.remote_tx.clone();
    let task = crate::traced::spawn(host.run());
    stdin
        .send(stdin_bytes(format!("{MOCK_EXIT_LINE}\n").into_bytes()))
        .await
        .expect("failed to send exit line");
    let exit = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the loop ends when the entrypoint returns, with no client attached")
        .expect("host task should not panic")
        .expect("the loop reaps the entrypoint");
    assert_eq!(exit.code, 0, "the entrypoint exited 0: {exit:?}");
    assert!(
        !exit.requested,
        "the entrypoint returned on its own, and no kill was asked for: {exit:?}"
    );

    let (host, handle) = until_complete_host().await;
    let task = crate::traced::spawn(host.run());
    handle.kill(false).await.expect("the host takes the kill");
    let killed = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the loop ends on a kill")
        .expect("host task should not panic")
        .expect("the loop reaps the killed entrypoint");
    assert!(
        killed.requested,
        "a kill from the daemon is not the entrypoint's return: {killed:?}"
    );
}

// A kill from the daemon can lose the race to the loop's own reap: the process is already dead
// when `step` takes the queued kill. That is still a requested end, and a reap with no kill
// queued is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_kill_racing_reap_is_not_a_natural_exit() {
    /// Kills the host's process and waits until it is a zombie, so the
    /// loop's first `try_wait` reaps it.
    async fn kill_and_await_zombie(host: &Host<MockProcess, ()>) {
        let pid = libc::pid_t::try_from(host.container_pid()).expect("pid fits in pid_t");
        // SAFETY: `kill` takes plain integers; `pid` is the mock entrypoint
        // this test spawned, which is not reaped yet.
        let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
        assert_eq!(rc, 0, "failed to SIGKILL the mock entrypoint");
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
                let state = stat
                    .rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().next());
                if state == Some("Z") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the killed entrypoint becomes a zombie");
    }

    let capture = captured_log();
    let (host, handle) = until_complete_host().await;
    kill_and_await_zombie(&host).await;
    handle.kill(false).await.expect("the kill is queued");
    let exit = tokio::time::timeout(Duration::from_secs(10), crate::traced::spawn(host.run()))
        .await
        .expect("the loop ends on the reaped process")
        .expect("host task should not panic")
        .expect("the loop reaps the killed entrypoint");
    assert!(
        exit.requested,
        "a queued kill that lost the race to the reap is still the daemon's end: {exit:?}"
    );
    let logged = capture.contents();
    assert!(
        logged.contains("session host killed on request; the process was already reaped"),
        "the log says the kill lost the race to the reap:\n{logged}"
    );

    let (host, _handle) = until_complete_host().await;
    kill_and_await_zombie(&host).await;
    let exit = tokio::time::timeout(Duration::from_secs(10), crate::traced::spawn(host.run()))
        .await
        .expect("the loop ends on the reaped process")
        .expect("host task should not panic")
        .expect("the loop reaps the killed entrypoint");
    assert!(
        !exit.requested,
        "with no kill queued, the daemon did not ask for the end: {exit:?}"
    );
}

// A pty error stashed before the daemon's kill arrives still leaves the end reported as requested.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_kill_racing_reap_is_not_a_natural_exit_after_pty_error() {
    let capture = captured_log();
    let (mut host, handle) = until_complete_host().await;
    host.record_pty_err(PtyOp::Read, std::io::Error::from_raw_os_error(libc::EIO));
    handle.kill(false).await.expect("the kill is queued");
    let exit = tokio::time::timeout(Duration::from_secs(10), crate::traced::spawn(host.run()))
        .await
        .expect("the loop ends on the kill")
        .expect("host task should not panic")
        .expect("the loop reaps the killed entrypoint");
    assert!(
        exit.requested,
        "a kill after a stashed pty error is the daemon's end: {exit:?}"
    );
    let logged = capture.contents();
    assert!(
        logged.contains("session process reaped after requested teardown"),
        "the reap is logged as a requested teardown:\n{logged}"
    );
}

/// A box filed in a real store under a temp dir, so its host writes the
/// box's log and its bindings write the box's events beside a real record.
struct StoredBox {
    _tmp: tempfile::TempDir,
    dir: boxes::store::BoxDir,
    paths: BoxPaths,
    id: boxes::BoxId,
    parent: boxes::BoxId,
}

impl StoredBox {
    fn new() -> Self {
        use boxes::store::{BoxObject as _, Loader as _};

        let tmp = tempfile::TempDir::new().unwrap();
        let root = DaemonAbsPath::try_new(tmp.path().to_str().unwrap()).unwrap();
        let mut loader = boxes::store::DiskLoader::new(root).unwrap();
        let parent = boxes::BoxId::mint();
        let key = loader.create(stored_record(parent)).unwrap();
        let object = loader.get(&key).unwrap();
        let paths = BoxPaths {
            working: object.workspace_path(),
            cache: object.cache_path(),
            home: object.home_path(),
            attachments: object.attachments_path(),
            hooks: object.hooks_path(),
        };
        for dir in [&paths.working, &paths.cache, &paths.home] {
            std::fs::create_dir_all(dir.as_utf8_path()).unwrap();
        }
        Self {
            _tmp: tmp,
            dir: object.dir(),
            paths,
            id: object.record().id,
            parent,
        }
    }

    fn params(&self) -> HostParams {
        HostParams {
            name: "logged".to_string(),
            username: "user".to_string(),
            paths: BoxPaths {
                working: self.paths.working.clone(),
                cache: self.paths.cache.clone(),
                home: self.paths.home.clone(),
                attachments: self.paths.attachments.clone(),
                hooks: self.paths.hooks.clone(),
            },
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: self.id,
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        }
    }

    fn log(&self) -> String {
        String::from_utf8_lossy(&self.dir.read_log_from(0, usize::MAX).unwrap()).into_owned()
    }

    async fn await_log(&self, needle: &str) -> String {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let log = self.log();
                if log.contains(needle) {
                    return log;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the log never showed {needle:?}: {:?}", self.log()))
    }

    fn detached(&self) -> Vec<boxes::events::BoxEvent> {
        let text =
            std::fs::read_to_string(self.dir.events_path().as_utf8_path()).unwrap_or_default();
        text.lines()
            .map(|line| serde_json_lenient::from_str::<boxes::events::BoxEvent>(line).unwrap())
            .filter(|event| event.kind == boxes::events::BoxEventType::Detached)
            .collect()
    }

    async fn await_detached(&self, n: usize) -> Vec<boxes::events::BoxEvent> {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let events = self.detached();
                if events.len() >= n {
                    return events;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the box never had {n} detached events: {:?}",
                self.detached()
            )
        })
    }
}

fn stored_record(parent: boxes::BoxId) -> boxes::Record {
    boxes::Record {
        id: boxes::BoxId::nil(),
        name: Some("logged".to_string()),
        username: None,
        project_path: paths::HostAbsPath::try_new("/p").unwrap(),
        network: boxes::NetworkMode::default(),
        policy: boxes::BoxPolicy::default(),
        status: boxes::BoxState::default(),
        reason: None,
        exit_code: None,
        signal: None,
        hooks_enabled: true,
        task_addresses: Vec::new(),
        box_addresses: None,
        host_ip_enforcement: None,
        box_id: None,
        host_row_bound: false,
        bound_ports: std::collections::BTreeSet::new(),
        sealed_deliveries: Vec::new(),
        host_task_attachments: Vec::new(),
        infrastructure_cas: Vec::new(),
        host_trusted_cas: Vec::new(),
        ends_with_run: false,
        box_type: None,
        parent: Some(parent),
        project_root: None,
        attrs: BTreeMap::new(),
        project_name: None,
        entry: None,
        name_origin: boxes::NameOrigin::Written,
        created_before_0_8: false,
    }
}

async fn ssh_attach(
    handle: &HostHandle,
) -> (
    russh::Channel<russh::client::Msg>,
    russh::client::Handle<TrustingClient>,
) {
    let (server_side, client_side) = tokio::net::UnixStream::pair().unwrap();
    let key = russh::keys::PrivateKey::random(
        &mut russh::keys::key::safe_rng(),
        russh::keys::Algorithm::Ed25519,
    )
    .unwrap();
    let server_config = Arc::new(russh::server::Config {
        keys: vec![key],
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    let (caught_tx, mut caught) = mpsc::unbounded_channel();
    let (server, client) = tokio::join!(
        russh::server::run_stream(server_config, server_side, ChannelCatcher(caught_tx)),
        russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_side,
            TrustingClient
        ),
    );
    crate::traced::spawn(server.expect("ssh server handshake"));
    let mut client = client.expect("ssh client handshake");
    let auth = client.authenticate_none("test").await.unwrap();
    assert!(auth.success(), "the test server accepts anyone");
    let channel = client.channel_open_session().await.unwrap();
    let server_channel = caught.recv().await.expect("the server caught the channel");
    assert!(
        handle
            .attach(
                server_channel,
                DEFAULT_SIZE,
                ConnectionEnv::new(),
                SessionKeys::default(),
            )
            .await
            .is_ok(),
        "the host must take the attach",
    );
    (channel, client)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pty_client_loss_records_detach() {
    let stored = StoredBox::new();
    let (host, handle) = Host::build(MockLauncher::default(), stored.params())
        .await
        .expect("failed to build host");
    let task = crate::traced::spawn(host.mainloop());
    assert!(stored.detached().is_empty(), "no client has left yet");

    let (channel, first) = ssh_attach(&handle).await;
    channel.close().await.unwrap();
    let events = stored.await_detached(1).await;
    assert_eq!(events.len(), 1, "one event per client loss: {events:?}");

    let (_channel, second) = ssh_attach(&handle).await;
    second
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await
        .unwrap();
    drop(second);
    let events = stored.await_detached(2).await;
    assert_eq!(events.len(), 2, "one event per client loss: {events:?}");
    for event in &events {
        assert_eq!(event.box_id, stored.id);
        assert_eq!(event.parent, Some(stored.parent));
    }

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!task.is_finished(), "a client loss must not end the box");
    tokio::time::timeout(Duration::from_secs(5), handle.get_attrs())
        .await
        .expect("the host keeps answering after a client loss")
        .expect("the host is still running");

    handle.kill(true).await.expect("kill should reach the host");
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
    drop(first);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pty_client_loss_records_detach_and_runs_detach_hooks() {
    use crate::test_harness::{create_session_req, unwrap_ready};
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };

    let tmp = tempfile::tempdir().unwrap();
    let marker = tmp.path().join("detached");
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let id = client
        .call::<CreateSession>(&create_session_req("lost-client-hooks", "/uwu"))
        .await
        .unwrap()
        .id;
    unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: boxes::wire::request::WireContribution {
                    lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                        hook: boxes::wire::primitives::WireLifecycleHook {
                            on_detach: Some(boxes::wire::primitives::WireHookScript::Inline {
                                body: format!("echo ran > {}", marker.display()),
                                timeout_secs: 60,
                            }),
                            ..Default::default()
                        },
                        source: boxes::wire::primitives::WireSource::UserLoadout {
                            name: "test".to_string(),
                        },
                    }],
                    ..Default::default()
                },
            })
            .await
            .unwrap(),
    );
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }

    let mut channel = client.open_shell(id).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { .. }) => return,
                Some(_) => {}
                None => panic!("the channel closed before the shell wrote"),
            }
        }
    })
    .await
    .expect("the shell writes to the attached client");
    assert!(!marker.exists(), "no client has left yet");

    channel.close().await.unwrap();
    let ran = tokio::time::timeout(Duration::from_secs(10), async {
        while !marker.exists() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(ran.is_ok(), "a lost client did not run the detach hooks");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_output_logged_from_start_complete_after_disconnect_past_cap_keeps_newest() {
    use mfile::spec::{BoxSpec, Entrypoint, SpecFlags};

    let stored = StoredBox::new();
    let past_cap = boxes::store::LOG_CAP + boxes::store::LOG_CAP / 8;
    let script = format!("head -c {past_cap} /dev/zero | tr '\\0' a; printf 'newest\\n'; sleep 60");
    let mut spec = BoxSpec::from_entry(mfile::spec::EntrySource::default(), SpecFlags::default());
    spec.entrypoint = Entrypoint::Exec(vec!["/bin/sh".to_string(), "-c".to_string(), script]);
    let launcher = MockLauncher::default().and_spec(LaunchSpec {
        spec: Some(Arc::new(spec)),
        for_hooks: false,
    });
    let (host, handle) = Host::build(launcher, stored.params())
        .await
        .expect("failed to build host");
    let task = crate::traced::spawn(host.mainloop());

    let log = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            let log = stored.dir.read_log_from(0, usize::MAX).unwrap();
            if log.ends_with(b"newest\r\n") {
                return log;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the box's newest output reaches its log");

    assert!(
        log.len() as u64 <= boxes::store::LOG_CAP,
        "the log is {} bytes, past the cap",
        log.len()
    );
    assert!(
        log.starts_with(boxes::store::LOG_DROPPED),
        "the log says older output was dropped"
    );
    let kept = &log[boxes::store::LOG_DROPPED.len()..];
    let output = kept.strip_suffix(b"newest\r\n").unwrap();
    assert!(
        !output.is_empty() && output.iter().all(|&b| b == b'a'),
        "the log keeps the newest output and nothing else"
    );
    assert!(!task.is_finished(), "the box runs on past the cap");
    handle.kill(true).await.expect("kill should reach the host");
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fast_entrypoint_on_pipes_keeps_its_output_for_a_late_run() {
    let stored = StoredBox::new();
    let script = "echo fast-out; echo fast-err >&2; exit 3";
    let (host, handle) = Host::build(on_pipes_launcher(script), stored.params())
        .await
        .expect("failed to build host");
    let task = crate::traced::spawn(host.run());

    // Several exit polls go by, so the host has reaped the entrypoint before
    // the run asks for its streams.
    tokio::time::sleep(pipes::PIPE_EXIT_POLL * 5).await;
    assert!(
        !task.is_finished(),
        "the host holds the ended entrypoint's output for its run"
    );

    let io = match handle.take_entrypoint_io().await {
        EntrypointIoTake::Taken(io) => io,
        EntrypointIoTake::OnTerminal => panic!("an entrypoint on pipes read as on a terminal"),
        EntrypointIoTake::Relayed => panic!("no other run took the streams"),
        EntrypointIoTake::HostGone => panic!("the host ended before the run took the streams"),
    };
    let (stdout, stderr) = tokio::time::timeout(
        Duration::from_secs(10),
        futures::future::join(read_to_end(io.stdout), read_to_end(io.stderr)),
    )
    .await
    .expect("the streams end with the host");
    assert_eq!(stdout, "fast-out\n", "the run gets the entrypoint's stdout");
    assert_eq!(stderr, "fast-err\n", "the run gets the entrypoint's stderr");

    let exit = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the host ends once the run took the streams");
    let exit = exit
        .expect("host task should not panic")
        .expect("the host reaps the entrypoint");
    assert_eq!(exit.code, 3, "the entrypoint's own exit code");
    assert!(!exit.requested, "nobody asked for the end");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_take_of_entrypoint_streams_is_refused_while_the_first_reads() {
    let stored = StoredBox::new();
    let mark = stored._tmp.path().join("go");
    let script = format!(
        r#"while [ ! -e '{}' ]; do sleep 0.05; done; echo first-out; echo first-err >&2; sleep 60"#,
        mark.display()
    );
    let (host, handle) = Host::build(on_pipes_launcher(&script), stored.params())
        .await
        .expect("failed to build host");
    let task = crate::traced::spawn(host.run());

    let EntrypointIoTake::Taken(mut first) = handle.take_entrypoint_io().await else {
        panic!("the first run takes the streams");
    };
    assert!(first.stdin.is_some(), "the first run gets the stdin");
    assert!(
        matches!(handle.take_entrypoint_io().await, EntrypointIoTake::Relayed),
        "a second run is refused while the first reads"
    );

    std::fs::write(&mark, b"").unwrap();
    async fn recv(rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("the output reaches the first run")
            .expect("the first run's stream is still open")
    }
    assert_eq!(recv(&mut first.stdout).await, b"first-out\n");
    assert_eq!(recv(&mut first.stderr).await, b"first-err\n");

    drop(first);
    let EntrypointIoTake::Taken(later) = handle.take_entrypoint_io().await else {
        panic!("a run takes the streams once the first run's streams closed");
    };
    assert!(
        later.stdin.is_none(),
        "only the first run gets the entrypoint's stdin"
    );

    handle.kill(true).await.expect("kill should reach the host");
    let _ended = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the host ends after the kill");
}

/// A spec whose entrypoint runs `script` on pipes (T43), as a task's does.
fn on_pipes_launcher(script: &str) -> MockLauncher {
    use mfile::spec::{BoxSpec, Entrypoint, SpecFlags};

    let mut spec = BoxSpec::from_entry(mfile::spec::EntrySource::default(), SpecFlags::default());
    spec.pty_enabled = false;
    spec.entrypoint = Entrypoint::Exec(vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        script.to_string(),
    ]);
    MockLauncher::default().and_spec(LaunchSpec {
        spec: Some(Arc::new(spec)),
        for_hooks: false,
    })
}

/// T43: the launch's steps after the build can take longer than
/// [`pipes::FIRST_RELAY_WAIT`] on a loaded machine. They do not use up the
/// run's hold: it counts from the program's release, so the run that takes
/// the streams right after the release gets every byte and the exit code.
#[tokio::test(start_paused = true)]
async fn a_slow_launch_leaves_the_run_its_hold_from_the_program_s_release() {
    let stored = StoredBox::new();
    let script = "echo late-out; echo late-err >&2; exit 3";
    let (host, handle) = Host::build(on_pipes_launcher(script), stored.params())
        .await
        .expect("failed to build host");
    await_entrypoint_gone(host.process.container_pid());
    let task = crate::traced::spawn(host.run());

    // The launch is still at its records and its cohort.
    tokio::time::sleep(pipes::FIRST_RELAY_WAIT + Duration::from_secs(1)).await;
    assert!(
        !task.is_finished(),
        "the host holds the output while the launch has not released the program"
    );
    handle
        .release_program()
        .await
        .expect("the host answers the release");

    let io = match handle.take_entrypoint_io().await {
        EntrypointIoTake::Taken(io) => io,
        EntrypointIoTake::OnTerminal => panic!("an entrypoint on pipes read as on a terminal"),
        EntrypointIoTake::Relayed => panic!("no other run took the streams"),
        EntrypointIoTake::HostGone => panic!("the host ended before the run took the streams"),
    };
    let (stdout, stderr) = tokio::time::timeout(
        Duration::from_secs(10),
        futures::future::join(read_to_end(io.stdout), read_to_end(io.stderr)),
    )
    .await
    .expect("the streams end with the host");
    assert_eq!(stdout, "late-out\n", "the run gets the entrypoint's stdout");
    assert_eq!(stderr, "late-err\n", "the run gets the entrypoint's stderr");

    let exit = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the host ends once the run took the streams")
        .expect("host task should not panic")
        .expect("the host reaps the entrypoint");
    assert_eq!(exit.code, 3, "the entrypoint's own exit code");
}

/// T43: the launch's record writes after the program's release can take
/// longer than [`pipes::FIRST_RELAY_WAIT`] too. The launch's word that its
/// run takes the streams next holds the output until the run does, so the
/// run gets every byte and the exit code however long the writes took.
#[tokio::test(start_paused = true)]
async fn the_run_s_ask_holds_the_output_past_the_launch_s_last_writes() {
    let stored = StoredBox::new();
    let script = "echo ask-out; echo ask-err >&2; exit 4";
    let (host, handle) = Host::build(on_pipes_launcher(script), stored.params())
        .await
        .expect("failed to build host");
    await_entrypoint_gone(host.process.container_pid());
    let task = crate::traced::spawn(host.run());

    handle
        .release_program()
        .await
        .expect("the host answers the release");
    handle
        .hold_output_for_run()
        .await
        .expect("the host answers the run's ask");
    // The launch writes the box's record.
    tokio::time::sleep(pipes::FIRST_RELAY_WAIT + Duration::from_secs(3)).await;
    assert!(
        !task.is_finished(),
        "the host holds the output for the run past the release's hold"
    );

    let EntrypointIoTake::Taken(io) = handle.take_entrypoint_io().await else {
        panic!("the run takes the streams");
    };
    let (stdout, stderr) = tokio::time::timeout(
        Duration::from_secs(10),
        futures::future::join(read_to_end(io.stdout), read_to_end(io.stderr)),
    )
    .await
    .expect("the streams end with the host");
    assert_eq!(stdout, "ask-out\n", "the run gets the entrypoint's stdout");
    assert_eq!(stderr, "ask-err\n", "the run gets the entrypoint's stderr");
    let exit = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the host ends once the run took the streams")
        .expect("host task should not panic")
        .expect("the host reaps the entrypoint");
    assert_eq!(exit.code, 4, "the entrypoint's own exit code");
}

/// Captures this thread's log from the moment it is called, as a daemon
/// log keeps it, so a test can read the hold's lines. On the paused clock
/// the host's loop runs on this thread.
fn capture_log() -> (
    crate::test_harness::CaptureWriter,
    tracing::subscriber::DefaultGuard,
) {
    let log = crate::test_harness::CaptureWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (log, guard)
}

/// The captured lines that say the hold ran out.
fn hold_lapses(log: &crate::test_harness::CaptureWriter) -> Vec<String> {
    log.contents()
        .lines()
        .filter(|line| line.contains("before the hold ended"))
        .map(str::to_string)
        .collect()
}

/// The captured warnings from the pipes host.
fn pipes_warnings(log: &crate::test_harness::CaptureWriter) -> Vec<String> {
    log.contents()
        .lines()
        .filter(|line| line.contains(" WARN ") && line.contains("box_runtime::pipes"))
        .map(str::to_string)
        .collect()
}

/// Everything a run's stream of the entrypoint's output carries, until the
/// host ends it.
async fn read_to_end(mut rx: mpsc::Receiver<Vec<u8>>) -> String {
    let mut out = Vec::new();
    while let Some(chunk) = rx.recv().await {
        out.extend_from_slice(&chunk);
    }
    String::from_utf8(out).unwrap()
}

/// Blocks, in real time, until the entrypoint `pid` has exited, so a test on
/// the paused clock starts the host loop with the entrypoint already gone:
/// the clock jumps ahead while the loop waits, and must not jump past a
/// process still running. The wait reads the exit without reaping it
/// (`WNOWAIT`), so the host's own reap still gets the exit code.
pub(crate) fn await_entrypoint_gone(pid: u32) {
    let pid = libc::id_t::try_from(pid).expect("pid fits in id_t");
    let (exited, gone) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let waited = loop {
            // SAFETY: `siginfo_t` is a plain C struct, valid when all zeros.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: `info` is a live `siginfo_t` the call writes through,
            // and `pid` is the host's child, which only the host reaps.
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid,
                    &raw mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if rc == 0 {
                break Ok(());
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                break Err(error);
            }
        };
        let _ = exited.send(waited);
    });
    // A bound in real time: on a loaded machine the shell can take a while to
    // be scheduled, and the test only goes on once it has exited.
    match gone.recv_timeout(Duration::from_secs(30)) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => panic!("failed to wait for the entrypoint's exit: {error}"),
        Err(_) => panic!("the entrypoint did not exit within 30 s"),
    }
}

/// T43: a host whose program no launch releases does not hold its output
/// forever. It lets go at [`pipes::RELEASE_WAIT`] from the build, and not
/// before, and the output is in the box's log.
#[tokio::test(start_paused = true)]
async fn a_host_no_launch_releases_lets_go_of_its_output_at_the_release_bound() {
    let stored = StoredBox::new();
    let (log, _guard) = capture_log();
    let script = "echo unclaimed; exit 0";
    let built = tokio::time::Instant::now();
    let (host, handle) = Host::build(on_pipes_launcher(script), stored.params())
        .await
        .expect("failed to build host");
    await_entrypoint_gone(host.process.container_pid());
    let task = crate::traced::spawn(host.run());

    let exit = tokio::time::timeout(pipes::RELEASE_WAIT * 10, task)
        .await
        .expect("the host lets go of the output at the bound")
        .expect("host task should not panic")
        .expect("the host reaps the entrypoint");
    let held = built.elapsed();
    assert!(
        held >= pipes::RELEASE_WAIT && held < pipes::RELEASE_WAIT + Duration::from_secs(1),
        "the host let go after {held:?}, not at the bound"
    );
    assert_eq!(exit.code, 0, "the entrypoint's own exit code");
    stored.await_log("unclaimed").await;
    let lapses = hold_lapses(&log);
    assert!(
        lapses.len() == 1
            && lapses[0].contains("WARN")
            && lapses[0].contains("the build")
            && lapses[0].contains("since_build_secs=60"),
        "one warning says the hold ran out 60 s after the build: {lapses:?}"
    );
    assert!(
        matches!(
            handle.take_entrypoint_io().await,
            EntrypointIoTake::HostGone
        ),
        "a run after the host let go finds it gone"
    );
}

/// T43: a released host that no run takes holds its output for
/// [`pipes::FIRST_RELAY_WAIT`] from the release, then lets go, well before
/// the bound for a host never released.
#[tokio::test(start_paused = true)]
async fn a_released_host_no_run_takes_lets_go_after_the_first_relay_wait() {
    let stored = StoredBox::new();
    let (log, _guard) = capture_log();
    let script = "echo untaken; exit 0";
    let built = tokio::time::Instant::now();
    let (host, handle) = Host::build(on_pipes_launcher(script), stored.params())
        .await
        .expect("failed to build host");
    await_entrypoint_gone(host.process.container_pid());
    let task = crate::traced::spawn(host.run());

    tokio::time::sleep(Duration::from_secs(10)).await;
    let released = tokio::time::Instant::now();
    handle
        .release_program()
        .await
        .expect("the host answers the release");
    let exit = tokio::time::timeout(pipes::RELEASE_WAIT, task)
        .await
        .expect("the host lets go of the output")
        .expect("host task should not panic")
        .expect("the host reaps the entrypoint");
    let held = released.elapsed();
    assert!(
        held >= pipes::FIRST_RELAY_WAIT && held < pipes::FIRST_RELAY_WAIT + Duration::from_secs(1),
        "the host let go {held:?} after the release, not at the end of the hold"
    );
    assert!(
        built.elapsed() < pipes::RELEASE_WAIT,
        "the release ended the hold at {:?}, not the bound",
        built.elapsed()
    );
    assert_eq!(exit.code, 0, "the entrypoint's own exit code");
    stored.await_log("untaken").await;
    // No run was announced, so the lapse is the designed end of the hold:
    // an info line, and no warning from the pipes host.
    let lapses = hold_lapses(&log);
    assert!(
        lapses.len() == 1
            && lapses[0].contains(" INFO ")
            && lapses[0].contains("the program's release"),
        "one info line says the hold ran out after the release: {lapses:?}"
    );
    let warnings = pipes_warnings(&log);
    assert!(
        warnings.is_empty(),
        "no warning for a launch no run follows: {warnings:?}"
    );
}

/// T43: a host whose launch said its run takes the streams next, and whose
/// run never comes, lets go of its output at [`pipes::RUN_WAIT`] from that
/// word, and not before.
#[tokio::test(start_paused = true)]
async fn a_host_whose_run_never_comes_lets_go_at_the_run_bound() {
    let stored = StoredBox::new();
    let (log, _guard) = capture_log();
    let script = "echo unrun; exit 0";
    let (host, handle) = Host::build(on_pipes_launcher(script), stored.params())
        .await
        .expect("failed to build host");
    await_entrypoint_gone(host.process.container_pid());
    let task = crate::traced::spawn(host.run());

    handle
        .release_program()
        .await
        .expect("the host answers the release");
    handle
        .hold_output_for_run()
        .await
        .expect("the host answers the run's ask");
    let asked = tokio::time::Instant::now();
    let exit = tokio::time::timeout(pipes::RUN_WAIT * 10, task)
        .await
        .expect("the host lets go of the output at the bound")
        .expect("host task should not panic")
        .expect("the host reaps the entrypoint");
    let held = asked.elapsed();
    assert!(
        held >= pipes::RUN_WAIT && held < pipes::RUN_WAIT + Duration::from_secs(1),
        "the host let go {held:?} after the ask, not at the bound"
    );
    assert_eq!(exit.code, 0, "the entrypoint's own exit code");
    stored.await_log("unrun").await;
    let lapses = hold_lapses(&log);
    assert!(
        lapses.len() == 1 && lapses[0].contains("WARN") && lapses[0].contains("the run's ask"),
        "one warning says the hold ran out counting from the run's ask: {lapses:?}"
    );
}

/// The launch of a task run says its run comes before it releases the
/// program. The release then does not shorten the hold to
/// [`pipes::FIRST_RELAY_WAIT`]: the run that takes the streams after that
/// wait still gets every byte and the exit code.
#[tokio::test(start_paused = true)]
async fn a_release_after_the_run_s_ask_keeps_the_hold_for_the_run() {
    let stored = StoredBox::new();
    let script = "echo early-ask-out; echo early-ask-err >&2; exit 5";
    let (host, handle) = Host::build(on_pipes_launcher(script), stored.params())
        .await
        .expect("failed to build host");
    await_entrypoint_gone(host.process.container_pid());
    let task = crate::traced::spawn(host.run());

    handle
        .hold_output_for_run()
        .await
        .expect("the host answers the run's ask");
    handle
        .release_program()
        .await
        .expect("the host answers the release");
    // The launch's actor runs late after the release, then writes the box's
    // record.
    tokio::time::sleep(pipes::FIRST_RELAY_WAIT + Duration::from_secs(3)).await;
    assert!(
        !task.is_finished(),
        "the host holds the output for the run past the release's wait"
    );

    let EntrypointIoTake::Taken(io) = handle.take_entrypoint_io().await else {
        panic!("the run takes the streams");
    };
    let (stdout, stderr) = tokio::time::timeout(
        Duration::from_secs(10),
        futures::future::join(read_to_end(io.stdout), read_to_end(io.stderr)),
    )
    .await
    .expect("the streams end with the host");
    assert_eq!(
        stdout, "early-ask-out\n",
        "the run gets the entrypoint's stdout"
    );
    assert_eq!(
        stderr, "early-ask-err\n",
        "the run gets the entrypoint's stderr"
    );
    let exit = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the host ends once the run took the streams")
        .expect("host task should not panic")
        .expect("the host reaps the entrypoint");
    assert_eq!(exit.code, 5, "the entrypoint's own exit code");
}

/// A kill that ends the hold of an ended entrypoint's output is a
/// requested end. The line that says the host ends before any run took the
/// streams says so, and does not read as an output a run lost on its own.
#[tokio::test(start_paused = true)]
async fn a_kill_during_the_hold_after_the_exit_logs_a_requested_end() {
    let stored = StoredBox::new();
    let (log, _guard) = capture_log();
    let script = "echo killed-in-hold; exit 0";
    let (host, handle) = Host::build(on_pipes_launcher(script), stored.params())
        .await
        .expect("failed to build host");
    await_entrypoint_gone(host.process.container_pid());
    let task = crate::traced::spawn(host.run());

    handle
        .release_program()
        .await
        .expect("the host answers the release");
    handle
        .hold_output_for_run()
        .await
        .expect("the host answers the run's ask");
    // Several exit polls go by, so the host has reaped the entrypoint and
    // holds its output when the kill arrives.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!task.is_finished(), "the host holds the output for the run");
    handle
        .kill(false)
        .await
        .expect("kill should reach the host");
    let _exit = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the host ends at the kill")
        .expect("host task should not panic");

    let contents = log.contents();
    let ends: Vec<&str> = contents
        .lines()
        .filter(|line| line.contains("ends before any task run took"))
        .collect();
    assert!(
        ends.len() == 1 && ends[0].contains("requested=true"),
        "one line says a kill ended the host: {ends:?}"
    );
    assert!(
        hold_lapses(&log).is_empty(),
        "the kill ended the hold before it ran out"
    );
}

/// The box's output is in its log from the start, with no client
/// attached. An attached client reads the same output as a second reader,
/// and after the client drops, the log holds what came before, during and
/// after the attach.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_output_logged_from_start_complete_after_disconnect() {
    use mfile::spec::{BoxSpec, Entrypoint, SpecFlags};
    use tokio::io::AsyncWriteExt as _;

    let stored = StoredBox::new();
    let mark = stored._tmp.path().join("client-gone");
    let script = format!(
        r#"printf 'early\n'; read x; printf 'during:%s\n' "$x"; while [ ! -e '{}' ]; do sleep 0.05; done; printf 'after\n'; sleep 60"#,
        mark.display()
    );
    let mut spec = BoxSpec::from_entry(mfile::spec::EntrySource::default(), SpecFlags::default());
    spec.entrypoint = Entrypoint::Exec(vec!["/bin/sh".to_string(), "-c".to_string(), script]);
    let launcher = MockLauncher::default().and_spec(LaunchSpec {
        spec: Some(Arc::new(spec)),
        for_hooks: false,
    });
    let (host, handle) = Host::build(launcher, stored.params())
        .await
        .expect("failed to build host");
    let task = crate::traced::spawn(host.mainloop());

    stored.await_log("early").await;
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(stored.dir.log_path().as_utf8_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "only the daemon's user can open the log"
        );
    }

    let (mut channel, client) = ssh_attach(&handle).await;
    channel.make_writer().write_all(b"hello\n").await.unwrap();
    let mut seen = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !String::from_utf8_lossy(&seen).contains("during:hello") {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => seen.extend_from_slice(&data),
                Some(_) => {}
                None => panic!("the channel closed before the output arrived"),
            }
        }
    })
    .await
    .expect("the attached client reads the box's output");

    client
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await
        .unwrap();
    drop(channel);
    drop(client);
    stored.await_detached(1).await;
    std::fs::write(&mark, b"").unwrap();

    let log = stored.await_log("after").await;
    let at = |needle: &str| {
        log.find(needle)
            .unwrap_or_else(|| panic!("the log has no {needle:?}: {log:?}"))
    };
    assert!(
        at("early") < at("during:hello") && at("during:hello") < at("after"),
        "the log holds the output in order: {log:?}"
    );

    assert!(
        !task.is_finished(),
        "the box runs on after its client drops"
    );
    handle.kill(true).await.expect("kill should reach the host");
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
}

/// On a microVM a box with no switch is a `none` box, because an `own_ip` box with no handed
/// addresses is refused at create. No audit route names it, so the report carries the box's id
/// in place of a switch address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_switch_box_reports_expose_decision_by_id() {
    use crate::test_harness::unwrap_ready;
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let request = minimald_rpc::CreateSessionRequest::new(
        "web",
        paths::HostAbsPath::try_new("/uwu").unwrap(),
        boxes::NetworkMode::NoNet,
        boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        },
    );
    assert!(request.config.box_addresses.is_none());
    let id = client.call::<CreateSession>(&request).await.unwrap().id;
    unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }
    let handle = server
        .state
        .box_manager()
        .await
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the web box should resolve");
    let sock = handle
        .net_switch()
        .await
        .unwrap()
        .lock()
        .await
        .control_socket();
    let door_sock = sock.with_file_name("no-switch-door.sock");
    let (door, mut reports, replies) = fake_report_door(&door_sock).await;
    crate::net::listeners::seed_vm_report_door_for_tests(&sock, &door_sock);

    match handle.expose_dynamic(3000).await {
        Err(crate::net::policy::ExposeFailure::Refused(
            crate::net::policy::ExposeRefusal::DeniedByPolicy,
        )) => {}
        other => panic!("a box that declares no dynamic ingress is refused: {other:?}"),
    }

    let report = tokio::time::timeout(Duration::from_secs(10), reports.recv())
        .await
        .expect("the refusal is reported to the VM host daemon")
        .expect("the report door stand-in lives");
    replies
        .send(minimald_rpc::BoxControlReply::Audited { audited: true })
        .expect("the report door stand-in lives");
    door.abort();
    crate::net::listeners::clear_vm_report_door_for_tests(&sock);
    assert_eq!(
        report,
        minimald_rpc::BoxControlRequest::ReportExposeDecision(minimald_rpc::ExposeDecisionReport {
            switch_address: None,
            box_id: Some(id),
            port: 3000,
            decision: boxes::DynamicIngress::Deny,
            decided_by: minimald_rpc::ExposeDecidedBy::BoxPolicy,
            outcome: minimald_rpc::ExposeDecisionOutcome::Refused,
        }),
        "a box with no switch is named to the host by its id"
    );

    let records = audit_records(&server.state.minimal_state_dir().await).await;
    assert_eq!(records.len(), 1, "one request is one decision: {records:?}");
    assert_eq!(records[0]["box"], "web");
    assert_eq!(records[0]["outcome"], "refused");
}

/// A `host_ip` box with `proxy_env` or `both` steering gets the four proxy variables on a VM host,
/// where the host-side gate admits its cohort to the proxy's listener. A native host shares the
/// host's network and no gate admits it, so it gets none.
#[test]
fn host_ip_box_on_vm_host_gets_the_proxy_variables() {
    use super::proxy_env_tests::{record, steering};
    use boxes::NetworkMode;
    use boxes::core::bep::Steering;

    for mode in [Steering::ProxyEnv, Steering::Both] {
        let laned = record(NetworkMode::HostNet, Some(steering(mode)));
        let vars = launch_proxy_env(&laned, switch::DEFAULT_SUBNET, paths::HostKind::Minvmd);
        let names: Vec<&str> = vars.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "HTTPS_PROXY",
                "HTTP_PROXY",
                "NO_PROXY",
                "NODE_USE_ENV_PROXY"
            ],
            "{mode:?}: {vars:?}"
        );
        assert_eq!(vars[0].1, "http://100.64.255.252:8118", "{mode:?}");

        let native = launch_proxy_env(&laned, switch::DEFAULT_SUBNET, paths::HostKind::Minimald);
        assert!(native.is_empty(), "{mode:?} on a native host: {native:?}");
    }
    // The launch reads the host kind from the switch's transport.
    assert_eq!(
        host_kind_of(crate::net::SwitchTransport::HostShuttle { cid: 2, port: 1024 }),
        paths::HostKind::Minvmd
    );
    assert_eq!(
        host_kind_of(crate::net::SwitchTransport::LocalSpawn),
        paths::HostKind::Minimald
    );
}

async fn create_task_box_for_run(
    client: &mut crate::test_harness::TestClient,
    argv: &[&str],
) -> boxes::BoxId {
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };
    let spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource {
            root: boxes::TASK_BOX_TYPE,
            entry: "check",
            settings: mfile::spec::EntrySettings::None,
            run: Some(argv.iter().map(ToString::to_string).collect()),
            terminal: false,
        },
        mfile::spec::SpecFlags::default(),
    );
    let mut req = crate::test_harness::create_session_req("check", "/tmp");
    req.config.ends_with_run = true;
    req.spec = Some(serde_json_lenient::to_value(&spec).expect("a spec serializes"));
    let id = client.call::<CreateSession>(&req).await.unwrap().id;
    crate::test_harness::unwrap_ready(
        client
            .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    match client
        .call::<FinalizeSession>(&FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }
    id
}

async fn read_box_output(client: &mut crate::test_harness::TestClient, id: boxes::BoxId) -> String {
    use minimald_rpc::{ReadLogRequest, ReadLogUpdate};
    use tokio::io::AsyncWriteExt as _;

    let mut channel = client
        .open_subsystem(minimald_rpc::READ_LOG_SUBSYSTEM, &[])
        .await;
    let req = ReadLogRequest {
        id,
        offset: 0,
        follow: false,
    };
    let mut writer = channel.make_writer();
    writer
        .write_all(&serde_json_lenient::to_vec(&req).unwrap())
        .await
        .unwrap();
    drop(writer);
    channel.eof().await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => out.extend_from_slice(&data),
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
    })
    .await
    .expect("the log read answers in time");
    let mut output = Vec::new();
    let mut done = false;
    for line in String::from_utf8(out).unwrap().lines() {
        match serde_json_lenient::from_str::<ReadLogUpdate>(line).expect("each line is an update") {
            ReadLogUpdate::Output { data, .. } => output.extend_from_slice(&data),
            ReadLogUpdate::Done { .. } => done = true,
            other => panic!("the log read ended with {other:?}"),
        }
    }
    assert!(done, "the log read reaches the end of the log");
    String::from_utf8_lossy(&output).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_box_exits_with_code_and_output_after_client_drop() {
    use boxes::core::record::{ExitEnding, RecordState};

    let log = captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let mark = tempfile::tempdir().unwrap();
    let mark = mark.path().join("client-gone");
    let script = format!(
        "echo before-drop; while [ ! -e '{}' ]; do sleep 0.05; done; \
         echo after-drop; echo task-err >&2; sleep 1; exit 3",
        mark.display()
    );
    let id = create_task_box_for_run(&mut client, &["/bin/sh", "-c", &script]).await;

    let run = crate::traced::spawn(async move {
        let outcome = client
            .exec(
                &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
                false,
                &minimald_rpc::exec::ExecRequest::TaskRun {
                    task: "check".to_string(),
                    cwd: String::new(),
                }
                .encode(),
                b"",
            )
            .await;
        drop(client);
        outcome
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while !log
            .contents()
            .contains("task box: the run relays the box's entrypoint")
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the run relays the box's entrypoint");

    run.abort();
    let _ = run.await;
    std::fs::write(&mark, b"").unwrap();

    let manager = server.state.box_manager().await;
    let record = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let record = manager
                .get_record(crate::box_manager::BoxKeyPredicate::Id(id))
                .await
                .unwrap()
                .expect("an ended task box keeps its record");
            if record.status == boxes::BoxState::Exited {
                break record;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the task box never exited: {}", log.contents()));
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Exit { exit_code: 3 }),
        "the box is exited with the task's own code"
    );
    assert_eq!(record.exit_code, Some(3));

    let events = crate::box_actor::tests::events_once_exited(&manager, id).await;
    let exited = events
        .iter()
        .find(|e| e.kind == boxes::events::BoxEventType::Exited)
        .expect("the events hold an exited event");
    assert_eq!(exited.data["reason"], "exit");
    assert_eq!(exited.data["exit_code"], 3);

    let mut reader = server.connect().await;
    let output = read_box_output(&mut reader, id).await;
    for line in ["before-drop", "after-drop", "task-err"] {
        assert!(
            output.contains(line),
            "the box's output keeps {line:?} after the client drop: {output:?}"
        );
    }

    let log = log.contents();
    let ended = log
        .lines()
        .find(|line| line.contains("task box ended") && line.contains(&id.to_string()))
        .unwrap_or_else(|| panic!("the daemon log names the task box's end: {log}"));
    assert!(
        ended.contains("exit_code=3"),
        "the daemon log names the task's exit code: {ended}"
    );
    assert!(
        log.contains("reading a box's log") && log.contains(&id.to_string()),
        "the daemon log names the read of the box's output: {log}"
    );
}

async fn drain_attach(channel: &mut russh::Channel<russh::client::Msg>) -> (String, Option<u32>) {
    let mut seen = Vec::new();
    let mut exit_status = None;
    tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => seen.extend_from_slice(&data),
                russh::ChannelMsg::ExitStatus { exit_status: s } => exit_status = Some(s),
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
    })
    .await
    .expect("the attach must end, not wait on a prompt");
    (String::from_utf8_lossy(&seen).into_owned(), exit_status)
}

/// The host knows of a stop, restart or removal before the shell dies, so the binding raises no
/// prompt, writes no "Disconnecting - …" line, and ends with the daemon-ended status, 254.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_while_attached_ends_binding_without_shell_exit_prompt() {
    for end in [BoxEnd::Stop, BoxEnd::Restart, BoxEnd::Removal] {
        let (host, handle) = Host::build(
            MockLauncher::default(),
            HostParams {
                name: "test-session".to_string(),
                username: "user".to_string(),
                paths: test_paths(),
                sz: DEFAULT_SIZE,
                channel: None,
                control: None,
                delta: None,
                archives_dir: std::env::temp_dir(),
                holds_host_row: false,
                ends_with_entrypoint: false,
                box_id: boxes::BoxId::nil(),
                composition: None,
                connection_env: ConnectionEnv::new(),
                #[cfg(target_os = "linux")]
                name_marker: None,
            },
        )
        .await
        .expect("failed to build host");
        let task = crate::traced::spawn(host.mainloop());
        let (mut channel, _client) = ssh_attach(&handle).await;

        channel.make_writer().write_all(b"hello\n").await.unwrap();
        let mut seen = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !String::from_utf8_lossy(&seen).contains("got:hello") {
                match channel.wait().await {
                    Some(russh::ChannelMsg::Data { data }) => seen.extend_from_slice(&data),
                    Some(_) => {}
                    None => panic!("the channel closed before the shell answered"),
                }
            }
        })
        .await
        .expect("the attached client reads the shell's answer");

        // The stop or removal tells the host first, as `BoxActor` does,
        // then ends the shell as each one does.
        handle.announce_end(end).await;
        match end {
            BoxEnd::Stop | BoxEnd::Restart => {
                let pid = handle
                    .get_attrs()
                    .await
                    .expect("the host answers")
                    .container_pid
                    .expect("the mock names its process");
                let pid = i32::try_from(pid).expect("a pid fits an i32");
                // SAFETY: a plain kill(2) on the mock shell this test started.
                assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
            }
            BoxEnd::Removal => handle
                .kill(false)
                .await
                .expect("kill should reach the host"),
        }

        let (text, exit_status) = drain_attach(&mut channel).await;
        assert!(
            !text.contains(SHELL_EXIT_PROMPT),
            "{end:?}: no shell-exit prompt: {text:?}"
        );
        assert!(
            !text.contains("Disconnecting"),
            "{end:?}: the binding writes no line of its own: {text:?}"
        );
        assert_eq!(
            exit_status,
            Some(DAEMON_ENDED_EXIT_STATUS),
            "{end:?}: the attach ends with 254: {text:?}"
        );
        assert_eq!(DAEMON_ENDED_EXIT_STATUS, 254);
        let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exec_and_a_hook_into_a_placed_box_join_its_leaf() {
    let (mut host, _handle) = Host::build(
        MockLauncher::with_host_ip_enforcement(minimald_rpc::HostIpEnforcement::PerBox),
        HostParams {
            name: "test-session".to_string(),
            username: "user".to_string(),
            paths: test_paths(),
            sz: DEFAULT_SIZE,
            channel: None,
            control: None,
            delta: None,
            archives_dir: std::env::temp_dir(),
            holds_host_row: false,
            ends_with_entrypoint: false,
            box_id: boxes::BoxId::nil(),
            composition: None,
            connection_env: ConnectionEnv::new(),
            #[cfg(target_os = "linux")]
            name_marker: None,
        },
    )
    .await
    .expect("failed to build host");
    let leaf = sandbox::config::ClassifierLeaf::new("/sys/fs/cgroup/minimald.slice/boxes/allow/b");
    host.leaf = Some(leaf.clone());

    // A plain host process shares every namespace with us, so the join set
    // is empty and nothing privileged is asked of the runner.
    let mut hold = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawning a stand-in session leader");
    let exec = host
        .injected_command(crate::nsenter::Injection::new(
            hold.id(),
            "/bin/true",
            Vec::<String>::new(),
        ))
        .expect("building the exec's command");
    let hook = host.hook_commands(hold.id());
    let _ = hold.kill();
    let _ = hold.wait();

    let argv: Vec<String> = exec
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let at = argv
        .iter()
        .position(|arg| arg == "--classifier-leaf")
        .unwrap_or_else(|| panic!("an exec names the box's leaf to the shim: {argv:?}"));
    assert_eq!(argv[at + 1], leaf.dir().to_string_lossy());

    assert_eq!(hook.leaf, Some(leaf), "a hook joins the box's leaf");
    assert!(
        hook.host_ip_enforced,
        "a hook into a host-address box takes the UDP 443 check"
    );
    assert_eq!(hook.box_id, host.box_id.to_string());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_records_restart_reason_before_start() {
    use crate::box_actor::{STOPPED_BY, STOPPED_BY_RESTART};
    use boxes::core::record::RecordState;
    use boxes::events::{BoxEvent, BoxEventType};

    const GRACE: Duration = Duration::from_secs(2);

    assert_eq!(
        MainloopExitReason::BoxEnded(BoxEnd::Restart).exit_status(),
        DAEMON_ENDED_EXIT_STATUS
    );

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.lifetime = mfile::spec::Lifetime::UntilStopped;
    spec.pty_enabled = true;
    let mut req = crate::test_harness::create_session_req("restart-reason", "/uwu");
    req.spec = Some(serde_json_lenient::to_value(&spec).expect("a spec serializes"));
    let id = client
        .call::<minimald_rpc::CreateSession>(&req)
        .await
        .unwrap()
        .id;
    crate::test_harness::unwrap_ready(
        client
            .call::<minimald_rpc::ConfigureLoadout>(&minimald_rpc::ConfigureLoadoutRequest {
                session_id: id,
                contribution: Default::default(),
            })
            .await
            .unwrap(),
    );
    match client
        .call::<minimald_rpc::FinalizeSession>(&minimald_rpc::FinalizeSessionRequest {
            session_id: id,
            report_shared_port_collisions: false,
        })
        .await
    {
        minimald_rpc::Errorable::Ok(_) => {}
        minimald_rpc::Errorable::Err { error } => panic!("FinalizeSession failed: {error}"),
    }

    let manager = server.state.box_manager().await;
    let events = || async { manager.box_events(id).await.unwrap().read_new().unwrap() };
    let record_state = || async {
        manager
            .get_record(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the box keeps its record")
            .state()
            .unwrap()
    };
    // The client reads these exact strings (`ends_of` in `min`).
    assert_eq!((STOPPED_BY, STOPPED_BY_RESTART), ("stopped_by", "restart"));
    let by_restart =
        |event: &BoxEvent| event.data.get("stopped_by").and_then(|v| v.as_str()) == Some("restart");
    manager
        .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the box resolves")
        .ensure_host("tester".to_string())
        .await
        .expect("a running box launches a headless host");

    let before = events().await.len();
    crate::box_actor::restart_launch_seam::fail_next(id);
    match manager.restart_box_with_grace(id, GRACE).await {
        Err(crate::box_actor::RestartError::Failed(_)) => {}
        other => panic!("the restart's start did not fail: {other:?}"),
    }
    let RecordState::Stopped(_) = record_state().await else {
        panic!("a failed start leaves the box stopped");
    };
    let added = events().await.split_off(before);
    let kinds: Vec<_> = added.iter().map(|event| event.kind).collect();
    assert_eq!(kinds, [BoxEventType::Exited], "{added:?}");
    assert_eq!(added[0].data["reason"], "stopped", "{added:?}");
    assert!(
        by_restart(&added[0]),
        "the stop half names the restart: {added:?}"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let restarted = loop {
        match manager.restart_box_with_grace(id, GRACE).await {
            Err(crate::box_actor::RestartError::Failed(error))
                if error
                    .to_string()
                    .contains("ended before its restart finished")
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            other => break other,
        }
    };
    assert!(!restarted.expect("the box starts from stopped"));
    assert_eq!(record_state().await, RecordState::Running);

    let before = events().await.len();
    assert!(
        manager
            .restart_box_with_grace(id, GRACE)
            .await
            .expect("the running box restarts"),
        "the restart stopped a running box"
    );
    assert_eq!(record_state().await, RecordState::Running);
    let added = events().await.split_off(before);
    let exited = added
        .iter()
        .position(|event| event.kind == BoxEventType::Exited)
        .unwrap_or_else(|| panic!("the stop half recorded its end: {added:?}"));
    let started = added
        .iter()
        .rposition(|event| event.kind == BoxEventType::Started)
        .unwrap_or_else(|| panic!("the start recorded `started`: {added:?}"));
    assert!(exited < started, "{added:?}");
    assert!(by_restart(&added[exited]), "{added:?}");

    let before = events().await.len();
    manager
        .stop_box_with_grace(id, false, GRACE)
        .await
        .expect("the box stops");
    let added = events().await.split_off(before);
    let exited: Vec<_> = added
        .iter()
        .filter(|event| event.kind == BoxEventType::Exited)
        .collect();
    assert_eq!(exited.len(), 1, "{added:?}");
    assert_eq!(exited[0].data["reason"], "stopped", "{added:?}");
    assert!(exited[0].data.get(STOPPED_BY).is_none(), "{added:?}");
}

/// A pid counts only as a whole line, so a pid that shares digits with a member is not taken for
/// it.
#[test]
fn a_supervisor_placement_is_confirmed_by_the_leafs_members() {
    assert!(super::leaf_lists_pid("41\n4242\n", 4242).is_ok());
    assert!(super::leaf_lists_pid("4242", 4242).is_ok());
    for members in ["", "424\n", "42420\n", "14242\n"] {
        assert!(
            super::leaf_lists_pid(members, 4242).is_err(),
            "{members:?} does not list 4242"
        );
    }
}

#[test]
fn a_supervisor_placement_the_leaf_refuses_is_an_error() {
    let dir = tempfile::tempdir().expect("a stand-in tree");
    let leaf = sandbox::config::ClassifierLeaf::new(dir.path().join("boxes/deny/b1"));
    let err = super::place_box_processes(&leaf, std::process::id())
        .expect_err("no cgroup.procs to write the supervisor into");
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn the_supervisor_placement_refusal_says_the_box_did_not_start() {
    let refusal = |cause: std::io::Error| super::supervisor_placement_refusal(&cause).to_string();
    let head = "the box did not start: Minimal could not move the box's supervisor \
                process into the cgroup that decides the box's network access.";
    let tail = "If it keeps failing, run `min bug` to collect a diagnostic bundle.";
    assert_eq!(
        refusal(std::io::Error::from(std::io::ErrorKind::NotFound)),
        format!("{head} The cgroup no longer exists. {tail}")
    );
    assert_eq!(
        refusal(std::io::Error::from_raw_os_error(libc::EACCES)),
        format!("{head} The kernel refused the move. {tail}")
    );
    assert_eq!(
        refusal(super::leaf_lists_pid("41\n", 4242).expect_err("4242 is not listed")),
        format!(
            "{head} The move failed: the cgroup does not list process 4242 after the move. {tail}"
        )
    );
}

/// A program that has not armed `PR_SET_PDEATHSIG` outlives a killed supervisor and would exec once
/// its start gate is gone. The stand-in's child never arms it, so only `kill_abandoned_box`
/// ends it.
#[test]
fn an_abandoned_launch_kills_the_program_the_supervisor_forked() {
    use std::io::BufRead as _;
    let mut supervisor = std::process::Command::new("sh")
        .args(["-c", "sleep 600 & echo $!; wait"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("a stand-in supervisor");
    let mut line = String::new();
    std::io::BufReader::new(supervisor.stdout.take().expect("piped stdout"))
        .read_line(&mut line)
        .expect("the program's pid");
    let program: i32 = line.trim().parse().expect("a pid");
    let program_ends = |within: Duration| {
        let deadline = std::time::Instant::now() + within;
        loop {
            // Gone, or a zombie its parent has not reaped: either has ended.
            let ended =
                std::fs::read_to_string(format!("/proc/{program}/stat")).map_or(true, |stat| {
                    stat.rsplit_once(')')
                        .and_then(|(_, rest)| rest.split_whitespace().next())
                        .is_some_and(|state| matches!(state, "Z" | "X"))
                });
            if ended || std::time::Instant::now() >= deadline {
                return ended;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    assert!(
        !program_ends(Duration::ZERO),
        "the program runs before the kill"
    );

    super::kill_abandoned_box(supervisor.id());

    let ended = program_ends(Duration::from_secs(10));
    let _ = supervisor.kill();
    let _ = supervisor.wait();
    if !ended {
        // SAFETY: kill(2) reads no memory of ours.
        unsafe { libc::kill(program, libc::SIGKILL) };
    }
    assert!(ended, "the program the supervisor forked is killed with it");
}

#[test]
fn a_task_launch_mounts_its_tasks_own_attachment_table() {
    use mfile::spec::{BoxSpec, SpecFlags};
    use std::sync::Arc;

    let launch_as = |entry: &str, box_type: &str, runs: bool| {
        let mut spec =
            BoxSpec::from_entry(mfile::spec::EntrySource::default(), SpecFlags::default());
        spec.entry = entry.to_string();
        spec.box_type = box_type.to_string();
        spec.type_root = None;
        if runs {
            spec.lifetime = mfile::spec::Lifetime::UntilComplete;
            spec.entrypoint = mfile::spec::Entrypoint::Exec(vec!["/usr/bin/bash".to_string()]);
            spec.pty_enabled = false;
        } else {
            spec.lifetime = mfile::spec::Lifetime::UntilStopped;
        }
        LaunchSpec {
            spec: Some(Arc::new(spec)),
            for_hooks: false,
        }
    };
    let launch = |entry: &str, box_type: &str| launch_as(entry, box_type, true);
    let argv = LaunchEntrypoint::Argv {
        program: "/usr/bin/bash".to_string(),
        args: vec!["-c".to_string(), "cat ~/.e2e-p-attachment".to_string()],
    };
    for key in ["attachments", "attachment", "patches", "patch"] {
        let (_repo, _state, ctx) = crate::task_attachments::fixture_ctx(&format!(
            "[tasks.p]\n{key}.file.\"~/.e2e-p-attachment\" = \"read-write\"\n\
             bash = \"cat ~/.e2e-p-attachment\"\n\n[tasks.plain]\nbash = \"true\"\n"
        ));
        let (task, attachment) = launch("p", boxes::TASK_BOX_TYPE)
            .task_attachment(&ctx, &argv, &[])
            .expect("a `~/` entry is not refused")
            .unwrap_or_else(|| panic!("{key}: the task's attachment is mounted"));
        assert_eq!(task, "p");
        assert_eq!(
            attachment.file.get("~/.e2e-p-attachment"),
            Some(&mfile::AttachmentSetting::ReadWrite),
            "{key}"
        );
        assert!(
            launch("p", boxes::TASK_BOX_TYPE)
                .task_attachment(&ctx, &LaunchEntrypoint::Shell, &[])
                .unwrap()
                .is_none(),
            "{key}: a shell launch mounts no task attachment"
        );
        assert!(
            launch_as("p", boxes::TASK_BOX_TYPE, false)
                .task_attachment(&ctx, &argv, &[])
                .unwrap()
                .is_none(),
            "{key}: a box whose entrypoint is not a run mounts no task attachment"
        );
        let mut on_terminal = launch("p", boxes::TASK_BOX_TYPE);
        if let Some(spec) = on_terminal.spec.as_mut() {
            Arc::make_mut(spec).pty_enabled = true;
        }
        assert!(
            on_terminal
                .task_attachment(&ctx, &argv, &[])
                .unwrap()
                .is_none(),
            "{key}: a box whose argv runs on its terminal is no run and mounts no task attachment"
        );
        assert!(
            launch("plain", boxes::TASK_BOX_TYPE)
                .task_attachment(&ctx, &argv, &[])
                .unwrap()
                .is_none(),
            "{key}: a task with no attachment mounts none"
        );
    }

    let (_repo, _state, ctx) = crate::task_attachments::fixture_ctx(
        "[tasks.peek]\nattachment.file.\"/etc/hosts\" = \"read-only\"\nbash = \"true\"\n",
    );
    let refused = launch("peek", boxes::TASK_BOX_TYPE)
        .task_attachment(&ctx, &argv, &[])
        .unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
    assert!(TaskAttachmentRefused::of(&refused).is_some());
    assert_eq!(
        refused.to_string(),
        "refused task 'peek': its `attachments.file` entry `/etc/hosts` is not under `~/`, and \
         the entry in the box's minimal.toml does not match what was approved when the box was \
         created; start a new run of the task from the host"
    );
}

/// An entry outside `~/` is mounted only as the box's record holds it: the
/// same kind and the setting the task declares. A record that holds the
/// entry as ignored leaves it out, and a task left with no entry mounts
/// none. Any other entry refuses the launch.
#[test]
fn a_task_launch_mounts_an_entry_outside_home_only_as_its_record_holds_it() {
    use boxes::{HostTaskAttachment, HostTaskAttachmentDecision as Decision};
    use mfile::spec::{BoxSpec, SpecFlags};
    use std::sync::Arc;

    let launch = |entry: &str| {
        let mut spec =
            BoxSpec::from_entry(mfile::spec::EntrySource::default(), SpecFlags::default());
        spec.entry = entry.to_string();
        spec.box_type = boxes::TASK_BOX_TYPE.to_string();
        spec.type_root = None;
        spec.lifetime = mfile::spec::Lifetime::UntilComplete;
        spec.entrypoint = mfile::spec::Entrypoint::Exec(vec!["/usr/bin/bash".to_string()]);
        spec.pty_enabled = false;
        LaunchSpec {
            spec: Some(Arc::new(spec)),
            for_hooks: false,
        }
    };
    let argv = LaunchEntrypoint::Argv {
        program: "/usr/bin/bash".to_string(),
        args: Vec::new(),
    };
    let held = |path: &str, file: bool, decision: Decision| HostTaskAttachment {
        path: path.to_string(),
        file,
        decision,
    };
    let (_repo, _state, ctx) = crate::task_attachments::fixture_ctx(
        "[tasks.cache]
attachment.dir.\"/work/build-cache\" = \"read-write\"
\
         attachment.dir.\"~/out\" = \"read-write\"
bash = \"true\"

\
         [tasks.only]
attachment.dir.\"/work/build-cache\" = \"read-write\"
bash = \"true\"
",
    );
    let mounted = |approved: &[HostTaskAttachment]| {
        launch("cache")
            .task_attachment(&ctx, &argv, approved)
            .map(|found| found.map(|(_, attachment)| attachment))
    };

    let attachment = mounted(&[held("/work/build-cache", false, Decision::ReadWrite)])
        .expect("an approved entry is not refused")
        .expect("the task's attachment is mounted");
    assert_eq!(
        attachment.dir.get("/work/build-cache"),
        Some(&mfile::AttachmentSetting::ReadWrite)
    );
    assert!(attachment.dir.contains_key("~/out"));

    let attachment = mounted(&[held("/work/build-cache", false, Decision::Ignored)])
        .expect("an ignored entry is not refused")
        .expect("the entry under `~/` is still mounted");
    assert!(!attachment.dir.contains_key("/work/build-cache"));
    assert!(attachment.dir.contains_key("~/out"));
    assert!(
        launch("only")
            .task_attachment(
                &ctx,
                &argv,
                &[held("/work/build-cache", false, Decision::Ignored)]
            )
            .unwrap()
            .is_none(),
        "a task whose every entry is ignored mounts none"
    );

    for (why, approved) in [
        ("no entry", Vec::new()),
        (
            "a read-only approval of a read-write entry",
            vec![held("/work/build-cache", false, Decision::ReadOnly)],
        ),
        (
            "a file approval of a directory entry",
            vec![held("/work/build-cache", true, Decision::ReadWrite)],
        ),
        (
            "another path",
            vec![held("/work/build-cache2", false, Decision::ReadWrite)],
        ),
    ] {
        let refused = mounted(&approved).expect_err(why);
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{why}");
        assert!(TaskAttachmentRefused::of(&refused).is_some(), "{why}");
    }
}

#[test]
fn a_run_entry_of_another_type_mounts_its_attachment_table_as_a_task_does() {
    use mfile::spec::{BoxSpec, SpecFlags};
    use std::sync::Arc;

    let launch = |entry: &str, box_type: &str| {
        let mut spec =
            BoxSpec::from_entry(mfile::spec::EntrySource::default(), SpecFlags::default());
        spec.entry = entry.to_string();
        spec.box_type = box_type.to_string();
        spec.type_root = None;
        spec.lifetime = mfile::spec::Lifetime::UntilComplete;
        spec.entrypoint = mfile::spec::Entrypoint::Exec(vec!["/usr/bin/bash".to_string()]);
        spec.pty_enabled = false;
        LaunchSpec {
            spec: Some(Arc::new(spec)),
            for_hooks: false,
        }
    };
    let argv = LaunchEntrypoint::Argv {
        program: "/usr/bin/bash".to_string(),
        args: Vec::new(),
    };
    let (_repo, _state, ctx) = crate::task_attachments::fixture_ctx(
        "[tasks.p]\nattachment.file.\"~/.e2e-p-attachment\" = \"read-write\"\nbash = \"true\"\n\n\
         [tasks.peek]\nattachment.file.\"/etc/hosts\" = \"read-only\"\nbash = \"true\"\n",
    );
    for box_type in [boxes::TASK_BOX_TYPE, boxes::SESSION_BOX_TYPE, "ci"] {
        let (task, attachment) = launch("p", box_type)
            .task_attachment(&ctx, &argv, &[])
            .expect("a `~/` entry is not refused")
            .unwrap_or_else(|| panic!("{box_type}: the run's attachment is mounted"));
        assert_eq!(task, "p");
        assert_eq!(
            attachment.file.get("~/.e2e-p-attachment"),
            Some(&mfile::AttachmentSetting::ReadWrite),
            "{box_type}"
        );
        let refused = launch("peek", box_type)
            .task_attachment(&ctx, &argv, &[])
            .unwrap_err();
        assert!(TaskAttachmentRefused::of(&refused).is_some(), "{box_type}");
    }
}

#[test]
fn a_specs_state_key_picks_the_boxs_state_base() {
    use mfile::spec::{BoxSpec, SpecFlags};
    use std::sync::Arc;

    let (_repo, _state, ctx) = crate::task_attachments::fixture_ctx("");
    let cache = test_paths().cache;
    let launch = |key: Option<&str>| {
        let mut spec =
            BoxSpec::from_entry(mfile::spec::EntrySource::default(), SpecFlags::default());
        spec.entry = "build".to_string();
        spec.state_key = key.map(str::to_string);
        LaunchSpec {
            spec: Some(Arc::new(spec)),
            for_hooks: false,
        }
    };

    let durable = launch(Some("dev"))
        .state_base(&ctx, cache.clone())
        .expect("a one-name key resolves");
    assert_eq!(
        durable.as_utf8_path().as_std_path(),
        ctx.task_state_dir("build", "dev").unwrap().as_path(),
        "the launcher backs /state with the directory make_env resolves"
    );
    assert_ne!(durable, cache);

    for key in [None, Some("")] {
        assert_eq!(
            launch(key).state_base(&ctx, cache.clone()).unwrap(),
            cache,
            "state key {key:?} keeps the box's cache directory"
        );
    }
    assert_eq!(
        LaunchSpec::default()
            .state_base(&ctx, cache.clone())
            .unwrap(),
        cache,
        "a box filed with no spec keeps its cache directory"
    );

    let refused = launch(Some("..")).state_base(&ctx, cache).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        StateDirRefused::of(&refused),
        Some(&StateDirRefused::for_test(
            "..",
            mctx::StateKeyDirError::NotOneName("it names the parent directory".to_string())
        ))
    );
    assert_eq!(
        refused.to_string(),
        "its state key \"..\" is not one directory name: it names the parent directory. Set \
         `state_key` in minimal.toml to one directory name, such as \"dev\""
    );
}

#[test]
fn the_init_report_turns_a_128_plus_n_exit_into_the_signal() {
    use super::backend::{ExitReason, with_init_report};
    use sandbox::launch_run::read_init_end_signal;
    let exited = |code: i32| ExitReason {
        code,
        exit_code: Some(code),
        reason: format!("process exited with code {code}"),
    };
    let signalled = with_init_report(exited(143), Some(15));
    assert_eq!(signalled.exit_code, None);
    assert_eq!(signalled.code, 143);
    assert_eq!(signalled.reason, "process received signal SIGTERM");
    assert_eq!(with_init_report(exited(143), None).exit_code, Some(143));
    assert_eq!(with_init_report(exited(0), Some(15)).exit_code, Some(0));

    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("minimal-init-end");
    assert_eq!(read_init_end_signal(&report), None, "no report");
    std::fs::write(&report, "").unwrap();
    assert_eq!(read_init_end_signal(&report), None, "a program that exited");
    std::fs::write(&report, "signal 15\n").unwrap();
    assert_eq!(read_init_end_signal(&report), Some(15));
    let rtmax = libc::SIGRTMAX();
    std::fs::write(&report, format!("signal {rtmax}\n")).unwrap();
    assert_eq!(read_init_end_signal(&report), Some(rtmax));

    // A number the box could write that is no signal reads as no report,
    // so the program's own exit code stays on the record.
    for forged in ["0", "-100", "2147483647", &(rtmax + 1).to_string()] {
        std::fs::write(&report, format!("signal {forged}\n")).unwrap();
        let read = read_init_end_signal(&report);
        assert_eq!(read, None, "signal {forged}");
        assert_eq!(
            with_init_report(exited(28), read).exit_code,
            Some(28),
            "signal {forged}"
        );
    }
}

/// The report is in the box's `/run`, which the box's program can write, so the daemon reads it as
/// untrusted input.
#[test]
fn the_init_report_reader_refuses_what_a_box_could_plant() {
    use sandbox::launch_run::read_init_end_signal;
    let dir = tempfile::tempdir().unwrap();

    let fifo = dir.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let (done, read) = std::sync::mpsc::channel();
    let reader = fifo.clone();
    std::thread::spawn(move || {
        let _ = done.send(read_init_end_signal(&reader));
    });
    assert_eq!(
        read.recv_timeout(std::time::Duration::from_secs(5)),
        Ok(None),
        "a FIFO with no writer neither blocks the read nor reads as a report"
    );

    let target = dir.path().join("target");
    std::fs::write(&target, "signal 15\n").unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(read_init_end_signal(&link), None, "a symbolic link");

    assert_eq!(
        read_init_end_signal(std::path::Path::new("/dev/zero")),
        None,
        "a device"
    );
}

/// The launch holds a program the spec names at a gate until the box is on the switch, in every
/// network mode, so its first connection finds the proxy's lane in place. A shell is held only
/// on a host-address box, until its namespace is recorded.
#[test]
fn a_program_entrypoint_waits_for_the_switch_attach() {
    use super::launcher::{LaunchEntrypoint, gates_program_start, releases_after_attach};
    use boxes::NetworkMode;
    let program = LaunchEntrypoint::Argv {
        program: "/usr/bin/bash".to_owned(),
        args: vec!["-c".to_owned(), "curl https://api.github.com".to_owned()],
    };
    let shell = LaunchEntrypoint::Shell;
    for mode in [NetworkMode::NoNet, NetworkMode::HostNet, NetworkMode::OwnIp] {
        assert!(gates_program_start(mode, &program, false), "{mode:?}");
        assert!(
            !gates_program_start(mode, &program, true),
            "{mode:?}: hooks"
        );
    }
    assert!(releases_after_attach(&program));
    assert!(gates_program_start(NetworkMode::HostNet, &shell, false));
    assert!(!gates_program_start(NetworkMode::OwnIp, &shell, false));
    assert!(!releases_after_attach(&shell));
}
