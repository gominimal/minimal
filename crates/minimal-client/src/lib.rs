//! SSH client transport for talking to minimald over the UDS bridge.
//!
//! Provides a `russh`-based client that connects to `minimald` over the UNIX
//! domain socket, authenticates (passwordless), and invokes oneshot RPCs
//! defined in the `minimald-rpc` wire contract.

pub mod ask_dialog;
pub mod attach;
pub mod box_name;
pub mod box_registration;
pub mod file_upload;
pub mod tty_relay;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use minimald_rpc::OneshotSshRpc;

/// The process-wide trace context, minted once at command dispatch. The
/// root span carries its ids into every log line, and the SSH client sends
/// the same context to the daemon as a `TRACEPARENT` channel env request —
/// one grep joins host and guest records — unless telemetry is off
/// ([`set_telemetry_opted_out`]), when the channel says so instead.
pub fn trace_context() -> &'static minimald_rpc::trace::TraceContext {
    TRACE_CONTEXT.get_or_init(minimald_rpc::trace::TraceContext::mint)
}

static TRACE_CONTEXT: std::sync::OnceLock<minimald_rpc::trace::TraceContext> =
    std::sync::OnceLock::new();

/// Whether this process's telemetry decision is off, whatever the cause
/// (not opted in, `DO_NOT_TRACK`, `OTEL_SDK_DISABLED`). Set by the CLI at
/// dispatch ([`set_telemetry_opted_out`]); off by default, so a caller that
/// never says sends its `TRACEPARENT` as before.
static TELEMETRY_OPTED_OUT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Record that this process's telemetry decision is off. From then on every
/// channel to the daemon carries the opt-out marker (`MINIMAL_OTEL=off`)
/// and no `TRACEPARENT`, so the daemon records nothing of this process's
/// requests either (its request spans are unsampled, and it keeps their
/// command lines out of its own records). The process's trace context is
/// still minted: the CLI's own file log keeps joining its lines by it.
pub fn set_telemetry_opted_out(off: bool) {
    TELEMETRY_OPTED_OUT.store(off, std::sync::atomic::Ordering::Relaxed);
}

/// Whether [`set_telemetry_opted_out`] was last given `true`.
#[must_use]
pub fn telemetry_opted_out() -> bool {
    TELEMETRY_OPTED_OUT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Set the process-wide trace context before its first use (the CLI's root
/// span decides it, so exported spans, log fields and the propagated
/// `TRACEPARENT` agree). Ignored once the context exists.
pub fn init_trace_context(ctx: minimald_rpc::trace::TraceContext) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a second init keeps the first value, which is the intent"
    )]
    let _ = TRACE_CONTEXT.set(ctx);
}

// ── VM name ─────────────────────────────────────────────────────────────────

static VM_NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Set the process-wide VM name (`--vm <NAME>`) so every host dir this
/// process resolves names the same VM (NET-052). First call wins; must be
/// called at command dispatch, before any path resolution. A name outside
/// the allowlist is rejected here rather than resolved to a directory outside
/// the host dir.
///
/// # Errors
///
/// [`paths::Error::InvalidVmName`] when `vm` breaks the naming rule
/// ([`paths::validate_vm_name`]).
pub fn set_vm_name(vm: &str) -> Result<(), paths::Error> {
    paths::validate_vm_name(vm)?;
    let _ = VM_NAME.set(vm.to_owned());
    Ok(())
}

/// The VM this process talks to: the `--vm` name when set, else the default VM
/// ([`paths::DEFAULT_VM_NAME`], whose paths are unchanged — NET-053).
#[must_use]
pub fn vm_name() -> &'static str {
    VM_NAME
        .get()
        .map(String::as_str)
        .unwrap_or(paths::DEFAULT_VM_NAME)
}

/// Build a spinner bar on the process-global `MultiProgress` with the house
/// animation and a caller-chosen `template`.
///
/// Bars must be inserted before any style/message/tick configuration —
/// otherwise `ProgressBar::hidden`'s defaults would draw directly to stderr
/// and MP's coordinated redraws couldn't reach the stale lines
/// (`finish_and_clear` only wipes lines MP itself drew).
///
/// Animation: three quadrant-block glyphs (`▗`, then `▚`, then `▚`)
/// appear one at a time from left to right, hold for ~1 s, then
/// disappear one at a time from right to left. Every frame is padded
/// to the same 5-character width so the trailing `{msg}` doesn't
/// jitter horizontally as the animation grows and shrinks. The last
/// entry in `tick_strings` is indicatif's "finished" state — kept
/// blank so `bar.finish()` / `finish_and_clear` leave no trailing
/// glyphs behind.
fn spinner_bar(msg: &'static str, template: &str) -> indicatif::ProgressBar {
    const FRAMES: &[&str] = &[
        // build
        "     ",
        "▗    ",
        "▗ ▚  ",
        "▗ ▚ ▚",
        // hold ~1 s at 100 ms/tick
        "▗ ▚ ▚",
        "▗ ▚ ▚",
        "▗ ▚ ▚",
        "▗ ▚ ▚",
        "▗ ▚ ▚",
        "▗ ▚ ▚",
        "▗ ▚ ▚",
        "▗ ▚ ▚",
        "▗ ▚ ▚",
        "▗ ▚ ▚",
        // fade (mirrors the build, right-to-left)
        "▗ ▚  ",
        "▗    ",
        "     ",
        // finished
        "     ",
    ];
    let bar = ot::global_progress().add(indicatif::ProgressBar::hidden());
    bar.set_style(
        indicatif::ProgressStyle::with_template(template)
            .expect("valid template")
            .tick_strings(FRAMES),
    );
    bar.set_message(msg);
    bar.enable_steady_tick(Duration::from_millis(100));
    bar
}

/// Spinner bar for a byte-counted upload: `  {spinner} {msg} — {bytes} …`.
pub fn add_spinner_bar(msg: &'static str) -> indicatif::ProgressBar {
    spinner_bar(msg, "  {spinner} {msg} — {bytes} ({bytes_per_sec})")
}

/// Spinner bar for a plain narrated wait with no counter, rendering
/// `  {spinner} {msg}` — the daemon autospawn wait uses it while the VM boots.
pub fn add_wait_spinner_bar(msg: &'static str) -> indicatif::ProgressBar {
    spinner_bar(msg, "  {spinner} {msg}")
}

/// Add a file-count progress bar to the process-global `MultiProgress`.
/// Same insertion-before-configuration rationale as [`add_spinner_bar`].
///
/// Bar rendering: a leading `▗` followed by up to [`PATCHES_BAR_TAIL_UNITS`]
/// `" ▚"` units, growing left-to-right in proportion to `pos / len`.
/// Sequence at increasing progress: `▗` → `▗ ▚ ▚` → `▗ ▚ ▚ ▚ ▚ ▚ ▚ ▚ ▚ ▚`
/// → `▗ ▚ ▚ …`. Indicatif's built-in `{wide_bar}` renders one glyph per
/// cell with no way to insert spaces between filled cells, so this
/// registers a custom `{tail}` key and formats the string ourselves.
/// The un-filled tail is padded with `"  "` (matching the width of a
/// `" ▚"` unit) so `{pos}/{len}` etc. stay in a fixed column.
fn add_patches_bar(total: u64) -> indicatif::ProgressBar {
    /// Max number of `" ▚"` units at 100 % progress. Widen for a
    /// longer bar; narrow for tighter terminals.
    const PATCHES_BAR_TAIL_UNITS: usize = 30;

    let bar = ot::global_progress().add(indicatif::ProgressBar::hidden());
    bar.set_length(total);
    bar.set_style(
        indicatif::ProgressStyle::with_template(
            "  {msg} {tail} {pos}/{len} patches ({per_sec}, {eta})",
        )
        .expect("valid template")
        .with_key(
            "tail",
            |state: &indicatif::ProgressState, w: &mut dyn std::fmt::Write| {
                let progress = state
                    .len()
                    .filter(|&l| l > 0)
                    .map(|len| (state.pos() as f64) / (len as f64))
                    .unwrap_or(0.0)
                    .clamp(0.0, 1.0);
                let filled = (progress * PATCHES_BAR_TAIL_UNITS as f64).round() as usize;
                let _ = w.write_str("▗");
                for _ in 0..filled {
                    let _ = w.write_str(" ▚");
                }
                // Pad each un-filled unit with two spaces so total
                // rendered width stays constant across the animation.
                for _ in 0..(PATCHES_BAR_TAIL_UNITS - filled) {
                    let _ = w.write_str("  ");
                }
            },
        ),
    );
    bar.set_message("Uploading composition patches");
    bar
}

/// Max retries when connecting to the daemon UDS.
pub const CONNECT_RETRIES: u32 = 20;
/// Delay between connection retries.
pub const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(100);
/// Deadline for the SSH handshake + auth once the socket has accepted.
///
/// A connect is not proof that anyone is home: on the VM backend the socket is
/// libkrun's bridge, which accepts even when the guest behind it is wedged, so
/// only a completed handshake proves there is a live server. Without a deadline
/// the CLI blocks there forever (#730). Generous — a healthy endpoint answers in
/// milliseconds, so this only bounds the pathological case. Mirrors `minvmd`'s
/// own client, which guards the same bridge.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline for a whole oneshot RPC round-trip.
///
/// The handshake deadline covers a peer that never speaks SSH; it does not
/// cover a peer that handshakes and then wedges (a suspended microVM behind
/// libkrun's always-accepting bridge), where the reply wait would block
/// forever. Generous — a healthy daemon answers in milliseconds, so this
/// only bounds the pathological case.
pub const RPC_TIMEOUT: Duration = Duration::from_secs(60);
/// The leash a caller is expected to run a [`Client::probe`] under: the
/// probe's connect, its handshake, and the one RPC the caller makes on it,
/// end to end. The retry ([`CONNECT_RETRIES`]), the handshake deadline and
/// the RPC deadline each bound one wedge on their own; stacked, they hold a
/// caller that spans every VM for about 72 s per wedged VM. A probe is of a
/// VM the caller did not select — one answer among several, not the daemon
/// the operator asked for — so it gets a short leash instead: the same 4 s
/// the TUI allows a mid-run reconnect. The caller applies it, because the
/// RPC it makes is the caller's.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Why [`Client::probe`] could not reach a daemon: the classification a
/// caller of a VM it did not select needs, so "this VM is not running" is an
/// answer it can act on rather than an error it must warn about.
#[derive(Debug)]
pub enum ProbeRefusal {
    /// Nothing answers at the socket path — the stale `ssh.sock` of a VM
    /// that is down, or a path that vanished since the caller looked. Not a
    /// fault: a VM that is not running is a normal thing to find mid-list.
    NotRunning,
    /// The path is there and something is wrong beyond that: a wedged
    /// handshake, an unexpected connect error, a refused auth. Worth a
    /// warning, and worth the caller's attention.
    Unreachable(anyhow::Error),
}

impl std::fmt::Display for ProbeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeRefusal::NotRunning => write!(f, "not running"),
            ProbeRefusal::Unreachable(e) => write!(f, "unreachable: {e:#}"),
        }
    }
}

impl std::error::Error for ProbeRefusal {}

/// russh client handler that accepts any ephemeral host key.
///
/// The daemon generates a fresh host key on every boot. Since we connect over
/// a local UDS (not the network), TOFU trust is acceptable here. russh 0.63
/// widened the callback to `PublicKeyOrCertificate`; both variants are accepted
/// on that same rationale — minimald never presents a host certificate, and
/// nothing here is verified either way.
struct MinimalClientHandler;

impl russh::client::Handler for MinimalClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// An authenticated SSH session to minimald.
pub struct Client {
    handle: russh::client::Handle<MinimalClientHandler>,
}

impl Client {
    /// Connect to minimald over the UDS at `sock_path`, authenticate, and
    /// return a ready [`Client`].
    ///
    /// Retries the UDS connect for up to ~2 seconds to absorb the post-boot
    /// race on macOS where the libkrun bridge UDS appears slightly after the
    /// `vm-up` line, and bounds the handshake by [`HANDSHAKE_TIMEOUT`] so a
    /// wedged daemon behind an accepting socket fails instead of hanging.
    /// That retry is for the VM this process *selected* — the one it just
    /// ensured and is about to drive. A VM it did not select gets
    /// [`Client::probe`] instead: waiting out the retry on a daemon nobody
    /// promised would charge every stopped VM on the host to the caller.
    #[tracing::instrument(level = "info", name = "client.connect", skip_all)]
    pub async fn connect(sock_path: &Path) -> Result<Self, anyhow::Error> {
        Self::connect_as(sock_path, "minimal-cli").await
    }

    /// Connect scoped to one session: the SSH username is the session's
    /// UUID.
    ///
    /// The daemon's `direct-tcpip` handler parses the SSH username as the
    /// session a channel belongs to, so channels opened on this connection
    /// dial from that session's box (its own network namespace, when it has
    /// one) rather than from the daemon's. Everything else — retries,
    /// handshake deadline, RPC vocabulary — is [`Client::connect`].
    pub async fn connect_scoped(
        sock_path: &Path,
        session: boxes::SessionId,
    ) -> Result<Self, anyhow::Error> {
        Self::connect_as(sock_path, &session.to_string()).await
    }

    /// Connect for a probe of a VM this process did not select: one attempt,
    /// no retry, with the refusal classified.
    ///
    /// A stopped VM leaves its `ssh.sock` behind, so a present path is not
    /// proof of a running daemon — and a VM nobody selected is not one to
    /// wait for. One connect attempt, and the caller reads
    /// [`ProbeRefusal::NotRunning`] as the answer it is rather than a fault
    /// to warn about. Everything else — the handshake deadline, the SSH
    /// vocabulary — is [`Client::connect`]. The caller runs the probe under
    /// [`PROBE_TIMEOUT`] so a wedged VM answers one probe quickly instead of
    /// holding a listing or a resolution that spans every VM.
    pub async fn probe(sock_path: &Path) -> Result<Self, ProbeRefusal> {
        let stream = match tokio::net::UnixStream::connect(sock_path).await {
            Ok(stream) => stream,
            // Nothing answers at the path: the socket file a stopped VM
            // left behind (`ConnectionRefused`), or one that vanished since
            // the caller's existence check (`NotFound`) — both are "this VM
            // is not running", not a fault.
            Err(e)
                if e.kind() == std::io::ErrorKind::ConnectionRefused
                    || e.kind() == std::io::ErrorKind::NotFound =>
            {
                return Err(ProbeRefusal::NotRunning);
            }
            Err(e) => {
                return Err(ProbeRefusal::Unreachable(anyhow::anyhow!(
                    "connect to daemon at {}: {}",
                    sock_path.display(),
                    e
                )));
            }
        };
        let handle = Self::handshake(stream, "minimal-cli", sock_path)
            .await
            .map_err(ProbeRefusal::Unreachable)?;
        Ok(Client { handle })
    }

    async fn connect_as(sock_path: &Path, username: &str) -> Result<Self, anyhow::Error> {
        let stream = {
            let mut conn = None;
            let mut last_err = None;
            for _ in 0..CONNECT_RETRIES {
                match tokio::net::UnixStream::connect(sock_path).await {
                    Ok(s) => {
                        conn = Some(s);
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        tokio::time::sleep(CONNECT_RETRY_DELAY).await;
                    }
                }
            }
            conn.ok_or_else(|| {
                anyhow::anyhow!(
                    "connect to daemon at {}: {}",
                    sock_path.display(),
                    last_err.unwrap()
                )
            })?
        };

        let handle = Self::handshake(stream, username, sock_path).await?;
        Ok(Client { handle })
    }

    /// The SSH handshake over an already-connected stream: version exchange
    /// and `none` auth as `username`, bounded by [`HANDSHAKE_TIMEOUT`] — a
    /// connect is not proof anyone is home (#730). The stream is the
    /// daemon's Unix socket in the product; tests pass an in-memory pipe.
    async fn handshake<S>(
        stream: S,
        username: &str,
        sock_path: &Path,
    ) -> Result<russh::client::Handle<MinimalClientHandler>, anyhow::Error>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        // The client deliberately runs without keepalives: a laptop closed
        // for an hour should reconnect transparently on wake rather than have
        // the link torn down mid-sleep. The server's long-interval keepalive
        // is the only liveness mechanism, and it no longer reaps
        // idle-but-alive sessions.
        let config = Arc::new(russh::client::Config::default());
        // The library's session loop writes its whole send buffer before it
        // reads again, and so may the daemon's, including a VM guest built
        // before the wrapper. Reading ahead while a write is blocked keeps the
        // two from waiting on each other.
        let stream = common::read_while_writing::ReadWhileWriting::new(stream);
        let handshake = async {
            let mut handle = russh::client::connect_stream(config, stream, MinimalClientHandler)
                .await
                .context("ssh connect")?;

            let auth = handle
                .authenticate_none(username)
                .await
                .context("authenticate")?;

            if !auth.success() {
                return Err(anyhow::anyhow!("authentication rejected by daemon"));
            }
            Ok(handle)
        };

        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "connect to {}: SSH handshake timed out after {HANDSHAKE_TIMEOUT:?}",
                    sock_path.display()
                )
            })?
    }

    /// Open a `direct-tcpip` channel to `host:port`, as seen from the
    /// session this connection is scoped to.
    ///
    /// On a [`Client::connect_scoped`] connection the daemon relays the
    /// channel onto the address as dialed from the session's box, so
    /// `127.0.0.1` is the box's own loopback — which is the point: a service
    /// bound inside the box answers as if the request had come from there.
    /// The caller owns both halves of the relay from here.
    pub async fn open_direct_tcpip(
        &mut self,
        host: &str,
        port: u16,
    ) -> Result<russh::Channel<russh::client::Msg>, anyhow::Error> {
        // The open request carries no channel env, and the daemon dials the
        // target itself, so the originator address has no meaning for it:
        // this process's trace context rides there instead (the daemon's
        // `forward` span adopts it, so the relay and the session's
        // TrackForward join this command's trace; TEL-028). An OpenSSH
        // client's real address in that field parses as nothing there. With
        // telemetry off the field carries the opt-out instead
        // (`MINIMAL_OTEL=off`), as `send_trace_context` does on a channel.
        let originator = if telemetry_opted_out() {
            minimald_rpc::trace::OTEL_OFF_ORIGINATOR.to_owned()
        } else {
            trace_context().traceparent()
        };
        self.handle
            .channel_open_direct_tcpip(host, u32::from(port), &originator, 0)
            .await
            .with_context(|| format!("open direct-tcpip channel to {host}:{port}"))
    }

    /// Issue a oneshot RPC: open a channel, request the subsystem, write the
    /// serialized request, half-close, and decode the response.
    ///
    /// The type parameter `R` picks the RPC from the wire contract; `request`
    /// is serialized to JSON and the response is deserialized from JSON.
    ///
    /// Uses `channel.wait()` rather than `channel.into_stream()` so that
    /// extended-data (stream 1) — where the daemon writes handler errors
    /// (#901) — is visible instead of silently discarded by the stream's
    /// `AsyncRead` impl.
    ///
    /// Bounded by [`RPC_TIMEOUT`]: on expiry the in-flight channel is
    /// dropped with the future, which closes it.
    pub async fn oneshot_rpc<R: OneshotSshRpc>(
        &mut self,
        request: R::Request<'_>,
    ) -> Result<R::Response, anyhow::Error>
    where
        <R as OneshotSshRpc>::Response: serde::de::DeserializeOwned,
    {
        self.oneshot_rpc_within::<R>(request, RPC_TIMEOUT).await
    }

    /// Issue a oneshot RPC whose deadline is [`RPC_TIMEOUT`] plus
    /// `hook_budget`, for `FinalizeSession`: it runs the composition's
    /// `on_activate` hooks inside the single round-trip, and those hooks run
    /// sequentially and without an aggregate budget on the daemon, so the
    /// call can legitimately take as long as the summed declared hook
    /// timeouts. The client knows that sum before the call; the base
    /// [`RPC_TIMEOUT`] still covers the non-hook finalize work (the sandbox
    /// build), so a zero budget behaves exactly like [`Self::oneshot_rpc`].
    pub async fn oneshot_rpc_with_hook_budget<R: OneshotSshRpc>(
        &mut self,
        request: R::Request<'_>,
        hook_budget: Duration,
    ) -> Result<R::Response, anyhow::Error>
    where
        <R as OneshotSshRpc>::Response: serde::de::DeserializeOwned,
    {
        self.oneshot_rpc_within::<R>(request, RPC_TIMEOUT + hook_budget)
            .await
    }

    /// Issue a oneshot RPC with a deadline the caller names, for a call
    /// that waits on work the daemon does not bound: the cleanup destroy
    /// after a failed finalize waits in the session's mailbox behind that
    /// finalize, which a stalled fetch can hold for longer than any fixed
    /// deadline. The caller still names one, so the timer is finite; it is
    /// the caller's job to make the user's interrupt the real bound.
    pub async fn oneshot_rpc_with_deadline<R: OneshotSshRpc>(
        &mut self,
        request: R::Request<'_>,
        deadline: Duration,
    ) -> Result<R::Response, anyhow::Error>
    where
        <R as OneshotSshRpc>::Response: serde::de::DeserializeOwned,
    {
        self.oneshot_rpc_within::<R>(request, deadline).await
    }

    #[tracing::instrument(level = "info", name = "client.rpc", skip_all, fields(rpc = R::NAME, timeout_s = timeout.as_secs(), otel.status_code = tracing::field::Empty, otel.status_description = tracing::field::Empty))]
    async fn oneshot_rpc_within<R: OneshotSshRpc>(
        &mut self,
        request: R::Request<'_>,
        timeout: Duration,
    ) -> Result<R::Response, anyhow::Error>
    where
        <R as OneshotSshRpc>::Response: serde::de::DeserializeOwned,
    {
        let rpc = async {
            let mut channel = self
                .handle
                .channel_open_session()
                .await
                .with_context(|| format!("open channel for {}", R::NAME))?;

            send_trace_context(&channel).await;
            // want_reply = true so an unknown subsystem (CLI/daemon version
            // skew) surfaces as a Failure instead of the client writing into a
            // channel nobody serves (#901).
            channel
                .request_subsystem(true, R::NAME)
                .await
                .with_context(|| format!("request subsystem {}", R::NAME))?;

            let body = serde_json_lenient::to_vec(&request).context("serialize request")?;
            channel.data_bytes(body).await.context("write request")?;
            channel.eof().await.context("shutdown write half")?;

            // Drain the channel with wait() rather than into_stream() so that
            // extended-data (stream 1) — where the daemon writes handler errors
            // (#901) — is visible instead of silently discarded by the stream's
            // AsyncRead impl.
            let mut resp_buf = Vec::with_capacity(256);
            let mut err_buf = Vec::new();
            while let Some(msg) = channel.wait().await {
                match msg {
                    russh::ChannelMsg::Data { data } => {
                        resp_buf.extend_from_slice(&data);
                    }
                    russh::ChannelMsg::ExtendedData { data, ext: 1 } => {
                        err_buf.extend_from_slice(&data);
                    }
                    // The subsystem request is the only one on this channel
                    // that wants a reply, so a failure refuses it: the daemon
                    // does not serve this RPC. It leaves the channel open, so
                    // waiting on would only run out the deadline.
                    russh::ChannelMsg::Failure => {
                        return Err(RpcNotServed { rpc: R::NAME }.into());
                    }
                    _ => {}
                }
            }

            if !err_buf.is_empty() {
                anyhow::bail!(
                    "{} RPC failed on the daemon side: {}",
                    R::NAME,
                    String::from_utf8_lossy(&err_buf)
                );
            }

            let response: R::Response = serde_json_lenient::from_slice(&resp_buf)
                .map_err(|source| UndecodedReply::new(R::NAME, &resp_buf, source))?;
            // Most RPCs answer a refusal as `Errorable::Err` inside a decoded
            // response, and `SubmitVerdict` as a `Fault` step; the caller
            // still gets it as a response, and the span is marked failed.
            if daemon_refused(&resp_buf) {
                let span = tracing::Span::current();
                span.record("otel.status_code", "ERROR");
                span.record("otel.status_description", "the daemon refused the request");
            }
            Ok(response)
        };

        let result = tokio::time::timeout(timeout, rpc)
            .await
            .map_err(|_| anyhow::anyhow!("{} RPC timed out after {timeout:?}", R::NAME))
            .and_then(|r| r);
        if let Err(e) = &result {
            // A failed or timed-out RPC marks its span, so a daemon-side
            // "rpc failed" has a failed client-side span to match, and the
            // status says what failed (gominimal/minimal#3223), without the
            // reply's bytes when the reply did not decode.
            let span = tracing::Span::current();
            span.record("otel.status_code", "ERROR");
            span.record(
                "otel.status_description",
                span_status_description(e).as_str(),
            );
        }
        result
    }

    /// Open a session channel and issue an `exec` request for `command`,
    /// returning the channel once the daemon has acknowledged it.
    ///
    /// The daemon replies to the exec request before the process produces
    /// any output, so everything after the ack is the process conversation:
    /// data, extended data, and finally an exit status.
    pub async fn open_exec_channel(
        &mut self,
        command: &str,
    ) -> Result<russh::Channel<russh::client::Msg>, anyhow::Error> {
        self.exec_channel(None, command, &minimald_rpc::taskenv::TaskEnv::default())
            .await
    }

    /// Like [`Self::open_exec_channel`], but sets `MINIMAL_SESSION_ID` on the
    /// channel before the exec request, the routing contract the daemon's own
    /// exec forms ([`minimald_rpc::exec::ExecRequest::TaskRun`] and its
    /// siblings) are served under.
    ///
    /// `task_env` carries a task's `env_vars` already resolved against the
    /// invoking shell: values under
    /// [`TASK_ENV_PREFIX`](minimald_rpc::taskenv::TASK_ENV_PREFIX), and the
    /// names to remove under
    /// [`TASK_ENV_DROP`](minimald_rpc::taskenv::TASK_ENV_DROP). Only
    /// [`ExecRequest::TaskRun`](minimald_rpc::exec::ExecRequest::TaskRun) has
    /// any to send; every other caller passes an empty
    /// [`TaskEnv`](minimald_rpc::taskenv::TaskEnv) and the daemon behaves
    /// exactly as before.
    pub async fn open_session_exec_channel(
        &mut self,
        session_id: boxes::SessionId,
        command: &str,
        task_env: &minimald_rpc::taskenv::TaskEnv,
    ) -> Result<russh::Channel<russh::client::Msg>, anyhow::Error> {
        self.exec_channel(Some(session_id), command, task_env).await
    }

    async fn exec_channel(
        &mut self,
        session_id: Option<boxes::SessionId>,
        command: &str,
        task_env: &minimald_rpc::taskenv::TaskEnv,
    ) -> Result<russh::Channel<russh::client::Msg>, anyhow::Error> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .context("open exec channel")?;
        send_trace_context(&channel).await;
        if let Some(id) = session_id {
            channel
                .set_env(true, "MINIMAL_SESSION_ID", id.to_string())
                .await
                .context("set MINIMAL_SESSION_ID env")?;
        }
        // Every env request must precede the exec request: the daemon folds
        // them into the channel's pending config, which the exec dispatch
        // then consumes.
        for (name, value) in &task_env.set {
            let wire = minimald_rpc::taskenv::wire_name(name);
            channel
                .set_env(true, wire.as_str(), value.as_str())
                .await
                .with_context(|| format!("set task env {name}"))?;
        }
        // Sent only when there is something to drop: an empty list and no
        // list at all mean the same thing, and not sending one keeps the
        // channel identical to what an older client produces.
        if !task_env.drop.is_empty() {
            channel
                .set_env(
                    true,
                    minimald_rpc::taskenv::TASK_ENV_DROP,
                    minimald_rpc::taskenv::encode_drops(&task_env.drop),
                )
                .await
                .context("set task env drop list")?;
        }
        channel
            .exec(true, command)
            .await
            .with_context(|| format!("exec request for {command:?}"))?;

        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Success) => return Ok(channel),
                Some(russh::ChannelMsg::Failure) => {
                    anyhow::bail!("daemon rejected exec request {command:?}")
                }
                // Window adjustments and the like can precede the ack;
                // process output cannot, since the server acks first.
                Some(_) => continue,
                None => anyhow::bail!("channel closed before the exec request was acknowledged"),
            }
        }
    }

    /// Stream a zstd-compressed tarball of `dir` to the daemon's
    /// `WorkspaceFilesTarZst` subsystem, which unpacks it into the
    /// session's workspace directory.
    ///
    /// `session_id` is set as the `MINIMAL_SESSION_ID` env var on the
    /// channel so the daemon can scope the upload to the correct session.
    pub async fn upload_workspace_files(
        &mut self,
        session_id: boxes::SessionId,
        dir: &Path,
    ) -> Result<(), anyhow::Error> {
        // Spinner-style bar: workspace file counts vary (and pre-walking to
        // sum sizes would double the disk work), so we drive on
        // wire-bytes-through-SSH with no fixed total. `finish_and_clear`
        // wipes the bar off the terminal on success so it doesn't hang
        // around above the next line.
        let bar = add_spinner_bar("Uploading project files");
        let result = self
            .upload_workspace_files_with(session_id, dir, &bar)
            .await;
        bar.finish_and_clear();
        result
    }

    /// [`Self::upload_workspace_files`] without terminal progress output.
    /// For callers that own the screen themselves (the `min dash` TUI),
    /// where a progress bar would corrupt the frame.
    pub async fn upload_workspace_files_quiet(
        &mut self,
        session_id: boxes::SessionId,
        dir: &Path,
    ) -> Result<(), anyhow::Error> {
        // A hidden bar that is never added to the global MultiProgress
        // renders nowhere; the upload plumbing still gets its counter.
        let bar = indicatif::ProgressBar::hidden();
        self.upload_workspace_files_with(session_id, dir, &bar)
            .await
    }

    async fn upload_workspace_files_with(
        &mut self,
        session_id: boxes::SessionId,
        dir: &Path,
        bar: &indicatif::ProgressBar,
    ) -> Result<(), anyhow::Error> {
        let bar_for_wrap = bar.clone();
        self.stream_upload(
            session_id,
            constcat::concat!(minimald_rpc::RPC_SUBSYSTEM_PREFIX, "WorkspaceFilesTarZst"),
            "workspace file",
            async |writer| {
                // `writer` is already `Box<dyn AsyncWrite + ...>`
                // from `stream_upload`, and `stream_tar_zstd` is
                // generic over `W: AsyncWrite + Unpin + Send` —
                // `ProgressWriter<Box<...>>` satisfies that
                // directly, no second heap allocation needed.
                let writer = crate::file_upload::ProgressWriter::new(writer, bar_for_wrap);
                crate::file_upload::stream_tar_zstd(dir, writer).await
            },
        )
        .await
    }

    /// Stream a zstd-compressed tarball of composition patches to the
    /// daemon's `WorkspacePatchesTarZst` subsystem, which unpacks
    /// each entry under `<workspace>/patches/<destination>`. The
    /// launcher reads from that tree when materializing the session's
    /// sandbox home.
    ///
    /// `patches` is a list of `(host_path, sandbox_destination)`
    /// pairs pulled from the finalized [`Composition`]. An empty
    /// list is a no-op — no channel is opened. Callers dedup by
    /// destination first; the composer's post-gate
    /// `check_patch_mismatches` guarantees no two Approved verdicts
    /// share a destination with different sources, so any duplicates
    /// here are exact matches and safe to collapse.
    ///
    /// The archive is streamed with `follow_symlinks: true`, so a
    /// `/nix/store/…` link source is copied by value rather than
    /// arriving as a link into a store the sandbox doesn't have.
    ///
    /// Each entry carries **the source file's own permission bits**.
    /// The exec bit is the reason — a script patched into the session
    /// has to still be runnable — but preservation is exact, so a
    /// read-only source (a store path, a `0400` secret) lands read-only
    /// and takes a `chmod` to edit in the box. The daemon masks off
    /// setuid/setgid/sticky on unpack.
    ///
    /// [`Composition`]: boxes::core::compose::Composition
    pub async fn upload_patches(
        &mut self,
        session_id: boxes::SessionId,
        patches: &[(std::path::PathBuf, paths::SandboxRelPath)],
    ) -> Result<(), anyhow::Error> {
        if patches.is_empty() {
            return Ok(());
        }
        // File-count bar: we know the target up front, so the operator
        // sees "N/M patches" instead of a spinner. Incremented inside
        // the tar loop after each `add_file` returns — the file is
        // fully queued into the encoder at that point, even if it
        // hasn't been fully compressed or shipped yet.
        let bar = add_patches_bar(patches.len() as u64);
        let result = self.upload_patches_with(session_id, patches, &bar).await;
        bar.finish_and_clear();
        result
    }

    /// [`Self::upload_patches`] without terminal progress output.
    /// For callers that own the screen themselves (the `min dash` TUI),
    /// where a progress bar would corrupt the frame.
    pub async fn upload_patches_quiet(
        &mut self,
        session_id: boxes::SessionId,
        patches: &[(std::path::PathBuf, paths::SandboxRelPath)],
    ) -> Result<(), anyhow::Error> {
        if patches.is_empty() {
            return Ok(());
        }
        // A hidden bar that is never added to the global MultiProgress
        // renders nowhere; the upload loop still gets its counter.
        let bar = indicatif::ProgressBar::hidden();
        self.upload_patches_with(session_id, patches, &bar).await
    }

    async fn upload_patches_with(
        &mut self,
        session_id: boxes::SessionId,
        patches: &[(std::path::PathBuf, paths::SandboxRelPath)],
        bar: &indicatif::ProgressBar,
    ) -> Result<(), anyhow::Error> {
        let bar_for_loop = bar.clone();
        self.stream_upload(
            session_id,
            constcat::concat!(minimald_rpc::RPC_SUBSYSTEM_PREFIX, "WorkspacePatchesTarZst"),
            "composition patch",
            async |writer| {
                // Route through the pipe helper because SSH channel
                // writers aren't Sync but `TarZstArchive` requires
                // Sync. The pipe's tx (a `DuplexStream`) is Sync;
                // its rx pumps into the channel writer on the same
                // task.
                crate::file_upload::stream_via_pipe(writer, async |tx| {
                    let mut archive = crate::file_upload::TarZstArchive::new(tx);
                    // Always finalize the archive, even on
                    // build error: `async_tar::Builder` panics
                    // from its `Drop` impl if dropped without
                    // `finish()` (async-tar 0.6 builder.rs:668),
                    // and `?`-propagation isn't a panic-unwind
                    // so the Drop guard fires. If both branches
                    // fail, prefer the build error — it's
                    // usually the root cause (encoder writes
                    // then error with "broken pipe" once the
                    // upstream file read has already failed).
                    let build_result: Result<(), anyhow::Error> = async {
                        for (host_path, dest) in patches {
                            archive
                                .add_file(
                                    host_path,
                                    dest.as_str(),
                                    // Default options: the source's own
                                    // mode rides the tar header. See the
                                    // method docs.
                                    crate::file_upload::AddFileOptions::default(),
                                )
                                .await
                                .with_context(|| {
                                    format!(
                                        "adding patch {} → {}",
                                        host_path.display(),
                                        dest.as_str()
                                    )
                                })?;
                            bar_for_loop.inc(1);
                        }
                        Ok(())
                    }
                    .await;
                    let finish_result = archive.finish().await;
                    match (build_result, finish_result) {
                        (Err(build), _) => Err(build),
                        (Ok(()), r) => r,
                    }
                })
                .await
            },
        )
        .await
    }

    /// Stream a zstd-compressed tarball of external lifecycle-hook
    /// scripts to the daemon's `WorkspaceHookScriptsTarZst` subsystem,
    /// which unpacks each entry under `<workspace>/hooks/<staged>`.
    ///
    /// `scripts` comes from
    /// [`stage_external_scripts`](boxes::client::hookscripts::stage_external_scripts),
    /// which has already resolved every path against its anchor and
    /// refused anything symlinked or outside it. An empty list is a
    /// no-op — no channel is opened, and no hooks-ready marker is
    /// written, which is what lets `FinalizeSession` skip its marker
    /// check for an all-inline composition.
    ///
    /// A separate stream from
    /// [`upload_patches`](Self::upload_patches) rather than extra
    /// entries in that archive: patch destinations are arbitrary
    /// home-relative paths, so any prefix reserved inside the patch
    /// archive is one a user could legitimately claim, and the whole
    /// patch tree is copied into the sandbox home at finalize — which
    /// is not where scripts belong.
    pub async fn upload_hook_scripts(
        &mut self,
        session_id: boxes::SessionId,
        scripts: &[boxes::client::hookscripts::StagedScript],
    ) -> Result<(), anyhow::Error> {
        if scripts.is_empty() {
            return Ok(());
        }
        self.stream_upload(
            session_id,
            constcat::concat!(
                minimald_rpc::RPC_SUBSYSTEM_PREFIX,
                "WorkspaceHookScriptsTarZst"
            ),
            "hook script",
            async |writer| {
                crate::file_upload::stream_via_pipe(writer, async |tx| {
                    let mut archive = crate::file_upload::TarZstArchive::new(tx);
                    // Always finalize, even on a build error:
                    // `async_tar::Builder` panics from `Drop` if
                    // dropped unfinished, and `?` here is not an
                    // unwind. Same pattern as `upload_patches`.
                    let build_result: Result<(), anyhow::Error> = async {
                        for s in scripts {
                            archive
                                .add_file(
                                    s.host_path.as_std_path(),
                                    s.staged.as_str(),
                                    crate::file_upload::AddFileOptions {
                                        // 0644: the executor runs
                                        // `bash <script>`, which
                                        // reads rather than execs.
                                        mode_override: Some(0o644),
                                    },
                                )
                                .await
                                .with_context(|| {
                                    format!("adding hook script {} → {}", s.host_path, s.staged,)
                                })?;
                        }
                        Ok(())
                    }
                    .await;
                    let finish_result = archive.finish().await;
                    match (build_result, finish_result) {
                        (Err(build), _) => Err(build),
                        (Ok(()), r) => r,
                    }
                })
                .await
            },
        )
        .await
    }

    /// Common plumbing behind [`Self::upload_workspace_files`] and
    /// [`Self::upload_patches`]: open a channel, set the session-id
    /// env var, request a subsystem, drive `stream` over the
    /// channel's writer, wait for the daemon's channel close,
    /// surface any stderr the daemon relayed.
    async fn stream_upload<F>(
        &mut self,
        session_id: boxes::SessionId,
        subsystem: &'static str,
        what: &'static str,
        stream: F,
    ) -> Result<(), anyhow::Error>
    where
        // `channel.make_writer()` returns `impl AsyncWrite + 'static`,
        // not a named type. Take a closure that receives that opaque
        // writer and pumps the tar into it. `AsyncFnOnce` handles the
        // .await for us.
        F: for<'w> AsyncFnOnce(
            Box<dyn tokio::io::AsyncWrite + Unpin + Send + 'w>,
        ) -> Result<(), anyhow::Error>,
    {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .with_context(|| format!("open channel for {what} upload"))?;

        send_trace_context(&channel).await;
        channel
            .set_env(true, "MINIMAL_SESSION_ID", session_id.to_string())
            .await
            .context("set MINIMAL_SESSION_ID env")?;

        channel
            .request_subsystem(true, subsystem)
            .await
            .with_context(|| format!("request {subsystem} subsystem"))?;

        let writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send> = Box::new(channel.make_writer());
        stream(writer).await?;

        // Drain the channel: collect extended-data (stream 1) errors from
        // the daemon under the same cap the diagnostic download uses, and
        // track whether we see an explicit Eof/Close to distinguish a clean
        // post-unpack close from a dropped connection (#901). Without this
        // check a connection drop mid-unpack looks identical to a successful
        // close — empty err, Ok(()) — and cmd_activate proceeds with an
        // empty workspace. An idle-progress backstop guards against a wedged
        // transport that never delivers a Close — generous, since a
        // legitimate unpack of a large archive may produce no channel
        // messages for a while (#886).
        const DRAIN_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
        let mut err = Vec::new();
        let mut saw_close = false;
        loop {
            match tokio::time::timeout(DRAIN_IDLE_TIMEOUT, channel.wait()).await {
                Ok(Some(msg)) => match msg {
                    russh::ChannelMsg::ExtendedData { data, ext: 1 } => {
                        append_daemon_error(&mut err, &data);
                    }
                    russh::ChannelMsg::Eof | russh::ChannelMsg::Close => {
                        saw_close = true;
                    }
                    _ => {}
                },
                Ok(None) => break,
                Err(_) => {
                    anyhow::bail!(
                        "upload drain stalled: no message from daemon for \
                         {DRAIN_IDLE_TIMEOUT:?} (connection may be gone)"
                    );
                }
            }
        }
        if !err.is_empty() {
            anyhow::bail!(
                "daemon failed to unpack {what}s: {}",
                String::from_utf8_lossy(&err)
            );
        }
        if !saw_close {
            anyhow::bail!(
                "upload stream ended unexpectedly: the connection to the daemon \
                 was lost before unpacking completed"
            );
        }
        Ok(())
    }

    /// Opens a session channel for the box `box_id` and requests the
    /// `subsystem` on it, returning the channel once the daemon accepts it.
    ///
    /// `MINIMAL_SESSION_ID` is set on the channel before the request, the
    /// contract the daemon scopes a box's subsystems by (the `sftp` one
    /// refuses a channel without it). A refused request is an error here,
    /// because a bare refusal does not close the channel.
    pub async fn open_box_subsystem(
        &mut self,
        box_id: boxes::BoxId,
        subsystem: &str,
    ) -> Result<russh::Channel<russh::client::Msg>, anyhow::Error> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .with_context(|| format!("open channel for the {subsystem} subsystem"))?;
        send_trace_context(&channel).await;
        // No reply is asked for the env request: the daemon answers each
        // request that wants one, in order, so the first answer on the
        // channel is then the subsystem's.
        channel
            .set_env(false, "MINIMAL_SESSION_ID", box_id.to_string())
            .await
            .context("set MINIMAL_SESSION_ID env")?;
        channel
            .request_subsystem(true, subsystem)
            .await
            .with_context(|| format!("request the {subsystem} subsystem"))?;
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Success) => return Ok(channel),
                Some(russh::ChannelMsg::Failure) => {
                    anyhow::bail!("the daemon refused the {subsystem} subsystem for box {box_id}")
                }
                // Window adjustments and env acks can precede the reply; the
                // daemon sends nothing on the channel before it.
                Some(_) => continue,
                None => anyhow::bail!(
                    "the channel closed before the daemon answered the {subsystem} request"
                ),
            }
        }
    }

    /// Opens the `subsystem` for the box `box_id` as
    /// [`Self::open_box_subsystem`] does, writes `request` and half-closes,
    /// and returns the reply to read line by line.
    ///
    /// This is the shape of the daemon's streaming reads, such as
    /// [`minimald_rpc::READ_EVENTS_SUBSYSTEM`]: one JSON request, then one
    /// JSON update for each line until the daemon ends the stream.
    pub async fn stream_box_subsystem(
        &mut self,
        box_id: boxes::BoxId,
        subsystem: &str,
        request: &[u8],
    ) -> Result<SubsystemLines, anyhow::Error> {
        let channel = self.open_box_subsystem(box_id, subsystem).await?;
        channel
            .data(request)
            .await
            .with_context(|| format!("write the {subsystem} request"))?;
        channel
            .eof()
            .await
            .with_context(|| format!("half-close the {subsystem} request"))?;
        Ok(SubsystemLines {
            channel,
            buf: Vec::new(),
            daemon_error: Vec::new(),
            closed: false,
        })
    }

    /// Reads the events of the box `box_id` (BOX-162): every retained
    /// event, then, with `follow`, each new one until the box is reaped.
    /// Each line of the reply is one JSON [`minimald_rpc::ReadEventsUpdate`].
    pub async fn read_box_events(
        &mut self,
        box_id: boxes::BoxId,
        follow: bool,
    ) -> Result<SubsystemLines, anyhow::Error> {
        let request = minimald_rpc::ReadEventsRequest { id: box_id, follow };
        let body = serde_json_lenient::to_vec(&request).context("serialize the events request")?;
        self.stream_box_subsystem(box_id, minimald_rpc::READ_EVENTS_SUBSYSTEM, &body)
            .await
    }

    /// Opens the file at `path` in the box `box_id` for reading, over the
    /// box's `sftp` subsystem. A stopped or exited box is served from its
    /// retained files (BOX-017). A relative `path` is below the box's home.
    ///
    /// The returned file streams its contents, so a large file is never
    /// held in memory. It keeps the sftp conversation open until it drops.
    ///
    /// # Errors
    ///
    /// [`BoxFileError`] says whether the box's files were not served at
    /// all, or the open of `path` was refused, and why.
    pub async fn open_box_file(
        &mut self,
        box_id: boxes::BoxId,
        path: &str,
    ) -> Result<russh_sftp::client::fs::File, BoxFileError> {
        let channel = self
            .open_box_subsystem(box_id, "sftp")
            .await
            .map_err(BoxFileError::Unavailable)?;
        let sftp = russh_sftp::client::SftpSession::new(channel.into_stream())
            .await
            .context("start the sftp conversation")
            .map_err(BoxFileError::Unavailable)?;
        // The file holds its own reference to the conversation, so dropping
        // `sftp` here does not end it.
        sftp.open(path).await.map_err(|e| match e {
            russh_sftp::client::error::Error::Status(status)
                if status.status_code == russh_sftp::protocol::StatusCode::NoSuchFile =>
            {
                BoxFileError::NotFound
            }
            russh_sftp::client::error::Error::Status(status)
                if status.status_code == russh_sftp::protocol::StatusCode::PermissionDenied =>
            {
                BoxFileError::PermissionDenied
            }
            other => {
                BoxFileError::Refused(anyhow::Error::new(other).context(format!("open {path}")))
            }
        })
    }

    /// Requests the daemon's diagnostic bundle (`min bug`): sends `req` on the
    /// [`minimald_rpc::DIAG_BUNDLE_SUBSYSTEM`] subsystem and collects the
    /// streamed tar+zstd archive, up to `max_bytes`.
    ///
    /// Returns `(bytes, truncated)`. Errors the daemon reports — before or
    /// during streaming — arrive over extended-data stream 1 and become the
    /// `Err` here, discarding any partial bundle; a refused subsystem request
    /// means the daemon predates the RPC.
    ///
    /// Hitting `max_bytes` ends *collection*, not the conversation: the
    /// daemon may already have queued an error behind the frames that tripped
    /// the cap, so the channel is drained for
    /// [`TRUNCATED_DRAIN_GRACE`] — payload discarded, extended data kept —
    /// before returning. That window is deliberately short: a daemon still
    /// streaming a runaway archive cannot be waited out without handing it
    /// the caller's whole deadline, and losing an already-capped bundle to a
    /// timeout is worse than missing a message that had not been sent yet.
    /// So an error the daemon emits *after* the cap trips is not observed.
    pub async fn download_diag_bundle(
        &mut self,
        req: &minimald_rpc::DiagBundleRequest,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, bool), anyhow::Error> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .context("open channel for diagnostic bundle")?;

        send_trace_context(&channel).await;
        channel
            .request_subsystem(true, minimald_rpc::DIAG_BUNDLE_SUBSYSTEM)
            .await
            .context(
                "request DiagBundleTarZst subsystem \
                 (daemon may predate the diagnostics RPC — upgrade minimald)",
            )?;

        let body = serde_json_lenient::to_vec(req).context("serialize diag request")?;
        channel
            .data(&body[..])
            .await
            .context("write diag request")?;
        channel.eof().await.context("half-close diag request")?;

        // Data carries the archive; extended-data stream 1 carries the
        // daemon's error message.
        let mut bundle = Vec::new();
        let mut daemon_error = Vec::new();
        let mut truncated = false;
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => {
                    if bundle.len() + data.len() > max_bytes {
                        bundle.extend_from_slice(&data[..max_bytes - bundle.len()]);
                        truncated = true;
                        break;
                    }
                    bundle.extend_from_slice(&data);
                }
                russh::ChannelMsg::ExtendedData { data, ext: 1 } => {
                    append_daemon_error(&mut daemon_error, &data);
                }
                // The daemon refused the subsystem (`want_reply` failure). A
                // healthy daemon replies `Success` then streams; a refusal
                // means it doesn't serve this RPC — bail now rather than block
                // on `wait()` until the caller's deadline, since a bare refusal
                // doesn't close the channel.
                russh::ChannelMsg::Failure => anyhow::bail!(
                    "daemon refused the {} subsystem — it likely predates the \
                     diagnostics RPC (upgrade minimald)",
                    minimald_rpc::DIAG_BUNDLE_SUBSYSTEM
                ),
                _ => {}
            }
        }

        // The cap stopped the collection loop, but an error the daemon put on
        // the wire before that point may still be queued behind the frames
        // that tripped it. Returning now would drop it and report a corrupt
        // partial archive as a clean truncation. Payload is discarded here —
        // the bundle is already at its cap — and only extended data is kept.
        if truncated {
            let drained = tokio::time::timeout(TRUNCATED_DRAIN_GRACE, async {
                while let Some(msg) = channel.wait().await {
                    if let russh::ChannelMsg::ExtendedData { data, ext: 1 } = msg {
                        append_daemon_error(&mut daemon_error, &data);
                    }
                }
            })
            .await;
            if drained.is_err() {
                tracing::debug!(
                    grace = ?TRUNCATED_DRAIN_GRACE,
                    "daemon still streaming after the diag bundle cap; \
                     stopped waiting for a trailing error"
                );
            }
        }

        // A daemon error can also arrive mid-stream (tar finalization failed
        // after bytes were sent); a partial archive without the error would be
        // a silently corrupt diagnostic.
        if !daemon_error.is_empty() {
            let msg = String::from_utf8_lossy(&daemon_error);
            anyhow::bail!(
                "daemon reported an error{}: {msg}",
                if bundle.is_empty() {
                    ""
                } else {
                    " after streaming a partial bundle"
                }
            );
        }
        if bundle.is_empty() {
            anyhow::bail!("daemon sent no bundle");
        }
        Ok((bundle, truncated))
    }
}

/// Cap on the accumulated daemon error message (extended-data stream 1) a
/// streaming RPC will buffer — shared by the diagnostic-bundle download and
/// the workspace-file upload.
const DAEMON_ERROR_MAX: usize = 64 * 1024;

/// How long [`Client::download_diag_bundle`] keeps reading after the size cap
/// trips, looking for an error the daemon already sent.
///
/// Sized for "already on the wire", not for "will finish streaming": a daemon
/// with gigabytes still to write cannot be drained to completion without
/// spending the caller's entire `--guest-timeout-secs`, which would turn a
/// usable truncated bundle into a total loss.
const TRUNCATED_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Why [`Client::open_box_file`] could not open a file in a box.
#[derive(Debug)]
pub enum BoxFileError {
    /// The box host did not serve the box's files: the box is gone, or the
    /// connection or the sftp conversation failed. The error carries the
    /// detail, for the log.
    Unavailable(anyhow::Error),
    /// The box has no file at the path.
    NotFound,
    /// The box does not let the file be read.
    PermissionDenied,
    /// The box's file server refused the open for another reason. The
    /// error carries the detail, for the log.
    Refused(anyhow::Error),
}

impl std::fmt::Display for BoxFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(e) => write!(f, "the box's files were not served: {e:#}"),
            Self::NotFound => f.write_str("no such file"),
            Self::PermissionDenied => f.write_str("permission denied"),
            Self::Refused(e) => write!(f, "the open was refused: {e:#}"),
        }
    }
}

impl std::error::Error for BoxFileError {}

/// The reply of a subsystem channel, read one line at a time. See
/// [`Client::stream_box_subsystem`].
pub struct SubsystemLines {
    channel: russh::Channel<russh::client::Msg>,
    buf: Vec<u8>,
    daemon_error: Vec<u8>,
    closed: bool,
}

impl SubsystemLines {
    /// The next line of the reply, without its newline, or `None` when the
    /// daemon ended the stream. A last line with no newline is still a
    /// line.
    ///
    /// # Errors
    ///
    /// The daemon's message on extended data when the stream ends with
    /// one, such as the refusal of a request before its first line, and a
    /// line that is not UTF-8.
    pub async fn next_line(&mut self) -> Result<Option<String>, anyhow::Error> {
        loop {
            if let Some(end) = self.buf.iter().position(|b| *b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=end).collect();
                line.pop();
                return String::from_utf8(line)
                    .map(Some)
                    .context("the daemon sent a line that is not UTF-8");
            }
            if self.closed {
                if !self.buf.is_empty() {
                    let line = std::mem::take(&mut self.buf);
                    return String::from_utf8(line)
                        .map(Some)
                        .context("the daemon sent a line that is not UTF-8");
                }
                if !self.daemon_error.is_empty() {
                    let message = String::from_utf8_lossy(&self.daemon_error)
                        .trim()
                        .to_owned();
                    self.daemon_error.clear();
                    anyhow::bail!("{message}");
                }
                return Ok(None);
            }
            match self.channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => self.buf.extend_from_slice(&data),
                Some(russh::ChannelMsg::ExtendedData { data, ext: 1 }) => {
                    append_daemon_error(&mut self.daemon_error, &data);
                }
                Some(russh::ChannelMsg::Close) | None => self.closed = true,
                Some(_) => {}
            }
        }
    }
}

/// Appends `data` to the daemon's error message, bounded: a daemon streaming
/// only extended data must not balloon the CLI past the bound the archive
/// itself respects.
fn append_daemon_error(buf: &mut Vec<u8>, data: &[u8]) {
    let room = DAEMON_ERROR_MAX.saturating_sub(buf.len());
    buf.extend_from_slice(&data[..room.min(data.len())]);
}

/// How much of an undecodable reply the decode error quotes. Generous enough
/// for any oneshot response the daemon actually sends, bounded so a
/// pathological body can't become the whole error message.
const DECODE_EXCERPT_MAX: usize = 1024;

/// Whether an RPC response body is a refusal: an `Errorable::Err` (an object
/// whose only field is a string `error`), or a
/// [`BoxStep::Fault`](boxes::wire::request::BoxStep::Fault), the
/// `SubmitVerdict` reply for an unknown session, a wrong state or a failed
/// resume. `Errorable` is untagged, so the body's shape is the only mark of
/// a refusal a generic caller can read.
fn daemon_refused(body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Refusal {
        #[expect(dead_code, reason = "only the shape is checked")]
        error: String,
    }
    serde_json_lenient::from_slice::<Refusal>(body).is_ok()
        || matches!(
            serde_json_lenient::from_slice::<boxes::wire::request::BoxStep>(body),
            Ok(boxes::wire::request::BoxStep::Fault { .. })
        )
}

/// Context for a response that wouldn't decode, quoting the daemon's reply
/// verbatim.
///
/// The body has to be in the message because serde's own error usually can't
/// name the fault: every `Errorable<T>` response is `#[serde(untagged)]`, and
/// an untagged enum discards its per-variant errors in favour of "data did
/// not match any variant". So when a CLI meets a daemon of another build —
/// the skew a `deny_unknown_fields` response type exists to catch — the error
/// says only that nothing matched, and a bug report can't say which field
/// tripped the guard (#1251). Quoting the reply makes that diagnosable
/// without a live repro.
fn decode_context(rpc: &str, body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let excerpt = match text.char_indices().nth(DECODE_EXCERPT_MAX) {
        Some((cut, _)) => format!("{}… ({} bytes total)", &text[..cut], body.len()),
        None => text.into_owned(),
    };
    format!("decode response for {rpc} (daemon replied: {excerpt})")
}

/// The daemon refused the subsystem request of an RPC: it does not serve
/// that RPC, as a daemon of an older release does not serve one added
/// after it.
#[derive(Debug)]
pub struct RpcNotServed {
    /// The RPC the daemon does not serve.
    pub rpc: &'static str,
}

impl std::fmt::Display for RpcNotServed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the daemon does not serve {}", self.rpc)
    }
}

impl std::error::Error for RpcNotServed {}

/// A daemon reply that did not decode. Its message is [`decode_context`]'s,
/// quoting the reply, and its source is the decoder's error, so the error a
/// person sees reads as it always has. The reply can hold user content (a
/// terminal snapshot, a box record), and the decoder's error can quote a
/// value from it, so neither goes into telemetry: [`span_status_description`]
/// names the RPC, the reply's size and where the decode failed instead.
#[derive(Debug)]
struct UndecodedReply {
    rpc: &'static str,
    bytes: usize,
    message: String,
    source: serde_json_lenient::Error,
}

impl UndecodedReply {
    fn new(rpc: &'static str, body: &[u8], source: serde_json_lenient::Error) -> Self {
        Self {
            rpc,
            bytes: body.len(),
            message: decode_context(rpc, body),
            source,
        }
    }

    /// What a span may say of this failure: no byte of the reply.
    fn summary(&self) -> String {
        let kind = match self.source.classify() {
            serde_json_lenient::error::Category::Io => "an I/O",
            serde_json_lenient::error::Category::Syntax => "a syntax",
            serde_json_lenient::error::Category::Data => "a data",
            serde_json_lenient::error::Category::Eof => "an end-of-input",
        };
        format!(
            "decode response for {}: the daemon's reply ({} bytes) has {kind} error at line {} \
             column {}",
            self.rpc,
            self.bytes,
            self.source.line(),
            self.source.column(),
        )
    }
}

impl std::fmt::Display for UndecodedReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UndecodedReply {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// The text for a failed span's `otel.status_description`: the error chain
/// as `{:#}` prints it, except that a daemon reply that did not decode is
/// named by its RPC, size and fault position and never quoted, nor is the
/// decoder's error under it. A reply can carry user content, and a status
/// description is exported as is (gominimal/minimal#3223). The error itself,
/// what `min` prints, keeps the quote.
#[must_use]
pub fn span_status_description(error: &anyhow::Error) -> String {
    let mut links = Vec::new();
    for link in error.chain() {
        if let Some(reply) = link.downcast_ref::<UndecodedReply>() {
            links.push(reply.summary());
            break;
        }
        links.push(link.to_string());
    }
    links.join(": ")
}

/// The wording, the override, and the placeholder for a daemon too old to
/// report its build all live in the wire crate: the daemon produces the same
/// message when it refuses a `CreateSession` whose `must_match_version` does
/// not name it, and one definition means one sentence.
pub use minimald_rpc::{SKEW_OVERRIDE_VAR, UNVERSIONED_DAEMON, version_skew_message};

/// Whether the operator asked for a skewed pair to be driven anyway.
pub fn skew_override_set() -> bool {
    std::env::var_os(SKEW_OVERRIDE_VAR).is_some_and(|v| !v.is_empty())
}

/// The client-side patches of a loadout contribution as
/// `(host path, sandbox destination)` upload pairs, for
/// [`Client::upload_patches`].
///
/// Collect them *before* the contribution moves into the
/// `ConfigureLoadout` RPC: they land in the final composition whether
/// the response is `Materialized` or `Pending`, so the client is
/// authoritative for them. Every activate path — `min session
/// activate`, `min task run`, the `min dash` create — collects through
/// this one function, then [`dedup_patch_uploads`] before the upload.
#[must_use]
pub fn contribution_patch_uploads(
    contribution: &boxes::wire::request::WireContribution,
) -> Vec<(std::path::PathBuf, paths::SandboxRelPath)> {
    contribution
        .patches
        .iter()
        .map(|p| {
            (
                p.patch.host_path.as_utf8_path().as_std_path().to_path_buf(),
                p.patch.destination.clone(),
            )
        })
        .collect()
}

/// Sort patch upload pairs by sandbox destination and collapse
/// same-destination duplicates. Dedup by destination, not host path:
/// two loadouts may name the same destination, and the composer's
/// post-gate check guarantees such duplicates are exact matches (same
/// source), so collapsing is safe.
pub fn dedup_patch_uploads(patches: &mut Vec<(std::path::PathBuf, paths::SandboxRelPath)>) {
    patches.sort_by(|a, b| a.1.as_str().cmp(b.1.as_str()));
    patches.dedup_by(|a, b| a.1.as_str() == b.1.as_str());
}

/// This CLI's build, to be asserted by an RPC that acts before it replies —
/// today `CreateSessionRequest::must_match_version`.
///
/// `None` under [`SKEW_OVERRIDE_VAR`]: the daemon-side check refuses the call
/// outright, and a refusal is not something the client could downgrade to a
/// warning afterwards. Withholding the assertion is what keeps the override
/// an override.
#[must_use]
pub fn version_assertion() -> Option<String> {
    (!skew_override_set()).then(|| version::VERSION.to_string())
}

/// Refuse to drive a daemon built from a different tree than this CLI, given
/// the build it just reported on a reply the caller was making anyway.
///
/// The RPC surface is versioned by nothing but the two binaries agreeing, and
/// several response types are `#[serde(deny_unknown_fields)]` on purpose (see
/// `FinalizeSessionResponse` in `minimald-rpc` for why that guard is
/// load-bearing). A skewed pair therefore doesn't fail at connect time — it
/// fails *mid-activation*, at `FinalizeSession`, after the session already
/// exists on the daemon, and the activation's own cleanup then destroys it. To
/// the operator every session is created and vanishes at once (#1251).
///
/// `daemon` is `None` when the reply carried no version at all, which means a
/// daemon older than the field — a skew by construction, reported as
/// [`UNVERSIONED_DAEMON`] rather than waved through.
///
/// Costs no round trip: every caller passes a version that came back on an RPC
/// it had to make regardless. Lives in this crate, beside the transport it
/// guards, so the CLI and the `min dash` dashboard — which drives the same
/// create/upload/configure/finalize sequence — gate through one implementation.
pub fn ensure_version_reported(daemon: Option<&str>) -> Result<(), anyhow::Error> {
    if let Some(warning) = version_gate(version::VERSION, daemon, skew_override_set())? {
        eprintln!("warning: {warning}");
    }
    Ok(())
}

/// The decision [`ensure_version_reported`] makes, split from the environment
/// lookup and the printing so the override's semantics are testable without a
/// process-global env var.
///
/// `Ok(None)` is a matching pair, `Ok(Some(warning))` is a skew the operator
/// opted into, `Err` is a refusal.
fn version_gate(
    cli: &str,
    daemon: Option<&str>,
    override_set: bool,
) -> Result<Option<String>, anyhow::Error> {
    let daemon = daemon.unwrap_or(UNVERSIONED_DAEMON);
    let Some(message) = version_skew_message(cli, daemon) else {
        return Ok(None);
    };
    if override_set {
        return Ok(Some(message));
    }
    anyhow::bail!("{message}");
}

/// [`ensure_version_reported`] for a path with no first RPC of its own to
/// carry the assertion: spends a `GetVersion` round trip to learn the build.
///
/// Used by `connect_daemon` in the `minimal` crate, the generic connector that fronts
/// the commands whose first call differs from one to the next. The
/// activation path — the one the round trip actually showed up on — does not
/// come through here; it asserts inside its own `CreateSession`.
pub async fn ensure_version_match(client: &mut Client) -> Result<(), anyhow::Error> {
    use minimald_rpc::GetVersion;
    let daemon = client
        .oneshot_rpc::<GetVersion>(())
        .await
        .context("GetVersion RPC failed")?;
    ensure_version_reported(Some(&daemon.version))
}

/// The host kind the CLI should talk to, given `--provider`.
///
/// The native minimald and minvmd backends now occupy distinct host dirs,
/// so connecting — not just spawning — must pick the right one. macOS is always
/// minvmd-backed regardless of the flag; keying on the compile target keeps the
/// in-guest CLI (Linux, native) and the host CLI (macOS, minvmd) each pointed at
/// the dir their local daemon actually uses.
pub fn client_host_kind(use_minvmd: bool) -> paths::HostKind {
    if use_minvmd || cfg!(target_os = "macos") {
        paths::HostKind::Minvmd
    } else {
        paths::HostKind::Minimald
    }
}

/// The minimal state-dir root the CLI resolves paths under: `--minimal-dir`
/// when set (made absolute), else the platform default.
fn resolve_state_base(
    minimal_dir_override: Option<&std::path::Path>,
) -> std::io::Result<paths::DaemonAbsPath> {
    match minimal_dir_override {
        Some(dir) => {
            let abs = std::path::absolute(dir)?;
            let utf8 = abs
                .to_str()
                .ok_or_else(|| std::io::Error::other("--minimal-dir is not valid UTF-8"))?;
            paths::DaemonAbsPath::try_new(utf8).map_err(std::io::Error::other)
        }
        None => Ok(paths::minimal_state_dir()),
    }
}

/// Adopt any pre-split `providers/local-<N>` dirs into the kind-tagged scheme
/// before the CLI resolves a host dir, so an upgraded client finds an
/// existing instance instead of missing it. Best-effort: a bad `--minimal-dir`
/// is left for the resolve/connect path to report.
pub fn migrate_legacy_host_dirs(minimal_dir_override: Option<&std::path::Path>) {
    if let Ok(base) = resolve_state_base(minimal_dir_override) {
        paths::migrate_legacy_host_dirs(&base);
    }
}

/// Resolve the host dir (`<state dir>/providers/local-<kind>0`) the
/// daemon and CLI agree on: `--minimal-dir` when set, else the default minimal
/// state dir. `use_minvmd` selects the backend's dir (see [`client_host_kind`]).
///
/// This is the default VM ([`paths::DEFAULT_VM_NAME`]); [`vm_name()`] selects the
/// process's VM, so call [`set_vm_name`] first to talk to a named VM.
pub fn resolve_host_dir(
    minimal_dir_override: Option<&std::path::Path>,
    use_minvmd: bool,
) -> std::io::Result<std::path::PathBuf> {
    resolve_host_dir_named(minimal_dir_override, use_minvmd, vm_name())
}

/// [`resolve_host_dir`] for an explicit VM. A named VM nests under its own
/// subdirectory of the host dir (NET-052/NET-054):
/// `<state dir>/providers/local-minvmd0/<name>`; the default VM keeps the
/// host dir itself (NET-053). The native `minimald` backend hosts no VMs,
/// so a named VM is an error there rather than a silent fall-back to the base
/// host dir — a `--vm` that resolves to the default daemon's directory
/// would mean a different VM than the one asked for.
///
/// # Errors
///
/// [`std::io::Error`] with [`paths::Error::InvalidVmName`] when `vm` breaks
/// the naming rule, with a "named VMs need the minvmd provider" message when
/// the backend is native `minimald`, or when `minimal_dir_override` is not
/// usable.
pub fn resolve_host_dir_named(
    minimal_dir_override: Option<&std::path::Path>,
    use_minvmd: bool,
    vm: &str,
) -> std::io::Result<std::path::PathBuf> {
    let base = resolve_state_base(minimal_dir_override)?;
    let kind = client_host_kind(use_minvmd);
    if kind != paths::HostKind::Minvmd && vm != paths::DEFAULT_VM_NAME {
        return Err(std::io::Error::other(
            "named VMs need the minvmd provider (`--provider local-minvmd`); \
             the native local-minimald backend hosts no VMs",
        ));
    }
    let dir = if kind == paths::HostKind::Minvmd {
        paths::host_dir_named(&base, kind, 0, vm).map_err(std::io::Error::other)?
    } else {
        paths::host_dir(&base, kind, 0)
    };
    Ok(dir.as_utf8_path().as_std_path().to_path_buf())
}

/// Resolve the daemon socket path: `<host dir>/ssh.sock`. Each backend
/// serves this endpoint under its own host dir, so `use_minvmd` must select
/// the same backend the daemon was spawned as.
///
/// This is the default VM's socket; a named VM serves its own (see
/// [`resolve_host_dir_named`]).
pub fn resolve_socket_path(
    minimal_dir_override: Option<&std::path::Path>,
    use_minvmd: bool,
) -> std::io::Result<std::path::PathBuf> {
    resolve_socket_path_named(minimal_dir_override, use_minvmd, vm_name())
}

/// [`resolve_socket_path`] for an explicit VM: `<named host dir>/ssh.sock`.
///
/// # Errors
///
/// As [`resolve_host_dir_named`].
pub fn resolve_socket_path_named(
    minimal_dir_override: Option<&std::path::Path>,
    use_minvmd: bool,
    vm: &str,
) -> std::io::Result<std::path::PathBuf> {
    Ok(resolve_host_dir_named(minimal_dir_override, use_minvmd, vm)?.join(paths::SSH_SOCK_FILE))
}

/// One VM's daemon socket with the name that selects it: the pair a client
/// needs to reach one VM's daemon in particular — `--vm` selects it, and a
/// listing (NET-057) or a box-name resolution (NET-058) spans every entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSocket {
    /// The VM's name: [`paths::DEFAULT_VM_NAME`] for the default VM, the
    /// subdirectory's name for a named one.
    pub vm: String,
    /// The socket that VM's daemon serves.
    pub sock: std::path::PathBuf,
}

/// Enumerate every VM's socket on this host, default VM first: the default
/// VM's host dir plus one entry per named VM that has a state dir
/// (NET-052's layout). A VM that is not running is still enumerated — its
/// daemon simply is not answering, which each caller reports its own way —
/// so the set is the host's, not the running half of it.
///
/// The native `minimald` backend hosts no VMs, so it enumerates nothing:
/// callers fall back to [`resolve_socket_path`], the one socket that backend
/// serves (and the path that refuses a named `--vm` there, as it must).
/// Directories whose name breaks the naming rule are skipped rather than
/// reported: the host dir also holds non-VM trappings — `ssh.sock`, the
/// reserved `guest/` payload dir — and a stray must not fail a listing.
///
/// # Errors
///
/// [`std::io::Error`] when `minimal_dir_override` is not usable or the
/// host dir cannot be read. A host dir that does not exist yet
/// (no VM created, ever) is not an error: the default VM is still reported,
/// with a socket nothing serves yet.
pub fn enumerate_vm_sockets(
    minimal_dir_override: Option<&std::path::Path>,
    use_minvmd: bool,
) -> std::io::Result<Vec<VmSocket>> {
    let base = resolve_state_base(minimal_dir_override)?;
    let kind = client_host_kind(use_minvmd);
    if kind != paths::HostKind::Minvmd {
        return Ok(Vec::new());
    }
    let host_dir = paths::host_dir(&base, kind, 0);
    let dir = host_dir.as_utf8_path().as_std_path();
    let mut vms = vec![VmSocket {
        vm: paths::DEFAULT_VM_NAME.to_string(),
        sock: dir.join(paths::SSH_SOCK_FILE),
    }];
    // Deterministic order for the named half: alphabetical, after the
    // default VM's entry, so a resolution that reports the VMs it looked at
    // always reports them in the same order.
    let mut named: Vec<String> = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // No host dir yet: no VM has ever been created on this host.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vms),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        // `default` is the unnamed VM, already first; a name that breaks the
        // rule is not a VM (see the host dir's other trappings).
        if name != paths::DEFAULT_VM_NAME && paths::validate_vm_name(name).is_ok() {
            named.push(name.to_string());
        }
    }
    named.sort_unstable();
    for vm in named {
        vms.push(VmSocket {
            sock: dir.join(&vm).join(paths::SSH_SOCK_FILE),
            vm,
        });
    }
    Ok(vms)
}

/// Sends the process trace context as a `TRACEPARENT` channel env request,
/// or, when this process's telemetry is off ([`telemetry_opted_out`]), the
/// opt-out marker (`MINIMAL_OTEL=off`) and no `TRACEPARENT`. Best-effort
/// and reply-less: trace propagation is a diagnostic aid, and a daemon
/// predating either variable ignores unknown env names anyway.
async fn send_trace_context(channel: &russh::Channel<russh::client::Msg>) {
    use minimald_rpc::trace::{OTEL_ENV, OTEL_OFF, TRACEPARENT_ENV};
    let sent = if telemetry_opted_out() {
        channel.set_env(false, OTEL_ENV, OTEL_OFF).await
    } else {
        channel
            .set_env(false, TRACEPARENT_ENV, trace_context().traceparent())
            .await
    };
    if let Err(error) = sent {
        tracing::debug!(%error, "trace context not sent on the channel");
    }
}

/// Per-probe deadline for the `git` calls [`fill_git_info`] runs: a list
/// response must stay fast even when a session's project sits on a wedged
/// filesystem.
const GIT_PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// Upper bound on concurrent `git` child processes [`fill_git_info`] spawns.
/// `ListSessions` returns every persisted session and session creation has no
/// count limit, so an unbounded probe fan-out could exhaust process resources
/// or degrade CLI/TUI listing.
const MAX_CONCURRENT_GIT_PROBES: usize = 16;

/// Runs `git -C <path> <args...>` under [`GIT_PROBE_TIMEOUT`], returning the
/// trimmed stdout on a clean success and `None` otherwise (not a repo, no git
/// binary, a timeout, or a non-zero exit).
async fn git_probe(path: &Path, args: &[&str]) -> Option<String> {
    let out = tokio::time::timeout(
        GIT_PROBE_TIMEOUT,
        tokio::process::Command::new("git")
            .arg("-C")
            .arg(path)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8(out.stdout).ok()?.trim().to_string())
}

/// Probes the git context of `path` for [`minimald_rpc::GitInfo`]. The branch
/// is read with `symbolic-ref --short HEAD` (falling back to `HEAD` for a
/// detached checkout) because `rev-parse --abbrev-ref HEAD` exits 128 on an
/// unborn `HEAD` and would discard the rest of the metadata; the toplevel and
/// git directory are queried separately. `--absolute-git-dir` (not `--git-dir`)
/// keeps the worktree comparison exact — the relative form prints `.git` when
/// `path` is the toplevel. Anything but a clean success — not a repo, no git
/// binary, a timeout — yields `None`.
///
/// Runs on the host (the CLI/TUI process), not in the daemon: on macOS the
/// daemon lives in the minvmd guest, where the host's project paths do not
/// exist and git is not on PATH, so a daemon-side probe always returns
/// `None`.
pub async fn probe_git_info(path: &Path) -> Option<minimald_rpc::GitInfo> {
    let branch = match git_probe(path, &["symbolic-ref", "--short", "HEAD"]).await {
        Some(branch) if !branch.is_empty() => branch,
        _ => "HEAD".to_string(),
    };
    let toplevel = git_probe(path, &["rev-parse", "--show-toplevel"]).await?;
    let git_dir = git_probe(path, &["rev-parse", "--absolute-git-dir"]).await?;
    let is_worktree = git_dir != format!("{toplevel}/.git");
    Some(minimald_rpc::GitInfo {
        branch,
        repo_root: toplevel,
        is_worktree,
    })
}

/// Fills each entry's `git` field by probing its project path on the host,
/// in parallel, bounded to [`MAX_CONCURRENT_GIT_PROBES`] in-flight probes.
/// Entries without a project path are left as `None`.
pub async fn fill_git_info(entries: &mut [minimald_rpc::ListSessionsEntry]) {
    let mut set = tokio::task::JoinSet::new();
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_GIT_PROBES));
    for (idx, entry) in entries.iter().enumerate() {
        let Some(path) = entry.project_path.as_ref() else {
            continue;
        };
        let path = path.as_utf8_path().as_std_path().to_path_buf();
        let permits = Arc::clone(&permits);
        set.spawn(async move {
            let _permit = permits
                .acquire_owned()
                .await
                .expect("semaphore is never closed");
            (idx, probe_git_info(&path).await)
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok((idx, git)) = res {
            entries[idx].git = git.map(Box::new);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Client, resolve_host_dir, resolve_socket_path};
    use std::path::Path;

    /// An `Errorable::Err` body is a refusal, which marks the RPC's span
    /// failed; a successful response, one with an `error` field among
    /// others, or one whose `error` is not a string is not.
    #[test]
    fn an_errorable_err_body_is_a_refusal() {
        use minimald_rpc::Errorable;
        let err: Errorable<String> = Errorable::Err {
            error: "the daemon is shutting down".to_owned(),
        };
        assert!(super::daemon_refused(
            &serde_json_lenient::to_vec(&err).unwrap()
        ));
        assert!(!super::daemon_refused(
            br#"{"version":"v","long_version":"v","stdlib_version":"s"}"#
        ));
        assert!(!super::daemon_refused(br#"{"error":"x","id":1}"#));
        assert!(!super::daemon_refused(br#"{"error":null}"#));
        assert!(!super::daemon_refused(b"null"));
    }

    /// A `SubmitVerdict` fault is a refusal too, though it decodes as
    /// `Errorable::Ok`; a materialized step is not.
    #[test]
    fn a_submit_verdict_fault_is_a_refusal() {
        use boxes::wire::{errors::WireError, request::BoxStep};
        use minimald_rpc::Errorable;
        let fault: Errorable<BoxStep> = Errorable::Ok(BoxStep::Fault {
            error: WireError::UnknownSessionId,
        });
        assert!(super::daemon_refused(
            &serde_json_lenient::to_vec(&fault).unwrap()
        ));
        let done: Errorable<BoxStep> = Errorable::Ok(BoxStep::Materialized {
            id: boxes::SessionId::parse_str("00000000-0000-0000-0000-000000000001").unwrap(),
        });
        assert!(!super::daemon_refused(
            &serde_json_lenient::to_vec(&done).unwrap()
        ));
    }

    /// The daemon-error accumulator is bounded: a daemon that sprays extended
    /// data on stream 1 (during a diagnostic download or a workspace upload)
    /// must not be able to grow the client's buffer past the cap.
    #[test]
    fn append_daemon_error_is_capped() {
        let mut buf = Vec::new();
        let chunk = vec![b'x'; 8 * 1024];
        for _ in 0..64 {
            super::append_daemon_error(&mut buf, &chunk);
        }
        assert_eq!(buf.len(), super::DAEMON_ERROR_MAX);
    }

    /// A daemon of another build answering `FinalizeSession` in a shape this
    /// CLI's wire types reject must produce an error that names the offending
    /// field. `Errorable` is untagged, so serde alone only says "no variant
    /// matched" — the reply itself is what makes the skew diagnosable (#1251).
    #[test]
    fn decode_errors_quote_the_daemon_reply() {
        use anyhow::Context as _;

        let body = br#"{"activate_hooks":[],"finalized_at":"2026-08-21T00:00:00Z"}"#;
        let err = serde_json_lenient::from_slice::<
            minimald_rpc::Errorable<minimald_rpc::FinalizeSessionResponse>,
        >(body)
        .with_context(|| super::decode_context("FinalizeSession", body))
        .unwrap_err();

        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("finalized_at"),
            "the reply must be quoted so the tripping field is identifiable, got: {rendered}"
        );
    }

    /// A reply that does not decode is quoted in the error a person sees,
    /// but a span's status description names only the RPC, the reply's size
    /// and where the decode failed, under any context added above it: the
    /// reply, here a terminal line, can be user content, and the decoder's
    /// own error quotes the value it rejected (gominimal/minimal#3223).
    #[test]
    fn a_span_status_never_quotes_an_undecodable_reply() {
        use anyhow::Context as _;

        // A terminal line where a count was expected: the decoder's error
        // quotes the string it rejected.
        let body = br#""$ export TOKEN=hunter2""#;
        let source = serde_json_lenient::from_slice::<u32>(body).unwrap_err();
        assert!(source.to_string().contains("hunter2"), "{source}");
        let err = Err::<(), _>(super::UndecodedReply::new("GetSessionScreen", body, source))
            .context("read the session's screen")
            .unwrap_err();

        assert!(format!("{err:#}").contains("hunter2"), "{err:#}");
        let status = super::span_status_description(&err);
        assert!(!status.contains("hunter2"), "{status}");
        let expected = format!(
            "read the session's screen: decode response for GetSessionScreen: the daemon's \
             reply ({} bytes) has a data error at line 1 column ",
            body.len()
        );
        assert!(status.starts_with(&expected), "{status}");

        // Any other error reads as `{:#}` prints it.
        let other = anyhow::anyhow!("connection reset").context("open channel for X");
        assert_eq!(super::span_status_description(&other), format!("{other:#}"));
    }

    /// A pathological body is quoted, but bounded — the excerpt must not
    /// become the whole error message.
    #[test]
    fn decode_context_bounds_the_excerpt() {
        let body = vec![b'x'; 8 * 1024];
        let msg = super::decode_context("Whatever", &body);
        assert!(
            msg.len() < body.len(),
            "excerpt was not bounded: {}",
            msg.len()
        );
        assert!(
            msg.contains("8192 bytes total"),
            "missing the full size: {msg}"
        );
    }

    #[test]
    fn socket_path_honors_override() {
        let sock = resolve_socket_path(Some(Path::new("/tmp/minimal-test")), false).unwrap();
        assert_eq!(
            sock,
            Path::new("/tmp/minimal-test/providers/local-minimald0/ssh.sock")
        );
    }

    #[test]
    fn socket_path_selects_the_minvmd_dir() {
        let sock = resolve_socket_path(Some(Path::new("/tmp/minimal-test")), true).unwrap();
        assert_eq!(
            sock,
            Path::new("/tmp/minimal-test/providers/local-minvmd0/ssh.sock")
        );
    }

    /// A named VM must resolve to its own host dir and socket under a
    /// per-name subdirectory (NET-052/NET-054).
    #[test]
    fn named_vm_gets_its_own_dir_and_socket() {
        let dir =
            super::resolve_host_dir_named(Some(Path::new("/tmp/minimal-test")), true, "alpha")
                .unwrap();
        assert_eq!(
            dir,
            Path::new("/tmp/minimal-test/providers/local-minvmd0/alpha")
        );

        let sock =
            super::resolve_socket_path_named(Some(Path::new("/tmp/minimal-test")), true, "alpha")
                .unwrap();
        assert_eq!(
            sock,
            Path::new("/tmp/minimal-test/providers/local-minvmd0/alpha/ssh.sock")
        );
    }

    /// The default VM's paths must be byte-for-byte unchanged, whether the name
    /// is spelled `default` or left unset (NET-053).
    #[test]
    fn default_vm_paths_are_unchanged() {
        let base = Path::new("/tmp/minimal-test/providers/local-minvmd0");
        for name in [None, Some("default")] {
            let dir = super::resolve_host_dir_named(
                Some(Path::new("/tmp/minimal-test")),
                true,
                name.unwrap_or("default"),
            )
            .unwrap();
            assert_eq!(dir, base);
            let sock = super::resolve_socket_path_named(
                Some(Path::new("/tmp/minimal-test")),
                true,
                name.unwrap_or("default"),
            )
            .unwrap();
            assert_eq!(sock, base.join("ssh.sock"));
        }
    }

    /// The native `minimald` backend hosts no VMs, so a named VM must be
    /// refused there rather than silently resolved to the base host dir:
    /// `min --vm alpha` against the native backend would otherwise talk to
    /// the default daemon while claiming to talk to alpha. The default VM
    /// still resolves — it is the only VM that backend has.
    ///
    /// Linux-only: `client_host_kind` forces Minvmd on macOS, so a
    /// `false` there is not the native backend.
    #[cfg(target_os = "linux")]
    #[test]
    fn native_backend_refuses_a_named_vm() {
        let err =
            super::resolve_host_dir_named(Some(Path::new("/tmp/minimal-test")), false, "alpha")
                .expect_err("a named VM on the native backend must be refused");
        assert!(
            err.to_string()
                .contains("named VMs need the minvmd provider"),
            "the refusal must say what a named VM needs: {err}"
        );

        assert_eq!(
            super::resolve_host_dir_named(
                Some(Path::new("/tmp/minimal-test")),
                false,
                paths::DEFAULT_VM_NAME,
            )
            .unwrap(),
            Path::new("/tmp/minimal-test/providers/local-minimald0")
        );
    }

    /// A VM name outside the allowlist must be refused, not resolved to a
    /// directory outside the host dir; the refusal states the rule.
    #[test]
    fn vm_name_must_fit_the_allowlist() {
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "../sibling",
            "a b",
            "Alpha",
            "-alpha",
            "guest",
        ] {
            let err =
                super::resolve_host_dir_named(Some(Path::new("/tmp/minimal-test")), true, name)
                    .unwrap_err();
            assert!(
                err.to_string().contains("invalid VM name"),
                "name {name:?} must be rejected as invalid, got: {err}"
            );
        }
        assert!(super::set_vm_name("a/b").is_err());
    }

    /// `--vm` published at dispatch must steer every default-arg resolve this
    /// process makes (NET-052). The global is process-wide and first-call-wins,
    /// so the assertion runs in a spawned copy of this test binary: under
    /// plain `cargo test` the crate's tests share one process, and a global
    /// set in this test would leak into the default-VM tests above (nextest
    /// isolates per test, but the crate must pass under both).
    #[test]
    fn set_vm_name_steers_the_default_resolvers() {
        const CHILD: &str = "MINIMAL_CLIENT_VM_STEER_CHILD";
        if std::env::var_os(CHILD).is_some() {
            // The child, whose process-global starts unset: the assertion.
            super::set_vm_name("alpha").unwrap();
            assert_eq!(super::vm_name(), "alpha");
            let dir = resolve_host_dir(Some(Path::new("/tmp/minimal-test")), true).unwrap();
            assert_eq!(
                dir,
                Path::new("/tmp/minimal-test/providers/local-minvmd0/alpha")
            );
            let sock = resolve_socket_path(Some(Path::new("/tmp/minimal-test")), true).unwrap();
            assert_eq!(
                sock,
                Path::new("/tmp/minimal-test/providers/local-minvmd0/alpha/ssh.sock")
            );
            return;
        }
        // The parent: re-run just this test in a child process carrying the
        // marker, so the global is set — and stays — in the child alone.
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("set_vm_name_steers_the_default_resolvers")
            .env(CHILD, "1")
            .output()
            .expect("spawning the test binary for the steering assertion");
        assert!(
            out.status.success(),
            "the steering assertion failed in the child:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A socket that accepts but never speaks SSH — a wedged guest behind
    /// libkrun's always-accepting bridge — must fail at the handshake deadline
    /// instead of blocking the CLI forever (#730).
    #[tokio::test(start_paused = true)]
    async fn connect_fails_at_the_handshake_deadline_on_a_mute_listener() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("mute.sock");
        let _listener = tokio::net::UnixListener::bind(&sock).unwrap();

        // `start_paused` auto-advances time while nothing is runnable, so the
        // deadline elapses in virtual time — the test does not wait it out.
        let err = Client::connect(&sock).await.map(|_| ()).unwrap_err();
        assert!(
            err.to_string().contains("SSH handshake timed out"),
            "expected a handshake-deadline error, got: {err:#}"
        );
    }

    /// The gate's three outcomes, off a version a reply already carried:
    /// matching builds cost nothing, a differing build is refused with the
    /// skew message, and the override downgrades that refusal to a warning
    /// the caller prints.
    #[test]
    fn the_gate_passes_a_match_refuses_a_skew_and_warns_under_the_override() {
        if let Some(warning) =
            super::version_gate("0.6.0", Some("0.6.0"), false).expect("a matching pair must pass")
        {
            panic!("a matching pair must not warn: {warning}");
        }

        let err = super::version_gate("0.6.0", Some("0.5.0"), false)
            .expect_err("a differing build must be refused")
            .to_string();
        assert!(err.contains("0.6.0") && err.contains("0.5.0"), "got: {err}");
        assert!(
            err.contains("min host stop <host>"),
            "missing the recovery: {err}"
        );
        assert!(
            err.contains(super::SKEW_OVERRIDE_VAR),
            "missing the override: {err}"
        );

        let warning = super::version_gate("0.6.0", Some("0.5.0"), true)
            .expect("the override must let the operator proceed")
            .expect("the override still warns");
        assert_eq!(warning, err);
    }

    /// A reply carrying no version at all comes from a daemon built before the
    /// piggybacked handshake existed, which makes it a different build by
    /// construction. It must be refused, and named — not waved through as an
    /// unknown.
    #[test]
    fn a_reply_without_a_version_is_a_skew_not_an_unknown() {
        let err = super::version_gate("0.6.0", None, false)
            .expect_err("an unversioned daemon must be refused")
            .to_string();
        assert!(
            err.contains(super::UNVERSIONED_DAEMON),
            "the daemon must be named, got: {err}"
        );
        assert!(
            err.contains("min host stop <host>"),
            "missing the recovery: {err}"
        );

        super::version_gate("0.6.0", None, true)
            .expect("the override must let the operator proceed")
            .expect("the override still warns");
    }

    /// The assertion this CLI puts on a `CreateSession` is its own build —
    /// except under the override, where it must be withheld entirely: the
    /// daemon-side check refuses the call outright, and a refusal is not
    /// something the client could downgrade to a warning after the fact.
    #[test]
    fn the_override_withholds_the_assertion_rather_than_softening_it() {
        // `version_assertion` reads the process environment, so exercise the
        // decision it encodes rather than racing other tests over an env var.
        let assertion = |override_set: bool| (!override_set).then(|| version::VERSION.to_string());
        assert_eq!(assertion(false).as_deref(), Some(version::VERSION));
        assert_eq!(assertion(true), None);
    }

    /// `probe_git_info` answers branch and toplevel for a plain repo, the
    /// worktree flag for a linked worktree, and `None` for a non-repo
    /// directory. Skipped where no git binary exists.
    #[tokio::test]
    async fn probe_git_info_reports_branch_toplevel_and_worktree() {
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("skipping: no git binary in this environment");
            return;
        }

        let repo = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(repo.path())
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
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-b", "main"]);
        git(&["commit", "--allow-empty", "-m", "initial"]);
        let wt_parent = tempfile::tempdir().unwrap();
        let wt_path = wt_parent.path().join("wt");
        git(&[
            "worktree",
            "add",
            "-b",
            "feature",
            wt_path.to_str().unwrap(),
        ]);
        let plain = tempfile::tempdir().unwrap();

        // `--show-toplevel` canonicalizes; tempdir paths may pass through
        // symlinks (/var → /private/var on macOS).
        let repo_root = std::fs::canonicalize(repo.path()).unwrap();
        let repo_info = super::probe_git_info(repo.path())
            .await
            .expect("repo must have git info");
        assert_eq!(repo_info.branch, "main");
        assert_eq!(
            std::fs::canonicalize(&repo_info.repo_root).unwrap(),
            repo_root
        );
        assert!(!repo_info.is_worktree);

        let wt_info = super::probe_git_info(&wt_path)
            .await
            .expect("worktree must have git info");
        assert_eq!(wt_info.branch, "feature");
        assert!(wt_info.is_worktree, "linked worktree must be flagged");

        // Detach the non-repo fixture from any enclosing worktree:
        // `tempfile::tempdir` may land under a Git worktree (e.g. a
        // repo-scoped TMPDIR), and `git -C` would then discover the enclosing
        // repository and return `Some`. Ceiling discovery at `plain` itself so
        // the probe sees a non-repository.
        let plain_ceiling = plain.path().to_str().unwrap().to_string();
        let prev_ceiling = std::env::var_os("GIT_CEILING_DIRECTORIES");
        unsafe { std::env::set_var("GIT_CEILING_DIRECTORIES", &plain_ceiling) };
        let plain_probe = super::probe_git_info(plain.path()).await;
        match prev_ceiling {
            Some(v) => unsafe { std::env::set_var("GIT_CEILING_DIRECTORIES", v) },
            None => unsafe { std::env::remove_var("GIT_CEILING_DIRECTORIES") },
        }
        assert_eq!(plain_probe, None, "non-repo must probe to None");
    }

    /// Enumerating the host's VMs covers the default VM plus every named one
    /// with a state dir — default first, the rest alphabetical — and skips the
    /// trappings a host dir also holds (NET-057 lists across every entry
    /// this returns; NET-058's resolution probes them).
    #[test]
    fn enumerates_the_default_vm_then_every_named_one() {
        let base = tempfile::tempdir().unwrap();
        let host_dir = base.path().join("providers").join("local-minvmd0");
        for vm in ["beta", "alpha"] {
            std::fs::create_dir_all(host_dir.join(vm)).unwrap();
        }
        // The host dir's own trappings: a socket file and a reserved,
        // non-VM directory. Neither is a VM, and neither must fail the
        // enumeration.
        std::fs::write(host_dir.join("ssh.sock"), b"").unwrap();
        std::fs::create_dir_all(host_dir.join("guest")).unwrap();

        let vms = super::enumerate_vm_sockets(Some(base.path()), true).unwrap();
        assert_eq!(
            vms,
            vec![
                super::VmSocket {
                    vm: "default".to_string(),
                    sock: host_dir.join("ssh.sock"),
                },
                super::VmSocket {
                    vm: "alpha".to_string(),
                    sock: host_dir.join("alpha").join("ssh.sock"),
                },
                super::VmSocket {
                    vm: "beta".to_string(),
                    sock: host_dir.join("beta").join("ssh.sock"),
                },
            ]
        );
    }

    /// A host with no host dir yet still enumerates the default VM: a
    /// socket nothing serves yet is a valid probe, not an error — the host's
    /// set is enumerated, not the running half of it.
    #[test]
    fn a_host_with_no_host_dir_still_lists_the_default_vm() {
        let base = tempfile::tempdir().unwrap();
        let vms = super::enumerate_vm_sockets(Some(base.path()), true).unwrap();
        assert_eq!(
            vms,
            vec![super::VmSocket {
                vm: paths::DEFAULT_VM_NAME.to_string(),
                sock: base
                    .path()
                    .join("providers")
                    .join("local-minvmd0")
                    .join("ssh.sock"),
            }]
        );
    }

    /// The native `minimald` backend hosts no VMs, so it enumerates nothing:
    /// callers fall back to the one socket that backend serves. (Linux-only,
    /// as [`super::native_backend_refuses_a_named_vm`]: `client_host_kind`
    /// forces the minvmd kind on macOS, so a `false` there is not the native
    /// backend.)
    #[cfg(target_os = "linux")]
    #[test]
    fn the_native_backend_enumerates_no_vms() {
        let base = tempfile::tempdir().unwrap();
        assert!(
            super::enumerate_vm_sockets(Some(base.path()), false)
                .unwrap()
                .is_empty()
        );
    }

    /// An initialized repository with an unborn `HEAD` (no commits yet) still
    /// reports its branch, toplevel, and git dir: the branch probe reads
    /// `symbolic-ref --short HEAD` (which resolves even before the first
    /// commit) instead of failing the whole probe on `rev-parse --abbrev-ref
    /// HEAD`'s exit 128. Skipped where no git binary exists.
    #[tokio::test]
    async fn probe_git_info_reports_an_unborn_repository() {
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("skipping: no git binary in this environment");
            return;
        }

        let repo = tempfile::tempdir().unwrap();
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "init",
                "-b",
                "main",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git init failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let info = super::probe_git_info(repo.path())
            .await
            .expect("unborn repo must have git info");
        assert_eq!(info.branch, "main");
        assert!(!info.is_worktree);
        assert_eq!(
            std::fs::canonicalize(&info.repo_root).unwrap(),
            std::fs::canonicalize(repo.path()).unwrap()
        );
    }

    /// A wire patch from a user loadout, as `compose_user_contribution`
    /// emits one.
    fn wire_patch(host: &str, dest: &str) -> boxes::wire::primitives::WireSessionPatch {
        boxes::wire::primitives::WireSessionPatch {
            patch: boxes::wire::primitives::WireResolvedPatch {
                host_path: paths::HostAbsPath::try_new(host).unwrap(),
                destination: paths::SandboxRelPath::try_new(dest).unwrap(),
            },
            source: boxes::wire::primitives::WireSource::UserLoadout {
                name: "dev".to_string(),
            },
        }
    }

    /// The shared collection every activate path uploads from: each wire
    /// patch maps to its `(host path, sandbox destination)` pair, the pairs
    /// sort by destination, and same-destination duplicates collapse. A
    /// composition without patches collects nothing, so its upload is a
    /// no-op.
    #[test]
    fn patch_uploads_map_sort_and_dedup_by_destination() {
        let contribution = boxes::wire::request::WireContribution {
            patches: vec![
                wire_patch("/tmp/first.patch", "zeta/first.patch"),
                wire_patch("/tmp/second.patch", "alpha/second.patch"),
                wire_patch("/tmp/third.patch", "alpha/second.patch"),
            ],
            ..Default::default()
        };
        let mut patches = super::contribution_patch_uploads(&contribution);
        super::dedup_patch_uploads(&mut patches);
        assert_eq!(
            patches,
            vec![
                (
                    std::path::PathBuf::from("/tmp/second.patch"),
                    paths::SandboxRelPath::try_new("alpha/second.patch").unwrap(),
                ),
                (
                    std::path::PathBuf::from("/tmp/first.patch"),
                    paths::SandboxRelPath::try_new("zeta/first.patch").unwrap(),
                ),
            ],
            "sorted by destination, duplicates collapsed"
        );
        assert!(
            super::contribution_patch_uploads(&boxes::wire::request::WireContribution::default())
                .is_empty(),
            "a patchless composition uploads nothing"
        );
    }
}

#[cfg(test)]
mod opt_out_tests {
    use std::sync::{Arc, Mutex};

    /// A stand-in daemon that records what each channel open and request
    /// carries, accepts everything, and ends every subsystem channel at
    /// once (the client's RPC then fails to decode, which is not the point).
    #[derive(Clone, Default)]
    struct Recorder {
        env: Arc<Mutex<Vec<(String, String)>>>,
        originators: Arc<Mutex<Vec<String>>>,
    }

    impl russh::server::Handler for Recorder {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn env_request(
            &mut self,
            id: russh::ChannelId,
            name: &str,
            value: &str,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            self.env
                .lock()
                .unwrap()
                .push((name.to_owned(), value.to_owned()));
            session.channel_success(id)?;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            id: russh::ChannelId,
            _: &str,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(id)?;
            session.eof(id)?;
            session.close(id)?;
            Ok(())
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            _: russh::Channel<russh::server::Msg>,
            _: &str,
            _: u32,
            originator_address: &str,
            _: u32,
            reply: russh::server::ChannelOpenHandle,
            _: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            self.originators
                .lock()
                .unwrap()
                .push(originator_address.to_owned());
            reply.accept().await;
            Ok(())
        }
    }

    /// One RPC and one direct-tcpip open against the recorder, through the
    /// real client; returns the channel env requests and the originator
    /// addresses it sent.
    async fn drive(sock: &std::path::Path) {
        let mut client = super::Client::connect(sock).await.unwrap();
        // The recorder ends the RPC channel unanswered and accepts the
        // forward: neither outcome is the point, what was sent is.
        drop(client.oneshot_rpc::<minimald_rpc::GetVersion>(()).await);
        drop(client.open_direct_tcpip("127.0.0.1", 8080).await);
        drop(client);
    }

    /// With the process's telemetry off (`DO_NOT_TRACK`, no opt-in, or
    /// `OTEL_SDK_DISABLED`: the CLI's one decision), every channel to the
    /// daemon carries `MINIMAL_OTEL=off` and no `TRACEPARENT`, and a
    /// forward's open carries the same marker as its originator. With it
    /// on, the `TRACEPARENT` goes and no marker. Both run here in order on
    /// the process-wide flag, so this is the one test that sets it.
    #[tokio::test]
    async fn do_not_track_sends_the_opt_out_and_no_traceparent() {
        let key = russh::keys::PrivateKey::random(
            &mut russh::keys::key::safe_rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let config = Arc::new(russh::server::Config {
            keys: vec![key],
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            ..Default::default()
        });
        let dir = tempfile::Builder::new()
            .prefix("mcot")
            .tempdir_in("/tmp")
            .unwrap();
        let sock = dir.path().join("ssh.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let recorder = Recorder::default();
        let server = {
            let (config, recorder) = (config.clone(), recorder.clone());
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let (config, recorder) = (config.clone(), recorder.clone());
                    tokio::spawn(async move {
                        if let Ok(session) =
                            russh::server::run_stream(config, stream, recorder).await
                        {
                            drop(session.await);
                        }
                    });
                }
            })
        };
        let env = |r: &Recorder| r.env.lock().unwrap().clone();
        let originators = |r: &Recorder| r.originators.lock().unwrap().clone();

        super::set_telemetry_opted_out(true);
        drive(&sock).await;
        let sent = env(&recorder);
        assert!(
            sent.iter()
                .any(|(k, v)| k == minimald_rpc::trace::OTEL_ENV
                    && v == minimald_rpc::trace::OTEL_OFF),
            "the opt-out marker was sent: {sent:?}"
        );
        assert!(
            !sent
                .iter()
                .any(|(k, _)| k == minimald_rpc::trace::TRACEPARENT_ENV),
            "and no TRACEPARENT: {sent:?}"
        );
        assert_eq!(
            originators(&recorder),
            [minimald_rpc::trace::OTEL_OFF_ORIGINATOR.to_owned()],
            "the forward's originator is the marker"
        );

        recorder.env.lock().unwrap().clear();
        recorder.originators.lock().unwrap().clear();
        super::set_telemetry_opted_out(false);
        drive(&sock).await;
        let sent = env(&recorder);
        let tp = super::trace_context().traceparent();
        assert!(
            sent.iter()
                .any(|(k, v)| k == minimald_rpc::trace::TRACEPARENT_ENV && *v == tp),
            "with telemetry on the TRACEPARENT is sent: {sent:?}"
        );
        assert!(
            !sent.iter().any(|(k, _)| k == minimald_rpc::trace::OTEL_ENV),
            "and no marker: {sent:?}"
        );
        assert_eq!(originators(&recorder), [tp]);

        // The OpenSSH attach path picks the same one variable.
        super::set_telemetry_opted_out(true);
        assert_eq!(
            super::attach::trace_env(),
            (
                minimald_rpc::trace::OTEL_ENV,
                minimald_rpc::trace::OTEL_OFF.to_owned()
            )
        );
        super::set_telemetry_opted_out(false);
        assert_eq!(
            super::attach::trace_env(),
            (
                minimald_rpc::trace::TRACEPARENT_ENV,
                super::trace_context().traceparent()
            )
        );
        server.abort();
    }
}

#[cfg(test)]
mod subsystem_tests {
    use std::sync::{Arc, Mutex};

    /// A stand-in daemon for a box's subsystem: it records the env and the
    /// request each channel carries, and answers once the request is
    /// half-closed. `split` is refused, `refuse` answers with only an
    /// extended-data message, and any other subsystem echoes the request,
    /// then a reply split across frames in the middle of a line.
    #[derive(Clone, Default)]
    struct LineServer {
        env: Arc<Mutex<Vec<(String, String)>>>,
        request: Arc<Mutex<Vec<u8>>>,
        subsystem: Arc<Mutex<String>>,
    }

    impl russh::server::Handler for LineServer {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn env_request(
            &mut self,
            id: russh::ChannelId,
            name: &str,
            value: &str,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            self.env
                .lock()
                .unwrap()
                .push((name.to_owned(), value.to_owned()));
            session.channel_success(id)?;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            id: russh::ChannelId,
            name: &str,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            name.clone_into(&mut self.subsystem.lock().unwrap());
            if name == "split" {
                session.channel_failure(id)?;
            } else {
                session.channel_success(id)?;
            }
            Ok(())
        }

        async fn data(
            &mut self,
            _: russh::ChannelId,
            data: &[u8],
            _: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            self.request.lock().unwrap().extend_from_slice(data);
            Ok(())
        }

        async fn channel_eof(
            &mut self,
            id: russh::ChannelId,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            if self.subsystem.lock().unwrap().as_str() == "refuse" {
                session.extended_data(id, 1, "no box has this id\n".as_bytes().to_vec())?;
            } else {
                let mut echo = self.request.lock().unwrap().clone();
                echo.push(b'\n');
                session.data(id, echo)?;
                session.data(id, b"first li".to_vec())?;
                session.data(id, b"ne\nsecond line\nlast".to_vec())?;
                session.eof(id)?;
            }
            session.close(id)?;
            Ok(())
        }
    }

    async fn serve(dir: &std::path::Path, server: LineServer) -> std::path::PathBuf {
        let key = russh::keys::PrivateKey::random(
            &mut russh::keys::key::safe_rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let config = Arc::new(russh::server::Config {
            keys: vec![key],
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            ..Default::default()
        });
        let sock = dir.join("ssh.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (config, server) = (config.clone(), server.clone());
                tokio::spawn(async move {
                    if let Ok(session) = russh::server::run_stream(config, stream, server).await {
                        drop(session.await);
                    }
                });
            }
        });
        sock
    }

    /// The box's subsystem channel carries `MINIMAL_SESSION_ID`, sends the
    /// request whole, and gives back each line of the reply once, however
    /// the daemon split it into frames, then `None`. A refusal of the
    /// subsystem, and a stream that ends with only the daemon's message,
    /// are errors that say so.
    #[tokio::test]
    async fn session_subsystem_channel_streams_reply_lines() {
        let dir = tempfile::Builder::new()
            .prefix("mcsl")
            .tempdir_in("/tmp")
            .unwrap();
        let server = LineServer::default();
        let sock = serve(dir.path(), server.clone()).await;
        let mut client = super::Client::connect(&sock).await.unwrap();
        let id = boxes::SessionId::parse_str("019f8ab5-27ba-7260-a03c-3914b9595a1a").unwrap();

        let mut lines = client
            .stream_box_subsystem(id, "lines", br#"{"follow":true}"#)
            .await
            .unwrap();
        let mut read = Vec::new();
        while let Some(line) = lines.next_line().await.unwrap() {
            read.push(line);
        }
        assert_eq!(
            read,
            [r#"{"follow":true}"#, "first line", "second line", "last"]
        );
        assert!(
            server
                .env
                .lock()
                .unwrap()
                .contains(&("MINIMAL_SESSION_ID".to_owned(), id.to_string())),
            "the channel names the box"
        );
        assert_eq!(server.subsystem.lock().unwrap().as_str(), "lines");

        let refused = client.stream_box_subsystem(id, "split", b"{}").await;
        let err = refused.err().expect("a refused subsystem is an error");
        assert!(
            format!("{err:#}").contains("refused the split subsystem"),
            "{err:#}"
        );

        let mut lines = client
            .stream_box_subsystem(id, "refuse", b"{}")
            .await
            .unwrap();
        let err = lines.next_line().await.expect_err("the daemon's message");
        assert_eq!(err.to_string(), "no box has this id");
    }
}

#[cfg(test)]
mod rpc_status_tests {
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::SubscriberExt as _;

    /// What the stand-in daemon does once the client has sent its request.
    #[derive(Clone)]
    enum Reply {
        /// Answer with this body and close the channel.
        Body(Vec<u8>),
        /// Never answer.
        Hang,
    }

    /// A stand-in daemon that accepts everything and answers every RPC with
    /// the reply the test set last.
    #[derive(Clone)]
    struct Replier(Arc<Mutex<Reply>>);

    impl russh::server::Handler for Replier {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            id: russh::ChannelId,
            _: &str,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(id)?;
            Ok(())
        }

        async fn channel_eof(
            &mut self,
            id: russh::ChannelId,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            let reply = self.0.lock().unwrap().clone();
            if let Reply::Body(body) = reply {
                session.data(id, body)?;
                session.eof(id)?;
                session.close(id)?;
            }
            Ok(())
        }
    }

    /// Records each `client.rpc` span's `otel.status_code` and
    /// `otel.status_description`, each kept apart, in the order the spans
    /// are created.
    #[derive(Clone, Default)]
    struct Statuses(Arc<Mutex<StatusLog>>);

    /// One span's status as recorded: its code and its description.
    #[derive(Clone, Debug, Default, PartialEq)]
    struct Status {
        code: Option<String>,
        description: Option<String>,
    }

    impl Status {
        /// The status of a failed span that says `why`.
        fn error(why: &str) -> Self {
            Status {
                code: Some("ERROR".to_owned()),
                description: Some(why.to_owned()),
            }
        }
    }

    #[derive(Default)]
    struct StatusLog {
        statuses: Vec<Status>,
        /// The index in `statuses` of each open `client.rpc` span, by id.
        by_id: std::collections::HashMap<u64, usize>,
    }

    impl tracing::field::Visit for Status {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            match field.name() {
                "otel.status_code" => self.code = Some(value.to_owned()),
                "otel.status_description" => self.description = Some(value.to_owned()),
                _ => {}
            }
        }

        fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Statuses {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            id: &tracing::span::Id,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if attrs.metadata().name() == "client.rpc" {
                let mut log = self.0.lock().unwrap();
                let at = log.statuses.len();
                log.statuses.push(Status::default());
                log.by_id.insert(id.into_u64(), at);
            }
        }

        fn on_record(
            &self,
            id: &tracing::span::Id,
            values: &tracing::span::Record<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut recorded = Status::default();
            values.record(&mut recorded);
            let mut log = self.0.lock().unwrap();
            if let Some(&at) = log.by_id.get(&id.into_u64()) {
                let status = &mut log.statuses[at];
                if recorded.code.is_some() {
                    status.code = recorded.code;
                }
                if recorded.description.is_some() {
                    status.description = recorded.description;
                }
            }
        }
    }

    /// A `client.rpc` span carries the ERROR status when the daemon refuses
    /// the call (`Errorable::Err` or a `SubmitVerdict` fault), when the
    /// reply does not decode, and when the call times out, and its status
    /// description says which (gominimal/minimal#3223): a refusal says the
    /// daemon refused, a failure carries the error the caller gets. A
    /// successful reply sets neither.
    #[tokio::test(flavor = "current_thread")]
    async fn a_refused_failed_or_timed_out_rpc_marks_its_span() {
        use boxes::wire::{errors::WireError, request::BoxStep};
        use minimald_rpc::{Errorable, SubmitVerdict};

        let key = russh::keys::PrivateKey::random(
            &mut russh::keys::key::safe_rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let config = Arc::new(russh::server::Config {
            keys: vec![key],
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            ..Default::default()
        });
        let dir = tempfile::Builder::new()
            .prefix("mcrs")
            .tempdir_in("/tmp")
            .unwrap();
        let sock = dir.path().join("ssh.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let reply = Arc::new(Mutex::new(Reply::Hang));
        let server = {
            let (config, replier) = (config.clone(), Replier(reply.clone()));
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let (config, replier) = (config.clone(), replier.clone());
                    tokio::spawn(async move {
                        if let Ok(session) =
                            russh::server::run_stream(config, stream, replier).await
                        {
                            drop(session.await);
                        }
                    });
                }
            })
        };

        let statuses = Statuses::default();
        let _guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(statuses.clone()));
        let session_id =
            boxes::SessionId::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let verdict = || boxes::wire::request::ContributionVerdict {
            session_id,
            vars: Vec::new(),
            patches: Vec::new(),
            lifecycle_hooks: Vec::new(),
        };
        let body = |r: &Errorable<BoxStep>| serde_json_lenient::to_vec(r).unwrap();
        let mut client = super::Client::connect(&sock).await.unwrap();
        let within = std::time::Duration::from_secs(10);

        *reply.lock().unwrap() = Reply::Body(body(&Errorable::Ok(BoxStep::Materialized {
            id: session_id,
        })));
        let ok = client
            .oneshot_rpc_with_deadline::<SubmitVerdict>(verdict(), within)
            .await;
        assert!(
            matches!(ok, Ok(Errorable::Ok(BoxStep::Materialized { .. }))),
            "{ok:?}"
        );

        *reply.lock().unwrap() = Reply::Body(body(&Errorable::Err {
            error: "the daemon is shutting down".to_owned(),
        }));
        let refused = client
            .oneshot_rpc_with_deadline::<SubmitVerdict>(verdict(), within)
            .await;
        assert!(matches!(refused, Ok(Errorable::Err { .. })), "{refused:?}");

        *reply.lock().unwrap() = Reply::Body(body(&Errorable::Ok(BoxStep::Fault {
            error: WireError::UnknownSessionId,
        })));
        let fault = client
            .oneshot_rpc_with_deadline::<SubmitVerdict>(verdict(), within)
            .await;
        assert!(
            matches!(fault, Ok(Errorable::Ok(BoxStep::Fault { .. }))),
            "{fault:?}"
        );

        *reply.lock().unwrap() = Reply::Body(b"not json".to_vec());
        let undecodable = client
            .oneshot_rpc_with_deadline::<SubmitVerdict>(verdict(), within)
            .await;
        let undecodable = undecodable.expect_err("the reply does not decode");
        // The caller's error quotes the reply, for a bug report; the span's
        // status names the RPC and the reply's size and quotes nothing, since
        // a reply can carry user content.
        assert!(
            format!("{undecodable:#}").contains("not json"),
            "{undecodable:#}"
        );
        let undecodable = super::span_status_description(&undecodable);
        assert!(!undecodable.contains("not json"), "{undecodable}");
        assert!(
            undecodable.starts_with(&format!(
                "decode response for {}: the daemon's reply (8 bytes) has a syntax error",
                <SubmitVerdict as minimald_rpc::OneshotSshRpc>::NAME
            )),
            "{undecodable}"
        );

        *reply.lock().unwrap() = Reply::Hang;
        let timed_out = client
            .oneshot_rpc_with_deadline::<SubmitVerdict>(
                verdict(),
                std::time::Duration::from_millis(200),
            )
            .await;
        let timed_out = format!(
            "{:#}",
            timed_out.expect_err("a call nobody answers times out")
        );
        assert!(timed_out.contains("timed out"), "{timed_out}");

        let refused = Status::error("the daemon refused the request");
        assert_eq!(
            statuses.0.lock().unwrap().statuses,
            [
                Status::default(),
                refused.clone(),
                refused,
                Status::error(&undecodable),
                Status::error(&timed_out),
            ]
        );
        drop(client);
        server.abort();
    }
}

/// The stall the transport wrapper ends. The library's session loop, on the client and on the
/// daemon alike, writes its whole send buffer before it reads again. Over a pipe far smaller
/// than a channel window, an exec that relays stdin and stdout at once puts both loops in that
/// write, each waiting for the other to read. The probe tests make that state certain: the
/// daemon stops reading, the client's write blocks, and then the daemon sends. The echo tests
/// run a stand-in daemon that echoes 4 MiB, with the wrapper on one end only.
#[cfg(test)]
mod duplex_transport_tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use common::read_while_writing::test_util::Probe;
    use russh::ChannelMsg;

    /// The in-memory pipe's buffer each way: the size of a macOS Unix socket's, where the stall
    /// was seen, and far below one channel window (2 MiB).
    const PIPE_BYTES: usize = 8 * 1024;

    /// What the client sends and the stand-in daemon echoes: more than a channel window plus the
    /// pipe in each direction, so the echo needs the wrapper.
    const PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

    /// What the client sends to a daemon that has stopped reading: far more than the pipe holds,
    /// and within the daemon's window, so the client's write blocks.
    const SENT_BYTES: usize = 1024 * 1024;

    /// What the stand-in daemon sends while the client's write is blocked: far more than the
    /// pipe holds, and within the client's window and read-ahead cap.
    const SPOKEN_BYTES: usize = 256 * 1024;

    /// The bound on one echo, and on each wait the probe tests expect to end. Real time: the
    /// library's own timers run here.
    const BOUND: Duration = Duration::from_secs(60);

    /// How long the probe control watches for bytes that by construction cannot move.
    const CONTROL_WAIT: Duration = Duration::from_secs(2);

    const STALLED: &str =
        "the echo stalled for 60 s: both session loops are waiting for the other to read";

    /// Set to `1` to run [`bare_ends_can_wait_on_each_other`], whose outcome depends on
    /// scheduling, by hand; unset, it returns at once.
    const BARE_ECHO_BY_HAND: &str = "MINIMAL_BARE_ECHO_STALL";

    /// `len` bytes with a period of 251 (a prime), so a dropped, repeated or swapped chunk does
    /// not compare equal.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// A stand-in daemon whose session channels echo like `cat`: every byte that arrives goes
    /// back, then exit status 0, EOF and close once the client's EOF has arrived. Its read side
    /// never waits on its write side (an unbounded queue joins them, as the daemon's input pump
    /// holds stdin), so a stall can only come from the transport.
    struct Echo;

    impl russh::server::Handler for Echo {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            let (mut rd, wr) = channel.split();
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            tokio::spawn(async move {
                // Read until the channel ends; the client's EOF ends the echo queue.
                let mut tx = Some(tx);
                while let Some(msg) = rd.wait().await {
                    match msg {
                        ChannelMsg::Data { data } => {
                            if let Some(tx) = &tx {
                                drop(tx.send(data.to_vec()));
                            }
                        }
                        ChannelMsg::Eof => tx = None,
                        _ => {}
                    }
                }
            });
            tokio::spawn(async move {
                while let Some(data) = rx.recv().await {
                    if wr.data(data.as_slice()).await.is_err() {
                        return;
                    }
                }
                drop(wr.exit_status(0).await);
                drop(wr.eof().await);
                drop(wr.close().await);
            });
            Ok(())
        }
    }

    /// A stand-in daemon whose one session channel sends [`SPOKEN_BYTES`] once `go` fires, and
    /// does nothing else.
    struct Speaker {
        go: Option<tokio::sync::oneshot::Receiver<()>>,
    }

    impl russh::server::Handler for Speaker {
        type Error = russh::Error;

        async fn auth_none(&mut self, _: &str) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            let go = self.go.take();
            tokio::spawn(async move {
                // The read half lives as long as the task, so the channel stays whole.
                let (_rd, wr) = channel.split();
                let Some(go) = go else {
                    return;
                };
                if go.await.is_err() {
                    return;
                }
                drop(wr.data(pattern(SPOKEN_BYTES).as_slice()).await);
            });
            Ok(())
        }
    }

    /// The stand-in daemon's configuration: a fresh host key, `none` auth answered at once.
    fn stand_in_config() -> Arc<russh::server::Config> {
        let key = russh::keys::PrivateKey::random(
            &mut russh::keys::key::safe_rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        Arc::new(russh::server::Config {
            keys: vec![key],
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        })
    }

    /// Runs the echoing stand-in daemon's side of a connection over `stream`, through the
    /// wrapper when `wrap` is set.
    fn serve(stream: tokio::io::DuplexStream, wrap: bool) {
        let config = stand_in_config();
        tokio::spawn(async move {
            let session = if wrap {
                let stream = common::read_while_writing::ReadWhileWriting::new(stream);
                russh::server::run_stream(config, stream, Echo).await
            } else {
                russh::server::run_stream(config, stream, Echo).await
            };
            if let Ok(session) = session {
                drop(session.await);
            }
        });
    }

    /// Runs the speaking stand-in daemon's side of a connection over `stream`, bare, as a VM
    /// guest built before the wrapper.
    fn serve_speaker(
        stream: Probe<tokio::io::DuplexStream>,
        go: tokio::sync::oneshot::Receiver<()>,
    ) {
        let config = stand_in_config();
        tokio::spawn(async move {
            let speaker = Speaker { go: Some(go) };
            if let Ok(session) = russh::server::run_stream(config, stream, speaker).await {
                drop(session.await);
            }
        });
    }

    /// A client without the wrapper, as a CLI built before it was.
    async fn bare_client<S>(stream: S) -> russh::client::Handle<crate::MinimalClientHandler>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let config = Arc::new(russh::client::Config::default());
        let mut handle = russh::client::connect_stream(config, stream, crate::MinimalClientHandler)
            .await
            .unwrap();
        let auth = handle.authenticate_none("minimal-cli").await.unwrap();
        assert!(auth.success(), "the stand-in daemon accepts `none`");
        handle
    }

    /// The daemon stops reading and the client sends [`SENT_BYTES`], so the client's session
    /// loop is blocked in its write. Then the daemon sends [`SPOKEN_BYTES`]. Returns how many
    /// bytes the daemon's transport accepted after that, waiting up to `wait` for all of them.
    ///
    /// With `wrapped_client`, the client goes through [`crate::Client::handshake`], which wraps
    /// its transport; without, it is bare. A bare client blocked in a write never reads again,
    /// so at most the pipe's [`PIPE_BYTES`] can be accepted. That holds by construction, not by
    /// timing: nothing reads the client's end while its write is blocked.
    async fn daemon_progress_while_the_client_is_blocked(
        wrapped_client: bool,
        wait: Duration,
    ) -> usize {
        let (client_end, daemon_end) = tokio::io::duplex(PIPE_BYTES);
        let (client_end, mut client_probe) = Probe::new(client_end);
        let (daemon_end, mut daemon_probe) = Probe::new(daemon_end);
        let (go, speak) = tokio::sync::oneshot::channel();
        serve_speaker(daemon_end, speak);
        let handle = if wrapped_client {
            crate::Client::handshake(client_end, "minimal-cli", Path::new("duplex"))
                .await
                .unwrap()
        } else {
            bare_client(client_end).await
        };
        let (_rd, wr) = handle.channel_open_session().await.unwrap().split();

        daemon_probe.pause_reads();
        let sent = pattern(SENT_BYTES);
        let _sender = tokio::spawn(async move { wr.data(sent.as_slice()).await });
        let blocked =
            tokio::time::timeout(BOUND, client_probe.wait_for_writes(|w| w.blocked)).await;
        assert!(
            matches!(blocked, Ok(true)),
            "the client's write must block on a daemon that does not read"
        );

        let before = daemon_probe.writes().accepted;
        go.send(()).expect("the stand-in daemon waits for the word");
        let _reached = tokio::time::timeout(
            wait,
            daemon_probe.wait_for_writes(|w| w.accepted >= before + SPOKEN_BYTES),
        )
        .await;
        daemon_probe.writes().accepted - before
    }

    /// The client wrapped, through the real wiring in [`crate::Client::handshake`], and the
    /// daemon bare: while the client's write is blocked, it still takes in what the daemon
    /// sends, so the daemon's write goes through.
    #[tokio::test]
    async fn the_client_reads_while_its_write_is_blocked() {
        let accepted = daemon_progress_while_the_client_is_blocked(true, BOUND).await;
        assert!(
            accepted >= SPOKEN_BYTES,
            "the daemon got {accepted} of {SPOKEN_BYTES} bytes out to a wrapped client"
        );
    }

    /// The control for the test above: a bare client blocked in its write takes in no more than
    /// the pipe holds. This is what shows that test needs the wrapper.
    #[tokio::test]
    async fn a_bare_client_blocked_in_a_write_reads_nothing() {
        let accepted = daemon_progress_while_the_client_is_blocked(false, CONTROL_WAIT).await;
        assert!(
            accepted <= PIPE_BYTES,
            "a bare client blocked in a write read {accepted} bytes, more than the pipe holds"
        );
    }

    /// Sends `payload` on a fresh session channel while reading the echo, as `min box exec`
    /// relays stdin and stdout at once. Returns what came back and the exit status.
    async fn round_trip(
        handle: &russh::client::Handle<crate::MinimalClientHandler>,
        payload: Arc<Vec<u8>>,
    ) -> (Vec<u8>, Option<u32>) {
        let (mut rd, wr) = handle.channel_open_session().await.unwrap().split();
        let writer = tokio::spawn(async move {
            wr.data(payload.as_slice()).await.unwrap();
            wr.eof().await.unwrap();
        });
        let mut echoed = Vec::with_capacity(PAYLOAD_BYTES);
        let mut exit_status = None;
        while let Some(msg) = rd.wait().await {
            match msg {
                ChannelMsg::Data { data } => echoed.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
                ChannelMsg::Eof => break,
                _ => {}
            }
        }
        writer.await.unwrap();
        (echoed, exit_status)
    }

    fn check(payload: &[u8], echoed: &[u8], exit_status: Option<u32>) {
        assert_eq!(echoed.len(), payload.len(), "every byte came back");
        assert!(echoed == payload, "the bytes came back in order");
        assert_eq!(exit_status, Some(0), "and then the exit status");
    }

    /// The client wrapped, the daemon bare (as a VM guest built before the wrapper): the echo
    /// completes, through the real wiring in [`crate::Client::handshake`].
    #[tokio::test]
    async fn the_client_alone_breaks_the_wait() {
        let (client_end, daemon_end) = tokio::io::duplex(PIPE_BYTES);
        serve(daemon_end, false);
        let payload = Arc::new(pattern(PAYLOAD_BYTES));
        let echo = async {
            let handle = crate::Client::handshake(client_end, "minimal-cli", Path::new("duplex"))
                .await
                .unwrap();
            round_trip(&handle, payload.clone()).await
        };
        let (echoed, exit_status) = tokio::time::timeout(BOUND, echo).await.expect(STALLED);
        check(&payload, &echoed, exit_status);
    }

    /// The daemon wrapped, the client bare (as a CLI built before the wrapper): the echo
    /// completes. The daemon's own wiring, in minimald's `Connection::from_stream`, has its own
    /// probe test there; this stand-in wraps its end the same way.
    #[tokio::test]
    async fn the_daemon_alone_breaks_the_wait() {
        let (client_end, daemon_end) = tokio::io::duplex(PIPE_BYTES);
        serve(daemon_end, true);
        let payload = Arc::new(pattern(PAYLOAD_BYTES));
        let echo = async {
            let handle = bare_client(client_end).await;
            round_trip(&handle, payload.clone()).await
        };
        let (echoed, exit_status) = tokio::time::timeout(BOUND, echo).await.expect(STALLED);
        check(&payload, &echoed, exit_status);
    }

    /// Neither end wrapped. Whether a free-running echo stalls depends on when each session loop
    /// runs, so no gate may depend on it: `just ci` runs the ignored tests on Linux, and there
    /// this one returns at once unless [`BARE_ECHO_BY_HAND`] is set to `1`. The probe control
    /// above is the one that always runs. Run it by hand, with that set, to see the stall in a
    /// whole echo.
    #[tokio::test]
    #[ignore = "the stall depends on scheduling; run by hand with MINIMAL_BARE_ECHO_STALL=1"]
    async fn bare_ends_can_wait_on_each_other() {
        if std::env::var(BARE_ECHO_BY_HAND).as_deref() != Ok("1") {
            eprintln!("skipping: set {BARE_ECHO_BY_HAND}=1 to run the whole bare echo by hand");
            return;
        }
        let (client_end, daemon_end) = tokio::io::duplex(PIPE_BYTES);
        serve(daemon_end, false);
        let payload = Arc::new(pattern(PAYLOAD_BYTES));
        let echo = async {
            let handle = bare_client(client_end).await;
            round_trip(&handle, payload.clone()).await
        };
        if tokio::time::timeout(BOUND, echo).await.is_ok() {
            panic!("two bare ends finished the echo: this pipe did not reproduce the stall");
        }
    }
}
