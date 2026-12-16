//! Draws an [`OpTracker`] tree with `indicatif` progress bars, on the process terminal or onto an
//! async byte sink.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::mem::Discriminant;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle, TermLike};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::{OpId, OpSnapshot, OpTracker, Operation};

/// Redraw rate (Hz) for the per-channel renderer. Bounds how often the full bar block is repainted
/// onto a possibly slow sink.
const REMOTE_REFRESH_HZ: u8 = 12;

/// Begin Synchronized Update (DEC private mode 2026). Terminals that lack it ignore it.
const BEGIN_SYNC_UPDATE: &[u8] = b"\x1b[?2026h";
/// End Synchronized Update — see [`BEGIN_SYNC_UPDATE`].
const END_SYNC_UPDATE: &[u8] = b"\x1b[?2026l";

/// Shared by the renderer and [`StdoutWriter`] so plain stdout writes can suspend bar drawing.
static MP: OnceLock<MultiProgress> = OnceLock::new();

/// Returns the process-global `MultiProgress`. Bars added to it are coordinated with
/// [`StdoutWriter`] writes.
pub fn global_progress() -> MultiProgress {
    MP.get_or_init(MultiProgress::new).clone()
}

/// Spawns an indicatif renderer that draws `root`'s operation tree to stderr,
/// onto the same `MultiProgress` that [`StdoutWriter`] suspends.
///
/// Call once per process, from within a Tokio runtime.
pub fn render_to_stderr(root: OpTracker) {
    tokio::spawn(IndicatifShim::new(global_progress()).run(root));
}

/// Renders `root` as progress bars onto `sink` while `fut` is pending, and returns `fut`'s output.
///
/// Takes exclusive use of `sink` until `fut` resolves, then clears the bars and flushes. `size` is
/// the `(cols, rows)` of the terminal, with no fallback. Must be called from within a Tokio
/// runtime.
pub async fn render_operations_while<W, F>(
    root: &OpTracker,
    sink: W,
    size: (u16, u16),
    fut: F,
) -> F::Output
where
    W: AsyncWrite + Unpin + Send + 'static,
    F: Future,
{
    // indicatif draws from its own threads and must not block on an async write, so frames go
    // through this channel to the pump task. Unbounded because dropping a frame under
    // backpressure would corrupt the cursor state.
    let (tx, rx) = mpsc::unbounded_channel();
    let pump = tokio::spawn(pump_frames(rx, sink));

    let (cols, rows) = size;
    let term = ChannelTerm::new(cols, rows, tx);
    // `term_like` without `hz` installs no rate limiter, so every spinner tick and state change
    // repaints the whole block, and over a slow SSH link the frames pile up faster than they drain.
    let mp = MultiProgress::with_draw_target(ProgressDrawTarget::term_like_with_hz(
        Box::new(term),
        REMOTE_REFRESH_HZ,
    ));

    let out = IndicatifShim::new(mp).render_while(root, fut).await;

    // `tx` is dropped by now. Await the pump so the final frames reach `sink`.
    let _ = pump.await;
    out
}

/// Writes frames to the sink until the sender drops. A write error ends the pump.
async fn pump_frames<W: AsyncWrite + Unpin>(mut rx: mpsc::UnboundedReceiver<Vec<u8>>, mut sink: W) {
    while let Some(frame) = rx.recv().await {
        if sink.write_all(&frame).await.is_err() || sink.flush().await.is_err() {
            return;
        }
    }
}

/// An indicatif [`TermLike`] that renders into ANSI byte frames instead of a real terminal.
///
/// A draw ends with [`flush`](TermLike::flush), which sends the whole frame as one message.
/// Newlines are emitted as `\r\n` because a raw channel has no `ONLCR` translation.
#[derive(Debug)]
struct ChannelTerm {
    cols: u16,
    rows: u16,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    // `TermLike` is all `&self`. The mutex is never held across an `.await`.
    buf: Mutex<Vec<u8>>,
}

impl ChannelTerm {
    fn new(cols: u16, rows: u16, tx: mpsc::UnboundedSender<Vec<u8>>) -> Self {
        Self {
            cols,
            rows,
            tx,
            buf: Mutex::new(Vec::new()),
        }
    }

    fn push(&self, bytes: &[u8]) {
        self.buf
            .lock()
            .expect("ChannelTerm buf poisoned")
            .extend_from_slice(bytes);
    }

    /// Skips `n == 0`, because `CSI 0 <x>` still moves one cell on some terminals.
    fn move_cursor(&self, n: usize, dir: u8) -> io::Result<()> {
        if n > 0 {
            self.push(format!("\x1b[{n}{}", dir as char).as_bytes());
        }
        Ok(())
    }
}

impl TermLike for ChannelTerm {
    fn width(&self) -> u16 {
        self.cols
    }
    fn height(&self) -> u16 {
        self.rows
    }

    fn move_cursor_up(&self, n: usize) -> io::Result<()> {
        self.move_cursor(n, b'A')
    }
    fn move_cursor_down(&self, n: usize) -> io::Result<()> {
        self.move_cursor(n, b'B')
    }
    fn move_cursor_right(&self, n: usize) -> io::Result<()> {
        self.move_cursor(n, b'C')
    }
    fn move_cursor_left(&self, n: usize) -> io::Result<()> {
        self.move_cursor(n, b'D')
    }

    fn write_line(&self, s: &str) -> io::Result<()> {
        self.push(s.as_bytes());
        self.push(b"\r\n");
        Ok(())
    }
    fn write_str(&self, s: &str) -> io::Result<()> {
        self.push(s.as_bytes());
        Ok(())
    }
    fn clear_line(&self) -> io::Result<()> {
        self.push(b"\r\x1b[K");
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        // indicatif calls `flush` once per complete redraw. A closed receiver is ignored.
        let frame = std::mem::take(&mut *self.buf.lock().expect("ChannelTerm buf poisoned"));
        if !frame.is_empty() {
            // Bracketed in a synchronized update so a supporting terminal does not flicker
            // through the clear-then-rewrite.
            let mut msg =
                Vec::with_capacity(BEGIN_SYNC_UPDATE.len() + frame.len() + END_SYNC_UPDATE.len());
            msg.extend_from_slice(BEGIN_SYNC_UPDATE);
            msg.extend_from_slice(&frame);
            msg.extend_from_slice(END_SYNC_UPDATE);
            let _ = self.tx.send(msg);
        }
        Ok(())
    }
}

/// Renders an [`OpTracker`] tree as a stack of `indicatif` progress bars.
pub struct IndicatifShim {
    mp: MultiProgress,
    bars: HashMap<OpId, Bar>,
}

/// A live progress bar plus the [`Operation`] variant it was built for, so a
/// change of operation type on the same node rebuilds the bar.
struct Bar {
    pg: ProgressBar,
    kind: Discriminant<Operation>,
}

impl IndicatifShim {
    /// Creates a shim that draws onto `mp`.
    pub fn new(mp: MultiProgress) -> Self {
        Self {
            mp,
            bars: HashMap::new(),
        }
    }

    /// Renders `root`, then repaints on each change. The task holds `root`, so the loop ends only
    /// when the task is aborted.
    pub async fn run(mut self, root: OpTracker) {
        let mut rx = root.subscribe();
        self.reconcile(&root.snapshot());
        while rx.changed().await.is_ok() {
            self.reconcile(&root.snapshot());
        }
    }

    /// Renders `root` while `fut` is pending, then clears the bars and returns `fut`'s output.
    /// Spinner animation comes from indicatif's steady-tick threads, so the loop needs no tick.
    pub async fn render_while<F: Future>(mut self, root: &OpTracker, fut: F) -> F::Output {
        let mut rx = root.subscribe();
        self.reconcile(&root.snapshot());
        let mut fut = std::pin::pin!(fut);
        let out = loop {
            tokio::select! {
                out = &mut fut => break out,
                changed = rx.changed() => match changed {
                    Ok(()) => self.reconcile(&root.snapshot()),
                    // Every tree handle was dropped, so there is nothing left to render.
                    Err(_) => break fut.await,
                },
            }
        };
        let _ = self.mp.clear();
        out
    }

    /// Brings the live bars in line with `snap`, rebuilding a bar when its operation type
    /// changes. New bars are inserted to preserve the snapshot's pre-order.
    fn reconcile(&mut self, snap: &[OpSnapshot]) {
        let mut seen: HashSet<OpId> = HashSet::with_capacity(snap.len());
        let mut prev: Option<ProgressBar> = None;

        for row in snap {
            let Some(op) = &row.op else {
                // A node with no active operation draws nothing and does not anchor positioning.
                continue;
            };
            seen.insert(row.id);
            let kind = std::mem::discriminant(op);

            let pg = match self.bars.get(&row.id) {
                Some(existing) if existing.kind == kind => {
                    existing.pg.set_message(op_message(op));
                    apply_progress(&existing.pg, row);
                    existing.pg.clone()
                }
                other => {
                    if let Some(stale) = other {
                        stale.pg.finish_and_clear();
                    }
                    let pg = match &prev {
                        Some(after) => self.mp.insert_after(after, make_bar(op, row.depth)),
                        None => self.mp.insert(0, make_bar(op, row.depth)),
                    };
                    apply_progress(&pg, row);
                    self.bars.insert(
                        row.id,
                        Bar {
                            pg: pg.clone(),
                            kind,
                        },
                    );
                    pg
                }
            };
            prev = Some(pg);
        }

        self.bars.retain(|id, bar| {
            let keep = seen.contains(id);
            if !keep {
                bar.pg.finish_and_clear();
            }
            keep
        });
    }
}

/// Sets the length before the position, so the position is read against the right total.
fn apply_progress(pg: &ProgressBar, row: &OpSnapshot) {
    if let Some(p) = row.progress {
        if let Some(len) = p.len {
            pg.set_length(len);
        }
        pg.set_position(p.pos);
    }
}

fn make_bar(op: &Operation, depth: usize) -> ProgressBar {
    let pg = ProgressBar::hidden().with_style(op_style(op));
    pg.set_message(op_message(op));
    if let Some(tick) = op_tick(op) {
        pg.enable_steady_tick(tick);
    }
    if depth > 1 {
        pg.set_prefix(format!("{}{}", "  ".repeat((depth - 1) * 2), "↳ "));
    }
    pg
}

fn op_style(op: &Operation) -> ProgressStyle {
    let template = match op {
        Operation::PackageBuild { .. } => "{prefix}{spinner} Building package: {msg}",
        Operation::CollectOutputs { .. } => "{prefix}{spinner} Collect outputs for {msg}",
        Operation::ExtractPkg { .. } => "{prefix}{spinner} Extract: {msg}",
        Operation::CompressPkg { .. } => "{prefix}{spinner} Compress: {msg}",
        Operation::Check { .. } => "{prefix}{spinner} Checking: {msg}",
        Operation::StandaloneTest { .. } => "{prefix}{spinner} Test: {msg}",
        Operation::FetchPkg { .. } => {
            "{prefix}Fetch: {msg:35!} [{wide_bar}]     {decimal_bytes:9!} / {decimal_total_bytes:9!}   ETA: {eta:5!}"
        }
        Operation::FetchIndex => {
            "{prefix}Update remote index  {msg:35!} [{wide_bar}]     {decimal_bytes:9!} / {decimal_total_bytes:9!}   ETA: {eta:5!}"
        }
        Operation::FetchSource { .. } => {
            "{prefix}Fetch source: {msg:35!} [{wide_bar}]     {decimal_bytes:9!} / {decimal_total_bytes:9!}   ETA: {eta:5!}"
        }
    };
    let style = ProgressStyle::with_template(template).expect("static template is valid");
    match op {
        Operation::FetchPkg { .. } | Operation::FetchIndex | Operation::FetchSource { .. } => {
            style.progress_chars("=> ")
        }
        _ => style,
    }
}

/// `None` for the fetch bars, which advance via [`apply_progress`].
fn op_tick(op: &Operation) -> Option<Duration> {
    let ms = match op {
        Operation::PackageBuild { .. } | Operation::Check { .. } => 100,
        Operation::CompressPkg { .. } => 80,
        Operation::CollectOutputs { .. }
        | Operation::ExtractPkg { .. }
        | Operation::StandaloneTest { .. } => 50,
        Operation::FetchPkg { .. } | Operation::FetchIndex | Operation::FetchSource { .. } => {
            return None;
        }
    };
    Some(Duration::from_millis(ms))
}

fn op_message(op: &Operation) -> String {
    match op {
        Operation::PackageBuild { name }
        | Operation::ExtractPkg { name }
        | Operation::CompressPkg { name }
        | Operation::FetchPkg { name }
        | Operation::StandaloneTest { name } => name.clone(),
        Operation::FetchSource { url } => url.clone(),
        Operation::FetchIndex => String::new(),
        Operation::Check { kind, name } => format!("{kind} {name}"),
        Operation::CollectOutputs { name, outputs } => {
            let joined = outputs.join(" ");
            let shown = match joined.char_indices().nth(30) {
                Some((idx, _)) => format!("{}...", &joined[..idx]),
                None => joined,
            };
            format!("{name}: {shown}")
        }
    }
}

/// A writer to stdout which coordinates with progress-bar drawing by
/// suspending the shared [`MultiProgress`] for the duration of each write.
pub struct StdoutWriter(MultiProgress);

impl Default for StdoutWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl StdoutWriter {
    pub fn new() -> Self {
        StdoutWriter(global_progress())
    }
}

impl io::Write for StdoutWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.suspend(|| io::stdout().write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.suspend(|| io::stdout().flush())
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.0.suspend(|| io::stdout().write_vectored(bufs))
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.0.suspend(|| io::stdout().write_all(buf))
    }

    fn write_fmt(&mut self, fmt: std::fmt::Arguments<'_>) -> io::Result<()> {
        self.0.suspend(|| io::stdout().write_fmt(fmt))
    }
}

/// A writer to stderr which coordinates with progress-bar drawing by
/// suspending the shared [`MultiProgress`] for the duration of each write.
///
/// For diagnostic output, so stdout stays free for a command's machine-readable payload.
pub struct StderrWriter(MultiProgress);

impl Default for StderrWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl StderrWriter {
    pub fn new() -> Self {
        StderrWriter(global_progress())
    }
}

impl io::Write for StderrWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.suspend(|| io::stderr().write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.suspend(|| io::stderr().flush())
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.0.suspend(|| io::stderr().write_vectored(bufs))
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.0.suspend(|| io::stderr().write_all(buf))
    }

    fn write_fmt(&mut self, fmt: std::fmt::Arguments<'_>) -> io::Result<()> {
        self.0.suspend(|| io::stderr().write_fmt(fmt))
    }
}

#[cfg(test)]
mod tests {
    use indicatif::ProgressDrawTarget;
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::CheckKind;

    fn hidden_shim() -> IndicatifShim {
        IndicatifShim::new(MultiProgress::with_draw_target(ProgressDrawTarget::hidden()))
    }

    #[test]
    fn reconcile_tracks_active_operations() {
        let root = OpTracker::new_root();
        let a = root.new_child();
        a.set_op(Operation::PackageBuild { name: "a".into() });
        let b = root.new_child();
        b.set_op(Operation::FetchPkg { name: "b".into() });

        let mut shim = hidden_shim();
        shim.reconcile(&root.snapshot());
        assert_eq!(shim.bars.len(), 2);

        a.set_done();
        shim.reconcile(&root.snapshot());
        assert_eq!(shim.bars.len(), 1);
    }

    #[test]
    fn reconcile_is_stable_across_repeated_snapshots() {
        let root = OpTracker::new_root();
        let n = root.new_child();
        n.set_op(Operation::Check {
            kind: CheckKind::CheckPackages,
            name: "p".into(),
        });

        let mut shim = hidden_shim();
        shim.reconcile(&root.snapshot());
        let id = *shim.bars.keys().next().unwrap();
        shim.reconcile(&root.snapshot());
        assert_eq!(shim.bars.len(), 1);
        assert!(shim.bars.contains_key(&id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn render_operations_while_returns_output_and_paints() {
        let (mut read, write) = tokio::io::duplex(64 * 1024);

        let root = OpTracker::new_root();
        let op_root = root.clone();
        let fut = async move {
            let child = op_root.new_child();
            child.set_op(Operation::FetchPkg {
                name: "demo".into(),
            });
            child.set_length(100);
            for _ in 0..10 {
                child.increment(10);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            child.set_done();
            42usize
        };

        let out = render_operations_while(&root, write, (80, 24), fut).await;
        assert_eq!(out, 42, "the wrapped future's output is returned verbatim");

        let mut buf = Vec::new();
        read.read_to_end(&mut buf).await.expect("read pipe");
        assert!(!buf.is_empty(), "progress bytes should have been written");
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.contains("demo"),
            "rendered frames mention the op: {text:?}"
        );
        assert!(text.contains('\x1b'), "frames contain ANSI escapes");
    }

    #[test]
    fn channel_term_translates_draw_calls_to_ansi_frame() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let term = ChannelTerm::new(80, 24, tx);
        assert_eq!(term.width(), 80);
        assert_eq!(term.height(), 24);

        term.move_cursor_up(2).unwrap();
        term.write_str("\r").unwrap();
        term.clear_line().unwrap();
        term.write_line("bar").unwrap();
        assert!(rx.try_recv().is_err(), "no frame before flush");
        term.flush().unwrap();

        let frame = rx.try_recv().expect("a frame after flush");
        assert_eq!(
            frame,
            b"\x1b[?2026h\x1b[2A\r\r\x1b[Kbar\r\n\x1b[?2026l".to_vec()
        );
        term.flush().unwrap();
        assert!(rx.try_recv().is_err(), "empty draw sends no frame");
    }

    #[test]
    fn reconcile_rebuilds_bar_when_operation_kind_changes() {
        let root = OpTracker::new_root();
        let n = root.new_child();
        n.set_op(Operation::PackageBuild { name: "p".into() });

        let mut shim = hidden_shim();
        shim.reconcile(&root.snapshot());
        let kind_before = shim.bars.values().next().unwrap().kind;

        n.set_op(Operation::CollectOutputs {
            name: "p".into(),
            outputs: vec!["o".into()],
        });
        shim.reconcile(&root.snapshot());

        assert_eq!(shim.bars.len(), 1);
        let kind_after = shim.bars.values().next().unwrap().kind;
        assert_ne!(kind_before, kind_after, "bar should be rebuilt for new op");
    }
}
