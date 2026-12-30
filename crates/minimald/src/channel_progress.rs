//! Paints an [`OpTracker`] onto an SSH channel as progress bars while a future runs.
//!
//! The renderer has exclusive use of the channel for the future's duration, so the wrapped
//! operation must not write to it.

use std::future::Future;

use ot::OpTracker;
use russh::Channel;
use russh::server::Msg;

pub struct ChannelProgress {
    channel: Channel<Msg>,
    tracker: OpTracker,
    /// `(cols, rows)` that indicatif lays bars out against, from the session's PTY size.
    size: (u16, u16),
}

impl ChannelProgress {
    #[must_use]
    pub fn new(channel: Channel<Msg>, tracker: OpTracker, size: (u16, u16)) -> Self {
        Self {
            channel,
            tracker,
            size,
        }
    }

    /// Renders progress while `fut` runs, then returns the channel and the future's output.
    ///
    /// The writer only sends data frames, never EOF, so the channel stays usable afterwards.
    pub async fn run<F: Future>(self, fut: F) -> (Channel<Msg>, F::Output) {
        let writer = self.channel.make_writer();
        let out = ot::render_operations_while(&self.tracker, writer, self.size, fut).await;
        (self.channel, out)
    }
}
