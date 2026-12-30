//! A single-choice selection prompt.

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::error::{DialogError, Result};
use crate::key::{Key, KeyStream};

const HIDE_CURSOR: &[u8] = b"\x1b[?25l";
const SHOW_CURSOR: &[u8] = b"\x1b[?25h";
const RESET_SGR: &[u8] = b"\x1b[0m";
const CLEAR_DOWN: &[u8] = b"\x1b[0J";
const REVERSE: &[u8] = b"\x1b[7m";

/// The result of running a [`Select`] prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    At(usize),
    /// The user pressed Ctrl-C, Ctrl-D, `q` or Escape, or the input ended.
    Cancelled,
}

impl Selection {
    /// The chosen index, or `None` if the prompt was cancelled.
    #[must_use]
    pub fn index(self) -> Option<usize> {
        match self {
            Selection::At(i) => Some(i),
            Selection::Cancelled => None,
        }
    }
}

/// A single-choice menu driven over an async terminal in raw mode.
///
/// An item that wraps throws off the redraw, so set [`Self::width`] to truncate long items.
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct Select {
    prompt: Option<String>,
    items: Vec<String>,
    default: usize,
    width: Option<usize>,
}

impl Select {
    /// Creates an empty prompt.
    pub fn new() -> Self {
        <Self as Default>::default()
    }

    /// Sets the header line shown above the items.
    pub fn with_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.prompt = Some(prompt.into());
        self
    }

    /// Appends a single selectable item.
    pub fn item(mut self, item: impl Into<String>) -> Self {
        self.items.push(item.into());
        self
    }

    /// Appends a sequence of selectable items.
    pub fn items(mut self, items: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.items.extend(items.into_iter().map(Into::into));
        self
    }

    /// Sets the initially highlighted index, clamped to the last item.
    pub fn default(mut self, index: usize) -> Self {
        self.default = index;
        self
    }

    /// Sets the terminal width used to truncate over-long item text.
    pub fn width(mut self, cols: usize) -> Self {
        self.width = Some(cols);
        self
    }

    /// Runs the prompt, reading keys from `reader` and drawing to `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`DialogError::NoItems`] if no items were added, or
    /// [`DialogError::Io`] if reading or writing the terminal fails.
    pub async fn interact<R, W>(&self, reader: R, mut writer: W) -> Result<Selection>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        if self.items.is_empty() {
            return Err(DialogError::NoItems);
        }

        let mut selected = self.default.min(self.items.len() - 1);
        let mut keys = KeyStream::new(reader);

        let mut opening = Vec::from(HIDE_CURSOR);
        self.render_into(&mut opening, selected, false);
        writer.write_all(&opening).await?;
        writer.flush().await?;

        let outcome = loop {
            let Some(key) = keys.next().await? else {
                break Selection::Cancelled; // EOF
            };
            match key {
                Key::Up | Key::Char('k') => selected = self.step_back(selected),
                Key::Down | Key::Char('j') => selected = self.step_forward(selected),
                Key::Enter => break Selection::At(selected),
                Key::CtrlC | Key::CtrlD | Key::Escape | Key::Char('q') => {
                    break Selection::Cancelled;
                }
                _ => continue,
            }

            let mut frame = Vec::new();
            self.render_into(&mut frame, selected, true);
            writer.write_all(&frame).await?;
            writer.flush().await?;
        };

        let mut closing = Vec::new();
        self.move_to_top(&mut closing);
        closing.extend_from_slice(CLEAR_DOWN);
        closing.extend_from_slice(RESET_SGR);
        closing.extend_from_slice(SHOW_CURSOR);
        writer.write_all(&closing).await?;
        writer.flush().await?;

        Ok(outcome)
    }

    fn height(&self) -> usize {
        usize::from(self.prompt.is_some()) + self.items.len()
    }

    fn move_to_top(&self, out: &mut Vec<u8>) {
        let up = self.height() - 1;
        if up > 0 {
            out.extend_from_slice(format!("\x1b[{up}A").as_bytes());
        }
        out.push(b'\r');
    }

    /// Truncates `text` to the configured width, leaving 2 columns for the row prefix.
    fn fit<'a>(&self, text: &'a str) -> std::borrow::Cow<'a, str> {
        match self.width {
            Some(cols) => {
                std::borrow::Cow::Owned(text.chars().take(cols.saturating_sub(2)).collect())
            }
            None => std::borrow::Cow::Borrowed(text),
        }
    }

    fn render_into(&self, out: &mut Vec<u8>, selected: usize, redraw: bool) {
        if redraw {
            self.move_to_top(out);
        } else {
            out.push(b'\r');
        }
        out.extend_from_slice(CLEAR_DOWN);

        if let Some(prompt) = &self.prompt {
            out.extend_from_slice(RESET_SGR);
            out.extend_from_slice(prompt.as_bytes());
            out.extend_from_slice(b"\r\n");
        }

        let last = self.items.len() - 1;
        for (i, item) in self.items.iter().enumerate() {
            let text = self.fit(item);
            if i == selected {
                out.extend_from_slice(REVERSE);
                out.extend_from_slice(b"> ");
                out.extend_from_slice(text.as_bytes());
                out.extend_from_slice(RESET_SGR);
            } else {
                out.extend_from_slice(b"  ");
                out.extend_from_slice(text.as_bytes());
            }
            if i != last {
                out.extend_from_slice(b"\r\n");
            }
        }
    }

    fn step_back(&self, current: usize) -> usize {
        match current {
            0 => self.items.len() - 1,
            n => n - 1,
        }
    }

    fn step_forward(&self, current: usize) -> usize {
        if current + 1 == self.items.len() {
            0
        } else {
            current + 1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn run(select: &Select, input: &[u8]) -> (Selection, Vec<u8>) {
        let mut output = Vec::new();
        let outcome = select
            .interact(input, &mut output)
            .await
            .expect("prompt failed");
        (outcome, output)
    }

    fn menu() -> Select {
        Select::new()
            .with_prompt("pick one")
            .items(["alpha", "beta", "gamma"])
    }

    #[tokio::test]
    async fn empty_prompt_is_rejected() {
        let err = Select::new()
            .interact(&b""[..], Vec::new())
            .await
            .unwrap_err();
        assert!(matches!(err, DialogError::NoItems));
    }

    #[tokio::test]
    async fn enter_confirms_the_default() {
        let (outcome, _) = run(&menu(), b"\r").await;
        assert_eq!(outcome, Selection::At(0));
    }

    #[tokio::test]
    async fn arrow_down_then_enter_selects_second() {
        let (outcome, _) = run(&menu(), b"\x1b[B\r").await;
        assert_eq!(outcome, Selection::At(1));
    }

    #[tokio::test]
    async fn vim_keys_navigate() {
        let (outcome, _) = run(&menu(), b"jj\r").await;
        assert_eq!(outcome, Selection::At(2));
    }

    #[tokio::test]
    async fn up_wraps_to_last_item() {
        let (outcome, _) = run(&menu(), b"\x1b[A\r").await;
        assert_eq!(outcome, Selection::At(2));
    }

    #[tokio::test]
    async fn down_wraps_around_to_first() {
        let (outcome, _) = run(&menu(), b"\x1b[B\x1b[B\x1b[B\r").await;
        assert_eq!(outcome, Selection::At(0));
    }

    #[tokio::test]
    async fn ctrl_c_cancels() {
        let (outcome, _) = run(&menu(), b"\x03").await;
        assert_eq!(outcome, Selection::Cancelled);
        assert_eq!(outcome.index(), None);
    }

    #[tokio::test]
    async fn eof_cancels() {
        let (outcome, _) = run(&menu(), b"").await;
        assert_eq!(outcome, Selection::Cancelled);
    }

    #[tokio::test]
    async fn default_is_clamped_into_range() {
        let (outcome, _) = run(&menu().default(99), b"\r").await;
        assert_eq!(outcome, Selection::At(2));
    }

    #[tokio::test]
    async fn restores_cursor_and_clears_on_exit() {
        let (_, output) = run(&menu(), b"\r").await;
        assert!(output.starts_with(HIDE_CURSOR));
        assert!(output.ends_with(SHOW_CURSOR));
        let cleared = output.windows(CLEAR_DOWN.len()).any(|w| w == CLEAR_DOWN);
        assert!(cleared);
    }

    #[tokio::test]
    async fn width_truncates_long_items() {
        let select = Select::new().item("abcdefghij").width(6);
        let (_, output) = run(&select, b"\r").await;
        // The row prefix is 2 columns, so at width 6 only 4 characters of text survive.
        let rendered = String::from_utf8(output).unwrap();
        assert!(rendered.contains("abcd"));
        assert!(!rendered.contains("abcde"));
    }
}
