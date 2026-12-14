//! Interactive terminal prompts over any async reader/writer.
//!
//! A prompt drives an [`AsyncRead`](tokio::io::AsyncRead) and
//! [`AsyncWrite`](tokio::io::AsyncWrite) pair, so it needs no file descriptor or TTY.
//!
//! The terminal behind the pair must be in raw mode. Keystrokes arrive as raw bytes, and the
//! prompt renders with ANSI escape codes and does no `termios` handling.
//!
//! # Example
//!
//! ```no_run
//! use async_dialog::{Select, Selection};
//!
//! # async fn demo(
//! #     reader: impl tokio::io::AsyncRead + Unpin,
//! #     writer: impl tokio::io::AsyncWrite + Unpin,
//! # ) {
//! let choice = Select::new()
//!     .with_prompt("How do you want to proceed?")
//!     .items(["Detach", "Terminate"])
//!     .interact(reader, writer)
//!     .await
//!     .unwrap();
//!
//! match choice {
//!     Selection::At(0) => { /* detach */ }
//!     Selection::At(_) => { /* terminate */ }
//!     Selection::Cancelled => { /* left as-is */ }
//! }
//! # }
//! ```

mod error;
mod key;
mod select;

pub use error::{DialogError, Result};
pub use key::{Key, KeyStream};
pub use select::{Select, Selection};
