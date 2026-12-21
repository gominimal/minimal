//! One JSON value per line over a socket: the bounded line reader and the line writer that every
//! daemon's control socket and its clients use.
//!
//! The resumable reader serves a socket with a read timeout: a caller that polls between timeout
//! slices keeps the bytes of a split line and reads on. The async writer and reader are behind the
//! `tokio` feature.

use std::io::{BufRead, Read, Write};

use serde::Serialize;

/// The bound a client puts on one reply line from a daemon's control socket.
pub const MAX_REPLY_LINE_BYTES: usize = 1024 * 1024;

/// Why a line could not be read.
#[derive(Debug)]
pub enum LineError {
    /// The line passed the reader's bound before its newline.
    TooLong {
        /// The bound, in bytes, without the newline.
        limit: usize,
    },
    /// The peer closed the connection after some bytes of a line and before its newline.
    Cut {
        /// The bytes the peer sent before it closed.
        partial: Vec<u8>,
    },
    /// The socket failed or timed out.
    Io(std::io::Error),
}

impl std::fmt::Display for LineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong { limit } => {
                write!(f, "the line passed {limit} bytes without a newline")
            }
            Self::Cut { partial } => write!(
                f,
                "the connection closed after {} bytes of a line and before its newline",
                partial.len()
            ),
            Self::Io(error) => write!(f, "the line could not be read: {error}"),
        }
    }
}

impl std::error::Error for LineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::TooLong { .. } | Self::Cut { .. } => None,
        }
    }
}

impl From<LineError> for std::io::Error {
    fn from(error: LineError) -> Self {
        match error {
            LineError::Io(error) => error,
            LineError::TooLong { .. } => Self::new(std::io::ErrorKind::InvalidData, error),
            LineError::Cut { .. } => Self::new(std::io::ErrorKind::UnexpectedEof, error),
        }
    }
}

/// Reads one line from `reader`, without its `\n`, decoding invalid UTF-8 lossily.
///
/// Returns `Ok(None)` when the peer closed before it sent any byte. The reader consumes the line
/// and its newline and nothing after them, so a second call reads the next line.
///
/// # Errors
///
/// [`LineError::TooLong`] when the line passes `limit` bytes before its newline,
/// [`LineError::Cut`] when the peer closes inside a line, and [`LineError::Io`] when a read fails.
pub fn read_line<R: BufRead>(reader: &mut R, limit: usize) -> Result<Option<String>, LineError> {
    let mut line = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(LineError::Io(error)),
        };
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(LineError::Cut { partial: line })
            };
        }
        let (taken, done) = match available.iter().position(|byte| *byte == b'\n') {
            Some(newline) => (newline, true),
            None => (available.len(), false),
        };
        if line.len().saturating_add(taken) > limit {
            return Err(LineError::TooLong { limit });
        }
        line.extend_from_slice(available.get(..taken).unwrap_or_default());
        reader.consume(if done { taken + 1 } else { taken });
        if done {
            return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
        }
    }
}

/// Takes the first complete line out of `partial`, without its `\n`.
///
/// Returns `Ok(None)` when `partial` holds no newline yet and is within `limit`.
fn take_line(partial: &mut Vec<u8>, limit: usize) -> Result<Option<String>, LineError> {
    match partial.iter().position(|byte| *byte == b'\n') {
        Some(newline) if newline <= limit => {
            let mut line: Vec<u8> = partial.drain(..=newline).collect();
            line.pop();
            Ok(Some(String::from_utf8_lossy(&line).into_owned()))
        }
        Some(_) => Err(too_long(partial, limit)),
        None if partial.len() > limit => Err(too_long(partial, limit)),
        None => Ok(None),
    }
}

fn too_long(partial: &mut Vec<u8>, limit: usize) -> LineError {
    partial.clear();
    LineError::TooLong { limit }
}

/// What a read of zero bytes means for the line in `partial`.
fn closed(partial: &mut Vec<u8>) -> Result<Option<String>, LineError> {
    if partial.is_empty() {
        Ok(None)
    } else {
        Err(LineError::Cut {
            partial: std::mem::take(partial),
        })
    }
}

/// Reads one line from `reader` into `partial` and returns it without its `\n`, decoding invalid
/// UTF-8 lossily.
///
/// `partial` holds the bytes read so far across calls. A read that fails, such as one that hits
/// the socket's read timeout, leaves them there, so the next call with the same `partial` goes on
/// with the same line. Bytes read past the newline stay in `partial` for the next call. Returns
/// `Ok(None)` when the peer closed before it sent any byte of a line.
///
/// # Errors
///
/// [`LineError::TooLong`] when the line passes `limit` bytes before its newline,
/// [`LineError::Cut`] when the peer closes inside a line, and [`LineError::Io`] when a read fails
/// or times out. `partial` is emptied on the first two and kept on the third.
pub fn read_line_resumable<R: Read + ?Sized>(
    reader: &mut R,
    partial: &mut Vec<u8>,
    limit: usize,
) -> Result<Option<String>, LineError> {
    let mut buf = [0u8; 1024];
    loop {
        if let Some(line) = take_line(partial, limit)? {
            return Ok(Some(line));
        }
        let read = match reader.read(&mut buf) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(LineError::Io(error)),
        };
        if read == 0 {
            return closed(partial);
        }
        partial.extend_from_slice(buf.get(..read).unwrap_or_default());
    }
}

/// [`read_line_resumable`] over an async reader.
///
/// A caller that drops the future, as a timeout does, keeps in `partial` every byte the reads
/// before the drop returned.
///
/// # Errors
///
/// The same as [`read_line_resumable`].
#[cfg(feature = "tokio")]
pub async fn read_line_resumable_async<R: tokio::io::AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    partial: &mut Vec<u8>,
    limit: usize,
) -> Result<Option<String>, LineError> {
    use tokio::io::AsyncReadExt as _;

    let mut buf = [0u8; 1024];
    loop {
        if let Some(line) = take_line(partial, limit)? {
            return Ok(Some(line));
        }
        let read = match reader.read(&mut buf).await {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(LineError::Io(error)),
        };
        if read == 0 {
            return closed(partial);
        }
        partial.extend_from_slice(buf.get(..read).unwrap_or_default());
    }
}

/// The bytes of `value` as one line: compact JSON followed by `\n`.
fn json_line<T: Serialize + ?Sized>(value: &T) -> std::io::Result<String> {
    let mut line = serde_json_lenient::to_string(value).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("the line did not serialize: {error}"),
        )
    })?;
    line.push('\n');
    Ok(line)
}

/// [`write_json_line`] over an async writer, flushed after the write.
///
/// # Errors
///
/// An [`std::io::ErrorKind::InvalidData`] error when `value` does not serialize, or the write's
/// or the flush's own error.
#[cfg(feature = "tokio")]
pub async fn write_json_line_async<W, T>(writer: &mut W, value: &T) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
    T: Serialize + ?Sized,
{
    use tokio::io::AsyncWriteExt as _;

    let line = json_line(value)?;
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await
}

/// Writes `value` to `writer` as compact JSON followed by `\n`, in one write.
///
/// # Errors
///
/// An [`std::io::ErrorKind::InvalidData`] error when `value` does not serialize, or the write's
/// own error.
pub fn write_json_line<W: Write, T: Serialize + ?Sized>(
    writer: &mut W,
    value: &T,
) -> std::io::Result<()> {
    writer.write_all(json_line(value)?.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_reader_refuses_a_cut_or_long_line() {
        let mut two = &b"{\"a\":1}\n{\"b\":2}\n"[..];
        assert_eq!(
            read_line(&mut two, 16).unwrap().as_deref(),
            Some("{\"a\":1}")
        );
        assert_eq!(
            read_line(&mut two, 16).unwrap().as_deref(),
            Some("{\"b\":2}")
        );
        assert!(read_line(&mut two, 16).unwrap().is_none());

        let mut exact = &b"12345678\n"[..];
        assert_eq!(
            read_line(&mut exact, 8).unwrap().as_deref(),
            Some("12345678")
        );

        let mut long = &b"123456789\n"[..];
        let error = read_line(&mut long, 8).unwrap_err();
        assert!(matches!(error, LineError::TooLong { limit: 8 }));
        assert_eq!(
            error.to_string(),
            "the line passed 8 bytes without a newline"
        );

        let mut endless = std::io::BufReader::with_capacity(4, std::io::repeat(b'x'));
        assert!(matches!(
            read_line(&mut endless, 64),
            Err(LineError::TooLong { limit: 64 })
        ));

        let mut cut = &b"{\"a\":"[..];
        let error = read_line(&mut cut, 64).unwrap_err();
        assert!(matches!(&error, LineError::Cut { partial } if partial == b"{\"a\":"));
        assert_eq!(
            error.to_string(),
            "the connection closed after 5 bytes of a line and before its newline"
        );
        assert_eq!(
            std::io::Error::from(error).kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    /// Hands out its chunks one read at a time, and a timeout where a chunk is `None`.
    struct Slices(std::collections::VecDeque<Option<&'static [u8]>>);

    impl Read for Slices {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.0.pop_front() {
                None => Ok(0),
                Some(None) => Err(std::io::ErrorKind::TimedOut.into()),
                Some(Some(chunk)) => {
                    buf[..chunk.len()].copy_from_slice(chunk);
                    Ok(chunk.len())
                }
            }
        }
    }

    #[test]
    fn line_reader_resumes_after_a_timeout() {
        let mut stream = Slices(
            [
                Some(&b"{\"a\":"[..]),
                None,
                Some(&b"1}\n{\"b\":2}\n{\"c\""[..]),
            ]
            .into_iter()
            .collect(),
        );
        let mut partial = Vec::new();
        let error = read_line_resumable(&mut stream, &mut partial, 64).unwrap_err();
        assert!(
            matches!(&error, LineError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        assert_eq!(partial, b"{\"a\":");
        assert_eq!(
            read_line_resumable(&mut stream, &mut partial, 64)
                .unwrap()
                .as_deref(),
            Some("{\"a\":1}")
        );
        assert_eq!(
            read_line_resumable(&mut stream, &mut partial, 64)
                .unwrap()
                .as_deref(),
            Some("{\"b\":2}")
        );
        let error = read_line_resumable(&mut stream, &mut partial, 64).unwrap_err();
        assert!(matches!(&error, LineError::Cut { partial } if partial == b"{\"c\""));
        assert!(partial.is_empty());
        assert!(
            read_line_resumable(&mut stream, &mut partial, 64)
                .unwrap()
                .is_none()
        );

        let mut long = &b"123456789\n"[..];
        let mut partial = Vec::new();
        assert!(matches!(
            read_line_resumable(&mut long, &mut partial, 8),
            Err(LineError::TooLong { limit: 8 })
        ));
        assert!(partial.is_empty());
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn async_line_writer_and_reader_round_trip() {
        let (mut near, mut far) = tokio::io::duplex(64);
        write_json_line_async(&mut near, &serde_json_lenient::json!({"a": 1}))
            .await
            .unwrap();
        write_json_line_async(&mut near, &serde_json_lenient::json!({"b": 2}))
            .await
            .unwrap();
        drop(near);
        let mut partial = Vec::new();
        assert_eq!(
            read_line_resumable_async(&mut far, &mut partial, 64)
                .await
                .unwrap()
                .as_deref(),
            Some("{\"a\":1}")
        );
        assert_eq!(
            read_line_resumable_async(&mut far, &mut partial, 64)
                .await
                .unwrap()
                .as_deref(),
            Some("{\"b\":2}")
        );
        assert!(
            read_line_resumable_async(&mut far, &mut partial, 64)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn line_writer_writes_compact_json_and_one_newline() {
        let mut out = Vec::new();
        write_json_line(
            &mut out,
            &serde_json_lenient::json!({"op": "x", "n": [1, 2]}),
        )
        .unwrap();
        let mut reader = &out[..];
        let line = read_line(&mut reader, 64).unwrap().unwrap();
        assert_eq!(out.last(), Some(&b'\n'));
        assert!(!line.contains(' '));
        assert!(read_line(&mut reader, 64).unwrap().is_none());
    }
}
