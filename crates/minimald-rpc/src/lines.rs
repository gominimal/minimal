//! One JSON value per line over a socket: the bounded line reader and the line writer that every
//! daemon's control socket and its clients use.

use std::io::{BufRead, Write};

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
    let mut line = serde_json_lenient::to_string(value).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("the line did not serialize: {error}"),
        )
    })?;
    line.push('\n');
    writer.write_all(line.as_bytes())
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
