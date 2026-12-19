//! The escape sequences a session teardown sends to put the outer terminal back in the state a
//! shell expects.
//!
//! `minimald` sends a narrow set computed from its screen model, and the `min` client keeps a
//! blind fallback for when the daemon's bytes never reach the tty. Both use these constants so
//! the two paths cannot drift. Every constant is a reset, and none turns a mode on.

/// X10 mouse reporting (press only) off.
pub const MOUSE_X10_OFF: &str = "\x1b[?9l";

/// Normal mouse tracking (press and release) off.
pub const MOUSE_PRESS_RELEASE_OFF: &str = "\x1b[?1000l";

/// Button-event mouse tracking (motion while a button is down) off.
pub const MOUSE_BUTTON_MOTION_OFF: &str = "\x1b[?1002l";

/// Any-event mouse tracking (motion whether or not a button is down) off.
pub const MOUSE_ANY_MOTION_OFF: &str = "\x1b[?1003l";

/// UTF-8 mouse coordinate encoding off.
pub const MOUSE_ENCODING_UTF8_OFF: &str = "\x1b[?1005l";

/// SGR mouse coordinate encoding off.
pub const MOUSE_ENCODING_SGR_OFF: &str = "\x1b[?1006l";

/// urxvt mouse coordinate encoding off.
pub const MOUSE_ENCODING_URXVT_OFF: &str = "\x1b[?1015l";

/// Bracketed paste off.
pub const BRACKETED_PASTE_OFF: &str = "\x1b[?2004l";

/// Application cursor keys off.
pub const APPLICATION_CURSOR_KEYS_OFF: &str = "\x1b[?1l";

/// Application keypad off (`DECKPNM`). This is the two-byte `ESC >`, not a DEC private mode.
pub const APPLICATION_KEYPAD_OFF: &str = "\x1b>";

/// Leave the alternate screen (`rmcup`).
///
/// Not inert when the terminal was never on the alternate screen: on xterm-family terminals it
/// still performs a `DECRC`-style cursor restore, which can jump the cursor to a stale saved
/// position. Send it only when the screen is known to be on the alternate buffer, or when the
/// alternative is a terminal stuck there.
pub const LEAVE_ALT_SCREEN: &str = "\x1b[?1049l";

/// Cursor visible again (`DECTCEM` set).
pub const SHOW_CURSOR: &str = "\x1b[?25h";

/// Reset every drawing attribute.
pub const SGR_RESET: &str = "\x1b[m";

/// Focus in/out reporting off.
pub const FOCUS_REPORTING_OFF: &str = "\x1b[?1004l";

/// `value` with every control character and every invisible format character escaped, so text
/// that a box or a project file controls cannot move the cursor, hide lines, set the terminal
/// title or reorder the text a person reads.
pub fn printable(value: &str) -> std::borrow::Cow<'_, str> {
    if !value.chars().any(needs_escape) {
        return std::borrow::Cow::Borrowed(value);
    }
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        if needs_escape(c) {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    std::borrow::Cow::Owned(escaped)
}

/// A control character (Cc), a format character (Cf, such as the
/// bidirectional overrides and isolates), or a line or paragraph separator.
#[must_use]
pub fn needs_escape(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
}
