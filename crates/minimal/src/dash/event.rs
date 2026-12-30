//! Crossterm event → [`Msg`] translation.

use crossterm::event::Event;

use crate::dash::app::Msg;

/// Only key events produce a message. Resizes and other events need just a redraw, which the
/// event loop does on every wake.
pub fn into_msg(event: Event) -> Option<Msg> {
    match event {
        Event::Key(key) => Some(Msg::Key(key)),
        _ => None,
    }
}
