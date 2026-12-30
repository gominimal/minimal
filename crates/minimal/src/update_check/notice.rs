//! The one-time disclosure, the update notice, and when each is owed.

use super::{DOCS_URL, Install, PINNED_CHANNEL, SOURCE_CHANNEL, State};

/// The line printed before the first short command with a terminal
/// (see [`super::leaves_the_notice_visible`]), before any request. Its items must match the
/// installer's closing card and the telemetry page.
pub fn disclosure() -> String {
    format!(
        "min checks once a day whether a newer release of its channel exists, sending its channel, \
         version, OS, architecture, install method, where the install command was copied from \
         (for example, the docs) and a random install id to update.minimal.dev. Where the install \
         command was copied from names a page or a file, not a person or a machine. \
         Off: MINIMAL_TELEMETRY=0, or [telemetry] enabled = false in config.toml. {DOCS_URL}"
    )
}

/// The update notice. It prints no update command, because the docs page has one per install
/// method.
pub fn notice(install: &Install, latest: &str) -> String {
    format!(
        "min {}: the {} channel is now at {latest}. How to update: {DOCS_URL}",
        version::VERSION,
        install.channel
    )
}

/// Owed when not yet shown and a terminal is present, whatever the install id, so an install
/// first run by a script or an agent still discloses on its first interactive run.
pub fn disclosure_due(state: &State, tty: bool) -> bool {
    tty && !state.disclosed
}

/// Owed for a channel install whose answer for this channel and installed key names a different
/// key and has not been told yet.
pub fn notice_due<'a>(state: &'a State, install: &Install) -> Option<&'a str> {
    if install.channel == SOURCE_CHANNEL || install.channel == PINNED_CHANNEL {
        return None;
    }
    let latest = state.latest.as_deref()?;
    if state.latest_channel.as_deref() != Some(install.channel.as_str())
        || state.latest_key.as_deref() != Some(install.key.as_str())
    {
        return None;
    }
    if latest == install.key || state.notified.as_deref() == Some(latest) {
        return None;
    }
    Some(latest)
}
