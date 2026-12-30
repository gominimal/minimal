//! The daily update check. [`before_command`] is the per-command hook: it never waits and never
//! fails the command. It reads the cached result in `<state>/minimal/update-check.json`, spawns a
//! detached `min update-check --background` when the last check is older than [`INTERVAL`], and
//! prints the disclosure or the notice when one is due. The child makes one request with
//! [`REQUEST_BUDGET`] and no retry, records the answer, and always exits 0.
//!
//! "Up to date" is `latest == key`, so the client never orders versions and a misbehaving endpoint
//! cannot nag. An answer is kept with the key it was asked for, so a reinstall never reads an
//! answer meant for the build it replaced. The notice goes to stderr only, because stdout belongs
//! to the command's own output.

use std::io::IsTerminal as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cli::GlobalArgs;

mod notice;
mod request;
mod state;
mod switches;
#[cfg(test)]
mod tests;

pub use notice::{disclosure, disclosure_due, notice, notice_due};
use request::spawn_background;
pub use request::{
    USER_AGENT, answer_line, cmd_update_check, dry_run_lines, fetch_latest, request_url,
};
pub use state::{
    Install, State, acquire_lock, build_key, due, now_secs, read_install, read_state,
    record_answer, record_notified, release_lock, valid_field, valid_install_id, write_state,
};
use state::{claim_install_id, record_disclosed};
pub use switches::{ConfigState, UpdateDisabledReason, config_state_at, off_switch};

pub const ENDPOINT: &str = "https://update.minimal.dev/v1";
pub const ENDPOINT_VAR: &str = "MINIMAL_UPDATE_CHECK_URL";
pub const STATE_FILE: &str = "update-check.json";
pub const INSTALL_FILE: &str = "install.toml";
/// Held by the invocation that spawned the check, released by the child.
pub const LOCK_FILE: &str = "update-check.lock";
pub const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
pub const LOCK_STALE: Duration = Duration::from_secs(60 * 60);
/// The whole request, connect included. One attempt.
pub const REQUEST_BUDGET: Duration = Duration::from_secs(2);
pub const DOCS_URL: &str = "https://docs.minimal.dev/reference/telemetry#update-check";
/// The channel of a build nobody installed from a channel. It is never notified.
pub const SOURCE_CHANNEL: &str = "source";
/// The channel the installer records for a `--version` install. It is never told about another
/// pointer, because there is no `go.minimal.dev/pinned` to run.
pub const PINNED_CHANNEL: &str = "pinned";
/// Set by the installer for its own `min` calls (its probe, `finalize-install`, the stop of an
/// older daemon). Those mint no id, send nothing and print nothing, because they run before the
/// installer's closing card discloses the check.
pub const INSTALLER_VAR: &str = "MINIMAL_UNDER_INSTALLER";

/// `--minimal-dir`, else `$XDG_STATE_HOME/minimal`.
pub(crate) fn state_dir(global: &GlobalArgs) -> Option<PathBuf> {
    global
        .minimal_dir
        .clone()
        .or_else(|| paths::try_minimal_state_dir().map(|p| AsRef::<Path>::as_ref(&p).to_path_buf()))
}

fn off(global: &GlobalArgs) -> Option<UpdateDisabledReason> {
    off_switch(config_state(global), |n| std::env::var_os(n)).or_else(|| {
        global
            .minimal_dir
            .is_some()
            .then_some(UpdateDisabledReason::MinimalDir)
    })
}

/// A user file cannot turn on what the organization's file (`/etc/minimal/config.toml`) turned off.
/// A file that exists but cannot be read or parsed turns the check off, since it may carry
/// `enabled = false` next to the typo. A config directory that does not resolve counts as
/// unreadable the same way, and resolving it never panics, because this runs before every command.
///
/// Read silently, not through [`crate::config`]'s readers, which print an organization file's error
/// and refused store rules on stderr. That is wrong before every command, and `min proxy`'s stderr
/// is ssh's.
fn config_state(global: &GlobalArgs) -> ConfigState {
    let user = paths::try_minimal_config_dir_with_override(global.config_dir.as_deref());
    config_state_at(
        user.as_deref(),
        Path::new(boxes::client::config::ORGANIZATION_CONFIG_PATH),
    )
}

pub fn under_installer(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
    var(INSTALLER_VAR).is_some_and(|v| !v.is_empty())
}

/// The completion machinery is a hot path that runs per keystroke, and `min version` must print
/// only its own output.
pub fn skip_for(command: &Option<crate::cli::Command>) -> bool {
    use crate::cli::Command;
    matches!(
        command,
        Some(
            Command::UpdateCheck(_)
                | Command::Completions(_)
                | Command::CompleteSessionStr(_)
                | Command::Version
        )
    )
}

/// Short commands whose output scrolls past. A command that takes the terminal (bare `min`, a
/// session attach, `run`, a task, the dashboard, `proxy`, whose stderr is ssh's) paints over the
/// line, so the disclosure and the notice wait for a command of this kind.
pub fn leaves_the_notice_visible(command: &Option<crate::cli::Command>) -> bool {
    use crate::cli::Command;
    matches!(
        command,
        Some(
            Command::Ls(_)
                | Command::Loadout(_)
                | Command::Net(_)
                | Command::Dirs
                | Command::Init(_)
                | Command::Add(_)
                | Command::Update(_)
                | Command::Login(_)
                | Command::Auth(_)
                | Command::Secret(_)
                | Command::Bug(_)
                | Command::Diag(_)
        )
    )
}

pub fn before_command(global: &GlobalArgs, command: &Option<crate::cli::Command>) {
    if skip_for(command) || under_installer(|n| std::env::var_os(n)) {
        return;
    }
    if off(global).is_some() {
        return;
    }
    let Some(dir) = state_dir(global) else {
        return;
    };
    let state_path = dir.join(STATE_FILE);
    let mut state = read_state(&state_path);
    let install = read_install(&dir, std::env::current_exe().ok().as_deref());
    let tty = std::io::stderr().is_terminal();

    // Minted under the spawn lock, so two first commands that run together mint one id between
    // them. Otherwise one install would count twice.
    let first_run = state.install_id.is_none();
    if first_run {
        match claim_install_id(&dir, &state_path) {
            Ok(claimed) => state = claimed,
            Err(_) => return,
        }
    }
    let visible = leaves_the_notice_visible(command);
    let disclose = disclosure_due(&state, tty) && visible;
    if disclose {
        state.disclosed = true;
        let _ = writeln!(std::io::stderr(), "{}", disclosure());
        if record_disclosed(&state_path).is_err() {
            return;
        }
    }
    // No request in the command that minted the id, nor in the one that printed the disclosure.
    // Without a terminal (an agent, a script) the install is counted from its second command, and
    // its first short command with a terminal still discloses and sends nothing that time.
    if first_run || disclose {
        return;
    }
    // A terminal that has not read the disclosure yet (its commands so far took the screen) sends
    // nothing either. Without a terminal there is no line to wait for.
    if tty && !state.disclosed {
        return;
    }

    if due(&state, now_secs()) {
        let lock = dir.join(LOCK_FILE);
        // The child releases the lock when it is done. A child that never started would otherwise
        // hold it for LOCK_STALE.
        if acquire_lock(&lock) && !spawn_background(global) {
            release_lock(&lock);
        }
    }

    if tty
        && visible
        && let Some(latest) = notice_due(&state, &install)
    {
        let text = notice(&install, latest);
        let _ = writeln!(std::io::stderr(), "{text}");
        record_notified(&state_path, latest);
    }
}
