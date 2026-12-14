//! Pins the refusal string that `scripts/install.sh` shares with the `min` CLI.
//!
//! The installer decides whether an upgrade would destroy live work by matching the text an older
//! `min stop` prints, `daemon has active sessions; pass --force to shut down anyway`. Those
//! releases cannot change, so the installer's literal must keep matching them. If it drifts, the
//! installer force-stops a daemon with live sessions while every installer test stays green,
//! because the harness stubs `min` with its own copy of the string. The installer is read as text
//! so `common` takes no dependency on it.

use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root two levels above crates/common")
        .to_path_buf()
}

#[test]
fn installer_matches_the_message_the_cli_actually_prints() {
    let root = repo_root();

    let installer_path = root.join("scripts/install.sh");
    let installer =
        std::fs::read_to_string(&installer_path).expect("failed to read scripts/install.sh");

    let needle = installer
        .lines()
        .find_map(|line| line.trim().strip_prefix("sessions_live_msg='"))
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap_or_else(|| {
            panic!(
                "no `sessions_live_msg='…'` assignment in {}; the upgrade prompt's signal moved \
                 or was renamed, and this gate must move with it",
                installer_path.display()
            )
        });

    assert!(
        !needle.is_empty(),
        "sessions_live_msg is empty: every `min stop` failure would match it and every upgrade \
         with a stopped daemon would prompt"
    );

    // Released clients carry this text, so it is fixed here instead of read from the CLI source.
    let released = "daemon has active sessions; pass --force to shut down anyway";
    assert!(
        released.contains(needle),
        "scripts/install.sh gates the upgrade prompt on the substring {needle:?}, which the \
         refusal of an older `min stop` ({released:?}) does not contain. That refusal is the \
         installer's only signal that an upgrade over an older client is about to end live \
         sessions."
    );

    // `min host stop` refuses nothing, so the installer prints the refusal itself.
    assert!(
        installer.contains("echo \"$sessions_live_msg\" >&2"),
        "{} no longer prints $sessions_live_msg for its own running-box check, so an upgrade \
         with `min host stop` never asks before it ends a box",
        installer_path.display(),
    );
}
