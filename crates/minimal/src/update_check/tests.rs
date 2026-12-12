use super::state::{
    ClaimFailed, claim_install_id, new_install_id, record_disclosed, valid_install_id,
};
use super::*;
use std::ffi::OsString;
use std::time::SystemTime;

fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
    move |n| {
        pairs
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| OsString::from(v))
    }
}

#[test]
fn the_switches_each_turn_it_off_in_order() {
    assert_eq!(off_switch(ConfigState::Enabled, env(&[])), None);
    assert_eq!(
        off_switch(ConfigState::Enabled, env(&[("DO_NOT_TRACK", "1")])),
        Some(UpdateDisabledReason::Env("DO_NOT_TRACK"))
    );
    assert_eq!(
        off_switch(ConfigState::Enabled, env(&[("CI", "true")])),
        Some(UpdateDisabledReason::Env("CI"))
    );
    assert_eq!(
        off_switch(ConfigState::Enabled, env(&[("CI", "")])),
        None,
        "an empty CI is unset"
    );
    for v in ["0", "false", "NO", " off "] {
        assert_eq!(
            off_switch(ConfigState::Enabled, env(&[("MINIMAL_TELEMETRY", v)])),
            Some(UpdateDisabledReason::Env("MINIMAL_TELEMETRY")),
            "{v:?} is falsy"
        );
    }
    assert_eq!(
        off_switch(ConfigState::Enabled, env(&[("MINIMAL_TELEMETRY", "1")])),
        None,
        "the OTel opt-in is not a switch here"
    );
    let user = PathBuf::from("/home/u/.config/minimal/config.toml");
    assert_eq!(
        off_switch(ConfigState::Disabled(user.clone()), env(&[])),
        Some(UpdateDisabledReason::Config(user.clone()))
    );
    assert_eq!(
        off_switch(ConfigState::Unreadable(Some(user.clone())), env(&[])),
        Some(UpdateDisabledReason::ConfigUnreadable(Some(user.clone()))),
        "an unreadable config fails closed, and says that, not a setting it may not hold"
    );
    assert!(
        UpdateDisabledReason::ConfigUnreadable(Some(user.clone()))
            .to_string()
            .contains("/home/u/.config/minimal/config.toml, which could not be read")
    );
    assert_eq!(
        off_switch(ConfigState::Disabled(user), env(&[("DO_NOT_TRACK", "1")])),
        Some(UpdateDisabledReason::Env("DO_NOT_TRACK")),
        "the environment is named ahead of the config"
    );
}

/// D9: `OTEL_SDK_DISABLED=true` turns off everything, the check included.
/// Read as mlog reads it: `true` in any case, and no other value.
#[test]
fn otel_sdk_disabled_turns_the_check_off_too() {
    for v in ["true", "TRUE", "True"] {
        assert_eq!(
            off_switch(ConfigState::Enabled, env(&[("OTEL_SDK_DISABLED", v)])),
            Some(UpdateDisabledReason::Env("OTEL_SDK_DISABLED")),
            "{v:?}"
        );
    }
    for v in ["1", "yes", "false", ""] {
        assert_eq!(
            off_switch(ConfigState::Enabled, env(&[("OTEL_SDK_DISABLED", v)])),
            None,
            "{v:?} is not the veto, as in mlog"
        );
    }
}

/// The child is muted signal by signal, never by a veto: with the parent
/// opted in and an endpoint set, the child's environment exports nothing
/// and spools nothing (mlog's own reading of it), and names none of the
/// check's switches, so the child still makes its request.
#[test]
fn the_child_is_muted_without_a_veto() {
    let parent = [
        ("MINIMAL_TELEMETRY", "1"),
        (
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "http://collector.example:4318",
        ),
        ("MINIMAL_OTEL_SPOOL", "1"),
    ];
    let child = |n: &str| {
        request::CHILD_MUTE
            .iter()
            .chain(parent.iter())
            .find(|(k, _)| *k == n)
            .map(|(_, v)| (*v).to_string())
    };
    let exports = mlog::otel::guest_exports(child);
    assert!(!exports.spool, "{exports:?}");
    assert!(exports.traces.url.is_none(), "{exports:?}");
    assert!(exports.logs.url.is_none(), "{exports:?}");
    let as_os = |n: &str| child(n).map(OsString::from);
    assert_eq!(
        off_switch(ConfigState::Enabled, as_os),
        None,
        "the mute is not one of the check's switches"
    );
}

#[test]
fn the_build_key_is_the_embedded_hash_else_the_version() {
    assert_eq!(build_key("0.8.0-dev.198.ge8f53f6e"), "e8f53f6e");
    assert_eq!(build_key("0.7.1"), "0.7.1");
    assert_eq!(
        build_key("0.7.1-dev.3.gzz"),
        "0.7.1-dev.3.gzz",
        "not a hash"
    );
}

#[test]
fn the_install_file_precedence_is_user_then_package_then_source() {
    let tmp = tempfile::TempDir::new().unwrap();
    let state = tmp.path().join("state");
    let prefix = tmp.path().join("prefix");
    let exe = prefix.join("bin").join("min");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(prefix.join("share").join("minimal")).unwrap();

    let source = read_install(&state, Some(&exe));
    assert_eq!(source.channel, SOURCE_CHANNEL);
    assert_eq!(source.key, build_key(version::VERSION));

    std::fs::write(
        prefix.join("share").join("minimal").join(INSTALL_FILE),
        "channel = \"stable\"\nmethod = \"brew\"\nkey = \"0.7.0\"\n",
    )
    .unwrap();
    let packaged = read_install(&state, Some(&exe));
    assert_eq!(
        (
            packaged.channel.as_str(),
            packaged.method.as_str(),
            packaged.key.as_str()
        ),
        ("stable", "brew", "0.7.0")
    );

    std::fs::create_dir_all(prefix.join("bin")).unwrap();
    std::fs::write(&exe, b"").unwrap();
    let other = tmp.path().join("target").join("min");
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    std::fs::write(&other, b"").unwrap();
    let record = |bin: &Path| {
        format!(
            "channel = \"nightly\"\nmethod = \"installer\"\nkey = \"5a93a07a\"\nbin = '{}'\n",
            bin.display()
        )
    };
    std::fs::write(state.join(INSTALL_FILE), record(&other)).unwrap();
    assert_eq!(
        read_install(&state, Some(&exe)).method,
        "brew",
        "a record for another binary is not this one's"
    );
    std::fs::write(state.join(INSTALL_FILE), record(&exe)).unwrap();
    assert_eq!(
        read_install(&state, Some(&other)).channel,
        SOURCE_CHANNEL,
        "a development build beside an installer install reports as source"
    );
    std::fs::write(
        state.join(INSTALL_FILE),
        "channel = \"nightly\"\nmethod = \"installer\"\nkey = \"5a93a07a\"\n",
    )
    .unwrap();
    assert_eq!(
        read_install(&state, Some(&exe)).method,
        "brew",
        "a record that names no binary describes none"
    );
    std::fs::write(state.join(INSTALL_FILE), record(&exe)).unwrap();
    let user = read_install(&state, Some(&exe));
    assert_eq!(
        (
            user.channel.as_str(),
            user.method.as_str(),
            user.key.as_str()
        ),
        ("nightly", "installer", "5a93a07a")
    );

    std::fs::write(state.join(INSTALL_FILE), "channel = \n").unwrap();
    assert_eq!(
        read_install(&state, Some(&exe)).method,
        "brew",
        "an unparsable user file is absent"
    );
    std::fs::write(
        state.join(INSTALL_FILE),
        "channel = \"../x?a=b\"\nmethod = \"installer\"\nkey = \"0.7.1\"\n",
    )
    .unwrap();
    assert_eq!(
        read_install(&state, Some(&exe)).method,
        "brew",
        "a field outside the charset makes the file absent"
    );
    std::fs::write(
        state.join(INSTALL_FILE),
        "channel = \"stable\"\nmethod = \"installer\"\nkey = \"0.7.1\\u001b[31m\"\n",
    )
    .unwrap();
    assert_eq!(
        read_install(&state, Some(&exe)).method,
        "brew",
        "a control character makes the file absent"
    );
}

#[test]
fn install_fields_are_the_installer_charset_bounded() {
    for ok in [
        "stable",
        "0.7.1",
        "5a93a07a",
        "installer",
        "0.8.0-dev.198.ge8f53f6e",
    ] {
        assert!(valid_field(ok), "{ok}");
    }
    for bad in [
        "",
        "../x",
        "a?b=c",
        "a&b",
        "a b",
        "\u{1b}[31m",
        &"x".repeat(65),
    ] {
        assert!(!valid_field(bad), "{bad:?}");
    }
}

#[test]
fn the_state_round_trips_and_a_bad_file_is_the_default() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join("sub").join(STATE_FILE);
    assert_eq!(read_state(&path), State::default());
    let state = State {
        install_id: Some("0f4b7c1e-2d3a-4b5c-8d6e-7f8091a2b3c4".into()),
        checked_at: Some(7),
        latest: Some("0.7.2".into()),
        latest_channel: Some("stable".into()),
        latest_key: Some("0.7.1".into()),
        notified: None,
        disclosed: true,
    };
    write_state(&path, &state).unwrap();
    assert_eq!(read_state(&path), state);
    assert!(
        std::fs::read_dir(path.parent().unwrap()).unwrap().count() == 1,
        "no temp file left behind"
    );
    std::fs::write(&path, "{not json").unwrap();
    assert_eq!(read_state(&path), State::default());
}

/// Two first commands at once mint one id between them: the second finds
/// the first's on disk under the lock, and a child's answer written in the
/// meantime is not clobbered by the disclosure write.
#[test]
fn a_first_run_claims_one_id_and_keeps_what_was_written_meanwhile() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path();
    let path = dir.join(STATE_FILE);
    let first = claim_install_id(dir, &path).expect("minted");
    let second = claim_install_id(dir, &path).expect("read back");
    assert_eq!(first.install_id, second.install_id, "one id for both");
    assert!(!dir.join(LOCK_FILE).exists(), "the lock is released");
    // the lock held by another command: no mint, no clobber
    std::fs::write(dir.join(LOCK_FILE), b"").unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        claim_install_id(dir, &path),
        Err(ClaimFailed::Locked)
    ));
    assert!(!path.exists(), "nothing written while the lock is held");
    std::fs::remove_file(dir.join(LOCK_FILE)).unwrap();
    // a state file that cannot be written is told apart from the lock: the
    // message names the file, and running again would not cure it
    let blocked = dir.join("not-a-dir");
    std::fs::write(&blocked, b"").unwrap();
    match claim_install_id(dir, &blocked.join(STATE_FILE)) {
        Err(ClaimFailed::NotSaved { path, .. }) => assert_eq!(path, blocked.join(STATE_FILE)),
        other => panic!("expected NotSaved, got {other:?}"),
    }
    assert!(
        !dir.join(LOCK_FILE).exists(),
        "the lock is released after a failed write"
    );
    // a child's answer lands between the read and the disclosure write
    let state = claim_install_id(dir, &path).unwrap();
    record_answer(&path, "0.7.1", Some(("stable".into(), "0.7.2".into())));
    record_disclosed(&path).unwrap();
    let read = read_state(&path);
    assert!(read.disclosed);
    assert_eq!(
        read.latest.as_deref(),
        Some("0.7.2"),
        "the answer written meanwhile stays"
    );
    assert_eq!(read.install_id, state.install_id);
}

/// A hand-edited state file cannot put anything into the request query or
/// onto the terminal: a field outside its charset reads as absent (the id
/// is minted again, the pointer fetched again), the rest is kept.
#[test]
fn a_state_field_outside_its_charset_reads_as_absent() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join(STATE_FILE);
    let state = State {
        install_id: Some("id&x=1".into()),
        checked_at: Some(7),
        latest: Some("0.7.2\u{1b}[31m".into()),
        latest_channel: Some("stable".into()),
        latest_key: Some("0.7.1?x".into()),
        notified: Some("../etc".into()),
        disclosed: true,
    };
    write_state(&path, &state).unwrap();
    let read = read_state(&path);
    assert_eq!(read.install_id, None);
    assert_eq!(read.latest, None);
    assert_eq!(read.notified, None);
    assert_eq!(read.latest_key, None);
    assert_eq!(read.latest_channel.as_deref(), Some("stable"));
    assert_eq!(read.checked_at, Some(7));
    assert!(read.disclosed);
    assert!(valid_install_id(&new_install_id()), "what we mint passes");
}

#[test]
fn a_check_is_due_daily() {
    let day = INTERVAL.as_secs();
    assert!(due(&State::default(), 1_000_000));
    let s = State {
        checked_at: Some(1_000_000),
        ..State::default()
    };
    assert!(!due(&s, 1_000_000 + day - 1));
    assert!(due(&s, 1_000_000 + day));
    assert!(!due(&s, 999_000), "a clock that went backwards is not due");
    // a stamp a little ahead is skew and not due; one more than a day ahead (a wrong clock
    // once, a copied state file) is due now rather than holding the check off for weeks
    assert!(!due(&s, 1_000_000 - 3_600), "an hour of skew is not due");
    assert!(
        due(&s, 1_000_000 - day - 1),
        "more than a day ahead is due now"
    );
}

#[test]
fn the_lock_is_exclusive_until_stale() {
    let tmp = tempfile::TempDir::new().unwrap();
    let lock = tmp.path().join(LOCK_FILE);
    assert!(acquire_lock(&lock));
    assert!(!acquire_lock(&lock), "held");
    let old = SystemTime::now() - LOCK_STALE - Duration::from_secs(1);
    std::fs::File::options()
        .write(true)
        .open(&lock)
        .unwrap()
        .set_modified(old)
        .unwrap();
    assert!(acquire_lock(&lock), "a stale lock is taken over");
    release_lock(&lock);
    assert!(acquire_lock(&lock), "released");
}

/// A fresh install has no `<state>/minimal` yet: the first command makes
/// it and mints the id, rather than reading a lock it cannot create as held
/// on every run.
#[test]
fn a_missing_state_dir_is_made_not_a_dead_end() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().join("state").join("minimal");
    let path = dir.join(STATE_FILE);
    assert!(acquire_lock(&dir.join(LOCK_FILE)));
    release_lock(&dir.join(LOCK_FILE));
    std::fs::remove_dir_all(tmp.path().join("state")).unwrap();
    let state = claim_install_id(&dir, &path).expect("minted in a directory that did not exist");
    assert!(state.install_id.is_some());
    assert_eq!(
        read_state(&path).install_id,
        state.install_id,
        "and written"
    );
}

#[test]
fn the_disclosure_is_owed_on_the_first_terminal_run_whatever_came_before() {
    let fresh = State::default();
    assert!(disclosure_due(&fresh, true));
    assert!(!disclosure_due(&fresh, false), "no terminal, no text");
    let scripted_first = State {
        install_id: Some("id".into()),
        ..State::default()
    };
    assert!(
        disclosure_due(&scripted_first, true),
        "an id minted by a script's run does not count as disclosed"
    );
    let shown = State {
        disclosed: true,
        ..scripted_first
    };
    assert!(!disclosure_due(&shown, true), "once");
}

#[test]
fn recording_an_answer_keeps_what_another_command_wrote_meanwhile() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join(STATE_FILE);
    write_state(
        &path,
        &State {
            install_id: Some("id".into()),
            ..State::default()
        },
    )
    .unwrap();
    // Between the child's read and its write, a command told the user
    // about 0.7.2 and wrote `notified`.
    write_state(
        &path,
        &State {
            install_id: Some("id".into()),
            notified: Some("0.7.2".into()),
            disclosed: true,
            ..State::default()
        },
    )
    .unwrap();
    record_answer(&path, "0.7.1", Some(("stable".into(), "0.7.2".into())));
    let after = read_state(&path);
    assert_eq!(
        after.notified.as_deref(),
        Some("0.7.2"),
        "the notice is not printed again"
    );
    assert!(after.disclosed);
    assert_eq!(after.latest.as_deref(), Some("0.7.2"));
    assert!(after.checked_at.is_some());
    record_answer(&path, "0.7.1", None);
    let failed = read_state(&path);
    assert_eq!(
        failed.latest.as_deref(),
        Some("0.7.2"),
        "a failed check keeps the last answer"
    );
    assert!(
        failed.checked_at.is_some(),
        "and still counts as a check, so there is no retry storm"
    );
}

#[test]
fn recording_the_notice_keeps_an_answer_that_landed_meanwhile() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join(STATE_FILE);
    write_state(
        &path,
        &State {
            install_id: Some("id".into()),
            ..State::default()
        },
    )
    .unwrap();
    // The child finished between this command's read and its notice.
    record_answer(&path, "0.7.1", Some(("stable".into(), "0.7.2".into())));
    record_notified(&path, "0.7.2");
    let after = read_state(&path);
    assert_eq!(after.notified.as_deref(), Some("0.7.2"));
    assert_eq!(
        after.latest.as_deref(),
        Some("0.7.2"),
        "the child's answer survives the notice"
    );
    assert!(
        after.checked_at.is_some(),
        "and so does its checked_at, so no second check is spawned"
    );
}

#[test]
fn the_notice_is_owed_once_per_new_pointer_on_a_channel_install() {
    let install = Install {
        channel: "stable".into(),
        method: "installer".into(),
        key: "0.7.1".into(),
        origin: None,
    };
    let mut state = State {
        latest: Some("0.7.2".into()),
        latest_channel: Some("stable".into()),
        latest_key: Some("0.7.1".into()),
        ..State::default()
    };
    assert_eq!(notice_due(&state, &install), Some("0.7.2"));
    state.notified = Some("0.7.2".into());
    assert_eq!(notice_due(&state, &install), None, "told already");
    state.latest = Some("0.7.3".into());
    assert_eq!(
        notice_due(&state, &install),
        Some("0.7.3"),
        "a newer pointer is told again"
    );
    state.latest = Some("0.7.1".into());
    assert_eq!(
        notice_due(&state, &install),
        None,
        "the installed key is up to date"
    );
    state.latest = Some("0.7.9".into());
    state.latest_channel = Some("nightly".into());
    assert_eq!(
        notice_due(&state, &install),
        None,
        "an answer for another channel is not this install's"
    );
    state.latest_channel = Some("source".into());
    let source = Install::source();
    state.latest = Some("anything".into());
    assert_eq!(
        notice_due(&state, &source),
        None,
        "a source build is never notified"
    );
}

/// A `--version` install (`channel = "pinned"`) is counted and never told: there is no channel to
/// upgrade along. A command that takes the terminal does not get the notice; a plain one does.
#[test]
fn a_pinned_install_is_never_told_and_the_notice_waits_for_a_plain_command() {
    let state = State {
        latest: Some("0.9.0".into()),
        latest_channel: Some(PINNED_CHANNEL.into()),
        ..Default::default()
    };
    let pinned = Install {
        channel: PINNED_CHANNEL.into(),
        method: "installer".into(),
        key: "0.8.0".into(),
        origin: None,
    };
    assert_eq!(notice_due(&state, &pinned), None);
    assert!(
        !leaves_the_notice_visible(&None),
        "bare `min` attaches to a box"
    );
    assert!(leaves_the_notice_visible(&Some(crate::cli::Command::Dirs)));
    assert!(!leaves_the_notice_visible(&Some(crate::cli::Command::Dash)));
    // A debug-only command: a release build of the tests has no such name.
    #[cfg(debug_assertions)]
    assert!(!leaves_the_notice_visible(&Some(
        crate::cli::Command::DebugAnswererCommand
    )));
}

#[test]
fn the_notice_names_the_pointer_and_the_docs_page() {
    let install = Install {
        channel: "stable".into(),
        method: "installer".into(),
        key: "0.7.1".into(),
        origin: None,
    };
    let text = notice(&install, "0.7.2");
    assert!(text.contains("0.7.2"), "{text}");
    assert!(
        text.contains(
            "the stable channel is now at 0.7.2. How to update: https://docs.minimal.dev/"
        ),
        "{text}"
    );
    let brew = Install {
        method: "brew".into(),
        ..install.clone()
    };
    assert!(
        notice(&brew, "0.7.2")
            .contains("is now at 0.7.2. How to update: https://docs.minimal.dev/")
    );
    let other = Install {
        method: "snap".into(),
        ..install
    };
    assert!(notice(&other, "0.7.2").contains(DOCS_URL));
    assert!(disclosure().contains("MINIMAL_TELEMETRY=0"));
}

#[test]
fn the_request_carries_the_six_fields_and_nothing_more() {
    let install = Install {
        channel: "stable".into(),
        method: "installer".into(),
        key: "0.7.1".into(),
        origin: None,
    };
    let url = request_url("https://u.example/v1/", &install, "abc");
    let (path, query) = url.split_once('?').unwrap();
    assert_eq!(path, "https://u.example/v1/stable/0.7.1");
    let keys: Vec<_> = query
        .split('&')
        .map(|kv| kv.split_once('=').unwrap().0)
        .collect();
    assert_eq!(keys, ["os", "arch", "install", "id"]);
    assert!(query.ends_with("install=installer&id=abc"));
}

/// A stub answering `status` after `delay`, on 127.0.0.1; the URL to GET.
fn stub(status: &'static str, body: &'static str, delay: Duration) -> String {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(1) {
            let mut s = stream.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            std::thread::sleep(delay);
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    format!("http://127.0.0.1:{port}/v1/stable/0.7.1?os=linux&arch=x86_64&install=installer&id=x")
}

#[tokio::test]
async fn a_good_answer_is_the_channel_and_the_pointer() {
    let url = stub(
        "200 OK",
        r#"{"channel":"stable","latest":"0.7.2"}"#,
        Duration::ZERO,
    );
    assert_eq!(
        fetch_latest(&url).await,
        Some(("stable".into(), "0.7.2".into()))
    );
}

#[tokio::test]
async fn a_404_an_odd_body_and_a_slow_endpoint_are_silent_within_the_budget() {
    let url = stub("404 Not Found", "{}", Duration::ZERO);
    assert_eq!(fetch_latest(&url).await, None);
    let url = stub(
        "200 OK",
        r#"{"channel":"stable","latest":"../x"}"#,
        Duration::ZERO,
    );
    assert_eq!(
        fetch_latest(&url).await,
        None,
        "a pointer outside the charset is refused"
    );
    let url = stub(
        "200 OK",
        r#"{"channel":"stable","latest":"0.7.2"}"#,
        REQUEST_BUDGET + Duration::from_secs(2),
    );
    let t0 = std::time::Instant::now();
    assert_eq!(fetch_latest(&url).await, None);
    assert!(
        t0.elapsed() < REQUEST_BUDGET + Duration::from_millis(900),
        "gave up at the budget: {:?}",
        t0.elapsed()
    );
    let unreachable = "http://127.0.0.1:9/v1/stable/0.7.1";
    assert_eq!(fetch_latest(unreachable).await, None);
}

/// The disclosure is one sentence for a person: it names the switches by their
/// settings, with no type name of this module's in it.
#[test]
fn the_disclosure_reads_as_a_sentence() {
    let text = disclosure();
    assert!(
        text.contains("Off: MINIMAL_TELEMETRY=0, or [telemetry] enabled = false in config.toml."),
        "{text}"
    );
    assert!(
        !text.contains("UpdateDisabledReason") && !text.contains("::"),
        "{text}"
    );
    assert!(text.ends_with(DOCS_URL), "{text}");
}

/// The config files are read without a panic: a config directory that does
/// not resolve fails closed, and each outcome names the file it came from.
#[test]
fn the_config_state_names_its_file_and_never_panics() {
    let tmp = tempfile::TempDir::new().unwrap();
    let user_dir = tmp.path().join("user");
    let org = tmp.path().join("org.toml");
    assert_eq!(
        config_state_at(None, &org),
        ConfigState::Unreadable(None),
        "no config directory is unreadable, not a panic"
    );
    assert_eq!(config_state_at(Some(&user_dir), &org), ConfigState::Enabled);
    std::fs::write(&org, "[telemetry]\nenabled = false\n").unwrap();
    assert_eq!(
        config_state_at(Some(&user_dir), &org),
        ConfigState::Disabled(org.clone())
    );
    std::fs::create_dir_all(&user_dir).unwrap();
    std::fs::write(user_dir.join("config.toml"), "[telemetry\n").unwrap();
    assert_eq!(
        config_state_at(Some(&user_dir), &org),
        ConfigState::Unreadable(Some(user_dir.join("config.toml"))),
        "an unreadable file wins over one that turns the check off"
    );
}

/// Every refusal says what to do next, in a sentence of its own.
#[test]
fn each_switch_names_its_remedy() {
    let org = PathBuf::from(boxes::client::config::ORGANIZATION_CONFIG_PATH);
    let user = PathBuf::from("/home/u/.config/minimal/config.toml");
    let cases = [
        (UpdateDisabledReason::Env("CI"), "Unset CI to run it."),
        (
            UpdateDisabledReason::Config(user.clone()),
            "Remove that line, or set enabled = true, in /home/u/.config/minimal/config.toml",
        ),
        (UpdateDisabledReason::Config(org), "only an administrator"),
        (
            UpdateDisabledReason::ConfigUnreadable(Some(user)),
            "Fix /home/u/.config/minimal/config.toml to run it.",
        ),
        (UpdateDisabledReason::ConfigUnreadable(None), "Set HOME"),
        (UpdateDisabledReason::MinimalDir, "without --minimal-dir"),
    ];
    for (reason, want) in cases {
        assert!(
            reason.remedy().contains(want),
            "{reason}: {}",
            reason.remedy()
        );
    }
}

/// The installer's own `min` calls are kept out of the check.
#[test]
fn the_installer_guard_is_its_variable_set_and_not_empty() {
    assert!(under_installer(env(&[(INSTALLER_VAR, "1")])));
    assert!(!under_installer(env(&[(INSTALLER_VAR, "")])));
    assert!(!under_installer(env(&[])));
}

/// `min update-check` prints the answer in the notice's words, and never
/// calls a pointer newer: the client does not order versions.
#[test]
fn the_answer_line_states_the_pointer_and_the_installed_key() {
    assert_eq!(
        answer_line("stable", "0.7.2", "0.7.1"),
        "the stable channel is at 0.7.2. You have 0.7.1."
    );
    assert_eq!(
        answer_line("stable", "0.7.1", "0.7.1"),
        "the stable channel is at 0.7.1. You have it."
    );
    assert!(!answer_line("stable", "0.7.0", "0.7.1").contains("newer"));
}

/// A reinstall leaves the cached answer behind: an answer asked for another
/// installed key is not told to this build.
#[test]
fn an_answer_for_another_key_is_not_told() {
    let tmp = tempfile::TempDir::new().unwrap();
    let path = tmp.path().join(STATE_FILE);
    record_answer(&path, "0.7.1", Some(("stable".into(), "0.7.2".into())));
    let state = read_state(&path);
    assert_eq!(state.latest_key.as_deref(), Some("0.7.1"));
    let reinstalled = Install {
        channel: "stable".into(),
        method: "installer".into(),
        key: "0.7.3".into(),
        origin: None,
    };
    assert_eq!(notice_due(&state, &reinstalled), None);
    let before = Install {
        key: "0.7.1".into(),
        ..reinstalled
    };
    assert_eq!(notice_due(&state, &before), Some("0.7.2"));
}

/// The request's `User-Agent` is the same for every install, so the header
/// carries nothing beyond the six fields.
#[tokio::test]
async fn the_request_sends_a_fixed_user_agent() {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = s.read(&mut buf).unwrap_or(0);
        let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
        let body = r#"{"channel":"stable","latest":"0.7.2"}"#;
        let _ = write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    });
    let url = format!(
        "http://127.0.0.1:{port}/v1/stable/0.7.1?os=linux&arch=x86_64&install=installer&id=x"
    );
    assert!(fetch_latest(&url).await.is_some());
    let head = rx.recv().unwrap();
    assert!(head.contains("\r\nuser-agent: min\r\n"), "{head}");
    assert_eq!(USER_AGENT, "min");
}

// --- The install origin (gominimal/webapp 03-spec-install-attribution) -----

/// An install with an origin, for the origin tests.
fn install_with_origin(method: &str, origin: Option<&str>) -> Install {
    Install {
        channel: "stable".into(),
        method: method.into(),
        key: "0.7.1".into(),
        origin: origin.map(str::to_string),
    }
}

/// The query keys of a request URL, in order.
fn query_keys(url: &str) -> Vec<String> {
    let (_, query) = url.split_once('?').unwrap();
    query
        .split('&')
        .map(|kv| kv.split_once('=').unwrap().0.to_string())
        .collect()
}

/// INA-059: the origin the install record holds is sent as `origin`, for
/// every install method: the installer's per-user record and a package's.
#[test]
fn update_check_sends_the_recorded_origin() {
    let tmp = tempfile::TempDir::new().unwrap();
    let state = tmp.path().join("state");
    let prefix = tmp.path().join("prefix");
    let exe = prefix.join("bin").join("min");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(prefix.join("share").join("minimal")).unwrap();
    std::fs::create_dir_all(prefix.join("bin")).unwrap();
    std::fs::write(&exe, b"").unwrap();

    std::fs::write(
        prefix.join("share").join("minimal").join(INSTALL_FILE),
        "channel = \"stable\"\nmethod = \"brew\"\nkey = \"0.7.0\"\norigin = \"gh\"\n",
    )
    .unwrap();
    let packaged = read_install(&state, Some(&exe));
    assert_eq!(packaged.origin.as_deref(), Some("gh"));
    assert!(
        request_url("https://u.example/v1", &packaged, "abc").contains("&install=brew&origin=gh&")
    );

    std::fs::write(
        state.join(INSTALL_FILE),
        format!(
            "channel = \"stable\"\nmethod = \"installer\"\nkey = \"0.7.1\"\norigin = \"docs\"\n\
             bin = '{}'\n",
            exe.display()
        ),
    )
    .unwrap();
    let user = read_install(&state, Some(&exe));
    assert_eq!(user.origin.as_deref(), Some("docs"));
    let url = request_url("https://u.example/v1", &user, "abc");
    assert_eq!(query_keys(&url), ["os", "arch", "install", "origin", "id"]);
    assert!(
        url.ends_with("install=installer&origin=docs&id=abc"),
        "{url}"
    );

    for method in ["installer", "brew", "apt", "aur", "source"] {
        let url = request_url(
            "https://u.example/v1",
            &install_with_origin(method, Some("docs")),
            "abc",
        );
        assert!(url.contains("&origin=docs&"), "{method}: {url}");
    }
}

/// INA-060: no origin in the install record, no `origin` field. An origin
/// outside the charset is dropped and the rest of the record kept.
#[test]
fn update_check_sends_no_origin_when_none_is_recorded() {
    let tmp = tempfile::TempDir::new().unwrap();
    let state = tmp.path().join("state");
    let exe = tmp.path().join("bin").join("min");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    std::fs::write(&exe, b"").unwrap();
    let record = |origin: &str| {
        format!(
            "channel = \"stable\"\nmethod = \"installer\"\nkey = \"0.7.1\"\n{origin}bin = '{}'\n",
            exe.display()
        )
    };

    std::fs::write(state.join(INSTALL_FILE), record("")).unwrap();
    let none = read_install(&state, Some(&exe));
    assert_eq!(none.method, "installer");
    assert_eq!(none.origin, None);
    let url = request_url("https://u.example/v1", &none, "abc");
    assert_eq!(query_keys(&url), ["os", "arch", "install", "id"]);
    assert!(!url.contains("origin"), "{url}");

    for bad in [
        "origin = \"\"\n",
        "origin = \"a?b=c\"\n",
        "origin = \"a b\"\n",
        "origin = \"\\u001b[31m\"\n",
    ] {
        std::fs::write(state.join(INSTALL_FILE), record(bad)).unwrap();
        let install = read_install(&state, Some(&exe));
        assert_eq!(install.method, "installer", "{bad:?} keeps the record");
        assert_eq!(install.origin, None, "{bad:?} is dropped");
        assert!(!request_url("https://u.example/v1", &install, "abc").contains("origin"));
    }
    let long = format!("origin = \"{}\"\n", "x".repeat(65));
    std::fs::write(state.join(INSTALL_FILE), record(&long)).unwrap();
    assert_eq!(read_install(&state, Some(&exe)).origin, None);

    assert_eq!(
        Install::source().origin,
        None,
        "a source build has no origin"
    );
}

/// INA-061: the request is the same for a first check and a later one, and
/// carries no field that marks a first check.
#[test]
fn update_check_has_no_first_check_field() {
    for origin in [None, Some("docs")] {
        let url = request_url(
            "https://u.example/v1",
            &install_with_origin("installer", origin),
            "abc",
        );
        for key in query_keys(&url) {
            assert!(
                ["os", "arch", "install", "origin", "id"].contains(&key.as_str()),
                "{key} in {url}"
            );
        }
        assert!(!url.to_ascii_lowercase().contains("first"), "{url}");
    }
}

/// INA-062: `MINIMAL_TELEMETRY=0`, `DO_NOT_TRACK=1` and `CI` each stop the
/// check.
#[test]
fn off_switches_stop_the_update_check() {
    for (var, value) in [
        ("MINIMAL_TELEMETRY", "0"),
        ("DO_NOT_TRACK", "1"),
        ("CI", "true"),
    ] {
        assert_eq!(
            off_switch(ConfigState::Enabled, env(&[(var, value)])),
            Some(UpdateDisabledReason::Env(var)),
            "{var}={value}"
        );
    }
}

/// The `.rs` files under `dir`, recursively.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The origin reaches no request but the update check: only the update
/// check reads the install record, and inside it only the request URL and
/// the dry run's printout use the origin.
fn assert_origin_reaches_only_the_update_check() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let check_dir = src.join("update_check");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(!files.is_empty());
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        if !file.starts_with(&check_dir) {
            for reader in ["read_install(", "INSTALL_FILE", "\"install.toml\""] {
                assert!(
                    !text.contains(reader),
                    "{} reads the install record ({reader})",
                    file.display()
                );
            }
            continue;
        }
        let name = file.file_name().unwrap().to_str().unwrap();
        if name == "tests.rs" {
            continue;
        }
        let uses = text.matches(".origin").count();
        match name {
            // the read, the drop of a bad value, and the source build's none
            "state.rs" => assert!(uses <= 4, "state.rs: {uses}"),
            // request_url and dry_run_lines, one each
            "request.rs" => assert_eq!(uses, 2, "request.rs"),
            _ => assert_eq!(uses, 0, "{name} uses the origin"),
        }
    }
    // The detached child gets no origin of its own in its environment.
    assert!(
        super::request::CHILD_MUTE
            .iter()
            .all(|(k, v)| !k.contains("ORIGIN") && !v.contains("origin"))
    );
}

/// INA-101: without the opt-in, the origin leaves `min` only in the update
/// check.
#[test]
fn origin_leaves_min_only_in_the_update_check() {
    assert_origin_reaches_only_the_update_check();
    let url = request_url(
        "https://u.example/v1",
        &install_with_origin("installer", Some("docs")),
        "abc",
    );
    assert!(url.contains("origin=docs"), "{url}");
}

/// INA-093: `DO_NOT_TRACK=1` or `CI` stops the one request that carries the
/// origin, also under `MINIMAL_TELEMETRY=1`, and no other request carries
/// it.
#[test]
fn min_off_switch_keeps_the_origin_under_opt_in() {
    assert_eq!(
        off_switch(
            ConfigState::Enabled,
            env(&[("MINIMAL_TELEMETRY", "1"), ("DO_NOT_TRACK", "1")])
        ),
        Some(UpdateDisabledReason::Env("DO_NOT_TRACK"))
    );
    assert_eq!(
        off_switch(
            ConfigState::Enabled,
            env(&[("MINIMAL_TELEMETRY", "1"), ("CI", "true")])
        ),
        Some(UpdateDisabledReason::Env("CI"))
    );
    assert_origin_reaches_only_the_update_check();
}

/// The origin item's content, as the closing card, the disclosure and the
/// telemetry page all give it (INA-064, INA-065, INA-066).
const ORIGIN_ITEM: [&str; 3] = [
    "where the install command was copied from",
    "(for example, the docs)",
    "names a page or a file, not a person or a machine.",
];

/// INA-065: the terminal disclosure lists the origin with the same content
/// as the installer's closing card.
#[test]
fn disclosure_lists_the_origin() {
    let text = disclosure();
    assert!(
        text.contains(
            "install method, where the install command was copied from (for example, the docs) \
             and a random install id to update.minimal.dev."
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "Where the install command was copied from names a page or a file, not a person or \
             a machine."
        ),
        "{text}"
    );
    let card = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install.sh"),
    )
    .unwrap();
    for part in ORIGIN_ITEM {
        assert!(text.contains(part), "the disclosure lacks {part:?}");
        assert!(card.contains(part), "the closing card lacks {part:?}");
    }
}

/// INA-070: `min update-check --dry-run` prints the origin with the other
/// fields, and prints no origin line when the record holds none.
#[test]
fn dry_run_prints_the_origin() {
    let install = install_with_origin("installer", Some("docs"));
    let url = request_url("https://u.example/v1", &install, "abc");
    let lines = dry_run_lines(&url, None, &install);
    assert!(lines[0].starts_with("GET ") && lines[0].contains("origin=docs"));
    assert!(
        lines.contains(&"where the install command was copied from: docs".to_string()),
        "{lines:?}"
    );
    let off = UpdateDisabledReason::Env("DO_NOT_TRACK");
    assert!(
        dry_run_lines(&url, Some(&off), &install)
            .contains(&"where the install command was copied from: docs".to_string())
    );
    let none = install_with_origin("installer", None);
    let url = request_url("https://u.example/v1", &none, "abc");
    let lines = dry_run_lines(&url, None, &none);
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("origin") || l.contains("copied"))
    );
}
