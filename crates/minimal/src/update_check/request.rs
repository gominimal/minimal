//! The request and the command: the URL the child asks ([`request_url`]),
//! the one bounded GET ([`fetch_latest`]), the detached child
//! ([`spawn_background`]) and `min update-check` itself
//! ([`cmd_update_check`]).

use serde::Deserialize;

use super::{
    DOCS_URL, ENDPOINT, ENDPOINT_VAR, Install, LOCK_FILE, REQUEST_BUDGET, STATE_FILE, read_install,
    read_state, record_answer, release_lock, state_dir, valid_field,
};
use crate::cli::{GlobalArgs, UpdateCheckArgs};

/// The request the child makes. `origin` is there only when the install
/// record holds one (INA-059, INA-060); no field marks a first check
/// (INA-061). This is the one request that carries the origin (INA-101).
pub fn request_url(base: &str, install: &Install, id: &str) -> String {
    let origin = install
        .origin
        .as_deref()
        .map(|o| format!("&origin={o}"))
        .unwrap_or_default();
    format!(
        "{}/{}/{}?os={}&arch={}&install={}{origin}&id={}",
        base.trim_end_matches('/'),
        install.channel,
        install.key,
        std::env::consts::OS,
        std::env::consts::ARCH,
        install.method,
        id
    )
}

/// What `min update-check --dry-run` prints: the request, whether a switch
/// stops it, and the install it describes, with the origin when the install
/// record holds one (INA-070).
pub fn dry_run_lines(
    url: &str,
    off: Option<&super::UpdateDisabledReason>,
    install: &Install,
) -> Vec<String> {
    let mut lines = vec![format!("GET {url}")];
    lines.push(match off {
        Some(off) => format!(
            "disabled by {off}: the request is not made. {}",
            off.remedy()
        ),
        None => "enabled: made at most once every 24 hours".to_string(),
    });
    lines.push(format!(
        "this install: the {} channel at {}, installed by {}",
        install.channel, install.key, install.method
    ));
    if let Some(origin) = &install.origin {
        lines.push(format!(
            "where the install command was copied from: {origin}"
        ));
    }
    lines
}

pub(super) fn endpoint() -> String {
    std::env::var(ENDPOINT_VAR)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| ENDPOINT.to_string())
}

/// The environment the detached child gets on top of the parent's: its
/// telemetry muted signal by signal, so it exports and spools nothing of
/// its own under the parent's opt-in (an integration test reading the
/// parent's spool would see a stranger's `cmd` span; a collector would
/// count a trace nobody ran). The `MINIMAL_` names win over the plain ones
/// in mlog, so nothing the user set turns them back on. The vetoes are not
/// used for this: `OTEL_SDK_DISABLED=true` and `MINIMAL_TELEMETRY=0` are
/// switches of the check itself, and a child that set either on itself
/// would stop its own request.
pub(super) const CHILD_MUTE: [(&str, &str); 3] = [
    ("MINIMAL_OTEL_TRACES_EXPORTER", "none"),
    ("MINIMAL_OTEL_LOGS_EXPORTER", "none"),
    ("MINIMAL_OTEL_SPOOL", "0"),
];

/// The detached child: this binary, `update-check --background`, its own
/// process group, null stdio. Whether it was spawned. Only the config
/// directory is passed on: `--minimal-dir` turns the check off, so a child
/// never runs under an alternate state directory.
pub(super) fn spawn_background(global: &GlobalArgs) -> bool {
    use std::os::unix::process::CommandExt as _;
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let mut cmd = std::process::Command::new(exe);
    if let Some(d) = &global.config_dir {
        cmd.arg("--config-dir").arg(d);
    }
    cmd.envs(CHILD_MUTE)
        .env_remove(minimald_rpc::trace::TRACEPARENT_ENV)
        .args(["update-check", "--background"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0);
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    // Reaped by a thread of its own, so a long command (an attach, a task)
    // does not carry a `<defunct>` entry for the two seconds the check
    // takes. A short command exits first; the child is then init's to reap.
    let _ = std::thread::Builder::new()
        .name("update-check-reap".into())
        .spawn(move || {
            let _ = child.wait();
        });
    true
}

/// The `User-Agent` of the request: the same for every install, so the
/// header carries nothing the six fields do not.
pub const USER_AGENT: &str = "min";

/// The endpoint's answer.
#[derive(Debug, Deserialize)]
struct Answer {
    channel: String,
    latest: String,
}

/// One GET within [`REQUEST_BUDGET`], no retry. Any failure is `None`.
pub async fn fetch_latest(url: &str) -> Option<(String, String)> {
    // One fixed-host GET: a redirect would carry the query (the install id,
    // the OS) to whatever host the answer named, over whatever scheme, so
    // none is followed.
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_BUDGET)
        .connect_timeout(REQUEST_BUDGET)
        .user_agent(USER_AGENT)
        .build()
        .ok()?;
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().await.ok()?;
    let answer: Answer = serde_json_lenient::from_str(&text).ok()?;
    (valid_field(&answer.channel) && valid_field(&answer.latest))
        .then_some((answer.channel, answer.latest))
}

/// `min update-check`: the check, now. `--background` is the detached
/// child (silent, exit 0 whatever happens); `--dry-run` prints the request
/// that would be made and the switch that stops it, if any; neither flag
/// makes the request in the foreground and prints the answer.
pub async fn cmd_update_check(
    global: &GlobalArgs,
    args: UpdateCheckArgs,
) -> Result<(), anyhow::Error> {
    let off = super::off(global);
    let Some(dir) = state_dir(global) else {
        anyhow::bail!(
            "the update check found no state directory: XDG_STATE_HOME and HOME give no \
             absolute UTF-8 path. Set one of them to run it."
        );
    };
    let state_path = dir.join(STATE_FILE);
    let mut state = read_state(&state_path);
    let install = read_install(&dir, std::env::current_exe().ok().as_deref());
    // The placeholder is for the eye only: a request is never made with it.
    // A foreground check the user asked for on a fresh install mints the id
    // first, as a first command would; the background child never runs
    // without one (its parent minted it).
    // A disabled install keeps no id: the switches are read first.
    if state.install_id.is_none() && off.is_none() && !args.dry_run && !args.background {
        // Sent only once it is on disk, and minted under the spawn lock by
        // re-reading the file (as the per-command hook does): an id that was
        // not written, or one written over another command's, would count
        // the install twice.
        state = super::state::claim_install_id(&dir, &state_path)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    let id = state
        .install_id
        .clone()
        .unwrap_or_else(|| "<a random id, made on the first run>".to_string());
    let url = request_url(&endpoint(), &install, &id);

    if args.dry_run {
        for line in dry_run_lines(&url, off.as_ref(), &install) {
            println!("{line}");
        }
        return Ok(());
    }
    if args.background {
        if off.is_none() && state.install_id.is_some() {
            let answer = fetch_latest(&url).await;
            record_answer(&state_path, &install.key, answer);
        }
        release_lock(&dir.join(LOCK_FILE));
        return Ok(());
    }
    if let Some(off) = off {
        anyhow::bail!("the update check is disabled by {off}. {}", off.remedy());
    }
    match fetch_latest(&url).await {
        Some((channel, latest)) => {
            println!("{}", answer_line(&channel, &latest, &install.key));
            if state.install_id.is_some() {
                record_answer(&state_path, &install.key, Some((channel, latest)));
            }
            Ok(())
        }
        None => anyhow::bail!(
            "the update check got no usable answer from {url}. Run it again later; {DOCS_URL} \
             describes the check."
        ),
    }
}

/// What `min update-check` prints for an answer, in the notice's words. The
/// client never orders versions, so a pointer other than the installed key
/// is stated, not called newer.
pub fn answer_line(channel: &str, latest: &str, key: &str) -> String {
    if latest == key {
        format!("the {channel} channel is at {latest}. You have it.")
    } else {
        format!("the {channel} channel is at {latest}. You have {key}.")
    }
}
