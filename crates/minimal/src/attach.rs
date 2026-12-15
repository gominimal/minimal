//! Smart session resolution, the interactive attach picker, and the terminal unwind guard.
//!
//! The picker uses `inquire` because `async-dialog` assumes the terminal is already in raw mode.

use std::fmt;
use std::io::{IsTerminal as _, Write};

use anyhow::Context as _;
use minimald_rpc::ListSessionsEntry;

/// Every sequence that puts a terminal back into the state a shell expects, written without
/// knowing which modes the session set.
///
/// All of them are inert on a terminal that was never in that mode except
/// [`LEAVE_ALT_SCREEN`](boxes::terminal::LEAVE_ALT_SCREEN). On xterm-family terminals it restores
/// the saved cursor even from the normal buffer, so a needless one can move the cursor to a stale
/// position and make the shell prompt redraw over existing content.
const TERMINAL_UNWIND: &[&str] = &[
    boxes::terminal::MOUSE_X10_OFF,
    boxes::terminal::MOUSE_PRESS_RELEASE_OFF,
    boxes::terminal::MOUSE_BUTTON_MOTION_OFF,
    boxes::terminal::MOUSE_ANY_MOTION_OFF,
    boxes::terminal::MOUSE_ENCODING_UTF8_OFF,
    boxes::terminal::MOUSE_ENCODING_SGR_OFF,
    boxes::terminal::MOUSE_ENCODING_URXVT_OFF,
    boxes::terminal::BRACKETED_PASTE_OFF,
    boxes::terminal::APPLICATION_CURSOR_KEYS_OFF,
    boxes::terminal::APPLICATION_KEYPAD_OFF,
    boxes::terminal::LEAVE_ALT_SCREEN,
    boxes::terminal::SHOW_CURSOR,
    boxes::terminal::SGR_RESET,
    boxes::terminal::FOCUS_REPORTING_OFF,
];

fn terminal_unwind_bytes() -> Vec<u8> {
    TERMINAL_UNWIND.concat().into_bytes()
}

/// Whether the client has to unwind the terminal itself, given how `ssh` exited.
///
/// The daemon sends its own unwind codes on every teardown it initiates, so the client writes
/// [`TERMINAL_UNWIND`] only when ssh failed (status 255) or died by signal. A session process
/// that itself exits 255 looks the same from here and gets a redundant unwind.
pub(crate) fn client_must_unwind(status: &std::process::ExitStatus) -> bool {
    /// `ssh`'s own "the connection failed" status.
    const SSH_TRANSPORT_FAILURE: i32 = 255;

    match status.code() {
        Some(code) => code == SSH_TRANSPORT_FAILURE,
        // Killed by signal: ssh never relayed a teardown.
        None => true,
    }
}

/// Writes [`TERMINAL_UNWIND`] on drop while armed, so a panic or signal during an attach still
/// restores the terminal. The caller [`disarm`](Self::disarm)s it after a normal ssh exit.
pub(crate) struct TerminalUnwind<W: Write = std::io::Stdout> {
    /// Starts as whether `out` is a terminal, because bytes written to a pipe would be data.
    armed: bool,
    out: W,
}

impl TerminalUnwind {
    pub(crate) fn arm() -> Self {
        Self::arm_on(std::io::stdout(), std::io::stdout().is_terminal())
    }
}

impl<W: Write> TerminalUnwind<W> {
    pub(crate) fn arm_on(out: W, is_terminal: bool) -> Self {
        Self {
            armed: is_terminal,
            out,
        }
    }

    /// Makes drop write nothing.
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<W: Write> Drop for TerminalUnwind<W> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let _ = self.out.write_all(&terminal_unwind_bytes());
        let _ = self.out.flush();
    }
}

/// Marks a failure where the attach never changed the terminal, so it owes no unwind.
#[derive(Debug)]
pub(crate) struct TerminalNotTaken;

impl fmt::Display for TerminalNotTaken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the interactive attach needs a terminal, but none could be taken")
    }
}

impl std::error::Error for TerminalNotTaken {}

/// Marks a relay failure that happened before ssh's session reached the real terminal (pty,
/// spawn or raw mode) and left the terminal restored. It prints as the wrapped error does.
#[derive(Debug)]
pub(crate) struct RelayNotStarted(pub(crate) anyhow::Error);

impl fmt::Display for RelayNotStarted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for RelayNotStarted {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// The current working directory as a host path, respecting the `--repo-dir` (`-C`) override.
/// It is canonicalized so it compares equal to a `Record.project_path`.
///
/// # Errors
///
/// Returns an error if the current directory cannot be read or resolved, or
/// the resolved path is not valid UTF-8.
pub(crate) fn cwd_host_path(
    global: &crate::GlobalArgs,
) -> Result<paths::HostAbsPath, anyhow::Error> {
    let raw = match &global.repo_dir {
        Some(dir) => dir.clone(),
        None => std::env::current_dir().context("determine current working directory")?,
    };
    let canonical = std::fs::canonicalize(&raw)
        .with_context(|| format!("cannot resolve path '{}'", raw.display()))?;
    let utf8 = camino::Utf8PathBuf::from_path_buf(canonical)
        .map_err(|_| anyhow::anyhow!("current working directory is not valid UTF-8"))?;
    paths::HostAbsPath::try_new(utf8).context("invalid current working directory")
}

/// The outcome of smart session resolution for attach.
#[derive(Debug)]
pub(crate) enum SmartResolve {
    Attach(ListSessionsEntry),
    NoSessions,
    /// The candidates are the cwd matches when any matched, else every session.
    Pick(Vec<ListSessionsEntry>),
}

/// Resolve which session to attach to. One cwd match, or one session in total, attaches directly.
/// Several cwd matches, or several sessions with no match, pick among those candidates.
pub(crate) fn resolve_for_attach(
    entries: &[ListSessionsEntry],
    cwd: &paths::HostAbsPath,
) -> SmartResolve {
    if entries.is_empty() {
        return SmartResolve::NoSessions;
    }
    let cwd_matches: Vec<&ListSessionsEntry> = entries
        .iter()
        .filter(|e| e.project_path.as_ref() == Some(cwd))
        .collect();
    match cwd_matches.len() {
        0 => match entries.len() {
            1 => SmartResolve::Attach(entries[0].clone()),
            _ => SmartResolve::Pick(entries.to_vec()),
        },
        1 => SmartResolve::Attach(cwd_matches[0].clone()),
        _ => SmartResolve::Pick(cwd_matches.into_iter().cloned().collect()),
    }
}

/// The ` — created from <path>` suffix for the attach announcement. Empty when the cwd matched or
/// the record has no `project_path`.
pub(crate) fn created_from_suffix(entry: &ListSessionsEntry, cwd: &paths::HostAbsPath) -> String {
    match entry.project_path.as_ref() {
        Some(path) if path != cwd => format!(" — created from {path}"),
        _ => String::new(),
    }
}

/// Whether the picker can run: stdin and stdout must both be terminals, or it would wait on
/// keystrokes that never arrive.
pub(crate) fn can_pick_interactively() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// A box name resolved to the VM that owns it.
#[derive(Debug)]
pub(crate) struct ResolvedBoxVm {
    pub vm: String,
    pub sock: std::path::PathBuf,
    pub record: boxes::Record,
}

/// Resolve the VM that owns a box name, across every VM's socket.
///
/// `Ok(None)` when no VM owns the name or `--vm` is set, so the caller reports its own error. A
/// match on another VM must not override an explicit `--vm`.
/// A name only a stopped VM holds is a [`crate::cmd::BoxNotFound`]. A name more than one VM holds,
/// running or stopped, is an [`crate::cmd::AmbiguousBoxName`]. A VM whose daemon answers nothing
/// is skipped with a warning.
///
/// Each probe is bounded by [`crate::client::PROBE_TIMEOUT`], because a wedged VM would otherwise
/// hold the attach for the stacked connect, handshake and RPC deadlines (~72 s each). The owning
/// daemon is version-gated on the reply that named it, while probes that find nothing are not.
pub(crate) async fn resolve_box_vm(
    global: &crate::GlobalArgs,
    name: &str,
) -> Result<Option<ResolvedBoxVm>, anyhow::Error> {
    if global.vm.is_some() {
        return Ok(None);
    }
    let vms =
        crate::client::enumerate_vm_sockets(global.minimal_dir.as_deref(), global.use_minvmd())?;
    let mut owners: Vec<ResolvedBoxVm> = Vec::new();
    // Each with how it holds the name, so an id prefix never competes with a name.
    let mut stopped_holders: Vec<(String, HeldBy)> = Vec::new();
    for vm in vms {
        // The probe below handles a socket that vanished mid-walk, which reads the same as one
        // never bound.
        if !vm.sock.exists() {
            if let Some(held_by) = stopped_vm_holds(&vm, name) {
                stopped_holders.push((vm.vm, held_by));
            }
            continue;
        }
        #[expect(
            clippy::map_err_ignore,
            reason = "the elapsed marker carries nothing the message lacks"
        )]
        let look = tokio::time::timeout(crate::client::PROBE_TIMEOUT, box_record_on(&vm, name))
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "the daemon did not answer within {:?}",
                    crate::client::PROBE_TIMEOUT
                )
            });
        match look {
            Ok(Ok(BoxLook::Found(record))) => owners.push(ResolvedBoxVm {
                vm: vm.vm,
                sock: vm.sock,
                record: *record,
            }),
            Ok(Ok(BoxLook::Absent)) => {}
            Ok(Ok(BoxLook::NotRunning)) => {
                if let Some(held_by) = stopped_vm_holds(&vm, name) {
                    stopped_holders.push((vm.vm, held_by));
                }
            }
            // Warn, because a silent failure to look would read as "no such box".
            Ok(Err(e)) | Err(e) => eprintln!(
                "warning: could not look for '{name}' in VM {}: {e:#}",
                vm.vm
            ),
        }
    }
    // A daemon matches an exact name before an id prefix, so a holder that matched only an id
    // prefix is dropped when any VM holds the name as a name.
    let any_by_name = owners
        .iter()
        .any(|owner| held_by(&owner.record, name) == HeldBy::Name)
        || stopped_holders.iter().any(|(_, by)| *by == HeldBy::Name);
    if any_by_name {
        owners.retain(|owner| held_by(&owner.record, name) == HeldBy::Name);
        stopped_holders.retain(|(_, by)| *by == HeldBy::Name);
    }
    let stopped_holders: Vec<String> = stopped_holders.into_iter().map(|(vm, _)| vm).collect();
    match (owners.len(), stopped_holders.as_slice()) {
        (0, []) => Ok(None),
        (0, [vm]) => {
            tracing::debug!(
                box = name,
                vm = %vm,
                outcome = "on a stopped VM",
                "box name resolved to a VM"
            );
            Err(crate::cmd::BoxNotFound(crate::cmd::box_on_stopped_vm(name, vm)).into())
        }
        (0, several) => Err(crate::cmd::AmbiguousBoxName(format!(
            "box name '{name}' exists on more than one stopped VM ({}); \
             name the one you mean with --vm",
            several.join(", ")
        ))
        .into()),
        (1, []) => {
            let resolved = owners.pop().expect("the one owner");
            tracing::debug!(
                box = name,
                vm = %resolved.vm,
                outcome = "on a running VM",
                "box name resolved to a VM"
            );
            Ok(Some(resolved))
        }
        // Picking one silently could send the attach into a project the operator did not mean.
        (_, stopped) => Err(crate::cmd::AmbiguousBoxName(format!(
            "box name '{name}' exists on more than one VM ({}); name the one you mean with --vm",
            owners
                .iter()
                .map(|owner| owner.vm.clone())
                .chain(stopped.iter().map(|vm| format!("{vm} (stopped)")))
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .into()),
    }
}

/// Look `name` up on one VM's daemon.
///
/// The connect is a single probe with no retry window, because a stopped VM's stale `ssh.sock`
/// must not cost every name resolution on the host a retry window.
async fn box_record_on(vm: &crate::client::VmSocket, name: &str) -> Result<BoxLook, anyhow::Error> {
    let mut client = match crate::client::Client::probe(&vm.sock).await {
        Ok(client) => client,
        Err(crate::client::ProbeRefusal::NotRunning) => return Ok(BoxLook::NotRunning),
        Err(crate::client::ProbeRefusal::Unreachable(e)) => {
            return Err(e.context(format!(
                "Failed to connect to the daemon at {}",
                vm.sock.display()
            )));
        }
    };
    let resp = crate::cmd::get_session_record(&mut client, name).await?;
    match resp.record {
        Some(record) => {
            crate::client::ensure_version_reported(resp.daemon_version.as_deref())?;
            Ok(BoxLook::Found(Box::new(record)))
        }
        None => Ok(BoxLook::Absent),
    }
}

/// What one VM's daemon said about a box name ([`box_record_on`]).
enum BoxLook {
    /// Boxed so the other answers stay small.
    Found(Box<boxes::Record>),
    Absent,
    /// No daemon listens: the VM is stopped.
    NotRunning,
}

/// Whether the stopped VM `vm` holds a box named `name` in its persisted box records. Names
/// compare ignoring ASCII case, and a name match wins over an id prefix. Read-only, so a file
/// this build cannot use holds nothing and stays as it is.
fn stopped_vm_holds(vm: &crate::client::VmSocket, name: &str) -> Option<HeldBy> {
    let held = stopped_vm_boxes(vm);
    if held.iter().any(|h| {
        h.name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
    }) {
        return Some(HeldBy::Name);
    }
    held.iter()
        .any(|h| id_has_prefix(&h.id, name))
        .then_some(HeldBy::IdPrefix)
}

/// How a VM holds a box name: as the box's name, or only as a prefix of its
/// id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldBy {
    Name,
    IdPrefix,
}

/// How the record a running daemon resolved `name` to holds it.
fn held_by(record: &boxes::Record, name: &str) -> HeldBy {
    if record
        .name
        .as_deref()
        .is_some_and(|n| n.eq_ignore_ascii_case(name))
    {
        HeldBy::Name
    } else {
        HeldBy::IdPrefix
    }
}

/// Whether `name` is shaped like an id prefix and `id` starts with it,
/// compared without dashes and ignoring case.
fn id_has_prefix(id: &boxes::BoxId, name: &str) -> bool {
    crate::cmd::is_id_prefix(name)
        && id
            .as_ref()
            .simple()
            .to_string()
            .starts_with(&name.replace('-', "").to_ascii_lowercase())
}

/// The boxes a stopped VM's persisted records hold, read from the state dir beside its socket.
pub(crate) fn stopped_vm_boxes(
    vm: &crate::client::VmSocket,
) -> Vec<minvmd::box_registry::PersistedBox> {
    let held = vm
        .sock
        .parent()
        .map(minvmd::box_registry::persisted_box_names)
        .unwrap_or_default();
    tracing::debug!(
        vm = %vm.vm,
        boxes = held.len(),
        "read a stopped VM's persisted box records"
    );
    held
}

/// A pickable session. `Display` renders the row the user sees and fuzzy-searches against.
#[derive(Clone)]
struct SessionCandidate {
    entry: Box<ListSessionsEntry>,
    label: String,
}

impl fmt::Display for SessionCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// The picker's status glyph: filled for an attachable session, hollow for any other state.
fn state_glyph(status: boxes::BoxState) -> &'static str {
    match status {
        boxes::BoxState::Active => "●",
        boxes::BoxState::Pending
        | boxes::BoxState::Materializing
        | boxes::BoxState::Stopped
        | boxes::BoxState::Exited => "◯",
    }
}

/// The later of a session's last stdout and stdin times, or `None` when it has no recorded
/// activity.
fn last_activity(entry: &ListSessionsEntry) -> Option<chrono::DateTime<chrono::Utc>> {
    entry
        .attrs
        .as_ref()
        .and_then(|a| a.last_stdout.into_iter().chain(a.last_stdin).max())
}

/// Formats a session as a picker row: `glyph  name | title · path`, with the title omitted when
/// the session has none and cwd matches tagged. Unnamed sessions show the first id segment.
fn format_candidate(entry: &ListSessionsEntry, cwd: &paths::HostAbsPath) -> String {
    let glyph = state_glyph(entry.status);
    let name = entry.name.clone().unwrap_or_else(|| {
        let id = entry.id.to_string();
        let short = id.split('-').next().unwrap_or(&id);
        format!("(unnamed) · {short}")
    });
    let title = entry
        .attrs
        .as_ref()
        .and_then(|a| a.title.as_ref())
        .map(|t| t.value.as_str())
        .unwrap_or("");
    let cwd_marker = if entry.project_path.as_ref() == Some(cwd) {
        " (cwd)"
    } else {
        ""
    };
    let head = if title.is_empty() {
        name
    } else {
        format!("{name} | {title}")
    };
    let path = entry
        .project_path
        .as_ref()
        .map(paths::HostAbsPath::to_string)
        .unwrap_or_else(|| "(unknown)".to_string());
    format!("{glyph} {head} · {path}{cwd_marker}")
}

/// A row in the attach picker: an existing session, or the row that creates a new one.
#[derive(Clone)]
enum PickerRow {
    Session(SessionCandidate),
    CreateNew(String),
}

impl fmt::Display for PickerRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PickerRow::Session(c) => c.fmt(f),
            PickerRow::CreateNew(label) => f.write_str(label),
        }
    }
}

/// The user's choice from the attach picker.
pub(crate) enum Picked {
    /// Boxed: the entry is far larger than the create arm.
    Session(Box<ListSessionsEntry>),
    /// Activate a fresh session for the cwd and attach, as `min session activate --attach .` does.
    CreateNew,
}

/// The `+ Create a new session for <cwd>` picker row, without a state glyph so it reads as an
/// action.
fn create_row_label(cwd: &paths::HostAbsPath) -> String {
    format!("+ Create a new session for {cwd}")
}

/// Maps a chosen picker row to the attach outcome.
fn resolve_pick(row: PickerRow) -> Picked {
    match row {
        PickerRow::Session(c) => Picked::Session(c.entry),
        PickerRow::CreateNew(_) => Picked::CreateNew,
    }
}

/// Runs the interactive session picker over `candidates`, most recently active first, with the
/// create-new row last. Returns `None` if the user dismissed the prompt.
///
/// # Errors
///
/// Returns an error if the picker itself fails, for example on a terminal I/O fault.
pub(crate) fn pick_session(
    candidates: &[ListSessionsEntry],
    cwd: &paths::HostAbsPath,
) -> Result<Option<Picked>, anyhow::Error> {
    // The sort is stable, so sessions without activity keep their order between invocations.
    let mut ordered: Vec<&ListSessionsEntry> = candidates.iter().collect();
    ordered.sort_by_key(|e| std::cmp::Reverse(last_activity(e)));

    let mut items: Vec<PickerRow> = ordered
        .iter()
        .map(|e| {
            PickerRow::Session(SessionCandidate {
                entry: Box::new((*e).clone()),
                label: format_candidate(e, cwd),
            })
        })
        .collect();
    items.push(PickerRow::CreateNew(create_row_label(cwd)));

    let choice = match inquire::Select::new("Select a session to attach:", items).prompt_skippable()
    {
        Ok(c) => c,
        // `prompt_skippable` maps Esc to `Ok(None)` but not Ctrl-C. Raw mode delivers Ctrl-C to
        // inquire instead of as SIGINT, so it is handled here as a dismissal.
        Err(inquire::InquireError::OperationInterrupted) => return Ok(None),
        Err(e) => return Err(e).context("session picker"),
    };
    Ok(choice.map(resolve_pick))
}

/// The error message for an ambiguous resolution when the picker cannot run. It lists the
/// candidates' ids.
pub(crate) fn ambiguous_no_input_message(
    candidates: &[ListSessionsEntry],
    cwd: &paths::HostAbsPath,
) -> String {
    let mut out = String::from(
        "Multiple sessions match; cannot pick interactively \
         (--no-input is set, or stdin/stdout is not a terminal).\n\
         Candidates:\n",
    );
    for c in candidates {
        let name = c.name.as_deref().unwrap_or("-");
        let cwd_marker = if c.project_path.as_ref() == Some(cwd) {
            " (cwd)"
        } else {
            ""
        };
        let path = c
            .project_path
            .as_ref()
            .map(paths::HostAbsPath::to_string)
            .unwrap_or_else(|| "(unknown)".to_string());
        out.push_str(&format!("  {id}  {name}  {path}{cwd_marker}\n", id = c.id));
    }
    out.push_str("Pass a session id or name explicitly: `min session attach <id>`.");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxes::BoxState;
    use minimald_rpc::{ListSessionsEntry, RunningSessionAttrs};
    use paths::HostAbsPath;

    fn entry(id: &str, path: &str, status: BoxState) -> ListSessionsEntry {
        ListSessionsEntry {
            id: boxes::SessionId::parse_str(id).unwrap(),
            name: None,
            project_path: Some(HostAbsPath::try_new(path).unwrap()),
            status,
            git: None,
            host_ip_enforcement: None,
            shared_port_collisions: Vec::new(),
            attrs: None,
        }
    }

    /// Like [`entry`] but with no `project_path`.
    fn entry_no_path(id: &str, status: BoxState) -> ListSessionsEntry {
        ListSessionsEntry {
            id: boxes::SessionId::parse_str(id).unwrap(),
            name: None,
            project_path: None,
            status,
            git: None,
            host_ip_enforcement: None,
            shared_port_collisions: Vec::new(),
            attrs: None,
        }
    }

    fn cwd(path: &str) -> HostAbsPath {
        HostAbsPath::try_new(path).unwrap()
    }

    /// The unwind is written blind, so it must never turn a mode on: `l` on every DEC private mode
    /// but the cursor, and the keypad reset `ESC >`, never the set `ESC =`.
    #[test]
    fn terminal_unwind_only_ever_disables() {
        let bytes = terminal_unwind_bytes();
        let seq = std::str::from_utf8(&bytes).expect("the unwind codes are ASCII");
        for tail in seq.split("\x1b[?").skip(1) {
            let end = tail
                .find(char::is_alphabetic)
                .expect("a DEC private mode has a final byte");
            let mode = &tail[..=end];
            assert!(
                // `25h` unhides the cursor: the safe direction of that one.
                mode.ends_with('l') || mode == "25h",
                "the unwind turns something on: {mode:?} in {seq:?}",
            );
        }
        assert!(!seq.contains("\x1b="), "application keypad set: {seq:?}");
        for mouse in ["\x1b[?1000l", "\x1b[?1002l", "\x1b[?1003l"] {
            assert!(seq.contains(mouse), "missing {mouse:?} in {seq:?}");
        }
    }

    /// Pins the exact bytes the unwind writes, so editing a constant in `boxes` fails here.
    #[test]
    fn the_shared_constants_compose_the_unwind_byte_for_byte() {
        const EXPECTED: &[u8] = concat!(
            // mouse reporting
            "\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l",
            // mouse encodings
            "\x1b[?1005l\x1b[?1006l\x1b[?1015l",
            // bracketed paste, application cursor keys, application keypad
            "\x1b[?2004l\x1b[?1l\x1b>",
            // alternate screen, cursor
            "\x1b[?1049l\x1b[?25h",
            // SGR reset, focus reporting
            "\x1b[m\x1b[?1004l",
        )
        .as_bytes();

        assert_eq!(
            terminal_unwind_bytes(),
            EXPECTED,
            "the shared constants no longer compose the unwind the client emits",
        );
    }

    /// The blind unwind stays silent after a clean teardown, because re-sending `\x1b[?1049l` can
    /// jump the cursor. It still fires when ssh could not have relayed anything.
    #[test]
    fn only_an_abnormal_ssh_exit_arms_the_blind_unwind() {
        use std::os::unix::process::ExitStatusExt as _;

        for code in [0, 1, 2, 130, 254] {
            let status = std::process::ExitStatus::from_raw(code << 8);
            assert!(
                !client_must_unwind(&status),
                "exit code {code} must not arm the blind unwind",
            );
        }

        let transport_failure = std::process::ExitStatus::from_raw(255 << 8);
        assert!(
            client_must_unwind(&transport_failure),
            "ssh's 255 must arm the blind unwind",
        );

        // The raw wait status of a signalled child is the bare signal number.
        const SIGHUP: i32 = 1;
        const SIGKILL: i32 = 9;
        const SIGTERM: i32 = 15;
        for signal in [SIGHUP, SIGKILL, SIGTERM] {
            let status = std::process::ExitStatus::from_raw(signal);
            assert!(
                status.code().is_none(),
                "the fixture must be a signal death, not an exit status",
            );
            assert!(
                client_must_unwind(&status),
                "a death by signal {signal} must arm the blind unwind",
            );
        }
    }

    #[test]
    fn no_sessions_yields_no_sessions() {
        match resolve_for_attach(&[], &cwd("/a")) {
            SmartResolve::NoSessions => {}
            other => panic!("expected NoSessions, got {other:?}"),
        }
    }

    #[test]
    fn single_session_attaches_directly_even_without_cwd_match() {
        let entries = vec![entry(
            "019f5d0f-0a99-78b1-9165-0809440f0052",
            "/elsewhere",
            BoxState::Active,
        )];
        match resolve_for_attach(&entries, &cwd("/a")) {
            SmartResolve::Attach(e) => {
                assert_eq!(
                    e.id,
                    boxes::SessionId::parse_str("019f5d0f-0a99-78b1-9165-0809440f0052").unwrap()
                );
            }
            other => panic!("expected Attach, got {other:?}"),
        }
    }

    #[test]
    fn single_cwd_match_attaches_directly() {
        let entries = vec![
            entry(
                "019f5d0f-0a99-78b1-9165-0809440f0052",
                "/a",
                BoxState::Active,
            ),
            entry(
                "019f5d0f-0a99-78b1-9165-0809440f0066",
                "/b",
                BoxState::Active,
            ),
        ];
        match resolve_for_attach(&entries, &cwd("/a")) {
            SmartResolve::Attach(e) => {
                assert_eq!(
                    e.id,
                    boxes::SessionId::parse_str("019f5d0f-0a99-78b1-9165-0809440f0052").unwrap()
                );
            }
            other => panic!("expected Attach, got {other:?}"),
        }
    }

    #[test]
    fn multiple_cwd_matches_pick_among_cwd_matches_only() {
        let entries = vec![
            entry(
                "019f5d0f-0a99-78b1-9165-0809440f0052",
                "/a",
                BoxState::Active,
            ),
            entry(
                "019f5d0f-0a99-78b1-9165-0809440f0066",
                "/a",
                BoxState::Active,
            ),
            entry(
                "019f5d0f-0a99-78b1-9165-0809440f0077",
                "/b",
                BoxState::Active,
            ),
        ];
        match resolve_for_attach(&entries, &cwd("/a")) {
            SmartResolve::Pick(cands) => {
                assert_eq!(cands.len(), 2);
                assert!(cands.iter().all(|c| c.project_path == Some(cwd("/a"))));
            }
            other => panic!("expected Pick, got {other:?}"),
        }
    }

    #[test]
    fn no_cwd_match_but_multiple_sessions_picks_over_all() {
        let entries = vec![
            entry(
                "019f5d0f-0a99-78b1-9165-0809440f0052",
                "/a",
                BoxState::Active,
            ),
            entry(
                "019f5d0f-0a99-78b1-9165-0809440f0066",
                "/b",
                BoxState::Active,
            ),
        ];
        match resolve_for_attach(&entries, &cwd("/c")) {
            SmartResolve::Pick(cands) => assert_eq!(cands.len(), 2),
            other => panic!("expected Pick, got {other:?}"),
        }
    }

    #[test]
    fn format_candidate_elides_missing_title_and_tags_cwd() {
        let e = entry(
            "019f5d0f-0a99-78b1-9165-0809440f0052",
            "/a",
            BoxState::Active,
        );
        let label = format_candidate(&e, &cwd("/a"));
        assert!(label.starts_with("● "), "active glyph prefix: {label}");
        assert!(label.ends_with(" (cwd)"), "cwd marker: {label}");
        assert!(label.contains("/a"), "path present: {label}");

        let with_title = ListSessionsEntry {
            attrs: Some(RunningSessionAttrs {
                title: Some(minimald_rpc::Title {
                    value: "vim".to_string(),
                    updated_at: chrono::Utc::now(),
                }),
                last_stdout: None,
                last_stdin: None,
                audible_bell: None,
                visual_bell: None,
            }),
            ..e
        };
        let label = format_candidate(&with_title, &cwd("/other"));
        assert!(label.contains(" | vim "), "title segment: {label}");
        assert!(
            !label.contains("(cwd)"),
            "no cwd marker for non-match: {label}"
        );
    }

    #[test]
    fn pending_state_renders_open_circle() {
        let e = entry(
            "019f5d0f-0a99-78b1-9165-0809440f0052",
            "/a",
            BoxState::Pending,
        );
        let label = format_candidate(&e, &cwd("/a"));
        assert!(label.starts_with("◯ "), "pending glyph prefix: {label}");
    }

    #[test]
    fn ambiguous_message_lists_candidates() {
        let entries = vec![
            entry(
                "019f5d0f-0a99-78b1-9165-0809440f0052",
                "/a",
                BoxState::Active,
            ),
            entry(
                "019f5d0f-0a99-78b1-9165-0809440f0066",
                "/a",
                BoxState::Active,
            ),
        ];
        let msg = ambiguous_no_input_message(&entries, &cwd("/a"));
        assert!(msg.contains("019f5d0f-0a99-78b1-9165-0809440f0052"));
        assert!(msg.contains("019f5d0f-0a99-78b1-9165-0809440f0066"));
        assert!(msg.contains("(cwd)"));
        assert!(msg.contains("min session attach <id>"));
    }

    /// An entry with no `project_path` never matches the cwd but still takes part in the
    /// single-session and pick-over-all paths.
    #[test]
    fn entry_without_project_path_never_matches_cwd_but_still_attaches() {
        let entries = vec![entry_no_path(
            "019f5d0f-0a99-78b1-9165-0809440f0052",
            BoxState::Active,
        )];
        match resolve_for_attach(&entries, &cwd("/a")) {
            SmartResolve::Attach(e) => assert_eq!(
                e.id,
                boxes::SessionId::parse_str("019f5d0f-0a99-78b1-9165-0809440f0052").unwrap()
            ),
            other => panic!("expected Attach for pathless single session, got {other:?}"),
        }

        let entries = vec![
            entry_no_path("019f5d0f-0a99-78b1-9165-0809440f0052", BoxState::Active),
            entry_no_path("019f5d0f-0a99-78b1-9165-0809440f0066", BoxState::Active),
        ];
        match resolve_for_attach(&entries, &cwd("/a")) {
            SmartResolve::Pick(cands) => {
                assert_eq!(cands.len(), 2);
                assert!(cands.iter().all(|c| c.project_path.is_none()));
            }
            other => panic!("expected Pick for pathless sessions, got {other:?}"),
        }

        let label = format_candidate(&entries[0], &cwd("/a"));
        assert!(label.contains("(unknown)"), "unknown path label: {label}");
        assert!(!label.contains("(cwd)"), "no cwd marker: {label}");
    }

    #[test]
    fn unnamed_session_shows_short_id_not_full_uuid() {
        let e = entry(
            "019f5d0f-0a99-78b1-9165-0809440f0052",
            "/a",
            BoxState::Active,
        );
        let label = format_candidate(&e, &cwd("/a"));
        assert!(
            label.contains("(unnamed) · 019f5d0f"),
            "short id form: {label}"
        );
        assert!(
            !label.contains("0a99-78b1"),
            "full uuid must not appear: {label}"
        );
    }

    #[test]
    fn created_from_suffix_names_origin_on_no_cwd_match() {
        let e = entry(
            "019f5d0f-0a99-78b1-9165-0809440f0052",
            "/elsewhere",
            BoxState::Active,
        );
        assert_eq!(
            created_from_suffix(&e, &cwd("/a")),
            " — created from /elsewhere"
        );
    }

    #[test]
    fn created_from_suffix_empty_when_cwd_matches() {
        let e = entry(
            "019f5d0f-0a99-78b1-9165-0809440f0052",
            "/a",
            BoxState::Active,
        );
        assert_eq!(created_from_suffix(&e, &cwd("/a")), "");
    }

    #[test]
    fn created_from_suffix_empty_when_project_path_absent() {
        let e = entry_no_path("019f5d0f-0a99-78b1-9165-0809440f0052", BoxState::Active);
        assert_eq!(created_from_suffix(&e, &cwd("/a")), "");
    }

    #[test]
    fn create_row_label_prefixes_plus_and_names_cwd() {
        assert_eq!(
            create_row_label(&cwd("/code/api-server")),
            "+ Create a new session for /code/api-server"
        );
    }

    #[test]
    fn selecting_create_row_yields_create_new() {
        let row = PickerRow::CreateNew(create_row_label(&cwd("/a")));
        assert!(matches!(resolve_pick(row), Picked::CreateNew));
    }

    #[test]
    fn selecting_session_row_yields_its_entry() {
        let e = entry(
            "019f5d0f-0a99-78b1-9165-0809440f0052",
            "/a",
            BoxState::Active,
        );
        let row = PickerRow::Session(SessionCandidate {
            entry: Box::new(e.clone()),
            label: format_candidate(&e, &cwd("/a")),
        });
        match resolve_pick(row) {
            Picked::Session(got) => assert_eq!(got.id, e.id),
            Picked::CreateNew => panic!("expected the existing session, got create"),
        }
    }
}
