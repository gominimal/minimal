//! The Elm-style core of `min dash`: a [`Model`] of everything on screen,
//! a [`Msg`] enum of everything that can happen, and a pure [`update`]
//! producing follow-up [`Effect`]s that the tokio driver executes against
//! the daemon connections.
//!
//! Deliberately hand-rolled rather than built on a TEA framework: the
//! reusable machinery is ~200 lines of boring Rust, and our pure
//! `update -> Vec<Effect>` doesn't fit component-centric frameworks. If
//! `min dash` grows beyond a single screen (multiple views, reusable
//! widgets), reevaluate adopting `tui-realm` instead of extending this.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use anyhow::Context as _;
use boxes::{NetworkMode, SessionId};
use chrono::{DateTime, Utc};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::dash::filter;
use crate::dash::rpc::{self, HostData};
use crate::dash::state::{self, DashState};

/// How often the session list refreshes.
const REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// How often the driver attempts to (re)connect missing hosts, so a
/// daemon restarted after startup rejoins the dashboard.
const REDISCOVERY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// Identifies a session in the model: its host's label plus its
/// daemon-assigned id. The label — not a list index — is the identity, so
/// a host dropping out of one refresh can't re-index every key onto
/// the wrong daemon.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionKey {
    pub host: String,
    pub id: SessionId,
}

/// A host group in the sidebar.
#[derive(Debug, Clone)]
pub struct HostView {
    pub label: String,
    pub version: String,
    pub collapsed: bool,
    /// False when the last refresh couldn't reach the daemon: the group
    /// stays in the sidebar (with its sessions cleared — stale sessions
    /// aren't actionable) so it can rejoin when the daemon comes back.
    pub reachable: bool,
    /// Why the version gate refused this provider, when it did: its daemon
    /// is another build. The group shows the refusal in its row, and the
    /// detail pane shows this text while the cursor is on the row. The
    /// dashboard holds no connection to a refused provider, so nothing is
    /// ever asked of it. `version` is the build its daemon reported.
    pub refused: Option<String>,
    pub sessions: Vec<minimald_rpc::ListSessionsEntry>,
}

impl HostView {
    /// A group for `label` before any refresh or refusal fills it in.
    fn new(label: &str) -> Self {
        Self {
            label: label.to_string(),
            version: String::new(),
            collapsed: false,
            reachable: true,
            refused: None,
            sessions: Vec::new(),
        }
    }
}

/// The record + policy behind the detail pane, cached per session.
#[derive(Debug, Clone, Default)]
pub struct Detail {
    pub record: Option<boxes::Record>,
    pub policy: Option<boxes::EffectiveBoxPolicy>,
    /// Why the policy could not be fetched, when it could not: a daemon that
    /// predates `GetEffectiveSessionPolicy` refuses the RPC, and the pane
    /// says so instead of sitting on "loading policy…".
    pub policy_error: Option<String>,
}

/// A modal prompt capturing footer input, if one is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// `d` on a session: "Destroy <name>? y/n".
    ConfirmDestroy(SessionKey, String),
    /// `r` on a session: inline rename input.
    Rename { key: SessionKey, input: String },
    /// `n`: the create form.
    Create(CreateForm),
    /// A dashboard create paused on the undeclared non-VCS upload confirm
    /// (the CLI's #770 prompt): "y" uploads the root, "n" skips it and
    /// creates the box empty, Esc calls the create off.
    ConfirmCreateUpload { token: u64, root: String },
}

/// The create form's fields. `field` is which one has input focus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateForm {
    /// The label of the provider the form creates on: the one under the
    /// cursor when the form opened. A row that comes or goes while the form
    /// is open moves the cursor, never the target.
    pub host: String,
    pub name: String,
    pub path: String,
    /// The session entries of the project at `entries_for`, in the order
    /// `min session start` lists them, or why none can be offered.
    pub entries: Result<Vec<String>, String>,
    /// Index into `entries`: the picked entry.
    pub entry_idx: usize,
    /// The path `entries` was read for, or `None` before the first read
    /// comes back. A changed path reads them again.
    pub entries_for: Option<String>,
    /// Index into [`NETWORK_MODES`].
    pub net_idx: usize,
    pub field: CreateField,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateField {
    Name,
    Path,
    Entry,
    Network,
}

impl CreateForm {
    /// A form that creates on the provider labelled `host`, for the project
    /// at `path`. Its session entries are not read yet:
    /// [`CreateForm::read_request`] gives the read to run off the event
    /// path, and [`Msg::EntriesRead`] brings the result back.
    #[must_use]
    pub fn new(host: String, path: String) -> Self {
        Self {
            host,
            name: String::new(),
            path,
            entries: Err(ENTRIES_READING.to_string()),
            entry_idx: 0,
            entries_for: None,
            net_idx: 0,
            field: CreateField::Name,
        }
    }

    /// The read of the session entries for the path as it is now. The
    /// dashboard reads them again each time the form asks, so an edited
    /// `minimal.toml` is read again too.
    #[must_use]
    pub fn read_request(&self) -> Effect {
        Effect::ReadEntries(self.path.trim().to_string())
    }

    /// The reads a focus change asks for: the entries again when the
    /// focus reaches the entry field, or when the path changed.
    fn focus_reads(&self) -> Vec<Effect> {
        match self.field == CreateField::Entry || !self.entries_current() {
            true => vec![self.read_request()],
            false => Vec::new(),
        }
    }

    /// True when `entries` were read for the path as it is now.
    #[must_use]
    pub fn entries_current(&self) -> bool {
        self.entries_for.as_deref() == Some(self.path.trim())
    }

    /// Takes the session entries read for `path`, and preselects the entry
    /// a start with no entry picks. An entry already picked for the same
    /// path stays picked while the project still declares it. A read for a
    /// path the form no longer shows is dropped.
    fn take_entries(&mut self, path: &str, choices: EntryChoices) {
        if path != self.path.trim() {
            return;
        }
        if let Err(reason) = &choices {
            tracing::debug!(path = %path, reason = %reason, "the create form offers no session entry");
        }
        let kept = match self.entries_for.as_deref() == Some(path) {
            true => self.entry().map(str::to_string),
            false => None,
        };
        (self.entries, self.entry_idx) = match choices {
            Ok((names, picked)) => {
                let idx = kept
                    .and_then(|kept| names.iter().position(|name| *name == kept))
                    .unwrap_or(picked);
                (Ok(names), idx)
            }
            Err(reason) => (Err(reason), 0),
        };
        self.entries_for = Some(path.to_string());
    }

    /// The picked entry's name, if the project offers one.
    #[must_use]
    pub fn entry(&self) -> Option<&str> {
        self.entries
            .as_ref()
            .ok()
            .and_then(|names| names.get(self.entry_idx))
            .map(String::as_str)
    }

    /// Moves the pick one entry on or back, wrapping at either end.
    fn cycle_entry(&mut self, forward: bool) {
        let count = self.entries.as_ref().map_or(0, Vec::len);
        if count == 0 {
            return;
        }
        self.entry_idx = match forward {
            true => (self.entry_idx + 1) % count,
            false => (self.entry_idx + count - 1) % count,
        };
    }

    /// The focused text field's buffer, if it is one (`Network` cycles
    /// modes instead of taking text).
    fn input_mut(&mut self) -> Option<&mut String> {
        match self.field {
            CreateField::Name => Some(&mut self.name),
            CreateField::Path => Some(&mut self.path),
            CreateField::Entry | CreateField::Network => None,
        }
    }
}

/// What the create form shows in place of the entries while it reads them.
const ENTRIES_READING: &str = "reading the session entries";

/// The session entry names of a project and the index of the preselected
/// one, or why the project offers none.
pub type EntryChoices = Result<(Vec<String>, usize), String>;

/// The session entries of the project at `dir`, as `min session start`
/// counts them (the implicit `default` included), and the index of the one
/// a start with no entry picks. When that pick is undecided, the first.
/// The [`crate::sole_startable_entry`], which a start with no entry picks
/// in place of the implicit `default` (BOX-165), comes first and is the
/// pick.
///
/// # Errors
///
/// The reason as text, for the status line: a `minimal.toml` that does
/// not load, an entry whose type does not resolve, or no session entry.
fn session_entry_choices(dir: &camino::Utf8Path) -> EntryChoices {
    // An empty path would read the minimal.toml of the dashboard's own
    // working directory, which the form does not show.
    if dir.as_str().is_empty() {
        return Err("the project path is empty".to_string());
    }
    let entries = crate::project_entries(dir).map_err(|error| error_with_diagnostics(&error))?;
    let candidates = crate::start_candidates(&entries).map_err(|error| format!("{error:#}"))?;
    let sole = crate::project_file_bytes(dir)
        .ok()
        .flatten()
        .and_then(|bytes| crate::sole_startable_entry(&bytes, &entries));
    let names: Vec<String> = sole
        .iter()
        .chain(
            candidates
                .iter()
                .filter(|entry| crate::TypeFilter::SESSION.admits_entry(entry)),
        )
        .map(|entry| entry.name.clone())
        .collect();
    if names.is_empty() {
        return Err(format!("the minimal.toml of {dir} declares no session"));
    }
    if sole.is_some() {
        return Ok((names, 0));
    }
    let picked = crate::pick_start_entry(crate::TypeFilter::SESSION, None, &entries, None)
        .ok()
        .and_then(|entry| names.iter().position(|name| *name == entry.name))
        .unwrap_or(0);
    Ok((names, picked))
}

/// The network modes the create form cycles through, in cycle order.
pub const NETWORK_MODES: &[NetworkMode] =
    &[NetworkMode::HostNet, NetworkMode::OwnIp, NetworkMode::NoNet];

/// The Preview section's state for a session: the screen snapshot, a soft
/// "not active", or the fetch error (e.g. a daemon too old to serve
/// `GetSessionScreen`) — rendered legibly rather than loading forever.
pub type ScreenFetch = Result<Option<minimald_rpc::ScreenSnapshot>, String>;

/// Everything that can happen to the model.
#[derive(Debug)]
pub enum Msg {
    Key(KeyEvent),
    Tick,
    /// A refresh pass: every reachable host's data, plus the labels of
    /// hosts whose connection failed mid-run. `refused` is every provider
    /// the version gate refused, when the pass looked for providers (at
    /// startup, and on each rediscovery); `None` leaves the refusals the
    /// sidebar shows as they are.
    Refreshed {
        ok: Vec<HostData>,
        failed: Vec<String>,
        refused: Option<Vec<rpc::RefusedHost>>,
    },
    /// Detail-pane data for a session.
    DetailLoaded(SessionKey, Box<Detail>),
    /// A screen fetch for the Preview section.
    ScreenLoaded(SessionKey, ScreenFetch),
    /// A destroy/rename completed.
    ActionDone(Result<String, String>),
    /// A create completed; the new session gets focused after the refresh.
    Created {
        host: String,
        id: SessionId,
        /// What the tree upload did, for the status line.
        upload: crate::WorkspaceUpload,
        /// The daemon's package check stepped aside at finalize.
        package_check_skipped: bool,
        /// The deny-all egress default binds the new box (NET-074).
        egress_deny_all_default: bool,
        /// The project `minimal.toml`'s legacy-table hints and unknown-field
        /// warnings, for the status line. Nothing printed them over the TUI.
        diagnostics: Vec<String>,
    },
    /// A create paused for the undeclared non-VCS upload confirm: the
    /// background task holds the create and awaits the user's answer on
    /// `reply`. The driver stashes `reply` keyed by `token` (a `oneshot::Sender`
    /// cannot live in [`Action`], which derives `Clone`/`Eq`) and opens the
    /// confirm modal.
    CreateUploadConfirm {
        token: u64,
        root: String,
        reply: tokio::sync::oneshot::Sender<UploadAnswer>,
    },
    /// The create form's session entries, read for `path`.
    EntriesRead {
        path: String,
        choices: EntryChoices,
    },
}

/// The user's answer to a create's upload confirm. "n" and Esc are different
/// answers: the first creates the box without the tree, the second calls the
/// create off, as Esc does everywhere else in the dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadAnswer {
    /// Upload the root and create the box from it.
    Upload,
    /// Skip the upload and create the box empty.
    Decline,
    /// Create nothing at all.
    Cancel,
}

/// What a finished create task got.
enum CreateOutcome {
    /// The box was created and activated, with the project file's hints
    /// and warnings for the status line.
    Created(rpc::Activated, Vec<String>),
    /// The user called the create off at the upload confirm.
    Cancelled,
}

/// Side effects [`update`] asks the driver to run.
#[derive(Debug)]
pub enum Effect {
    /// Re-list every host.
    Refresh,
    FetchDetail(SessionKey),
    FetchScreen(SessionKey),
    Destroy(SessionKey),
    Rename(SessionKey, String),
    Create {
        host: String,
        name: Option<String>,
        path: String,
        /// The session entry the form picked.
        entry: String,
        network: NetworkMode,
    },
    /// Suspend the TUI, attach to the session over ssh, and resume when the
    /// user detaches.
    Attach(SessionKey),
    /// Answer a paused create's upload confirm. Handled inline by the run
    /// loop (it owns the stashed `oneshot::Sender`, which cannot live in this
    /// `Effect`).
    AnswerCreateUpload {
        token: u64,
        answer: UploadAnswer,
    },
    /// Persist the last-focused session to `dash-state.json`.
    SaveState,
    /// Read the session entries of the project at this path for the create
    /// form, off the event path: a stalled mount must not stall the
    /// dashboard.
    ReadEntries(String),
}

/// One line in the flattened sidebar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    HostHeader(usize),
    Session(SessionKey),
}

/// The full TUI state. Pure data; rendering reads it, [`update`] mutates
/// it, and neither talks to a daemon directly.
#[derive(Debug)]
pub struct Model {
    pub hosts: Vec<HostView>,
    /// Index into [`Model::visible_rows`].
    pub cursor: usize,
    /// Sidebar scroll offset (a row index), adjusted at render time to
    /// keep the cursor inside the viewport.
    pub scroll: usize,
    pub filter: FilterState,
    pub details: HashMap<SessionKey, Detail>,
    /// When each cached detail's policy fetch last failed, so the retry is
    /// throttled to [`REDISCOVERY_INTERVAL`] instead of riding every 2s
    /// refresh tick: a daemon that predates `GetEffectiveSessionPolicy`
    /// refuses it every time.
    pub policy_failed_at: HashMap<SessionKey, DateTime<Utc>>,
    pub screens: HashMap<SessionKey, ScreenFetch>,
    /// The most recent bell timestamp acknowledged for a session; a bell
    /// newer than this lights the `●` indicator.
    pub bells_seen: HashMap<SessionKey, DateTime<Utc>>,
    pub action: Option<Action>,
    /// A transient status line (action outcomes, refresh errors).
    pub status: Option<String>,
    pub spinner_frame: usize,
    /// Wall clock of the last refresh; idle times and activity windows are
    /// computed against it so rendering is deterministic in tests.
    pub now: DateTime<Utc>,
    /// Focus to apply after the next refresh (startup restore, or a
    /// freshly created session).
    pub pending_focus: Option<(String, SessionId)>,
    pub quit: bool,
}

impl Default for Model {
    fn default() -> Self {
        Self::new(Utc::now())
    }
}

/// The `/` filter line's state.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FilterState {
    pub editing: bool,
    pub input: String,
}

impl Model {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            hosts: Vec::new(),
            cursor: 0,
            scroll: 0,
            filter: FilterState::default(),
            details: HashMap::new(),
            policy_failed_at: HashMap::new(),
            screens: HashMap::new(),
            bells_seen: HashMap::new(),
            action: None,
            status: None,
            spinner_frame: 0,
            now,
            pending_focus: None,
            quit: false,
        }
    }

    /// The flattened sidebar rows after collapsing and filtering, in render
    /// order. Host grouping is preserved under a filter; a host with
    /// no matching sessions keeps its header (so the group structure stays
    /// visible while narrowing).
    pub fn visible_rows(&self) -> Vec<Row> {
        let mut rows = Vec::new();
        for (p, host) in self.hosts.iter().enumerate() {
            rows.push(Row::HostHeader(p));
            if host.collapsed {
                continue;
            }
            let mut matched: Vec<_> = host
                .sessions
                .iter()
                .filter_map(|entry| {
                    match filter::session_match(&self.filter.input, entry) {
                        Some(rank) => Some((Some(rank), entry.id)),
                        // An empty filter means "no filter": keep everything
                        // in daemon order rather than ranking.
                        None if self.filter.input.is_empty() => Some((None, entry.id)),
                        None => None,
                    }
                })
                .collect();
            // Best match first within the group when filtering; list order
            // (daemon order) when not.
            if !self.filter.input.is_empty() {
                matched.sort_by_key(|m| std::cmp::Reverse(m.0));
            }
            rows.extend(matched.into_iter().map(|(_, id)| {
                Row::Session(SessionKey {
                    host: host.label.clone(),
                    id,
                })
            }));
        }
        rows
    }

    /// The row under the cursor.
    pub fn cursor_row(&self) -> Option<Row> {
        self.visible_rows().get(self.cursor).cloned()
    }

    /// The label of the provider under the cursor: the focused session's,
    /// or the one whose group header the cursor sits on.
    pub fn cursor_host(&self) -> Option<String> {
        match self.cursor_row()? {
            Row::Session(key) => Some(key.host),
            Row::HostHeader(p) => self.hosts.get(p).map(|pv| pv.label.clone()),
        }
    }

    /// Whether the version gate refused the provider labelled `label`.
    pub fn is_refused(&self, label: &str) -> bool {
        self.hosts
            .iter()
            .any(|pv| pv.label == label && pv.refused.is_some())
    }

    /// The session under the cursor, if the cursor is on a session row.
    pub fn focused(&self) -> Option<SessionKey> {
        match self.cursor_row() {
            Some(Row::Session(key)) => Some(key),
            _ => None,
        }
    }

    /// Look up a session's list entry by key.
    pub fn entry(&self, key: &SessionKey) -> Option<&minimald_rpc::ListSessionsEntry> {
        self.hosts
            .iter()
            .find(|p| p.label == key.host)?
            .sessions
            .iter()
            .find(|e| e.id == key.id)
    }

    /// A session's display name: its assigned name, or the generated short
    /// form `<project>-<id-suffix>` for anonymous sessions.
    pub fn display_name(&self, key: &SessionKey) -> String {
        match self.entry(key) {
            Some(entry) => display_name_of(entry),
            None => key.id.to_string(),
        }
    }

    /// Clamp the cursor into the visible row range. When the filter narrows
    /// the list under the cursor, land on the first visible session row (a
    /// host header is a poor focus — it shows no detail pane).
    pub fn clamp_cursor(&mut self) {
        let rows = self.visible_rows();
        if rows.is_empty() || self.cursor >= rows.len() {
            self.cursor = rows
                .iter()
                .position(|r| matches!(r, Row::Session(_)))
                .unwrap_or(0);
        }
    }

    /// The latest bell timestamp in a session's live attrs.
    fn latest_bell(&self, key: &SessionKey) -> Option<DateTime<Utc>> {
        let attrs = &self.entry(key)?.attrs;
        [
            attrs.as_ref()?.audible_bell.as_ref().map(|b| b.last),
            attrs.as_ref()?.visual_bell.as_ref().map(|b| b.last),
        ]
        .into_iter()
        .flatten()
        .max()
    }

    /// Whether an unacknowledged bell lights the session's `●` indicator.
    pub fn has_unseen_bell(&self, key: &SessionKey) -> bool {
        match self.latest_bell(key) {
            Some(latest) => self.bells_seen.get(key).is_none_or(|seen| latest > *seen),
            None => false,
        }
    }

    /// The activity indicator glyph for a session row, computed from the
    /// live attrs: `◌` while the session is still coming up (a create's
    /// upload/compose is in flight, or a verdict is pending), a cycling
    /// spinner when stdout flowed in the last 5s, `○` when the user typed
    /// recently but nothing came back, `●` for an unacknowledged bell,
    /// blank when idle.
    pub fn indicator(&self, key: &SessionKey) -> String {
        const SPINNER: &[&str] = &["◐", "◓", "◑", "◒"];
        const RECENT: chrono::Duration = chrono::Duration::seconds(5);
        if let Some(entry) = self.entry(key)
            && !matches!(entry.status, boxes::BoxState::Active)
        {
            return "◌".to_string();
        }
        if self.has_unseen_bell(key) {
            return "●".to_string();
        }
        let attrs = self.entry(key).and_then(|e| e.attrs.as_ref());
        let recent = |t: Option<DateTime<Utc>>| {
            t.is_some_and(|t| self.now.signed_duration_since(t) <= RECENT)
        };
        let stdout_hot = recent(attrs.and_then(|a| a.last_stdout));
        let stdin_hot = recent(attrs.and_then(|a| a.last_stdin));
        if stdout_hot {
            SPINNER[self.spinner_frame % SPINNER.len()].to_string()
        } else if stdin_hot {
            "○".to_string()
        } else {
            String::new()
        }
    }

    /// The host label + session id of the current focus, for the state
    /// file.
    fn focus_for_state(&self) -> Option<(String, SessionId)> {
        let key = self.focused()?;
        Some((key.host, key.id))
    }
}

/// The display name for a list entry: the assigned name, or `(unnamed)`
/// for anonymous sessions (the full id is always visible in the Info tab).
pub fn display_name_of(entry: &minimald_rpc::ListSessionsEntry) -> String {
    match &entry.name {
        Some(name) => name.clone(),
        None => "(unnamed)".to_string(),
    }
}

/// Render a network mode the way the sidebar shows it: the CLI's word.
pub fn network_mode_label(mode: NetworkMode) -> &'static str {
    mode.word()
}

/// The canonical sidebar order for host groups; unknown labels sort
/// last, alphabetically.
fn host_rank(label: &str) -> u8 {
    match label {
        "host" => 0,
        "vm" => 1,
        _ => 2,
    }
}

/// The pure state transition. Returns the effects the driver should run.
pub fn update(model: &mut Model, msg: Msg) -> Vec<Effect> {
    match msg {
        Msg::Tick => {
            model.spinner_frame += 1;
            model.now = Utc::now();
            // The detail pane stacks Info, Policy, and Preview vertically,
            // so the focused session's screen refreshes on every tick.
            let mut effects = vec![Effect::Refresh];
            if let Some(key) = model.focused() {
                effects.push(Effect::FetchScreen(key));
            }
            effects
        }
        Msg::Refreshed {
            ok,
            failed,
            refused,
        } => {
            model.now = Utc::now();
            // Upsert hosts by label: one whose refresh failed keeps its
            // slot (marked unreachable, sessions cleared) instead of
            // dropping out and re-indexing every session key onto the wrong
            // daemon.
            let focused_before = model.focused().map(|key| (key.host.clone(), key.id));
            let mut views: HashMap<String, HostView> = model
                .hosts
                .drain(..)
                .map(|v| (v.label.clone(), v))
                .collect();
            // A provider refused before and missing from this pass's
            // refusals has stopped, or came back on this build and is in
            // `ok`. Either way its refusal no longer holds.
            if let Some(refused) = &refused {
                views.retain(|label, view| {
                    view.refused.is_none()
                        || refused.iter().any(|r| &r.label == label)
                        || ok.iter().any(|d| &d.label == label)
                });
            }
            // A refresh that loaded no provider has no session to focus, so
            // the saved focus waits for one that does.
            let loaded = !ok.is_empty();
            for data in ok {
                let view = views
                    .entry(data.label.clone())
                    .or_insert_with(|| HostView::new(&data.label));
                view.version = data.version;
                view.sessions = data.sessions;
                view.reachable = true;
                view.refused = None;
            }
            for label in &failed {
                if let Some(view) = views.get_mut(label) {
                    view.reachable = false;
                    view.sessions.clear();
                }
            }
            for refusal in refused.into_iter().flatten() {
                let view = views
                    .entry(refusal.label.clone())
                    .or_insert_with(|| HostView::new(&refusal.label));
                view.version = refusal.daemon_version.unwrap_or_default();
                view.reachable = false;
                view.refused = Some(refusal.message);
                view.sessions.clear();
            }
            model.hosts = views.into_values().collect();
            model.hosts.sort_by(|a, b| {
                host_rank(&a.label)
                    .cmp(&host_rank(&b.label))
                    .then_with(|| a.label.cmp(&b.label))
            });
            // An open create form whose provider is now refused closes, so
            // the status line, which the form hides, shows why.
            if let Some(Action::Create(form)) = &model.action
                && model.is_refused(&form.host)
            {
                model.status = Some(refused_create_status(&form.host));
                model.action = None;
            }

            // The cursor tracks the focused session's identity across
            // refreshes, not its row index — a session appearing or
            // disappearing above the cursor must not silently move focus.
            // Restore the pending focus (startup's last-session memory, or a
            // freshly created session) if it still exists; otherwise keep
            // the previously focused session when it survives the refresh,
            // else fall back to the first session row — row 0 is a host
            // header, where d/r are dead keys.
            let focus_target = if loaded {
                model.pending_focus.take().or(focused_before)
            } else {
                focused_before
            };
            if let Some((label, id)) = focus_target {
                let target = model.visible_rows().iter().position(|row| {
                    matches!(row, Row::Session(key)
                            if key.id == id
                                && key.host == label)
                });
                model.cursor = target.unwrap_or_else(|| {
                    model
                        .visible_rows()
                        .iter()
                        .position(|r| matches!(r, Row::Session(_)))
                        .unwrap_or(0)
                });
            }
            model.clamp_cursor();
            // Keep detail/screen caches only for sessions that still exist.
            let live: std::collections::HashSet<SessionKey> = model
                .hosts
                .iter()
                .flat_map(|pv| {
                    pv.sessions.iter().map(|e| SessionKey {
                        host: pv.label.clone(),
                        id: e.id,
                    })
                })
                .collect();
            model.details.retain(|k, _| live.contains(k));
            model.policy_failed_at.retain(|k, _| live.contains(k));
            model.screens.retain(|k, _| live.contains(k));
            model.bells_seen.retain(|k, _| live.contains(k));
            // The cursor may have (re)landed on a session — restore from the
            // state file, a create, or plain list churn — without a key
            // press, so pull its detail data here too. Bells are NOT
            // acknowledged here: only an explicit focus change does that,
            // or the ● indicator would clear on every refresh tick.
            fetch_focused(model)
        }
        Msg::DetailLoaded(key, detail) => {
            if detail.policy_error.is_some() {
                model.policy_failed_at.insert(key.clone(), model.now);
            } else {
                model.policy_failed_at.remove(&key);
            }
            model.details.insert(key, *detail);
            Vec::new()
        }
        Msg::ScreenLoaded(key, screen) => {
            model.screens.insert(key, screen);
            Vec::new()
        }
        Msg::ActionDone(result) => {
            match result {
                Ok(text) => model.status = Some(text),
                Err(e) => model.status = Some(format!("error: {e}")),
            }
            vec![Effect::Refresh]
        }
        Msg::Created {
            host,
            id,
            upload,
            package_check_skipped,
            egress_deny_all_default,
            diagnostics,
        } => {
            model.status = Some(with_diagnostics(
                created_status(upload, package_check_skipped, egress_deny_all_default),
                &diagnostics,
            ));
            model.pending_focus = Some((host, id));
            vec![Effect::Refresh]
        }
        Msg::EntriesRead { path, choices } => {
            if let Some(Action::Create(form)) = &mut model.action {
                form.take_entries(&path, choices);
            }
            Vec::new()
        }
        Msg::Key(key) => update_key(model, key),
        // Intercepted by the run loop before `update` (it carries the create
        // task's reply sender); reaching here would drop that reply and hang
        // the create.
        Msg::CreateUploadConfirm { .. } => {
            unreachable!("CreateUploadConfirm is handled by the run loop")
        }
    }
}

/// The status line a create ends with: what the upload did with the tree,
/// the package check's warning when it stepped aside, and the note `min
/// session activate` prints when the deny-all egress default binds the new
/// box (NET-074) — the dashboard has no egress fields, so a bare own-address
/// box it creates reaches nothing outside itself until it is re-created with
/// declared reach.
fn created_status(
    upload: crate::WorkspaceUpload,
    package_check_skipped: bool,
    egress_deny_all_default: bool,
) -> String {
    let mut status = "session created".to_string();
    match upload {
        crate::WorkspaceUpload::Uploaded => {}
        crate::WorkspaceUpload::SkippedEmptyOrHome { .. } => {
            status.push_str("; starting with an empty box (nothing here to sync)");
        }
        // Defensive: the dashboard's create task always passes
        // `headless: false` and resolves its own confirm, so it can only
        // produce `Uploaded`, `SkippedEmptyOrHome` or `Declined`. The arm is
        // kept so the match stays exhaustive over the shared `WorkspaceUpload`.
        crate::WorkspaceUpload::SkippedUndeclared => {
            status.push_str(
                "; the file upload was skipped: not a repository root and no minimal.toml, \
                 so the box starts with an empty workspace",
            );
        }
        crate::WorkspaceUpload::Declined => {
            status.push_str(
                "; the file upload was skipped as you asked: the box starts with an empty \
                 workspace",
            );
        }
    }
    if package_check_skipped {
        status.push_str(
            "; warning: package names were not checked, so an unknown package name \
             shows up as an error the first time a command runs in the box",
        );
    }
    if egress_deny_all_default {
        status.push_str(
            "; This box can reach no external address: a --network own_ip box with no \
             egress rules gets the deny-all default. To allow outbound traffic, start a new \
             box with --allow-subnets or --allow-dns-hosts, for example \
             --allow-dns-hosts github.com.",
        );
    }
    status
}

/// The text of `error` for the status line. A refused `minimal.toml` adds
/// its legacy-table hints after the error. Nothing printed them over the TUI.
fn error_with_diagnostics(error: &anyhow::Error) -> String {
    match error.downcast_ref::<crate::FileRefusal>() {
        Some(refusal) => {
            with_diagnostics(format!("{:#}", refusal.error), refusal.diagnostics.lines())
        }
        None => format!("{error:#}"),
    }
}

/// The status line for a create on a provider the version gate refused.
/// The detail pane shows the reason while the cursor is on that provider's
/// row.
fn refused_create_status(host: &str) -> String {
    format!(
        "error: no session created, because provider '{host}' is refused. \
         Its row shows why."
    )
}

/// `status` with each of `diagnostics` after it, as one status line: the
/// dashboard owns the terminal, so a line printed on stderr would land over
/// the TUI. A line's own line breaks become spaces.
fn with_diagnostics(status: String, diagnostics: &[String]) -> String {
    diagnostics.iter().fold(status, |mut status, line| {
        if !status.is_empty() {
            status.push_str("; ");
        }
        status.push_str(&line.split_whitespace().collect::<Vec<_>>().join(" "));
        status
    })
}

fn update_key(model: &mut Model, key: KeyEvent) -> Vec<Effect> {
    // A modal captures all keys until it resolves.
    if model.action.is_some() {
        return update_modal(model, key);
    }
    if model.filter.editing {
        return update_filter(model, key);
    }

    let rows = model.visible_rows();
    // Char bindings require no modifiers: a wildcard modifier match would
    // reroute chords like Ctrl-D into the destroy prompt.
    match (key.code, key.modifiers) {
        (KeyCode::Char('q'), KeyModifiers::NONE) | (KeyCode::Char('c'), KeyModifiers::CONTROL) => {
            model.quit = true;
            vec![Effect::SaveState]
        }
        (KeyCode::Char('/'), KeyModifiers::NONE) => {
            model.filter.editing = true;
            Vec::new()
        }
        // Esc clears an applied filter (the footer advertises this) but
        // does nothing when no filter is set, so it stays a safe no-op.
        // Clearing restores rows ahead of the cursor, so the session under
        // it can change: refresh focus like any other cursor change.
        (KeyCode::Esc, _) if !model.filter.input.is_empty() => {
            model.filter = FilterState::default();
            model.clamp_cursor();
            on_focus_change(model)
        }
        (KeyCode::Up, _) | (KeyCode::Char('k'), KeyModifiers::NONE) => {
            model.cursor = model.cursor.saturating_sub(1);
            on_focus_change(model)
        }
        (KeyCode::Down, _) | (KeyCode::Char('j'), KeyModifiers::NONE) => {
            if model.cursor + 1 < rows.len() {
                model.cursor += 1;
            }
            on_focus_change(model)
        }
        (KeyCode::Enter, _) => match model.cursor_row() {
            Some(Row::HostHeader(p)) => {
                if let Some(host) = model.hosts.get_mut(p) {
                    host.collapsed = !host.collapsed;
                }
                model.clamp_cursor();
                Vec::new()
            }
            // Enter on a session attaches to it (suspend TUI → ssh →
            // resume on detach); its bells count as seen either way.
            Some(Row::Session(key)) => {
                acknowledge_bells(model, &key);
                vec![Effect::Attach(key), Effect::SaveState]
            }
            None => Vec::new(),
        },
        (KeyCode::Char('d'), KeyModifiers::NONE) => match model.focused() {
            Some(key) => {
                let name = model.display_name(&key);
                model.action = Some(Action::ConfirmDestroy(key, name));
                Vec::new()
            }
            None => Vec::new(),
        },
        (KeyCode::Char('r'), KeyModifiers::NONE) => match model.focused() {
            Some(key) => {
                let input = model
                    .entry(&key)
                    .and_then(|e| e.name.clone())
                    .unwrap_or_default();
                model.action = Some(Action::Rename { key, input });
                Vec::new()
            }
            None => Vec::new(),
        },
        (KeyCode::Char('n'), KeyModifiers::NONE) => {
            // Create on the host the user is pointing at: the focused
            // session's host, or the host whose group header the cursor
            // sits on. The form keeps it, whatever the cursor does next.
            let Some(host) = model.cursor_host() else {
                model.status = Some("no provider to create on".to_string());
                return Vec::new();
            };
            if model.is_refused(&host) {
                model.status = Some(refused_create_status(&host));
                return Vec::new();
            }
            let path = std::env::current_dir()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let form = CreateForm::new(host, path);
            let read = form.read_request();
            model.action = Some(Action::Create(form));
            vec![read]
        }
        _ => Vec::new(),
    }
}

/// Keys while the `/` filter line is editing.
fn update_filter(model: &mut Model, key: KeyEvent) -> Vec<Effect> {
    match key.code {
        KeyCode::Esc => {
            model.filter = FilterState::default();
            model.clamp_cursor();
        }
        KeyCode::Enter => {
            model.filter.editing = false;
        }
        KeyCode::Backspace => {
            model.filter.input.pop();
            model.clamp_cursor();
        }
        KeyCode::Char(c) if matches!(key.modifiers, KeyModifiers::NONE | KeyModifiers::SHIFT) => {
            model.filter.input.push(c);
            model.clamp_cursor();
        }
        _ => {}
    }
    on_focus_change(model)
}

/// Keys while a modal action (destroy confirm / rename / create) is open.
fn update_modal(model: &mut Model, key: KeyEvent) -> Vec<Effect> {
    let Some(action) = model.action.clone() else {
        return Vec::new();
    };
    match action {
        Action::ConfirmDestroy(target, _) => match (key.code, key.modifiers) {
            (KeyCode::Char('y'), KeyModifiers::NONE) => {
                model.action = None;
                vec![Effect::Destroy(target)]
            }
            // The global quit keys are not swallowed by an open confirm.
            (KeyCode::Char('q'), KeyModifiers::NONE)
            | (KeyCode::Char('c'), KeyModifiers::CONTROL) => {
                model.quit = true;
                vec![Effect::SaveState]
            }
            (KeyCode::Char('n'), KeyModifiers::NONE) | (KeyCode::Esc, _) => {
                model.action = None;
                Vec::new()
            }
            _ => Vec::new(),
        },
        Action::ConfirmCreateUpload { token, .. } => match (key.code, key.modifiers) {
            (KeyCode::Char('y'), KeyModifiers::NONE) => {
                model.action = None;
                vec![Effect::AnswerCreateUpload {
                    token,
                    answer: UploadAnswer::Upload,
                }]
            }
            (KeyCode::Char('n'), KeyModifiers::NONE) => {
                model.action = None;
                vec![Effect::AnswerCreateUpload {
                    token,
                    answer: UploadAnswer::Decline,
                }]
            }
            // Esc backs out the way it does on every other dashboard prompt:
            // no session is created, rather than an empty one.
            (KeyCode::Esc, _) => {
                model.action = None;
                vec![Effect::AnswerCreateUpload {
                    token,
                    answer: UploadAnswer::Cancel,
                }]
            }
            // The global quit keys are not swallowed by an open confirm. The
            // create task's reply drops with the loop, which it reads as a
            // cancel.
            (KeyCode::Char('q'), KeyModifiers::NONE)
            | (KeyCode::Char('c'), KeyModifiers::CONTROL) => {
                model.quit = true;
                vec![Effect::SaveState]
            }
            _ => Vec::new(),
        },
        Action::Rename {
            key: target,
            mut input,
        } => match key.code {
            KeyCode::Enter => {
                model.action = None;
                let unchanged = model
                    .entry(&target)
                    .and_then(|e| e.name.as_deref())
                    .is_some_and(|name| name == input.trim());
                if input.trim().is_empty() {
                    model.status = Some("rename cancelled: empty name".to_string());
                    Vec::new()
                } else if unchanged {
                    model.status = Some("rename cancelled: name unchanged".to_string());
                    Vec::new()
                } else {
                    vec![Effect::Rename(target, input.trim().to_string())]
                }
            }
            KeyCode::Esc => {
                model.action = None;
                Vec::new()
            }
            _ => {
                line_edit(&mut input, &key);
                model.action = Some(Action::Rename { key: target, input });
                Vec::new()
            }
        },
        Action::Create(mut form) => {
            match (key.code, form.field) {
                (KeyCode::Esc, _) => {
                    model.action = None;
                }
                (KeyCode::BackTab, _) => {
                    form.field = prev_field(form.field);
                    let reads = form.focus_reads();
                    model.action = Some(Action::Create(form));
                    return reads;
                }
                (KeyCode::Tab, _) => {
                    form.field = next_field(form.field);
                    let reads = form.focus_reads();
                    model.action = Some(Action::Create(form));
                    return reads;
                }
                // Left/right and space cycle the session entry.
                (KeyCode::Left, CreateField::Entry) => {
                    form.cycle_entry(false);
                    model.action = Some(Action::Create(form));
                }
                (KeyCode::Right | KeyCode::Char(' '), CreateField::Entry) => {
                    form.cycle_entry(true);
                    model.action = Some(Action::Create(form));
                }
                // Left/right cycle the network mode when that field is focused.
                (KeyCode::Left, CreateField::Network) => {
                    form.net_idx = (form.net_idx + NETWORK_MODES.len() - 1) % NETWORK_MODES.len();
                    model.action = Some(Action::Create(form));
                }
                (KeyCode::Right, CreateField::Network) => {
                    form.net_idx = (form.net_idx + 1) % NETWORK_MODES.len();
                    model.action = Some(Action::Create(form));
                }
                (KeyCode::Char(' '), CreateField::Network) => {
                    form.net_idx = (form.net_idx + 1) % NETWORK_MODES.len();
                    model.action = Some(Action::Create(form));
                }
                // Enter advances through the fields and submits on the last.
                (KeyCode::Enter, CreateField::Name)
                | (KeyCode::Enter, CreateField::Path)
                | (KeyCode::Enter, CreateField::Entry) => {
                    form.field = next_field(form.field);
                    let reads = form.focus_reads();
                    model.action = Some(Action::Create(form));
                    return reads;
                }
                (KeyCode::Enter, CreateField::Network) => {
                    // The provider the form opened on, never the one under
                    // the cursor now. A refused one closes the form, so the
                    // status line shows why.
                    let host = form.host.clone();
                    if model.is_refused(&host) {
                        model.status = Some(refused_create_status(&host));
                        model.action = None;
                        return Vec::new();
                    }
                    if !model
                        .hosts
                        .iter()
                        .any(|pv| pv.label == host && pv.reachable)
                    {
                        model.status = Some(format!("error: provider '{host}' is unreachable"));
                        model.action = None;
                        return Vec::new();
                    }
                    // The entries of the path as it is now. While they are
                    // not read, the form stays open, its entry field shows
                    // `reading…`, and Enter again creates. A
                    // project with no session entry to offer is refused
                    // here, before anything reaches the daemon. The form
                    // closes, so the status line shows why.
                    // An empty path has no minimal.toml to read. Refuse it
                    // here, before a read or a create is asked.
                    if form.path.trim().is_empty() {
                        model.status = Some(
                            "error: no session created: the project path is empty".to_string(),
                        );
                        model.action = None;
                        return Vec::new();
                    }
                    if !form.entries_current() {
                        let read = form.read_request();
                        model.action = Some(Action::Create(form));
                        return vec![read];
                    }
                    let Some(entry) = form.entry().map(str::to_string) else {
                        let reason = form.entries.err().unwrap_or_else(|| {
                            format!(
                                "the minimal.toml of {} declares no session",
                                form.path.trim()
                            )
                        });
                        model.status = Some(format!("error: no session created: {reason}"));
                        model.action = None;
                        return Vec::new();
                    };
                    model.action = None;
                    return vec![Effect::Create {
                        host,
                        name: match form.name.trim() {
                            "" => None,
                            n => Some(n.to_string()),
                        },
                        path: form.path.trim().to_string(),
                        entry,
                        network: NETWORK_MODES[form.net_idx],
                    }];
                }
                _ => {
                    if let Some(input) = form.input_mut() {
                        line_edit(input, &key);
                    }
                    model.action = Some(Action::Create(form));
                }
            }
            Vec::new()
        }
    }
}

/// Apply one line-editing key to an input buffer: backspace deletes,
/// ctrl-u clears, a printable char appends; anything else is a no-op.
fn line_edit(input: &mut String, key: &KeyEvent) {
    match key.code {
        KeyCode::Backspace => {
            input.pop();
        }
        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => input.clear(),
        // Only plain (or shifted) chars are text: a Ctrl chord is a command,
        // not input.
        KeyCode::Char(c) if matches!(key.modifiers, KeyModifiers::NONE | KeyModifiers::SHIFT) => {
            input.push(c);
        }
        _ => {}
    }
}

fn next_field(field: CreateField) -> CreateField {
    match field {
        CreateField::Name => CreateField::Path,
        CreateField::Path => CreateField::Entry,
        CreateField::Entry => CreateField::Network,
        CreateField::Network => CreateField::Name,
    }
}

fn prev_field(field: CreateField) -> CreateField {
    match field {
        CreateField::Name => CreateField::Network,
        CreateField::Path => CreateField::Name,
        CreateField::Entry => CreateField::Path,
        CreateField::Network => CreateField::Entry,
    }
}

/// Mark the focused session's bells as seen up to now.
fn acknowledge_bells(model: &mut Model, key: &SessionKey) {
    let seen = model.latest_bell(key).unwrap_or_else(Utc::now);
    model.bells_seen.insert(key.clone(), seen);
}

/// Effects triggered by the cursor landing on a (possibly different)
/// session: acknowledge its bells and fetch detail data not yet cached.
fn on_focus_change(model: &mut Model) -> Vec<Effect> {
    if let Some(key) = model.focused() {
        acknowledge_bells(model, &key);
    }
    fetch_focused(model)
}

/// Fetch detail data for the focused session when it isn't cached. The
/// screen preview is covered by the 2s tick, not per-keystroke fetches.
fn fetch_focused(model: &Model) -> Vec<Effect> {
    let Some(key) = model.focused() else {
        return Vec::new();
    };
    // A detail whose policy fetch failed is not an answer: retry it rather
    // than caching the failure for the session's lifetime, but no sooner
    // than REDISCOVERY_INTERVAL after the failure — an older daemon refuses
    // the RPC every time, and the 2s tick would otherwise re-ask forever.
    if let Some(detail) = model.details.get(&key) {
        if detail.policy_error.is_none() {
            return Vec::new();
        }
        let retry_due = model.policy_failed_at.get(&key).is_none_or(|&t| {
            model
                .now
                .signed_duration_since(t)
                .to_std()
                .is_ok_and(|d| d >= REDISCOVERY_INTERVAL)
        });
        if !retry_due {
            return Vec::new();
        }
    }
    vec![Effect::FetchDetail(key)]
}

/// Options for [`run`].
#[derive(Debug, Clone)]
pub struct DashOptions {
    /// `--minimal-dir` override; `None` uses the platform default state dir.
    pub minimal_dir: Option<PathBuf>,
    /// `--config-dir` override; `None` uses the platform default config dir.
    /// Resolved into session keys at attach so a dash-attach honors the
    /// `[session-keys]` config just like `min session attach`.
    pub config_dir: Option<PathBuf>,
    /// The loadout selection every dashboard create resolves its activation
    /// inputs from — `LoadoutSelection::Defaults`, matching `min session
    /// activate` with no flags, so `default_loadouts` and the user policy
    /// apply to dashboard-created sessions.
    pub(crate) loadouts: crate::loadouts::LoadoutSelection,
}

/// One create waiting on an upload confirm: the token keys it, `root` is
/// shown in the footer, and `reply` is answered when the user answers.
struct PendingConfirm {
    token: u64,
    root: String,
    reply: tokio::sync::oneshot::Sender<UploadAnswer>,
}

/// The next upload-confirm token. A create task picks one before it sends
/// [`Msg::CreateUploadConfirm`]; the driver keys the stashed reply by it, so
/// two creates in flight never answer each other's prompt.
fn next_confirm_token() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Discards keys already in flight when a prompt opens. They were typed
/// before it appeared, so answering with one would make an `n` meant for the
/// list create the box on an empty workspace; the prompt must wait for a
/// deliberate answer.
async fn discard_buffered_input(events: &mut crossterm::event::EventStream) {
    use futures::StreamExt as _;
    // Only a real event is discarded. A stream that ended (`None`) or failed
    // (`Some(Err(_))`) stops the drain instead of spinning, and the main loop
    // sees the stream end on its next read.
    while let Ok(Some(Ok(_))) = tokio::time::timeout(std::time::Duration::ZERO, events.next()).await
    {
    }
}

/// Show the oldest pending upload confirm if no other modal is open, and
/// report whether one opened. A queued confirm shown behind an open modal
/// must leave that modal's keystrokes alone; the caller drains in-flight
/// input only when the confirm actually appears.
fn show_pending_confirm(model: &mut Model, pending: &mut VecDeque<PendingConfirm>) -> bool {
    if model.action.is_some() {
        return false;
    }
    let Some(p) = pending.front() else {
        return false;
    };
    model.action = Some(Action::ConfirmCreateUpload {
        token: p.token,
        root: p.root.clone(),
    });
    true
}

/// The loadout selection of a dashboard create of `entry` in the project at
/// `root`. The mode of that session entry is read before any loadout, as
/// `min box start` reads it, so a sealed box reads no default loadout
/// (BOX-171, BOX-175).
///
/// The load of the project's `minimal.toml` prints nothing. Its legacy-table
/// hints and unknown-field warnings come back beside the selection, for the
/// status line.
fn create_loadout_selection(
    root: &camino::Utf8Path,
    entry: &str,
    loadouts: crate::loadouts::LoadoutSelection,
) -> anyhow::Result<(crate::loadouts::LoadoutSelection, Vec<String>)> {
    let (mode, diagnostics) = crate::box_loadout_mode_and_diagnostics(root, Some(entry), &[])?;
    Ok((
        crate::loadouts::gate_selection(loadouts, mode),
        diagnostics.lines().to_vec(),
    ))
}

/// What a dashboard create resolves on this machine before it reaches the
/// daemon, through the same CLI helpers `min session activate` uses.
struct PreparedCreate {
    inputs: crate::loadouts::ActivationInputs,
    decision: crate::UploadDecision,
    picked: rpc::PickedEntry,
    /// The project `minimal.toml`'s legacy-table hints and unknown-field
    /// warnings, each once, for the status line.
    diagnostics: Vec<String>,
}

/// The blocking half of a dashboard create of `entry` in the project at
/// `root`: the loadout selection, the activation inputs, the picked entry
/// and the upload decision. It prints nothing, because the TUI owns the
/// terminal. The loads' hints and warnings come back in
/// [`PreparedCreate::diagnostics`].
fn prepare_create(
    client_config: &boxes::client::config::Config,
    global: &crate::GlobalArgs,
    root: &camino::Utf8Path,
    entry: String,
    loadouts: crate::loadouts::LoadoutSelection,
    user_policy: boxes::core::policy::UserPolicy,
) -> anyhow::Result<PreparedCreate> {
    let (loadouts, mut diagnostics) = create_loadout_selection(root, &entry, loadouts)?;
    let inputs = crate::loadouts::prepare_activation_inputs_with_config(
        client_config,
        global,
        root,
        Some(&entry),
        loadouts.clone(),
        crate::loadouts::HookPrep::Enforce,
        Some(user_policy),
    )?;
    crate::add_file_diagnostics(&mut diagnostics, inputs.diagnostics.lines());
    // BOX-064, BOX-179: the gated loadouts again, whole, for the
    // selected-loadouts layer of the entry's expansion, as `min session
    // activate` reads them.
    let picked = rpc::PickedEntry {
        name: Some(entry),
        selected: crate::SelectedLoadouts {
            loadouts: crate::loadouts::resolve_active_loadouts(loadouts, client_config, global)?
                .loadouts,
            ignore: Some(inputs.user_policy.vars().ignore().clone()),
            service_facts: mfile::expand::ServiceFacts::default(),
            left_out_grants: std::collections::BTreeSet::new(),
        },
        global: Some(global.clone()),
    };
    let decision = crate::decide_workspace_upload(root, false, std::env::home_dir().as_deref());
    Ok(PreparedCreate {
        inputs,
        decision,
        picked,
        diagnostics,
    })
}

/// Entry point for `min dash`: discover hosts, then drive the
/// Elm loop until the user quits.
pub async fn run(opts: DashOptions) -> Result<(), anyhow::Error> {
    if !std::io::IsTerminal::is_terminal(&std::io::stdout())
        || !std::io::IsTerminal::is_terminal(&std::io::stdin())
    {
        // stdin too: crossterm falls back to /dev/tty for input, so a
        // redirected stdin would still yield a working TUI — whose attach
        // then spawns `ssh -tt` reading /dev/null, the #953 hang.
        anyhow::bail!("min dash requires an interactive terminal on stdin and stdout");
    }

    // Each provider is version-gated on its own connection: one of another
    // build is refused and shown in its sidebar row, and the others open.
    let rpc::Discovered { mut hosts, refused } = rpc::discover(opts.minimal_dir.as_deref()).await;
    // The create task resolves each session's activation inputs through the
    // CLI's helper; it needs a `GlobalArgs` carrying the same directory
    // overrides the dashboard was launched with (the other fields do not
    // affect activation-inputs resolution).
    let global = crate::GlobalArgs {
        minimal_dir: opts.minimal_dir.clone(),
        config_dir: opts.config_dir.clone(),
        ..Default::default()
    };
    // Read once here, before the TUI owns the screen: the read prints the
    // organization-file errors and refused store rules on stderr, and a
    // config or policy that does not parse must fail at startup rather than
    // at each create. A default loadout that cannot be resolved fails here
    // for the same reason; the create task resolves and stages them again
    // against the create's own project root.
    // The read prints nothing: the alternate screen would wipe it. Its lines
    // go on the status line once the dashboard is up.
    let (client_config, config_diagnostics) =
        crate::config::read_client_config_with_diagnostics(&global)?;
    let user_policy = crate::config::read_user_policy(&global)?;
    crate::loadouts::resolve_active_loadouts(opts.loadouts.clone(), &client_config, &global)?;
    let mut last_rediscovery = std::time::Instant::now();
    let saved = state::load(opts.minimal_dir.as_deref());
    let mut model = Model::new(Utc::now());
    if !config_diagnostics.is_empty() {
        model.status = Some(with_diagnostics(String::new(), &config_diagnostics));
    }
    model.pending_focus = saved
        .last_session_id
        .as_deref()
        .and_then(|id| SessionId::parse_str(id).ok())
        .map(|id| (saved.last_provider.clone().unwrap_or_default(), id));

    // Guard restores the terminal on every exit path, including `?`.
    let mut terminal = TerminalGuard::enter()?;

    let mut events = crossterm::event::EventStream::new();
    let mut tick = tokio::time::interval(REFRESH_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Background tasks (the create flow runs its upload off the UI loop)
    // report back over this channel.
    let (bg_tx, mut bg_rx) = tokio::sync::mpsc::channel::<Msg>(8);

    // Creates paused on an upload confirm, oldest first. Each carries the
    // `oneshot::Sender` its task awaits; the modal answers the front one.
    let mut pending_confirms: VecDeque<PendingConfirm> = VecDeque::new();

    // Show the refused providers from the first frame, then prime the list
    // immediately rather than waiting out the first tick.
    let mut inbox: VecDeque<Msg> = VecDeque::from([
        Msg::Refreshed {
            ok: Vec::new(),
            failed: Vec::new(),
            refused: Some(refused),
        },
        Msg::Tick,
    ]);
    loop {
        terminal
            .draw(|frame| crate::dash::render::view(&mut model, frame))
            .context("draw frame")?;

        let msg = match inbox.pop_front() {
            Some(msg) => msg,
            None => {
                use futures::StreamExt as _;
                tokio::select! {
                    maybe_event = events.next() => match maybe_event {
                        Some(Ok(event)) => match crate::dash::event::into_msg(event) {
                            Some(msg) => msg,
                            // Resizes and friends just trigger a redraw.
                            None => continue,
                        },
                        Some(Err(e)) => return Err(e).context("reading terminal events"),
                        None => break,
                    },
                    Some(bg) = bg_rx.recv() => bg,
                    _ = tick.tick() => Msg::Tick,
                }
            }
        };

        // A create pausing for the upload confirm is not a pure state
        // transition (it carries the task's reply sender), so the driver
        // intercepts it, stashes the sender, and opens the modal itself.
        let msg = match msg {
            Msg::CreateUploadConfirm { token, root, reply } => {
                pending_confirms.push_back(PendingConfirm { token, root, reply });
                if show_pending_confirm(&mut model, &mut pending_confirms) {
                    discard_buffered_input(&mut events).await;
                }
                continue;
            }
            other => other,
        };

        for effect in update(&mut model, msg) {
            match effect {
                // State persistence is local disk, not a daemon call, so it
                // runs inline rather than going through `exec_effect`.
                Effect::SaveState => save_state(&model, opts.minimal_dir.as_deref()),
                // The create form's entries: a blocking read of the
                // project's `minimal.toml`, off the event path.
                Effect::ReadEntries(path) => {
                    let tx = bg_tx.clone();
                    tokio::spawn(async move {
                        let dir = path.clone();
                        let choices = tokio::task::spawn_blocking(move || {
                            session_entry_choices(camino::Utf8Path::new(&dir))
                        })
                        .await
                        .unwrap_or_else(|error| Err(format!("{error}")));
                        let _ = tx.send(Msg::EntriesRead { path, choices }).await;
                    });
                }
                // The upload confirm the user just answered: deliver the
                // stashed reply and, if another create is waiting, show its
                // modal now that `update` closed this one.
                Effect::AnswerCreateUpload { token, answer } => {
                    if let Some(i) = pending_confirms.iter().position(|p| p.token == token) {
                        // `remove` needs the index; the element is known to
                        // exist from the `position` above.
                        if let Some(p) = pending_confirms.remove(i) {
                            let _ = p.reply.send(answer);
                        }
                    }
                    if show_pending_confirm(&mut model, &mut pending_confirms) {
                        discard_buffered_input(&mut events).await;
                    }
                }
                // Attach suspends the TUI around a blocking ssh child; it
                // needs the terminal guard, so it can't live in exec_effect.
                Effect::Attach(key) => match hosts.iter_mut().find(|p| p.label == key.host) {
                    Some(p) => {
                        let sock = p.sock.clone();
                        let box_name = model.entry(&key).and_then(|entry| entry.name.clone());
                        // The box's row is asked back before the attach
                        // (NET-138), and the pair it was registered with is
                        // read, with the box id beside it (#1116): a Delete
                        // at the shell-exit prompt leaves no record to read
                        // them from after.
                        let record = match box_name {
                            Some(_) => rpc::record_of(p, key.id).await,
                            None => None,
                        };
                        let box_row = match box_name {
                            Some(_) => rpc::prepare_attach(&sock, record.clone()).await,
                            None => Ok(None),
                        };
                        // A VM host that cannot be reached fails the attach
                        // closed (#1790), with the CLI's message.
                        let box_row = match box_row {
                            Ok(box_row) => box_row,
                            Err(error) => {
                                model.status = Some(format!("error: {error:#}"));
                                continue;
                            }
                        };
                        let code = attach_and_resume(
                            &mut terminal,
                            &sock,
                            key.id,
                            box_name.as_deref(),
                            opts.config_dir.as_deref(),
                            &mut model,
                        );
                        // The in-VM daemon refused the attach because the VM
                        // host released the box's row (NET-138), read as the
                        // interactive attach reads it: only when the host
                        // holds no row of the box's own. Otherwise 253 is
                        // the shell's own status.
                        if code == Some(crate::ROW_ENDED_ATTACH)
                            && minimal_client::box_registration::box_row_withdrawn(
                                &sock,
                                record.as_ref(),
                            )
                            .await
                            .unwrap_or(false)
                        {
                            model.status = Some(ROW_ENDED_DASH_STATUS.to_string());
                        }
                        // The attach may have ended in the shell-exit
                        // prompt's Delete: withdraw the box's row, or
                        // release a `host_ip` box's hold, through the CLI's
                        // helper (it carries the lookup timeout the dashboard's
                        // old copy lacked).
                        if let Some(name) = box_name.as_deref() {
                            crate::release_held_name_after_attach(&sock, key.id, name, box_row)
                                .await;
                        }
                        inbox.push_back(Msg::Tick);
                    }
                    None => {
                        model.status =
                            Some(format!("error: provider '{}' is unreachable", key.host));
                    }
                },
                // Create runs the upload+compose flow on a background task
                // with its own connection, so the UI keeps redrawing (the
                // status line shows progress).
                Effect::Create {
                    host,
                    name,
                    path,
                    entry,
                    network,
                } => match hosts.iter().find(|p| p.label == host) {
                    Some(p) => {
                        let sock = p.sock.clone();
                        let tx = bg_tx.clone();
                        let global = global.clone();
                        let client_config = client_config.clone();
                        let user_policy = user_policy.clone();
                        let loadouts = opts.loadouts.clone();
                        model.status = Some(format!(
                            "creating {}…",
                            name.as_deref().unwrap_or("session")
                        ));
                        tokio::spawn(async move {
                            let result = async {
                                let canonical =
                                    std::fs::canonicalize(&path).with_context(|| {
                                        format!("cannot resolve project path '{path}'")
                                    })?;
                                let utf8 = camino::Utf8PathBuf::from_path_buf(canonical).map_err(
                                    |_| anyhow::anyhow!("project path is not valid UTF-8"),
                                )?;
                                let abs = paths::HostAbsPath::try_new(utf8)
                                    .context("invalid project path")?;
                                // Resolve the loadout contribution, stage its
                                // hook scripts, size the hook budget against
                                // this project path, resolve the upload root,
                                // and take the upload gate's stats — all
                                // through the same CLI helpers `min session
                                // activate` uses, so an external loadout hook
                                // works from the dashboard too. Every one of
                                // them is blocking filesystem work (config and
                                // policy reads, loadout resolution, hook
                                // staging, the resolve walk), so run the batch
                                // off the async worker: a stalled mount must
                                // not stall the runtime.
                                let (upload_root, _) =
                                    rpc::resolve_project_off_worker(abs.as_utf8_path()).await?;
                                let PreparedCreate {
                                    inputs,
                                    decision,
                                    picked,
                                    diagnostics,
                                } = {
                                    let global_blocking = global.clone();
                                    let root = upload_root.clone();
                                    tokio::task::spawn_blocking(move || {
                                        prepare_create(
                                            &client_config,
                                            &global_blocking,
                                            &root,
                                            entry,
                                            loadouts,
                                            user_policy,
                                        )
                                    })
                                    .await
                                    .context("preparing the session create")??
                                };
                                // The undeclared non-VCS root gets the CLI's
                                // confirm here, through the TUI, before the
                                // session is created: a form pre-filled with
                                // the home directory must not stream it on
                                // three Enters (#770).
                                let decision = if decision == crate::UploadDecision::Confirm {
                                    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                                    let _ = tx
                                        .send(Msg::CreateUploadConfirm {
                                            token: next_confirm_token(),
                                            root: upload_root.to_string(),
                                            reply: reply_tx,
                                        })
                                        .await;
                                    match reply_rx.await.unwrap_or(UploadAnswer::Cancel) {
                                        UploadAnswer::Upload => crate::UploadDecision::Upload,
                                        // The user declined: the session
                                        // starts on an empty box, the way the
                                        // CLI's own "no" does. Declined, not
                                        // the headless skip — that one is what
                                        // the CLI refuses over dropped hooks.
                                        UploadAnswer::Decline => crate::UploadDecision::Declined,
                                        // Esc called the create off: nothing
                                        // reaches the daemon, so there is no
                                        // empty box to clean up.
                                        UploadAnswer::Cancel => {
                                            return Ok(CreateOutcome::Cancelled);
                                        }
                                    }
                                } else {
                                    decision
                                };
                                // A `$HOME` skip that would drop the project's
                                // lifecycle hooks refuses here, before the
                                // create and its row registration, rather than
                                // tearing a created box back down.
                                crate::refuse_dropped_hooks_before_create(
                                    decision,
                                    &upload_root,
                                    picked.name.as_deref(),
                                    crate::DASH_DROPPED_HOOKS_REMEDY,
                                )?;
                                rpc::activate(
                                    &sock,
                                    name,
                                    abs,
                                    upload_root,
                                    network,
                                    decision,
                                    inputs,
                                    picked,
                                )
                                .await
                                .map(|activated| CreateOutcome::Created(activated, diagnostics))
                            }
                            .await;
                            let msg = match result {
                                Ok(CreateOutcome::Created(
                                    rpc::Activated {
                                        id,
                                        upload,
                                        package_check_skipped,
                                        egress_deny_all_default,
                                    },
                                    diagnostics,
                                )) => Msg::Created {
                                    host,
                                    id,
                                    upload,
                                    package_check_skipped,
                                    egress_deny_all_default,
                                    diagnostics,
                                },
                                Ok(CreateOutcome::Cancelled) => {
                                    Msg::ActionDone(Ok("create cancelled".to_string()))
                                }
                                Err(e) => Msg::ActionDone(Err(error_with_diagnostics(&e))),
                            };
                            let _ = tx.send(msg).await;
                        });
                    }
                    None => {
                        model.status = Some(format!("error: provider '{host}' is unreachable"));
                    }
                },
                other => {
                    if let Some(follow_up) = exec_effect(
                        &mut hosts,
                        other,
                        opts.minimal_dir.as_deref(),
                        &mut last_rediscovery,
                    )
                    .await
                    {
                        inbox.push_back(follow_up);
                    }
                }
            }
        }
        // A modal may have just closed (a destroy/rename/create answered): if
        // a create confirm was queued behind it, show it now, dropping keys
        // typed before it appeared.
        if show_pending_confirm(&mut model, &mut pending_confirms) {
            discard_buffered_input(&mut events).await;
        }
        if model.quit {
            break;
        }
    }

    drop(terminal);
    save_state(&model, opts.minimal_dir.as_deref());
    Ok(())
}

/// Persist the last-focused session. Called on quit and on explicit
/// selection (Enter on a session row) rather than every key press.
fn save_state(model: &Model, minimal_dir: Option<&std::path::Path>) {
    let (host, id) = match model.focus_for_state() {
        Some(f) => f,
        None => return,
    };
    let state = DashState {
        last_session_id: Some(id.to_string()),
        last_provider: Some(host),
    };
    if let Err(e) = state::save(minimal_dir, &state) {
        tracing::warn!(error = %e, "failed to write dash-state.json");
    }
}

/// Execute one effect against the daemon connections, producing the
/// follow-up message for [`update`].
async fn exec_effect(
    hosts: &mut Vec<rpc::Host>,
    effect: Effect,
    minimal_dir: Option<&std::path::Path>,
    last_rediscovery: &mut std::time::Instant,
) -> Option<Msg> {
    match effect {
        Effect::Refresh => {
            // Give a daemon that (re)appeared since startup a chance to
            // join, throttled so a wedged acceptor can't stall the loop.
            let mut refused = None;
            if last_rediscovery.elapsed() >= REDISCOVERY_INTERVAL {
                *last_rediscovery = std::time::Instant::now();
                refused = Some(rpc::connect_missing(hosts, minimal_dir).await);
            }
            let mut ok = Vec::with_capacity(hosts.len());
            let mut failed = Vec::new();
            let mut i = 0;
            while i < hosts.len() {
                match rpc::refresh(&mut hosts[i]).await {
                    Ok(d) => {
                        ok.push(d);
                        i += 1;
                    }
                    Err(e) => {
                        // A failed refresh means a dead connection: drop it
                        // so the rediscovery pass can rebuild it, and mark
                        // the host unreachable in the model rather than
                        // re-indexing its sessions onto another daemon.
                        let gone = hosts.remove(i);
                        tracing::warn!(provider = gone.label, error = %e, "refresh failed; dropping the connection");
                        failed.push(gone.label.to_string());
                    }
                }
            }
            Some(Msg::Refreshed {
                ok,
                failed,
                refused,
            })
        }
        Effect::FetchDetail(key) => {
            let host = hosts.iter_mut().find(|p| p.label == key.host)?;
            match rpc::fetch_detail(host, key.id).await {
                Ok((record, policy)) => {
                    let (policy, policy_error) = match policy {
                        Ok(policy) => (Some(policy), None),
                        Err(e) => (None, Some(e)),
                    };
                    Some(Msg::DetailLoaded(
                        key,
                        Box::new(Detail {
                            record,
                            policy,
                            policy_error,
                        }),
                    ))
                }
                Err(e) => {
                    tracing::warn!(error = %e, "detail fetch failed");
                    None
                }
            }
        }
        Effect::FetchScreen(key) => {
            let host = hosts.iter_mut().find(|p| p.label == key.host)?;
            let fetch = rpc::fetch_screen(host, key.id)
                .await
                .map_err(|e| format!("{e:#}"));
            Some(Msg::ScreenLoaded(key, fetch))
        }
        Effect::Destroy(key) => {
            let result = match hosts.iter_mut().find(|p| p.label == key.host) {
                Some(host) => rpc::destroy(host, key.id)
                    .await
                    .map(|()| "session destroyed".to_string())
                    .map_err(|e| format!("{e:#}")),
                None => Err(format!("provider '{}' is unreachable", key.host)),
            };
            Some(Msg::ActionDone(result))
        }
        Effect::Rename(key, new_name) => {
            let result = match hosts.iter_mut().find(|p| p.label == key.host) {
                Some(host) => rpc::rename(host, key.id, &new_name)
                    .await
                    .map(|()| format!("renamed to {new_name}"))
                    .map_err(|e| format!("{e:#}")),
                None => Err(format!("provider '{}' is unreachable", key.host)),
            };
            Some(Msg::ActionDone(result))
        }
        // Handled inline by the run loop: SaveState is local disk, Attach
        // needs the terminal guard, Create and ReadEntries spawn a
        // background task, and AnswerCreateUpload delivers a stashed reply
        // the loop owns.
        Effect::SaveState
        | Effect::Attach(_)
        | Effect::Create { .. }
        | Effect::AnswerCreateUpload { .. }
        | Effect::ReadEntries(_) => None,
    }
}

/// Suspend the TUI, attach to the session over ssh (blocking until the user
/// detaches), then resume. The session-key config is resolved from
/// `config_dir` so the daemon adopts the user's detach/forward chord; a bad
/// config is reported in the status bar rather than aborting the TUI.
///
/// On a VM-backed daemon the attach subscribes to `box_name`'s pending asks
/// on the VM host daemon and answers them the way `min session attach`
/// does (NET-045); the dash's list view never subscribes, so only an attach
/// counts as an attached client.
///
/// Returns the status the attach ended with, or `None` when it did not run.
fn attach_and_resume(
    terminal: &mut TerminalGuard,
    sock: &std::path::Path,
    id: SessionId,
    box_name: Option<&str>,
    config_dir: Option<&std::path::Path>,
    model: &mut Model,
) -> Option<i32> {
    let session_keys = match minimal_client::attach::resolve_session_keys(config_dir) {
        Ok(keys) => Some(keys),
        Err(e) => {
            model.status = Some(format!("error: {e:#}"));
            return None;
        }
    };
    let result = minimal_client::attach::attach_command(sock, id, None, session_keys.as_ref())
        .and_then(|cmd| {
            attach_through_relay(terminal, cmd, |cmd| {
                let host_asks = box_name.and_then(|name| {
                    minimal_client::attach::HostAsks::subscribe_beside(sock, name)
                });
                minimal_client::attach::run_interactive_attach(
                    cmd,
                    host_asks.map(minimal_client::attach::HostAsks::into_hook),
                )
            })
        });
    match result {
        Ok(status) => {
            model.status = Some(attach_ended_status(&status));
            status.code()
        }
        Err(e) => {
            model.status = Some(format!("error: attach failed: {e:#}"));
            None
        }
    }
}

/// The dashboard's status line after an attach ended with ssh's `status`.
fn attach_ended_status(status: &std::process::ExitStatus) -> String {
    match status.code() {
        Some(0) => "detached".to_string(),
        // The box's entrypoint returned, which ended the box (#4278).
        Some(crate::ENTRYPOINT_ENDED_ATTACH) => "exited".to_string(),
        _ => format!("attach ended: {status}"),
    }
}

/// The dashboard's status line after the in-VM daemon refused an attach
/// because the VM host released the box's row (NET-138). The dashboard asks
/// for the row back before every attach, so attaching again asks for it.
const ROW_ENDED_DASH_STATUS: &str = "error: the VM host released this box's network addresses. \
     Attach again to ask for them back";

/// The terminal the dash hands over for an attach and takes back after.
trait SuspendableTerminal {
    /// Leave raw mode and the alternate screen, releasing the terminal.
    fn suspend(&mut self);
    /// Take the terminal back for the TUI.
    fn resume(&mut self) -> std::io::Result<()>;
}

/// Run an attach with the TUI suspended around it. crossterm releases the
/// terminal first (raw mode off, alternate screen left), and only then does
/// `relay` start, so the termios the relay captures, and puts back when the
/// attach ends, is the released terminal's, never crossterm's raw mode. The
/// relay's [`minimal_client::tty_relay::RealTty::acquire`] picks the fd by
/// crossterm's own rule (stdin when a tty, else `/dev/tty`), so both act on
/// the same terminal.
fn attach_through_relay(
    terminal: &mut impl SuspendableTerminal,
    cmd: std::process::Command,
    relay: impl FnOnce(std::process::Command) -> Result<std::process::ExitStatus, anyhow::Error>,
) -> Result<std::process::ExitStatus, anyhow::Error> {
    terminal.suspend();
    let status = relay(cmd);
    // A failed resume leaves the TUI unusable; report it over the attach
    // outcome.
    terminal
        .resume()
        .context("restoring terminal after detach")?;
    status.context("running ssh attach")
}

/// Enters the alternate screen on construction and restores the terminal
/// on drop, so every exit path — including `?` early returns — leaves the
/// terminal usable. `suspend`/`resume` hand the terminal to a child process
/// (attach) and take it back.
struct TerminalGuard(Option<ratatui::DefaultTerminal>);

impl TerminalGuard {
    fn enter() -> std::io::Result<Self> {
        let mut terminal = ratatui::init();
        terminal.clear()?;
        Ok(Self(Some(terminal)))
    }

    fn draw(
        &mut self,
        f: impl FnOnce(&mut ratatui::Frame<'_>),
    ) -> std::io::Result<ratatui::CompletedFrame<'_>> {
        match self.0.as_mut() {
            Some(t) => t.draw(f),
            // Suspended (an attach child owns the terminal): nothing to draw.
            None => Err(std::io::Error::other("terminal suspended")),
        }
    }
}

impl SuspendableTerminal for TerminalGuard {
    /// Leave the alternate screen and drop the terminal, handing the TTY to
    /// the attach.
    fn suspend(&mut self) {
        if self.0.take().is_some() {
            ratatui::restore();
        }
    }

    /// Re-enter the alternate screen after the attach ends.
    fn resume(&mut self) -> std::io::Result<()> {
        let mut terminal = ratatui::init();
        terminal.clear()?;
        self.0 = Some(terminal);
        Ok(())
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.0.is_some() {
            ratatui::restore();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dash::rpc::HostData;

    // #4278: an attach whose box's entrypoint ended the box reads
    // "exited", not "detached".
    #[test]
    fn dash_attach_status_names_an_exited_box() {
        use std::os::unix::process::ExitStatusExt;
        let ended = |code: i32| attach_ended_status(&std::process::ExitStatus::from_raw(code << 8));
        assert_eq!(ended(0), "detached");
        assert_eq!(ended(crate::ENTRYPOINT_ENDED_ATTACH), "exited");
        assert_eq!(ended(254), "attach ended: exit status: 254");
    }

    // BOX-171, BOX-175: a dashboard create in a project whose session entry
    // is sealed selects no loadout, so a broken default loadout is never
    // read. The same create in an open project reads it, and fails.
    #[test]
    fn sealed_dash_create_reads_no_default_loadout() {
        let project = tempfile::tempdir().unwrap();
        let config = tempfile::tempdir().unwrap();
        let loadouts = config.path().join("minimal/loadouts");
        std::fs::create_dir_all(&loadouts).unwrap();
        std::fs::write(loadouts.join("default.toml"), "= not = toml =").unwrap();
        let global = crate::GlobalArgs {
            config_dir: Some(config.path().to_path_buf()),
            ..Default::default()
        };
        let cfg = crate::config::read_client_config(&global).unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(project.path().to_path_buf()).unwrap();
        let write = |toml: &str| {
            std::fs::write(project.path().join(mfile::MFILE_NAME), toml).unwrap();
        };

        write("[sessions.default]\nloadout_mode = 'sealed'\n");
        let selection = create_loadout_selection(
            &root,
            "default",
            crate::loadouts::LoadoutSelection::Defaults,
        )
        .expect("a sealed entry decides its mode")
        .0;
        assert!(
            matches!(selection, crate::loadouts::LoadoutSelection::None),
            "{selection:?}"
        );
        crate::loadouts::resolve_active_loadouts(selection, &cfg, &global)
            .expect("a sealed create reads no loadout");

        write("[sessions.default]\nloadout_mode = 'open'\n");
        let selection = create_loadout_selection(
            &root,
            "default",
            crate::loadouts::LoadoutSelection::Defaults,
        )
        .expect("an open entry decides its mode")
        .0;
        assert!(
            crate::loadouts::resolve_active_loadouts(selection, &cfg, &global).is_err(),
            "an open create reads the broken default"
        );
    }

    /// #3529: a box created from `min dash` in a project with a top-level
    /// `[session]` table and an unknown task field shows the legacy hint and
    /// the unknown-field warning on the status line. The loads of the file
    /// print nothing, so no line lands over the TUI.
    #[test]
    fn dash_create_with_legacy_session_puts_diagnostics_on_status_line() {
        // The grace window's behaviour: past it the legacy spelling is refused
        // at load, as mfile's legacy tests check, and nothing reads it here.
        if mfile::legacy::past_grace(mfile::legacy::this_release()) {
            return;
        }
        let project = tempfile::tempdir().unwrap();
        let config = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            "[session]\npackages = [\"git\"]\n\n[tasks.lint]\nbash = \"true\"\ncolour = 1\n",
        )
        .unwrap();
        let global = crate::GlobalArgs {
            config_dir: Some(config.path().to_path_buf()),
            ..Default::default()
        };
        let (cfg, config_lines) =
            crate::config::read_client_config_with_diagnostics(&global).unwrap();
        assert!(config_lines.is_empty(), "{config_lines:?}");
        let root = camino::Utf8PathBuf::from_path_buf(project.path().to_path_buf()).unwrap();

        // The create task's blocking half, as the dashboard runs it.
        let prepared = prepare_create(
            &cfg,
            &global,
            &root,
            "default".to_string(),
            crate::loadouts::LoadoutSelection::Defaults,
            boxes::core::policy::UserPolicy::default(),
        )
        .expect("the create prepares");
        let lines = &prepared.diagnostics;
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("hint: ")).count(),
            1,
            "the [session] hint, once: {lines:?}"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.starts_with("warning: ")
                    && l.ends_with(": unknown key colour in [tasks.lint] (ignored)."))
                .count(),
            1,
            "the warning, once: {lines:?}"
        );

        let mut model = model_with(Vec::new());
        update(
            &mut model,
            Msg::Created {
                host: "host".to_string(),
                id: id(4),
                upload: crate::WorkspaceUpload::Uploaded,
                package_check_skipped: false,
                egress_deny_all_default: false,
                diagnostics: prepared.diagnostics.clone(),
            },
        );
        let status = model.status.clone().unwrap_or_default();
        assert!(status.starts_with("session created; hint: "), "{status}");
        assert!(
            status.contains(": unknown key colour in [tasks.lint] (ignored)."),
            "{status}"
        );
        assert!(!status.contains('\n'), "one status line: {status:?}");

        // A second create of the same project shows them again: the
        // dashboard is one long process, and each create has its own line.
        let again = prepare_create(
            &cfg,
            &global,
            &root,
            "default".to_string(),
            crate::loadouts::LoadoutSelection::Defaults,
            boxes::core::policy::UserPolicy::default(),
        )
        .expect("the create prepares again");
        assert_eq!(again.diagnostics, prepared.diagnostics);
    }

    /// #3529: a create from `min dash` in a project whose top-level
    /// `[session]` table sits in a file that the load refuses shows the
    /// legacy hint with the error on the status line. The refused load
    /// returns the hint and prints nothing on stderr, so no line lands over
    /// the TUI.
    #[test]
    fn dash_create_with_legacy_session_puts_diagnostics_on_status_line_when_refused() {
        // The grace window's behaviour: past it the legacy spelling is refused
        // at load, as mfile's legacy tests check, and nothing reads it here.
        if mfile::legacy::past_grace(mfile::legacy::this_release()) {
            return;
        }
        let project = tempfile::tempdir().unwrap();
        let config = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            "[session]\npackages = [\"git\"]\n\n[harness]\nname = \"rust\"\n",
        )
        .unwrap();
        let global = crate::GlobalArgs {
            config_dir: Some(config.path().to_path_buf()),
            ..Default::default()
        };
        let (cfg, _) = crate::config::read_client_config_with_diagnostics(&global).unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(project.path().to_path_buf()).unwrap();

        let (stderr, (resolved, prepared, entries)) = capture_fd2(|| {
            (
                // The create task's first load, as `resolve_project_off_worker`
                // runs it.
                crate::resolve_upload_root_quiet(&root),
                // Its blocking half.
                prepare_create(
                    &cfg,
                    &global,
                    &root,
                    "default".to_string(),
                    crate::loadouts::LoadoutSelection::Defaults,
                    boxes::core::policy::UserPolicy::default(),
                )
                .map(|_| ()),
                // The create form's entry read.
                session_entry_choices(&root),
            )
        });
        assert!(
            !stderr.contains("hint:") && !stderr.contains(mfile::MFILE_NAME),
            "the loads print nothing over the TUI: {stderr:?}"
        );

        let error = resolved.expect_err("the file is refused");
        let mut model = model_with(Vec::new());
        update(
            &mut model,
            Msg::ActionDone(Err(error_with_diagnostics(&error))),
        );
        let status = model.status.clone().unwrap_or_default();
        assert!(
            status.starts_with("error: found a broken minimal.toml while walking up from "),
            "{status}"
        );
        assert!(status.contains("[harness]"), "the error: {status}");
        assert_eq!(status.matches("; hint: ").count(), 1, "the hint: {status}");
        assert!(status.contains("[session]"), "the hint: {status}");
        assert!(!status.contains('\n'), "one status line: {status:?}");

        let prepared = error_with_diagnostics(&prepared.expect_err("the create is refused"));
        assert!(
            prepared.starts_with("Cannot start the box: the project's minimal.toml does not load"),
            "{prepared}"
        );
        assert_eq!(prepared.matches("; hint: ").count(), 1, "{prepared}");
        let entries = entries.expect_err("the form reads no entries");
        assert_eq!(entries.matches("; hint: ").count(), 1, "{entries}");
    }

    /// Runs `f` with fd 2 pointed at a file, and returns what reached fd 2.
    /// A line that the dashboard printed on stderr lands there, over the TUI.
    fn capture_fd2<T>(f: impl FnOnce() -> T) -> (String, T) {
        use std::io::{Read as _, Seek as _};
        struct Restore(std::os::fd::OwnedFd);
        impl Drop for Restore {
            fn drop(&mut self) {
                nix::unistd::dup2_stderr(&self.0).expect("restore stderr");
            }
        }
        let mut file = tempfile::tempfile().expect("a stderr capture file");
        let restore = Restore(nix::unistd::dup(std::io::stderr()).expect("dup stderr"));
        nix::unistd::dup2_stderr(&file).expect("redirect stderr");
        let result = f();
        drop(restore);
        let mut text = String::new();
        file.rewind().expect("rewind the capture");
        file.read_to_string(&mut text).expect("read the capture");
        (text, result)
    }

    fn id(n: u128) -> SessionId {
        SessionId::parse_str(&format!("00000000-0000-0000-0000-{n:012x}")).unwrap()
    }

    fn skey(host: &str, n: u128) -> SessionKey {
        SessionKey {
            host: host.to_string(),
            id: id(n),
        }
    }

    fn entry(n: u128, name: Option<&str>) -> minimald_rpc::ListSessionsEntry {
        entry_at(n, name, "/src/api")
    }

    fn entry_at(n: u128, name: Option<&str>, project: &str) -> minimald_rpc::ListSessionsEntry {
        minimald_rpc::ListSessionsEntry {
            id: id(n),
            name: name.map(str::to_owned),
            project_path: Some(paths::HostAbsPath::try_new(project).unwrap()),
            status: boxes::BoxState::Active,
            git: None,
            host_ip_enforcement: None,
            shared_port_collisions: Vec::new(),
            attrs: None,
        }
    }

    fn host(label: &str, sessions: Vec<minimald_rpc::ListSessionsEntry>) -> HostData {
        HostData {
            label: label.to_string(),
            version: "0.1".to_string(),
            sessions,
        }
    }

    fn model_with(hosts: Vec<HostData>) -> Model {
        let now = DateTime::parse_from_rfc3339("2026-07-29T12:00:00Z")
            .unwrap()
            .to_utc();
        let mut model = Model::new(now);
        update(
            &mut model,
            Msg::Refreshed {
                ok: hosts,
                failed: Vec::new(),
                refused: None,
            },
        );
        model
    }

    fn key(code: KeyCode) -> Msg {
        Msg::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    /// NET-074 from the dashboard: a create the deny-all default binds ends
    /// with the in-force note on the status line, as `min session activate`
    /// prints it; one it does not bind says only that the session was made.
    #[test]
    fn created_status_notes_the_deny_all_default() {
        let mut model = model_with(Vec::new());
        update(
            &mut model,
            Msg::Created {
                host: "host".to_string(),
                id: id(1),
                upload: crate::WorkspaceUpload::Uploaded,
                package_check_skipped: false,
                egress_deny_all_default: true,
                diagnostics: Vec::new(),
            },
        );
        let status = model.status.clone().unwrap_or_default();
        assert!(
            status.ends_with(
                "; This box can reach no external address: a --network own_ip box with no \
                 egress rules gets the deny-all default. To allow outbound traffic, start \
                 a new box with --allow-subnets or --allow-dns-hosts, for example \
                 --allow-dns-hosts github.com."
            ),
            "{status}"
        );
        update(
            &mut model,
            Msg::Created {
                host: "host".to_string(),
                id: id(2),
                upload: crate::WorkspaceUpload::Uploaded,
                package_check_skipped: false,
                egress_deny_all_default: false,
                diagnostics: Vec::new(),
            },
        );
        assert_eq!(model.status.as_deref(), Some("session created"));
    }

    /// A create that skipped the tree says so on the status line, the way the
    /// CLI prints its own line for the same skip: the box looks created either
    /// way, and only the status tells them apart.
    #[test]
    fn created_status_reports_each_upload_outcome() {
        let status_of = |upload| {
            let mut model = model_with(Vec::new());
            update(
                &mut model,
                Msg::Created {
                    host: "host".to_string(),
                    id: id(3),
                    upload,
                    package_check_skipped: false,
                    egress_deny_all_default: false,
                    diagnostics: Vec::new(),
                },
            );
            model.status.clone().unwrap_or_default()
        };
        assert_eq!(
            status_of(crate::WorkspaceUpload::Uploaded),
            "session created"
        );
        assert!(
            status_of(crate::WorkspaceUpload::SkippedEmptyOrHome { dropped_hooks: 0 })
                .contains("nothing here to sync"),
            "an empty or home root says the box starts empty"
        );
        assert!(
            status_of(crate::WorkspaceUpload::Declined).contains("as you asked"),
            "a declined upload is the user's own answer"
        );
        // The defensive arm: the dashboard cannot reach this today (its
        // create never runs headless), but the renderer still maps it.
        assert!(
            status_of(crate::WorkspaceUpload::SkippedUndeclared).contains("was skipped"),
            "an undeclared root says the upload was skipped"
        );
    }

    fn two_hosts() -> Model {
        model_with(vec![
            host("host", vec![entry(1, Some("api-staging")), entry(2, None)]),
            host("vm", vec![entry_at(3, Some("bench"), "/src/bench")]),
        ])
    }

    #[test]
    fn q_quits_and_saves_state() {
        let mut model = two_hosts();
        let effects = update(&mut model, key(KeyCode::Char('q')));
        assert!(model.quit);
        assert!(effects.iter().any(|e| matches!(e, Effect::SaveState)));
    }

    #[test]
    fn arrow_keys_move_the_cursor_with_bounds() {
        let mut model = two_hosts();
        // Rows: host header, api-staging, (unnamed), vm header, bench.
        assert_eq!(model.cursor, 0);
        update(&mut model, key(KeyCode::Down));
        assert_eq!(model.cursor, 1);
        assert_eq!(model.focused(), Some(skey("host", 1)));
        update(&mut model, key(KeyCode::Up));
        assert_eq!(model.cursor, 0);
        // Can't move above the first row.
        update(&mut model, key(KeyCode::Up));
        assert_eq!(model.cursor, 0);
        // Or past the last row.
        for _ in 0..10 {
            update(&mut model, key(KeyCode::Down));
        }
        assert_eq!(model.cursor, model.visible_rows().len() - 1);
    }

    #[test]
    fn enter_on_a_header_toggles_collapse() {
        let mut model = two_hosts();
        update(&mut model, key(KeyCode::Enter));
        assert!(model.hosts[0].collapsed);
        // Collapsing hides the host's sessions from the row list.
        assert_eq!(model.visible_rows().len(), 3);
        update(&mut model, key(KeyCode::Enter));
        assert!(!model.hosts[0].collapsed);
    }

    #[test]
    fn filter_narrows_and_esc_clears() {
        let mut model = two_hosts();
        update(&mut model, key(KeyCode::Char('/')));
        assert!(model.filter.editing);
        for c in "bench".chars() {
            update(&mut model, key(KeyCode::Char(c)));
        }
        // Only the vm host's "bench" session matches; headers stay.
        let rows = model.visible_rows();
        let sessions: Vec<_> = rows
            .iter()
            .filter(|r| matches!(r, Row::Session(_)))
            .collect();
        assert_eq!(sessions, [&Row::Session(skey("vm", 3))]);
        update(&mut model, key(KeyCode::Esc));
        assert!(!model.filter.editing);
        assert!(model.filter.input.is_empty());
        assert_eq!(model.visible_rows().len(), 5);
    }

    #[test]
    fn esc_clears_an_applied_filter_and_is_otherwise_a_no_op() {
        let mut model = two_hosts();
        // Apply a filter, then leave the editing mode (Enter keeps input).
        update(&mut model, key(KeyCode::Char('/')));
        for c in "bench".chars() {
            update(&mut model, key(KeyCode::Char(c)));
        }
        update(&mut model, key(KeyCode::Enter));
        assert!(!model.filter.editing);
        assert_eq!(model.filter.input, "bench");
        // Focus "bench": the only session row left by the filter (both
        // host headers stay visible, so it sits at row 2).
        update(&mut model, key(KeyCode::Down));
        update(&mut model, key(KeyCode::Down));
        assert_eq!(model.focused(), Some(skey("vm", 3)));
        // Esc clears the applied filter...
        let effects = update(&mut model, key(KeyCode::Esc));
        assert!(model.filter.input.is_empty());
        // ...restoring the host sessions ahead of "bench", so its row index
        // shifts and the focus lands on the session now under the cursor and
        // refreshes (detail fetched, bells acknowledged).
        assert_eq!(model.focused(), Some(skey("host", 2)));
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::FetchDetail(k) if *k == skey("host", 2)))
        );
        // ...and a second Esc does not quit or otherwise change state.
        update(&mut model, key(KeyCode::Esc));
        assert!(!model.quit);
        assert!(model.action.is_none());
    }

    #[test]
    fn cursor_clamps_to_first_visible_row_when_filtered_out() {
        let mut model = two_hosts();
        // Focus "bench" (last row).
        for _ in 0..4 {
            update(&mut model, key(KeyCode::Down));
        }
        assert_eq!(model.cursor, 4);
        // Filter it out: the cursor lands on the first visible session row
        // (a host header would show no detail pane).
        update(&mut model, key(KeyCode::Char('/')));
        for c in "api".chars() {
            update(&mut model, key(KeyCode::Char(c)));
        }
        assert_eq!(model.focused(), Some(skey("host", 1)));
    }

    #[test]
    fn refresh_keeps_the_cursor_on_the_same_session() {
        let mut model = two_hosts();
        update(&mut model, key(KeyCode::Down));
        assert_eq!(model.focused().map(|k| k.id), Some(id(1)));
        // A refresh that inserts a new session above the focused one must
        // not move focus.
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![
                    host(
                        "host",
                        vec![
                            entry(9, Some("new")),
                            entry(1, Some("api-staging")),
                            entry(2, None),
                        ],
                    ),
                    host("vm", vec![entry(3, Some("bench"))]),
                ],
                failed: Vec::new(),
                refused: None,
            },
        );
        assert_eq!(model.focused().map(|k| k.id), Some(id(1)));
    }

    #[test]
    fn pending_focus_restores_the_last_session() {
        let now = DateTime::parse_from_rfc3339("2026-07-29T12:00:00Z")
            .unwrap()
            .to_utc();
        let mut model = Model::new(now);
        model.pending_focus = Some(("vm".to_string(), id(3)));
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![
                    host("host", vec![entry(1, Some("api-staging"))]),
                    host("vm", vec![entry(3, Some("bench"))]),
                ],
                failed: Vec::new(),
                refused: None,
            },
        );
        assert_eq!(model.focused(), Some(skey("vm", 3)));
    }

    #[test]
    fn pending_focus_falls_back_when_the_session_is_gone() {
        let now = DateTime::parse_from_rfc3339("2026-07-29T12:00:00Z")
            .unwrap()
            .to_utc();
        let mut model = Model::new(now);
        model.pending_focus = Some(("vm".to_string(), id(99)));
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("host", vec![entry(1, Some("api"))])],
                failed: Vec::new(),
                refused: None,
            },
        );
        // The fallback is the first session row, not row 0 (a host
        // header, where d/r are dead keys).
        assert_eq!(model.focused(), Some(skey("host", 1)));
    }

    #[test]
    fn destroy_flow_prompts_then_effects() {
        let mut model = two_hosts();
        update(&mut model, key(KeyCode::Down));
        update(&mut model, key(KeyCode::Char('d')));
        assert!(matches!(
            model.action,
            Some(Action::ConfirmDestroy(_, ref name)) if name == "api-staging"
        ));
        // 'n' cancels.
        let effects = update(&mut model, key(KeyCode::Char('n')));
        assert!(model.action.is_none());
        assert!(effects.is_empty());
        // 'y' issues the destroy.
        update(&mut model, key(KeyCode::Char('d')));
        let effects = update(&mut model, key(KeyCode::Char('y')));
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::Destroy(k) if k.id == id(1)))
        );
    }

    #[test]
    fn rename_prefills_and_submits() {
        let mut model = two_hosts();
        update(&mut model, key(KeyCode::Down));
        update(&mut model, key(KeyCode::Char('r')));
        assert!(matches!(
            &model.action,
            Some(Action::Rename { input, .. }) if input == "api-staging"
        ));
        update(&mut model, key(KeyCode::Char('x')));
        let effects = update(&mut model, key(KeyCode::Enter));
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::Rename(k, n) if k.id == id(1) && n == "api-stagingx"))
        );
    }

    #[test]
    fn rename_with_unchanged_name_sends_nothing() {
        let mut model = two_hosts();
        update(&mut model, key(KeyCode::Down));
        update(&mut model, key(KeyCode::Char('r')));
        let effects = update(&mut model, key(KeyCode::Enter));
        assert!(effects.is_empty());
        assert_eq!(
            model.status.as_deref(),
            Some("rename cancelled: name unchanged")
        );
    }

    #[test]
    fn create_form_submits_on_last_field() {
        let mut model = two_hosts();
        let reads = update(&mut model, key(KeyCode::Char('n')));
        assert!(matches!(model.action, Some(Action::Create(_))));
        run_reads(&mut model, reads);
        update(&mut model, key(KeyCode::Enter)); // name -> path
        update(&mut model, key(KeyCode::Enter)); // path -> entry
        update(&mut model, key(KeyCode::Enter)); // entry -> network
        let effects = update(&mut model, key(KeyCode::Enter)); // submit
        assert!(effects.iter().any(|e| matches!(
            e,
            Effect::Create {
                network: NetworkMode::HostNet,
                ..
            }
        )));
        assert!(model.action.is_none());
    }

    /// Runs the entry reads in `effects` here, as the run loop does on a
    /// background task, and gives their results to `update`.
    fn run_reads(model: &mut Model, effects: Vec<Effect>) {
        for effect in effects {
            if let Effect::ReadEntries(path) = effect {
                let choices = session_entry_choices(camino::Utf8Path::new(&path));
                update(model, Msg::EntriesRead { path, choices });
            }
        }
    }

    /// A form for the project at `path`, with its session entries read.
    fn read_form(path: &str) -> CreateForm {
        let mut model = two_hosts();
        let form = CreateForm::new("host".to_string(), path.to_string());
        let read = form.read_request();
        model.action = Some(Action::Create(form));
        run_reads(&mut model, vec![read]);
        match model.action {
            Some(Action::Create(form)) => form,
            other => panic!("the create form closed: {other:?}"),
        }
    }

    /// BOX-165: the create form preselects the only entry a start admits
    /// when the project declares no session entry and no `default`, as a
    /// bare `min` and `min session start` pick it. The implicit `default`
    /// session follows it. With two such entries, the implicit `default` is
    /// the only choice.
    #[test]
    fn create_form_preselects_the_only_startable_entry() {
        let project = tempfile::tempdir().unwrap();
        let path = project.path().display().to_string();
        let file = project.path().join(mfile::MFILE_NAME);
        std::fs::write(&file, "[boxes.dev]\npty_enabled = true\n").unwrap();
        let form = read_form(&path);
        assert_eq!(
            form.entries,
            Ok(vec!["dev".to_string(), "default".to_string()])
        );
        assert_eq!(form.entry(), Some("dev"));

        std::fs::write(
            &file,
            "[boxes.dev]\npty_enabled = true\n[boxes.web]\npty_enabled = true\n",
        )
        .unwrap();
        let form = read_form(&path);
        assert_eq!(form.entries, Ok(vec!["default".to_string()]));
        assert_eq!(form.entry(), Some("default"));
    }

    /// The create form offers the project's session entries, with the
    /// entry `min session start` picks with no entry preselected, and the
    /// create carries the picked entry. A project with no session to offer
    /// is refused on the status line, and nothing is created.
    #[test]
    fn create_form_preselects_the_default_session_entry() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            "[sessions.dev]\npackages = [\"rust\"]\n\n[sessions.default]\n\n\
             [tasks.lint]\nexec = [\"true\"]\n",
        )
        .unwrap();
        let path = project.path().display().to_string();
        // The form reads nothing on the event path: it asks for a read, and
        // the entry field shows `reading…` until the result comes back.
        let unread = CreateForm::new("host".to_string(), path.clone());
        assert!(!unread.entries_current());
        assert_eq!(unread.entry(), None);
        assert!(matches!(unread.read_request(), Effect::ReadEntries(p) if p == path));

        // A submit before the read comes back creates nothing: the form
        // stays open and asks for the read again.
        let mut model = two_hosts();
        model.action = Some(Action::Create(CreateForm {
            field: CreateField::Network,
            ..unread
        }));
        let effects = update(&mut model, key(KeyCode::Enter));
        assert!(!effects.iter().any(|e| matches!(e, Effect::Create { .. })));
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::ReadEntries(p) if *p == path))
        );
        assert!(matches!(model.action, Some(Action::Create(_))));
        let form = read_form(&path);
        assert!(form.entries_current());
        assert_eq!(
            form.entries,
            Ok(vec!["default".to_string(), "dev".to_string()])
        );
        assert_eq!(form.entry(), Some("default"));

        // Right picks `dev`, and the create carries it.
        let mut model = two_hosts();
        model.action = Some(Action::Create(form));
        update(&mut model, key(KeyCode::Tab)); // name -> path
        update(&mut model, key(KeyCode::Tab)); // path -> entry
        update(&mut model, key(KeyCode::Right));
        update(&mut model, key(KeyCode::Tab)); // entry -> network
        let effects = update(&mut model, key(KeyCode::Enter));
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::Create { entry, .. } if entry == "dev")),
            "{effects:?}"
        );

        // The focus reaching the entry field reads `minimal.toml` again, so
        // an edit made while the form is open shows.
        let mut model = two_hosts();
        model.action = Some(Action::Create(CreateForm {
            field: CreateField::Path,
            ..read_form(&path)
        }));
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            "[sessions.dev]\n\n[sessions.default]\n\n[sessions.web]\n",
        )
        .unwrap();
        let reads = update(&mut model, key(KeyCode::Tab)); // path -> entry
        run_reads(&mut model, reads);
        let Some(Action::Create(form)) = &model.action else {
            panic!("the create form closed");
        };
        assert_eq!(
            form.entries,
            Ok(vec![
                "default".to_string(),
                "dev".to_string(),
                "web".to_string()
            ])
        );

        // A project whose `minimal.toml` does not load offers no entry, and
        // the submit is refused with the reason on the status line.
        std::fs::write(project.path().join(mfile::MFILE_NAME), "not valid = =").unwrap();
        let form = read_form(&path);
        assert!(form.entries.is_err());
        assert_eq!(form.entry(), None);
        let mut model = two_hosts();
        model.action = Some(Action::Create(CreateForm {
            field: CreateField::Network,
            ..form
        }));
        let effects = update(&mut model, key(KeyCode::Enter));
        assert!(!effects.iter().any(|e| matches!(e, Effect::Create { .. })));
        assert!(model.action.is_none());
        let status = model.status.clone().unwrap_or_default();
        assert!(
            status.starts_with("error: no session created: "),
            "{status}"
        );

        // A cleared path is refused on the first submit, with no read and
        // no create asked, and the status line says why.
        let mut model = two_hosts();
        model.action = Some(Action::Create(CreateForm {
            field: CreateField::Network,
            path: String::new(),
            ..read_form(&path)
        }));
        let effects = update(&mut model, key(KeyCode::Enter));
        assert!(effects.is_empty(), "{effects:?}");
        assert!(model.action.is_none());
        assert_eq!(
            model.status.as_deref(),
            Some("error: no session created: the project path is empty")
        );
    }

    #[test]
    fn create_upload_confirm_answers_y_n_and_esc() {
        let answer = |code: KeyCode| {
            let mut model = two_hosts();
            model.action = Some(Action::ConfirmCreateUpload {
                token: 7,
                root: "/srv/data".to_string(),
            });
            let effects = update(&mut model, key(code));
            assert!(model.action.is_none(), "the modal closes on {code:?}");
            effects
                .into_iter()
                .find_map(|e| match e {
                    Effect::AnswerCreateUpload { token: 7, answer } => Some(answer),
                    _ => None,
                })
                .expect("the answer reaches the waiting create")
        };
        assert_eq!(answer(KeyCode::Char('y')), UploadAnswer::Upload);
        assert_eq!(answer(KeyCode::Char('n')), UploadAnswer::Decline);
        assert_eq!(answer(KeyCode::Esc), UploadAnswer::Cancel);
    }

    /// The global quit keys are not swallowed by an open confirm: the modal
    /// captures every other key, but `q` and Ctrl-C still end the dashboard.
    #[test]
    fn upload_confirm_does_not_swallow_quit() {
        for keys in [
            KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
        ] {
            let mut model = two_hosts();
            model.action = Some(Action::ConfirmCreateUpload {
                token: 7,
                root: "/srv/data".to_string(),
            });
            let effects = update(&mut model, Msg::Key(keys));
            assert!(model.quit, "{keys:?} quits");
            assert!(
                effects.iter().any(|e| matches!(e, Effect::SaveState)),
                "{keys:?} saves state"
            );
        }
    }

    /// Two creates can pause on the upload confirm at once: the second waits
    /// behind whichever modal is open and is shown only once the first is
    /// answered, so neither task's reply is dropped.
    #[test]
    fn pending_upload_confirms_queue_behind_an_open_modal() {
        let mut model = two_hosts();
        let (tx1, _rx1) = tokio::sync::oneshot::channel();
        let (tx2, _rx2) = tokio::sync::oneshot::channel();
        let mut pending = VecDeque::from([
            PendingConfirm {
                token: 1,
                root: "a".into(),
                reply: tx1,
            },
            PendingConfirm {
                token: 2,
                root: "b".into(),
                reply: tx2,
            },
        ]);

        // Another modal owns the footer: the confirm waits, and says so, so
        // the caller leaves that modal's keystrokes alone.
        model.action = Some(Action::ConfirmDestroy(skey("host", 1), "x".into()));
        assert!(!show_pending_confirm(&mut model, &mut pending));
        assert!(matches!(model.action, Some(Action::ConfirmDestroy(..))));

        // With the footer free, the oldest confirm shows, keyed by its token.
        model.action = None;
        assert!(show_pending_confirm(&mut model, &mut pending));
        assert!(matches!(
            model.action,
            Some(Action::ConfirmCreateUpload { token: 1, .. })
        ));
    }

    #[test]
    fn focusing_a_session_acknowledges_its_bell() {
        let now = DateTime::parse_from_rfc3339("2026-07-29T12:00:00Z")
            .unwrap()
            .to_utc();
        let mut with_bell = entry(1, Some("api"));
        with_bell.attrs = Some(minimald_rpc::RunningSessionAttrs {
            last_stdout: None,
            last_stdin: None,
            title: None,
            audible_bell: Some(minimald_rpc::Bell {
                count: 2,
                last: now,
            }),
            visual_bell: None,
        });
        let mut model = model_with(vec![host("host", vec![with_bell])]);
        // Focus the session (row 1) — the bell was already in the attrs at
        // focus time, so it's acknowledged and doesn't light the indicator.
        update(&mut model, key(KeyCode::Down));
        assert!(!model.has_unseen_bell(&skey("host", 1)));
    }

    #[test]
    fn focusing_fetches_detail_once() {
        let mut model = two_hosts();
        let effects = update(&mut model, key(KeyCode::Down));
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::FetchDetail(k) if k.id == id(1)))
        );
        // A second focus of the same session is served from the cache.
        update(
            &mut model,
            Msg::DetailLoaded(skey("host", 1), Box::default()),
        );
        update(&mut model, key(KeyCode::Down));
        let effects = update(&mut model, key(KeyCode::Up));
        assert!(!effects.iter().any(|e| matches!(e, Effect::FetchDetail(_))));
    }

    #[test]
    fn a_failed_policy_fetch_is_retried() {
        let mut model = two_hosts();
        update(&mut model, key(KeyCode::Down));
        // The policy fetch failed (an older daemon, a transient error): the
        // failure is shown but not cached as the session's answer.
        update(
            &mut model,
            Msg::DetailLoaded(
                skey("host", 1),
                Box::new(Detail {
                    policy_error: Some("request subsystem failed".to_string()),
                    ..Detail::default()
                }),
            ),
        );
        // Not straight away: an older daemon refuses every time, so the
        // retry waits out REDISCOVERY_INTERVAL rather than riding each tick.
        update(&mut model, key(KeyCode::Down));
        let effects = update(&mut model, key(KeyCode::Up));
        assert!(!effects.iter().any(|e| matches!(e, Effect::FetchDetail(_))));
        model.now += chrono::Duration::from_std(REDISCOVERY_INTERVAL).unwrap();
        update(&mut model, key(KeyCode::Down));
        let effects = update(&mut model, key(KeyCode::Up));
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::FetchDetail(k) if k.id == id(1)))
        );
    }

    #[test]
    fn indicator_shows_spinner_for_recent_stdout() {
        let now = DateTime::parse_from_rfc3339("2026-07-29T12:00:00Z")
            .unwrap()
            .to_utc();
        let mut hot = entry(1, Some("hot"));
        hot.attrs = Some(minimald_rpc::RunningSessionAttrs {
            last_stdout: Some(now - chrono::Duration::seconds(2)),
            last_stdin: None,
            title: None,
            audible_bell: None,
            visual_bell: None,
        });
        // Refreshed overwrites `now` with the wall clock; pin it back.
        let mut model = model_with(vec![host("host", vec![hot])]);
        model.now = now;
        assert_eq!(model.indicator(&skey("host", 1)), "◐");
    }

    #[test]
    fn indicator_shows_waiting_for_stdin_without_stdout() {
        let now = DateTime::parse_from_rfc3339("2026-07-29T12:00:00Z")
            .unwrap()
            .to_utc();
        let mut waiting = entry(1, Some("wait"));
        waiting.attrs = Some(minimald_rpc::RunningSessionAttrs {
            last_stdout: Some(now - chrono::Duration::seconds(60)),
            last_stdin: Some(now - chrono::Duration::seconds(2)),
            title: None,
            audible_bell: None,
            visual_bell: None,
        });
        let mut model = model_with(vec![host("host", vec![waiting])]);
        model.now = now;
        assert_eq!(model.indicator(&skey("host", 1)), "○");
    }

    #[test]
    fn indicator_blank_when_idle() {
        let model = two_hosts();
        assert_eq!(model.indicator(&skey("host", 1)), "");
    }
    #[test]
    fn tick_fetches_the_focused_sessions_screen() {
        let mut model = two_hosts();
        update(&mut model, key(KeyCode::Down));
        let effects = update(&mut model, Msg::Tick);
        assert!(effects.iter().any(|e| matches!(e, Effect::Refresh)));
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::FetchScreen(k) if k.id == id(1)))
        );
    }

    /// Ctrl-D is a shell reflex, not "destroy": modified chords must not
    /// reach the bare-key bindings.
    #[test]
    fn ctrl_chords_do_not_reach_the_bare_key_bindings() {
        let mut model = two_hosts();
        update(&mut model, key(KeyCode::Down));
        for code in [KeyCode::Char('d'), KeyCode::Char('r'), KeyCode::Char('n')] {
            let effects = update(
                &mut model,
                Msg::Key(KeyEvent::new(code, KeyModifiers::CONTROL)),
            );
            assert!(model.action.is_none(), "{code:?} opened a modal");
            assert!(effects.is_empty(), "{code:?} produced effects");
        }
        // Ctrl-C still quits (it is an explicit binding).
        update(
            &mut model,
            Msg::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        );
        assert!(model.quit);
    }

    /// A failed refresh keeps the host's slot (marked unreachable)
    /// instead of dropping it and re-indexing every session key onto the
    /// surviving daemon.
    #[test]
    fn a_failed_refresh_marks_the_host_unreachable() {
        let mut model = two_hosts();
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("host", vec![entry(1, Some("api-staging"))])],
                failed: vec!["vm".to_string()],
                refused: None,
            },
        );
        let vm = model
            .hosts
            .iter()
            .find(|p| p.label == "vm")
            .expect("the vm slot must survive its failed refresh");
        assert!(!vm.reachable);
        assert!(vm.sessions.is_empty());
        // The host's sessions still resolve to the `host` group by label.
        assert_eq!(model.entry(&skey("host", 1)).map(|e| e.id), Some(id(1)));
    }

    /// A host that comes back rejoins with its sessions and is marked
    /// reachable again.
    #[test]
    fn a_reconnected_host_rejoins() {
        let mut model = two_hosts();
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("host", vec![entry(1, Some("api-staging"))])],
                failed: vec!["vm".to_string()],
                refused: None,
            },
        );
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![
                    host("host", vec![entry(1, Some("api-staging"))]),
                    host("vm", vec![entry(3, Some("bench"))]),
                ],
                failed: Vec::new(),
                refused: None,
            },
        );
        let vm = model.hosts.iter().find(|p| p.label == "vm").unwrap();
        assert!(vm.reachable);
        assert_eq!(model.entry(&skey("vm", 3)).map(|e| e.id), Some(id(3)));
        // Canonical group order is preserved after the rejoin.
        let labels: Vec<&str> = model.hosts.iter().map(|p| p.label.as_str()).collect();
        assert_eq!(labels, ["host", "vm"]);
    }

    /// Opening the create form from a host's group header targets THAT
    /// host, not the first one in the list.
    #[test]
    fn create_from_a_host_header_targets_that_host() {
        let mut model = two_hosts();
        // Rows: host header, api-staging, (unnamed), vm header, bench.
        for _ in 0..3 {
            update(&mut model, key(KeyCode::Down));
        }
        assert!(matches!(model.cursor_row(), Some(Row::HostHeader(1))));
        let reads = update(&mut model, key(KeyCode::Char('n')));
        run_reads(&mut model, reads);
        update(&mut model, key(KeyCode::Enter)); // name -> path
        update(&mut model, key(KeyCode::Enter)); // path -> entry
        update(&mut model, key(KeyCode::Enter)); // entry -> network
        let effects = update(&mut model, key(KeyCode::Enter)); // submit
        assert!(
            effects
                .iter()
                .any(|e| matches!(e, Effect::Create { host, .. } if host == "vm")),
            "expected a create targeted at vm, got {effects:?}"
        );
    }

    /// Creating on a host marked unreachable fails loudly instead of
    /// silently targeting another daemon.
    #[test]
    fn create_on_an_unreachable_host_errors() {
        let mut model = two_hosts();
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("host", vec![entry(1, Some("api-staging"))])],
                failed: vec!["vm".to_string()],
                refused: None,
            },
        );
        // Rows: host header, api-staging, vm header (sessions cleared).
        for _ in 0..2 {
            update(&mut model, key(KeyCode::Down));
        }
        assert!(matches!(model.cursor_row(), Some(Row::HostHeader(_))));
        update(&mut model, key(KeyCode::Char('n')));
        update(&mut model, key(KeyCode::Enter));
        update(&mut model, key(KeyCode::Enter));
        update(&mut model, key(KeyCode::Enter));
        let effects = update(&mut model, key(KeyCode::Enter));
        assert!(!effects.iter().any(|e| matches!(e, Effect::Create { .. })));
        assert_eq!(
            model.status.as_deref(),
            Some("error: provider 'vm' is unreachable")
        );
    }

    /// A refusal from the version gate for `label`.
    fn refusal(label: &str) -> rpc::RefusedHost {
        rpc::RefusedHost {
            label: label.to_string(),
            daemon_version: Some("0.0.1".to_string()),
            message: format!("{label} is another build"),
        }
    }

    /// A provider the version gate refused gets its own group, marked
    /// refused with its daemon's build and no sessions, while the providers
    /// of this build keep theirs (gominimal/inbox#1143).
    #[test]
    fn a_refused_provider_shows_beside_the_others() {
        let mut model = model_with(vec![host("host", vec![entry(1, Some("api-staging"))])]);
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("host", vec![entry(1, Some("api-staging"))])],
                failed: Vec::new(),
                refused: Some(vec![refusal("vm")]),
            },
        );
        let labels: Vec<&str> = model.hosts.iter().map(|p| p.label.as_str()).collect();
        assert_eq!(labels, ["host", "vm"]);
        let vm = &model.hosts[1];
        assert_eq!(vm.refused.as_deref(), Some("vm is another build"));
        assert_eq!(vm.version, "0.0.1");
        assert!(!vm.reachable);
        assert!(vm.sessions.is_empty());
        assert_eq!(model.entry(&skey("host", 1)).map(|e| e.id), Some(id(1)));
        // A pass that did not look for providers keeps the refusal.
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("host", vec![entry(1, Some("api-staging"))])],
                failed: Vec::new(),
                refused: None,
            },
        );
        assert!(model.hosts[1].refused.is_some());
    }

    /// A refused provider that comes back on this build rejoins as any
    /// other, and one that is gone from the next rediscovery's refusals
    /// leaves the sidebar.
    #[test]
    fn a_refusal_ends_when_the_provider_rejoins_or_stops() {
        let mut model = model_with(vec![host("host", Vec::new())]);
        let refuse = |model: &mut Model| {
            update(
                model,
                Msg::Refreshed {
                    ok: vec![host("host", Vec::new())],
                    failed: Vec::new(),
                    refused: Some(vec![refusal("vm")]),
                },
            );
        };
        refuse(&mut model);
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("host", Vec::new()), host("vm", vec![entry(3, None)])],
                failed: Vec::new(),
                refused: Some(Vec::new()),
            },
        );
        let vm = model.hosts.iter().find(|p| p.label == "vm").unwrap();
        assert!(vm.refused.is_none());
        assert!(vm.reachable);
        assert_eq!(model.entry(&skey("vm", 3)).map(|e| e.id), Some(id(3)));

        let mut model = model_with(vec![host("host", Vec::new())]);
        refuse(&mut model);
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("host", Vec::new())],
                failed: Vec::new(),
                refused: Some(Vec::new()),
            },
        );
        let labels: Vec<&str> = model.hosts.iter().map(|p| p.label.as_str()).collect();
        assert_eq!(labels, ["host"], "a stopped refused provider leaves");
    }

    /// `n` on a refused provider's row opens no form, so the status line,
    /// which an open form hides, shows the refusal.
    #[test]
    fn create_on_a_refused_provider_errors() {
        let mut model = model_with(vec![host("host", Vec::new())]);
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("host", Vec::new())],
                failed: Vec::new(),
                refused: Some(vec![refusal("vm")]),
            },
        );
        // Rows: host header, vm header.
        update(&mut model, key(KeyCode::Down));
        assert!(matches!(model.cursor_row(), Some(Row::HostHeader(1))));
        let effects = update(&mut model, key(KeyCode::Char('n')));
        assert!(effects.is_empty(), "{effects:?}");
        assert!(model.action.is_none(), "no form opens");
        assert_eq!(
            model.status.as_deref(),
            Some("error: no session created, because provider 'vm' is refused. Its row shows why.")
        );
    }

    /// An open create form whose provider becomes refused closes, with the
    /// refusal on the status line, and creates nothing.
    #[test]
    fn an_open_form_closes_when_its_provider_is_refused() {
        let mut model = two_hosts();
        // Rows: host header, api-staging, (unnamed), vm header, bench.
        for _ in 0..3 {
            update(&mut model, key(KeyCode::Down));
        }
        let reads = update(&mut model, key(KeyCode::Char('n')));
        run_reads(&mut model, reads);
        assert!(matches!(&model.action, Some(Action::Create(f)) if f.host == "vm"));
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("host", vec![entry(1, Some("api-staging"))])],
                failed: Vec::new(),
                refused: Some(vec![refusal("vm")]),
            },
        );
        assert!(model.action.is_none(), "the form closes");
        assert_eq!(
            model.status.as_deref(),
            Some("error: no session created, because provider 'vm' is refused. Its row shows why.")
        );
    }

    /// The create form keeps the provider it opened on. A refused row that
    /// goes away above it moves the cursor onto another provider's row, and
    /// the create still goes to the provider the form opened on.
    #[test]
    fn a_create_form_stays_bound_to_its_provider() {
        let mut model = model_with(vec![host("beta", Vec::new()), host("gamma", Vec::new())]);
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("beta", Vec::new()), host("gamma", Vec::new())],
                failed: Vec::new(),
                refused: Some(vec![refusal("alpha")]),
            },
        );
        // Rows: alpha header, beta header, gamma header.
        update(&mut model, key(KeyCode::Down));
        assert_eq!(model.cursor_host().as_deref(), Some("beta"));
        let reads = update(&mut model, key(KeyCode::Char('n')));
        run_reads(&mut model, reads);
        // alpha stops, so its row goes, and the cursor's row is now gamma's.
        update(
            &mut model,
            Msg::Refreshed {
                ok: vec![host("beta", Vec::new()), host("gamma", Vec::new())],
                failed: Vec::new(),
                refused: Some(Vec::new()),
            },
        );
        assert_eq!(model.cursor_host().as_deref(), Some("gamma"));
        update(&mut model, key(KeyCode::Enter)); // name -> path
        update(&mut model, key(KeyCode::Enter)); // path -> entry
        update(&mut model, key(KeyCode::Enter)); // entry -> network
        let effects = update(&mut model, key(KeyCode::Enter)); // submit
        let hosts: Vec<&str> = effects
            .iter()
            .filter_map(|e| match e {
                Effect::Create { host, .. } => Some(host.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(hosts, ["beta"], "{effects:?}");
    }

    /// Startup shows the refused providers in a refresh that loads no
    /// session. That refresh must leave the saved focus for the first one
    /// that does, with a refused provider and without one.
    #[test]
    fn startup_restores_the_saved_focus_past_the_refusals() {
        for refused in [Vec::new(), vec![refusal("vm")]] {
            let mut model = Model::new(Utc::now());
            model.pending_focus = Some(("host".to_string(), id(2)));
            update(
                &mut model,
                Msg::Refreshed {
                    ok: Vec::new(),
                    failed: Vec::new(),
                    refused: Some(refused.clone()),
                },
            );
            update(
                &mut model,
                Msg::Refreshed {
                    ok: vec![host("host", vec![entry(1, Some("a")), entry(2, Some("b"))])],
                    failed: Vec::new(),
                    refused: None,
                },
            );
            assert_eq!(
                model.focused(),
                Some(skey("host", 2)),
                "refused: {refused:?}"
            );
        }
    }

    /// `min dash` hands the terminal to the attach the same way the CLI
    /// does, through the relay, and crossterm lets go first: the relay
    /// starts only after the release, so the termios it puts back when the
    /// attach ends is the released terminal's, not crossterm's raw mode.
    #[test]
    fn dash_attach_goes_through_relay_after_crossterm_release() {
        use nix::sys::termios::{LocalFlags, SetArg, Termios, cfmakeraw, tcgetattr, tcsetattr};
        use std::io::Read as _;
        use std::os::fd::OwnedFd;
        use std::sync::{Arc, Mutex};

        fn mode(t: &Termios) -> String {
            // PENDIN is kernel bookkeeping on macOS, not a mode anyone set; and
            // only the named control characters count (Linux's kernel keeps
            // fewer than libc's `NCCS`, so the array's tail is stack garbage).
            use nix::sys::termios::SpecialCharacterIndices as C;
            let cc: Vec<u8> = [
                C::VEOF,
                C::VEOL,
                C::VERASE,
                C::VINTR,
                C::VKILL,
                C::VMIN,
                C::VQUIT,
                C::VSTART,
                C::VSTOP,
                C::VSUSP,
                C::VTIME,
            ]
            .iter()
            .map(|&i| t.control_chars[i as usize])
            .collect();
            format!(
                "{:?} {:?} {:?} {:?} {cc:?}",
                t.input_flags,
                t.output_flags,
                t.control_flags,
                t.local_flags - LocalFlags::PENDIN,
            )
        }

        /// The TUI's terminal on a pty: raw (crossterm's) until suspended,
        /// the shell's own termios after.
        struct Tui {
            tty: OwnedFd,
            released: Termios,
            steps: Arc<Mutex<Vec<String>>>,
        }
        impl SuspendableTerminal for Tui {
            fn suspend(&mut self) {
                tcsetattr(&self.tty, SetArg::TCSANOW, &self.released).unwrap();
                self.steps.lock().unwrap().push("release".into());
            }
            fn resume(&mut self) -> std::io::Result<()> {
                let now = mode(&tcgetattr(&self.tty).unwrap());
                self.steps.lock().unwrap().push(format!("resume in {now}"));
                Ok(())
            }
        }

        let pty = nix::pty::openpty(None, None).unwrap();
        let released = tcgetattr(&pty.slave).unwrap();
        let mut crossterm_raw = released.clone();
        cfmakeraw(&mut crossterm_raw);
        tcsetattr(&pty.slave, SetArg::TCSANOW, &crossterm_raw).unwrap();
        let mut master = std::fs::File::from(pty.master);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match master.read(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    // A signal can interrupt the read on some targets.
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });

        let steps = Arc::new(Mutex::new(Vec::new()));
        let mut tui = Tui {
            tty: pty.slave.try_clone().unwrap(),
            released: released.clone(),
            steps: Arc::clone(&steps),
        };
        let mut session = std::process::Command::new("/bin/sh");
        session
            .arg("-c")
            .arg("stty raw -echo -iexten; printf R; exit 0");
        let status = attach_through_relay(&mut tui, session, |cmd| {
            steps.lock().unwrap().push("relay".into());
            let real = minimal_client::tty_relay::RealTty::from_fds(
                pty.slave.try_clone().unwrap(),
                pty.slave.try_clone().unwrap(),
            );
            minimal_client::attach::run_interactive_attach_on(cmd, real, None)
        })
        .unwrap();
        assert!(status.success());
        assert_eq!(
            *steps.lock().unwrap(),
            vec![
                "release".to_string(),
                "relay".to_string(),
                format!("resume in {}", mode(&released)),
            ],
        );
    }
}
