//! Human text for `min` on stderr: status lines, the `error:` shape with its next steps, dim
//! text, and the notes that print at most once a day for a project. It never writes stdout, and
//! the `-o json`, `-o jsonl` and `-o yaml` paths never call it.
//!
//! [`Style`] decides how a line looks on one stream:
//!
//! - On a terminal: the status symbol (`✓`, `✗`, `!`) and colour.
//! - On a terminal with `NO_COLOR` set, or with `TERM=dumb`: the symbol, no colour. `NO_COLOR`
//!   turns off colour and nothing else.
//! - Piped or redirected: the same words, with no symbol and no colour. The `error:` label and
//!   the `→` of a next step stay in every mode: they are words and structure, not status marks.
//!
//! [`DailyNotes`] keeps the days a note printed, per note and per project, in one file in the
//! state directory. A file that cannot be read or written never fails the command: the note
//! prints.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Success,
    Failure,
    Warning,
}

impl Status {
    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Success => "✓",
            Self::Failure => "✗",
            Self::Warning => "!",
        }
    }

    fn colour(self) -> &'static str {
        match self {
            Self::Success => GREEN,
            Self::Failure => RED,
            Self::Warning => YELLOW,
        }
    }
}

const GREEN: &str = "32";
const RED: &str = "31";
const YELLOW: &str = "33";
const DIM: &str = "2";
const BOLD: &str = "1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    symbols: bool,
    colour: bool,
}

impl Style {
    #[must_use]
    pub const fn plain() -> Self {
        Self {
            symbols: false,
            colour: false,
        }
    }

    #[must_use]
    pub fn for_stderr() -> Self {
        Self::detect(std::io::stderr().is_terminal(), |name| {
            std::env::var_os(name)
        })
    }

    #[must_use]
    pub fn for_stdout() -> Self {
        Self::detect(std::io::stdout().is_terminal(), |name| {
            std::env::var_os(name)
        })
    }

    /// Symbols need a terminal. Colour also needs `NO_COLOR` unset or empty and a `TERM` other than
    /// `dumb`.
    #[must_use]
    pub fn detect(is_terminal: bool, var: impl Fn(&str) -> Option<OsString>) -> Self {
        if !is_terminal {
            return Self::plain();
        }
        let no_colour = var("NO_COLOR").is_some_and(|v| !v.is_empty());
        let dumb = var("TERM").is_some_and(|v| v == "dumb");
        Self {
            symbols: true,
            colour: !no_colour && !dumb,
        }
    }

    #[must_use]
    pub fn symbols(self) -> bool {
        self.symbols
    }

    #[must_use]
    pub fn colour(self) -> bool {
        self.colour
    }

    fn paint(self, code: &str, text: &str) -> String {
        if self.colour {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    #[must_use]
    pub fn status(self, status: Status, text: &str) -> String {
        let text = escape_controls(text);
        if self.symbols {
            format!("{} {text}", self.paint(status.colour(), status.symbol()))
        } else {
            text
        }
    }

    #[must_use]
    pub fn success(self, text: &str) -> String {
        self.status(Status::Success, text)
    }

    #[must_use]
    pub fn failure(self, text: &str) -> String {
        self.status(Status::Failure, text)
    }

    #[must_use]
    pub fn warning(self, text: &str) -> String {
        self.status(Status::Warning, text)
    }

    /// Piped, the `▸` mark becomes the word `Running`, so the line still says what it is.
    #[must_use]
    pub fn step(self, text: &str) -> String {
        let text = escape_controls(text);
        if self.symbols {
            self.paint(DIM, &format!("▸ {text}"))
        } else {
            format!("Running {text}")
        }
    }

    #[must_use]
    pub fn dim(self, text: &str) -> String {
        self.paint(DIM, &escape_controls(text))
    }

    #[must_use]
    pub fn bold(self, text: &str) -> String {
        self.paint(BOLD, &escape_controls(text))
    }

    #[must_use]
    pub fn tint(self, status: Status, text: &str) -> String {
        self.paint(status.colour(), &escape_controls(text))
    }

    #[must_use]
    pub fn status_line(self, status: Status, text: &str) -> String {
        let text = escape_controls(text);
        if self.symbols {
            self.paint(status.colour(), &format!("{} {text}", status.symbol()))
        } else {
            text
        }
    }

    #[must_use]
    pub fn result(self, status: Status, text: &str, name: &str, detail: &str) -> String {
        let mut line = if self.symbols {
            format!(
                "{} {} {}",
                self.paint(status.colour(), status.symbol()),
                escape_controls(text),
                self.bold(name)
            )
        } else {
            format!("{} {}", escape_controls(text), escape_controls(name))
        };
        if !detail.is_empty() {
            line.push_str("  ");
            line.push_str(&self.dim(detail));
        }
        line
    }

    #[must_use]
    pub fn next_steps(self, steps: &[(String, String)]) -> String {
        render_steps(self, steps)
    }

    #[must_use]
    pub fn next_step(self, command: &str, does: &str) -> String {
        render_steps(self, &[(command.to_owned(), does.to_owned())])
            .trim_end_matches('\n')
            .to_owned()
    }

    #[must_use]
    pub fn good(self, text: &str) -> String {
        self.paint(GREEN, text)
    }

    #[must_use]
    pub fn bad(self, text: &str) -> String {
        self.paint(RED, text)
    }

    #[must_use]
    pub fn notice(self, text: &str) -> String {
        self.paint(YELLOW, text)
    }

    #[must_use]
    pub fn marked(self, running: bool, text: &str) -> String {
        if self.symbols {
            format!("{} {text}", if running { "●" } else { "○" })
        } else {
            text.to_owned()
        }
    }

    /// `text`, a cell already padded to its column, in `tone`.
    #[must_use]
    pub fn tone(self, tone: Tone, text: &str) -> String {
        match tone {
            Tone::Plain => text.to_owned(),
            Tone::Good => self.good(text),
            Tone::Bad => self.bad(text),
            Tone::Notice => self.notice(text),
            Tone::Dim => self.dim(text),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Good,
    Bad,
    Notice,
    Dim,
}

impl Style {
    #[cfg(test)]
    #[must_use]
    pub const fn forced(symbols: bool, colour: bool) -> Self {
        Self { symbols, colour }
    }
}

#[cfg(test)]
#[must_use]
pub fn marked(text: &str) -> String {
    let mut out = String::new();
    let mut open: Vec<&str> = Vec::new();
    let mut parts = text.split("\x1b[");
    out.push_str(parts.next().unwrap_or_default());
    for part in parts {
        let (code, rest) = part.split_once('m').expect("an SGR ends in m");
        if code == "0" {
            let name = open.pop().expect("a reset closes a colour");
            out.push_str(&format!("{{/{name}}}"));
        } else {
            let name = match code {
                "32" => "green",
                "31" => "red",
                "33" => "yellow",
                "2" => "dim",
                "1" => "bold",
                other => panic!("an SGR code the guide does not use: {other}"),
            };
            open.push(name);
            out.push_str(&format!("{{{name}}}"));
        }
        out.push_str(rest);
    }
    assert!(open.is_empty(), "every colour is reset: {text:?}");
    out
}

pub const INDENT: &str = "  ";

const STEP_GAP: &str = "    ";

fn render_steps(style: Style, steps: &[(String, String)]) -> String {
    let steps: Vec<(String, String)> = steps
        .iter()
        .map(|(command, does)| (escape_controls(command), escape_controls(does)))
        .collect();
    let width = steps
        .iter()
        .map(|(command, _)| command.chars().count())
        .max()
        .unwrap_or(0);
    let mut text = String::new();
    for (command, does) in &steps {
        if does.is_empty() {
            text.push_str(&format!("{INDENT}→ {command}\n"));
        } else {
            let pad = width.saturating_sub(command.chars().count());
            text.push_str(&format!(
                "{INDENT}→ {command}{}{STEP_GAP}{}\n",
                " ".repeat(pad),
                style.paint(DIM, does)
            ));
        }
    }
    text
}

pub const MAX_NEXT_STEPS: usize = 2;

/// The limit for a refusal with a fixed set of remedies, such as the held-name refusal.
pub const MAX_FIXED_STEPS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextStep {
    command: String,
    does: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    message: String,
    next: Vec<NextStep>,
    limit: usize,
    /// Lines printed after the `error:` line, such as the excerpt and caret of a TOML syntax
    /// error. Each is escaped on its own, so the layout stays.
    detail: Vec<String>,
}

impl Problem {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            next: Vec::new(),
            limit: MAX_NEXT_STEPS,
            detail: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_detail(mut self, lines: impl IntoIterator<Item = String>) -> Self {
        self.detail.extend(lines);
        self
    }

    #[must_use]
    pub fn with_fixed_remedies(mut self) -> Self {
        self.limit = MAX_FIXED_STEPS;
        self
    }

    /// A step past the limit is left out, and debug builds stop on it so a test finds the call.
    #[must_use]
    pub fn then(mut self, command: impl Into<String>, does: impl Into<String>) -> Self {
        debug_assert!(
            self.next.len() < self.limit,
            "a problem gives at most {} next steps",
            self.limit
        );
        if self.next.len() < self.limit {
            self.next.push(NextStep {
                command: command.into(),
                does: does.into(),
            });
        }
        self
    }

    #[must_use]
    pub fn render(&self, style: Style) -> String {
        let mut text = format!(
            "{} {}\n",
            style.paint(RED, "error:"),
            escape_controls(&self.message)
        );
        for line in &self.detail {
            text.push_str(&escape_controls(line));
            text.push('\n');
        }
        let steps: Vec<(String, String)> = self
            .next
            .iter()
            .map(|step| (step.command.clone(), step.does.clone()))
            .collect();
        text.push_str(&render_steps(style, &steps));
        text
    }
}

#[must_use]
pub fn shown_path(path: &Path) -> String {
    shown_path_under(path, std::env::home_dir().as_deref())
}

#[must_use]
pub fn shown_path_under(path: &Path, home: Option<&Path>) -> String {
    match home.and_then(|home| path.strip_prefix(home).ok()) {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_owned(),
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

/// Write `text` to stderr as it is. A stderr that is closed has no reader
/// left to tell, so a failed write is dropped and never fails the command.
pub fn to_stderr(text: &str) {
    use std::io::Write as _;
    let mut err = std::io::stderr().lock();
    if err.write_all(text.as_bytes()).is_err() {
        tracing::debug!("stderr closed; a line for the person was not written");
    }
}

pub const DAILY_NOTES_FILE: &str = "notes-shown.json";

/// What [`DAILY_NOTES_FILE`] holds: for each note id, the day each project
/// root last printed it.
#[derive(Debug, Default, Serialize, Deserialize)]
struct NotesShown {
    #[serde(default)]
    shown: BTreeMap<String, BTreeMap<String, NaiveDate>>,
}

/// Ask [`DailyNotes::first_today`] only where the note can be read: never before an interactive
/// shell, whose first paint wipes it. The question marks the note shown for the day.
#[derive(Debug, Clone)]
pub struct DailyNotes {
    path: PathBuf,
}

impl DailyNotes {
    #[must_use]
    pub fn in_dir(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join(DAILY_NOTES_FILE),
        }
    }

    /// `None` when no state directory resolves, and then every note prints.
    #[must_use]
    pub fn for_run(global: &crate::GlobalArgs) -> Option<Self> {
        crate::update_check::state_dir(global).map(|dir| Self::in_dir(&dir))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// True the first time `note` is asked for `project` on `today`, and records it. Also true when
    /// the file cannot be read or written, so the note prints rather than staying hidden.
    pub fn first_today(&self, note: &str, project: &Path, today: NaiveDate) -> bool {
        let mut notes: NotesShown = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|text| serde_json_lenient::from_str(&text).ok())
            .unwrap_or_default();
        let project = project.to_string_lossy().into_owned();
        let last = notes
            .shown
            .get(note)
            .and_then(|projects| projects.get(&project));
        if last == Some(&today) {
            return false;
        }
        // Only today's entries can hide a note, so older ones are dropped
        // and the file stays small.
        for projects in notes.shown.values_mut() {
            projects.retain(|_, day| *day == today);
        }
        notes.shown.retain(|_, projects| !projects.is_empty());
        notes
            .shown
            .entry(note.to_owned())
            .or_default()
            .insert(project, today);
        if let Err(error) = write_atomically(&self.path, &notes) {
            tracing::debug!(path = %self.path.display(), %error, "the day a note printed was not saved");
        }
        true
    }
}

#[derive(Debug, Default)]
struct HintState {
    /// `None` when there is no state directory: a hint then prints once a run.
    notes: Option<DailyNotes>,
    /// True on a listing and before an interactive shell: no hint prints and none is marked shown.
    held: bool,
    printed: std::collections::HashSet<String>,
}

static HINTS: std::sync::LazyLock<std::sync::Mutex<HintState>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HintState::default()));

pub fn install_hint_gate(notes: Option<DailyNotes>, held: bool) {
    {
        let mut state = HINTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.notes = notes;
        state.held = held;
    }
    mfile::set_hint_gate(hint_gate);
    mfile::set_line_style(diagnostic_line);
}

/// Called when the command is about to hand the terminal to a box shell, whose first paint wipes
/// the lines before it. A held hint is not marked shown, so a later command prints it.
pub fn hold_hints() {
    HINTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .held = true;
}

/// A hint or warning as a `!` line with the file under the home folder as `~`, and the `help:`
/// line indented under it.
fn diagnostic_line(line: &str) -> String {
    diagnostic_line_in(Style::for_stderr(), std::env::home_dir().as_deref(), line)
}

pub(crate) fn diagnostic_line_in(style: Style, home: Option<&Path>, line: &str) -> String {
    if let Some(help) = line.strip_prefix("help: ") {
        return format!("{INDENT}{}", escape_controls(help));
    }
    let Some(rest) = line
        .strip_prefix("warning: ")
        .or_else(|| line.strip_prefix(mfile::HINT_PREFIX))
    else {
        return escape_controls(line);
    };
    if rest == mfile::legacy::LegacyTable::Session.hint() {
        let (major, minor, patch) = mfile::legacy::REFUSING_RELEASE;
        return style.warning(&format!(
            "{} uses [session]; rename it to [defaults.session] before {major}.{minor}.{patch}.",
            mfile::MFILE_NAME
        ));
    }
    let shown = match home {
        Some(home) => {
            let prefix = format!("{}/", home.display());
            rest.strip_prefix(&prefix)
                .map_or_else(|| rest.to_owned(), |tail| format!("~/{tail}"))
        }
        None => rest.to_owned(),
    };
    style.warning(&shown)
}

fn hint_gate(file: Option<&Path>, line: &str) -> bool {
    let mut state = HINTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let project = file
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_default();
    let today = today();
    hint_decision(&mut state, &project, line, today)
}

fn hint_decision(state: &mut HintState, project: &Path, line: &str, today: NaiveDate) -> bool {
    if state.held {
        tracing::info!(hint = line, "a minimal.toml hint was held back on this run");
        return false;
    }
    if !state.printed.insert(line.to_owned()) {
        return false;
    }
    match &state.notes {
        Some(notes) => notes.first_today(line, project, today),
        None => true,
    }
}

/// Writes each control character as its escape (`\u{1b}`, `\n`). Every line this module renders
/// goes through it, because a box name, a path or a project folder can come from a box or a
/// checkout: a newline would add a line, and an escape sequence could move the cursor or clear the
/// screen.
#[must_use]
pub fn escape_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

#[must_use]
pub fn today() -> NaiveDate {
    chrono::Local::now().date_naive()
}

/// Writes through a temp file and a rename, so a reader never sees a partial file. Each write has
/// its own temp file, and one whose rename fails is removed.
fn write_atomically(path: &Path, notes: &NotesShown) -> std::io::Result<()> {
    use std::io::Write as _;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let json = serde_json_lenient::to_vec_pretty(notes).map_err(std::io::Error::other)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!(".{DAILY_NOTES_FILE}."))
        .tempfile_in(dir)?;
    tmp.write_all(&json)?;
    // On a failed rename, `persist` hands the temp file back, and dropping it
    // removes it.
    tmp.persist(path).map(drop).map_err(|e| e.error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendered_text_escapes_control_characters() {
        let hostile = "web\u{1b}[2J\nfake";
        let rendered = Problem::new(format!("no box named {hostile}"))
            .then(format!("min box rm {hostile}"), "remove\nit")
            .render(Style::plain());
        assert_eq!(
            rendered,
            "error: no box named web\\u{1b}[2J\\nfake\n\
             \x20 → min box rm web\\u{1b}[2J\\nfake    remove\\nit\n"
        );
        assert!(!rendered.contains('\u{1b}'));
        assert_eq!(rendered.lines().count(), 2);
        for style in [Style::plain(), Style::detect(true, env(&[]))] {
            let line = style.success(hostile);
            assert!(line.ends_with("web\\u{1b}[2J\\nfake"), "{line:?}");
            assert!(!line.contains('\n'));
        }
    }

    fn temp_files_left(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            // An entry the listing cannot read fails the test: it could be
            // a temp file left behind.
            .map(|e| {
                e.expect("a readable directory entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|n| n.starts_with(&format!(".{DAILY_NOTES_FILE}.")))
            .collect()
    }

    #[test]
    fn daily_notes_write_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DAILY_NOTES_FILE);
        write_atomically(&path, &NotesShown::default()).unwrap();
        write_atomically(&path, &NotesShown::default()).unwrap();
        assert!(path.is_file());
        assert_eq!(temp_files_left(dir.path()), Vec::<String>::new());
    }

    #[test]
    fn daily_notes_failed_rename_removes_its_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file belongs makes the rename fail.
        let path = dir.path().join(DAILY_NOTES_FILE);
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("keep"), b"x").unwrap();
        assert!(write_atomically(&path, &NotesShown::default()).is_err());
        assert_eq!(temp_files_left(dir.path()), Vec::<String>::new());
    }

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| OsString::from(v))
        }
    }

    fn day(d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 12, d).unwrap()
    }

    #[test]
    fn output_style_follows_the_terminal_and_no_color() {
        let tty = Style::detect(true, env(&[("TERM", "xterm-256color")]));
        assert!(tty.symbols() && tty.colour());
        assert_eq!(tty.success("Started web"), "\x1b[32m✓\x1b[0m Started web");
        assert_eq!(
            tty.failure("fail exited with code 3"),
            "\x1b[31m✗\x1b[0m fail exited with code 3"
        );
        assert_eq!(tty.warning("a note"), "\x1b[33m!\x1b[0m a note");
        assert_eq!(tty.dim("detail"), "\x1b[2mdetail\x1b[0m");

        let no_colour = Style::detect(true, env(&[("NO_COLOR", "1")]));
        assert!(no_colour.symbols() && !no_colour.colour());
        assert_eq!(no_colour.success("Started web"), "✓ Started web");
        assert_eq!(no_colour.dim("detail"), "detail");
        // An empty NO_COLOR is unset, as no-color.org defines it.
        assert!(Style::detect(true, env(&[("NO_COLOR", "")])).colour());
        let dumb = Style::detect(true, env(&[("TERM", "dumb")]));
        assert!(dumb.symbols() && !dumb.colour());

        for piped in [
            Style::detect(false, env(&[])),
            Style::detect(false, env(&[("TERM", "xterm")])),
            Style::plain(),
        ] {
            assert_eq!(piped, Style::plain());
            assert_eq!(piped.success("Started web"), "Started web");
            assert_eq!(
                piped.failure("fail exited with code 3"),
                "fail exited with code 3"
            );
            assert_eq!(piped.warning("a note"), "a note");
            assert_eq!(piped.dim("detail"), "detail");
        }
    }

    #[test]
    fn output_problem_has_one_error_line_and_at_most_two_next_steps() {
        let bare = Problem::new("No minimal.toml in ~/proj or any folder above it.");
        assert_eq!(
            bare.render(Style::plain()),
            "error: No minimal.toml in ~/proj or any folder above it.\n"
        );

        let problem = Problem::new("The name web is taken by a stopped box.")
            .then("min box attach web", "go back into it")
            .then(
                "min session start --name <new>",
                "start another under a new name",
            );
        assert_eq!(
            problem.render(Style::plain()),
            "error: The name web is taken by a stopped box.\n\
             \x20 → min box attach web                go back into it\n\
             \x20 → min session start --name <new>    start another under a new name\n"
        );
        assert_eq!(
            problem.render(Style::detect(true, env(&[("NO_COLOR", "1")]))),
            problem.render(Style::plain())
        );
        let coloured = problem.render(Style::detect(true, env(&[])));
        assert_eq!(
            coloured,
            "\x1b[31merror:\x1b[0m The name web is taken by a stopped box.\n\
             \x20 → min box attach web                \x1b[2mgo back into it\x1b[0m\n\
             \x20 → min session start --name <new>    \x1b[2mstart another under a new name\x1b[0m\n"
        );
    }

    #[test]
    fn output_sgr_codes_on_a_terminal_marks_only_with_no_color_neither_piped() {
        let tty = Style::detect(true, env(&[("TERM", "xterm-256color")]));
        let result = tty.result(
            Status::Success,
            "Started",
            "web",
            "session · web.min.internal",
        );
        assert_eq!(
            result,
            "\x1b[32m✓\x1b[0m Started \x1b[1mweb\x1b[0m  \x1b[2msession · web.min.internal\x1b[0m"
        );
        assert_eq!(
            tty.status_line(Status::Failure, "fail exited with code 3"),
            "\x1b[31m✗ fail exited with code 3\x1b[0m"
        );
        assert_eq!(
            tty.status_line(Status::Success, "w1 exited (code 0)"),
            "\x1b[32m✓ w1 exited (code 0)\x1b[0m"
        );
        assert_eq!(tty.warning("a note"), "\x1b[33m!\x1b[0m a note");
        assert_eq!(tty.step("fail"), "\x1b[2m▸ fail\x1b[0m");
        assert_eq!(tty.bold("web"), "\x1b[1mweb\x1b[0m");
        assert_eq!(
            tty.next_step("min box attach web", "to go back"),
            "  → min box attach web    \x1b[2mto go back\x1b[0m"
        );

        let no_colour = Style::detect(true, env(&[("NO_COLOR", "1")]));
        let lines = [
            no_colour.result(
                Status::Success,
                "Started",
                "web",
                "session · web.min.internal",
            ),
            no_colour.status_line(Status::Failure, "fail exited with code 3"),
            no_colour.warning("a note"),
            no_colour.step("fail"),
            no_colour.next_step("min box attach web", "to go back"),
        ];
        assert_eq!(
            lines,
            [
                "✓ Started web  session · web.min.internal",
                "✗ fail exited with code 3",
                "! a note",
                "▸ fail",
                "  → min box attach web    to go back",
            ]
        );
        assert!(lines.iter().all(|line| !line.contains('\x1b')));

        let piped = Style::detect(false, env(&[("TERM", "xterm-256color")]));
        let lines = [
            piped.result(
                Status::Success,
                "Started",
                "web",
                "session · web.min.internal",
            ),
            piped.status_line(Status::Failure, "fail exited with code 3"),
            piped.warning("a note"),
            piped.step("fail"),
        ];
        assert_eq!(
            lines,
            [
                "Started web  session · web.min.internal",
                "fail exited with code 3",
                "a note",
                "Running fail",
            ]
        );
        for line in &lines {
            assert!(!line.contains('\x1b'), "{line:?}");
            for mark in ["✓", "✗", "!", "▸"] {
                assert!(!line.contains(mark), "{line:?}");
            }
        }
    }

    #[test]
    fn output_diagnostic_lines_are_warnings_with_the_home_as_tilde() {
        let home = Path::new("/home/dev");
        let tty = Style::detect(true, env(&[]));
        assert_eq!(
            diagnostic_line_in(
                tty,
                Some(home),
                "warning: /home/dev/ux-proj/minimal.toml: unknown key mode (ignored)."
            ),
            "\x1b[33m!\x1b[0m ~/ux-proj/minimal.toml: unknown key mode (ignored)."
        );
        assert_eq!(
            diagnostic_line_in(
                tty,
                Some(home),
                &format!("help: {}", mfile::NEWER_RELEASE_HELP)
            ),
            "  If a newer Minimal wrote this file, check min --version."
        );
        assert_eq!(
            diagnostic_line_in(
                Style::plain(),
                Some(home),
                &format!("hint: {}", mfile::legacy::LegacyTable::Session.hint())
            ),
            "minimal.toml uses [session]; rename it to [defaults.session] before 0.9.0."
        );
    }

    #[test]
    #[cfg(not(debug_assertions))]
    fn output_problem_drops_a_third_next_step() {
        let problem = Problem::new("x")
            .then("a", "1")
            .then("b", "2")
            .then("c", "3");
        assert_eq!(problem.render(Style::plain()).matches('→').count(), 2);
    }

    #[test]
    fn output_problem_detail_keeps_its_lines_and_escapes_each() {
        let problem = Problem::new("minimal.toml: TOML parse error at line 2, column 5")
            .with_detail([
                "  |".to_owned(),
                "2 | a = \u{1b}[2J".to_owned(),
                "  |     ^".to_owned(),
            ]);
        assert_eq!(
            problem.render(Style::plain()),
            "error: minimal.toml: TOML parse error at line 2, column 5\n  |\n2 | a = \\u{1b}[2J\n  |     ^\n"
        );
    }

    #[test]
    fn output_problem_with_fixed_remedies_takes_a_third_step() {
        let problem = Problem::new("The name web is taken by a running box.")
            .with_fixed_remedies()
            .then("min box attach web", "go back into it")
            .then("min box rm --force web", "remove it and free the name")
            .then(
                "min box start web --name <name>",
                "start it under another name",
            );
        assert_eq!(problem.render(Style::plain()).matches('→').count(), 3);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "at most 3 next steps")]
    fn output_problem_with_fixed_remedies_refuses_a_fourth_step_in_debug() {
        let _problem = Problem::new("x")
            .with_fixed_remedies()
            .then("a", "1")
            .then("b", "2")
            .then("c", "3")
            .then("d", "4");
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "at most 2 next steps")]
    fn output_problem_refuses_a_third_next_step_in_debug() {
        let _problem = Problem::new("x")
            .then("a", "1")
            .then("b", "2")
            .then("c", "3");
    }

    #[test]
    fn output_daily_note_prints_once_a_day_per_project_and_note() {
        let dir = tempfile::tempdir().unwrap();
        let notes = DailyNotes::in_dir(dir.path());
        let web = Path::new("/home/dev/web");
        let api = Path::new("/home/dev/api");

        assert!(notes.first_today("deprecation", web, day(9)));
        assert!(!notes.first_today("deprecation", web, day(9)));
        assert!(notes.first_today("deprecation", api, day(9)));
        assert!(notes.first_today("github-token", web, day(9)));
        assert!(!notes.first_today("github-token", web, day(9)));
        assert!(notes.first_today("deprecation", web, day(10)));
        assert!(!notes.first_today("deprecation", web, day(10)));

        let text = std::fs::read_to_string(notes.path()).unwrap();
        assert!(!text.contains("2026-12-09"), "{text}");
        assert!(text.contains("2026-12-10"), "{text}");
    }

    #[test]
    fn output_dim_escapes_control_characters() {
        for style in [Style::plain(), Style::detect(true, env(&[]))] {
            let line = style.dim("\u{1b}[2J\n");
            assert!(line.contains("\\u{1b}[2J\\n"), "{line:?}");
            assert!(!line.contains('\n'), "{line:?}");
            assert!(!line.contains("\u{1b}[2J"), "{line:?}");
        }
    }

    #[test]
    fn output_hint_prints_once_a_run_and_once_a_day_and_never_when_held() {
        let dir = tempfile::tempdir().unwrap();
        let web = Path::new("/home/dev/web");
        let hint = "hint: Rename `[session]` to `[defaults.session]` in minimal.toml.";
        let mut run = HintState {
            notes: Some(DailyNotes::in_dir(dir.path())),
            ..HintState::default()
        };
        assert!(hint_decision(&mut run, web, hint, day(9)));
        assert!(!hint_decision(&mut run, web, hint, day(9)));
        let mut next = HintState {
            notes: Some(DailyNotes::in_dir(dir.path())),
            ..HintState::default()
        };
        assert!(!hint_decision(&mut next, web, hint, day(9)));
        let mut held = HintState {
            notes: Some(DailyNotes::in_dir(dir.path())),
            held: true,
            ..HintState::default()
        };
        assert!(!hint_decision(&mut held, web, hint, day(10)));
        let mut later = HintState {
            notes: Some(DailyNotes::in_dir(dir.path())),
            ..HintState::default()
        };
        assert!(hint_decision(&mut later, web, hint, day(10)));
        let mut stateless = HintState::default();
        assert!(hint_decision(&mut stateless, web, hint, day(9)));
        assert!(!hint_decision(&mut stateless, web, hint, day(9)));
    }

    #[test]
    fn output_step_line_marks_the_step_on_a_terminal_only() {
        let tty = Style::detect(true, env(&[("NO_COLOR", "1")]));
        assert_eq!(tty.step("lint"), "▸ lint");
        assert_eq!(
            Style::detect(true, env(&[])).step("lint"),
            "\x1b[2m▸ lint\x1b[0m"
        );
        assert_eq!(Style::plain().step("lint"), "Running lint");
    }

    #[test]
    fn output_daily_note_prints_when_its_state_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let notes = DailyNotes::in_dir(dir.path());
        std::fs::write(notes.path(), "not json {").unwrap();
        let web = Path::new("/home/dev/web");
        assert!(notes.first_today("deprecation", web, day(9)));
        assert!(!notes.first_today("deprecation", web, day(9)));
    }

    #[test]
    fn output_daily_note_prints_when_its_state_is_unwritable() {
        let dir = tempfile::tempdir().unwrap();
        // A file where the state directory should be: nothing can be
        // created under it, for root as well.
        let blocker = dir.path().join("state");
        std::fs::write(&blocker, "").unwrap();
        let notes = DailyNotes::in_dir(&blocker.join("minimal"));
        let web = Path::new("/home/dev/web");
        assert!(notes.first_today("deprecation", web, day(9)));
        assert!(notes.first_today("deprecation", web, day(9)));
        assert!(!notes.path().exists());
    }
}
