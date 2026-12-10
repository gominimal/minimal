//! What `min` prints for a person on stderr: status lines, the `error:`
//! shape with its next steps, dim secondary text, and the note that prints
//! at most once a day for a project.
//!
//! The rules are the style guide's, `docs/reference/cli-output.md`. This
//! module is human text only. It never writes stdout, so a value a command
//! prints there for a script stays as it is, and the `-o json`, `-o jsonl`
//! and `-o yaml` paths never call it: their objects and their error object
//! are [`crate::cmd::output`]'s.
//!
//! [`Style`] decides how a line looks on one stream (rule 7):
//!
//! - On a terminal: the status symbol (`✓`, `✗`, `!`) and colour.
//! - On a terminal with `NO_COLOR` set, or with `TERM=dumb`: the symbol,
//!   no colour. `NO_COLOR` turns off colour and nothing else.
//! - Piped or redirected: the same words, with no symbol and no colour.
//!   The `error:` label and the `→` of a next step stay in every mode: they
//!   are words and structure, not status marks.
//!
//! The architecture also gives a global `--no-color` flag, which `min` does
//! not take yet (gominimal/minimal#4200). Until it does, the stream and the
//! environment decide.
//!
//! [`DailyNotes`] keeps the days a note printed, per note and per project,
//! in one file in the state directory. Reading or writing that file never
//! fails the command: when it cannot be read or written, the note prints.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

/// The kind of a status line, which picks its symbol and colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// A result that succeeded: `✓`, green.
    Success,
    /// A result that failed: `✗`, red.
    Failure,
    /// Something to look at that did not stop the command: `!`, yellow.
    Warning,
}

impl Status {
    /// The symbol a terminal shows before the text.
    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Success => "✓",
            Self::Failure => "✗",
            Self::Warning => "!",
        }
    }

    /// The SGR colour code for the symbol.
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

/// How the lines for one stream look: with or without the status symbols,
/// with or without colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    symbols: bool,
    colour: bool,
}

impl Style {
    /// Words only: no symbol, no colour. The style of a piped stream.
    #[must_use]
    pub const fn plain() -> Self {
        Self {
            symbols: false,
            colour: false,
        }
    }

    /// The style for stderr in this process.
    #[must_use]
    pub fn for_stderr() -> Self {
        Self::detect(std::io::stderr().is_terminal(), |name| {
            std::env::var_os(name)
        })
    }

    /// The style for stdout, for the few result lines a command prints
    /// there.
    #[must_use]
    pub fn for_stdout() -> Self {
        Self::detect(std::io::stdout().is_terminal(), |name| {
            std::env::var_os(name)
        })
    }

    /// The style for a stream that is or is not a terminal, under the
    /// environment `var` reads. Symbols need a terminal. Colour needs a
    /// terminal, `NO_COLOR` unset or empty, and a `TERM` other than `dumb`.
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

    /// Whether this style shows the status symbols.
    #[must_use]
    pub fn symbols(self) -> bool {
        self.symbols
    }

    /// Whether this style writes colour.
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

    /// One status line, without its newline: `✓ Started web` on a
    /// terminal, `Started web` piped.
    #[must_use]
    pub fn status(self, status: Status, text: &str) -> String {
        let text = escape_controls(text);
        if self.symbols {
            format!("{} {text}", self.paint(status.colour(), status.symbol()))
        } else {
            text
        }
    }

    /// `✓ <text>`.
    #[must_use]
    pub fn success(self, text: &str) -> String {
        self.status(Status::Success, text)
    }

    /// `✗ <text>`.
    #[must_use]
    pub fn failure(self, text: &str) -> String {
        self.status(Status::Failure, text)
    }

    /// `! <text>`.
    #[must_use]
    pub fn warning(self, text: &str) -> String {
        self.status(Status::Warning, text)
    }

    /// Secondary text, dim where colour is on, plain otherwise.
    #[must_use]
    pub fn dim(self, text: &str) -> String {
        self.paint(DIM, text)
    }

    /// A name a line is about, such as a project or a box, bold where
    /// colour is on.
    #[must_use]
    pub fn bold(self, text: &str) -> String {
        self.paint(BOLD, text)
    }

    /// A state that is well, such as a running box, green where colour is
    /// on.
    #[must_use]
    pub fn good(self, text: &str) -> String {
        self.paint(GREEN, text)
    }

    /// A state that failed, such as a non-zero exit, red where colour is
    /// on.
    #[must_use]
    pub fn bad(self, text: &str) -> String {
        self.paint(RED, text)
    }

    /// A state to look at, such as a secret sent nowhere yet, yellow where
    /// colour is on.
    #[must_use]
    pub fn notice(self, text: &str) -> String {
        self.paint(YELLOW, text)
    }

    /// `text` after a state mark: `● running` or `○ stopped` with symbols,
    /// the words alone without them. The mark is `●` for a box or host
    /// that runs and `○` for one that does not.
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

/// How a state or a value reads at a glance (rule 7): the colour it takes
/// where colour is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// No colour.
    Plain,
    /// Green: running, or done well.
    Good,
    /// Red: failed.
    Bad,
    /// Yellow: something to look at.
    Notice,
    /// Dim: at rest, or secondary.
    Dim,
}

impl Style {
    /// A style with the given symbols and colour, for tests that render a
    /// terminal, a `NO_COLOR` terminal or a pipe.
    #[cfg(test)]
    #[must_use]
    pub const fn forced(symbols: bool, colour: bool) -> Self {
        Self { symbols, colour }
    }
}

/// `text` with each SGR sequence the proposal's way, `{green}…{/green}`.
#[cfg(test)]
#[must_use]
pub fn marked(text: &str) -> String {
    let mut out = String::new();
    let mut open: Vec<&str> = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("\x1b[") {
        out.push_str(&rest[..at]);
        let end = rest[at..].find('m').expect("an SGR ends in m") + at;
        let code = &rest[at + 2..end];
        let name = match code {
            "32" => "green",
            "31" => "red",
            "33" => "yellow",
            "2" => "dim",
            "1" => "bold",
            "0" => {
                let name = open.pop().expect("a reset closes a colour");
                out.push_str(&format!("{{/{name}}}"));
                rest = &rest[end + 1..];
                continue;
            }
            other => panic!("an SGR code the guide does not use: {other}"),
        };
        open.push(name);
        out.push_str(&format!("{{{name}}}"));
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    assert!(open.is_empty(), "every colour is reset: {text:?}");
    out
}

/// The most next-step lines a [`Problem`] prints (rule 4).
pub const MAX_NEXT_STEPS: usize = 2;

/// One next step: a command the person can paste, and what it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextStep {
    command: String,
    does: String,
}

/// A failure as the person reads it (rule 4): `error:` and one sentence
/// that says what failed, then at most [`MAX_NEXT_STEPS`] lines of the form
/// `→ <command>  <what it does>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    message: String,
    next: Vec<NextStep>,
}

impl Problem {
    /// A problem with no next step yet.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            next: Vec::new(),
        }
    }

    /// Add a next step. The guide allows two: a third and later one is
    /// left out, and debug builds stop on it so a test finds the call.
    #[must_use]
    pub fn then(mut self, command: impl Into<String>, does: impl Into<String>) -> Self {
        debug_assert!(
            self.next.len() < MAX_NEXT_STEPS,
            "a problem gives at most {MAX_NEXT_STEPS} next steps"
        );
        if self.next.len() < MAX_NEXT_STEPS {
            self.next.push(NextStep {
                command: command.into(),
                does: does.into(),
            });
        }
        self
    }

    /// The lines in `style`, each ending in a newline. The commands are
    /// padded to one width so the descriptions line up. `error:` is red
    /// and each description dim where colour is on.
    #[must_use]
    pub fn render(&self, style: Style) -> String {
        let mut text = format!(
            "{} {}\n",
            style.paint(RED, "error:"),
            escape_controls(&self.message)
        );
        let steps: Vec<(String, String)> = self
            .next
            .iter()
            .map(|step| (escape_controls(&step.command), escape_controls(&step.does)))
            .collect();
        let width = steps
            .iter()
            .map(|(command, _)| command.chars().count())
            .max()
            .unwrap_or(0);
        for (command, does) in &steps {
            if does.is_empty() {
                text.push_str(&format!("→ {command}\n"));
            } else {
                let pad = width.saturating_sub(command.chars().count());
                text.push_str(&format!(
                    "→ {command}{}  {}\n",
                    " ".repeat(pad),
                    style.dim(does)
                ));
            }
        }
        text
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

/// The file in the state directory that keeps the days a note printed.
pub const DAILY_NOTES_FILE: &str = "notes-shown.json";

/// What [`DAILY_NOTES_FILE`] holds: for each note id, the day each project
/// root last printed it.
#[derive(Debug, Default, Serialize, Deserialize)]
struct NotesShown {
    #[serde(default)]
    shown: BTreeMap<String, BTreeMap<String, NaiveDate>>,
}

/// The notes that print at most once a day for each project (rule 2).
///
/// Ask [`DailyNotes::first_today`] only where the note can be read: never
/// before an interactive shell, whose first paint wipes it. The question
/// marks the note shown for the day.
#[derive(Debug, Clone)]
pub struct DailyNotes {
    path: PathBuf,
}

impl DailyNotes {
    /// The notes kept in `state_dir`.
    #[must_use]
    pub fn in_dir(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join(DAILY_NOTES_FILE),
        }
    }

    /// The notes for this run: in `--minimal-dir` when given, else in the
    /// state directory (`$XDG_STATE_HOME/minimal`), where the update check
    /// keeps its state. `None` when no state directory resolves, and then
    /// every note prints.
    #[must_use]
    pub fn for_run(global: &crate::GlobalArgs) -> Option<Self> {
        crate::update_check::state_dir(global).map(|dir| Self::in_dir(&dir))
    }

    /// The file the days are kept in.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `note` should print for `project` on `today`, recording that
    /// it did. True the first time on a day and false after that, until the
    /// next day. True when the file cannot be read; a write that fails is
    /// logged and the answer stays true, so the note prints rather than
    /// staying hidden.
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

/// `text` with each control character written as its escape (`\u{1b}`,
/// `\n`), and every other character as it is. Every line this module
/// renders goes through it, because a box name, a path or a project folder
/// can come from a box or a checkout: a newline there would add a line, and
/// an escape sequence could move the cursor or clear the screen.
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

/// Today's date on this machine's clock, the day [`DailyNotes`] counts in.
#[must_use]
pub fn today() -> NaiveDate {
    chrono::Local::now().date_naive()
}

/// Write `notes` through a temp file and a rename, so a reader never sees a
/// partial file. Each write gets a temp file of its own, so two writers never
/// share one, and a temp file whose rename fails is removed, not left behind.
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
             → min box rm web\\u{1b}[2J\\nfake  remove\\nit\n"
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
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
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

        // NO_COLOR on a terminal: the symbols stay, the colour goes.
        let no_colour = Style::detect(true, env(&[("NO_COLOR", "1")]));
        assert!(no_colour.symbols() && !no_colour.colour());
        assert_eq!(no_colour.success("Started web"), "✓ Started web");
        assert_eq!(no_colour.dim("detail"), "detail");
        // An empty NO_COLOR is unset, as no-color.org defines it.
        assert!(Style::detect(true, env(&[("NO_COLOR", "")])).colour());
        // TERM=dumb has no colour either.
        let dumb = Style::detect(true, env(&[("TERM", "dumb")]));
        assert!(dumb.symbols() && !dumb.colour());

        // Piped: the same words, no symbol and no colour, whatever the
        // environment says.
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
        let bare = Problem::new("no minimal.toml in /home/dev/proj");
        assert_eq!(
            bare.render(Style::plain()),
            "error: no minimal.toml in /home/dev/proj\n"
        );

        let problem = Problem::new("no minimal.toml in /home/dev/notes or a folder above it")
            .then("min init", "create a minimal.toml here")
            .then("min -C <dir> <args>", "use the project in <dir>");
        assert_eq!(
            problem.render(Style::plain()),
            "error: no minimal.toml in /home/dev/notes or a folder above it\n\
             → min init             create a minimal.toml here\n\
             → min -C <dir> <args>  use the project in <dir>\n"
        );
        // NO_COLOR keeps the same bytes as piped.
        assert_eq!(
            problem.render(Style::detect(true, env(&[("NO_COLOR", "1")]))),
            problem.render(Style::plain())
        );
        // On a colour terminal the label is red and the descriptions dim;
        // the words do not change.
        let coloured = problem.render(Style::detect(true, env(&[])));
        assert_eq!(
            coloured,
            "\x1b[31merror:\x1b[0m no minimal.toml in /home/dev/notes or a folder above it\n\
             → min init             \x1b[2mcreate a minimal.toml here\x1b[0m\n\
             → min -C <dir> <args>  \x1b[2muse the project in <dir>\x1b[0m\n"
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
        // Another project, and another note, count on their own.
        assert!(notes.first_today("deprecation", api, day(9)));
        assert!(notes.first_today("github-token", web, day(9)));
        assert!(!notes.first_today("github-token", web, day(9)));
        // The next day it prints again, once.
        assert!(notes.first_today("deprecation", web, day(10)));
        assert!(!notes.first_today("deprecation", web, day(10)));

        // The file holds only the current day's entries.
        let text = std::fs::read_to_string(notes.path()).unwrap();
        assert!(!text.contains("2026-12-09"), "{text}");
        assert!(text.contains("2026-12-10"), "{text}");
    }

    #[test]
    fn output_daily_note_prints_when_its_state_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let notes = DailyNotes::in_dir(dir.path());
        std::fs::write(notes.path(), "not json {").unwrap();
        let web = Path::new("/home/dev/web");
        assert!(notes.first_today("deprecation", web, day(9)));
        // The damaged file was replaced, so the note now counts as shown.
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
