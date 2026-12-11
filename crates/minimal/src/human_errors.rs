//! The text a failed run prints for a person, in the `error:` shape of the
//! style guide (`docs/internal/cli-output.md`, rule 4): one sentence that
//! says what failed, then at most two `→ <command>  <what it does>` steps.
//!
//! This text is for a terminal or a log a person reads. A machine-output
//! run (`-o json`, `-o jsonl`, `-o yaml`) never reaches it: its error
//! object keeps the error's own `Display` as its `message`, so the object
//! stays byte for byte what it was. That is why a refusal's wording here
//! can differ from its `Display`.
//!
//! [`problem_for`] picks the text for the errors it knows. Any other error
//! prints as it always did, `error: {e:#}`.

use crate::human_output::Problem;

/// The person's text for `e`, or `None` when `e` has no text of its own
/// here and prints as `error: {e:#}`.
#[must_use]
pub fn problem_for(e: &anyhow::Error) -> Option<Problem> {
    if let Some(refusal) = e.downcast_ref::<crate::StartEntryRefusal>() {
        return refusal.problem();
    }
    if let Some(refusal) = e.downcast_ref::<crate::task::TaskNotFound>() {
        return refusal.problem();
    }
    if let Some(missing) = e.downcast_ref::<crate::task::ProjectFileNotFound>() {
        return Some(no_project_file(&missing.dir));
    }
    if let Some(missing) = e.downcast_ref::<NoProjectFile>() {
        return Some(no_project_file(&missing.dir));
    }
    if let Some(invalid) = e.downcast_ref::<crate::ProjectFileInvalid>() {
        return invalid_project_file(&invalid.error);
    }
    if let Some(invalid) = e.downcast_ref::<crate::SpecFileInvalid>() {
        return invalid_project_file(&invalid.error);
    }
    if let Some(invalid) = e.downcast_ref::<crate::task::TaskFileInvalid>() {
        return invalid_project_file(&invalid.error);
    }
    if let Some(refused) = e.downcast_ref::<crate::DaemonCreateRefusal>() {
        return refused.problem();
    }
    // gominimal/minimal#4258: a name that breaks a naming rule reads the
    // same from `min box rename` as from `min session start --name`.
    if let Some(refused) = e.downcast_ref::<crate::BoxRenameRefusal>() {
        return crate::cmd::name_rule_problem(refused.message());
    }
    if let Some(held) = e.downcast_ref::<crate::StartNameHeld>() {
        return Some(held.problem());
    }
    if let Some(timed_out) = e.downcast_ref::<crate::BoxTimedOut>() {
        return timed_out.problem();
    }
    if let Some(refused) = e.downcast_ref::<crate::task::RunLifetimeRefused>() {
        return refused.problem();
    }
    if let Some(refused) = e.downcast_ref::<crate::BoxAddressRefusal>() {
        return refused.problem();
    }
    if let Some(refused) = e.downcast_ref::<crate::BoxAttachRefusal>() {
        return refused.problem();
    }
    if let Some(refused) = e.downcast_ref::<crate::BoxExecRefusal>() {
        return refused.problem();
    }
    if let Some(exists) = e.downcast_ref::<crate::InitFileExists>() {
        return Some(exists.problem());
    }
    None
}

/// The error of `min add` and `min update`: the build context's error as
/// its text, as before, except a [`NoProjectFile`], which stays itself so
/// [`problem_for`] finds it, and an `io::Error`, which stays itself so a
/// closed stdout ends the run with 141. Its `Display` is the same either
/// way.
#[must_use]
pub fn from_mctx(e: mctx::Error) -> anyhow::Error {
    match e {
        // A write to a closed stdout stays an `io::Error`, so the run ends
        // quietly with 141.
        mctx::Error::Other(inner)
            if inner.is::<NoProjectFile>() || inner.is::<std::io::Error>() =>
        {
            inner
        }
        e => anyhow::anyhow!("{e}"),
    }
}

/// A project folder with no `minimal.toml` in it or above it, for a
/// command that does not end with the not-found exit code. Its `Display`
/// is the text the command gave before the person's text was written, so
/// the `-o json` error object keeps it.
#[derive(Debug)]
pub struct NoProjectFile {
    /// The folder the search started from.
    pub dir: std::path::PathBuf,
    /// The refusal's `Display`.
    pub message: String,
}

impl std::fmt::Display for NoProjectFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for NoProjectFile {}

/// The folder a command looked for its `minimal.toml` from, so the text of
/// a problem with that file names the file by its path. Set where a start
/// or a task run reads the file.
static PROJECT_DIR: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

/// Notes the folder this run looks for its `minimal.toml` from.
pub fn note_project_dir(dir: &std::path::Path) {
    *PROJECT_DIR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(dir.to_path_buf());
}

/// The task this run runs, and whether its host is a VM host, for the
/// text of a refusal that names the task.
static TASK_RUN: std::sync::Mutex<Option<(String, bool)>> = std::sync::Mutex::new(None);

/// Notes that this run is `min task run <task>`, on a VM host or not.
pub fn note_task_run(task: &str, vm_host: bool) {
    *TASK_RUN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((task.to_owned(), vm_host));
}

/// The task this run runs on a VM host, when it is a task run there.
#[must_use]
pub(crate) fn task_run_on_vm_host() -> Option<String> {
    TASK_RUN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .and_then(|(task, vm_host)| vm_host.then(|| task.clone()))
}

/// The project's `minimal.toml` as a problem names it: its whole path, with
/// the home folder as `~`, or the bare file name when no folder was noted or
/// no file is found from it. A command that noted the folder it runs in as
/// `.` names the file by the same whole path as one that noted it in full.
#[must_use]
pub fn project_file_shown() -> String {
    let dir = PROJECT_DIR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    dir.and_then(|dir| crate::cmd::located_mfile(&dir))
        .map_or_else(
            || mfile::MFILE_NAME.to_owned(),
            |file| shown_project_file(&file),
        )
}

/// `file` by its whole path, with the home folder as `~`.
fn shown_project_file(file: &std::path::Path) -> String {
    let file = std::path::absolute(file).unwrap_or_else(|_| file.to_path_buf());
    printable(&crate::human_output::shown_path(&file))
}

/// The one text for a folder with no `minimal.toml` in it or above it.
#[must_use]
pub fn no_project_file(dir: &std::path::Path) -> Problem {
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    Problem::new(format!(
        "No {file} in {dir} or any folder above it.",
        file = mfile::MFILE_NAME,
        dir = printable(&crate::human_output::shown_path(&dir)),
    ))
    .then("min init", "create one here")
}

/// The one text for a project `minimal.toml` that the command cannot use.
/// It opens with the file's path, and the cause names the table and the key
/// where it knows them. `None` for a refusal that a loadout or a flag
/// causes: its own text names the loadout or the flag, not the file.
#[must_use]
pub fn invalid_project_file(error: &mfile::Error) -> Option<Problem> {
    if !error.is_in_project_file() {
        return None;
    }
    if let Some(problem) = misplaced_setting(error) {
        return Some(problem);
    }
    // A cause that names the file first is not given the name twice. A
    // TOML syntax error carries an excerpt and a caret on the lines after
    // its first: they print as they are, after the `error:` line.
    let cause = error.to_string();
    let mut lines = cause.lines();
    let first = lines.next().unwrap_or_default().trim_end().to_owned();
    let detail: Vec<String> = lines.map(str::to_owned).collect();
    let file = project_file_shown();
    // A cause that opens with the file, by any path, names it once.
    let named = first
        .split_once(": ")
        .filter(|(head, _)| head.ends_with(mfile::MFILE_NAME) && !head.contains(' '))
        .map(|(_, rest)| rest.to_owned());
    let first = match named {
        Some(rest) => format!("{file}: {rest}"),
        None => first.strip_prefix(mfile::MFILE_NAME).map_or_else(
            || format!("{file}: {first}"),
            |rest| format!("{file}{rest}"),
        ),
    };
    Some(Problem::new(first).with_detail(detail))
}

/// The keys of a `[network]` table, which an entry sets under `network`.
const NETWORK_KEYS: &[&str] = &["mode", "ingress", "egress", "uses"];

/// The person's text for a key of an entry table in the project's
/// `minimal.toml` that is not a box setting: the file and the table, the
/// key, and for a key of `[network]` set one level too high, where it
/// belongs with its value. `None` for any other error.
fn misplaced_setting(error: &mfile::Error) -> Option<Problem> {
    let mfile::Error::InvalidSpecKey {
        key,
        layer,
        problem: mfile::SpecKeyProblem::Unknown,
        in_project_file: true,
    } = error
    else {
        return None;
    };
    let in_file = format!("in {}", mfile::MFILE_NAME);
    let table = layer
        .strip_prefix('`')
        .and_then(|rest| rest.split_once('`'))
        .filter(|(table, rest)| table.starts_with('[') && rest.trim() == in_file)
        .map(|(table, _)| table.to_owned())?;
    let file = project_file_shown();
    let shown_key = printable(key);
    if !NETWORK_KEYS.contains(&key.as_str()) {
        return Some(Problem::new(format!(
            "{file}, {table}: {shown_key} isn't a box setting. Remove it or correct its name."
        )));
    }
    let value = written_value(&table, key).unwrap_or_else(|| "…".to_owned());
    Some(
        Problem::new(format!(
            "{file}, {table}: {shown_key} isn't a box setting here. It belongs under [network]:"
        ))
        .with_detail([format!("    network.{shown_key} = {}", printable(&value))]),
    )
}

/// The value `key` has in `table`, such as `[sessions.default]`, of the
/// project's `minimal.toml`, as TOML writes it.
fn written_value(table: &str, key: &str) -> Option<String> {
    let dir = PROJECT_DIR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()?;
    let path = crate::cmd::located_mfile(&dir)?;
    let doc: toml::Table = std::fs::read_to_string(path).ok()?.parse().ok()?;
    let mut at = &doc;
    for part in table
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split('.')
    {
        at = at.get(part)?.as_table()?;
    }
    Some(at.get(key)?.to_string())
}

/// What a lookup in `minimal.toml` did not find: an entry, a session
/// entry or a task.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Lookup {
    /// The kind, singular: `entry`.
    pub one: &'static str,
    /// The kind, plural: `entries`.
    pub many: &'static str,
    /// The `min init` flag that adds one, such as `--task`, when the file
    /// declares none.
    pub init_flag: Option<&'static str>,
}

/// The most names a refusal lists before `…`.
const LISTED_NAMES: usize = 6;

/// The one text for a name that `minimal.toml` does not declare (an
/// entry, a session entry or a task): it names the file, and lists what
/// the file does declare on the line under it.
pub(crate) fn not_declared(lookup: Lookup, name: &str, declared: &[String]) -> Problem {
    let name = printable(name);
    let file = project_file_shown();
    if declared.is_empty() {
        let problem = Problem::new(format!("{file} has no {many} yet.", many = lookup.many));
        return match lookup.init_flag {
            Some(flag) => problem.then(format!("min init {flag} <name>"), "add one"),
            None => problem,
        };
    }
    let mut list = declared
        .iter()
        .take(LISTED_NAMES)
        .map(|n| printable(n))
        .collect::<Vec<_>>();
    if declared.len() > LISTED_NAMES {
        list.push("…".to_owned());
    }
    let mut many = lookup.many.to_owned();
    if let Some(first) = many.get(..1) {
        many.replace_range(..1, &first.to_uppercase());
    }
    Problem::new(format!(
        "{file} has no {one} named {name}.",
        one = lookup.one
    ))
    .with_detail([format!("  {many}: {}", list.join(", "))])
}

/// `text` with each control character escaped, so a name from an
/// untrusted `minimal.toml` cannot move the cursor or fake a line.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::human_output::Style;

    // #4006 review: `min update | head -c0` ends quietly. The closed
    // stdout's error keeps its type through the build context's error.
    #[test]
    fn human_errors_from_mctx_keeps_a_broken_pipe() {
        let e = from_mctx(mctx::Error::Other(anyhow::Error::new(
            std::io::Error::from(std::io::ErrorKind::BrokenPipe),
        )));
        assert_eq!(
            e.downcast_ref::<std::io::Error>().map(std::io::Error::kind),
            Some(std::io::ErrorKind::BrokenPipe)
        );
    }

    #[test]
    fn human_errors_no_project_file_names_min_init() {
        let text = no_project_file(std::path::Path::new("/srv/notes")).render(Style::plain());
        assert_eq!(
            text,
            "error: No minimal.toml in /srv/notes or any folder above it.\n\
             \x20 → min init    create one here\n"
        );
    }

    // #4006 review: a TOML syntax error keeps its excerpt and caret on
    // lines of their own, under the `error:` line.
    #[test]
    fn human_errors_toml_syntax_error_keeps_its_layout() {
        let error = mfile::File::from_toml_bytes(b"[tasks.t]\necho = \n")
            .expect_err("the file does not parse");
        let text = invalid_project_file(&error)
            .expect("the project's own file")
            .render(Style::plain());
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.len() > 2, "{text}");
        assert!(lines[0].starts_with("error: minimal.toml"), "{text}");
        assert!(!text.contains("\\n"), "{text}");
        assert!(lines.iter().any(|line| line.contains('^')), "{text}");
    }

    #[test]
    fn human_errors_not_declared_lists_the_file_and_its_names() {
        let task = Lookup {
            one: "task",
            many: "tasks",
            init_flag: Some("--task"),
        };
        assert_eq!(
            not_declared(task, "c", &["a".into(), "job".into()]).render(Style::plain()),
            "error: minimal.toml has no task named c.\n  Tasks: a, job\n"
        );
        assert_eq!(
            not_declared(task, "c", &[]).render(Style::plain()),
            "error: minimal.toml has no tasks yet.\n\
             \x20 → min init --task <name>    add one\n"
        );
        let many: Vec<String> = [
            "args",
            "build",
            "echo-stdin",
            "fail",
            "greet",
            "interleave",
            "w1",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(
            not_declared(task, "nosuch", &many).render(Style::plain()),
            "error: minimal.toml has no task named nosuch.\n\
             \x20 Tasks: args, build, echo-stdin, fail, greet, interleave, …\n"
        );
        let session = Lookup {
            one: "session entry",
            many: "session entries",
            init_flag: Some("--session"),
        };
        assert_eq!(
            not_declared(session, "x\u{1b}", &["default".into()]).render(Style::plain()),
            "error: minimal.toml has no session entry named x\\u{1b}.\n  Session entries: default\n"
        );
    }

    /// gominimal/minimal#4258: `min box rename` to a reserved name says it
    /// in the words `min session start --name` uses.
    #[test]
    fn rename_to_a_reserved_name_reads_as_a_start_does() {
        let refused = anyhow::Error::new(crate::BoxRenameRefusal {
            message: "Cannot name a box `self`: the name `self` is reserved. Choose another name."
                .to_owned(),
            exit_code: crate::BoxRenameRefusal::NAME_RULE_EXIT_CODE,
        });
        assert_eq!(
            super::problem_for(&refused)
                .expect("a naming-rule refusal has its own text")
                .render(Style::plain()),
            "error: self can't be a box name: the name self is reserved.\n"
        );
        // The JSON message stays the daemon's text.
        assert_eq!(
            refused.to_string(),
            "Cannot name a box `self`: the name `self` is reserved. Choose another name."
        );
    }

    /// gominimal/minimal#4258: one path form for the project file, so the
    /// unsupported Box Type refusal (BOX-063) names it the same way from
    /// `min box spec`, which notes the folder as `.`, and from `min box
    /// start`, which notes it in full.
    #[test]
    fn project_file_is_shown_by_its_whole_path() {
        let cwd = std::env::current_dir().expect("a working folder");
        let whole = crate::human_output::shown_path(&cwd.join(mfile::MFILE_NAME));
        assert_eq!(
            super::shown_project_file(std::path::Path::new("./minimal.toml")),
            whole
        );
        assert_eq!(
            super::shown_project_file(&cwd.join(mfile::MFILE_NAME)),
            whole
        );
    }
}
