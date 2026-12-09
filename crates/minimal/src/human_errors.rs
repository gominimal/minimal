//! The text a failed run prints for a person, in the `error:` shape of the
//! style guide (`docs/reference/cli-output.md`, rule 4): one sentence that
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
    if let Some(exists) = e.downcast_ref::<crate::InitFileExists>() {
        return Some(exists.problem());
    }
    None
}

/// The error of `min add` and `min update`: the build context's error as
/// its text, as before, except a [`NoProjectFile`], which stays itself so
/// [`problem_for`] finds it. Its `Display` is the same either way.
#[must_use]
pub fn from_mctx(e: mctx::Error) -> anyhow::Error {
    match e {
        mctx::Error::Other(inner) if inner.is::<NoProjectFile>() => inner,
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

/// The one text for a folder with no `minimal.toml` in it or above it.
#[must_use]
pub fn no_project_file(dir: &std::path::Path) -> Problem {
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    Problem::new(format!(
        "no {file} in {dir} or a folder above it",
        file = mfile::MFILE_NAME,
        dir = printable(&dir.display().to_string()),
    ))
    .then("min init", format!("create a {} here", mfile::MFILE_NAME))
    .then("min -C <dir> <args>", "use the project in <dir>")
}

/// The one text for a project `minimal.toml` that the command cannot use.
/// It opens with the file, and the cause names the table and the key
/// where it knows them. `None` for a refusal that a loadout or a flag
/// causes: its own text names the loadout or the flag, not the file.
#[must_use]
pub fn invalid_project_file(error: &mfile::Error) -> Option<Problem> {
    if !error.is_in_project_file() {
        return None;
    }
    // A cause that names the file first is not given the name twice.
    let cause = error.to_string();
    Some(if cause.starts_with(mfile::MFILE_NAME) {
        Problem::new(cause)
    } else {
        Problem::new(format!("{}: {cause}", mfile::MFILE_NAME))
    })
}

/// What a lookup in `minimal.toml` did not find: an entry, a session
/// entry or a task.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Lookup {
    /// The kind, singular: `entry`.
    pub one: &'static str,
    /// The kind, plural: `entries`.
    pub many: &'static str,
    /// The command that takes one, such as `min box start`.
    pub command: &'static str,
    /// What the command does with one, such as `start`.
    pub does: &'static str,
    /// The `--type` that `min init <name>` adds one of, when the file
    /// declares none.
    pub init_type: Option<&'static str>,
}

/// The one text for a name that `minimal.toml` does not declare (an
/// entry, a session entry or a task): it names the file and lists what
/// the file does declare.
pub(crate) fn not_declared(lookup: Lookup, name: &str, declared: &[String]) -> Problem {
    let name = printable(name);
    let file = mfile::MFILE_NAME;
    if declared.is_empty() {
        let problem = Problem::new(format!(
            "{file} has no {one} named {name}, and declares no {many}",
            one = lookup.one,
            many = lookup.many,
        ));
        return match lookup.init_type {
            Some(init_type) => problem.then(
                format!("min init {name} --type {init_type}"),
                format!("add the {} {name} to {file}", lookup.one),
            ),
            None => problem,
        };
    }
    let list = declared
        .iter()
        .map(|n| printable(n))
        .collect::<Vec<_>>()
        .join(", ");
    Problem::new(format!(
        "{file} has no {one} named {name} (its {many}: {list})",
        one = lookup.one,
        many = lookup.many,
    ))
    .then(
        format!("{} <{}>", lookup.command, lookup.one.replace(' ', "-")),
        format!("{} one of them", lookup.does),
    )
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

    #[test]
    fn human_errors_no_project_file_names_min_init_and_c() {
        let text = no_project_file(std::path::Path::new("/home/dev/notes")).render(Style::plain());
        assert_eq!(
            text,
            "error: no minimal.toml in /home/dev/notes or a folder above it\n\
             → min init             create a minimal.toml here\n\
             → min -C <dir> <args>  use the project in <dir>\n"
        );
    }

    #[test]
    fn human_errors_not_declared_lists_the_file_and_its_names() {
        let task = Lookup {
            one: "task",
            many: "tasks",
            command: "min task run",
            does: "run",
            init_type: Some("task"),
        };
        assert_eq!(
            not_declared(task, "c", &["a".into(), "job".into()]).render(Style::plain()),
            "error: minimal.toml has no task named c (its tasks: a, job)\n\
             → min task run <task>  run one of them\n"
        );
        assert_eq!(
            not_declared(task, "c", &[]).render(Style::plain()),
            "error: minimal.toml has no task named c, and declares no tasks\n\
             → min init c --type task  add the task c to minimal.toml\n"
        );
        let session = Lookup {
            one: "session entry",
            many: "session entries",
            command: "min session start",
            does: "start",
            init_type: None,
        };
        assert_eq!(
            not_declared(session, "x\u{1b}", &["default".into()]).render(Style::plain()),
            "error: minimal.toml has no session entry named x\\u{1b} (its session entries: default)\n\
             → min session start <session-entry>  start one of them\n"
        );
    }
}
