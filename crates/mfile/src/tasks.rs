use super::{EnvPatches, EnvVarValue, StrOrList};
use args::ArgsSpec;
use std::collections::{BTreeMap, HashMap};

/// A task, defined in a `[tasks.<task_name>]` section of [File].
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Task {
    /// Indicates that this task should share durable state with other tasks with the same key.
    #[serde(default)]
    pub state_key: Option<String>,
    /// Removed feature: emits warning if set.
    #[serde(default)]
    pub profile: Option<String>,

    /// What to do when the task runs.
    #[serde(flatten)]
    pub action: TaskAction,
    /// A description to show in `minimal status`.
    #[serde(default)]
    pub description: Option<String>,

    /// Additional packages to be present in the sandbox this task executes in.
    #[serde(default)]
    pub packages: Vec<String>,
    /// Environment variables to set on the process this task launches.
    ///
    /// Ordered, like the patch tables next to it (#1319): these are
    /// iterated to build a sandbox environment and to report the first
    /// unresolvable `inherit`, so hash order would let the same
    /// declaration name a different variable in its error from run to
    /// run. Var names are `Ord`, so ordering by them costs nothing.
    ///
    /// Read from `env_vars` only (BOX-205). A `vars` key stays in
    /// [`Task::extra`], where the expansion refuses it (BOX-206).
    #[serde(default, rename = "env_vars")]
    pub vars: BTreeMap<String, EnvVarValue>,
    /// Files/directories to be patched into the sandbox this task executes in.
    #[serde(default, alias = "patches")]
    pub patch: EnvPatches,

    /// Whether to use the current working directory of the invocation, instead
    /// of the default which is the directory containing the minimal file.
    #[serde(default)]
    pub inherit_cwd: bool,

    /// Whether the task expects a TTY, such as TUI applications.
    #[serde(default)]
    pub interactive: bool,

    /// Typed schema of named arguments this task accepts.
    #[serde(default)]
    pub args: ArgsSpec,

    /// Any fields which are not understood by this version of minimal.
    #[serde(flatten)]
    pub extra: HashMap<String, toml::Value>,
}

impl Task {
    /// Refuses a task that sets `interactive = true`: interactive work is a
    /// session's (BOX-054).
    ///
    /// # Errors
    ///
    /// [`crate::Error::InteractiveTask`], which exits 3 and names the
    /// `[sessions.<name>]` entry to declare instead.
    pub fn refuse_interactive(&self, table: &'static str, name: &str) -> Result<(), crate::Error> {
        if self.interactive {
            return Err(crate::Error::InteractiveTask {
                table,
                name: name.to_owned(),
            });
        }
        Ok(())
    }

    /// Returns a clone of this task with all action strings mapped through `f`,
    /// enabling interpolation of task parameters (e.g. nickel `%{name}` expansion).
    pub fn map_exec_strings<E>(
        &self,
        mut f: impl FnMut(&str) -> Result<String, E>,
    ) -> Result<Task, E> {
        let action = match &self.action {
            TaskAction::Exec(StrOrList::Single(s)) => TaskAction::Exec(StrOrList::Single(f(s)?)),
            TaskAction::Exec(StrOrList::Multiple(v)) => TaskAction::Exec(StrOrList::Multiple(
                v.iter().map(|s| f(s)).collect::<Result<Vec<_>, _>>()?,
            )),
            TaskAction::Bash(cmd) => TaskAction::Bash(f(cmd)?),
            TaskAction::Echo(s) => TaskAction::Echo(f(s)?),
            TaskAction::CmdCmd(argv) => {
                TaskAction::CmdCmd(argv.iter().map(|s| f(s)).collect::<Result<Vec<_>, _>>()?)
            }
        };
        Ok(Task {
            action,
            ..self.clone()
        })
    }

    /// Returns the determined executable & argv, if the action this task encodes is one that
    /// does not need an execution to determine. The returned strings may still contain string
    /// interpolations that need to be resolved.
    ///
    /// If a command is invoked by name (i.e. not an absolute path nor a local ./), it is mapped
    /// to an absolute path out of /bin. An empty program stays empty, so a caller can refuse it.
    ///
    /// i.e. returns None when action is [TaskAction::CmdCmd], and a value otherwise.
    pub fn exec_and_args(&self) -> Option<(String, Vec<String>)> {
        let maybe_make_abs = |exec: &str| -> String {
            if !(exec.is_empty() || exec.starts_with("/") || exec.starts_with("./")) {
                format!("/bin/{}", exec)
            } else {
                exec.to_string()
            }
        };

        match &self.action {
            TaskAction::Exec(StrOrList::Single(s)) => Some({
                let mut cmd = shlex::Shlex::new(s.trim());
                match cmd.next() {
                    Some(exec) => (maybe_make_abs(&exec), cmd.collect()),
                    // No tokens (empty, whitespace, or comment-only exec
                    // string): same shape as the empty Multiple arm below.
                    None => ("".to_string(), vec![]),
                }
            }),
            TaskAction::Exec(StrOrList::Multiple(v)) => Some(match v.len() {
                0 => ("".to_string(), vec![]),
                1 => (maybe_make_abs(&v[0]), vec![]),
                _ => (maybe_make_abs(&v[0]), v[1..].to_vec()),
            }),
            TaskAction::Bash(cmd) => {
                Some(("/bin/bash".to_string(), vec!["-c".to_string(), cmd.clone()]))
            }
            TaskAction::Echo(s) => Some(("/bin/echo".to_string(), vec![s.clone()])),
            TaskAction::CmdCmd(_) => None,
        }
    }
}

/// The core action the task takes when it runs.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TaskAction {
    /// Executes the given program and arguments.
    Exec(StrOrList),
    /// Executes the given bash script.
    Bash(String),
    /// Execute the given program & arguments to generate the list
    /// of commands to run.
    ///
    /// The invoked program should return each command to run on stdout,
    /// one invocation per line.
    ///
    /// Not a key of `minimal.toml`: `cmdcmd` was removed from the task
    /// schema, and the load refuses a task that sets it. Only a stack's
    /// `build_cmds_cmd` makes this action, for the build task the stack
    /// provides.
    #[serde(skip_deserializing)]
    CmdCmd(Vec<String>),
    /// Echo's the given string.
    Echo(String),
}

impl Default for TaskAction {
    fn default() -> Self {
        TaskAction::Exec(StrOrList::Single(String::new()))
    }
}

/// One list of action keys, each paired with the `TaskAction` variant it
/// selects, generating both [TaskAction::KEYS] and [TaskAction::key]. The
/// `key` match is exhaustive, so a `TaskAction` variant missing from this
/// list fails to compile — the list cannot go stale and silently stop a
/// second action key from being refused. A variant after `internal:` is no
/// key of the file, so it is not in [TaskAction::KEYS].
macro_rules! action_keys {
    (
        $($variant:ident => $key:literal),* ;
        internal: $($internal:ident => $internal_key:literal),* $(,)?
    ) => {
        impl TaskAction {
            /// The `[tasks.<name>]` keys that each select an action. A task
            /// sets exactly one; serde takes one as [Task::action] and
            /// leaves any other in [Task::extra].
            pub const KEYS: &[&'static str] = &[$($key),*];

            /// The `[tasks.<name>]` key this action was set with.
            pub fn key(&self) -> &'static str {
                match self {
                    $(TaskAction::$variant(..) => $key,)*
                    $(TaskAction::$internal(..) => $internal_key,)*
                }
            }
        }
    };
}

action_keys! {
    Exec => "exec",
    Bash => "bash",
    Echo => "echo";
    internal: CmdCmd => "cmdcmd",
}

impl TaskAction {
    /// Constructs a [TaskAction] that represents the execve of the given string.
    pub fn exec_from_str(s: &str) -> Self {
        Self::Exec(StrOrList::Single(s.to_string()))
    }

    /// Returns the text to emit if this is an [TaskAction::Echo], else `None`.
    ///
    /// Callers that can service an echo without a sandbox (the ssh and
    /// env-socket `min run` paths) branch on this to short-circuit the
    /// package/graph machinery entirely. The returned string may still
    /// contain interpolations that need resolving.
    pub fn as_echo(&self) -> Option<&str> {
        match self {
            TaskAction::Echo(s) => Some(s),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use indoc::indoc;

    /// An exec string with no tokens (empty or whitespace-only) must resolve
    /// like the empty Multiple form, not panic.
    #[test]
    fn exec_str_empty_does_not_panic() {
        for raw in ["exec = \"\"", "exec = \"   \""] {
            let t: Task = toml::from_str(raw).unwrap();
            assert_eq!(t.exec_and_args(), Some(("".to_string(), vec![])));
        }
    }

    /// An empty first word is an empty program, not `/bin/`, and a named
    /// program still resolves out of `/bin`.
    #[test]
    fn exec_empty_first_word_stays_empty() {
        for raw in ["exec = [\"\"]", "exec = [\"\", \"x\"]", "exec = \"'' x\""] {
            let t: Task = toml::from_str(raw).unwrap();
            let (program, _) = t.exec_and_args().unwrap();
            assert_eq!(program, "", "{raw}");
        }
        let t: Task = toml::from_str("exec = [\"true\"]").unwrap();
        assert_eq!(t.exec_and_args(), Some(("/bin/true".to_string(), vec![])));
    }

    #[test]
    fn exec_str() {
        let t: Task = toml::from_str(indoc! {
            r#"
            exec = "go test ./..."
            "#
        })
        .unwrap();
        assert_eq!(
            t.exec_and_args(),
            Some((
                "/bin/go".to_string(),
                vec!["test".to_string(), "./...".to_string()]
            ))
        );
    }
    #[test]
    fn exec_list() {
        let t: Task = toml::from_str(indoc! {
            r#"
            exec = ["go", "test", "./..."]
            "#
        })
        .unwrap();
        assert_eq!(
            t.exec_and_args(),
            Some((
                "/bin/go".to_string(),
                vec!["test".to_string(), "./...".to_string()]
            ))
        );
    }

    #[test]
    fn bash_str() {
        let t: Task = toml::from_str(indoc! {
            r#"
            bash = "go test ./... || echo failed"
            "#
        })
        .unwrap();
        assert_eq!(
            t.exec_and_args(),
            Some((
                "/bin/bash".to_string(),
                vec!["-c".to_string(), "go test ./... || echo failed".to_string()]
            ))
        );
    }

    #[test]
    fn echo_str() {
        let t: Task = toml::from_str(indoc! {
            r#"
            echo = "hello world"
            "#
        })
        .unwrap();
        assert_eq!(t.action, TaskAction::Echo("hello world".to_string()));
        assert_eq!(t.action.as_echo(), Some("hello world"));
    }

    #[test]
    fn map_exec_strings_exec() {
        let t: Task = toml::from_str(indoc! {
            r#"
            exec = "go test ./pkg"
            "#
        })
        .unwrap();
        let t2 = t
            .map_exec_strings(|s| Ok::<_, ()>(s.to_uppercase()))
            .unwrap();
        assert_eq!(
            t2.action,
            TaskAction::Exec(StrOrList::Single("GO TEST ./PKG".to_string()))
        );
    }

    #[test]
    fn inherit_env_var() {
        let t: Task = toml::from_str(indoc! {
            r#"
            env_vars.my_var = { inherit = true }
            exec = ["go", "test", "./..."]
            "#
        })
        .unwrap();
        assert_eq!(t.vars.get("my_var"), Some(&EnvVarValue::Inherit),);
    }

    // BOX-054: a task that sets `interactive = true` fails with exit 3 and
    // names the `[sessions.*]` entry to declare instead.
    #[test]
    fn interactive_task_exit3_names_session() {
        let err = crate::File::from_toml_bytes(
            indoc! {r#"
            [tasks.shell]
            interactive = true
            exec = "bash -l"
            "#}
            .as_bytes(),
        )
        .and_then(|f| f.validate().map(|()| f))
        .expect_err("an interactive task is refused");
        assert_eq!(err.exit_code(), Some(3), "{err}");
        assert_eq!(
            err.to_string(),
            "`[tasks.shell]` in minimal.toml sets `interactive = true`, and a \
             task cannot be interactive. Declare the entry as `[sessions.shell]` \
             instead."
        );

        let t: Task = toml::from_str("exec = \"bash\"\ninteractive = false").unwrap();
        t.refuse_interactive("tasks", "shell")
            .expect("a task that is not interactive");

        // The project's own file is refused from disk too. The package
        // graph reads the same file as a layer: the default package
        // repository declares interactive tasks, and the user cannot fix
        // that file, so the graph load reads it.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(crate::MFILE_NAME),
            "[tasks.shell]\ninteractive = true\nexec = \"bash -l\"\n",
        )
        .unwrap();
        let err = crate::File::from_dir(dir.path()).expect_err("the project file is refused");
        assert_eq!(err.exit_code(), Some(3), "{err}");
        let layer = crate::File::from_dir_for_graph(dir.path()).expect("a graph layer reads");
        assert!(layer.tasks["shell"].interactive);
    }

    /// Tests the interpolation path used by task_invocations when parsed_args is Some:
    /// parse args → build VarCtx → map_exec_strings.
    #[test]
    fn map_exec_strings_with_parsed_args() {
        let t: Task = toml::from_str(indoc! {
            r#"
            exec = "echo %{greeting} %{name}"
            args.greeting = "string"
            args.name = "string"
            "#
        })
        .unwrap();

        let parsed = t.args.parse("--greeting hello --name world").unwrap();
        let var_ctx = common::ncl_eval::VarCtx::from_iter(
            parsed.iter().map(|(k, v)| (k.as_str(), v.clone())),
        );
        let t2 = t
            .map_exec_strings(|s| {
                var_ctx
                    .eval_string(s)
                    .map_err(|e| format!("nickel eval failed: {:?}", e))
            })
            .unwrap();
        assert_eq!(
            t2.action,
            TaskAction::Exec(StrOrList::Single("echo hello world".to_string()))
        );
    }
}
