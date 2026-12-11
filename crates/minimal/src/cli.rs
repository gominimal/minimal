//! `clap` argument definitions for the `min` CLI.

use clap::{Args, Subcommand, ValueEnum};
// Re-exported so the crate-root glob (`pub use cli::*`) keeps `Parser` in scope
// for tests that call `Cli::try_parse_from`, exactly as the old single-module
// layout did.
pub(crate) use clap::Parser;
use clap_complete::Shell;
use std::path::PathBuf;

use crate::completion;
use crate::completions;
use crate::diag;

/// The top-level `min -h` and `min --help`, written by hand because clap
/// cannot group subcommands. Every visible top-level command appears in it
/// once, and it names no other command:
/// `top_level_help_names_every_visible_command` in `tests.rs` holds it to
/// that. `$computer` is the indented list under "This computer:", the one
/// part that changes with the `remote-access` feature. The options are
/// written out too, one line each, because clap's `{options}` prints the
/// long help for `--help` and the global options carry long help for the
/// subcommands. The same test holds the lines to the visible options.
macro_rules! top_level_help {
    ($computer:literal) => {
        concat!(
            "{about-with-newline}\n",
            "{usage-heading} {usage}\n",
            "\n",
            "Run min with no command to attach to a box of this\n",
            "project. With no box here, min attaches to your one\n",
            "other box or lets you pick one. With no box at all,\n",
            "it starts one. Without a terminal, it prints a report.\n",
            "\n",
            "Get started:\n",
            "  auth       Sign in to GitHub for your boxes\n",
            "  secret     Store the secrets that boxes use by name\n",
            "  init       Write minimal.toml for this project\n",
            "\n",
            "Work with boxes:\n",
            "  ls         List the boxes of every project\n",
            "  box        Create, inspect, stop and remove any box\n",
            "  session    Start, attach to and stop session boxes\n",
            "  task       Run the project's tasks, each in a box\n",
            "  loadout    List the loadouts that add your tools\n",
            "  net        Forward a box's ports to this computer\n",
            "  dash       Browse and manage boxes full screen\n",
            "\n",
            "Project:\n",
            "  add        Add a package to minimal.toml\n",
            "  update     Re-pin the registry to its latest commit\n",
            "  type       List the Box Types this project can use\n",
            "\n",
            "This computer:\n",
            $computer,
            "\n",
            "Options:\n",
            "  -C, --repo-dir <DIR>    Use DIR as the project\n",
            "      --provider <NAME>   One of: local, local-minvmd\n",
            "      --vm <NAME>         Use this named minvmd VM\n",
            "      --no-input          Fail instead of asking\n",
            "  -v, --verbose           Print the detail lines of a start\n",
            "  -h, --help              Print help\n",
            "  -V, --version           Print version\n",
            "\n",
            "Examples:\n",
            "  min auth login\n",
            "  min\n",
            "  min ls\n",
            "\n",
            "Docs: https://minimal.dev/docs",
        )
    };
}

/// The top-level help: see the `top_level_help` macro.
#[cfg(not(feature = "remote-access"))]
pub(crate) const TOP_LEVEL_HELP: &str = top_level_help!(
    "  host, provider, finalize-install, doctor,\n  bug, diag, dirs, version, completions\n"
);

/// The top-level help: see the `top_level_help` macro. This build has `min mesh`.
#[cfg(feature = "remote-access")]
pub(crate) const TOP_LEVEL_HELP: &str = top_level_help!(
    "  host, provider, finalize-install, doctor,\n  bug, diag, dirs, version, completions,\n  mesh\n"
);

/// One group of verbs in a noun's help (gominimal/minimal#4006): its
/// heading, whether each verb gets a line with its one-line help or the
/// verbs share one line, and the verbs.
pub(crate) type VerbGroup = (&'static str, bool, &'static [&'static str]);

/// The verbs of `min box`, in the groups its help lists them under
/// (gominimal/minimal#4006). A test holds the groups to the visible verbs.
pub(crate) const BOX_VERB_GROUPS: &[VerbGroup] = &[
    ("Create and use", true, &["start", "attach", "exec", "run"]),
    (
        "Look",
        false,
        &["list", "show", "logs", "events", "spec", "audit", "wait"],
    ),
    (
        "Change",
        false,
        &["stop", "resume", "restart", "rename", "cp"],
    ),
    ("Clean up", false, &["rm", "prune"]),
];

/// The verbs of `min session`, in the groups its help lists them under.
pub(crate) const SESSION_VERB_GROUPS: &[VerbGroup] = &[
    ("Create and use", true, &["start", "attach"]),
    ("Look", false, &["list", "logs"]),
    ("Change", false, &["stop"]),
    ("Clean up", false, &["rm"]),
];

/// `min box --help` and `min session --help` list their verbs in groups
/// (gominimal/minimal#4006): the verbs that make and enter a box each
/// with its own one-line help, so the lines cannot drift from the verbs'
/// help, and the rest of each group on one line. Every other command
/// keeps clap's layout.
fn grouped_verb_help(cmd: clap::Command) -> clap::Command {
    let groups = match cmd.get_name() {
        "box" => BOX_VERB_GROUPS,
        "session" => SESSION_VERB_GROUPS,
        _ => return cmd,
    };
    let width = groups
        .iter()
        .filter(|(_, detailed, _)| *detailed)
        .flat_map(|(_, _, verbs)| verbs.iter())
        .map(|verb| verb.len())
        .max()
        .unwrap_or(0);
    let mut verbs = String::new();
    for (heading, detailed, names) in groups {
        verbs.push_str(&format!("{heading}:\n"));
        if *detailed {
            for name in *names {
                let about = cmd
                    .find_subcommand(name)
                    .and_then(clap::Command::get_about)
                    .map(ToString::to_string)
                    .unwrap_or_default();
                verbs.push_str(&format!("  {name:<width$}  {about}\n"));
            }
        } else {
            verbs.push_str(&format!("  {}\n", names.join("  ")));
        }
    }
    // `{all-args}` would list the verbs a second time, so the options come
    // from `{options}`, which lists the global options with -h.
    cmd.help_template(format!(
        "{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{verbs}\nOptions:\n{{options}}{{after-help}}"
    ))
}

#[derive(Parser)]
#[command(name = "min", version = version::VERSION, long_version = version::LONG_VERSION)]
#[command(about = "min runs your coding agent in a box on this computer.")]
#[command(help_template = TOP_LEVEL_HELP)]
#[command(subcommand_required = false, max_term_width = 100)]
#[command(mut_subcommands(grouped_verb_help))]
pub struct Cli {
    // Optional: a bare `min` (no subcommand) routes into a session in a
    // terminal, and prints a read-only state report otherwise — see
    // `cmd_bare`. Keeps every named subcommand reachable unchanged when one
    // is supplied.
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub global_args: GlobalArgs,
}

/// A retired word: a verb, refused where `min` expects a command, or a
/// flag, refused by the command it was given to.
enum Retired {
    /// A verb, by its spelling.
    Verb(&'static str),
    /// A long flag, by its name without `--`.
    Flag(&'static str),
}

/// Retired spellings (BCLI-042, `ssh-forward`), each with the command path
/// where it was written, by the commands' own names, and the tip naming
/// what replaced it. The parser still refuses each one as an unknown
/// command or flag, with exit code 2, and runs nothing.
const RETIRED_COMMANDS: &[(&[&str], Retired, &str)] = &[
    (
        &[],
        Retired::Verb("ssh-forward"),
        "`min ssh-forward` was removed: forward a box port with \
         `min net forward <BOX> <LOCAL>:<PORT>`",
    ),
    (
        &[],
        Retired::Verb("stop"),
        "`min stop` was removed: stop a host with `min host stop <HOST>`, \
         and `min host list` prints the host names",
    ),
    (
        &["session"],
        Retired::Verb("activate"),
        // 0.7's `activate` attached only with `--attach`, and `min session
        // start` attaches unless `--detach` is given (BCLI-029).
        "`min session activate` was removed: start a session without attaching with \
         `min session start --detach`. For `min session activate --attach`, run \
         `min session start`",
    ),
    (
        &["session"],
        Retired::Verb("destroy"),
        "`min session destroy` was removed: remove a box with `min box rm --force <BOX>`",
    ),
    (
        &["session"],
        Retired::Verb("exec"),
        "`min session exec` was removed: run a command in a box with \
         `min box exec <BOX> -- <COMMAND>`",
    ),
    (
        &["session"],
        Retired::Verb("rename"),
        "`min session rename` was removed: rename a box with `min box rename <BOX> <NEW_NAME>`",
    ),
    (
        &["session"],
        Retired::Verb("policy"),
        "`min session policy` was removed: show a box's network policy with \
         `min box show <BOX> --network`",
    ),
    (
        &["session"],
        Retired::Verb("hooks"),
        "`min session hooks` was removed: show a box's spec, with its hooks, with \
         `min box spec <BOX>`",
    ),
    (
        &["session"],
        Retired::Verb("run"),
        "`min session run` was removed: run a task in a box of its own with \
         `min task run <TASK>`",
    ),
    (
        &["ls"],
        Retired::Flag("raw"),
        "`min ls --raw` was removed: list the boxes as JSON with `min ls -o json`",
    ),
    (
        &["session", "list"],
        Retired::Flag("raw"),
        "`min session list --raw` was removed: list the session boxes of every project as \
         JSON with `min session list --all -o json`",
    ),
    (
        // 0.7 had no `min task list`, so its `--raw` was never removed.
        &["task", "list"],
        Retired::Flag("raw"),
        "`min task list` takes no `--raw`: list the boxes as JSON with \
         `min task list -o json`",
    ),
    (
        &["task", "run"],
        Retired::Flag("path"),
        "`min task run --path` was removed: run the task in another project with \
         `min -C <DIR> task run <TASK>`",
    ),
    (
        &["box", "start"],
        Retired::Flag("new"),
        "`min box start --new` was removed: run `min box start <ENTRY>`, which makes a new \
         box when Minimal derives the box name. For an entry that writes its name, add \
         `--name <NAME>`",
    ),
    (
        &["session", "start"],
        Retired::Flag("new"),
        "`min session start --new` was removed: run `min session start <ENTRY>`, which makes \
         a new box when Minimal derives the box name. For an entry that writes its name, add \
         `--name <NAME>`",
    ),
];

/// The commands that `args`, the command line without the program name,
/// names, by their own names, and the first word after them that names no
/// command. Options and the values they take are skipped, so a value is
/// never read as a command.
fn command_path(args: &[String]) -> (Vec<String>, Option<String>) {
    use clap::CommandFactory as _;
    let mut command = Cli::command();
    command.build();
    let mut path = Vec::new();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            break;
        }
        // An option the command has: skip it, and its value when it takes
        // one as the next word. An option it does not have is where the
        // parser stops, so the path ends there.
        if word.len() > 1 && word.starts_with('-') {
            let found = if let Some(long) = word.strip_prefix("--") {
                let name = long.split('=').next().unwrap_or(long);
                command
                    .get_arguments()
                    .find(|arg| arg.get_long() == Some(name))
                    .map(|arg| (arg.get_action().takes_values(), !long.contains('=')))
            } else {
                let mut chars = word[1..].chars();
                let flag = chars.next();
                command
                    .get_arguments()
                    .find(|arg| arg.get_short() == flag)
                    .map(|arg| (arg.get_action().takes_values(), chars.next().is_none()))
            };
            let Some((takes_value, value_is_next)) = found else {
                return (path, None);
            };
            if takes_value && value_is_next {
                words.next();
            }
            continue;
        }
        let Some(sub) = command
            .get_subcommands()
            .find(|sub| sub.get_name() == word || sub.get_all_aliases().any(|alias| alias == word))
            .cloned()
        else {
            return (path, Some(word.clone()));
        };
        path.push(sub.get_name().to_owned());
        command = sub;
    }
    (path, None)
}

/// The tip for the retired spelling that `err` refuses in `args`, the
/// command line without the program name.
fn retired_tip(err: &clap::Error, args: &[String]) -> Option<&'static str> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let (path, next) = command_path(args);
    let matches = |at: &[&str]| path.iter().map(String::as_str).eq(at.iter().copied());
    match (
        err.kind(),
        err.get(ContextKind::InvalidSubcommand),
        err.get(ContextKind::InvalidArg),
    ) {
        (ErrorKind::InvalidSubcommand, Some(ContextValue::String(word)), _) => {
            // The refused verb is the first word that names no command.
            if next.as_deref() != Some(word.as_str()) {
                return None;
            }
            RETIRED_COMMANDS
                .iter()
                .find_map(|(at, retired, tip)| match retired {
                    Retired::Verb(verb) => (*verb == word && matches(at)).then_some(*tip),
                    Retired::Flag(_) => None,
                })
        }
        (ErrorKind::UnknownArgument, _, Some(ContextValue::String(arg))) => {
            let flag = arg.split('=').next().unwrap_or(arg).strip_prefix("--")?;
            RETIRED_COMMANDS
                .iter()
                .find_map(|(at, retired, tip)| match retired {
                    Retired::Flag(name) => (*name == flag && matches(at)).then_some(*tip),
                    Retired::Verb(_) => None,
                })
        }
        _ => None,
    }
}

/// Where the command word `arg` that the parser refused sits in `args`, for
/// a command whose words are `path` and that takes one
/// box before the command: the first word equal to `arg` after the path,
/// its options and the box. `min box exec web -t web` refuses the second
/// `web`, not the box (#4006 review).
fn refused_command_at(args: &[String], path: &[String], arg: &str) -> Option<usize> {
    let mut words_seen = 0;
    let mut box_seen = false;
    for (at, word) in args.iter().enumerate() {
        if word.starts_with('-') {
            continue;
        }
        // The command's own words, in order. A word between them is the
        // value of a global option, such as the folder of `-C`.
        if let Some(next) = path.get(words_seen) {
            if word == next {
                words_seen += 1;
            }
            continue;
        }
        if !box_seen {
            box_seen = true;
            continue;
        }
        if word == arg {
            return Some(at);
        }
    }
    None
}

/// A usage mistake that the parser refused, as one `error:` line and a
/// next step, in place of the parser's usage block: a command that is not
/// there, an option that is not there (`--path` gets `-C`, and a value for
/// the box's command gets the `--` that passes it on), one argument too
/// many, and two options that cannot go together. `None` for any other
/// refusal, and for a retired spelling, whose tip the parser's text
/// carries. The run still ends with exit 2.
#[must_use]
pub fn usage_problem(err: &clap::Error, args: &[String]) -> Option<crate::human_output::Problem> {
    use crate::human_output::Problem;
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if retired_tip(err, args).is_some() {
        return None;
    }
    let (path, _) = command_path(args);
    // A step is a command to paste: each word is quoted as the shell reads
    // it, so a folder with a space stays one argument (#4006 review).
    let named = |words: &[String]| {
        std::iter::once("min".to_owned())
            .chain(words.iter().map(|word| crate::cmd::shell_word(word)))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let command = named(&path);
    let help = (format!("{command} --help"), "show what it takes");
    let string = |kind| match err.get(kind) {
        Some(ContextValue::String(value)) => Some(value.clone()),
        Some(ContextValue::Strings(values)) => values.first().cloned(),
        _ => None,
    };
    let printable = |text: &str| crate::human_errors::printable(text);
    match err.kind() {
        ErrorKind::InvalidSubcommand => {
            let word = printable(&string(ContextKind::InvalidSubcommand)?);
            // The parser suggests by alias too; the person reads the name.
            let suggested = string(ContextKind::SuggestedSubcommand).and_then(|suggested| {
                use clap::CommandFactory as _;
                let mut at = Cli::command();
                for word in &path {
                    at = at.find_subcommand(word)?.clone();
                }
                at.get_subcommands()
                    .find(|sub| {
                        sub.get_name() == suggested
                            || sub.get_all_aliases().any(|alias| alias == suggested)
                    })
                    .map(|sub| sub.get_name().to_owned())
            });
            // At the top level the sentence is about the word; under a
            // command it names that command.
            let lead = if path.is_empty() {
                format!("No command {word}.")
            } else {
                format!("{command} has no command {word}.")
            };
            let problem = match suggested {
                Some(suggested) => Problem::new(format!("{lead} Did you mean {suggested}?")),
                None => Problem::new(lead),
            };
            Some(problem.then(format!("{command} --help"), "list the commands"))
        }
        ErrorKind::UnknownArgument => {
            let arg = string(ContextKind::InvalidArg)?;
            let shown = printable(&arg);
            // BCLI-042: the project folder is `-C`, before the command.
            if arg == "--path" || arg.starts_with("--path=") {
                let mut words = args.to_vec();
                let at = words.iter().position(|word| *word == arg)?;
                let dir = match arg.strip_prefix("--path=") {
                    Some(dir) => {
                        words.remove(at);
                        dir.to_owned()
                    }
                    None if at + 1 < words.len() => {
                        let dir = words.remove(at + 1);
                        words.remove(at);
                        dir
                    }
                    None => {
                        words.remove(at);
                        String::new()
                    }
                };
                let dir = if dir.is_empty() {
                    "<dir>".to_owned()
                } else {
                    crate::cmd::shell_word(&dir)
                };
                let rest = named(&words);
                let rest = rest.strip_prefix("min").unwrap_or(&rest);
                return Some(
                    Problem::new(format!(
                        "{command} has no --path option. -C before the command names the \
                         project folder."
                    ))
                    .then(
                        format!("min -C {dir}{rest}"),
                        "run it in the project in that folder",
                    ),
                );
            }
            if !arg.starts_with('-') {
                // A command that takes the box's command after `--`, such
                // as `min box exec <box> -- <command>`: the `--` is missing.
                if takes_last(&path)
                    && let Some(at) = refused_command_at(args, &path, &arg)
                {
                    let mut words = args.to_vec();
                    words.insert(at, "--".to_owned());
                    return Some(
                        Problem::new("Put -- before the command:")
                            .with_detail([format!("    {}", named(&words))]),
                    );
                }
                return Some(
                    Problem::new(format!("{command} got one argument too many: {shown}."))
                        .then(help.0, help.1),
                );
            }
            // The parser's tip to pass a value that looks like an option:
            // put `--` before it. Only a command that takes the box's
            // command after `--` passes a value on that way.
            let passes_on = takes_last(&path)
                && matches!(
                    err.get(ContextKind::Suggested),
                    Some(ContextValue::StyledStrs(tips))
                        if tips.iter().any(|tip| tip.to_string().contains("'-- "))
                );
            if passes_on && let Some(at) = args.iter().position(|word| *word == arg) {
                let mut words = args.to_vec();
                words.insert(at, "--".to_owned());
                return Some(
                    Problem::new(format!("{command} has no option {shown}."))
                        .then(named(&words), format!("pass {shown} on, after --"))
                        .then(help.0, help.1),
                );
            }
            let problem = match string(ContextKind::SuggestedArg) {
                Some(suggested) => Problem::new(format!(
                    "{command} has no option {shown}. Did you mean {}?",
                    printable(&suggested)
                )),
                None => Problem::new(format!("{command} has no option {shown}.")),
            };
            Some(problem.then(help.0, help.1))
        }
        ErrorKind::ArgumentConflict => {
            let first = printable(&string(ContextKind::InvalidArg)?);
            let problem = match string(ContextKind::PriorArg) {
                Some(prior) => Problem::new(format!(
                    "{first} and {} cannot be used together.",
                    printable(&prior)
                )),
                None => Problem::new(format!("{first} cannot be used with the other options.")),
            };
            Some(problem.then(help.0, help.1))
        }
        _ => None,
    }
}

/// Whether the command at `path` takes its last values after `--`, as
/// `min box exec <box> -- <command>` does.
fn takes_last(path: &[String]) -> bool {
    use clap::CommandFactory as _;
    let mut at = Cli::command();
    for word in path {
        match at.find_subcommand(word) {
            Some(sub) => at = sub.clone(),
            None => return false,
        }
    }
    at.get_positionals().any(clap::Arg::is_last_set)
}

/// Adds a tip naming the replacement when `err` refuses a retired verb or
/// flag in `args`, the command line without the program name. The parser
/// still refuses the spelling, with its usage and exit code 2; the tip says
/// where it went.
pub fn with_retired_command_hint(mut err: clap::Error, args: &[String]) -> clap::Error {
    use clap::error::{ContextKind, ContextValue};
    if let Some(tip) = retired_tip(&err, args) {
        err.insert(
            ContextKind::Suggested,
            ContextValue::StyledStrs(vec![tip.to_owned().into()]),
        );
    }
    err
}

#[derive(Subcommand)]
pub enum Command {
    /// List the boxes of every project
    ///
    /// min ls is the shortcut for min box list --all. It prints the boxes
    /// of every project, the current project's first. -o wide adds more
    /// columns, and a footer with each host's resources and the addresses
    /// that open box names on this computer.
    //
    // Deliberate exception to the `<noun> <verb>` convention (documented in
    // docs/reference/cli-min.md): `min ls` — the highest-traffic command in the
    // CLI — keeps this bare top-level form, as the daily shortcut for
    // `min box list --all`. It is not an alias of
    // `min session list`, which is `min box list` filtered to session boxes
    // (BCLI-030) and takes the `min box list` flags. Not an oversight — do
    // not remove it.
    #[command(after_long_help = "Examples:\n  min ls\n  min ls -o wide\n  min ls -o json")]
    Ls(LsArgs),
    // BCLI-042: no bare `min stop`. `min host stop` takes its place.
    /// Start, attach to and stop session boxes
    ///
    /// A session box is a box of the session Box Type. It has a terminal
    /// that you attach to. These verbs work only on session boxes. min box
    /// works on boxes of every Box Type.
    #[command(
        visible_alias = "sessions",
        after_long_help = "Examples:\n  min session start\n  min session list\n  min session stop <box>"
    )]
    Session(SessionArgs),
    /// List the loadouts that add your tools
    ///
    /// A loadout is a TOML file that adds packages, environment variables
    /// and patches to a box. min reads your loadouts from the loadouts
    /// directory in ~/.config/minimal, as NAME.toml or NAME/loadout.toml.
    /// --config-dir or $XDG_CONFIG_HOME moves that directory. min session
    /// start and min box start apply the loadouts you name with --loadout,
    /// else the ones that the default_loadouts key of the [loadouts] table
    /// in config.toml lists. With neither, min applies your loadout named
    /// default, when you have one. When you have no loadout, min writes a
    /// default loadout first, unless write_default = false is set in the
    /// [loadouts] table.
    #[command(
        visible_alias = "loadouts",
        after_long_help = "Examples:\n  min loadout list\n  min session start --loadout <name>"
    )]
    Loadout(LoadoutArgs),
    /// Run the project's tasks, each in a box
    ///
    /// A task is an entry in the [tasks] table of minimal.toml. Each min
    /// task run creates a box of the task Box Type. The box stays after the
    /// task ends, so you can read its output and its exit code.
    #[command(
        visible_alias = "tasks",
        after_long_help = "Examples:\n  min task run <task>\n  min task list\n  min task logs <box>"
    )]
    Task(TaskArgs),
    /// Forward a box's ports to this computer
    ///
    /// min net forward makes a service that runs in a box answer on
    /// localhost on this computer.
    #[command(
        after_long_help = "Examples:\n  min net forward <box> 8080:3000\n  min net forward <box> 0:3000"
    )]
    Net(NetArgs),
    /// Create, inspect, stop and remove any box
    ///
    /// These verbs work on boxes of every Box Type, such as session and
    /// task. Name a box by its name, its id or the start of its id, as min
    /// box list prints them.
    #[command(
        visible_alias = "boxes",
        after_long_help = "Examples:\n  min box list\n  min box show <box>\n  min box exec <box> -- ls"
    )]
    Box(BoxArgs),
    /// List, show and stop the hosts that run your boxes
    ///
    /// A host is one daemon on this computer that runs boxes. Each host
    /// belongs to a provider. The first host of the local provider is
    /// local0. The first host of the local-minvmd provider is local-minvmd0,
    /// and that provider runs its daemon in a VM. A host of local-minvmd is
    /// a VM host.
    #[command(
        visible_alias = "hosts",
        after_long_help = "Examples:\n  min host list\n  min host show local-minvmd0\n  min host stop local-minvmd0"
    )]
    Host(HostArgs),
    /// List the providers that run your boxes
    ///
    /// A provider is a kind of host. On Linux, the local provider runs the
    /// daemon on this computer. The local-minvmd provider runs the daemon in
    /// a VM. On macOS, local-minvmd is the only provider. Inside a box, min
    /// also has the local-box provider.
    ///
    /// The --provider option picks the provider for one command. Without
    /// it, min uses MIN_PROVIDER, then the provider key in config.toml.
    /// After those, it uses local-minvmd where /dev/kvm opens for you, and
    /// local where it does not. On macOS, --provider changes nothing.
    ///
    /// The --vm option names the minvmd VM to use instead of the default
    /// one. A named VM keeps its own state directory, socket and in-VM
    /// daemon, so several VMs can run side by side on this computer. It
    /// needs the local-minvmd provider. The local provider runs no VMs, so
    /// it refuses --vm. The name default, or no name, means the default VM.
    #[command(
        visible_alias = "providers",
        after_long_help = "Examples:\n  min provider list\n  min provider list --all"
    )]
    Provider(ProviderArgs),
    /// List the Box Types this project can use
    ///
    /// A Box Type sets the defaults and constraints of a box. min has
    /// built-in types, such as session and task. A project can add its own
    /// types in the [box_types] table of minimal.toml.
    #[command(
        visible_alias = "types",
        after_long_help = "Examples:\n  min type list\n  min type show task\n  min type list -o json"
    )]
    Type(TypeArgs),
    /// Run the root steps this computer still needs for boxes
    ///
    /// min finalize-install checks each part of the install that needs
    /// root, such as box names, egress enforcement and KVM access. It lists
    /// each part and its state. Then it writes one script for the parts
    /// that are missing and runs it with sudo, so sudo asks once. When
    /// nothing is missing, it runs nothing and exits 0. --show lists the
    /// parts and runs nothing. --undo removes what the script installed.
    #[command(
        after_long_help = "Examples:\n  min finalize-install --show\n  min finalize-install\n  min finalize-install --undo"
    )]
    FinalizeInstall(FinalizeInstallArgs),
    /// Print the directories and files that min uses
    ///
    /// min dirs prints the config, state and cache paths, such as
    /// config.toml, the loadouts directory and the daemon logs. It marks
    /// each path that exists.
    ///
    /// Every min command takes two options that move these directories.
    ///
    /// --config-dir <DIR> moves the config paths. min reads config.toml,
    /// your loadouts and its other settings from the minimal directory
    /// inside DIR. The default is $XDG_CONFIG_HOME when it is an absolute
    /// path, else $HOME/.config. macOS uses the same rule, not
    /// ~/Library/Application Support.
    ///
    /// --minimal-dir <DIR> moves the state paths. The box records, the
    /// provider instances and the rest of min's state live in DIR. The
    /// default is $XDG_STATE_HOME/minimal when XDG_STATE_HOME is an
    /// absolute path, else $HOME/.local/state/minimal. Linux and macOS use
    /// the same rule.
    #[command(after_long_help = "Examples:\n  min dirs\n  min --config-dir ~/minimal-test dirs")]
    Dirs,
    /// Check that no record of the egress audit log was changed
    ///
    /// The Box Egress Proxy writes an audit log of the requests that boxes
    /// make. min doctor reads that log on this computer and checks that no
    /// record was changed or removed. It exits 0 when the log checks out or
    /// has no records. It also exits 0 when old audit files are missing
    /// and the files that remain check out, because min removes old audit
    /// files itself. It exits 6 and names the record when a record was
    /// changed or removed.
    // BEP-049: whole-log verification of the audit chain is a `min doctor`
    // check, never a `min box audit` flag.
    #[command(after_long_help = "Examples:\n  min doctor\n  min doctor || echo \"exit code $?\"")]
    Doctor,
    /// Collect a diagnostic bundle for a bug report
    ///
    /// min bug writes minimal-diag-<timestamp>.tar.zst to the current
    /// directory. The bundle holds logs, config, state and process and
    /// network listings from this computer and from each daemon. min
    /// redacts values that look like secrets, such as tokens. It lists the
    /// files of boxes and projects by name and size, and never copies
    /// their contents. It never starts a daemon, so it works when none
    /// runs. --upload sends the bundle to the diag portal. min bug is the
    /// same command as min diag collect.
    #[command(
        after_long_help = "Examples:\n  min bug\n  min bug --upload --context \"min session start hangs\"\n  min bug --no-guest"
    )]
    Bug(diag::BugArgs),
    /// Collect a diagnostic bundle, send it, or delete it
    ///
    /// min diag collect writes the same bundle as min bug. min diag upload
    /// sends a bundle to the diag portal and prints its report URL. min
    /// diag delete removes a bundle from the portal before it expires.
    #[command(
        after_long_help = "Examples:\n  min diag collect --upload\n  min diag upload minimal-diag-20261204T031500Z.tar.zst\n  min diag delete <id> <token>"
    )]
    Diag(diag::DiagArgs),
    /// Join this computer to another computer's WireGuard mesh
    ///
    /// min mesh join records the other computer's address and prints the
    /// steps to swap public keys by hand. Over the mesh, this computer
    /// reaches the task boxes there that have their own IP address. min
    /// mesh status shows this computer's public key, subnets and peers.
    /// min mesh leave removes the record that min mesh join wrote.
    #[cfg(feature = "remote-access")]
    #[command(
        after_long_help = "Examples:\n  min mesh join mesh.example.com:51820\n  min mesh status\n  min mesh leave"
    )]
    Mesh(MeshArgs),
    /// Proxy stdio to a daemon UDS socket (used as an SSH ProxyCommand).
    #[command(hide = true)]
    Proxy(ProxyArgs),
    /// Sign in to GitHub for your boxes
    ///
    /// min auth login signs you in to GitHub through the Minimal GitHub App.
    /// Your boxes then reach the repositories that you let the Minimal
    /// GitHub App reach.
    /// min keeps the sign-in in the host keychain, or in an encrypted file
    /// on a Linux host with no Secret Service keyring.
    #[command(
        after_long_help = "Examples:\n  min auth login\n  min auth login --device\n  min auth status"
    )]
    Auth(AuthArgs),
    /// Store the secrets that boxes use by name
    ///
    /// min secret set keeps a secret in the host keychain under a name. The
    /// secret's rule in config.toml names the hosts it goes to and the
    /// header or field that carries it. The Box Egress Proxy adds the
    /// secret to each request from a box to those hosts. The box never
    /// gets the value.
    #[command(
        visible_alias = "secrets",
        after_long_help = "Examples:\n  min secret set anthropic-api-key\n  min secret list\n  min secret rm anthropic-api-key"
    )]
    Secret(SecretArgs),
    // NET-109: `min login` is the alias for `min auth login`, so it takes
    // the same arguments and runs the same sign-in. Hidden: `min auth` is
    // the one sign-in command the help shows, and `min login` keeps
    // working for the people who type it.
    /// Sign in to GitHub (the same as min auth login)
    ///
    /// min opens GitHub in your browser. With --device, or in a build
    /// without browser sign-in, min prints a code to enter at github.com
    /// instead. min keeps the token in the host keychain. On a Linux host
    /// with no Secret Service keyring, min keeps it in an encrypted file in
    /// your home directory. When the Minimal GitHub App has no
    /// installation, min names the page where you choose the repositories
    /// your boxes can reach.
    #[command(hide = true)]
    Login(AuthLoginArgs),
    // `init`, `add`, and `update` are deliberate exceptions to the
    // `<noun> <verb>` convention (documented in docs/reference/cli-min.md): they
    // share their names with the project-configuration commands in `mip`,
    // and keeping the command names identical across the two CLIs is worth
    // more than the hierarchy. Do not move them under a noun. The flags can
    // differ: the host `min add` names the session-packages flag `--box`,
    // while `mip add` keeps `--session`.
    /// Write minimal.toml for this project
    ///
    /// min init reads the files in this directory and writes a minimal.toml
    /// that fits them. It shows the file and asks before it writes. --yes
    /// writes without asking. min init refuses to replace a minimal.toml
    /// that exists unless you give --force.
    ///
    /// With an entry name and --type, min init adds that entry to the
    /// minimal.toml that exists instead. --session NAME and --task NAME
    /// do the same for those types.
    #[command(
        after_long_help = "Examples:\n  min init\n  min init --yes\n  min init web --type session"
    )]
    Init(InitArgs),
    /// Add a package to minimal.toml
    ///
    /// min add writes the packages to one list in this project's
    /// minimal.toml, and you pick the list with one flag. --box adds them
    /// to every new session box. --runtime and --build add them as runtime
    /// or build dependencies. --task NAME adds them to a task that
    /// minimal.toml declares. With the local provider, min downloads the
    /// packages now. With the local-minvmd provider, the next min session
    /// start downloads them.
    #[command(
        after_long_help = "Examples:\n  min add --box git gh\n  min add --build protobuf\n  min add --task lint ruff"
    )]
    Add(AddArgs),
    /// Re-pin the registry to its latest commit
    ///
    /// min update moves locked_commit in minimal.toml to the head of the
    /// branch that [upstream] tracks, and does the same for each sideload
    /// that names a branch. Then it refreshes the local copies. The
    /// standard library is part of the min binary, so its commit does not
    /// move. Commit the change to minimal.toml. With the local provider,
    /// min downloads the new packages now. With the local-minvmd provider,
    /// the next min session start downloads them, and that can take
    /// several minutes.
    ///
    /// min update does not update min itself. Run the installer again to
    /// do that.
    #[command(after_long_help = "Examples:\n  min update\n  git diff minimal.toml")]
    Update(UpdateArgs),
    /// Print the version of min and of the daemon
    ///
    /// min version always prints the min version. When the daemon answers,
    /// it also prints the daemon version and the standard library version.
    /// It never starts a daemon.
    #[command(after_long_help = "Examples:\n  min version\n  min --version")]
    Version,
    /// Check now whether your channel has a newer release
    ///
    /// min makes this check by itself once a day. See
    /// https://docs.minimal.dev/reference/telemetry#update-check for what
    /// it sends and how to turn it off.
    #[command(name = "update-check", hide = true)]
    UpdateCheck(UpdateCheckArgs),
    /// Demo the client's activity spinner (development aid).
    ///
    /// Draws the same build-hold-fade spinner used by the file-upload
    /// phases of `min session start` so you can eyeball timing and layout
    /// without triggering a real upload. Stops after `--seconds` or
    /// on Ctrl-C, whichever comes first. Debug builds only.
    #[cfg(debug_assertions)]
    #[command(hide = true)]
    Spin(SpinArgs),
    /// Print the privileged command that installs this host's resolver,
    /// local range and box-name service (development aid).
    ///
    /// The command a session start's advisory prints, rendered without a
    /// daemon, so the service install can be tested on a host that cannot
    /// boot a VM. Debug builds only.
    #[cfg(debug_assertions)]
    #[command(name = "debug-answerer-command", hide = true)]
    DebugAnswererCommand,
    /// Print session-identifier completion candidates (used by the shell).
    ///
    /// The completion path a shell actually takes runs in-process (see
    /// `completion.rs`); this is the same candidate list on stdout, one
    /// `value<TAB>description` per line. It exists to be debugged by hand and
    /// scripted against, and to honour global args — `--provider`,
    /// `--minimal-dir` — that the in-process completer cannot see.
    ///
    /// Never starts a daemon and never fails: no daemon means no output.
    #[command(name = completion::COMPLETE_SESSION_STR, hide = true)]
    CompleteSessionStr(CompleteSessionStrArgs),
    /// Browse and manage boxes full screen
    ///
    /// min dash opens a full-screen view of the boxes on every host that
    /// runs on this computer. It covers the local and local-minvmd
    /// providers. Pick a box to see its details, and press Enter to attach
    /// to it. You can also create, rename and remove boxes there. It needs
    /// a terminal. When no daemon runs, min starts one first.
    #[command(after_long_help = "Examples:\n  min dash")]
    Dash,
    /// Set up tab completion of min commands in your shell
    ///
    /// Tab completion fills in min commands, flags and box names as you
    /// type. min completions install sets it up for bash, zsh and fish.
    /// min completions print prints the setup for one shell, for you to
    /// load yourself.
    #[command(
        visible_alias = "completion",
        after_long_help = "Examples:\n  min completions install\n  min completions install zsh\n  source <(min completions print bash)"
    )]
    Completions(CompletionsArgs),
}

#[derive(Debug, Args)]
pub struct SessionArgs {
    #[command(subcommand)]
    pub command: SessionCommand,
}

#[derive(Debug, Subcommand)]
#[expect(
    clippy::large_enum_variant,
    reason = "one value per run, parsed once from the command line"
)]
pub enum SessionCommand {
    // BCLI-030: `min box list`, filtered to session boxes.
    /// List this project's session boxes
    ///
    /// The list has session boxes in any state, in the table that min box
    /// list prints. --all lists the session boxes of every project.
    #[command(visible_alias = "ls")]
    List(TypedBoxListArgs),
    // BCLI-042: no `activate`, `destroy`, `exec`, `rename`, `policy`,
    // `hooks` or `run` here. They fail as unknown commands.
    /// Create a session box and attach this terminal to it
    ///
    /// min session start creates the box from a session entry in
    /// minimal.toml. With no minimal.toml, it uses a default session entry.
    /// --detach creates the box, prints its id and returns.
    Start(SessionStartArgs),
    /// Attach this terminal to a session box
    ///
    /// With no box named, min attaches to this project's running session
    /// box that has a terminal. When none runs, it attaches to the
    /// project's only stopped or exited session box, which starts again.
    Attach(AttachArgs),
    /// Register a session as an SSH remote in Zed's settings
    ///
    /// Upserts an entry into the `ssh_connections` array of Zed's
    /// `settings.json`, pointing it at this session over the same transport
    /// `min session attach` uses: our own `proxy` subcommand as an SSH
    /// `ProxyCommand`, with the session selected by `MINIMAL_SESSION_ID`.
    /// Re-running refreshes the entry in place.
    ///
    /// Rewriting the file re-renders it from parsed JSON, so comments and key
    /// ordering are not preserved; the previous contents are kept alongside as
    /// `settings.json.bak`. Use `--print` to emit just the entry instead.
    ///
    /// Example:
    ///
    ///   min session setup-zed my-box
    ///
    /// Hidden while the Zed integration settles: it still parses and runs, it
    /// just stays out of `min session --help` and shell completions.
    #[command(name = "setup-zed", verbatim_doc_comment)]
    #[command(hide = true)]
    SetupZed(SetupZedArgs),
    /// Show what a session box printed
    ///
    /// The output starts from the box's start. -f keeps showing new output
    /// until the box is removed or you interrupt the command.
    Logs(BoxLogsArgs),
    // BCLI-030: `min box stop`, filtered to session boxes.
    /// Stop a running session box and keep it
    ///
    /// It works as min box stop does. --force kills every process in the
    /// box at once, with no grace period.
    Stop(BoxStopArgs),
    // BCLI-030: `min box rm`, filtered to session boxes.
    /// Remove a stopped or exited session box
    ///
    /// It works as min box rm does. min refuses a running box unless you
    /// give --force.
    Rm(BoxRmArgs),
}

#[derive(Debug, Args)]
pub struct SetupZedArgs {
    /// Session identifier (UUID, unique id prefix, or session name)
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub session: String,
    /// Zed settings file to edit (default: `~/.config/zed/settings.json`)
    #[arg(long, value_name = "FILE")]
    pub settings: Option<PathBuf>,
    /// Print the connection entry as JSON instead of editing any file
    #[arg(long)]
    pub print: bool,
}

/// The typed failure a machine-output run fails its walk into: the
/// `code`, `message` and `hint` of the one `min/v1/error` object the CLI's
/// `main` writes on stderr when the run ends non-zero. Keyed on the output
/// mode rather than on any one command — every command that takes `-o json`
/// fails into this, and `main`'s single machine-mode error emitter (keyed
/// the same way, in `main.rs`, shared by all of them) is the only thing
/// that turns one into bytes — so the next command that takes `-o json`
/// calls the mechanism directly: its walk names the failure kinds it can
/// tell apart and fails into this payload, with no sentinel of its own.
///
/// [`std::error::Error`] so the failure can ride the `anyhow` chain across
/// the library boundary to `main`, the way the task-status type does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineModeFailure {
    /// The failure's kind: a name a script branches on — the
    /// architecture's codes, `not_found` for a missing thing (with the
    /// kind of thing that was missing in the message and the hint),
    /// `policy_unavailable` — never a single
    /// command's own spelling.
    code: &'static str,
    message: String,
    hint: String,
}

impl MachineModeFailure {
    /// One failure, from the three parts the error object carries.
    #[must_use]
    pub fn new(code: &'static str, message: String, hint: String) -> Self {
        Self {
            code,
            message,
            hint,
        }
    }

    /// The failure's kind — the `code` of the error object.
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The message beside it: the same chain the text mode's error line
    /// carries.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The hint beside them: one line naming what to do about the failure,
    /// or the kind of thing that was missing.
    #[must_use]
    pub fn hint(&self) -> &str {
        &self.hint
    }

    /// The failure with an old-spelling hint added to its `hint` field, so
    /// the error object carries it and no separate line prints (BCLI-042).
    #[must_use]
    pub fn with_alias_hint(mut self, alias_hint: &str) -> Self {
        self.hint = if self.hint.is_empty() {
            alias_hint.to_owned()
        } else {
            format!("{}. {alias_hint}", self.hint)
        };
        self
    }
}

impl std::fmt::Display for MachineModeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the machine-mode error object on stderr says why: {} ({})",
            self.message, self.code
        )
    }
}

impl std::error::Error for MachineModeFailure {}

/// The context a machine-output command puts on a failure to write its own
/// document to stdout, so the machine-mode error path can tell that failure
/// (`output_failed`) from any other I/O error the run met on the way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputWriteError;

impl std::fmt::Display for OutputWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("failed to write the document to stdout")
    }
}

#[derive(Debug, Args)]
pub struct BoxArgs {
    #[command(subcommand)]
    pub command: BoxCommand,
}

#[derive(Debug, Subcommand)]
pub enum BoxCommand {
    /// Show the spec of an entry of minimal.toml, or of a box
    ///
    /// For an entry of minimal.toml, the spec names the minimal.toml table
    /// or flag that set each value. For a box, it is the spec the box was
    /// created with.
    ///
    /// With no entry or box named, min box spec shows how the project's box
    /// reaches GitHub through the local proxy. It shows the proxy's root
    /// certificate fingerprint, each secret with its hosts, the steering
    /// mode and the UDP 443 stance.
    Spec(BoxSpecArgs),
    /// Show what the local proxy recorded for a box
    ///
    /// The records are each request the proxy admitted or refused, each
    /// secret minted for the box, and the box's revocation. A removed box's
    /// records stay readable by its id.
    Audit(BoxAuditArgs),
    /// List this project's boxes
    ///
    /// The list has boxes in any state, the current project's first. The
    /// table shows each box's name, state, type and entry, then its project
    /// and the project's folder. The state of a stopped or exited box says
    /// how it ended.
    /// -o wide puts the id first, and adds every box's network, address,
    /// provider, host, parent and last activity. --all lists the boxes of every
    /// project.
    List(BoxListArgs),
    /// Show the details of one box
    ///
    /// The first line gives the box's name, type and state, and how an
    /// ended box ended. The lines below give its project and entry, when it
    /// was created, the disk an ended box uses, its network and ports, its
    /// parent and title, where its name came from, its identity and its id.
    /// A detail the box does not have is left out. The commands that read
    /// the box next follow. --network shows the box's network policy in
    /// their place.
    ///
    /// Name says where the box's name came from: written for a name given
    /// with --name or the spec's [box] name, and derived for a name Minimal
    /// made from the project's name and the entry's.
    ///
    /// Identity is the per-box identity the box runs under. The value none
    /// means the box has no identity, because this host is not enrolled
    /// with a Gatehouse. The value unknown means the host reports an
    /// identity that this min does not know.
    Show(BoxShowArgs),
    /// Stop a running box and keep it
    ///
    /// The box's record, events and files stay until min box rm removes
    /// them. --force kills every process in the box at once, with no grace
    /// period. --exec stops one command and leaves the box running.
    Stop(BoxStopArgs),
    /// Remove a stopped or exited box
    ///
    /// min box rm removes the box's record, events and files. It refuses a
    /// running box unless you give --force, which stops the box at once and
    /// then removes it.
    Rm(BoxRmArgs),
    /// Stop a box and start it again with the same settings
    ///
    /// It works on a box that runs until it is stopped. min box restart
    /// stops the box if it runs, then starts it from the settings it was
    /// created with. The box keeps its id, its name and its files. A box
    /// that runs to completion cannot restart. Run it again with min box
    /// run.
    Restart(BoxRestartArgs),
    /// Open a terminal in a box
    ///
    /// With no box named, min attaches to this project's running box that
    /// has a terminal. When none runs, it attaches to the project's only
    /// stopped or exited box, which starts again. --exec attaches to a
    /// command that min box exec -t started.
    Attach(BoxAttachArgs),
    /// Start a stopped box again, and attach this terminal to it unless --detach
    ///
    /// It works on a stopped or exited box that has a terminal. The box
    /// starts from the spec it was created with. min refuses a box that is
    /// not stopped or exited. To attach to a running box, use min box
    /// attach. --detach starts the box and returns without attaching, and
    /// needs no terminal. With --detach, a box that runs already is left as
    /// it is.
    Resume(BoxResumeArgs),
    /// Create a box from an entry of minimal.toml
    ///
    /// With no minimal.toml, min uses a default session entry. When the box
    /// has a terminal, min attaches this terminal to it, unless
    /// you give --detach. Any other box starts with no input, and min prints
    /// its id and returns.
    Start(BoxStartArgs),
    /// Run a task entry and exit with its code
    ///
    /// The box runs without a terminal. This command's stdin, stdout and
    /// stderr are the box's. --detach starts the box, prints its id and
    /// returns.
    ///
    /// The box's network and egress come from --network, the egress flags
    /// and the entry's network keys in minimal.toml, as for min task run.
    /// This command's flags go before the entry's own arguments. min refuses
    /// a network or egress flag after an entry argument. An entry argument
    /// that has a flag's name goes after --.
    Run(BoxRunArgs),
    /// Run one command in a running box
    ///
    /// min box exec exits with the command's exit code. -t gives the command
    /// a terminal. --detach starts the command and prints its exec id.
    Exec(BoxExecArgs),
    /// Wait for a box to end and exit with its exit code
    ///
    /// For a box that ended already, min returns at once. A box stopped by
    /// a signal gives exit code 128 plus the signal number. A box that ran
    /// past its own timeout gives exit code 124.
    Wait(BoxWaitArgs),
    /// Show the events recorded for a box
    ///
    /// An event is a change to the box, such as its creation, each start and
    /// stop, and each exec and its exit. The list runs oldest first. A
    /// stopped or exited box keeps its events until min box rm removes it.
    Events(BoxEventsArgs),
    /// Copy a file out of a box to this computer
    ///
    /// A stopped or exited box keeps its files, so a copy from it works too.
    Cp(BoxCpArgs),
    /// Give a box a new name
    ///
    /// The box keeps its id, its state and its files. min refuses a name
    /// that a running box on the same host has.
    Rename(BoxRenameArgs),
    /// Remove every stopped or exited box
    ///
    /// min box prune removes each box's record, events and files. It never
    /// removes a running box. --older-than and --parent narrow what it
    /// removes. Without a terminal, it needs --yes.
    Prune(BoxPruneArgs),
    /// Show what a box printed
    ///
    /// The output starts from the box's start. A stopped or exited box
    /// keeps its output until min box rm removes it. -f keeps showing new
    /// output until the box is removed or you interrupt the command. --exec
    /// shows what one command that min box exec started printed.
    Logs(BoxLogsExecArgs),
}

// BOX-155 (BCLI-012): `min session logs`, `min task logs` and
// `min box logs`, each `<box> [-f]`, with one set of arguments.
#[derive(Debug, Args)]
pub struct BoxLogsArgs {
    /// The box: its name, its id or the start of its id
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: String,
    /// Keep showing new output as the box writes it
    ///
    /// min shows the output so far, then each new line, until the box is
    /// removed or you interrupt the command.
    #[arg(short = 'f', long)]
    pub follow: bool,
    /// Write the box's output byte for byte, with its terminal codes
    ///
    /// Without --raw, min removes the terminal control codes from the
    /// output of a box with a terminal when stdout is not a terminal.
    #[arg(long)]
    pub raw: bool,
}

// BCLI-012, BCLI-056: `min box logs <box> [-f | --exec <id>]`. Only the box
// noun takes `--exec`, so `min session logs` and `min task logs` keep
// `BoxLogsArgs` alone.
#[derive(Debug, Args)]
pub struct BoxLogsExecArgs {
    #[command(flatten)]
    pub logs: BoxLogsArgs,
    /// Show what one command printed, by its exec id
    ///
    /// The exec id is the one min box exec printed for the command. The
    /// command can be running or ended. min always writes --exec output
    /// unchanged, so --exec does not take --raw.
    #[arg(
        long = "exec",
        value_name = "EXEC_ID",
        conflicts_with_all = ["follow", "raw"]
    )]
    pub exec: Option<String>,
}

// BOX-162 (BCLI-016): `min box events <box> | --parent <box> [-o jsonl] [--follow]`.
#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("box_or_parent").required(true).args(["target", "parent"])))]
pub struct BoxEventsArgs {
    /// The box: its name, its id or the start of its id
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: Option<String>,
    /// Show the events of every child box of this box
    ///
    /// The events come together in time order, and each one names its box.
    #[arg(long, value_name = "BOX", add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub parent: Option<String>,
    /// Write each event as one JSON object on its own line
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<BoxEventsOutputFormat>,
    /// Keep showing new events as they happen
    ///
    /// min shows the events so far, then each new event, until the box is
    /// removed or you interrupt the command.
    #[arg(short = 'f', long)]
    pub follow: bool,
}

/// The rendering `min box events` writes, beside the text default.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum BoxEventsOutputFormat {
    /// One JSON object for each event
    Jsonl,
}

// BOX-017 (BCLI-062): `min box cp <box>:<path> <local>`.
#[derive(Debug, Args)]
pub struct BoxCpArgs {
    /// The file to copy, as BOX:PATH
    ///
    /// BOX is the box's name, its id or the start of its id. A relative
    /// PATH is in the box's home directory. /workbench/PATH is in the box's
    /// copy of the project.
    #[arg(value_name = "BOX:PATH")]
    pub source: String,
    /// Where to write the file on this computer
    ///
    /// When LOCAL is a directory that exists, the file goes in it under its
    /// own name.
    #[arg(value_name = "LOCAL")]
    pub destination: PathBuf,
}

#[derive(Debug, Args)]
pub struct HostArgs {
    #[command(subcommand)]
    pub command: HostCommand,
}

#[derive(Debug, Subcommand)]
pub enum HostCommand {
    /// List the hosts on this computer, with their provider and state
    ///
    /// The state is running, stopped or not responding. Each named VM that
    /// you start with --vm is a host of its own, such as dev.local-minvmd0.
    #[command(visible_alias = "ls")]
    List(HostListArgs),
    /// Show a host's provider, state, socket and daemon version
    ///
    /// The socket is the one that min connects to for this host.
    Show(HostShowArgs),
    /// Stop every running box on a host, then its daemon
    ///
    /// min stops each box as min box stop does. On a VM host, the VM stops
    /// with the daemon. A host that is not running stays as it is, and min
    /// exits 0.
    Stop(HostStopArgs),
}

// BCLI-047: `min host list`.
#[derive(Debug, Args)]
pub struct HostListArgs {
    /// The format to write the hosts in (default: a table)
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<HostListOutputFormat>,
}

/// The rendering `min host list` writes, beside the table default.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum HostListOutputFormat {
    /// One JSON array of `min/v1/host` objects, each with the host's name,
    /// provider and state
    Json,
}

// BCLI-048: `min host show <host>`.
#[derive(Debug, Args)]
pub struct HostShowArgs {
    /// The host, as min host list prints it, such as local0 or local-minvmd0
    pub host: String,
    /// The format to write the host in (default: text)
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<HostShowOutputFormat>,
}

/// The rendering `min host show` writes, beside the text default.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum HostShowOutputFormat {
    /// One `min/v1/host` JSON object, with the port the host's hostname
    /// proxy serves boxes on
    Json,
}

// BCLI-049: `min host stop <host> [--force]`.
#[derive(Debug, Args)]
pub struct HostStopArgs {
    /// The host, as min host list prints it, such as local0 or local-minvmd0
    pub host: String,
    /// Force-stop each box, and stop the daemon without a clean shutdown
    ///
    /// On a VM host, min also stops the VM from this computer. It does this
    /// even when the daemon or a box does not answer.
    #[arg(long, short, default_value_t = false)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ProviderArgs {
    #[command(subcommand)]
    pub command: ProviderCommand,
}

#[derive(Debug, Subcommand)]
pub enum ProviderCommand {
    /// List the provider that min uses, with its hosts
    ///
    /// On macOS, min always uses local-minvmd. On Linux, min uses
    /// --provider, else MIN_PROVIDER, else the provider key in config.toml,
    /// else the default for this computer. --all lists every provider on
    /// this computer that has a host, and local-box when min runs inside a
    /// box.
    #[command(visible_alias = "ls")]
    List(ProviderListArgs),
}

// BCLI-052: `min provider list [--all]`.
#[derive(Debug, Args)]
pub struct ProviderListArgs {
    /// List every provider on this computer that has a host
    ///
    /// When min runs inside a box, the list has the local-box provider too.
    #[arg(long)]
    pub all: bool,
}

#[derive(Debug, Args)]
pub struct TypeArgs {
    #[command(subcommand)]
    pub command: TypeCommand,
}

#[derive(Debug, Subcommand)]
pub enum TypeCommand {
    /// List the Box Types this project can use
    ///
    /// The list has the built-in types and each type in the [box_types]
    /// table of minimal.toml. Each row shows where the type comes from and
    /// the type it extends.
    ///
    /// To define a type, add a [box_types.<name>] table to minimal.toml,
    /// with extends set to the type it builds on.
    #[command(visible_alias = "ls")]
    List(TypeListArgs),
    /// Show the defaults and constraints of one Box Type
    ///
    /// The output names the type it extends. Each default and constraint
    /// names the type that sets it.
    Show(TypeShowArgs),
}

// BCLI-019: `min type list [-o json|yaml|toml]`.
#[derive(Debug, Default, Args)]
pub struct TypeListArgs {
    /// Write the types in this format instead of a table
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<TypeOutputFormat>,
}

// BCLI-020: `min type show <name> [-o json|yaml|toml]`.
#[derive(Debug, Args)]
pub struct TypeShowArgs {
    /// The Box Type, as min type list prints it, such as session or task
    pub name: String,
    /// Write the type in this format instead of text
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<TypeOutputFormat>,
}

/// The formats `min type list` and `min type show` write, beside text.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum TypeOutputFormat {
    /// One JSON object for each type
    Json,
    /// One YAML mapping for each type
    Yaml,
    /// One TOML table for each type
    Toml,
}

// BOX-158 (BCLI-001, BCLI-051): `min box list [--all] [-o json]`, and
// BCLI-026's `--type <name>` and `--parent <box>`.
#[derive(Debug, Args)]
pub struct BoxListArgs {
    /// List the boxes of every project, not only this one
    #[arg(long)]
    pub all: bool,
    /// List only the boxes of this Box Type, such as session or task
    #[arg(long = "type", value_name = "TYPE", value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub box_type: Option<String>,
    /// List only the child boxes of this box
    ///
    /// Name the box by its name, its id or the start of its id.
    #[arg(long, value_name = "BOX", add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub parent: Option<String>,
    /// Write the boxes as one JSON array. The same as `-o json`
    #[arg(long, conflicts_with = "output")]
    pub json: bool,
    /// Write the list as JSON, or as a table with more columns
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<BoxListOutputFormat>,
}

impl BoxListArgs {
    /// The rendering asked for: `--json` is `-o json`.
    #[must_use]
    pub fn output(&self) -> Option<BoxListOutputFormat> {
        if self.json {
            Some(BoxListOutputFormat::Json)
        } else {
            self.output
        }
    }
}

// BCLI-030: `min session list` and `min task list` are `min box list` for
// one Box Type, so they take the flags of `min box list` except `--type`,
// which the noun fixes.
#[derive(Debug, Args)]
pub struct TypedBoxListArgs {
    /// List the boxes of every project, not only this one
    #[arg(long)]
    pub all: bool,
    /// List only the child boxes of this box
    ///
    /// Name the box by its name, its id or the start of its id.
    #[arg(long, value_name = "BOX", add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub parent: Option<String>,
    /// Write the boxes as one JSON array. The same as `-o json`
    #[arg(long, conflicts_with = "output")]
    pub json: bool,
    /// Write the list as JSON, or as a table with more columns
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<BoxListOutputFormat>,
}

impl TypedBoxListArgs {
    /// The rendering asked for: `--json` is `-o json`.
    #[must_use]
    pub fn output(&self) -> Option<BoxListOutputFormat> {
        if self.json {
            Some(BoxListOutputFormat::Json)
        } else {
            self.output
        }
    }
}

/// The rendering `min box list` writes, beside the table default.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum BoxListOutputFormat {
    /// A JSON array with one object for each box, and nothing else
    Json,
    /// The table with the ID, NETWORK, ADDRESS, PROVIDER, HOST, PARENT and
    /// LAST ACTIVITY columns added
    Wide,
}

// BOX-159 (BCLI-003): `min box show <box>`, and BCLI-025's `--network`.
#[derive(Debug, Args)]
pub struct BoxShowArgs {
    /// The box: its name, its id or the start of its id
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: String,
    /// Show the box's network policy instead of the box
    ///
    /// The policy is the ingress and egress rules in force, and the ports
    /// the box published while it runs. With -o json, min writes it as one
    /// JSON document. -o yaml does not work with --network.
    #[arg(long)]
    pub network: bool,
    /// Write the box and its running commands as JSON or YAML
    ///
    /// With --network, only json works.
    // BCLI-025: `--network` takes `-o json`, and `cmd_box_show` refuses
    // `-o yaml` with it as a usage error.
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<BoxShowOutputFormat>,
}

/// The formats `min box show` writes, beside text.
// BCLI-033: each format carries one `min/v1/box` object, its execs as
// `min/v1/exec` objects.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum BoxShowOutputFormat {
    /// One JSON object for the box
    Json,
    /// One YAML mapping for the box
    Yaml,
}

// BOX-013 (BCLI-059), BOX-151 (BCLI-055):
// `min box stop <box> [--force | --exec <id>]`.
#[derive(Debug, Args)]
pub struct BoxStopArgs {
    /// The box: its name, its id or the start of its id
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: String,
    /// Kill every process in the box at once, with no grace period
    #[arg(long)]
    pub force: bool,
    /// Stop one command, by its exec id, and not the box
    ///
    /// The exec id is the one min box exec printed for the command. The box
    /// and its other commands keep running.
    #[arg(long = "exec", value_name = "EXEC_ID", conflicts_with = "force")]
    pub exec: Option<String>,
}

// BOX-176 (BCLI-074): `min box restart <box>`.
#[derive(Debug, Args)]
pub struct BoxRestartArgs {
    /// The box: its name, its id or the start of its id
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: String,
}

// BCLI-068: `min box attach [<box>] [--exec <id>]`.
#[derive(Debug, Args)]
pub struct BoxAttachArgs {
    /// The box: its name, its id or the start of its id
    ///
    /// You can also name the box as provider/host/name. Omit it to attach
    /// to this project's box.
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: Option<String>,
    /// Attach to a command in the box, by its exec id
    ///
    /// The command is one that min box exec -t started, and the exec id is
    /// the one it printed. --exec needs a box named.
    #[arg(long = "exec", value_name = "EXEC_ID", requires = "target")]
    pub exec: Option<String>,
}

// BCLI-007, BCLI-009: `min box resume <box> [--detach]`.
#[derive(Debug, Args)]
pub struct BoxResumeArgs {
    /// The box: its name, its id or the start of its id
    ///
    /// You can also name the box as provider/host/name.
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: String,
    /// Start the box and return without attaching
    ///
    /// min needs no terminal, and exits 0 once the box runs. A box that
    /// runs already is left as it is, and min exits 0.
    #[arg(long)]
    pub detach: bool,
}

// BOX-019 (BCLI-060, BCLI-004): `min box rm <box> [--force]`.
#[derive(Debug, Args)]
pub struct BoxRmArgs {
    /// The box: its name, its id or the start of its id
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: String,
    /// Remove a running box too, after stopping it at once
    #[arg(long)]
    pub force: bool,
}

// BCLI-013, BCLI-014, BCLI-057:
// `min box wait <box> [--timeout <d>] [--exec <id>]`.
#[derive(Debug, Args)]
pub struct BoxWaitArgs {
    /// The box: its name, its id or the start of its id
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: String,
    /// Stop waiting after this long, and exit with code 124
    ///
    /// DURATION is a number of seconds, or a number followed by s, m or h,
    /// such as 30s, 5m or 1h. The box keeps running.
    #[arg(long, value_name = "DURATION", value_parser = mfile::duration::parse_timeout_secs)]
    pub timeout: Option<u64>,
    /// Wait for one command, by its exec id, and exit with its exit code
    ///
    /// The exec id is the one min box exec printed for the command. The
    /// command can be running or ended.
    #[arg(long = "exec", value_name = "EXEC_ID")]
    pub exec: Option<String>,
    /// Write how the box ended as JSON on stdout
    // BCLI-013, BCLI-033: one `min/v1/wait` object. An exec has no such
    // object, so `--exec` refuses the flag.
    #[arg(short = 'o', long = "output", value_enum, conflicts_with = "exec")]
    pub output: Option<BoxWaitOutputFormat>,
}

/// The formats `min box wait` writes, beside text.
// BCLI-033: the format carries one `min/v1/wait` object.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum BoxWaitOutputFormat {
    /// One JSON object that says how the box ended
    Json,
}

// BOX-149 (BCLI-053): `min box exec <box> [-t|--detach] [--timeout <d>] -- <cmd>`.
#[derive(Debug, Args)]
pub struct BoxExecArgs {
    /// The box: its name, its id or the start of its id
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: String,
    /// Give the command a terminal and connect this terminal to it
    ///
    /// min prints the command's exec id on stderr.
    #[arg(short = 't', long = "tty", conflicts_with = "detach")]
    pub tty: bool,
    /// Start the command and return at once
    ///
    /// min prints only the command's exec id, on stdout.
    #[arg(long)]
    pub detach: bool,
    /// Stop the command after this long, with exit code 124
    ///
    /// DURATION is a number of seconds, or a number followed by s, m or h,
    /// such as 30s, 5m or 1h.
    #[arg(long, value_name = "DURATION", value_parser = mfile::duration::parse_timeout_secs)]
    pub timeout: Option<u64>,
    /// The command and its arguments, after --
    ///
    /// min runs these words as the command, with no shell.
    #[arg(last = true, required = true, num_args = 1.., value_name = "COMMAND")]
    pub command: Vec<String>,
}

/// Why `min box exec` ran no command in the box: `-t` without a terminal
/// (exit 2), the box is not running or stopped before the command started
/// (BOX-149, exit 2), the box was removed before the command started (exit
/// 4), its spec turns exec off (BOX-153, exit 5), or the
/// box's network rules could not be applied to the command (NET-079, exit
/// 5). `target` is the box as the user named it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoxExecRefusal {
    /// `-t` ran with a stdin that is not a terminal, so nothing started.
    /// Exit 2.
    NoTerminal {
        /// The box as the user named it.
        target: String,
    },
    /// The box is not running. Exit 2.
    NotRunning {
        /// The box as the user named it.
        target: String,
        /// The box's state as its host names it, such as `stopped`.
        state: String,
        /// The box is stopped or exited and has a terminal, so
        /// `min box resume --detach` starts it (BCLI-053).
        resumable: bool,
        /// How a box that ended with its run ended, from its host's
        /// listing, for the person's text. `None` when the host did not
        /// list it.
        finished: Option<FinishedBox>,
    },
    /// The box's spec sets `[io] exec_enabled = false`. Exit 5.
    ExecDisabled {
        /// The box as the user named it.
        target: String,
    },
    /// The box's spec cannot be read, so exec stays off. Exit 5.
    SpecUnreadable {
        /// The box as the user named it.
        target: String,
    },
    /// The box stopped after the exec reached it, before the command
    /// started. Exit 2.
    StoppedBeforeStart {
        /// The box as the user named it.
        target: String,
        /// The box is stopped or exited and has a terminal, so
        /// `min box resume --detach` starts it (BCLI-053).
        resumable: bool,
    },
    /// The box was removed before the command started, as the exec
    /// raced its removal (#4099). Exit 4.
    RemovedBeforeStart {
        /// The box as the user named it.
        target: String,
    },
    /// The box's host could not apply the box's network rules to the
    /// command, so the command never started. Exit 5.
    NetworkRulesNotApplied {
        /// The box as the user named it.
        target: String,
        /// The error the host met, as the daemon's injection reported it.
        cause: String,
    },
}

/// How a box that `min box exec` found not running ended, as its host
/// lists it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FinishedBox {
    /// The code its run exited with.
    pub exit_code: Option<i32>,
    /// The command that runs its entry again, such as `min task run fail`.
    pub rerun: Option<String>,
}

impl BoxExecRefusal {
    /// The person's text ([`crate::human_errors`]) for a box that ended
    /// with its run: that it finished and how, then its output and the
    /// command that runs its entry again. `None` for every other refusal,
    /// which prints its `Display`.
    pub(crate) fn problem(&self) -> Option<crate::human_output::Problem> {
        let Self::NotRunning {
            target,
            state,
            resumable: false,
            finished: Some(finished),
        } = self
        else {
            return None;
        };
        if state != "exited" {
            return None;
        }
        let shown = crate::human_errors::printable(target);
        let how = match finished.exit_code {
            Some(code) => format!("exited with code {code}"),
            None => "exited".to_owned(),
        };
        let word = crate::cmd::shell_word(target);
        let mut problem =
            crate::human_output::Problem::new(format!("{shown} has finished ({how})."))
                .then(format!("min box logs {word}"), "what it printed");
        if let Some(rerun) = &finished.rerun {
            problem = problem.then(rerun.clone(), "run the task again");
        }
        Some(problem)
    }

    /// The exit code `min box exec` ends with on this refusal, from the
    /// architecture's exit-code table: 2 for the state, 5 for the spec.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::NoTerminal { .. } | Self::NotRunning { .. } | Self::StoppedBeforeStart { .. } => {
                2
            }
            // The box is gone: not found, as for a box `min box rm` removed.
            Self::RemovedBeforeStart { .. } => 4,
            Self::ExecDisabled { .. }
            | Self::SpecUnreadable { .. }
            | Self::NetworkRulesNotApplied { .. } => 5,
        }
    }

    /// The outcome the command's tracing event records.
    #[must_use]
    pub fn outcome(&self) -> &'static str {
        match self {
            Self::NoTerminal { .. } => "no terminal",
            Self::NotRunning { .. } => "not running",
            Self::ExecDisabled { .. } => "exec disabled",
            Self::SpecUnreadable { .. } => "spec unreadable",
            Self::StoppedBeforeStart { .. } => "stopped before start",
            Self::RemovedBeforeStart { .. } => "removed before start",
            Self::NetworkRulesNotApplied { .. } => "network rules not applied",
        }
    }
}

impl std::fmt::Display for BoxExecRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoTerminal { target } => write!(
                f,
                "Did not run the command in {target}: -t needs a terminal. \
                 Stdin is not a terminal. Run `min box exec {target} -- <command>` \
                 without -t, or run it from a terminal."
            ),
            // BOX-149, BCLI-053: the refusal names the box's state, and
            // the command that starts a box that can resume.
            Self::NotRunning {
                target,
                state,
                resumable,
                ..
            } => {
                write!(
                    f,
                    "{target} is {state}. Only a running box can run a command."
                )?;
                write_resume_hint(f, target, *resumable)
            }
            Self::ExecDisabled { target } => write!(
                f,
                "{target} does not allow exec (its spec sets [io] exec_enabled = false)."
            ),
            Self::SpecUnreadable { target } => write!(
                f,
                "{target} does not allow exec: its spec cannot be read, so exec stays off."
            ),
            Self::StoppedBeforeStart { target, resumable } => {
                write!(f, "{target} stopped before the command started.")?;
                write_resume_hint(f, target, *resumable)
            }
            Self::RemovedBeforeStart { target } => {
                write!(f, "{target} was removed before the command started.")
            }
            Self::NetworkRulesNotApplied { target, cause } => write!(
                f,
                "Did not run the command in {target}: the host could not apply the \
                 box's network rules to it: {cause}. If it keeps failing, run \
                 `min bug` to collect a diagnostic bundle."
            ),
        }
    }
}

impl std::error::Error for BoxExecRefusal {}

/// The sentence a `min box exec` refusal for a box that can resume ends
/// with: the command that starts the box `target` (BCLI-053). Nothing when
/// the box cannot resume.
fn write_resume_hint(
    f: &mut std::fmt::Formatter<'_>,
    target: &str,
    resumable: bool,
) -> std::fmt::Result {
    if resumable {
        write!(f, " Run `min box resume --detach {target}` to start it.")
    } else {
        Ok(())
    }
}

/// A refusal of `min box stop`, `min box logs` or `min box wait` with
/// `--exec <id>` (BCLI-055, BCLI-056, BCLI-057): the text is not an exec
/// id, or the box's host knows no exec of that id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoxExecIdRefusal {
    /// The text is not an exec id. Exit 2.
    NotAnId {
        /// The box as the user named it.
        target: String,
        /// The exec id as the user typed it.
        exec_id: String,
    },
    /// The box has no exec of this id, running or ended. Exit 4.
    Unknown {
        /// The box as the user named it.
        target: String,
        /// The exec id.
        exec_id: String,
    },
    /// The box's host has no running exec of this id, and the box's events
    /// record no end for one, so no exit code is known. Exit 4.
    NoExitCode {
        /// The box as the user named it.
        target: String,
        /// The exec id.
        exec_id: String,
    },
}

impl BoxExecIdRefusal {
    /// The exit code the command ends with: 2 for text that is not an exec
    /// id, 4 for an exec that is not found.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::NotAnId { .. } => 2,
            Self::Unknown { .. } | Self::NoExitCode { .. } => 4,
        }
    }

    /// The outcome the command's tracing event records.
    #[must_use]
    pub fn outcome(&self) -> &'static str {
        match self {
            Self::NotAnId { .. } => "not an exec id",
            Self::Unknown { .. } => "no such exec",
            Self::NoExitCode { .. } => "no exit code",
        }
    }
}

impl std::fmt::Display for BoxExecIdRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hint = |target: &str| {
            format!("Run `min box show {target}` to see the commands that run in the box now.")
        };
        match self {
            Self::NotAnId { target, exec_id } => {
                write!(f, "`{exec_id}` is not an exec id. {}", hint(target))
            }
            Self::Unknown { target, exec_id } => {
                write!(f, "{target} has no exec {exec_id}. {}", hint(target))
            }
            Self::NoExitCode { target, exec_id } => write!(
                f,
                "No exit code is known for exec {exec_id} in {target}. {}",
                hint(target)
            ),
        }
    }
}

impl std::error::Error for BoxExecIdRefusal {}

/// A command in a box that ran past its own timeout and was stopped
/// (BOX-149, BCLI-053). `min box exec` and the wait for an exec end with
/// exit 124 on it, and a machine-mode run answers it with `code =
/// "timeout"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxExecTimedOut {
    message: String,
    hint: String,
}

impl BoxExecTimedOut {
    /// The exit code, as `timeout(1)` gives it.
    pub const EXIT_CODE: u8 = 124;

    /// The `code` of the machine-mode error object.
    pub const CODE: &'static str = "timeout";

    /// The command `min box exec` ran in `target` with `--timeout`, after
    /// `secs` seconds.
    #[must_use]
    pub fn exec(target: &str, secs: u64) -> Self {
        Self {
            message: format!(
                "The command in {target} ran for longer than its timeout of {secs}s and was stopped."
            ),
            hint: "Run the command again with a longer --timeout.".to_string(),
        }
    }

    /// `min box exec` in `target` with `--timeout`, when the box's host did
    /// not take the command within `secs` seconds (#4099). The command did
    /// not start, so the text does not say it ran.
    #[must_use]
    pub fn unanswered(target: &str, secs: u64) -> Self {
        Self {
            message: format!(
                "min stopped waiting for {target} after the command's timeout of {secs}s, \
                 because the box's host did not answer."
            ),
            hint: format!("Run `min box show {target}` to see the box."),
        }
    }

    /// The exec `exec_id` in `target`, as a wait for it found it.
    #[must_use]
    pub fn waited(target: &str, exec_id: &str) -> Self {
        Self {
            message: format!(
                "Exec {exec_id} in {target} ran for longer than its timeout and was stopped."
            ),
            hint: String::new(),
        }
    }

    /// The hint of the machine-mode error object.
    #[must_use]
    pub fn hint(&self) -> &str {
        &self.hint
    }
}

impl std::fmt::Display for BoxExecTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BoxExecTimedOut {}

// BOX-010 (BCLI-058): `min box rename <box> <name>`.
#[derive(Debug, Args)]
pub struct BoxRenameArgs {
    /// The box: its name, its id or the start of its id
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: String,
    /// The new name for the box
    pub new_name: String,
}

// BOX-021 (BCLI-061, BCLI-005, BCLI-006): `min box prune [--older-than <d>]
// [--parent <box>] [--yes] [--dry-run]`.
#[derive(Debug, Args)]
pub struct BoxPruneArgs {
    /// Remove only the boxes that ended at least this long ago
    ///
    /// AGE is a whole number of days, hours, minutes or seconds, such as
    /// 7d, 12h, 30m or 90s. A box ends when it stops or exits.
    #[arg(long, value_name = "AGE", value_parser = parse_box_age)]
    pub older_than: Option<std::time::Duration>,
    /// Remove only the child boxes of this box
    ///
    /// Name the box by its name, its id or the start of its id.
    #[arg(long, value_name = "BOX", add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub parent: Option<String>,
    /// Remove the boxes without asking first
    #[arg(long, short)]
    pub yes: bool,
    /// List what prune would remove, and remove nothing
    ///
    /// The list shows each box and the disk space it holds.
    #[arg(long)]
    pub dry_run: bool,
    /// Also remove boxes that hold work, such as changed files or commits
    /// not pushed to any remote
    ///
    /// Without it, prune keeps such a box, as `min box rm` does, and names
    /// it with its work.
    #[arg(long)]
    pub force: bool,
}

/// Parses the `--older-than` age of `min box prune`: a whole number with a
/// `d`, `h`, `m` or `s` unit.
pub(crate) fn parse_box_age(arg: &str) -> Result<std::time::Duration, String> {
    let units: [(char, u64); 4] = [('d', 86_400), ('h', 3_600), ('m', 60), ('s', 1)];
    let invalid = || {
        format!(
            "`{arg}` is not an age. Use a whole number of days, hours, minutes or \
             seconds, such as 7d, 12h, 30m or 90s."
        )
    };
    let unit = arg.chars().last().ok_or_else(invalid)?;
    let (_, scale) = units
        .iter()
        .find(|(suffix, _)| *suffix == unit)
        .ok_or_else(invalid)?;
    let count: u64 = arg[..arg.len() - 1].parse().map_err(|_| invalid())?;
    let secs = count.checked_mul(*scale).ok_or_else(invalid)?;
    Ok(std::time::Duration::from_secs(secs))
}

// BEP-042: `min box audit <box|self> | --parent <box|self> [-o jsonl] [--follow]`.
#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("box_or_parent").required(true).args(["target", "parent"])))]
pub struct BoxAuditArgs {
    /// The box: its name, its id or self
    ///
    /// A name reads the running box of that name, else the newest box
    /// created under it. self is the box this command runs in.
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: Option<String>,
    /// Show the records of every child box of this box
    ///
    /// Name the box by its name, its id or self. The records come together,
    /// and each one names its box.
    #[arg(long, value_name = "BOX", add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub parent: Option<String>,
    /// Write each record as one JSON line, as the proxy wrote it
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<BoxAuditOutputFormat>,
    /// Keep showing new records as the proxy writes them
    ///
    /// min shows the records so far, then each new record, until you
    /// interrupt the command.
    #[arg(long)]
    pub follow: bool,
}

/// The rendering `min box audit` writes, beside the text default.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum BoxAuditOutputFormat {
    /// One JSON object for each record
    Jsonl,
}

// BCLI-021, BCLI-022, BCLI-023 and BEP-038:
// `min box spec [<entry>|<box>] [-o toml|json|yaml]`, with the override
// flags of `min box start`. The project form keeps only `--network`.
#[derive(Debug, Args)]
pub struct BoxSpecArgs {
    /// An entry of minimal.toml, else a box
    ///
    /// min looks for an entry of this name first. Else it takes a box by its
    /// name, its id or the start of its id. With neither, min shows the
    /// project's proxy rows. Use --repo-dir to name another project.
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub target: Option<String>,
    /// Write the spec as TOML, JSON or YAML
    ///
    /// Without the flag, min writes TOML.
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<BoxSpecOutputFormat>,
    #[command(flatten)]
    pub overrides: StartOverrideArgs,
}

/// The format `min box spec` writes an entry's or a box's spec in.
#[derive(Debug, Clone, Copy, Default, ValueEnum, PartialEq, Eq)]
pub enum BoxSpecOutputFormat {
    /// TOML, with a comment that names the source of each value
    #[default]
    Toml,
    /// One JSON object
    Json,
    /// One YAML document
    Yaml,
}

#[derive(Debug, Args)]
pub struct LoadoutArgs {
    #[command(subcommand)]
    pub command: LoadoutCommand,
}

#[derive(Debug, Subcommand)]
pub enum LoadoutCommand {
    /// List your loadouts
    ///
    /// Each row shows a loadout's name and description, and how many
    /// packages, variables and patches it adds. A * marks each loadout
    /// that the default_loadouts key of the [loadouts] table in config.toml
    /// lists. When a loadout does not load, min prints its
    /// error on stderr, lists the other loadouts and exits with an error.
    #[command(visible_alias = "ls")]
    List(LoadoutListArgs),
}

#[derive(Debug, Args)]
pub struct LoadoutListArgs {
    /// Read the loadouts from this directory
    ///
    /// The default is the loadouts directory in CONFIG/minimal. CONFIG is
    /// the --config-dir directory, else $XDG_CONFIG_HOME, else ~/.config.
    #[arg(long)]
    pub dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct TaskArgs {
    #[command(subcommand)]
    pub command: TaskCommand,
}

#[derive(Debug, Subcommand)]
pub enum TaskCommand {
    /// Run a task of minimal.toml in a new box
    ///
    /// min task run creates a box, puts the project in it and runs the task
    /// there. It exits with the task's exit code. --detach starts the box,
    /// prints its id and returns.
    ///
    /// The task runs without a terminal. Piped or redirected input goes to
    /// the task, and the task reads end of file when that input ends. The
    /// task's stdout is this command's stdout. min prints its own lines on
    /// stderr, beside the task's stderr. So
    /// cat q.sql | min task run query > out.csv gives the task q.sql and
    /// writes only the task's output to out.csv.
    ///
    /// When the task ends, its box stays with the task's exit code. min
    /// task list shows the box, and min task rm removes it. Ctrl-C stops the
    /// box as min box stop does. The box stays, and min exits with code 130.
    /// For interactive work, start a session box with min session start.
    ///
    /// The box's network mode comes from --network, else the network.mode
    /// that minimal.toml declares for the task, else host_ip. Its egress
    /// rules are the network.egress keys that minimal.toml declares in
    /// [defaults], [defaults.task] or the task's own entry.
    /// --allow-subnets, --allow-dns-hosts, --allow-service and
    /// --deny-subnets add to the file's lists. --allow-protocols replaces its list. --deny-all-egress
    /// drops the file's allow_subnets and allow_dns_hosts.
    ///
    /// This command's flags go before the task's own arguments. min refuses
    /// a network or egress flag after a task argument. A task argument that
    /// has a flag's name goes after --.
    Run(TaskRunArgs),
    // BCLI-015, BCLI-030: `min box list`, filtered to task boxes.
    /// List this project's task boxes
    ///
    /// The list has task boxes in any state, in the table that min box list
    /// prints. A task that ended shows its exit code, such as exited (exit
    /// 3), until min task rm or min box prune removes its box. --all lists
    /// the task boxes of every project.
    List(TypedBoxListArgs),
    /// Show what a task printed
    ///
    /// min shows the output from the moment the box started. -f keeps showing new output
    /// until the box is removed or you interrupt the command.
    // Its completion offers task boxes only (#4006).
    #[command(mut_arg("target", |arg| arg.add(completion::task_box_completer())))]
    Logs(BoxLogsArgs),
    // BCLI-030: `min box stop`, filtered to task boxes.
    /// Stop a running task box and keep it
    ///
    /// It works as min box stop does. --force kills every process in the
    /// box at once, with no grace period.
    Stop(BoxStopArgs),
    // BCLI-030: `min box rm`, filtered to task boxes.
    /// Remove a stopped or exited task box
    ///
    /// It works as min box rm does. min refuses a running box unless you
    /// give --force.
    Rm(BoxRmArgs),
}

// BCLI-069: `--name` is the requested name of the run's box, in place of
// the task's `[box] name`.
#[derive(Debug, Args)]
pub struct TaskRunArgs {
    /// The task of minimal.toml to run
    pub task: String,
    /// Name the box, in place of the [box] name in minimal.toml
    #[arg(long)]
    pub name: Option<String>,
    // BCLI-042: no `--path`. The global `-C <dir>` names the project.
    // The same values and parser as `min session activate --network`, with
    // help worded for a task box. With no flag, the box takes the task's
    // `network.mode` from minimal.toml, else `NETWORK_DEFAULT`.
    #[arg(
        long,
        value_name = NETWORK_VALUE_NAME,
        value_parser = parse_network_mode,
        help = TASK_NETWORK_HELP,
        long_help = TASK_NETWORK_LONG_HELP
    )]
    pub network: Option<CliNetworkMode>,
    #[command(flatten)]
    pub egress: EgressArgs,
    #[command(flatten)]
    pub other: BoxOverrideArgs,
    /// Start the box, print its id and return
    ///
    /// The task gets no input.
    #[arg(long)]
    pub detach: bool,
    /// Arguments for the task, passed to the args it declares
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
    pub args: Vec<String>,
}

// BCLI-010, BCLI-035, BCLI-069, BCLI-070:
// `min box run <entry> [--name <name>] [--detach] [-- <args>…]`.
#[derive(Debug, Args)]
pub struct BoxRunArgs {
    /// The task entry of minimal.toml to run
    pub entry: String,
    /// Name the box, in place of the [box] name in minimal.toml
    #[arg(long)]
    pub name: Option<String>,
    // BCLI-026: no `--path`. The global `-C <dir>` names the project.
    /// Start the box, print its id and return
    ///
    /// The box gets no input.
    #[arg(long)]
    pub detach: bool,
    // `min task run`'s network flags, from the same definitions: both verbs
    // run a declared task through one run path.
    #[arg(
        long,
        value_name = NETWORK_VALUE_NAME,
        value_parser = parse_network_mode,
        help = TASK_NETWORK_HELP,
        long_help = TASK_NETWORK_LONG_HELP
    )]
    pub network: Option<CliNetworkMode>,
    #[command(flatten)]
    pub egress: EgressArgs,
    #[command(flatten)]
    pub other: BoxOverrideArgs,
    /// Arguments for the entry, passed to the args it declares
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
    pub args: Vec<String>,
}

// BCLI-029, BCLI-069, BCLI-070, BCLI-072, and the override flags of
// BCLI-024 and BCLI-073:
// `min box start [<entry>] [--name <name>] [--detach]`.
#[derive(Debug, Args)]
pub struct BoxStartArgs {
    /// The entry of minimal.toml to create the box from
    ///
    /// With no entry named, min uses the entry named default. A project
    /// with no session entry and no entry named default gets a default
    /// session entry, and min uses that. Else min uses the project's only
    /// entry.
    pub entry: Option<String>,
    /// Name the box, in place of the [box] name in minimal.toml
    #[arg(long)]
    pub name: Option<String>,
    /// Create the box, print its id and return
    ///
    /// min does not attach this terminal to the box.
    #[arg(long)]
    pub detach: bool,
    #[command(flatten)]
    pub overrides: StartOverrideArgs,
}

// BCLI-029, BCLI-069, BCLI-070, BCLI-071, and the override flags of
// BCLI-024 and BCLI-073:
// `min session start [<entry>] [--name <name>] [--detach]`.
#[derive(Debug, Args)]
pub struct SessionStartArgs {
    /// The session entry of minimal.toml to create the box from
    ///
    /// With no entry named, min uses the session entry named default, else
    /// the project's only session entry. A project with no session entry
    /// gets a default one.
    pub entry: Option<String>,
    /// Name the box, in place of the [box] name in minimal.toml
    #[arg(long)]
    pub name: Option<String>,
    /// Create the box, print its id and return
    ///
    /// min does not attach this terminal to the box.
    #[arg(long)]
    pub detach: bool,
    #[command(flatten)]
    pub overrides: StartOverrideArgs,
}

// The override flags of `min box start` and `min session start` (BCLI-024,
// BCLI-073). Each `[network]` flag replaces or adds to the key it names, in
// the command-line layer that applies last. The egress flags are the ones
// `min session activate` and `min task run` take, from the same definition.
//
// Deliberately NOT a doc comment: clap propagates a flattened struct's doc
// comment into the parent command's long_about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct StartOverrideArgs {
    #[arg(
        long,
        value_name = NETWORK_VALUE_NAME,
        value_parser = parse_network_mode,
        help = START_NETWORK_HELP,
        long_help = START_NETWORK_LONG_HELP
    )]
    pub network: Option<CliNetworkMode>,
    /// Publish a port of the box, as EXT:INT[/PROTO]
    ///
    /// PROTO is tcp or udp, and the default is tcp. Repeat the flag for more
    /// ports. Each one adds a port mapping to the box's network.ingress.
    /// --ingress needs --network own_ip. A task entry does not take it.
    #[arg(long = "ingress", value_name = "EXT:INT[/PROTO]")]
    pub ingress: Vec<String>,
    #[command(flatten)]
    pub egress: EgressArgs,
    /// Apply the loadout of this name
    ///
    /// min reads the loadout from CONFIG/minimal/loadouts/NAME.toml.
    /// Repeat the flag for more loadouts. With any --loadout, min does not
    /// apply the default_loadouts in the [loadouts] table of config.toml. A
    /// task entry does not take it.
    // BCLI-075: `--no-loadouts` with `--loadout` is a usage error, exit 2.
    // The conflict is declared here because the run verbs take
    // `--no-loadouts` and no `--loadout`.
    #[arg(long = "loadout", value_name = "NAME", conflicts_with = "no_loadouts")]
    pub loadout: Vec<String>,
    #[command(flatten)]
    pub other: BoxOverrideArgs,
}

// The override flags that `min box start`, `min session start`, `min task
// run` and `min box run` take beside `--network` and the egress flags, as
// `min session activate` takes them (BCLI-024, BCLI-075, BCLI-076). They
// are the rest of activate's `[network]` flags, `--no-loadouts` and
// `--no-hooks`.
//
// Deliberately NOT a doc comment: clap propagates a flattened struct's doc
// comment into the parent command's long_about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct BoxOverrideArgs {
    /// Choose how min answers the box's requests to publish a port
    ///
    /// allow publishes a port that the box asks for with min net expose, or
    /// that it listens on inside --dynamic-range. ask puts each request to
    /// the person attached to the box. deny refuses every request, and is
    /// the same as no flag. The flag sets the box's network.dynamic_ingress.
    /// It needs --network own_ip.
    #[arg(
        long = "dynamic-ingress",
        value_name = "allow|ask|deny",
        value_parser = parse_dynamic_ingress_mode
    )]
    pub dynamic_ingress: Option<boxes::DynamicIngress>,
    /// The ports that --dynamic-ingress allow accepts, as LO-HI
    ///
    /// The range includes both ends, as in 8000-8443. min refuses a request
    /// outside it. The flag needs --dynamic-ingress.
    #[arg(
        long = "dynamic-range",
        value_name = "LO-HI",
        value_parser = parse_dynamic_range,
        requires = "dynamic_ingress"
    )]
    pub dynamic_range: Option<(u16, u16)>,
    /// Let the box reach the Box Egress Proxy whatever its egress rules say
    ///
    /// Without this flag, the box's network rules drop everything the box
    /// sends to the proxy's address, unless minimal.toml grants the box a
    /// secret through the proxy. The flag takes effect with --network
    /// own_ip, and with --network host_ip on a host that runs boxes in a
    /// VM.
    #[arg(long)]
    pub credentialed_upstream: bool,
    /// Choose whether the box can send UDP to port 443, which HTTP/3 uses
    ///
    /// With block, the box never sends it. With allow, it always can. With
    /// auto, min blocks it only when the box has a credentialed upstream,
    /// and auto is the same as no flag.
    /// The flag sets the box's network.quic443, in place of the value in
    /// minimal.toml.
    #[arg(
        long = "quic443",
        value_name = "auto|block|allow",
        value_parser = parse_quic443
    )]
    pub quic443: Option<boxes::core::bep::Quic443>,
    /// Add a VPN network name to the box's network.vpn_network_names
    ///
    /// Repeat the flag for more names. The box keeps the names, but this
    /// version of minimald does not connect the box to a VPN.
    #[arg(long = "vpn-network-names", value_name = "NAME")]
    pub vpn_network_names: Vec<String>,
    /// Apply no loadouts, not even the default ones
    ///
    /// min does not apply the default_loadouts in the [loadouts] table of
    /// config.toml either.
    #[arg(long)]
    pub no_loadouts: bool,
    /// Run none of the box's lifecycle hooks
    ///
    /// min skips the hooks from the loadouts and from minimal.toml. The box
    /// keeps this choice, so it also holds when the box is attached or
    /// detached, and when it ends.
    #[arg(long)]
    pub no_hooks: bool,
}

// WireGuard mesh subcommands for authenticated remote PTask access (UC7 /
// UC2b). The mesh lets a laptop, or another host's PTasks, reach this host's
// PTasks over an encrypted tunnel. Not a doc comment: the help of min mesh
// is the doc comment on `Command::Mesh`.
#[cfg(feature = "remote-access")]
#[derive(Debug, Args)]
pub struct MeshArgs {
    #[command(subcommand)]
    pub command: MeshCommand,
}

#[cfg(feature = "remote-access")]
#[derive(Debug, Subcommand)]
pub enum MeshCommand {
    /// Record another computer's mesh address and print the key steps
    ///
    /// min mesh join writes the address to a file on this computer. Then it
    /// prints the steps to swap public keys with the other computer. You
    /// swap the keys by hand. min refuses an address with no host or with
    /// port 0.
    Join(MeshJoinArgs),
    /// Remove the mesh record that min mesh join wrote
    ///
    /// min mesh leave removes the record on this computer only. Remove
    /// this computer's peer entry on the other computer too.
    Leave,
    /// Show this computer's mesh public key, subnets and peers
    ///
    /// min mesh status asks the daemon for its WireGuard public key, the
    /// subnets it shares with the mesh and the last handshake with each
    /// peer. With no mesh set up, it says so.
    Status,
}

#[cfg(feature = "remote-access")]
#[derive(Debug, Args)]
pub struct MeshJoinArgs {
    /// The other computer's mesh address, as host:port
    pub address: String,
}

// Shared arguments for all subcommands.
//
// The `Default` value is the no-flags invocation (no overrides, native
// backend) — what a bare `min <cmd>` resolves to, and what indirect
// entrypoints like the `git-remote-min` helper mode (which git invokes
// without any of our flags) use.
//
// Deliberately NOT a doc comment: clap propagates a flattened struct's doc
// comment into the parent command's long_about, which would replace the
// top-level `min --help` description with this text.
#[derive(Debug, Default, Clone, Args)]
#[command(next_help_heading = "Global options")]
pub struct GlobalArgs {
    /// Use DIR as the project
    ///
    /// min takes this directory as the project root and does not look in
    /// the directories above it. Without the flag, min looks for the
    /// project from the current directory up.
    #[arg(long, short = 'C', global = true, value_name = "DIR")]
    pub repo_dir: Option<PathBuf>,
    // Left out of every help, as min dirs --help documents it, but not
    // hidden: clap_complete offers a hidden option only to a typed prefix.
    #[arg(
        long,
        global = true,
        value_name = "DIR",
        hide_short_help = true,
        hide_long_help = true
    )]
    pub minimal_dir: Option<PathBuf>,
    // Left out of every help, as min dirs --help documents it, but not
    // hidden: clap_complete offers a hidden option only to a typed prefix.
    #[arg(
        long,
        global = true,
        value_name = "DIR",
        hide_short_help = true,
        hide_long_help = true
    )]
    pub config_dir: Option<PathBuf>,
    /// One of: local, local-minvmd
    #[arg(long, global = true, value_name = "NAME", hide_possible_values = true)]
    pub provider: Option<Provider>,
    /// Use this named minvmd VM
    #[arg(long, global = true, value_name = "NAME")]
    pub vm: Option<String>,
    /// Fail instead of asking
    ///
    /// When a command needs you to pick, it prints the choices and fails
    /// instead of opening a picker. min session attach does this when you
    /// name no box and more than one box fits. min acts as if you gave this
    /// flag when stdin or stdout is not a terminal.
    #[arg(long, global = true, default_value_t = false)]
    pub no_input: bool,
    /// Print the detail lines of a start
    ///
    /// A box start then also prints the loadouts it applies, the box's
    /// registration with the VM host and the state of the DNS service.
    /// min box prune --dry-run lists every box it would remove.
    #[arg(long, short = 'v', global = true, default_value_t = false)]
    pub verbose: bool,
}

impl GlobalArgs {
    /// Whether the minvmd microVM backend (DM1) is selected: by
    /// `--provider local-minvmd`, or by the default a flagless command
    /// resolves at dispatch ([`crate::hosts::resolve_default_provider`]).
    pub fn use_minvmd(&self) -> bool {
        matches!(self.provider, Some(Provider::LocalMinvmd))
    }

    /// Publish `--vm` as this process's VM name so every host dir the
    /// command resolves — socket, state dir, autospawn — names the same VM
    /// (NET-052). Called once at dispatch, before any path resolution; the
    /// default VM is untouched when the flag is absent (NET-053).
    ///
    /// # Errors
    ///
    /// [`anyhow::Error`] when the name breaks the naming rule
    /// ([`paths::validate_vm_name`]).
    pub fn publish_vm_name(&self) -> anyhow::Result<()> {
        match &self.vm {
            Some(vm) => {
                crate::client::set_vm_name(vm).map_err(|err| anyhow::anyhow!("--vm: {err}"))
            }
            None => Ok(()),
        }
    }
}

#[derive(Debug, Args)]
pub struct ActivateArgs {
    /// Optional session name
    #[arg(long, short)]
    pub name: Option<String>,
    /// Project path to activate. Defaults to the directory set by
    /// `-C`/`--repo-dir`, or the current working directory when neither
    /// is given.
    pub path: Option<String>,
    // Not a flag: an internal start (the VM-host routing test) that must
    // not upload the project sets it. BCLI-042 removed `--sync`, so every
    // start from the command line uploads the project.
    #[arg(skip)]
    pub skip_upload: bool,
    // The `--network` flag is shared with `min box spec`, so the two
    // cannot drift: see [`NETWORK_HELP`].
    #[arg(
        long,
        value_name = NETWORK_VALUE_NAME,
        value_parser = parse_network_mode,
        help = NETWORK_HELP,
        long_help = NETWORK_LONG_HELP
    )]
    // `None` when `--network` is not typed, so the entry's `network.mode`
    // can apply (#3238). [`ActivateArgs::network_mode`] gives the mode.
    pub network: Option<CliNetworkMode>,
    /// Static ingress port mapping `EXT:INT[/PROTO]` (PROTO = tcp|udp, default
    /// tcp). Repeatable. Requires `--network own_ip`.
    #[arg(long = "ingress", value_name = "EXT:INT[/PROTO]")]
    pub ingress: Vec<String>,
    /// How the box's requests to publish a port while it runs are decided:
    /// `allow` publishes a port the box asks for with `min net expose` or
    /// listens on inside `--dynamic-range`, `ask` puts each request to the
    /// person attached to the box, and `deny`, the same as leaving the flag
    /// unset, refuses every request. Requires `--network own_ip`.
    #[arg(
        long = "dynamic-ingress",
        value_name = "allow|ask|deny",
        value_parser = parse_dynamic_ingress_mode
    )]
    pub dynamic_ingress: Option<boxes::DynamicIngress>,
    /// Port range `LO-HI`, both ends included, in which
    /// `--dynamic-ingress allow` accepts requests, e.g. `8000-8443`; a
    /// request outside it is refused. Requires `--dynamic-ingress`.
    #[arg(
        long = "dynamic-range",
        value_name = "LO-HI",
        value_parser = parse_dynamic_range,
        requires = "dynamic_ingress"
    )]
    pub dynamic_range: Option<(u16, u16)>,
    // The egress flags are shared with `min task run`, from one definition.
    #[command(flatten)]
    pub egress: EgressArgs,
    /// Let the box reach the Box Egress Proxy, whatever its
    /// `--allow-*`/`--deny-*` rules say. Without this flag, everything the
    /// box sends to the proxy's address is dropped. Takes effect with
    /// `--network own_ip`, and with `--network host_ip` on a host that runs
    /// boxes in a VM.
    #[arg(long)]
    pub credentialed_upstream: bool,
    /// Apply the named loadout from `<config>/minimal/loadouts/<NAME>.toml`.
    /// Repeatable. If any `--loadout` is specified, defaults from
    /// `[loadouts].default_loadouts` in the client config are ignored.
    #[arg(long = "loadout", value_name = "NAME")]
    pub loadout: Vec<String>,
    /// Apply no loadouts at all (also skips the config's
    /// `default_loadouts`). Conflicts with `--loadout`.
    #[arg(long, conflicts_with = "loadout")]
    pub no_loadouts: bool,
    /// Run none of the session's lifecycle hooks, from either the
    /// loadouts or the project's `minimal.toml`.
    ///
    /// The choice is recorded on the session, so it also applies to the
    /// attach, detach, and destroy transitions later in its life — not
    /// just to this activation. Use it to bring up a session whose
    /// project declares hooks you have not reviewed.
    #[arg(long)]
    pub no_hooks: bool,
    /// Fail instead of prompting when the daemon returns items the
    /// user policy can't auto-decide. Useful for CI and other
    /// non-interactive contexts — the error message includes a
    /// `user_policy.toml` snippet that would make the activation
    /// succeed. This mode is also selected implicitly when stdin
    /// isn't attached to a terminal.
    #[arg(long)]
    pub no_prompt: bool,
    /// Automatically attach after creation
    #[arg(long)]
    pub attach: bool,
}

impl ActivateArgs {
    /// The arguments of a `min session activate` typed with no flag and no
    /// path, from the one command model, so each default is the parser's.
    #[must_use]
    pub fn unflagged() -> Self {
        #[derive(Parser)]
        struct Unflagged {
            #[command(flatten)]
            args: ActivateArgs,
        }
        Unflagged::try_parse_from(["activate"])
            .expect("every activation flag has a default")
            .args
    }

    /// The `--network` mode, else [`NETWORK_DEFAULT`]. An activation sets
    /// `network` to the entry's `network.mode` before it reads this.
    #[must_use]
    pub fn network_mode(&self) -> CliNetworkMode {
        self.network.unwrap_or_else(default_network_mode)
    }
}

// The egress flags of a box-creating command: `min session activate`,
// `min task run` and `min box run` take them from this one definition.
// `effective_egress` applies them to the egress minimal.toml declares
// (arch#166, #3143): a list flag adds, `--allow-protocols` replaces, and
// `--deny-all-egress` only narrows, so it refuses the three allow flags.
//
// Deliberately NOT a doc comment: clap propagates a flattened struct's doc
// comment into the parent command's long_about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct EgressArgs {
    /// Allow outbound traffic to this subnet, in CIDR form such as 10.0.0.0/8
    ///
    /// Repeat the flag for more subnets. It adds to the allow_subnets that
    /// minimal.toml declares for the box. Once you give any egress flag, an
    /// --allow-subnets or --allow-dns-hosts list that neither a flag nor
    /// minimal.toml gives allows nothing, unless the host opts out. So with
    /// no allow_subnets in minimal.toml, --allow-dns-hosts github.com alone
    /// reaches no address directly. --allow-subnets 0.0.0.0/0, or
    /// allow_subnets = ["0.0.0.0/0"] in minimal.toml, allows every address.
    ///
    /// The egress flags work with --network own_ip and --network host_ip.
    /// own_ip enforces every rule. On a host_ip box, a host that filters
    /// each box enforces only --deny-all-egress, and refuses a box with any
    /// other egress rule. Any other host runs a host_ip box with the rules
    /// unenforced. --network none rejects every egress flag.
    ///
    /// min box show BOX --network shows the rules a box ended up with.
    #[arg(long = "allow-subnets", value_name = "CIDR")]
    pub allow_subnets: Vec<String>,
    /// Allow outbound traffic to this DNS host name, such as github.com
    ///
    /// Repeat the flag for more hosts. It adds to the allow_dns_hosts that
    /// minimal.toml declares for the box. When neither --allow-subnets nor
    /// minimal.toml allows a subnet, the box reaches the named hosts by name
    /// and no address directly.
    #[arg(long = "allow-dns-hosts", value_name = "HOST", value_parser = parse_dns_host)]
    pub allow_dns_hosts: Vec<String>,
    /// Allow outbound traffic to every host of this service, such as github
    ///
    /// The service comes from the built-in Service Library. The flag is the
    /// same as --allow-dns-hosts with each of the service's hosts. Repeat
    /// it for more services. It adds no secret. min box spec shows the
    /// hosts it added.
    #[arg(long = "allow-service", value_name = "NAME", value_parser = parse_service_name)]
    pub allow_service: Vec<String>,
    /// Allow this outbound protocol: tcp, udp or icmp
    ///
    /// Repeat the flag for more protocols. It replaces the allow_protocols
    /// that minimal.toml declares for the box. Without the flag, the box uses
    /// the allow_protocols that minimal.toml declares, and with none there,
    /// every protocol. It narrows what the other allow flags admit, and
    /// admits nothing on its own.
    #[arg(long = "allow-protocols", value_name = "PROTO")]
    pub allow_protocols: Vec<String>,
    /// Deny outbound traffic to this subnet, in CIDR form
    ///
    /// The denied range comes out of what the allow flags admit. Repeat the
    /// flag for more subnets. It adds to the deny_subnets that minimal.toml
    /// declares for the box, so it never drops a range the file denies.
    #[arg(long = "deny-subnets", value_name = "CIDR")]
    pub deny_subnets: Vec<String>,
    /// Let the box reach no external address
    ///
    /// min drops every allow_subnets and allow_dns_hosts value that
    /// minimal.toml declares for the box. The flag cannot be combined with
    /// --allow-subnets, --allow-dns-hosts or --allow-service. The file's
    /// allow_protocols and deny_subnets stay, and --deny-subnets and
    /// --allow-protocols still apply. Unless the host opts out, a --network
    /// own_ip box with no egress rules already reaches no external address.
    /// With --network host_ip, the host enforces it only when it can filter
    /// each box.
    #[arg(
        long = "deny-all-egress",
        conflicts_with_all = ["allow_subnets", "allow_dns_hosts", "allow_service"]
    )]
    pub deny_all_egress: bool,
}

/// Which daemon backend (box host) serves sessions, as `--provider` names it.
///
/// On Linux `local` is the host-native daemon (DM2) and `local-minvmd` runs
/// `minimald` inside the minvmd microVM (DM1). A command without
/// `--provider` takes `MIN_PROVIDER`, then the `provider` key of
/// `config.toml`, then `local-minvmd` where `/dev/kvm` opens for reading and
/// writing and `local` otherwise ([`crate::hosts::resolve_default_provider`]).
/// On macOS minvmd is the only backend, so the choice has no effect there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Provider {
    /// Linux: run minimald natively on the host (the default where
    /// /dev/kvm does not open).
    Local,
    /// Run minimald inside the minvmd microVM (the Linux default where
    /// /dev/kvm opens).
    LocalMinvmd,
    /// The old name of `local`.
    // BCLI-046: read as `local` for one release, with a hint on stderr
    // after the command ends.
    #[value(hide = true)]
    LocalMinimald,
}

/// CLI surface for [`boxes::NetworkMode`]. Parsed by hand in
/// [`parse_network_mode`] rather than derived from a `ValueEnum`: the hand
/// parser is what accepts the legacy hyphenated spellings with a rename hint,
/// which a derived enum cannot, and it keeps the `boxes` crate free of a
/// clap dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliNetworkMode {
    NoNet,
    HostNet,
    OwnIp,
}

/// The `--network` value name, shared by `min session activate` and
/// `min box spec`.
pub(crate) const NETWORK_VALUE_NAME: &str = "none|host_ip|own_ip";

/// The `--network` default, shared by `min session activate` and `min box
/// spec`, so a preview with no flag is of a box created with no flag.
pub(crate) const NETWORK_DEFAULT: &str = "host_ip";

/// The mode of [`NETWORK_DEFAULT`].
pub(crate) fn default_network_mode() -> CliNetworkMode {
    parse_network_mode(NETWORK_DEFAULT).expect("the default network mode parses")
}

/// The first paragraph of the `--network` help, as a literal so that
/// [`NETWORK_LONG_HELP`] can extend it.
macro_rules! network_help {
    () => {
        "Network mode for the session: `none` gives the session no network (every socket it \
         opens to a destination outside itself fails), `host_ip` shares the host's network \
         namespace, and `own_ip` gives the session its own IP address, so `--ingress` can \
         publish ports; unless the host opts out, an `own_ip` session with no egress rules can \
         reach no external address. With no flag, the session takes the `network.mode` \
         minimal.toml declares for it, else `host_ip`"
    };
}

/// The `--network` short help, shared by `min session activate` and `min
/// box spec`.
pub(crate) const NETWORK_HELP: &str = network_help!();

/// The `--network` long help: the short help and the legacy spellings.
pub(crate) const NETWORK_LONG_HELP: &str = concat!(
    network_help!(),
    ".\n\n",
    "The hyphenated spellings `no-net`, `host-net`, and `own-ip` are still accepted, but each \
     prints a one-line hint naming the current spelling."
);

/// The one-line `--network` help of `min box start`, `min session start`,
/// `min task run` and `min box run`, as a literal so that the long helps
/// can open with it.
macro_rules! box_network_help {
    () => {
        "Choose the box's network: none, host_ip or own_ip"
    };
}

/// The legacy-spelling paragraph that ends each box `--network` long help.
macro_rules! network_spellings_help {
    () => {
        "min still accepts the old spellings no-net, host-net and own-ip. Each one prints a \
         one-line hint with the new spelling."
    };
}

/// The `--network` short help of `min task run` and `min box run`.
pub(crate) const TASK_NETWORK_HELP: &str = box_network_help!();

/// The `--network` long help of `min task run` and `min box run`: the
/// modes, the default, the VM-host refusal and the legacy spellings.
/// Neither verb takes `--ingress` yet (#3163), so this names neither a
/// session nor ingress.
pub(crate) const TASK_NETWORK_LONG_HELP: &str = concat!(
    box_network_help!(),
    ".\n\n",
    "With none, the box has no network. Each socket it opens to a destination outside the box \
     fails. host_ip shares the host's network namespace. own_ip gives the box its own IP \
     address. Unless the host opts out, an own_ip box with no egress rules reaches no external \
     address.\n\n",
    "Without the flag, the box takes the network.mode that minimal.toml declares for the task, \
     else host_ip.\n\n",
    "On a host that runs boxes in a VM, min refuses own_ip.\n\n",
    network_spellings_help!()
);

/// The `--network` short help of `min box start` and `min session start`.
pub(crate) const START_NETWORK_HELP: &str = box_network_help!();

/// The `--network` long help of `min box start` and `min session start`:
/// the modes, the default, the VM-host refusal of a task entry and the
/// legacy spellings.
pub(crate) const START_NETWORK_LONG_HELP: &str = concat!(
    box_network_help!(),
    ".\n\n",
    "With none, the box has no network. Each socket it opens to a destination outside the box \
     fails. host_ip shares the host's network namespace. own_ip gives the box its own IP \
     address, so --ingress can publish its ports.\n\n",
    "The flag replaces the network.mode of the entry. Without the flag, the box takes the \
     network.mode that minimal.toml declares for the entry, else host_ip.\n\n",
    "On a host that runs boxes in a VM, min refuses own_ip for a task entry.\n\n",
    network_spellings_help!()
);

/// The parser of `--allow-service`: a name the Service Library holds
/// (gominimal/arch#209). Any other name is a usage error that lists the
/// services.
pub(crate) fn parse_service_name(raw: &str) -> Result<String, String> {
    if boxes::core::services::service(raw).is_some() {
        return Ok(raw.to_owned());
    }
    Err(format!(
        "there is no service named {raw}. The services are: {}",
        boxes::core::services::service_names().join(", ")
    ))
}

/// The value of one `--allow-dns-hosts`: a DNS hostname, checked as the
/// egress policy checks it, so a bad host is a usage error (exit 2) before
/// anything runs (BCLI-034). Clap quotes the value in front of this text.
pub(crate) fn parse_dns_host(raw: &str) -> Result<String, String> {
    if boxes::is_valid_dns_host(raw) {
        return Ok(raw.to_owned());
    }
    Err(
        "not a valid DNS hostname. Wildcards are not supported. Write an \
         internationalized name in its punycode xn-- form."
            .to_owned(),
    )
}

/// Parses the `--network <none|host_ip|own_ip>` value (NET-037). The
/// hyphenated spellings `no-net`, `host-net`, and `own-ip` predate the
/// rename to the underscore forms and still parse to the same modes, each
/// printing a one-line hint naming the current spelling, so scripts and
/// muscle memory keep working through the rename window. Anything else is
/// a clap error.
pub(crate) fn parse_network_mode(raw: &str) -> Result<CliNetworkMode, String> {
    let mode = match raw {
        "none" | "no-net" => CliNetworkMode::NoNet,
        "host_ip" | "host-net" => CliNetworkMode::HostNet,
        "own_ip" | "own-ip" => CliNetworkMode::OwnIp,
        _ => {
            return Err("expected one of none, host_ip, own_ip (the hyphenated \
                 no-net, host-net, own-ip are accepted as legacy spellings)"
                .to_owned());
        }
    };
    if let Some(hint) = legacy_network_hint(raw) {
        eprintln!("{hint}");
    }
    Ok(mode)
}

/// The rename hint for a legacy `--network` spelling: one line naming the
/// spelling typed and the current one. `None` for a current spelling, so
/// only the old forms are announced. The line is the one `[network] mode`
/// prints for the same spelling in minimal.toml (BOX-079), so the flag and
/// the table cannot drift.
pub(crate) fn legacy_network_hint(raw: &str) -> Option<String> {
    mfile::network::legacy_mode_hint(raw)
}

#[cfg(test)]
mod network_hint_tests {
    use super::legacy_network_hint;

    // BOX-079 with NET-037: the `--network` flag and `[network] mode` print
    // one hint, the same line for the same legacy spelling.
    #[test]
    fn network_flag_and_table_share_one_hint() {
        for (legacy, current) in mfile::network::LEGACY_MODES {
            let flag = legacy_network_hint(legacy).expect("a legacy spelling carries a hint");
            let mut spec: toml::Table =
                toml::from_str(&format!("[network]\nmode = \"{legacy}\"\n"))
                    .expect("test TOML parses");
            let table = mfile::network::canonicalize(&mut spec).expect("the table is accepted");
            assert_eq!(
                table,
                std::slice::from_ref(&flag),
                "one hint, the same line"
            );
            assert!(flag.contains(&format!("--network {current}")), "{flag}");
            assert!(flag.contains(&format!("mode = \"{current}\"")), "{flag}");
        }
        for current in mfile::network::MODES {
            assert_eq!(legacy_network_hint(current), None);
        }
    }
}

impl From<CliNetworkMode> for boxes::NetworkMode {
    fn from(m: CliNetworkMode) -> Self {
        match m {
            CliNetworkMode::NoNet => boxes::NetworkMode::NoNet,
            CliNetworkMode::HostNet => boxes::NetworkMode::HostNet,
            CliNetworkMode::OwnIp => boxes::NetworkMode::OwnIp,
        }
    }
}

/// Parse an `--ingress EXT:INT[/PROTO]` spec into a [`boxes::PortMapping`].
/// PROTO defaults to tcp; only tcp/udp are accepted (gvproxy's static forwarder
/// exposes no other transport).
pub(crate) fn parse_ingress_mapping(spec: &str) -> Result<boxes::PortMapping, anyhow::Error> {
    let (ports, proto) = match spec.split_once('/') {
        Some((ports, proto)) => (ports, parse_ingress_proto(proto)?),
        None => (spec, boxes::IpProto::Tcp),
    };
    let (ext, int) = ports
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("ingress '{spec}': expected EXT:INT[/PROTO]"))?;
    let external_port = ext
        .parse::<u16>()
        .map_err(|_| anyhow::anyhow!("ingress '{spec}': invalid external port '{ext}'"))?;
    let internal_port = int
        .parse::<u16>()
        .map_err(|_| anyhow::anyhow!("ingress '{spec}': invalid internal port '{int}'"))?;
    if internal_port == 0 {
        anyhow::bail!(
            "ingress '{spec}': internal port 0 is reserved — choose an internal port >= 1"
        );
    }
    Ok(boxes::PortMapping {
        external_port,
        internal_port,
        proto,
    })
}

pub(crate) fn parse_ingress_proto(proto: &str) -> Result<boxes::IpProto, anyhow::Error> {
    match proto.to_ascii_lowercase().as_str() {
        "tcp" => Ok(boxes::IpProto::Tcp),
        "udp" => Ok(boxes::IpProto::Udp),
        other => Err(anyhow::anyhow!(
            "ingress: unsupported protocol '{other}' (use tcp or udp)"
        )),
    }
}

/// Parse a `--dynamic-ingress <allow|ask|deny>` value (NET-043) into the
/// [`boxes::DynamicIngress`] stance the create request carries. The
/// snake_case spellings are the record's own — the same words
/// `min session policy` prints back — so what a person types to create the
/// box is what they read from it later. `deny` parses the same as an unset
/// flag reads: both are the deny-all default the policy module evaluates
/// them as, but spelling it is still meaningful — it makes the ingress
/// declaration, so `min session policy` shows the resolved row rather than
/// no ingress block at all.
pub(crate) fn parse_dynamic_ingress_mode(raw: &str) -> Result<boxes::DynamicIngress, String> {
    match raw {
        "allow" => Ok(boxes::DynamicIngress::Allow),
        "deny" => Ok(boxes::DynamicIngress::Deny),
        "ask" => Ok(boxes::DynamicIngress::Ask),
        other => Err(format!(
            "dynamic ingress: unknown mode '{other}' (expected allow, ask, or deny)"
        )),
    }
}

/// Parse a `--quic443` value into the box's stance on UDP to port 443
/// (BCLI-024, BEP-018).
pub(crate) fn parse_quic443(raw: &str) -> Result<boxes::core::bep::Quic443, String> {
    use boxes::core::bep::Quic443;
    match raw {
        "auto" => Ok(Quic443::Auto),
        "block" => Ok(Quic443::Block),
        "allow" => Ok(Quic443::Allow),
        other => Err(format!(
            "unknown value '{other}'. Use auto, block or allow."
        )),
    }
}

/// Parse a `--dynamic-range <lo>-<hi>` value (NET-043) into the inclusive
/// `(lo, hi)` pair the create request's `dynamic_allowed_range` carries.
/// A malformed value (no `-`, a non-numeric end, a port outside u16), an
/// inverted one (`hi` below `lo`), or a privileged one (`lo` below
/// [`boxes::MIN_DYNAMIC_INGRESS_PORT`]) is a create-time error here, at the flag,
/// rather than a daemon-side refusal after the box's directory exists: the
/// user sees what they typed named in the error, with no half-created
/// session behind it.
pub(crate) fn parse_dynamic_range(raw: &str) -> Result<(u16, u16), String> {
    let (lo, hi) = raw
        .split_once('-')
        .ok_or_else(|| format!("dynamic range '{raw}': expected LO-HI (e.g. 8000-8443)"))?;
    let lo = lo
        .trim()
        .parse::<u16>()
        .map_err(|_| format!("dynamic range '{raw}': '{lo}' is not a valid port number"))?;
    let hi = hi
        .trim()
        .parse::<u16>()
        .map_err(|_| format!("dynamic range '{raw}': '{hi}' is not a valid port number"))?;
    if hi < lo {
        return Err(format!(
            "dynamic range '{raw}': the upper end must not be below the lower end"
        ));
    }
    // The launch check's own bound and wording (`validate_policy`), so a
    // privileged range is refused here, at the flag, in the same words.
    if lo < boxes::MIN_DYNAMIC_INGRESS_PORT {
        return Err(format!(
            "dynamic range '{raw}': {}",
            boxes::PolicyError::PrivilegedDynamicRange { lo }
        ));
    }
    Ok((lo, hi))
}

/// Parse an `--allow-protocols <PROTO>` spec into an [`boxes::IpProto`].
/// Egress rules name any transport the policy type carries, so unlike the
/// ingress parser (whose vocabulary is gvproxy's static forwarder's), icmp is
/// accepted here.
pub(crate) fn parse_egress_proto(proto: &str) -> Result<boxes::IpProto, anyhow::Error> {
    match proto.to_ascii_lowercase().as_str() {
        "tcp" => Ok(boxes::IpProto::Tcp),
        "udp" => Ok(boxes::IpProto::Udp),
        "icmp" => Ok(boxes::IpProto::Icmp),
        other => Err(anyhow::anyhow!(
            "egress: unsupported protocol '{other}' (use tcp, udp, or icmp)"
        )),
    }
}

/// Parse a `net forward <LOCAL>:<PORT>` spec into its laptop-side listener
/// port and its box-side target port.
pub(crate) fn parse_forward_spec(spec: &str) -> Result<(u16, u16), anyhow::Error> {
    let (local, port) = spec
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("forward '{spec}': expected LOCAL:PORT"))?;
    let local_port = local
        .parse::<u16>()
        .map_err(|_| anyhow::anyhow!("forward '{spec}': invalid local port '{local}'"))?;
    let box_port = port
        .parse::<u16>()
        .map_err(|_| anyhow::anyhow!("forward '{spec}': invalid box port '{port}'"))?;
    if box_port == 0 {
        anyhow::bail!("forward '{spec}': box port must be 1-65535");
    }
    Ok((local_port, box_port))
}

#[derive(Debug, Args)]
pub struct AttachArgs {
    /// The session box: its name, its id or the start of its id
    ///
    /// You can also name the box as provider/host/name. Omit it to attach
    /// to this project's session box.
    #[arg(add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub session: Option<String>,
}

#[derive(Debug, Args)]
pub struct LsArgs {
    /// Write the boxes as one JSON array, as `min box list --all -o json`
    /// does. The same as `-o json`
    #[arg(long, conflicts_with = "output")]
    pub json: bool,
    /// `json` writes the boxes as one JSON array; `wide` adds the ID,
    /// NETWORK, ADDRESS, PROVIDER, HOST, PARENT and LAST ACTIVITY columns,
    /// as `min box list -o wide` does, and a footer with each host's
    /// resources and the addresses that open box names on this computer
    #[arg(short = 'o', long = "output", value_enum)]
    pub output: Option<BoxListOutputFormat>,
}

impl LsArgs {
    /// The rendering asked for: `--json` is `-o json`.
    #[must_use]
    pub fn output(&self) -> Option<BoxListOutputFormat> {
        if self.json {
            Some(BoxListOutputFormat::Json)
        } else {
            self.output
        }
    }
}

#[derive(Debug, Args)]
pub struct NetArgs {
    #[command(subcommand)]
    pub command: NetCommand,
}

#[derive(Debug, Subcommand)]
pub enum NetCommand {
    /// Forward a port of a box to localhost on this computer
    ///
    /// min listens on localhost:LOCAL and sends each connection it accepts
    /// to 127.0.0.1:PORT inside the box. You install nothing in the box.
    /// min stays in the foreground. The forward ends when you
    /// press Ctrl-C, when the box is removed, or when the daemon that runs
    /// the box stops.
    Forward(NetForwardArgs),
}

#[derive(Debug, Args)]
pub struct NetForwardArgs {
    /// The box: its name, its id or the start of its id
    #[arg(value_name = "BOX", add = completion::box_completer(), value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub session: String,
    /// The ports, as LOCAL:PORT
    ///
    /// LOCAL is the port on this computer, and PORT is the port in the box.
    /// 8080:3000 answers on localhost:8080 with the service on port 3000 in
    /// the box. A LOCAL of 0 picks a free port, and min prints the port it
    /// picked.
    #[arg(value_name = "LOCAL:PORT")]
    pub spec: String,
}

#[derive(Debug, Args)]
pub struct FinalizeInstallArgs {
    /// List each part of the install and its state, and run nothing
    #[arg(long)]
    pub show: bool,
    /// With --show, also print the script that min would run
    ///
    /// The list goes to stderr and the script to stdout, so you can save
    /// the script, read it and run it with sudo sh yourself.
    #[arg(long, requires = "show", conflicts_with = "json")]
    pub script: bool,
    /// With --show, print the list as JSON
    ///
    /// The JSON follows the min/v1/finalize-install schema. min exits
    /// non-zero while a part is missing.
    #[arg(long, requires = "show", conflicts_with = "undo")]
    pub json: bool,
    /// Remove everything that the script installed on this computer
    ///
    /// The removal also runs with sudo. With --show --script, min prints
    /// the removal script instead and runs nothing. It works with no daemon
    /// running, and on a computer where nothing is installed.
    #[arg(long)]
    pub undo: bool,
    /// Set the two connection-mark bits that egress enforcement uses
    ///
    /// Give two bits next to each other in hex, such as 0x0c000000. Use it
    /// when another firewall rule already uses the default bits. The boot
    /// service keeps the value.
    #[arg(
        long,
        value_name = "MASK",
        value_parser = crate::cmd::parse_ct_mark_mask,
        conflicts_with = "undo"
    )]
    pub ct_mark_mask: Option<u32>,
    /// On Linux, also add you to the group of the TPM device, so the TPM seals the key of an encrypted file store that Minimal makes after your next login. A store whose key is in a file already keeps it there. The group lets every program you run send the TPM any command, which on a TPM whose owner and lockout hierarchies have no password includes clearing it
    #[arg(long, conflicts_with = "undo")]
    pub tpm: bool,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Write minimal.toml without showing it and asking first
    #[arg(long, short, default_value_t = false)]
    pub yes: bool,
    /// Replace a minimal.toml that exists
    ///
    /// Without --force, min init refuses when the file exists. min keeps
    /// no copy of the old file.
    #[arg(long, default_value_t = false)]
    pub force: bool,
    // BCLI-018: `<entry> --type <type>` appends one entry; each noun flag is
    // the same append with that noun as the type. The flags are checked by
    // hand in `cmd_init`, not with clap conflicts, so a conflict prints the
    // one message the task fixes.
    /// Add an entry with this name to minimal.toml, with --type
    ///
    /// Use 1 to 63 characters: a-z, 0-9 and hyphens. The name cannot start
    /// or end with a hyphen. Some names are reserved.
    ///
    /// min looks for minimal.toml in this directory and the ones above it.
    /// With -C, min looks only in that directory.
    #[arg(value_name = "ENTRY")]
    pub entry: Option<String>,
    /// Give the new entry this Box Type
    ///
    /// Use session, task, or a type from [box_types] that builds on one of
    /// them.
    #[arg(long = "type", value_name = "TYPE")]
    pub box_type: Option<String>,
    /// Add a session entry with this name
    ///
    /// It does what min init NAME --type session does.
    #[arg(long, value_name = "NAME")]
    pub session: Option<String>,
    /// Add a task entry with this name
    ///
    /// It does what min init NAME --type task does.
    #[arg(long, value_name = "NAME")]
    pub task: Option<String>,
}

#[derive(Debug, Args)]
pub struct AddArgs {
    #[command(flatten)]
    pub kind: AddKind,

    /// The packages to add, separated by spaces
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = false, num_args = 0..)]
    pub packages: Vec<String>,
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct AddKind {
    /// Add the packages to every new session box
    ///
    /// min add writes the packages to [defaults.session] in minimal.toml.
    /// Each new session box has them. A box that already exists does not
    /// get them, even when it starts again. To add them to a running box,
    /// run min add inside that box.
    // 0.8 keeps the old spelling `--session` as a hidden alias. Clap
    // leaves a hidden alias out of the help, the usage line and its
    // errors, and the alias satisfies the required kind group and its
    // conflicts as --box does. `cmd_add` prints the rename hint when
    // argv holds a typed `--session`. 0.9 removes the alias.
    #[arg(long = "box", alias = "session")]
    pub in_box: bool,
    /// Add the packages as runtime dependencies of the project
    ///
    /// min add writes them to runtime_packages in the [stack] table of
    /// minimal.toml.
    #[arg(long)]
    pub runtime: bool,
    /// Add the packages as build dependencies of the project
    ///
    /// min add writes them to build_packages in the [stack] table of
    /// minimal.toml.
    #[arg(long)]
    pub build: bool,
    /// Add the packages to the task with this name
    ///
    /// min add writes them to the packages list of the task in
    /// minimal.toml. The task must exist. min add does not create it.
    #[arg(long)]
    pub task: Option<String>,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {}

#[cfg(debug_assertions)]
#[derive(Debug, Args)]
pub struct SpinArgs {
    /// How long to keep the spinner visible before auto-exiting.
    /// Ctrl-C cuts it short.
    #[arg(long, default_value_t = 10)]
    pub seconds: u64,
}

/// `min update-check`: see [`crate::update_check`].
#[derive(Debug, Default, Args)]
pub struct UpdateCheckArgs {
    /// Check without printing anything and keep the answer for the next
    /// command, as the daily check does. Always exits 0.
    #[arg(long, conflicts_with = "dry_run")]
    pub background: bool,
    /// Print the request that would be made, and the switch that stops it
    /// if one is set, without making it.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct ProxyArgs {
    /// UDS socket path to connect to
    #[arg(long)]
    pub socket: Option<String>,
    /// The `min` process this proxy serves (ssh's parent): the proxy exits,
    /// closing the daemon connection, once that process is gone.
    #[arg(long, hide = true)]
    pub owner: Option<u32>,
    /// A file the owner holds an exclusive `flock` on for its lifetime: the
    /// proxy exits the moment it can take that lock, which the kernel
    /// releases on any end of the owner, a SIGKILL included. The pid above
    /// is the fallback where no lock was handed.
    #[arg(long, hide = true)]
    pub owner_lock: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub command: AuthCommand,
}

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Sign in to GitHub so your boxes can reach your repositories
    ///
    /// min opens GitHub in your browser. With --device, or in a build
    /// without browser sign-in, min prints a code to enter at github.com
    /// instead. min keeps the token in the host keychain. On a Linux host
    /// with no Secret Service keyring, min keeps it in an encrypted file in
    /// your home directory. When the Minimal GitHub App has no
    /// installation, min names the page where you choose the repositories
    /// your boxes can reach.
    Login(AuthLoginArgs),
    /// Show the GitHub account you are signed in as, and when its token
    /// expires
    ///
    /// min never prints the token. On Linux, it also names each key of the
    /// Box Egress Proxy that Secret Service holds, which any program you run
    /// can copy.
    Status,
    /// Sign out of GitHub and remove the sign-in from the host keychain
    ///
    /// min also asks GitHub to revoke the sign-in. Boxes created before the
    /// sign-out lose GitHub access at their next request. Their processes
    /// keep running. A later min auth login does not give those boxes
    /// access again.
    Logout,
}

#[derive(Debug, Args)]
pub struct AuthLoginArgs {
    /// Sign in with a code that you enter at github.com
    ///
    /// Use it when this computer has no browser, or when you sign in from a
    /// browser on another computer.
    #[arg(long)]
    pub device: bool,
}

#[derive(Debug, Args)]
pub struct SecretArgs {
    #[command(subcommand)]
    pub command: SecretCommand,
}

#[derive(Debug, Subcommand)]
pub enum SecretCommand {
    /// Store a secret in the host keychain under a name
    ///
    /// min reads the value from the terminal, or from standard input when it
    /// is not a terminal. It prints only the name, never the value. For the
    /// name of a service of the built-in library, or with --authority and a
    /// header or field, min also writes the secret's rule to config.toml.
    ///
    /// On macOS, only the Box Egress Proxy reads the stored value without a
    /// prompt. On Linux, the host keychain is Secret Service, where any
    /// program you run can read the value.
    Set(SecretSetArgs),
    /// List the stored secrets and the rules that send them
    ///
    /// Each secret shows its store, the hosts its rule sends it to, the
    /// header or field that carries it and the rule's consent action. It
    /// also shows whether the Box Egress Proxy reads the secret without a
    /// prompt. min never prints a value.
    #[command(alias = "ls")]
    List(SecretListArgs),
    /// Remove a stored secret and its rule
    ///
    /// When config.toml holds the secret's rule, min shows the rule and asks
    /// before it removes the secret and the rule. --yes removes both
    /// without asking. Without a terminal and without --yes, min refuses
    /// and changes nothing.
    Rm(SecretRmArgs),
}

/// The long help of the name of `min secret set`: a name of the Service
/// Library gets that service's rule, and each service that holds a stored
/// secret is listed with the variable the provider's tools read it from
/// (gominimal/minimal#3916), so two services with the same injection form
/// are told apart by their variable.
fn secret_name_long_help() -> String {
    use boxes::core::services::{SERVICE_LIBRARY, ServiceSecret};
    let mut help = String::from(
        "The name to store the secret under. Use up to 128 ASCII letters, digits, dots, \
         underscores and hyphens. The name cannot start with a hyphen. A name of a service of \
         the built-in library writes that service's rule, which copies the service's hosts \
         and the header that carries the secret, and takes no --authority, --header, \
         --prefix or --basic-auth. These services hold a stored secret, each with the \
         variable that the provider's tools read it from:\n",
    );
    let width = SERVICE_LIBRARY
        .iter()
        .map(|service| service.name.len())
        .max()
        .unwrap_or(0);
    for service in SERVICE_LIBRARY {
        if let (ServiceSecret::Store { .. }, Some(env)) = (service.secret, service.env) {
            help.push_str(&format!("\n  {:<width$}  {env}", service.name));
        }
    }
    help
}

#[derive(Debug, Args)]
pub struct SecretSetArgs {
    /// The name to store the secret under, such as anthropic-api-key
    ///
    /// Use up to 128 ASCII letters, digits, dots, underscores and hyphens.
    /// The name cannot start with a hyphen.
    #[arg(long_help = secret_name_long_help())]
    pub id: String,
    /// Keep the secret in this store, keychain by default
    ///
    /// The one store, and the default, is keychain.
    #[arg(long)]
    pub store: Option<String>,
    // Neither of these fields carries a value into the store: each one is
    // here so that `set` refuses a value given on the command line with its
    // own message (BEP-050), not with a generic usage error.
    #[arg(hide = true)]
    pub value: Option<String>,
    #[arg(long = "env", alias = "from-env", value_name = "VAR", hide = true)]
    pub env: Option<String>,
    /// Send the secret to this host or host:port
    ///
    /// Repeat it for more hosts. min writes the secret's rule to config.toml. Give --header or
    /// --basic-auth with it.
    #[arg(long, value_name = "HOST[:PORT]", requires = "form")]
    pub authority: Vec<String>,
    /// Send the secret in this HTTP header
    #[arg(long, value_name = "NAME", group = "form", requires = "authority")]
    pub header: Option<String>,
    /// Put this text before the secret in the header, such as "Bearer "
    #[arg(long, value_name = "TEXT", requires = "header")]
    pub prefix: Option<String>,
    /// Send the secret as this HTTP basic authentication field: user or
    /// password
    #[arg(long, value_name = "FIELD", group = "form", requires = "authority")]
    pub basic_auth: Option<String>,
    /// Replace a different rule for this secret without asking
    ///
    /// Without a terminal and without --yes, min refuses to replace the rule
    /// and changes nothing.
    #[arg(long, short)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct SecretListArgs {
    /// List this store, keychain by default
    ///
    /// The one store, and the default, is keychain.
    #[arg(long)]
    pub store: Option<String>,
    /// Show each secret's store and whole rule, and whether the Box Egress
    /// Proxy reads it without a prompt
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Args)]
pub struct SecretRmArgs {
    /// The name of the secret to remove
    pub id: String,
    /// Remove the secret from this store, keychain by default
    ///
    /// The one store, and the default, is keychain.
    #[arg(long)]
    pub store: Option<String>,
    /// Remove the secret's rule in config.toml too, without asking
    #[arg(long, short)]
    pub yes: bool,
}

/// Arguments for the hidden `min complete-session-str`.
#[derive(Debug, Args)]
pub struct CompleteSessionStrArgs {
    /// Only offer candidates starting with this prefix (default: all).
    pub prefix: Option<String>,
}

#[derive(Debug, clap::Args)]
pub struct CompletionsArgs {
    #[command(subcommand)]
    pub command: CompletionsCommand,
}

#[derive(Debug, Subcommand)]
pub enum CompletionsCommand {
    /// Print the tab completion setup for one shell
    ///
    /// min prints a short script on stdout. Load it in your shell, or
    /// add the line that loads it to your shell's startup file. The script
    /// asks min what to complete, so box names stay current.
    #[command(
        after_long_help = "Examples:\n  source <(min completions print bash)\n  min completions print fish > ~/.config/fish/completions/min.fish"
    )]
    Print(CompletionsPrintArgs),
    /// Set up tab completion for bash, zsh and fish
    #[command(
        long_about = "Set up tab completion for bash, zsh and fish\n\nmin writes the setup to each shell's completion directory in your home\ndirectory, and prints each path it wrote on stdout:\n\n  bash  ${XDG_DATA_HOME:-~/.local/share}/bash-completion/completions/min\n  zsh   ${XDG_DATA_HOME:-~/.local/share}/zsh/completions/_min\n  fish  ${XDG_CONFIG_HOME:-~/.config}/fish/completions/min.fish\n\nFor zsh, min also removes ${ZDOTDIR:-$HOME}/.zcompdump when it exists, so\nzsh loads the new file. min names the removed file on stderr.\n\nWhen min cannot write for one shell, it prints a warning on stderr and\ngoes on with the next shell. It still exits 0.",
        after_long_help = "Examples:\n  min completions install\n  min completions install zsh"
    )]
    Install(CompletionsInstallArgs),
}

#[derive(Debug, Args)]
pub struct CompletionsPrintArgs {
    /// The shell to print the setup for
    #[arg(value_parser)]
    pub shell: Shell,
}

#[derive(Debug, Args)]
pub struct CompletionsInstallArgs {
    /// The shells to set up, every one of them when you name none
    pub shells: Vec<completions::InstallShell>,
}
