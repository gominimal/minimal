use std::fmt;
use std::path::PathBuf;

/// The errors possible when working with the minimal file.
#[derive(Debug)]
pub enum Error {
    IO(&'static str, PathBuf, std::io::Error),
    Format(toml::de::Error),
    /// An `[upstream]` or sideload table does not deserialize into the untagged `LinkConfig` enum.
    /// serde's error names neither the file nor the field, so this carries the 1-based line the
    /// table starts on and its header.
    LinkConfig {
        path: Option<PathBuf>,
        line: Option<usize>,
        table: Option<String>,
        source: Box<toml::de::Error>,
    },
    NotFound,
    ConflictingLayouts(Vec<PathBuf>),
    MissingParamDefault(String),
    /// A task sets more than one action key: the task name, then the keys.
    MultipleTaskActions(String, Vec<String>),
    /// The file sets the `harness` key, which sets no stack. The named stack is silently absent,
    /// and the missing toolchain surfaces later as a bare linker error.
    HarnessTable(Option<PathBuf>),
    /// An entry breaks a naming rule or a `type` rule.
    InvalidEntryName {
        table: &'static str,
        name: String,
        rule: EntryNameRule,
    },
    /// An expanded box spec carries a key it cannot carry, or a value of the wrong shape.
    InvalidSpecKey {
        key: String,
        layer: String,
        problem: SpecKeyProblem,
        /// Whether `layer` is a table of the project's `minimal.toml`:
        /// `false` for a selected loadout or a built-in box type.
        in_project_file: bool,
    },
    /// The file carries a legacy table that this release refuses.
    LegacyTable {
        path: Option<PathBuf>,
        legacy: crate::legacy::LegacyTable,
    },
    /// A task entry sets `interactive = true`.
    InteractiveTask {
        table: &'static str,
        name: String,
    },
    /// A `[boxes.<name>]` entry that sets a run command and has no terminal
    /// does not read as a task, and a run names it. Carries the
    /// entry name and the reader's error. Exits 3.
    BoxTaskEntry {
        name: String,
        source: String,
    },
    /// A task, `[defaults]` or `[defaults.task]` sets a non-empty `state_key` that is not one
    /// directory name. `reason` is why [`crate::File::validate_state_component`] refused it.
    InvalidStateKey {
        entry: String,
        value: String,
        reason: String,
    },
    /// A selected loadout sets `loadout_mode`, which only the layers up to and including the entry
    /// can set.
    LoadoutSetsLoadoutMode {
        loadout: Option<String>,
    },
    /// A `--loadout` flag names a loadout for a box whose `loadout_mode` is `sealed`. `layer` is
    /// `None` when no layer sets the mode, and `held_by` is the type whose constraint holds it.
    NamedLoadoutOnSealedBox {
        loadouts: Vec<String>,
        layer: Option<String>,
        entry: String,
        held_by: Option<String>,
    },
    /// A Box Type constraint holds a key at a value other than the one the layers set.
    ///
    /// This check duplicates `check_constraints` and `BoxTypeError::ConstraintBroken`.
    ConstraintViolated {
        key: String,
        layer: String,
        found: String,
        box_type: String,
        admitted: Vec<String>,
    },
    /// A layer sets `pty_enabled` to the value that the entry's built-in root excludes: `false`
    /// for `session`, `true` for `task`.
    TerminalExcluded {
        key: String,
        layer: String,
        root: &'static str,
        in_project_file: bool,
    },
    /// A `github:*` grant sets no `mode` on an entry whose built-in root is `box`, which gives a
    /// grant no token mode.
    GitHubGrantWithoutMode {
        grant: String,
        layer: String,
        in_project_file: bool,
    },
    /// A spec sets the box's name twice, as a flat `name` and as `box.name`, to two different
    /// values. `in_project_file` describes the flat key's layer.
    NameSetTwice {
        flat_layer: String,
        nested_layer: String,
        flat: String,
        nested: String,
        in_project_file: bool,
    },
    /// The entry's Box Type does not resolve, or the entry cannot use it.
    BoxType(Box<crate::box_types::BoxTypeError>),
    /// A selected loadout sets a variable to a resolved value other than the one the layers up to
    /// and including the entry, or another selected loadout, give it.
    LoadoutVarConflict {
        name: String,
        first: String,
        second: String,
    },
    /// A loadout's `[network]` table holds a key other than `uses` and the two egress lists.
    LoadoutNetworkKey {
        loadout_file: String,
        key: String,
    },
    /// A loadout names a service that the Service Library does not hold. `known` lists the names
    /// it holds.
    LoadoutUnknownService {
        loadout_file: String,
        name: String,
        known: String,
    },
    /// A grant that a service in `network.uses` derives has the variable name of a `client_env`
    /// entry of `[secrets]`.
    DerivedGrantConflictsWithClientEnv {
        variable: String,
        service: String,
    },
    /// One variable name is delivered as a plain value and as a sealed grant.
    OneNameTwoDeliveries {
        name: String,
        plain: String,
        sealed: String,
    },
    /// A layer sets `vars` or `vars_lenient` as one of its own keys. `table` is `None` for the top
    /// level of a loadout file.
    RetiredVarKey {
        key: String,
        table: Option<String>,
        file: String,
        /// Whether `file` is the project's `minimal.toml`.
        in_project_file: bool,
    },
    /// One layer sets one variable in two of its variable tables, one of them a 0.7 key that this
    /// release reads as `env_vars`, with two different values. `table` is `None` for the top level
    /// of a loadout file.
    VarSetTwice {
        name: String,
        table: Option<String>,
        file: String,
        first: &'static str,
        second: &'static str,
    },
    /// An `env_vars` table sets a variable whose name is not POSIX-shaped. `table` is `None` for
    /// the top level of a loadout file.
    InvalidVarName {
        name: String,
        table: Option<String>,
        file: String,
        /// The key that sets it: `env_vars`, or a 0.7 `vars` or `vars_lenient` that this release
        /// reads.
        key: &'static str,
        /// Whether `file` is the project's `minimal.toml`.
        in_project_file: bool,
    },
    /// A `[[file_exports]]` path is absolute, has a `..` component, or names the project root
    /// itself.
    ExportOutsideProject {
        path: String,
        layer: String,
    },
    /// A `[[file_exports]]` path has a component named `.git`, in any letter case.
    ExportIntoGitDir {
        path: String,
        layer: String,
    },
    /// `[project] name` is not a DNS label. `value` is the name as written, which is never
    /// converted.
    InvalidProjectName {
        value: String,
    },
    /// A layer sets `infrastructure_cas`, which only the box's provider adds.
    InfrastructureCasSet {
        layer: String,
        /// Whether `layer` is a table of the project's `minimal.toml`.
        in_project_file: bool,
    },
    /// A Box Type's defaults or the command line sets `trusted_cas`, which only minimal.toml, a
    /// loadout and config.toml add to.
    TrustedCasNotHere {
        layer: String,
        /// Whether `layer` is a table of the project's `minimal.toml`.
        in_project_file: bool,
    },
    /// An item of a layer's `trusted_cas` is refused. `item` is its 1-based position in the list.
    TrustedCaRefused {
        layer: String,
        item: usize,
        problem: Box<TrustedCaProblem>,
        /// Whether `layer` is a table of the project's `minimal.toml`.
        in_project_file: bool,
    },
}

/// What is wrong with one item of a layer's `trusted_cas`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedCaProblem {
    /// The item is not a table with exactly one of `keychain`, `file` or `pem`, set to a string.
    /// Carries what it is instead.
    Item(String),
    /// The item's source cannot be read.
    Unread { source: String, why: String },
    /// The source holds something that is not a CA certificate within its validity.
    Invalid {
        source: String,
        problem: crate::trusted_ca::CaProblem,
    },
}

/// What is wrong with a key of an expanded box spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecKeyProblem {
    /// No box setting has this name.
    Unknown,
    /// No box setting has this name, and a release or a committed `minimal.toml` once set it.
    /// `hint` names what to do instead.
    Removed { hint: &'static str },
    /// The key is a box setting that this release does not implement yet
    /// ([`crate::expand::NOT_SUPPORTED_YET`]).
    NotSupportedYet,
    /// The key is inside an `[upstream]` table, and is not one of the
    /// registry pin's keys.
    UnknownUpstream,
    /// The value has the wrong shape.
    WrongShape {
        expected: &'static str,
        found: &'static str,
    },
    /// The value is a string, but not one the key accepts.
    UnknownValue {
        found: String,
        accepted: &'static [&'static str],
    },
    /// A project lifecycle hook sets `declared_by`, which only the expansion writes.
    DeclarerSet { hook: String },
    /// The layer sets two names of one key, such as `attachments` and its alias `patches`.
    /// `other` is the name already set.
    SameKeyTwice { other: &'static str },
}

/// The naming rule that an entry name breaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryNameRule {
    /// The name is `self`, which addresses the caller's own box.
    Reserved,
    /// The name is not a lowercase DNS label.
    NotDnsSafe,
    /// An earlier entry, in the table this carries, has the same name.
    Duplicate { other_table: &'static str },
    /// The entry's `type` key is not a string.
    TypeNotString,
    /// A type-noun table sets a `type` other than its noun's type.
    TypeMismatch {
        expected: &'static str,
        found: String,
    },
}

/// Writes an entry as its table header, `[sessions.dev]`, and quotes a name
/// that TOML cannot write as a bare key.
pub(crate) struct EntryHeader<'a>(pub(crate) &'a str, pub(crate) &'a str);

impl fmt::Display for EntryHeader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let EntryHeader(table, name) = self;
        let bare = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if bare {
            write!(f, "[{table}.{name}]")
        } else {
            write!(f, "[{table}.{name:?}]")
        }
    }
}

/// `words` with its first letter in upper case, to open a sentence. A label that starts with a
/// backtick, such as "`[sessions.dev]` in minimal.toml", is unchanged.
pub(crate) fn sentence_start(words: &str) -> String {
    let mut chars = words.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

impl Error {
    /// The exit code a command ends with on this error, or `None` when no code is fixed for it.
    #[must_use]
    pub fn exit_code(&self) -> Option<u8> {
        match self {
            Error::InvalidEntryName { .. }
            | Error::InvalidSpecKey { .. }
            | Error::LegacyTable { .. }
            | Error::InteractiveTask { .. }
            | Error::BoxTaskEntry { .. }
            | Error::InvalidStateKey { .. }
            | Error::LoadoutSetsLoadoutMode { .. }
            | Error::NamedLoadoutOnSealedBox { .. }
            | Error::ConstraintViolated { .. }
            | Error::TerminalExcluded { .. }
            | Error::GitHubGrantWithoutMode { .. }
            | Error::NameSetTwice { .. }
            | Error::BoxType(_)
            | Error::LoadoutVarConflict { .. }
            | Error::DerivedGrantConflictsWithClientEnv { .. }
            | Error::OneNameTwoDeliveries { .. }
            | Error::LoadoutNetworkKey { .. }
            | Error::LoadoutUnknownService { .. }
            | Error::RetiredVarKey { .. }
            | Error::VarSetTwice { .. }
            | Error::InvalidVarName { .. }
            | Error::ExportOutsideProject { .. }
            | Error::ExportIntoGitDir { .. }
            | Error::InvalidProjectName { .. }
            | Error::InfrastructureCasSet { .. }
            | Error::TrustedCasNotHere { .. }
            | Error::TrustedCaRefused { .. } => Some(3),
            _ => None,
        }
    }

    /// Whether the error refuses one entry of a file that loads: an entry of a type this release
    /// creates no box of. The file's other entries stay usable.
    #[must_use]
    pub fn refuses_one_entry(&self) -> bool {
        matches!(self, Error::BoxType(e) if matches!(**e, crate::box_types::BoxTypeError::Unsupported { .. }))
    }

    /// Whether the error is in the project's `minimal.toml`. A refusal that a loadout or a
    /// `--loadout` flag causes is not, and neither is a variable or spec-key refusal whose layer is
    /// a built-in box type or a command-line flag.
    #[must_use]
    pub fn is_in_project_file(&self) -> bool {
        match self {
            Error::LoadoutSetsLoadoutMode { .. }
            | Error::NamedLoadoutOnSealedBox { .. }
            | Error::LoadoutNetworkKey { .. }
            | Error::LoadoutUnknownService { .. }
            | Error::LoadoutVarConflict { .. } => false,
            Error::VarSetTwice { table, .. } => table.is_some(),
            Error::LegacyTable { legacy, .. } => legacy.is_in_project_file(),
            Error::RetiredVarKey {
                in_project_file, ..
            }
            | Error::InvalidVarName {
                in_project_file, ..
            }
            | Error::InvalidSpecKey {
                in_project_file, ..
            }
            | Error::TerminalExcluded {
                in_project_file, ..
            }
            | Error::GitHubGrantWithoutMode {
                in_project_file, ..
            }
            | Error::NameSetTwice {
                in_project_file, ..
            }
            | Error::InfrastructureCasSet {
                in_project_file, ..
            }
            | Error::TrustedCasNotHere {
                in_project_file, ..
            }
            | Error::TrustedCaRefused {
                in_project_file, ..
            } => *in_project_file,
            _ => true,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::IO(ctx, path, e) => {
                write!(f, "{} I/O error at path {}: {}", ctx, path.display(), e)
            }
            // `source()` returns none, so `{}` and `{:#}` each print the snippet once.
            Error::Format(e) => write!(f, "invalid TOML: {}", e),
            Error::LinkConfig {
                path, line, table, ..
            } => {
                write!(f, "invalid link")?;
                if let Some(path) = path {
                    write!(f, " in {}", path.display())?;
                }
                if let Some(line) = line {
                    write!(f, " at line {line}")?;
                }
                if let Some(table) = table {
                    write!(f, " ({table})")?;
                }
                write!(
                    f,
                    ": an `[upstream]` or sideload table must be \
                     either `repo` (a git URL string, with optional string \
                     `branch` and `locked_commit`) or `dir` (a directory \
                     path string)"
                )
            }
            Error::NotFound => write!(f, "not found"),
            Error::ConflictingLayouts(paths) => write!(
                f,
                "multiple minimal configurations detected at [{}]. Remove the erroneous one.",
                paths
                    .iter()
                    .map(|p| p.as_os_str().to_str().unwrap())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Error::MissingParamDefault(e) => {
                write!(f, "invalid parameter: `{}` does not define a default", e)
            }
            Error::MultipleTaskActions(task, keys) => write!(
                f,
                "task `{}` sets more than one action ({}); set exactly one",
                task,
                keys.join(", ")
            ),
            Error::HarnessTable(path) => {
                if let Some(path) = path {
                    write!(f, "{}: ", path.display())?;
                }
                write!(
                    f,
                    "the `harness` key (the pre-v0.5.0 name of `stack`) is \
                     no longer accepted: it sets no stack, so its toolchain \
                     would be missing. Replace it with a `[stack]` table: \
                     rename a `[harness]` table, and write `harness = \"x\"` \
                     as `name = \"x\"` under `[stack]`.",
                )
            }
            Error::InvalidEntryName { table, name, rule } => {
                write!(f, "entry `{}` in minimal.toml: ", EntryHeader(table, name))?;
                match rule {
                    EntryNameRule::Reserved => write!(
                        f,
                        "`self` is reserved and cannot name an entry. \
                         Rename the entry."
                    ),
                    EntryNameRule::NotDnsSafe => write!(
                        f,
                        "an entry name must be 1 to 63 lowercase letters, \
                         digits or hyphens, and cannot start or end with a \
                         hyphen. Rename the entry."
                    ),
                    EntryNameRule::Duplicate { other_table } => write!(
                        f,
                        "the name `{name}` also names `{}`. Entry names must \
                         be unique in the file. Rename one of the entries.",
                        EntryHeader(other_table, name)
                    ),
                    EntryNameRule::TypeNotString => write!(
                        f,
                        "`type` must be a quoted string, such as \
                         `type = \"session\"`. Fix the `type` key."
                    ),
                    EntryNameRule::TypeMismatch { expected, found } => write!(
                        f,
                        "a `[{table}.*]` table always has `type = \"{expected}\"`, \
                         so it cannot set `type = {found:?}`. Remove the `type` \
                         key, or move the entry to `{}`.",
                        EntryHeader("boxes", name)
                    ),
                }
            }
            Error::InvalidSpecKey {
                key,
                layer,
                problem,
                ..
            } => match problem {
                SpecKeyProblem::Unknown => write!(
                    f,
                    "{layer} sets `{key}`, which is not a box setting. \
                     Remove the key or correct its name."
                ),
                SpecKeyProblem::NotSupportedYet => write!(
                    f,
                    "{layer} sets `{key}`, which this release does not support yet. \
                     Remove `{key}` to start the box."
                ),
                SpecKeyProblem::Removed { hint } => {
                    write!(
                        f,
                        "{layer} sets `{key}`, which is not a box setting. {hint}"
                    )
                }
                SpecKeyProblem::UnknownUpstream => write!(
                    f,
                    "{layer} sets `{key}`, which is not an `[upstream]` setting. \
                     The `[upstream]` settings are `repo_url`, `branch`, \
                     `commit` and `build_cache_url`. Remove the key or correct \
                     its name."
                ),
                SpecKeyProblem::WrongShape { expected, found } => write!(
                    f,
                    "{layer} sets `{key}` to {found}, but `{key}` takes \
                     {expected}. Fix the value."
                ),
                SpecKeyProblem::UnknownValue { found, accepted } => {
                    let accepted: Vec<String> = accepted.iter().map(|a| format!("`{a}`")).collect();
                    write!(
                        f,
                        "{layer} sets `{key}` to {found:?}. `{key}` accepts only \
                         {}. Fix the value.",
                        accepted.join(" or ")
                    )
                }
                SpecKeyProblem::DeclarerSet { hook } => write!(
                    f,
                    "{layer} sets `{key}` in {hook}. A project cannot set \
                     the declarer of its own hook. Remove `{key}` from that hook."
                ),
                SpecKeyProblem::SameKeyTwice { other } => write!(
                    f,
                    "{layer} sets both `{other}` and `{key}`. They are two names of one \
                     setting. Keep `{other}` and remove `{key}`."
                ),
            },
            Error::LegacyTable { path, legacy } => {
                match (path, legacy.other_file()) {
                    (Some(path), _) => write!(f, "{}: ", path.display())?,
                    (None, Some(file)) => write!(f, "{}: ", sentence_start(file))?,
                    (None, None) => write!(f, "minimal.toml: ")?,
                }
                // The refusal's own sentence says the release does not read the old spelling, so
                // the hint gives only the change to make.
                write!(
                    f,
                    "this release no longer reads {}.\nhint: {}",
                    legacy.what(),
                    legacy.change()
                )
            }
            Error::InteractiveTask { table, name } => write!(
                f,
                "`{}` in minimal.toml sets `interactive = true`, and a task \
                 cannot be interactive. Declare the entry as `{}` instead.",
                EntryHeader(table, name),
                EntryHeader("sessions", name)
            ),
            Error::BoxTaskEntry { name, source } => write!(
                f,
                "`{header}` in minimal.toml sets a run command, and the entry does not read \
                 as a task: {}. Fix the entry.",
                source.trim_end_matches('.'),
                header = EntryHeader("boxes", name),
            ),
            Error::InvalidStateKey {
                entry,
                value,
                reason,
            } => write!(
                f,
                "`{entry}` in minimal.toml sets `state_key` to {value:?}, and {reason}. A \
                 state key is one directory name, such as \"dev\": not `.` or `..`, and with \
                 no `/` or NUL byte."
            ),
            Error::LoadoutSetsLoadoutMode { loadout } => {
                let (which, that) = match loadout {
                    Some(name) => (format!("loadout `{name}`"), format!("loadout `{name}`")),
                    None => ("a selected loadout".to_owned(), "that loadout".to_owned()),
                };
                write!(
                    f,
                    "{which} sets `loadout_mode`, but a loadout cannot set \
                     `loadout_mode`. Remove `loadout_mode` from {that}."
                )
            }
            Error::NamedLoadoutOnSealedBox {
                loadouts,
                layer,
                entry,
                held_by,
            } => {
                let names: Vec<String> = loadouts.iter().map(|l| format!("`{l}`")).collect();
                let noun = if names.len() == 1 {
                    "loadout"
                } else {
                    "loadouts"
                };
                write!(
                    f,
                    "`--loadout` names {noun} {}, but this box takes no loadout. ",
                    names.join(", ")
                )?;
                match layer {
                    Some(layer) => write!(
                        f,
                        "{} sets `loadout_mode` to `sealed`. ",
                        sentence_start(layer)
                    )?,
                    None => write!(
                        f,
                        "No layer of minimal.toml sets `loadout_mode`, and a box \
                         without it is sealed. "
                    )?,
                }
                write!(f, "Run the command without `--loadout`")?;
                match held_by {
                    None => write!(f, ", or set `loadout_mode = \"open\"` in `{entry}`."),
                    Some(box_type) => write!(
                        f,
                        ". {box_type} constrains `loadout_mode` to `sealed`, so \
                         `{entry}` cannot set it to `open`."
                    ),
                }
            }
            Error::TerminalExcluded {
                key, layer, root, ..
            } => {
                let (value, has, fix) = if *root == "task" {
                    ("true", "A task never has a terminal", "false")
                } else {
                    ("false", "A session always has a terminal", "true")
                };
                write!(
                    f,
                    "{layer} sets `{key}` to `{value}`, but the entry's built-in \
                     type is `{root}`. {has}. Remove `{key}`, or set it to `{fix}`."
                )
            }
            Error::GitHubGrantWithoutMode { grant, layer, .. } => write!(
                f,
                "{} declares the grant `{grant}` with a GitHub scope and no `mode`. The \
                 entry's built-in type is `box`, which gives a GitHub grant no `mode`. Set \
                 `mode` on `{grant}` in {layer}.",
                sentence_start(layer)
            ),
            Error::NameSetTwice {
                flat_layer,
                nested_layer,
                flat,
                nested,
                ..
            } => write!(
                f,
                "{flat_layer} sets `name` to {flat:?}, and {nested_layer} sets \
                 `box.name` to {nested:?}. Both set the box's name. Remove one of \
                 them, or give them the same value."
            ),
            Error::BoxType(error) => write!(f, "{error}"),
            Error::ConstraintViolated {
                key,
                layer,
                found,
                box_type,
                admitted,
            } => {
                let admitted: Vec<String> = admitted.iter().map(|a| format!("`{a}`")).collect();
                write!(
                    f,
                    "{layer} sets `{key}` to {found:?}, but {box_type} \
                     constrains `{key}` to {}. Fix the value.",
                    admitted.join(" or ")
                )
            }
            Error::LoadoutVarConflict {
                name,
                first,
                second,
            } => write!(
                f,
                "The variable `{name}` has two different values. {} sets one \
                 value, and {second} sets the other. A loadout cannot change a \
                 variable that is already set. Remove `{name}` from one of them, \
                 or add `{name}` to the `ignore` list under `[vars]` in \
                 user_policy.toml to drop every value of `{name}`.",
                // The first layer starts a sentence. `second` is mid-sentence.
                sentence_start(first)
            ),
            Error::LoadoutNetworkKey { loadout_file, key } => write!(
                f,
                "{loadout_file} sets {key} in its [network] table. A loadout's [network] \
                 table holds `uses` and the two egress lists `egress.allow_dns_hosts` and \
                 `egress.allow_subnets`, and no other key. Remove {key}; a project, a box \
                 type or your policy states a restriction."
            ),
            Error::LoadoutUnknownService {
                loadout_file,
                name,
                known,
            } => write!(
                f,
                "{loadout_file} names the service {name:?} in its [network] uses, which \
                 Minimal does not know. Its services are {known}. Fix the name, or remove \
                 it from uses."
            ),
            Error::DerivedGrantConflictsWithClientEnv { variable, service } => write!(
                f,
                "The service {service} in network.uses gives the box a sealed secret under \
                 the name {variable}, and [secrets] already copies {variable} from your \
                 environment with source = \"client_env\". Remove the {variable} entry from \
                 [secrets], or remove {service} from network.uses."
            ),
            Error::OneNameTwoDeliveries {
                name,
                plain,
                sealed,
            } => write!(
                f,
                "The name {name} is delivered two ways: {plain} gives it as a plain value, \
                 and {sealed} gives it as a sealed secret. Keep one of them."
            ),
            Error::RetiredVarKey {
                key, table, file, ..
            } => match table {
                Some(table) => write!(
                    f,
                    "{table} in {file} sets `{key}`. This key is no longer read. \
                     Move its variables to `env_vars` in {table}."
                ),
                None => write!(
                    f,
                    "{file} sets `{key}` at its top level. This key is no longer \
                     read. Move its variables to an `[env_vars]` table in that file."
                ),
            },
            Error::VarSetTwice {
                name,
                table,
                file,
                first,
                second,
            } => {
                match table {
                    Some(table) => write!(f, "{table} in {file} sets ")?,
                    None => write!(f, "{} sets ", sentence_start(file))?,
                }
                if first == second {
                    // One `vars_lenient` list names the variable twice.
                    write!(
                        f,
                        "the variable `{name}` twice in `{second}`, with two different \
                         values. Keep one of them."
                    )
                } else {
                    write!(
                        f,
                        "the variable `{name}` in `{first}` and in `{second}`, \
                         with two different values. Remove `{name}` from `{second}`."
                    )
                }
            }
            Error::InvalidVarName {
                name,
                table,
                file,
                key,
                ..
            } => {
                match table {
                    Some(table) => write!(f, "{table} in {file} sets ")?,
                    None => write!(f, "{file} sets ")?,
                }
                if name.is_empty() {
                    write!(f, "a variable with an empty name in `{key}`.")?;
                } else {
                    write!(f, "the variable `{name}` in `{key}`.")?;
                }
                write!(
                    f,
                    " A variable name can hold only ASCII letters, digits and `_`, \
                     and cannot start with a digit. Rename the variable."
                )
            }
            Error::ExportOutsideProject { path, layer } => write!(
                f,
                "{layer} exports `{path}`, which points outside the folder \
                 that holds minimal.toml or names that folder itself. Give \
                 the path of a file or folder inside that folder."
            ),
            Error::ExportIntoGitDir { path, layer } => write!(
                f,
                "{layer} exports `{path}`, which is inside a .git folder. \
                 An export never writes into a .git folder. Give the path of \
                 a file or folder outside every .git folder."
            ),
            Error::InvalidProjectName { value } => write!(
                f,
                "[project] name = {value:?} in minimal.toml is not a DNS label. \
                 A DNS label holds 1 to 63 ASCII letters, digits and `-`, with \
                 no `-` at either end. Change [project] name to a DNS label."
            ),
            Error::InfrastructureCasSet { layer, .. } => write!(
                f,
                "{layer} sets `infrastructure_cas`. `infrastructure_cas` is \
                 added by the box's provider; no minimal.toml, loadout or \
                 configuration may set it. Remove the key. To have the box \
                 trust a CA, list it in `trusted_cas`."
            ),
            Error::TrustedCasNotHere { layer, .. } => write!(
                f,
                "{layer} sets `trusted_cas`. Only minimal.toml, a loadout and \
                 config.toml add trusted CAs. Remove the key, and list the CA \
                 in one of those."
            ),
            Error::TrustedCaRefused {
                layer,
                item,
                problem,
                ..
            } => match &**problem {
                TrustedCaProblem::Item(what) => write!(
                    f,
                    "Item {item} of `trusted_cas` in {layer} {}. Write the \
                     item as one of `{{ keychain = \"<name>\" }}`, \
                     `{{ file = \"<path>\" }}` or `{{ pem = \"<text>\" }}`.",
                    crate::trusted_ca::shown_text(what)
                ),
                TrustedCaProblem::Unread { source, why } => write!(
                    f,
                    "{layer} trusts {source} in `trusted_cas`, which cannot be \
                     read: {}. Fix the item or remove it.",
                    // The reason can hold a path, which can hold any
                    // character.
                    crate::trusted_ca::shown_text(why)
                ),
                TrustedCaProblem::Invalid { source, problem } => write!(
                    f,
                    "{layer} trusts {source} in `trusted_cas`, but {problem}. \
                     Each item must hold only CA certificates that are valid \
                     now. Fix the item or remove it."
                ),
            },
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::IO(_, _, e) => Some(e),
            // `Display` carries the parse error, so a chain printer prints it once.
            Error::Format(_) => None,
            // The serde error restates serde's internal enum name, which `Display` replaces. It
            // stays for `Debug`.
            Error::LinkConfig { .. } => None,
            Error::NotFound => None,
            Error::ConflictingLayouts(_) => None,
            Error::MissingParamDefault(_) => None,
            Error::MultipleTaskActions(..) => None,
            Error::HarnessTable(_) => None,
            Error::InvalidEntryName { .. } => None,
            Error::InvalidSpecKey { .. } => None,
            Error::LegacyTable { .. } => None,
            Error::InteractiveTask { .. } => None,
            Error::BoxTaskEntry { .. } => None,
            Error::InvalidStateKey { .. } => None,
            Error::LoadoutSetsLoadoutMode { .. } => None,
            Error::NamedLoadoutOnSealedBox { .. } => None,
            Error::ConstraintViolated { .. } => None,
            Error::TerminalExcluded { .. } => None,
            Error::GitHubGrantWithoutMode { .. } => None,
            Error::NameSetTwice { .. } => None,
            // `Display` prints the type error, so a chain printer prints it once.
            Error::BoxType(_) => None,
            Error::LoadoutVarConflict { .. } => None,
            Error::DerivedGrantConflictsWithClientEnv { .. } => None,
            Error::OneNameTwoDeliveries { .. } => None,
            Error::LoadoutNetworkKey { .. } => None,
            Error::LoadoutUnknownService { .. } => None,
            Error::RetiredVarKey { .. } => None,
            Error::VarSetTwice { .. } => None,
            Error::InvalidVarName { .. } => None,
            Error::ExportOutsideProject { .. } => None,
            Error::ExportIntoGitDir { .. } => None,
            Error::InvalidProjectName { .. } => None,
            Error::InfrastructureCasSet { .. } => None,
            Error::TrustedCasNotHere { .. } => None,
            Error::TrustedCaRefused { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::error::Error as _;

    /// Renders an error the way anyhow's `{:#}` does: the error, then each
    /// cause in its `source()` chain, joined with `": "`.
    fn render_chain(e: &(dyn std::error::Error + 'static)) -> String {
        let mut out = e.to_string();
        let mut cur = e.source();
        while let Some(cause) = cur {
            out.push_str(": ");
            out.push_str(&cause.to_string());
            cur = cause.source();
        }
        out
    }

    #[test]
    fn format_error_display_carries_toml_error_once() {
        let err = crate::entry::read_entries(b"[boxes.dev\ntype = \"session\"\n")
            .expect_err("an unterminated table header must not parse");
        assert!(matches!(err, Error::Format(_)), "got {err:?}");
        let shown = err.to_string();
        assert_eq!(shown.matches("TOML parse error").count(), 1, "{shown}");
        assert_eq!(shown.matches("[boxes.dev").count(), 1, "{shown}");
        assert!(err.source().is_none());
        let chained = render_chain(&err);
        assert_eq!(chained.matches("TOML parse error").count(), 1, "{chained}");
    }
}
