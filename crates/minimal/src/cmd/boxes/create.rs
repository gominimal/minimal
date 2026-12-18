//! `min session create`: activating a new session, from the project file
//! checks to the start line.

use super::*;
use minimal_client::box_name::request_name;
use minimal_client::box_registration::{
    CleanupOutcome, register_box_for_activation, settle_lease_after_cleanup,
};

/// The session-start line for a box registered with the VM host daemon.
///
/// `vm` is the VM host the line names: the selected VM on the VM backend, `None` on a backend that
/// hosts no VMs, where no box is registered.
#[must_use]
pub fn box_registered_start_line(
    vm: Option<&str>,
    name: &str,
    addresses: &boxes::BoxAddresses,
) -> String {
    match vm {
        Some(vm) => format!(
            "BOX REGISTRATION:  box '{name}' registered with the VM host daemon on VM '{vm}' · \
             switch address {}",
            addresses.switch_address
        ),
        None => format!(
            "BOX REGISTRATION:  box '{name}' registered with the VM host daemon · \
             switch address {}",
            addresses.switch_address
        ),
    }
}

/// Refuses a dynamic ingress declaration on a box that is not `own_ip`: only an own-IP box has a
/// published address a runtime publish could apply to.
pub(crate) fn refuse_dynamic_ingress_off_own_ip(
    network: impl Into<boxes::NetworkMode>,
    mode: Option<boxes::DynamicIngress>,
    range: Option<(u16, u16)>,
) -> Result<(), anyhow::Error> {
    if network.into() != boxes::NetworkMode::OwnIp && (mode.is_some() || range.is_some()) {
        return Err(NetworkFlagRefusal {
            message: "--dynamic-ingress and --dynamic-range need --network own_ip: only a box \
                      with its own IP address can publish ports"
                .to_owned(),
        }
        .into());
    }
    Ok(())
}

/// Refuses a static ingress mapping on a box that is not `own_ip`: only an own-IP box has a
/// published address a static forwarder could apply to.
pub(crate) fn refuse_ingress_off_own_ip(
    network: crate::cli::CliNetworkMode,
    has_ingress: bool,
) -> Result<(), anyhow::Error> {
    if network != crate::cli::CliNetworkMode::OwnIp && has_ingress {
        return Err(NetworkFlagRefusal {
            message: "--ingress needs --network own_ip: only a box with its own IP address can \
                      publish ports"
                .to_owned(),
        }
        .into());
    }
    Ok(())
}

/// A network flag that the box's network mode refuses: `--ingress`, `--dynamic-ingress` or
/// `--dynamic-range` off `--network own_ip`, or egress rules on a `--network none` box. The run
/// ends with exit 2 (`main.rs`).
#[derive(Debug)]
pub struct NetworkFlagRefusal {
    pub message: String,
}

impl NetworkFlagRefusal {
    pub const EXIT_CODE: u8 = 2;
}

impl std::fmt::Display for NetworkFlagRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for NetworkFlagRefusal {}

/// Refuses a `network.ingress` from `minimal.toml` on a box that is not `own_ip`, as
/// [`refuse_ingress_off_own_ip`] refuses `--ingress`. `layer` is the table that sets
/// `network.ingress` and `mode_layer` the table that sets `network.mode`. They can differ because
/// `network` merges by key.
fn refuse_file_ingress_off_own_ip(
    network: crate::cli::CliNetworkMode,
    network_flagged: bool,
    has_ingress: bool,
    layer: Option<&str>,
    mode_layer: Option<&str>,
) -> Result<(), anyhow::Error> {
    if network == crate::cli::CliNetworkMode::OwnIp || !has_ingress {
        return Ok(());
    }
    let mode = boxes::NetworkMode::from(network).word();
    let layer = layer.unwrap_or("[network]");
    let mode_layer = mode_layer.unwrap_or(layer);
    let file = mfile::MFILE_NAME;
    let message = if network_flagged {
        format!(
            "{layer} in {file} sets network.ingress, but --network {mode} gives the box no \
             own IP address, so it cannot publish ports. Run the command again with \
             --network own_ip."
        )
    } else {
        format!(
            "{layer} in {file} sets network.ingress, but the box is {mode}, so it cannot publish \
             ports. Set network.mode = \"own_ip\" in {mode_layer}, or run the command again with \
             --network own_ip."
        )
    };
    Err(FileIngressRefusal { message }.into())
}

/// A `network.ingress` in `minimal.toml` on a box that is not `own_ip`. The configuration is
/// invalid, so the run ends with exit 3 (`main.rs`).
#[derive(Debug)]
pub struct FileIngressRefusal {
    pub message: String,
}

impl FileIngressRefusal {
    pub const EXIT_CODE: u8 = 3;
}

impl std::fmt::Display for FileIngressRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FileIngressRefusal {}

/// The network mode and the static port mappings of a session box. `--network` replaces the
/// entry's `network.mode`. Each `--ingress` (`flag_mappings`) adds a mapping to its
/// `network.ingress`. The refusals run before anything is created.
///
/// # Errors
///
/// The refusal, when the box has ingress and is not `own_ip`.
pub(crate) fn created_box_network(
    args: &ActivateArgs,
    project: &mut ProjectEgress,
    flag_mappings: Vec<boxes::PortMapping>,
) -> anyhow::Result<(crate::cli::CliNetworkMode, Vec<boxes::PortMapping>)> {
    clear_file_network_on_none_flag(project, args.network);
    let file_ingress = project.ingress.take();
    let network_flagged = args.network.is_some();
    let network = args
        .network
        .or(project.mode.map(cli_network_mode))
        .unwrap_or_else(crate::cli::default_network_mode);
    refuse_dynamic_ingress_off_own_ip(network, args.dynamic_ingress, args.dynamic_range)?;
    refuse_ingress_off_own_ip(network, !args.ingress.is_empty())?;
    let Some(file_mappings) = file_ingress else {
        return Ok((network, flag_mappings));
    };
    refuse_file_ingress_off_own_ip(
        network,
        network_flagged,
        !file_mappings.is_empty(),
        project.ingress_layer.as_deref(),
        project.mode_layer.as_deref(),
    )?;
    tracing::debug!(
        network = boxes::NetworkMode::from(network).word(),
        file_mappings = file_mappings.len(),
        flag_mappings = flag_mappings.len(),
        layer = ?project.ingress_layer,
        "the box takes the entry's network.ingress and the --ingress mappings"
    );
    Ok((network, union_ingress(file_mappings, flag_mappings)))
}

/// `--network none` clears the `network.egress` and `network.ingress` that the entry's layers set,
/// as a layer's `mode = "none"` clears the ones it inherits. Other network flags change only the
/// key they name. Returns whether the flag cleared them.
pub(crate) fn clear_file_network_on_none_flag(
    project: &mut ProjectEgress,
    network: Option<crate::cli::CliNetworkMode>,
) -> bool {
    if network != Some(crate::cli::CliNetworkMode::NoNet) {
        return false;
    }
    if project.policy.is_some() || project.ingress.is_some() {
        tracing::debug!(
            egress_layer = ?project.layer.as_ref().filter(|_| project.policy.is_some()),
            ingress_layer = ?project.ingress_layer,
            "--network none clears the entry's network.egress and network.ingress"
        );
    }
    project.policy = None;
    project.ingress = None;
    project.ingress_layer = None;
    true
}

/// The entry's `network.ingress` mappings followed by the `--ingress` mappings. A flag mapping
/// equal to one the entry already has is not added twice.
pub(crate) fn union_ingress(
    mut file_mappings: Vec<boxes::PortMapping>,
    flag_mappings: Vec<boxes::PortMapping>,
) -> Vec<boxes::PortMapping> {
    for mapping in flag_mappings {
        if !file_mappings.contains(&mapping) {
            file_mappings.push(mapping);
        }
    }
    file_mappings
}

/// The `--network` value of a `network.mode` that `minimal.toml` sets.
fn cli_network_mode(mode: boxes::NetworkMode) -> crate::cli::CliNetworkMode {
    crate::cli::parse_network_mode(mode.word())
        .unwrap_or_else(|_| crate::cli::default_network_mode())
}

/// A project `minimal.toml` that exists but does not load. The activation refuses it before
/// anything is created, and the run ends with exit 3 (`main.rs`).
#[derive(Debug)]
pub struct ProjectFileInvalid {
    pub error: mfile::Error,
}

impl std::fmt::Display for ProjectFileInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The cause is in this text and `source()` returns none, so `{}`
        // and the printer's `{:#}` each show it once. The mfile error's own
        // cause (the io error of `Error::IO`) is in its Display already.
        // A refusal that a loadout causes names the loadout, so it does
        // not say that the project's file does not load.
        if !self.error.is_in_project_file() || self.error.refuses_one_entry() {
            return write!(f, "Cannot start the box: {}", self.error);
        }
        write!(
            f,
            "Cannot start the box: the project's {name} does not load: {error}",
            name = mfile::MFILE_NAME,
            error = self.error,
        )
    }
}

impl std::error::Error for ProjectFileInvalid {}

/// The session entry of the project's `minimal.toml` that egress is read from: the session entry
/// named `default`, else the only session entry, else the [`sole_startable_entry`] of `bytes`,
/// else the implicit default session entry. A session entry is one whose type's built-in root is
/// `session`, a project Box Type that extends `session` included. Every other case refuses the
/// start before the create request: [`SessionEntryUndecided`] with exit 2, or the
/// [`type_unresolved_refusal`] of an entry whose type does not resolve, with exit 3.
fn pick_session_entry(
    bytes: &[u8],
    entries: &[mfile::entry::BoxEntry],
) -> Result<mfile::entry::BoxEntry, anyhow::Error> {
    let candidates: Vec<&mfile::entry::BoxEntry> = entries
        .iter()
        .filter(|entry| is_session_entry(entry))
        .collect();
    if let Some(entry) = candidates
        .iter()
        .find(|entry| entry.name == mfile::entry::DEFAULT_ENTRY_NAME)
    {
        return Ok((*entry).clone());
    }
    // An entry whose type resolves to no built-in root is invalid
    // configuration, and the start cannot count the session entries
    // without it.
    if let Some(entry) = entries.iter().find(|entry| type_unresolved(entry)) {
        return Err(type_unresolved_refusal(entry));
    }
    if let Some(entry) = sole_startable_entry(bytes, entries) {
        return Ok(entry);
    }
    match candidates.as_slice() {
        [only] => Ok((*only).clone()),
        [] => mfile::entry::implicit_default_entry(entries, mfile::box_types::builtin).ok_or_else(
            || {
                SessionEntryUndecided::DefaultNotSession {
                    box_type: entries
                        .iter()
                        .find(|entry| entry.name == mfile::entry::DEFAULT_ENTRY_NAME)
                        .and_then(|entry| entry.box_type.clone()),
                }
                .into()
            },
        ),
        several => Err(SessionEntryUndecided::NoDefault {
            candidates: several.iter().map(|entry| entry.name.clone()).collect(),
        }
        .into()),
    }
}

/// A project `minimal.toml` whose session entry the start cannot pick. The activation refuses it
/// before the create request, and the run ends with exit 2 (`main.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEntryUndecided {
    /// Two or more session entries, and none is named `default`.
    NoDefault {
        /// The names of the session entries, in the order the file is read.
        candidates: Vec<String>,
    },
    /// No session entry, and an entry named `default` that is not a
    /// session, so no implicit default session entry applies.
    DefaultNotSession {
        /// The type of the `default` entry, when the file gives one.
        box_type: Option<String>,
    },
}

impl std::fmt::Display for SessionEntryUndecided {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let file = mfile::MFILE_NAME;
        match self {
            SessionEntryUndecided::NoDefault { candidates } => write!(
                f,
                "Cannot start the box: the project's {file} declares the session entries \
                 {names}. None of them is named \"default\", so the start cannot pick one. \
                 Rename the entry to start to \"default\" in {file}.",
                names = candidates.join(", "),
            ),
            SessionEntryUndecided::DefaultNotSession { box_type } => {
                let kind = box_type.as_deref().map_or_else(
                    || "no type".to_owned(),
                    |t| format!("the type \"{}\"", printable(t)),
                );
                write!(
                    f,
                    "Cannot start the box: the project's {file} declares no session entry. \
                     Its entry \"default\" has {kind}, so the start has no session entry \
                     to use. Add a [sessions.<name>] entry to {file}."
                )
            }
        }
    }
}

impl std::error::Error for SessionEntryUndecided {}

impl SessionEntryUndecided {
    pub const EXIT_CODE: u8 = 2;
}

/// The verb a start came from: `min box start` or `min session start`. It decides which entries
/// the start counts, and it names the command in the refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartVerb {
    Box,
    Session,
}

impl StartVerb {
    /// The command, as the person types it.
    #[must_use]
    pub fn command(self) -> &'static str {
        match self {
            Self::Box => "min box start",
            Self::Session => "min session start",
        }
    }
}

/// What a start creates its box from, whichever verb typed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartEntry {
    pub verb: StartVerb,
    /// The entry the person typed, when they typed one.
    pub entry: Option<String>,
    /// `--name`: the box's `[box] name`.
    pub name: Option<String>,
    /// `--detach`: print the id and return, never attach.
    pub detach: bool,
    /// The override flags: `--network`, `--ingress`, the egress flags and
    /// `--loadout`.
    pub overrides: crate::StartOverrideArgs,
}

impl StartEntry {
    /// The start that `verb` asks for with `args`.
    pub(crate) fn new(verb: StartVerb, args: BoxStartArgs) -> Self {
        Self {
            verb,
            entry: args.entry,
            name: args.name,
            detach: args.detach,
            overrides: args.overrides,
        }
    }
}

/// Whether `entry`'s type resolves to no built-in root: its type
/// is neither built in nor declared in `[box_types]`, or its type chain
/// does not reach a built-in type.
pub(crate) fn type_unresolved(entry: &mfile::entry::BoxEntry) -> bool {
    entry.root.is_none()
}

/// The refusal for `entry`, whose type resolves to no built-in root: the
/// [`mfile::box_types::BoxTypeError`] that says why, as an invalid
/// `minimal.toml`, which `main.rs` ends with exit 3.
pub(crate) fn type_unresolved_refusal(entry: &mfile::entry::BoxEntry) -> anyhow::Error {
    use mfile::box_types::BoxTypeError;
    let error = entry.type_error.clone().unwrap_or_else(|| {
        // An entry with no type has the built-in type `box`.
        BoxTypeError::UnknownType {
            table: entry.table.key(),
            entry: entry.name.clone(),
            box_type: entry
                .box_type
                .clone()
                .unwrap_or_else(|| boxes::UNTYPED_BOX_TYPE.to_owned()),
        }
    });
    ProjectFileInvalid {
        error: mfile::Error::BoxType(Box::new(error)),
    }
    .into()
}

/// Refuses a run of `entry` in the project at `project` whose type resolves
/// to no built-in root, with [`type_unresolved_refusal`], exit 3,
/// as a start refuses it. A broken `[box_types]` so refuses the run of an
/// entry of every type that is not built in. A `[tasks.<name>]` entry's
/// type is built in, so it is never refused here.
///
/// # Errors
///
/// That refusal, and an invalid `minimal.toml` (exit 3).
pub(crate) fn refuse_unresolved_run_entry(
    project: &camino::Utf8Path,
    entry: &str,
) -> anyhow::Result<()> {
    let Some(bytes) = project_file_bytes(project)? else {
        return Ok(());
    };
    let entries =
        mfile::entry::read_entries(&bytes).map_err(|error| ProjectFileInvalid { error })?;
    match entries.iter().find(|found| found.name == entry) {
        Some(found) if type_unresolved(found) => Err(type_unresolved_refusal(found)),
        _ => Ok(()),
    }
}

/// The names of the entries of the project at `project` whose type's
/// built-in root is `box`: the entries `min task run` does not search.
/// Empty when the project's `minimal.toml` does not read.
pub(crate) fn box_rooted_entries(project: &camino::Utf8Path) -> std::collections::BTreeSet<String> {
    let Ok(Some(bytes)) = project_file_bytes(project) else {
        return std::collections::BTreeSet::new();
    };
    mfile::entry::read_entries(&bytes)
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| entry.root == Some(boxes::UNTYPED_BOX_TYPE))
        .map(|entry| entry.name)
        .collect()
}

/// The entries a refusal lists: the [`start_candidates`], else the
/// project's own entries when a type is unresolved.
pub(crate) fn listed_entries(entries: &[mfile::entry::BoxEntry]) -> Vec<mfile::entry::BoxEntry> {
    start_candidates(entries).unwrap_or_else(|_| entries.to_vec())
}

/// The entries a start counts: the project's entries, and the implicit
/// `default` session entry when the project needs one. A picker
/// calls this only after its lookups of an explicit entry, when the pick
/// depends on the implicit `default` or on the count.
///
/// # Errors
///
/// The [`type_unresolved_refusal`], exit 3, when an entry's type does not
/// resolve to a built-in root. Without its root, the start can tell neither
/// which entries are sessions nor whether the implicit `default` applies.
pub(crate) fn start_candidates(
    entries: &[mfile::entry::BoxEntry],
) -> Result<Vec<mfile::entry::BoxEntry>, anyhow::Error> {
    if let Some(entry) = entries.iter().find(|entry| type_unresolved(entry)) {
        return Err(type_unresolved_refusal(entry));
    }
    let mut candidates = entries.to_vec();
    if let Some(implicit) = mfile::entry::implicit_default_entry(entries, mfile::box_types::builtin)
    {
        candidates.push(implicit);
    }
    Ok(candidates)
}

/// The entry a start with no entry name takes in place of the implicit `default` session entry:
/// when the project's `entries` include no session entry and no entry named `default`, the only
/// one whose attributes in `bytes` a start admits. An entry this release cannot create, such as an
/// `[agents.*]` entry or one of the type `service`, is never the pick. `None` when there are none
/// or several, or when an entry's type does not resolve.
pub(crate) fn sole_startable_entry(
    bytes: &[u8],
    entries: &[mfile::entry::BoxEntry],
) -> Option<mfile::entry::BoxEntry> {
    mfile::entry::implicit_default_entry(entries, mfile::box_types::builtin)?;
    if entries.iter().any(type_unresolved) {
        return None;
    }
    let mut startable = entries
        .iter()
        .filter(|entry| mfile::expand::unsupported_entry(entry).is_none())
        .filter(|entry| fitting_verb(bytes, entry) == Some(mfile::spec::CreateVerb::Start));
    match (startable.next(), startable.next()) {
        (Some(only), None) => Some(only.clone()),
        _ => None,
    }
}

/// Whether `entry` is a session entry: its type's built-in root is
/// `session`, so a project Box Type that extends `session` is one.
pub(crate) fn is_session_entry(entry: &mfile::entry::BoxEntry) -> bool {
    entry.root == Some(boxes::SESSION_BOX_TYPE)
}

/// The entry `min box start` starts: the typed entry, else the
/// entry named `default` of any type, else the project's only entry. The
/// count includes the implicit `default` entry.
///
/// A typed project entry, and with no entry typed a project entry named
/// `default`, is picked whatever its type. [`plan_start_with`] refuses a type
/// that the start cannot serve.
///
/// # Errors
///
/// The [`type_unresolved_refusal`] from [`start_candidates`], exit 3, only
/// when the pick depends on the implicit `default` or on the count.
/// Else a [`StartEntryRefusal`] when no entry can be picked.
pub(crate) fn pick_box_start_entry(
    entries: &[mfile::entry::BoxEntry],
    typed: Option<&str>,
) -> Result<mfile::entry::BoxEntry, anyhow::Error> {
    let wanted = typed.unwrap_or(mfile::entry::DEFAULT_ENTRY_NAME);
    if let Some(entry) = entries.iter().find(|entry| entry.name == wanted) {
        return Ok(entry.clone());
    }
    let unknown = |typed: &str| StartEntryRefusal::Unknown {
        verb: StartVerb::Box,
        entry: typed.to_string(),
        entries: listed_entries(entries)
            .into_iter()
            .map(|entry| entry.name)
            .collect(),
    };
    if let Some(typed) = typed.filter(|typed| *typed != mfile::entry::DEFAULT_ENTRY_NAME) {
        return Err(unknown(typed).into());
    }
    // Only the implicit `default` or the count is left to decide the pick.
    let candidates = start_candidates(entries)?;
    let names = || candidates.iter().map(|entry| entry.name.clone()).collect();
    if let Some(default) = candidates
        .iter()
        .find(|entry| entry.name == mfile::entry::DEFAULT_ENTRY_NAME)
    {
        return Ok(default.clone());
    }
    if let Some(typed) = typed {
        return Err(unknown(typed).into());
    }
    match candidates.as_slice() {
        [only] => Ok(only.clone()),
        _ => Err(StartEntryRefusal::Several {
            verb: StartVerb::Box,
            entries: names(),
        }
        .into()),
    }
}

/// A start the project's `minimal.toml` cannot serve: the start cannot pick
/// an entry, or the entry it names cannot start this way. The start refuses
/// it before it creates anything, and the run ends with
/// [`StartEntryRefusal::exit_code`] (`main.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartEntryRefusal {
    /// No entry was typed, several entries count, and none is `default`.
    Several {
        verb: StartVerb,
        /// The entries the start counted, in the order the file is read.
        entries: Vec<String>,
    },
    /// The typed entry is not one the start counts.
    Unknown {
        verb: StartVerb,
        entry: String,
        /// The entries the start counted, in the order the file is read.
        entries: Vec<String>,
    },
    /// `min session start` found no session entry, and the entry named
    /// `default` has another type, so no implicit `default` applies.
    DefaultBlocked {
        /// The type of the `default` entry, when the file gives one.
        box_type: Option<String>,
    },
    /// `min session start` named an entry that is not a session entry.
    NotSession {
        entry: String,
        box_type: Option<String>,
        /// The verb whose attributes the entry fits, when the start read
        /// the project's `minimal.toml`.
        hint: Option<mfile::spec::CreateVerb>,
    },
}

impl StartEntryRefusal {
    /// The exit code of the refused start: 4, not found, for an entry the start does not find. That
    /// includes an entry that is not a session for `min session start`, which searches only session
    /// entries. Every other refusal is a usage refusal, 2.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Unknown { .. } | Self::NotSession { .. } => 4,
            Self::Several { .. } | Self::DefaultBlocked { .. } => 2,
        }
    }

    /// The person's text for an entry the start does not find
    /// ([`crate::human_errors`]). A typed entry that is a folder, such as
    /// `.`, is told apart from an entry name, with the `-C` that starts
    /// the project in that folder. `None` for the other refusals, which
    /// print their `Display`.
    pub(crate) fn problem(&self) -> Option<crate::human_output::Problem> {
        let Self::Unknown {
            verb,
            entry,
            entries,
        } = self
        else {
            return None;
        };
        let (one, many, init_flag, verb_words) = match verb {
            StartVerb::Box => ("entry", "entries", None, "box start"),
            StartVerb::Session => (
                "session entry",
                "session entries",
                Some("--session"),
                "session start",
            ),
        };
        if std::path::Path::new(entry).is_dir() {
            return Some(
                crate::human_output::Problem::new(format!(
                    "{verb_word} takes an entry name, not a folder.",
                    verb_word = verb_words.split(' ').next_back().unwrap_or("start"),
                ))
                .then(verb.command(), "start this project's default entry")
                // The folder the person typed is read from the process's directory, not from
                // `-C`, so the step names a placeholder.
                .then(
                    format!("min -C <folder> {verb_words}"),
                    "start a box for another folder",
                ),
            );
        }
        Some(crate::human_errors::not_declared(
            crate::human_errors::Lookup {
                one,
                many,
                init_flag,
            },
            entry,
            entries,
        ))
    }
}

/// The entry names of a refusal, each with its control characters escaped.
fn printable_list(names: &[String]) -> String {
    names
        .iter()
        .map(|name| printable(name))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The type of an entry, as a refusal names it.
fn entry_kind(box_type: Option<&str>) -> String {
    box_type.map_or_else(
        || "no type".to_owned(),
        |t| format!("the type \"{}\"", printable(t)),
    )
}

impl std::fmt::Display for StartEntryRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let file = mfile::MFILE_NAME;
        let noun = |verb: &StartVerb| match verb {
            StartVerb::Box => "entries",
            StartVerb::Session => "session entries",
        };
        match self {
            Self::Several { verb, entries } => write!(
                f,
                "Cannot pick an entry to start. The project's {file} declares the {noun} \
                 {names}, and none of them is named \"default\". Run {command} <entry> \
                 with one of them.",
                noun = noun(verb),
                names = printable_list(entries),
                command = verb.command(),
            ),
            Self::Unknown {
                verb,
                entry,
                entries,
            } => {
                let singular = match verb {
                    StartVerb::Box => "entry",
                    StartVerb::Session => "session entry",
                };
                write!(
                    f,
                    "Cannot start {entry}. The project's {file} declares no {singular} \
                     named \"{entry}\".",
                    entry = printable(entry),
                )?;
                if entries.is_empty() {
                    Ok(())
                } else {
                    write!(
                        f,
                        " Its {noun} are {names}. Run {command} <entry> with one of them.",
                        noun = noun(verb),
                        names = printable_list(entries),
                        command = verb.command(),
                    )
                }
            }
            Self::DefaultBlocked { box_type } => write!(
                f,
                "Cannot start a session. The project's {file} declares no session entry, \
                 and its entry \"default\" has {kind}. Add a [sessions.<name>] entry to \
                 {file}, or rename the entry \"default\".",
                kind = entry_kind(box_type.as_deref()),
            ),
            Self::NotSession {
                entry,
                box_type,
                hint,
            } => {
                write!(
                    f,
                    "Cannot start {entry} as a session. Its entry in {file} has {kind}.",
                    entry = printable(entry),
                    kind = entry_kind(box_type.as_deref()),
                )?;
                match hint {
                    Some(mfile::spec::CreateVerb::Start) => {
                        write!(f, " Run min box start {} to start it.", printable(entry))
                    }
                    Some(mfile::spec::CreateVerb::Run) => {
                        write!(f, " Run min box run {} to run it.", printable(entry))
                    }
                    None => Ok(()),
                }
            }
        }
    }
}

impl std::error::Error for StartEntryRefusal {}

/// The refusal of a start off a terminal for an entry whose box has a terminal, without
/// `--detach`. The start refuses it before it creates anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartNeedsTerminal {
    entry: String,
}

impl StartNeedsTerminal {
    pub const EXIT_CODE: u8 = 2;

    #[must_use]
    pub fn new(entry: &str) -> Self {
        Self {
            entry: entry.to_string(),
        }
    }
}

impl std::fmt::Display for StartNeedsTerminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} needs a terminal. Run it from a terminal, or pass --detach.",
            printable(&self.entry)
        )
    }
}

impl std::error::Error for StartNeedsTerminal {}

/// The refusal of a start or a run of an entry whose attributes do not fit the verb: a start needs
/// `pty_enabled = true` and no run command, and a run needs a run command, `pty_enabled = false`
/// and the `lifetime` `until_complete`. The command refuses it before it creates anything.
#[derive(Debug)]
pub struct EntryVerbRefusal {
    /// The subject of the sentence that names what the verb admits: the
    /// command as typed, such as `min box start`, or `The dashboard`.
    command: &'static str,
    entry: String,
    /// The entry's table header, such as `[boxes.dev]`.
    table: String,
    facts: mfile::expand::EntryVerbFacts,
    mismatch: mfile::spec::VerbMismatch,
    /// Whether the other verb admits the entry.
    other_fits: bool,
}

impl EntryVerbRefusal {
    pub const EXIT_CODE: u8 = 2;
}

/// The action keys of a run command, each in backticks, as a list.
fn run_command_keys() -> String {
    let keys: Vec<String> = mfile::TaskAction::KEYS
        .iter()
        .map(|key| format!("`{key}`"))
        .collect();
    match keys.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        Some((last, _)) => last.clone(),
        None => String::new(),
    }
}

impl std::fmt::Display for EntryVerbRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use mfile::expand::PtySource;
        use mfile::spec::VerbMismatch;
        let file = mfile::MFILE_NAME;
        let entry = printable(&self.entry);
        let table = printable(&self.table);
        let command = self.command;
        match self.mismatch {
            VerbMismatch::RunCommand => {
                let key = self.facts.run_key.unwrap_or_default();
                write!(
                    f,
                    "Cannot start {entry}. `{table}` in {file} sets `{key}`, a run command, \
                     and no terminal. {command} starts an entry with a run command only with \
                     `pty_enabled = true`, and runs the command on the terminal."
                )?;
                // The remedy is the run when a run admits the entry, else the
                // terminal, unless a type of the chain fixes `pty_enabled`.
                match &self.facts.pty_type {
                    _ if self.other_fits => write!(f, " Run min box run {entry} to run it."),
                    Some(box_type) => write!(
                        f,
                        " Its type `{box_type}` allows only `pty_enabled = false`.",
                        box_type = printable(box_type),
                    ),
                    None => write!(f, " Set `pty_enabled = true` in `{table}`."),
                }
            }
            VerbMismatch::NoTerminal => {
                // A type that admits `false` only: no layer can set `true`.
                if let Some(box_type) = &self.facts.pty_type {
                    return write!(
                        f,
                        "Cannot start {entry}. Its type `{box_type}` allows only \
                         `pty_enabled = false`. {command} starts only an entry with \
                         `pty_enabled = true`.",
                        box_type = printable(box_type),
                    );
                }
                match &self.facts.pty {
                    PtySource::Layer(layer) => write!(
                        f,
                        "Cannot start {entry}. {layer} sets `pty_enabled` to `false`."
                    )?,
                    PtySource::Type(_) | PtySource::Unset => write!(
                        f,
                        "Cannot start {entry}. `{table}` in {file} does not set `pty_enabled`."
                    )?,
                }
                write!(
                    f,
                    " {command} starts only an entry with `pty_enabled = true`. \
                     Set `pty_enabled = true` in `{table}`."
                )
            }
            VerbMismatch::Terminal => match (&self.facts.pty_type, &self.facts.pty) {
                _ if self.other_fits => {
                    write!(f, "{}", crate::task::RunNeedsTerminal::new(&self.entry))
                }
                // A type that admits `true` only: no layer can set `false`.
                (Some(box_type), _) | (None, PtySource::Type(box_type)) => write!(
                    f,
                    "Cannot run {entry}. Its type `{box_type}` allows only \
                     `pty_enabled = true`. {command} runs only an entry with \
                     `pty_enabled = false`.",
                    box_type = printable(box_type),
                ),
                (None, PtySource::Layer(layer)) => write!(
                    f,
                    "Cannot run {entry}. {layer} sets `pty_enabled` to `true`. {command} runs \
                     only an entry with `pty_enabled = false`. Set `pty_enabled = false` in \
                     `{table}`."
                ),
                (None, PtySource::Unset) => write!(
                    f,
                    "Cannot run {entry}. {command} runs only an entry with \
                     `pty_enabled = false`. Set `pty_enabled = false` in `{table}`."
                ),
            },
            VerbMismatch::NoRunCommand => write!(
                f,
                "Cannot run {entry}. `{table}` in {file} sets no run command. {command} runs \
                 only an entry that sets one of {keys}. Set one of them in `{table}`.",
                keys = run_command_keys(),
            ),
            VerbMismatch::UntilStopped => {
                let layer = self
                    .facts
                    .lifetime_layer
                    .clone()
                    .unwrap_or_else(|| format!("`{table}` in {file}"));
                write!(
                    f,
                    "Cannot run {entry}. {layer} sets `lifetime` to `until_stopped`. {command} \
                     runs only an entry whose `lifetime` is `until_complete`. Set \
                     `lifetime = \"until_complete\"` in `{table}`."
                )
            }
        }
    }
}

impl std::error::Error for EntryVerbRefusal {}

/// Refuses `entry` for `verb` when its attributes do not fit it,
/// before anything is created. `bytes` is the project's
/// `minimal.toml`. Without them the check reads only the entry's own run
/// command, because a type's layers cannot be read.
///
/// # Errors
///
/// [`EntryVerbRefusal`], exit 2, and an invalid `minimal.toml`, exit 3.
pub(crate) fn refuse_entry_verb(
    bytes: Option<&[u8]>,
    entry: &mfile::entry::BoxEntry,
    verb: mfile::spec::CreateVerb,
    command: &'static str,
) -> anyhow::Result<()> {
    use mfile::spec::CreateVerb;
    let table = format!("[{}.{}]", entry.table.key(), entry.name);
    let Some(bytes) = bytes else {
        if matches!(verb, CreateVerb::Start) && entry.sets_run_command() {
            return Err(EntryVerbRefusal {
                command,
                entry: entry.name.clone(),
                table,
                facts: mfile::expand::EntryVerbFacts {
                    attributes: mfile::spec::VerbAttributes {
                        pty_enabled: None,
                        runs_command: true,
                        lifetime: mfile::spec::Lifetime::UntilComplete,
                    },
                    pty: mfile::expand::PtySource::Unset,
                    pty_type: None,
                    run_key: entry.run_command_key(),
                    lifetime_layer: None,
                },
                mismatch: mfile::spec::VerbMismatch::RunCommand,
                other_fits: true,
            }
            .into());
        }
        return Ok(());
    };
    let facts = crate::loadouts::entry_verb_facts(Some(bytes), entry)
        .map_err(|error| ProjectFileInvalid { error })?;
    let Some(mismatch) = verb.mismatch(&facts.attributes) else {
        return Ok(());
    };
    let other = match verb {
        CreateVerb::Start => CreateVerb::Run,
        CreateVerb::Run => CreateVerb::Start,
    };
    let other_fits = other.mismatch(&facts.attributes).is_none();
    // A run of an entry that a start admits gets the run-needs-a-terminal refusal.
    if matches!(mismatch, mfile::spec::VerbMismatch::Terminal) && other_fits {
        return Err(crate::task::RunNeedsTerminal::new(&entry.name).into());
    }
    Err(EntryVerbRefusal {
        command,
        entry: entry.name.clone(),
        table,
        facts,
        mismatch,
        other_fits,
    }
    .into())
}

/// Refuses the start of a bare `min` in `project` when the session entry it
/// picks does not fit a start, before anything is created. The
/// pick is the one the activation makes for no typed entry.
///
/// # Errors
///
/// As [`refuse_entry_verb`], and the refusals of an entry that cannot be
/// picked.
pub(crate) fn refuse_bare_start(project: &camino::Utf8Path) -> anyhow::Result<()> {
    let Some(bytes) = project_file_bytes(project)? else {
        return Ok(());
    };
    let entries =
        mfile::entry::read_entries(&bytes).map_err(|error| ProjectFileInvalid { error })?;
    let entry = pick_session_entry(&bytes, &entries)?;
    refuse_entry_verb(Some(&bytes), &entry, mfile::spec::CreateVerb::Start, "min")
}

/// Refuses a run of the entry `name` in the project at `project` whose
/// attributes do not fit a run, before anything is
/// created. `file` is the project's `minimal.toml`, when there is one.
/// `command` is the run's command as typed, and `as_task` says it is `min
/// task run`, which searches no entry whose type's built-in root is `box`.
/// With no entry named
/// `default`, `default` is the implicit session entry. Any other name the
/// file does not declare is left to the task lookup, as is an entry the
/// file refuses as a task.
///
/// # Errors
///
/// [`crate::task::RunNeedsTerminal`] and [`EntryVerbRefusal`], exit 2,
/// [`crate::task::TaskNotFound`], exit 4, for `min task run` of an entry of
/// the type `box`, and an invalid `minimal.toml`, exit 3.
pub(crate) fn refuse_run_entry_verb(
    project: &camino::Utf8Path,
    file: Option<&mfile::File>,
    name: &str,
    command: &'static str,
    as_task: bool,
) -> anyhow::Result<()> {
    if file.is_some_and(|file| file.task_entry_refusal(name).is_some()) {
        return Ok(());
    }
    let bytes = match file {
        Some(_) => project_file_bytes(project)?.unwrap_or_default(),
        None => Vec::new(),
    };
    let entries =
        mfile::entry::read_entries(&bytes).map_err(|error| ProjectFileInvalid { error })?;
    let entry = match entries.iter().find(|found| found.name == name) {
        Some(found) => found.clone(),
        None if name == mfile::entry::DEFAULT_ENTRY_NAME => {
            match mfile::entry::implicit_default_entry(&entries, mfile::box_types::builtin) {
                Some(implicit) => implicit,
                None => return Ok(()),
            }
        }
        None => return Ok(()),
    };
    // `min task run` searches the task entries only. Checked before the
    // attributes, so no remedy below leads to this refusal.
    if as_task && entry.root == Some(boxes::UNTYPED_BOX_TYPE) {
        let mut message = format!(
            "Cannot run {entry} as a task. Its entry in {file} has the type \"{box_type}\".",
            entry = printable(name),
            file = mfile::MFILE_NAME,
            box_type = printable(entry.box_type.as_deref().unwrap_or(boxes::UNTYPED_BOX_TYPE)),
        );
        if matches!(
            fitting_verb(&bytes, &entry),
            Some(mfile::spec::CreateVerb::Run)
        ) {
            message.push_str(&format!(" Run min box run {} to run it.", printable(name)));
        }
        return Err(crate::task::TaskNotFound {
            message,
            unknown: None,
        }
        .into());
    }
    refuse_entry_run(project, &bytes, &entry, command)
}

/// Refuses a run of `entry` of the project at `project`, whose
/// `minimal.toml` is `bytes`, when its attributes do not fit a run.
/// One rule, [`mfile::spec::CreateVerb::mismatch`], decides. A
/// lifetime other than `until_complete` is refused with
/// [`until_stopped_run_refusal`], the one text for that refusal.
///
/// # Errors
///
/// As [`refuse_entry_verb`], and [`crate::task::RunLifetimeRefused`], exit
/// 2.
pub(crate) fn refuse_entry_run(
    project: &camino::Utf8Path,
    bytes: &[u8],
    entry: &mfile::entry::BoxEntry,
    command: &'static str,
) -> anyhow::Result<()> {
    let refused = refuse_entry_verb(Some(bytes), entry, mfile::spec::CreateVerb::Run, command);
    match &refused {
        Err(error)
            if error
                .downcast_ref::<EntryVerbRefusal>()
                .is_some_and(|refusal| {
                    refusal.mismatch == mfile::spec::VerbMismatch::UntilStopped
                }) =>
        {
            Err(until_stopped_run_refusal(project, &entry.name, command))
        }
        _ => refused,
    }
}

/// The verb that admits `entry`, judged by its attributes in `bytes`:
/// `Start`, else `Run`, else none.
pub(crate) fn fitting_verb(
    bytes: &[u8],
    entry: &mfile::entry::BoxEntry,
) -> Option<mfile::spec::CreateVerb> {
    use mfile::spec::CreateVerb;
    let facts = crate::loadouts::entry_verb_facts(Some(bytes), entry).ok()?;
    [CreateVerb::Start, CreateVerb::Run]
        .into_iter()
        .find(|verb| verb.mismatch(&facts.attributes).is_none())
}

/// The verb that goes back into a box that has a name, as its stored spec
/// gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolderVerb {
    /// The spec sets `pty_enabled`: `min box attach <name>`.
    Attach,
    /// The spec sets `lifetime = "until_stopped"`: `min box restart <name>`.
    Restart,
}

impl HolderVerb {
    /// The sentence that names the verb for the box `name`.
    fn sentence(self, name: &str) -> String {
        match self {
            Self::Attach => format!("Run min box attach {name} to go back into it."),
            Self::Restart => format!("Run min box restart {name} to restart it."),
        }
    }
}

/// The verb that goes back into a box, read from the box's stored `spec`:
/// `attach` for a spec that sets `io.pty_enabled`,
/// else `restart` for one that sets `box.lifetime = "until_stopped"`, else
/// none. A box with no stored spec has none.
#[must_use]
pub(crate) fn holder_verb(spec: Option<&serde_json_lenient::Value>) -> Option<HolderVerb> {
    let spec = spec?;
    let pty = spec
        .get("io")
        .and_then(|io| io.get("pty_enabled"))
        .and_then(serde_json_lenient::Value::as_bool)
        .unwrap_or(false);
    if pty {
        return Some(HolderVerb::Attach);
    }
    let until_stopped = spec
        .get("box")
        .and_then(|section| section.get("lifetime"))
        .and_then(serde_json_lenient::Value::as_str)
        == Some("until_stopped");
    until_stopped.then_some(HolderVerb::Restart)
}

/// The [`holder_verb`] of the box `id`, from the spec the host stores for
/// it. `None` when the host cannot give the spec. The failure goes to the
/// log, and the message names no verb.
pub(crate) async fn stored_holder_verb(
    client: &mut client::Client,
    id: boxes::SessionId,
) -> Option<HolderVerb> {
    use minimald_rpc::{Errorable, GetBoxSpec, GetBoxSpecRequest};
    match client
        .oneshot_rpc::<GetBoxSpec>(GetBoxSpecRequest { id })
        .await
    {
        Ok(Errorable::Ok(reply)) => holder_verb(reply.spec.as_ref()),
        Ok(Errorable::Err { error }) => {
            tracing::debug!(box_id = %id, "the spec of the box that has the name is not readable: {error}");
            None
        }
        Err(error) => {
            tracing::debug!(box_id = %id, "could not read the spec of the box that has the name: {error:#}");
            None
        }
    }
}

/// The refusal of a create whose written name a box on the host has, in any state. It says that
/// the name is taken. To a caller who may read the box that has it, it names that box, its state,
/// the verb that goes back into it, and `min box rm`. It always names `--name`, which starts a box
/// under another name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartNameHeld {
    /// The command the person typed, such as `min box start`.
    pub command: &'static str,
    pub entry: String,
    pub refusal: minimald_rpc::HeldNameRefusal,
    /// The verb that goes back into the box that has the name, from its
    /// stored spec.
    pub verb: Option<HolderVerb>,
}

impl StartNameHeld {
    pub const EXIT_CODE: u8 = minimald_rpc::HeldNameRefusal::EXIT_CODE;

    /// The person's text ([`crate::human_errors`]): the box that has the name by its name, never by
    /// its id, and the ways on: the verb back, `min box rm` and `--name`.
    pub(crate) fn problem(&self) -> crate::human_output::Problem {
        let minimald_rpc::HeldNameRefusal {
            name,
            holder_name,
            state,
            ..
        } = &self.refusal;
        let name = printable(name);
        // `--name` after the entry the person typed. A start needs no
        // default entry typed. A run command requires its entry, `default`
        // too, so its step keeps it.
        let run = self.command.ends_with(" run");
        let entry = if self.entry == mfile::entry::DEFAULT_ENTRY_NAME && !run {
            String::new()
        } else {
            format!(" {}", shell_word(&self.entry))
        };
        let other_name = (
            format!("{}{entry} --name <new>", self.command),
            "start another under a new name",
        );
        // The daemon names the box that has the name only to the person
        // who may read that box. Otherwise the name is only taken.
        let Some(holder_name) = holder_name else {
            return crate::human_output::Problem::new(format!("The name {name} is taken."))
                .then(other_name.0, other_name.1);
        };
        let holder = shell_word(holder_name);
        let state_word = state.as_deref().map(printable);
        let taken = match state_word.as_deref() {
            Some(state) => format!(
                "The name {name} is taken by {} {state} box.",
                article_for(state)
            ),
            None => format!("The name {name} is taken by a box."),
        };
        let back = match self.verb {
            Some(HolderVerb::Attach) => Some((
                format!("min box attach {holder}"),
                "go back into it".to_owned(),
            )),
            Some(HolderVerb::Restart) => {
                Some((format!("min box restart {holder}"), "restart it".to_owned()))
            }
            None => None,
        };
        let force = if state_word.as_deref() == Some("running") {
            "--force "
        } else {
            ""
        };
        let remove = (
            format!("min box rm {force}{holder}"),
            "remove it and reuse the name",
        );
        // The remedies are the verb back into the box that has the name, `min box rm`, and
        // `--name`.
        let mut problem = crate::human_output::Problem::new(taken).with_fixed_remedies();
        if let Some((command, does)) = back {
            problem = problem.then(command, does);
        }
        problem
            .then(remove.0, remove.1)
            .then(other_name.0, other_name.1)
    }
}

impl std::fmt::Display for StartNameHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let minimald_rpc::HeldNameRefusal {
            name,
            holder,
            holder_name,
            state,
        } = &self.refusal;
        let entry = printable(&self.entry);
        let name = printable(name);
        write!(f, "Cannot start {entry}. The name {name} is taken.")?;
        // The daemon names the box that has the name and its state only to
        // the person who may read that box. Otherwise the name is only taken.
        if let Some(holder_name) = holder_name {
            let holder_name = printable(holder_name);
            let state_word = state.as_deref().map(printable);
            let state = state_word
                .as_deref()
                .map(|state| format!("{state} "))
                .unwrap_or_default();
            match holder {
                Some(holder) => write!(f, " The {state}box {holder_name} ({holder}) has it.")?,
                None => write!(f, " The {state}box {holder_name} has it.")?,
            }
            if let Some(verb) = self.verb {
                write!(f, " {}", verb.sentence(&holder_name))?;
            }
            let force = if state_word.as_deref() == Some("running") {
                "--force "
            } else {
                ""
            };
            write!(
                f,
                " Run min box rm {force}{holder_name} to remove it and free the name."
            )?;
        }
        write!(
            f,
            " Run {command} {entry} --name <name> to start a box from the entry under \
             another name.",
            command = self.command,
        )
    }
}

impl std::error::Error for StartNameHeld {}

/// Why a start's box took a number, as its result line and the
/// steps under it say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NumberedName {
    /// The detail after the result: the name the box did not get, why, and
    /// the name it took.
    pub why: String,
    /// The next steps under the line. Wherever a box has the name, whatever
    /// its state, they name `min box prune`, after the verb back into that
    /// box when the caller may read it. A reserved name and a name in the
    /// form of a box id get no steps.
    pub steps: Vec<(String, String)>,
}

/// The article before a box state word: `an exited box`, `a running box`.
fn article_for(state: &str) -> &'static str {
    if state.starts_with(['a', 'e', 'i', 'o', 'u']) {
        "an"
    } else {
        "a"
    }
}

/// Why a box took the number `took`: the name it did not get
/// and why. To a caller who may read the box that has that name, it names
/// that box's state, and a step with the verb that fits it. Where a box
/// has the name, whatever its state, the steps also name `min box prune`.
/// A reserved name and a name in the form of a box id, which no box has,
/// get no `min box prune`.
#[must_use]
pub(crate) fn numbered_name(
    took: &str,
    not_taken: &minimald_rpc::NameNotTaken,
    verb: Option<HolderVerb>,
) -> NumberedName {
    use minimald_rpc::NameTakenReason;
    let took = printable(took);
    let wanted = printable(&not_taken.name);
    let prune = || {
        (
            "min box prune".to_owned(),
            "to remove stopped boxes".to_owned(),
        )
    };
    let mut steps = Vec::new();
    let why = match &not_taken.reason {
        NameTakenReason::Held {
            holder: Some(holder),
        } => {
            let holder_name = shell_word(&holder.name);
            let state = printable(&holder.state);
            steps.push(match verb {
                Some(HolderVerb::Attach) => (
                    format!("min box attach {holder_name}"),
                    "to go back to the first one".to_owned(),
                ),
                Some(HolderVerb::Restart) => (
                    format!("min box restart {holder_name}"),
                    "to restart the first one".to_owned(),
                ),
                None => (
                    format!("min box logs {holder_name}"),
                    "for what the first one printed".to_owned(),
                ),
            });
            // Every announcement names `min box prune`, whatever the state of the box that has
            // the name.
            steps.push(prune());
            format!(
                "{wanted} is in use by {} {state} box, so this one is {took}",
                article_for(&state)
            )
        }
        NameTakenReason::Held { holder: None } => {
            steps.push((
                "min box prune".to_owned(),
                format!("to remove stopped boxes, if one has {wanted}"),
            ));
            format!("{wanted} is in use, so this one is {took}")
        }
        NameTakenReason::Reserved => format!("{wanted} is reserved, so this one is {took}"),
        NameTakenReason::BoxIdForm => {
            format!("{wanted} has the form of a box id, so this one is {took}")
        }
    };
    NumberedName { why, steps }
}

/// The lines that announce a box that took a number on a run, which prints no `Started` line: why,
/// then its steps. Each line ends in a newline.
#[must_use]
pub(crate) fn numbered_note_lines(
    style: crate::human_output::Style,
    numbered: &NumberedName,
) -> String {
    let mut text = format!("{}.\n", crate::human_output::escape_controls(&numbered.why));
    text.push_str(&style.next_steps(&numbered.steps));
    text
}

/// Why a start's box took a number, or `None`.
/// `None` when the box did not take a number, and when the command
/// attaches this terminal to the box, because the shell's first paint
/// replaces any line printed before it.
#[must_use]
pub(crate) fn numbered_line_for_start(
    attach: bool,
    created: &minimald_rpc::CreateSessionResponse,
    verb: Option<HolderVerb>,
) -> Option<NumberedName> {
    if attach {
        return None;
    }
    let not_taken = created.name_not_taken.as_ref()?;
    let took = created.name.as_deref()?;
    Some(numbered_name(took, not_taken, verb))
}

/// The result of a start that does not attach, each line ending in a newline: `✓ Started <name>`,
/// then dim its Box Type and its address, or why it took a number. Under it, dim, how the name
/// opens on this host when the address alone does not say it (`names`), then the steps of a
/// numbered name. A box with no name is named by its short id.
#[must_use]
pub(crate) fn start_result_lines(
    style: crate::human_output::Style,
    id: &boxes::SessionId,
    name: Option<&str>,
    box_type: Option<&str>,
    numbered: Option<&NumberedName>,
    names: Option<&str>,
) -> String {
    let id = id.to_string();
    let shown = name.unwrap_or_else(|| id.split('-').next().unwrap_or(&id));
    let about = match (numbered, name) {
        (Some(numbered), _) => Some(numbered.why.clone()),
        (None, Some(name)) => Some(format!("{name}.{}", boxes::core::zone_answer::ZONE_APEX)),
        (None, None) => None,
    };
    let detail = [box_type.map(str::to_owned), about]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ");
    let mut text = style.result(
        crate::human_output::Status::Success,
        "Started",
        shown,
        &detail,
    );
    text.push('\n');
    if let Some(names) = names {
        text.push_str("  ");
        text.push_str(&style.dim(names));
        text.push('\n');
    }
    if let Some(numbered) = numbered {
        text.push_str(&style.next_steps(&numbered.steps));
    }
    text
}

/// Whether a start prints the box's id on stdout: when it does not attach
/// (`--detach`, or a run with no terminal), or when stdout is not a
/// terminal, so a script that captures stdout gets it. An attached start
/// on a terminal prints no bare id.
#[must_use]
pub(crate) fn start_prints_id(attach: bool, stdout_is_terminal: bool) -> bool {
    !attach || !stdout_is_terminal
}

/// The holder verb of a numbered create's line: read from the stored spec
/// of the box that has the name, when the reply names that box. No RPC
/// when the command attaches, because it prints no line.
pub(crate) async fn numbered_holder_verb(
    client: &mut client::Client,
    attach: bool,
    created: &minimald_rpc::CreateSessionResponse,
) -> Option<HolderVerb> {
    if attach {
        return None;
    }
    match &created.name_not_taken.as_ref()?.reason {
        minimald_rpc::NameTakenReason::Held {
            holder: Some(holder),
        } => stored_holder_verb(client, holder.id).await,
        _ => None,
    }
}

/// How a start creates its box.
#[derive(Debug)]
pub(crate) enum StartPlan {
    /// A session entry: the activation, which attaches unless `--detach`.
    Session {
        entry: String,
        args: ActivateArgs,
        options: ActivationOptions,
        /// The name the box is created under when one is written:
        /// `--name`, else the entry's `[box] name`. `None` when the host
        /// derives the name.
        written_name: Option<String>,
    },
}

impl StartPlan {
    /// The entry the start picked.
    #[must_use]
    pub fn entry(&self) -> &str {
        match self {
            Self::Session { entry, .. } => entry,
        }
    }
}

/// Decides how `start` creates its box, from the project's `entries`, before
/// anything is created. `has_terminal` says whether this command runs on a
/// terminal that an attach can use. It reads no `minimal.toml`, so only the
/// entry's own run command is checked against the verb; see
/// [`plan_start_with`].
///
/// # Errors
///
/// As [`plan_start_with`].
#[cfg(test)]
pub(crate) fn plan_start(
    start: &StartEntry,
    entries: &[mfile::entry::BoxEntry],
    has_terminal: bool,
) -> Result<StartPlan, anyhow::Error> {
    plan_start_with(start, entries, has_terminal, None)
}

/// Decides how `start` creates its box, from the project's `entries`, before
/// anything is created. `has_terminal` says whether this command runs on a
/// terminal that an attach can use. `bytes` is the project's `minimal.toml`,
/// from which the entry's attributes are read and checked against the start.
///
/// # Errors
///
/// [`StartEntryRefusal`] when no entry can be picked, an invalid
/// `minimal.toml` (exit 3) for an entry whose type does not resolve or is
/// not supported, [`EntryVerbRefusal`] for an entry whose attributes do not
/// fit a start, and [`StartNeedsTerminal`] for an entry whose box has a
/// terminal, off a terminal, without `--detach`.
pub(crate) fn plan_start_with(
    start: &StartEntry,
    entries: &[mfile::entry::BoxEntry],
    has_terminal: bool,
    bytes: Option<&[u8]>,
) -> Result<StartPlan, anyhow::Error> {
    // With no entry named, the only entry a start admits takes the place of the implicit `default`
    // session, for both verbs.
    let sole = match (&start.entry, bytes) {
        (None, Some(bytes)) => sole_startable_entry(bytes, entries),
        _ => None,
    };
    let picked = match (sole, start.verb) {
        (Some(entry), _) => Ok(entry),
        (None, StartVerb::Box) => pick_box_start_entry(entries, start.entry.as_deref()),
        (None, StartVerb::Session) => {
            crate::cmd::session::pick_session_start_entry(entries, start.entry.as_deref())
        }
    };
    let entry = match picked {
        Ok(entry) => entry,
        Err(error) => {
            // The hint of NotSession names the verb the entry's attributes fit.
            if let (
                Some(bytes),
                Some(StartEntryRefusal::NotSession {
                    entry, box_type, ..
                }),
            ) = (bytes, error.downcast_ref::<StartEntryRefusal>())
            {
                let hint = entries
                    .iter()
                    .find(|found| found.name == *entry)
                    .and_then(|found| fitting_verb(bytes, found));
                return Err(StartEntryRefusal::NotSession {
                    entry: entry.clone(),
                    box_type: box_type.clone(),
                    hint,
                }
                .into());
            }
            return Err(error);
        }
    };
    // An entry of a type this release does not expand is refused as invalid configuration,
    // exit 3, as `min box spec` refuses it.
    if let Some(refused) = mfile::expand::unsupported_entry(&entry) {
        return Err(ProjectFileInvalid {
            error: mfile::Error::BoxType(Box::new(refused)),
        }
        .into());
    }
    if type_unresolved(&entry) {
        return Err(type_unresolved_refusal(&entry));
    }
    refuse_entry_verb(
        bytes,
        &entry,
        mfile::spec::CreateVerb::Start,
        start.verb.command(),
    )?;
    // The spec gives a box with no run command a terminal and its login
    // shell (`BoxSpec::from_entry`), which the check above makes the
    // entry's own.
    if !start.detach && !has_terminal {
        return Err(StartNeedsTerminal::new(&entry.name).into());
    }
    let entry_io = bytes
        .filter(|_| !entry.implicit)
        .map(|bytes| picked_spec_io(bytes, &entry))
        .transpose()?;
    let mut args = ActivateArgs::unflagged();
    args.name.clone_from(&start.name);
    args.attach = !start.detach;
    // The override flags reach the activation's command-line layer. Each flag changes only its own
    // key, so a flag that is not given leaves the activation's value in place.
    let overrides = &start.overrides;
    args.network = overrides.network;
    args.ingress.clone_from(&overrides.ingress);
    args.egress.clone_from(&overrides.egress);
    args.loadout.clone_from(&overrides.loadout);
    let other = &overrides.other;
    args.dynamic_ingress = other.dynamic_ingress;
    args.dynamic_range = other.dynamic_range;
    args.credentialed_upstream = other.credentialed_upstream;
    args.no_loadouts = other.no_loadouts;
    args.no_hooks = other.no_hooks;
    Ok(StartPlan::Session {
        options: ActivationOptions {
            offer_scaffold: false,
            entry: Some(entry.name.clone()),
            entry_io,
            box_name: start.name.clone(),
            quic443: other.quic443,
            vpn_network_names: other.vpn_network_names.clone(),
            entry_args: Vec::new(),
        },
        written_name: start
            .name
            .clone()
            .or_else(|| expanded_box_name(&entry.body)),
        entry: entry.name,
        args,
    })
}

/// The project directory of a command: `-C`/`--repo-dir`, else the current
/// working directory.
pub(crate) fn command_project_dir(
    global: &GlobalArgs,
) -> Result<camino::Utf8PathBuf, anyhow::Error> {
    let effective_path = global
        .repo_dir
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let project_path = std::fs::canonicalize(&effective_path)
        .with_context(|| format!("Cannot resolve project path '{}'", effective_path.display()))?;
    camino::Utf8PathBuf::from_path_buf(project_path)
        .map_err(|_| anyhow::anyhow!("Project path is not valid UTF-8"))
}

/// The legacy-table hints and unknown-field warnings of a project's
/// `minimal.toml`, each once, with the path of the file that gave them.
/// The CLI prints them on stderr. `min dash` puts the lines on its status
/// line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileDiagnostics {
    file: Option<std::path::PathBuf>,
    content_hash: Option<u64>,
    lines: Vec<String>,
}

impl FileDiagnostics {
    /// The diagnostics of `file`.
    pub(crate) fn of(file: &mfile::File) -> Self {
        let mut diagnostics = Self::default();
        diagnostics.add(file);
        diagnostics
    }

    /// The legacy-table hints of a refused load.
    pub(crate) fn of_refusal(refusal: &mfile::Refusal) -> Self {
        Self {
            file: refusal.file_path().map(std::path::Path::to_path_buf),
            content_hash: refusal.content_hash(),
            lines: refusal.diagnostics().to_vec(),
        }
    }

    /// Adds each line of `file` that this does not hold yet, in order.
    pub(crate) fn add(&mut self, file: &mfile::File) {
        if self.file.is_none() {
            self.file = file.file_path().cloned();
            self.content_hash = file.content_hash();
        }
        add_file_diagnostics(&mut self.lines, file.diagnostics());
    }

    /// Adds each of `lines` that this does not hold yet, in order: the
    /// hints of a loadout file's 0.7 keys.
    pub(crate) fn add_lines(&mut self, lines: &[String]) {
        add_file_diagnostics(&mut self.lines, lines);
    }

    /// Adds each hint of a refused load that this does not hold yet, in
    /// order.
    pub(crate) fn add_refusal(&mut self, refusal: &mfile::Refusal) {
        if self.file.is_none() {
            self.file = refusal.file_path().map(std::path::Path::to_path_buf);
            self.content_hash = refusal.content_hash();
        }
        add_file_diagnostics(&mut self.lines, refusal.diagnostics());
    }

    /// The lines, in the order the loads found them.
    pub(crate) fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Prints the lines on stderr, each on its first print in this process
    /// for this file and content.
    pub(crate) fn print(&self) {
        mfile::print_diagnostics(self.file.as_deref(), self.content_hash, &self.lines);
    }
}

/// An error from a load of the project's `minimal.toml` that the quiet
/// helpers return, with the lines the refused file has for the person. The
/// quiet helpers print nothing: `min dash` shows the lines with the error
/// on its status line. A CLI caller prints them through
/// [`print_file_refusal`].
#[derive(Debug)]
pub(crate) struct FileRefusal {
    /// The error the caller shows.
    pub(crate) error: anyhow::Error,
    /// The refused file's legacy-table hints.
    pub(crate) diagnostics: FileDiagnostics,
}

impl FileRefusal {
    /// `error`, with the hints of `refusal` when it has any.
    pub(crate) fn wrap(error: anyhow::Error, refusal: &mfile::Refusal) -> anyhow::Error {
        if refusal.diagnostics().is_empty() {
            return error;
        }
        Self {
            error,
            diagnostics: FileDiagnostics::of_refusal(refusal),
        }
        .into()
    }
}

impl FileRefusal {
    /// `error`, with the lines of `diagnostics` when it has any.
    pub(crate) fn with_lines(error: anyhow::Error, diagnostics: &FileDiagnostics) -> anyhow::Error {
        if diagnostics.lines().is_empty() {
            return error;
        }
        Self {
            error,
            diagnostics: diagnostics.clone(),
        }
        .into()
    }
}

impl std::fmt::Display for FileRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if f.alternate() {
            write!(f, "{:#}", self.error)
        } else {
            write!(f, "{}", self.error)
        }
    }
}

impl std::error::Error for FileRefusal {}

/// For a CLI caller of a quiet helper: prints the hints that a
/// [`FileRefusal`] carries on stderr, and gives back its error for the
/// caller to print after them. Any other error comes back as it is.
pub(crate) fn print_file_refusal(error: anyhow::Error) -> anyhow::Error {
    match error.downcast::<FileRefusal>() {
        Ok(refusal) => {
            refusal.diagnostics.print();
            refusal.error
        }
        Err(error) => error,
    }
}

/// Append each of `lines` to `into` that it does not hold yet, in order.
pub(crate) fn add_file_diagnostics(into: &mut Vec<String>, lines: &[String]) {
    for line in lines {
        if !into.contains(line) {
            into.push(line.clone());
        }
    }
}

/// The bytes of the project's `minimal.toml` for `project`, or `None` when
/// the project has none. A refused file prints its hints on stderr.
pub(crate) fn project_file_bytes(project: &camino::Utf8Path) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(project_file_read(project).map_err(print_file_refusal)?.0)
}

/// [`project_file_bytes`], with the lines the load has for the person: its
/// legacy-table hints and unknown-field warnings. It prints nothing. A
/// refused file's hints come back on a [`FileRefusal`]. Inside a start it
/// answers from the start's one reading.
pub(crate) fn project_file_read(
    project: &camino::Utf8Path,
) -> anyhow::Result<(Option<Vec<u8>>, FileDiagnostics)> {
    let reading = project_reading(project)?;
    let diagnostics = reading
        .file
        .as_ref()
        .map(FileDiagnostics::of)
        .unwrap_or_default();
    Ok((reading.bytes, diagnostics))
}

/// One reading of a project's `minimal.toml`: the loaded file and the bytes it was loaded from.
#[derive(Debug, Clone)]
pub(crate) struct ProjectReading {
    /// The directory the reading started its search from.
    dir: camino::Utf8PathBuf,
    /// The loaded file, `None` when the project has none.
    file: Option<mfile::File>,
    /// The bytes `file` was loaded from.
    bytes: Option<Vec<u8>>,
}

impl ProjectReading {
    /// The path of the file this reading read, `None` when the project has none.
    pub(crate) fn path(&self) -> Option<&std::path::Path> {
        self.file
            .as_ref()
            .and_then(mfile::File::file_path)
            .map(std::path::PathBuf::as_path)
    }

    /// Whether a search for the project file from `dir` finds the file this reading read: `dir`
    /// is the directory the reading started from or one of its ancestors, and it is inside the
    /// project when the reading found a file.
    fn answers(&self, dir: &camino::Utf8Path) -> bool {
        if !self.dir.starts_with(dir) {
            return false;
        }
        match self.file.as_ref().and_then(mfile::File::repo_path) {
            Some(root) => dir.as_std_path().starts_with(root),
            None => true,
        }
    }
}

tokio::task_local! {
    /// The project file reading of the start that runs on this task.
    static START_READING: std::cell::RefCell<Option<ProjectReading>>;
}

/// Runs `start` with one reading of the project's `minimal.toml`. The first read of the file
/// inside `start` is kept, and every later read of the same project inside it gets the kept
/// reading, so an edit of the file while the start runs changes no setting of the box. A start
/// nested in another start uses the outer start's reading. A start that fails logs, at debug
/// level, the path of the file it read.
pub(crate) async fn with_one_project_reading<T>(
    start: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    if in_one_project_reading() {
        return start.await;
    }
    START_READING
        .scope(std::cell::RefCell::new(None), async {
            let result = start.await;
            if let Err(error) = &result {
                let path = START_READING.with(|kept| {
                    kept.borrow()
                        .as_ref()
                        .and_then(|r| r.path().map(|p| p.display().to_string()))
                });
                tracing::debug!(
                    project_file = path.as_deref().unwrap_or("none"),
                    error = %format!("{error:#}"),
                    "the start failed"
                );
            }
            result
        })
        .await
}

/// Runs `work` on a blocking thread with the start's one reading of the project's
/// `minimal.toml`, so a read of the file on that thread answers as a read on this task does. A
/// reading `work` makes first is kept for the rest of the start. Outside
/// [`with_one_project_reading`] it is [`tokio::task::spawn_blocking`].
///
/// # Errors
///
/// The [`tokio::task::JoinError`] of a `work` that panicked.
pub(crate) async fn spawn_blocking_in_one_project_reading<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    let Ok(kept) = START_READING.try_with(|kept| kept.borrow().clone()) else {
        return tokio::task::spawn_blocking(work).await;
    };
    let (out, read) = tokio::task::spawn_blocking(move || {
        START_READING.sync_scope(std::cell::RefCell::new(kept), || {
            let out = work();
            (out, START_READING.with(|kept| kept.borrow_mut().take()))
        })
    })
    .await?;
    START_READING.with(|kept| {
        let mut kept = kept.borrow_mut();
        if kept.is_none() {
            *kept = read;
        }
    });
    Ok(out)
}

/// Whether this runs inside [`with_one_project_reading`].
pub(crate) fn in_one_project_reading() -> bool {
    START_READING.try_with(|_| ()).is_ok()
}

/// The reading of the project's `minimal.toml` for `project`: the start's one reading inside
/// [`with_one_project_reading`], else a read of the file. It prints nothing.
///
/// # Errors
///
/// A file that does not load ([`ProjectFileInvalid`]), with its hints on a [`FileRefusal`].
pub(crate) fn project_reading(project: &camino::Utf8Path) -> anyhow::Result<ProjectReading> {
    kept_project_reading(project).map_err(|refusal| {
        let diagnostics = FileDiagnostics::of_refusal(&refusal);
        let error = ProjectFileInvalid {
            error: refusal.into_error(),
        }
        .into();
        if diagnostics.lines().is_empty() {
            error
        } else {
            FileRefusal { error, diagnostics }.into()
        }
    })
}

/// The loaded `minimal.toml` for `project`, as [`mfile::File::from_dir_recursive`] loads it, from
/// [`project_reading`].
///
/// # Errors
///
/// [`mfile::Error::NotFound`] when the project has none, and the load's error for a file that
/// does not load. A refused file prints its hints on stderr.
pub(crate) fn project_file(project: &camino::Utf8Path) -> Result<mfile::File, mfile::Error> {
    match kept_project_reading(project) {
        Ok(ProjectReading {
            file: Some(file), ..
        }) => Ok(file),
        Ok(ProjectReading { file: None, .. }) => Err(mfile::Error::NotFound),
        Err(refusal) => Err(refusal.print_and_into_error()),
    }
}

/// The loaded `minimal.toml` for `project`, from [`project_reading`] as [`project_file`] gets it,
/// or `None` when the project has none. It prints nothing.
///
/// # Errors
///
/// The load's refusal for a file that does not load, with its hints.
pub(crate) fn project_file_quiet(
    project: &camino::Utf8Path,
) -> Result<Option<mfile::File>, mfile::Refusal> {
    kept_project_reading(project).map(|reading| reading.file)
}

fn kept_project_reading(project: &camino::Utf8Path) -> Result<ProjectReading, mfile::Refusal> {
    let kept = START_READING
        .try_with(|kept| {
            kept.borrow()
                .as_ref()
                .map(|reading| reading.answers(project).then(|| reading.clone()))
        })
        .ok();
    match kept {
        Some(Some(Some(reading))) => Ok(reading),
        Some(Some(None)) => {
            tracing::debug!(
                dir = %project,
                "a read of a project file outside the project of the start"
            );
            read_project_file(project)
        }
        Some(None) => {
            let reading = read_project_file(project)?;
            tracing::debug!(
                dir = %project,
                project_file = ?reading.path(),
                "read the project file for the start"
            );
            START_READING.with(|kept| *kept.borrow_mut() = Some(reading.clone()));
            #[cfg(test)]
            after_first_reading::run(project);
            Ok(reading)
        }
        None => read_project_file(project),
    }
}

/// Work a test runs right after a start keeps its first reading of a project file, such as an
/// edit of the file in the middle of the start.
#[cfg(test)]
pub(crate) mod after_first_reading {
    type Work = Box<dyn FnOnce() + Send>;

    static PENDING: std::sync::Mutex<Vec<(camino::Utf8PathBuf, Work)>> =
        std::sync::Mutex::new(Vec::new());

    /// Runs `work` once, after the first reading that a start keeps for a project inside `dir`.
    pub(crate) fn set(dir: &camino::Utf8Path, work: impl FnOnce() + Send + 'static) {
        PENDING
            .lock()
            .unwrap()
            .push((dir.to_path_buf(), Box::new(work)));
    }

    pub(super) fn run(project: &camino::Utf8Path) {
        let work = {
            let mut pending = PENDING.lock().unwrap();
            pending
                .iter()
                .position(|(dir, _)| project.starts_with(dir))
                .map(|at| pending.remove(at).1)
        };
        if let Some(work) = work {
            work();
        }
    }
}

/// How many times a read of the project file is tried before the start refuses a file that keeps
/// changing.
const PROJECT_FILE_READ_TRIES: usize = 3;

/// Reads the project's `minimal.toml` from disk: the file the search from `project` finds, and its
/// bytes. The load reads the file once and the bytes are read once more, so the read is tried
/// again when the bytes do not hash to what the load read.
///
/// # Errors
///
/// The load's refusal, and [`mfile::Error::IO`] when the file cannot be read or when its bytes
/// differ from what the load read on every try.
fn read_project_file(project: &camino::Utf8Path) -> Result<ProjectReading, mfile::Refusal> {
    crate::human_errors::note_project_dir(project.as_std_path());
    let none = || ProjectReading {
        dir: project.to_path_buf(),
        file: None,
        bytes: None,
    };
    let mut tries = 0;
    loop {
        tries += 1;
        let file = match mfile::File::from_dir_recursive_quiet(project.as_std_path()) {
            Ok(file) => file,
            Err(refusal) if matches!(refusal.error(), mfile::Error::NotFound) => {
                return Ok(none());
            }
            Err(refusal) => return Err(refusal),
        };
        let Some(path) = file.file_path().cloned() else {
            return Ok(none());
        };
        let bytes =
            std::fs::read(&path).map_err(|e| mfile::Error::IO("minimal file", path.clone(), e))?;
        if file.content_hash() == Some(content_hash(&bytes)) {
            return Ok(ProjectReading {
                dir: project.to_path_buf(),
                file: Some(file),
                bytes: Some(bytes),
            });
        }
        tracing::debug!(
            project_file = %path.display(),
            tries,
            "the project file changed between its load and the read of its bytes"
        );
        if tries == PROJECT_FILE_READ_TRIES {
            return Err(mfile::Error::IO(
                "minimal file",
                path,
                std::io::Error::other(format!(
                    "the file changed while it was read, {PROJECT_FILE_READ_TRIES} times. \
                     Run the command again when the file is saved"
                )),
            )
            .into());
        }
    }
}

/// The hash the load of a `minimal.toml` keeps for the bytes it read.
fn content_hash(bytes: &[u8]) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// The entries the project's `minimal.toml` declares. A project with no
/// `minimal.toml` declares none.
pub(crate) fn project_entries(
    project: &camino::Utf8Path,
) -> anyhow::Result<Vec<mfile::entry::BoxEntry>> {
    Ok(project_entries_and_diagnostics(project)?.0)
}

/// [`project_entries`], with the lines the load of the file has for the
/// person. It prints nothing.
fn project_entries_and_diagnostics(
    project: &camino::Utf8Path,
) -> anyhow::Result<(Vec<mfile::entry::BoxEntry>, FileDiagnostics)> {
    match project_file_read(project)? {
        (Some(bytes), diagnostics) => {
            let entries =
                mfile::entry::read_entries(&bytes).map_err(|error| ProjectFileInvalid { error })?;
            Ok((entries, diagnostics))
        }
        (None, diagnostics) => Ok((Vec::new(), diagnostics)),
    }
}

/// `min box start [<entry>]`: create a box from an entry and attach this
/// terminal to it, or print its id and return.
pub async fn cmd_box_start(global: &GlobalArgs, args: BoxStartArgs) -> Result<(), anyhow::Error> {
    start_entry(global, StartEntry::new(StartVerb::Box, args)).await
}

/// The one start path of `min box start` and `min session start`:
/// pick the entry, refuse what
/// cannot start before anything is created, then create the box. The box
/// attaches unless `--detach`.
pub async fn start_entry(global: &GlobalArgs, start: StartEntry) -> Result<(), anyhow::Error> {
    if !in_one_project_reading() {
        return with_one_project_reading(Box::pin(start_entry(global, start))).await;
    }
    let project = command_project_dir(global)?;
    let (bytes, diagnostics) = project_file_read(&project).map_err(print_file_refusal)?;
    let entries = match &bytes {
        Some(bytes) => mfile::entry::read_entries(bytes)
            .map_err(|error| ProjectFileInvalid { error })
            .map_err(anyhow::Error::from)
            .map_err(print_file_refusal)?,
        None => Vec::new(),
    };
    let has_terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    // A start that attaches hands the terminal to the box shell, whose first paint wipes a hint
    // printed before it, so the hints wait for a later command.
    if !start.detach && has_terminal {
        crate::human_output::hold_hints();
    }
    diagnostics.print();
    let plan = plan_start_with(&start, &entries, has_terminal, bytes.as_deref()).inspect_err(|error| {
        tracing::info!(verb = start.verb.command(), %error, "the start was refused before it created a box");
    })?;
    // The name rules and a name another box visibly has are checked before the start asks about a
    // credential, so a refused start prints only its error. The checks read the name the box is
    // created under: `--name`, else the entry's `[box] name`. A derived name is not checked: it
    // keeps the rules by construction, and the host gives a taken one a number, never a refusal.
    let StartPlan::Session { written_name, .. } = &plan;
    refuse_written_name(written_name.as_deref())?;
    if let Some(name) = written_name
        && let Some(refusal) = visibly_taken_name(global, name).await
    {
        return Err(start_error(
            global,
            anyhow::Error::new(refusal),
            start.verb,
            plan.entry(),
        )
        .await);
    }
    tracing::info!(
        verb = start.verb.command(),
        entry = %plan.entry(),
        typed_entry = ?start.entry,
        name = ?start.name,
        detach = start.detach,
        network = ?start.overrides.network,
        ingress = ?start.overrides.ingress,
        egress = ?start.overrides.egress,
        loadouts = ?start.overrides.loadout,
        other_overrides = ?start.overrides.other,
        "starting a box from the entry"
    );
    match plan {
        StartPlan::Session {
            entry,
            args,
            options,
            written_name: _,
        } => {
            let started = match activate_box(global, BoxCreate::session(args, options)).await {
                Ok(active) => enter_active_box(global, active).await,
                Err(error) => Err(error),
            };
            match started {
                Ok(()) => Ok(()),
                Err(error) => Err(start_error(global, error, start.verb, &entry).await),
            }
        }
    }
}

/// The project a daily note is kept for: the root of the project that
/// `dir` is in, the folder of its `minimal.toml`, or `dir` itself when no
/// root is found.
pub(crate) fn note_project_root(dir: &camino::Utf8Path) -> camino::Utf8PathBuf {
    crate::resolve_upload_root_quiet(dir).unwrap_or_else(|_| dir.to_path_buf())
}

/// The refusal the host gives a create of `name` when a box on the selected host visibly has it
/// already, read before the start asks about a credential. The read starts no daemon, resumes no
/// box and waits for none: a host whose daemon is not running, or that does not answer, gives
/// `None`. The host's create still decides, so a box that takes the name after this read is
/// refused there, with the same error.
pub(crate) async fn visibly_taken_name(
    global: &GlobalArgs,
    name: &str,
) -> Option<minimald_rpc::HeldNameRefusal> {
    let hosts = crate::cmd::list::local_hosts(global).ok()?;
    let host = hosts.into_iter().find(|host| host.selected)?;
    let records = super::address::probe_host_boxes(&host).await?;
    let refusal = visible_holder(name, &records);
    tracing::info!(
        name,
        host = %host.host,
        taken = refusal.is_some(),
        "read the selected host's boxes for the written name before the start"
    );
    refusal
}

/// The refusal for `name` when one of `records` has it, as the host words it: the holder's id,
/// name and state. Names compare without case, as the host folds them.
pub(crate) fn visible_holder(
    name: &str,
    records: &[minimald_rpc::BoxListingEntry],
) -> Option<minimald_rpc::HeldNameRefusal> {
    let holder = records.iter().find(|record| {
        record
            .name
            .as_deref()
            .is_some_and(|held| held.eq_ignore_ascii_case(name))
    })?;
    Some(minimald_rpc::HeldNameRefusal {
        name: name.to_owned(),
        holder: Some(holder.box_id),
        holder_name: holder.name.clone(),
        state: Some(holder.state.clone()),
    })
}

/// Refuses a written name that breaks a naming rule before the start asks about a credential or
/// names its loadouts, so a refused start prints only its error. The refusal is the one the host
/// gives the same name, with its text and exit code 2, so the `-o json` object does not change.
fn refuse_written_name(name: Option<&str>) -> Result<(), anyhow::Error> {
    let Some(Err(refusal)) = name.map(boxes::box_name::check_written_name) else {
        return Ok(());
    };
    tracing::info!(
        rule = refusal.rule.word(),
        "the start was refused before it created a box: the name breaks a naming rule"
    );
    Err(create_refusal(
        refusal.to_string(),
        None,
        Some(minimald_rpc::NAME_RULE_EXIT_CODE),
        None,
    ))
}

/// The error a start ends with, the same for `min box start` and `min
/// session start`: a held name becomes [`StartNameHeld`], with its hint to
/// `--name`. A host port in use becomes the refusal's own text, with the port
/// and its holder. Any other error passes through.
pub(crate) fn start_refusal(error: anyhow::Error, verb: StartVerb, entry: &str) -> anyhow::Error {
    match error.downcast::<minimald_rpc::HeldNameRefusal>() {
        Ok(refusal) => anyhow::Error::new(StartNameHeld {
            command: verb.command(),
            entry: entry.to_string(),
            refusal,
            verb: None,
        }),
        Err(error) => crate::cmd::session::activate_refusal(error),
    }
}

/// [`start_refusal`], with the verb that goes back into the box that has
/// a held name ([`read_holder_verb`]).
async fn start_error(
    global: &GlobalArgs,
    error: anyhow::Error,
    verb: StartVerb,
    entry: &str,
) -> anyhow::Error {
    let mut error = start_refusal(error, verb, entry);
    read_holder_verb(global, &mut error).await;
    error
}

/// Puts on a [`StartNameHeld`] `error` the verb that goes back into the box
/// that has the name, read from that box's stored spec over a new
/// connection. The verb is left out when the caller may not read
/// that box or the host cannot give its spec. Any other error is left as
/// it is.
pub(crate) async fn read_holder_verb(global: &GlobalArgs, error: &mut anyhow::Error) {
    if let Some(held) = error.downcast_mut::<StartNameHeld>()
        && let (Some(_), Some(id)) = (&held.refusal.holder_name, held.refusal.holder)
    {
        match crate::connect_daemon_unchecked(global).await {
            Ok(mut client) => held.verb = stored_holder_verb(&mut client, id).await,
            Err(e) => {
                tracing::debug!(box_id = %id, "could not read the spec of the box that has the name: {e:#}")
            }
        }
    }
}

/// Settings of an activation that no `min session activate` flag carries.
/// A `bool` converts to these settings with only the scaffold offer set, so
/// a caller that passes `offer_scaffold` alone keeps its meaning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActivationOptions {
    /// Offer to write a `minimal.toml` when the project has none.
    pub offer_scaffold: bool,
    /// The session entry the box is created from, when it is not `default`.
    pub entry: Option<String>,
    /// The settings that `entry` had in the `minimal.toml` the caller
    /// checked it from. `None` for the implicit `default` entry.
    pub entry_io: Option<SpecIo>,
    /// The `[box] name` of the box's spec.
    pub box_name: Option<String>,
    /// The `--quic443` of a start. `min session activate` does
    /// not take the flag.
    pub quic443: Option<boxes::core::bep::Quic443>,
    /// The `--vpn-network-names` of a start. `min session
    /// activate` does not take the flag.
    pub vpn_network_names: Vec<String>,
    /// The arguments typed after the entry's name, which the entry's run
    /// command takes.
    pub entry_args: Vec<String>,
}

impl From<bool> for ActivationOptions {
    fn from(offer_scaffold: bool) -> Self {
        Self {
            offer_scaffold,
            ..Self::default()
        }
    }
}

/// A grant the box cannot receive: a GitHub grant whose value cannot land
/// in its environment, or a store reference that no rule admits.
/// The creation is refused with exit 3, before the box exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantNotDelivered {
    /// The grant's name is not a POSIX environment variable name, so it
    /// cannot name a variable in the box.
    InvalidName {
        /// The grant's name, as the project file declares it.
        grant: String,
    },
    /// The mint gave the grant no sealed value, so its variable would be
    /// empty in the box.
    NotSealed { grant: String },
    /// No `[secret-store-rules]` rule names the item a store reference
    /// reads, so nothing says where its value may go.
    NoStoreRule {
        grant: String,
        /// The reference, `<store>:<id>` or `<id>`.
        item: String,
        /// The minimal.toml table that declares the grant.
        table: String,
    },
    /// The item is a stored-secret service's, and the rule for it registers
    /// other authorities or another injection form than the service does,
    /// so the item is not the service's secret.
    ServiceRuleDiffers {
        grant: String,
        /// The item, which is the service's name.
        item: String,
    },
    /// The reference reads the host's native store, and that store cannot
    /// be used on this host, so the proxy could read no value for it.
    StoreUnavailable {
        grant: String,
        /// The reference, `<store>:<id>` or `<id>`.
        item: String,
        /// Why the store cannot be used, and what to do, as the store says.
        reason: String,
        /// The minimal.toml table that declares the grant.
        table: String,
    },
    /// The reference reads the host's native store, and that store holds
    /// no item under its identifier, so the proxy could read no value.
    ItemNotStored {
        grant: String,
        /// The item's identifier in the native store.
        item: String,
        /// The store as a message names it, such as "Secret Service".
        place: String,
        /// The minimal.toml table that declares the grant.
        table: String,
    },
    /// The item's rule sets `action = "deny"`.
    StoreReferenceDenied {
        grant: String,
        /// The reference, `<store>:<id>` or `<id>`.
        item: String,
        /// The minimal.toml table that declares the grant.
        table: String,
    },
    /// The item's rule sets `action = "ask"`, and the command cannot ask.
    AskWithoutTerminal {
        grant: String,
        /// The reference, `<store>:<id>` or `<id>`.
        item: String,
    },
    /// The item's rule sets `action = "ask"`, and the person answered no.
    StoreReferenceDeclined {
        grant: String,
        /// The reference, `<store>:<id>` or `<id>`.
        item: String,
    },
    /// The spec the create sends gives the GitHub grant another reach than
    /// the one the checks read, so a token minted for either would not be
    /// the one that was both approved and stored.
    GitHubReachChanged {
        /// The grant's name.
        grant: String,
    },
}

impl std::fmt::Display for GrantNotDelivered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidName { grant } => write!(
                f,
                "Cannot create the box: the secret {grant:?} in [defaults.session.secrets] \
                 in {name} is not a valid environment variable name. A name uses only \
                 capital letters, digits and underscores, and does not start with a \
                 digit. Rename the secret, then create the box again.",
                name = mfile::MFILE_NAME,
            ),
            Self::NotSealed { grant } => write!(
                f,
                "Cannot create the box: no sealed value was made for the secret \
                 {grant}, so {grant} would be empty in the box. No box was created."
            ),
            Self::NoStoreRule { grant, item, .. } if is_stored_service(item) => write!(
                f,
                "Cannot create the box: the secret {grant} reads the item {item} from the \
                 host's secret store, and no rule in [secret-store-rules] in your config.toml \
                 names that item. Run `min secret set {item}` to store the item and write its \
                 rule."
            ),
            Self::NoStoreRule { grant, item, table } => write!(
                f,
                "Cannot create the box: the secret {grant} in {declared} \
                 reads the item {item} from the host's secret store, and no rule in \
                 [secret-store-rules] in your config.toml names that item. Add a rule for \
                 it, or remove the secret from {remove}. Run `min dirs` to find config.toml.",
                declared = declared_in(table),
                remove = remove_from(table),
            ),
            Self::ServiceRuleDiffers { grant, item } => write!(
                f,
                "Cannot create the box: the secret {grant} is the service {item}, and the \
                 rule for {item} in [secret-store-rules] in your config.toml registers other \
                 hosts or another injection form than the service. Run `min secret set {item}` \
                 to replace the rule."
            ),
            Self::StoreUnavailable {
                grant,
                item,
                reason,
                table,
            } => write!(
                f,
                "Cannot create the box: the secret {grant} in {declared} reads the \
                 item {item} from the host's secret store, and this host cannot use that \
                 store. {reason}",
                declared = declared_in(table),
            ),
            Self::ItemNotStored {
                grant, item, place, ..
            } if is_stored_service(item) => write!(
                f,
                "Cannot create the box: the secret {grant} reads the item {item} from the \
                 host's secret store, and no secret named {item} is stored in {place}. Run \
                 `min secret set {item}`, then create the box again."
            ),
            Self::ItemNotStored {
                grant,
                item,
                place,
                table,
            } => write!(
                f,
                "Cannot create the box: the secret {grant} in {declared} reads the \
                 item {item} from the host's secret store, and no secret named {item} is \
                 stored in {place}. Store it with `min secret set {item}`, then create the \
                 box again.",
                declared = declared_in(table),
            ),
            Self::StoreReferenceDenied { grant, item, table } => write!(
                f,
                "Cannot create the box: the secret {grant} in {declared} \
                 reads the item {item} from the host's secret store, and the rule for that \
                 item in [secret-store-rules] denies it. Remove the secret from {remove}.",
                declared = declared_in(table),
                remove = remove_from(table),
            ),
            Self::AskWithoutTerminal { grant, item } => write!(
                f,
                "Cannot create the box: the secret {grant} reads the item {item} from the \
                 host's secret store. The rule for that item in [secret-store-rules] sets \
                 action = \"ask\", and this command cannot ask: it has no terminal, or \
                 --no-input is set. The secret was denied. Run the command in a terminal \
                 without --no-input, or remove the secret from {name}.",
                name = mfile::MFILE_NAME,
            ),
            Self::StoreReferenceDeclined { grant, item } => write!(
                f,
                "Cannot create the box: you did not allow the secret {grant} to read the \
                 item {item} from the host's secret store. No box was created."
            ),
            Self::GitHubReachChanged { grant } => write!(
                f,
                "Cannot create the box: {name} changed while the box was being created, and \
                 the GitHub access of the secret {grant} is no longer the one that was \
                 checked. No box was created. Create the box again.",
                name = mfile::MFILE_NAME,
            ),
        }
    }
}

impl std::error::Error for GrantNotDelivered {}

/// Whether `item` is the name of a Service Library entry whose secret is a
/// stored value, so `min secret set <item>` supplies it.
fn is_stored_service(item: &str) -> bool {
    use boxes::core::services::{ServiceSecret, service};
    service(item).is_some_and(|entry| matches!(entry.secret, ServiceSecret::Store { .. }))
}

/// Where a store reference is a stored-secret service's own grant, the rule for its item must
/// register what the service does. A rule with an authority the service lacks, or another
/// injection form, is refused. A rule that lacks authorities of the service is used as written,
/// and the missing ones are returned for the person to see.
fn check_service_rule(
    grant: &str,
    item: &str,
    rule: &boxes::core::bep::StoreRuleConfig,
) -> Result<Vec<String>, GrantNotDelivered> {
    use boxes::core::services::{ServiceSecret, service};
    let Some(entry) = service(item) else {
        return Ok(Vec::new());
    };
    let ServiceSecret::Store {
        authorities,
        header,
        prefix,
    } = entry.secret
    else {
        return Ok(Vec::new());
    };
    if entry.env != Some(grant) {
        return Ok(Vec::new());
    }
    // As `min secret list` reads a rule: hosts as the proxy reads them, and
    // the header in any case.
    let same_form = crate::cmd::secret::same_injection(rule, header, prefix);
    let foreign = rule.authorities.iter().any(|have| {
        !authorities
            .iter()
            .any(|want| crate::cmd::secret::same_authority(have, want))
    });
    if !same_form || foreign {
        return Err(GrantNotDelivered::ServiceRuleDiffers {
            grant: grant.to_owned(),
            item: item.to_owned(),
        });
    }
    Ok(authorities
        .iter()
        .filter(|want| {
            !rule
                .authorities
                .iter()
                .any(|have| crate::cmd::secret::same_authority(have, want))
        })
        .map(|want| (*want).to_owned())
        .collect())
}

/// Where the session entry `entry` of the project declares its grants, as
/// a refusal names it: the minimal.toml table of the layer that set the
/// expanded spec's `secrets`, such as `[sessions.dev.secrets]` or
/// `[defaults.session.secrets]`, or another source, such as a loadout.
/// [`boxes::core::bep::SESSION_SECRETS_TABLE`] when the entry does not
/// expand: the start refuses that file before any store check runs.
fn project_secrets_table(project: &camino::Utf8Path, entry: Option<&str>) -> String {
    box_entry_expansion(project, entry, true, &SelectedLoadouts::default())
        .ok()
        .flatten()
        .map_or_else(
            || boxes::core::bep::SESSION_SECRETS_TABLE.to_owned(),
            |expanded| expanded.secrets_table,
        )
}

/// Where the entry `entry` of the project sets `network.bep`, as a refusal
/// names it. The `min box start` default when the entry does not expand.
fn project_network_bep_table(project: &camino::Utf8Path, entry: Option<&str>) -> Option<String> {
    box_entry_expansion(project, entry, true, &SelectedLoadouts::default())
        .ok()
        .flatten()
        .map_or_else(
            || {
                boxes::core::bep::BepTables::SESSION
                    .network_bep
                    .map(str::to_owned)
            },
            |expanded| Some(expanded.network_bep_table),
        )
}

/// The table that declares the expanded spec's `secrets`, for the store refusals. A project Box
/// Type's `defaults` is named as its own table, `[box_types.<name>.defaults.secrets]`. Every other
/// layer is named as [`crate::cmd::box_spec::setting_table`] names it. That helper names the table
/// to edit, and for a type's defaults that is the entry's own table, which replaces them, so it is
/// not used for that layer here. A legacy top-level `[session]` loads as `[defaults.session]`, so
/// when only the legacy table of the file `bytes` declares `secrets`, it is named
/// [`LEGACY_SESSION_SECRETS_TABLE`]. A `[defaults.session.secrets]` beside it replaces it, and is
/// named then.
fn secrets_table(
    report: &mfile::expand::ExpansionReport,
    entry: &mfile::entry::BoxEntry,
    bytes: &[u8],
) -> String {
    if let Some(mfile::expand::ValueOrigin::Value(origin)) = report.values.get("secrets")
        && origin.layer == mfile::expand::Layer::TypeDefaults
        && let Some(name) = origin.box_type.as_deref()
        && !mfile::box_types::BUILTIN_BOX_TYPES.contains(&name)
    {
        return format!("[box_types.{name}.defaults.secrets]");
    }
    let table = crate::cmd::box_spec::setting_table(report, entry, "secrets", "secrets");
    if table != boxes::core::bep::SESSION_SECRETS_TABLE {
        return table;
    }
    let doc = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok());
    let secrets_in = |table: Option<&toml::Value>| {
        table
            .and_then(toml::Value::as_table)
            .is_some_and(|table| table.contains_key("secrets"))
    };
    match doc {
        Some(doc)
            if secrets_in(doc.get("session"))
                && !secrets_in(
                    doc.get("defaults")
                        .and_then(toml::Value::as_table)
                        .and_then(|defaults| defaults.get("session")),
                ) =>
        {
            LEGACY_SESSION_SECRETS_TABLE.to_owned()
        }
        _ => table,
    }
}

/// Where a refusal says the secret is declared: "<table> in minimal.toml"
/// for a minimal.toml table, and the source as it is, such as "the loadout
/// `gh`", for any other.
fn declared_in(table: &str) -> String {
    if table.starts_with('[') {
        format!("{table} in {}", mfile::MFILE_NAME)
    } else {
        table.to_owned()
    }
}

/// What a refusal tells the person to remove the secret from: minimal.toml
/// for a minimal.toml table, and the source as it is for any other.
fn remove_from(table: &str) -> &str {
    if table.starts_with('[') {
        mfile::MFILE_NAME
    } else {
        table
    }
}

/// The legacy spelling of [`boxes::core::bep::SESSION_SECRETS_TABLE`].
const LEGACY_SESSION_SECRETS_TABLE: &str = "[session.secrets]";

/// The session entry's Box Egress Proxy settings (`network.bep`), its
/// secret grants (`secrets`), the names of the variables its own spec sets
/// and its `network.quic443` stance. Each comes from the expansion of the
/// entry `entry` ([`box_entry_expansion`]), or of the picked session
/// entry when `entry` is `None`. So a typed entry such as `[sessions.dev]`
/// grants its own secrets, and a project with only a `[session]` table
/// grants that table's through the implicit `default` entry.
///
/// Only a missing project file reads as empty. A file that exists but does
/// not load or expand refuses the activation, so a broken file can never
/// skip the grant checks.
pub(crate) fn project_bep_and_grants(
    project: &camino::Utf8Path,
    entry: Option<&str>,
    selected: &SelectedLoadouts,
) -> anyhow::Result<(
    boxes::core::bep::BepSettings,
    boxes::core::bep::SecretGrants,
    Vec<String>,
    Option<boxes::core::bep::Quic443>,
)> {
    let expanded = match box_entry_expansion(project, entry, true, selected) {
        Ok(expanded) => expanded,
        Err(error) => {
            tracing::debug!(
                rule = "BEP-008",
                project = %project,
                error = %format!("{error:#}"),
                "activation refused: the project file does not load or expand"
            );
            return Err(error);
        }
    };
    let Some(expanded) = expanded else {
        return Ok(Default::default());
    };
    let spec = &expanded.spec;
    let format_error = |error| ProjectFileInvalid {
        error: mfile::Error::Format(error),
    };
    let secrets = match spec.get("secrets") {
        Some(value) => {
            boxes::core::bep::deserialize_project_secrets(value.clone()).map_err(format_error)?
        }
        None => boxes::core::bep::SecretGrants::default(),
    };
    // The names of the variables the box spec's own environment sets, so the activation can warn
    // for a trust variable.
    let spec_env = spec
        .get(mfile::expand::ENV_VARS_KEY)
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|vars| vars.keys().cloned())
        .collect();
    let network = spec.get("network").and_then(toml::Value::as_table);
    let bep = network
        .and_then(|network| network.get("bep"))
        .cloned()
        .map(toml::Value::try_into)
        .transpose()
        .map_err(format_error)?
        .unwrap_or_default();
    let quic443 = network
        .and_then(|network| network.get("quic443"))
        .cloned()
        .map(toml::Value::try_into)
        .transpose()
        .map_err(format_error)?;
    tracing::debug!(
        entry = %expanded.wire.name,
        secrets = secrets.len(),
        spec_env = ?spec_env,
        "read the session entry's secrets and Box Egress Proxy settings from its expansion"
    );
    Ok((bep, secrets, spec_env, quic443))
}

/// Where one field of a box's effective egress came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EgressSource {
    ProjectFile,
    Flag,
    Service,
    Loadout,
}

/// A box's effective egress: the policy, and the source of each
/// field that one of them set, by the field's spec name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EffectiveEgress {
    pub(crate) policy: Option<boxes::EgressPolicy>,
    pub(crate) sources: Vec<(&'static str, EgressSource)>,
    /// Each name that a service the box `uses` added to `allow_dns_hosts`,
    /// with the service. Empty when the box names no
    /// service, or its egress already admits every name.
    pub(crate) service_hosts: Vec<ServiceHost>,
    /// Each host and subnet a selected loadout's own lists added,
    /// with the loadout, for the provenance `min box spec` prints.
    pub(crate) loadout_items: Vec<LoadoutItem>,
}

/// A host or subnet that a loadout's `[network]` lists added to the egress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoadoutItem {
    pub(crate) loadout: String,
    /// The list it joined: `allow_dns_hosts` or `allow_subnets`.
    pub(crate) list: &'static str,
    pub(crate) value: String,
}

/// One name a service added to a box's `allow_dns_hosts`, for the
/// provenance `min box spec` prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceHost {
    /// The service, as `uses` names it.
    pub(crate) service: String,
    /// The name it added.
    pub(crate) host: String,
    /// The loadout that named the service, when a loadout did and the box's
    /// own `uses` did not.
    pub(crate) loadout: Option<String>,
}

/// A Service Library entry's host set: its hosts,
/// the host of each authority its stored secret is sent to, and for a deep
/// module's secret the module's host set, which the entry never restates.
/// In the entry's order, each name once.
pub(crate) fn service_host_set(service: &boxes::core::services::Service) -> Vec<String> {
    use boxes::core::services::ServiceSecret;
    let mut hosts: Vec<String> = service.hosts.iter().map(|h| (*h).to_owned()).collect();
    let secret_hosts: Vec<String> = match service.secret {
        ServiceSecret::Store { authorities, .. } => authorities
            .iter()
            .map(|authority| authority.split(':').next().unwrap_or(authority).to_owned())
            .collect(),
        ServiceSecret::Module { module, .. } if module == bep::module::GITHUB.id => {
            bep::module::GITHUB
                .hosts
                .iter()
                .map(|authority| authority.host.to_owned())
                .collect()
        }
        ServiceSecret::Module { .. } | ServiceSecret::None => Vec::new(),
    };
    for host in secret_hosts {
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

/// Resolves the services a box `uses` against its effective egress, once, after every layer and
/// every flag.
/// Each name of a service's host set that the egress does not already
/// admit joins `allow_dns_hosts`. Where the egress admits every name (a
/// `host_ip` box with no egress section), a service adds nothing. A box
/// with no network adds nothing either. `--deny-all-egress` empties `uses`
/// with the allow lists, so no service adds anything then. A name the
/// library does not hold never gets here: `mfile::network::canonicalize`
/// refused it.
pub(crate) fn resolve_services(
    uses: &[String],
    network: boxes::NetworkMode,
    deny_all_egress: bool,
    egress: &mut EffectiveEgress,
) {
    add_service_hosts(uses, None, network, deny_all_egress, egress);
}

/// [`resolve_services`] for `uses`, with the loadout `via` that named them.
fn add_service_hosts(
    uses: &[String],
    via: Option<&str>,
    network: boxes::NetworkMode,
    deny_all_egress: bool,
    egress: &mut EffectiveEgress,
) {
    if uses.is_empty()
        || deny_all_egress
        || network == boxes::NetworkMode::NoNet
        || boxes::core::bep::egress_admits_every_name(network, egress.policy.as_ref())
    {
        return;
    }
    let normal = |host: &str| host.trim_end_matches('.').to_ascii_lowercase();
    for name in uses {
        let Some(service) = boxes::core::services::service(name) else {
            continue;
        };
        for host in service_host_set(service) {
            let policy = egress.policy.get_or_insert_with(Default::default);
            let allowed = policy.allow_dns_hosts.get_or_insert_with(Vec::new);
            if allowed.iter().any(|have| normal(have) == normal(&host)) {
                continue;
            }
            allowed.push(host.clone());
            egress.service_hosts.push(ServiceHost {
                service: name.clone(),
                host,
                loadout: via.map(str::to_owned),
            });
        }
    }
    if !egress.service_hosts.is_empty()
        && !egress
            .sources
            .iter()
            .any(|(field, _)| *field == "allow_dns_hosts")
    {
        egress
            .sources
            .push(("allow_dns_hosts", EgressSource::Service));
    }
}

/// Whether `subnet` is already admitted by `allowed`: listed, or covered by a
/// listed subnet. A subnet that does not parse is never covered.
fn subnet_covered(allowed: &[String], subnet: &str) -> bool {
    let parse = |text: &str| -> Option<(u128, u32, bool)> {
        let (addr, bits) = text.split_once('/')?;
        let bits: u32 = bits.parse().ok()?;
        match addr.parse::<std::net::IpAddr>().ok()? {
            std::net::IpAddr::V4(v4) if bits <= 32 => {
                Some((u128::from(u32::from(v4)), bits, false))
            }
            std::net::IpAddr::V6(v6) if bits <= 128 => Some((u128::from(v6), bits, true)),
            _ => None,
        }
    };
    let Some((want, want_bits, want_v6)) = parse(subnet) else {
        return false;
    };
    allowed.iter().any(|have| {
        let Some((addr, bits, v6)) = parse(have) else {
            return false;
        };
        if v6 != want_v6 || bits > want_bits {
            return false;
        }
        let width = if v6 { 128 } else { 32 };
        let shift = width - bits;
        shift >= 128 || (addr >> shift) == (want >> shift)
    })
}

/// Joins what the selected loadouts bring to the box's egress, after every
/// layer and every flag, and after the box's own `uses`.
/// Each host and subnet a loadout lists joins its list unless the
/// egress already admits it. The services that the expansion took add their
/// hosts as the box's own do. Nothing is added with `--deny-all-egress` or a
/// network of `none`. A host_ip box can declare no name rule, so it takes the
/// subnets and not the names. `allow_protocols` is never touched, so an item
/// has the protocols that the box allows.
pub(crate) fn resolve_loadout_network(
    listed: &[mfile::expand::LoadoutNetwork],
    services: &[mfile::expand::LoadoutService],
    network: boxes::NetworkMode,
    deny_all_egress: bool,
    egress: &mut EffectiveEgress,
) {
    if deny_all_egress || network == boxes::NetworkMode::NoNet {
        return;
    }
    let normal = |host: &str| host.trim_end_matches('.').to_ascii_lowercase();
    let admits_every_name =
        boxes::core::bep::egress_admits_every_name(network, egress.policy.as_ref());
    let mut added = false;
    for table in listed {
        for subnet in &table.allow_subnets {
            let policy = egress.policy.get_or_insert_with(Default::default);
            let allowed = policy.allow_subnets.get_or_insert_with(Vec::new);
            if !subnet_covered(allowed, subnet) {
                allowed.push(subnet.clone());
                egress.loadout_items.push(LoadoutItem {
                    loadout: table.loadout.clone(),
                    list: "allow_subnets",
                    value: subnet.clone(),
                });
                added = true;
            }
        }
        if admits_every_name || network == boxes::NetworkMode::HostNet {
            continue;
        }
        for host in &table.allow_dns_hosts {
            let policy = egress.policy.get_or_insert_with(Default::default);
            let allowed = policy.allow_dns_hosts.get_or_insert_with(Vec::new);
            if !allowed.iter().any(|have| normal(have) == normal(host)) {
                allowed.push(host.clone());
                egress.loadout_items.push(LoadoutItem {
                    loadout: table.loadout.clone(),
                    list: "allow_dns_hosts",
                    value: host.clone(),
                });
                added = true;
            }
        }
    }
    if added
        && !egress
            .sources
            .iter()
            .any(|(field, _)| *field == "allow_dns_hosts")
    {
        egress
            .sources
            .push(("allow_dns_hosts", EgressSource::Loadout));
    }
    for service in services.iter().filter(|s| s.left_out.is_none()) {
        add_service_hosts(
            std::slice::from_ref(&service.service),
            Some(&service.loadout),
            network,
            deny_all_egress,
            egress,
        );
    }
}

/// The `network.egress` table that the project's `minimal.toml` declares for
/// a session box or a task box, with the hint for each legacy
/// spelling that the file uses.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ProjectEgress {
    pub(crate) policy: Option<boxes::EgressPolicy>,
    pub(crate) hints: Vec<String>,
    /// The `network.mode` of the expanded entry, when a layer sets one.
    /// Every box-creating command reads it when `--network` is not given.
    pub(crate) mode: Option<boxes::NetworkMode>,
    /// The `network.ingress` port mappings of the expanded entry, when a
    /// layer sets the key. The box takes them, and each `--ingress`
    /// adds one mapping after them.
    pub(crate) ingress: Option<Vec<boxes::PortMapping>>,
    /// The table that set the expanded entry's `network.egress`, as the
    /// file names it: `[defaults]`, `[defaults.<type>]` or the entry's own,
    /// such as `[tasks.build]`. The `network` table merges by key, so each
    /// key can come from its own layer. With no
    /// egress, the last table that declares `network`. `None` when no
    /// layer declares `network`.
    pub(crate) layer: Option<String>,
    /// The table that set the expanded entry's `network.mode`, named as
    /// [`ProjectEgress::layer`] names a table. `None` when no layer sets it.
    pub(crate) mode_layer: Option<String>,
    /// The table that set the expanded entry's `network.ingress`, named as
    /// [`ProjectEgress::layer`] names a table. `None` when no layer sets it.
    pub(crate) ingress_layer: Option<String>,
    /// The services the expanded entry `uses`, each a
    /// name the Service Library holds. Empty when no layer names one.
    pub(crate) uses: Vec<String>,
    /// The table that set `network.uses`, named as [`ProjectEgress::layer`]
    /// names a table. `None` when no layer sets it.
    pub(crate) uses_layer: Option<String>,
}

/// The loadout mode of the session box a start creates, from the project
/// at `project`: the entry the start names, else the entry
/// [`pick_session_entry`] picks, as [`box_wire_entry`] picks it. With
/// no project file, the bare session entry applies. `named` is the start's
/// `--loadout` list.
///
/// # Errors
///
/// Exit 2 ([`SessionEntryUndecided`]) when the pick is undecided, and exit
/// 3 ([`ProjectFileInvalid`]) for the refusals of
/// [`loadouts::entry_loadout_gate`], each before any loadout file is read.
pub(crate) fn box_loadout_mode(
    project: &camino::Utf8Path,
    entry: Option<&str>,
    named: &[String],
) -> anyhow::Result<mfile::expand::LoadoutMode> {
    let (mode, diagnostics) =
        box_loadout_mode_and_diagnostics(project, entry, named).map_err(print_file_refusal)?;
    diagnostics.print();
    Ok(mode)
}

/// [`box_loadout_mode`], with the lines the load of the project's
/// `minimal.toml` has for the person, for a caller that shows them on its
/// own surface (the `min dash` status line). It prints nothing.
///
/// # Errors
///
/// As [`box_loadout_mode`].
pub(crate) fn box_loadout_mode_and_diagnostics(
    project: &camino::Utf8Path,
    entry: Option<&str>,
    named: &[String],
) -> anyhow::Result<(mfile::expand::LoadoutMode, FileDiagnostics)> {
    let (bytes, diagnostics) = project_file_read(project)?;
    let entry = match &bytes {
        Some(bytes) => {
            let entries =
                mfile::entry::read_entries(bytes).map_err(|error| ProjectFileInvalid { error })?;
            let typed = entry.and_then(|name| entries.iter().find(|e| e.name == name));
            match typed {
                Some(entry) => entry.clone(),
                // An undecided pick refuses the start here, as
                // `box_wire_entry` does, before any loadout is read.
                None => pick_session_entry(bytes, &entries)?,
            }
        }
        None => bare_entry(
            entry.unwrap_or(mfile::entry::DEFAULT_ENTRY_NAME),
            mfile::entry::EntryTable::Sessions,
            boxes::SESSION_BOX_TYPE,
        ),
    };
    let mode = loadouts::entry_loadout_gate(bytes.as_deref(), &entry, named)
        .map_err(|error| ProjectFileInvalid { error })?;
    Ok((mode, diagnostics))
}

/// An entry the file does not declare: `[<table>.<name>]` of `box_type`,
/// with no keys of its own.
fn bare_entry(
    name: &str,
    table: mfile::entry::EntryTable,
    box_type: &str,
) -> mfile::entry::BoxEntry {
    mfile::entry::BoxEntry {
        name: name.to_owned(),
        table,
        box_type: Some(box_type.to_owned()),
        body: toml::Table::new(),
        implicit: true,
        root: mfile::box_types::builtin(box_type),
        type_error: None,
    }
}

/// The project's [`ProjectEgress`]. The layers are the defaults of each
/// type in the session entry's type chain, `[defaults]`,
/// `[defaults.<type>]` and the session entry, as its full expansion has
/// them, and a later layer replaces an earlier one. The entry is `[sessions.default]` when the file declares it,
/// or else the one `[sessions.<name>]` entry when the file declares exactly
/// one. With no session entry, the implicit default entry applies. Only the
/// `network` keys of the layers are read, so a key this read does not own
/// never refuses an activation. The policy is `None` when there is no
/// project file or no layer declares egress. A start passes the `entry` it
/// picked, and that entry is the session entry here.
pub(crate) fn project_egress(
    project: &camino::Utf8Path,
    entry: Option<&str>,
) -> anyhow::Result<ProjectEgress> {
    match project_file_bytes(project)? {
        Some(bytes) => project_egress_from(&bytes, entry),
        None => Ok(ProjectEgress::default()),
    }
}

/// Whether a `network` key appears in a layer that a session start can
/// read: `[defaults]`, `[defaults.session]`, a session entry, an entry whose
/// type resolves to no built-in root, or a project Box Type's
/// `[defaults.<name>]` or `[box_types.<name>.defaults]`. A key in a task
/// entry or in `[defaults.task]` never reaches a session, so it never
/// refuses a session start.
fn declares_network(file: &toml::Table, entries: &[mfile::entry::BoxEntry]) -> bool {
    let defaults = file.get("defaults").and_then(toml::Value::as_table);
    // `[defaults.<name>]` reaches every entry of type `<name>`. A built-in
    // type other than `session` is never a session's type, so only its
    // table is skipped, by the same rule as `can_be_session` below.
    let in_defaults = defaults.is_some_and(|defaults| {
        defaults.contains_key("network")
            || defaults.iter().any(|(name, value)| {
                (name == boxes::SESSION_BOX_TYPE
                    || !mfile::expand::BUILTIN_BOX_TYPES.contains(&name.as_str()))
                    && value
                        .as_table()
                        .is_some_and(|table| table.contains_key("network"))
            })
    });
    let in_type_defaults = file
        .get("box_types")
        .and_then(toml::Value::as_table)
        .is_some_and(|types| {
            types
                .values()
                .filter_map(toml::Value::as_table)
                .filter_map(|box_type| box_type.get("defaults").and_then(toml::Value::as_table))
                .any(|defaults| defaults.contains_key("network"))
        });
    // An entry whose type resolves to another built-in root is never a
    // session's entry. One whose type resolves to none can be.
    let can_be_session = |entry: &mfile::entry::BoxEntry| {
        entry
            .root
            .is_none_or(|root| root == boxes::SESSION_BOX_TYPE)
    };
    in_defaults
        || in_type_defaults
        || entries
            .iter()
            .filter(|entry| can_be_session(entry))
            .any(|entry| entry.body.contains_key("network"))
}

/// [`project_egress`] over the bytes of a `minimal.toml`. A start that names
/// its `entry` reads the egress of that entry. The start already
/// picked it, so no default is picked here. With no `entry`, or with a name
/// that only the implicit default entry answers, the pick applies.
fn project_egress_from(bytes: &[u8], entry: Option<&str>) -> anyhow::Result<ProjectEgress> {
    project_egress_from_at(bytes, entry, mfile::legacy::this_release())
}

/// [`project_egress_from`] read as `release` reads a legacy network spelling.
fn project_egress_from_at(
    bytes: &[u8],
    entry: Option<&str>,
    release: &str,
) -> anyhow::Result<ProjectEgress> {
    let file: toml::Table = toml::from_slice(bytes).map_err(|e| ProjectFileInvalid {
        error: mfile::Error::Format(e),
    })?;
    let entries =
        mfile::entry::read_entries(bytes).map_err(|error| ProjectFileInvalid { error })?;
    let typed = entry.and_then(|name| entries.iter().find(|entry| entry.name == name));
    let picked = match typed {
        Some(entry) => Ok(entry.clone()),
        None => pick_session_entry(bytes, &entries),
    };
    let entry = match picked {
        Ok(entry) => entry,
        // A file that declares no egress does not need a session entry for
        // it, so an undecided pick does not refuse its start.
        Err(_) if !declares_network(&file, &entries) => return Ok(ProjectEgress::default()),
        Err(undecided) => return Err(undecided),
    };
    if entry.sets_run_command() {
        refuse_type_run_mounts(&file, &entry)?;
    }
    entry_egress_at(&file, entry, release)
}

/// A mount table of a run command, `attachment` or its alias `attachments`, in a
/// table of the project Box Type of the entry that runs the command. The
/// box host reads these mounts from the entry's own table only. The
/// command ends with exit 3 (`main.rs`), the code the architecture gives
/// an invalid project file.
#[derive(Debug)]
pub struct TypeSetsRunMounts {
    /// The refusal, with the key, the table and the next step.
    pub message: String,
}

impl TypeSetsRunMounts {
    pub const EXIT_CODE: u8 = 3;
}

impl std::fmt::Display for TypeSetsRunMounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TypeSetsRunMounts {}

/// The box host mounts what the entry's own table lists, so a type's table would mount nothing.
fn refuse_type_run_mounts(
    file: &toml::Table,
    entry: &mfile::entry::BoxEntry,
) -> anyhow::Result<()> {
    let project_type = entry
        .box_type
        .as_deref()
        .filter(|box_type| mfile::box_types::builtin(box_type).is_none());
    let Some(project_type) = project_type else {
        return Ok(());
    };
    let defaults_type = file
        .get("defaults")
        .and_then(toml::Value::as_table)
        .and_then(|defaults| defaults.get(project_type))
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let (type_defaults, _) = entry_type_layers(file, entry);
    let mut layers: Vec<(String, &toml::Table)> =
        vec![(format!("[defaults.{project_type}]"), &defaults_type)];
    layers.extend(
        type_defaults
            .iter()
            .rev()
            .filter(|(name, _)| mfile::box_types::builtin(name).is_none())
            .map(|(name, table)| (format!("[box_types.{name}.defaults]"), table)),
    );
    let found = layers.iter().find_map(|(layer, table)| {
        ["attachments", "attachment", "patches", "patch"]
            .into_iter()
            .find(|key| matches!(table.get(*key), Some(toml::Value::Table(_))))
            .map(|key| (layer, key))
    });
    let Some((layer, key)) = found else {
        return Ok(());
    };
    Err(TypeSetsRunMounts {
        message: format!(
            "{layer} in {file} sets the {key} table, which the box reads only from the \
             entry that runs the command. Move it to [{table}.{name}].",
            file = mfile::MFILE_NAME,
            table = entry.table.key(),
            name = entry.name,
        ),
    }
    .into())
}

/// The lifetime that ends a box when its command ends.
const UNTIL_COMPLETE: &str = "until_complete";

/// Whether a layer table writes a lifetime other than `until_complete`,
/// flat as `lifetime` or under `box`, leaving out the key `except` names:
/// `lifetime` or `box.lifetime`.
fn writes_other_lifetime(table: &toml::Table, except: Option<&str>) -> bool {
    let nested = table
        .get("box")
        .and_then(toml::Value::as_table)
        .and_then(|section| section.get("lifetime"));
    [
        ("lifetime", table.get("lifetime")),
        ("box.lifetime", nested),
    ]
    .into_iter()
    .filter(|(key, _)| Some(*key) != except)
    .filter_map(|(_, value)| value)
    .any(|value| value.as_str() != Some(UNTIL_COMPLETE))
}

/// Refuses the run of the task entry `name` of the project at `project`
/// whose expanded `lifetime` is not `until_complete`. The
/// expansion reads `[defaults]`, `[defaults.<type>]` and the defaults of
/// the entry's type chain, so any of them can give a task box its
/// lifetime, and the box host ends a box with its command only under
/// `until_complete`. The refusal names the entry, the lifetime and the
/// table that sets it. It offers to set `until_complete` in the entry's
/// own table, which every other layer of `minimal.toml` ranks under. It
/// offers to remove the key from that table only when no other layer, and
/// no other spelling in that table, writes a lifetime other than
/// `until_complete`. `verb` is the command
/// that refuses. The run calls this before it creates anything.
///
/// # Errors
///
/// [`crate::task::RunLifetimeRefused`], exit 2, and an invalid
/// `minimal.toml` (exit 3).
pub(crate) fn refuse_run_lifetime(
    project: &camino::Utf8Path,
    name: &str,
    verb: &'static str,
) -> anyhow::Result<()> {
    let Some(bytes) = project_file_bytes(project)? else {
        return Ok(());
    };
    let entries =
        mfile::entry::read_entries(&bytes).map_err(|error| ProjectFileInvalid { error })?;
    let Some(entry) = entries.into_iter().find(|found| found.name == name) else {
        return Ok(());
    };
    let expanded = box_entry(
        project,
        &bytes,
        entry.clone(),
        true,
        &SelectedLoadouts::default(),
        None,
    )?;
    let spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource {
            root: boxes::TASK_BOX_TYPE,
            entry: name,
            settings: mfile::spec::EntrySettings::Expanded {
                spec: &expanded.spec,
                report: &expanded.report,
                type_chain: &expanded.type_chain,
            },
            run: Some(Vec::new()),
            terminal: false,
        },
        mfile::spec::SpecFlags::default(),
    );
    if spec.lifetime == mfile::spec::Lifetime::UntilComplete {
        return Ok(());
    }
    // The form of the setting that gave the spec its lifetime: of the two
    // that write another lifetime, the one a later layer set, as the
    // stored spec ranks them.
    let rank = |origin: &mfile::expand::Origin| {
        let at = origin
            .box_type
            .as_deref()
            .and_then(|t| expanded.type_chain.iter().position(|c| c == t))
            .unwrap_or(0);
        (origin.layer, at)
    };
    let origin_of = |key: &str| {
        expanded
            .report
            .values
            .get(key)
            .and_then(mfile::expand::ValueOrigin::first)
            .cloned()
    };
    let flat = expanded
        .spec
        .get("lifetime")
        .and_then(toml::Value::as_str)
        .map(|word| ("lifetime", word, origin_of("lifetime")));
    let nested = expanded
        .spec
        .get("box")
        .and_then(toml::Value::as_table)
        .and_then(|section| section.get("lifetime"))
        .and_then(toml::Value::as_str)
        .map(|word| ("box.lifetime", word, origin_of("box")));
    let Some((key, lifetime, origin)) = [flat, nested]
        .into_iter()
        .flatten()
        .filter(|(_, word, _)| *word != UNTIL_COMPLETE)
        .max_by_key(|(_, _, origin)| origin.as_ref().map(rank))
    else {
        return Ok(());
    };
    let entry_table = format!("[{}.{}]", entry.table.key(), entry.name);
    let box_type = entry.box_type.as_deref().unwrap_or(boxes::TASK_BOX_TYPE);
    let layer = match origin.as_ref().map(|o| (o.layer, o.box_type.as_deref())) {
        Some((mfile::expand::Layer::Defaults, _)) => "[defaults]".to_owned(),
        Some((mfile::expand::Layer::DefaultsType, _)) => format!("[defaults.{box_type}]"),
        Some((mfile::expand::Layer::TypeDefaults, Some(t))) => {
            format!("[box_types.{t}.defaults]")
        }
        _ => entry_table.clone(),
    };
    // The layers of the file that write a lifetime. A built-in type's
    // defaults set no lifetime.
    let file: toml::Table = toml::from_slice(&bytes).map_err(|e| ProjectFileInvalid {
        error: mfile::Error::Format(e),
    })?;
    let defaults = file
        .get("defaults")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let project_types: std::collections::BTreeSet<String> = file
        .get("box_types")
        .and_then(toml::Value::as_table)
        .map(|types| types.keys().cloned().collect())
        .unwrap_or_default();
    let layers = mfile::expand::Layers::default().with_file_defaults(
        &defaults,
        entry.box_type.as_deref(),
        &project_types,
    );
    let (type_defaults, _) = entry_type_layers(&file, &entry);
    let mut written: Vec<(String, &toml::Table)> = vec![
        (entry_table.clone(), &entry.body),
        (format!("[defaults.{box_type}]"), &layers.defaults_type),
        ("[defaults]".to_owned(), &layers.defaults),
    ];
    written.extend(
        type_defaults
            .iter()
            .filter(|(name, _)| mfile::box_types::builtin(name).is_none())
            .map(|(name, table)| (format!("[box_types.{name}.defaults]"), table)),
    );
    // The named layer can write the other spelling too, which removing
    // `key` leaves in place.
    let removable = written.iter().all(|(table_name, table)| {
        let except = (*table_name == layer).then_some(key);
        !writes_other_lifetime(table, except)
    });
    // A start admits an entry with `pty_enabled = true`, and runs its run
    // command on the terminal. The entry's own table ranks above
    // every other layer, so that edit there admits a start, unless a type of
    // the chain fixes `pty_enabled`.
    let start_hint = entry.run_command_key().filter(|_| {
        crate::loadouts::entry_verb_facts(Some(&bytes), &entry)
            .is_ok_and(|facts| facts.pty_type.is_none())
    });
    let starts = refuse_entry_verb(
        Some(&bytes),
        &entry,
        mfile::spec::CreateVerb::Start,
        "min box start",
    )
    .is_ok();
    Err(crate::task::RunLifetimeRefused {
        task: name.to_owned(),
        verb,
        lifetime: lifetime.to_owned(),
        key,
        layer,
        entry_table,
        removable,
        start_hint,
        starts,
    }
    .into())
}

/// The egress of `entry` in the parsed `file`, read as [`project_egress`]
/// says. The layers are the ones the entry's full expansion
/// ([`box_entry`]) has for `network`: the defaults of each type in the
/// entry's type chain, `[defaults]`, `[defaults.<type>]` and the entry. A
/// selected loadout sets no `network` key, so none is read here.
pub(crate) fn entry_egress(
    file: &toml::Table,
    entry: mfile::entry::BoxEntry,
) -> anyhow::Result<ProjectEgress> {
    entry_egress_at(file, entry, mfile::legacy::this_release())
}

/// [`entry_egress`] read as `release` reads a legacy network spelling.
fn entry_egress_at(
    file: &toml::Table,
    entry: mfile::entry::BoxEntry,
    release: &str,
) -> anyhow::Result<ProjectEgress> {
    let network_of = |table: &toml::Table| -> toml::Table {
        table
            .get("network")
            .map(|network| toml::Table::from_iter([("network".to_owned(), network.clone())]))
            .unwrap_or_default()
    };
    let defaults = file
        .get("defaults")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    // A project type's `[defaults.<type>]` is that type's table, as the
    // full expansion reads it, and not a key of `[defaults]`.
    let project_types: std::collections::BTreeSet<String> = file
        .get("box_types")
        .and_then(toml::Value::as_table)
        .map(|types| types.keys().cloned().collect())
        .unwrap_or_default();
    let mut layers = mfile::expand::Layers::default().with_file_defaults(
        &defaults,
        entry.box_type.as_deref(),
        &project_types,
    );
    layers.defaults = network_of(&layers.defaults);
    layers.defaults_type = network_of(&layers.defaults_type);
    let (type_defaults, _) = entry_type_layers(file, &entry);
    layers.type_defaults = type_defaults
        .into_iter()
        .map(|(name, table)| (name, network_of(&table)))
        .filter(|(_, table)| !table.is_empty())
        .collect();
    let entry = mfile::entry::BoxEntry {
        body: network_of(&entry.body),
        ..entry
    };
    // The last layer that declares `network`, for a key whose layer the
    // report does not name.
    let last_layer = if !entry.body.is_empty() {
        format!("[{}.{}]", entry.table.key(), entry.name)
    } else if !layers.defaults_type.is_empty() {
        format!(
            "[defaults.{}]",
            type_words(entry.box_type.as_deref().unwrap_or_default())
        )
    } else if !layers.defaults.is_empty() {
        "[defaults]".to_owned()
    } else if let Some((name, _)) = layers.type_defaults.last() {
        format!("[box_types.{}.defaults]", type_words(name))
    } else {
        return Ok(ProjectEgress::default());
    };
    let mut expansion =
        mfile::expand::expand(&entry, &layers).map_err(|error| ProjectFileInvalid { error })?;
    // The network module's own read: a malformed egress table refuses the
    // start with exit 3, as every invalid `minimal.toml` does.
    let hints = mfile::network::canonicalize_at(&mut expansion.spec, release)
        .map_err(|error| network_key_invalid(&expansion.spec, error))?;
    // The merge keeps each key below `network` from the layer that set it,
    // so each key names its own table.
    let layer_of = |key: &str| {
        expansion
            .report
            .network
            .get(key)
            .and_then(|origin| network_layer_words(origin, &entry))
    };
    // A flat `egress_*` key, which `canonicalize` folded into `egress`,
    // sets egress too. The merge keeps only one layer of them.
    let layer = std::iter::once("egress")
        .chain(
            mfile::network::FLAT_EGRESS_KEYS
                .iter()
                .map(|(flat, _)| *flat),
        )
        .find_map(layer_of)
        .unwrap_or_else(|| last_layer.clone());
    let mode_layer = layer_of("mode");
    let ingress_layer = layer_of("ingress");
    let uses_layer = layer_of("uses");
    let network = expansion.spec.get("network");
    // `canonicalize` has checked each name against the Service Library.
    let uses: Vec<String> = network
        .and_then(|network| network.get("uses"))
        .and_then(toml::Value::as_array)
        .map(|names| {
            names
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    // `canonicalize` has rewritten a legacy spelling and refused a value
    // that is not a mode, so the word is a current one.
    let mode = match network
        .and_then(|network| network.get("mode"))
        .and_then(toml::Value::as_str)
    {
        Some("none") => Some(boxes::NetworkMode::NoNet),
        Some("host_ip") => Some(boxes::NetworkMode::HostNet),
        Some("own_ip") => Some(boxes::NetworkMode::OwnIp),
        _ => None,
    };
    let ingress = network
        .and_then(|network| network.get("ingress"))
        .map(file_port_mappings)
        .transpose()?;
    let Some(egress) = network.and_then(|network| network.get("egress")) else {
        return Ok(ProjectEgress {
            policy: None,
            hints,
            mode,
            ingress,
            layer: Some(layer),
            mode_layer,
            ingress_layer,
            uses,
            uses_layer,
        });
    };
    let mut egress: boxes::EgressPolicy =
        egress
            .clone()
            .try_into()
            .map_err(|error| ProjectFileInvalid {
                error: mfile::Error::Format(error),
            })?;
    egress.allow_subnets = egress.allow_subnets.as_deref().map(normalize_subnets);
    egress.deny_subnets = egress.deny_subnets.as_deref().map(normalize_subnets);
    Ok(ProjectEgress {
        policy: Some(egress),
        hints,
        mode,
        ingress,
        layer: Some(layer),
        mode_layer,
        ingress_layer,
        uses,
        uses_layer,
    })
}

/// The minimal.toml table of `origin`, a layer that [`entry_egress`]
/// reads. `None` for a layer that the read does not hold.
fn network_layer_words(
    origin: &mfile::expand::Origin,
    entry: &mfile::entry::BoxEntry,
) -> Option<String> {
    use mfile::expand::Layer;
    match origin.layer {
        Layer::Entry => Some(format!("[{}.{}]", entry.table.key(), entry.name)),
        Layer::DefaultsType => Some(format!(
            "[defaults.{}]",
            type_words(entry.box_type.as_deref().unwrap_or_default())
        )),
        Layer::Defaults => Some("[defaults]".to_owned()),
        // A built-in type sets no `network` key, so the type is a project's.
        Layer::TypeDefaults => origin
            .box_type
            .as_deref()
            .map(|name| format!("[box_types.{}.defaults]", type_words(name))),
        _ => None,
    }
}

/// A Box Type name as a network refusal names its table. A project type's
/// name is any TOML key, so its control characters are escaped, as
/// `min type list` escapes them.
fn type_words(name: &str) -> std::borrow::Cow<'_, str> {
    crate::cmd::box_audit::printable(name)
}

/// One `network.ingress` item of a `minimal.toml`, as `box.toml` writes it:
/// `{ proto = "tcp", port = 8080 }` publishes host port 8080 on the box's
/// port 8080. `external_port` and `internal_port` in place of `port` map two
/// different ports. `proto` is `tcp` or `udp`, and `tcp` when it is absent.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FileIngressItem {
    proto: Option<String>,
    port: Option<u16>,
    external_port: Option<u16>,
    internal_port: Option<u16>,
}

/// The port mappings of a `network.ingress` list. `canonicalize`
/// already refused an `ingress` that is not a list.
///
/// # Errors
///
/// Exit 3 ([`ProjectFileInvalid`]) for an item that is not a port mapping.
fn file_port_mappings(ingress: &toml::Value) -> anyhow::Result<Vec<boxes::PortMapping>> {
    let invalid = || ProjectFileInvalid {
        error: mfile::Error::InvalidSpecKey {
            key: "network.ingress".to_owned(),
            layer: mfile::MFILE_NAME.to_owned(),
            in_project_file: true,
            problem: mfile::SpecKeyProblem::WrongShape {
                expected: "a list of port mappings, such as `{ port = 8080 }` or \
                           `{ external_port = 8080, internal_port = 80, proto = \"tcp\" }`",
                found: "a list with an item that is not a port mapping",
            },
        },
    };
    let items: Vec<FileIngressItem> = ingress.clone().try_into().map_err(|_| invalid())?;
    let mut mappings = Vec::with_capacity(items.len());
    for item in items {
        let (external_port, internal_port) =
            match (item.port, item.external_port, item.internal_port) {
                (Some(port), None, None) => (port, port),
                (None, Some(external), Some(internal)) => (external, internal),
                _ => return Err(invalid().into()),
            };
        // The same spellings `--ingress` takes, in any case.
        let proto = match item.proto.as_deref() {
            None => boxes::IpProto::Tcp,
            Some(proto) => crate::cli::parse_ingress_proto(proto).map_err(|_| invalid())?,
        };
        if internal_port == 0 {
            return Err(invalid().into());
        }
        mappings.push(boxes::PortMapping {
            external_port,
            internal_port,
            proto,
        });
    }
    Ok(mappings)
}

/// The expanded session entry of the project at `project`, for the daemon
/// to compose the box from. `entry` names the entry. With no
/// name, the session entry pick applies, and the implicit `default` entry
/// answers a project that declares none.
///
/// `None` for a project with no `minimal.toml`. The daemon then composes from what it reads
/// itself.
///
/// # Errors
///
/// Fails with exit 3 on a `minimal.toml` whose entry does not expand.
/// Fails with [`SessionEntryUndecided`] (exit 2) when no single session
/// entry can be picked.
///
/// The start path calls [`box_entry_expansion`] with its selected
/// loadouts. This form selects none.
#[cfg(test)]
pub(crate) fn box_wire_entry(
    project: &camino::Utf8Path,
    entry: Option<&str>,
    hooks_enabled: bool,
) -> anyhow::Result<Option<boxes::wire::request::WireBoxEntry>> {
    box_entry_expansion(project, entry, hooks_enabled, &SelectedLoadouts::default())
        .map(|expanded| expanded.map(|expanded| expanded.wire))
}

/// The loadouts that the box takes at the selected-loadouts layer, after
/// the loadout gate, in selection order.
#[derive(Debug, Clone, Default)]
pub(crate) struct SelectedLoadouts {
    /// The gated loadouts. A sealed box has none.
    pub(crate) loadouts: Vec<boxes::core::loadout::Loadout>,
    /// The user policy's var `ignore` list. A loadout var it matches is
    /// dropped before the merge, so it never conflicts.
    pub(crate) ignore: Option<boxes::core::policy::VarNameGlobs>,
    /// What decides whether a service that a loadout names fits the box.
    /// `check_project` fills it, so the grant checks, the mint and
    /// the stored spec read one expansion.
    pub(crate) service_facts: mfile::expand::ServiceFacts,
    /// The variables of the grants that the create of a box with no
    /// terminal leaves out where it cannot ask. `check_project` fills it, and the expansion drops
    /// each one from the spec's `secrets`, so the grant checks, the mint and
    /// the stored spec leave it out alike.
    pub(crate) left_out_grants: std::collections::BTreeSet<String>,
}

impl SelectedLoadouts {
    /// The layer of each loadout, with its name and file: the keys the expansion applies, without
    /// the vars that the policy ignores, and the retired variable keys, which the expansion
    /// refuses.
    pub(crate) fn layers(&self) -> anyhow::Result<Vec<mfile::expand::LoadoutLayer>> {
        self.loadouts
            .iter()
            .map(|loadout| loadout_layer(loadout, self.ignore.as_ref()))
            .collect()
    }
}

pub(crate) fn loadout_layer(
    loadout: &boxes::core::loadout::Loadout,
    ignore: Option<&boxes::core::policy::VarNameGlobs>,
) -> anyhow::Result<mfile::expand::LoadoutLayer> {
    // The expansion refuses `infrastructure_cas` and the retired variable keys, and reads, checks
    // and sets aside `network`.
    const APPLIED: [&str; 7] = [
        "packages",
        "attachments",
        mfile::expand::ENV_VARS_KEY,
        "lifecycle_hooks",
        mfile::expand::TRUSTED_CAS_KEY,
        mfile::expand::INFRASTRUCTURE_CAS_KEY,
        "network",
    ];
    let name = loadout.name().as_ref().to_owned();
    let mut table =
        toml::Table::try_from(loadout).with_context(|| format!("Cannot read loadout {name}"))?;
    table.retain(|key, _| APPLIED.contains(&key) || mfile::expand::RETIRED_VAR_KEYS.contains(&key));
    if let Some(toml::Value::Table(vars)) = table.get_mut(mfile::expand::ENV_VARS_KEY) {
        vars.retain(|var, _| !ignore.is_some_and(|g| g.is_match(var)));
    }
    Ok(mfile::expand::LoadoutLayer {
        name,
        path: loadout.path().map(std::path::Path::to_path_buf),
        table,
    })
}

#[derive(Debug, Clone)]
pub(crate) struct BoxEntryExpansion {
    /// The project's lists only. A loadout's items reach the daemon on the contribution.
    pub(crate) wire: boxes::wire::request::WireBoxEntry,
    /// The expanded spec over every layer, the selected loadouts included.
    pub(crate) spec: toml::Table,
    /// The layer that set each top-level key of [`Self::spec`].
    pub(crate) report: mfile::expand::ExpansionReport,
    /// The types of the entry's type chain, the root first.
    pub(crate) type_chain: Vec<String>,
    /// Where the entry's `secrets` are declared, as a refusal names it
    /// ([`secrets_table`]).
    pub(crate) secrets_table: String,
    /// The layer that set the entry's `network.bep`, as a refusal names it.
    pub(crate) network_bep_table: String,
    /// The `[network]` of each selected loadout, which the client
    /// joins to the egress after the last layer.
    pub(crate) loadout_network: Vec<mfile::expand::LoadoutNetwork>,
    pub(crate) loadout_services: Vec<mfile::expand::LoadoutService>,
    pub(crate) derived_grants: Vec<mfile::expand::DerivedGrant>,
}

impl BoxEntryExpansion {
    /// Empty when the entry declares no hook, or when `--no-hooks` dropped them.
    pub(crate) fn spec_hooks(&self) -> anyhow::Result<Vec<mfile::spec::SpecHook>> {
        let Some(hooks) = self.spec.get("lifecycle_hooks") else {
            return Ok(Vec::new());
        };
        hooks.clone().try_into().map_err(|error| {
            ProjectFileInvalid {
                error: mfile::Error::Format(error),
            }
            .into()
        })
    }
}

pub(crate) fn put_spec_hooks(
    request: &mut minimald_rpc::CreateSessionRequest,
    hooks: Vec<mfile::spec::SpecHook>,
) -> Result<(), anyhow::Error> {
    let Some(value) = request.spec.clone() else {
        return Ok(());
    };
    let mut spec: mfile::spec::BoxSpec =
        serde_json_lenient::from_value(value).context("Cannot read the box spec")?;
    tracing::debug!(
        lifecycle_hooks = hooks.len(),
        "put the expanded spec's hooks, with their declarers, on the box spec"
    );
    spec.lifecycle_hooks = Some(hooks);
    put_spec(request, &spec)
}

/// The sum of the `on_activate` hook timeouts, which the daemon runs one after another.
pub(crate) fn spec_activate_hook_budget(
    request: &minimald_rpc::CreateSessionRequest,
) -> Option<std::time::Duration> {
    let value = request.spec.clone()?;
    let spec: mfile::spec::BoxSpec = match serde_json_lenient::from_value(value) {
        Ok(spec) => spec,
        Err(error) => {
            tracing::warn!(%error, "could not read the box spec to size the finalize");
            return None;
        }
    };
    spec.lifecycle_hooks.map(|hooks| {
        hooks
            .iter()
            .filter_map(|hook| hook.hook.on_activate())
            .map(boxes::core::lifecyclehook::HookScript::timeout)
            .sum()
    })
}

/// The lifecycle hooks that the project declares for the box of `entry`:
/// the hooks of the entry's expansion ([`BoxEntryExpansion::spec_hooks`])
/// whose declarer is the project, from every layer the entry takes. They
/// are the project's hooks that are staged and run in that box, so a hook
/// of a table the entry does not take is not among them. `entry` is read
/// as [`box_entry_expansion`] reads it. Empty for a project with no
/// `minimal.toml`.
///
/// # Errors
///
/// As [`box_entry_expansion`] and [`BoxEntryExpansion::spec_hooks`].
pub(crate) fn entry_project_hooks(
    project: &camino::Utf8Path,
    entry: Option<&str>,
) -> anyhow::Result<Vec<boxes::core::lifecyclehook::LifecycleHook>> {
    let Some(expanded) = box_entry_expansion(project, entry, true, &SelectedLoadouts::default())?
    else {
        return Ok(Vec::new());
    };
    Ok(expanded
        .spec_hooks()?
        .into_iter()
        .filter(|hook| hook.declared_by == mfile::spec::HookDeclarer::Project)
        .map(|hook| hook.hook)
        .collect())
}

/// `None` for a project with no `minimal.toml` and no selected loadout.
pub(crate) fn box_entry_expansion(
    project: &camino::Utf8Path,
    entry: Option<&str>,
    hooks_enabled: bool,
    selected: &SelectedLoadouts,
) -> anyhow::Result<Option<BoxEntryExpansion>> {
    box_entry_expansion_with_rules(project, entry, hooks_enabled, selected, None)
}

/// With no `global`, no `[secret-store-rules]` are read.
pub(crate) fn box_entry_expansion_with_rules(
    project: &camino::Utf8Path,
    entry: Option<&str>,
    hooks_enabled: bool,
    selected: &SelectedLoadouts,
    global: Option<&GlobalArgs>,
) -> anyhow::Result<Option<BoxEntryExpansion>> {
    // A selected loadout expands over the implicit default entry, as an empty file would.
    let bytes = match project_file_bytes(project)? {
        Some(bytes) => bytes,
        None if !selected.loadouts.is_empty() => Vec::new(),
        None => return Ok(None),
    };
    let entries =
        mfile::entry::read_entries(&bytes).map_err(|error| ProjectFileInvalid { error })?;
    let typed = entry.and_then(|name| entries.iter().find(|entry| entry.name == name));
    let picked = match typed {
        Some(entry) => entry.clone(),
        // An undecided pick refuses the start and never falls back to the project's `[session]` table.
        None => pick_session_entry(&bytes, &entries)?,
    };
    box_entry(project, &bytes, picked, hooks_enabled, selected, global).map(Some)
}

fn is_secret_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_uppercase() || first == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// The expansion already refused a name that is not POSIX-shaped, so every name reads as a
/// [`StrictVarName`](boxes::core::primitives::StrictVarName).
fn wire_env_vars(
    spec: &toml::Table,
) -> Result<
    Option<
        std::collections::BTreeMap<
            boxes::core::primitives::StrictVarName,
            boxes::core::primitives::VarValue,
        >,
    >,
    toml::de::Error,
> {
    spec.get(mfile::expand::ENV_VARS_KEY)
        .map(|value| value.clone().try_into())
        .transpose()
}

pub(crate) fn box_entry(
    project: &camino::Utf8Path,
    bytes: &[u8],
    entry: mfile::entry::BoxEntry,
    hooks_enabled: bool,
    selected: &SelectedLoadouts,
    global: Option<&GlobalArgs>,
) -> anyhow::Result<BoxEntryExpansion> {
    let format_error = |error| ProjectFileInvalid {
        error: mfile::Error::Format(error),
    };
    let mut doc: toml::Table = toml::from_slice(bytes).map_err(format_error)?;
    // The hint for a legacy table is printed when the file loads
    // (`mfile::File`), so the hints this rewrite returns are not printed
    // again.
    mfile::legacy::canonicalize(&mut doc, mfile::legacy::this_release())
        .map_err(|error| ProjectFileInvalid { error })?;
    let defaults = doc
        .get("defaults")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let project_types: std::collections::BTreeSet<String> = doc
        .get("box_types")
        .and_then(toml::Value::as_table)
        .map(|types| types.keys().cloned().collect())
        .unwrap_or_default();
    let mut layers = mfile::expand::Layers::default().with_file_defaults(
        &defaults,
        entry.box_type.as_deref(),
        &project_types,
    );
    // The merge compares resolved values, so each `inherit` name takes this process's value. A
    // name it does not set stays out, and the merge falls back to the `default`.
    let host_vars = |layers: &mfile::expand::Layers| {
        mfile::expand::inherited_var_names(&entry, layers)
            .into_iter()
            .filter_map(|name| std::env::var(&name).ok().map(|value| (name, value)))
            .collect()
    };
    // The whole spec has a layer for each selected loadout and for the type chain. It expands
    // first, so a loadout that conflicts with the project refuses the start before the box exists.
    // The lists sent expand with the type chain's layers too, so a project Box Type's
    // `defaults.packages` and hooks reach the box, a task's included.
    (layers.type_defaults, layers.type_constraints) = entry_type_layers(&doc, &entry);
    let mut whole = layers.clone();
    whole.loadouts = selected.layers()?;
    // The `file` and `keychain` items of `trusted_cas` read from this
    // host, and the client configuration's items join the whole spec
    // whatever its loadout mode. Without `global`, no configuration is
    // read.
    crate::trusted_cas::set_layers(&mut whole, Some(project.as_std_path()), global)?;
    layers.trusted_ca_resolver = whole.trusted_ca_resolver.clone();
    whole.service_facts = selected.service_facts;
    whole.host_vars = host_vars(&whole);
    let (mut full, _) = crate::cmd::box_spec::expand_with_store_rules(global, &entry, &mut whole)?;
    remove_left_out_grants(&mut full.spec, &selected.left_out_grants);
    if !hooks_enabled {
        full.spec.remove("lifecycle_hooks");
    }
    let origins = match full.report.values.get("lifecycle_hooks") {
        Some(mfile::expand::ValueOrigin::List(origins)) => origins.as_slice(),
        _ => &[],
    };
    for (hook, origin) in full
        .spec
        .get("lifecycle_hooks")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .zip(origins)
    {
        tracing::debug!(
            entry = %entry.name,
            declared_by = ?mfile::spec::HookDeclarer::of(hook),
            layer = ?origin.layer,
            loadout = ?origin.loadout,
            "lifecycle hook of the expanded spec"
        );
    }
    layers.host_vars = host_vars(&layers);
    let expansion =
        mfile::expand::expand(&entry, &layers).map_err(|error| ProjectFileInvalid { error })?;
    let spec = &expansion.spec;
    fn list<T: serde::de::DeserializeOwned>(
        spec: &toml::Table,
        key: &str,
    ) -> Result<Option<T>, toml::de::Error> {
        spec.get(key)
            .cloned()
            .map(toml::Value::try_into)
            .transpose()
    }
    let box_type = entry
        .box_type
        .clone()
        .unwrap_or_else(|| boxes::SESSION_BOX_TYPE.to_owned());
    let project_path = paths::HostAbsPath::try_new(project.to_path_buf())
        .context("Invalid project root")?
        .into();
    let mut wire = boxes::wire::request::WireBoxEntry::new(&entry.name, &box_type, project_path);
    wire.packages = list(spec, "packages").map_err(format_error)?;
    if hooks_enabled {
        // The daemon takes a hook as the project wrote it, so the wire drops the `declared_by` the
        // expansion wrote.
        let hooks = spec.get("lifecycle_hooks").map(|hooks| match hooks {
            toml::Value::Array(items) => toml::Value::Array(
                items
                    .iter()
                    .map(mfile::spec::hook_without_declarer)
                    .collect(),
            ),
            other => other.clone(),
        });
        wire.lifecycle_hooks = hooks
            .map(toml::Value::try_into)
            .transpose()
            .map_err(format_error)?;
    }
    wire.env_vars = wire_env_vars(spec).map_err(format_error)?;
    // `attachments` written as a table is the alias of `attachment`, the mounts of
    // the entry's run command, which the box host reads from the entry.
    let run_command_mounts =
        entry.sets_run_command() && matches!(spec.get("attachments"), Some(toml::Value::Table(_)));
    if !run_command_mounts {
        wire.attachments = list(spec, "attachments").map_err(format_error)?;
    }
    tracing::info!(
        entry = %wire.name,
        box_type = %wire.box_type,
        implicit = entry.implicit,
        packages = ?wire.packages,
        "expanded the box's entry"
    );
    let type_chain = whole
        .type_defaults
        .iter()
        .map(|(box_type, _)| box_type.clone())
        .collect();
    let secrets_table = secrets_table(&full.report, &entry, bytes);
    let network_bep_table =
        crate::cmd::box_spec::setting_table(&full.report, &entry, "network.bep", "network.bep");
    Ok(BoxEntryExpansion {
        wire,
        spec: full.spec,
        report: full.report,
        type_chain,
        secrets_table,
        network_bep_table,
        loadout_network: full.loadout_network,
        loadout_services: full.loadout_services,
        derived_grants: full.derived_grants,
    })
}

pub(crate) type TypeTables = Vec<(String, toml::Table)>;

/// Empty when the type neither resolves nor is built in, which the gate already refused.
pub(crate) fn entry_type_layers(
    doc: &toml::Table,
    entry: &mfile::entry::BoxEntry,
) -> (TypeTables, TypeTables) {
    if let Ok(types) = mfile::box_types::BoxTypes::from_file(doc)
        && let Ok(resolved) = mfile::expand::expandable_type(entry, &types)
    {
        return (resolved.defaults, resolved.constraints);
    }
    match entry
        .box_type
        .as_deref()
        .and_then(mfile::box_types::builtin)
    {
        Some(root) => (
            vec![(root.to_owned(), mfile::box_types::builtin_defaults(root))],
            vec![(root.to_owned(), mfile::box_types::builtin_constraints(root))],
        ),
        None => (Vec::new(), Vec::new()),
    }
}

fn network_key_invalid(
    spec: &toml::Table,
    error: mfile::network::NetworkError,
) -> ProjectFileInvalid {
    use mfile::network::NetworkError;
    let found_at = |key: &str| -> &'static str {
        let mut parts = key.split('.');
        let first = parts.next().and_then(|part| spec.get(part));
        match parts.try_fold(first, |value, part| Some(value?.get(part))) {
            Some(Some(toml::Value::String(_))) => "a string",
            Some(Some(toml::Value::Integer(_))) => "a whole number",
            Some(Some(toml::Value::Float(_))) => "a decimal number",
            Some(Some(toml::Value::Boolean(_))) => "a true or false value",
            Some(Some(toml::Value::Datetime(_))) => "a date or time",
            Some(Some(toml::Value::Array(_))) => "a list",
            Some(Some(toml::Value::Table(_))) => "a table",
            _ => "another kind of value",
        }
    };
    if let NetworkError::Legacy(legacy) = error {
        return ProjectFileInvalid {
            error: mfile::Error::LegacyTable { path: None, legacy },
        };
    }
    if let NetworkError::UnknownService(name) = error {
        return ProjectFileInvalid {
            error: mfile::Error::InvalidSpecKey {
                key: "network.uses".to_owned(),
                layer: mfile::MFILE_NAME.to_owned(),
                in_project_file: true,
                problem: mfile::SpecKeyProblem::UnknownValue {
                    found: name,
                    accepted: boxes::core::services::service_names_slice(),
                },
            },
        };
    }
    const MODES: &str = "\"none\", \"host_ip\" or \"own_ip\"";
    let (key, expected, found) = match error {
        NetworkError::UnknownMode(_) => (
            "network.mode".to_owned(),
            MODES,
            "a value that is not a network mode",
        ),
        NetworkError::ModeNotString => ("network.mode".to_owned(), MODES, found_at("network.mode")),
        NetworkError::WrongShape { key, expected } => {
            let found = found_at(&key);
            (key, expected, found)
        }
        NetworkError::ModeNoneWithEgress { key } => {
            (key, "no value while `network.mode` is \"none\"", "a value")
        }
        NetworkError::UnknownService(_) | NetworkError::Legacy(_) => {
            unreachable!("returned above")
        }
    };
    ProjectFileInvalid {
        error: mfile::Error::InvalidSpecKey {
            key,
            layer: mfile::MFILE_NAME.to_owned(),
            in_project_file: true,
            problem: mfile::SpecKeyProblem::WrongShape { expected, found },
        },
    }
}

pub(crate) fn refuse_egress_on_none(
    mode: boxes::NetworkMode,
    has_egress: bool,
    flags: &crate::EgressArgs,
    file_layer: Option<&str>,
) -> Result<(), anyhow::Error> {
    if mode != boxes::NetworkMode::NoNet || !has_egress {
        return Ok(());
    }
    let file_layer = file_layer.map(|layer| format!("{layer} in {}", mfile::MFILE_NAME));
    let given = given_egress_flags(flags);
    let sources = given
        .iter()
        .map(|flag| (*flag).to_owned())
        .chain(file_layer.clone())
        .collect::<Vec<_>>();
    let mut remedy = "Run it with --network host_ip or --network own_ip".to_owned();
    if file_layer.is_none() {
        remedy.push_str(&format!(", or without {}", and_list(&given)));
    }
    // A usage error, exit 2.
    Err(crate::NetworkFlagRefusal {
        message: format!(
            "{refusal}. The box's egress rules come from {sources}. {remedy}.",
            refusal = boxes::PolicyError::EgressRequiresNetwork { mode },
            sources = and_list(&sources),
        ),
    }
    .into())
}

fn given_egress_flags(flags: &crate::EgressArgs) -> Vec<&'static str> {
    [
        (!flags.allow_subnets.is_empty(), "--allow-subnets"),
        (!flags.allow_dns_hosts.is_empty(), "--allow-dns-hosts"),
        (!flags.allow_service.is_empty(), "--allow-service"),
        (!flags.allow_protocols.is_empty(), "--allow-protocols"),
        (!flags.deny_subnets.is_empty(), "--deny-subnets"),
        (flags.deny_all_egress, "--deny-all-egress"),
    ]
    .into_iter()
    .filter_map(|(given, flag)| given.then_some(flag))
    .collect()
}

fn and_list(items: &[impl AsRef<str>]) -> String {
    match items {
        [] => String::new(),
        [only] => only.as_ref().to_owned(),
        [rest @ .., last] => format!(
            "{} and {}",
            rest.iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>()
                .join(", "),
            last.as_ref()
        ),
    }
}

pub(crate) fn box_effective_egress(
    project: ProjectEgress,
    flags: Option<boxes::EgressPolicy>,
    network: boxes::NetworkMode,
    args: &crate::EgressArgs,
) -> anyhow::Result<EffectiveEgress> {
    let file_layer = project.layer.filter(|_| project.policy.is_some());
    let mut egress = effective_egress(project.policy, flags, args.deny_all_egress);
    resolve_services(&project.uses, network, args.deny_all_egress, &mut egress);
    refuse_egress_on_none(
        network,
        egress.policy.is_some(),
        args,
        file_layer.as_deref(),
    )?;
    Ok(egress)
}

/// An own-address box on a VM host registers its host row before its create, under
/// [`created_box_name`]. With no written name the daemon names a repeat run's box `<base>-<n>`, so
/// the row and the box would carry different names.
pub(crate) fn refuse_unnamed_own_ip_run_on_vm_host(
    mode: boxes::NetworkMode,
    kind: paths::HostKind,
    mode_layer: Option<&str>,
    written_name: bool,
    entry: &str,
) -> Result<(), anyhow::Error> {
    if mode != boxes::NetworkMode::OwnIp || kind != paths::HostKind::Minvmd || written_name {
        return Ok(());
    }
    let what = match mode_layer {
        Some(layer) => format!(
            "{layer} in {file} sets network.mode = \"own_ip\", which",
            file = mfile::MFILE_NAME
        ),
        None => "--network own_ip".to_owned(),
    };
    bail!(
        "Cannot run {entry}: {what} needs a written box name on a host that runs boxes in a \
         VM, because the host can add a number to a name it derives. Run `min box run {entry} \
         --name <name>`, or set the entry's `[box] name` in {file}.",
        file = mfile::MFILE_NAME
    );
}

/// `--deny-all-egress` never comes with an allow flag, because the parse refuses the pair.
/// It only narrows. It empties `allow_subnets` and `allow_dns_hosts`, leaves the
/// file's `allow_protocols` and `deny_subnets` in place, and with no `allow_protocols` from the file
/// or a flag makes the section [`boxes::EgressPolicy::deny_all`].
pub(crate) fn effective_egress(
    project: Option<boxes::EgressPolicy>,
    flags: Option<boxes::EgressPolicy>,
    deny_all_flag: bool,
) -> EffectiveEgress {
    const FIELDS: [&str; 4] = [
        "allow_subnets",
        "allow_dns_hosts",
        "allow_protocols",
        "deny_subnets",
    ];
    if project.is_none() && flags.is_none() && !deny_all_flag {
        return EffectiveEgress::default();
    }
    let project = project.unwrap_or_default();
    let flags = flags.unwrap_or_default();
    let mut sources = Vec::new();
    let mut add = |field: &'static str,
                   file: Option<Vec<String>>,
                   flag: Option<Vec<String>>|
     -> Option<Vec<String>> {
        if file.is_some() {
            sources.push((field, EgressSource::ProjectFile));
        }
        let Some(flag) = flag else {
            return file;
        };
        sources.push((field, EgressSource::Flag));
        let mut list = file.unwrap_or_default();
        for value in flag {
            if !list.contains(&value) {
                list.push(value);
            }
        }
        Some(list)
    };
    let (allow_subnets, allow_dns_hosts) = if deny_all_flag {
        (Some(Vec::new()), Some(Vec::new()))
    } else {
        (
            add(FIELDS[0], project.allow_subnets, flags.allow_subnets),
            add(FIELDS[1], project.allow_dns_hosts, flags.allow_dns_hosts),
        )
    };
    let deny_subnets = add(FIELDS[3], project.deny_subnets, flags.deny_subnets);
    let allow_protocols = if flags.allow_protocols.is_some() {
        sources.push((FIELDS[2], EgressSource::Flag));
        flags.allow_protocols
    } else if project.allow_protocols.is_some() {
        sources.push((FIELDS[2], EgressSource::ProjectFile));
        project.allow_protocols
    } else if deny_all_flag {
        sources.push((FIELDS[2], EgressSource::Flag));
        Some(Vec::new())
    } else {
        None
    };
    if deny_all_flag {
        sources.push((FIELDS[0], EgressSource::Flag));
        sources.push((FIELDS[1], EgressSource::Flag));
    }
    sources.sort_by_key(|(field, _)| FIELDS.iter().position(|f| f == field));
    EffectiveEgress {
        policy: Some(boxes::EgressPolicy {
            allow_subnets,
            allow_dns_hosts,
            allow_protocols,
            deny_subnets,
        }),
        sources,
        service_hosts: Vec::new(),
        loadout_items: Vec::new(),
    }
}

/// The `--credentialed-upstream` flag or a grant whose source is the broker or a store declares one.
/// A `[session.network.bep]` setting or a `client_env` grant alone declares nothing.
fn credentialed_upstream_for(
    flag: bool,
    bep: &boxes::core::bep::BepSettings,
    secrets: &boxes::core::bep::SecretGrants,
) -> Option<boxes::CredentialedUpstream> {
    let declared = flag
        || secrets
            .values()
            .any(boxes::core::bep::SecretGrant::is_credentialed);
    declared.then(|| boxes::CredentialedUpstream {
        bep: bep.clone(),
        secrets: secrets.clone(),
        // Filled once the store references are accepted.
        store_upstreams: Vec::new(),
    })
}

fn put_store_upstreams(policy: &mut boxes::BoxPolicy, accepted: &boxes::core::bep::StoreRules) {
    let Some(declaration) = policy.credentialed_upstream.as_mut() else {
        return;
    };
    for authority in accepted.values().flat_map(|rule| rule.authorities.iter()) {
        if !declaration.store_upstreams.contains(authority) {
            declaration.store_upstreams.push(authority.clone());
        }
    }
}

/// Checks the settings whether or not they declare a credentialed upstream, so a contradiction in
/// `[session.network.bep]` alone is still refused. Returns the warnings of a spec it accepts.
#[allow(clippy::too_many_arguments)]
fn refuse_unhonourable_grants(
    network: boxes::NetworkMode,
    egress: Option<&boxes::EgressPolicy>,
    settings: &boxes::core::bep::BepSettings,
    secrets: &boxes::core::bep::SecretGrants,
    box_zone_resolver: bool,
    spec_env: &[String],
    trusted_cas: bool,
    tables: boxes::core::bep::BepTables<'_>,
) -> Result<Vec<boxes::core::bep::BepWarning>, anyhow::Error> {
    use boxes::core::bep::{ActivationSpec, HostFacts, check_activation};
    let hosts: Vec<&str> = bep::module::GITHUB
        .hosts
        .iter()
        .map(|authority| authority.host)
        .collect();
    let spec = ActivationSpec {
        network,
        egress,
        bep: settings,
        secrets,
        tables,
    };
    let host = HostFacts {
        box_zone_resolver,
        ..HostFacts::LOCAL
    };
    let checked = check_activation(&spec, host, &hosts);
    tracing::info!(
        box_zone_resolver = host.box_zone_resolver,
        steering = settings.resolved_steering().word(),
        accepted = checked.is_ok(),
        "checked the box spec's grants against this host"
    );
    let mut plan = checked?;
    // A spec that sets a trust variable keeps its value, and says so.
    plan.warn_spec_trust_env(spec_env.iter().map(String::as_str), trusted_cas);
    Ok(plan.warnings)
}

/// Whether the box's name is held on the VM host daemon once the box is active. A `host_ip` box
/// holds it for the zone, and a `none` box so the host can name it by its id when the in-VM daemon
/// reports an expose decision. An own-address box has a row of its own.
pub(crate) fn holds_name_with_vm_host(kind: paths::HostKind, network: boxes::NetworkMode) -> bool {
    kind == paths::HostKind::Minvmd
        && matches!(
            network,
            boxes::NetworkMode::HostNet | boxes::NetworkMode::NoNet
        )
}

/// On the VM host, an own-address box resolves through the switch's DNS gate and a host-address box
/// through a steering answerer in the guest. Both answer a steered name with the proxy's address
/// while its listener is live and SERVFAIL while it is down. A native host has no proxy, so a
/// steered name there always fails closed, and a `none` box has no steered lookups.
pub(crate) fn host_resolves_box_names(kind: paths::HostKind, network: boxes::NetworkMode) -> bool {
    kind == paths::HostKind::Minvmd
        && matches!(
            network,
            boxes::NetworkMode::OwnIp | boxes::NetworkMode::HostNet
        )
}

pub(crate) fn creation_host(
    kind: paths::HostKind,
    args: &crate::cli::ActivateArgs,
) -> (boxes::NetworkMode, bool) {
    let network: boxes::NetworkMode = args.network_mode().into();
    (network, host_resolves_box_names(kind, network))
}

/// Reads no configuration for a box with no store reference. Otherwise the rules come from
/// [`crate::config::read_client_config_and_store_rules`], which fails closed.
#[allow(clippy::too_many_arguments)]
fn check_store_grants(
    global: &GlobalArgs,
    secrets: &boxes::core::bep::SecretGrants,
    network: boxes::NetworkMode,
    egress: Option<&boxes::EgressPolicy>,
    can_ask: bool,
    ask: &mut dyn FnMut(&str) -> Result<bool, anyhow::Error>,
    store: &dyn bep::store::SecretStore,
    table: &str,
) -> Result<boxes::core::bep::StoreRules, anyhow::Error> {
    if boxes::core::bep::store_references(secrets).next().is_none() {
        return Ok(boxes::core::bep::StoreRules::new());
    }
    let (_, rules) = crate::config::read_client_config_and_store_rules(global)?;
    accept_store_references_in(secrets, network, egress, &rules, can_ask, ask, store, table)
}

/// A native store that this host can use and that holds every item. `min box spec` checks the
/// store references against it, so the preview refuses what the entry's settings refuse and does
/// not depend on what this host's store holds. It writes nothing.
pub(crate) struct EveryItemStore;

impl bep::store::SecretStore for EveryItemStore {
    fn name(&self) -> &'static str {
        bep::store::NATIVE_STORE
    }
    fn set(&self, _: &str, _: &[u8], _: &std::path::Path) -> Result<(), bep::store::StoreError> {
        Err(every_item_store_writes_nothing("write"))
    }
    fn list(
        &self,
        _: &std::path::Path,
    ) -> Result<Vec<bep::store::ItemInfo>, bep::store::StoreError> {
        Err(every_item_store_writes_nothing("list"))
    }
    fn remove(&self, _: &str) -> Result<bool, bep::store::StoreError> {
        Err(every_item_store_writes_nothing("remove"))
    }
    fn holds(&self, _: &str) -> Result<bool, bep::store::StoreError> {
        Ok(true)
    }
}

fn every_item_store_writes_nothing(action: &'static str) -> bep::store::StoreError {
    bep::store::StoreError::Refused {
        store: bep::store::NATIVE_STORE,
        action,
        detail: "the preview reads no store item".to_owned(),
    }
}

#[cfg(test)]
fn accept_store_references(
    secrets: &boxes::core::bep::SecretGrants,
    network: boxes::NetworkMode,
    egress: Option<&boxes::EgressPolicy>,
    rules: &boxes::core::bep::StoreRules,
    can_ask: bool,
    ask: &mut dyn FnMut(&str) -> Result<bool, anyhow::Error>,
) -> Result<boxes::core::bep::StoreRules, anyhow::Error> {
    accept_store_references_in(
        secrets,
        network,
        egress,
        rules,
        can_ask,
        ask,
        &EveryItemStore,
        boxes::core::bep::SESSION_SECRETS_TABLE,
    )
}

/// The checks run in order. First every reference against the deny set and the egress. Then a
/// native-store reference is refused when `store` says this host cannot use it, so no rule is asked
/// for that could not help. Then a reference with no rule, a `deny` rule, or an `ask` rule without
/// `can_ask`. Then a native-store item that `store` does not hold. `ask` is called only when no
/// reference is refused, once per distinct item that an `ask` rule names.
#[allow(clippy::too_many_arguments)]
fn accept_store_references_in(
    secrets: &boxes::core::bep::SecretGrants,
    network: boxes::NetworkMode,
    egress: Option<&boxes::EgressPolicy>,
    rules: &boxes::core::bep::StoreRules,
    can_ask: bool,
    ask: &mut dyn FnMut(&str) -> Result<bool, anyhow::Error>,
    store: &dyn bep::store::SecretStore,
    table: &str,
) -> Result<boxes::core::bep::StoreRules, anyhow::Error> {
    use boxes::core::bep::{StoreConsent, check_store_references, store_consent, store_references};
    let module_hosts = crate::config::store_module_hosts();
    let deny = crate::config::store_deny_set(&module_hosts);
    let mut checked: Vec<String> = Vec::new();
    let outcome = (|| {
        if let Err(refused) = check_store_references(secrets, network, egress, rules, deny) {
            checked.extend(
                refused
                    .refusals
                    .iter()
                    .map(|refusal| format!("refused: {refusal}")),
            );
            return Err(anyhow::Error::from(refused));
        }
        // The proxy reads a native-store item from this host's store at
        // each request, so a store this host cannot use refuses the box now,
        // not its first request.
        if let Some(reference) = store_references(secrets)
            .find(|reference| reference.store == boxes::core::bep::NATIVE_STORE)
            && let Err(error) = store.check_available()
        {
            let item = reference.item();
            checked.push(format!("{item}: the host store cannot be used"));
            return Err(GrantNotDelivered::StoreUnavailable {
                grant: reference.grant.to_owned(),
                item,
                reason: error.to_string(),
                table: table.to_owned(),
            }
            .into());
        }
        // Every refusal that needs no answer comes first, so the person is
        // never asked about a creation that a later reference refuses.
        let mut to_ask: Vec<(String, Vec<String>, &boxes::core::bep::StoreRuleConfig)> = Vec::new();
        let mut allowed: Vec<(String, &str, &boxes::core::bep::StoreRuleConfig)> = Vec::new();
        for reference in store_references(secrets) {
            let item = reference.item();
            let grant = reference.grant.to_owned();
            let Some(rule) = reference.rule(rules) else {
                checked.push(format!("{item}: no rule"));
                return Err(GrantNotDelivered::NoStoreRule {
                    grant,
                    item,
                    table: table.to_owned(),
                }
                .into());
            };
            // The rule is used as written. A host it lacks is logged.
            let missing = if reference.store == boxes::core::bep::NATIVE_STORE {
                check_service_rule(&grant, reference.id, rule).inspect_err(|_| {
                    checked.push(format!("{item}: the rule differs from the service"));
                })?
            } else {
                Vec::new()
            };
            if !missing.is_empty() {
                tracing::warn!(
                    %item,
                    missing = %missing.join(", "),
                    "the rule for the service's item lacks authorities of the service"
                );
            }
            match store_consent(rule, can_ask) {
                StoreConsent::Allow => {}
                StoreConsent::Deny if rule.action == Some(boxes::core::bep::StoreAction::Ask) => {
                    checked.push(format!("{item}: denied, no terminal to ask"));
                    return Err(GrantNotDelivered::AskWithoutTerminal { grant, item }.into());
                }
                StoreConsent::Deny => {
                    checked.push(format!("{item}: denied by its rule"));
                    return Err(GrantNotDelivered::StoreReferenceDenied {
                        grant,
                        item,
                        table: table.to_owned(),
                    }
                    .into());
                }
                StoreConsent::Ask => match to_ask.iter_mut().find(|(seen, ..)| *seen == item) {
                    Some((_, grants, _)) => grants.push(grant),
                    None => to_ask.push((item.clone(), vec![grant], rule)),
                },
            }
            allowed.push((item, reference.id, rule));
        }
        // The proxy reads a native-store item at each request, so an item
        // the store does not hold refuses the box now, not its first
        // request. The lookup reads no value and shows no prompt. A store
        // that cannot tell refuses nothing here: the request still refuses.
        for reference in store_references(secrets)
            .filter(|reference| reference.store == boxes::core::bep::NATIVE_STORE)
        {
            match store.holds(reference.id) {
                Ok(true) => {}
                Ok(false) => {
                    let item = reference.item();
                    checked.push(format!("{item}: not stored"));
                    return Err(GrantNotDelivered::ItemNotStored {
                        grant: reference.grant.to_owned(),
                        item,
                        place: store.place(),
                        table: table.to_owned(),
                    }
                    .into());
                }
                Err(error) => tracing::debug!(
                    item = %reference.item(),
                    error = %error,
                    "the host store did not say whether it holds the item"
                ),
            }
        }
        for (item, grants, rule) in &to_ask {
            let authorities: Vec<String> = rule
                .authorities
                .iter()
                .map(|host| printable(host))
                .collect();
            let names: Vec<String> = grants.iter().map(|grant| printable(grant)).collect();
            let (subject, verbs) = if names.len() == 1 {
                (format!("The secret {}", names[0]), ("reads", "sends"))
            } else {
                (
                    format!("The secrets {}", names.join(", ")),
                    ("read", "send"),
                )
            };
            let question = format!(
                "{subject} {} the item {} from the host's secret store and {} it to {}. \
                 Allow it for this box?",
                verbs.0,
                printable(item),
                verbs.1,
                authorities.join(", ")
            );
            if !ask(&question)? {
                checked.push(format!("{item}: declined"));
                return Err(GrantNotDelivered::StoreReferenceDeclined {
                    grant: grants[0].clone(),
                    item: item.clone(),
                }
                .into());
            }
        }
        let mut accepted = boxes::core::bep::StoreRules::new();
        for (item, id, rule) in allowed {
            checked.push(format!("{item}: allowed"));
            accepted.insert(id.to_owned(), rule.clone());
        }
        Ok(accepted)
    })();
    tracing::info!(
        references = ?checked,
        accepted = outcome.is_ok(),
        "checked the box's store references"
    );
    outcome
}

/// `text` with each control character escaped, so a name from an
/// untrusted `minimal.toml` cannot move the cursor or fake a line in the
/// question the person answers.
fn printable(text: &str) -> String {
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

fn github_grant_names(secrets: &boxes::core::bep::SecretGrants) -> Vec<String> {
    secrets
        .iter()
        .filter(|(_, grant)| grant.is_github())
        .map(|(name, _)| name.clone())
        .collect()
}

/// The narrowing of each of the project's GitHub grants whose scopes name
/// repositories, by the grant's name. `secrets_table` is the
/// table a refusal names.
///
/// # Errors
///
/// When a grant's scopes are refused. A grant with no narrowing here is
/// minted for the whole sign-in, so refused scopes never read as none.
pub(crate) fn github_narrowings(
    secrets: &boxes::core::bep::SecretGrants,
    secrets_table: &str,
) -> Result<std::collections::BTreeMap<String, boxes::core::bep::Narrowing>, anyhow::Error> {
    let mut narrowings = std::collections::BTreeMap::new();
    for (name, grant) in secrets {
        match grant.narrowing() {
            Ok(Some(narrowing)) => {
                narrowings.insert(name.clone(), narrowing);
            }
            Ok(None) => {}
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "{}",
                    boxes::core::bep::BepRefusal::GitHubScopes {
                        grant: name.clone(),
                        table: secrets_table.to_owned(),
                        error,
                    }
                ));
            }
        }
    }
    Ok(narrowings)
}

/// The GitHub grants of a create, and the narrowing of each one whose
/// scopes name repositories.
pub(crate) type GitHubReach = (
    Vec<String>,
    std::collections::BTreeMap<String, boxes::core::bep::Narrowing>,
);

/// The GitHub grants and narrowings that the spec on `request` records,
/// for the mint to read. The spec is the one the daemon stores,
/// so the token minted from the result reaches what `min box spec` shows.
/// `checked` is what the checks and the credential approval read.
///
/// # Errors
///
/// [`GrantNotDelivered::GitHubReachChanged`] when the spec gives a GitHub
/// grant that `checked` lacks, lacks one that `checked` has, or gives one
/// another narrowing. Fails too on a spec whose `secrets` do not read.
pub(crate) fn stamped_github_reach(
    request: &minimald_rpc::CreateSessionRequest,
    checked: (
        &[String],
        &std::collections::BTreeMap<String, boxes::core::bep::Narrowing>,
    ),
) -> Result<GitHubReach, anyhow::Error> {
    let secrets = match request.spec.as_ref().and_then(|spec| spec.get("secrets")) {
        Some(secrets) => {
            // A store reference is no GitHub grant, and it holds the keys
            // that the client's store rules wrote, which no grant has.
            let mut brokered = secrets.clone();
            if let Some(entries) = brokered.as_object_mut() {
                entries.retain(|_, entry| {
                    entry.get("source").and_then(|source| source.as_str()) != Some("store")
                });
            }
            boxes::core::bep::deserialize_project_secrets(brokered)
                .context("Cannot read the secrets of the box spec")?
        }
        None => boxes::core::bep::SecretGrants::default(),
    };
    let changed = |grant: &String| GrantNotDelivered::GitHubReachChanged {
        grant: grant.clone(),
    };
    let (checked_grants, checked_narrowings) = checked;
    let grants = github_grant_names(&secrets);
    let mut narrowings = std::collections::BTreeMap::new();
    for grant in &grants {
        if !checked_grants.contains(grant) {
            return Err(changed(grant).into());
        }
        // Scopes that do not parse never read as the whole sign-in.
        let narrowing = secrets[grant].narrowing().map_err(|_| changed(grant))?;
        if narrowing.as_ref() != checked_narrowings.get(grant) {
            return Err(changed(grant).into());
        }
        if let Some(narrowing) = narrowing {
            narrowings.insert(grant.clone(), narrowing);
        }
    }
    if let Some(gone) = checked_grants.iter().find(|grant| !grants.contains(grant)) {
        return Err(changed(gone).into());
    }
    Ok((grants, narrowings))
}

/// Reads the item's metadata only, which carries no token and asks for nothing.
fn sign_in_held(keychain: &dyn bep::signin::Keychain) -> Result<bool, anyhow::Error> {
    keychain
        .metadata()
        .map(|held| held.is_some())
        .map_err(|error| crate::mint::MintError::SignIn(error).into())
}

/// A `none` box has no stance, and the activation refuses it a grant. A mode added later has none
/// until it says one.
fn proxy_stance(network: boxes::NetworkMode) -> Option<bep::boxes::Stance> {
    match network {
        boxes::NetworkMode::OwnIp => Some(bep::boxes::Stance::OwnIp),
        boxes::NetworkMode::HostNet => Some(bep::boxes::Stance::HostIp),
        _ => None,
    }
}

/// A socket file that a stopped `bep serve` left behind refuses the connection, so it does not
/// count.
pub(crate) fn proxy_present(
    identity: Option<&std::path::Path>,
    control: Option<&std::path::Path>,
) -> bool {
    identity.is_some_and(std::path::Path::exists)
        && control.is_some_and(|control| std::os::unix::net::UnixStream::connect(control).is_ok())
}

#[derive(Clone)]
pub(crate) struct ProxyHost {
    identity: Option<std::path::PathBuf>,
    control: Option<std::path::PathBuf>,
    keychain: std::sync::Arc<dyn bep::signin::Keychain + Send + Sync>,
    client_keys: std::sync::Arc<dyn crate::mint::ClientKeyStore + Send + Sync>,
}

impl ProxyHost {
    pub(crate) fn this_host() -> Self {
        Self {
            identity: crate::mint::identity_path(),
            control: crate::mint::control_path(),
            keychain: std::sync::Arc::new(bep::signin::HostKeychain),
            client_keys: std::sync::Arc::new(crate::mint::HostClientKeyStore),
        }
    }

    #[cfg(test)]
    pub(crate) fn at(
        identity: Option<std::path::PathBuf>,
        control: Option<std::path::PathBuf>,
    ) -> Self {
        Self {
            identity,
            control,
            keychain: std::sync::Arc::new(bep::signin::MemoryKeychain::default()),
            ..Self::this_host()
        }
    }

    #[cfg(test)]
    pub(crate) fn with_stores(
        identity: std::path::PathBuf,
        control: std::path::PathBuf,
        keychain: std::sync::Arc<dyn bep::signin::Keychain + Send + Sync>,
        client_keys: std::sync::Arc<dyn crate::mint::ClientKeyStore + Send + Sync>,
    ) -> Self {
        Self {
            identity: Some(identity),
            control: Some(control),
            keychain,
            client_keys,
        }
    }

    /// The proxy program is the one `min secret` names: `bep` beside the `minvmd` on PATH, unless
    /// MINVMD_BEP_BIN gives it.
    fn absence(&self, global: &GlobalArgs) -> Option<boxes::core::bep::ProxyAbsence> {
        let binary = bep::store::proxy_binary_on_path(
            std::env::var_os(bep::store::PROXY_BIN_ENV).as_deref(),
            std::env::var_os("PATH").as_deref(),
        );
        proxy_absence(
            self.identity.as_deref(),
            self.control.as_deref(),
            binary,
            proxy_log_path(global.minimal_dir.as_deref()),
        )
    }
}

/// A program that does not exist is not installed. One that exists and published nothing does not
/// answer. A relative `MINVMD_BEP_BIN` is its own cause, not a missing program.
pub(crate) fn proxy_absence(
    identity: Option<&std::path::Path>,
    control: Option<&std::path::Path>,
    binary: Result<std::path::PathBuf, bep::store::ProxyLookupError>,
    log: Option<std::path::PathBuf>,
) -> Option<boxes::core::bep::ProxyAbsence> {
    use bep::store::ProxyLookupError;
    use boxes::core::bep::ProxyAbsence;
    if proxy_present(identity, control) {
        return None;
    }
    let absence = match binary {
        // The text names the log only when the host daemon wrote it.
        Ok(path) if path.exists() => {
            let log = log.filter(|log| log.exists());
            let last_error = log
                .as_deref()
                .and_then(|log| crate::mint::last_error_line(log, control));
            ProxyAbsence::NotAnswering {
                path,
                log,
                last_error,
            }
        }
        Ok(path) => ProxyAbsence::NotInstalled { path: Some(path) },
        Err(ProxyLookupError::RelativeEnv(path)) => ProxyAbsence::RelativePath { path },
        Err(ProxyLookupError::NoMinvmd) => ProxyAbsence::NotInstalled { path: None },
    };
    tracing::debug!(?absence, "no node-local proxy serves boxes");
    Some(absence)
}

pub(crate) fn proxy_log_path(minimal_dir: Option<&std::path::Path>) -> Option<std::path::PathBuf> {
    minimal_client::resolve_host_dir(minimal_dir, true)
        .ok()
        .map(|dir| dir.join("bep.log"))
}

/// Where no node-local proxy serves boxes, a GitHub grant is refused with
/// `gatehouse_unenrolled_node`. Only on a host that has one is a grant with no held sign-in refused
/// with `github_sign_in_required`. Nothing asks for a sign-in.
pub(crate) fn check_github_grants(
    secrets: &boxes::core::bep::SecretGrants,
    proxy_absence: Option<boxes::core::bep::ProxyAbsence>,
    keychain: &dyn bep::signin::Keychain,
    table: &str,
) -> Result<Vec<String>, anyhow::Error> {
    let grants = github_grant_names(secrets);
    if grants.is_empty() {
        return Ok(grants);
    }
    // Each grant's name becomes a variable in the box's environment, so a name that is not one is
    // refused before anything is created. A secret name keeps the capital-letter rule, which the
    // lower-case names that `env_vars` accepts do not cover.
    if let Some(grant) = grants.iter().find(|grant| !is_secret_variable_name(grant)) {
        return Err(GrantNotDelivered::InvalidName {
            grant: grant.clone(),
        }
        .into());
    }
    boxes::core::bep::require_proxy(secrets, proxy_absence, Some(table))?;
    let signed_in = sign_in_held(keychain)?;
    boxes::core::bep::require_sign_in(secrets, signed_in)?;
    Ok(grants)
}

/// A native host and a daemon that predates box ids give no id, and no proxy serves those boxes. A
/// grant there is refused with `gatehouse_unenrolled_node`, and never resolves to nothing.
#[cfg(test)]
pub(crate) fn grant_box_facts(
    grants: &[String],
    box_id: Option<String>,
    network: boxes::NetworkMode,
) -> Result<Option<(String, bep::boxes::Stance)>, boxes::core::bep::ActivationRefused> {
    proxy_box_facts(
        grants,
        &[],
        box_id,
        network,
        boxes::core::bep::SESSION_SECRETS_TABLE,
    )
}

fn proxy_box_facts(
    github_grants: &[String],
    stores: &[crate::mint::StoreGrant],
    box_id: Option<String>,
    network: boxes::NetworkMode,
    table: &str,
) -> Result<Option<(String, bep::boxes::Stance)>, boxes::core::bep::ActivationRefused> {
    let grants = proxy_grant_names(github_grants, stores);
    if grants.is_empty() {
        return Ok(None);
    }
    match (box_id, proxy_stance(network)) {
        (Some(box_id), Some(stance)) => Ok(Some((box_id, stance))),
        _ => Err(boxes::core::bep::unenrolled_node(
            grants,
            !stores.is_empty(),
            boxes::core::bep::ProxyAbsence::NotServed,
            Some(table.to_owned()),
        )),
    }
}

/// An identity that carries no root certificate, one that is not a PEM certificate, or one whose
/// subject key is not the published root key is refused, so no grant box trusts a stale or foreign
/// root.
#[cfg(test)]
pub(crate) fn grant_root_certificate(
    identity: &bep::publish::Identity,
) -> Result<String, anyhow::Error> {
    root_certificate_for(identity, false)
}

fn root_certificate_for(
    identity: &bep::publish::Identity,
    stored: bool,
) -> Result<String, anyhow::Error> {
    let refuse = || no_root_certificate(stored);
    let der = identity.root_certificate_der().map_err(|error| {
        tracing::debug!(%error, "the published identity carries no usable root certificate");
        refuse()
    })?;
    let root = identity
        .key(bep::keys::Role::Root)
        .map_err(|error| {
            tracing::debug!(%error, "the published identity carries no usable root key");
            refuse()
        })?
        .to_sec1_bytes();
    if !certificate_carries_key(&der, &root) {
        tracing::debug!("the published root certificate does not carry the published root key");
        return Err(refuse());
    }
    identity.root_certificate.clone().ok_or_else(refuse)
}

/// Whether `der`, a DER X.509 certificate, carries `point`, an uncompressed
/// SEC1 P-256 point, as its subject public key. It reads only the
/// structure up to the SubjectPublicKeyInfo. The name constraints and the
/// signature are the proxy's to issue and the box's TLS stack to check.
fn certificate_carries_key(der: &[u8], point: &[u8]) -> bool {
    // AlgorithmIdentifier content: id-ecPublicKey, prime256v1.
    const P256_ALGORITHM: &[u8] = &[
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
        0x3d, 0x03, 0x01, 0x07,
    ];
    let spki = (|| {
        let (certificate, _) = der_element(der, 0x30)?;
        let (tbs, _) = der_element(certificate, 0x30)?;
        // The version is explicit and optional.
        let mut fields = der_element(tbs, 0xa0).map_or(tbs, |(_, rest)| rest);
        // serialNumber, signature, issuer, validity, subject.
        for tag in [0x02, 0x30, 0x30, 0x30, 0x30] {
            fields = der_element(fields, tag)?.1;
        }
        der_element(fields, 0x30).map(|(spki, _)| spki)
    })();
    let Some(spki) = spki else {
        return false;
    };
    let Some((algorithm, rest)) = der_element(spki, 0x30) else {
        return false;
    };
    let Some((key, rest)) = der_element(rest, 0x03) else {
        return false;
    };
    algorithm == P256_ALGORITHM && rest.is_empty() && key.split_first() == Some((&0, point))
}

/// The content of the DER element at the start of `input` when its tag is
/// `tag`, and the bytes after it.
fn der_element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, input) = input.split_first()?;
    if found != tag {
        return None;
    }
    let (&first, input) = input.split_first()?;
    let (len, input) = if first < 0x80 {
        (usize::from(first), input)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || input.len() < count {
            return None;
        }
        let (bytes, input) = input.split_at(count);
        let len = bytes
            .iter()
            .fold(0usize, |len, &byte| (len << 8) | usize::from(byte));
        (len, input)
    };
    (input.len() >= len).then(|| input.split_at(len))
}

fn no_root_certificate(stored: bool) -> anyhow::Error {
    let declares = if stored {
        "a secret from the host's secret store"
    } else {
        "a GitHub grant"
    };
    anyhow::anyhow!(
        "Cannot start the box: it declares {declares}, and the Box Egress Proxy has \
         published no root certificate for the box to trust. Run `bep` to publish it, then \
         create the box again."
    )
}

pub(crate) struct MintedGrants {
    pub minted: Vec<crate::mint::Minted>,
    /// The proxy's root certificate, PEM.
    pub root_certificate: Option<String>,
    pub registration: Option<crate::mint::ProxyRegistration>,
}

#[cfg(test)]
pub(crate) fn hand_grants(
    request: &mut minimald_rpc::CreateSessionRequest,
    grants: &[String],
    minted: &[crate::mint::Minted],
    root_certificate: Option<String>,
) -> Result<(), anyhow::Error> {
    hand_minted(request, grants, false, minted, root_certificate)
}

fn hand_minted(
    request: &mut minimald_rpc::CreateSessionRequest,
    grants: &[String],
    stored: bool,
    minted: &[crate::mint::Minted],
    root_certificate: Option<String>,
) -> Result<(), anyhow::Error> {
    let deliveries = sealed_deliveries(grants, minted)?;
    let root_certificate = if grants.is_empty() {
        None
    } else {
        // A grant box with no root is refused before the mint, and this
        // keeps the refusal on every path to the request.
        Some(root_certificate.ok_or_else(|| no_root_certificate(stored))?)
    };
    request.config.sealed_deliveries = deliveries;
    request.config.root_certificate = root_certificate;
    Ok(())
}

/// The listener of the proxy that the VM host starts, beside its `bep.log`. That VM host's minvmd
/// names the same path as the owner of its live box list, so only its list drops the box's kept
/// registration after a restart.
fn proxy_owner(proxy_log: Option<&std::path::Path>) -> Option<String> {
    proxy_log.and_then(std::path::Path::parent).map(|dir| {
        dir.join(paths::BEP_LISTENER_FILE)
            .to_string_lossy()
            .into_owned()
    })
}

/// Registers the box's declared egress and stance with the Box Egress Proxy, mints a sign-in
/// reference for each GitHub grant, and mints and seals a store handle for each of `stores`. A box
/// with store references only registers with no sign-in. It blocks on the control socket, so the
/// activation runs it on a blocking thread. The registration it gives forgets the box at the proxy
/// when it is dropped before the creation finishes.
#[allow(clippy::too_many_arguments)]
fn mint_grants(
    grants: Vec<String>,
    narrowings: std::collections::BTreeMap<String, boxes::core::bep::Narrowing>,
    stores: &[crate::mint::StoreGrant],
    config_dir: Option<&std::path::Path>,
    box_id: Option<String>,
    egress: Vec<String>,
    network: boxes::NetworkMode,
    proxy_log: Option<&std::path::Path>,
    proxy: &ProxyHost,
) -> Result<MintedGrants, anyhow::Error> {
    use crate::mint::{
        ControlClient, GrantBox, MintError, ProxyRegistration, StoreOnlyMintError,
        local_client_key_at, mint_and_register, mint_store_members,
    };
    // `activate_box` runs this check with the entry's own table before it
    // mints, so the default table names the grants of a dashboard create.
    let Some((box_id, stance)) = proxy_box_facts(
        &grants,
        stores,
        box_id,
        network,
        boxes::core::bep::SESSION_SECRETS_TABLE,
    )?
    else {
        return Ok(MintedGrants {
            minted: Vec::new(),
            root_certificate: None,
            registration: None,
        });
    };
    let stored = grants.is_empty();
    let declares = if stored {
        "a secret from the host's secret store"
    } else {
        "a GitHub grant"
    };
    // A box with store references only is told about its secrets, not
    // about a GitHub grant it does not declare. A proxy that does not
    // answer is named with its log and that log's last error.
    let mint_error = |error: MintError| -> anyhow::Error {
        let error = error.with_proxy_log(proxy_log);
        if stored {
            StoreOnlyMintError(error).into()
        } else {
            error.into()
        }
    };
    let (Some(identity_path), Some(control_path)) = (proxy.identity.clone(), proxy.control.clone())
    else {
        bail!(
            "Cannot start the box: it declares {declares}, and no home directory was found, \
             which holds the Box Egress Proxy's keys."
        );
    };
    let identity = bep::publish::Identity::read(&identity_path).map_err(|error| {
        mint_error(MintError::Identity {
            path: identity_path.clone(),
            error,
        })
    })?;
    // Refused before the box registers, so a refusal leaves nothing at the proxy.
    let root_certificate = root_certificate_for(&identity, stored)?;
    let mut control = ControlClient::connect(&control_path).map_err(mint_error)?;
    // Every creation signs under the client's one kept key, so the proxy holds one registration for
    // this client, not one for each box. A key the keychain refuses this program is replaced here,
    // and the mint registers the replacement before any handle leaves this process.
    let key = local_client_key_at(&*proxy.client_keys, &control_path).map_err(mint_error)?;
    // A clock before the epoch gives no issue time, so the mint stops
    // rather than signing handles issued at zero.
    let Ok(since) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        bail!(
            "Cannot start the box: it declares {declares}, and the system clock reads a \
             time before 1970. Set the system clock, then create the box again."
        );
    };
    let now = since.as_secs();
    let owner = proxy_owner(proxy_log);
    let mut minted = if grants.is_empty() {
        // A box with store references only needs no sign-in: it registers
        // its egress and stance here, as the GitHub mint does.
        let box_hex = crate::mint::box_id_hex(&box_id).map_err(mint_error)?;
        if let Err(error) = control.register_box(&box_hex, &egress, stance, owner.as_deref()) {
            if !matches!(error, MintError::NotRunning { .. }) {
                drop(ProxyRegistration::new(control_path.clone(), &box_id).map_err(mint_error)?);
            }
            return Err(mint_error(error));
        }
        Vec::new()
    } else {
        let grant_box = GrantBox {
            box_id: box_id.clone(),
            grants,
            narrowings,
            egress,
            stance,
            owner,
        };
        mint_and_register(
            &*proxy.keychain,
            &identity,
            &identity_path,
            &mut control,
            &key,
            &grant_box,
            now,
        )?
    };
    // Held from here, so a failed store mint forgets the box at the proxy.
    let registration = ProxyRegistration::new(control_path, &box_id).map_err(mint_error)?;
    // One store handle for each accepted rule, sealed as a `store` member under the grant's variable.
    minted.extend(
        mint_store_members(
            &identity,
            &identity_path,
            &mut control,
            &key,
            &box_id,
            stores,
            config_dir,
            now,
        )
        .map_err(mint_error)?,
    );
    Ok(MintedGrants {
        minted,
        root_certificate: Some(root_certificate),
        registration: Some(registration),
    })
}

fn proxy_grant_names(
    github_grants: &[String],
    store_grants: &[crate::mint::StoreGrant],
) -> Vec<String> {
    github_grants
        .iter()
        .cloned()
        .chain(store_grants.iter().map(|store| store.grant.clone()))
        .collect()
}

/// A reference with no accepted rule, or with a rule that has no single injection form, is refused
/// by name, so a box never starts with that grant's variable empty.
fn store_grants(
    secrets: &boxes::core::bep::SecretGrants,
    accepted: &boxes::core::bep::StoreRules,
) -> Result<Vec<crate::mint::StoreGrant>, anyhow::Error> {
    boxes::core::bep::store_references(secrets)
        .map(|reference| {
            reference
                .rule(accepted)
                .and_then(|rule| bep::handle::StoreRule::from_config(reference.id, rule))
                .map(|rule| crate::mint::StoreGrant {
                    grant: reference.grant.to_owned(),
                    rule,
                })
                .ok_or_else(|| {
                    GrantNotDelivered::NotSealed {
                        grant: reference.grant.to_owned(),
                    }
                    .into()
                })
        })
        .collect()
}

/// A box whose egress admits every name lists none, so a GitHub
/// grant registers the module's hosts for it, and each store grant registers
/// its rule's authorities, or the proxy would refuse them.
/// A store authority keeps its port, since the proxy reads a bare host as
/// port 443 and compares the whole authority.
fn proxy_egress(
    egress: Option<&boxes::EgressPolicy>,
    network: boxes::NetworkMode,
    github_grant: bool,
    store_grants: &[crate::mint::StoreGrant],
) -> Vec<String> {
    if !boxes::core::bep::egress_admits_every_name(network, egress) {
        return egress
            .and_then(|egress| egress.allow_dns_hosts.clone())
            .unwrap_or_default();
    }
    let github = bep::module::GITHUB
        .hosts
        .iter()
        .filter(|_| github_grant)
        .map(|authority| authority.host.to_string());
    let stores = store_grants
        .iter()
        .flat_map(|store| store.rule.authorities.iter())
        .map(|authority| authority.to_ascii_lowercase());
    let mut hosts: Vec<String> = Vec::new();
    for host in github.chain(stores) {
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

/// `config_dir` is the `min --config-dir` override, which the store mint checks `bep serve` agrees
/// with. No box exists yet, so a failure only withdraws the row the box's registration bought.
/// `box_name` is the name that row was registered under, and a box with no `--name` has none on the
/// request. `proxy_log` is the proxy's `bep.log`, which the refusal names when the proxy does not
/// answer.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn mint_into_request(
    request: &mut minimald_rpc::CreateSessionRequest,
    box_name: Option<&str>,
    registered_id: Option<minimald_rpc::BoxId>,
    github_grants: &[String],
    github_narrowings: &std::collections::BTreeMap<String, boxes::core::bep::Narrowing>,
    store_grants: &[crate::mint::StoreGrant],
    config_dir: Option<std::path::PathBuf>,
    control_sock: Option<std::path::PathBuf>,
    proxy_log: Option<std::path::PathBuf>,
    proxy: &ProxyHost,
) -> Result<Option<crate::mint::ProxyRegistration>, anyhow::Error> {
    let proxy = proxy.clone();
    let grants = github_grants.to_vec();
    let narrowings = github_narrowings.clone();
    let stores = store_grants.to_vec();
    let delivered = proxy_grant_names(github_grants, store_grants);
    let stored = github_grants.is_empty();
    let box_id = registered_id.map(|box_id| box_id.to_string());
    let network = request.config.network;
    let egress = proxy_egress(
        request.config.policy.egress.as_ref(),
        network,
        !github_grants.is_empty(),
        store_grants,
    );
    // The mint blocks on the proxy's control socket and the host keychain,
    // so it runs off the runtime's workers.
    let minted = tokio::task::spawn_blocking(move || {
        mint_grants(
            grants,
            narrowings,
            &stores,
            config_dir.as_deref(),
            box_id,
            egress,
            network,
            proxy_log.as_deref(),
            &proxy,
        )
    })
    .await
    .map_err(anyhow::Error::from)
    .and_then(|minted| minted)
    .and_then(|minted| {
        hand_minted(
            request,
            &delivered,
            stored,
            &minted.minted,
            minted.root_certificate,
        )?;
        Ok(minted.registration)
    });
    match minted {
        Ok(registration) => Ok(registration),
        Err(error) => {
            withdraw_box_row(
                control_sock,
                box_name,
                request.config.box_addresses,
                registered_id,
            )
            .await;
            Err(error)
        }
    }
}

/// A grant the mint gave no sealed value is refused by name, so a box never starts with that
/// grant's variable empty.
fn sealed_deliveries(
    grants: &[String],
    minted: &[crate::mint::Minted],
) -> Result<Vec<boxes::SealedDelivery>, anyhow::Error> {
    grants
        .iter()
        .map(|grant| {
            let Some(minted) = minted.iter().find(|minted| &minted.grant == grant) else {
                return Err(GrantNotDelivered::NotSealed {
                    grant: grant.clone(),
                }
                .into());
            };
            Ok(boxes::SealedDelivery {
                variable: grant.clone(),
                sealed: minted.sealed.to_string(),
            })
        })
        .collect()
}

/// Each step runs inside its own `activation_step` span, so a log read under `RUST_LOG=info` shows
/// where an activation spent its time and which step ended it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActivationStep {
    /// The flags alone: ingress and egress declarations and the project path.
    CheckArguments,
    /// The daemon is started before the project check, for a box that
    /// would get the GitHub sign-in while no proxy answers.
    StartDaemonForSignIn,
    /// The project file's grants, refused before anything is created.
    CheckProject,
    StartDaemon,
    ResolveLoadouts,
    /// The upload root and whether the upload is skipped.
    PlanUpload,
    ConnectDaemon,
    RegisterBox,
    MintGrants,
    CreateSession,
    /// The session-start lines printed once the session exists.
    ReportStart,
    UploadFiles,
    ComposeLoadout,
    PrepareBuildBoxes,
    Finalize,
    HoldName,
}

impl ActivationStep {
    #[cfg(test)]
    pub(crate) const ORDER: [Self; 16] = [
        Self::CheckArguments,
        Self::StartDaemonForSignIn,
        Self::CheckProject,
        Self::StartDaemon,
        Self::ResolveLoadouts,
        Self::PlanUpload,
        Self::ConnectDaemon,
        Self::RegisterBox,
        Self::MintGrants,
        Self::CreateSession,
        Self::ReportStart,
        Self::UploadFiles,
        Self::ComposeLoadout,
        Self::PrepareBuildBoxes,
        Self::Finalize,
        Self::HoldName,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::CheckArguments => "check_arguments",
            Self::StartDaemonForSignIn => "start_daemon_for_sign_in",
            Self::CheckProject => "check_project",
            Self::StartDaemon => "start_daemon",
            Self::ResolveLoadouts => "resolve_loadouts",
            Self::PlanUpload => "plan_upload",
            Self::ConnectDaemon => "connect_daemon",
            Self::RegisterBox => "register_box",
            Self::CreateSession => "create_session",
            Self::MintGrants => "mint_grants",
            Self::ReportStart => "report_start",
            Self::UploadFiles => "upload_files",
            Self::ComposeLoadout => "compose_loadout",
            Self::PrepareBuildBoxes => "prepare_build_boxes",
            Self::Finalize => "finalize",
            Self::HoldName => "hold_name",
        }
    }

    /// A failure is logged with the step's name and returned unchanged, so the error the person
    /// sees and the exit code `main.rs` downcasts it to stay the step's own.
    pub(crate) async fn run<T>(
        self,
        work: impl std::future::Future<Output = Result<T, anyhow::Error>>,
    ) -> Result<T, anyhow::Error> {
        use tracing::Instrument as _;
        let span = tracing::info_span!(
            "activation_step",
            step = self.name(),
            otel.status_code = tracing::field::Empty,
            otel.status_description = tracing::field::Empty
        );
        let result = work.instrument(span.clone()).await;
        if let Err(error) = &result {
            // The status, so a trace query for failed steps finds them, and
            // its message, so the query reads why without the event;
            // the event stays at INFO, since a
            // failed step is often expected. A daemon reply that did not
            // decode is named, never quoted, in the status.
            span.record("otel.status_code", "ERROR");
            span.record(
                "otel.status_description",
                minimal_client::span_status_description(error).as_str(),
            );
            // The event is exported as a log record, so it takes the same
            // text as the status: a reply that did not decode is not quoted.
            span.in_scope(|| {
                tracing::info!(
                    step = self.name(),
                    error = %minimal_client::span_status_description(error),
                    "activation step failed"
                );
            });
        }
        result
    }
}

pub(crate) fn set_project_root(
    request: &mut minimald_rpc::CreateSessionRequest,
    root: camino::Utf8PathBuf,
) -> Result<(), anyhow::Error> {
    request.config.project_root =
        Some(paths::HostAbsPath::try_new(root).context("Invalid project root")?);
    Ok(())
}

pub(crate) fn spec_flags(request: &minimald_rpc::CreateSessionRequest) -> mfile::spec::SpecFlags {
    mfile::spec::SpecFlags {
        network: request.config.network,
        policy: request.config.policy.clone(),
        hooks_enabled: request.config.hooks_enabled,
    }
}

pub(crate) fn put_spec(
    request: &mut minimald_rpc::CreateSessionRequest,
    spec: &mfile::spec::BoxSpec,
) -> Result<(), anyhow::Error> {
    request.spec = Some(serde_json_lenient::to_value(spec).context("Cannot encode the box spec")?);
    // The daemon destroys a box with this mark at its restart until the
    // box's entrypoint starts, so a box that only its creator
    // starts does not outlive a creator that is gone.
    request.config.ends_with_run = SpecIo::of(spec).entrypoint_needs_its_creator();
    stamp_client_projection_digest(request, spec);
    Ok(())
}

/// The [`SpecIo`] of the spec on `request`.
///
/// # Errors
///
/// Fails if the request has no spec, or one that does not read.
fn request_spec_io(request: &minimald_rpc::CreateSessionRequest) -> anyhow::Result<SpecIo> {
    let spec = request.spec.clone().context("the create carries no spec")?;
    let spec: mfile::spec::BoxSpec =
        serde_json_lenient::from_value(spec).context("Cannot read the box spec")?;
    Ok(SpecIo::of(&spec))
}

/// Each store reference in `expanded` already carries the `authorities` and `inject` that the
/// client's store rules wrote, so the digest binds the secret grants, and the daemon reads the same
/// grants from the spec it receives.
pub(crate) fn put_expanded_spec(
    request: &mut minimald_rpc::CreateSessionRequest,
    spec: &mfile::spec::BoxSpec,
    expanded: &toml::Table,
) -> Result<(), anyhow::Error> {
    let mut spec = spec.clone();
    take_expanded_sections(&mut spec, expanded);
    // An intermediate CA whose issuer the box does not trust is sent as
    // the person listed it, with a warning.
    crate::trusted_cas::print_unanchored_warnings(&crate::trusted_cas::spec_pems(expanded));
    put_spec(request, &spec)
}

const KEPT_EXPANDED_SECTIONS: [&str; 3] = ["secrets", "env_vars", "attachments"];

/// The expanded `trusted_cas`, one canonical certificate to an item, goes on the spec's own list.
/// The client never sends `infrastructure_cas`: only the box's provider adds those.
pub(crate) fn take_expanded_sections(spec: &mut mfile::spec::BoxSpec, expanded: &toml::Table) {
    spec.trusted_cas = mfile::expand::trusted_ca_pems(expanded).map(|pems| {
        pems.into_iter()
            .map(|pem| mfile::spec::SpecCa { pem })
            .collect()
    });
    spec.infrastructure_cas = None;
    for key in KEPT_EXPANDED_SECTIONS {
        match expanded.get(key) {
            Some(section) => {
                spec.kept_keys
                    .insert(key.to_owned(), mfile::spec::StoredExport(section.clone()));
            }
            None => {
                spec.kept_keys.remove(key);
            }
        }
    }
    // Counts only: `env_vars` carries loadout variable values.
    let count = |key: &str| match expanded.get(key) {
        Some(toml::Value::Table(table)) => table.len(),
        Some(toml::Value::Array(list)) => list.len(),
        Some(_) => 1,
        None => 0,
    };
    tracing::debug!(
        entry = %spec.entry,
        secrets = count("secrets"),
        env_vars = count("env_vars"),
        attachments = count("attachments"),
        "put the expanded spec's secrets, env_vars and attachments on the box spec"
    );
}

/// `spec` is the typed spec that [`put_spec`] also sends as JSON. The client projects it as a TOML
/// table and the daemon projects the JSON it receives. Both conversions drop a null and refuse an
/// integer that TOML cannot hold, so for an unchanged spec the two digests are equal. They differ
/// only when the sent JSON no longer matches `spec`, and the daemon then refuses the create. A spec
/// that [`put_expanded_spec`] built carries the expanded `[secrets]`, so the digest covers the box's
/// secret grants and store rules. A spec that does not project carries no client digest, and the
/// daemon stores none.
pub(crate) fn stamp_client_projection_digest(
    request: &mut minimald_rpc::CreateSessionRequest,
    spec: &mfile::spec::BoxSpec,
) {
    request
        .config
        .attrs
        .remove(minimald_rpc::CLIENT_PROJECTION_DIGEST_ATTR);
    let table = match toml::Table::try_from(spec) {
        Ok(table) => table,
        Err(error) => {
            tracing::warn!(
                %error,
                "computed no projection digest for the box spec; the create carries none"
            );
            return;
        }
    };
    let Some(facts) = mfile::projection::TypeFacts::of_spec(&table) else {
        tracing::warn!(
            "computed no projection digest for the box spec: it does not name its type's \
             built-in root; the create carries none"
        );
        return;
    };
    let digest = mfile::projection::project(&table, &facts).digest();
    tracing::info!(
        client_projection_digest = %digest,
        "computed the box spec's projection digest"
    );
    request.config.set_client_projection_digest(digest);
}

/// A flag value adds after the names the entry declares, and a name the list already holds is not
/// added again. The daemon stores the list and does not enforce it. Fails when `names` is not empty
/// and the request carries no spec, so a name is never dropped without a word.
pub(crate) fn add_vpn_network_names(
    request: &mut minimald_rpc::CreateSessionRequest,
    names: &[String],
) -> Result<(), anyhow::Error> {
    use serde_json_lenient::Value;
    if names.is_empty() {
        return Ok(());
    }
    let Some(spec) = request.spec.as_mut() else {
        anyhow::bail!(
            "Cannot use --vpn-network-names here: this box does not store a `[network]` \
             section. Run the command again without --vpn-network-names."
        );
    };
    let network = spec
        .as_object_mut()
        .context("The box spec is not a table")?
        .entry("network")
        .or_insert_with(|| Value::Object(serde_json_lenient::Map::new()))
        .as_object_mut()
        .context("The box spec's network is not a table")?;
    let list = network
        .entry("vpn_network_names")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .context("The box spec's network.vpn_network_names is not a list")?;
    for name in names {
        let value = Value::String(name.clone());
        if !list.contains(&value) {
            list.push(value);
        }
    }
    // `network.vpn_network_names` is outside the projection, so the client digest that `put_spec`
    // set stays the digest of this spec.
    Ok(())
}

/// The name the daemon gives the box `request` creates, when the create is not a fresh instance:
/// the request's name, else the name the daemon derives from the request's project name and the
/// spec's entry ([`boxes::box_name::create_derived_name`]). The VM host row and the box then carry
/// one name.
pub(crate) fn created_box_name(request: &minimald_rpc::CreateSessionRequest) -> Option<String> {
    if let Some(name) = request.config.name.clone() {
        return Some(name);
    }
    let root = request
        .config
        .project_root
        .as_ref()
        .unwrap_or(&request.config.project_path);
    let project = boxes::box_name::request_project_name(
        request.config.project_name.as_deref(),
        Some(root.as_str()),
    );
    Some(boxes::box_name::create_derived_name(
        &project,
        request.spec.as_ref(),
        None,
    ))
}

/// A fresh instance, and a create that sends no written name, get a key, because the daemon names
/// those boxes `<base>` or `<base>-<n>` only after the registration. No box name can spell `~`, so
/// the key never meets a box's name, and two creates of one entry register at once. `None` for a
/// create with a written name, or for a box that is not a `host_ip` grant box: those register under
/// [`created_box_name`].
pub(crate) fn host_ip_registration_key(
    request: &minimald_rpc::CreateSessionRequest,
    base: Option<&str>,
) -> Result<Option<String>, anyhow::Error> {
    let grant_box = matches!(request.config.network, boxes::NetworkMode::HostNet)
        && request.config.box_addresses.is_none()
        && request.config.policy.credentialed_upstream.is_some();
    // A create with no written name gets a derived name, and the daemon
    // gives a taken derived name `<base>-<n>` in place of a refusal.
    let named_by_daemon = request.fresh_instance || request.config.name.is_none();
    let Some(base) = base.filter(|_| named_by_daemon && grant_box) else {
        return Ok(None);
    };
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| anyhow::anyhow!("Cannot make a registration key for the box: {error}"))?;
    Ok(Some(format!("{base}~{}", hex::encode(bytes))))
}

/// The name the daemon gave box `id`, read off its record. `None` when the
/// read fails or the box has no name: the caller keeps the name it had.
pub(crate) async fn daemon_box_name(
    client: &mut minimal_client::Client,
    id: boxes::SessionId,
) -> Option<String> {
    match client
        .oneshot_rpc::<minimald_rpc::GetSessionRecord>(minimald_rpc::GetSessionRecordRequest::Id(
            id,
        ))
        .await
    {
        Ok(reply) => reply.record.and_then(|record| record.name),
        Err(error) => {
            tracing::warn!(session_id = %id, %error, "could not read the name the daemon gave the box");
            None
        }
    }
}

pub(crate) fn create_refusal(
    error: String,
    code: Option<String>,
    exit_code: Option<u8>,
    hint: Option<String>,
) -> anyhow::Error {
    if let Some(refusal) = minimal_client::box_name::held_name_refusal(&error) {
        tracing::info!(
            name = %refusal.name,
            holder = ?refusal.holder,
            holder_shown = refusal.holder_name.is_some(),
            exit_code = minimald_rpc::HeldNameRefusal::EXIT_CODE,
            "the create was refused: another box has the name"
        );
        return anyhow::Error::new(refusal);
    }
    // A `--name` that breaks a naming rule is a usage error, exit 2. The text decides it, so a
    // daemon that sends no exit code, or sends 3, ends the same way.
    let name_rule = boxes::box_name::NameRuleRefusal::is_text(&error)
        || error.starts_with("invalid box name: ");
    let exit_code = if name_rule {
        Some(minimald_rpc::NAME_RULE_EXIT_CODE)
    } else {
        exit_code
    };
    match exit_code {
        Some(exit_code) => {
            tracing::info!(
                code = code.as_deref().unwrap_or(""),
                exit_code,
                "the create was refused by the daemon with an exit code"
            );
            anyhow::Error::new(DaemonCreateRefusal {
                message: error,
                code,
                exit_code,
                hint: hint.unwrap_or_default(),
            })
        }
        None => anyhow::anyhow!("{error}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonCreateRefusal {
    pub message: String,
    pub code: Option<String>,
    pub exit_code: u8,
    /// The next step alone, for the `-o json` hint. Empty when the daemon sent none.
    pub hint: String,
}

impl std::fmt::Display for DaemonCreateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DaemonCreateRefusal {}

impl DaemonCreateRefusal {
    /// The person's text for a written name that breaks a naming rule, or for a refused task allow
    /// list. `None` for any other refusal, which prints its `Display`.
    pub(crate) fn problem(&self) -> Option<crate::human_output::Problem> {
        name_rule_problem(&self.message).or_else(|| task_allow_list_problem(&self.message))
    }
}

/// The start of the host's refusal of a `host_ip` box whose allow lists it cannot enforce.
const HOST_IP_ALLOW_LIST_LEAD: &str =
    "with --network host_ip this machine can only block all network access";

/// The host's own text names `--network own_ip`, which a task cannot take on a VM host, so it would
/// send the person in a circle. `None` for any other refusal, or a run that is not a task run on a
/// VM host.
pub(crate) fn task_allow_list_problem(text: &str) -> Option<crate::human_output::Problem> {
    if !text.starts_with(HOST_IP_ALLOW_LIST_LEAD) {
        return None;
    }
    let task = crate::human_errors::task_run_on_vm_host()?;
    let shown = printable(&task);
    Some(
        crate::human_output::Problem::new(format!(
            "{shown} can't run with its allow list on this VM host yet."
        ))
        .with_detail([
            "  Allow lists need network mode own_ip, and tasks can't use it on a".to_owned(),
            "  VM host yet. Remove the task's allow lists from minimal.toml to run".to_owned(),
            "  it with full network access.".to_owned(),
        ])
        .then(
            format!("min task run --deny-all-egress {}", shell_word(&task)),
            "run with no network access",
        ),
    )
}

pub(crate) fn name_rule_problem(text: &str) -> Option<crate::human_output::Problem> {
    use boxes::box_name::{NameRule, NameRuleRefusal};
    let rest = text.strip_prefix(NameRuleRefusal::LEAD)?;
    let (escaped, _) = rest.split_once("`: ")?;
    // The refusal escapes the name, so it holds no control character; it
    // is printed as the refusal gave it.
    let name = printable(escaped);
    let rule = boxes::box_name::check_written_name(escaped)
        .err()
        .map_or(NameRule::NotDnsLabel, |refusal| refusal.rule);
    let message = match rule {
        NameRule::NotDnsLabel => {
            let keeps = boxes::box_name::project_name_from_dir_bytes(escaped.as_bytes());
            let example = if keeps == boxes::box_name::NO_PROJECT_NAME {
                String::new()
            } else {
                format!(", such as {keeps}")
            };
            format!(
                "{name} can't be a box name. Use letters, digits and -, up to {max} \
                 characters{example}.",
                max = boxes::box_name::BOX_NAME_MAX,
            )
        }
        NameRule::Reserved(reserved) => {
            format!("{name} can't be a box name: the name {reserved} is reserved.")
        }
        NameRule::BoxIdForm => {
            format!("{name} can't be a box name: it has the form of a box id.")
        }
    };
    Some(crate::human_output::Problem::new(message))
}

/// The id, name and state word of the box that holds `held`, read from
/// the daemon by name. `None` when the read fails or finds no box.
async fn held_name_holder(
    client: &mut minimal_client::Client,
    held: &str,
) -> Option<(boxes::SessionId, Option<String>, Option<String>)> {
    match client
        .oneshot_rpc::<minimald_rpc::GetSessionRecord>(minimald_rpc::GetSessionRecordRequest::Name(
            held.to_string(),
        ))
        .await
    {
        Ok(reply) => reply.record.map(|record| {
            let state = boxes::box_name::NamedBox::from_record(&record)
                .map(|named| named.state_word().to_string());
            (record.id, record.name, state)
        }),
        Err(error) => {
            tracing::warn!(held_name = %held, %error, "could not read the box that holds the name");
            None
        }
    }
}

/// It is the held-name refusal a daemon create sends, so `min` exits 2. With no holder read, it
/// names the held spelling alone, with no state.
pub(crate) fn registration_held_name_refusal(
    name: &str,
    held: &str,
    holder: Option<(boxes::SessionId, Option<String>, Option<String>)>,
) -> anyhow::Error {
    let (holder, holder_name, state) = match holder {
        Some((id, name, state)) => (Some(id), name, state),
        None => (None, None, None),
    };
    let refusal = minimald_rpc::HeldNameRefusal {
        name: name.to_string(),
        holder,
        holder_name: Some(holder_name.unwrap_or_else(|| held.to_string())),
        state,
    };
    tracing::info!(
        name = %refusal.name,
        holder = ?refusal.holder,
        holder_name = ?refusal.holder_name,
        exit_code = minimald_rpc::HeldNameRefusal::EXIT_CODE,
        "the box registration was refused: another box holds the name"
    );
    anyhow::Error::new(refusal)
}

#[cfg(test)]
pub(crate) fn stamp_box_spec(
    request: &mut minimald_rpc::CreateSessionRequest,
    dir: &camino::Utf8Path,
) -> Result<(), anyhow::Error> {
    stamp_box_spec_as(request, dir, None, None, None)
}

#[cfg(test)]
pub(crate) fn stamp_box_spec_as(
    request: &mut minimald_rpc::CreateSessionRequest,
    dir: &camino::Utf8Path,
    entry: Option<&str>,
    name: Option<&str>,
    global: Option<&GlobalArgs>,
) -> Result<(), anyhow::Error> {
    stamp_box_spec_with(
        request,
        dir,
        entry,
        name,
        global,
        &SelectedLoadouts::default(),
        &[],
    )
}

#[cfg(test)]
pub(crate) fn entry_box_spec(
    request: &minimald_rpc::CreateSessionRequest,
    dir: &camino::Utf8Path,
    entry: &str,
    args: &[String],
) -> Result<mfile::spec::BoxSpec, anyhow::Error> {
    let mut request = request.clone();
    stamp_box_spec_with(
        &mut request,
        dir,
        Some(entry),
        None,
        None,
        &SelectedLoadouts::default(),
        args,
    )?;
    let spec = request.spec.context("the create carries a spec")?;
    Ok(serde_json_lenient::from_value(spec)?)
}

#[cfg(test)]
pub(crate) fn plain_entry_box_spec(
    dir: &camino::Utf8Path,
    entry: &str,
    args: &[String],
) -> Result<mfile::spec::BoxSpec, anyhow::Error> {
    let request = minimald_rpc::CreateSessionRequest::new(
        String::new(),
        paths::HostAbsPath::try_new(dir.to_owned())?,
        boxes::NetworkMode::HostNet,
        boxes::BoxPolicy::default(),
    );
    entry_box_spec(&request, dir, entry, args)
}

/// The settings of a box's spec that the create reads to decide its own
/// steps: whether the box has a terminal (`io.pty_enabled`) and its
/// `box.lifetime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpecIo {
    /// Whether the box has a terminal.
    pub pty_enabled: bool,
    /// When the box ends.
    pub lifetime: mfile::spec::Lifetime,
}

impl SpecIo {
    /// The settings of `spec`.
    pub(crate) fn of(spec: &mfile::spec::BoxSpec) -> Self {
        Self {
            pty_enabled: spec.pty_enabled,
            lifetime: spec.lifetime,
        }
    }

    /// Whether only the command that creates the box starts its
    /// entrypoint: the box has no terminal, so no later attach starts it,
    /// and its lifetime ends with that entrypoint. Such a box whose creator
    /// is gone before the entrypoint starts would stay with nothing to end
    /// it.
    pub(crate) fn entrypoint_needs_its_creator(self) -> bool {
        !self.pty_enabled && self.lifetime == mfile::spec::Lifetime::UntilComplete
    }

    /// Whether the box is reached by its name, so the client holds and
    /// reports that name. Only a box that ends with its creator's run is
    /// not. A box with no terminal that runs until it is stopped is: it
    /// can serve ports, and nothing attaches to it to hold its name later.
    pub(crate) fn reached_by_name(self) -> bool {
        !self.entrypoint_needs_its_creator()
    }
}

/// The [`SpecIo`] that the spec of a box of `entry`, in the project at
/// `project`, gets from the entry's layers, read before the spec is built.
/// With no `entry`, or one the project does not declare, the session entry
/// pick applies, as it does for the expansion. A project with no
/// `minimal.toml` gives the implicit session entry's: a terminal, and
/// `until_complete`. A selected loadout sets neither setting.
///
/// # Errors
///
/// An invalid `minimal.toml` (exit 3), and the refusals of an entry that
/// cannot be picked.
pub(crate) fn entry_spec_io(
    project: &camino::Utf8Path,
    entry: Option<&str>,
) -> anyhow::Result<SpecIo> {
    let Some(bytes) = project_file_bytes(project)? else {
        return Ok(SpecIo {
            pty_enabled: true,
            lifetime: mfile::spec::Lifetime::UntilComplete,
        });
    };
    let entries =
        mfile::entry::read_entries(&bytes).map_err(|error| ProjectFileInvalid { error })?;
    let picked = match entry.and_then(|name| entries.iter().find(|found| found.name == name)) {
        Some(found) => found.clone(),
        None => pick_session_entry(&bytes, &entries)?,
    };
    picked_spec_io(&bytes, &picked)
}

/// The [`SpecIo`] that `entry` gets from its layers in `bytes`, the
/// project's `minimal.toml`.
///
/// # Errors
///
/// An invalid `minimal.toml` (exit 3).
pub(crate) fn picked_spec_io(
    bytes: &[u8],
    entry: &mfile::entry::BoxEntry,
) -> anyhow::Result<SpecIo> {
    let facts = crate::loadouts::entry_verb_facts(Some(bytes), entry)
        .map_err(|error| ProjectFileInvalid { error })?;
    Ok(SpecIo {
        // A box with no run command runs its login shell on a terminal.
        pty_enabled: !entry.sets_run_command() || facts.attributes.pty_enabled == Some(true),
        lifetime: facts.attributes.lifetime,
    })
}

fn until_stopped_run_refusal(
    dir: &camino::Utf8Path,
    entry: &str,
    verb: &'static str,
) -> anyhow::Error {
    if let Err(error) = refuse_run_lifetime(dir, entry, verb) {
        return error;
    }
    let bytes = project_file_bytes(dir).ok().flatten();
    let found = bytes
        .as_deref()
        .and_then(|bytes| mfile::entry::read_entries(bytes).ok())
        .and_then(|entries| entries.into_iter().find(|found| found.name == entry));
    // A start admits an entry with no run command and a terminal.
    let starts = found.as_ref().is_some_and(|found| {
        refuse_entry_verb(
            bytes.as_deref(),
            found,
            mfile::spec::CreateVerb::Start,
            "min box start",
        )
        .is_ok()
    });
    let entry_table = found.map_or_else(
        || format!("[tasks.{entry}]"),
        |found| format!("[{}.{}]", found.table.key(), found.name),
    );
    crate::task::RunLifetimeRefused {
        task: entry.to_owned(),
        verb,
        lifetime: "until_stopped".to_owned(),
        key: "lifetime",
        layer: entry_table.clone(),
        entry_table,
        removable: false,
        start_hint: None,
        starts,
    }
    .into()
}

/// The command a box of the entry `name`, in the project at `dir`, runs
/// as its first process: the argv of the run command the entry's own table
/// sets (`exec`, `bash` or `echo`), with `args`, the arguments typed after
/// the entry's name, applied under the entry's `args` schema. `None` for an
/// entry with no run command, and when the project has no `minimal.toml`
/// or declares no entry `name`: the box then runs its login shell.
///
/// # Errors
///
/// An invalid `minimal.toml` (exit 3), and the refusals of a run command
/// that does not resolve ([`crate::task::entry_run_command`]).
fn entry_command(
    dir: &camino::Utf8Path,
    name: &str,
    args: &[String],
) -> anyhow::Result<Option<Vec<String>>> {
    let Some(bytes) = project_file_bytes(dir)? else {
        return Ok(None);
    };
    let entries =
        mfile::entry::read_entries(&bytes).map_err(|error| ProjectFileInvalid { error })?;
    let Some(entry) = entries.into_iter().find(|entry| entry.name == name) else {
        return Ok(None);
    };
    if !entry.sets_run_command() {
        return Ok(None);
    }
    // A task's strings can read its `packages` and the file's `[args]`,
    // so its command resolves from the whole task, as the run checked it.
    let task = project_file_quiet(dir)
        .map_err(|refusal| ProjectFileInvalid {
            error: refusal.into_error(),
        })?
        .and_then(|file| file.task(name));
    let declared = match task {
        Some(task) => task,
        // An entry with a terminal is no task. Only its action keys and
        // its `args` schema are read as a task's: its other keys, such as
        // its `attachments` list, are not a task's settings.
        None => {
            let action: toml::Table = entry
                .body
                .iter()
                .filter(|(key, _)| {
                    *key == "args" || mfile::TaskAction::KEYS.contains(&key.as_str())
                })
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            toml::Value::Table(action)
                .try_into()
                .map_err(|error: toml::de::Error| ProjectFileInvalid {
                    error: mfile::Error::Format(error),
                })?
        }
    };
    let command = crate::task::entry_run_command(name, &declared, args)?;
    tracing::info!(
        entry = name,
        program = command.argv.first().map_or("", String::as_str),
        arg_count = command.argv.len().saturating_sub(1),
        "the box runs the entry's run command as its first process"
    );
    Ok(Some(command.argv))
}

/// The stored spec is the whole expansion, the loadout layer included. The box's first process is
/// the entry's own run command with `args` ([`entry_command`]), and an entry with none runs its
/// login shell. The box has a terminal when the entry's `pty_enabled` says so ([`entry_spec_io`]).
///
/// # Errors
///
/// As [`stamp_box_spec_as`], and the refusals of [`entry_command`].
pub(crate) fn stamp_box_spec_with(
    request: &mut minimald_rpc::CreateSessionRequest,
    dir: &camino::Utf8Path,
    entry: Option<&str>,
    name: Option<&str>,
    global: Option<&GlobalArgs>,
    selected: &SelectedLoadouts,
    args: &[String],
) -> Result<(), anyhow::Error> {
    let flags = spec_flags(request);
    let expanded =
        box_entry_expansion_with_rules(dir, entry, flags.hooks_enabled, selected, global)?;
    let (command, terminal) = match &expanded {
        // With a selected loadout, a `minimal.toml` that is gone expands
        // as the implicit entry, which is not the named one.
        Some(expanded)
            if entry.is_some_and(|entry| entry != expanded.wire.name)
                && project_file_bytes(dir)?.is_none() =>
        {
            return Err(crate::task::ProjectFileNotFound {
                dir: dir.as_std_path().to_path_buf(),
                message: crate::task::project_file_not_found_message(dir),
            }
            .into());
        }
        Some(expanded) => (
            entry_command(dir, &expanded.wire.name, args)?,
            entry_spec_io(dir, Some(&expanded.wire.name))?.pty_enabled,
        ),
        // A named entry was read from a `minimal.toml` that is now gone.
        None if entry.is_some_and(|entry| entry != mfile::entry::DEFAULT_ENTRY_NAME) => {
            return Err(crate::task::ProjectFileNotFound {
                dir: dir.as_std_path().to_path_buf(),
                message: crate::task::project_file_not_found_message(dir),
            }
            .into());
        }
        None => (None, true),
    };
    let mut spec = match &expanded {
        Some(expanded) => mfile::spec::BoxSpec::from_entry(
            mfile::spec::EntrySource {
                entry: &expanded.wire.name,
                settings: mfile::spec::EntrySettings::Expanded {
                    spec: &expanded.spec,
                    report: &expanded.report,
                    type_chain: &expanded.type_chain,
                },
                terminal,
                run: command,
                ..mfile::spec::EntrySource::default()
            },
            flags,
        ),
        None => mfile::spec::BoxSpec::from_entry(mfile::spec::EntrySource::default(), flags),
    };
    if let Some(entry) = entry {
        spec.entry = entry.to_string();
    }
    // BOX-211: the box name goes on the request, never into the stored
    // spec. A rename changes the record alone.
    spec.name = None;
    tracing::debug!(
        entry = %spec.entry,
        box_type = %spec.box_type,
        lifetime = ?spec.lifetime,
        pty_enabled = spec.pty_enabled,
        packages = spec.packages.len(),
        "built the box's spec from its expanded entry"
    );
    // Only the client configuration's CAs go to the host's own trust
    // store, which every box on the host shares.
    match &expanded {
        Some(expanded) => {
            put_expanded_spec(request, &spec, &expanded.spec)?;
            request.config.host_trusted_cas = expanded.report.client_config_cas.clone();
        }
        None => {
            // A box with no minimal.toml still trusts the CAs of its
            // client configuration and of its selected loadouts.
            (spec.trusted_cas, request.config.host_trusted_cas) =
                no_project_trusted_cas(dir, entry, selected, global)?;
            put_spec(request, &spec)?;
        }
    }
    // BOX-211: the daemon names a box from the request alone: `--name`
    // or the form's name, else the entry's own `[box] name`, else the
    // name it derives from the project name and the entry.
    if request.config.name.is_none() {
        request.config.name = name
            .map(str::to_string)
            .or_else(|| expanded.as_ref().and_then(|e| expanded_box_name(&e.spec)));
    }
    request.config.project_name = project_name_at(dir)?;
    tracing::debug!(
        name = ?request.config.name,
        project_name = ?request.config.project_name,
        "the request carries the box name, when one is written, and the project name"
    );
    Ok(())
}

/// The `trusted_cas` of a session box started in `dir`, which has no `minimal.toml`: those of the
/// `selected` loadouts and, with `global`, those of the client configuration, each read and
/// checked as the expansion of any box reads them. Only the loadouts' `trusted_cas` and
/// `infrastructure_cas` keys are read here, because the daemon composes the rest of a loadout.
/// Prints the warning for each intermediate whose issuer the list does not hold. `None` when the
/// box trusts no CA. Beside it, the client configuration's CAs alone, for the create's
/// `host_trusted_cas`.
pub(crate) fn no_project_trusted_cas(
    dir: &camino::Utf8Path,
    entry: Option<&str>,
    selected: &SelectedLoadouts,
    global: Option<&GlobalArgs>,
) -> anyhow::Result<(Option<Vec<mfile::spec::SpecCa>>, Vec<String>)> {
    const CA_KEYS: [&str; 2] = [
        mfile::expand::TRUSTED_CAS_KEY,
        mfile::expand::INFRASTRUCTURE_CAS_KEY,
    ];
    let entry = bare_entry(
        entry.unwrap_or(mfile::entry::DEFAULT_ENTRY_NAME),
        mfile::entry::EntryTable::Sessions,
        boxes::SESSION_BOX_TYPE,
    );
    let mut layers = mfile::expand::Layers::default();
    layers.loadouts = selected
        .layers()?
        .into_iter()
        .map(|mut loadout| {
            loadout.table.retain(|key, _| CA_KEYS.contains(&key));
            loadout
        })
        .collect();
    crate::trusted_cas::set_layers(&mut layers, Some(dir.as_std_path()), global)?;
    (layers.type_defaults, layers.type_constraints) =
        entry_type_layers(&toml::Table::new(), &entry);
    let expansion =
        mfile::expand::expand(&entry, &layers).map_err(|error| ProjectFileInvalid { error })?;
    let pems = mfile::expand::trusted_ca_pems(&expansion.spec).unwrap_or_default();
    crate::trusted_cas::print_unanchored_warnings(&pems);
    let cas = (!pems.is_empty()).then(|| {
        pems.into_iter()
            .map(|pem| mfile::spec::SpecCa { pem })
            .collect()
    });
    Ok((cas, expansion.report.client_config_cas))
}

/// The project name of the project at `dir`: `[project] name`, else the project root directory's
/// name converted to a DNS label. `None` for a directory with no `minimal.toml`, whose box the
/// daemon names from the directory.
pub(crate) fn project_name_at(dir: &camino::Utf8Path) -> anyhow::Result<Option<String>> {
    let file = match kept_project_reading(dir) {
        Ok(ProjectReading {
            file: Some(file), ..
        }) => file,
        Ok(ProjectReading { file: None, .. }) => return Ok(None),
        Err(refusal) => {
            return Err(ProjectFileInvalid {
                error: refusal.into_error(),
            }
            .into());
        }
    };
    let name = file
        .project_name()
        .map_err(|error| ProjectFileInvalid { error })?;
    Ok(Some(name))
}

/// The `[box] name` an entry's expansion declares, when it declares one.
pub(crate) fn expanded_box_name(expanded: &toml::Table) -> Option<String> {
    expanded
        .get("box")
        .and_then(|table| table.get("name"))
        .and_then(toml::Value::as_str)
        .map(str::to_string)
}

/// The entry a create starts a box from, and what its expansion reads.
/// [`put_box_entry`] takes the request's network and policy from the caller, which sets them from
/// the project through [`check_project`].
pub(crate) struct BoxEntryCreate<'a> {
    /// The directory the create runs from. The spec is read from here.
    pub(crate) dir: &'a camino::Utf8Path,
    /// The project root, which the expansion reads and the request records.
    pub(crate) project_root: &'a camino::Utf8Path,
    /// The entry. `None` applies the session entry pick.
    pub(crate) entry: Option<&'a str>,
    /// The settings that the entry had in the `minimal.toml` the caller
    /// checked it from. Such an entry never falls back to another one, and
    /// the create refuses a spec with other settings. `None` for an entry
    /// the file does not declare.
    pub(crate) entry_io: Option<SpecIo>,
    /// The arguments typed after the entry's name, for its run command.
    pub(crate) entry_args: &'a [String],
    /// The spec's `[box] name`.
    pub(crate) box_name: Option<&'a str>,
    /// The gated loadouts of the selected-loadouts layer.
    pub(crate) selected: &'a SelectedLoadouts,
    /// Reads the client's store rules for the spec's `[secrets]`.
    pub(crate) global: Option<&'a GlobalArgs>,
}

/// Puts the entry of `create` on a create request and its contribution, after the request's
/// network, policy and hooks choice are set. The expanded hooks, each with its declarer, go on the
/// spec.
///
/// The entry sent leaves out the entry's own `env_vars` for a box with no terminal. Such a box
/// starts its run command when a client asks for it, and that request carries the command's own
/// variables, gated and resolved, to that command alone. Sent with the entry they would reach every
/// process of the box and be kept with its composition.
pub(crate) fn put_box_entry(
    request: &mut minimald_rpc::CreateSessionRequest,
    contribution: &mut boxes::wire::request::WireContribution,
    create: &BoxEntryCreate<'_>,
) -> Result<(), anyhow::Error> {
    let io = entry_spec_io(create.project_root, create.entry)?;
    let expanded = box_entry_expansion(
        create.project_root,
        create.entry,
        request.config.hooks_enabled,
        create.selected,
    )?;
    // The expansion logs each hook with its declarer and layer. The whole
    // spec is not logged, because it carries loadout variable values.
    let spec_hooks = expanded
        .as_ref()
        .map(BoxEntryExpansion::spec_hooks)
        .transpose()?;
    contribution.entry = expanded.map(|mut expanded| {
        if !io.pty_enabled {
            let report = &expanded.report;
            expanded.wire.env_vars = expanded.wire.env_vars.take().and_then(|mut vars| {
                vars.retain(|name, _| {
                    report
                        .env_vars
                        .get(AsRef::<str>::as_ref(name))
                        .is_none_or(|origin| origin.layer != mfile::expand::Layer::Entry)
                });
                (!vars.is_empty()).then_some(vars)
            });
        }
        Box::new(expanded.wire)
    });
    set_project_root(request, create.project_root.to_path_buf())?;
    stamp_box_spec_with(
        request,
        create.dir,
        create.entry,
        create.box_name,
        create.global,
        create.selected,
        create.entry_args,
    )
    .map_err(|error| {
        // A run resolves its command before the create, so one that does
        // not resolve here changed. A start resolves it here first.
        let resolved_before = create.entry_io.is_some_and(|io| !io.pty_enabled);
        if resolved_before && error.is::<crate::task::TaskCommandRefused>() {
            entry_changed(create.entry)
        } else {
            error
        }
    })?;
    if let Some(checked) = create.entry_io {
        refuse_changed_entry(request, create.dir, create.entry, checked, io)?;
    }
    if let Some(hooks) = spec_hooks {
        put_spec_hooks(request, hooks)?;
    }
    tracing::debug!(
        entry = create.entry.unwrap_or("(picked)"),
        hooks = request.config.hooks_enabled,
        "put the entry's spec on the create request"
    );
    Ok(())
}

/// Refuses the create of the declared `entry` whose `minimal.toml` changed
/// after the caller checked it: the file is gone, it no longer declares the
/// entry, or the spec on `request` has settings other than `checked`. The
/// entry sent leaves variables out by `filtered`, the settings read for it,
/// so those must be `checked` too.
/// Called after the spec is built, so a change during the build is seen.
///
/// # Errors
///
/// That refusal, and an invalid `minimal.toml` (exit 3).
fn refuse_changed_entry(
    request: &minimald_rpc::CreateSessionRequest,
    dir: &camino::Utf8Path,
    entry: Option<&str>,
    checked: SpecIo,
    filtered: SpecIo,
) -> anyhow::Result<()> {
    let Some(bytes) = project_file_bytes(dir)? else {
        return Err(crate::task::ProjectFileNotFound {
            dir: dir.as_std_path().to_path_buf(),
            message: crate::task::project_file_not_found_message(dir),
        }
        .into());
    };
    // The implicit entry has the name `default`, so the name on the spec
    // cannot tell it from a declared one.
    let declared = mfile::entry::read_entries(&bytes)
        .map_err(|error| ProjectFileInvalid { error })?
        .iter()
        .any(|found| entry == Some(found.name.as_str()));
    if declared && filtered == checked && request_spec_io(request)? == checked {
        return Ok(());
    }
    Err(entry_changed(entry))
}

/// The refusal of a create whose `entry` changed in `minimal.toml` after
/// the command checked it.
fn entry_changed(entry: Option<&str>) -> anyhow::Error {
    anyhow::anyhow!(
        "Cannot create the box: the entry {entry} in {file} changed while the box was being \
         created. No box was created. Run the command again.",
        entry = printable(entry.unwrap_or(mfile::entry::DEFAULT_ENTRY_NAME)),
        file = mfile::MFILE_NAME,
    )
}

/// The project root to record for an activation from `dir`. Tarball sync already resolved it as
/// `upload_root`, so it is reused. Otherwise the root is resolved here. `CheckProject` already
/// refuses a `minimal.toml` that does not load, before `PlanUpload` runs, so an error here is not
/// expected and propagates.
pub(crate) fn activation_project_root(
    upload_root: Option<&camino::Utf8Path>,
    dir: &camino::Utf8Path,
) -> Result<camino::Utf8PathBuf, anyhow::Error> {
    match upload_root {
        Some(root) => Ok(root.to_path_buf()),
        None => resolve_upload_root(dir),
    }
}

enum UploadPlan {
    /// `skip_upload`: the daemon composes against an empty workspace.
    Skip,
    /// The tree to stream, and what the upload gate decided about it.
    Workspace {
        root: camino::Utf8PathBuf,
        decision: UploadDecision,
    },
}

const REGISTERED_ID_MISMATCH: &str = "No session was created. The VM gave the new session \
     an id other than the one reserved for it. Run the command again.";

/// Checks that the box the daemon created carries the id a `host_ip`
/// registration minted, byte for byte. A box with no `host_ip`
/// registration, or a registration with no id, has nothing to check.
fn ensure_registered_id(
    registered: Option<&minimal_client::box_registration::RegisteredWithVmHost>,
    created: boxes::SessionId,
) -> anyhow::Result<()> {
    let Some(minted) = registered
        .filter(|registration| registration.host_ip)
        .and_then(|registration| registration.box_id)
    else {
        return Ok(());
    };
    if minted.to_bytes() == created.to_bytes() {
        return Ok(());
    }
    tracing::warn!(
        registered_box_id = %minted,
        created_box_id = %created,
        "refused a host_ip box whose record id is not its registration's id"
    );
    Err(anyhow::anyhow!(REGISTERED_ID_MISMATCH))
}

/// The egress section the egress flags declare, or `None` when no egress flag is given.
pub(crate) fn flag_egress(
    args: &crate::EgressArgs,
) -> Result<Option<boxes::EgressPolicy>, anyhow::Error> {
    let mut allow_protocols = Vec::with_capacity(args.allow_protocols.len());
    for spec in &args.allow_protocols {
        allow_protocols.push(parse_egress_proto(spec)?);
    }
    // Any rule flag makes the declaration; a field with no values stays
    // `None` — its allow-all/none-denied default — so `--deny-subnets` alone
    // records an allow-all policy that denies one range. `--deny-all-egress`
    // is not a rule: [`effective_egress`] applies it to the file's lists.
    // `--allow-service` is `--allow-dns-hosts` with each host of the service's host set written
    // out, each name once.
    let mut allow_dns_hosts = args.allow_dns_hosts.clone();
    for name in &args.allow_service {
        if let Some(service) = boxes::core::services::service(name) {
            for host in service_host_set(service) {
                if !allow_dns_hosts.contains(&host) {
                    allow_dns_hosts.push(host);
                }
            }
        }
    }
    let has_egress = !args.allow_subnets.is_empty()
        || !allow_protocols.is_empty()
        || !allow_dns_hosts.is_empty()
        || !args.deny_subnets.is_empty();
    Ok(has_egress.then_some(boxes::EgressPolicy {
        allow_subnets: (!args.allow_subnets.is_empty())
            .then(|| normalize_subnets(&args.allow_subnets)),
        allow_dns_hosts: (!allow_dns_hosts.is_empty()).then_some(allow_dns_hosts),
        allow_protocols: (!allow_protocols.is_empty()).then_some(allow_protocols),
        deny_subnets: (!args.deny_subnets.is_empty())
            .then(|| normalize_subnets(&args.deny_subnets)),
    }))
}

/// The line naming the masked network for each subnet flag that carries host bits, e.g.
/// `--deny-subnets 10.0.0.1/8 is read as 10.0.0.0/8`.
pub(crate) fn subnet_notices(args: &crate::EgressArgs) -> Vec<String> {
    let notices = |flag: &str, entries: &[String]| -> Vec<String> {
        entries
            .iter()
            .filter_map(|entry| {
                boxes::normalized_cidr(entry)
                    .map(|normalized| format!("{flag} {entry} is read as {normalized}"))
            })
            .collect()
    };
    let mut lines = notices("--allow-subnets", &args.allow_subnets);
    lines.extend(notices("--deny-subnets", &args.deny_subnets));
    lines
}

/// Registers the row a host-address box's own builds attach under, on a VM-backed host, and
/// returns its task addresses. The box shares the node's address, so nothing else gives its builds
/// an address the host's gate can hold to the box's rules. A box that admits nothing has no
/// row, and its builds that need the network are refused. The registration is the client's, on the
/// host's socket, and the box's retirement withdraws it. A failure leaves the box with no row.
pub(crate) async fn hold_requester_build_row(
    control_sock: Option<&std::path::Path>,
    session_id: boxes::SessionId,
    network: boxes::NetworkMode,
    declared: Option<&boxes::EgressPolicy>,
    opt_out: bool,
) -> Vec<std::net::Ipv4Addr> {
    let Some(sock) = control_sock else {
        return Vec::new();
    };
    if network != boxes::NetworkMode::HostNet {
        return Vec::new();
    }
    let egress =
        match boxes::effective_egress(declared, network, boxes::EGRESS_DEFAULT_PHASE, opt_out) {
            boxes::EffectiveEgress::DenyAll => return Vec::new(),
            boxes::EffectiveEgress::Declared(section) if section.admits_nothing() => {
                return Vec::new();
            }
            boxes::EffectiveEgress::Declared(section) => section,
            // The box's own rules, which allow everything: an internet grant
            // is narrower than that, so it is not this row's.
            boxes::EffectiveEgress::AllowAll => boxes::EgressPolicy {
                allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                allow_dns_hosts: Some(Vec::new()),
                allow_protocols: None,
                deny_subnets: None,
            },
        };
    let request = minimald_rpc::RegisterBoxRequest {
        name: minimald_rpc::requester_build_row_name(session_id),
        ingress_ports: Vec::new(),
        egress: Some(egress),
        credentialed_upstream: None,
        dynamic_ingress: None,
        dynamic_allowed_range: None,
        hold: false,
        task_slots: minimald_rpc::TASK_SLOTS_PER_BOX,
        host_ip: false,
        stays_detached: true,
    };
    let registration = tokio::time::timeout(
        minimal_client::box_registration::BOX_CONTROL_TIMEOUT,
        minimal_client::box_registration::register_box_with_vm_host(sock, request),
    )
    .await;
    match registration {
        Ok(Ok(registered)) => registered.task_addresses,
        Ok(Err(error)) => {
            tracing::info!(
                error = %format!("{error:#}"),
                "could not register the row of the box's builds"
            );
            Vec::new()
        }
        Err(_elapsed) => {
            tracing::info!(
                timeout = ?minimal_client::box_registration::BOX_CONTROL_TIMEOUT,
                "the VM host daemon did not answer the registration of the row of the box's \
                 builds in time"
            );
            Vec::new()
        }
    }
}

/// The `--ingress` mappings and the egress flags of an activation, parsed. Each flag overrides
/// only its own key of the entry's `[network]` table.
pub(crate) fn flag_network_overrides(
    args: &ActivateArgs,
) -> Result<(Vec<boxes::PortMapping>, Option<boxes::EgressPolicy>), anyhow::Error> {
    let mut port_mappings = Vec::with_capacity(args.ingress.len());
    for spec in &args.ingress {
        port_mappings.push(parse_ingress_mapping(spec)?);
    }
    let egress = flag_egress(&args.egress)?;
    Ok((port_mappings, egress))
}

/// The egress and ingress half of an activation's create policy: the effective `egress` and the
/// parsed `--ingress` mappings. The other fields keep their defaults, for the caller to set.
///
/// Any dynamic declaration makes the ingress policy too. A stance alone (with no range, no static
/// mapping) still names how dynamic requests are decided. Nothing set keeps `None`: the deny-all
/// default, which the policy module evaluates the same as an explicit deny.
pub(crate) fn network_override_policy(
    args: &ActivateArgs,
    port_mappings: Vec<boxes::PortMapping>,
    egress: Option<boxes::EgressPolicy>,
) -> boxes::BoxPolicy {
    let has_ingress =
        !port_mappings.is_empty() || args.dynamic_ingress.is_some() || args.dynamic_range.is_some();
    boxes::BoxPolicy {
        egress,
        ingress: has_ingress.then_some(boxes::IngressPolicy {
            port_mappings,
            dynamic_allowed_range: args.dynamic_range,
            dynamic_ingress: args.dynamic_ingress,
        }),
        ..boxes::BoxPolicy::default()
    }
}

/// What decides whether a service that a loadout names fits the box,
/// read from the command and the host. `proxy_serves` says whether
/// a proxy serves the box, where `None` asks the host. `min box spec` reads
/// the same facts, so it shows what the creation does.
///
/// The native secret store is probed only when `needs_store` says a selected
/// loadout names a stored-secret service. A probe opens the store, which can
/// print a warning about the file store, so a box that needs no store never
/// pays for one.
pub(crate) fn service_facts_for(
    global: &GlobalArgs,
    deny_all_egress: bool,
    store: &dyn bep::store::SecretStore,
    network: boxes::NetworkMode,
    proxy_serves: Option<bool>,
    needs_store: bool,
    proxy: &ProxyHost,
) -> mfile::expand::ServiceFacts {
    mfile::expand::ServiceFacts {
        deny_all_egress,
        proxy_serves: proxy_serves.unwrap_or_else(|| proxy.absence(global).is_none()),
        native_store_usable: !needs_store || store.check_available().is_ok(),
        box_zone_resolver: host_resolves_box_names(daemon_host_kind(global), network),
        network_none: network == boxes::NetworkMode::NoNet,
        // Whether this box can be registered with the proxy at all. Narrowed
        // for the box's own `uses` by [`with_github_sign_in`], and false for
        // a box that ends with its run ([`check_project_with`]).
        github_grant: proxy_registers_box(daemon_host_kind(global), network),
        loadout_github_grant: true,
    }
}

/// Whether a box on a host of kind `kind` with the network `network` can be
/// registered with the proxy, so a GitHub grant can reach it. A
/// native host gives its boxes no box id, and a network with no address
/// stance has none for the proxy to admit, so [`proxy_box_facts`] refuses a
/// grant there even when a proxy answers on the host.
fn proxy_registers_box(kind: paths::HostKind, network: boxes::NetworkMode) -> bool {
    kind == paths::HostKind::Minvmd && proxy_stance(network).is_some()
}

/// `facts` with [`mfile::expand::ServiceFacts::github_grant`] set for a box
/// whose own `network.uses` and selected loadouts' `network.uses` together
/// are `uses`. With no sign-in held, a service there that gives
/// the GitHub sign-in adds its hosts and no grant,
/// so the box starts without the token. `keychain` is read only when such a
/// service is listed and a proxy serves the box, and only the sign-in's
/// metadata. A keychain that cannot be read leaves the grant in, so the
/// creation's sign-in check reports the error.
pub(crate) fn with_github_sign_in(
    mut facts: mfile::expand::ServiceFacts,
    uses: &[String],
    keychain: &dyn bep::signin::Keychain,
) -> mfile::expand::ServiceFacts {
    let gives_sign_in = uses.iter().any(|name| {
        boxes::core::services::service(name).is_some_and(|service| {
            matches!(
                service.secret,
                boxes::core::services::ServiceSecret::Module {
                    module: "github",
                    ..
                }
            )
        })
    });
    if gives_sign_in && facts.proxy_serves && facts.github_grant {
        facts.github_grant = sign_in_held(keychain).unwrap_or(true);
    }
    facts
}

/// Whether a box start runs the daemon start before the project check.
/// The check gives a box the GitHub sign-in only when a proxy serves the
/// box. On a host that runs boxes in a VM, the VM host daemon starts the
/// proxy, so with that daemon stopped the check would leave the grant out.
/// The daemon goes first only when `uses` names a service that gives the
/// sign-in, no proxy answers (`proxy_absent`) and the user holds a sign-in
/// (`sign_in_held`). Every other start keeps the check first, so a project
/// the check refuses costs no VM boot. A box that ends with its run
/// (`ends_with_run`) keeps the check first too.
pub(crate) fn daemon_starts_before_project_check(
    kind: paths::HostKind,
    ends_with_run: bool,
    uses: &[String],
    proxy_absent: impl FnOnce() -> bool,
    sign_in_held: impl FnOnce() -> bool,
) -> bool {
    let gives_sign_in = uses.iter().any(|name| {
        boxes::core::services::service(name).is_some_and(|service| {
            matches!(
                service.secret,
                boxes::core::services::ServiceSecret::Module {
                    module: "github",
                    ..
                }
            )
        })
    });
    kind == paths::HostKind::Minvmd
        && !ends_with_run
        && gives_sign_in
        && proxy_absent()
        && sign_in_held()
}

/// How long a box start waits for the proxy to answer after it started the
/// VM host daemon for a sign-in box.
const PROXY_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How often that wait asks.
const PROXY_ANSWER_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Ask `ready` now and then every `poll`, through `sleep`, until it says
/// yes or `limit` has passed. Returns the last answer.
pub(crate) async fn wait_until<S: std::future::Future<Output = ()>>(
    limit: std::time::Duration,
    poll: std::time::Duration,
    mut ready: impl FnMut() -> bool,
    mut sleep: impl FnMut(std::time::Duration) -> S,
) -> bool {
    let mut waited = std::time::Duration::ZERO;
    loop {
        if ready() {
            return true;
        }
        if waited >= limit {
            return false;
        }
        sleep(poll).await;
        waited += poll;
    }
}

/// What became of a selected loadout's GitHub grant before the expansion.
#[derive(Debug, Default)]
pub(crate) struct LoadoutGithub {
    /// The lines that tell the person the grant is left out, or `None` when
    /// it is not.
    pub(crate) note: Option<Vec<String>>,
    /// The grant's variable and credential when the person approved it at
    /// the question here. The creation's approval does not ask again for
    /// that variable while it still holds that credential.
    pub(crate) approved: Option<(String, boxes::credential_rules::Credential)>,
}

/// `secrets` without the grant of `approved`'s variable, when that grant
/// still holds `approved`'s credential. A variable the project now declares
/// with another credential stays, so the approval decides it.
fn drop_approved(
    secrets: &mut boxes::core::bep::SecretGrants,
    (variable, approved): &(String, boxes::credential_rules::Credential),
) {
    let same = crate::credential_approval::credentials(secrets)
        .iter()
        .any(|(held, credential)| held == variable && credential == approved);
    if same {
        secrets.remove(variable);
    }
}

/// `facts` with [`mfile::expand::ServiceFacts::loadout_github_grant`] decided for a GitHub grant
/// that only a selected loadout asks for. The project's own `uses` and a `[secrets]` grant the
/// project declares keep the creation's approval and its refusals.
///
/// A rule or default that allows the sign-in for the project keeps the grant, and one that denies
/// it leaves it out. An undecided sign-in is asked about through `ask`: a yes keeps it and a no
/// leaves it out. With no `ask`, the creation cannot ask, and the grant is left out. A grant left
/// out leaves the service's hosts in, so the box starts without the token instead of being
/// refused. A policy that does not read leaves the grant in, so the approval reports the error.
pub(crate) fn loadout_github_grant(
    mut facts: mfile::expand::ServiceFacts,
    global: &GlobalArgs,
    project: &camino::Utf8Path,
    entry: Option<&str>,
    own_uses: &[String],
    selected: &SelectedLoadouts,
    ask: Option<crate::credential_approval::Ask<'_>>,
) -> anyhow::Result<(mfile::expand::ServiceFacts, LoadoutGithub)> {
    use crate::credential_approval as approval;
    let unchanged = |facts| Ok((facts, LoadoutGithub::default()));
    if !(facts.proxy_serves && facts.github_grant) {
        return unchanged(facts);
    }
    let gives_sign_in = |name: &str| {
        boxes::core::services::service(name).filter(|service| {
            matches!(
                service.secret,
                boxes::core::services::ServiceSecret::Module {
                    module: "github",
                    ..
                }
            )
        })
    };
    if own_uses.iter().any(|name| gives_sign_in(name).is_some()) {
        return unchanged(facts);
    }
    let Some((loadout, service)) = selected.layers().ok().and_then(|layers| {
        layers.into_iter().find_map(|layer| {
            let service = layer
                .table
                .get("network")
                .and_then(|network| network.get("uses"))
                .and_then(toml::Value::as_array)?
                .iter()
                .filter_map(toml::Value::as_str)
                .find_map(gives_sign_in)?;
            Some((layer.name, service))
        })
    }) else {
        return unchanged(facts);
    };
    let Some((variable, grant)) = mfile::expand::service_grant(service) else {
        return unchanged(facts);
    };
    let declared = box_entry_expansion(project, entry, true, &SelectedLoadouts::default())
        .ok()
        .flatten()
        .is_some_and(|expanded| {
            expanded
                .spec
                .get("secrets")
                .is_some_and(|secrets| secrets.get(variable).is_some())
        });
    if declared {
        return unchanged(facts);
    }
    // A service the box cannot take, such as under `--deny-all-egress`,
    // gives no grant, so there is nothing to decide.
    let with_loadouts = SelectedLoadouts {
        service_facts: facts,
        ..selected.clone()
    };
    let fits = box_entry_expansion(project, entry, true, &with_loadouts)
        .ok()
        .flatten()
        .is_some_and(|expanded| {
            expanded
                .spec
                .get("secrets")
                .is_some_and(|secrets| secrets.get(variable).is_some())
        });
    if !fits {
        return unchanged(facts);
    }
    let policy_path = crate::config::user_policy_path(global);
    let organization = std::path::Path::new(crate::config::ORGANIZATION_CONFIG_PATH);
    let home = ::dirs::home_dir().unwrap_or_default();
    let Ok((user, organization_rules)) = approval::read_tables(&policy_path, organization, &home)
    else {
        return unchanged(facts);
    };
    let root = crate::cmd::project::resolve_upload_root_quiet(project)
        .unwrap_or_else(|_| project.to_path_buf());
    let project = approval::project_of(root.as_std_path());
    let tables = approval::Tables {
        user: &user,
        organization: &organization_rules,
        policy_path: &policy_path,
        organization_path: organization,
        keeps_approval: false,
    };
    let credential = approval::github_sign_in();
    let decision = approval::decision_for(&credential, &project, &tables);
    let shown = project
        .main_root
        .as_ref()
        .unwrap_or(&project.root)
        .display();
    let name = project
        .main_root
        .as_ref()
        .unwrap_or(&project.root)
        .file_name()
        .map_or_else(|| shown.to_string(), |n| n.to_string_lossy().into_owned());
    // What happened and why, then the one step that answers it. The rule that would approve the
    // token is `min`'s to name on a terminal, where the start asks.
    let lead = "Starting without your GitHub sign-in:";
    let from_terminal =
        format!("{TOKEN_NOTE_STEP}min session start{TOKEN_NOTE_GAP}from a terminal, and pick Yes");
    let mut lines = Vec::new();
    match (decision.action, ask) {
        (boxes::credential_rules::CredentialAction::Allow, _) => return unchanged(facts),
        (boxes::credential_rules::CredentialAction::Deny, _) => lines.push(format!(
            "{lead} {} denies it for {name}.",
            approval::decided_by(&decision.source, &tables)
        )),
        (boxes::credential_rules::CredentialAction::Ask, Some(ask)) => {
            let grants = boxes::core::bep::deserialize_project_secrets(toml::Value::Table(
                toml::Table::from_iter([(variable.to_owned(), toml::Value::Table(grant))]),
            ))
            .map_err(|error| ProjectFileInvalid {
                error: mfile::Error::Format(error),
            })?;
            let askers = std::collections::BTreeMap::from([(
                variable.to_owned(),
                approval::Asker {
                    who: format!("the {loadout} loadout's {} service", service.name),
                    loadout: Some(loadout.clone()),
                    hosts: service_host_set(service),
                },
            )]);
            let asked = approval::approve(
                &grants,
                &project,
                &tables,
                None,
                &askers,
                ask,
                &mut |rule, error| approval::report_unsaved(&policy_path, rule, error),
            );
            match asked {
                Ok(()) => {
                    return Ok((
                        facts,
                        LoadoutGithub {
                            note: None,
                            approved: Some((variable.to_owned(), credential)),
                        },
                    ));
                }
                Err(error)
                    if matches!(
                        error.downcast_ref::<approval::CredentialRefusal>(),
                        Some(approval::CredentialRefusal::Declined { .. })
                    ) =>
                {
                    lines.push(format!("{lead} you didn't approve it for {name}."));
                }
                Err(error) => return Err(error),
            }
        }
        (boxes::credential_rules::CredentialAction::Ask, None) => {
            if matches!(
                decision.source,
                boxes::credential_rules::Source::Rule { .. }
            ) {
                lines.push(format!(
                    "{lead} {} asks for it at every start,",
                    approval::decided_by(&decision.source, &tables)
                ));
                lines.push("and min can't ask without a terminal.".to_owned());
                lines.push(from_terminal);
            } else if !approval::rule_can_name(&project) {
                lines.push(format!("{lead} min can't ask without a terminal,"));
                lines.push(format!(
                    "and no rule can approve it for {shown}: the path holds one of the \
                     characters * ? [ {{ or \\."
                ));
            } else {
                lines.push(format!("{lead} {name} hasn't approved it,"));
                lines.push("and min can't ask without a terminal.".to_owned());
                lines.push(from_terminal);
            }
        }
    }
    facts.loadout_github_grant = false;
    Ok((
        facts,
        LoadoutGithub {
            note: Some(lines),
            approved: None,
        },
    ))
}

/// The id of the note that a start left out the GitHub token, in
/// [`crate::human_output::DailyNotes`].
pub(crate) const GITHUB_TOKEN_NOTE: &str = "github-token-left-out";

/// How a line of the GitHub token note marks the step it gives.
const TOKEN_NOTE_STEP: &str = "→ ";

/// What separates the command of a note's step from what it does.
const TOKEN_NOTE_GAP: &str = "    ";

/// The note that a start left out the GitHub token, as it prints: its
/// first line a warning, each later line indented under it, and a step
/// line as a next step.
pub(crate) fn github_token_note(style: crate::human_output::Style, lines: &[String]) -> String {
    let mut text = String::new();
    for (index, line) in lines.iter().enumerate() {
        if index == 0 {
            text.push_str(&style.warning(line));
        } else if let Some(step) = line.strip_prefix(TOKEN_NOTE_STEP) {
            let (command, does) = step.split_once(TOKEN_NOTE_GAP).unwrap_or((step, ""));
            text.push_str(&style.next_step(command, does));
        } else {
            text.push_str(crate::human_output::INDENT);
            text.push_str(&crate::human_output::escape_controls(line));
        }
        text.push('\n');
    }
    text
}

/// The services that the selected loadouts name in `network.uses`, in
/// selection order.
pub(crate) fn selected_loadout_uses(selected: &SelectedLoadouts) -> Vec<String> {
    selected
        .layers()
        .map(|layers| {
            layers
                .iter()
                .filter_map(|layer| {
                    layer
                        .table
                        .get("network")
                        .and_then(|network| network.get("uses"))
                        .and_then(toml::Value::as_array)
                })
                .flatten()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a selected loadout names a service whose secret is a stored value,
/// which needs the host's native store.
pub(crate) fn selected_need_native_store(selected: &SelectedLoadouts) -> bool {
    selected.layers().is_ok_and(|layers| {
        layers.iter().any(|layer| {
            layer
                .table
                .get("network")
                .and_then(|network| network.get("uses"))
                .and_then(toml::Value::as_array)
                .is_some_and(|names| {
                    names.iter().filter_map(toml::Value::as_str).any(|name| {
                        boxes::core::services::service(name).is_some_and(|service| {
                            matches!(
                                service.secret,
                                boxes::core::services::ServiceSecret::Store { .. }
                            )
                        })
                    })
                })
        })
    })
}

/// The loadouts a start selects, gated by the entry's `loadout_mode`, for the checks that run
/// before the loadouts are composed.
fn selected_loadouts_for(
    global: &GlobalArgs,
    project: &camino::Utf8Path,
    entry: Option<&str>,
    args: &ActivateArgs,
) -> anyhow::Result<SelectedLoadouts> {
    let mode = box_loadout_mode(project, entry, &args.loadout)?;
    let selection = loadouts::gate_selection(start_loadout_selection(args), mode);
    let cfg = config::read_client_config(global)?;
    Ok(SelectedLoadouts {
        loadouts: loadouts::resolve_active_loadouts(selection, &cfg, global)?.loadouts,
        ignore: Some(config::read_user_policy(global)?.vars().ignore().clone()),
        service_facts: mfile::expand::ServiceFacts::default(),
        left_out_grants: std::collections::BTreeSet::new(),
    })
}

/// The loadouts an activation resolves: each `--loadout` in place of the client config's
/// `default_loadouts`, or none under `--no-loadouts`.
pub(crate) fn start_loadout_selection(args: &ActivateArgs) -> loadouts::LoadoutSelection {
    loadouts::LoadoutSelection::from_flags(&args.loadout, args.no_loadouts)
}

/// The expander version of this `min`, from the same `mfile`
/// constants the daemon reports its own from.
pub(crate) fn client_expander_version() -> String {
    minimald_rpc::expander_version(
        mfile::spec::BOX_SPEC_VERSION,
        mfile::projection::PROJECTION_VERSION,
    )
}

/// The line `min` prints before the create when the daemon's expander
/// version, `daemon`, differs from this `min`'s, or `None` when
/// they match. A report, never a refusal: the daemon's digest comparison
/// and admission check are the checks that refuse.
pub(crate) fn expander_skew_report(daemon: Option<&str>) -> Option<String> {
    minimald_rpc::expander_skew_message(&client_expander_version(), daemon)
        .map(|message| format!("warning: {message}"))
}

/// Reports a skew between this `min`'s expander version and the daemon's
/// before the create, and goes on whatever the answer.
///
/// It asks only under the version skew override. Without it, the create
/// carries `must_match_version`, and a daemon of another build refuses
/// the create. One build has one expander version, so a matched pair
/// has nothing to report, and the activation path pays no round trip.
async fn report_expander_skew(client: &mut client::Client) {
    if version_assertion().is_some() {
        return;
    }
    match client.oneshot_rpc::<minimald_rpc::GetVersion>(()).await {
        Ok(reply) => {
            let daemon = reply.expander_version.as_deref();
            tracing::info!(
                client_expander_version = %client_expander_version(),
                daemon_expander_version = daemon.unwrap_or("none"),
                "compared the expander versions before the create"
            );
            if let Some(report) = expander_skew_report(daemon) {
                eprintln!("{report}");
            }
        }
        Err(error) => tracing::warn!(
            error = %format!("{error:#}"),
            "could not read minimald's expander version; the create goes ahead"
        ),
    }
}

/// Where the project checks of a create can reach the person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProjectPrompts {
    /// A command line: a start with no terminal prints each legacy-key
    /// hint, and a store rule that asks puts its question on the terminal.
    Terminal,
    /// `min dash`: the TUI owns the screen, so each hint goes to the log
    /// and a store rule that asks is refused, as a start that cannot ask.
    Dashboard,
}

/// What the project checks give a create request: its policy, and the
/// GitHub grants and accepted store references the create mints after the
/// box registers.
#[derive(Debug)]
pub(crate) struct ProjectChecks {
    pub(crate) policy: boxes::BoxPolicy,
    pub(crate) github_grants: Vec<String>,
    /// The narrowing of each GitHub grant whose scopes name repositories.
    pub(crate) github_narrowings: std::collections::BTreeMap<String, boxes::core::bep::Narrowing>,
    pub(crate) store_grants: Vec<crate::mint::StoreGrant>,
    /// The facts the loadouts' services were judged by, for the
    /// later expansion that stores the spec.
    pub(crate) service_facts: mfile::expand::ServiceFacts,
    /// The table of minimal.toml whose `network.mode` the box took, such
    /// as `[tasks.build]`. `None` when `--network` or the default set it.
    pub(crate) mode_layer: Option<String>,
    /// The grants a run that cannot ask leaves out of its box, and the note
    /// that says so.
    pub(crate) left_out: LeftOutGrants,
}

/// What [`check_box_grants`] accepts: the warnings of the grants, the store rules that admit
/// the store references, and the minimal.toml table that declares the grants.
pub(crate) struct GrantChecks {
    pub(crate) warnings: Vec<boxes::core::bep::BepWarning>,
    pub(crate) accepted_store_rules: boxes::core::bep::StoreRules,
    pub(crate) secrets_table: String,
}

/// Refuses a box whose grants the host cannot honour, for the entry `entry` of the project at
/// `project`, a box of the network and the name resolver `host` gives, and the effective
/// `egress`. `grants` holds the entry's `network.bep`, its `secrets` and the names of its
/// `env_vars`, as [`project_bep_and_grants`] reads them. `can_ask` and `ask` answer a store rule
/// whose action is `ask`. `min box start` and `min box spec` both run it, so they refuse an
/// entry with the same message.
///
/// # Errors
///
/// The refusal of a grant, of a store reference, or of a configuration file that does not load.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_box_grants(
    global: &GlobalArgs,
    project: &camino::Utf8Path,
    entry: Option<&str>,
    host: (boxes::NetworkMode, bool),
    egress: Option<&boxes::EgressPolicy>,
    grants: (
        &boxes::core::bep::BepSettings,
        &boxes::core::bep::SecretGrants,
        &[String],
    ),
    can_ask: bool,
    ask: &mut dyn FnMut(&str) -> Result<bool, anyhow::Error>,
    store: &dyn bep::store::SecretStore,
) -> Result<GrantChecks, anyhow::Error> {
    let (network, box_zone_resolver) = host;
    let (project_bep, project_secrets, project_env) = grants;
    // Whether the box trusts CAs of its own, from the project or the client configuration, read
    // only when the spec sets a trust variable that could shadow them.
    let sets_trust_variable = project_env
        .iter()
        .any(|name| boxes::core::bep::TRUST_ENV_VARIABLES.contains(&name.as_str()));
    let trusted_cas = sets_trust_variable
        && (!crate::config::client_trusted_cas(global)?.is_empty()
            || box_entry_expansion(project, entry, true, &SelectedLoadouts::default())?
                .is_some_and(|expanded| !crate::trusted_cas::spec_pems(&expanded.spec).is_empty()));
    let secrets_table = project_secrets_table(project, entry);
    let network_bep_table = project_network_bep_table(project, entry);
    let warnings = refuse_unhonourable_grants(
        network,
        egress,
        project_bep,
        project_secrets,
        box_zone_resolver,
        project_env,
        trusted_cas,
        boxes::core::bep::BepTables {
            secrets: &secrets_table,
            network_bep: network_bep_table.as_deref(),
        },
    )?;
    let accepted_store_rules = check_store_grants(
        global,
        project_secrets,
        network,
        egress,
        can_ask,
        ask,
        store,
        &secrets_table,
    )?;
    Ok(GrantChecks {
        warnings,
        accepted_store_rules,
        secrets_table,
    })
}

/// Sets `args.network` to the box's mode, so a later [`ActivateArgs::network_mode`] gives it.
/// Every refusal comes before anything is created.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_project(
    global: &GlobalArgs,
    args: &mut ActivateArgs,
    project: &camino::Utf8Path,
    entry: Option<&str>,
    quic443: Option<boxes::core::bep::Quic443>,
    flag_overrides: (Vec<boxes::PortMapping>, Option<boxes::EgressPolicy>),
    prompts: ProjectPrompts,
    store: &dyn bep::store::SecretStore,
    selected: &SelectedLoadouts,
) -> Result<ProjectChecks, anyhow::Error> {
    check_project_with(
        global,
        args,
        project,
        entry,
        quic443,
        flag_overrides,
        prompts,
        store,
        selected,
        None,
        &ProxyHost::this_host(),
    )
}

/// [`check_project`], with `proxy_serves` saying whether a proxy serves the
/// box, where `None` asks the host, and `proxy` giving the host's proxy
/// paths and keychain. A test says them.
///
/// Three steps read the entry's `pty_enabled` ([`entry_spec_io`]). A box
/// with no terminal paints no shell over the lines printed here, so each
/// legacy-key hint and the note of a left-out grant print. Where nothing
/// can be asked, such a box leaves out a grant the project did not declare. And a yes at its approval question is kept as a rule: its
/// command starts a new box each time, so a yes for one box would be asked
/// again at the next.
#[expect(
    clippy::too_many_arguments,
    reason = "the arguments of check_project and the proxy facts a test gives"
)]
pub(crate) fn check_project_with(
    global: &GlobalArgs,
    args: &mut ActivateArgs,
    project: &camino::Utf8Path,
    entry: Option<&str>,
    quic443: Option<boxes::core::bep::Quic443>,
    flag_overrides: (Vec<boxes::PortMapping>, Option<boxes::EgressPolicy>),
    prompts: ProjectPrompts,
    store: &dyn bep::store::SecretStore,
    selected: &SelectedLoadouts,
    proxy_serves: Option<bool>,
    proxy: &ProxyHost,
) -> Result<ProjectChecks, anyhow::Error> {
    let pty_enabled = entry_spec_io(project, entry)?.pty_enabled;
    let kind = daemon_host_kind(global);
    let (port_mappings, egress) = flag_overrides;
    let mut project_egress = project_egress(project, entry)?;
    let mode_layer = project_egress
        .mode_layer
        .clone()
        .filter(|_| args.network.is_none() && project_egress.mode.is_some());
    let (network, port_mappings) = created_box_network(args, &mut project_egress, port_mappings)?;
    // Every later read of `args.network` sees the box's mode.
    args.network = Some(network);
    let service_facts = with_github_sign_in(
        service_facts_for(
            global,
            args.egress.deny_all_egress,
            store,
            network.into(),
            proxy_serves,
            selected_need_native_store(selected),
            proxy,
        ),
        &project_egress
            .uses
            .iter()
            .cloned()
            .chain(selected_loadout_uses(selected))
            .collect::<Vec<_>>(),
        &*proxy.keychain,
    );
    // A GitHub grant that only a selected loadout asks for is decided here, so a no, a deny or a
    // question nobody can answer leaves the grant out instead of refusing the box.
    let can_ask_approval = prompts == ProjectPrompts::Terminal
        && !global.no_input
        && crate::can_prompt_interactively();
    let mut ask_at_terminal = crate::credential_approval::ask_at_terminal;
    let ask: Option<crate::credential_approval::Ask<'_>> = if can_ask_approval {
        Some(&mut ask_at_terminal)
    } else {
        None
    };
    let (service_facts, loadout_github) = loadout_github_grant(
        service_facts,
        global,
        project,
        entry,
        &project_egress.uses,
        selected,
        ask,
    )?;
    if let Some(lines) = &loadout_github.note {
        // At a terminal the shell's first paint would hide the lines, so they go to the log. Off a
        // terminal they print once a day per project root (the folder of its `minimal.toml`), and
        // never before a box shell.
        let shown = !can_ask_approval
            && prompts == ProjectPrompts::Terminal
            && !args.attach
            && crate::human_output::DailyNotes::for_run(global).is_none_or(|notes| {
                notes.first_today(
                    GITHUB_TOKEN_NOTE,
                    note_project_root(project).as_std_path(),
                    crate::human_output::today(),
                )
            });
        if shown {
            crate::human_output::to_stderr(&github_token_note(
                crate::human_output::Style::for_stderr(),
                lines,
            ));
        } else {
            tracing::info!(note = %lines.join("\n"), "a loadout's GitHub grant is left out");
        }
    }
    let selected = SelectedLoadouts {
        service_facts,
        ..selected.clone()
    };
    let can_ask = can_ask_approval;
    // A box with no terminal that cannot ask leaves out a grant
    // that nothing decides and that only a selected loadout or a service of
    // `network.uses` gives, instead of refusing the create. The checks
    // below, the mint and the stored spec all leave it out.
    let left_out = if !pty_enabled && !can_ask {
        undecided_grants_left_out(
            global,
            project,
            entry,
            &selected,
            project_egress.uses_layer.as_deref(),
        )?
    } else {
        LeftOutGrants::default()
    };
    // No box shell follows, so the note stays on screen.
    for line in &left_out.note {
        eprintln!("{line}");
    }
    let selected = SelectedLoadouts {
        left_out_grants: left_out.variables.clone(),
        ..selected
    };
    let (project_bep, project_secrets, project_env, project_quic443) =
        project_bep_and_grants(project, entry, &selected)?;
    // A legacy key spelling still loads. A start with no terminal
    // prints its hint, and an interactive start logs it, so no line
    // prints before the box shell. A box with no terminal has no box
    // shell, so each hint prints.
    let headless = prompts == ProjectPrompts::Terminal
        && (args.no_prompt || global.no_input || !can_prompt_interactively());
    for hint in &project_egress.hints {
        if headless || !pty_enabled {
            eprintln!("{hint}");
        } else {
            tracing::warn!(hint = %hint, "the project's network keys use a legacy spelling");
        }
    }
    let uses_layer = project_egress.uses_layer.clone();
    let mut egress = box_effective_egress(project_egress, egress, network.into(), &args.egress)?;
    // What the selected loadouts bring joins after the
    // box's own `uses`. A service a loadout names that the box left out adds
    // nothing, and says why in the log.
    let loadout_expansion = box_entry_expansion(project, entry, true, &selected)?;
    if let Some(entry) = entry.filter(|_| !pty_enabled) {
        let written_name = args.name.is_some()
            || loadout_expansion
                .as_ref()
                .is_some_and(|expanded| expanded_box_name(&expanded.spec).is_some());
        refuse_unnamed_own_ip_run_on_vm_host(
            network.into(),
            kind,
            mode_layer.as_deref(),
            written_name,
            entry,
        )?;
    }
    if let Some(expanded) = &loadout_expansion {
        for service in expanded
            .loadout_services
            .iter()
            .filter(|s| s.left_out.is_some())
        {
            tracing::info!(
                loadout = %service.loadout,
                service = %service.service,
                reason = service.left_out.as_deref().unwrap_or_default(),
                "a loadout's service is left out of the box"
            );
        }
        resolve_loadout_network(
            &expanded.loadout_network,
            &expanded.loadout_services,
            network.into(),
            args.egress.deny_all_egress,
            &mut egress,
        );
    }
    tracing::debug!(
        egress = ?egress.policy,
        sources = ?egress.sources,
        "the create request's effective egress"
    );
    let mut policy = boxes::BoxPolicy {
        // The lane is the box's own declaration, never a default: a box that did not ask for a
        // credentialed upstream keeps every frame it sends to the proxy's address refused at the
        // host-side gate, whatever its egress rules say.
        credentialed_upstream: credentialed_upstream_for(
            args.credentialed_upstream,
            &project_bep,
            &project_secrets,
        ),
        // The declared stance is a setting of every box, lane or not, so a declared `block` reaches
        // the gate of a box with no credentialed upstream. `--quic443` replaces the declared
        // stance.
        quic443: quic443.or(project_quic443),
        ..network_override_policy(args, port_mappings, egress.policy)
    };

    // A box spec with a grant it cannot honour is refused here, before the daemon starts and
    // before anything is created. Each store reference needs a rule that admits it, inside the
    // box's egress. Each accepted reference gets a store handle, sealed as a `store` member at the
    // mint below.
    let GrantChecks {
        warnings,
        accepted_store_rules,
        secrets_table,
    } = check_box_grants(
        global,
        project,
        entry,
        creation_host(kind, args),
        policy.egress.as_ref(),
        (&project_bep, &project_secrets, &project_env),
        can_ask,
        &mut |question| crate::cmd::confirm(question, false),
        store,
    )?;
    for warning in &warnings {
        eprintln!("warning: {warning}");
    }
    let store_grants = store_grants(&project_secrets, &accepted_store_rules)?;
    // A `dns` or `both` box resolves each accepted rule's upstream to the proxy, so the gate needs
    // the authorities.
    put_store_upstreams(&mut policy, &accepted_store_rules);
    // A GitHub grant needs a node-local proxy, and then a held sign-in. Only the item's metadata
    // is read, and nothing asks for a sign-in.
    let github_grants = check_github_grants(
        &project_secrets,
        proxy.absence(global),
        &*proxy.keychain,
        &secrets_table,
    )?;
    // The credentials the box would hold are approved for this project, after every check that the
    // user holds each one, so nobody is asked to approve a credential that is then refused. The
    // approval is of the project root, where the `minimal.toml` is, not of the directory the
    // command runs in.
    let approval_root = crate::cmd::project::resolve_upload_root_quiet(project)
        .unwrap_or_else(|_| project.to_path_buf());
    let cannot_ask = if can_ask {
        None
    } else if prompts == ProjectPrompts::Dashboard {
        Some(crate::credential_approval::CannotAsk::Dashboard)
    } else if global.no_input {
        Some(crate::credential_approval::CannotAsk::NoInput)
    } else {
        Some(crate::credential_approval::CannotAsk::NoTerminal)
    };
    let github_narrowings = github_narrowings(&project_secrets, &secrets_table)?;
    let askers = grant_askers(
        &project_secrets,
        loadout_expansion.as_ref(),
        uses_layer.as_deref(),
        &secrets_table,
    );
    // A loadout's GitHub grant the person approved above is not asked again.
    let mut to_approve = project_secrets.clone();
    if let Some(approved) = &loadout_github.approved {
        drop_approved(&mut to_approve, approved);
    }
    // The command of a box with no terminal starts a new box each time, so
    // a yes at its question is kept as a rule, and the next box of the
    // project asks nothing.
    approve_credentials(
        global,
        &approval_root,
        &to_approve,
        cannot_ask,
        &askers,
        !pty_enabled,
    )?;
    Ok(ProjectChecks {
        policy,
        github_grants,
        github_narrowings,
        store_grants,
        service_facts,
        mode_layer,
        left_out,
    })
}

/// The variables the box that `create` would make from the project at `project` sets for its
/// connection, read as [`check_project_with`] reads its credentialed upstream. Nothing is asked and
/// nothing is created.
pub(crate) fn run_box_connection_vars(
    global: &GlobalArgs,
    create: &BoxCreate,
    project: &camino::Utf8Path,
) -> anyhow::Result<ConnectionVars> {
    let args = &create.args;
    let entry = create.options.entry.as_deref();
    let selected = selected_loadouts_for(global, project, entry, args)?;
    let (port_mappings, _) = flag_network_overrides(args)?;
    let mut project_egress = project_egress(project, entry)?;
    let (network, _) = created_box_network(args, &mut project_egress, port_mappings)?;
    let facts = service_facts_for(
        global,
        args.egress.deny_all_egress,
        &bep::store::HostStore,
        network.into(),
        None,
        selected_need_native_store(&selected),
        &create.proxy_host,
    );
    let selected = SelectedLoadouts {
        service_facts: with_github_sign_in(
            facts,
            &project_egress.uses,
            &*create.proxy_host.keychain,
        ),
        ..selected
    };
    let (bep, secrets, _, _) = project_bep_and_grants(project, entry, &selected)?;
    let upstream = credentialed_upstream_for(args.credentialed_upstream, &bep, &secrets);
    Ok(ConnectionVars::of(
        upstream.as_ref(),
        network.into(),
        daemon_host_kind(global),
    ))
}

/// The variables a box sets for its connection, so a run cannot set them
/// for the box's first process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ConnectionVars {
    /// The git credential helper's `GIT_CONFIG_*` pairs, set for
    /// a box with a credentialed upstream.
    pub(crate) git: bool,
    /// The proxy variables, set where the box's settings steer
    /// its environment at the proxy and the upstream is in effect for its
    /// network on its host.
    pub(crate) proxy: bool,
}

impl ConnectionVars {
    pub(crate) fn of(
        upstream: Option<&boxes::CredentialedUpstream>,
        network: boxes::NetworkMode,
        kind: paths::HostKind,
    ) -> Self {
        let Some(upstream) = upstream else {
            return Self::default();
        };
        Self {
            git: true,
            proxy: upstream.bep.steers_proxy_env()
                && boxes::CredentialedUpstream::in_effect(network, kind),
        }
    }
}

/// Approve every credential of `secrets` for the project at `project`, or
/// refuse the creation: exit 5 for a denial or a no, exit
/// 2 for an `ask` that `can_ask` cannot answer, and exit 3 for a table that is
/// not valid. A project file never supplies a table. With `keeps_approval`,
/// for a box with no terminal, a yes is remembered as a rule.
fn approve_credentials(
    global: &GlobalArgs,
    project: &camino::Utf8Path,
    secrets: &boxes::core::bep::SecretGrants,
    cannot_ask: Option<crate::credential_approval::CannotAsk>,
    askers: &std::collections::BTreeMap<String, crate::credential_approval::Asker>,
    keeps_approval: bool,
) -> Result<(), anyhow::Error> {
    if secrets.is_empty() {
        return Ok(());
    }
    let policy_path = crate::config::user_policy_path(global);
    let organization = std::path::Path::new(crate::config::ORGANIZATION_CONFIG_PATH);
    let home = ::dirs::home_dir().unwrap_or_default();
    let (user, organization_rules) =
        crate::credential_approval::read_tables(&policy_path, organization, &home)?;
    let project = crate::credential_approval::project_of(project.as_std_path());
    crate::credential_approval::approve(
        secrets,
        &project,
        &crate::credential_approval::Tables {
            user: &user,
            organization: &organization_rules,
            policy_path: &policy_path,
            organization_path: organization,
            keeps_approval,
        },
        cannot_ask,
        askers,
        &mut crate::credential_approval::ask_at_terminal,
        &mut |rule, error| {
            crate::credential_approval::report_unsaved(&policy_path, rule, error);
        },
    )
}

/// Who asked for each grant of `secrets`, for the approval's question and
/// refusal: a service of the box's `uses`, a loadout's service with
/// the hosts it adds, or the `[secrets]` table that declares it.
fn grant_askers(
    secrets: &boxes::core::bep::SecretGrants,
    expansion: Option<&BoxEntryExpansion>,
    uses_layer: Option<&str>,
    declared: &str,
) -> std::collections::BTreeMap<String, crate::credential_approval::Asker> {
    use crate::credential_approval::Asker;
    secrets
        .keys()
        .map(|variable| {
            let derived = expansion.and_then(|e| {
                e.derived_grants
                    .iter()
                    .find(|d| d.variable == *variable && !d.declared_instead)
            });
            let by_loadout = expansion.and_then(|e| {
                e.loadout_services
                    .iter()
                    .find(|l| l.grant.as_deref() == Some(variable.as_str()))
            });
            let asker = if let Some(derived) = derived {
                Asker {
                    who: format!(
                        "the {} service, which {} uses,",
                        derived.service,
                        uses_layer.unwrap_or(mfile::MFILE_NAME)
                    ),
                    ..Asker::default()
                }
            } else if let Some(l) = by_loadout {
                Asker {
                    who: format!("the {} loadout's {} service", l.loadout, l.service),
                    loadout: Some(l.loadout.clone()),
                    hosts: boxes::core::services::service(&l.service)
                        .map(service_host_set)
                        .unwrap_or_default(),
                }
            } else {
                Asker {
                    who: declared_in(declared),
                    ..Asker::default()
                }
            };
            (variable.clone(), asker)
        })
        .collect()
}

/// The grants a run that cannot ask leaves out of its box, and the lines
/// that tell the person.
#[derive(Debug, Default)]
pub(crate) struct LeftOutGrants {
    pub(crate) variables: std::collections::BTreeSet<String>,
    /// The lines of the note, printed on stderr. Empty when nothing is left
    /// out.
    pub(crate) note: Vec<String>,
}

/// Removes from `spec` each grant of `left_out`, the grants that a create that cannot ask leaves
/// out, and `secrets` when none is left. The service's hosts stay.
pub(crate) fn remove_left_out_grants(
    spec: &mut toml::Table,
    left_out: &std::collections::BTreeSet<String>,
) {
    if !left_out.is_empty()
        && let Some(toml::Value::Table(secrets)) = spec.get_mut("secrets")
    {
        secrets.retain(|variable, _| !left_out.contains(variable));
        if secrets.is_empty() {
            spec.remove("secrets");
        }
    }
}

/// The grants of the box of a run that cannot ask that the run leaves out. A credential is left
/// out when no rule or default decides it for the project and each variable that holds it comes
/// from a service: one that a selected loadout names, or one of the box's own `network.uses`, which
/// `uses_layer` sets. A credential that the project's `[secrets]` or the entry's own table declares
/// is not left out, so the approval refuses the run. The service's hosts stay.
///
/// A policy that does not read leaves every grant in, so the approval reports the error.
pub(crate) fn undecided_grants_left_out(
    global: &GlobalArgs,
    project: &camino::Utf8Path,
    entry: Option<&str>,
    selected: &SelectedLoadouts,
    uses_layer: Option<&str>,
) -> anyhow::Result<LeftOutGrants> {
    use crate::credential_approval as approval;
    let mut left_out = LeftOutGrants::default();
    let Some(expanded) = box_entry_expansion(project, entry, true, selected)? else {
        return Ok(left_out);
    };
    let secrets = match expanded.spec.get("secrets") {
        Some(value) => {
            boxes::core::bep::deserialize_project_secrets(value.clone()).map_err(|error| {
                ProjectFileInvalid {
                    error: mfile::Error::Format(error),
                }
            })?
        }
        None => return Ok(left_out),
    };
    // The service that gives `variable`, in words, or `None` for a grant
    // that the project declares.
    let given_by = |variable: &str| -> Option<String> {
        if let Some(derived) = expanded
            .derived_grants
            .iter()
            .find(|d| d.variable == variable && !d.declared_instead)
        {
            return Some(format!(
                "{} names the service {} in network.uses.",
                declared_in(uses_layer.unwrap_or(mfile::MFILE_NAME)),
                derived.service
            ));
        }
        expanded
            .loadout_services
            .iter()
            .find(|l| l.grant.as_deref() == Some(variable))
            .map(|l| format!("The loadout {} names the service {}.", l.loadout, l.service))
    };
    let policy_path = crate::config::user_policy_path(global);
    let organization = std::path::Path::new(crate::config::ORGANIZATION_CONFIG_PATH);
    let home = ::dirs::home_dir().unwrap_or_default();
    let Ok((user, organization_rules)) = approval::read_tables(&policy_path, organization, &home)
    else {
        return Ok(left_out);
    };
    let root = crate::cmd::project::resolve_upload_root_quiet(project)
        .unwrap_or_else(|_| project.to_path_buf());
    let project = approval::project_of(root.as_std_path());
    let tables = approval::Tables {
        user: &user,
        organization: &organization_rules,
        policy_path: &policy_path,
        organization_path: organization,
        keeps_approval: false,
    };
    // One decision for each distinct credential, with every variable that
    // holds it, as the approval decides them.
    let mut credentials: Vec<(Vec<String>, boxes::credential_rules::Credential)> = Vec::new();
    for (variable, credential) in approval::credentials(&secrets) {
        match credentials
            .iter_mut()
            .find(|(_, seen)| seen.same_as(&credential))
        {
            Some((variables, _)) => variables.push(variable),
            None => credentials.push((vec![variable], credential)),
        }
    }
    let shown = project
        .main_root
        .as_ref()
        .unwrap_or(&project.root)
        .display();
    let policy = policy_path.display();
    for (variables, credential) in credentials {
        let decision = approval::decision_for(&credential, &project, &tables);
        if decision.action != boxes::credential_rules::CredentialAction::Ask {
            continue;
        }
        let Some(givers) = variables
            .iter()
            .map(|variable| given_by(variable))
            .collect::<Option<Vec<String>>>()
        else {
            continue;
        };
        let vars = variables.join(", ");
        left_out
            .note
            .push(format!("This box starts without the credential {vars}."));
        for giver in givers {
            if !left_out.note.contains(&giver) {
                left_out.note.push(giver);
            }
        }
        if matches!(
            decision.source,
            boxes::credential_rules::Source::Rule { .. }
        ) {
            left_out.note.push(format!(
                "{} asks for the credential {vars} at every creation, and min cannot ask here.",
                approval::decided_by(&decision.source, &tables)
            ));
        } else if !approval::rule_can_name(&project) {
            left_out.note.push(format!(
                "No rule approves the credential {vars} for {shown}, and min cannot ask here."
            ));
            left_out.note.push(
                "A rule cannot name this project, because its path holds one of the \
                 characters * ? [ { or \\."
                    .to_owned(),
            );
        } else {
            left_out.note.push(format!(
                "No rule in {policy} approves the credential {vars} for {shown}, and min \
                 cannot ask here."
            ));
            left_out.note.push(format!(
                "To give new boxes in this project the credential, add these lines to {policy}:"
            ));
            left_out.note.extend(approval::rule_lines(
                &policy_path,
                &approval::remembered_rule(&project, &credential, true),
            ));
        }
        left_out.variables.extend(variables);
    }
    Ok(left_out)
}

/// What the loadout prep of a create does with lifecycle hooks: nothing
/// under `--no-hooks`, else it checks the project's own hooks.
fn hook_prep(no_hooks: bool) -> loadouts::HookPrep {
    if no_hooks {
        loadouts::HookPrep::Disabled
    } else {
        loadouts::HookPrep::Enforce
    }
}

/// What a create does when a skipped upload would drop the project's
/// lifecycle hooks. Under `--no-hooks` the hooks are already off, so it
/// says nothing. Otherwise the box is refused before its create.
fn dropped_hooks_policy(no_hooks: bool) -> DroppedHooksPolicy {
    if no_hooks {
        DroppedHooksPolicy::Ignore
    } else {
        DroppedHooksPolicy::Refuse
    }
}

/// Writes what a create prints once its box exists: the classifier
/// advisory the create reply carries, the deny-all default note
/// for an `own_ip` box with no egress rules on a daemon that has not opted
/// out, and the masked form of each subnet flag that
/// carries host bits. `mode_layer` is the table that set an `own_ip` mode,
/// when the file set it.
pub(crate) fn write_create_notices(
    out: &mut impl std::io::Write,
    request: &minimald_rpc::CreateSessionRequest,
    created: &minimald_rpc::CreateSessionResponse,
    egress: &crate::EgressArgs,
    mode_layer: Option<&str>,
) -> std::io::Result<()> {
    crate::write_classifier_advisory(out, created)?;
    if request.config.network == boxes::NetworkMode::OwnIp
        && request.config.policy.egress.is_none()
        && created.deny_all_opt_out != Some(true)
        && let Some(note) = crate::deny_all_default_notice(boxes::EGRESS_DEFAULT_PHASE, mode_layer)
    {
        writeln!(out, "{note}")?;
    }
    for line in crate::subnet_notices(egress) {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// Writes [`write_create_notices`] to `out`. Best-effort: an `out` that
/// cannot take the notices must not fail a box that exists.
fn print_create_notices(
    out: &mut impl std::io::Write,
    request: &minimald_rpc::CreateSessionRequest,
    created: &minimald_rpc::CreateSessionResponse,
    egress: &crate::EgressArgs,
    mode_layer: Option<&str>,
) {
    if let Err(error) = write_create_notices(out, request, created, egress, mode_layer) {
        tracing::debug!(%error, "the create's network notices did not print");
    }
}

/// What [`activate_box`] creates a box from: the flags, the settings no
/// flag carries, and the host facts about the Box Egress Proxy.
pub(crate) struct BoxCreate {
    pub(crate) args: ActivateArgs,
    pub(crate) options: ActivationOptions,
    /// The user policy the loadouts are gated by, when the caller already
    /// read and amended it. `None` reads it.
    pub(crate) user_policy: Option<boxes::core::policy::UserPolicy>,
    pub(crate) proxy_host: ProxyHost,
}

impl BoxCreate {
    /// A box created from `args` and `options`, with this host's proxy facts.
    pub(crate) fn session(args: ActivateArgs, options: impl Into<ActivationOptions>) -> Self {
        Self {
            args,
            options: options.into(),
            user_policy: None,
            proxy_host: ProxyHost::this_host(),
        }
    }
}

/// A box [`activate_box`] left active, with what the caller needs to
/// report it and attach to it.
pub(crate) struct ActiveBox {
    pub(crate) id: boxes::SessionId,
    pub(crate) name: Option<String>,
    /// The activation's daemon connection, held until the caller is done.
    pub(crate) client: client::Client,
    pub(crate) kind: paths::HostKind,
    pub(crate) network: boxes::NetworkMode,
    pub(crate) control_sock: Option<std::path::PathBuf>,
    /// Why the box took a number, printed with its result.
    pub(crate) numbered_line: Option<NumberedName>,
    /// How the box's name opens on this host, when its address alone does not say it. Printed dim
    /// under the result line.
    pub(crate) names_line: Option<String>,
    /// The Box Type of the box's spec, which its result line names.
    pub(crate) box_type: Option<String>,
    pub(crate) attach: bool,
    /// The project root the record holds, where the box's tree
    /// was uploaded from.
    pub(crate) project_root: camino::Utf8PathBuf,
    /// The `execution.timeout` of the box's stored spec, in seconds.
    pub(crate) timeout: Option<u64>,
}

impl std::fmt::Debug for ActiveBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveBox")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("network", &self.network)
            .field("control_sock", &self.control_sock)
            .field("numbered_line", &self.numbered_line)
            .field("names_line", &self.names_line)
            .field("attach", &self.attach)
            .field("project_root", &self.project_root)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// The end of a start from the command line: print the box's id and its
/// lines, then attach this terminal to the box when the start asked to.
pub(crate) async fn enter_active_box(
    global: &GlobalArgs,
    active: ActiveBox,
) -> Result<(), anyhow::Error> {
    let ActiveBox {
        id,
        name: box_name,
        client: _client,
        kind,
        network,
        control_sock,
        numbered_line,
        names_line,
        box_type,
        attach,
        project_root: _,
        timeout: _,
    } = active;
    // The bare id is for a script: it prints when the start does not attach or stdout is not a
    // terminal.
    if start_prints_id(attach, std::io::stdout().is_terminal()) {
        println!("{id}");
    }
    crate::output::record_box_id(&id.to_string());
    // A start that does not attach ends with its result line. An attached start prints none
    // before the shell, whose first paint would wipe it, and the line after the shell names the
    // box instead.
    if !attach {
        crate::human_output::to_stderr(&start_result_lines(
            crate::human_output::Style::for_stderr(),
            &id,
            box_name.as_deref(),
            box_type.as_deref(),
            numbered_line.as_ref(),
            names_line.as_deref(),
        ));
    }

    // A `host_ip` box on a VM host names each of its
    // mirrored ports that another program on the host holds. Printed only
    // when the activation does not attach, so no line is lost under the
    // shell's first paint.
    if !attach && kind == paths::HostKind::Minvmd && network == boxes::NetworkMode::HostNet {
        crate::resolver::print_mirror_collisions(control_sock.clone()).await;
    }

    if attach {
        // No line before the shell, as its first paint would wipe it. The attach goes by the id,
        // and its lines name the box by its name. It sees boxes of every type.
        let attached = super::attach::attach_command(
            global,
            super::attach::START_ATTACH_VERB,
            Some(&id.to_string()),
        )
        .await;
        return crate::client_file::finish_after_attach(attached);
    }

    crate::client_file::finish_after_attach(Ok(()))
}

/// The activation flow that bare `min` and `min session start` share: it
/// creates the box and leaves it active. `create.options` carries
/// `offer_scaffold`, which gates the `minimal.toml` scaffold offer.
pub(crate) async fn activate_box(
    global: &GlobalArgs,
    create: BoxCreate,
) -> Result<ActiveBox, anyhow::Error> {
    if !in_one_project_reading() {
        return with_one_project_reading(Box::pin(activate_box(global, create))).await;
    }
    let BoxCreate {
        mut args,
        options,
        user_policy: user_policy_override,
        proxy_host,
    } = create;
    let offer_scaffold = options.offer_scaffold;
    // A box shell follows an attaching start, so the hints of `minimal.toml` wait for a later
    // command.
    if args.attach && can_prompt_interactively() {
        crate::human_output::hold_hints();
    }
    let (utf8_path, abs_path, port_mappings, egress) = ActivationStep::CheckArguments
        .run(async {
            let effective_path = match (&args.path, &global.repo_dir) {
                (Some(p), _) => std::path::PathBuf::from(p),
                (None, Some(dir)) => dir.clone(),
                (None, None) => std::path::PathBuf::from("."),
            };

            let project_path = std::fs::canonicalize(&effective_path).with_context(|| {
                format!("Cannot resolve project path '{}'", effective_path.display())
            })?;

            let utf8_path = camino::Utf8PathBuf::from_path_buf(project_path)
                .map_err(|_| anyhow::anyhow!("Project path is not valid UTF-8"))?;
            let abs_path =
                paths::HostAbsPath::try_new(utf8_path.clone()).context("Invalid project path")?;

            let (port_mappings, egress) = flag_network_overrides(&args)?;
            Ok::<_, anyhow::Error>((utf8_path, abs_path, port_mappings, egress))
        })
        .await?;
    // The loadouts are read before the checks, so the checks see the grants and the hosts they
    // bring.
    let early_selected =
        selected_loadouts_for(global, &utf8_path, options.entry.as_deref(), &args)?;
    // The project check leaves a GitHub grant out when no proxy serves the
    // box, and the VM host daemon is what starts the proxy. A project that
    // does not read here starts nothing: the check below reports it. A box
    // that ends with its run keeps the check first.
    let sign_in_uses: Vec<String> = project_egress(&utf8_path, options.entry.as_deref())
        .map(|egress| egress.uses)
        .unwrap_or_default()
        .into_iter()
        .chain(selected_loadout_uses(&early_selected))
        .collect();
    if daemon_starts_before_project_check(
        daemon_host_kind(global),
        entry_spec_io(&utf8_path, options.entry.as_deref())
            .is_ok_and(|io| io.entrypoint_needs_its_creator()),
        &sign_in_uses,
        || proxy_host.absence(global).is_some(),
        || sign_in_held(&*proxy_host.keychain).unwrap_or(false),
    ) {
        ActivationStep::StartDaemonForSignIn
            .run(async {
                ensure_daemon(global)?;
                // The daemon answers before its proxy does. A proxy that
                // never answers leaves the grant out, as before.
                let answers = wait_until(
                    PROXY_ANSWER_WAIT,
                    PROXY_ANSWER_POLL,
                    || proxy_host.absence(global).is_none(),
                    tokio::time::sleep,
                )
                .await;
                if !answers {
                    tracing::warn!(
                        waited = ?PROXY_ANSWER_WAIT,
                        "the Box Egress Proxy did not answer after the VM host daemon started"
                    );
                }
                Ok(())
            })
            .await?;
    }
    let ProjectChecks {
        policy,
        mut github_grants,
        mut github_narrowings,
        store_grants,
        service_facts,
        mode_layer,
        left_out,
    } = ActivationStep::CheckProject
        .run(async {
            check_project_with(
                global,
                &mut args,
                &utf8_path,
                options.entry.as_deref(),
                options.quic443,
                (port_mappings, egress),
                ProjectPrompts::Terminal,
                &bep::store::HostStore,
                &early_selected,
                None,
                &proxy_host,
            )
        })
        .await?;
    ActivationStep::StartDaemon
        .run(async { ensure_daemon(global) })
        .await?;

    // The request carries a name only for `--name`. With none, the daemon names the box from its
    // spec's entry. A held name is refused below: the command ends with exit 2, naming the holder.

    let network: boxes::NetworkMode = args.network_mode().into();

    // The daemon sources `username` from the authenticated SSH connection context, so the client
    // does not send it. `box_addresses` lands just before the create. The registration is the last
    // fallible client-side step, so a loadout, policy or hook failure between here and there never
    // strands a row on the host.
    let mut request =
        minimald_rpc::CreateSessionRequest::new(String::new(), abs_path.clone(), network, policy);
    request.config.name = request_name(args.name.as_deref());
    request.config.hooks_enabled = !args.no_hooks;
    // The version gate: a daemon of another build refuses the create
    // outright, before it allocates anything to tear down. `None` under the
    // skew override, which is what lets an operator proceed.
    request.must_match_version = version_assertion();

    // Resolved before the daemon connection opens, so a malformed mfile in an ancestor fails before
    // a draft session exists on the daemon. Also resolved before the loadout prep, which checks the
    // project's own hooks and sizes the finalize budget against the project root, not the directory
    // the command was invoked from. Only a start that sets `skip_upload` goes without an upload.
    let upload_root = if args.skip_upload {
        None
    } else {
        Some(resolve_upload_root(&utf8_path)?)
    };
    // The record's project root, set on the request below with
    // or without an upload.
    let project_root = activation_project_root(upload_root.as_deref(), &utf8_path)?;

    let (
        policy_path,
        initial_policy,
        compose_options,
        hook_scripts,
        finalize_hook_budget,
        contribution,
        user_policy,
        selected,
    ) = ActivationStep::ResolveLoadouts
        .run(async {
            // The loadouts resolve and compose before the daemon connection opens, so a missing or
            // malformed loadout file fails without touching the daemon.
            let policy_path = config::user_policy_path(global);
            // The box's loadout mode, read before
            // any loadout file. A sealed box selects none and prints nothing
            // about its skipped defaults.
            let mode = box_loadout_mode(&project_root, options.entry.as_deref(), &args.loadout)?;
            let selection = loadouts::gate_selection(start_loadout_selection(&args), mode);
            // The project root the upload will carry, so the project's own
            // hooks are checked and its `[session]` timeouts size the finalize
            // budget; a subdirectory invocation must not look empty.
            let hooks = hook_prep(args.no_hooks);
            let cfg = config::read_client_config(global)?;
            let inputs = loadouts::prepare_activation_inputs_with_config(
                &cfg,
                global,
                &project_root,
                options.entry.as_deref(),
                selection.clone(),
                hooks,
                user_policy_override,
            )
            .map_err(print_file_refusal)?;
            inputs.diagnostics.print();
            // The selected loadouts are the ones the checks and the mint read, not a second read of
            // the loadout files, so the stored spec holds the grants that were checked, approved
            // and minted.
            let selected = SelectedLoadouts {
                loadouts: early_selected.loadouts.clone(),
                ignore: Some(inputs.user_policy.vars().ignore().clone()),
                service_facts,
                left_out_grants: left_out.variables.clone(),
            };

            // The scaffold offer comes after the loadouts resolve and compose, so a bad `--loadout`
            // errors before anything prints and the user is never told the session is proceeding
            // and then that it is not. A start without an upload never sends a `minimal.toml`, so
            // offering to create one there would only write a file the session ignores.
            if offer_scaffold && !args.skip_upload {
                offer_mfile_scaffold(
                    &utf8_path,
                    global,
                    Some(
                        "Continuing without one; the session gets a default environment. \
                 Run 'min init' to give the project its own config.",
                    ),
                )?;
            }

            // The loadouts a start applies are a detail: `-v` prints them.
            if global.verbose {
                inputs.announce_loadouts();
            }

            Ok::<_, anyhow::Error>((
                policy_path,
                inputs.initial_policy,
                inputs.compose_options,
                inputs.hook_scripts,
                inputs.hook_budget,
                inputs.contribution,
                inputs.user_policy,
                selected,
            ))
        })
        .await?;

    // One span covers the expansion and the compose call that sends the box's expanded entry, and
    // names the Box Type the stored spec names.
    use tracing::Instrument as _;
    let entry_span = tracing::info_span!("box_entry", box_type = tracing::field::Empty);
    let mut contribution = contribution;
    let dropped_hooks = dropped_hooks_policy(args.no_hooks);

    // The upload decision needs no TTY, as the interactive `Confirm` is answered at the upload step
    // once the session exists, so it resolves here, before the create. A `$HOME` whose lifecycle
    // hooks a skip would drop refuses here rather than after a session and its row exist.
    let upload_plan = ActivationStep::PlanUpload
        .run(async {
            // The entry's expansion, the project root, and the box's spec with its expanded hooks
            // go on after every flag and the project's policy are on the request.
            entry_span.in_scope(|| {
                put_box_entry(
                    &mut request,
                    &mut contribution,
                    &BoxEntryCreate {
                        dir: &utf8_path,
                        project_root: &project_root,
                        entry: options.entry.as_deref(),
                        entry_io: options.entry_io,
                        box_name: options.box_name.as_deref(),
                        selected: &selected,
                        global: Some(global),
                        entry_args: &options.entry_args,
                    },
                )
            })?;
            if let Some(box_type) = request
                .spec
                .as_ref()
                .and_then(|spec| spec.get("box")?.get("type")?.as_str())
            {
                entry_span.record("box_type", box_type);
            }
            add_vpn_network_names(&mut request, &options.vpn_network_names)?;
            // The mint below reads the GitHub reach of the spec
            // this request carries.
            (github_grants, github_narrowings) =
                stamped_github_reach(&request, (&github_grants, &github_narrowings))?;

            let Some(root) = upload_root else {
                return Ok::<_, anyhow::Error>(UploadPlan::Skip);
            };
            let headless = args.no_prompt || global.no_input || !can_prompt_interactively();
            let decision =
                decide_workspace_upload(&root, headless, std::env::home_dir().as_deref());
            if dropped_hooks == DroppedHooksPolicy::Refuse {
                refuse_dropped_hooks_before_create(
                    decision,
                    &root,
                    options.entry.as_deref(),
                    CLI_DROPPED_HOOKS_REMEDY,
                )?;
            }
            Ok(UploadPlan::Workspace { root, decision })
        })
        .await?;
    // The spec's hooks are the ones the daemon runs in this box, so they
    // size the finalize. A request with no hook list, or with a spec that
    // does not read back, keeps the loadout prep's budget.
    let finalize_hook_budget = spec_activate_hook_budget(&request).unwrap_or(finalize_hook_budget);

    // Every later step reads the spec the create sends.
    let io = request_spec_io(&request)?;
    // The stored spec's timeout, for a caller that reports a run past it.
    let timeout = request
        .spec
        .as_ref()
        .and_then(|spec| spec.get("execution")?.get("timeout")?.as_u64());

    // Not `connect_daemon`: the version gate travels on the `CreateSession` below rather than on a
    // `GetVersion` sent ahead of it, so activation pays no extra round trip.
    let mut client = ActivationStep::ConnectDaemon
        .run(connect_daemon_unchecked(global))
        .await?;
    // A skewed expander is reported, and the create goes on.
    report_expander_skew(&mut client).await;

    // An own-address box on a VM-backed host registers with the VM host daemon just before the
    // create. The host allocates the box's switch and loopback addresses into the table its egress
    // gate decides by and hands them back, and the create request carries them so the in-VM daemon
    // attaches with the handed switch address instead of drawing its own. A `host_ip` box shares
    // the node's own row, so it registers no row of its own and its name is held in the zone
    // instead once the session is active. A `none` box, or a native daemon with no box table,
    // registers nothing. A `host_ip` box that declares a credentialed upstream registers for its
    // box id alone: the host mints the id and hands it no address, and the proxy serves the box's
    // grants under that id. A registration that cannot be made ends the activation here, with its
    // cause. No session exists yet to clean up, and a box that went on to create unregistered would
    // run with no host-side row to decide its egress by, so this is the one failure that never
    // falls back. Past here, the row exists and every later failure owes it its creator's
    // withdrawal, which the sites below send. The control socket is resolved once, here, and the
    // withdrawals ride on it.
    let kind = daemon_host_kind(global);
    let control_sock = vm_host_control_sock(kind, global.minimal_dir.as_deref());
    // The row is registered under the name the daemon will give the box:
    // `--name`, else the spec's, else the derived name. A live row that holds it
    // refuses the registration, and the refusal ends the activation.
    let mut box_name = created_box_name(&request);
    tracing::info!(
        requested_name = ?request.config.name,
        box_name = ?box_name,
        name_source = if request.config.name.is_some() {
            "--name or [box] name"
        } else {
            "project and entry"
        },
        "creating the box under the name the daemon gives it"
    );
    // A fresh-instance or derived-name `host_ip` grant box registers under a creation key of its
    // own, and the create carries the key so the in-VM daemon's id mint finds the registration
    // after it names the box `<base>` or `<base>-<n>`. Every withdrawal before and after the create
    // names the row by the name it registered under.
    let host_ip_registration = host_ip_registration_key(&request, box_name.as_deref())?;
    if let Some(key) = &host_ip_registration {
        tracing::info!(
            box_name = ?box_name,
            host_ip_registration = %key,
            "registering the host_ip box under a creation key of its own"
        );
    }
    let mut registered = ActivationStep::RegisterBox
        .run(async {
            let registration_name = host_ip_registration.as_deref().or(box_name.as_deref());
            let registered = match registration_name {
                Some(name) => {
                    match register_box_for_activation(
                        kind,
                        global.minimal_dir.as_deref(),
                        request.config.network,
                        name,
                        &request.config.policy,
                    )
                    .await
                    {
                        Ok(registered) => registered,
                        // A live row holds the name. The refusal names the box that holds it and
                        // exits 2.
                        Err(error) => {
                            let Some(held) = error
                                .downcast_ref::<minimal_client::box_registration::NameAlreadyHeld>()
                                .map(|refused| refused.held.clone())
                            else {
                                return Err(error);
                            };
                            let holder = held_name_holder(&mut client, &held).await;
                            return Err(registration_held_name_refusal(name, &held, holder));
                        }
                    }
                }
                None => None,
            };
            // The registration is the client's record of the box: the addresses
            // the create carries, and the id the host minted for it.
            // The id stays here: the create relays none.
            // A `host_ip` registration has an id and no row, so it carries
            // no addresses onto the create.
            carry_registration(
                &mut request.config,
                registered
                    .as_ref()
                    .filter(|registration| !registration.host_ip),
            );
            // Only a `host_ip` registration carries its key: a box that
            // registered nothing has no registration to find.
            request.config.host_ip_registration = host_ip_registration
                .clone()
                .filter(|_| registered.as_ref().is_some_and(|r| r.host_ip));
            Ok::<_, anyhow::Error>(registered)
        })
        .await?;
    // A GitHub grant box with no box id or no stance has no proxy to serve its grant. It is refused
    // before the create, and the row the registration bought is withdrawn.
    let registered_id = registered
        .as_ref()
        .and_then(|registration| registration.box_id);
    if let Err(refused) = proxy_box_facts(
        &github_grants,
        &store_grants,
        registered_id.map(|box_id| box_id.to_string()),
        request.config.network,
        &project_secrets_table(&utf8_path, options.entry.as_deref()),
    ) {
        withdraw_box_row(
            control_sock.clone(),
            host_ip_registration.as_deref().or(box_name.as_deref()),
            request.config.box_addresses,
            registered_id,
        )
        .await;
        return Err(refused.into());
    }

    // Each GitHub grant's sign-in reference is minted for the id the registration handed, before
    // the create, so the create request carries each sealed value for every launch of the box to
    // place in its grant's environment variable. A failure withdraws the row the registration
    // bought.
    // The proxy's hold on the box: dropped by a later step's failure, it
    // forgets the box's declared egress there. It is kept once the session
    // is active. A Ctrl-C exits the process with no drop, so it leaves the
    // box at the proxy until the box's destroy forgets it.
    let proxy_registration = ActivationStep::MintGrants
        .run(mint_into_request(
            &mut request,
            host_ip_registration.as_deref().or(box_name.as_deref()),
            registered_id,
            &github_grants,
            &github_narrowings,
            &store_grants,
            global.config_dir.clone(),
            control_sock.clone(),
            proxy_log_path(global.minimal_dir.as_deref()),
            &proxy_host,
        ))
        .await?;

    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    // A create under a name that a running box holds is refused, and the command ends with exit 2,
    // naming the holder.
    let created = ActivationStep::CreateSession
        .run(async {
            let created = {
                // The id the VM host daemon minted stays with this client. The
                // create request carries none.
                tracing::info!(
                    registered_box_id = ?registered
                        .as_ref()
                        .and_then(|registration| registration.box_id),
                    requested_name = ?request.config.name,
                    fresh_instance = request.fresh_instance,
                    "creating the box with no box id on the request; the client keeps the registered id"
                );
                let resp = client.oneshot_rpc::<CreateSession>(request.clone()).await;
                let resp = match resp {
                    Ok(resp) => resp,
                    // A transport failure abandons the activation and the row its
                    // registration bought: the create never happened, so no session
                    // holds the pair.
                    Err(error) => {
                        withdraw_box_row(
                            control_sock.clone(),
                            host_ip_registration.as_deref().or(box_name.as_deref()),
                            request.config.box_addresses,
                            registered
                                .as_ref()
                                .and_then(|registration| registration.box_id),
                        )
                        .await;
                        return Err(session_rpc_failed(crate::SessionRpc::CreateSession, error));
                    }
                };
                match resp {
                    minimald_rpc::CreateSessionReply::Ok(r) => r,
                    minimald_rpc::CreateSessionReply::Err {
                        error,
                        code,
                        exit_code,
                        hint,
                    } => {
                        // Any other create failure abandons the activation and
                        // its row the same way. A held name is one of them: it
                        // ends the command with exit 2, naming the holder.
                        withdraw_box_row(
                            control_sock.clone(),
                            host_ip_registration.as_deref().or(box_name.as_deref()),
                            request.config.box_addresses,
                            registered
                                .as_ref()
                                .and_then(|registration| registration.box_id),
                        )
                        .await;
                        return Err(create_refusal(error, code, exit_code, hint));
                    }
                }
            };
            // A daemon that predates `must_match_version` ignores the assertion and echoes no
            // version. That is itself proof of a skew, so the create is refused here, before the
            // upload, the loadout and the finalize, and the unfinalized session is left for the
            // daemon to reap when this connection drops.
            if let Err(error) = ensure_version_reported(created.daemon_version.as_deref()) {
                // A skewed daemon's refusal abandons the unfinalized session and its row, and the
                // withdrawal rides out with the error.
                withdraw_box_row(
                    control_sock.clone(),
                    host_ip_registration.as_deref().or(box_name.as_deref()),
                    request.config.box_addresses,
                    registered
                        .as_ref()
                        .and_then(|registration| registration.box_id),
                )
                .await;
                return Err(error);
            }
            // A `host_ip` grant box's grants are sealed under the id its registration minted. A
            // record under another id is a box the proxy cannot serve, so the activation ends
            // fail-closed, as the version check above does.
            if let Err(error) = ensure_registered_id(registered.as_ref(), created.id) {
                withdraw_box_row(
                    control_sock.clone(),
                    host_ip_registration.as_deref().or(box_name.as_deref()),
                    request.config.box_addresses,
                    registered
                        .as_ref()
                        .and_then(|registration| registration.box_id),
                )
                .await;
                return Err(error);
            }
            Ok::<_, anyhow::Error>(created)
        })
        .await?;
    let id = created.id;
    // Read the daemon's name for the box back for the start lines, the name hold and the cleanup
    // below.
    if let Some(name) = daemon_box_name(&mut client, id).await {
        tracing::info!(
            session_id = %id,
            box_name = %name,
            fresh_instance = request.fresh_instance,
            "the daemon named the box"
        );
        box_name = Some(name);
    }
    // A box that took a number gets one stderr line, printed below with the id, and only when the
    // start does not attach.
    let holder_verb = numbered_holder_verb(&mut client, args.attach, &created).await;
    let numbered_line = numbered_line_for_start(args.attach, &created, holder_verb);
    // A `host_ip` box's egress, admitted on the VM host daemon before the
    // box runs anything: the host gate decides every frame the box
    // sends from the node's own address by the admitted policies, and drops
    // a box's frames that none admits. The guard retires it unless the
    // session outlives this activation. The admit carries the box's lane
    // declaration, so a grant box reaches the proxy's listener
    // from its first process on.
    let mut host_ip_residency = HostIpResidency::admit_declaring(
        control_sock.clone(),
        id,
        request.config.network,
        request.config.policy.egress.as_ref(),
        request.config.policy.credentialed_upstream.is_some(),
    )
    .await;
    let names_line = ActivationStep::ReportStart
        .run(async {
            let print_notices = || {
                print_create_notices(
                    &mut std::io::stderr(),
                    &request,
                    &created,
                    &args.egress,
                    mode_layer.as_deref(),
                );
            };
            // A box that is not reached by its name takes no name hold (see
            // below), and its create prints no registration, answerer or
            // name line.
            if !io.reached_by_name() {
                print_notices();
                return Ok(None);
            }
            // One line naming the VM host daemon the box's row lives on and the switch address it
            // was handed, beside the `tracing::info!` line the same registration writes. A box that
            // registered nothing (a native host, a host-ip box sharing the node's own row, a `none`
            // box with no switch address) prints nothing. Keyed on the host kind the registration
            // itself keyed on, never on `use_minvmd()`, so the flagless VM-backed host prints it
            // too. Printed under `-v` only.
            if global.verbose
                && let Some(addresses) = request.config.box_addresses.as_ref()
            {
                eprintln!(
                    "{}",
                    box_registered_start_line(
                        hostname_proxy_vm(kind),
                        box_name.as_deref().unwrap_or("-"),
                        addresses,
                    )
                );
            }
            // A hostname-routing cause gets no warning line of its own: the line under the start's
            // result line carries it in place of its resolution clause, once. On a VM-backed host the answerer is the VM
            // host daemon's, as the in-VM daemon starts none. The port and the bound proof come
            // from the host: the state read over minvmd's control socket, never through the in-VM
            // daemon because a guest relaying a host fact is forgeable from inside the escape
            // boundary, and this CLI's own A query for the host's row at the port that read named,
            // which proves the answerer is live rather than merely reported held. A native host
            // keeps the daemon's own report. `held_no_channel` ends the question: a port held by a
            // process no channel reaches means this VM's names are not answered on the host
            // whatever the host's hook and range say, so neither is read.
            let (vm_answerer, answerer_port, answerer_bound, held_no_channel, proxy_down) =
                match vm_host_answerer_status(global).await {
                    Some(reply) => {
                        let read = crate::resolver::host_answerer_read(reply.clone()).await;
                        (
                            Some(reply),
                            read.port,
                            read.answerer_bound,
                            read.held_no_channel,
                            read.proxy_down,
                        )
                    }
                    None => (
                        None,
                        created.zone_answerer_port,
                        created.answerer_bound,
                        false,
                        None,
                    ),
                };
            // The host line below never names the reported port as serving while the reply carries
            // a proxy-down sibling. The cause, the sibling's or a native daemon's own report,
            // prints exactly once, in place of the line's resolution half whatever the verdict.
            let proxy_down_sibling = vm_answerer
                .as_ref()
                .and_then(|reply| reply.proxy_down.as_ref());
            let proxy_cause = crate::resolver::host_line_proxy_cause(
                proxy_down_sibling,
                created.hostname_routing_unavailable.as_deref(),
            );
            // The port this daemon's hostnames route through is the `via 127.0.0.1:<port>` of the
            // host line below. It is absent while the proxy is still coming up, from a daemon that
            // predates the field, and beside a proxy-down sibling, whose cause names itself in the
            // line instead. A proxy whose held port freed after the VM started publishes on the VM
            // host daemon only, so the guest reported no port for it. The line then reads the ports
            // the VM host daemon serves on, as `min ls` does (`reported_proxy_port`). The read runs
            // only on a VM-backed host whose guest reported no port.
            let vm_served_ports = if created.hostname_proxy_port.is_none() && vm_answerer.is_some()
            {
                crate::cmd::session::vm_host_proxy_ports_at(control_sock.clone()).await
            } else {
                Vec::new()
            };
            let serving_proxy_port = crate::resolver::serving_proxy_port(
                crate::cmd::list::reported_proxy_port(
                    created.hostname_proxy_port,
                    &vm_served_ports,
                ),
                proxy_down_sibling,
            );
            // The interim itself, named on a VM-backed host ahead of the warning and the verdict
            // below, because who answers the zone is the machine fact the names this session relies
            // on rest on, and a holder another VM's minvmd took is otherwise discoverable only from
            // `min ls`. The pre-acquisition state prints nothing, as nothing is held yet to name.
            // The answerer's state and the proxy's publish outcome are two lines: the state renders
            // from the answerer field even while the proxy is down or its publish unconfirmed, and
            // the publish outcome names itself once below, with the surface verdict. A detail of
            // the start under `-v`, except the state where no box name is answered, which every
            // start names.
            if let Some(reply) = &vm_answerer
                && (global.verbose
                    || matches!(
                        reply.answerer,
                        minimald_rpc::ZoneAnswererStatus::PortHeldNoChannel { .. }
                    ))
                && let Some(line) = vm_host_answerer_start_line(reply.answerer.clone())
            {
                eprintln!("{line}");
            }
            // The host line is printed dim under the start's result line. Its surface half and
            // install clause come from the `resolver` function both verbs share, so the two print
            // the same words. Host DNS is opt-in: the start never prints the privileged step, only
            // the command that runs it. The host's install items are probed only once a line is
            // going to print.
            let surface = if held_no_channel && let Some(answerer_port) = answerer_port {
                // The warning rides stderr at every session start, TTY or not, because the first
                // lookup that fails is the one it explains.
                eprintln!(
                    "{}",
                    crate::resolver::port_held_no_channel_warning(answerer_port)
                );
                // The verdict is the proxy's, without reading the hook or the range: both could
                // only misreport native for a port no daemon answers, and the proxy is the surface
                // that cannot strand the user. Logged as the same record the native arm logs, with
                // the fact that decided it.
                let surface = crate::resolver::LiveSurface::Proxy;
                tracing::info!(
                    surface = ?surface,
                    held_no_channel = true,
                    answerer_bound = false,
                    answerer_port = answerer_port,
                    hostname_proxy_down = ?proxy_down,
                    "session start decided the live name surface for this host"
                );
                Some(surface)
            } else if answerer_port.is_none() && proxy_down.is_some() {
                // The VM host daemon's own verdict on the hostname proxy's publication, a terminal
                // publish failure, is named with the port it is about and its cause. It prints at
                // every session start, TTY or not, because the names this session relies on are the
                // ones the line says cannot resolve. No host read runs here, because no host probe
                // can move the status. Reached only when the answerer is not decidable (the
                // pre-acquisition state, or the old daemon's substituting state), because a reply
                // that carries both an answerer verdict and the sibling cause has its surface
                // decided by the answerer arm below. The verdict is the proxy's, and the cause
                // rides the host line in place of its resolution half.
                let surface = crate::resolver::LiveSurface::Proxy;
                tracing::info!(
                    surface = ?surface,
                    hostname_proxy_down = ?proxy_down,
                    "session start decided the live name surface for this host"
                );
                Some(surface)
            } else if let Some(answerer_port) = answerer_port {
                // The surface half, decided from this host's detection: its hook (and the
                // stub-bypass blocker that says whether its lookups consult what the hook
                // configures), the answerer-bound proof this start holds (the daemon's report on a
                // native host, this CLI's own query on a VM-backed one) and the reserved range on
                // this host's own loopback. `None`, the answerer not bound, is the proxy's surface,
                // as there is no native surface to name. A proxy-down cause never moves the
                // verdict. The proxy keeps serving beside native DNS, so the `HTTP(S)_PROXY`
                // recipes this activation prints keep working.
                let detection = crate::resolver::session_detection().await;
                let surface_verdict = crate::resolver::live_name_surface_with_range_at(
                    &detection,
                    Some(answerer_port),
                    answerer_bound,
                )
                .await;
                // With no verdict the proxy is the live surface.
                let unbound_surface = crate::resolver::LiveSurface::Proxy;
                match surface_verdict {
                    Some(verdict) => {
                        // The host-side record of that verdict, the half the daemon's own log
                        // cannot make: a daemon can name only the answerer it binds, so the surface
                        // this host's own reads decided, and the facts behind it, are logged here
                        // beside the daemon's line. `min` filters at `warn` unless `RUST_LOG` is
                        // set, so the line shows under `RUST_LOG=info`. Logged, never printed: the
                        // line below is the user's. `min ls` does not log its verdict, as a list
                        // re-reads the host every run.
                        tracing::info!(
                            surface = ?verdict.surface,
                            hook_routes = detection.0.routes(answerer_port),
                            blocker = ?detection.1,
                            answerer_bound = answerer_bound,
                            range_present = ?verdict.range_present,
                            range_unit_state = ?detection.2.state,
                            range_unit_check = ?detection.2.failed_check,
                            hostname_proxy_down = ?proxy_down,
                            "session start decided the live name surface for this host, \
                             with the range unit's state beside it"
                        );
                        Some(verdict.surface)
                    }
                    None => {
                        // The answerer is reported but not bound yet: no native
                        // surface to name, so the proxy is the live one.
                        tracing::info!(
                            surface = ?unbound_surface,
                            answerer_bound = false,
                            answerer_port = answerer_port,
                            hostname_proxy_down = ?proxy_down,
                            "session start decided the live name surface for this host"
                        );
                        Some(unbound_surface)
                    }
                }
            } else {
                // No answerer reported and no VM sibling, as from a daemon that predates the field
                // or in the VM-backed pre-acquisition state. The proxy is the surface while it
                // serves, or the daemon's own report says why it does not, and nothing is said
                // while nothing serves yet and nothing is reported.
                (serving_proxy_port.is_some() || proxy_cause.is_some())
                    .then_some(crate::resolver::LiveSurface::Proxy)
            };
            let names_line = if let Some(surface) = surface {
                let host_install = crate::cmd::finalize_install::host_install_for_this_host(global);
                // The box's ports answer at its own address unless the
                // daemon put it on the `127.0.0.1` interim. That holds for a
                // host-address box too: on a VM node before the range lands,
                // it is not mirrored onto `127.0.0.1` and only the proxy
                // reaches it, which `min ls` reads as the fallback as well.
                let at_own_address = !created.interim_loopback;
                if proxy_cause.is_some() {
                    tracing::debug!(
                        surface = "min session start result line",
                        "named the hostname-routing cause"
                    );
                }
                crate::resolver::host_line_beside(
                    &surface,
                    serving_proxy_port,
                    host_install,
                    proxy_cause.as_deref(),
                    at_own_address,
                )
            } else {
                None
            };

            // The classifier advisory, the
            // deny-all default note and the masked subnet flags, printed
            // after the box exists and before the work on it.
            print_notices();
            Ok::<_, anyhow::Error>(names_line)
        })
        .await?;

    // The session exists on the daemon unfinalized from here. The Ctrl-C guard tears it down on an
    // interrupt during the blocking gating prompt, instead of orphaning it in `Pending` (see
    // [`ActivationInterrupt`]). It is disarmed once the session is `Active`.
    let interrupt_guard = arm_activation_interrupt(global, id);
    // A `host_ip` box has no pair on its record, so a Ctrl-C withdraws its
    // name by the id its registration handed back.
    if let Some(box_id) = registered
        .as_ref()
        .filter(|registration| registration.host_ip)
        .and_then(|registration| registration.box_id)
    {
        interrupt_guard.withdraw_host_ip_name_as(box_id);
    }

    // The upload has to run before `ConfigureLoadout`, whose compose reads the mfile (and any local
    // `packages/`, `stacks/`, `profiles/` used by graph resolution) off the session workspace.
    ActivationStep::UploadFiles
        .run(async {
            match upload_plan {
                // An internal start without an upload: the daemon composes
                // against an empty workspace.
                UploadPlan::Skip => {}
                UploadPlan::Workspace { root, decision } => {
                    if let Err(error) = cli_workspace_upload(
                        &mut client,
                        id,
                        &utf8_path,
                        &root,
                        options.entry.as_deref(),
                        decision,
                        dropped_hooks,
                    )
                    .await
                    {
                        // The upload failed: the activation is abandoned, and
                        // the row its registration bought goes with it.
                        withdraw_box_row(
                            control_sock.clone(),
                            host_ip_registration.as_deref().or(box_name.as_deref()),
                            request.config.box_addresses,
                            registered
                                .as_ref()
                                .and_then(|registration| registration.box_id),
                        )
                        .await;
                        return Err(error);
                    }
                }
            };
            Ok::<_, anyhow::Error>(())
        })
        .await?;

    // Collect the client-side attachments before the wire contribution moves into the
    // `ConfigureLoadout` RPC. These land in the final Composition whether the response is
    // `Materialized` or `Pending`, so the client is authoritative for them. Any daemon-side attachments
    // that come back through a `Pending` response's `SubmitVerdict` get appended below.
    let mut collected_attachments = ActivationStep::ComposeLoadout
        .run(async {
            let mut collected_attachments =
                minimal_client::contribution_attachment_uploads(&contribution);

            // Composing is a second round trip after the create, because the daemon's composer
            // reads the project config out of the session's workspace, not from a path on this
            // machine.
            let configured = client
                .oneshot_rpc::<ConfigureLoadout>(ConfigureLoadoutRequest {
                    session_id: id,
                    contribution,
                })
                .instrument(entry_span.clone())
                .await;
            let configured = match configured {
                // A transport failure abandons the activation and its row.
                Err(error) => {
                    withdraw_box_row(
                        control_sock.clone(),
                        host_ip_registration.as_deref().or(box_name.as_deref()),
                        request.config.box_addresses,
                        registered
                            .as_ref()
                            .and_then(|registration| registration.box_id),
                    )
                    .await;
                    return Err(session_rpc_failed(
                        crate::SessionRpc::ConfigureLoadout,
                        error,
                    ));
                }
                Ok(configured) => configured,
            };
            let configured = match configured {
                minimald_rpc::Errorable::Ok(r) => r,
                // Bails before the `println!("{id}")` below: a session that cannot
                // compose never puts an id on stdout for a script to capture.
                minimald_rpc::Errorable::Err { error } => {
                    // The session cannot compose and is abandoned with its row.
                    withdraw_box_row(
                        control_sock.clone(),
                        host_ip_registration.as_deref().or(box_name.as_deref()),
                        request.config.box_addresses,
                        registered
                            .as_ref()
                            .and_then(|registration| registration.box_id),
                    )
                    .await;
                    bail!(composition_failure_message(&utf8_path, &error));
                }
            };
            // A non-interactive run (`--no-prompt`, `--no-input` or no TTY) takes the abort path,
            // as a script or CI run never reads a keypress. It uses `NoPromptHook`, which
            // accumulates every item it would have prompted for so the error path can print a
            // `user_policy.toml` snippet.
            if let minimald_rpc::ConfigureLoadoutResponse::Pending { response } = configured {
                let non_interactive =
                    args.no_prompt || global.no_input || !can_prompt_interactively();
                if non_interactive {
                    // NoPromptHook fake-approves every unapproved item so handle_response finishes
                    // both the var and attachment gates and records everything in `summary`. If anything
                    // was recorded, the abort comes before the verdict ships, as the daemon must
                    // not see those fake approvals. Only when `summary` is empty (every daemon-sent
                    // item was already handled by the user's policy) does the verdict submit and
                    // the session go Active.
                    let session_id = response.session_id;
                    let hooks = prompt::NoPromptHook::new();
                    let verdict =
                        match compute_verdict(response, user_policy, compose_options, &hooks) {
                            Ok((verdict, _final_policy)) => verdict,
                            Err(e) => {
                                send_abort(&mut client, session_id).await;
                                withdraw_box_row(
                                    control_sock.clone(),
                                    host_ip_registration.as_deref().or(box_name.as_deref()),
                                    request.config.box_addresses,
                                    registered
                                        .as_ref()
                                        .and_then(|registration| registration.box_id),
                                )
                                .await;
                                // A project the daemon cannot compose surfaces here rather than as
                                // the `Errorable::Err` above, because the daemon routes project
                                // config back for gating.
                                bail!(composition_failure_message(&utf8_path, &e.to_string()));
                            }
                        };
                    let summary = hooks.into_summary();
                    if summary.count() > 0 {
                        send_abort(&mut client, session_id).await;
                        withdraw_box_row(
                            control_sock.clone(),
                            host_ip_registration.as_deref().or(box_name.as_deref()),
                            request.config.box_addresses,
                            registered
                                .as_ref()
                                .and_then(|registration| registration.box_id),
                        )
                        .await;
                        bail!(approval_refusal_message(
                            summary.count(),
                            args.no_prompt,
                            global.no_input,
                            &policy_path,
                            &summary.as_toml_snippet(),
                        ));
                    }
                    collected_attachments.extend(approved_attachments_from_verdict(&verdict));
                    let submitted = submit_verdict_and_wait(&mut client, session_id, verdict).await;
                    if let Err(error) = submitted {
                        // The verdict never landed: the activation is abandoned with
                        // its row.
                        withdraw_box_row(
                            control_sock.clone(),
                            host_ip_registration.as_deref().or(box_name.as_deref()),
                            request.config.box_addresses,
                            registered
                                .as_ref()
                                .and_then(|registration| registration.box_id),
                        )
                        .await;
                        return Err(error);
                    }
                } else {
                    // The hook stashes policy mutations in interior
                    // `RefCell`s so a `DenyPermanent` (which returns
                    // `HookResult::Abort` and can't pipe an
                    // `updated_policy` back through the composer) still
                    // survives to `into_final_policy`. We save
                    // unconditionally before propagating the result, so a
                    // deny-and-abort still writes the rule.
                    let hooks = prompt::InteractivePrompt::new(&policy_path, user_policy.clone());
                    let result = drive_pending_to_active(
                        &mut client,
                        response,
                        user_policy,
                        compose_options,
                        &hooks,
                        &utf8_path,
                    )
                    .await;
                    if let Ok((_, _, ref approved)) = result {
                        collected_attachments.extend(approved.iter().cloned());
                    }
                    let final_policy = hooks.into_final_policy();
                    if final_policy != initial_policy {
                        // A `save_user_policy` failure is reported and does not propagate. If the
                        // activation itself also failed (`DenyPermanent` returns Err and still
                        // wants its rule saved, or a real composition fault), `result?` below is
                        // what the operator needs to see, and a `?` on the save would replace it
                        // with a spurious "updating user_policy.toml" message.
                        match prompt::save_user_policy(&policy_path, &final_policy) {
                            Ok(()) => eprintln!("Updated {}", policy_path.display()),
                            // The message waits for the end of the attach, so the shell's first
                            // paint does not replace it.
                            Err(e) => crate::client_file::defer(&prompt::policy_save_report(
                                &policy_path,
                                &final_policy,
                                &e,
                            )),
                        }
                    }
                    if result.is_err() {
                        withdraw_box_row(
                            control_sock.clone(),
                            host_ip_registration.as_deref().or(box_name.as_deref()),
                            request.config.box_addresses,
                            registered
                                .as_ref()
                                .and_then(|registration| registration.box_id),
                        )
                        .await;
                    }
                    result?;
                }
            }

            // On the Ready path `initial_policy` is only used inside the Pending branch, so the `_`
            // binding keeps the compiler from flagging it.
            let _ = initial_policy;
            Ok::<_, anyhow::Error>(collected_attachments)
        })
        .await?;

    // The box's table goes to the host side now, before any process of the box exists. A failure
    // stops nothing here: the box's builds follow its own rules, and a refusal is said when one
    // needs more.
    ActivationStep::PrepareBuildBoxes
        .run(async {
            let task_addresses = hold_requester_build_row(
                control_sock.as_deref(),
                id,
                request.config.network,
                request.config.policy.egress.as_ref(),
                created.deny_all_opt_out == Some(true),
            )
            .await;
            prepare_build_boxes(
                &mut client,
                BuildBoxActivation {
                    global,
                    session_id: id,
                    project_dir: abs_path.as_utf8_path().as_std_path().to_path_buf(),
                    control_sock: control_sock.clone(),
                    task_addresses,
                    network: request.config.network,
                },
            )
            .await;
            Ok::<_, anyhow::Error>(())
        })
        .await?;

    // Finalize has to happen before attach is allowed, as a Materializing session is not attachable
    // and the launcher reads attachments from `<workspace>/patches/`. Attachments dedup by sandbox
    // destination: the composer's post-gate check guarantees any duplicates are exact matches, so
    // collapsing is safe. The cleanup after a failed finalize settles the session and its row
    // itself and handles a Ctrl-C of its own (`cleanup_after_failed_finalize`), so the activation's
    // interrupt handler is disarmed before it: left armed, it would withdraw the row whatever the
    // cleanup found, a live box's included.
    let mut interrupt_guard = Some(interrupt_guard);
    ActivationStep::Finalize
        .run(async {
            minimal_client::dedup_attachment_uploads(&mut collected_attachments);
            // The registration's lease is held across the finalize and, when
            // that fails, across the cleanup destroy too: only the destroy's
            // answer says whether a box is live behind the row.
            // Until the lease is committed, an activation that dies leaves
            // the VM host daemon to withdraw the row on the lease's close.
            let lease = registered
                .as_mut()
                .and_then(|registration| registration.lease.take());
            if let Err(e) = upload_and_finalize(
                &mut client,
                id,
                &collected_attachments,
                &hook_scripts,
                finalize_hook_budget,
            )
            .await
            {
                drop(interrupt_guard.take());
                // Best-effort teardown: the session is stuck in
                // Materializing on the daemon. Destroy it so the operator's
                // `min ls` doesn't fill with half-finalized sessions, and
                // withdraw the row the registration bought with it,
                // unless the session finished first and was kept, or may
                // have been.
                let outcome = destroy_after_failed_finalize(&mut client, id, io).await;
                // A session that is kept, or may be, keeps its egress: its
                // destroy retires it.
                if outcome != CleanupOutcome::Destroyed
                    && let Some(residency) = host_ip_residency.as_mut()
                {
                    residency.keep();
                }
                if !settle_lease_after_cleanup(lease, outcome).await {
                    withdraw_box_row(
                        control_sock.clone(),
                        host_ip_registration.as_deref().or(box_name.as_deref()),
                        request.config.box_addresses,
                        registered
                            .as_ref()
                            .and_then(|registration| registration.box_id),
                    )
                    .await;
                }
                // A kept session is active: it gets the `host_ip` name hold
                // an activation that succeeded makes below.
                if outcome == CleanupOutcome::Kept
                    && holds_name_with_vm_host(kind, request.config.network)
                    && let Some(name) = box_name.as_deref()
                {
                    hold_box_name_with_vm_host(control_sock.clone(), name, Some(id), true).await;
                }
                return Err(e);
            }
            if let Some(lease) = lease {
                lease.commit().await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await?;

    // The session is `Active` now, so a Ctrl-C must no longer tear it down.
    drop(interrupt_guard.take());
    if let Some(registration) = proxy_registration {
        registration.keep();
    }
    if let Some(residency) = host_ip_residency.as_mut() {
        residency.keep();
    }

    // The box shares the node's own row, so its `host_ip` name is held in the zone with no row
    // behind it and answers NODATA instead of NXDOMAIN (best-effort, warned within the helper). It
    // is held only now the session is active, so an activation that dies or fails earlier leaves no
    // hold behind, and the destroy releases it ([`release_held_box_name`]).
    // Only this activate/destroy pair holds on the client's own account. A box that ends with its
    // creator's run, such as the box of `min task run`, takes no hold here, as its name is not
    // meant to be reached. The re-hold before an attach or exec
    // ([`rehold_held_name_before_attach`]) does not tell such a box apart: it holds the name of any
    // named host_ip session without a box row that a client attaches to or execs into. A task run
    // releases such a hold by its session's id once it removes or destroys its box
    // (`release_task_name_hold`). A box the run keeps holds it until its reap releases it. A run
    // whose client is killed outright releases nothing, and that hold is dropped after the VM host
    // daemon's next restart, when nothing re-makes it.
    // Every hold is made by a client over the host's control socket, as this one and that re-hold
    // are, and the in-VM daemon makes none. After a VM host daemon restart, the hold of a session
    // nobody attaches to or execs into is dropped once the daemon's reconfirm bound passes, and the
    // name answers NXDOMAIN until the session's next attach or exec.
    // A `none` box on a VM host takes the same hold: it has no switch row, so the hold is the
    // host's one record of its box id, and the in-VM daemon's expose decision report names the box
    // by that id. Its name answers NODATA, as a `host_ip` box's does while it is not resident. An
    // attach or exec re-holds it after a VM host daemon restart, because `holds_name` (vm_host.rs)
    // is true for a `none` box as for a `host_ip` box. An unnamed `none` box holds nothing, and the
    // host refuses its report.
    ActivationStep::HoldName
        .run(async {
            hold_created_box_name(
                io,
                kind,
                request.config.network,
                control_sock.clone(),
                box_name.as_deref(),
                id,
            )
            .await;
            Ok::<_, anyhow::Error>(())
        })
        .await?;

    Ok(ActiveBox {
        id,
        name: box_name,
        client,
        kind,
        network: request.config.network,
        control_sock,
        numbered_line,
        names_line,
        box_type: request
            .spec
            .as_ref()
            .and_then(|spec| spec.get("box")?.get("type")?.as_str())
            .map(str::to_owned),
        attach: args.attach,
        project_root,
        timeout,
    })
}

/// The cleanup of the box `id` after a failed finalize. A box that only its creator starts is
/// destroyed whatever its finalize did: this command starts no entrypoint in it, and so nothing
/// would end a kept one. Any other box is kept when its finalize completed after all.
pub(crate) async fn destroy_after_failed_finalize(
    client: &mut client::Client,
    id: boxes::SessionId,
    io: SpecIo,
) -> CleanupOutcome {
    best_effort_destroy(client, id, !io.entrypoint_needs_its_creator()).await
}

/// Holds the name of the created box `id` with the VM host, where the host takes one. A box that
/// is not reached by its name ([`SpecIo::reached_by_name`]) takes no hold.
pub(crate) async fn hold_created_box_name(
    io: SpecIo,
    kind: paths::HostKind,
    network: boxes::NetworkMode,
    control_sock: Option<std::path::PathBuf>,
    name: Option<&str>,
    id: boxes::SessionId,
) {
    if io.reached_by_name()
        && holds_name_with_vm_host(kind, network)
        && let Some(name) = name
    {
        hold_box_name_with_vm_host(control_sock, name, Some(id), true).await;
    }
}

/// The normalized form of each subnet flag entry, such as `10.0.0.1/8` to `10.0.0.0/8`. Entries
/// that are already normalized, invalid, or IPv6 are kept verbatim.
fn normalize_subnets(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| boxes::normalized_cidr(entry).unwrap_or_else(|| entry.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The read of a project file keeps the bytes the load read: the hash of the bytes matches the
    /// hash the load records, so an unchanged file is taken on the first try.
    #[test]
    fn a_project_file_read_hashes_its_bytes_as_the_load_does() {
        let project = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(project.path()).unwrap();
        let text = "[project]\nname = \"web\"\n";
        std::fs::write(root.join(mfile::MFILE_NAME), text).unwrap();
        let reading = read_project_file(root).expect("the file loads");
        let file = reading.file.expect("the project has a file");
        assert_eq!(reading.bytes.as_deref(), Some(text.as_bytes()));
        assert_eq!(file.content_hash(), Some(content_hash(text.as_bytes())));
    }

    fn entry_request(
        root: &camino::Utf8Path,
        entry: &str,
    ) -> anyhow::Result<(
        minimald_rpc::CreateSessionRequest,
        boxes::wire::request::WireContribution,
    )> {
        entry_request_with(root, entry, true, &SelectedLoadouts::default())
    }

    /// [`entry_request`] with `selected` loadouts, for an entry that the
    /// caller checked from a `minimal.toml` when `entry_declared`.
    fn entry_request_with(
        root: &camino::Utf8Path,
        entry: &str,
        entry_declared: bool,
        selected: &SelectedLoadouts,
    ) -> anyhow::Result<(
        minimald_rpc::CreateSessionRequest,
        boxes::wire::request::WireContribution,
    )> {
        let mut request = minimald_rpc::CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(root.to_path_buf()).unwrap(),
            boxes::NetworkMode::HostNet,
            boxes::BoxPolicy::default(),
        );
        let mut contribution = boxes::wire::request::WireContribution::default();
        let entry_io = entry_declared
            .then(|| entry_spec_io(root, Some(entry)))
            .transpose()?;
        put_box_entry(
            &mut request,
            &mut contribution,
            &BoxEntryCreate {
                dir: root,
                project_root: root,
                entry: Some(entry),
                entry_io,
                entry_args: &[],
                box_name: None,
                selected,
                global: None,
            },
        )?;
        Ok((request, contribution))
    }

    #[test]
    fn the_spec_hooks_size_the_finalize_budget() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[box_types.ci]\nextends = \"task\"\n\n\
             [[box_types.ci.defaults.lifecycle_hooks]]\n\
             on_activate = { type = \"inline\", value = \"sleep 90\", timeout = 120 }\n\n\
             [boxes.check]\ntype = \"ci\"\nexec = [\"true\"]\n\n\
             [tasks.plain]\nexec = [\"true\"]\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");

        let (typed, _) = entry_request(root, "check").unwrap();
        assert_eq!(
            spec_activate_hook_budget(&typed),
            Some(std::time::Duration::from_secs(120))
        );
        let (plain, _) = entry_request(root, "plain").unwrap();
        assert_eq!(
            spec_activate_hook_budget(&plain),
            Some(std::time::Duration::ZERO)
        );
        let mut unread = plain.clone();
        unread.spec = Some(serde_json_lenient::Value::String("no spec".to_owned()));
        assert_eq!(spec_activate_hook_budget(&unread), None);
        let mut bare = plain;
        bare.spec = None;
        assert_eq!(spec_activate_hook_budget(&bare), None);
    }

    #[test]
    fn a_run_resolves_and_gates_the_variables_of_its_defaults() {
        use boxes::core::compose::{ComposeError, ComposeOptions};
        use boxes::core::primitives::VarValue;
        use boxes::wire::primitives::{PendingId, WirePendingVar, WireSource, WireVarSpec};
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[defaults]\nenv_vars.SHARED = { inherit = true }\n\n\
             [defaults.task]\nenv_vars.TYPED = { inherit = true }\n\n\
             [tasks.build]\nexec = [\"true\"]\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let (_, contribution) = entry_request(root, "build").unwrap();
        let vars = contribution
            .entry
            .expect("the entry is on the contribution")
            .env_vars
            .expect("the entry carries the variables of its defaults");
        let pending = || boxes::wire::request::ContributionResponse {
            session_id: boxes::SessionId::parse_str("00000000-0000-0000-0000-000000000001")
                .unwrap(),
            vars: vars
                .iter()
                .enumerate()
                .map(|(index, (name, value))| {
                    assert_eq!(*value, VarValue::Inherit, "{name:?}");
                    WirePendingVar {
                        id: PendingId::new(u32::try_from(index).unwrap()),
                        name: AsRef::<str>::as_ref(name).to_owned(),
                        spec: WireVarSpec::Inherit,
                        source: WireSource::Project {
                            path: paths::HostPath::try_new("/repo").unwrap(),
                        },
                        carries_user_data: false,
                    }
                })
                .collect(),
            attachments: Vec::new(),
            lifecycle_hooks: Vec::new(),
        };
        let gate = |hooks: &crate::prompt::NoPromptHook, set: bool| {
            boxes::client::handler::handle_response(
                pending(),
                &[],
                boxes::core::policy::UserPolicy::empty(),
                hooks,
                ComposeOptions::default(),
                &|name| {
                    if set {
                        Ok(format!("value of {name}"))
                    } else {
                        Err(std::env::VarError::NotPresent)
                    }
                },
            )
        };

        let unset = gate(&crate::prompt::NoPromptHook::new(), false)
            .expect_err("a variable that the shell does not set fails the compose");
        assert!(
            matches!(unset, ComposeError::VarResolution { ref name, .. } if name == "SHARED"),
            "{unset:?}"
        );

        let hooks = crate::prompt::NoPromptHook::new();
        gate(&hooks, true).expect("the hook collects each name it would ask about");
        let summary = hooks.into_summary();
        assert_eq!(summary.count(), 2);
        let rules: toml::Table = summary.as_toml_snippet().parse().unwrap();
        assert_eq!(
            rules["vars"]["allow"].as_array().map(Vec::as_slice),
            Some(
                [
                    toml::Value::String("SHARED".to_owned()),
                    toml::Value::String("TYPED".to_owned())
                ]
                .as_slice()
            )
        );
    }

    #[test]
    fn a_box_of_an_echo_task_composes_none_of_its_own_variables() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[tasks.hi]\necho = \"hi\"\nenv_vars.UNSET = { inherit = true }\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let (_, echo) = entry_request(root, "hi").unwrap();
        let entry = echo.entry.expect("the entry is on the contribution");
        assert_eq!(entry.env_vars, None);
    }

    #[test]
    fn a_named_entry_with_no_project_file_is_refused_as_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let not_found = |error: anyhow::Error| {
            let refusal = error
                .downcast_ref::<crate::task::ProjectFileNotFound>()
                .expect("a project file not found");
            assert_eq!(
                refusal.to_string(),
                format!(
                    "no minimal.toml found at {root} (or any parent directory); \
                     run `min init` to create one"
                )
            );
        };
        // The implicit entry is also named `default`.
        for entry in ["build", "default"] {
            not_found(entry_request(root, entry).expect_err("the create needs its entry"));
        }

        let selected = SelectedLoadouts {
            loadouts: vec![toml::from_str("name = \"tool\"\n").expect("the loadout parses")],
            ..Default::default()
        };
        let mut request = minimald_rpc::CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(root.to_path_buf()).unwrap(),
            boxes::NetworkMode::HostNet,
            boxes::BoxPolicy::default(),
        );
        not_found(
            stamp_box_spec_with(
                &mut request,
                root,
                Some("build"),
                None,
                None,
                &selected,
                &[],
            )
            .expect_err("the create needs its entry with a loadout"),
        );
        for entry in ["build", "default"] {
            not_found(
                entry_request_with(root, entry, true, &selected)
                    .expect_err("the create needs its entry with a loadout"),
            );
        }

        // A start in a project with no `minimal.toml` creates the implicit
        // entry.
        for selected in [&SelectedLoadouts::default(), &selected] {
            entry_request_with(root, "default", false, selected).expect("the implicit entry");
        }
    }

    /// A create sends the settings its command checked. An entry that the
    /// file no longer declares, or declares with another terminal or
    /// lifetime, is refused, and no other entry takes its place. So is a
    /// run's entry whose command no longer resolves.
    #[test]
    fn an_entry_that_changed_after_its_check_is_refused() {
        const FILE: &str = "[sessions.dev]\n\n[tasks.build]\nexec = [\"make\"]\n";
        let dir = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let write = |text: &str| std::fs::write(root.join(mfile::MFILE_NAME), text).unwrap();
        let create = |entry: &str, checked: SpecIo| {
            let mut request = minimald_rpc::CreateSessionRequest::new(
                String::new(),
                paths::HostAbsPath::try_new(root.to_path_buf()).unwrap(),
                boxes::NetworkMode::HostNet,
                boxes::BoxPolicy::default(),
            );
            put_box_entry(
                &mut request,
                &mut boxes::wire::request::WireContribution::default(),
                &BoxEntryCreate {
                    dir: root,
                    project_root: root,
                    entry: Some(entry),
                    entry_io: Some(checked),
                    entry_args: &[],
                    box_name: None,
                    selected: &SelectedLoadouts::default(),
                    global: None,
                },
            )
        };
        write(FILE);
        let build = entry_spec_io(root, Some("build")).unwrap();
        let dev = entry_spec_io(root, Some("dev")).unwrap();
        create("build", build).expect("an unchanged task entry");
        create("dev", dev).expect("an unchanged session entry");

        for (entry, checked, text) in [
            ("build", build, "[sessions.dev]\n"),
            (
                "build",
                build,
                "[tasks.build]\nexec = [\"make\"]\nlifetime = \"until_stopped\"\n",
            ),
            (
                "build",
                build,
                "[boxes.build]\nexec = [\"make\"]\npty_enabled = true\n",
            ),
            (
                "build",
                build,
                "[tasks.build]\nexec = \"echo %{who}\"\nargs.who = \"string\"\n",
            ),
            ("build", build, "[tasks.build]\nexec = \"\"\n"),
            ("dev", dev, "[boxes.dev]\nexec = [\"make\"]\n"),
        ] {
            write(text);
            let error = create(entry, checked).expect_err(text);
            assert_eq!(
                error.to_string(),
                format!(
                    "Cannot create the box: the entry {entry} in minimal.toml changed while the \
                     box was being created. No box was created. Run the command again."
                ),
                "{text}"
            );
        }

        // A start has not resolved the command before, so it says what is
        // wrong with it.
        write(
            "[sessions.dev]\nexec = \"echo %{who}\"\npty_enabled = true\nargs.who = \"string\"\n",
        );
        assert_eq!(
            create("dev", dev).expect_err("no default").to_string(),
            "Entry dev cannot start: it declares `args` with no `default`, and a start passes \
             no arguments. Set a `default` for each of them in minimal.toml."
        );
    }

    /// The entry sent leaves variables out by the settings read before the
    /// spec is built. Settings that differ from the checked ones at that
    /// read alone are refused too. Two directories stand for the two reads.
    #[test]
    fn an_entry_that_changed_only_for_the_variable_filter_is_refused() {
        const CHECKED: &str = "[boxes.build]\nexec = [\"make\"]\nenv_vars = { OWN = \"mine\" }\n";
        let filtered_from = tempfile::tempdir().unwrap();
        let built_from = tempfile::tempdir().unwrap();
        std::fs::write(
            filtered_from.path().join(mfile::MFILE_NAME),
            format!("{CHECKED}pty_enabled = true\n"),
        )
        .unwrap();
        std::fs::write(built_from.path().join(mfile::MFILE_NAME), CHECKED).unwrap();
        let root = camino::Utf8Path::from_path(filtered_from.path()).unwrap();
        let dir = camino::Utf8Path::from_path(built_from.path()).unwrap();
        let checked = entry_spec_io(dir, Some("build")).unwrap();
        let mut request = minimald_rpc::CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(root.to_path_buf()).unwrap(),
            boxes::NetworkMode::HostNet,
            boxes::BoxPolicy::default(),
        );
        let error = put_box_entry(
            &mut request,
            &mut boxes::wire::request::WireContribution::default(),
            &BoxEntryCreate {
                dir,
                project_root: root,
                entry: Some("build"),
                entry_io: Some(checked),
                entry_args: &[],
                box_name: None,
                selected: &SelectedLoadouts::default(),
                global: None,
            },
        )
        .expect_err("the filter read another terminal setting");
        assert_eq!(
            request_spec_io(&request).unwrap(),
            checked,
            "the spec itself has the checked settings"
        );
        assert_eq!(
            error.to_string(),
            "Cannot create the box: the entry build in minimal.toml changed while the box was \
             being created. No box was created. Run the command again."
        );
    }

    /// The stored command of a task is the one its run checked: its strings
    /// read the task's `packages` and the file's `[args]`.
    #[test]
    fn a_task_s_stored_command_reads_its_packages_and_the_file_s_args() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[args.who]\ntype = \"string\"\ndefault = \"all\"\n\n\
             [tasks.show]\npackages = [\"base\", \"coreutils\"]\n\
             exec = [\"echo\", \"%{std.string.join \\\" \\\" task_packages}\", \"%{who}\"]\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let declared = crate::task::declared_task(root, "show", true).expect("a task");
        let checked = crate::task::run_command("min task run", "show", &declared, &[])
            .expect("the run resolves its command");
        assert_eq!(checked.argv[1..], ["base coreutils", "all"]);
        let stored = entry_command(root, "show", &[]).expect("the create resolves the command");
        assert_eq!(stored, Some(checked.argv));
    }

    #[test]
    fn a_written_name_is_refused_before_the_start_narrates() {
        refuse_written_name(None).expect("no name, nothing to refuse");
        refuse_written_name(Some("web")).expect("a valid name");
        let refused = refuse_written_name(Some("Bad_Name")).expect_err("not a DNS label");
        let refusal = refused
            .downcast_ref::<DaemonCreateRefusal>()
            .expect("the host's refusal type");
        assert_eq!(refusal.exit_code, minimald_rpc::NAME_RULE_EXIT_CODE);
        assert_eq!(refusal.code, None);
        assert_eq!(refusal.hint, "");
        assert_eq!(
            refusal.message,
            boxes::box_name::check_written_name("Bad_Name")
                .unwrap_err()
                .to_string()
        );
    }
    use boxes::DynamicIngress;

    #[test]
    fn a_box_registers_under_its_vm_hosts_proxy_listener() {
        let dir = tempfile::tempdir().unwrap();
        let host = minimal_client::resolve_host_dir(Some(dir.path()), true).unwrap();
        assert_eq!(
            proxy_owner(proxy_log_path(Some(dir.path())).as_deref()),
            Some(host.join("gvproxy-bep.sock").to_string_lossy().into_owned())
        );
        assert_eq!(proxy_owner(None), None);
    }

    /// A start refusal escapes the control characters of every entry name
    /// it prints, so a name from `minimal.toml` cannot move the cursor.
    #[test]
    fn start_refusals_escape_entry_names() {
        let bad = "dev\u{1b}[2K\n".to_owned();
        let refusals = [
            StartEntryRefusal::Several {
                verb: StartVerb::Box,
                entries: vec![bad.clone(), "ok".to_owned()],
            },
            StartEntryRefusal::Unknown {
                verb: StartVerb::Session,
                entry: bad.clone(),
                entries: vec![bad.clone()],
            },
            StartEntryRefusal::NotSession {
                entry: bad.clone(),
                box_type: Some(boxes::TASK_BOX_TYPE.to_owned()),
                hint: None,
            },
        ];
        let mut texts: Vec<String> = refusals.iter().map(ToString::to_string).collect();
        texts.push(StartNeedsTerminal::new(&bad).to_string());
        for holder in [
            None,
            Some(boxes::SessionId::parse_str("0192f3c4-5d6e-7f80-9a1b-2c3d4e5f6a7b").unwrap()),
        ] {
            texts.push(
                StartNameHeld {
                    command: StartVerb::Box.command(),
                    verb: Some(HolderVerb::Attach),
                    entry: bad.clone(),
                    refusal: minimald_rpc::HeldNameRefusal {
                        name: bad.clone(),
                        holder,
                        holder_name: Some(bad.clone()),
                        state: Some(bad.clone()),
                    },
                }
                .to_string(),
            );
        }
        for text in texts {
            assert!(!text.contains('\u{1b}'), "{text:?}");
            assert!(!text.contains('\n'), "{text:?}");
            assert!(text.contains("dev\\u{1b}[2K\\n"), "{text:?}");
        }
    }

    #[test]
    fn create_from_a_subdirectory_sends_the_project_root() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[upstream]\nrepo = \"https://github.com/gominimal/pkgs\"\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let mut request = minimald_rpc::CreateSessionRequest::new(
            "rooted",
            paths::HostAbsPath::try_new(sub.clone()).unwrap(),
            boxes::NetworkMode::HostNet,
            boxes::BoxPolicy::default(),
        );

        set_project_root(&mut request, activation_project_root(None, &sub).unwrap()).unwrap();

        assert_eq!(
            request.config.project_root,
            Some(paths::HostAbsPath::try_new(root.to_path_buf()).unwrap())
        );
        assert_eq!(request.config.project_path.as_str(), sub.as_str());
    }

    #[test]
    fn activation_puts_the_spec_on_the_create_request() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[defaults.session]\npackages = [\"git\"]\n\n[tasks.lint]\nexec = [\"true\"]\npackages = [\"rust\"]\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let policy = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy::deny_all()),
            ..Default::default()
        };
        let mut request = minimald_rpc::CreateSessionRequest::new(
            "specced",
            paths::HostAbsPath::try_new(root.to_path_buf()).unwrap(),
            boxes::NetworkMode::OwnIp,
            policy.clone(),
        );
        request.config.hooks_enabled = false;
        assert_eq!(request.spec, None);

        stamp_box_spec(&mut request, root).unwrap();

        let wire = request.spec.clone().expect("the spec is on the request");
        assert_eq!(wire["v"], mfile::spec::BOX_SPEC_VERSION);
        assert_eq!(wire["box"]["type"], boxes::SESSION_BOX_TYPE);
        assert_eq!(wire["io"]["pty_enabled"], true);
        assert_eq!(
            wire["install"]["packages"],
            serde_json_lenient::json!(["git"])
        );
        assert_eq!(wire["network"]["mode"], "own_ip");
        assert_eq!(
            wire["network"]["egress"]["allow_subnets"],
            serde_json_lenient::json!([])
        );
        assert!(wire.get("type").is_none() && wire.get("packages").is_none());
        let sent: mfile::spec::BoxSpec = serde_json_lenient::from_value(wire).unwrap();
        assert_eq!(sent.v, mfile::spec::BOX_SPEC_VERSION);
        assert_eq!(sent.box_type, boxes::SESSION_BOX_TYPE);
        assert_eq!(sent.packages, vec!["git".to_string()]);
        assert!(!sent.hooks_enabled, "--no-hooks reaches the spec");
        assert_eq!(sent.network.mode, boxes::NetworkMode::OwnIp);
        assert_eq!(sent.network.policy, policy);

        let mut shared = request.clone();
        shared.spec = None;
        let mut contribution = boxes::wire::request::WireContribution::default();
        put_box_entry(
            &mut shared,
            &mut contribution,
            &BoxEntryCreate {
                dir: root,
                project_root: root,
                entry: None,
                entry_io: None,
                box_name: None,
                selected: &SelectedLoadouts::default(),
                global: None,
                entry_args: &[],
            },
        )
        .unwrap();
        // `--no-hooks` expands no hook, so the inline steps put an empty hook list on the spec.
        let mut inline = request.clone();
        put_spec_hooks(&mut inline, Vec::new()).unwrap();
        assert_eq!(shared.spec, inline.spec);
        assert_eq!(
            shared.config.client_projection_digest(),
            inline.config.client_projection_digest()
        );
        assert_eq!(
            shared.config.project_root,
            Some(paths::HostAbsPath::try_new(root.to_path_buf()).unwrap())
        );
        assert_eq!(
            contribution.entry.as_ref().map(|entry| entry.name.as_str()),
            Some(mfile::entry::DEFAULT_ENTRY_NAME)
        );

        let task = entry_box_spec(&request, root, "lint", &[]).expect("the task has a spec");
        put_spec(&mut request, &task).unwrap();
        let wire = request.spec.clone().unwrap();
        assert_eq!(wire["box"]["type"], boxes::TASK_BOX_TYPE);
        assert_eq!(wire["io"]["pty_enabled"], false);
        assert_eq!(
            wire["install"]["packages"],
            serde_json_lenient::json!(["rust"])
        );
        let sent: mfile::spec::BoxSpec = serde_json_lenient::from_value(wire).unwrap();
        assert_eq!(sent, task);

        std::fs::write(dir.path().join(mfile::MFILE_NAME), "not valid toml = =").unwrap();
        assert!(stamp_box_spec(&mut request, root).is_err());
    }

    /// `--vpn-network-names` edits the sent spec after `put_spec` set the client digest. The edit
    /// is outside the projection, so the daemon's digest of the sent JSON still equals the client
    /// digest.
    #[test]
    fn vpn_network_names_keep_the_client_digest_equal_to_the_daemon_digest() {
        let dir = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let mut request = minimald_rpc::CreateSessionRequest::new(
            "vpn",
            paths::HostAbsPath::try_new(root.to_path_buf()).unwrap(),
            boxes::NetworkMode::OwnIp,
            boxes::BoxPolicy::default(),
        );
        stamp_box_spec(&mut request, root).unwrap();
        let client = request
            .config
            .client_projection_digest()
            .expect("put_spec sets the client digest")
            .to_owned();

        add_vpn_network_names(&mut request, &["corp".to_owned(), "lab".to_owned()]).unwrap();

        let wire = request.spec.as_ref().expect("the spec is on the request");
        assert_eq!(
            wire["network"]["vpn_network_names"],
            serde_json_lenient::json!(["corp", "lab"])
        );
        let daemon = mfile::projection::spec_digest(wire).expect("the sent spec projects");
        assert_eq!(
            request.config.client_projection_digest(),
            Some(daemon.as_str())
        );
        assert_eq!(client, daemon);
    }

    #[test]
    fn create_stores_a_client_digest_equal_to_the_daemon_digest() {
        let dir = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[sessions.dev]\n\n[sessions.dev.secrets.NPM_TOKEN]\nsource = \"store\"\n\
             store = \"keychain\"\nid = \"npm-token\"\n",
        )
        .unwrap();
        let config = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(config.path().join("minimal")).unwrap();
        std::fs::write(
            config.path().join("minimal/config.toml"),
            "[secret-store-rules.npm-token]\nauthorities = [\"registry.npmjs.org\"]\n\
             header = \"Authorization\"\nprefix = \"Bearer \"\n",
        )
        .unwrap();
        let global = GlobalArgs {
            config_dir: Some(config.path().to_path_buf()),
            ..Default::default()
        };
        let new_request = || {
            minimald_rpc::CreateSessionRequest::new(
                "dev",
                paths::HostAbsPath::try_new(root.to_path_buf()).unwrap(),
                boxes::NetworkMode::OwnIp,
                boxes::BoxPolicy::default(),
            )
        };

        let mut request = new_request();
        stamp_box_spec_as(&mut request, root, Some("dev"), None, Some(&global)).unwrap();
        let wire = request.spec.clone().expect("the spec is on the request");
        let grant = &wire["secrets"]["NPM_TOKEN"];
        assert_eq!(grant["source"], "store", "{wire}");
        assert_eq!(grant["id"], "npm-token", "{wire}");
        assert_eq!(
            grant["authorities"],
            serde_json_lenient::json!(["registry.npmjs.org"]),
            "the client's store rule reaches the sent spec: {wire}"
        );
        assert_eq!(grant["inject"]["header"], "Authorization", "{wire}");
        assert_eq!(grant["inject"]["prefix"], "Bearer ", "{wire}");

        let daemon = mfile::projection::spec_digest(&wire).expect("the sent spec projects");
        assert_eq!(
            request.config.client_projection_digest(),
            Some(daemon.as_str())
        );

        let mut unruled = new_request();
        stamp_box_spec_as(&mut unruled, root, Some("dev"), None, None).unwrap();
        let unruled_wire = unruled.spec.clone().expect("the spec is on the request");
        assert!(
            unruled_wire["secrets"]["NPM_TOKEN"]
                .get("authorities")
                .is_none(),
            "{unruled_wire}"
        );
        assert_ne!(
            unruled.config.client_projection_digest(),
            Some(daemon.as_str())
        );

        let read: mfile::spec::BoxSpec =
            serde_json_lenient::from_value(wire.clone()).expect("the daemon reads the sent spec");
        assert_eq!(
            read.kept_keys.get("secrets").map(|kept| &kept.0),
            Some(&toml::Value::try_from(&wire["secrets"]).unwrap())
        );

        put_spec_hooks(&mut request, Vec::new()).unwrap();
        let rehooked = request.spec.as_ref().expect("the spec is on the request");
        assert_eq!(rehooked["secrets"], wire["secrets"]);
        assert_eq!(
            request.config.client_projection_digest(),
            Some(
                mfile::projection::spec_digest(rehooked)
                    .expect("the sent spec projects")
                    .as_str()
            )
        );
    }

    #[test]
    fn activation_project_root_resolves_the_root_and_refuses_a_broken_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[upstream]\nrepo = \"https://github.com/gominimal/pkgs\"\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        assert_eq!(
            activation_project_root(None, &sub).unwrap(),
            root.to_path_buf()
        );

        let resolved = camino::Utf8Path::new("/resolved/root");
        assert_eq!(
            activation_project_root(Some(resolved), &sub).unwrap(),
            resolved.to_path_buf()
        );

        std::fs::write(dir.path().join(mfile::MFILE_NAME), "not valid toml = =").unwrap();
        assert!(activation_project_root(None, &sub).is_err());
    }

    #[test]
    fn normalize_subnets_masks_host_bits_and_keeps_the_rest() {
        assert_eq!(
            normalize_subnets(&["10.0.0.1/8".to_string(), "192.168.1.5/24".to_string()]),
            vec!["10.0.0.0/8".to_string(), "192.168.1.0/24".to_string()]
        );
        assert_eq!(
            normalize_subnets(&[
                "10.0.0.0/8".to_string(),
                "fd00::1/8".to_string(),
                "not-a-cidr".to_string(),
            ]),
            vec![
                "10.0.0.0/8".to_string(),
                "fd00::1/8".to_string(),
                "not-a-cidr".to_string()
            ]
        );
    }

    #[test]
    fn dynamic_ingress_needs_own_ip() {
        use crate::cli::CliNetworkMode::{HostNet, NoNet, OwnIp};
        for network in [HostNet, NoNet] {
            for (mode, range) in [
                (Some(DynamicIngress::Allow), Some((8000, 8443))),
                (Some(DynamicIngress::Deny), None),
                (None, Some((8000, 8443))),
            ] {
                let error = refuse_dynamic_ingress_off_own_ip(network, mode, range)
                    .expect_err("a dynamic declaration off own_ip is refused");
                assert!(
                    error.to_string().contains("need --network own_ip"),
                    "{error}"
                );
            }
            refuse_dynamic_ingress_off_own_ip(network, None, None)
                .expect("no dynamic declaration is never refused");
        }
        refuse_dynamic_ingress_off_own_ip(OwnIp, Some(DynamicIngress::Allow), Some((8000, 8443)))
            .expect("an own-IP box keeps its dynamic declaration");
    }

    #[test]
    fn sealed_deliveries_follow_the_grants_and_refuse_a_missing_one() {
        let minted = |grant: &str, sealed: &str| crate::mint::Minted {
            grant: grant.to_string(),
            sealed: zeroize::Zeroizing::new(sealed.to_string()),
            expiry: 0,
        };
        let grants = vec!["GH_TOKEN".to_string(), "GITHUB_TOKEN".to_string()];
        let deliveries = sealed_deliveries(
            &grants,
            &[
                minted("GITHUB_TOKEN", "sealed-two"),
                minted("GH_TOKEN", "sealed-one"),
            ],
        )
        .unwrap();
        assert_eq!(
            deliveries,
            [
                boxes::SealedDelivery {
                    variable: "GH_TOKEN".to_string(),
                    sealed: "sealed-one".to_string(),
                },
                boxes::SealedDelivery {
                    variable: "GITHUB_TOKEN".to_string(),
                    sealed: "sealed-two".to_string(),
                },
            ]
        );

        let error = sealed_deliveries(&grants, &[minted("GH_TOKEN", "sealed-one")])
            .expect_err("a grant with no sealed value is refused");
        assert_eq!(
            error.downcast_ref::<GrantNotDelivered>(),
            Some(&GrantNotDelivered::NotSealed {
                grant: "GITHUB_TOKEN".to_string(),
            })
        );
        assert_eq!(
            error.to_string(),
            "Cannot create the box: no sealed value was made for the secret \
             GITHUB_TOKEN, so GITHUB_TOKEN would be empty in the box. No box was created."
        );
    }

    /// A GitHub grant's name becomes a variable in the box's environment, so a name that is not a
    /// POSIX variable name is refused before the proxy or the sign-in is checked.
    #[test]
    fn a_grant_whose_name_is_not_a_variable_name_is_refused() {
        use boxes::core::bep::ProxyAbsence;
        let grant: boxes::core::bep::SecretGrant =
            toml::from_str("source = \"broker\"\nscopes = [\"github:user-token\"]").unwrap();
        let keychain = bep::signin::MemoryKeychain::default();
        for name in ["X=1; touch /tmp/owned #", "gh_token", "1TOKEN"] {
            let secrets = boxes::core::bep::SecretGrants::from([(name.to_string(), grant.clone())]);
            let error = check_github_grants(
                &secrets,
                Some(ProxyAbsence::NotServed),
                &keychain,
                boxes::core::bep::SESSION_SECRETS_TABLE,
            )
            .expect_err("a name that is not a variable name is refused");
            assert_eq!(
                error.downcast_ref::<GrantNotDelivered>(),
                Some(&GrantNotDelivered::InvalidName {
                    grant: name.to_string(),
                }),
                "{name}"
            );
        }
        let secrets = boxes::core::bep::SecretGrants::from([("X=1; cmd #".to_string(), grant)]);
        assert_eq!(
            check_github_grants(
                &secrets,
                Some(ProxyAbsence::NotServed),
                &keychain,
                boxes::core::bep::SESSION_SECRETS_TABLE
            )
            .unwrap_err()
            .to_string(),
            "Cannot create the box: the secret \"X=1; cmd #\" in [defaults.session.secrets] \
             in minimal.toml is not a valid environment variable name. A name uses only \
             capital letters, digits and underscores, and does not start with a digit. \
             Rename the secret, then create the box again."
        );
    }

    #[test]
    fn ingress_needs_own_ip() {
        use crate::cli::CliNetworkMode::{HostNet, NoNet, OwnIp};
        for network in [HostNet, NoNet] {
            refuse_ingress_off_own_ip(network, true)
                .expect_err("an ingress mapping off own_ip is refused");
            refuse_ingress_off_own_ip(network, false).expect("no ingress mapping is never refused");
        }
        refuse_ingress_off_own_ip(OwnIp, true).expect("an own-IP box keeps its ingress mapping");
    }

    #[tokio::test]
    async fn activation_refuses_grant_before_create_with_exit_3() {
        let project = tempfile::tempdir().expect("project dir");
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            "[defaults.session.network.bep]\nsteering = \"proxy_env\"\n\n\
             [defaults.session.secrets.GH_TOKEN]\nsource = \"broker\"\n\
             scopes = [\"github:user-token\"]\n",
        )
        .expect("write minimal.toml");
        let state = tempfile::tempdir().expect("state dir");
        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = ActivateArgs {
            name: Some("grant-box".into()),
            path: Some(project.path().to_string_lossy().into_owned()),
            skip_upload: false,
            network: Some(CliNetworkMode::OwnIp),
            ingress: Vec::new(),
            dynamic_ingress: None,
            dynamic_range: None,
            egress: crate::EgressArgs {
                allow_dns_hosts: vec!["github.com".into(), "api.github.com".into()],
                ..crate::EgressArgs::default()
            },
            credentialed_upstream: false,
            loadout: Vec::new(),
            no_loadouts: true,
            no_hooks: true,
            no_prompt: true,
            attach: false,
        };
        let err = activate_box(&global, BoxCreate::session(args, false))
            .await
            .expect_err("the grant box is refused");
        let refused = err
            .downcast_ref::<boxes::core::bep::ActivationRefused>()
            .expect("the refusal is the box spec refusal");
        assert_eq!(refused.exit_code(), 3);
        assert_eq!(
            refused.to_string(),
            "This box declares a GitHub grant, but its egress does not allow: \
             uploads.github.com, codeload.github.com. Add them to egress.allow_dns_hosts."
        );
        assert!(
            std::fs::read_dir(state.path())
                .expect("state dir")
                .next()
                .is_none(),
            "nothing was spawned or created before the refusal"
        );
    }

    /// The mint fails here before it reads the home directory: the request's network mode gives the
    /// proxy no stance.
    #[tokio::test]
    async fn unnamed_activation_withdraws_its_row_when_the_grant_mint_fails() {
        use minimal_client::box_registration::register_box_for_activation;

        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let attachments = minvmd::bep_attach::Attachments::new();
        let registry = minvmd::box_registry::BoxRegistry::new(switch::SwitchSubnet::default())
            .feeding_proxy_attachments(attachments.clone());
        let _server = minvmd::control::spawn(
            sock_path.clone(),
            registry.clone(),
            minvmd::net::answerer::AnswererStatus::allocating_for_tests("unnamed-mint-node"),
            minvmd::control::ProxyPublishStatus::default(),
        )
        .expect("the control server binds its socket");

        let mut registered = register_box_for_activation(
            paths::HostKind::Minvmd,
            Some(dir.path()),
            boxes::NetworkMode::OwnIp,
            "web",
            &boxes::BoxPolicy::default(),
        )
        .await
        .expect("the control server answers the registration")
        .expect("an own-address box on a VM-backed host registers");
        // Commit the lease, as an activation does, so only the withdrawal
        // under test can remove the row.
        if let Some(lease) = registered.lease.take() {
            lease.commit().await;
        }
        let id = registered.box_id.expect("the host minted an id");
        let source = registered.addresses.switch_address.octets();
        assert!(
            registry.table().by_source(source).is_some(),
            "the registration published the row"
        );

        let mut request = minimald_rpc::CreateSessionRequest::new(
            "web",
            paths::HostAbsPath::try_new(camino::Utf8PathBuf::from("/tmp/project")).unwrap(),
            boxes::NetworkMode::NoNet,
            boxes::BoxPolicy::default(),
        );
        request.config.name = None;
        request.config.box_addresses = Some(registered.addresses);

        let result = mint_into_request(
            &mut request,
            Some("web"),
            Some(id),
            &["GH_TOKEN".to_owned()],
            &Default::default(),
            &[],
            None,
            Some(sock_path.clone()),
            None,
            &ProxyHost::this_host(),
        )
        .await;
        assert!(result.is_err(), "the grant mint fails");
        assert!(
            registry.table().by_source(source).is_none(),
            "the failed mint withdrew the row registered under the entry's name"
        );
        assert!(
            !attachments.holds_id(id.to_bytes()),
            "the withdrawn box's id is held by no attachment"
        );
    }

    #[tokio::test]
    async fn fresh_instance_grant_box_registers_under_a_creation_key() {
        use minimal_client::box_registration::{
            NameAlreadyHeld, register_box_for_activation, withdraw_box_row,
        };

        let grant_policy = boxes::BoxPolicy {
            credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
            ..boxes::BoxPolicy::default()
        };
        let request = |network, policy: &boxes::BoxPolicy, fresh| {
            let mut request = minimald_rpc::CreateSessionRequest::new(
                "dev",
                paths::HostAbsPath::try_new(camino::Utf8PathBuf::from("/tmp/project")).unwrap(),
                network,
                policy.clone(),
            );
            request.fresh_instance = fresh;
            request
        };
        let fresh_grant = request(boxes::NetworkMode::HostNet, &grant_policy, true);
        let base = created_box_name(&fresh_grant);
        assert_eq!(base.as_deref(), Some("dev"));
        let key = || {
            host_ip_registration_key(&fresh_grant, base.as_deref())
                .expect("random bytes")
                .expect("a fresh grant box has a key")
        };
        let (first_key, second_key) = (key(), key());
        for key in [&first_key, &second_key] {
            let hex = key
                .strip_prefix("dev~")
                .expect("the key starts with the base");
            assert_eq!(hex.len(), 32, "{key}");
            assert!(hex.chars().all(|c| c.is_ascii_hexdigit()), "{key}");
        }
        assert_ne!(first_key, second_key, "each create gets its own key");
        // A create with no written name gets a derived name, and the daemon
        // can give it `<base>-<n>`, so it registers under a key too.
        let mut derived_grant = request(boxes::NetworkMode::HostNet, &grant_policy, false);
        derived_grant.config.name = None;
        let derived_key = host_ip_registration_key(&derived_grant, Some("dev"))
            .expect("random bytes")
            .expect("a derived-name grant box has a key");
        assert!(derived_key.starts_with("dev~"), "{derived_key}");
        for (no_key, why) in [
            (
                request(boxes::NetworkMode::HostNet, &grant_policy, false),
                "a create with a written name",
            ),
            (
                request(boxes::NetworkMode::OwnIp, &grant_policy, true),
                "an own-address box",
            ),
            (
                request(
                    boxes::NetworkMode::HostNet,
                    &boxes::BoxPolicy::default(),
                    true,
                ),
                "a host_ip box with no grant",
            ),
        ] {
            assert_eq!(
                host_ip_registration_key(&no_key, Some("dev")).unwrap(),
                None,
                "{why} has no key"
            );
        }

        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let registry = minvmd::box_registry::BoxRegistry::new(switch::SwitchSubnet::default());
        let _server = minvmd::control::spawn(
            sock_path.clone(),
            registry.clone(),
            minvmd::net::answerer::AnswererStatus::allocating_for_tests("fresh-grant-node"),
            minvmd::control::ProxyPublishStatus::default(),
        )
        .expect("the control server binds its socket");
        let register = |name: String| {
            let dir = dir.path().to_path_buf();
            let policy = grant_policy.clone();
            async move {
                register_box_for_activation(
                    paths::HostKind::Minvmd,
                    Some(&dir),
                    boxes::NetworkMode::HostNet,
                    &name,
                    &policy,
                )
                .await
            }
        };

        let (first, second) =
            tokio::join!(register(first_key.clone()), register(second_key.clone()));
        let first = first.expect("answered").expect("registered");
        let second = second.expect("answered").expect("registered");
        assert!(first.host_ip && second.host_ip);
        let (first_id, second_id) = (first.box_id.unwrap(), second.box_id.unwrap());
        assert_ne!(first_id, second_id, "each fresh instance gets its own id");
        assert_eq!(
            registry.host_ip_id_for(&first_key),
            Some(first_id.to_bytes())
        );
        assert_eq!(
            registry.host_ip_id_for(&second_key),
            Some(second_id.to_bytes())
        );

        withdraw_box_row(
            Some(sock_path.clone()),
            Some(&first_key),
            None,
            Some(first_id),
        )
        .await;
        assert_eq!(registry.host_ip_id_for(&first_key), None);
        assert_eq!(
            registry.host_ip_id_for(&second_key),
            Some(second_id.to_bytes())
        );

        // The held registration's lease stays open while it is bound here.
        let _held = register("dev".to_string())
            .await
            .expect("answered")
            .expect("registered");
        let refused = register("dev".to_string())
            .await
            .expect_err("a held fixed name is refused");
        assert_eq!(
            refused
                .downcast_ref::<NameAlreadyHeld>()
                .map(|refused| refused.held.as_str()),
            Some("dev")
        );
    }

    #[test]
    fn host_ip_grant_box_with_no_egress_section_registers_the_github_hosts() {
        let hosts: Vec<String> = bep::module::GITHUB
            .hosts
            .iter()
            .map(|authority| authority.host.to_string())
            .collect();
        assert_eq!(
            proxy_egress(None, boxes::NetworkMode::HostNet, true, &[]),
            hosts
        );
        assert!(proxy_egress(None, boxes::NetworkMode::HostNet, false, &[]).is_empty());
        assert!(proxy_egress(None, boxes::NetworkMode::OwnIp, true, &[]).is_empty());

        let listed = boxes::EgressPolicy {
            allow_dns_hosts: Some(vec!["github.com".to_string()]),
            ..boxes::EgressPolicy::default()
        };
        assert_eq!(
            proxy_egress(Some(&listed), boxes::NetworkMode::HostNet, true, &[]),
            ["github.com"]
        );
    }

    #[test]
    fn host_ip_store_box_with_no_egress_section_registers_the_rule_upstream() {
        let store = crate::mint::StoreGrant {
            grant: "EXAMPLE_KEY".into(),
            rule: bep::handle::StoreRule {
                store: "native".into(),
                id: "example-key".into(),
                authorities: vec!["API.example.com".into(), "api.example.com:8443".into()],
                inject: bep::handle::Inject::Header {
                    name: "Authorization".into(),
                    prefix: None,
                },
            },
        };
        let stores = std::slice::from_ref(&store);
        let registered = proxy_egress(None, boxes::NetworkMode::HostNet, false, stores);
        assert_eq!(registered, ["api.example.com", "api.example.com:8443"]);
        // The proxy parses each registered authority as this does, so the
        // rule's `:8443` upstream is inside the box's declared egress.
        let admitted: Vec<_> = registered
            .iter()
            .map(|text| bep::handle::parse_authority(text).expect("authority"))
            .collect();
        assert!(admitted.contains(&bep::redeem::Authority {
            host: "api.example.com".to_string(),
            port: 8443,
        }));
        assert!(admitted.contains(&bep::redeem::Authority {
            host: "api.example.com".to_string(),
            port: 443,
        }));
        assert!(proxy_egress(None, boxes::NetworkMode::OwnIp, false, stores).is_empty());

        let mut with_github: Vec<String> = bep::module::GITHUB
            .hosts
            .iter()
            .map(|authority| authority.host.to_string())
            .collect();
        with_github.push("api.example.com".into());
        with_github.push("api.example.com:8443".into());
        assert_eq!(
            proxy_egress(None, boxes::NetworkMode::HostNet, true, stores),
            with_github
        );

        let listed = boxes::EgressPolicy {
            allow_dns_hosts: Some(vec!["api.example.com".to_string()]),
            ..boxes::EgressPolicy::default()
        };
        assert_eq!(
            proxy_egress(Some(&listed), boxes::NetworkMode::HostNet, false, stores),
            ["api.example.com"]
        );
    }

    #[test]
    fn host_ip_grant_box_with_another_id_is_refused() {
        let minted = minimald_rpc::BoxId::from_bytes(*b"0123456789abcdef");
        let registration =
            |host_ip: bool, box_id| minimal_client::box_registration::RegisteredWithVmHost {
                addresses: boxes::BoxAddresses {
                    switch_address: std::net::Ipv4Addr::UNSPECIFIED,
                    loopback_address: std::net::Ipv4Addr::UNSPECIFIED,
                },
                host_ip,
                box_id,
                task_addresses: Vec::new(),
                lease: None,
            };
        let same = boxes::SessionId::from_bytes(minted.to_bytes());
        let other = boxes::SessionId::from_bytes(*b"fedcba9876543210");
        let host_ip = registration(true, Some(minted));
        assert!(ensure_registered_id(Some(&host_ip), same).is_ok());
        let refused = ensure_registered_id(Some(&host_ip), other)
            .expect_err("another id ends the activation");
        assert_eq!(
            refused.to_string(),
            "No session was created. The VM gave the new session an id other than the \
             one reserved for it. Run the command again."
        );
        assert!(ensure_registered_id(None, other).is_ok());
        assert!(ensure_registered_id(Some(&registration(true, None)), other).is_ok());
        assert!(ensure_registered_id(Some(&registration(false, Some(minted))), other).is_ok());
    }

    /// A `host_ip` grant box that dies between its registration and its box's admission drops its
    /// lease uncommitted. The VM host daemon then withdraws the name at once, so a new create of
    /// the same name gets no held-name refusal.
    #[tokio::test]
    async fn host_ip_grant_box_on_vm_host_frees_its_name_when_the_lease_drops() {
        use minimal_client::box_registration::register_box_for_activation;

        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let registry = minvmd::box_registry::BoxRegistry::new(switch::SwitchSubnet::default());
        let _server = minvmd::control::spawn(
            sock_path.clone(),
            registry.clone(),
            minvmd::net::answerer::AnswererStatus::allocating_for_tests("host-ip-lease-node"),
            minvmd::control::ProxyPublishStatus::default(),
        )
        .expect("the control server binds its socket");
        let grant_policy = boxes::BoxPolicy {
            credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
            ..boxes::BoxPolicy::default()
        };
        let register = || {
            register_box_for_activation(
                paths::HostKind::Minvmd,
                Some(dir.path()),
                boxes::NetworkMode::HostNet,
                "agent",
                &grant_policy,
            )
        };

        let killed = register()
            .await
            .expect("the control server answers the registration")
            .expect("a host_ip grant box on a VM host registers");
        let killed_id = killed.box_id.expect("the host minted an id");
        assert!(killed.lease.is_some(), "the registration holds a lease");
        drop(killed);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while registry.host_ip_id_for("agent").is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "the lease's close withdraws the name"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let again = register()
            .await
            .expect("a new create of the name is not refused")
            .expect("a host_ip grant box on a VM host registers");
        let again_id = again.box_id.expect("the host minted an id");
        assert_ne!(again_id, killed_id, "the new create gets a fresh id");
        assert_eq!(registry.host_ip_id_for("agent"), Some(again_id.to_bytes()));
    }

    /// A `host_ip` grant box on a VM host registers for a box id with no address and no row. With
    /// that id the proxy serves it, so the grant check gives its id and `host_ip` stance.
    #[tokio::test]
    async fn host_ip_grant_box_on_vm_host_is_not_refused_as_unserved() {
        use minimal_client::box_registration::register_box_for_activation;

        let dir = tempfile::TempDir::new().unwrap();
        let host_dir = dir.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        let sock_path = host_dir.join("control.sock");
        let registry = minvmd::box_registry::BoxRegistry::new(switch::SwitchSubnet::default());
        let _server = minvmd::control::spawn(
            sock_path.clone(),
            registry.clone(),
            minvmd::net::answerer::AnswererStatus::allocating_for_tests("host-ip-grant-node"),
            minvmd::control::ProxyPublishStatus::default(),
        )
        .expect("the control server binds its socket");

        let grant_policy = boxes::BoxPolicy {
            credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
            ..boxes::BoxPolicy::default()
        };
        let registered = register_box_for_activation(
            paths::HostKind::Minvmd,
            Some(dir.path()),
            boxes::NetworkMode::HostNet,
            "agent",
            &grant_policy,
        )
        .await
        .expect("the control server answers the registration")
        .expect("a host_ip grant box on a VM host registers");
        assert!(registered.host_ip);
        assert_eq!(registered.row_addresses(), None, "the box has no row");
        assert!(
            registered.lease.is_some(),
            "the registration's connection is the name's lease"
        );
        let id = registered.box_id.expect("the host minted an id");
        assert!(registry.holds_host_ip_id(id.to_bytes()));
        assert!(
            registry.table().rows().is_empty(),
            "the registration put no row in the address table"
        );

        let facts = proxy_box_facts(
            &["GH_TOKEN".to_owned()],
            &[],
            Some(id.to_string()),
            boxes::NetworkMode::HostNet,
            boxes::core::bep::SESSION_SECRETS_TABLE,
        )
        .expect("a host_ip grant box with an id is served");
        assert_eq!(
            facts,
            Some((id.to_string(), bep::boxes::Stance::HostIp)),
            "the grant is served under the minted id and the host_ip stance"
        );

        assert!(
            register_box_for_activation(
                paths::HostKind::Minvmd,
                Some(dir.path()),
                boxes::NetworkMode::HostNet,
                "plain",
                &boxes::BoxPolicy::default(),
            )
            .await
            .expect("nothing to register is no failure")
            .is_none()
        );
        let refused = proxy_box_facts(
            &["GH_TOKEN".to_owned()],
            &[],
            None,
            boxes::NetworkMode::HostNet,
            boxes::core::bep::SESSION_SECRETS_TABLE,
        )
        .expect_err("no box id, so no proxy serves the box");
        assert!(
            refused
                .to_string()
                .starts_with("Cannot create the box: it declares the GitHub grant GH_TOKEN, and "),
            "{refused}"
        );
    }

    /// A project file that exists but does not load refuses the activation before the create. It
    /// never reads as "no grants declared", so a broken file cannot skip the grant checks.
    #[tokio::test]
    async fn activation_refuses_unloadable_project_file_before_create() {
        let project = tempfile::tempdir().expect("project dir");
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            "[session.secrets.GH_TOKEN\nsource = \"broker\"\n",
        )
        .expect("write minimal.toml");
        let state = tempfile::tempdir().expect("state dir");
        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = ActivateArgs {
            name: Some("broken-box".into()),
            path: Some(project.path().to_string_lossy().into_owned()),
            skip_upload: false,
            network: Some(CliNetworkMode::OwnIp),
            ingress: Vec::new(),
            dynamic_ingress: None,
            dynamic_range: None,
            egress: crate::EgressArgs::default(),
            credentialed_upstream: false,
            loadout: Vec::new(),
            no_loadouts: true,
            no_hooks: true,
            no_prompt: true,
            attach: false,
        };
        let err = activate_box(&global, BoxCreate::session(args, false))
            .await
            .expect_err("the broken project file is refused");
        assert!(
            err.downcast_ref::<ProjectFileInvalid>().is_some(),
            "the refusal is typed: {err}"
        );
        assert!(
            err.to_string()
                .starts_with("Cannot start the box: the project's minimal.toml does not load"),
            "unexpected error: {err}"
        );
        assert!(
            std::fs::read_dir(state.path())
                .expect("state dir")
                .next()
                .is_none(),
            "nothing was spawned or created before the refusal"
        );
    }

    /// The start path refuses a GitHub scope outside the grammar,
    /// the same as `min box spec` does, and accepts one that names
    /// repositories.
    #[test]
    fn start_refuses_github_scopes_outside_the_grammar() {
        let refused_scopes = |scope: &str| {
            let project = tempfile::tempdir().expect("project dir");
            std::fs::write(
                project.path().join(mfile::MFILE_NAME),
                format!(
                    "[defaults.session.network.bep]\nsteering = \"proxy_env\"\n\
                     [defaults.session.secrets.GH_TOKEN]\nsource = \"broker\"\n\
                     scopes = [\"{scope}\"]\n"
                ),
            )
            .expect("write minimal.toml");
            let path = camino::Utf8Path::from_path(project.path()).expect("utf-8 path");
            let (bep, secrets, spec_env, _) =
                project_bep_and_grants(path, None, &SelectedLoadouts::default()).expect("loads");
            // The egress here is unset, so every run refuses for that too.
            // Only the scope refusal depends on the scope.
            let err = refuse_unhonourable_grants(
                boxes::NetworkMode::OwnIp,
                None,
                &bep,
                &secrets,
                false,
                &spec_env,
                false,
                boxes::core::bep::BepTables::SESSION,
            )
            .expect_err("refused for the egress");
            let refused = err
                .downcast_ref::<boxes::core::bep::ActivationRefused>()
                .expect("an activation refusal");
            refused
                .refusals
                .iter()
                .any(|refusal| matches!(refusal, boxes::core::bep::BepRefusal::GitHubScopes { .. }))
        };
        assert!(refused_scopes("github:repo:read"));
        assert!(refused_scopes("github:repo:acme/app:workflows:ro"));
        assert!(!refused_scopes("github:repo:acme/app:workflows:rw"));
    }

    #[test]
    fn spec_trust_env_warns_at_activation() {
        let warnings = |vars: &str| {
            let project = tempfile::tempdir().expect("project dir");
            std::fs::write(
                project.path().join(mfile::MFILE_NAME),
                format!(
                    "[defaults.session]\n{vars}\
                     [defaults.session.network.bep]\nsteering = \"proxy_env\"\n\
                     [defaults.session.secrets.GH_TOKEN]\nsource = \"broker\"\n\
                     scopes = [\"github:user-token\"]\n"
                ),
            )
            .expect("write minimal.toml");
            let path = camino::Utf8Path::from_path(project.path()).expect("utf-8 path");
            let (bep, secrets, spec_env, _) =
                project_bep_and_grants(path, None, &SelectedLoadouts::default()).expect("loads");
            let egress = boxes::EgressPolicy {
                allow_dns_hosts: Some(
                    bep::module::GITHUB
                        .hosts
                        .iter()
                        .map(|authority| authority.host.to_string())
                        .collect(),
                ),
                ..boxes::EgressPolicy::default()
            };
            refuse_unhonourable_grants(
                boxes::NetworkMode::OwnIp,
                Some(&egress),
                &bep,
                &secrets,
                false,
                &spec_env,
                false,
                boxes::core::bep::BepTables::SESSION,
            )
            .expect("accepted")
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
        };
        assert_eq!(
            warnings("env_vars = { SSL_CERT_FILE = \"/etc/my-ca.pem\" }\n"),
            vec![
                "This box sets SSL_CERT_FILE itself, so tools that read it will not \
                 trust the proxy's certificate."
                    .to_string()
            ]
        );
        assert!(warnings("").is_empty(), "no trust variable, no warning");
    }

    #[test]
    fn bep_settings_alone_activate_without_credentialed_upstream() {
        let project = tempfile::tempdir().expect("project dir");
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            "[defaults.session.network.bep]\nsteering = \"proxy_env\"\n",
        )
        .expect("write minimal.toml");
        let path = camino::Utf8Path::from_path(project.path()).expect("utf-8 path");
        let (bep, secrets, spec_env, _) =
            project_bep_and_grants(path, None, &SelectedLoadouts::default()).expect("loads");
        assert_eq!(bep.steering, Some(boxes::core::bep::Steering::ProxyEnv));
        assert!(credentialed_upstream_for(false, &bep, &secrets).is_none());
        refuse_unhonourable_grants(
            boxes::NetworkMode::OwnIp,
            None,
            &bep,
            &secrets,
            false,
            &spec_env,
            false,
            boxes::core::bep::BepTables::SESSION,
        )
        .expect("accepted");
    }

    #[test]
    fn only_broker_grants_declare_credentialed_upstream() {
        use boxes::core::bep::{BepSettings, GrantSource, SecretGrant, SecretGrants};
        let bep = BepSettings::default();
        let grant = |source| SecretGrant {
            source,
            scopes: Vec::new(),
            mode: None,
        };
        let client = SecretGrants::from([("NPM_TOKEN".into(), grant(GrantSource::ClientEnv))]);
        assert!(credentialed_upstream_for(false, &bep, &client).is_none());
        assert!(credentialed_upstream_for(true, &bep, &client).is_some());
        let broker = SecretGrants::from([("GH_TOKEN".into(), grant(GrantSource::Broker))]);
        assert!(credentialed_upstream_for(false, &bep, &broker).is_some());
    }

    /// The mint reads the GitHub grants and narrowings of the spec
    /// the request carries. A `minimal.toml` that changes a grant's reach
    /// between the checks and that spec refuses the create.
    #[test]
    fn a_github_reach_that_changes_before_the_stamp_refuses_the_create() {
        let dir = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let write = |secrets: &str| {
            std::fs::write(dir.path().join(mfile::MFILE_NAME), secrets).unwrap();
        };
        let grant = |name: &str, scope: &str| {
            format!(
                "[defaults.session.secrets.{name}]\nsource = \"broker\"\nscopes = [{scope:?}]\n"
            )
        };
        // What the checks read, as `check_project_with` reads it.
        let checked = || {
            let (_, secrets, _, _) =
                project_bep_and_grants(root, None, &SelectedLoadouts::default()).unwrap();
            (
                github_grant_names(&secrets),
                github_narrowings(&secrets, "[secrets]").unwrap(),
            )
        };
        let stamped = |checked: &GitHubReach| {
            let mut request = minimald_rpc::CreateSessionRequest::new(
                "reach",
                paths::HostAbsPath::try_new(root.to_path_buf()).unwrap(),
                boxes::NetworkMode::OwnIp,
                boxes::BoxPolicy::default(),
            );
            stamp_box_spec(&mut request, root).unwrap();
            stamped_github_reach(&request, (&checked.0, &checked.1))
        };
        let narrow = grant("GH_TOKEN", "github:repo:acme/app:contents:ro");

        // An unchanged file: the mint reads the reach the checks read.
        write(&narrow);
        let first = checked();
        assert_eq!(first.0, ["GH_TOKEN"]);
        assert_eq!(
            first.1["GH_TOKEN"].to_string(),
            "acme/{app} contents:read, metadata:read"
        );
        assert_eq!(stamped(&first).unwrap(), first);

        // The file changes after the checks: another repository, the whole
        // sign-in, no grant, and a second grant.
        for changed in [
            grant("GH_TOKEN", "github:repo:acme/site:contents:ro"),
            grant("GH_TOKEN", "github:user-token"),
            String::new(),
            format!("{narrow}{}", grant("GH_OTHER", "github:user-token")),
        ] {
            write(&narrow);
            let first = checked();
            write(&changed);
            let error = stamped(&first).unwrap_err();
            let refused = error
                .downcast_ref::<GrantNotDelivered>()
                .unwrap_or_else(|| panic!("{error:#}"));
            let grant = if changed.contains("GH_OTHER") {
                "GH_OTHER"
            } else {
                "GH_TOKEN"
            };
            assert_eq!(
                refused.to_string(),
                format!(
                    "Cannot create the box: minimal.toml changed while the box was being \
                     created, and the GitHub access of the secret {grant} is no longer the \
                     one that was checked. No box was created. Create the box again."
                ),
                "{changed}"
            );
        }

        // A narrowing where the checks read the whole sign-in is refused too.
        write(&grant("GH_TOKEN", "github:user-token"));
        let full = checked();
        assert!(full.1.is_empty());
        write(&narrow);
        assert!(stamped(&full).is_err());
    }

    /// A GitHub grant whose scopes are refused is an error, and is
    /// never left out, which would mint it for the whole sign-in.
    #[test]
    fn github_narrowings_refuse_scopes_that_do_not_parse() {
        use boxes::core::bep::{GrantSource, SecretGrant, SecretGrants};
        let grant = |scope: &str| SecretGrant {
            source: GrantSource::Broker,
            scopes: vec![scope.to_owned()],
            mode: None,
        };
        let secrets = SecretGrants::from([
            ("FULL".into(), grant("github:user-token")),
            ("NARROW".into(), grant("github:repo:acme/app:contents:ro")),
        ]);
        let narrowings = github_narrowings(&secrets, "[secrets]").unwrap();
        assert_eq!(narrowings.keys().collect::<Vec<_>>(), ["NARROW"]);

        let secrets = SecretGrants::from([("GH_TOKEN".into(), grant("github:repo:acme"))]);
        let error = github_narrowings(&secrets, "[secrets]").unwrap_err();
        assert_eq!(
            error.to_string(),
            "The scopes of the GitHub secret GH_TOKEN in [secrets] in minimal.toml are refused: \
             github:repo:acme is not a GitHub scope. Write github:user-token, or \
             github:repo:<owner>/<name>:<permission>:<ro|rw>."
        );
    }

    fn store_reference(id: &str) -> boxes::core::bep::SecretGrant {
        toml::from_str(&format!(
            "source = \"store\"\nstore = \"keychain\"\nid = \"{id}\""
        ))
        .expect("a store reference parses")
    }

    /// One store grant `OPENAI_KEY` that reads the item `openai-key`.
    fn store_grant() -> boxes::core::bep::SecretGrants {
        boxes::core::bep::SecretGrants::from([("OPENAI_KEY".into(), store_reference("openai-key"))])
    }

    /// A rule for `openai-key` that sends it to `api.openai.com`.
    fn store_rule(action: Option<boxes::core::bep::StoreAction>) -> boxes::core::bep::StoreRules {
        boxes::core::bep::StoreRules::from([(
            "openai-key".into(),
            boxes::core::bep::StoreRuleConfig {
                store: None,
                authorities: vec!["api.openai.com".into()],
                header: Some("Authorization".into()),
                prefix: Some("Bearer ".into()),
                basic_auth: None,
                action,
            },
        )])
    }

    fn egress_of(hosts: &[&str]) -> boxes::EgressPolicy {
        boxes::EgressPolicy {
            allow_dns_hosts: Some(hosts.iter().map(|h| (*h).to_owned()).collect()),
            ..boxes::EgressPolicy::default()
        }
    }

    fn never_ask(question: &str) -> Result<bool, anyhow::Error> {
        panic!("asked with no terminal: {question}")
    }

    /// A native store that this host cannot use, as on a Linux host where
    /// no Secret Service answers.
    struct NoBusStore;
    impl bep::store::SecretStore for NoBusStore {
        fn name(&self) -> &'static str {
            bep::store::NATIVE_STORE
        }
        fn set(
            &self,
            _: &str,
            _: &[u8],
            _: &std::path::Path,
        ) -> Result<(), bep::store::StoreError> {
            panic!("set was called")
        }
        fn list(
            &self,
            _: &std::path::Path,
        ) -> Result<Vec<bep::store::ItemInfo>, bep::store::StoreError> {
            panic!("list was called")
        }
        fn remove(&self, _: &str) -> Result<bool, bep::store::StoreError> {
            panic!("remove was called")
        }
        fn check_available(&self) -> Result<(), bep::store::StoreError> {
            Err(bep::store::StoreError::NoSessionBus {
                detail: "no session bus answered: failed to connect to `unix:path=/run/user/1000/bus`: No such file or directory (os error 2)".into(),
            })
        }
    }

    // The refusal comes whether or not a rule names the item. No rule is asked for, since a rule
    // would not let the proxy read the item.
    #[test]
    fn store_reference_refused_when_the_host_has_no_session_bus() {
        use bep::store::SecretStore as _;
        let egress = egress_of(&["api.openai.com"]);
        let expected = GrantNotDelivered::StoreUnavailable {
            grant: "OPENAI_KEY".into(),
            item: "openai-key".into(),
            reason: NoBusStore.check_available().unwrap_err().to_string(),
            table: boxes::core::bep::SESSION_SECRETS_TABLE.into(),
        };
        for rules in [boxes::core::bep::StoreRules::new(), store_rule(None)] {
            let err = accept_store_references_in(
                &store_grant(),
                boxes::NetworkMode::OwnIp,
                Some(&egress),
                &rules,
                true,
                &mut never_ask,
                &NoBusStore,
                boxes::core::bep::SESSION_SECRETS_TABLE,
            )
            .expect_err("the host store cannot be used");
            assert_eq!(err.downcast_ref::<GrantNotDelivered>(), Some(&expected));
        }
        assert_eq!(
            expected.to_string(),
            "Cannot create the box: the secret OPENAI_KEY in [defaults.session.secrets] in \
             minimal.toml reads the item openai-key from the host's secret store, and this \
             host cannot use that store. `min secret` keeps secrets in Secret Service on \
             Linux, and this process reached no D-Bus session bus: no session bus \
             answered: failed to connect to `unix:path=/run/user/1000/bus`: No such file or \
             directory (os error 2). Run the command again in a login session where \
             DBUS_SESSION_BUS_ADDRESS names a running session bus."
        );

        // A reference to another store reads nothing from the host store,
        // so the host store decides nothing for it.
        let mut grants = store_grant();
        grants.insert(
            "OPENAI_KEY".into(),
            toml::from_str("source = \"store\"\nstore = \"vault\"\nid = \"openai-key\"")
                .expect("a store reference parses"),
        );
        let err = accept_store_references_in(
            &grants,
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &boxes::core::bep::StoreRules::new(),
            true,
            &mut never_ask,
            &NoBusStore,
            boxes::core::bep::SESSION_SECRETS_TABLE,
        )
        .expect_err("no rule");
        assert!(matches!(
            err.downcast_ref::<GrantNotDelivered>(),
            Some(GrantNotDelivered::NoStoreRule { .. })
        ));
    }

    #[test]
    fn store_reference_refused_when_the_host_store_holds_no_item() {
        use bep::store::SecretStore as _;
        let egress = egress_of(&["api.openai.com"]);
        let accept = |store: &dyn bep::store::SecretStore, rules: &boxes::core::bep::StoreRules| {
            accept_store_references_in(
                &store_grant(),
                boxes::NetworkMode::OwnIp,
                Some(&egress),
                rules,
                true,
                &mut never_ask,
                store,
                boxes::core::bep::SESSION_SECRETS_TABLE,
            )
        };
        let store = bep::store::MemorySecretStore::default();
        for action in [None, Some(boxes::core::bep::StoreAction::Ask)] {
            let err = accept(&store, &store_rule(action)).expect_err("no item is stored");
            let refused = err
                .downcast_ref::<GrantNotDelivered>()
                .expect("a refusal main.rs ends with exit 3");
            assert_eq!(
                refused,
                &GrantNotDelivered::ItemNotStored {
                    grant: "OPENAI_KEY".into(),
                    item: "openai-key".into(),
                    place: "the keychain store".into(),
                    table: boxes::core::bep::SESSION_SECRETS_TABLE.into(),
                }
            );
            assert_eq!(
                refused.to_string(),
                "Cannot create the box: the secret OPENAI_KEY in [defaults.session.secrets] \
                 in minimal.toml reads the item openai-key from the host's secret store, and \
                 no secret named openai-key is stored in the keychain store. Store it with \
                 `min secret set openai-key`, then create the box again."
            );
        }
        // A reference with no rule is refused for the rule first: the rule
        // is what `min secret set` with `--authority` writes beside the item.
        let err = accept(&store, &boxes::core::bep::StoreRules::new()).expect_err("no rule");
        assert!(matches!(
            err.downcast_ref::<GrantNotDelivered>(),
            Some(GrantNotDelivered::NoStoreRule { .. })
        ));

        store
            .set("openai-key", b"sk-test", std::path::Path::new("/bep"))
            .expect("stored");
        let accepted = accept(&store, &store_rule(None)).expect("the stored item passes");
        assert_eq!(accepted, store_rule(None));
        assert_eq!(store.reads(), 0, "the check read no value");

        let linux = GrantNotDelivered::ItemNotStored {
            grant: "OPENAI_KEY".into(),
            item: "openai-key".into(),
            place: "Secret Service".into(),
            table: LEGACY_SESSION_SECRETS_TABLE.into(),
        };
        assert_eq!(
            linux.to_string(),
            "Cannot create the box: the secret OPENAI_KEY in [session.secrets] in \
             minimal.toml reads the item openai-key from the host's secret store, and no \
             secret named openai-key is stored in Secret Service. Store it with \
             `min secret set openai-key`, then create the box again."
        );
    }

    // The store refusals name the table that declares the started entry's
    // secrets: the entry's own table, such as `[sessions.dev.secrets]`, the
    // legacy `[session.secrets]` when only that table declares them, or
    // `[defaults.session.secrets]`.
    #[test]
    fn store_refusals_name_the_secrets_table_the_project_uses() {
        let grant = "source = \"store\"\nstore = \"keychain\"\nid = \"openai-key\"\n";
        for (body, entry, table) in [
            (
                format!("[sessions.dev]\n[sessions.dev.secrets.OPENAI_KEY]\n{grant}"),
                Some("dev"),
                "[sessions.dev.secrets]",
            ),
            (
                format!(
                    "[defaults.session.secrets.OLD]\n{grant}\
                     [sessions.dev]\n[sessions.dev.secrets.OPENAI_KEY]\n{grant}"
                ),
                Some("dev"),
                "[sessions.dev.secrets]",
            ),
            (
                format!(
                    "[defaults.session.secrets.OPENAI_KEY]\n{grant}\
                     [sessions.dev]\npackages = [\"git\"]\n"
                ),
                Some("dev"),
                "[defaults.session.secrets]",
            ),
            (
                format!(
                    "[box_types.mydev]\nextends = \"session\"\n\
                     [box_types.mydev.defaults.secrets.OPENAI_KEY]\n{grant}\
                     [boxes.dev]\ntype = \"mydev\"\n"
                ),
                Some("dev"),
                "[box_types.mydev.defaults.secrets]",
            ),
            (
                format!("[session.secrets.OPENAI_KEY]\n{grant}"),
                None,
                "[session.secrets]",
            ),
            (
                format!("[defaults.session.secrets.OPENAI_KEY]\n{grant}"),
                None,
                "[defaults.session.secrets]",
            ),
            (
                format!(
                    "[session]\npackages = [\"git\"]\n\
                     [defaults.session.secrets.OPENAI_KEY]\n{grant}"
                ),
                None,
                "[defaults.session.secrets]",
            ),
            (
                format!(
                    "[session.secrets.OLD]\n{grant}\
                     [defaults.session.secrets.OPENAI_KEY]\n{grant}"
                ),
                None,
                "[defaults.session.secrets]",
            ),
        ] {
            if mfile::legacy::past_grace(mfile::legacy::this_release())
                && body
                    .lines()
                    .any(|line| line.starts_with("[session]") || line.starts_with("[session."))
            {
                continue;
            }
            let dir = tempfile::tempdir().expect("project dir");
            std::fs::write(dir.path().join("minimal.toml"), &body).expect("minimal.toml");
            let path = camino::Utf8Path::from_path(dir.path()).expect("utf-8 path");
            assert_eq!(project_secrets_table(path, entry), table, "{body}");
        }
        let none = tempfile::tempdir().expect("empty dir");
        let path = camino::Utf8Path::from_path(none.path()).expect("utf-8 path");
        assert_eq!(
            project_secrets_table(path, None),
            boxes::core::bep::SESSION_SECRETS_TABLE
        );

        let entry_rule = GrantNotDelivered::NoStoreRule {
            grant: "OPENAI_KEY".into(),
            item: "openai-key".into(),
            table: "[sessions.dev.secrets]".into(),
        };
        assert_eq!(
            entry_rule.to_string(),
            "Cannot create the box: the secret OPENAI_KEY in [sessions.dev.secrets] in \
             minimal.toml reads the item openai-key from the host's secret store, and no \
             rule in [secret-store-rules] in your config.toml names that item. Add a rule \
             for it, or remove the secret from minimal.toml. Run `min dirs` to find \
             config.toml."
        );
        let type_defaults = GrantNotDelivered::ItemNotStored {
            grant: "OPENAI_KEY".into(),
            item: "openai-key".into(),
            place: "Secret Service".into(),
            table: "[box_types.mydev.defaults.secrets]".into(),
        };
        assert_eq!(
            type_defaults.to_string(),
            "Cannot create the box: the secret OPENAI_KEY in \
             [box_types.mydev.defaults.secrets] in minimal.toml reads the item openai-key \
             from the host's secret store, and no secret named openai-key is stored in \
             Secret Service. Store it with `min secret set openai-key`, then create the box \
             again."
        );
        let loadout = GrantNotDelivered::StoreReferenceDenied {
            grant: "OPENAI_KEY".into(),
            item: "openai-key".into(),
            table: "the loadout `ai`".into(),
        };
        assert_eq!(
            loadout.to_string(),
            "Cannot create the box: the secret OPENAI_KEY in the loadout `ai` reads the \
             item openai-key from the host's secret store, and the rule for that item in \
             [secret-store-rules] denies it. Remove the secret from the loadout `ai`."
        );

        let no_rule = GrantNotDelivered::NoStoreRule {
            grant: "OPENAI_KEY".into(),
            item: "openai-key".into(),
            table: LEGACY_SESSION_SECRETS_TABLE.into(),
        };
        assert_eq!(
            no_rule.to_string(),
            "Cannot create the box: the secret OPENAI_KEY in [session.secrets] in \
             minimal.toml reads the item openai-key from the host's secret store, and no \
             rule in [secret-store-rules] in your config.toml names that item. Add a rule \
             for it, or remove the secret from minimal.toml. Run `min dirs` to find \
             config.toml."
        );
        let err = accept_store_references_in(
            &store_grant(),
            boxes::NetworkMode::OwnIp,
            Some(&egress_of(&["api.openai.com"])),
            &boxes::core::bep::StoreRules::new(),
            true,
            &mut never_ask,
            &NoBusStore,
            LEGACY_SESSION_SECRETS_TABLE,
        )
        .expect_err("the host store cannot be used");
        assert!(
            err.to_string().starts_with(
                "Cannot create the box: the secret OPENAI_KEY in [session.secrets] in \
                 minimal.toml reads the item openai-key from the host's secret store, and \
                 this host cannot use that store. "
            ),
            "{err}"
        );
    }

    #[test]
    fn accepted_store_rule_authorities_reach_the_box_policy() {
        let secrets = store_grant();
        let egress = egress_of(&["api.openai.com"]);
        let accepted = accept_store_references(
            &secrets,
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &store_rule(None),
            false,
            &mut never_ask,
        )
        .expect("the rule accepts the reference");
        let mut policy = boxes::BoxPolicy {
            egress: Some(egress),
            credentialed_upstream: credentialed_upstream_for(
                false,
                &boxes::core::bep::BepSettings::default(),
                &secrets,
            ),
            ..boxes::BoxPolicy::default()
        };
        put_store_upstreams(&mut policy, &accepted);
        let declaration = policy
            .credentialed_upstream
            .as_ref()
            .expect("a store reference declares the lane");
        assert_eq!(declaration.store_upstreams, ["api.openai.com"]);
        assert_eq!(declaration.secrets, secrets, "beside its grants");
        let json = serde_json_lenient::to_value(&policy).expect("the policy serializes");
        assert_eq!(
            json["credentialed_upstream"]["store_upstreams"],
            serde_json_lenient::json!(["api.openai.com"])
        );

        let mut twice = store_rule(None);
        let mut other = twice["openai-key"].clone();
        other.authorities = vec!["api.openai.com".into(), "api.example.com:8443".into()];
        twice.insert("other-key".into(), other);
        put_store_upstreams(&mut policy, &twice);
        assert_eq!(
            policy
                .credentialed_upstream
                .as_ref()
                .map(|d| d.store_upstreams.clone()),
            Some(vec![
                "api.openai.com".to_owned(),
                "api.example.com:8443".to_owned()
            ])
        );

        let mut plain = boxes::BoxPolicy {
            credentialed_upstream: credentialed_upstream_for(
                true,
                &boxes::core::bep::BepSettings::default(),
                &boxes::core::bep::SecretGrants::new(),
            ),
            ..boxes::BoxPolicy::default()
        };
        put_store_upstreams(&mut plain, &boxes::core::bep::StoreRules::new());
        let json = serde_json_lenient::to_value(&plain).expect("the policy serializes");
        assert_eq!(json["credentialed_upstream"], serde_json_lenient::json!({}));
    }

    #[test]
    fn box_creation_seals_a_store_member_per_accepted_rule() {
        use std::sync::Arc;

        use base64::Engine as _;
        use bep::boxes::{BoxRegistry, Stance};
        use bep::control::{Control, Registry};
        use bep::publish::{Identity, PublishedKey};
        use bep::seal::{Binding, MemberKind, ProxyKey, ProxyPublicKey};

        const BOX_ID: &str = "0192f0c1-7a2b-7c3d-8e4f-a0b1c2d3e4f5";
        const BOX_HEX: &str = "0192f0c17a2b7c3d8e4fa0b1c2d3e4f5";
        const NOW: u64 = 1_800_000_000;
        const ROOT_END: u64 = 2_000_000_000;

        let egress = egress_of(&["api.openai.com"]);
        let mut secrets = store_grant();
        secrets.insert("ZZ_KEY".into(), store_reference("openai-key"));
        let accepted = accept_store_references(
            &secrets,
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &store_rule(None),
            false,
            &mut never_ask,
        )
        .expect("the rule accepts both references");
        let stores = store_grants(&secrets, &accepted).expect("each rule has a form");
        let rule =
            bep::handle::StoreRule::from_config("openai-key", &store_rule(None)["openai-key"])
                .expect("the rule's proxy form");
        assert_eq!(
            stores,
            [
                crate::mint::StoreGrant {
                    grant: "OPENAI_KEY".into(),
                    rule: rule.clone(),
                },
                crate::mint::StoreGrant {
                    grant: "ZZ_KEY".into(),
                    rule: rule.clone(),
                },
            ]
        );
        let err = store_grants(&secrets, &boxes::core::bep::StoreRules::new())
            .expect_err("no accepted rule");
        assert_eq!(
            err.downcast_ref::<GrantNotDelivered>(),
            Some(&GrantNotDelivered::NotSealed {
                grant: "OPENAI_KEY".into()
            })
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let clients = Registry::default();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let control = runtime
            .block_on(async { Control::bind(&path, Arc::clone(&clients), BoxRegistry::default()) })
            .unwrap();
        runtime.spawn(control.run());
        let published = |key: &ProxyPublicKey| PublishedKey {
            public: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.to_sec1_bytes()),
            kid: key.kid(),
            store: None,
        };
        let sealing = ProxyKey::generate().unwrap();
        let identity = Identity {
            sealing: Some(published(&sealing.public())),
            root: Some(published(&ProxyKey::generate().unwrap().public())),
            signing: Some(published(&ProxyKey::generate().unwrap().public())),
            root_not_after: Some(ROOT_END),
            root_certificate: None,
        };

        let key = crate::mint::ClientKey::generate().unwrap();
        let mut client = crate::mint::ControlClient::connect(&path).unwrap();
        client
            .register_box(BOX_HEX, &["api.openai.com".into()], Stance::OwnIp, None)
            .unwrap();
        let minted = crate::mint::mint_store_members(
            &identity,
            std::path::Path::new("identity.json"),
            &mut client,
            &key,
            BOX_ID,
            &stores,
            None,
            NOW,
        )
        .unwrap();
        assert!(clients.read().unwrap().contains(&key.kid()));

        let deliveries = sealed_deliveries(&proxy_grant_names(&[], &stores), &minted).unwrap();
        assert_eq!(
            deliveries
                .iter()
                .map(|delivery| delivery.variable.as_str())
                .collect::<Vec<_>>(),
            ["OPENAI_KEY", "ZZ_KEY"]
        );

        let mut jtis = Vec::new();
        for delivery in &deliveries {
            let opened = bep::seal::open(
                &sealing,
                &delivery.sealed,
                &Binding {
                    box_id: BOX_HEX.into(),
                    host: sealing.public().kid(),
                    module: bep::module::GITHUB.id.into(),
                    now: NOW + 1,
                },
            )
            .expect("the proxy opens the sealed value");
            assert_eq!(opened.member.kind, MemberKind::Store);
            assert_eq!(opened.member.exp, Some(ROOT_END));
            let read = bep::handle::read_opened(
                &opened,
                &clients.read().unwrap(),
                &vec![rule.clone()],
                &bep::module::GITHUB,
                NOW + 1,
            );
            assert_eq!(read.identifier.as_deref(), Some("keychain:openai-key"));
            read.handle
                .check(NOW + 1)
                .expect("the handle is valid under the rule that admitted it");
            assert_eq!(read.handle.inject.as_ref(), Some(&rule.inject));
            jtis.push(read.jti.expect("the handle has a jti"));
        }
        assert_ne!(jtis[0], jtis[1], "each member is its own handle");
    }

    /// A native store whose probe reports it unusable, which shows that it was opened.
    struct UnopenedStore;
    impl UnopenedStore {
        fn refused() -> bep::store::StoreError {
            bep::store::StoreError::Refused {
                store: bep::store::NATIVE_STORE,
                action: "open the store",
                detail: "the test's store is never opened".into(),
            }
        }
    }
    impl bep::store::SecretStore for UnopenedStore {
        fn name(&self) -> &'static str {
            bep::store::NATIVE_STORE
        }
        fn check_available(&self) -> Result<(), bep::store::StoreError> {
            Err(Self::refused())
        }
        fn set(
            &self,
            _: &str,
            _: &[u8],
            _: &std::path::Path,
        ) -> Result<(), bep::store::StoreError> {
            Err(Self::refused())
        }
        fn list(
            &self,
            _: &std::path::Path,
        ) -> Result<Vec<bep::store::ItemInfo>, bep::store::StoreError> {
            Err(Self::refused())
        }
        fn remove(&self, _: &str) -> Result<bool, bep::store::StoreError> {
            Err(Self::refused())
        }
    }

    // Opening the native store can print a warning about the file store, so a box that needs no
    // store must not open it.
    #[test]
    fn service_facts_probe_the_native_store_only_when_a_loadout_needs_it() {
        let global = crate::GlobalArgs::default();
        let facts = service_facts_for(
            &global,
            false,
            &UnopenedStore,
            boxes::NetworkMode::OwnIp,
            Some(true),
            false,
            &ProxyHost::this_host(),
        );
        assert!(
            facts.native_store_usable,
            "the store was probed with no need"
        );
        let needed = service_facts_for(
            &global,
            false,
            &UnopenedStore,
            boxes::NetworkMode::OwnIp,
            Some(true),
            true,
            &ProxyHost::this_host(),
        );
        assert!(!needed.native_store_usable);
        let stored = SelectedLoadouts {
            loadouts: vec![tool_loadout("[\"claude-code-oauth-token\"]")],
            ..Default::default()
        };
        let hosts_only = SelectedLoadouts {
            loadouts: vec![tool_loadout("[\"claude-code\"]")],
            ..Default::default()
        };
        assert!(selected_need_native_store(&stored));
        assert!(!selected_need_native_store(&hosts_only));
        assert!(!selected_need_native_store(&SelectedLoadouts::default()));
    }

    fn github_rule(root: &std::path::Path, action: &str) -> String {
        format!(
            "[credential-rules]\nrules = [{{ project = \"{}\", credential = \
             {{ source = \"broker\", mode = \"user\", scopes = [\"github:user-token\"] }}, \
             action = \"{action}\" }}]\n",
            root.display()
        )
    }

    #[test]
    fn drop_approved_keeps_a_variable_that_changed_credential() {
        let grants = |table: &str| -> boxes::core::bep::SecretGrants {
            boxes::core::bep::deserialize_project_secrets(toml::Value::Table(
                toml::from_str(table).unwrap(),
            ))
            .unwrap()
        };
        let approved = (
            "GH_TOKEN".to_owned(),
            crate::credential_approval::github_sign_in(),
        );
        let mut derived = grants(
            "[GH_TOKEN]\nsource = \"broker\"\nmode = \"user\"\nscopes = [\"github:user-token\"]\n",
        );
        drop_approved(&mut derived, &approved);
        assert!(derived.is_empty());
        let mut changed =
            grants("[GH_TOKEN]\nsource = \"store\"\nstore = \"keychain\"\nid = \"deploy-token\"\n");
        drop_approved(&mut changed, &approved);
        assert!(changed.contains_key("GH_TOKEN"));
    }

    #[test]
    fn loadout_github_grant_is_left_out_unless_approved() {
        use crate::credential_approval::{Answer, Question};
        let config = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(project.path()).unwrap();
        let canonical = std::fs::canonicalize(project.path()).unwrap();
        let policy = config.path().join("minimal/user_policy.toml");
        std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
        let global = crate::GlobalArgs {
            config_dir: Some(config.path().to_path_buf()),
            ..Default::default()
        };
        let selected = SelectedLoadouts {
            loadouts: vec![tool_loadout("[\"github\"]")],
            ..Default::default()
        };
        let facts = mfile::expand::ServiceFacts::default();
        let decide = |own: &[String],
                      selected: &SelectedLoadouts,
                      ask: Option<crate::credential_approval::Ask<'_>>| {
            loadout_github_grant(facts, &global, root, None, own, selected, ask).expect("decides")
        };

        let (left, out) = decide(&[], &selected, None);
        assert!(!left.loadout_github_grant);
        assert!(left.github_grant, "the box's own uses is not affected");
        let lines = out.note.expect("the note");
        let name = canonical
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            github_token_note(crate::human_output::Style::plain(), &lines),
            format!(
                "Starting without your GitHub sign-in: {name} hasn't approved it,\n\
                 \x20 and min can't ask without a terminal.\n\
                 \x20 → min session start    from a terminal, and pick Yes\n"
            )
        );
        assert_eq!(
            github_token_note(crate::human_output::Style::detect(true, |_| None), &lines),
            format!(
                "\x1b[33m!\x1b[0m Starting without your GitHub sign-in: {name} hasn't approved \
                 it,\n\
                 \x20 and min can't ask without a terminal.\n\
                 \x20 → min session start    \x1b[2mfrom a terminal, and pick Yes\x1b[0m\n"
            )
        );

        let mut no = |_: &Question| -> anyhow::Result<Answer> {
            Ok(Answer {
                approve: false,
                remember: false,
            })
        };
        let (left, out) = decide(&[], &selected, Some(&mut no));
        assert!(!left.loadout_github_grant);
        let note = out.note.expect("the note").join("\n");
        assert!(note.contains("you didn't approve it for"), "{note}");
        let mut yes = |_: &Question| -> anyhow::Result<Answer> {
            Ok(Answer {
                approve: true,
                remember: false,
            })
        };
        let (kept, out) = decide(&[], &selected, Some(&mut yes));
        assert!(kept.loadout_github_grant && out.note.is_none());
        assert_eq!(
            out.approved,
            Some((
                "GH_TOKEN".to_owned(),
                crate::credential_approval::github_sign_in()
            ))
        );

        let mut never = |_: &Question| -> anyhow::Result<Answer> { panic!("asked") };
        let denied = mfile::expand::ServiceFacts {
            deny_all_egress: true,
            ..facts
        };
        let (kept, out) = loadout_github_grant(
            denied,
            &global,
            root,
            None,
            &[],
            &selected,
            Some(&mut never),
        )
        .unwrap();
        assert!(kept.loadout_github_grant && out.note.is_none() && out.approved.is_none());

        let own = ["github".to_owned()];
        let (kept, out) = decide(&own, &selected, None);
        assert!(kept.loadout_github_grant && out.note.is_none());
        let (kept, out) = decide(&[], &SelectedLoadouts::default(), None);
        assert!(kept.loadout_github_grant && out.note.is_none());

        std::fs::write(&policy, github_rule(&canonical, "deny")).unwrap();
        let mut never = |_: &Question| -> anyhow::Result<Answer> { panic!("asked") };
        for can_ask in [false, true] {
            let ask: Option<crate::credential_approval::Ask<'_>> =
                if can_ask { Some(&mut never) } else { None };
            let (left, out) = decide(&[], &selected, ask);
            assert!(!left.loadout_github_grant, "{can_ask}");
            let note = out.note.expect("the note").join("\n");
            assert!(note.contains("denies it for"), "{note}");
        }

        std::fs::write(&policy, github_rule(&canonical, "ask")).unwrap();
        let (left, out) = decide(&[], &selected, None);
        assert!(!left.loadout_github_grant);
        let note = out.note.expect("the note").join("\n");
        assert!(note.contains("asks for it at every start"), "{note}");
        assert!(!note.contains("add these lines"), "{note}");

        std::fs::write(&policy, github_rule(&canonical, "allow")).unwrap();
        let (kept, out) = decide(&[], &selected, None);
        assert!(kept.loadout_github_grant && out.note.is_none());

        std::fs::remove_file(&policy).unwrap();
        let odd = project.path().join("app[old]");
        std::fs::create_dir_all(&odd).unwrap();
        let odd = camino::Utf8Path::from_path(&odd).unwrap();
        let (left, out) =
            loadout_github_grant(facts, &global, odd, None, &[], &selected, None).unwrap();
        assert!(!left.loadout_github_grant);
        let note = out.note.expect("the note").join("\n");
        assert!(note.contains("no rule can approve it"), "{note}");
        assert!(!note.contains("add these lines"), "{note}");
    }

    #[test]
    fn the_daemon_starts_first_only_for_a_sign_in_box_with_no_proxy() {
        let github = ["github".to_owned()];
        let unread = || -> bool { panic!("not read") };
        let vm = paths::HostKind::Minvmd;
        assert!(daemon_starts_before_project_check(
            vm,
            false,
            &github,
            || true,
            || true
        ));
        for (kind, run, uses, absent, held, why) in [
            (
                paths::HostKind::Minimald,
                false,
                &github[..],
                true,
                true,
                "a native host",
            ),
            (
                vm,
                true,
                &github[..],
                true,
                true,
                "a box that ends with its run",
            ),
            (vm, false, &[][..], true, true, "no sign-in service"),
            (vm, false, &github[..], false, true, "a proxy answers"),
            (vm, false, &github[..], true, false, "no sign-in held"),
        ] {
            assert!(
                !daemon_starts_before_project_check(kind, run, uses, || absent, || held),
                "{why}"
            );
        }
        assert!(!daemon_starts_before_project_check(
            vm, true, &github, unread, unread
        ));
        assert!(!daemon_starts_before_project_check(
            vm,
            false,
            &[],
            unread,
            unread
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wait_until_stops_at_the_first_yes_or_at_the_limit() {
        use std::time::Duration;
        let (limit, poll) = (Duration::from_millis(300), Duration::from_millis(100));
        for (yes_at, expected) in [
            (1u32, (true, 1u32, Duration::ZERO)),
            (3, (true, 3, Duration::from_millis(200))),
            (4, (true, 4, limit)),
            (5, (false, 4, limit)),
        ] {
            let (mut asks, mut slept) = (0u32, Duration::ZERO);
            let answer = wait_until(
                limit,
                poll,
                || {
                    asks += 1;
                    asks >= yes_at
                },
                |d| {
                    slept += d;
                    std::future::ready(())
                },
            )
            .await;
            assert_eq!((answer, asks, slept), expected);
        }
    }

    #[test]
    fn selected_loadout_uses_lists_each_loadouts_services() {
        let selected = SelectedLoadouts {
            loadouts: vec![
                toml::from_str("name = \"gh\"\n[network]\nuses = [\"github\"]\n").unwrap(),
                toml::from_str("name = \"claude\"\n[network]\nuses = [\"claude-code\"]\n").unwrap(),
            ],
            ..Default::default()
        };
        assert_eq!(selected_loadout_uses(&selected), ["github", "claude-code"]);
        assert!(selected_loadout_uses(&SelectedLoadouts::default()).is_empty());
    }

    fn network_of(
        hosts: &[&str],
        subnets: &[&str],
        uses: &[&str],
    ) -> (Vec<mfile::expand::LoadoutNetwork>, Vec<String>) {
        (
            vec![mfile::expand::LoadoutNetwork {
                loadout: "tool".into(),
                allow_dns_hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
                allow_subnets: subnets.iter().map(|h| (*h).to_owned()).collect(),
            }],
            uses.iter().map(|u| (*u).to_owned()).collect(),
        )
    }

    fn effective(hosts: &[&str], subnets: &[&str]) -> EffectiveEgress {
        EffectiveEgress {
            policy: Some(boxes::EgressPolicy {
                allow_dns_hosts: Some(hosts.iter().map(|h| (*h).to_owned()).collect()),
                allow_subnets: Some(subnets.iter().map(|h| (*h).to_owned()).collect()),
                ..boxes::EgressPolicy::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn open_loadout_network_joins_egress_after_last_layer() {
        let (listed, _) = network_of(
            &["A.example", "b.example."],
            &["10.0.0.0/8", "10.1.0.0/16"],
            &[],
        );
        let mut egress = effective(&["a.example"], &["10.0.0.0/8"]);
        resolve_loadout_network(&listed, &[], boxes::NetworkMode::OwnIp, false, &mut egress);
        let policy = egress.policy.unwrap();
        // An item joins unless the egress already admits it, in any case or with a trailing dot,
        // or a listed subnet covers it.
        assert_eq!(policy.allow_dns_hosts.unwrap(), ["a.example", "b.example."]);
        assert_eq!(policy.allow_subnets.unwrap(), ["10.0.0.0/8"]);
        let mut egress = effective(&[], &[]);
        resolve_loadout_network(&listed, &[], boxes::NetworkMode::OwnIp, false, &mut egress);
        let policy = egress.policy.unwrap();
        assert_eq!(policy.allow_subnets.unwrap(), ["10.0.0.0/8"]);
        assert!(
            egress
                .sources
                .contains(&("allow_dns_hosts", EgressSource::Loadout))
        );
    }

    #[test]
    fn loadout_egress_item_never_widens_allow_protocols() {
        let (listed, _) = network_of(&["a.example"], &["10.0.0.0/8"], &[]);
        let mut egress = effective(&[], &[]);
        egress.policy.as_mut().unwrap().allow_protocols = Some(vec![boxes::IpProto::Tcp]);
        resolve_loadout_network(&listed, &[], boxes::NetworkMode::OwnIp, false, &mut egress);
        assert_eq!(
            egress.policy.unwrap().allow_protocols,
            Some(vec![boxes::IpProto::Tcp])
        );
    }

    #[test]
    fn loadout_egress_lists_left_out_in_none_deny_all_and_names_only_without_name_rules() {
        let (listed, _) = network_of(&["a.example"], &["10.0.0.0/8"], &[]);
        for (network, deny) in [
            (boxes::NetworkMode::NoNet, false),
            (boxes::NetworkMode::OwnIp, true),
        ] {
            let mut egress = effective(&[], &[]);
            resolve_loadout_network(&listed, &[], network, deny, &mut egress);
            assert_eq!(egress, effective(&[], &[]), "{network:?} {deny}");
        }
        let mut egress = effective(&[], &[]);
        resolve_loadout_network(
            &listed,
            &[],
            boxes::NetworkMode::HostNet,
            false,
            &mut egress,
        );
        let policy = egress.policy.unwrap();
        assert_eq!(policy.allow_dns_hosts.unwrap(), Vec::<String>::new());
        assert_eq!(policy.allow_subnets.unwrap(), ["10.0.0.0/8"]);
    }

    #[test]
    fn subnet_covering_follows_the_prefix() {
        let cover = |allowed: &[&str], subnet: &str| {
            subnet_covered(
                &allowed.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
                subnet,
            )
        };
        assert!(cover(&["0.0.0.0/0"], "10.1.2.0/24"));
        assert!(cover(&["10.0.0.0/8"], "10.1.0.0/16"));
        assert!(!cover(&["10.1.0.0/16"], "10.0.0.0/8"));
        assert!(!cover(&["10.0.0.0/8"], "11.0.0.0/8"));
        assert!(cover(&["::/0"], "fd00::/8"));
        assert!(!cover(&["::/0"], "10.0.0.0/8"), "families never mix");
        assert!(!cover(&["10.0.0.0/8"], "not a subnet"));
    }

    fn check_dev_with_no_proxy(toml: &str) -> anyhow::Error {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join(mfile::MFILE_NAME), toml).unwrap();
        let config = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(config.path().join("minimal")).unwrap();
        let root =
            camino::Utf8PathBuf::from_path_buf(std::fs::canonicalize(project.path()).unwrap())
                .unwrap();
        let global = crate::GlobalArgs {
            config_dir: Some(config.path().to_path_buf()),
            no_input: true,
            ..Default::default()
        };
        check_project_with(
            &global,
            &mut crate::cli::ActivateArgs::unflagged(),
            &root,
            Some("dev"),
            None,
            (Vec::new(), None),
            ProjectPrompts::Terminal,
            &EveryItemStore,
            &SelectedLoadouts::default(),
            None,
            &ProxyHost {
                identity: None,
                control: None,
                ..ProxyHost::this_host()
            },
        )
        .expect_err("refused")
    }

    #[test]
    fn grant_refusals_name_the_entrys_own_tables() {
        let err = check_dev_with_no_proxy(
            "[sessions.dev]\nnetwork = { mode = \"host_ip\", bep = { steering = \"proxy_env\" } }\n\
             [sessions.dev.secrets.GH_TOKEN]\nsource = \"broker\"\n\
             scopes = [\"github:user-token\"]\n",
        );
        let refused = err
            .downcast_ref::<boxes::core::bep::ActivationRefused>()
            .expect("a grant refusal");
        assert_eq!(
            refused.refusals[0].code(),
            Some(boxes::core::bep::GATEHOUSE_UNENROLLED_NODE)
        );
        assert_eq!(refused.exit_code(), 5);
        assert!(
            err.to_string().ends_with(
                "To create the box without the grant, remove GH_TOKEN from \
                 [sessions.dev.secrets] in minimal.toml."
            ),
            "{err}"
        );

        let err = check_dev_with_no_proxy(
            "[sessions.dev]\nnetwork = { mode = \"host_ip\", \
             bep = { steering = \"off\", proxy_env = true } }\n\
             [sessions.dev.secrets.GH_TOKEN]\nsource = \"broker\"\n\
             scopes = [\"github:user-token\"]\n",
        );
        assert!(
            err.to_string().contains(
                "This box sets steering = \"off\" and proxy_env = true in \
                 [sessions.dev.network.bep] in minimal.toml."
            ),
            "{err}"
        );
    }

    fn create_reply(advisory: Option<&str>, opt_out: bool) -> minimald_rpc::CreateSessionResponse {
        minimald_rpc::CreateSessionResponse {
            id: boxes::SessionId::nil(),
            daemon_version: Some("0.7.0".to_string()),
            hostname_routing_unavailable: None,
            hostname_proxy_port: None,
            zone_answerer_port: None,
            answerer_bound: false,
            interim_loopback: false,
            deny_all_opt_out: Some(opt_out),
            classifier_advisory: advisory.map(str::to_string),
            host_ip_enforcement: None,
            name: None,
            name_not_taken: None,
        }
    }

    fn create_notices(
        mode: boxes::NetworkMode,
        egress: Option<boxes::EgressPolicy>,
        created: &minimald_rpc::CreateSessionResponse,
        flags: &crate::EgressArgs,
        mode_layer: Option<&str>,
    ) -> String {
        let request = minimald_rpc::CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(camino::Utf8PathBuf::from("/tmp/project")).unwrap(),
            mode,
            boxes::BoxPolicy::new(egress, None),
        );
        let mut out = Vec::new();
        write_create_notices(&mut out, &request, created, flags, mode_layer).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn create_notices_are_best_effort() {
        let request = minimald_rpc::CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(camino::Utf8PathBuf::from("/tmp/project")).unwrap(),
            boxes::NetworkMode::NoNet,
            boxes::BoxPolicy::default(),
        );
        struct ClosedPipe;
        impl std::io::Write for ClosedPipe {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        let created = create_reply(Some("note: an advisory"), true);
        let flags = crate::EgressArgs::default();
        let mut printed = Vec::new();
        print_create_notices(&mut printed, &request, &created, &flags, None);
        let printed = String::from_utf8(printed).unwrap();
        assert!(printed.contains("note: an advisory"), "{printed}");
        print_create_notices(&mut ClosedPipe, &request, &created, &flags, None);
    }

    #[test]
    fn a_create_prints_the_advisory_and_notices() {
        let advisory = "note: you asked this box for no network access, but this machine \
                        can't enforce it yet, so the box can still reach the network.";
        let flags = crate::EgressArgs {
            deny_all_egress: true,
            ..crate::EgressArgs::default()
        };
        assert_eq!(
            create_notices(
                boxes::NetworkMode::HostNet,
                Some(boxes::EgressPolicy::deny_all()),
                &create_reply(Some(advisory), false),
                &flags,
                None,
            ),
            format!("{advisory}\n"),
        );

        let note = create_notices(
            boxes::NetworkMode::OwnIp,
            None,
            &create_reply(None, false),
            &crate::EgressArgs::default(),
            None,
        );
        assert_eq!(
            note,
            "This box can reach no external address: a --network own_ip box with no egress \
             rules gets the deny-all default. To allow outbound traffic, start a new box with \
             --allow-subnets or --allow-dns-hosts, for example --allow-dns-hosts github.com.\n"
        );
        assert_eq!(
            create_notices(
                boxes::NetworkMode::OwnIp,
                None,
                &create_reply(None, false),
                &crate::EgressArgs::default(),
                Some("[tasks.build]"),
            ),
            "This box can reach no external address: [tasks.build] in minimal.toml sets \
             network.mode = \"own_ip\" and no egress rules, so the box gets the deny-all \
             default. To allow outbound traffic, start a new box with --allow-subnets or \
             --allow-dns-hosts, for example --allow-dns-hosts github.com, or set \
             network.egress in [tasks.build].\n"
        );
        assert_eq!(
            create_notices(
                boxes::NetworkMode::OwnIp,
                None,
                &create_reply(None, true),
                &crate::EgressArgs::default(),
                None,
            ),
            ""
        );
        let subnets = crate::EgressArgs {
            allow_subnets: vec!["10.0.0.1/8".into()],
            deny_subnets: vec!["192.168.1.1/16".into()],
            ..crate::EgressArgs::default()
        };
        assert_eq!(
            create_notices(
                boxes::NetworkMode::OwnIp,
                crate::flag_egress(&subnets).unwrap(),
                &create_reply(None, false),
                &subnets,
                None,
            ),
            "--allow-subnets 10.0.0.1/8 is read as 10.0.0.0/8\n\
             --deny-subnets 192.168.1.1/16 is read as 192.168.0.0/16\n"
        );
    }

    struct RunProject {
        _project: tempfile::TempDir,
        config: tempfile::TempDir,
        root: camino::Utf8PathBuf,
    }

    impl RunProject {
        fn new(toml: &str) -> Self {
            let project = tempfile::tempdir().unwrap();
            std::fs::write(project.path().join(mfile::MFILE_NAME), toml).unwrap();
            let config = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(config.path().join("minimal")).unwrap();
            let root =
                camino::Utf8PathBuf::from_path_buf(std::fs::canonicalize(project.path()).unwrap())
                    .unwrap();
            Self {
                _project: project,
                config,
                root,
            }
        }

        fn check(
            &self,
            args: &mut crate::cli::ActivateArgs,
            vm: bool,
        ) -> Result<ProjectChecks, anyhow::Error> {
            self.check_at(args, vm, ProxyHost::this_host())
        }

        fn check_at(
            &self,
            args: &mut crate::cli::ActivateArgs,
            vm: bool,
            proxy: ProxyHost,
        ) -> Result<ProjectChecks, anyhow::Error> {
            use bep::signin::{Completed, Flow, Material, MemoryKeychain, store_sign_in};
            let global = crate::GlobalArgs {
                config_dir: Some(self.config.path().to_path_buf()),
                no_input: true,
                provider: vm.then_some(crate::Provider::LocalMinvmd),
                ..Default::default()
            };
            let keychain = MemoryKeychain::default();
            store_sign_in(
                &keychain,
                &Completed {
                    account: "octocat".into(),
                    flow: Flow::Device,
                    material: Material {
                        instance: String::new(),
                        access_token: "ghu_test_token".into(),
                        refresh_token: "ghr_test_refresh".into(),
                    },
                    token_expires_at: 1_800_003_600,
                    refresh_expires_at: 1_800_086_400,
                },
            )
            .unwrap();
            let flags = flag_egress(&args.egress).expect("the flags parse");
            check_project_with(
                &global,
                args,
                &self.root,
                Some("build"),
                None,
                (Vec::new(), flags),
                ProjectPrompts::Terminal,
                &EveryItemStore,
                &SelectedLoadouts::default(),
                Some(true),
                &ProxyHost {
                    keychain: std::sync::Arc::new(keychain),
                    ..proxy
                },
            )
        }
    }

    #[test]
    fn a_run_with_a_brokered_github_secret_takes_its_grant_where_a_proxy_answers() {
        let project = RunProject::new(
            "[tasks.build]\nexec = [\"make\"]\nnetwork = { mode = \"host_ip\" }\n\n\
             [tasks.build.secrets.GH_TOKEN]\nsource = \"broker\"\n\
             scopes = [\"github:repo:acme/app:contents:ro\"]\n",
        );
        std::fs::write(
            project.config.path().join("minimal/user_policy.toml"),
            format!(
                "[credential-rules]\nrules = [{{ project = {:?}, credential = {{ source = \
                 \"broker\", mode = \"user\", scopes = [\"github:repo:acme/app:contents:ro\"] }}, \
                 action = \"allow\" }}]\n",
                project.root
            ),
        )
        .unwrap();
        let proxy = tempfile::tempdir().unwrap();
        let identity = proxy.path().join("identity.json");
        std::fs::write(&identity, "{}").unwrap();
        let control = proxy.path().join("control.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&control).unwrap();
        let checks = project
            .check_at(
                &mut crate::cli::ActivateArgs::unflagged(),
                true,
                ProxyHost::at(Some(identity), Some(control)),
            )
            .expect("the run's checks pass");
        assert_eq!(checks.github_grants, vec!["GH_TOKEN".to_owned()]);
        assert!(
            checks.policy.credentialed_upstream.is_some(),
            "{:?}",
            checks.policy
        );
    }

    #[test]
    fn a_run_takes_the_github_grant_of_its_uses() {
        let project = RunProject::new(
            "[tasks.build]\nexec = [\"make\"]\n\
             network = { mode = \"host_ip\", uses = [\"github\"], \
             egress = { allow_dns_hosts = [\"x.example\"] } }\n",
        );
        let session = RunProject::new(
            "[sessions.build]\n\
             network = { mode = \"host_ip\", uses = [\"github\"], \
             egress = { allow_dns_hosts = [\"x.example\"] } }\n",
        );
        let err = session
            .check(&mut crate::cli::ActivateArgs::unflagged(), true)
            .expect_err("the entry takes the grant, which the checks refuse here");
        assert!(err.to_string().contains("GH_TOKEN"), "{err}");
        let checks = project
            .check(&mut crate::cli::ActivateArgs::unflagged(), true)
            .expect("the box leaves the grant out");
        assert_eq!(checks.left_out.variables, ["GH_TOKEN".to_owned()].into());
        assert!(checks.github_grants.is_empty());
    }

    #[test]
    fn a_run_approval_gives_the_next_headless_run_the_grant() {
        use crate::credential_approval as approval;
        let project = RunProject::new(
            "[tasks.build]\nexec = [\"make\"]\n\
             network = { mode = \"host_ip\", uses = [\"github\"], \
             egress = { allow_dns_hosts = [\"x.example\"] } }\n",
        );
        let headless_run = |project: &RunProject| {
            let proxy = tempfile::tempdir().unwrap();
            let identity = proxy.path().join("identity.json");
            std::fs::write(&identity, "{}").unwrap();
            let control = proxy.path().join("control.sock");
            let _listener = std::os::unix::net::UnixListener::bind(&control).unwrap();
            project.check_at(
                &mut crate::cli::ActivateArgs::unflagged(),
                true,
                ProxyHost::at(Some(identity), Some(control)),
            )
        };
        let before = headless_run(&project).expect("the run leaves the grant out");
        assert_eq!(before.left_out.variables, ["GH_TOKEN".to_owned()].into());

        let service = boxes::core::services::service("github").expect("the github service");
        let (variable, grant) = mfile::expand::service_grant(service).expect("its grant");
        let secrets = boxes::core::bep::deserialize_project_secrets(toml::Value::Table(
            toml::Table::from_iter([(variable.to_owned(), toml::Value::Table(grant))]),
        ))
        .unwrap();
        let policy = project.config.path().join("minimal/user_policy.toml");
        let organization = project.config.path().join("organization.toml");
        let (user, org) =
            approval::read_tables(&policy, &organization, std::path::Path::new("/home/me"))
                .unwrap();
        let mut questions = 0;
        approval::approve(
            &secrets,
            &approval::project_of(project.root.as_std_path()),
            &approval::Tables {
                user: &user,
                organization: &org,
                policy_path: &policy,
                organization_path: &organization,
                keeps_approval: true,
            },
            None,
            &std::collections::BTreeMap::new(),
            &mut |_| {
                questions += 1;
                Ok(approval::Answer {
                    approve: true,
                    remember: false,
                })
            },
            &mut |_, error| panic!("the rule is saved: {error:#}"),
        )
        .unwrap();
        assert_eq!(questions, 1);

        let after = headless_run(&project).expect("the next run takes the grant");
        assert!(after.left_out.variables.is_empty(), "{:?}", after.left_out);
        assert_eq!(after.github_grants, vec!["GH_TOKEN".to_owned()]);
    }

    #[test]
    fn a_run_takes_own_ip_on_a_vm_host() {
        let named = || crate::cli::ActivateArgs {
            network: Some(crate::CliNetworkMode::OwnIp),
            name: Some("srv".to_owned()),
            ..crate::cli::ActivateArgs::unflagged()
        };
        let project = RunProject::new("[tasks.build]\nexec = [\"make\"]\n");
        let mut args = named();
        project
            .check(&mut args, true)
            .expect("own_ip is not refused on a VM host");
        assert_eq!(args.network_mode(), crate::CliNetworkMode::OwnIp);

        let project = RunProject::new(
            "[tasks.build]\nexec = [\"make\"]\nbox = { name = \"srv\" }\n\
             network = { mode = \"own_ip\", ingress = [{ proto = \"tcp\", port = 3000 }] }\n",
        );
        let mut args = crate::cli::ActivateArgs::unflagged();
        let checks = project
            .check(&mut args, true)
            .expect("the file's own_ip is not refused on a VM host");
        assert_eq!(args.network_mode(), crate::CliNetworkMode::OwnIp);
        assert_eq!(
            checks
                .policy
                .ingress
                .map(|ingress| ingress.port_mappings.len()),
            Some(1),
            "the run publishes the entry's port"
        );
    }

    // A box with no terminal that writes no box name refuses `own_ip` on a
    // host that runs boxes in a VM. The refusal names the command that runs
    // the entry with a name. A box with a terminal, and a box on a native
    // host, take `own_ip` with no written name.
    #[test]
    fn an_unnamed_run_refuses_own_ip_on_a_vm_host() {
        let flagged = || crate::cli::ActivateArgs {
            network: Some(crate::CliNetworkMode::OwnIp),
            ..crate::cli::ActivateArgs::unflagged()
        };
        let project = RunProject::new("[tasks.build]\nexec = [\"make\"]\n");
        let err = project
            .check(&mut flagged(), true)
            .expect_err("an unnamed own_ip run refuses on a VM host");
        assert_eq!(
            err.to_string(),
            "Cannot run build: --network own_ip needs a written box name on a host that runs \
             boxes in a VM, because the host can add a number to a name it derives. Run `min \
             box run build --name <name>`, or set the entry's `[box] name` in minimal.toml."
        );
        // macOS always runs boxes in a VM, whatever the provider.
        if cfg!(not(target_os = "macos")) {
            project
                .check(&mut flagged(), false)
                .expect("a run takes own_ip on a native host");
        }
        RunProject::new("[sessions.build]\npackages = []\n")
            .check(&mut flagged(), true)
            .expect("a box with a terminal takes own_ip");

        let project =
            RunProject::new("[tasks.build]\nexec = [\"make\"]\nnetwork = { mode = \"own_ip\" }\n");
        let err = project
            .check(&mut crate::cli::ActivateArgs::unflagged(), true)
            .expect_err("an unnamed own_ip run refuses on a VM host");
        assert_eq!(
            err.to_string(),
            "Cannot run build: [tasks.build] in minimal.toml sets network.mode = \"own_ip\", \
             which needs a written box name on a host that runs boxes in a VM, because the \
             host can add a number to a name it derives. Run `min box run build --name \
             <name>`, or set the entry's `[box] name` in minimal.toml."
        );
    }

    #[test]
    fn checks_name_the_table_that_set_the_mode() {
        let project =
            RunProject::new("[tasks.build]\nexec = [\"make\"]\nnetwork = { mode = \"host_ip\" }\n");
        let checks = project
            .check(&mut crate::cli::ActivateArgs::unflagged(), false)
            .expect("the checks pass");
        assert_eq!(checks.mode_layer.as_deref(), Some("[tasks.build]"));
        let checks = project
            .check(
                &mut crate::cli::ActivateArgs {
                    network: Some(crate::CliNetworkMode::HostNet),
                    ..crate::cli::ActivateArgs::unflagged()
                },
                false,
            )
            .expect("the checks pass");
        assert_eq!(checks.mode_layer, None);
    }

    // The loadout prep checks the project's own hooks for every box, and
    // a skipped upload that would drop them refuses the box. Under
    // `--no-hooks` neither applies.
    #[test]
    fn hooks_are_checked_for_every_box_unless_no_hooks() {
        assert_eq!(hook_prep(false), loadouts::HookPrep::Enforce);
        assert_eq!(hook_prep(true), loadouts::HookPrep::Disabled);
        assert_eq!(dropped_hooks_policy(false), DroppedHooksPolicy::Refuse);
        assert_eq!(dropped_hooks_policy(true), DroppedHooksPolicy::Ignore);
    }

    // The settings the create's steps read come from the entry's layers,
    // and the built spec carries the same two. Only a box with no terminal
    // whose lifetime ends with its entrypoint needs its creator to start
    // that entrypoint, and the create request marks that box alone.
    #[test]
    fn the_create_reads_the_terminal_and_lifetime_of_the_spec() {
        use mfile::spec::Lifetime::{UntilComplete, UntilStopped};
        let dir = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).unwrap();
        // No `minimal.toml`: the implicit session entry.
        let implicit = entry_spec_io(root, None).unwrap();
        assert_eq!(
            implicit,
            SpecIo {
                pty_enabled: true,
                lifetime: UntilComplete
            }
        );
        assert!(!implicit.entrypoint_needs_its_creator());
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[sessions.dev]\n\n\
             [tasks.build]\nexec = [\"make\"]\n\n\
             [boxes.tui]\nexec = [\"top\"]\npty_enabled = true\n\n\
             [boxes.kept]\npty_enabled = true\nlifetime = \"until_stopped\"\n",
        )
        .unwrap();
        for (entry, pty_enabled, lifetime, marked) in [
            ("dev", true, UntilComplete, false),
            ("build", false, UntilComplete, true),
            ("tui", true, UntilComplete, false),
            ("kept", true, UntilStopped, false),
        ] {
            let io = entry_spec_io(root, Some(entry)).unwrap();
            assert_eq!(
                io,
                SpecIo {
                    pty_enabled,
                    lifetime
                },
                "{entry}"
            );
            let mut request = minimald_rpc::CreateSessionRequest::new(
                String::new(),
                paths::HostAbsPath::try_new(root.to_owned()).unwrap(),
                boxes::NetworkMode::HostNet,
                boxes::BoxPolicy::default(),
            );
            stamp_box_spec_as(&mut request, root, Some(entry), None, None).unwrap();
            assert_eq!(request_spec_io(&request).unwrap(), io, "{entry}");
            assert_eq!(request.config.ends_with_run, marked, "{entry}");
        }
        // A box with no terminal that runs until it is stopped does not
        // end with an entrypoint its creator starts.
        assert!(
            !SpecIo {
                pty_enabled: false,
                lifetime: UntilStopped
            }
            .entrypoint_needs_its_creator()
        );
    }

    fn tool_loadout(uses: &str) -> boxes::core::loadout::Loadout {
        toml::from_str(&format!("name = \"tool\"\n[network]\nuses = {uses}\n")).unwrap()
    }

    struct LoadoutCreate {
        _project: tempfile::TempDir,
        config: tempfile::TempDir,
        root: camino::Utf8PathBuf,
    }

    impl LoadoutCreate {
        fn new() -> Self {
            let project = tempfile::tempdir().unwrap();
            std::fs::write(
                project.path().join(mfile::MFILE_NAME),
                "[sessions.dev]\nloadout_mode = \"open\"\n\
                 network = { mode = \"own_ip\", egress = { allow_dns_hosts = [\"x.example\"] }, \
                 bep = { steering = \"proxy_env\" } }\n",
            )
            .unwrap();
            let config = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(config.path().join("minimal")).unwrap();
            let root =
                camino::Utf8PathBuf::from_path_buf(std::fs::canonicalize(project.path()).unwrap())
                    .unwrap();
            Self {
                _project: project,
                config,
                root,
            }
        }

        fn rule(&self) {
            std::fs::write(
                self.config.path().join("minimal/config.toml"),
                "[secret-store-rules.claude-code-oauth-token]\nauthorities = [\"api.anthropic.com\"]\n\
                 header = \"Authorization\"\nprefix = \"Bearer \"\n",
            )
            .unwrap();
        }

        fn approve(&self) {
            std::fs::write(
                self.config.path().join("minimal/user_policy.toml"),
                format!(
                    "[credential-rules]\nrules = [{{ project = {:?}, credential = {{ source = \
                     \"store\", store = \"keychain\", id = \"claude-code-oauth-token\" }}, \
                     action = \"allow\" }}]\n",
                    self.root
                ),
            )
            .unwrap();
        }

        fn check(
            &self,
            loadout: boxes::core::loadout::Loadout,
        ) -> Result<ProjectChecks, anyhow::Error> {
            self.check_from(&self.root, loadout)
        }

        fn check_from(
            &self,
            dir: &camino::Utf8Path,
            loadout: boxes::core::loadout::Loadout,
        ) -> Result<ProjectChecks, anyhow::Error> {
            let global = crate::GlobalArgs {
                config_dir: Some(self.config.path().to_path_buf()),
                no_input: true,
                ..Default::default()
            };
            let mut args = crate::cli::ActivateArgs::unflagged();
            check_project_with(
                &global,
                &mut args,
                dir,
                Some("dev"),
                None,
                (Vec::new(), None),
                ProjectPrompts::Terminal,
                &EveryItemStore,
                &SelectedLoadouts {
                    loadouts: vec![loadout],
                    ..Default::default()
                },
                Some(true),
                &ProxyHost {
                    keychain: std::sync::Arc::new(bep::signin::MemoryKeychain::default()),
                    ..ProxyHost::this_host()
                },
            )
        }
    }

    #[test]
    fn loadout_service_adds_hosts_and_derives_grant() {
        let f = LoadoutCreate::new();
        f.rule();
        f.approve();
        let checks = f
            .check(tool_loadout("[\"claude-code-oauth-token\"]"))
            .unwrap();
        let hosts = checks.policy.egress.unwrap().allow_dns_hosts.unwrap();
        assert!(hosts.contains(&"api.anthropic.com".to_owned()), "{hosts:?}");
        assert_eq!(checks.store_grants.len(), 1);
    }

    #[test]
    fn approval_is_keyed_to_the_project_root_not_the_run_directory() {
        let f = LoadoutCreate::new();
        f.rule();
        f.approve();
        let sub = f.root.join("crates").join("inner");
        std::fs::create_dir_all(&sub).unwrap();
        let checks = f
            .check_from(&sub, tool_loadout("[\"claude-code-oauth-token\"]"))
            .expect("the rule for the root covers a run from below it");
        assert_eq!(checks.store_grants.len(), 1);
        std::fs::write(
            f.config.path().join("minimal/user_policy.toml"),
            format!(
                "[credential-rules]\nrules = [{{ project = {:?}, credential = {{ source = \
                 \"store\", store = \"keychain\", id = \"claude-code-oauth-token\" }}, \
                 action = \"allow\" }}]\n",
                sub
            ),
        )
        .unwrap();
        let err = f
            .check_from(&sub, tool_loadout("[\"claude-code-oauth-token\"]"))
            .unwrap_err();
        assert!(
            err.downcast_ref::<crate::credential_approval::CredentialRefusal>()
                .is_some(),
            "{err:#}"
        );
    }

    #[test]
    fn project_file_cannot_approve_its_own_credential() {
        let f = LoadoutCreate::new();
        f.rule();
        let base = "[sessions.dev]\nloadout_mode = \"open\"\n\
                    network = { mode = \"own_ip\", egress = { allow_dns_hosts = [\"x.example\"] }, \
                    bep = { steering = \"proxy_env\" } }\n";
        for table in [
            format!(
                "[credential-rules]\nrules = [{{ project = {:?}, credential = {{ source = \"store\", \
                 store = \"keychain\", id = \"claude-code-oauth-token\" }}, action = \"allow\" }}]\n",
                f.root
            ),
            "[credential-rules]\naction_for_unspecified = \"allow\"\n".to_owned(),
        ] {
            std::fs::write(f.root.join(mfile::MFILE_NAME), format!("{base}\n{table}")).unwrap();
            let err = f
                .check(tool_loadout("[\"claude-code-oauth-token\"]"))
                .unwrap_err();
            let refused = err
                .downcast_ref::<crate::credential_approval::CredentialRefusal>()
                .unwrap_or_else(|| panic!("an approval refusal: {err:#}"));
            assert_eq!(refused.exit_code(), 2, "{table}");
        }
    }

    #[test]
    fn task_secrets_need_project_approval_like_a_session_box() {
        let f = LoadoutCreate::new();
        f.rule();
        std::fs::write(
            f.root.join(mfile::MFILE_NAME),
            "[tasks.ci]\nexec = [\"true\"]\n\n\
             [tasks.ci.secrets.CLAUDE_CODE_OAUTH_TOKEN]\nsource = \"store\"\n\
             store = \"keychain\"\nid = \"claude-code-oauth-token\"\n\n\
             [tasks.plain]\nexec = [\"true\"]\n",
        )
        .unwrap();
        let global = crate::GlobalArgs {
            config_dir: Some(f.config.path().to_path_buf()),
            no_input: true,
            provider: Some(crate::Provider::LocalMinvmd),
            ..Default::default()
        };
        let check = |task: &str| {
            check_project_with(
                &global,
                &mut crate::cli::ActivateArgs::unflagged(),
                &f.root,
                Some(task),
                None,
                (Vec::new(), None),
                ProjectPrompts::Terminal,
                &EveryItemStore,
                &SelectedLoadouts::default(),
                Some(true),
                &ProxyHost::at(None, None),
            )
        };
        let err = check("ci").unwrap_err();
        assert_eq!(
            err.downcast_ref::<crate::credential_approval::CredentialRefusal>()
                .expect("an approval refusal")
                .exit_code(),
            2
        );
        check("plain").unwrap();
        f.approve();
        check("ci").unwrap();
    }

    #[test]
    fn a_run_that_cannot_ask_leaves_out_an_undecided_grant_it_did_not_declare() {
        let f = LoadoutCreate::new();
        f.rule();
        std::fs::write(
            f.root.join(mfile::MFILE_NAME),
            "[tasks.uses]\nexec = [\"true\"]\nnetwork = { uses = [\"claude-code-oauth-token\"] }\n\n\
             [tasks.tool]\nexec = [\"true\"]\nloadout_mode = \"open\"\n\n\
             [tasks.declared]\nexec = [\"true\"]\n\n\
             [tasks.declared.secrets.CLAUDE_CODE_OAUTH_TOKEN]\nsource = \"store\"\n\
             store = \"keychain\"\nid = \"claude-code-oauth-token\"\n",
        )
        .unwrap();
        let global = crate::GlobalArgs {
            config_dir: Some(f.config.path().to_path_buf()),
            no_input: true,
            provider: Some(crate::Provider::LocalMinvmd),
            ..Default::default()
        };
        let check = |task: &str, selected: &SelectedLoadouts| {
            check_project_with(
                &global,
                &mut crate::cli::ActivateArgs::unflagged(),
                &f.root,
                Some(task),
                None,
                (Vec::new(), None),
                ProjectPrompts::Terminal,
                &EveryItemStore,
                selected,
                Some(true),
                &ProxyHost::at(None, None),
            )
        };
        let policy = f.config.path().join("minimal/user_policy.toml");
        let policy = policy.display();
        let root = &f.root;
        let rule = format!(
            "  {{ project = \"{root}\", credential = {{ source = \"store\", store = \
             \"keychain\", id = \"claude-code-oauth-token\" }}, action = \"allow\" }},"
        );
        let undecided = [
            format!(
                "No rule in {policy} approves the credential CLAUDE_CODE_OAUTH_TOKEN for \
                 {root}, and min cannot ask here."
            ),
            format!(
                "To give new boxes in this project the credential, add these lines to {policy}:"
            ),
            "[credential-rules]".to_owned(),
            "rules = [".to_owned(),
            rule.clone(),
            "]".to_owned(),
        ];
        let left_out = |given_by: &str| {
            let mut note = vec![
                "This box starts without the credential CLAUDE_CODE_OAUTH_TOKEN.".to_owned(),
                given_by.to_owned(),
            ];
            note.extend(undecided.iter().cloned());
            note
        };

        let checks = check("uses", &SelectedLoadouts::default()).expect("the grant is left out");
        assert_eq!(
            checks.left_out.note,
            left_out(
                "[tasks.uses] in minimal.toml names the service claude-code-oauth-token in \
                 network.uses."
            )
        );
        assert_eq!(
            checks.left_out.variables,
            ["CLAUDE_CODE_OAUTH_TOKEN".to_owned()].into()
        );
        assert!(checks.store_grants.is_empty());
        let left = SelectedLoadouts {
            left_out_grants: checks.left_out.variables.clone(),
            ..Default::default()
        };
        let (_, secrets, _, _) =
            project_bep_and_grants(&f.root, Some("uses"), &left).expect("expands");
        assert!(secrets.is_empty(), "{secrets:?}");

        let selected = SelectedLoadouts {
            loadouts: vec![tool_loadout("[\"claude-code-oauth-token\"]")],
            ..Default::default()
        };
        let checks = check("tool", &selected).expect("the grant is left out");
        assert_eq!(
            checks.left_out.note,
            left_out("The loadout tool names the service claude-code-oauth-token.")
        );
        assert!(checks.store_grants.is_empty());

        let err = check("declared", &SelectedLoadouts::default()).unwrap_err();
        let refused = err
            .downcast_ref::<crate::credential_approval::CredentialRefusal>()
            .unwrap_or_else(|| panic!("an approval refusal: {err:#}"));
        assert_eq!(refused.exit_code(), 2);
        assert_eq!(
            refused.to_string(),
            format!(
                "Cannot create the box: no rule approves the credential CLAUDE_CODE_OAUTH_TOKEN \
                 in {root}. --no-input is set, so this command cannot ask. Add this to \
                 {policy}, and run the command again:\n\n    [credential-rules]\n    \
                 rules = [\n    {rule}\n    ]\n"
            )
        );

        f.approve();
        let checks = check("uses", &SelectedLoadouts::default()).expect("approved");
        assert!(checks.left_out.note.is_empty());
        assert!(checks.left_out.variables.is_empty());
        assert_eq!(checks.store_grants.len(), 1);
    }

    #[test]
    fn loadout_grant_needs_project_approval_like_any_grant() {
        let f = LoadoutCreate::new();
        f.rule();
        let err = f
            .check(tool_loadout("[\"claude-code-oauth-token\"]"))
            .unwrap_err();
        let refused = err
            .downcast_ref::<crate::credential_approval::CredentialRefusal>()
            .expect("an approval refusal");
        assert_eq!(refused.exit_code(), 2);
        assert!(
            refused.to_string().contains("claude-code-oauth-token"),
            "{refused}"
        );
    }

    #[test]
    fn loadout_grant_missing_credential_refuses_creation() {
        let f = LoadoutCreate::new();
        f.approve();
        let err = f
            .check(tool_loadout("[\"claude-code-oauth-token\"]"))
            .unwrap_err();
        let refused = err.downcast_ref::<GrantNotDelivered>().expect("exit 3");
        assert!(
            refused
                .to_string()
                .contains("min secret set claude-code-oauth-token"),
            "{refused}"
        );
    }

    #[test]
    fn loadout_hosts_only_service_adds_hosts_and_asks_nothing() {
        let f = LoadoutCreate::new();
        let checks = f.check(tool_loadout("[\"claude-code\"]")).unwrap();
        let hosts = checks.policy.egress.unwrap().allow_dns_hosts.unwrap();
        assert!(
            hosts.contains(&"platform.claude.com".to_owned()),
            "{hosts:?}"
        );
        assert!(checks.store_grants.is_empty());
    }

    #[test]
    fn grant_checks_mint_and_render_read_one_expansion() {
        let f = LoadoutCreate::new();
        f.rule();
        f.approve();
        let selected = SelectedLoadouts {
            loadouts: vec![tool_loadout("[\"claude-code-oauth-token\"]")],
            ..Default::default()
        };
        let checked = f
            .check(tool_loadout("[\"claude-code-oauth-token\"]"))
            .unwrap();
        let expanded = box_entry_expansion(
            &f.root,
            Some("dev"),
            true,
            &SelectedLoadouts {
                service_facts: checked.service_facts,
                ..selected
            },
        )
        .unwrap()
        .expect("the entry expands");
        assert_eq!(
            expanded.spec["secrets"]["CLAUDE_CODE_OAUTH_TOKEN"]["id"].as_str(),
            Some("claude-code-oauth-token")
        );
        assert_eq!(expanded.loadout_services.len(), 1);
        assert!(expanded.loadout_services[0].left_out.is_none());
    }

    fn service_grant() -> boxes::core::bep::SecretGrants {
        boxes::core::bep::SecretGrants::from([(
            "CLAUDE_CODE_OAUTH_TOKEN".into(),
            store_reference("claude-code-oauth-token"),
        )])
    }

    fn service_rule(authorities: &[&str], prefix: Option<&str>) -> boxes::core::bep::StoreRules {
        boxes::core::bep::StoreRules::from([(
            "claude-code-oauth-token".into(),
            boxes::core::bep::StoreRuleConfig {
                store: None,
                authorities: authorities.iter().map(|a| (*a).to_owned()).collect(),
                header: Some("Authorization".into()),
                prefix: prefix.map(str::to_owned),
                basic_auth: None,
                action: None,
            },
        )])
    }

    #[test]
    fn derived_grant_without_credential_names_command() {
        let egress = egress_of(&["api.anthropic.com", "evil.example"]);
        let accept = |store: &dyn bep::store::SecretStore, rules: &boxes::core::bep::StoreRules| {
            accept_store_references_in(
                &service_grant(),
                boxes::NetworkMode::OwnIp,
                Some(&egress),
                rules,
                false,
                &mut never_ask,
                store,
                boxes::core::bep::SESSION_SECRETS_TABLE,
            )
        };
        let command = "`min secret set claude-code-oauth-token`";
        let err = accept(
            &bep::store::MemorySecretStore::default(),
            &boxes::core::bep::StoreRules::new(),
        )
        .expect_err("no rule");
        let text = err
            .downcast_ref::<GrantNotDelivered>()
            .expect("exit 3")
            .to_string();
        assert!(text.contains(command), "{text}");
        let rules = service_rule(&["api.anthropic.com"], Some("Bearer "));
        let err = accept(&bep::store::MemorySecretStore::default(), &rules).expect_err("no item");
        let text = err
            .downcast_ref::<GrantNotDelivered>()
            .expect("exit 3")
            .to_string();
        assert!(text.contains(command), "{text}");
        for rules in [
            service_rule(&["api.anthropic.com", "evil.example"], Some("Bearer ")),
            service_rule(&["api.anthropic.com"], None),
        ] {
            let err = accept(&EveryItemStore, &rules).expect_err("a different rule");
            let refused = err.downcast_ref::<GrantNotDelivered>().expect("exit 3");
            assert!(
                matches!(refused, GrantNotDelivered::ServiceRuleDiffers { .. }),
                "{refused}"
            );
            assert!(refused.to_string().contains(command), "{refused}");
        }
        let github = boxes::core::bep::SecretGrants::from([(
            "GH_TOKEN".into(),
            boxes::core::bep::SecretGrant {
                source: boxes::core::bep::GrantSource::Broker,
                scopes: vec!["github:user-token".into()],
                mode: None,
            },
        )]);
        let err = boxes::core::bep::require_sign_in(&github, false).expect_err("no sign-in");
        assert!(err.to_string().contains("`min auth login`"), "{err}");
    }

    #[test]
    fn github_service_without_a_sign_in_gives_no_grant() {
        struct Unreadable;
        impl bep::signin::Keychain for Unreadable {
            fn metadata(&self) -> Result<Option<bep::signin::Metadata>, bep::signin::SignInError> {
                panic!("the keychain was read")
            }
            fn material(&self) -> Result<Option<bep::signin::Material>, bep::signin::SignInError> {
                panic!("the keychain was read")
            }
            fn write(
                &self,
                _: &bep::signin::Metadata,
                _: &bep::signin::Material,
            ) -> Result<(), bep::signin::SignInError> {
                panic!("the keychain was written")
            }
        }
        let github = vec!["github".to_string()];
        let none = bep::signin::MemoryKeychain::default();
        let facts = mfile::expand::ServiceFacts::default();
        assert!(!with_github_sign_in(facts, &github, &none).github_grant);
        let other = vec![
            "claude-code-oauth-token".to_string(),
            "claude-code".to_string(),
        ];
        assert!(with_github_sign_in(facts, &other, &Unreadable).github_grant);
        let no_proxy = mfile::expand::ServiceFacts {
            proxy_serves: false,
            ..facts
        };
        assert!(with_github_sign_in(no_proxy, &github, &Unreadable).github_grant);
        let unregistered = mfile::expand::ServiceFacts {
            github_grant: false,
            ..facts
        };
        assert!(!with_github_sign_in(unregistered, &github, &Unreadable).github_grant);
    }

    /// A native host gives its boxes no box id, and a network with no address stance has nothing
    /// for the proxy to admit, so the grant is left out there instead of refusing the creation.
    #[test]
    fn only_a_box_the_proxy_registers_takes_the_github_grant() {
        use boxes::NetworkMode::{HostNet, NoNet, OwnIp};
        use paths::HostKind::{Minimald, Minvmd};
        assert!(proxy_registers_box(Minvmd, OwnIp));
        assert!(proxy_registers_box(Minvmd, HostNet));
        assert!(!proxy_registers_box(Minvmd, NoNet));
        assert!(!proxy_registers_box(Minimald, OwnIp));
        assert!(!proxy_registers_box(Minimald, HostNet));
    }

    #[test]
    fn derived_grant_reads_a_rule_as_secret_list_reads_it() {
        let mut rules = service_rule(&["API.Anthropic.com:443"], Some("Bearer "));
        rules.get_mut("claude-code-oauth-token").unwrap().header = Some("authorization".into());
        let rule = &rules["claude-code-oauth-token"];
        let missing =
            check_service_rule("CLAUDE_CODE_OAUTH_TOKEN", "claude-code-oauth-token", rule)
                .expect("the same hosts and header in other spellings");
        assert!(missing.is_empty(), "{missing:?}");
        let other = service_rule(&["api.anthropic.com:8443"], Some("Bearer "));
        check_service_rule(
            "CLAUDE_CODE_OAUTH_TOKEN",
            "claude-code-oauth-token",
            &other["claude-code-oauth-token"],
        )
        .unwrap_err();
    }

    #[test]
    fn derived_grant_uses_rule_as_written_and_names_missing_authority() {
        let rules = service_rule(&[], Some("Bearer "));
        let rule = &rules["claude-code-oauth-token"];
        let missing =
            check_service_rule("CLAUDE_CODE_OAUTH_TOKEN", "claude-code-oauth-token", rule)
                .expect("a rule that only lacks a host is not refused");
        assert_eq!(missing, ["api.anthropic.com"]);
        let egress = egress_of(&["api.anthropic.com"]);
        let accepted = accept_store_references_in(
            &service_grant(),
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &rules,
            false,
            &mut never_ask,
            &EveryItemStore,
            boxes::core::bep::SESSION_SECRETS_TABLE,
        )
        .expect("accepted as written");
        assert_eq!(accepted, rules);
        assert!(
            check_service_rule("OTHER", "claude-code-oauth-token", rule)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn store_reference_without_rule_is_refused_at_creation() {
        let config_dir = tempfile::tempdir().expect("config dir");
        let global = crate::cli::GlobalArgs {
            config_dir: Some(config_dir.path().to_path_buf()),
            ..crate::cli::GlobalArgs::default()
        };
        let egress = egress_of(&["api.openai.com"]);
        let err = check_store_grants(
            &global,
            &store_grant(),
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            false,
            &mut |_| Ok(false),
            &EveryItemStore,
            boxes::core::bep::SESSION_SECRETS_TABLE,
        )
        .expect_err("a reference with no rule is refused");
        let refused = err
            .downcast_ref::<GrantNotDelivered>()
            .expect("a refusal main.rs ends with exit 3");
        assert_eq!(
            refused,
            &GrantNotDelivered::NoStoreRule {
                grant: "OPENAI_KEY".into(),
                item: "openai-key".into(),
                table: boxes::core::bep::SESSION_SECRETS_TABLE.into(),
            }
        );
        let text = refused.to_string();
        assert!(
            text.contains("OPENAI_KEY") && text.contains("openai-key"),
            "{text}"
        );
        assert!(text.contains("[secret-store-rules]"), "{text}");

        let none = check_store_grants(
            &global,
            &boxes::core::bep::SecretGrants::new(),
            boxes::NetworkMode::OwnIp,
            None,
            false,
            &mut |_| Ok(false),
            &EveryItemStore,
            boxes::core::bep::SESSION_SECRETS_TABLE,
        )
        .expect("no store reference, nothing to refuse");
        assert!(none.is_empty());

        let mut other = store_rule(None);
        other.get_mut("openai-key").expect("rule").store = Some("vault".into());
        let err = accept_store_references(
            &store_grant(),
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &other,
            true,
            &mut never_ask,
        )
        .expect_err("a rule in another store is no rule");
        assert!(matches!(
            err.downcast_ref::<GrantNotDelivered>(),
            Some(GrantNotDelivered::NoStoreRule { .. })
        ));

        let accepted = accept_store_references(
            &store_grant(),
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &store_rule(None),
            false,
            &mut never_ask,
        )
        .expect("a matching rule inside the egress is accepted");
        assert_eq!(accepted, store_rule(None));
    }

    #[test]
    fn store_rule_outside_egress_exits_3() {
        for egress in [None, Some(egress_of(&["example.com"]))] {
            let err = accept_store_references(
                &store_grant(),
                boxes::NetworkMode::OwnIp,
                egress.as_ref(),
                &store_rule(None),
                true,
                &mut never_ask,
            )
            .expect_err("an upstream outside the egress is refused");
            let refused = err
                .downcast_ref::<boxes::core::bep::ActivationRefused>()
                .expect("an activation refusal");
            assert_eq!(refused.exit_code(), 3);
            assert_eq!(
                refused.refusals,
                [boxes::core::bep::BepRefusal::StoreHostsOutsideEgress {
                    grant: "OPENAI_KEY".into(),
                    missing: vec!["api.openai.com".into()],
                }]
            );
            assert!(err.to_string().contains("api.openai.com"), "{err}");
        }
    }

    /// A `host_ip` box with no egress section admits every name, so a rule's authorities are
    /// accepted there. An `own_ip` box with no egress section still refuses them.
    #[test]
    fn store_grant_on_host_ip_box_with_no_egress_is_accepted() {
        let mut rules = store_rule(None);
        rules.get_mut("openai-key").expect("rule").authorities = vec!["api.example.com".into()];
        let accepted = accept_store_references(
            &store_grant(),
            boxes::NetworkMode::HostNet,
            None,
            &rules,
            false,
            &mut never_ask,
        )
        .expect("a host_ip box with no egress section admits every host");
        assert_eq!(accepted, rules);

        let err = accept_store_references(
            &store_grant(),
            boxes::NetworkMode::OwnIp,
            None,
            &rules,
            false,
            &mut never_ask,
        )
        .expect_err("an own_ip box with no egress section admits no host");
        let refused = err
            .downcast_ref::<boxes::core::bep::ActivationRefused>()
            .expect("an activation refusal");
        assert_eq!(refused.exit_code(), 3);
        assert_eq!(
            refused.refusals,
            [boxes::core::bep::BepRefusal::StoreHostsOutsideEgress {
                grant: "OPENAI_KEY".into(),
                missing: vec!["api.example.com".into()],
            }]
        );
    }

    #[test]
    fn ask_rule_without_a_terminal_denies() {
        let egress = egress_of(&["api.openai.com"]);
        let ask = store_rule(Some(boxes::core::bep::StoreAction::Ask));
        let err = accept_store_references(
            &store_grant(),
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &ask,
            false,
            &mut never_ask,
        )
        .expect_err("no terminal denies");
        let refused = err.downcast_ref::<GrantNotDelivered>().expect("exit 3");
        assert_eq!(
            refused,
            &GrantNotDelivered::AskWithoutTerminal {
                grant: "OPENAI_KEY".into(),
                item: "openai-key".into(),
            }
        );
        assert!(refused.to_string().contains("--no-input"), "{refused}");

        let mut questions = Vec::new();
        let accepted = accept_store_references(
            &store_grant(),
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &ask,
            true,
            &mut |q| {
                questions.push(q.to_owned());
                Ok(true)
            },
        )
        .expect("a yes accepts");
        assert_eq!(accepted, ask);
        assert_eq!(questions.len(), 1);
        assert!(questions[0].contains("api.openai.com"), "{}", questions[0]);
        assert_eq!(
            printable("KEY\u{1b}[2K\nAllow? y"),
            "KEY\\u{1b}[2K\\nAllow? y"
        );

        let err = accept_store_references(
            &store_grant(),
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &ask,
            true,
            &mut |_| Ok(false),
        )
        .expect_err("a no refuses");
        assert!(matches!(
            err.downcast_ref::<GrantNotDelivered>(),
            Some(GrantNotDelivered::StoreReferenceDeclined { .. })
        ));

        let deny = store_rule(Some(boxes::core::bep::StoreAction::Deny));
        let err = accept_store_references(
            &store_grant(),
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &deny,
            true,
            &mut never_ask,
        )
        .expect_err("a deny rule refuses");
        assert!(matches!(
            err.downcast_ref::<GrantNotDelivered>(),
            Some(GrantNotDelivered::StoreReferenceDenied { .. })
        ));

        let mut two = store_grant();
        two.insert("ZZ_TOKEN".into(), store_reference("other-key"));
        let mut ask_then_deny = ask.clone();
        let mut denied = deny["openai-key"].clone();
        denied.authorities = vec!["api.openai.com".into()];
        ask_then_deny.insert("other-key".into(), denied);
        let err = accept_store_references(
            &two,
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &ask_then_deny,
            true,
            &mut never_ask,
        )
        .expect_err("the deny refuses before any question");
        assert!(matches!(
            err.downcast_ref::<GrantNotDelivered>(),
            Some(GrantNotDelivered::StoreReferenceDenied { .. })
        ));

        let mut shared = store_grant();
        shared.insert("ZZ_TOKEN".into(), store_reference("openai-key"));
        let mut questions = Vec::new();
        let accepted = accept_store_references(
            &shared,
            boxes::NetworkMode::OwnIp,
            Some(&egress),
            &ask,
            true,
            &mut |q| {
                questions.push(q.to_owned());
                Ok(true)
            },
        )
        .expect("a yes accepts both grants");
        assert_eq!(accepted, ask);
        assert_eq!(questions.len(), 1, "{questions:?}");
        assert!(
            questions[0].contains("OPENAI_KEY") && questions[0].contains("ZZ_TOKEN"),
            "{}",
            questions[0]
        );
    }

    #[test]
    fn steering_off_with_proxy_env_is_refused_without_a_grant() {
        let bep = boxes::core::bep::BepSettings {
            steering: Some(boxes::core::bep::Steering::Off),
            proxy_env: true,
            ..Default::default()
        };
        let secrets = boxes::core::bep::SecretGrants::new();
        assert!(credentialed_upstream_for(false, &bep, &secrets).is_none());
        let err = refuse_unhonourable_grants(
            boxes::NetworkMode::OwnIp,
            None,
            &bep,
            &secrets,
            false,
            &[],
            false,
            boxes::core::bep::BepTables::SESSION,
        )
        .expect_err("refused");
        let refused = err
            .downcast_ref::<boxes::core::bep::ActivationRefused>()
            .expect("the refusal is the box spec refusal");
        assert_eq!(refused.exit_code(), 3);
    }

    /// A `none` box on a VM host holds its name with the host, so the host can name it by box id.
    #[test]
    fn none_box_holds_its_name_with_the_vm_host() {
        use boxes::NetworkMode;
        use paths::HostKind;
        assert!(holds_name_with_vm_host(
            HostKind::Minvmd,
            NetworkMode::NoNet
        ));
        assert!(holds_name_with_vm_host(
            HostKind::Minvmd,
            NetworkMode::HostNet
        ));
        assert!(!holds_name_with_vm_host(
            HostKind::Minvmd,
            NetworkMode::OwnIp
        ));
        assert!(!holds_name_with_vm_host(
            HostKind::Minimald,
            NetworkMode::NoNet
        ));
    }

    /// `min box spec` refuses exactly when creation does, with the same text.
    #[test]
    fn vm_host_admits_dns_and_both_for_own_ip_and_host_ip() {
        use boxes::core::bep::Steering;
        use paths::HostKind;
        assert!(host_resolves_box_names(
            HostKind::Minvmd,
            boxes::NetworkMode::OwnIp
        ));
        assert!(!host_resolves_box_names(
            HostKind::Minimald,
            boxes::NetworkMode::OwnIp
        ));
        assert!(host_resolves_box_names(
            HostKind::Minvmd,
            boxes::NetworkMode::HostNet
        ));
        assert!(!host_resolves_box_names(
            HostKind::Minimald,
            boxes::NetworkMode::HostNet
        ));
        assert!(!host_resolves_box_names(
            HostKind::Minvmd,
            boxes::NetworkMode::NoNet
        ));
        let github_hosts: Vec<&str> = bep::module::GITHUB
            .hosts
            .iter()
            .map(|authority| authority.host)
            .collect();
        let egress = boxes::EgressPolicy {
            allow_dns_hosts: Some(github_hosts.iter().map(|h| (*h).to_string()).collect()),
            ..boxes::EgressPolicy::default()
        };
        for (declared, word) in [
            ("", "dns"),
            ("steering = \"dns\"\n", "dns"),
            ("steering = \"both\"\n", "both"),
        ] {
            let project = tempfile::tempdir().expect("project dir");
            std::fs::write(
                project.path().join(mfile::MFILE_NAME),
                format!(
                    "[defaults.session.network.bep]\n{declared}\
                     [defaults.session.secrets.GH_TOKEN]\nsource = \"broker\"\n\
                     scopes = [\"github:user-token\"]\n"
                ),
            )
            .expect("write minimal.toml");
            let path = camino::Utf8Path::from_path(project.path()).expect("utf-8 path");
            let (bep, secrets, spec_env, _) =
                project_bep_and_grants(path, None, &SelectedLoadouts::default()).expect("loads");
            assert!(credentialed_upstream_for(false, &bep, &secrets).is_some());
            assert_eq!(bep.resolved_steering().word(), word);
            assert_eq!(bep.resolved_steering() == Steering::Both, word == "both");
            let no_resolver = format!(
                "This box declares a secret with steering = \"{word}\", but this host \
                 has no box DNS resolver. Set steering = \"proxy_env\" in \
                 [defaults.session.network.bep] in minimal.toml."
            );

            for (kind, network) in [
                (HostKind::Minvmd, boxes::NetworkMode::OwnIp),
                (HostKind::Minimald, boxes::NetworkMode::OwnIp),
                (HostKind::Minvmd, boxes::NetworkMode::HostNet),
                (HostKind::Minimald, boxes::NetworkMode::HostNet),
            ] {
                let resolver = host_resolves_box_names(kind, network);
                let accepted = resolver;
                let refusal = no_resolver.as_str();
                let case = format!("{word} {kind:?} {network:?}");

                let created = refuse_unhonourable_grants(
                    network,
                    Some(&egress),
                    &bep,
                    &secrets,
                    resolver,
                    &spec_env,
                    false,
                    boxes::core::bep::BepTables::SESSION,
                );
                let rules = boxes::core::bep::StoreRules::new();
                let mut out = Vec::new();
                let previewed = crate::cmd::box_spec::render(
                    &crate::cmd::box_spec::SpecInputs {
                        root_fingerprint: None,
                        bep: &bep,
                        quic443: None,
                        secrets: &secrets,
                        network,
                        egress: Some(&egress),
                        box_zone_resolver: resolver,
                        github_hosts: &github_hosts,
                        store_rules: &rules,
                        tables: boxes::core::bep::BepTables::SESSION,
                    },
                    &mut out,
                );
                assert_eq!(
                    created.is_ok(),
                    previewed.is_ok(),
                    "{case}: min box spec and creation agree"
                );

                if accepted {
                    let warnings = created.unwrap_or_else(|err| panic!("{case}: accepted: {err}"));
                    assert!(warnings.is_empty(), "{case}: no warning: {warnings:?}");
                    let text = String::from_utf8(out).expect("utf-8");
                    assert!(
                        text.contains(&format!("steering  {word}\n")),
                        "{case}: {text}"
                    );
                    continue;
                }
                for err in [
                    created.expect_err("creation refuses"),
                    previewed.expect_err("min box spec refuses"),
                ] {
                    let refused = err
                        .downcast_ref::<boxes::core::bep::ActivationRefused>()
                        .expect("the refusal is the box spec refusal");
                    assert_eq!(refused.exit_code(), 3, "{case}");
                    assert_eq!(refused.to_string(), refusal, "{case}");
                }
            }

            for flag in [None, Some("none"), Some("host_ip"), Some("own_ip")] {
                for kind in [HostKind::Minvmd, HostKind::Minimald] {
                    let mut activate = vec!["min", "session", "activate"];
                    let mut spec = vec!["min", "box", "spec"];
                    if let Some(mode) = flag {
                        activate.extend(["--network", mode]);
                        spec.extend(["--network", mode]);
                    }
                    let activate_args = parsed_activate_args(&activate);
                    let spec_args = parsed_box_spec_args(&spec);
                    let (network, resolver) = creation_host(kind, &activate_args);
                    let (spec_network, spec_resolver) =
                        crate::cmd::box_spec::preview_host(kind, &spec_args);
                    let case = format!("{word} {kind:?} --network {flag:?}");
                    assert_eq!(network, spec_network, "{case}: same network");
                    assert_eq!(resolver, spec_resolver, "{case}: same host fact");

                    let created = refuse_unhonourable_grants(
                        network,
                        Some(&egress),
                        &bep,
                        &secrets,
                        resolver,
                        &spec_env,
                        false,
                        boxes::core::bep::BepTables::SESSION,
                    );
                    let rules = boxes::core::bep::StoreRules::new();
                    let mut out = Vec::new();
                    let previewed = crate::cmd::box_spec::render(
                        &crate::cmd::box_spec::SpecInputs {
                            root_fingerprint: None,
                            bep: &bep,
                            quic443: None,
                            secrets: &secrets,
                            network: spec_network,
                            egress: Some(&egress),
                            box_zone_resolver: spec_resolver,
                            github_hosts: &github_hosts,
                            store_rules: &rules,
                            tables: boxes::core::bep::BepTables::SESSION,
                        },
                        &mut out,
                    );
                    let created = created.map(|_| ()).map_err(|err| err.to_string());
                    let previewed = previewed.map_err(|err| err.to_string());
                    assert_eq!(created, previewed, "{case}: same refusal");

                    let admitted_on_vm_host = kind == HostKind::Minvmd
                        && matches!(flag, None | Some("host_ip") | Some("own_ip"));
                    if admitted_on_vm_host {
                        assert_eq!(previewed, Ok(()), "{case}: admitted");
                        let text = String::from_utf8(out).expect("utf-8");
                        assert!(
                            text.contains(&format!("steering  {word}\n")),
                            "{case}: {text}"
                        );
                    } else {
                        let refused = previewed.expect_err("min box spec refuses");
                        assert!(refused.ends_with(no_resolver.as_str()), "{case}: {refused}");
                        if flag == Some("none") {
                            assert!(refused.contains("has no network"), "{case}: {refused}");
                        } else {
                            assert_eq!(refused, no_resolver, "{case}");
                        }
                    }
                }
            }
        }
    }

    fn parsed_activate_args(argv: &[&str]) -> ActivateArgs {
        #[derive(clap::Parser)]
        struct Activate {
            #[command(flatten)]
            args: ActivateArgs,
        }
        use clap::Parser as _;
        assert_eq!(argv.get(..3), Some(&["min", "session", "activate"][..]));
        Activate::try_parse_from(&argv[2..]).expect("parses").args
    }

    fn parsed_box_spec_args(argv: &[&str]) -> crate::BoxSpecArgs {
        use clap::Parser as _;
        match crate::Cli::try_parse_from(argv).expect("parses").command {
            Some(crate::Command::Box(crate::BoxArgs {
                command: crate::BoxCommand::Spec(args),
            })) => args,
            _ => panic!("expected min box spec for {argv:?}"),
        }
    }

    fn start_refusal(global: &GlobalArgs, project: &std::path::Path, flags: &[&str]) -> String {
        start_refusal_of(global, project, None, flags)
    }

    fn start_refusal_of(
        global: &GlobalArgs,
        project: &std::path::Path,
        entry: Option<&str>,
        flags: &[&str],
    ) -> String {
        let mut argv = vec!["min", "session", "activate"];
        argv.extend(flags);
        let mut args = parsed_activate_args(&argv);
        let path = camino::Utf8Path::from_path(project).expect("utf-8 path");
        let (bep, secrets, spec_env, _) =
            project_bep_and_grants(path, entry, &SelectedLoadouts::default()).expect("loads");
        let (port_mappings, flag_egress) = flag_network_overrides(&args).expect("flags parse");
        let mut project_egress = project_egress(path, entry).expect("egress loads");
        let (network, port_mappings) =
            created_box_network(&args, &mut project_egress, port_mappings).expect("network");
        args.network = Some(network);
        let egress =
            box_effective_egress(project_egress, flag_egress, network.into(), &args.egress)
                .expect("egress");
        let policy = network_override_policy(&args, port_mappings, egress.policy);
        let (network, resolver) = creation_host(daemon_host_kind(global), &args);
        let err = refuse_unhonourable_grants(
            network,
            policy.egress.as_ref(),
            &bep,
            &secrets,
            resolver,
            &spec_env,
            false,
            boxes::core::bep::BepTables::SESSION,
        )
        .and_then(|_| {
            check_store_grants(
                global,
                &secrets,
                network,
                policy.egress.as_ref(),
                false,
                &mut |_| Ok(false),
                &EveryItemStore,
                boxes::core::bep::SESSION_SECRETS_TABLE,
            )
        })
        .expect_err("the start refuses");
        let refused = err
            .downcast_ref::<boxes::core::bep::ActivationRefused>()
            .expect("the start's refusal is the box spec refusal");
        assert_eq!(refused.exit_code(), 3);
        refused.to_string()
    }

    #[tokio::test]
    async fn box_spec_preview_refuses_like_start() {
        let home = tempfile::tempdir().expect("home dir");
        let grant = "[defaults.session.network.bep]\nsteering = \"proxy_env\"\n\
                     [defaults.session.secrets.GH_TOKEN]\nsource = \"broker\"\n\
                     scopes = [\"github:user-token\"]\n";
        let cases: [(&str, &[&str]); 2] = [
            (
                "[defaults.network.egress]\nallow_dns_hosts = [\"example.com\"]\n",
                &[],
            ),
            ("", &["--network", "own_ip"]),
        ];
        for (egress, flags) in cases {
            let project = tempfile::tempdir().expect("project dir");
            std::fs::write(
                project.path().join(mfile::MFILE_NAME),
                format!("{grant}{egress}"),
            )
            .expect("write minimal.toml");
            let global = GlobalArgs {
                repo_dir: Some(project.path().to_path_buf()),
                minimal_dir: Some(home.path().join("state")),
                config_dir: Some(home.path().join("config")),
                provider: None,
                no_input: true,
                vm: None,
                verbose: false,
            };
            let case = format!("{egress:?} {flags:?}");

            let started = start_refusal(&global, project.path(), flags);

            let mut argv = vec!["min", "box", "spec"];
            argv.extend(flags);
            let mut out = Vec::new();
            let err = crate::cmd::box_spec::box_spec_to(
                &global,
                parsed_box_spec_args(&argv),
                false,
                &mut out,
            )
            .await
            .expect_err("min box spec refuses");
            let refused = err
                .downcast_ref::<boxes::core::bep::ActivationRefused>()
                .unwrap_or_else(|| panic!("{case}: the box spec refusal: {err:#}"));
            assert_eq!(refused.exit_code(), 3, "{case}");
            assert_eq!(refused.to_string(), started, "{case}: same refusal text");
            assert!(started.contains("github.com"), "{case}: {started}");
            assert!(out.is_empty(), "{case}: no rows print");
        }
    }

    #[tokio::test]
    async fn box_spec_entry_preview_refuses_like_start() {
        let entry = "[sessions.dev]\npackages = [\"git\"]\n\n";
        let off = "[defaults.session.network.bep]\nsteering = \"off\"\nproxy_env = true\n";
        let store = "[defaults.session.network.bep]\nsteering = \"proxy_env\"\n\
                     [defaults.session.secrets.OPENAI_KEY]\nsource = \"store\"\n\
                     store = \"keychain\"\nid = \"openai-key\"\n";
        let host_ip = "[defaults.session.secrets.GH_TOKEN]\nsource = \"broker\"\n\
                       scopes = [\"github:user-token\"]\n\
                       [defaults.network.egress]\n\
                       allow_dns_hosts = [\"example.com\"]\n";
        let rule = "[secret-store-rules.openai-key]\nauthorities = [\"api.openai.com\"]\n\
                    header = \"Authorization\"\nprefix = \"Bearer \"\n";
        let cases: [(&str, &[&str], bool, &str); 3] = [
            (off, &[], false, "proxy_env"),
            (store, &["--network", "own_ip"], false, "api.openai.com"),
            (host_ip, &["--network", "host_ip"], true, "github.com"),
        ];
        for (body, flags, vm, names) in cases {
            let home = tempfile::tempdir().expect("home dir");
            let config = home.path().join("config");
            std::fs::create_dir_all(config.join("minimal")).expect("config dir");
            std::fs::write(config.join("minimal/config.toml"), rule).expect("write config.toml");
            let project = tempfile::tempdir().expect("project dir");
            std::fs::write(
                project.path().join(mfile::MFILE_NAME),
                format!("{entry}{body}"),
            )
            .expect("write minimal.toml");
            let global = GlobalArgs {
                repo_dir: Some(project.path().to_path_buf()),
                minimal_dir: Some(home.path().join("state")),
                config_dir: Some(config),
                provider: vm.then_some(crate::Provider::LocalMinvmd),
                no_input: true,
                vm: None,
                verbose: false,
            };
            let case = format!("{body:?} {flags:?} vm={vm}");

            let started = start_refusal_of(&global, project.path(), Some("dev"), flags);

            let mut argv = vec!["min", "box", "spec", "dev"];
            argv.extend(flags);
            let mut out = Vec::new();
            let err = crate::cmd::box_spec::box_spec_to(
                &global,
                parsed_box_spec_args(&argv),
                false,
                &mut out,
            )
            .await
            .expect_err("min box spec refuses");
            let refused = err
                .downcast_ref::<boxes::core::bep::ActivationRefused>()
                .unwrap_or_else(|| panic!("{case}: the box spec refusal: {err:#}"));
            assert_eq!(refused.exit_code(), 3, "{case}");
            assert_eq!(refused.to_string(), started, "{case}: same refusal text");
            assert!(started.contains(names), "{case}: {started}");
            assert!(out.is_empty(), "{case}: no rows print");
        }
    }

    #[tokio::test]
    async fn box_spec_task_entry_preview_applies_network_bep() {
        let home = tempfile::tempdir().expect("home dir");
        let project = tempfile::tempdir().expect("project dir");
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            "[tasks.build]\necho = 'x'\n\n\
             [tasks.build.network.bep]\nsteering = \"off\"\nproxy_env = true\n",
        )
        .expect("write minimal.toml");
        let global = GlobalArgs {
            repo_dir: Some(project.path().to_path_buf()),
            minimal_dir: Some(home.path().join("state")),
            config_dir: Some(home.path().join("config")),
            provider: None,
            no_input: true,
            vm: None,
            verbose: false,
        };
        let mut out = Vec::new();
        let err = crate::cmd::box_spec::box_spec_to(
            &global,
            parsed_box_spec_args(&["min", "box", "spec", "build"]),
            false,
            &mut out,
        )
        .await
        .expect_err("min box spec refuses the table");
        let refused = err
            .downcast_ref::<boxes::core::bep::ActivationRefused>()
            .unwrap_or_else(|| panic!("the box spec refusal: {err:#}"));
        assert_eq!(refused.exit_code(), 3);
        assert!(refused.to_string().contains("proxy_env"), "{refused}");
        assert!(out.is_empty(), "no rows print");
    }

    #[test]
    fn task_vpn_network_names_is_not_refused() {
        for toml in [
            "[tasks.build]\necho = 'x'\n\n\
             [tasks.build.network]\nvpn_network_names = [\"corp\"]\n",
            "[defaults.task.network]\nvpn_network_names = [\"corp\"]\n\n\
             [tasks.build]\necho = 'x'\n",
        ] {
            let project = tempfile::tempdir().expect("project dir");
            std::fs::write(project.path().join(mfile::MFILE_NAME), toml)
                .expect("write minimal.toml");
            let root = camino::Utf8Path::from_path(project.path()).expect("utf-8 project dir");
            project_egress(root, Some("build"))
                .unwrap_or_else(|err| panic!("{toml}: the task is not refused: {err:#}"));
        }
    }

    #[test]
    fn a_store_only_box_is_refused_without_naming_a_github_grant() {
        use crate::mint::{MintError, StoreOnlyMintError};

        let not_running = || MintError::NotRunning {
            path: "/home/me/.minimal/bep/control.sock".into(),
            error: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
            log: None,
            last_error: None,
        };
        let store = StoreOnlyMintError(not_running()).to_string();
        assert!(
            store.starts_with(
                "Cannot start the box: it declares a secret from the host's secret store, \
                 and the Box Egress Proxy does not answer on \
                 /home/me/.minimal/bep/control.sock: "
            ),
            "{store}"
        );
        assert!(!store.contains("GitHub"), "{store}");
        let github = not_running().to_string();
        assert!(
            github.starts_with(
                "Cannot start the box: it declares a GitHub grant, and the Box Egress Proxy \
                 does not answer on /home/me/.minimal/bep/control.sock: "
            ),
            "{github}"
        );
        let random = StoreOnlyMintError(MintError::Random).to_string();
        assert!(!random.contains("GitHub"), "{random}");
        assert!(!no_root_certificate(true).to_string().contains("GitHub"));
        assert!(
            no_root_certificate(false)
                .to_string()
                .contains("it declares a GitHub grant")
        );

        let mut secrets = store_grant();
        secrets.insert("ZZ_KEY".into(), store_reference("openai-key"));
        let accepted = accept_store_references(
            &secrets,
            boxes::NetworkMode::OwnIp,
            Some(&egress_of(&["api.openai.com"])),
            &store_rule(None),
            false,
            &mut never_ask,
        )
        .expect("the rule accepts both references");
        let stores = store_grants(&secrets, &accepted).expect("each rule has a form");
        let refused = proxy_box_facts(
            &[],
            &stores,
            None,
            boxes::NetworkMode::OwnIp,
            boxes::core::bep::SESSION_SECRETS_TABLE,
        )
        .expect_err("no box id, so no proxy serves the box")
        .to_string();
        assert!(
            refused.starts_with(
                "Cannot create the box: it declares the secret OPENAI_KEY, ZZ_KEY, and "
            ),
            "{refused}"
        );
        assert!(!refused.contains("GitHub"), "{refused}");
        let refused = proxy_box_facts(
            &["GH_TOKEN".into()],
            &[],
            None,
            boxes::NetworkMode::OwnIp,
            boxes::core::bep::SESSION_SECRETS_TABLE,
        )
        .expect_err("no box id, so no proxy serves the box")
        .to_string();
        assert!(
            refused
                .starts_with("Cannot create the box: it declares the GitHub grant GH_TOKEN, and "),
            "{refused}"
        );
    }

    #[test]
    fn network_key_only_in_task_does_not_refuse_session_pick() {
        let sessions = "[sessions.a]\npackages = [\"git\"]\n\n\
                        [sessions.b]\npackages = [\"git\"]\n\n\
                        [tasks.build]\nexec = 'true'\n\n";
        let only_task =
            format!("{sessions}[tasks.build.network.egress]\nallow_dns_hosts = [\"github.com\"]\n");
        let project = project_egress_from(only_task.as_bytes(), None)
            .expect("a network key only in a task does not refuse the session start");
        assert_eq!(project, ProjectEgress::default());
        let task_defaults = format!(
            "{sessions}[defaults.task.network.egress]\nallow_dns_hosts = [\"github.com\"]\n"
        );
        assert_eq!(
            project_egress_from(task_defaults.as_bytes(), None)
                .expect("[defaults.task] does not refuse the session start"),
            ProjectEgress::default()
        );
        for layer in [
            "[defaults.network.egress]",
            "[defaults.session.network.egress]",
            "[sessions.a.network.egress]",
        ] {
            let body = format!("{sessions}{layer}\nallow_dns_hosts = [\"github.com\"]\n");
            let error = project_egress_from(body.as_bytes(), None)
                .expect_err("a session layer's network key needs a picked entry");
            assert!(
                error.downcast_ref::<SessionEntryUndecided>().is_some(),
                "{layer}: {error}"
            );
        }
        let project_type = "[boxes.dev]\ntype = \"mydev\"\n\n\
                            [defaults.mydev.network.egress]\n\
                            allow_dns_hosts = [\"github.com\"]\n";
        let error = project_egress_from(project_type.as_bytes(), None)
            .expect_err("[defaults.mydev] needs a resolved type");
        assert!(
            matches!(
                error.downcast_ref::<ProjectFileInvalid>(),
                Some(ProjectFileInvalid {
                    error: mfile::Error::BoxType(_)
                })
            ),
            "{error}"
        );
    }

    #[test]
    fn session_network_none_refusal_names_minimal_toml() {
        let daemon = "egress rules need network mode own_ip or host_ip (this box is none): a \
                      none box has no network to apply them to.";
        let none = boxes::NetworkMode::NoNet;
        for (body, layer) in [
            (
                "[defaults.network.egress]\nallow_dns_hosts = [\"github.com\"]\n",
                "[defaults]",
            ),
            (
                "[defaults.session.network.egress]\nallow_dns_hosts = [\"github.com\"]\n",
                "[defaults.session]",
            ),
            (
                "[sessions.default]\npackages = [\"git\"]\n\n\
                 [sessions.default.network.egress]\nallow_dns_hosts = [\"github.com\"]\n",
                "[sessions.default]",
            ),
        ] {
            let project = project_egress_from(body.as_bytes(), None).expect("the file loads");
            let refusal = box_effective_egress(project, None, none, &crate::EgressArgs::default())
                .expect_err("--network none refuses the project's egress")
                .to_string();
            assert_eq!(
                refusal,
                format!(
                    "{daemon} The box's egress rules come from {layer} in minimal.toml. Run it \
                     with --network host_ip or --network own_ip."
                )
            );
        }
        let flags = crate::EgressArgs {
            deny_all_egress: true,
            ..crate::EgressArgs::default()
        };
        let refusal = box_effective_egress(
            ProjectEgress::default(),
            flag_egress(&flags).expect("the flags parse"),
            none,
            &flags,
        )
        .expect_err("--network none refuses --deny-all-egress")
        .to_string();
        assert_eq!(
            refusal,
            format!(
                "{daemon} The box's egress rules come from --deny-all-egress. Run it with \
                 --network host_ip or --network own_ip, or without --deny-all-egress."
            )
        );
        box_effective_egress(
            ProjectEgress::default(),
            None,
            none,
            &crate::EgressArgs::default(),
        )
        .expect("a none box with no egress starts");
        let project = project_egress_from(
            b"[defaults.network.egress]\nallow_dns_hosts = [\"github.com\"]\n",
            None,
        )
        .expect("the file loads");
        box_effective_egress(
            project,
            None,
            boxes::NetworkMode::HostNet,
            &crate::EgressArgs::default(),
        )
        .expect("a host_ip box keeps its egress");
    }

    #[test]
    fn project_egress_type_chain_layer_order() {
        let chain = "[box_types.base]\nextends = \"session\"\n\n\
                     [box_types.base.defaults.network]\nmode = \"own_ip\"\n\n\
                     [box_types.base.defaults.network.egress]\n\
                     allow_dns_hosts = [\"base.example\"]\n\n\
                     [box_types.dev]\nextends = \"base\"\n\n\
                     [box_types.dev.defaults.network.egress]\n\
                     allow_dns_hosts = [\"dev.example\"]\n\n\
                     [boxes.x]\ntype = \"dev\"\n";
        let hosts = |project: &ProjectEgress| {
            project
                .policy
                .as_ref()
                .and_then(|policy| policy.allow_dns_hosts.clone())
        };

        let derived = project_egress_from(chain.as_bytes(), Some("x")).expect("the file loads");
        assert_eq!(hosts(&derived), Some(vec!["dev.example".to_owned()]));
        assert_eq!(derived.layer.as_deref(), Some("[box_types.dev.defaults]"));
        assert_eq!(derived.mode, Some(boxes::NetworkMode::OwnIp));
        assert_eq!(
            derived.mode_layer.as_deref(),
            Some("[box_types.base.defaults]")
        );

        let defaults = project_egress_from(
            format!("[defaults.network.egress]\nallow_dns_hosts = [\"all.example\"]\n\n{chain}")
                .as_bytes(),
            Some("x"),
        )
        .expect("the file loads");
        assert_eq!(hosts(&defaults), Some(vec!["all.example".to_owned()]));
        assert_eq!(defaults.layer.as_deref(), Some("[defaults]"));
        assert_eq!(
            defaults.mode_layer.as_deref(),
            Some("[box_types.base.defaults]")
        );

        let none = project_egress_from(
            format!("{chain}\n[boxes.x.network]\nmode = \"none\"\n").as_bytes(),
            Some("x"),
        )
        .expect("the file loads");
        assert_eq!(none.policy, None);
        assert_eq!(none.mode, Some(boxes::NetworkMode::NoNet));
        assert_eq!(none.mode_layer.as_deref(), Some("[boxes.x]"));

        let hostile = project_egress_from(
            b"[box_types.\"dev\\u001b[31m\"]\nextends = \"session\"\n\n\
              [box_types.\"dev\\u001b[31m\".defaults.network.egress]\n\
              allow_dns_hosts = [\"t.example\"]\n\n\
              [defaults.\"dev\\u001b[31m\".network]\nmode = \"own_ip\"\n\n\
              [boxes.x]\ntype = \"dev\\u001b[31m\"\n",
            Some("x"),
        )
        .expect("the file loads");
        assert_eq!(
            hostile.layer.as_deref(),
            Some("[box_types.dev\\u{1b}[31m.defaults]")
        );
        assert_eq!(
            hostile.mode_layer.as_deref(),
            Some("[defaults.dev\\u{1b}[31m]")
        );
    }

    #[test]
    fn project_egress_reads_the_type_chain_defaults() {
        let typed = "[box_types.devbox]\nextends = \"session\"\n\n\
                     [box_types.devbox.defaults.network]\nmode = \"host_ip\"\n\n\
                     [box_types.devbox.defaults.network.egress]\n\
                     allow_dns_hosts = [\"t.example\"]\n\n\
                     [boxes.dev]\ntype = \"devbox\"\n";
        let project = project_egress_from(typed.as_bytes(), Some("dev")).expect("the file loads");
        assert_eq!(
            project.policy.and_then(|policy| policy.allow_dns_hosts),
            Some(vec!["t.example".to_owned()])
        );
        assert_eq!(project.mode, Some(boxes::NetworkMode::HostNet));
        assert_eq!(
            project.layer.as_deref(),
            Some("[box_types.devbox.defaults]")
        );
        assert_eq!(
            project.mode_layer.as_deref(),
            Some("[box_types.devbox.defaults]")
        );

        let by_defaults = project_egress_from(
            b"[box_types.devbox]\nextends = \"session\"\n\n\
              [defaults.devbox.network.egress]\nallow_dns_hosts = [\"d.example\"]\n\n\
              [boxes.dev]\ntype = \"devbox\"\n",
            Some("dev"),
        )
        .expect("the file loads");
        assert_eq!(
            by_defaults.policy.and_then(|policy| policy.allow_dns_hosts),
            Some(vec!["d.example".to_owned()])
        );
        assert_eq!(by_defaults.layer.as_deref(), Some("[defaults.devbox]"));

        let replaced = project_egress_from(
            format!("{typed}\n[boxes.dev.network.egress]\nallow_dns_hosts = [\"e.example\"]\n")
                .as_bytes(),
            Some("dev"),
        )
        .expect("the file loads");
        assert_eq!(
            replaced.policy.and_then(|policy| policy.allow_dns_hosts),
            Some(vec!["e.example".to_owned()])
        );
        assert_eq!(replaced.layer.as_deref(), Some("[boxes.dev]"));
        assert_eq!(
            replaced.mode_layer.as_deref(),
            Some("[box_types.devbox.defaults]")
        );

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(mfile::MFILE_NAME), typed).unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let expanded = box_entry_expansion(root, Some("dev"), true, &SelectedLoadouts::default())
            .expect("the entry expands")
            .expect("the project has a file");
        let sent: boxes::EgressPolicy = expanded.spec["network"]["egress"]
            .clone()
            .try_into()
            .expect("an egress table");
        assert_eq!(
            project_egress(root, Some("dev"))
                .expect("the file loads")
                .policy,
            Some(sent)
        );
    }

    /// A legacy `mode` spelling reads as its current mode, with one hint,
    /// inside the grace window: `no-net` clears an inherited `ingress` as
    /// `none` does. From the refusing release, the spelling is refused.
    #[test]
    fn project_egress_legacy_mode_reads_in_grace_and_is_refused_after() {
        let file = b"[defaults.network]\nmode = \"own_ip\"\ningress = [{ port = 8080 }]\n\n\
              [defaults.task.network]\nmode = \"own-ip\"\n\n\
              [tasks.offline]\nexec = 'true'\n\n[tasks.offline.network]\nmode = \"no-net\"\n\n\
              [tasks.lint]\nexec = 'true'\n";
        let offline = project_egress_from_at(file, Some("offline"), "0.8.0")
            .expect("no-net clears the inherited ingress");
        assert_eq!(offline.mode, Some(boxes::NetworkMode::NoNet));
        assert_eq!(offline.ingress, None);
        let lint = project_egress_from_at(file, Some("lint"), "0.8.0").expect("own-ip reads");
        assert_eq!(lint.mode, Some(boxes::NetworkMode::OwnIp));
        assert_eq!(lint.mode_layer.as_deref(), Some("[defaults.task]"));
        assert_eq!(lint.hints.len(), 1, "{:?}", lint.hints);

        for (entry, legacy) in [("offline", "no-net"), ("lint", "own-ip")] {
            let err = project_egress_from_at(file, Some(entry), "0.9.0")
                .expect_err("the legacy spelling is refused");
            assert!(
                err.to_string().contains(&format!("`mode = \"{legacy}\"`")),
                "{err}"
            );
        }
    }

    #[test]
    fn project_egress_table_reaches_box_policy() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[defaults.session]\npackages = [\"git\"]\n\n\
             [defaults.network.egress]\n\
             allow_subnets = [\"10.0.0.1/8\"]\n\
             allow_protocols = [\"tcp\", \"udp\"]\n\
             allow_dns_hosts = [\"github.com\"]\n\
             deny_subnets = [\"169.254.169.254/32\"]\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        let project = project_egress(&sub, None)
            .expect("the project file loads")
            .policy;
        let effective = effective_egress(project, None, false);
        let expected = boxes::EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".into()]),
            allow_dns_hosts: Some(vec!["github.com".into()]),
            allow_protocols: Some(vec![boxes::IpProto::Tcp, boxes::IpProto::Udp]),
            deny_subnets: Some(vec!["169.254.169.254/32".into()]),
        };
        assert_eq!(effective.policy.as_ref(), Some(&expected));
        assert_eq!(
            effective.sources,
            [
                ("allow_subnets", EgressSource::ProjectFile),
                ("allow_dns_hosts", EgressSource::ProjectFile),
                ("allow_protocols", EgressSource::ProjectFile),
                ("deny_subnets", EgressSource::ProjectFile),
            ]
        );

        let flags = mfile::spec::SpecFlags {
            network: boxes::NetworkMode::OwnIp,
            policy: boxes::BoxPolicy::new(effective.policy, None),
            hooks_enabled: true,
        };
        let spec = mfile::spec::BoxSpec::from_entry(mfile::spec::EntrySource::default(), flags);
        assert_eq!(spec.network.policy.egress, Some(expected));

        let layered = |release| {
            project_egress_from_at(
                b"[defaults.network.egress]\nallow_dns_hosts = [\"a.example\"]\n\n\
                  [sessions.default.network]\negress_allow_dns = [\"b.example\"]\n",
                None,
                release,
            )
        };
        let err = layered("0.9.0").expect_err("the flat legacy key is refused");
        assert!(
            err.to_string()
                .contains("this release no longer reads `egress_allow_dns` under [network]"),
            "{err}"
        );
        let layered = layered("0.8.0").expect("the file loads");
        assert_eq!(
            layered.hints.len(),
            1,
            "the flat legacy key gives one hint: {:?}",
            layered.hints
        );
        let layered = layered.policy.expect("egress is declared");
        assert_eq!(layered.allow_dns_hosts, Some(vec!["b.example".to_owned()]));

        let only_dev = project_egress_from(
            b"[sessions.dev.network.egress]\nallow_dns_hosts = [\"dev.example\"]\n",
            None,
        )
        .unwrap()
        .policy
        .expect("the one entry declares egress");
        assert_eq!(
            only_dev.allow_dns_hosts,
            Some(vec!["dev.example".to_owned()])
        );
        let with_default = project_egress_from(
            b"[sessions.dev.network.egress]\nallow_dns_hosts = [\"dev.example\"]\n\n\
              [sessions.default.network.egress]\nallow_dns_hosts = [\"d.example\"]\n",
            None,
        )
        .unwrap()
        .policy
        .expect("the default entry declares egress");
        assert_eq!(
            with_default.allow_dns_hosts,
            Some(vec!["d.example".to_owned()])
        );

        let boxes_dev = project_egress_from(
            b"[boxes.dev]\ntype = \"session\"\n\n\
              [boxes.dev.network.egress]\nallow_dns_hosts = [\"box.example\"]\n",
            None,
        )
        .unwrap()
        .policy
        .expect("the boxes entry declares egress");
        assert_eq!(
            boxes_dev.allow_dns_hosts,
            Some(vec!["box.example".to_owned()])
        );

        let refusal = project_egress_from(
            b"[sessions.dev.network.egress]\nallow_dns_hosts = [\"dev.example\"]\n\n\
              [boxes.web]\ntype = \"session\"\n",
            None,
        )
        .expect_err("two session entries and no default refuse the start");
        let undecided = refusal
            .downcast_ref::<SessionEntryUndecided>()
            .expect("the refusal is an undecided session entry");
        assert_eq!(SessionEntryUndecided::EXIT_CODE, 2);
        assert_eq!(
            undecided.to_string(),
            "Cannot start the box: the project's minimal.toml declares the session entries \
             web, dev. None of them is named \"default\", so the start cannot pick one. \
             Rename the entry to start to \"default\" in minimal.toml."
        );

        let refusal = project_egress_from(
            b"[defaults.network.egress]\nallow_dns_hosts = [\"a.example\"]\n\n\
              [tasks.default]\ncommand = \"true\"\n",
            None,
        )
        .expect_err("a task named default blocks the implicit session entry");
        let undecided = refusal
            .downcast_ref::<SessionEntryUndecided>()
            .expect("the refusal is an undecided session entry");
        assert_eq!(
            undecided.to_string(),
            "Cannot start the box: the project's minimal.toml declares no session entry. \
             Its entry \"default\" has the type \"task\", so the start has no session entry \
             to use. Add a [sessions.<name>] entry to minimal.toml."
        );

        for (file, text) in [
            (
                &b"[boxes.dev]\ntype = \"devbox\"\n\n\
                   [boxes.dev.network.egress]\nallow_dns_hosts = [\"dev.example\"]\n"[..],
                "Cannot start the box: the project's minimal.toml does not load: \
                 `[boxes.dev]` has the type `devbox`, which is not a built-in type and not \
                 in `[box_types]`.",
            ),
            (
                &b"[defaults.network.egress]\nallow_dns_hosts = [\"a.example\"]\n\n\
                   [boxes.default]\ntype = \"devbox\"\n"[..],
                "Cannot start the box: the project's minimal.toml does not load: \
                 `[boxes.default]` has the type `devbox`, which is not a built-in type and \
                 not in `[box_types]`.",
            ),
        ] {
            let refusal = project_egress_from(file, None).expect_err("an unresolved type refuses");
            let invalid = refusal
                .downcast_ref::<ProjectFileInvalid>()
                .expect("the refusal is an invalid minimal.toml");
            assert_eq!(invalid.error.exit_code(), Some(3));
            assert_eq!(invalid.to_string(), text);
        }

        let fixed = project_egress_from(
            b"[defaults.network.egress]\nallow_dns_hosts = [\"a.example\"]\n\n\
              [boxes.dev]\ntype = \"devbox\"\n\n\
              [sessions.default]\npackages = [\"git\"]\n",
            None,
        )
        .expect("a [sessions.default] entry is picked over an unresolved entry")
        .policy
        .expect("the defaults layer declares egress");
        assert_eq!(fixed.allow_dns_hosts, Some(vec!["a.example".to_owned()]));

        let picked = project_egress_from(
            b"[box_types.devbox]\nextends = \"session\"\n\n\
              [box_types.devbox.defaults.network.egress]\nallow_dns_hosts = [\"t.example\"]\n\n\
              [boxes.dev]\ntype = \"devbox\"\n",
            None,
        )
        .expect("the only session entry is picked")
        .policy
        .expect("the type's defaults declare egress");
        assert_eq!(picked.allow_dns_hosts, Some(vec!["t.example".to_owned()]));
        let task_typed = project_egress_from(
            b"[defaults.session.network.egress]\nallow_dns_hosts = [\"s.example\"]\n\n\
              [box_types.ci]\nextends = \"task\"\n\n\
              [boxes.check]\ntype = \"ci\"\n",
            None,
        )
        .expect("the implicit default session entry is picked")
        .policy
        .expect("[defaults.session] declares egress");
        assert_eq!(
            task_typed.allow_dns_hosts,
            Some(vec!["s.example".to_owned()])
        );

        let no_egress = project_egress_from(
            b"[sessions.dev]\npackages = [\"git\"]\n\n[sessions.web]\npackages = [\"git\"]\n",
            None,
        )
        .expect("a file without egress keys does not refuse the start");
        assert_eq!(no_egress.policy, None);

        // A bad egress value is a `ProjectFileInvalid`, which `main.rs` ends with exit 3.
        let refusal = project_egress_from(
            b"[defaults.network.egress]\nallow_protocols = [\"carrier-pigeon\"]\n",
            None,
        )
        .expect_err("an unknown protocol refuses the start");
        assert!(
            matches!(
                refusal.downcast_ref::<ProjectFileInvalid>(),
                Some(ProjectFileInvalid {
                    error: mfile::Error::Format(_)
                })
            ),
            "{refusal:?}"
        );
        let refusal = project_egress_from(
            b"[defaults.network]\nmode = \"none\"\n\n\
              [defaults.network.egress]\nallow_dns_hosts = [\"a.example\"]\n",
            None,
        )
        .expect_err("egress with mode none refuses the start");
        let refusal = refusal
            .downcast_ref::<ProjectFileInvalid>()
            .expect("the refusal is an invalid project file");
        assert!(
            matches!(
                &refusal.error,
                mfile::Error::InvalidSpecKey { key, .. } if key.starts_with("network.egress.")
            ),
            "{refusal:?}"
        );

        assert_eq!(
            project_egress_from(b"[defaults.session]\npackages = [\"git\"]\n", None).unwrap(),
            ProjectEgress::default()
        );
        assert_eq!(
            effective_egress(None, None, false),
            EffectiveEgress::default()
        );
    }

    #[test]
    fn egress_flag_adds_to_the_project_list() {
        let project = project_egress_from(
            b"[defaults.network.egress]\n\
              allow_subnets = [\"10.0.0.0/8\"]\n\
              allow_dns_hosts = [\"github.com\"]\n\
              allow_protocols = [\"udp\"]\n\
              deny_subnets = [\"169.254.169.254/32\"]\n",
            None,
        )
        .unwrap()
        .policy;
        let flags = boxes::EgressPolicy {
            allow_subnets: Some(vec!["192.168.0.0/16".into(), "10.0.0.0/8".into()]),
            allow_protocols: Some(vec![boxes::IpProto::Tcp]),
            deny_subnets: Some(vec!["172.16.0.0/12".into()]),
            ..boxes::EgressPolicy::default()
        };
        let effective = effective_egress(project.clone(), Some(flags), false);
        assert_eq!(
            effective.policy,
            Some(boxes::EgressPolicy {
                allow_subnets: Some(vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()]),
                allow_dns_hosts: Some(vec!["github.com".into()]),
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                deny_subnets: Some(vec!["169.254.169.254/32".into(), "172.16.0.0/12".into()]),
            })
        );
        assert_eq!(
            effective.sources,
            [
                ("allow_subnets", EgressSource::ProjectFile),
                ("allow_subnets", EgressSource::Flag),
                ("allow_dns_hosts", EgressSource::ProjectFile),
                ("allow_protocols", EgressSource::Flag),
                ("deny_subnets", EgressSource::ProjectFile),
                ("deny_subnets", EgressSource::Flag),
            ]
        );

        let denied = effective_egress(project.clone(), None, true);
        assert_eq!(
            denied.policy,
            Some(boxes::EgressPolicy {
                allow_subnets: Some(vec![]),
                allow_dns_hosts: Some(vec![]),
                allow_protocols: Some(vec![boxes::IpProto::Udp]),
                deny_subnets: Some(vec!["169.254.169.254/32".into()]),
            })
        );
        assert_eq!(
            denied.sources,
            [
                ("allow_subnets", EgressSource::Flag),
                ("allow_dns_hosts", EgressSource::Flag),
                ("allow_protocols", EgressSource::ProjectFile),
                ("deny_subnets", EgressSource::ProjectFile),
            ]
        );
        assert_eq!(
            effective_egress(None, None, true).policy,
            Some(boxes::EgressPolicy::deny_all())
        );

        let narrowed = effective_egress(
            project,
            Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                deny_subnets: Some(vec!["10.0.0.0/8".into()]),
                ..boxes::EgressPolicy::default()
            }),
            true,
        );
        assert_eq!(
            narrowed.policy,
            Some(boxes::EgressPolicy {
                allow_subnets: Some(vec![]),
                allow_dns_hosts: Some(vec![]),
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                deny_subnets: Some(vec!["169.254.169.254/32".into(), "10.0.0.0/8".into()]),
            })
        );
    }
}

#[cfg(test)]
mod activation_step_tests {
    use super::ActivationStep;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::SubscriberExt as _;

    #[derive(Default)]
    struct Seen {
        spans: Vec<String>,
        failures: Vec<(String, String)>,
        errored: Vec<String>,
        described: Vec<(String, String)>,
        by_id: std::collections::HashMap<u64, String>,
    }

    #[derive(Default)]
    struct Fields {
        step: Option<String>,
        error: Option<String>,
        message: Option<String>,
        status: Option<String>,
        description: Option<String>,
    }

    impl tracing::field::Visit for Fields {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            match field.name() {
                "step" => self.step = Some(value.to_owned()),
                "error" => self.error = Some(value.to_owned()),
                "message" => self.message = Some(value.to_owned()),
                "otel.status_code" => self.status = Some(value.to_owned()),
                "otel.status_description" => self.description = Some(value.to_owned()),
                _ => {}
            }
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.record_str(field, &format!("{value:?}"));
        }
    }

    struct Capture(Arc<Mutex<Seen>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Capture {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            id: &tracing::span::Id,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if attrs.metadata().name() == "activation_step" {
                let mut fields = Fields::default();
                attrs.record(&mut fields);
                let step = fields.step.unwrap_or_default();
                let mut seen = self.0.lock().unwrap();
                seen.by_id.insert(id.into_u64(), step.clone());
                seen.spans.push(step);
            }
        }

        fn on_record(
            &self,
            id: &tracing::span::Id,
            values: &tracing::span::Record<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = Fields::default();
            values.record(&mut fields);
            let mut seen = self.0.lock().unwrap();
            if fields.status.as_deref() == Some("ERROR")
                && let Some(step) = seen.by_id.get(&id.into_u64()).cloned()
            {
                seen.errored.push(step);
            }
            if let Some(description) = fields.description
                && let Some(step) = seen.by_id.get(&id.into_u64()).cloned()
            {
                seen.described.push((step, description));
            }
        }

        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = Fields::default();
            event.record(&mut fields);
            if fields.message.as_deref() == Some("activation step failed") {
                self.0.lock().unwrap().failures.push((
                    fields.step.unwrap_or_default(),
                    fields.error.unwrap_or_default(),
                ));
            }
        }
    }

    fn steps_in_activate_box() -> Vec<String> {
        let text = include_str!("create.rs");
        let start = text
            .find("pub(crate) async fn activate_box(")
            .expect("create.rs defines activate_box");
        let body = &text[start..];
        let end = body
            .find("\nfn normalize_subnets(")
            .expect("normalize_subnets follows activate_box");
        // Comment lines name steps too; only code runs them.
        let body: String = body[..end]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let body = body.as_str();
        let needle = concat!("ActivationStep", "::");
        body.match_indices(needle)
            .filter_map(|(at, _)| {
                let rest = &body[at + needle.len()..];
                let variant: String = rest
                    .chars()
                    .take_while(char::is_ascii_alphanumeric)
                    .collect();
                rest[variant.len()..]
                    .trim_start()
                    .starts_with(".run(")
                    .then_some(variant)
            })
            .collect()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn activation_steps_run_in_order_and_name_the_failing_step() {
        let declared: Vec<String> = ActivationStep::ORDER
            .iter()
            .map(|step| format!("{step:?}"))
            .collect();
        assert_eq!(steps_in_activate_box(), declared);

        let seen = Arc::new(Mutex::new(Seen::default()));
        let subscriber = tracing_subscriber::registry().with(Capture(seen.clone()));
        let _guard = tracing::subscriber::set_default(subscriber);

        let failing = ActivationStep::UploadFiles;
        let mut ran = Vec::new();
        let mut outcome = Ok(());
        for step in ActivationStep::ORDER {
            outcome = step
                .run(async {
                    ran.push(step);
                    if step == failing {
                        anyhow::bail!("Failed to upload project files");
                    }
                    Ok(())
                })
                .await;
            if outcome.is_err() {
                break;
            }
        }

        let error = outcome.expect_err("the failing step ends the run");
        assert_eq!(error.to_string(), "Failed to upload project files");
        let through = ActivationStep::ORDER
            .iter()
            .position(|step| *step == failing)
            .expect("the failing step is in the order");
        assert_eq!(ran, ActivationStep::ORDER[..=through]);

        let seen = seen.lock().unwrap();
        let names: Vec<&str> = ActivationStep::ORDER[..=through]
            .iter()
            .map(|step| step.name())
            .collect();
        assert_eq!(seen.spans, names);
        assert_eq!(
            seen.failures,
            [(
                "upload_files".to_owned(),
                "Failed to upload project files".to_owned()
            )]
        );
        assert_eq!(seen.errored, ["upload_files"]);
        assert_eq!(
            seen.described,
            [(
                "upload_files".to_owned(),
                "Failed to upload project files".to_owned()
            )]
        );
    }

    #[derive(clap::Parser)]
    struct ActivateCli {
        #[command(flatten)]
        args: crate::cli::ActivateArgs,
    }

    #[tokio::test(flavor = "current_thread")]
    async fn activation_steps_run_in_order_and_name_the_failing_step_in_activate_box() {
        use clap::Parser as _;
        // A project path that does not exist ends the activation in its first step, before any
        // daemon is started or contacted.
        let missing = tempfile::tempdir().unwrap().path().join("no-such-project");
        let cli = ActivateCli::try_parse_from(["activate", missing.to_str().unwrap()]).unwrap();

        let seen = Arc::new(Mutex::new(Seen::default()));
        let subscriber = tracing_subscriber::registry().with(Capture(seen.clone()));
        let _guard = tracing::subscriber::set_default(subscriber);

        let error = super::activate_box(
            &crate::cli::GlobalArgs::default(),
            super::BoxCreate::session(cli.args, false),
        )
        .await
        .expect_err("a missing project path ends the activation");
        let expected = format!("Cannot resolve project path '{}'", missing.display());
        assert_eq!(error.to_string(), expected);

        let seen = seen.lock().unwrap();
        assert_eq!(seen.spans, ["check_arguments"]);
        assert_eq!(seen.failures.len(), 1);
        assert_eq!(seen.failures[0].0, "check_arguments");
        assert!(
            seen.failures[0].1.starts_with(&expected),
            "failure record: {:?}",
            seen.failures[0].1
        );
        assert_eq!(seen.errored, ["check_arguments"]);
        assert_eq!(seen.described.len(), 1);
        assert_eq!(seen.described[0].0, "check_arguments");
        assert!(
            seen.described[0].1.starts_with(&expected),
            "status description: {:?}",
            seen.described[0].1
        );
    }
}
