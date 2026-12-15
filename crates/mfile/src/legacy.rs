//! The legacy tables of `minimal.toml`, read for one release with a hint.
//!
//! Before Box Specs, a file wrote three things in places that the Box Spec
//! layout moves:
//!
//! - a top-level `[session]` table, now `[defaults.session]` (BOX-050);
//! - `profile` under top-level `[defaults]`, now under `[defaults.task]`
//!   (BOX-051);
//! - a top-level `[params]` parameter schema, now `[args]` (BOX-052).
//!
//! `state_key` under top-level `[defaults]` is not one of them: it is the
//! project-wide key that every box takes (BOX-051).
//!
//! Releases before [`REFUSING_RELEASE`] read each one as its new location and
//! give one hint each time they read it. From [`REFUSING_RELEASE`] on, each one
//! fails with [`Error::LegacyTable`], which exits 3 and carries the same
//! hint.
//!
//! Two readers use this module. [`canonicalize`] rewrites a raw document to
//! the Box Spec layout, for the entry expansion. [`settle`] does the same
//! for a loaded [`File`], whose fields keep the old layout, so the new
//! spellings that the hints name work on this release too.
//!
//! 0.7 set variables with a `vars` table and a `vars_lenient` array, in a
//! layer of `minimal.toml` and at the top level of a loadout file. 0.8 sets
//! them in one `env_vars` table (BOX-205). In the same window, 0.8 reads
//! each of the old keys as `env_vars` and gives one hint each time it reads
//! one, which names the file and the table (BOX-206, owner ruling
//! 2026-12-03, gominimal/minimal#3971). [`fold_var_keys`] does that for a
//! raw `minimal.toml` document, and [`settle_loadout`] for a loadout.

use std::fmt;
use std::path::Path;

use boxes::core::loadout::{LegacyVarKey, Loadout};

use crate::{Error, File, Session};

/// The first release that refuses the legacy tables. The release before
/// it, 0.8, is the one release that reads them, with a hint. Its
/// development builds report `0.8.0-dev.<n>.g<commit>`.
pub const REFUSING_RELEASE: (u64, u64, u64) = (0, 9, 0);

/// The release this build reports.
#[must_use]
pub fn this_release() -> &'static str {
    version::VERSION
}

/// One legacy table or key set that a file carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyTable {
    /// A top-level `[session]` table (BOX-050).
    Session,
    /// `profile` under top-level `[defaults]` (BOX-051). It is deprecated.
    DefaultsProfile,
    /// A top-level `[params]` parameter schema (BOX-052).
    Params,
    /// `vars` or `vars_lenient`, the variable keys of 0.7, in a layer of
    /// `minimal.toml` or at the top level of a loadout file (BOX-206).
    /// Carries the key, the table that sets it (`None` for a loadout file)
    /// and the file, as a message names them.
    VarKey {
        key: LegacyVarKey,
        table: Option<String>,
        file: String,
    },
}

impl LegacyTable {
    /// What the file carries, as a refusal names it.
    #[must_use]
    pub fn what(&self) -> String {
        match self {
            LegacyTable::Session => "the `[session]` table".to_owned(),
            LegacyTable::DefaultsProfile => "`profile` under `[defaults]`".to_owned(),
            LegacyTable::Params => "the `[params]` table".to_owned(),
            LegacyTable::VarKey {
                key,
                table: Some(table),
                ..
            } => format!("`{}` in {table}", key.key()),
            LegacyTable::VarKey {
                key, table: None, ..
            } => format!("`{}`", key.key()),
        }
    }

    /// Whether the legacy table is in the project's `minimal.toml`. A
    /// loadout file's variable key is not.
    #[must_use]
    pub fn is_in_project_file(&self) -> bool {
        !matches!(self, LegacyTable::VarKey { table: None, .. })
    }

    /// The file that carries the legacy key, as a message names it, when it
    /// is not `minimal.toml`.
    #[must_use]
    pub fn other_file(&self) -> Option<&str> {
        match self {
            LegacyTable::VarKey {
                table: None, file, ..
            } => Some(file),
            _ => None,
        }
    }

    /// The change to make, alone. The exit-3 refusal past the grace window
    /// carries this, because its own sentence already says the release
    /// does not read the old spelling (BOX-050).
    #[must_use]
    pub fn change(&self) -> String {
        match self {
            LegacyTable::Session => {
                "Rename `[session]` to `[defaults.session]` in minimal.toml.".to_owned()
            }
            LegacyTable::DefaultsProfile => "Move `profile` from `[defaults]` to \
                 `[defaults.task]` in minimal.toml. `profile` is deprecated."
                .to_owned(),
            LegacyTable::Params => "Rename `[params]` to `[args]` in minimal.toml.".to_owned(),
            LegacyTable::VarKey { key, table, file } => {
                let place = match table {
                    Some(table) => format!("{table} in {file}"),
                    None => file.clone(),
                };
                match key {
                    LegacyVarKey::Vars => format!("Rename `vars` to `env_vars` in {place}."),
                    LegacyVarKey::VarsLenient => format!(
                        "Move each `vars_lenient` entry to `env_vars` as \
                         `<name> = <value>` in {place}."
                    ),
                }
            }
        }
    }

    /// The hint printed during the grace window: the change to make, and
    /// the release that stops reading the old spelling.
    #[must_use]
    pub fn hint(&self) -> String {
        let (major, minor, patch) = REFUSING_RELEASE;
        let refused = match self {
            LegacyTable::Session => "`[session]`".to_owned(),
            LegacyTable::DefaultsProfile => "it under `[defaults]`".to_owned(),
            LegacyTable::Params => "`[params]`".to_owned(),
            LegacyTable::VarKey { key, .. } => format!("`{}`", key.key()),
        };
        format!(
            "{} Release {major}.{minor}.{patch} and later refuse {refused}.",
            self.change()
        )
    }
}

impl fmt::Display for LegacyTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hint: {}", self.hint())
    }
}

/// Whether `release` is [`REFUSING_RELEASE`] or later. The numbers before any
/// `-` or `+` decide, so a pre-release of [`REFUSING_RELEASE`] refuses too and
/// its builds show the break before the release does. A release that does
/// not start with three numbers is inside the grace window.
#[must_use]
pub fn past_grace(release: &str) -> bool {
    let core = release
        .trim_start_matches('v')
        .split(['-', '+'])
        .next()
        .unwrap_or_default();
    let mut parts = core.split('.').map(str::parse::<u64>);
    match (parts.next(), parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch))) => {
            (major, minor, patch) >= REFUSING_RELEASE
        }
        _ => false,
    }
}

/// Fails on the first of `found` when `release` is past the grace window.
fn admit(found: &[LegacyTable], release: &str, path: Option<&Path>) -> Result<(), Error> {
    match found.first() {
        Some(legacy) if past_grace(release) => Err(Error::LegacyTable {
            path: path.map(Path::to_path_buf),
            legacy: legacy.clone(),
        }),
        _ => Ok(()),
    }
}

/// Moves `key` of `table` under `table[into]`, creating that table. A key
/// that `table[into]` already sets keeps that value: the new location is
/// the more specific one.
fn move_under(table: &mut toml::Table, key: &str, into: &str) {
    let Some(value) = table.remove(key) else {
        return;
    };
    let target = table
        .entry(into)
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    if let toml::Value::Table(target) = target {
        target.entry(key).or_insert(value);
    }
}

/// Merges `old` under `new` with the defaults merge rule (BOX-048): a list
/// in both is `old`'s items then `new`'s, each item once, any other value
/// of `new` replaces `old`'s, and `old` supplies the keys `new` does not
/// set. A file can carry both spellings: one from 0.7, or from a release
/// whose `min add` wrote `[session]` (before #3393), with a
/// `[defaults.session]` added later. The packages in either must not be lost.
fn merge_under(old: toml::Table, new: &mut toml::Table) {
    for (key, value) in old {
        match (value, new.get_mut(&key)) {
            (toml::Value::Array(mut items), Some(toml::Value::Array(newer))) => {
                for item in newer.drain(..) {
                    if !items.contains(&item) {
                        items.push(item);
                    }
                }
                *newer = items;
            }
            (_, Some(_)) => {}
            (value, None) => {
                new.insert(key, value);
            }
        }
    }
}

/// Rewrites a raw `minimal.toml` document to the Box Spec layout, for the
/// entry expansion: `[session]` becomes `[defaults.session]`, `profile`
/// under `[defaults]` moves to `[defaults.task]`, and `[params]` becomes
/// `[args]`. A `state_key` under `[defaults]` stays there, the broadest
/// layer of every entry (BOX-051). A task entry's own `args` is not touched.
///
/// Returns one [`LegacyTable`] for each legacy table it read. The caller
/// prints each one, on every read.
///
/// # Errors
///
/// [`Error::LegacyTable`] when the document carries a legacy table and
/// `release` is [`REFUSING_RELEASE`] or later.
pub fn canonicalize(doc: &mut toml::Table, release: &str) -> Result<Vec<LegacyTable>, Error> {
    let mut found = Vec::new();
    let session = matches!(doc.get("session"), Some(toml::Value::Table(_)));
    if session {
        found.push(LegacyTable::Session);
    }
    let profile = doc
        .get("defaults")
        .and_then(toml::Value::as_table)
        .and_then(|d| d.get("profile"))
        .is_some_and(|v| !v.is_table());
    if profile {
        found.push(LegacyTable::DefaultsProfile);
    }
    let params = matches!(doc.get("params"), Some(toml::Value::Table(_)));
    if params {
        found.push(LegacyTable::Params);
    }
    admit(&found, release, None)?;
    // BOX-206: each layer's `vars` and `vars_lenient` read as its
    // `env_vars`, a legacy `[session]`'s before it moves.
    found.extend(fold_var_keys(doc, release, None)?.hints);

    if session && let Some(toml::Value::Table(old)) = doc.remove("session") {
        let defaults = doc
            .entry("defaults")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if let toml::Value::Table(defaults) = defaults {
            let new = defaults
                .entry("session")
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            if let toml::Value::Table(new) = new {
                merge_under(old, new);
            }
        }
    }
    if profile && let Some(toml::Value::Table(defaults)) = doc.get_mut("defaults") {
        move_under(defaults, "profile", "task");
    }
    if params && let Some(toml::Value::Table(old)) = doc.remove("params") {
        let new = doc
            .entry("args")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if let toml::Value::Table(new) = new {
            merge_under(old, new);
        }
    }
    Ok(found)
}

/// Reads the legacy tables of a loaded [`File`], whose fields keep the old
/// layout, and reads the new spellings into those fields: `[defaults.session]`
/// into [`File::session`], `state_key` and `profile` under `[defaults.task]`
/// into [`File::defaults`], and `[args]` into [`File::params`]. A
/// `[defaults.task]` `state_key` goes to [`crate::Defaults::task_state_key`], and a
/// `state_key` under `[defaults]` stays in [`crate::Defaults::state_key`]. Where a file
/// writes both `[session]` and `[defaults.session]`, they merge as
/// `merge_under` says.
///
/// Returns one [`LegacyTable`] for each legacy table the file carries. The
/// caller prints each one, on every read.
///
/// # Errors
///
/// [`Error::LegacyTable`] when the file carries a legacy table and `release`
/// is [`REFUSING_RELEASE`] or later. [`Error::Format`] when a new spelling does
/// not have the shape of the table it replaces.
pub(crate) fn settle(
    file: &mut File,
    release: &str,
    path: Option<&Path>,
) -> Result<Vec<LegacyTable>, Error> {
    let mut found = Vec::new();
    if file.session.is_some() {
        found.push(LegacyTable::Session);
    }
    // A `state_key` under `[defaults]` is not a legacy spelling: it is the
    // project-wide key (BOX-051).
    if file.defaults.profile.is_some() {
        found.push(LegacyTable::DefaultsProfile);
    }
    if file.params.is_some() {
        found.push(LegacyTable::Params);
    }
    admit(&found, release, path)?;

    if let Some(old) = &file.session {
        file.session_tables = "[session]";
        check_session_network(old.extra.get("network"), "[session]")?;
    }
    if let Some(toml::Value::Table(mut new)) = file.defaults.extra.remove("session") {
        check_session_network(new.get("network"), "[defaults.session]")?;
        file.session_tables = if file.session.is_some() {
            "[session] and [defaults.session]"
        } else {
            "[defaults.session]"
        };
        if let Some(old) = file.session.take() {
            let old = toml::Table::try_from(&old)
                .map_err(|e| Error::Format(<toml::de::Error as serde::de::Error>::custom(e)))?;
            merge_under(old, &mut new);
        }
        file.session = Some(Session::deserialize_table(new)?);
    }
    if let Some(toml::Value::Table(mut task)) = file.defaults.extra.remove("task") {
        for (key, slot) in [
            ("state_key", &mut file.defaults.task_state_key),
            ("profile", &mut file.defaults.profile),
        ] {
            if let Some(toml::Value::String(s)) = task.get(key) {
                *slot = Some(s.clone());
                task.remove(key);
            }
        }
        if !task.is_empty() {
            file.defaults
                .extra
                .insert("task".to_owned(), toml::Value::Table(task));
        }
    }
    if let Some(args) = file.extra.remove("args") {
        let args: args::ArgsSpec = args.try_into().map_err(Error::Format)?;
        match &mut file.params {
            Some(params) => params.0.extend(args.0),
            None => file.params = Some(args),
        }
    }
    Ok(found)
}

/// Reads the 0.7 variable keys of a loaded loadout, `vars` and
/// `vars_lenient`, into its `env_vars`, as [`fold_var_keys`] reads them in
/// `minimal.toml` (BOX-206, gominimal/minimal#3971).
///
/// Returns one [`LegacyTable`] for each key it read. Each one's hint names
/// the loadout file. The caller prints each one, on every read.
///
/// # Errors
///
/// [`Error::LegacyTable`] when the loadout carries a legacy key and
/// `release` is [`REFUSING_RELEASE`] or later. [`Error::VarSetTwice`] when
/// two of its variable tables set one name to two different values. Both
/// exit 3.
pub fn settle_loadout(loadout: &mut Loadout, release: &str) -> Result<Vec<LegacyTable>, Error> {
    let file = match loadout.path() {
        Some(path) => format!("the loadout file {}", path.display()),
        None => format!("the loadout `{}`", loadout.name()),
    };
    let found: Vec<LegacyTable> = loadout
        .legacy_var_keys()
        .into_iter()
        .map(|key| LegacyTable::VarKey {
            key,
            table: None,
            file: file.clone(),
        })
        .collect();
    admit(&found, release, loadout.path())?;
    loadout
        .read_legacy_var_keys()
        .map_err(|twice| set_twice(twice.name, twice.first, twice.second, None, &file))?;
    Ok(found)
}

/// The refusal of a variable that two variable tables of one layer set to
/// two different values. `first` is `None` for `env_vars`.
fn set_twice(
    name: String,
    first: Option<LegacyVarKey>,
    second: LegacyVarKey,
    table: Option<&str>,
    file: &str,
) -> Error {
    tracing::debug!(
        rule = "BOX-206",
        variable = %name,
        table = ?table,
        file = %file,
        "a layer sets one variable twice with two values"
    );
    Error::VarSetTwice {
        name,
        table: table.map(str::to_owned),
        file: file.to_owned(),
        first: first.map_or(crate::expand::ENV_VARS_KEY, LegacyVarKey::key),
        second: second.key(),
    }
}

/// The 0.7 variable keys that `layer` sets, in key order. A key that names
/// one of `types`, the project Box Types declared in the file, with a table
/// is not one: under `[defaults]` it is that type's `[defaults.<type>]`
/// table, as the expansion reads it. 0.7 had no project Box Types and no
/// variables under `[defaults]`, so no 0.7 file means the legacy key there.
fn layer_var_keys(layer: &toml::Table, types: &[String]) -> Vec<LegacyVarKey> {
    [LegacyVarKey::Vars, LegacyVarKey::VarsLenient]
        .into_iter()
        .filter(|key| layer.contains_key(key.key()) && !names_type_table(layer, key.key(), types))
        .collect()
}

/// Whether `key` of `layer` is the defaults table of one of `types`.
fn names_type_table(layer: &toml::Table, key: &str, types: &[String]) -> bool {
    types.iter().any(|t| t == key) && layer.get(key).is_some_and(toml::Value::is_table)
}

/// The project Box Types that `doc` declares, by name.
fn project_types(doc: &toml::Table) -> Vec<String> {
    doc.get(crate::box_types::BOX_TYPES_TABLE)
        .and_then(toml::Value::as_table)
        .map(|t| t.keys().cloned().collect())
        .unwrap_or_default()
}

/// The tables of a raw `minimal.toml` that are layers of an expansion and
/// can carry `vars` or `vars_lenient` (BOX-206): a legacy `[session]`,
/// `[defaults]`, `[defaults.<type>]`, the `defaults` of each
/// `[box_types.<name>]`, and each entry. Each comes with its path in the
/// document and its label, as a message names it.
fn layer_tables(doc: &toml::Table) -> Vec<(Vec<String>, String)> {
    let path = |keys: &[&str]| keys.iter().map(|k| (*k).to_owned()).collect::<Vec<_>>();
    let is_table = |v: &toml::Value| v.is_table();
    let mut tables = Vec::new();
    if doc.get("session").is_some_and(is_table) {
        tables.push((path(&["session"]), "`[session]`".to_owned()));
    }
    let box_types = doc
        .get(crate::box_types::BOX_TYPES_TABLE)
        .and_then(toml::Value::as_table);
    if let Some(defaults) = doc.get("defaults").and_then(toml::Value::as_table) {
        tables.push((path(&["defaults"]), "`[defaults]`".to_owned()));
        for (key, value) in defaults {
            let type_name = crate::expand::BUILTIN_BOX_TYPES.contains(&key.as_str())
                || box_types.is_some_and(|t| t.contains_key(key));
            if type_name && value.is_table() {
                tables.push((
                    path(&["defaults", key]),
                    format!("`{}`", crate::error::EntryHeader("defaults", key)),
                ));
            }
        }
    }
    for (name, value) in box_types.into_iter().flatten() {
        if value.get("defaults").is_some_and(is_table) {
            tables.push((
                path(&[crate::box_types::BOX_TYPES_TABLE, name, "defaults"]),
                format!(
                    "the `defaults` table of `{}`",
                    crate::error::EntryHeader(crate::box_types::BOX_TYPES_TABLE, name)
                ),
            ));
        }
    }
    for table in crate::entry::EntryTable::ALL {
        let Some(entries) = doc.get(table.key()).and_then(toml::Value::as_table) else {
            continue;
        };
        for (name, value) in entries {
            if value.is_table() {
                tables.push((path(&[table.key(), name]), entry_label(table.key(), name)));
            }
        }
    }
    tables
}

/// An entry's table, as a message names it.
pub(crate) fn entry_label(table: &str, name: &str) -> String {
    format!("`{}`", crate::error::EntryHeader(table, name))
}

/// The table at `path` in `doc`.
fn table_at_mut<'a>(doc: &'a mut toml::Table, path: &[String]) -> Option<&'a mut toml::Table> {
    path.iter()
        .try_fold(doc, |table, key| table.get_mut(key)?.as_table_mut())
}

/// Reads `vars` and `vars_lenient` in each layer of a raw `minimal.toml`
/// document as that layer's `env_vars` (BOX-206, gominimal/minimal#3971).
/// `path` is the file's path, when the caller knows it, for a refusal.
///
/// Returns one [`LegacyTable`] for each key it read whose hint prints,
/// and whether it folded any key, so changed the document. A key that sets
/// a name no release takes is folded and gets no hint. The caller prints
/// each hint, on every read.
///
/// # Errors
///
/// [`Error::LegacyTable`] when a layer carries one and `release` is
/// [`REFUSING_RELEASE`] or later. [`Error::VarSetTwice`] when two variable
/// tables of one layer set one name to two different values. Both exit 3.
pub fn fold_var_keys(
    doc: &mut toml::Table,
    release: &str,
    path: Option<&Path>,
) -> Result<FoldedVarKeys, Error> {
    let mut found = Vec::new();
    // The hints to print: a key that sets a name no release takes is
    // refused by this run's expansion, so its hint, which says a later
    // release refuses the key, is left out (N145, N167).
    let mut hints = Vec::new();
    let mut layers = Vec::new();
    let project_types = project_types(doc);
    // Only `[defaults]` holds a table for each type, `[defaults.<type>]`.
    let types_at = |at: &[String]| -> Vec<String> {
        if at == ["defaults"] {
            project_types.clone()
        } else {
            Vec::new()
        }
    };
    for (at, label) in layer_tables(doc) {
        let types = types_at(&at);
        let Some(layer) = table_at_mut(doc, &at) else {
            continue;
        };
        let keys = layer_var_keys(layer, &types);
        if keys.is_empty() {
            continue;
        }
        for key in keys {
            let legacy = LegacyTable::VarKey {
                key,
                table: Some(label.clone()),
                file: crate::MFILE_NAME.to_owned(),
            };
            if !sets_invalid_name(layer, key) {
                hints.push(legacy.clone());
            }
            found.push(legacy);
        }
        layers.push((at, label));
    }
    admit(&found, release, path)?;
    for (at, label) in layers {
        let types = types_at(&at);
        if let Some(layer) = table_at_mut(doc, &at) {
            fold_layer(layer, &label, &types)?;
        }
    }
    Ok(FoldedVarKeys {
        folded: !found.is_empty(),
        hints,
    })
}

/// What [`fold_var_keys`] did to a document.
#[derive(Debug, Default)]
pub struct FoldedVarKeys {
    /// The hints to print, one for each key whose names a release takes.
    pub hints: Vec<LegacyTable>,
    /// Whether a key was folded, so the document changed. True for a key
    /// that has no hint too: its valid names still move to `env_vars`.
    pub folded: bool,
}

/// Whether the 0.7 variable key `key` of `layer` sets a variable whose
/// name is not POSIX-shaped, which the expansion refuses (BOX-207).
fn sets_invalid_name(layer: &toml::Table, key: LegacyVarKey) -> bool {
    layer
        .get(key.key())
        .and_then(|value| legacy_vars(key, value))
        .is_some_and(|vars| {
            vars.iter()
                .any(|(name, _)| !crate::expand::is_posix_var_name(name))
        })
}

/// [`fold_var_keys`] for one entry's table, `body`, of `minimal.toml`,
/// labelled `label`, for a reader of the entries alone. It returns no hint:
/// the load of the file gives them.
///
/// # Errors
///
/// As [`fold_var_keys`].
pub(crate) fn fold_entry_var_keys(
    body: &mut toml::Table,
    label: &str,
    release: &str,
) -> Result<(), Error> {
    let found: Vec<LegacyTable> = layer_var_keys(body, &[])
        .into_iter()
        .map(|key| LegacyTable::VarKey {
            key,
            table: Some(label.to_owned()),
            file: crate::MFILE_NAME.to_owned(),
        })
        .collect();
    admit(&found, release, None)?;
    fold_layer(body, label, &[])
}

/// Moves the variables of `vars`, a table by name, and of `vars_lenient`,
/// an array of `{ name, value }` tables, into `layer`'s `env_vars`. A name
/// that a table before it sets to the same value is read once. A key whose
/// shape 0.7 did not read, or an `env_vars` that is not a table, stays as
/// it is, so the expansion refuses it. A key that names one of `types` is
/// that type's table, and stays ([`layer_var_keys`]).
fn fold_layer(layer: &mut toml::Table, label: &str, types: &[String]) -> Result<(), Error> {
    let env_vars = crate::expand::ENV_VARS_KEY;
    if layer.get(env_vars).is_some_and(|v| !v.is_table()) {
        return Ok(());
    }
    let mut set_by: std::collections::BTreeMap<String, Option<LegacyVarKey>> = layer
        .get(env_vars)
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
        .map(|(name, _)| (name.clone(), None))
        .collect();
    let mut merged = layer
        .get(env_vars)
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let mut read = false;
    for key in layer_var_keys(layer, types) {
        let Some(vars) = layer.get(key.key()).and_then(|v| legacy_vars(key, v)) else {
            continue;
        };
        // N186: a name no release takes stays under the key that set it,
        // so the expansion's refusal names that key. The valid names move.
        let (vars, invalid): (Vec<_>, Vec<_>) = vars
            .into_iter()
            .partition(|(name, _)| crate::expand::is_posix_var_name(name));
        for (name, value) in vars {
            if let Some(first) = set_by.get(&name) {
                if merged.get(&name) == Some(&value) {
                    continue;
                }
                return Err(set_twice(name, *first, key, Some(label), crate::MFILE_NAME));
            }
            set_by.insert(name.clone(), Some(key));
            merged.insert(name, value);
        }
        layer.remove(key.key());
        if !invalid.is_empty() {
            layer.insert(key.key().to_owned(), legacy_value(key, invalid));
        }
        read = true;
    }
    if read {
        layer.insert(env_vars.to_owned(), toml::Value::Table(merged));
    }
    Ok(())
}

/// `vars` as the 0.7 key `key` writes them.
fn legacy_value(key: LegacyVarKey, vars: Vec<(String, toml::Value)>) -> toml::Value {
    match key {
        LegacyVarKey::Vars => toml::Value::Table(vars.into_iter().collect()),
        LegacyVarKey::VarsLenient => toml::Value::Array(
            vars.into_iter()
                .map(|(name, value)| {
                    toml::Value::Table(toml::Table::from_iter([
                        ("name".to_owned(), toml::Value::String(name)),
                        ("value".to_owned(), value),
                    ]))
                })
                .collect(),
        ),
    }
}

/// The first 0.7 key of `layer`, `vars` before `vars_lenient`, that sets a
/// name that is not POSIX-shaped, with that name (N186).
pub(crate) fn invalid_legacy_var(layer: &toml::Table) -> Option<(&'static str, String)> {
    [LegacyVarKey::Vars, LegacyVarKey::VarsLenient]
        .into_iter()
        .find_map(|key| {
            let vars = legacy_vars(key, layer.get(key.key())?)?;
            vars.into_iter()
                .map(|(name, _)| name)
                .find(|name| !crate::expand::is_posix_var_name(name))
                .map(|name| (key.key(), name))
        })
}

/// The variables of one 0.7 key, by name, in the order the file writes
/// them. `None` when the key does not have the shape 0.7 read.
fn legacy_vars(key: LegacyVarKey, value: &toml::Value) -> Option<Vec<(String, toml::Value)>> {
    match key {
        LegacyVarKey::Vars => value
            .as_table()
            .map(|t| t.iter().map(|(n, v)| (n.clone(), v.clone())).collect()),
        LegacyVarKey::VarsLenient => value
            .as_array()?
            .iter()
            .map(|item| {
                let item = item.as_table()?;
                let name = item.get("name")?.as_str()?;
                Some((name.to_owned(), item.get("value")?.clone()))
            })
            .collect(),
    }
}

/// Checks the `network` table of a session layer, `table`, at load. Its keys
/// and their shapes are checked by the expansion's own check of an entry's
/// `network`, so a key that is not a `[network]` key is refused
/// with the words the expansion uses. The values of `quic443` and `bep` are
/// read as the box reads them. The table stays raw in [`Session::extra`]:
/// the expansion reads it from the file and merges it by key.
///
/// # Errors
///
/// [`Error::InvalidSpecKey`] for a key that is not the schema's or a value
/// of the wrong shape, and [`Error::Format`] for a `quic443` or `bep` value
/// that the box cannot read. [`Error::InvalidSpecKey`] exits 3.
///
/// [`settle`] runs it for a file read from its bytes, and [`crate::File::validate`]
/// runs it again for a file that arrives through serde and skips `settle`.
pub(crate) fn check_session_network(
    network: Option<&toml::Value>,
    table: &str,
) -> Result<(), Error> {
    let Some(network) = network else {
        return Ok(());
    };
    let layer = format!("`{table}` in minimal.toml");
    if let Some((key, problem)) = crate::expand::layer_key_problem("network", network) {
        return Err(Error::InvalidSpecKey {
            key,
            layer,
            problem,
            in_project_file: true,
        });
    }
    let value_error = |key: &str, error: toml::de::Error| {
        Error::Format(<toml::de::Error as serde::de::Error>::custom(format!(
            "{layer} sets `network.{key}`: {}",
            error.message()
        )))
    };
    if let Some(value) = network.get("quic443") {
        toml::Value::try_into::<boxes::core::bep::Quic443>(value.clone())
            .map_err(|e| value_error("quic443", e))?;
    }
    if let Some(value) = network.get("bep") {
        toml::Value::try_into::<boxes::core::bep::BepSettings>(value.clone())
            .map_err(|e| value_error("bep", e))?;
    }
    Ok(())
}

impl Session {
    /// Reads a `[defaults.session]` table as a [`Session`].
    fn deserialize_table(table: toml::Table) -> Result<Self, Error> {
        toml::Value::Table(table).try_into().map_err(Error::Format)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::entry::read_entries;
    use crate::expand::{Layers, expand};

    /// A release inside the grace window.
    const IN_GRACE: &str = "0.8.0-dev.412.gd9915d40";

    // #4006 (N145, N167): a `vars_lenient` that sets a name no release
    // takes is refused by this run's expansion, so the hint that a later
    // release refuses the key is not printed beside that refusal. A valid
    // name keeps its hint.
    // N186 (Karl, #4006): a name no release takes stays under the 0.7 key
    // that set it, and the refusal names that key, not `env_vars`. The
    // valid names move to `env_vars`.
    #[test]
    fn an_invalid_name_is_reported_against_the_key_that_set_it() {
        let mut doc = doc(
            "[sessions.dev]\nvars_lenient = [{ name = \"A-B\", value = \"1\" }, \
             { name = \"OK\", value = \"2\" }]\n",
        );
        fold_var_keys(&mut doc, IN_GRACE, None).expect("inside the grace window");
        let layer = doc["sessions"]["dev"].as_table().unwrap();
        assert!(layer["env_vars"].as_table().unwrap().contains_key("OK"));
        assert_eq!(
            invalid_legacy_var(layer),
            Some(("vars_lenient", "A-B".to_owned()))
        );
        let error = Error::InvalidVarName {
            name: "A-B".to_owned(),
            table: Some("`[sessions.dev]`".to_owned()),
            file: crate::MFILE_NAME.to_owned(),
            key: "vars_lenient",
            in_project_file: true,
        };
        assert!(
            error.to_string().starts_with(
                "`[sessions.dev]` in minimal.toml sets the variable `A-B` in `vars_lenient`."
            ),
            "{error}"
        );
    }

    #[test]
    fn var_key_hint_is_left_out_when_the_run_refuses_the_name() {
        let hints = |src: &str| {
            let mut doc = doc(src);
            fold_var_keys(&mut doc, IN_GRACE, None)
                .expect("inside the grace window")
                .hints
        };
        assert!(
            hints("[sessions.dev]\nvars_lenient = [{ name = \"A-B\", value = \"1\" }]\n")
                .is_empty()
        );
        assert!(hints("[sessions.dev]\nvars = { \"A B\" = \"1\" }\n").is_empty());
        let kept = hints("[sessions.dev]\nvars_lenient = [{ name = \"A_B\", value = \"1\" }]\n");
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert!(kept[0].hint().contains("vars_lenient"), "{kept:?}");
    }

    fn doc(src: &str) -> toml::Table {
        toml::from_str(src).expect("test TOML parses")
    }

    /// Canonicalizes `src`, then expands its entry `name`.
    fn expand_canonical(src: &str, name: &str) -> (toml::Table, Vec<LegacyTable>) {
        let mut doc = doc(src);
        let hints = canonicalize(&mut doc, IN_GRACE).expect("inside the grace window");
        let bytes = toml::to_string(&doc).expect("writes");
        let entries = read_entries(bytes.as_bytes()).expect("entries read");
        let entry = entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("entry {name} read"));
        let defaults = doc
            .get("defaults")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        let layers = Layers::default().with_file_defaults(
            &defaults,
            entry.box_type.as_deref(),
            &BTreeSet::new(),
        );
        (expand(entry, &layers).expect("expands").spec, hints)
    }

<<<<<<< HEAD
    /// Settles a loaded file at `release`.
=======
    // The legacy `[session]` reads as `[defaults.session]`,
    // so its `network` takes the same keys and is checked the same way. The
    // table stays raw for the expansion.
    #[test]
    fn legacy_session_network_is_checked_as_defaults_session() {
        let (file, _) = settled(
            "[session.network]\nquic443 = \"auto\"\nmode = \"none\"\n",
            IN_GRACE,
        )
        .expect("both are network keys");
        let session = file.session.expect("a session");
        let network = session.extra["network"].as_table().expect("a table");
        assert_eq!(network["mode"].as_str(), Some("none"));
        assert_eq!(network["quic443"].as_str(), Some("auto"));

        let err = settled("[session.network.bep]\nquic443 = \"auto\"\n", IN_GRACE)
            .expect_err("quic443 is not a [network.bep] key");
        assert_eq!(
            err.to_string(),
            "`[session]` in minimal.toml sets `network.bep.quic443`, which is not a box \
             setting. Remove the key or correct its name."
        );
    }

>>>>>>> f2219e4 (fix(mfile): load the network keys that [defaults.session] passes to its entries (#4343))
    fn settled(src: &str, release: &str) -> Result<(File, Vec<LegacyTable>), Error> {
        let mut file: File = toml::from_str(src).expect("test TOML parses");
        let hints = settle(&mut file, release, None)?;
        Ok((file, hints))
    }

    // BOX-049: the per-entry keys are accepted written flat, and `packages`,
    // `patches`, `env_vars` and `lifecycle_hooks` keep their meaning, whether a
    // file writes them in an entry, in `[defaults.session]`, or in the
    // legacy `[session]`.
    #[test]
    fn flat_per_entry_keys_and_legacy_keys_keep_meaning() {
        let (spec, hints) = expand_canonical(
            r#"
            [sessions.dev]
            timeout = "2h"
            pty_enabled = true
            lifetime = "until_stopped"
            exec_enabled = false
            packages = ["git"]
            patches = { "/etc/motd" = { inline = "hi" } }
            env_vars = { EDITOR = "hx" }
            lifecycle_hooks = [{ on_activate = { type = "inline", value = "true" } }]
            "#,
            "dev",
        );
        assert!(hints.is_empty(), "{hints:?}");
        assert_eq!(spec["timeout"].as_str(), Some("2h"));
        assert_eq!(spec["pty_enabled"].as_bool(), Some(true));
        assert_eq!(spec["lifetime"].as_str(), Some("until_stopped"));
        assert_eq!(spec["exec_enabled"].as_bool(), Some(false));
        assert_eq!(spec["packages"].as_array().map(Vec::len), Some(1));
        assert_eq!(spec["patches"]["/etc/motd"]["inline"].as_str(), Some("hi"));
        assert_eq!(spec["env_vars"]["EDITOR"].as_str(), Some("hx"));
        assert_eq!(
            spec["lifecycle_hooks"][0]["on_activate"]["value"].as_str(),
            Some("true")
        );

        // The four legacy keys mean the same in `[session]` and in
        // `[defaults.session]`: both load to one session contribution.
        let body = r#"
            packages = ["git", "ripgrep"]
            env_vars = { EDITOR = "hx" }
            lifecycle_hooks = [{ on_activate = { type = "inline", value = "true" } }]
            patches = [{ dest = ".psqlrc", source = "config/psqlrc" }]
        "#;
        let (legacy, hints) =
            settled(&format!("[session]\n{body}"), IN_GRACE).expect("inside the grace window");
        assert_eq!(hints, [LegacyTable::Session]);
        let (new, hints) = settled(&format!("[defaults.session]\n{body}"), IN_GRACE)
            .expect("the new spelling reads");
        assert!(hints.is_empty(), "{hints:?}");
        let legacy = legacy.session.expect("[session] reads");
        assert_eq!(legacy.packages, ["git", "ripgrep"]);
        assert_eq!(legacy.lifecycle_hooks.len(), 1);
        assert_eq!(Some(legacy), new.session);
        assert!(new.defaults.extra.is_empty(), "{:?}", new.defaults.extra);
    }

    // BOX-050: a top-level `[session]` reads as `[defaults.session]` and
    // gives one hint on every read.
    #[test]
    fn legacy_session_table_reads_as_defaults_session_with_hint() {
        let src = r#"
            [session]
            packages = ["git"]
            env_vars = { EDITOR = "hx" }

            [sessions.dev]
            packages = ["helix"]
        "#;
        for _ in 0..2 {
            let (spec, hints) = expand_canonical(src, "dev");
            assert_eq!(hints, [LegacyTable::Session]);
            let packages: Vec<_> = spec["packages"]
                .as_array()
                .expect("a list")
                .iter()
                .filter_map(toml::Value::as_str)
                .collect();
            assert_eq!(packages, ["git", "helix"]);
            assert_eq!(spec["env_vars"]["EDITOR"].as_str(), Some("hx"));
        }

        let mut d = doc(src);
        canonicalize(&mut d, IN_GRACE).expect("inside the grace window");
        assert!(!d.contains_key("session"), "{d:?}");
        assert_eq!(
            d["defaults"]["session"]["packages"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );

        // A `[session]`-only project still loads, with one hint on each load.
        for _ in 0..2 {
            let (file, hints) = settled("[session]\npackages = [\"git\"]\n", IN_GRACE)
                .expect("inside the grace window");
            assert_eq!(hints.len(), 1);
            assert_eq!(file.session.expect("reads").packages, ["git"]);
        }
        let file = File::from_toml_bytes(b"[session]\npackages = [\"git\"]\n")
            .expect("this release reads [session]");
        assert_eq!(file.session.expect("reads").packages, ["git"]);

        // Where a file carries both spellings, lists union and the new
        // spelling's other values win.
        let (file, _) = settled(
            "[session]\npackages = [\"git\"]\nenv_vars = { A = \"1\" }\n\
             [defaults.session]\npackages = [\"helix\"]\n",
            IN_GRACE,
        )
        .expect("inside the grace window");
        let session = file.session.expect("reads");
        assert_eq!(session.packages, ["git", "helix"]);
        assert_eq!(session.vars.len(), 1);

        let hint = LegacyTable::Session.to_string();
        assert_eq!(
            hint,
            "hint: Rename `[session]` to `[defaults.session]` in minimal.toml. \
             Release 0.9.0 and later refuse `[session]`."
        );
    }

    // BOX-050: from the grace release on, each legacy table fails with exit
    // 3, carrying the change to make. The refusal says the release does
    // not read the table, so the hint's release sentence is left out
    // (mba-host's gap 11 on #4203, Karl 2026-12-10).
    #[test]
    fn legacy_tables_exit3_after_grace_release() {
        let cases = [
            ("[session]\npackages = [\"git\"]\n", LegacyTable::Session),
            (
                "[defaults]\nprofile = \"old\"\n",
                LegacyTable::DefaultsProfile,
            ),
            (
                "[params.mode]\ntype = \"string\"\ndefault = \"x\"\n",
                LegacyTable::Params,
            ),
        ];
        for release in ["0.9.0", "0.9.0-dev.1.gabc", "0.10.3", "1.0.0"] {
            assert!(past_grace(release), "{release}");
            for (src, legacy) in &cases {
                let refused = format!("hint: {}", legacy.change());
                let err = canonicalize(&mut doc(src), release).expect_err("past grace");
                assert_eq!(err.exit_code(), Some(3), "{err}");
                assert!(err.to_string().ends_with(&refused), "{err}");
                assert!(!err.to_string().contains("and later refuse"), "{err}");
                let err = settled(src, release).expect_err("past grace");
                assert_eq!(err.exit_code(), Some(3), "{err}");
                assert!(err.to_string().ends_with(&refused), "{err}");
                assert!(err.to_string().contains(&legacy.what()), "{err}");
            }
        }
        for release in [
            "0.8.0",
            "0.8.0-dev.3.gabc",
            "0.8.4",
            "0.7.2",
            "0.0.1",
            "unknown",
        ] {
            assert!(!past_grace(release), "{release}");
            for (src, _) in &cases {
                canonicalize(&mut doc(src), release).expect("inside grace");
                settled(src, release).expect("inside grace");
            }
        }

        let err = settled("[session]\n", "0.9.0").expect_err("past grace");
        assert_eq!(
            err.to_string(),
            "minimal.toml: this release no longer reads the `[session]` table.\n\
             hint: Rename `[session]` to `[defaults.session]` in minimal.toml."
        );
        // The new spellings, and `state_key` under `[defaults]`, never fail.
        let new = "[defaults]\nstate_key = \"dev\"\n\
                   [defaults.session]\npackages = [\"git\"]\n\
                   [defaults.task]\nstate_key = \"dev\"\n\
                   [args.mode]\ntype = \"string\"\ndefault = \"x\"\n";
        assert!(
            canonicalize(&mut doc(new), "9.0.0")
                .expect("reads")
                .is_empty()
        );
        assert!(settled(new, "9.0.0").expect("reads").1.is_empty());
    }

    // BOX-051: `state_key` under `[defaults]` is the project-wide key, not a
    // legacy spelling. It stays in `[defaults]`, gives no hint, and every
    // entry takes it: a session, a task and a `[boxes]` entry. A key of the
    // entry's own wins, and so does one of `[defaults.<type>]`.
    #[test]
    fn defaults_state_key_reaches_every_entry_with_no_hint() {
        let src = r#"
            [defaults]
            state_key = "dev"

            [tasks.lint]
            exec = "cargo clippy"

            [sessions.dev]

            [boxes.web]
            type = "session"

            [boxes.own]
            type = "task"
            exec = "true"
            state_key = "mine"
        "#;
        for (name, want) in [
            ("lint", "dev"),
            ("dev", "dev"),
            ("web", "dev"),
            ("own", "mine"),
        ] {
            let (spec, hints) = expand_canonical(src, name);
            assert!(hints.is_empty(), "{name}: {hints:?}");
            assert_eq!(spec["state_key"].as_str(), Some(want), "{name}");
        }
        let typed = format!("{src}\n[defaults.task]\nstate_key = \"tasks\"\n");
        let (spec, _) = expand_canonical(&typed, "lint");
        assert_eq!(spec["state_key"].as_str(), Some("tasks"));
        let (spec, _) = expand_canonical(&typed, "dev");
        assert_eq!(spec["state_key"].as_str(), Some("dev"));

        let mut canonical = doc(src);
        let found = canonicalize(&mut canonical, "9.0.0").expect("never refused");
        assert!(found.is_empty(), "{found:?}");
        assert_eq!(canonical["defaults"]["state_key"].as_str(), Some("dev"));
        assert!(canonical["defaults"].get("task").is_none(), "{canonical:?}");

        // A `profile` under `[defaults]` is a legacy spelling: it moves to
        // `[defaults.task]`, with one hint that names it as deprecated. A
        // `state_key` beside it stays in `[defaults]`.
        let with_profile = format!("{src}\n").replace(
            "state_key = \"dev\"",
            "state_key = \"dev\"\nprofile = \"old\"",
        );
        let mut canonical = doc(&with_profile);
        let found = canonicalize(&mut canonical, IN_GRACE).expect("inside grace");
        assert_eq!(found, [LegacyTable::DefaultsProfile]);
        assert_eq!(canonical["defaults"]["state_key"].as_str(), Some("dev"));
        assert_eq!(
            canonical["defaults"]["task"]["profile"].as_str(),
            Some("old")
        );
        let (_, hints) = settled(&with_profile, IN_GRACE).expect("inside grace");
        assert_eq!(hints, [LegacyTable::DefaultsProfile]);
        assert_eq!(
            LegacyTable::DefaultsProfile.to_string(),
            "hint: Move `profile` from `[defaults]` to `[defaults.task]` in \
             minimal.toml. `profile` is deprecated. Release 0.9.0 and later \
             refuse it under `[defaults]`."
        );

        // The loaded file gives a task `[defaults.task]`'s key over
        // `[defaults]`'s, and `[defaults]`'s when that is the only one.
        let (file, hints) = settled(src, "9.0.0").expect("never refused");
        assert!(hints.is_empty(), "{hints:?}");
        assert_eq!(file.defaults.state_key.as_deref(), Some("dev"));
        assert_eq!(file.defaults.task_state_key, None);
        assert_eq!(
            file.task("lint")
                .expect("the task reads")
                .state_key
                .as_deref(),
            Some("dev")
        );
        let (file, hints) = settled(
            "[defaults]\nstate_key = \"dev\"\n\
             [defaults.task]\nstate_key = \"tasks\"\n[tasks.lint]\nexec = \"x\"\n",
            IN_GRACE,
        )
        .expect("the new spelling reads");
        assert!(hints.is_empty(), "{hints:?}");
        assert_eq!(file.defaults.state_key.as_deref(), Some("dev"));
        assert_eq!(file.defaults.task_state_key.as_deref(), Some("tasks"));
        assert!(file.defaults.extra.is_empty(), "{:?}", file.defaults.extra);
        let task = file.task("lint").expect("the task reads");
        assert_eq!(task.state_key.as_deref(), Some("tasks"));
    }

    /// The repository's own `minimal.toml` files, which people copy from,
    /// carry no legacy table, so reading them prints no hint and a release
    /// past the grace window still reads them. Each one also loads with its
    /// entry tables read: the session packages and the task state key.
    #[test]
    fn repository_minimal_toml_files_carry_no_legacy_table() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        for (path, session_package, state_key) in [
            (".minimal/minimal.toml", "cargo-nextest", Some("dev")),
            ("crates/boxes/example_project/minimal.toml", "go", None),
        ] {
            let src = std::fs::read_to_string(format!("{root}/{path}"))
                .unwrap_or_else(|e| panic!("{path} is readable: {e}"));
            let hints = canonicalize(&mut doc(&src), IN_GRACE).expect("inside grace");
            assert!(hints.is_empty(), "{path}: {hints:?}");
            canonicalize(&mut doc(&src), "9.0.0")
                .unwrap_or_else(|e| panic!("{path} reads past grace: {e}"));
            let (file, hints) =
                settled(&src, "9.0.0").unwrap_or_else(|e| panic!("{path} loads past grace: {e}"));
            assert!(hints.is_empty(), "{path}: {hints:?}");
            // A file carries its session packages in `[defaults.session]` or in
            // a `[sessions.default]` entry.
            let packages: Vec<String> = match file.session {
                Some(session) => session.packages,
                None => {
                    let (spec, _) = expand_canonical(&src, "default");
                    spec.get("packages")
                        .and_then(toml::Value::as_array)
                        .unwrap_or_else(|| panic!("{path} has no [sessions.default] packages"))
                        .iter()
                        .filter_map(|p| p.as_str().map(str::to_owned))
                        .collect()
                }
            };
            assert!(
                packages.iter().any(|p| p == session_package),
                "{path}: {packages:?}"
            );
            assert_eq!(file.defaults.task_state_key.as_deref(), state_key, "{path}");
            assert!(
                file.defaults.extra.is_empty(),
                "{path}: {:?}",
                file.defaults.extra
            );
        }
    }

    // BOX-052: a top-level `[params]` reads as `[args]`, with one hint, and
    // a task's own `args` is unchanged.
    #[test]
    fn legacy_params_reads_as_args_with_hint() {
        let src = r#"
            [params.mode]
            type = "string"
            default = "fast"

            [tasks.build]
            exec = "make %{target}"
            args.target = "string"
        "#;
        let mut d = doc(src);
        let hints = canonicalize(&mut d, IN_GRACE).expect("inside grace");
        assert_eq!(hints, [LegacyTable::Params]);
        assert!(!d.contains_key("params"), "{d:?}");
        assert_eq!(d["args"]["mode"]["default"].as_str(), Some("fast"));
        assert_eq!(
            d["tasks"]["build"]["args"]["target"].as_str(),
            Some("string")
        );
        let (spec, _) = expand_canonical(src, "build");
        assert_eq!(spec["args"]["target"].as_str(), Some("string"));
        assert_eq!(
            LegacyTable::Params.to_string(),
            "hint: Rename `[params]` to `[args]` in minimal.toml. \
             Release 0.9.0 and later refuse `[params]`."
        );

        let (legacy, hints) = settled(src, IN_GRACE).expect("inside grace");
        assert_eq!(hints, [LegacyTable::Params]);
        let (new, hints) = settled(&src.replace("[params.mode]", "[args.mode]"), IN_GRACE)
            .expect("the new spelling reads");
        assert!(hints.is_empty(), "{hints:?}");
        assert_eq!(legacy.params, new.params);
        assert_eq!(legacy.tasks, new.tasks);
        new.validate().expect("[args] validates as [params] did");
        assert!(new.params.expect("reads").0.contains_key("mode"));
    }

    /// A loadout read from `path`, written as `src`.
    fn loadout(src: &str, path: &str) -> Loadout {
        toml::from_str::<boxes::core::loadout::LoadoutFile>(src)
            .expect("test loadout parses")
            .into_loadout(boxes::core::loadout::LoadoutName::try_new("ed").expect("a name"))
            .with_path(path)
    }

    /// A 0.7 loadout file, as 0.7 wrote it: a `[vars]` table, the shape of
    /// the loadouts that broke on upgrade (#3876), and a `[[vars_lenient]]`
    /// entry.
    const SEVEN: &str = "description = \"my models\"\n\n\
                         [vars]\n\
                         OPENROUTER_API_KEY_NAME = \"openrouter\"\n\
                         EXAMPLE = \"value\"\n\n\
                         [[vars_lenient]]\n\
                         name = \"PAGER\"\n\
                         value = \"less\"\n";

    /// The hint for `key` in the loadout file at `path`.
    fn loadout_hint(key: &str, path: &str) -> String {
        match key {
            "vars" => format!(
                "hint: Rename `vars` to `env_vars` in the loadout file {path}. \
                 Release 0.9.0 and later refuse `vars`."
            ),
            _ => format!(
                "hint: Move each `vars_lenient` entry to `env_vars` as \
                 `<name> = <value>` in the loadout file {path}. Release 0.9.0 \
                 and later refuse `vars_lenient`."
            ),
        }
    }

    // BOX-206, #3971: a 0.7 loadout's `[vars]` and `[[vars_lenient]]` read
    // as `[env_vars]` inside the grace window, with one hint each that names
    // the loadout file and the change to make.
    #[test]
    fn legacy_loadout_var_keys_read_as_env_vars_with_hint() {
        let path = "/home/u/.config/minimal/loadouts/ed.toml";
        let mut l = loadout(SEVEN, path);
        let hints = settle_loadout(&mut l, IN_GRACE).expect("inside the grace window");
        let printed: Vec<String> = hints.iter().map(ToString::to_string).collect();
        assert_eq!(
            printed,
            [
                loadout_hint("vars", path),
                loadout_hint("vars_lenient", path)
            ]
        );
        let names: Vec<&str> = l.vars().keys().map(AsRef::as_ref).collect();
        assert_eq!(names, ["EXAMPLE", "OPENROUTER_API_KEY_NAME", "PAGER"]);
        assert!(
            settle_loadout(&mut l, IN_GRACE)
                .expect("read once")
                .is_empty()
        );

        // One name in `[env_vars]` and `[vars]` with two values is refused,
        // naming the file, the name and both keys.
        let mut l = loadout(
            "[env_vars]\nEDITOR = \"hx\"\n[vars]\nEDITOR = \"vi\"\n",
            path,
        );
        let err = settle_loadout(&mut l, IN_GRACE).expect_err("two values");
        assert_eq!(err.exit_code(), Some(3));
        assert!(!err.is_in_project_file(), "{err:?}");
        assert_eq!(
            err.to_string(),
            format!(
                "The loadout file {path} sets the variable `EDITOR` in `env_vars` and \
                 in `vars`, with two different values. Remove `EDITOR` from `vars`."
            )
        );
        // With one value it reads once.
        let mut l = loadout(
            "[env_vars]\nEDITOR = \"vi\"\n[vars]\nEDITOR = \"vi\"\n",
            path,
        );
        assert_eq!(
            settle_loadout(&mut l, IN_GRACE).expect("one value").len(),
            1
        );
        assert_eq!(l.vars().len(), 1);

        // A loadout in the 0.8 spelling has nothing to read.
        let mut l = loadout("[env_vars]\nEDITOR = \"vi\"\n", path);
        assert!(settle_loadout(&mut l, "9.0.0").expect("reads").is_empty());
    }

    // BOX-206, #3971: from 0.9 a 0.7 loadout key fails with exit 3 and the
    // same hint, as a legacy table of minimal.toml does (BOX-050). The
    // refusal is not in the project's minimal.toml.
    #[test]
    fn legacy_loadout_var_keys_exit3_after_grace_release() {
        let path = "/home/u/.config/minimal/loadouts/ed.toml";
        for release in ["0.9.0", "0.9.0-dev.1.gabc", "1.0.0"] {
            let mut l = loadout(SEVEN, path);
            let err = settle_loadout(&mut l, release).expect_err("past grace");
            assert_eq!(err.exit_code(), Some(3), "{err}");
            assert!(!err.is_in_project_file(), "{err:?}");
            assert_eq!(
                err.to_string(),
                format!(
                    "{path}: this release no longer reads `vars`.\n{}",
                    refused_hint(&loadout_hint("vars", path))
                )
            );
            assert_eq!(l.retired_var_keys().count(), 2, "left as it was");
        }
        let mut l = loadout(SEVEN, path);
        assert_eq!(
            settle_loadout(&mut l, "0.8.4").expect("inside grace").len(),
            2
        );
    }

    /// The hint an exit-3 refusal carries for the grace-window `hint`: the
    /// change to make, without the release sentence (BOX-050).
    fn refused_hint(hint: &str) -> String {
        let (change, _release) = hint
            .split_once(" Release 0.9.0 and later refuse ")
            .expect("a grace-window hint names the refusing release");
        change.to_owned()
    }

    /// The hint for `key` in `table` of minimal.toml.
    fn project_hint(key: &str, table: &str) -> String {
        match key {
            "vars" => format!(
                "hint: Rename `vars` to `env_vars` in {table} in minimal.toml. \
                 Release 0.9.0 and later refuse `vars`."
            ),
            _ => format!(
                "hint: Move each `vars_lenient` entry to `env_vars` as \
                 `<name> = <value>` in {table} in minimal.toml. Release 0.9.0 \
                 and later refuse `vars_lenient`."
            ),
        }
    }

    /// A 0.7 minimal.toml, as 0.7 wrote it, with 0.8's layers that a 0.7
    /// spelling would have set.
    const SEVEN_PROJECT: &str = "[session]\n\
                                 packages = [\"git\"]\n\
                                 [session.vars]\n\
                                 EDITOR = \"hx\"\n\
                                 [[session.vars_lenient]]\n\
                                 name = \"PAGER\"\n\
                                 value = \"less\"\n\
                                 [tasks.lint]\n\
                                 exec = \"true\"\n\
                                 [tasks.lint.vars]\n\
                                 RUST_LOG = \"debug\"\n\
                                 [defaults.vars]\n\
                                 LANG = \"C\"\n\
                                 [sessions.dev.vars]\n\
                                 HOST = \"dev\"\n";

    // BOX-206, #3971: every layer of minimal.toml reads its 0.7 `vars` and
    // `vars_lenient` as its `env_vars`, with one hint each that names the
    // table and the change. A loaded file keeps the hints and the variables.
    #[test]
    fn legacy_project_var_keys_read_as_env_vars_with_hint() {
        let mut d = doc(SEVEN_PROJECT);
        let hints: Vec<String> = canonicalize(&mut d, IN_GRACE)
            .expect("inside grace")
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            hints,
            [
                LegacyTable::Session.to_string(),
                project_hint("vars", "`[session]`"),
                project_hint("vars_lenient", "`[session]`"),
                project_hint("vars", "`[defaults]`"),
                project_hint("vars", "`[sessions.dev]`"),
                project_hint("vars", "`[tasks.lint]`"),
            ]
        );
        let session = &d["defaults"]["session"]["env_vars"];
        assert_eq!(session["EDITOR"].as_str(), Some("hx"));
        assert_eq!(session["PAGER"].as_str(), Some("less"));
        assert_eq!(d["defaults"]["env_vars"]["LANG"].as_str(), Some("C"));
        assert!(d["defaults"]["session"].get("vars").is_none());
        assert_eq!(
            d["tasks"]["lint"]["env_vars"]["RUST_LOG"].as_str(),
            Some("debug")
        );

        // The entry reads with its variable, from the raw bytes too.
        let entries = read_entries(SEVEN_PROJECT.as_bytes()).expect("entries read");
        let dev = entries.iter().find(|e| e.name == "dev").expect("dev");
        assert_eq!(dev.body["env_vars"]["HOST"].as_str(), Some("dev"));
        assert!(!dev.body.contains_key("vars"));
        let (spec, _) = expand_canonical(SEVEN_PROJECT, "dev");
        assert_eq!(spec["env_vars"]["HOST"].as_str(), Some("dev"));
        assert_eq!(spec["env_vars"]["EDITOR"].as_str(), Some("hx"));
        assert_eq!(spec["env_vars"]["LANG"].as_str(), Some("C"));

        // A loaded file keeps one line for each, and its session the vars.
        let file = File::from_toml_bytes(SEVEN_PROJECT.as_bytes()).expect("loads");
        assert!(
            file.diagnostics()
                .contains(&project_hint("vars", "`[sessions.dev]`"))
        );
        let session = file.session.expect("a session");
        let names: Vec<&str> = session.vars.keys().map(AsRef::as_ref).collect();
        assert_eq!(names, ["EDITOR", "PAGER"]);
        assert_eq!(file.tasks["lint"].vars.len(), 1);

        // A project Box Type named `vars` keeps its `[defaults.vars]` table:
        // it is that type's defaults, not the legacy key of `[defaults]`.
        // Its own `vars` key is a legacy key of that table.
        let typed = "[box_types.vars]\nextends = \"session\"\n\
                     [defaults.vars]\npackages = [\"git\"]\n\
                     [defaults.vars.vars]\nB = \"2\"\n\
                     [boxes.site]\ntype = \"vars\"\n";
        let mut d = doc(typed);
        let hints: Vec<String> = canonicalize(&mut d, IN_GRACE)
            .expect("inside grace")
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(hints, [project_hint("vars", "`[defaults.vars]`")]);
        assert!(d["defaults"].get("env_vars").is_none(), "{d:?}");
        assert_eq!(d["defaults"]["vars"]["packages"][0].as_str(), Some("git"));
        assert_eq!(d["defaults"]["vars"]["env_vars"]["B"].as_str(), Some("2"));
        let file = File::from_toml_bytes(typed.as_bytes()).expect("loads");
        assert_eq!(
            file.diagnostics()
                .iter()
                .filter(|l| l.starts_with("hint:"))
                .collect::<Vec<_>>(),
            [&project_hint("vars", "`[defaults.vars]`")]
        );
        // Without the type, `[defaults.vars]` is the legacy key.
        let mut d = doc("[defaults.vars]\nB = \"2\"\n");
        assert_eq!(
            canonicalize(&mut d, IN_GRACE).expect("inside grace").len(),
            1
        );
        assert_eq!(d["defaults"]["env_vars"]["B"].as_str(), Some("2"));

        // Two values for one name in one layer are refused.
        let twice = "[sessions.dev]\nenv_vars = { A = \"1\" }\nvars = { A = \"2\" }\n";
        let err = canonicalize(&mut doc(twice), IN_GRACE).expect_err("two values");
        assert_eq!(err.exit_code(), Some(3));
        assert!(err.is_in_project_file());
        assert_eq!(
            err.to_string(),
            "`[sessions.dev]` in minimal.toml sets the variable `A` in `env_vars` and \
             in `vars`, with two different values. Remove `A` from `vars`."
        );
        let err = read_entries(twice.as_bytes()).expect_err("two values");
        assert_eq!(err.exit_code(), Some(3));

        // One `vars_lenient` list that names a variable twice, with two
        // values, says so in its own words.
        let in_one_list = "[sessions.dev]\nvars_lenient = [{ name = \"A\", value = \"1\" }, \
                           { name = \"A\", value = \"2\" }]\n";
        let err = canonicalize(&mut doc(in_one_list), IN_GRACE).expect_err("two values");
        assert_eq!(err.exit_code(), Some(3));
        assert_eq!(
            err.to_string(),
            "`[sessions.dev]` in minimal.toml sets the variable `A` twice in \
             `vars_lenient`, with two different values. Keep one of them."
        );

        // From 0.9 each is refused with exit 3 and the same hint.
        let err = canonicalize(&mut doc("[sessions.dev.vars]\nA = \"1\"\n"), "0.9.0")
            .expect_err("past grace");
        assert_eq!(err.exit_code(), Some(3));
        assert_eq!(
            err.to_string(),
            format!(
                "minimal.toml: this release no longer reads `vars` in `[sessions.dev]`.\n{}",
                refused_hint(&project_hint("vars", "`[sessions.dev]`"))
            )
        );
    }
}
