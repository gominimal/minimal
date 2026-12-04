//! Client-side config-dir resolution and `config.toml` loading.
//!
//! Both the loadouts and dirs subsystems route through this module so
//! `--config-dir`, `paths::minimal_config_dir()`, and the on-disk
//! `config.toml` layout are all resolved in one place.

use std::io::Write;
use std::path::{Path, PathBuf};

use boxes::core::bep::{StoreAction, StoreDenySet, StoreRules, check_store_rules};

use crate::GlobalArgs;

/// Resolve `<config>/minimal` on the platform's user config dir,
/// or the `--config-dir` override if the caller passed one. The
/// base for both the loadouts subdir and the client config file.
/// Delegates to `paths::minimal_config_dir_with_override`, which the
/// attach path also uses, so every reader sees the same layout.
pub fn resolve_minimal_config_dir(global: &GlobalArgs) -> PathBuf {
    paths::minimal_config_dir_with_override(global.config_dir.as_deref())
}

/// Read the client config once, so both loadout resolution and
/// compose-option handling see the same values without hitting the
/// disk twice.
///
/// It also reads `[secret-store-rules]` and prints each refused rule on
/// stderr, as [`read_client_config_and_store_rules`] does, once per file
/// in a process. These callers use no store rules, so an organization
/// file that is not read or does not parse does not fail them: its error
/// prints once on stderr and its rules are left out. Box creation reads
/// the rules for a box that declares a store reference through
/// [`read_client_config_and_store_rules`], so this reader never decides
/// a store reference.
pub fn read_client_config(
    global: &GlobalArgs,
) -> Result<boxes::client::config::Config, anyhow::Error> {
    let (config, lines) = read_client_config_with_diagnostics(global)?;
    print_lines(&lines);
    Ok(config)
}

/// [`read_client_config`], returning the organization-file error and the
/// refused store rules as lines for the caller to show, and printing
/// nothing: the `min dash` TUI owns the screen. A line is returned on the
/// first read in a process only, as [`read_client_config`] prints it.
pub fn read_client_config_with_diagnostics(
    global: &GlobalArgs,
) -> Result<(boxes::client::config::Config, Vec<String>), anyhow::Error> {
    let (config, _, lines) = read_client_and_org_config(global, false)?;
    Ok((config, lines))
}

/// Print `lines` on stderr, one to a line.
fn print_lines(lines: &[String]) {
    for line in lines {
        eprintln!("{line}");
    }
}

/// Read the client config and the `[secret-store-rules]` of the user and
/// the organization client configuration. Each rule the deny set refuses
/// (BEP-034) is printed on stderr, naming its file, and left out of the
/// returned rules. A user rule replaces the fields of an organization rule
/// for the same item, but keeps the stricter of the two actions, as
/// [`boxes::client::config::merge_store_rules`] says. A rule that the deny set refuses still sets
/// that floor. An item that has only refused rules gets a `deny` rule with
/// no upstream, so a store reference to it is denied. The refusals of a file print on its first
/// read in a process only, so a command that reads the config more than
/// once prints each one once.
///
/// Use this reader, and not [`read_client_config`], on a path that
/// enforces store consent or store references. It fails closed on an
/// organization file that is not read or does not parse.
///
/// # Errors
///
/// A file that exists but is not read or does not parse, naming its path.
pub fn read_client_config_and_store_rules(
    global: &GlobalArgs,
) -> Result<(boxes::client::config::Config, StoreRules), anyhow::Error> {
    let (config, rules, lines) = read_client_and_org_config(global, true)?;
    print_lines(&lines);
    Ok((config, rules))
}

/// [`read_client_config_and_store_rules`], with an organization file that
/// is not read or does not parse fatal only when `org_required` is set.
/// The merge is [`boxes::client::config::read_client_store_rules`], the
/// same one `bep serve` redeems under. It prints nothing: the lines for the
/// person come back last, each on its first read in a process only.
fn read_client_and_org_config(
    global: &GlobalArgs,
    org_required: bool,
) -> Result<(boxes::client::config::Config, StoreRules, Vec<String>), anyhow::Error> {
    let user = resolve_minimal_config_dir(global).join("config.toml");
    let org_path = Path::new(ORGANIZATION_CONFIG_PATH);
    let module_hosts = store_module_hosts();
    let read = boxes::client::config::read_client_store_rules(
        &user,
        org_path,
        store_deny_set(&module_hosts),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut lines = Vec::new();
    if let Some(e) = &read.organization_error {
        if org_required {
            anyhow::bail!("{e}");
        }
        lines.extend(org_read_error_once(e));
    }
    for path in [org_path, user.as_path()] {
        lines.extend(refusals_once(&read.refused, path));
    }
    Ok((read.config, read.rules, lines))
}

/// On its first call in this process, the text that says the organization
/// file was not read and that its secret-store rules do not apply.
fn org_read_error_once(error: &boxes::client::config::ConfigError) -> Option<String> {
    static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    tracing::debug!(file = ORGANIZATION_CONFIG_PATH, %error, "organization config not read");
    if REPORTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    Some(format!(
        "Minimal did not use {ORGANIZATION_CONFIG_PATH}: {error}\n\
         The secret-store rules in that file do not apply to this command.\n\
         Correct or remove {ORGANIZATION_CONFIG_PATH}, and then run the command again."
    ))
}

/// The refusals in `refused` that name `path`, one line each, on the first
/// read of `path` in this process only. It logs one debug line naming each
/// one on every read.
fn refusals_once(refused: &[boxes::core::bep::StoreRuleRefused], path: &Path) -> Vec<String> {
    static PRINTED: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let first = PRINTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(path.to_path_buf());
    let file = path.display().to_string();
    let refused: Vec<_> = refused.iter().filter(|r| r.file == file).collect();
    tracing::debug!(
        file,
        refused = ?refused
            .iter()
            .map(|r| format!("{}: {} {:?}", r.rule, r.requirement(), r.reason))
            .collect::<Vec<_>>(),
        "read [secret-store-rules]"
    );
    if !first {
        return Vec::new();
    }
    refused.iter().map(ToString::to_string).collect()
}

/// Read the client config at `path` and take its `[secret-store-rules]`
/// out of it. A missing file is the default config with no rules.
///
/// # Errors
///
/// A file that exists but is not read, does not parse or is not valid,
/// naming its path.
pub fn read_config_parts(
    path: &Path,
) -> Result<(boxes::client::config::Config, StoreRules), anyhow::Error> {
    boxes::client::config::read_config_parts(path).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Check `rules`, read from `path`, against the deny set (BEP-034). Writes
/// each refusal to `out` for the person, logs one debug line naming each
/// refused rule and why, and returns the rules that pass.
pub fn refuse_store_rules(rules: StoreRules, path: &Path, out: &mut impl Write) -> StoreRules {
    let module_hosts = store_module_hosts();
    let deny = store_deny_set(&module_hosts);
    let file = path.display().to_string();
    let (accepted, refused) = check_store_rules(rules, &file, deny);
    tracing::debug!(
        file,
        refused = ?refused
            .iter()
            .map(|r| format!("{}: {} {:?}", r.rule, r.requirement(), r.reason))
            .collect::<Vec<_>>(),
        "read [secret-store-rules]"
    );
    for refusal in &refused {
        // A failed write to stderr leaves nothing else to tell.
        let _ = writeln!(out, "{refusal}");
    }
    accepted
}

/// The user-level client configuration file: `config.toml` in the resolved
/// config dir. `min secret set` writes store rules here and nowhere else
/// (BEP-079).
#[must_use]
pub fn user_config_path(global: &GlobalArgs) -> PathBuf {
    resolve_minimal_config_dir(global).join("config.toml")
}

/// What [`write_store_rule`] or [`remove_store_rule`] changed: the file it
/// wrote, after any symlink, with its bytes before and after the write.
/// [`restore_config`] puts the old bytes back.
#[derive(Debug)]
pub struct ConfigSnapshot {
    /// The file that was written. A symlinked `config.toml` names its target.
    file: PathBuf,
    /// The bytes before the write, or `None` when there was no file.
    before: Option<Vec<u8>>,
    /// The bytes the write left in the file.
    written: Vec<u8>,
}

/// The file a write to `path` changes: the target when `path` is a
/// symlink, so the rename keeps the link. A dangling link stays `path`.
///
/// # Errors
///
/// A file that is the organization configuration, by a symlink or by its
/// own path: `min secret` changes only the user's rules.
fn write_target(path: &Path) -> Result<PathBuf, anyhow::Error> {
    write_target_outside(path, Path::new(ORGANIZATION_CONFIG_PATH))
}

/// Where a write to `path` lands, for comparing two paths. A path that does
/// not exist yet is resolved through its longest existing ancestor, and the
/// rest is applied part by part: the write creates each missing directory
/// as a real one, so a missing directory followed by `..` cancels out
/// (#3983), and a part that exists is resolved before a `..` is applied to
/// it, so a symlink followed by `..` goes where the kernel goes. The result
/// is resolved again, so a symlink that the rest reaches after a `..` counts
/// as well. A path with no existing ancestor is returned with
/// its `.` and `..` applied by name.
/// `None` when `passes` run out before the path settles: the guard then
/// cannot tell where the write lands, and refuses it.
fn resolved_for_write(path: &Path, passes: usize) -> Option<PathBuf> {
    use std::path::Component;
    let mut current = path.to_path_buf();
    // Each pass either resolves the path or removes a `..` or `.`, so the
    // loop ends well within the bound; the bound only guards against a
    // filesystem that changes under it.
    for _ in 0..passes {
        if let Ok(real) = std::fs::canonicalize(&current) {
            return Some(real);
        }
        let parts: Vec<Component<'_>> = current.components().collect();
        let (base, rest) = (0..parts.len())
            .rev()
            .find_map(|at| {
                let prefix: PathBuf = parts[..at].iter().collect();
                std::fs::canonicalize(&prefix)
                    .ok()
                    .map(|real| (real, &parts[at..]))
            })
            .unwrap_or_else(|| (PathBuf::new(), &parts[..]));
        let mut next = base;
        for part in rest {
            match part {
                // The kernel follows a symlink before it applies the `..`
                // after it, so a part that exists is resolved first. A
                // missing directory is not a symlink, and the write creates
                // it as a real one, so its `..` cancels it by name.
                Component::ParentDir => {
                    if let Ok(real) = std::fs::canonicalize(&next) {
                        next = real;
                    }
                    next.pop();
                }
                Component::CurDir => {}
                other => next.push(other),
            }
        }
        if next == current {
            return Some(next);
        }
        current = next;
    }
    None
}

/// The passes [`resolved_for_write`] takes before the guard gives up.
const RESOLVE_PASSES: usize = 64;

/// [`write_target`], with the organization configuration at `organization`.
fn write_target_outside(path: &Path, organization: &Path) -> Result<PathBuf, anyhow::Error> {
    write_target_outside_within(path, organization, RESOLVE_PASSES)
}

/// [`write_target_outside`], resolving each path in at most `passes`.
fn write_target_outside_within(
    path: &Path,
    organization: &Path,
    passes: usize,
) -> Result<PathBuf, anyhow::Error> {
    // The file the shared writer replaces (CFW-010): the end of any chain of
    // links, a file that does not exist yet included. The snapshot, and so the
    // rollback, name that file and never the link.
    let file = crate::client_file::target_of(path);
    // A relative path is made absolute first, so a leading `..` past a
    // missing directory is applied to the working directory and not lost.
    let absolute = std::path::absolute(&file).map_err(|error| {
        anyhow::anyhow!(
            "min secret refused to write `{}`: its full path could not be worked out \
             ({error}), so min cannot tell whether it is the organization configuration {}. \
             Run the command again with --config-dir set to a full path",
            path.display(),
            organization.display()
        )
    })?;
    let (Some(target), Some(organization_target)) = (
        resolved_for_write(&absolute, passes),
        resolved_for_write(organization, passes),
    ) else {
        anyhow::bail!(
            "min secret refused to write `{}`: min could not work out where that path leads, \
             so it cannot tell whether it is the organization configuration {}. Run the \
             command again with --config-dir set to a full path with no `..` in it",
            path.display(),
            organization.display()
        );
    };
    if target == organization_target {
        anyhow::bail!(
            "`{}` is the organization configuration {}, and min secret changes only your own \
             rules. Make `{}` a file of your own, and run the command again",
            path.display(),
            organization.display(),
            path.display()
        );
    }
    Ok(file)
}

/// Write `rule` as the `[secret-store-rules.<id>]` rule of the client
/// configuration at `path`, replacing any rule for `id` there. Every other
/// line of the file stays as it is. The file is replaced in one rename, so a
/// failed write leaves the old file. A symlinked file is written at its
/// target. Returns the file as it was before.
///
/// # Errors
///
/// A file that is not read or does not parse, a `[secret-store-rules]` that
/// is not a table, or a write that fails, naming the path.
pub fn write_store_rule(
    path: &Path,
    id: &str,
    rule: &boxes::core::bep::StoreRuleConfig,
) -> Result<ConfigSnapshot, anyhow::Error> {
    let file = write_target(path)?;
    let before = match std::fs::read(&file) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => anyhow::bail!("read `{}`: {e}", path.display()),
    };
    let text = match &before {
        Some(bytes) => std::str::from_utf8(bytes)
            .map_err(|e| anyhow::anyhow!("parse `{}`: {e}", path.display()))?,
        None => "",
    };
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| anyhow::anyhow!("parse `{}`: {e}", path.display()))?;
    let table = doc
        .entry(boxes::core::bep::STORE_RULES_TABLE)
        .or_insert_with(|| {
            let mut table = toml_edit::Table::new();
            table.set_implicit(true);
            toml_edit::Item::Table(table)
        })
        .as_table_mut()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "`{path}` sets {table} as an inline table. Write each rule as its own \
                 [{table}.<name>] section, and run the command again",
                path = path.display(),
                table = boxes::core::bep::STORE_RULES_TABLE
            )
        })?;
    table.insert(id, toml_edit::Item::Table(store_rule_table(rule)));
    let written = doc.to_string().into_bytes();
    write_config_bytes(&file, &written)?;
    Ok(ConfigSnapshot {
        file,
        before,
        written,
    })
}

/// Remove the `[secret-store-rules.<id>]` rule from the client
/// configuration at `path` (`min secret rm`). Every other line of the file
/// stays as it is, and a `[secret-store-rules]` table that the removal
/// leaves empty goes too. The file is replaced in one rename, so a failed
/// write leaves the old file. A symlinked file is written at its target.
/// Returns the file as it was before, or `None` when there is no file or
/// no rule for `id` in it, and nothing was written.
///
/// `confirmed` is the rule the person agreed to remove. The file is read
/// again here, and a rule for `id` that differs from it stays: the file
/// changed after the confirmation.
///
/// # Errors
///
/// A file that is not read or does not parse, a rule for `id` that differs
/// from `confirmed`, or a write that fails, naming the path.
pub fn remove_store_rule(
    path: &Path,
    id: &str,
    confirmed: &boxes::core::bep::StoreRuleConfig,
) -> Result<Option<ConfigSnapshot>, anyhow::Error> {
    let file = write_target(path)?;
    let before = match std::fs::read(&file) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => anyhow::bail!("read `{}`: {e}", path.display()),
    };
    let text = std::str::from_utf8(&before)
        .map_err(|e| anyhow::anyhow!("parse `{}`: {e}", path.display()))?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| anyhow::anyhow!("parse `{}`: {e}", path.display()))?;
    let key = boxes::core::bep::STORE_RULES_TABLE;
    let Some(table) = doc
        .get_mut(key)
        .and_then(toml_edit::Item::as_table_like_mut)
    else {
        return Ok(None);
    };
    if !table.contains_key(id) {
        return Ok(None);
    }
    let current = toml::from_str::<toml::Table>(text)
        .ok()
        .and_then(|doc| doc.get(key)?.get(id).cloned())
        .and_then(|rule| rule.try_into::<boxes::core::bep::StoreRuleConfig>().ok());
    if current.as_ref() != Some(confirmed) {
        anyhow::bail!(
            "the rule for {id} in `{}` changed after you confirmed its removal. Run the \
             command again to see the rule it holds now",
            path.display()
        );
    }
    table.remove(id);
    if table.is_empty() {
        doc.remove(key);
    }
    let written = doc.to_string().into_bytes();
    write_config_bytes(&file, &written)?;
    Ok(Some(ConfigSnapshot {
        file,
        before: Some(before),
        written,
    }))
}

/// The lines of the `[secret-store-rules.<id>]` section for `rule`, as the
/// person adds them to a client file that `min` cannot write (CFW-004). A rule
/// holds the authorities and the injection form of an item and never its value
/// (CFW-005).
#[must_use]
pub fn store_rule_lines(id: &str, rule: &boxes::core::bep::StoreRuleConfig) -> Vec<String> {
    let mut rules = toml_edit::Table::new();
    rules.set_implicit(true);
    rules.insert(id, toml_edit::Item::Table(store_rule_table(rule)));
    let mut doc = toml_edit::DocumentMut::new();
    doc.insert(
        boxes::core::bep::STORE_RULES_TABLE,
        toml_edit::Item::Table(rules),
    );
    doc.to_string().lines().map(str::to_owned).collect()
}

/// `rule` as a TOML table, with the fields in the order the docs show.
fn store_rule_table(rule: &boxes::core::bep::StoreRuleConfig) -> toml_edit::Table {
    let mut table = toml_edit::Table::new();
    if let Some(store) = &rule.store {
        table.insert("store", toml_edit::value(store.as_str()));
    }
    let authorities: toml_edit::Array = rule.authorities.iter().map(String::as_str).collect();
    table.insert("authorities", toml_edit::value(authorities));
    for (key, field) in [
        ("header", &rule.header),
        ("prefix", &rule.prefix),
        ("basic_auth", &rule.basic_auth),
    ] {
        if let Some(text) = field {
            table.insert(key, toml_edit::value(text.as_str()));
        }
    }
    if let Some(action) = rule.action {
        let action = match action {
            StoreAction::Allow => "allow",
            StoreAction::Ask => "ask",
            StoreAction::Deny => "deny",
        };
        table.insert("action", toml_edit::value(action));
    }
    table
}

/// Put the file that `snapshot` names back as it was before the write: its
/// old bytes, or no file when there was none. A file that changed after the
/// write stays as it is, so no other edit is lost.
///
/// # Errors
///
/// A file that changed after the write, or a read, write or remove that
/// fails, naming the path.
pub fn restore_config(snapshot: &ConfigSnapshot) -> Result<(), anyhow::Error> {
    let path = &snapshot.file;
    let now = match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => anyhow::bail!("read `{}`: {e}", path.display()),
    };
    if now.as_deref() != Some(snapshot.written.as_slice()) {
        anyhow::bail!(
            "`{}` changed after min secret changed the rule, so it was left as it is",
            path.display()
        );
    }
    match &snapshot.before {
        Some(bytes) => write_config_bytes(path, bytes),
        None => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => anyhow::bail!("remove `{}`: {e}", path.display()),
        },
    }
}

/// Replace the client file at `path` with `bytes` by the one rule for client
/// files ([`crate::client_file::replace`]). The error holds a
/// [`crate::client_file::WriteError`], so a caller tells a file `min` cannot
/// replace from a write that failed.
fn write_config_bytes(path: &Path, bytes: &[u8]) -> Result<(), anyhow::Error> {
    crate::client_file::replace(path, bytes).map_err(anyhow::Error::new)
}

/// The hosts of every deep module, for [`store_deny_set`].
#[must_use]
pub fn store_module_hosts() -> Vec<&'static str> {
    bep::module::GITHUB
        .hosts
        .iter()
        .map(|authority| authority.host)
        .collect()
}

/// What a store rule or a store reference can never name (BEP-034), over
/// the module hosts [`store_module_hosts`] gives. Reading the
/// configuration and creating a box judge against this one set.
#[must_use]
pub fn store_deny_set<'a>(module_hosts: &'a [&'a str]) -> StoreDenySet<'a> {
    StoreDenySet {
        module_hosts,
        infrastructure: bep::ca::DENY_SET,
        sign_in_items: &[bep::signin::SERVICE, bep::signin::META_SERVICE],
    }
}

/// Read the user policy from `<config>/minimal/user_policy.toml`.
/// A missing file returns [`UserPolicy::empty`] — a fresh install
/// activates fine without needing the file to exist.
///
/// [`UserPolicy::empty`]: boxes::core::policy::UserPolicy::empty
pub fn read_user_policy(
    global: &GlobalArgs,
) -> Result<boxes::core::policy::UserPolicy, anyhow::Error> {
    boxes::core::policy::read_user_policy_or_default(&user_policy_path(global))
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Absolute path to `user_policy.toml` under the resolved config
/// dir. Exposed separately so callers that need to save (not just
/// read) — e.g. after an interactive prompt appends a rule — can
/// reuse the same resolution.
pub fn user_policy_path(global: &GlobalArgs) -> PathBuf {
    resolve_minimal_config_dir(global).join("user_policy.toml")
}

/// The organization-level client configuration. An administrator writes it,
/// and it applies to every user of this machine.
pub use boxes::client::config::ORGANIZATION_CONFIG_PATH;

/// Whether the user or the organization client configuration sets
/// `[secrets] acknowledge_full_breadth_unenrolled = true` (BEP-057).
/// A missing file sets nothing. A project file is never read here.
///
/// # Errors
///
/// A file that exists but is not read or does not parse, naming its path.
pub fn full_breadth_acknowledged(global: &GlobalArgs) -> Result<bool, anyhow::Error> {
    let user = resolve_minimal_config_dir(global).join("config.toml");
    acknowledged_in(&[user, PathBuf::from(ORGANIZATION_CONFIG_PATH)])
}

/// Whether any of `paths` sets the acknowledgement. The first file that
/// sets it decides.
///
/// # Errors
///
/// A file that exists but is not read or does not parse, naming its path.
pub fn acknowledged_in(paths: &[PathBuf]) -> Result<bool, anyhow::Error> {
    for path in paths {
        let (config, _) = read_config_parts(path)?;
        if config.secrets.acknowledge_full_breadth_unenrolled {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The `trusted_cas` items of the organization and the user client
/// configuration, the organization's first, each as a table with its one
/// source, for [`mfile::expand::Layers::client_trusted_cas`]. Both lists
/// apply: they add up. A relative `file` is made absolute against the
/// directory of the `config.toml` that names it. A missing file names
/// none.
///
/// Only `trusted_cas` is read, so a fault in another section of either
/// file leaves the create to the read that needs that section.
///
/// # Errors
///
/// A file that exists but is not read or does not parse, or whose
/// `trusted_cas` is not valid, naming its path.
pub fn client_trusted_cas(global: &GlobalArgs) -> Result<Vec<toml::Value>, anyhow::Error> {
    trusted_cas_in(&[
        PathBuf::from(ORGANIZATION_CONFIG_PATH),
        user_config_path(global),
    ])
}

/// A client `config.toml` that does not parse, or whose `trusted_cas` is
/// not valid. A create that reads it ends with exit 3, the code for invalid
/// configuration. Its source is the read's error.
#[derive(Debug)]
pub struct TrustedCasConfigInvalid(pub boxes::client::config::ConfigError);

impl std::fmt::Display for TrustedCasConfigInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the client configuration's `trusted_cas` is not valid")
    }
}

impl std::error::Error for TrustedCasConfigInvalid {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// The `trusted_cas` items of each of `paths`, in order, as
/// [`client_trusted_cas`] reads them.
///
/// # Errors
///
/// A file that exists but is not read or does not parse, or whose
/// `trusted_cas` is not valid, naming its path.
pub fn trusted_cas_in(paths: &[PathBuf]) -> Result<Vec<toml::Value>, anyhow::Error> {
    use boxes::client::config::ConfigError;
    let mut items = Vec::new();
    for path in paths {
        let read = boxes::client::config::read_trusted_cas(path).map_err(|e| match e {
            ConfigError::Io { .. } => anyhow::Error::new(e),
            invalid => anyhow::Error::new(TrustedCasConfigInvalid(invalid)),
        })?;
        let dir = path.parent().unwrap_or_else(|| Path::new("/"));
        for mut item in read {
            // `~` alone and `~/...` name the home directory. Any other
            // name, `~certs` included, is relative to the file.
            if let Some(file) = &item.file
                && !(file == "~" || file.starts_with("~/"))
                && Path::new(file).is_relative()
            {
                item.file = Some(dir.join(file).to_string_lossy().into_owned());
            }
            items.push(item.to_value());
        }
    }
    tracing::debug!(
        trusted_cas = items.len(),
        "read the client configuration's trusted_cas"
    );
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The organization's and the user's `trusted_cas` add up, the
    /// organization's first, and a relative `file` is relative to the
    /// directory of the config.toml that names it.
    #[test]
    fn trusted_cas_read_from_both_files_with_relative_files_made_absolute() {
        let dir = tempfile::tempdir().expect("tempdir");
        let org = dir.path().join("org").join("config.toml");
        let user = dir.path().join("user").join("config.toml");
        std::fs::create_dir_all(org.parent().unwrap()).unwrap();
        std::fs::create_dir_all(user.parent().unwrap()).unwrap();
        std::fs::write(
            &org,
            "trusted_cas = [{ keychain = \"Corp Root\" }, { file = \"certs/ca.pem\" }, \
             { file = \"~certs/ca.pem\" }]\n",
        )
        .unwrap();
        std::fs::write(
            &user,
            "trusted_cas = [{ file = \"/abs/ca.pem\" }, { file = \"~/ca.pem\" }, { pem = \"x\" }]\n",
        )
        .unwrap();
        let missing = dir.path().join("none").join("config.toml");
        let items = trusted_cas_in(&[org.clone(), user, missing]).expect("reads");
        let files: Vec<Option<&str>> = items
            .iter()
            .map(|item| item.get("file").and_then(toml::Value::as_str))
            .collect();
        // `~certs` is a name in the file's directory, not the home
        // directory.
        let relative = org.parent().unwrap().join("certs/ca.pem");
        let tilde_named = org.parent().unwrap().join("~certs/ca.pem");
        assert_eq!(
            files,
            [
                None,
                relative.to_str(),
                tilde_named.to_str(),
                Some("/abs/ca.pem"),
                Some("~/ca.pem"),
                None
            ]
        );
        assert_eq!(
            items[0].get("keychain").and_then(toml::Value::as_str),
            Some("Corp Root")
        );
        assert_eq!(items[5].get("pem").and_then(toml::Value::as_str), Some("x"));

        // An item with two sources fails the read, naming the file, as an
        // invalid configuration.
        std::fs::write(&org, "trusted_cas = [{ file = \"a\", pem = \"b\" }]\n").unwrap();
        let err = trusted_cas_in(std::slice::from_ref(&org)).unwrap_err();
        assert!(format!("{err:#}").contains("trusted_cas"), "{err:#}");
        assert!(
            err.downcast_ref::<TrustedCasConfigInvalid>().is_some(),
            "{err:#}"
        );
    }

    /// BEP-057: the `[secrets]` table the refusal text names parses through
    /// the client configuration reader, so `min session` still starts, and
    /// the acknowledgement reads as set.
    #[test]
    fn secrets_table_reads_through_client_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_dir = dir.path().join("minimal");
        std::fs::create_dir_all(&config_dir).expect("mkdir");
        std::fs::write(
            config_dir.join("config.toml"),
            "[secrets]\nacknowledge_full_breadth_unenrolled = true\n",
        )
        .expect("write config.toml");
        let global = GlobalArgs {
            config_dir: Some(dir.path().to_path_buf()),
            ..GlobalArgs::default()
        };
        let config = read_client_config(&global).expect("config.toml parses");
        assert!(config.secrets.acknowledge_full_breadth_unenrolled);
        assert!(full_breadth_acknowledged(&global).expect("reads"));
    }

    /// BEP-034: a `[secret-store-rules]` table reads through the client
    /// configuration, and a rule aimed at a GitHub host or the Host header
    /// is refused by name on stderr and left out.
    #[test]
    fn store_rules_read_through_client_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[secrets]\nacknowledge_full_breadth_unenrolled = true\n\n\
             [secret-store-rules.claude]\nauthorities = [\"api.anthropic.com\"]\n\
             header = \"Authorization\"\nprefix = \"Bearer \"\n\n\
             [secret-store-rules.gh]\nauthorities = [\"api.github.com\"]\nheader = \"Authorization\"\n\n\
             [secret-store-rules.host]\nauthorities = [\"example.com\"]\nheader = \"Host\"\n\n\
             [secret-store-rules.internal]\nauthorities = [\"host.min.internal\"]\nheader = \"X-Key\"\n",
        )
        .expect("write config.toml");
        let (config, rules) = read_config_parts(&path).expect("config.toml parses");
        assert!(config.secrets.acknowledge_full_breadth_unenrolled);
        assert!(acknowledged_in(std::slice::from_ref(&path)).expect("reads"));
        let mut out = Vec::new();
        let accepted = refuse_store_rules(rules, &path, &mut out);
        assert_eq!(accepted.keys().collect::<Vec<_>>(), ["claude"]);
        let out = String::from_utf8(out).expect("utf-8");
        let file = path.display();
        assert_eq!(
            out,
            format!(
                "The secret-store rule gh in {file} names api.github.com, which a secret can \
                 never be sent to. Remove or change the rule.\n\
                 The secret-store rule host in {file} names the header Host, which a secret can \
                 never be sent to. Remove or change the rule.\n\
                 The secret-store rule internal in {file} names host.min.internal, which is \
                 under min.internal. A secret can never be sent to min.internal or a name \
                 under it. Remove or change the rule.\n"
            )
        );
    }

    /// A config.toml that holds `[secret-store-rules]` still parses through
    /// the reader the attach path uses, which keeps the rules in `Config`.
    #[test]
    fn store_rules_parse_through_attach_reader() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[secret-store-rules.claude]\nauthorities = [\"api.anthropic.com\"]\n\
             header = \"Authorization\"\n",
        )
        .expect("write config.toml");
        let config = boxes::client::config::read_config_or_default(&path).expect("parses");
        assert_eq!(
            config.secret_store_rules.keys().collect::<Vec<_>>(),
            ["claude"]
        );
        let (config, rules) = read_config_parts(&path).expect("parses");
        assert!(config.secret_store_rules.is_empty());
        assert_eq!(rules.keys().collect::<Vec<_>>(), ["claude"]);
    }

    fn sample_rule() -> boxes::core::bep::StoreRuleConfig {
        boxes::core::bep::StoreRuleConfig {
            store: None,
            authorities: vec!["api.example.com".to_owned()],
            header: Some("x-api-key".to_owned()),
            prefix: None,
            basic_auth: None,
            action: None,
        }
    }

    /// BEP-079: the write and the restore go through a symlinked
    /// `config.toml` to its target, and the link stays a link.
    #[cfg(unix)]
    #[test]
    fn secret_set_partial_failure_restores_both_through_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.toml");
        let link = dir.path().join("config.toml");
        std::fs::write(&real, "# mine\n").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let snapshot = write_store_rule(&link, "claude", &sample_rule()).unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::read_to_string(&real)
                .unwrap()
                .contains("[secret-store-rules.claude]")
        );
        restore_config(&snapshot).unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "# mine\n");
    }

    // A user configuration that is the organization's file, by a symlink
    // or by its own path, is never written; an ordinary symlink is.
    #[test]
    fn write_target_refuses_the_organization_file() {
        let dir = tempfile::tempdir().unwrap();
        let organization = dir.path().join("org.toml");
        std::fs::write(&organization, "# org\n").unwrap();
        let link = dir.path().join("config.toml");
        std::os::unix::fs::symlink(&organization, &link).unwrap();
        for path in [&link, &organization] {
            let err = write_target_outside(path, &organization).expect_err("refused");
            assert!(
                format!("{err:#}").contains("organization configuration"),
                "{err:#}"
            );
        }
        let mine = dir.path().join("mine.toml");
        std::fs::write(&mine, "# mine\n").unwrap();
        let other = dir.path().join("other-link.toml");
        std::os::unix::fs::symlink(&mine, &other).unwrap();
        assert_eq!(
            write_target_outside(&other, &organization).unwrap(),
            std::fs::canonicalize(&mine).unwrap()
        );
        assert_eq!(std::fs::read_to_string(&organization).unwrap(), "# org\n");

        // A user directory that links to the organization's directory, with
        // no organization file yet, is refused before the file is created;
        // a missing file in a directory of the user's own is not.
        let org_dir = dir.path().join("etc-minimal");
        std::fs::create_dir(&org_dir).unwrap();
        let user_dir = dir.path().join("user-minimal");
        std::os::unix::fs::symlink(&org_dir, &user_dir).unwrap();
        let err = write_target_outside(&user_dir.join("config.toml"), &org_dir.join("config.toml"))
            .expect_err("refused");
        assert!(
            format!("{err:#}").contains("organization configuration"),
            "{err:#}"
        );
        assert!(!org_dir.join("config.toml").exists());
        let own = dir.path().join("own");
        std::fs::create_dir(&own).unwrap();
        assert!(
            write_target_outside(&own.join("config.toml"), &org_dir.join("config.toml")).is_ok()
        );
    }

    // #3983: a path that reaches the organization file through a directory
    // that does not exist yet and `..` is refused. The write creates the
    // missing directory, so the path would land on the organization file.
    // A symlink reached after the `..` counts too, and a missing directory
    // of the user's own is still allowed.
    #[test]
    fn write_target_refuses_the_organization_file_through_a_missing_directory() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        let org_dir = etc.join("minimal");
        std::fs::create_dir_all(&org_dir).unwrap();
        let organization = org_dir.join("config.toml");
        std::fs::write(&organization, "# org\n").unwrap();
        let through_missing = org_dir
            .join("not-created")
            .join("..")
            .join("..")
            .join("minimal")
            .join("config.toml");
        let deeper = org_dir
            .join("a")
            .join("b")
            .join("..")
            .join("..")
            .join("config.toml");
        let link = dir.path().join("org-link");
        std::os::unix::fs::symlink(&org_dir, &link).unwrap();
        let missing_then_link = dir
            .path()
            .join("not-created")
            .join("..")
            .join("org-link")
            .join("config.toml");
        // A symlink followed by `..`: the kernel follows the link first, so
        // `link-to-child/..` is the organization directory, not `dir`.
        let child = org_dir.join("child");
        std::fs::create_dir(&child).unwrap();
        let link_to_child = dir.path().join("link-to-child");
        std::os::unix::fs::symlink(&child, &link_to_child).unwrap();
        let link_then_up = dir
            .path()
            .join("not-created")
            .join("..")
            .join("link-to-child")
            .join("..")
            .join("config.toml");
        for path in [&through_missing, &deeper, &missing_then_link, &link_then_up] {
            let err = write_target_outside(path, &organization).expect_err("refused");
            assert!(
                format!("{err:#}").contains("organization configuration"),
                "{}: {err:#}",
                path.display()
            );
        }
        assert!(!org_dir.join("not-created").exists());
        // A relative path from the working directory: a missing first
        // directory, then one `..` for it and one for each component of the
        // working directory below the root, then the organization file's
        // own components. The test does not change the working directory.
        let cwd = std::env::current_dir().unwrap();
        let depth = cwd
            .components()
            .filter(|part| matches!(part, std::path::Component::Normal(_)))
            .count();
        let mut relative = PathBuf::from("not-created").join("..");
        for _ in 0..depth {
            relative.push("..");
        }
        for part in organization.components() {
            if let std::path::Component::Normal(name) = part {
                relative.push(name);
            }
        }
        assert!(relative.is_relative());
        let err = write_target_outside(&relative, &organization).expect_err("refused");
        assert!(
            format!("{err:#}").contains("organization configuration"),
            "{}: {err:#}",
            relative.display()
        );
        // A path whose full path cannot be worked out is refused, naming
        // --config-dir: `std::path::absolute` refuses an empty path.
        let err = write_target_outside(Path::new(""), &organization).expect_err("refused");
        let text = format!("{err:#}");
        assert!(
            text.starts_with(
                "min secret refused to write ``: its full path could not be worked out ("
            ) && text.ends_with(&format!(
                "), so min cannot tell whether it is the organization configuration {}. \
                     Run the command again with --config-dir set to a full path",
                organization.display()
            )),
            "{text}"
        );
        let own = dir.path().join("home").join("not-yet").join("config.toml");
        assert!(write_target_outside(&own, &organization).is_ok());
        // A path the resolver cannot settle within its passes is refused:
        // the guard does not compare a half-resolved path.
        let err = write_target_outside_within(&own, &organization, 0).expect_err("refused");
        assert_eq!(
            format!("{err:#}"),
            format!(
                "min secret refused to write `{}`: min could not work out where that path \
                 leads, so it cannot tell whether it is the organization configuration {}. Run \
                 the command again with --config-dir set to a full path with no `..` in it",
                own.display(),
                organization.display()
            )
        );
        assert_eq!(std::fs::read_to_string(&organization).unwrap(), "# org\n");
    }

    // `min secret rm`: the last rule goes with its table, other settings
    // stay, and a file or rule that is not there changes nothing.
    #[test]
    fn remove_store_rule_keeps_other_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let rule = boxes::core::bep::StoreRuleConfig {
            store: None,
            authorities: vec!["api.anthropic.com".into()],
            header: Some("x-api-key".into()),
            prefix: None,
            basic_auth: None,
            action: None,
        };
        assert!(remove_store_rule(&path, "claude", &rule).unwrap().is_none());
        assert!(!path.exists());
        let text = "provider = \"local\"\n\n[secret-store-rules.claude]\n\
                    authorities = [\"api.anthropic.com\"]\nheader = \"x-api-key\"\n";
        std::fs::write(&path, text).unwrap();
        assert!(remove_store_rule(&path, "other", &rule).unwrap().is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        let snapshot = remove_store_rule(&path, "claude", &rule)
            .unwrap()
            .expect("removed");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "provider = \"local\"\n"
        );
        restore_config(&snapshot).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    // BEP-053: a rule that changed after the confirmation stays, and the
    // file is not written.
    #[test]
    fn remove_store_rule_keeps_a_rule_changed_after_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let confirmed = boxes::core::bep::StoreRuleConfig {
            store: None,
            authorities: vec!["api.anthropic.com".into()],
            header: Some("x-api-key".into()),
            prefix: None,
            basic_auth: None,
            action: None,
        };
        let text = "[secret-store-rules.claude]\nstore = \"1password\"\n\
                    authorities = [\"api.anthropic.com\"]\nheader = \"x-api-key\"\n";
        std::fs::write(&path, text).unwrap();
        let err = remove_store_rule(&path, "claude", &confirmed).expect_err("changed");
        assert!(format!("{err:#}").contains("changed after you confirmed its removal"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    /// BEP-079: an edit made after the rule write is not lost by the
    /// restore. The restore refuses and names the file.
    #[test]
    fn secret_set_partial_failure_restores_both_keeps_later_edit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "# mine\n").unwrap();
        let snapshot = write_store_rule(&path, "claude", &sample_rule()).unwrap();
        std::fs::write(&path, "# edited\n").unwrap();
        let err = restore_config(&snapshot).expect_err("the file changed");
        assert!(format!("{err:#}").contains("changed after min secret changed the rule"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "# edited\n");
    }
}
