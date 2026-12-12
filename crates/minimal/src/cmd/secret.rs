//! `min secret set | list | rm`: secrets in the host's native store, by
//! identifier (BEP-050 to BEP-053).
//!
//! `set` reads the value from the terminal or from standard input, never
//! from an argument or an environment variable, and prints only the
//! identifier. On macOS the item's access control lets the proxy binary read
//! it without a prompt (BEP-051, `bep::store`). On Linux the store is Secret
//! Service, where every program of the user reads the item, so no proxy path
//! is checked or shown. `list` prints metadata and no
//! value. Each `set` and `rm` logs one info line with the store and the
//! identifier, never the value.

use std::io::{IsTerminal as _, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use bep::store::{HostStore, NATIVE_STORE, ProxyLookupError, SecretStore, StoreError, valid_id};
use boxes::core::bep::{StoreAction, StoreRuleConfig, StoreRuleRefusal, StoreRules};
use boxes::core::services::{self, ServiceSecret};
use zeroize::Zeroizing;

use crate::{GlobalArgs, SecretListArgs, SecretRmArgs, SecretSetArgs};

/// The refusal of a value given on the command line. The task pins this
/// text (BEP-050).
pub(crate) const VALUE_ARGUMENT_REFUSED: &str = "min secret set reads the value from the terminal or standard input, never from an argument or an environment flag.";

/// Where `set` reads the value from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ValueSource {
    /// Standard input is a terminal: prompt, with no echo.
    Terminal,
    /// Standard input is a pipe or a file.
    Stdin,
    /// Standard input is closed, or is `/dev/null`.
    Absent,
    /// Standard input is a terminal, and `--no-input` forbids the prompt.
    NoInput,
}

/// The source of the value for this process.
fn detect_source() -> ValueSource {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return ValueSource::Terminal;
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        let Ok(fd) = stdin.as_fd().try_clone_to_owned() else {
            return ValueSource::Absent;
        };
        let Ok(meta) = std::fs::File::from(fd).metadata() else {
            return ValueSource::Absent;
        };
        if meta.file_type().is_char_device()
            && std::fs::metadata("/dev/null").is_ok_and(|null| null.rdev() == meta.rdev())
        {
            return ValueSource::Absent;
        }
    }
    ValueSource::Stdin
}

/// The source `set` uses. Review finding 4369552000: with `--no-input`, a
/// terminal on standard input is not a source, and `run_set` refuses it
/// before any prompt. Piped standard input still answers.
fn value_source(no_input: bool, detected: ValueSource) -> ValueSource {
    if no_input && detected == ValueSource::Terminal {
        ValueSource::NoInput
    } else {
        detected
    }
}

/// The proxy binary that the item's access control names.
fn proxy_path() -> anyhow::Result<PathBuf> {
    resolve_proxy(
        std::env::var_os(bep::store::PROXY_BIN_ENV).as_deref(),
        std::env::var_os("PATH").as_deref(),
    )
}

/// The proxy that the running `minvmd` starts, by the shared rule
/// [`bep::store::proxy_binary_on_path`]: the variable's path when it is set
/// and not empty, else `bep` beside the first `minvmd` on `path`.
/// `autospawn` starts `minvmd` with `Command::new("minvmd")`, which finds
/// it on `PATH` in the same way. The `minvmd` that autospawn starts gets
/// this process's environment, so it reads the same variable.
///
/// A relative variable is refused, and `PATH` gives only absolute paths.
/// A path that exists comes back canonical. A path that does not exist
/// comes back as is, and `run_set` refuses it.
///
/// The error text names no command. `set` and `list` each add their own.
pub(crate) fn resolve_proxy(
    env: Option<&std::ffi::OsStr>,
    path: Option<&std::ffi::OsStr>,
) -> anyhow::Result<PathBuf> {
    match bep::store::proxy_binary_on_path(env, path) {
        Ok(proxy) => Ok(proxy),
        Err(ProxyLookupError::RelativeEnv(env)) => bail!(
            "{var} is the relative path {}. \
             Set {var} to the absolute path of the `bep` program, and run the command again.",
            env.display(),
            var = bep::store::PROXY_BIN_ENV
        ),
        Err(ProxyLookupError::NoMinvmd) => bail!(
            "no `minvmd` program is on PATH, \
             and `min secret` looks for the `bep` program beside it. \
             Put `minvmd` on PATH, or set {} to the path of the `bep` program, and run the command again.",
            bep::store::PROXY_BIN_ENV
        ),
    }
}

/// `min secret set`.
pub fn cmd_secret_set(global: &GlobalArgs, args: SecretSetArgs) -> anyhow::Result<()> {
    // The refusals that need no store run first, so a value typed on the
    // command line is refused before anything else happens.
    refuse_set_args(&args)?;
    let source = value_source(global.no_input, detect_source());
    let proxy = set_proxy(&HostStore, proxy_path)?;
    let path = crate::config::user_config_path(global);
    let id = args.id.clone();
    let control = crate::mint::control_path();
    let mut confirm = |change: &str| confirm_rule_change(&id, change);
    let mut ask = |question: &str| confirm_store_anyway(&id, question);
    run_set_with_rule(
        &HostStore,
        &args,
        &proxy,
        source,
        &mut || read_terminal(&args.id),
        &mut std::io::stdin().lock(),
        &mut std::io::stdout().lock(),
        Some(RuleTarget {
            path: &path,
            confirm: &mut confirm,
            notice: &mut std::io::stderr(),
            control: control.as_deref(),
            organization: Path::new(crate::config::ORGANIZATION_CONFIG_PATH),
            ask: &mut ask,
        }),
    )
}

/// Show `change` on stderr and ask on the terminal whether to replace the
/// rule for `id`. The answer defaults to no.
fn confirm_rule_change(id: &str, change: &str) -> anyhow::Result<bool> {
    eprintln!("{change}");
    inquire::Confirm::new(&format!("Replace the rule for {id}?"))
        .with_default(false)
        .prompt()
        .context("min secret set did not read the answer from the terminal")
}

/// Show `question` on stderr and ask on the terminal whether to store the
/// item `id` without its rule. The answer defaults to no.
fn confirm_store_anyway(id: &str, question: &str) -> anyhow::Result<bool> {
    eprintln!("{question}");
    inquire::Confirm::new(&format!("Store {id} anyway?"))
        .with_default(false)
        .prompt()
        .context("min secret set did not read the answer from the terminal")
}

/// The proxy path for `set`, after the store check. Review finding
/// 4369647104: a host with no store refuses with the store message, and
/// never sends the person to put `minvmd` on PATH first.
fn set_proxy(
    store: &dyn SecretStore,
    resolve: impl FnOnce() -> anyhow::Result<PathBuf>,
) -> anyhow::Result<PathBuf> {
    store
        .check_available()
        .context("min secret set did not read the value")?;
    if !store.binds_program() {
        return Ok(PathBuf::new());
    }
    resolve().context("min secret set did not read the value")
}

/// Prompt on the terminal, with no echo.
///
/// The cursor waits after the prompt and nothing is drawn while the value is
/// typed. After Return the line shows a random number of `*`, so the screen
/// does not tell the value's length. Ctrl-C, Ctrl-D on an empty line and Esc
/// cancel.
fn read_terminal(id: &str) -> anyhow::Result<Zeroizing<String>> {
    let mut stderr = std::io::stderr();
    write!(stderr, "▸ Value for {id}: ").context(TERMINAL_READ_FAILED)?;
    stderr.flush().context(TERMINAL_READ_FAILED)?;
    let value = {
        crossterm::terminal::enable_raw_mode().context(TERMINAL_READ_FAILED)?;
        let _restore = RawModeGuard;
        let mut value = Zeroizing::new(String::with_capacity(VALUE_CAPACITY));
        loop {
            let event = crossterm::event::read().context(TERMINAL_READ_FAILED)?;
            let crossterm::event::Event::Key(key) = event else {
                continue;
            };
            match hidden_key(&mut value, key) {
                HiddenStep::More => {}
                HiddenStep::Done => break Ok(value),
                HiddenStep::Cancel => break Err(()),
            }
        }
    };
    match value {
        Ok(value) => {
            writeln!(stderr, "{}", "*".repeat(mask_len())).context(TERMINAL_READ_FAILED)?;
            Ok(value)
        }
        Err(()) => {
            writeln!(stderr).context(TERMINAL_READ_FAILED)?;
            bail!("min secret set stopped: the value was not entered, and nothing was stored.")
        }
    }
}

/// The context of a terminal read that failed.
const TERMINAL_READ_FAILED: &str = "min secret set did not read the value from the terminal";

/// Leaves raw mode when the read ends, however it ends.
struct RawModeGuard;

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

/// What a key does to a hidden read.
#[derive(Debug, PartialEq, Eq)]
enum HiddenStep {
    /// Keep reading.
    More,
    /// Return the value.
    Done,
    /// Stop without a value.
    Cancel,
}

/// Apply one key to the value being typed.
fn hidden_key(value: &mut Zeroizing<String>, key: crossterm::event::KeyEvent) -> HiddenStep {
    use crossterm::event::{KeyCode, KeyEventKind, KeyModifiers};
    if key.kind == KeyEventKind::Release {
        return HiddenStep::More;
    }
    let control = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Enter => HiddenStep::Done,
        KeyCode::Esc => HiddenStep::Cancel,
        KeyCode::Char('c') if control => HiddenStep::Cancel,
        KeyCode::Char('d') if control && value.is_empty() => HiddenStep::Cancel,
        KeyCode::Char('u') if control => {
            value.clear();
            HiddenStep::More
        }
        KeyCode::Char(_) if control => HiddenStep::More,
        KeyCode::Char(c) => {
            // `String` frees its old buffer unzeroed when it grows, so grow
            // it here: the old `Zeroizing` buffer is wiped when replaced.
            if value.len() + c.len_utf8() > value.capacity() {
                let mut grown = Zeroizing::new(String::with_capacity(
                    (value.capacity() * 2).max(VALUE_CAPACITY),
                ));
                grown.push_str(value);
                *value = grown;
            }
            value.push(c);
            HiddenStep::More
        }
        KeyCode::Backspace => {
            value.pop();
            HiddenStep::More
        }
        _ => HiddenStep::More,
    }
}

/// The number of `*` shown for an entered value: 8 to 16, drawn at random
/// and unrelated to its length.
fn mask_len() -> usize {
    let mut byte = [0u8; 1];
    // A failed draw shows the shortest mask, which still says nothing of the
    // value.
    let _ = getrandom::fill(&mut byte);
    MASK_MIN + usize::from(byte[0]) % (MASK_MAX - MASK_MIN + 1)
}

/// The bytes a typed value starts with room for. Most values fit, so the
/// buffer holding them is never copied.
const VALUE_CAPACITY: usize = 512;

/// The shortest mask.
const MASK_MIN: usize = 8;
/// The longest mask.
const MASK_MAX: usize = 16;

/// The refusals of `set` that come from its arguments alone.
fn refuse_set_args(args: &SecretSetArgs) -> anyhow::Result<()> {
    if args.value.is_some() || args.env.is_some() {
        bail!("{VALUE_ARGUMENT_REFUSED}");
    }
    check_id(SET, &args.id)?;
    // A library name with rule flags, a sign-in and a service with no
    // secret are refused first, with what the library holds.
    requested_rule(args)?;
    if services::service(&args.id).is_some()
        && let Some(store) = args.store.as_deref().filter(|s| *s != NATIVE_STORE)
    {
        // A service resolves to the item of the native store whose
        // identifier is its name (BEP-103), so a rule in another store is
        // one that no box uses.
        bail!(
            "min secret set refused --store {store} for {name}: a service of the library \
             resolves to an item of the host's own store, `{NATIVE_STORE}`. Run \
             `min secret set {name}` without --store.",
            name = args.id
        );
    }
    check_store(SET, args.store.as_deref())?;
    Ok(())
}

/// A secret named for a service of the library, with flags that write a
/// rule of its own. The library sets that name's rule, so the command ends
/// with exit 3, as other refused configuration does.
#[derive(Debug)]
pub struct SecretRuleConflict {
    /// The refusal, with the name, the flags and the next step.
    pub message: String,
}

impl SecretRuleConflict {
    /// The exit code `min secret set` ends with on this refusal.
    pub const EXIT_CODE: u8 = 3;
}

impl std::fmt::Display for SecretRuleConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SecretRuleConflict {}

/// The rule `set` writes for `args`, or `None` when it writes none. A name
/// of the Service Library gets that service's rule. Any other name gets the
/// rule its flags give, or none when no rule flag is given. No flag sets a
/// consent `action` or a `store`, so the rule carries neither (BEP-079).
/// `plan_rule` keeps those of a current rule.
///
/// # Errors
///
/// [`SecretRuleConflict`] for a library name with rule flags, and
/// [`service_rule`]'s refusals for a sign-in or a service with no secret.
fn requested_rule(args: &SecretSetArgs) -> anyhow::Result<Option<StoreRuleConfig>> {
    let flags: Vec<&str> = [
        (!args.authority.is_empty(), "--authority"),
        (args.header.is_some(), "--header"),
        (args.prefix.is_some(), "--prefix"),
        (args.basic_auth.is_some(), "--basic-auth"),
    ]
    .into_iter()
    .filter_map(|(given, flag)| given.then_some(flag))
    .collect();
    if let Some(entry) = services::service(&args.id) {
        if !flags.is_empty() {
            return Err(SecretRuleConflict {
                message: format!(
                    "min secret set refused {flags} for {name}: {name} is a service of the \
                     library, which sets its rule. Run `min secret set {name}` without them, \
                     or store your own rule under another name.",
                    flags = flags.join(", "),
                    name = args.id,
                ),
            }
            .into());
        }
        return service_rule(entry).map(Some);
    }
    if flags.is_empty() {
        return Ok(None);
    }
    Ok(Some(StoreRuleConfig {
        store: None,
        authorities: args.authority.clone(),
        header: args.header.clone(),
        prefix: args.prefix.clone(),
        basic_auth: args.basic_auth.clone(),
        action: None,
    }))
}

/// The rule `set` writes for the library service `entry`: a copy of the
/// entry's authorities and injection form, so a later change to the library
/// never widens where a stored value goes (gominimal/arch#209). A service
/// whose secret is a sign-in, and a service with no secret, are refused,
/// before the value is read.
fn service_rule(entry: &services::Service) -> anyhow::Result<StoreRuleConfig> {
    let name = entry.name;
    match entry.secret {
        ServiceSecret::Store {
            authorities,
            header,
            prefix,
        } => Ok(StoreRuleConfig {
            store: None,
            authorities: authorities.iter().map(|a| (*a).to_owned()).collect(),
            header: Some(header.to_owned()),
            prefix: prefix.map(str::to_owned),
            basic_auth: None,
            action: None,
        }),
        ServiceSecret::Module { .. } => bail!(
            "min secret set refused {name}: the secret of {name} is your sign-in, not a stored \
             value. Run `min auth login` to sign in."
        ),
        ServiceSecret::None => bail!(
            "min secret set refused {name}: {name} gives hosts only and has no secret to \
             store. To let a box reach its hosts, add \"{name}\" to network.uses in \
             minimal.toml, or start the box with --allow-service {name}."
        ),
    }
}

/// Refuse `rule` for `id` when the configuration reader would refuse it
/// (BEP-034), naming what it names. Nothing is read or written yet.
fn check_new_rule(id: &str, rule: &StoreRuleConfig, path: &Path) -> anyhow::Result<()> {
    let module_hosts = crate::config::store_module_hosts();
    let deny = crate::config::store_deny_set(&module_hosts);
    let file = path.display().to_string();
    let (_, refused) =
        boxes::core::bep::check_store_rules([(id.to_owned(), rule.clone())].into(), &file, deny);
    let Some(refused) = refused.first() else {
        return Ok(());
    };
    let why = match &refused.reason {
        StoreRuleRefusal::MinimalInfrastructure { host, entry }
            if !host.eq_ignore_ascii_case(entry) =>
        {
            format!(
                "{host} is under {entry}, and a secret can never be sent to {entry} or a name \
                 under it. Run the command again with another --authority."
            )
        }
        StoreRuleRefusal::ModuleHost { host }
        | StoreRuleRefusal::MinimalInfrastructure { host, .. } => {
            format!(
                "a secret can never be sent to {host}. Run the command again with another --authority."
            )
        }
        StoreRuleRefusal::DeniedHeader { header } => format!(
            "a secret can never be sent in the header {header}. Run the command again with another --header."
        ),
        StoreRuleRefusal::SignInItem => format!(
            "the name {id} holds your GitHub sign-in, and only GitHub grants can use it. \
             Run the command again with another name."
        ),
        StoreRuleRefusal::Malformed { field, value } => {
            let (flag, shape) = match *field {
                "authorities" => ("--authority", "a host name or host:port"),
                "header" => ("--header", "an HTTP header name"),
                "basic_auth" => ("--basic-auth", "user or password"),
                _ => ("--prefix", "text without control characters"),
            };
            format!(
                "the {flag} value {value:?} is not {shape}. Run the command again with another {flag}."
            )
        }
        StoreRuleRefusal::Incomplete => "a rule needs at least one --authority, and either \
             --header or --basic-auth. Run the command again with both."
            .to_owned(),
    };
    bail!("min secret set refused the rule for {id}, and stored nothing: {why}")
}

/// Where `set` writes the rule, and how it asks before it replaces one.
pub(crate) struct RuleTarget<'a> {
    /// The user-level client configuration.
    pub path: &'a Path,
    /// Show the change and ask the person at the terminal. `true` replaces
    /// the rule.
    pub confirm: &'a mut dyn FnMut(&str) -> anyhow::Result<bool>,
    /// Where `--yes` says which rule it replaces and what changes, and
    /// where a proxy that did not re-certify its root is reported.
    pub notice: &'a mut dyn Write,
    /// The proxy's control socket, which gets the re-certify request after
    /// the rule is written. `None` asks no proxy.
    pub control: Option<&'a Path>,
    /// The organization configuration. Its rules apply with the user's, so
    /// the rule that applies to an item is read from both (BEP-095).
    pub organization: &'a Path,
    /// Show `question` on the terminal and ask whether to store the item
    /// anyway when the rule cannot be written (BEP-093, BEP-096). `true` is a
    /// yes. The answer defaults to no.
    pub ask: &'a mut dyn FnMut(&str) -> anyhow::Result<bool>,
}

/// The fields of `rule`, one per line, as the change prompt shows them.
fn rule_lines(rule: &StoreRuleConfig) -> String {
    let consent = match rule.action {
        None => "none",
        Some(StoreAction::Allow) => "allow",
        Some(StoreAction::Ask) => "ask",
        Some(StoreAction::Deny) => "deny",
    };
    format!(
        "  authorities: {}\n  injection:   {}\n  consent:     {consent}",
        rule.authorities.join(", "),
        injection(rule)
    )
}

/// The text that shows the current and the new rule for `id`.
fn rule_change(id: &str, path: &Path, current: &StoreRuleConfig, new: &StoreRuleConfig) -> String {
    format!(
        "{path} has a different secret-store rule for {id}.\nCurrent rule:\n{}\nNew rule:\n{}",
        rule_lines(current),
        rule_lines(new),
        path = path.display(),
    )
}

/// The fields that differ from `current` to `new`, as the `--yes` line
/// names them.
fn rule_diff(current: &StoreRuleConfig, new: &StoreRuleConfig) -> String {
    let mut changes = Vec::new();
    if current.authorities != new.authorities {
        changes.push(format!(
            "authorities {} becomes {}",
            current.authorities.join(", "),
            new.authorities.join(", ")
        ));
    }
    let (from, to) = (injection(current), injection(new));
    if from != to {
        changes.push(format!("injection {from} becomes {to}"));
    }
    changes.join(", and ")
}

/// Whether two rules send a value to the same authorities in the same form.
/// The consent `action` and the `store` are not fields of a rule that
/// `set` gives (BEP-079).
fn same_fields(a: &StoreRuleConfig, b: &StoreRuleConfig) -> bool {
    a.authorities == b.authorities
        && a.header == b.header
        && a.prefix == b.prefix
        && a.basic_auth == b.basic_auth
}

/// The rule that applies to the native-store item `id`: the merge of the
/// user and the organization configurations, as `bep serve` reads it.
///
/// # Errors
///
/// A configuration that is not read: the user file, or the organization file
/// when it exists. `None` is a successful read that found no rule for `id`, so
/// nothing is accepted on a guess about a file that was not read.
fn applicable_rule(target: &RuleTarget<'_>, id: &str) -> anyhow::Result<Option<StoreRuleConfig>> {
    let module_hosts = crate::config::store_module_hosts();
    let read = boxes::client::config::read_client_store_rules(
        target.path,
        target.organization,
        crate::config::store_deny_set(&module_hosts),
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "min secret set stored nothing: it did not read the rules that apply to {id}: {e}"
        )
    })?;
    if let Some(e) = &read.organization_error {
        anyhow::bail!(
            "min secret set stored nothing: it did not read the organization rules that apply \
             to {id}: {e}"
        );
    }
    Ok(rule_for(&read.rules, NATIVE_STORE, id).cloned())
}

/// `set` could not write `rule` for `args.id` to the client configuration:
/// `error` says why. Print the lines to add (CFW-004, CFW-007), then decide
/// whether the item is stored without the rule. `Ok` is a go-ahead to store.
///
/// - No rule applies (BEP-093): ask, and `--yes` answers. The item is unused
///   until the person adds the rule (BEP-095).
/// - The rule that applies has the same fields: store, and say so (BEP-095).
/// - The rule that applies has other fields (BEP-096): ask. Only a terminal
///   answers, because the new value would go to the old authorities.
fn store_without_rule(
    args: &SecretSetArgs,
    source: ValueSource,
    target: &mut RuleTarget<'_>,
    rule: &StoreRuleConfig,
    error: crate::client_file::WriteError,
    user_file_has_entry: bool,
) -> anyhow::Result<()> {
    let id = &args.id;
    let path = target.path.display().to_string();
    let applicable = applicable_rule(target, id)?;
    if applicable.as_ref().is_some_and(|a| same_fields(a, rule)) {
        let said = crate::client_file::Report::add(error, Vec::new()).render();
        writeln!(
            target.notice,
            "{said} The rule for {id} that applies already has these fields, so there is nothing to add."
        )?;
        return Ok(());
    }
    let mut report =
        crate::client_file::Report::add(error, crate::config::store_rule_lines(id, rule));
    if user_file_has_entry {
        report = report.replacing(format!("a [secret-store-rules.{id}] section"));
    }
    write!(target.notice, "{}", report.render())?;
    let can_ask = source == ValueSource::Terminal;
    let question = match &applicable {
        None => {
            if args.yes {
                return Ok(());
            }
            if !can_ask {
                bail!(
                    "min secret set stored nothing: it did not write the rule for {id}, and it \
                     cannot ask you whether to store {id} without it. Run the command again \
                     with --yes to store {id} anyway."
                );
            }
            format!(
                "min secret set did not write the rule for {id}. No box uses {id} until you add \
                 the rule."
            )
        }
        Some(existing) => {
            let authorities = existing.authorities.join(", ");
            if !can_ask {
                bail!(
                    "min secret set stored nothing: the rule for {id} that applies sends the \
                     value to {authorities}, and --yes does not answer a question about where a \
                     value goes. Add the lines above to {path}, and run the command again."
                );
            }
            let (have, want) = (injection(existing), injection(rule));
            let form = if have == want {
                String::new()
            } else {
                format!(
                    " It sends the value as {have}, and the rule you gave would send it as {want}."
                )
            };
            format!(
                "min secret set did not write the rule for {id}. The rule that applies sends \
                 the new value of {id} to its own authorities, {authorities}.{form}"
            )
        }
    };
    if !(target.ask)(&question)? {
        bail!(
            "min secret set stored nothing, and {id} is unchanged. Add the lines above to {path}, \
             and run the command again."
        );
    }
    Ok(())
}

/// Decide whether `set` writes a rule for `args.id` to `target`, before
/// the value is read. `None` when the file already holds that rule.
///
/// Review findings 4371881769 and 4371881775: when a rule for the id
/// exists, the new rule keeps its `action` and its `store`, because no
/// flag sets them. A hand-set `deny` or `ask` is never dropped. With
/// `--yes`, one line on `target.notice` names the rule and the change.
fn plan_rule(
    args: &SecretSetArgs,
    mut rule: StoreRuleConfig,
    source: ValueSource,
    target: &mut RuleTarget<'_>,
) -> anyhow::Result<Option<(StoreRuleConfig, Option<String>)>> {
    let id = &args.id;
    check_new_rule(id, &rule, target.path)?;
    let (_, mut rules) = crate::config::read_config_parts(target.path).with_context(|| {
        format!(
            "min secret set stored nothing: it did not read the rules in {}",
            target.path.display()
        )
    })?;
    let current = rules.remove(id);
    // `set` stores an item of the native store. A rule for this name that
    // belongs to another store would keep its `store`, so the rule would stay
    // for the other store's item and the native item would have none.
    if let Some(other) = current
        .as_ref()
        .and_then(|rule| rule.store.as_deref())
        .filter(|store| *store != NATIVE_STORE)
    {
        bail!(
            "min secret set stored nothing: {path} already has a rule for {id} in the store \
             `{other}`, and `set` stores {id} in the host's own store, `{NATIVE_STORE}`. Remove \
             or rename that rule, and run the command again.",
            path = target.path.display()
        );
    }
    if let Some(current) = &current {
        rule.action = current.action;
        rule.store.clone_from(&current.store);
        if *current == rule {
            return Ok(None);
        }
    }
    // CFW-001: the file is tested before anything asks about replacing a rule
    // in it. A file `min` cannot replace is not a failure (CFW-003), and the
    // item can still be stored when the person says so (BEP-093, BEP-096).
    if let Err(unwritable) = crate::client_file::can_replace(target.path) {
        store_without_rule(args, source, target, &rule, unwritable, current.is_some())?;
        return Ok(None);
    }
    let Some(current) = current else {
        return Ok(Some((rule, None)));
    };
    if args.yes {
        let line = format!(
            "min secret set replaces the rule for {id} in {}: {}.",
            target.path.display(),
            rule_diff(&current, &rule)
        );
        return Ok(Some((rule, Some(line))));
    }
    let change = rule_change(id, target.path, &current, &rule);
    if source != ValueSource::Terminal {
        bail!(
            "min secret set stored nothing and changed no rule: \
             it cannot ask you to confirm the new rule.\n{change}\n\
             Run the command again with --yes to replace the rule."
        );
    }
    if !(target.confirm)(&change)? {
        // A library name's rule is the library's, so `set` under that name
        // always writes it. A rule of your own lives under another name.
        if services::service(id).is_some() {
            bail!(
                "min secret set stored nothing, and the rule for {id} is unchanged. \
                 {id} is a service of the library, so `min secret set {id}` always writes the \
                 library's rule. To keep your rule, store the secret under another name."
            );
        }
        bail!(
            "min secret set stored nothing, and the rule for {id} is unchanged. \
             To keep the rule and store the value, run `min secret set {id}` without rule flags."
        );
    }
    Ok(Some((rule, None)))
}

/// The command names that the refusals print.
const SET: &str = "min secret set";
const LIST: &str = "min secret list";
const RM: &str = "min secret rm";

fn check_id(command: &str, id: &str) -> anyhow::Result<()> {
    if !valid_id(id) {
        return Err(anyhow::Error::new(StoreError::InvalidId(id.to_owned()))
            .context(format!("{command} refused the name")));
    }
    Ok(())
}

/// Refuse every store but the host's native one.
fn check_store(command: &str, store: Option<&str>) -> anyhow::Result<()> {
    match store {
        None | Some(NATIVE_STORE) => Ok(()),
        Some("gatehouse") => bail!(
            "{command} refused --store gatehouse. Secrets for the Gatehouse store are deposited with Gatehouse, not on this host. Run the command without --store to use the host keychain."
        ),
        Some(other) => bail!(
            "{command} does not know the store `{other}`. The one store on this host is `{NATIVE_STORE}`. Run the command without --store to use it."
        ),
    }
}

/// The largest value `set` reads from standard input, in bytes.
pub(crate) const MAX_VALUE_BYTES: usize = 64 * 1024;

/// The value on `stdin`, as bytes, without one trailing line break.
///
/// Review thread 4369746902: the value is bytes, so a value that is not
/// UTF-8 is stored as is. The buffer holds `MAX_VALUE_BYTES` and a line
/// break, and the read stops there, so a large pipe does not fill memory.
/// The buffer has its full size before the read, so it never moves and
/// leaves no copy behind.
fn read_stdin_value(stdin: &mut dyn Read) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut value = Zeroizing::new(vec![0u8; MAX_VALUE_BYTES + 2]);
    let mut len = 0;
    while len < value.len() {
        match stdin.read(&mut value[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context("min secret set did not read standard input")
                );
            }
        }
    }
    // A full buffer with more input after it is too long, whatever its end.
    let mut more = len == value.len();
    if more {
        let mut probe = Zeroizing::new([0u8; 1]);
        more = loop {
            match stdin.read(&mut probe[..]) {
                Ok(n) => break n > 0,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err(
                        anyhow::Error::new(e).context("min secret set did not read standard input")
                    );
                }
            }
        };
    }
    // One trailing line break is the end of the input, not part of the
    // value.
    let mut end = len;
    if value[..end].ends_with(b"\n") {
        end -= 1;
        if value[..end].ends_with(b"\r") {
            end -= 1;
        }
    }
    if more || end > MAX_VALUE_BYTES {
        bail!(
            "min secret set stored nothing: the value on standard input is longer than {MAX_VALUE_BYTES} bytes. \
             Give a value of {MAX_VALUE_BYTES} bytes or fewer."
        );
    }
    value.truncate(end);
    Ok(value)
}

/// `set` against `store`, with no rule file: [`run_set_with_rule`] for a
/// command with no rule flag.
#[cfg(test)]
pub(crate) fn run_set(
    store: &dyn SecretStore,
    args: &SecretSetArgs,
    proxy: &Path,
    source: ValueSource,
    terminal: &mut dyn FnMut() -> anyhow::Result<Zeroizing<String>>,
    stdin: &mut dyn Read,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    run_set_with_rule(store, args, proxy, source, terminal, stdin, out, None)
}

/// `set` against `store`: the refusals, then the read, then the write of
/// the rule to `target` and of the item.
///
/// Every check runs before the value is read: the arguments, the store,
/// the proxy program, the rule against the deny set, and the change to a
/// different rule. The rule is written first and the item second. When the
/// store refuses the item, the configuration file is put back, so a failed
/// command leaves both as they were (BEP-079).
///
/// The order is deliberate. `SecretStore` has no call that reads a value
/// back, so an item that is replaced first cannot be put back when the rule
/// write fails. The rule file can be put back, so it goes first.
///
/// Review finding 4374026712: this leaves one window. If the process is
/// killed after the rule write and before `store.set` returns, no restore
/// runs. The old item then stays under the new rule until the next `set`
/// or `rm`. The window is the duration of one store call. The command
/// prints no identifier in that case, and exits non-zero or not at all.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_set_with_rule(
    store: &dyn SecretStore,
    args: &SecretSetArgs,
    proxy: &Path,
    source: ValueSource,
    terminal: &mut dyn FnMut() -> anyhow::Result<Zeroizing<String>>,
    stdin: &mut dyn Read,
    out: &mut dyn Write,
    mut target: Option<RuleTarget<'_>>,
) -> anyhow::Result<()> {
    refuse_set_args(args)?;
    let rule = requested_rule(args)?;
    // Review finding 4369348711: the store and the proxy path are checked
    // before the value is read, so nobody types a secret that is refused.
    store
        .check_available()
        .context("min secret set did not read the value")?;
    // A store whose items name no program has no access control to point
    // at the proxy, so the proxy path decides nothing there.
    if store.binds_program() {
        if !proxy.is_absolute() || !proxy.is_file() {
            bail!(
                "min secret set did not read the value: the Box Egress Proxy program is not at {}. \
                 Only that program can read the stored secret without a prompt. \
                 Set {} to the path of the `bep` program, and run the command again.",
                proxy.display(),
                bep::store::PROXY_BIN_ENV
            );
        }
        // Review finding 4369438785: the access control trusts this program,
        // so nobody but the current user or root can change it.
        bep::store::check_proxy_binary(proxy).context("min secret set did not read the value")?;
    }
    let control = target.as_ref().and_then(|target| target.control);
    // BEP-079: the rule is checked, and any change confirmed, before the
    // value is read. BEP-093 and BEP-096 ask here too when the file cannot
    // be replaced.
    let mut write = match (rule, target.as_mut()) {
        (None, _) => None,
        (Some(rule), Some(target)) => plan_rule(args, rule, source, target)?,
        (Some(_), None) => bail!("min secret set has no configuration file to write the rule to"),
    };
    let value = match source {
        ValueSource::Absent => bail!(
            "min secret set has no value to store: there is no terminal, and standard input is empty. \
             Pipe the value in, as in `printf %s \"$VALUE\" | min secret set {}`.",
            args.id
        ),
        ValueSource::NoInput => bail!(
            "min secret set did not prompt for the value: --no-input is set. \
             Pipe the value in on standard input, as in `printf %s \"$VALUE\" | min secret set {}`.",
            args.id
        ),
        ValueSource::Terminal => {
            let mut typed = terminal()?;
            Zeroizing::new(std::mem::take(&mut *typed).into_bytes())
        }
        ValueSource::Stdin => read_stdin_value(stdin)?,
    };
    if value.is_empty() {
        bail!(
            "min secret set stored nothing: the value is empty. Run the command again and give a value."
        );
    }
    let mut snapshot = None;
    let mut written_rule = None;
    // A write that fails on a file `min` could replace (CFW-006): the other
    // steps still run, after the same question, and the command exits
    // non-zero (CFW-008).
    let mut failed_write = None;
    if let (Some((rule, line)), Some(target)) = (write.take(), target.as_mut()) {
        if let Some(line) = line {
            writeln!(target.notice, "{line}")?;
        }
        match crate::config::write_store_rule(target.path, &args.id, &rule) {
            Ok(done) => {
                tracing::info!(
                    id = %args.id,
                    authorities = %rule.authorities.join(", "),
                    file = %target.path.display(),
                    "secret-store rule written"
                );
                snapshot = Some((target.path, done));
                written_rule = Some(rule);
            }
            Err(e) => {
                let Some(error) = e.downcast_ref::<crate::client_file::WriteError>().cloned()
                else {
                    return Err(e.context(format!(
                        "min secret set stored nothing: it did not write the rule for {} to {}",
                        args.id,
                        target.path.display()
                    )));
                };
                let failed = !error.is_unwritable();
                let user_file_has_entry = crate::config::read_config_parts(target.path)
                    .is_ok_and(|(_, rules)| rules.contains_key(&args.id));
                store_without_rule(
                    args,
                    source,
                    target,
                    &rule,
                    error.clone(),
                    user_file_has_entry,
                )?;
                if failed {
                    failed_write = Some(error);
                }
            }
        }
    }
    if let Err(e) = store.set(&args.id, &value, proxy) {
        // The new value is stored, so "did not store" is not true, and the
        // rule stays with it.
        if matches!(e, StoreError::StagingLeft { .. }) {
            return Err(anyhow::Error::new(e));
        }
        // With no answer to the request, the store can still make the
        // change, so "did not store" is not known.
        let mut message = if matches!(e, StoreError::ChangeUnsettled { .. }) {
            format!("min secret set cannot tell whether it stored {}", args.id)
        } else {
            format!("min secret set did not store {}", args.id)
        };
        if let Some((path, snapshot)) = &snapshot {
            match crate::config::restore_config(snapshot) {
                Ok(()) => {
                    tracing::info!(id = %args.id, file = %path.display(), "secret-store rule restored");
                    message.push_str(&format!(
                        ". The rule for {} in {} is back as it was",
                        args.id,
                        path.display()
                    ));
                }
                Err(restore) => {
                    tracing::warn!(id = %args.id, error = %restore, "secret-store rule not restored");
                    // BEP-098: the new rule is in force, and the item may
                    // still hold its old value, which would go to the new
                    // authorities. With no item, nothing is sent.
                    let id = &args.id;
                    message.push_str(&format!(
                        ". The rule for {id} in {path} was not put back: {restore:#}",
                        path = path.display()
                    ));
                    // Only a rule that is still in force sends the old value
                    // to the new authorities. When another edit has removed
                    // it, the item is kept and the conflict reported. A file
                    // that cannot be read is treated as still in force.
                    let still_in_force = match crate::config::read_config_parts(path) {
                        Ok((_, mut rules)) => rules.remove(id).as_ref() == written_rule.as_ref(),
                        Err(_) => true,
                    };
                    if !still_in_force {
                        message.push_str(&format!(
                            ". The rule that replaced it is no longer in {path}, so min kept \
                             {id}. Check [secret-store-rules.{id}] in {path}",
                            path = path.display()
                        ));
                    } else {
                        match store.remove(id) {
                            Ok(_) => message.push_str(&format!(
                                ". min removed {id} from {place}, so nothing sends its old \
                                 value to the new rule's authorities. Run `min secret set {id}` \
                                 again",
                                place = store.place()
                            )),
                            Err(removal) => message.push_str(&format!(
                                ". min failed to remove {id}: {removal}. {id} can still send \
                                 its old value to the authorities of the rule in {path}. Run \
                                 `min secret rm {id}`",
                                path = path.display()
                            )),
                        }
                    }
                }
            }
        }
        return Err(anyhow::Error::new(e).context(message));
    }
    tracing::info!(store = store.name(), id = %args.id, "secret stored");
    writeln!(out, "{}", args.id)?;
    if let (Some(control), Some(rule), Some(target)) = (control, &written_rule, target.as_mut()) {
        recertify(control, &args.id, &rule.authorities, &mut *target.notice)?;
    }
    if let Some(error) = failed_write {
        bail!(
            "min secret set stored {id}, and did not save its rule: {error}. \
             The lines to add are printed above.",
            id = args.id
        );
    }
    // The value went to the encrypted file store only when this session
    // has no Secret Service keyring that takes it, and the command says so.
    if let (Some(target), Some(place)) = (target, store.item_file_store(&args.id)) {
        writeln!(
            target.notice,
            "This session has no Secret Service keyring to hold {}, so it is in {place}.{}",
            args.id,
            crate::cmd::finalize_install::tpm_access_sentence()
        )?;
    }
    Ok(())
}

/// Asks the proxy on `control` to re-certify its root after the rule for
/// `id` was written, so a box created next trusts the rule's `authorities`
/// with no restart of the proxy (BEP-013, #2746). With no proxy running it
/// says nothing, because `bep serve` issues its root from the current rules
/// when it starts. A proxy that did not re-issue or publish the root is
/// reported on `notice`. The rule and the value stay saved.
fn recertify(
    control: &Path,
    id: &str,
    authorities: &[String],
    notice: &mut dyn Write,
) -> anyhow::Result<()> {
    use crate::mint::{ControlClient, MintError};
    let reason = match ControlClient::connect(control).and_then(|mut proxy| proxy.recertify_root())
    {
        Ok(()) => {
            tracing::info!(
                id,
                "the proxy re-certified its root for the secret-store rule"
            );
            return Ok(());
        }
        Err(MintError::NotRunning { path, error, .. }) => {
            tracing::debug!(path = %path.display(), %error, "no proxy to re-certify its root; bep serve reads the rule when it starts");
            return Ok(());
        }
        Err(MintError::Refused { error, .. }) => error,
        Err(MintError::Control(error)) => format!("the connection to it failed: {error}"),
        Err(other) => other.to_string(),
    };
    tracing::warn!(
        id,
        reason,
        "the proxy did not re-certify its root for the secret-store rule"
    );
    let authorities = authorities.join(", ");
    writeln!(
        notice,
        "min secret set saved the rule for {id}. \
         The Box Egress Proxy did not update its root certificate for {authorities}: {reason}. \
         A box created before the proxy updates its root certificate does not reach {authorities}."
    )?;
    Ok(())
}

/// `min secret list`.
pub fn cmd_secret_list(global: &GlobalArgs, args: SecretListArgs) -> anyhow::Result<()> {
    check_store(LIST, args.store.as_deref())?;
    let (_, rules) = crate::config::read_client_config_and_store_rules(global)?;
    // Review finding 4369551998: list only compares the proxy path, so a
    // proxy that cannot be resolved does not stop the listing.
    let proxy = proxy_path();
    if args.verbose {
        return run_list_verbose(
            &HostStore,
            &rules,
            proxy.as_deref(),
            &mut std::io::stdout().lock(),
        );
    }
    run_list(
        &HostStore,
        &rules,
        &mut std::io::stdout().lock(),
        crate::human_output::Style::for_stdout(),
    )
}

/// `list` against `store` as a table (gominimal/minimal#4006): each
/// secret's name, the hosts it is sent to, how it is sent, and whether min
/// asks before a box gets it, then a dim line that names the store and
/// `-v`. A secret no rule sends anywhere reads `nowhere yet`, in yellow.
pub(crate) fn run_list(
    store: &dyn SecretStore,
    rules: &StoreRules,
    out: &mut dyn Write,
    style: crate::human_output::Style,
) -> anyhow::Result<()> {
    // The table needs no proxy comparison, which only `-v` shows.
    let items = store
        .list(Path::new(""))
        .context("min secret list did not read the store")?;
    if items.is_empty() {
        writeln!(out, "No secrets in {}.", store.place())?;
        return Ok(());
    }
    let header = ["NAME", "SENT TO", "AS", "ASKS FIRST"];
    let rows: Vec<([String; 4], bool)> = items
        .iter()
        .map(|item| {
            let rule = rule_for(rules, store.name(), &item.id);
            let name = crate::human_output::escape_controls(&item.id);
            match rule {
                Some(rule) => {
                    let asks = match rule.action {
                        None | Some(StoreAction::Allow) => "no",
                        Some(StoreAction::Ask) => "yes",
                        Some(StoreAction::Deny) => "never sent",
                    };
                    (
                        [
                            name,
                            crate::human_output::escape_controls(&rule.authorities.join(", ")),
                            crate::human_output::escape_controls(&injection(rule)),
                            asks.to_owned(),
                        ],
                        false,
                    )
                }
                None => (
                    [
                        name,
                        "nowhere yet".to_owned(),
                        "-".to_owned(),
                        "no".to_owned(),
                    ],
                    true,
                ),
            }
        })
        .collect();
    let mut widths = header.map(|cell| cell.chars().count());
    for (cells, _) in &rows {
        for (width, cell) in widths.iter_mut().zip(cells) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let pad = |cell: &str, width: &usize| " ".repeat(width - cell.chars().count() + 2);
    let last = header.len().saturating_sub(1);
    let mut line = String::new();
    for (index, (cell, width)) in header.iter().zip(&widths).enumerate() {
        line.push_str(cell);
        if index < last {
            line.push_str(&pad(cell, width));
        }
    }
    writeln!(out, "{line}")?;
    for (cells, nowhere) in &rows {
        let mut line = String::new();
        for (index, (cell, width)) in cells.iter().zip(&widths).enumerate() {
            if index == 1 && *nowhere {
                line.push_str(&style.notice(cell));
            } else {
                line.push_str(cell);
            }
            if index < last {
                line.push_str(&pad(cell, width));
            }
        }
        writeln!(out, "{line}")?;
    }
    // The store answering now need not hold every listed secret: on Linux
    // one can stay in the encrypted file after Secret Service comes up, so
    // the footer names no store, and `-v` names each secret's own.
    writeln!(
        out,
        "{}",
        style.dim("-v shows where each secret is stored.")
    )?;
    Ok(())
}

/// The rule in `rules` that registers the item `id` of `store`.
fn rule_for<'r>(rules: &'r StoreRules, store: &str, id: &str) -> Option<&'r StoreRuleConfig> {
    rules
        .get(id)
        .filter(|rule| rule.store.as_deref().unwrap_or(NATIVE_STORE) == store)
}

/// `list -v` against `store`, with the rules of the client configuration:
/// each secret with its store and the whole of its rule.
pub(crate) fn run_list_verbose(
    store: &dyn SecretStore,
    rules: &StoreRules,
    proxy: Result<&Path, &anyhow::Error>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    // With no proxy path, the access entries are not compared, and the
    // access column shows unknown.
    let items = store
        .list(proxy.unwrap_or(Path::new("")))
        .context("min secret list did not read the store")?;
    if items.is_empty() {
        writeln!(out, "No secrets in {}.", store.place())?;
        return Ok(());
    }
    let ids: Vec<&str> = items.iter().map(|item| item.id.as_str()).collect();
    let file_stores = store.item_file_stores(&ids);
    for (n, (item, file_store)) in items.iter().zip(file_stores).enumerate() {
        if n > 0 {
            writeln!(out)?;
        }
        let rule = rule_for(rules, store.name(), &item.id);
        let (authorities, injection) = match rule {
            Some(rule) => (rule.authorities.join(", "), injection(rule)),
            None => (
                "nowhere: no [secret-store-rules] rule names it".to_owned(),
                "-".to_owned(),
            ),
        };
        let consent = match rule.and_then(|r| r.action) {
            None => "not set",
            Some(StoreAction::Allow) => "allow",
            Some(StoreAction::Ask) => "ask",
            Some(StoreAction::Deny) => "deny",
        };
        let access = match proxy {
            _ if !store.binds_program() => PROXY_READS_AS_USER.to_owned(),
            Err(_) => "unknown".to_owned(),
            Ok(proxy) if item.proxy_access => format!("yes, {}", proxy.display()),
            Ok(_) => "no".to_owned(),
        };
        // gominimal/minimal#4006: the rule's words, aligned. `sent to` is
        // the rule's `authorities`, `sent as` how the proxy adds the value
        // to a request, `action` the rule's `action`, and `proxy access`
        // whether the Box Egress Proxy reads the item without a prompt.
        writeln!(out, "{}", crate::human_output::escape_controls(&item.id))?;
        let mut rows = vec![("store", store.name().to_owned())];
        // An item in the encrypted file store names that store and how
        // its key is held. An item in the host's own store adds no line.
        if let Some(place) = file_store {
            rows.push(("kept in", place));
        }
        rows.extend([
            ("sent to", authorities),
            ("sent as", injection),
            ("action", consent.to_owned()),
            ("proxy access", access),
        ]);
        if let Some(service) = service_mark(&item.id, rule) {
            rows.push(("service", service));
        }
        for (label, value) in rows {
            writeln!(
                out,
                "  {:<SECRET_LABEL_WIDTH$} {value}",
                format!("{label}:")
            )?;
        }
    }
    if let (true, Err(e)) = (store.binds_program(), proxy) {
        writeln!(out)?;
        writeln!(out, "min secret list shows proxy access as unknown: {e:#}")?;
    }
    Ok(())
}

/// The width of the widest label of a `list` item, `proxy access:`.
const SECRET_LABEL_WIDTH: usize = 13;

/// The access column of `list` for a store where every program of the user
/// reads every item, as in Secret Service.
pub(crate) const PROXY_READS_AS_USER: &str = "yes, as every program you run can";

/// The injection form of `rule`, as the list shows it.
fn injection(rule: &StoreRuleConfig) -> String {
    match (&rule.header, &rule.basic_auth) {
        (Some(header), _) => match &rule.prefix {
            Some(prefix) => format!("header {header}, prefix {prefix:?}"),
            None => format!("header {header}"),
        },
        (None, Some(field)) => format!("basic auth {field}"),
        (None, None) => "none".to_owned(),
    }
}

/// The `service` row of `list` for the item `id` (gominimal/arch#209): the
/// service whose name the item has, and whether `rule` lies within that
/// entry. A rule lies within it when every authority it registers is one of
/// the entry's and its injection form is the entry's. `None` when no
/// stored-secret service has the item's name.
/// Whether two authorities are the same host and port as the proxy reads them:
/// the host in any case and with no trailing dot, and port 443 where none is
/// written. One that does not parse equals nothing.
pub(crate) fn same_authority(a: &str, b: &str) -> bool {
    let key = |authority: &str| {
        bep::handle::parse_authority(authority)
            .map(|parsed| (parsed.host.trim_end_matches('.').to_owned(), parsed.port))
    };
    matches!((key(a), key(b)), (Some(a), Some(b)) if a == b)
}

/// Whether `rule` injects the secret in the form of the service entry: the
/// header by name in any case, as HTTP compares it, the same prefix (none and
/// an empty one send the same header), and no basic authentication.
pub(crate) fn same_injection(rule: &StoreRuleConfig, header: &str, prefix: Option<&str>) -> bool {
    rule.header
        .as_deref()
        .is_some_and(|name| name.eq_ignore_ascii_case(header))
        && rule.prefix.as_deref().unwrap_or("") == prefix.unwrap_or("")
        && rule.basic_auth.is_none()
}

fn service_mark(id: &str, rule: Option<&StoreRuleConfig>) -> Option<String> {
    let entry = services::service(id)?;
    let ServiceSecret::Store {
        authorities,
        header,
        prefix,
    } = entry.secret
    else {
        return None;
    };
    let Some(rule) = rule else {
        return Some(format!("{id}, with no rule"));
    };
    let within = !rule.authorities.is_empty()
        && rule
            .authorities
            .iter()
            .all(|a| authorities.iter().any(|e| same_authority(a, e)))
        && same_injection(rule, header, prefix);
    Some(if within {
        format!(
            "{id}, and its rule sends the secret only to the service's hosts, in the service's header"
        )
    } else {
        format!(
            "{id}, and its rule differs from the service: it adds a host, or sends the secret in another form"
        )
    })
}

/// `min secret rm`.
pub fn cmd_secret_rm(global: &GlobalArgs, args: SecretRmArgs) -> anyhow::Result<()> {
    let path = crate::config::user_config_path(global);
    let can_ask = !global.no_input && std::io::stdin().is_terminal();
    let id = args.id.clone();
    let mut confirm =
        |rule: &str, removes_rule: bool| confirm_rule_removal(&id, rule, removes_rule);
    run_rm_with_rule(
        &HostStore,
        &args,
        &mut std::io::stdout().lock(),
        Some(RmRuleTarget {
            path: &path,
            can_ask,
            confirm: &mut confirm,
            notice: &mut std::io::stderr(),
        }),
    )
}

/// Show `rule` on stderr and ask on the terminal whether to remove the
/// secret `id`, and its rule when `removes_rule` is set. The answer defaults
/// to no.
fn confirm_rule_removal(id: &str, rule: &str, removes_rule: bool) -> anyhow::Result<bool> {
    eprintln!("{rule}");
    let question = if removes_rule {
        format!("Remove the secret {id} and its rule?")
    } else {
        format!("Remove the secret {id}?")
    };
    inquire::Confirm::new(&question)
        .with_default(false)
        .prompt()
        .context("min secret rm did not read the answer from the terminal")
}

/// Where `rm` finds the rule it removes with the item, and how it asks.
pub(crate) struct RmRuleTarget<'a> {
    /// The user-level client configuration.
    pub path: &'a Path,
    /// Whether a terminal can answer the question.
    pub can_ask: bool,
    /// Show the text and ask the person at the terminal. `true` removes the
    /// secret. The flag says whether the rule goes with it: it does not when
    /// `min` cannot replace the file (BEP-053).
    pub confirm: &'a mut dyn FnMut(&str, bool) -> anyhow::Result<bool>,
    /// Where `--yes` says which rule it removes.
    pub notice: &'a mut dyn Write,
}

/// `rm` against `store`, with no rule file: [`run_rm_with_rule`] with no
/// configuration.
#[cfg(test)]
pub(crate) fn run_rm(
    store: &dyn SecretStore,
    args: &SecretRmArgs,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    run_rm_with_rule(store, args, out, None)
}

/// `rm` against `store`. With `target`, the item's rule in the user's
/// configuration goes with it: the `[secret-store-rules.<id>]` rule for
/// this store, the one `set` writes. The organization's rules are not in
/// that file, so they stay. Removing the rule needs a confirmation at the
/// terminal or `--yes`. The rule is removed first and put back when the
/// item is not removed, so the two go together or not at all.
pub(crate) fn run_rm_with_rule(
    store: &dyn SecretStore,
    args: &SecretRmArgs,
    out: &mut dyn Write,
    target: Option<RmRuleTarget<'_>>,
) -> anyhow::Result<()> {
    let id = &args.id;
    check_id(RM, id)?;
    check_store(RM, args.store.as_deref())?;
    let snapshot = match target {
        None => None,
        Some(target) => remove_rule_for_rm(store, args, target)?,
    };
    // Read before the removal: afterwards no store holds the item.
    let place = store.item_file_store(id).unwrap_or_else(|| store.place());
    let removed = store.remove(id);
    // Review finding 4759543025: when the store cannot say whether the item
    // went, the rule stays removed. A rule with no item would hand its
    // registration to the next `set` of this name, and an item with no rule
    // is only refused at its next use.
    if let (Err(e @ StoreError::ChangeUnsettled { .. }), Some((path, _))) = (&removed, &snapshot) {
        tracing::warn!(%id, error = %e, "secret-store rule kept removed: the item's state is unknown");
        let detail = e.to_string();
        bail!(
            "min secret rm cannot tell whether it removed {id}: {}. It removed the rule for \
             {id} from {path}. Run `min secret list` to see whether {id} is still stored.",
            detail.trim_end_matches('.'),
            path = path.display()
        );
    }
    let removed = removed.map_err(|e| {
        let message = if matches!(e, StoreError::ChangeUnsettled { .. }) {
            format!("min secret rm cannot tell whether it removed {id}")
        } else {
            format!("min secret rm did not remove {id}")
        };
        anyhow::Error::new(e).context(message)
    });
    // Owner ruling (Karl, 2026-12-01): with the item already gone, the
    // rule that outlived it goes too, after the same confirmation, and
    // `rm` says so. Putting it back would leave a rule nothing removes.
    if let (Ok(false), Some((path, _))) = (&removed, &snapshot) {
        tracing::info!(%id, file = %path.display(), "orphaned secret-store rule removed");
        writeln!(out, "There was no secret named {id} in {}.", store.place())?;
        writeln!(out, "Removed the rule for {id} from {}.", path.display())?;
        return Ok(());
    }
    let failure = match removed {
        Ok(true) => None,
        Ok(false) => Some(anyhow::anyhow!(
            "There is no secret named {id} in {}. Run `min secret list` to see the stored names.",
            store.place()
        )),
        Err(e) => Some(e),
    };
    if let Some(failure) = failure {
        let Some((path, snapshot)) = &snapshot else {
            return Err(failure);
        };
        let failure = format!("{failure:#}");
        let failure = failure.trim_end_matches('.');
        bail!(match crate::config::restore_config(snapshot) {
            Ok(()) => {
                tracing::info!(%id, file = %path.display(), "secret-store rule restored");
                format!(
                    "{failure}. The rule for {id} in {} is back as it was.",
                    path.display()
                )
            }
            Err(restore) => {
                tracing::warn!(%id, error = %restore, "secret-store rule not restored");
                format!(
                    "{failure}. min secret rm removed the rule for {id} from {path}, and did not \
                     put it back: {restore:#}. If {path} has no [secret-store-rules.{id}] table \
                     now, add it again to keep the rule.",
                    path = path.display()
                )
            }
        });
    }
    tracing::info!(store = store.name(), %id, "secret removed");
    writeln!(out, "Removed {id} from {place}.")?;
    if let Some((path, _)) = &snapshot {
        writeln!(out, "Removed the rule for {id} from {}.", path.display())?;
    }
    Ok(())
}

/// Removes the rule for `args.id` that `rm` takes with the item, after the
/// confirmation, and returns what the removal changed. `None` when the file
/// holds no rule for the item in this store.
fn remove_rule_for_rm(
    store: &dyn SecretStore,
    args: &SecretRmArgs,
    target: RmRuleTarget<'_>,
) -> anyhow::Result<Option<(PathBuf, crate::config::ConfigSnapshot)>> {
    let id = &args.id;
    let path = target.path;
    // Review finding 4759543046: a file `rm` cannot read may hold the item's
    // rule, and removing the item alone would leave that rule behind, so
    // `rm` refuses and names the file.
    let (_, rules) = crate::config::read_config_parts(path).with_context(|| {
        format!(
            "min secret rm removed nothing: it did not read the rules in {path}, which can hold \
             the rule for {id}. Fix {path}, and run the command again",
            path = path.display()
        )
    })?;
    let Some(rule) = rules.get(id) else {
        return Ok(None);
    };
    // A rule for another store with the same identifier is not this
    // item's rule.
    if rule.store.as_deref().unwrap_or(NATIVE_STORE) != store.name() {
        return Ok(None);
    }
    let shown = format!(
        "{} has a secret-store rule for {id}:\n{}",
        path.display(),
        rule_lines(rule)
    );
    // CFW-001: a file `min` cannot replace keeps its rule. The lines to remove
    // are printed, the same confirmation asks about the secret alone, and the
    // secret goes only after a yes (BEP-053).
    if let Err(unwritable) = crate::client_file::can_replace(path) {
        let report = crate::client_file::Report::remove(
            unwritable,
            crate::config::store_rule_lines(id, rule),
        )
        .render();
        if args.yes {
            write!(target.notice, "{report}")?;
        } else if !target.can_ask {
            bail!(
                "min secret rm removed nothing: it cannot ask you whether to remove {id} and \
                 leave its rule.\n{report}\nRun the command again with --yes to remove {id}."
            );
        } else if !(target.confirm)(&report, false)? {
            bail!("min secret rm removed nothing: the secret {id} and its rule are unchanged.");
        }
        return Ok(None);
    }
    if args.yes {
        writeln!(
            target.notice,
            "min secret rm removes the rule for {id} in {} with the secret.",
            path.display()
        )?;
    } else if !target.can_ask {
        bail!(
            "min secret rm removed nothing: it cannot ask you to confirm removing the rule.\n\
             {shown}\n\
             Run the command again with --yes to remove the secret and its rule."
        );
    } else if !(target.confirm)(&shown, true)? {
        bail!("min secret rm removed nothing: the secret {id} and its rule are unchanged.");
    }
    let snapshot = crate::config::remove_store_rule(path, id, rule).with_context(|| {
        format!(
            "min secret rm removed nothing: it did not remove the rule for {id} from {}",
            path.display()
        )
    })?;
    tracing::info!(%id, file = %path.display(), "secret-store rule removed");
    Ok(snapshot.map(|snapshot| (path.to_path_buf(), snapshot)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bep::store::MemorySecretStore;
    use clap::Parser as _;
    use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

    fn type_keys(keys: &[KeyEvent]) -> (Zeroizing<String>, HiddenStep) {
        let mut value = Zeroizing::new(String::new());
        let mut last = HiddenStep::More;
        for key in keys {
            last = hidden_key(&mut value, *key);
            if last != HiddenStep::More {
                break;
            }
        }
        (value, last)
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    #[test]
    fn hidden_read_takes_typed_keys_and_backspace_until_return() {
        let (value, step) = type_keys(&[
            key(KeyCode::Char('a')),
            key(KeyCode::Char('b')),
            key(KeyCode::Backspace),
            key(KeyCode::Char('C')),
            key(KeyCode::Enter),
            key(KeyCode::Char('z')),
        ]);
        assert_eq!(step, HiddenStep::Done);
        assert_eq!(value.as_str(), "aC");
    }

    #[test]
    fn hidden_read_keeps_a_value_longer_than_its_first_buffer() {
        let long: Vec<_> = std::iter::repeat_n(key(KeyCode::Char('é')), VALUE_CAPACITY)
            .chain([key(KeyCode::Enter)])
            .collect();
        let (value, step) = type_keys(&long);
        assert_eq!(step, HiddenStep::Done);
        assert_eq!(value.as_str(), "é".repeat(VALUE_CAPACITY));
    }

    #[test]
    fn hidden_read_ignores_key_releases_and_other_control_keys() {
        let mut release = key(KeyCode::Char('x'));
        release.kind = KeyEventKind::Release;
        let (value, step) =
            type_keys(&[release, ctrl('a'), key(KeyCode::Left), key(KeyCode::Enter)]);
        assert_eq!(step, HiddenStep::Done);
        assert_eq!(value.as_str(), "");
    }

    #[test]
    fn hidden_read_clears_the_line_on_ctrl_u() {
        let (value, _) = type_keys(&[
            key(KeyCode::Char('a')),
            ctrl('u'),
            key(KeyCode::Char('b')),
            key(KeyCode::Enter),
        ]);
        assert_eq!(value.as_str(), "b");
    }

    #[test]
    fn hidden_read_cancels_on_ctrl_c_esc_and_ctrl_d_on_an_empty_line() {
        assert_eq!(
            type_keys(&[key(KeyCode::Char('a')), ctrl('c')]).1,
            HiddenStep::Cancel
        );
        assert_eq!(type_keys(&[key(KeyCode::Esc)]).1, HiddenStep::Cancel);
        assert_eq!(type_keys(&[ctrl('d')]).1, HiddenStep::Cancel);
        assert_eq!(
            type_keys(&[key(KeyCode::Char('a')), ctrl('d')]).1,
            HiddenStep::More
        );
    }

    #[test]
    fn the_mask_length_is_bounded_and_unrelated_to_the_value() {
        let lens: std::collections::BTreeSet<usize> = (0..400).map(|_| mask_len()).collect();
        assert!(lens.iter().all(|n| (MASK_MIN..=MASK_MAX).contains(n)));
        assert!(lens.len() > 1, "the mask length never varied: {lens:?}");
    }

    fn set_args(argv: &[&str]) -> SecretSetArgs {
        let mut full = vec!["min", "secret", "set"];
        full.extend_from_slice(argv);
        match crate::Cli::try_parse_from(full).expect("parses").command {
            Some(crate::Command::Secret(crate::SecretArgs {
                command: crate::SecretCommand::Set(args),
            })) => args,
            _ => panic!("not secret set"),
        }
    }

    /// A proxy binary that exists.
    fn proxy() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep");
        std::fs::write(&path, b"").unwrap();
        (dir, path)
    }

    fn no_terminal() -> anyhow::Result<Zeroizing<String>> {
        panic!("the terminal was read")
    }

    struct PanicRead;
    impl Read for PanicRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("standard input was read")
        }
    }

    fn set_from_stdin(
        store: &MemorySecretStore,
        argv: &[&str],
        proxy: &Path,
        input: &str,
    ) -> (anyhow::Result<()>, String) {
        let mut out = Vec::new();
        let result = run_set(
            store,
            &set_args(argv),
            proxy,
            ValueSource::Stdin,
            &mut no_terminal,
            &mut input.as_bytes(),
            &mut out,
        );
        (result, String::from_utf8(out).unwrap())
    }

    #[test]
    fn secret_set_stores_in_keychain_and_prints_id_only() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();
        let (result, out) = set_from_stdin(&store, &["claude"], &proxy, "sk-ant-secret\n");
        result.unwrap();
        assert_eq!(out, "claude\n");
        assert!(!out.contains("sk-ant-secret"));
        assert_eq!(
            store.value("claude").as_deref(),
            Some(&b"sk-ant-secret"[..])
        );
        assert_eq!(store.name(), "keychain");

        // From the terminal too, and `--store keychain` is the same store.
        let mut out = Vec::new();
        run_set(
            &store,
            &set_args(&["claude", "--store", "keychain"]),
            &proxy,
            ValueSource::Terminal,
            &mut || Ok(Zeroizing::new("typed".to_owned())),
            &mut PanicRead,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, b"claude\n");
        assert_eq!(store.value("claude").as_deref(), Some(&b"typed"[..]));
    }

    fn set_from_bytes(
        store: &MemorySecretStore,
        proxy: &Path,
        input: &[u8],
    ) -> (anyhow::Result<()>, String) {
        let mut out = Vec::new();
        let mut input = input;
        let result = run_set(
            store,
            &set_args(&["claude"]),
            proxy,
            ValueSource::Stdin,
            &mut no_terminal,
            &mut input,
            &mut out,
        );
        (result, String::from_utf8(out).unwrap())
    }

    // Review thread 4369746902: a value that is not UTF-8 is stored as is,
    // without its one trailing line break.
    #[test]
    fn secret_set_stores_binary_stdin_value() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();
        for (input, stored) in [
            (&b"\xff\x00\xfe\n"[..], &b"\xff\x00\xfe"[..]),
            (&b"\xff\xfe\r\n"[..], &b"\xff\xfe"[..]),
            (&b"\xff\n\n"[..], &b"\xff\n"[..]),
        ] {
            let (result, out) = set_from_bytes(&store, &proxy, input);
            result.unwrap();
            assert_eq!(out, "claude\n");
            assert_eq!(store.value("claude").as_deref(), Some(stored));
        }
    }

    // Review thread 4369746902: standard input is read up to a limit, and a
    // longer value is refused with a message that names the limit.
    #[test]
    fn secret_set_refuses_value_over_size_limit() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();

        // The limit itself, with or without a line break, is stored.
        for tail in [&b""[..], b"\n", b"\r\n"] {
            let mut input = vec![b'a'; MAX_VALUE_BYTES];
            input.extend_from_slice(tail);
            let (result, _) = set_from_bytes(&store, &proxy, &input);
            result.unwrap();
            assert_eq!(
                store.value("claude").map(|v| v.len()),
                Some(MAX_VALUE_BYTES)
            );
        }

        let store = MemorySecretStore::default();
        for len in [
            MAX_VALUE_BYTES + 1,
            MAX_VALUE_BYTES + 2,
            MAX_VALUE_BYTES * 4,
        ] {
            let mut input = vec![b'a'; len];
            input.push(b'\n');
            let (result, out) = set_from_bytes(&store, &proxy, &input);
            let err = format!("{:#}", result.expect_err("refused"));
            assert!(
                err.contains(&format!("longer than {MAX_VALUE_BYTES} bytes")),
                "{err}"
            );
            assert!(out.is_empty());
            assert_eq!(store.value("claude"), None);
        }
        // A value that fills the buffer with a line break and continues after
        // it is too long as well.
        let mut input = vec![b'a'; MAX_VALUE_BYTES];
        input.extend_from_slice(b"\r\nb");
        let (result, _) = set_from_bytes(&store, &proxy, &input);
        assert!(result.is_err());
        assert_eq!(store.value("claude"), None);
    }

    #[test]
    fn secret_set_refuses_value_argument_and_env_flag() {
        let (_dir, proxy) = proxy();
        for argv in [
            &["claude", "sk-ant-secret"][..],
            &["claude", "--env", "ANTHROPIC_API_KEY"][..],
            &["claude", "--from-env", "ANTHROPIC_API_KEY"][..],
        ] {
            let store = MemorySecretStore::default();
            let mut out = Vec::new();
            let err = run_set(
                &store,
                &set_args(argv),
                &proxy,
                ValueSource::Stdin,
                &mut no_terminal,
                &mut PanicRead,
                &mut out,
            )
            .expect_err("refused");
            assert_eq!(format!("{err:#}"), VALUE_ARGUMENT_REFUSED, "{argv:?}");
            assert!(out.is_empty());
            assert!(store.value("claude").is_none());
        }
        // The process entry refuses before it looks at standard input.
        let err = refuse_set_args(&set_args(&["claude", "v"])).expect_err("refused");
        assert_eq!(err.to_string(), VALUE_ARGUMENT_REFUSED);
    }

    #[test]
    fn secret_set_without_tty_or_stdin_fails_immediately() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();
        let mut out = Vec::new();
        let err = run_set(
            &store,
            &set_args(&["claude"]),
            &proxy,
            ValueSource::Absent,
            &mut no_terminal,
            &mut PanicRead,
            &mut out,
        )
        .expect_err("no source");
        assert!(format!("{err:#}").contains("no terminal"), "{err:#}");
        assert!(store.value("claude").is_none());

        // Standard input that ends at once stores nothing either.
        let (result, out) = set_from_stdin(&store, &["claude"], &proxy, "");
        assert!(format!("{:#}", result.expect_err("empty")).contains("empty"));
        assert!(out.is_empty());
        assert!(store.value("claude").is_none());

        // Review finding 4369552000: --no-input with a terminal on standard
        // input refuses at once, reads nothing, and names piped input.
        assert_eq!(
            value_source(true, ValueSource::Terminal),
            ValueSource::NoInput
        );
        assert_eq!(value_source(true, ValueSource::Stdin), ValueSource::Stdin);
        assert_eq!(value_source(true, ValueSource::Absent), ValueSource::Absent);
        assert_eq!(
            value_source(false, ValueSource::Terminal),
            ValueSource::Terminal
        );
        let mut out = Vec::new();
        let err = run_set(
            &store,
            &set_args(&["claude"]),
            &proxy,
            ValueSource::NoInput,
            &mut no_terminal,
            &mut PanicRead,
            &mut out,
        )
        .expect_err("no prompt");
        let text = format!("{err:#}");
        assert!(text.starts_with("min secret set did not prompt"), "{text}");
        assert!(text.contains("--no-input"), "{text}");
        assert!(text.contains("| min secret set claude"), "{text}");
        assert!(out.is_empty());
        assert!(store.value("claude").is_none());
    }

    /// A store that this host cannot use, as [`HostStore`] is on a host
    /// that is neither macOS nor Linux.
    struct NoStore;
    impl SecretStore for NoStore {
        fn name(&self) -> &'static str {
            NATIVE_STORE
        }
        fn set(&self, _: &str, _: &[u8], _: &Path) -> Result<(), StoreError> {
            panic!("set was called")
        }
        fn list(&self, _: &Path) -> Result<Vec<bep::store::ItemInfo>, StoreError> {
            Err(StoreError::Unsupported)
        }
        fn remove(&self, _: &str) -> Result<bool, StoreError> {
            Err(StoreError::Unsupported)
        }
        fn check_available(&self) -> Result<(), StoreError> {
            Err(StoreError::Unsupported)
        }
    }

    // Review finding 4369348711: no value is read when the store is not
    // there, from the terminal or from standard input.
    #[test]
    fn secret_set_checks_the_store_before_it_reads() {
        let (_dir, proxy) = proxy();
        for source in [ValueSource::Terminal, ValueSource::Stdin] {
            let mut out = Vec::new();
            let err = run_set(
                &NoStore,
                &set_args(&["claude"]),
                &proxy,
                source,
                &mut no_terminal,
                &mut PanicRead,
                &mut out,
            )
            .expect_err("refused");
            let text = format!("{err:#}");
            assert!(text.contains("did not read the value"), "{text}");
            assert!(text.contains("no secret store"), "{text}");
            assert!(out.is_empty());
        }

        // Review finding 4369647104: the store check runs before the proxy
        // path is resolved, so no `minvmd` on PATH gives the store message.
        let resolved = std::cell::Cell::new(false);
        let text = format!(
            "{:#}",
            set_proxy(&NoStore, || {
                resolved.set(true);
                resolve_proxy(None, None)
            })
            .expect_err("refused")
        );
        assert!(!resolved.get(), "the proxy path was resolved first");
        assert!(text.contains("no secret store"), "{text}");
        assert!(!text.contains("minvmd"), "{text}");
        let store = MemorySecretStore::default();
        let text = format!(
            "{:#}",
            set_proxy(&store, || resolve_proxy(None, None)).expect_err("refused")
        );
        assert!(text.contains("no `minvmd` program is on PATH"), "{text}");
    }

    /// A store where every program of the user reads every item, as
    /// [`HostStore`] is on Linux.
    #[derive(Default)]
    struct UserWideStore(MemorySecretStore);
    impl SecretStore for UserWideStore {
        fn name(&self) -> &'static str {
            NATIVE_STORE
        }
        fn set(&self, id: &str, value: &[u8], proxy: &Path) -> Result<(), StoreError> {
            self.0.set(id, value, proxy)
        }
        fn list(&self, proxy: &Path) -> Result<Vec<bep::store::ItemInfo>, StoreError> {
            self.0.list(proxy)
        }
        fn remove(&self, id: &str) -> Result<bool, StoreError> {
            self.0.remove(id)
        }
        fn place(&self) -> String {
            "Secret Service".to_owned()
        }
        fn binds_program(&self) -> bool {
            false
        }
    }

    // On Linux the store names no program, so `set` needs no proxy path,
    // and `list` shows that every program of the user reads each item.
    #[test]
    fn secret_commands_on_a_store_that_names_no_program() {
        let store = UserWideStore::default();
        let proxy = set_proxy(&store, || panic!("the proxy path was resolved")).unwrap();
        let mut out = Vec::new();
        run_set(
            &store,
            &set_args(&["claude"]),
            &proxy,
            ValueSource::Stdin,
            &mut no_terminal,
            &mut &b"sk-ant-secret"[..],
            &mut out,
        )
        .unwrap();
        assert_eq!(out, b"claude\n");
        assert_eq!(
            store.0.value("claude").as_deref(),
            Some(&b"sk-ant-secret"[..])
        );

        let none = tempfile::tempdir().unwrap();
        let empty = std::env::join_paths([none.path()]).unwrap();
        let missing = resolve_proxy(None, Some(&empty)).expect_err("no minvmd");
        for proxy in [Ok(Path::new("/opt/minimal/bep")), Err(&missing)] {
            let mut out = Vec::new();
            run_list_verbose(&store, &StoreRules::new(), proxy, &mut out).unwrap();
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "claude
  store:        keychain
  sent to:      nowhere: no [secret-store-rules] rule names it
  sent as:      -
  action:       not set
  proxy access: yes, as every program you run can
"
            );
        }

        // `rm` and an empty listing name Secret Service, where the item
        // lives on Linux, not the store name a reference uses.
        let args = SecretRmArgs {
            id: "claude".into(),
            store: None,
            yes: false,
        };
        let mut out = Vec::new();
        run_rm(&store, &args, &mut out).unwrap();
        assert_eq!(out, b"Removed claude from Secret Service.\n");
        let err = run_rm(&store, &args, &mut Vec::new()).expect_err("absent");
        assert_eq!(
            err.to_string(),
            "There is no secret named claude in Secret Service. \
             Run `min secret list` to see the stored names."
        );
        let mut out = Vec::new();
        run_list_verbose(&store, &StoreRules::new(), Err(&missing), &mut out).unwrap();
        assert_eq!(out, b"No secrets in Secret Service.\n");
    }

    /// A Linux host with no Secret Service: each item is in the encrypted
    /// file store, and names it.
    #[derive(Default)]
    struct TwoPlaceStore(UserWideStore);
    impl SecretStore for TwoPlaceStore {
        fn name(&self) -> &'static str {
            NATIVE_STORE
        }
        fn set(&self, id: &str, value: &[u8], proxy: &Path) -> Result<(), StoreError> {
            self.0.set(id, value, proxy)
        }
        fn list(&self, proxy: &Path) -> Result<Vec<bep::store::ItemInfo>, StoreError> {
            self.0.list(proxy)
        }
        fn remove(&self, id: &str) -> Result<bool, StoreError> {
            self.0.remove(id)
        }
        fn place(&self) -> String {
            "the encrypted file store in /home/u/.local/share/minimal/secrets".to_owned()
        }
        fn item_file_store(&self, id: &str) -> Option<String> {
            self.0.0.value(id).map(|_| {
                "the encrypted file store in /home/u/.local/share/minimal/secrets, whose key is in a file that lets any program running as this user read every item".to_owned()
            })
        }
        fn binds_program(&self) -> bool {
            false
        }
    }

    // `set`, `list` and `rm` name the store that holds the item, and
    // never a store that it is not in. `set` says so on the notice stream,
    // after the identifier.
    #[test]
    fn secret_set_list_and_rm_name_the_file_store_that_holds_the_item() {
        let store = TwoPlaceStore::default();
        let dir = tempfile::tempdir().unwrap();
        let (mut out, mut notice) = (Vec::new(), Vec::new());
        run_set_with_rule(
            &store,
            &set_args(&["claude"]),
            Path::new(""),
            ValueSource::Stdin,
            &mut no_terminal,
            &mut &b"sk-ant-secret\n"[..],
            &mut out,
            Some(RuleTarget {
                path: &dir.path().join("config.toml"),
                confirm: &mut no_confirm,
                notice: &mut notice,
                control: None,
                organization: Path::new("/nonexistent/org.toml"),
                ask: &mut no_ask,
            }),
        )
        .unwrap();
        assert_eq!(out, b"claude\n");
        assert_eq!(
            String::from_utf8(notice).unwrap(),
            "This session has no Secret Service keyring to hold claude, so it is in the encrypted file store in /home/u/.local/share/minimal/secrets, whose key is in a file that lets any program running as this user read every item.\n"
        );
        let proxy = anyhow::anyhow!("no proxy");

        let mut out = Vec::new();
        run_list_verbose(&store, &StoreRules::new(), Err(&proxy), &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "claude
  store:        keychain
  kept in:      the encrypted file store in /home/u/.local/share/minimal/secrets, whose key is in a file that lets any program running as this user read every item
  sent to:      nowhere: no [secret-store-rules] rule names it
  sent as:      -
  action:       not set
  proxy access: yes, as every program you run can
"
        );

        let args = SecretRmArgs {
            id: "claude".into(),
            store: None,
            yes: false,
        };
        let mut out = Vec::new();
        run_rm(&store, &args, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Removed claude from the encrypted file store in /home/u/.local/share/minimal/secrets, whose key is in a file that lets any program running as this user read every item.\n"
        );
        let mut out = Vec::new();
        run_list_verbose(&store, &StoreRules::new(), Err(&proxy), &mut out).unwrap();
        assert_eq!(
            out,
            b"No secrets in the encrypted file store in /home/u/.local/share/minimal/secrets.\n"
        );
    }

    #[test]
    fn secret_set_refuses_gatehouse_store() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();
        let mut out = Vec::new();
        let err = run_set(
            &store,
            &set_args(&["claude", "--store", "gatehouse"]),
            &proxy,
            ValueSource::Stdin,
            &mut no_terminal,
            &mut PanicRead,
            &mut out,
        )
        .expect_err("refused");
        let text = format!("{err:#}");
        assert!(text.contains("--store gatehouse"), "{text}");
        assert!(text.contains("not on this host"), "{text}");
        assert!(text.starts_with("min secret set refused"), "{text}");
        assert!(store.value("claude").is_none());
        let mut out = Vec::new();
        let rm = SecretRmArgs {
            id: "claude".into(),
            store: Some("gatehouse".into()),
            yes: false,
        };
        let text = format!("{:#}", run_rm(&store, &rm, &mut out).expect_err("refused"));
        assert!(text.starts_with("min secret rm refused"), "{text}");
        let text = format!(
            "{:#}",
            check_store(LIST, Some("gatehouse")).expect_err("refused")
        );
        assert!(text.starts_with("min secret list refused"), "{text}");
        let text = format!("{:#}", check_id(RM, "-A").expect_err("refused"));
        assert!(text.starts_with("min secret rm refused the name"), "{text}");
    }

    // gominimal/arch#209: `list` marks an item whose name is a service's,
    // and says whether its rule lies within the service's entry.
    #[test]
    fn secret_list_marks_service_items() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();
        // The items are put in the store directly: `min secret set` writes
        // a library name's rule, and refuses `github`, a sign-in.
        for id in ["anthropic-api-key", "linear-api-key", "github"] {
            store.set(id, b"v", &proxy).unwrap();
        }
        let rules: StoreRules = toml::from_str(
            r#"
            [anthropic-api-key]
            authorities = ["api.anthropic.com"]
            header = "X-Api-Key"

            [linear-api-key]
            authorities = ["api.linear.app", "mcp.linear.app"]
            header = "Authorization"
            "#,
        )
        .unwrap();
        let mut out = Vec::new();
        run_list_verbose(&store, &rules, Ok(&proxy), &mut out).unwrap();
        let rows: Vec<&str> = std::str::from_utf8(&out)
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("  service:"))
            .collect();
        assert_eq!(
            rows,
            [
                "  service:      anthropic-api-key, and its rule sends the secret only to the service's hosts, in the service's header",
                "  service:      linear-api-key, and its rule differs from the service: it adds a host, or sends the secret in another form",
            ],
            "github's secret is a sign-in, so its item gets no row"
        );
    }

    // The service row compares an authority as the proxy reads it, and a
    // rule with no authority is not within the service.
    #[test]
    fn service_mark_compares_authorities_as_the_proxy_reads_them() {
        let rule = |authorities: &[&str]| StoreRuleConfig {
            store: None,
            authorities: authorities.iter().map(|a| (*a).to_owned()).collect(),
            header: Some("X-API-KEY".into()),
            prefix: None,
            basic_auth: None,
            action: None,
        };
        let within = "anthropic-api-key, and its rule sends the secret only to the service's \
                      hosts, in the service's header";
        for authorities in [
            &["api.anthropic.com"][..],
            &["API.Anthropic.com"],
            &["api.anthropic.com."],
            &["api.anthropic.com:443"],
        ] {
            assert_eq!(
                service_mark("anthropic-api-key", Some(&rule(authorities))).as_deref(),
                Some(within),
                "{authorities:?}"
            );
        }
        for authorities in [&[][..], &["api.anthropic.com:8443"], &["evil.example"]] {
            assert_ne!(
                service_mark("anthropic-api-key", Some(&rule(authorities))).as_deref(),
                Some(within),
                "{authorities:?}"
            );
        }
        // No prefix and an empty prefix send the same header, so both are
        // within the service. A prefix the service does not send is not.
        let with_prefix = |prefix: &str| StoreRuleConfig {
            prefix: Some(prefix.to_owned()),
            ..rule(&["api.anthropic.com"])
        };
        assert_eq!(
            service_mark("anthropic-api-key", Some(&with_prefix(""))).as_deref(),
            Some(within)
        );
        assert_ne!(
            service_mark("anthropic-api-key", Some(&with_prefix("Bearer "))).as_deref(),
            Some(within)
        );
    }

    // gominimal/arch#209 (merged): `min` checks every library entry when
    // it is built. The rule `set` writes for each stored-secret entry
    // passes the checks a hand-written rule gets, and every host an entry
    // lists is an exact name outside the fixed deny set.
    #[test]
    fn service_library_entries_pass_the_store_rule_checks() {
        let module_hosts = crate::config::store_module_hosts();
        let check = |id: &str, rule: StoreRuleConfig| {
            let (_, refused) = boxes::core::bep::check_store_rules(
                [(id.to_owned(), rule)].into(),
                "the Service Library",
                crate::config::store_deny_set(&module_hosts),
            );
            refused
        };
        // The check is not vacuous: a deep module's host is refused.
        let module_host = module_hosts.first().expect("a module host");
        assert!(!check("control", header_rule(module_host, "x-check", None)).is_empty());
        for entry in boxes::core::services::SERVICE_LIBRARY {
            if matches!(entry.secret, ServiceSecret::Store { .. }) {
                let rule = service_rule(entry).expect("a stored-secret entry gives a rule");
                let refused = check(entry.name, rule);
                assert!(refused.is_empty(), "{}: {refused:?}", entry.name);
            }
            for host in entry.hosts {
                assert!(
                    !host.is_empty()
                        && *host == host.to_ascii_lowercase()
                        && !host.contains(['*', '?', '[', '{', '\\', '/', ':', ' ']),
                    "{}: `{host}` is not an exact host name",
                    entry.name
                );
                let refused = check(entry.name, header_rule(host, "x-check", None));
                assert!(refused.is_empty(), "{}: {host}: {refused:?}", entry.name);
            }
        }
    }

    // A deep-module entry of the library names a module that `min` has,
    // and takes that module's hosts, which `boxes` cannot read itself.
    #[test]
    fn service_library_module_entries_name_a_module() {
        let modules = [bep::module::GITHUB];
        for entry in boxes::core::services::SERVICE_LIBRARY {
            if let ServiceSecret::Module { module, .. } = entry.secret {
                assert!(
                    modules.iter().any(|known| known.id == module),
                    "{}: no module {module}",
                    entry.name
                );
                // gominimal/minimal#3972: the entry lists none of the
                // module's own hosts, only hosts no credential is sent to.
                let module_hosts: Vec<&str> =
                    bep::module::GITHUB.hosts.iter().map(|a| a.host).collect();
                for host in entry.hosts {
                    assert!(
                        !module_hosts.contains(host),
                        "{} restates the module's host {host}",
                        entry.name
                    );
                }
            }
        }
    }

    /// gominimal/minimal#4006: `min secret list` is a table of NAME, SENT
    /// TO, AS and ASKS FIRST. A secret no rule sends anywhere reads
    /// `nowhere yet`, yellow on a terminal, and the footer that names the
    /// store and `-v` is dim. Piped, the same words print with no colour.
    #[test]
    fn secret_list_table_matches_the_proposal() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();
        for (id, value) in [
            ("ux-dummy", "one"),
            ("ux-dummy2", "two"),
            ("ux-ask", "three"),
        ] {
            set_from_stdin(&store, &[id], &proxy, value).0.unwrap();
        }
        let rules: StoreRules = toml::from_str(
            r#"
            [ux-dummy]
            authorities = ["example.com"]
            header = "X-Ux-Test"

            [ux-ask]
            authorities = ["api.example.com"]
            header = "Authorization"
            action = "ask"
            "#,
        )
        .unwrap();
        let render = |style| {
            let mut out = Vec::new();
            run_list(&store, &rules, &mut out, style).unwrap();
            String::from_utf8(out).unwrap()
        };
        let piped = render(crate::human_output::Style::plain());
        for value in ["one", "two", "three"] {
            assert!(
                !piped.lines().skip(1).any(|line| line.ends_with(value)),
                "{piped}"
            );
        }
        assert_eq!(
            piped,
            "NAME       SENT TO          AS                    ASKS FIRST
ux-ask     api.example.com  header Authorization  yes
ux-dummy   example.com      header X-Ux-Test      no
ux-dummy2  nowhere yet      -                     no
-v shows where each secret is stored.
"
        );
        let terminal = render(crate::human_output::Style::forced(true, true));
        assert_eq!(
            crate::human_output::marked(&terminal),
            "NAME       SENT TO          AS                    ASKS FIRST
ux-ask     api.example.com  header Authorization  yes
ux-dummy   example.com      header X-Ux-Test      no
ux-dummy2  {yellow}nowhere yet{/yellow}      -                     no
{dim}-v shows where each secret is stored.{/dim}
"
        );
        assert_eq!(
            render(crate::human_output::Style::forced(true, false)),
            piped
        );
    }

    #[test]
    fn secret_list_shows_metadata_without_values() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();
        set_from_stdin(&store, &["claude"], &proxy, "sk-ant-one")
            .0
            .unwrap();
        set_from_stdin(&store, &["linear"], &proxy, "lin-two")
            .0
            .unwrap();
        set_from_stdin(&store, &["sentry"], &proxy, "sen-three")
            .0
            .unwrap();
        // An item whose access control no longer names the proxy.
        store.set_trusted("sentry", vec![PathBuf::from("/Applications/Other.app")]);
        let rules: StoreRules = toml::from_str(
            r#"
            [claude]
            authorities = ["api.anthropic.com"]
            header = "Authorization"
            prefix = "Bearer "
            action = "ask"

            [linear]
            store = "onepassword"
            authorities = ["mcp.linear.app"]
            basic_auth = "password"
            "#,
        )
        .unwrap();
        let mut out = Vec::new();
        run_list_verbose(&store, &rules, Ok(&proxy), &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        for value in ["sk-ant-one", "lin-two", "sen-three"] {
            assert!(!out.contains(value), "{out}");
        }
        let expected = format!(
            "claude
  store:        keychain
  sent to:      api.anthropic.com
  sent as:      header Authorization, prefix \"Bearer \"
  action:       ask
  proxy access: yes, {p}

linear
  store:        keychain
  sent to:      nowhere: no [secret-store-rules] rule names it
  sent as:      -
  action:       not set
  proxy access: yes, {p}

sentry
  store:        keychain
  sent to:      nowhere: no [secret-store-rules] rule names it
  sent as:      -
  action:       not set
  proxy access: no
",
            p = proxy.display()
        );
        assert_eq!(out, expected);

        let mut out = Vec::new();
        run_list_verbose(&MemorySecretStore::default(), &rules, Ok(&proxy), &mut out).unwrap();
        assert_eq!(out, b"No secrets in the keychain store.\n");

        // Review finding 4369551998: with no proxy path, the listing still
        // shows every item, with access unknown and one line that says why.
        let none = tempfile::tempdir().unwrap();
        let empty = std::env::join_paths([none.path()]).unwrap();
        let missing = resolve_proxy(None, Some(&empty)).expect_err("no minvmd");
        let mut out = Vec::new();
        run_list_verbose(&store, &rules, Err(&missing), &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        for value in ["sk-ant-one", "lin-two", "sen-three"] {
            assert!(!out.contains(value), "{out}");
        }
        assert_eq!(out.matches("proxy access: unknown\n").count(), 3, "{out}");
        let last = out.lines().last().unwrap();
        assert!(
            last.starts_with(
                "min secret list shows proxy access as unknown: no `minvmd` program is on PATH"
            ),
            "{out}"
        );
        assert!(!out.contains("min secret set"), "{out}");
        assert!(!out.contains("did not read the value"), "{out}");
    }

    #[test]
    fn secret_rm_removes_item() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();
        set_from_stdin(&store, &["claude"], &proxy, "v").0.unwrap();
        let args = SecretRmArgs {
            id: "claude".into(),
            store: None,
            yes: false,
        };
        let mut out = Vec::new();
        run_rm(&store, &args, &mut out).unwrap();
        assert_eq!(out, b"Removed claude from the keychain store.\n");
        assert!(store.value("claude").is_none());
        assert!(store.list(&proxy).unwrap().is_empty());
        // A second remove finds nothing, and says so.
        let err = run_rm(&store, &args, &mut Vec::new()).expect_err("absent");
        assert_eq!(
            err.to_string(),
            "There is no secret named claude in the keychain store. \
             Run `min secret list` to see the stored names."
        );
    }

    /// A config.toml with the rule `set` writes for `claude`, a rule for
    /// another item, and a rule for `op` in another store.
    const RM_RULES: &str = "[secret-store-rules.claude]\n\
        authorities = [\"api.anthropic.com\"]\nheader = \"x-api-key\"\n\n\
        [secret-store-rules.other]\nauthorities = [\"api.example.com\"]\nheader = \"X-Key\"\n\n\
        [secret-store-rules.op]\nstore = \"1password\"\n\
        authorities = [\"api.openai.com\"]\nheader = \"Authorization\"\n";

    fn rm_args(id: &str, yes: bool) -> SecretRmArgs {
        SecretRmArgs {
            id: id.into(),
            store: None,
            yes,
        }
    }

    /// `rm` of `args` with the rule file at `path`, a terminal when
    /// `can_ask`, and `answer` to the question. Returns the result, stdout,
    /// the notice and the question shown, if any.
    fn rm_with_rule(
        store: &dyn SecretStore,
        args: &SecretRmArgs,
        path: &Path,
        can_ask: bool,
        answer: bool,
    ) -> (anyhow::Result<()>, String, String, Option<String>) {
        let mut out = Vec::new();
        let mut notice = Vec::new();
        let mut shown = None;
        let mut confirm = |rule: &str, _removes_rule: bool| {
            shown = Some(rule.to_owned());
            Ok(answer)
        };
        let result = run_rm_with_rule(
            store,
            args,
            &mut out,
            Some(RmRuleTarget {
                path,
                can_ask,
                confirm: &mut confirm,
                notice: &mut notice,
            }),
        );
        (
            result,
            String::from_utf8(out).unwrap(),
            String::from_utf8(notice).unwrap(),
            shown,
        )
    }

    // gominimal/arch#209 (638b24f): `rm` removes the item and the rule
    // `set` wrote for it, after a confirmation or with --yes. Off a
    // terminal without --yes it changes nothing, and a rule for another
    // item or another store stays.
    #[test]
    fn secret_rm_removes_its_rule_with_the_item() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, RM_RULES).unwrap();
        let store = MemorySecretStore::default();
        set_from_stdin(&store, &["claude"], &proxy, "v").0.unwrap();

        // No terminal and no --yes: refused, and nothing changes.
        let (result, out, _, shown) =
            rm_with_rule(&store, &rm_args("claude", false), &path, false, true);
        let err = result.expect_err("refused");
        assert_eq!(
            format!("{err:#}"),
            format!(
                "min secret rm removed nothing: it cannot ask you to confirm removing the rule.\n\
                 {} has a secret-store rule for claude:\n  authorities: api.anthropic.com\n  \
                 injection:   header x-api-key\n  consent:     none\n\
                 Run the command again with --yes to remove the secret and its rule.",
                path.display()
            )
        );
        assert!(out.is_empty() && shown.is_none());
        assert!(store.value("claude").is_some());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), RM_RULES);

        // A no at the terminal: nothing changes.
        let (result, _, _, shown) =
            rm_with_rule(&store, &rm_args("claude", false), &path, true, false);
        assert_eq!(
            format!("{:#}", result.expect_err("declined")),
            "min secret rm removed nothing: the secret claude and its rule are unchanged."
        );
        assert!(shown.unwrap().contains("authorities: api.anthropic.com"));
        assert!(store.value("claude").is_some());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), RM_RULES);

        // A yes: the item and its rule go, and the other rules stay.
        let (result, out, notice, _) =
            rm_with_rule(&store, &rm_args("claude", false), &path, true, true);
        result.unwrap();
        assert_eq!(
            out,
            format!(
                "Removed claude from the keychain store.\nRemoved the rule for claude from {}.\n",
                path.display()
            )
        );
        assert!(notice.is_empty());
        assert!(store.value("claude").is_none());
        let rules = written_rules(&path);
        assert!(!rules.contains_key("claude"));
        assert!(rules.contains_key("other") && rules.contains_key("op"));

        // --yes off a terminal: one notice line, and no question.
        std::fs::write(&path, RM_RULES).unwrap();
        set_from_stdin(&store, &["claude"], &proxy, "v").0.unwrap();
        let (result, _, notice, shown) =
            rm_with_rule(&store, &rm_args("claude", true), &path, false, false);
        result.unwrap();
        assert!(shown.is_none());
        assert_eq!(
            notice,
            format!(
                "min secret rm removes the rule for claude in {} with the secret.\n",
                path.display()
            )
        );
        assert!(store.value("claude").is_none());
        assert!(!written_rules(&path).contains_key("claude"));

        // A rule for another store is not this item's: no question, and it
        // stays.
        set_from_stdin(&store, &["op"], &proxy, "v").0.unwrap();
        let (result, out, _, shown) =
            rm_with_rule(&store, &rm_args("op", false), &path, false, false);
        result.unwrap();
        assert!(shown.is_none());
        assert_eq!(out, "Removed op from the keychain store.\n");
        assert!(written_rules(&path).contains_key("op"));
    }

    // When the store refuses to remove the item, the rule is put back, so
    // the item keeps its rule.
    #[test]
    fn secret_rm_puts_the_rule_back_when_the_item_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, RM_RULES).unwrap();
        let (result, out, _, _) = rm_with_rule(
            &RefusingStore,
            &rm_args("claude", true),
            &path,
            false,
            false,
        );
        let message = format!("{:#}", result.expect_err("refused"));
        assert!(
            message.starts_with("min secret rm did not remove claude"),
            "{message}"
        );
        assert!(
            message.ends_with(&format!(
                "The rule for claude in {} is back as it was.",
                path.display()
            )),
            "{message}"
        );
        assert!(out.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), RM_RULES);
    }

    // BEP-053: an edit made to the file after the rule went is kept, and
    // the message says the rule is not back and how to keep it.
    #[test]
    fn secret_rm_keeps_a_later_edit_when_the_item_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, RM_RULES).unwrap();
        let store = EditingStore(path.clone());
        let (result, out, _, _) =
            rm_with_rule(&store, &rm_args("claude", true), &path, false, false);
        let message = format!("{:#}", result.expect_err("refused"));
        assert!(message.contains("did not put it back"), "{message}");
        assert!(
            message.ends_with(&format!(
                "If {} has no [secret-store-rules.claude] table now, add it again to keep the rule.",
                path.display()
            )),
            "{message}"
        );
        assert!(out.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "# edited\n");
    }

    // Owner ruling (Karl, 2026-12-01): with the item already gone, `rm`
    // removes the rule that outlived it, after the same confirmation, and
    // says so. Off a terminal without --yes it still changes nothing.
    #[test]
    fn secret_rm_removes_an_orphaned_rule() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, RM_RULES).unwrap();
        let store = MemorySecretStore::default();

        let (result, out, _, _) =
            rm_with_rule(&store, &rm_args("claude", false), &path, false, false);
        assert!(result.is_err());
        assert!(out.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), RM_RULES);

        let (result, out, _, shown) =
            rm_with_rule(&store, &rm_args("claude", false), &path, true, true);
        result.unwrap();
        assert!(shown.is_some(), "rm asks before it removes the rule");
        assert_eq!(
            out,
            format!(
                "There was no secret named claude in the keychain store.\n\
                 Removed the rule for claude from {}.\n",
                path.display()
            )
        );
        let rules = written_rules(&path);
        assert!(!rules.contains_key("claude"));
        assert!(rules.contains_key("other"));
    }

    // With no rule for the item, `rm` asks nothing, off a terminal too.
    #[test]
    fn secret_rm_without_a_rule_asks_nothing() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemorySecretStore::default();
        set_from_stdin(&store, &["claude"], &proxy, "v").0.unwrap();
        let (result, out, notice, shown) =
            rm_with_rule(&store, &rm_args("claude", false), &path, false, false);
        result.unwrap();
        assert_eq!(out, "Removed claude from the keychain store.\n");
        assert!(notice.is_empty() && shown.is_none());
        assert!(!path.exists());
    }

    #[test]
    fn secret_item_acl_admits_proxy_only() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();
        set_from_stdin(&store, &["claude"], &proxy, "v").0.unwrap();
        assert!(store.reads_without_prompt("claude", &proxy));
        assert!(!store.reads_without_prompt("claude", Path::new("/usr/bin/security")));
        assert!(!store.reads_without_prompt("claude", &proxy.with_file_name("min")));

        // A listing reads the entry back from `security dump-keychain -a`.
        let dump = format!(
            "keychain: \"/Users/me/Library/Keychains/login.keychain-db\"
class: \"genp\"
attributes:
    \"acct\"<blob>=\"claude\"
    \"svce\"<blob>=\"dev.minimal.secret\"
access: 2 entries
    entry 0:
        authorizations (1): acl_change
        applications: <null>
    entry 1:
        authorizations (6): decrypt derive export_clear export_wrapped mac sign
        don't-require-password
        description: Minimal secret claude
        applications (1):
            0: {p} (OK)
    entry 2:
        authorizations (1): partition_id
        description: teamid:3G47C5HY64
        applications: <null>
keychain: \"/Users/me/Library/Keychains/login.keychain-db\"
class: \"genp\"
attributes:
    \"acct\"<blob>=\"other\"
    \"svce\"<blob>=\"dev.minimal.secret\"
access: 1 entries
    entry 0:
        authorizations (6): decrypt derive export_clear export_wrapped mac sign
        applications (1):
            0: /usr/bin/security (OK)
keychain: \"/Library/Keychains/System.keychain\"
class: \"genp\"
attributes:
    \"acct\"<blob>=\"claude\"
    \"svce\"<blob>=\"dev.minimal.secret\"
access: 1 entries
    entry 0:
        authorizations (6): decrypt derive export_clear export_wrapped mac sign
        applications (1):
            0: /usr/bin/security (OK)
keychain: \"/Users/me/Library/Keychains/login.keychain-db\"
class: \"genp\"
attributes:
    \"acct\"<blob>=\"github\"
    \"svce\"<blob>=\"dev.minimal.github-sign-in\"
",
            p = proxy.display()
        );
        // Review finding 4369647108: `claude` is in two keychains, and only
        // the first copy grants the proxy access. The copies merge, in
        // either order. Review thread 4369745218: the copy without the
        // proxy's entry prompts the proxy, so the merged item has no access.
        let own = Some("teamid:3G47C5HY64");
        let items = bep::store::parse_dump(&dump, &proxy, own);
        let (head, tail) = dump.split_at(dump.find("keychain: \"/Library").unwrap());
        let reordered = format!("{tail}\n{head}");
        assert_eq!(bep::store::parse_dump(&reordered, &proxy, own), items);
        assert_eq!(
            items,
            vec![
                bep::store::ItemInfo {
                    id: "claude".into(),
                    proxy_access: false
                },
                bep::store::ItemInfo {
                    id: "other".into(),
                    proxy_access: false
                },
            ]
        );
    }

    #[test]
    fn secret_set_refuses_when_proxy_binary_absent() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("bep");
        let store = MemorySecretStore::default();
        let mut out = Vec::new();
        let err = run_set(
            &store,
            &set_args(&["claude"]),
            &missing,
            ValueSource::Stdin,
            &mut no_terminal,
            &mut PanicRead,
            &mut out,
        )
        .expect_err("refused");
        let text = format!("{err:#}");
        assert!(text.contains(&missing.display().to_string()), "{text}");
        assert!(text.contains("did not read the value"), "{text}");
        assert!(store.value("claude").is_none());

        // The path is `bep` beside `minvmd`, or the variable's path.
        let minvmd = || Some(PathBuf::from("/opt/minimal/bin/minvmd"));
        assert_eq!(
            bep::store::proxy_binary_path(None, minvmd),
            Some(PathBuf::from("/opt/minimal/bin/bep"))
        );
        assert_eq!(
            bep::store::proxy_binary_path(Some(std::ffi::OsStr::new("")), minvmd),
            Some(PathBuf::from("/opt/minimal/bin/bep"))
        );
        assert_eq!(
            bep::store::proxy_binary_path(Some(std::ffi::OsStr::new("/x/bep")), minvmd),
            Some(PathBuf::from("/x/bep"))
        );

        // The anchor is the first executable `minvmd` on PATH, the one that
        // autospawn starts, and never the `min` program.
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let none = tempfile::tempdir().unwrap();
        // A `minvmd` that is not executable is not the one `execvp` runs.
        std::fs::write(first.path().join("minvmd"), b"").unwrap();
        for dir in [first.path(), second.path()] {
            let bin = dir.join("minvmd");
            std::fs::write(&bin, b"").unwrap();
            #[cfg(unix)]
            if dir == second.path() {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let path = std::env::join_paths([none.path(), first.path(), second.path()]).unwrap();
        assert_eq!(
            resolve_proxy(None, Some(&path)).unwrap(),
            second.path().join("bep")
        );
        assert_eq!(
            resolve_proxy(Some(std::ffi::OsStr::new("")), Some(&path)).unwrap(),
            second.path().join("bep")
        );
        assert_eq!(
            resolve_proxy(Some(std::ffi::OsStr::new("/x/bep")), Some(&path)).unwrap(),
            PathBuf::from("/x/bep")
        );
        let exe = std::env::current_exe().unwrap();
        assert_ne!(
            resolve_proxy(None, Some(&path)).unwrap(),
            exe.with_file_name("bep")
        );

        // No `minvmd` on PATH: refused, with the two remedies.
        let empty = std::env::join_paths([none.path()]).unwrap();
        let text = format!(
            "{:#}",
            resolve_proxy(None, Some(&empty)).expect_err("refused")
        );
        assert!(text.contains("no `minvmd` program is on PATH"), "{text}");
        assert!(text.contains(bep::store::PROXY_BIN_ENV), "{text}");
        assert!(resolve_proxy(None, None).is_err());

        // An empty PATH entry is the current directory: skipped, so the
        // `minvmd` after it is the anchor, and alone it finds nothing.
        let after_empty = std::env::join_paths([Path::new(""), second.path()]).unwrap();
        assert_eq!(
            resolve_proxy(None, Some(&after_empty)).unwrap(),
            second.path().join("bep")
        );
        let only_empty = std::ffi::OsString::from("");
        let text = format!(
            "{:#}",
            resolve_proxy(None, Some(&only_empty)).expect_err("refused")
        );
        assert!(text.contains("no `minvmd` program is on PATH"), "{text}");

        // A relative PATH entry that reaches an executable `minvmd` from the
        // current directory is skipped too.
        let cwd = std::env::current_dir().unwrap();
        let mut relative = PathBuf::new();
        for _ in cwd.components().skip(1) {
            relative.push("..");
        }
        relative.push(second.path().strip_prefix("/").unwrap());
        assert!(relative.is_relative());
        assert!(relative.join("minvmd").is_file(), "{}", relative.display());
        let rel_path = std::env::join_paths([relative.as_path()]).unwrap();
        let text = format!(
            "{:#}",
            resolve_proxy(None, Some(&rel_path)).expect_err("refused")
        );
        assert!(text.contains("no `minvmd` program is on PATH"), "{text}");
        let rel_then_abs = std::env::join_paths([relative.as_path(), first.path()]).unwrap();
        std::fs::remove_file(first.path().join("minvmd")).unwrap();
        assert!(resolve_proxy(None, Some(&rel_then_abs)).is_err());

        // A relative MINVMD_BEP_BIN is refused, and names the variable.
        for rel in ["bep", "./bep", "bin/bep"] {
            let text = format!(
                "{:#}",
                resolve_proxy(Some(std::ffi::OsStr::new(rel)), Some(&path)).expect_err("refused")
            );
            assert!(text.contains("is the relative path"), "{text}");
            assert!(text.contains(bep::store::PROXY_BIN_ENV), "{text}");
        }

        // A proxy that exists comes back canonical, through a symbolic link.
        let real = second.path().join("bep");
        std::fs::write(&real, b"").unwrap();
        let canonical = std::fs::canonicalize(&real).unwrap();
        assert_eq!(resolve_proxy(None, Some(&path)).unwrap(), canonical);
        #[cfg(unix)]
        {
            let link = none.path().join("bep-link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert_eq!(
                resolve_proxy(Some(link.as_os_str()), Some(&path)).unwrap(),
                canonical
            );

            // Review finding 4369647106: PATH holds a link to the real
            // `minvmd`, beside another `bep`. The proxy is the `bep` that
            // the daemon's `current_exe()` names: beside the real `minvmd`
            // on Linux, and beside the link on macOS.
            let links = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(second.path().join("minvmd"), links.path().join("minvmd"))
                .unwrap();
            std::fs::write(links.path().join("bep"), b"").unwrap();
            let linked = std::env::join_paths([links.path()]).unwrap();
            let expected = if cfg!(target_os = "macos") {
                std::fs::canonicalize(links.path().join("bep")).unwrap()
            } else {
                canonical.clone()
            };
            assert_eq!(resolve_proxy(None, Some(&linked)).unwrap(), expected);
        }

        // `run_set` refuses a relative proxy path, even one that exists.
        let err = run_set(
            &store,
            &set_args(&["claude"]),
            &relative.join("minvmd"),
            ValueSource::Stdin,
            &mut no_terminal,
            &mut PanicRead,
            &mut out,
        )
        .expect_err("refused");
        assert!(format!("{err:#}").contains("did not read the value"));
        assert!(store.value("claude").is_none());
    }

    // ---- BEP-079: the store rule that `set` writes ----

    /// Run `set` with a rule file at `path`. `confirm` answers the change
    /// prompt and records the text it shows.
    fn set_with_rule(
        store: &dyn SecretStore,
        argv: &[&str],
        proxy: &Path,
        source: ValueSource,
        path: &Path,
        confirm: &mut dyn FnMut(&str) -> anyhow::Result<bool>,
    ) -> (anyhow::Result<()>, String) {
        let mut out = Vec::new();
        let result = run_set_with_rule(
            store,
            &set_args(argv),
            proxy,
            source,
            &mut || Ok(Zeroizing::new("typed".to_owned())),
            &mut &b"piped\n"[..],
            &mut out,
            Some(RuleTarget {
                path,
                confirm,
                notice: &mut std::io::sink(),
                control: None,
                organization: Path::new("/nonexistent/org.toml"),
                ask: &mut no_ask,
            }),
        );
        (result, String::from_utf8(out).unwrap())
    }

    fn no_confirm(_: &str) -> anyhow::Result<bool> {
        panic!("the change prompt was shown")
    }

    /// `EXISTING`, with the rule under the name of the service it matches.
    fn existing_service() -> String {
        EXISTING.replace("claude", "claude-code-oauth-token")
    }

    fn no_ask(_: &str) -> anyhow::Result<bool> {
        Err(anyhow::anyhow!("the store-anyway question was asked"))
    }

    /// The rules of the client configuration at `path`, as written.
    fn written_rules(path: &Path) -> StoreRules {
        crate::config::read_config_parts(path).expect("parses").1
    }

    fn header_rule(authority: &str, header: &str, prefix: Option<&str>) -> StoreRuleConfig {
        StoreRuleConfig {
            store: None,
            authorities: vec![authority.to_owned()],
            header: Some(header.to_owned()),
            prefix: prefix.map(str::to_owned),
            basic_auth: None,
            action: None,
        }
    }

    /// A config.toml with other settings, a hand-set rule for `claude` and a
    /// rule for another item.
    const EXISTING: &str = "# my settings\n\
        [secrets]\nacknowledge_full_breadth_unenrolled = true\n\n\
        [secret-store-rules.claude]\nauthorities = [\"api.anthropic.com\"]\nheader = \"x-api-key\"\n\n\
        [secret-store-rules.other]\nauthorities = [\"api.example.com\"]\nbasic_auth = \"password\"\n";

    #[test]
    fn secret_set_writes_user_level_store_rule() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemorySecretStore::default();

        // A new file, from --authority and --header with --prefix.
        let (result, out) = set_with_rule(
            &store,
            &[
                "linear-key",
                "--authority",
                "mcp.linear.app",
                "--header",
                "Authorization",
                "--prefix",
                "Bearer ",
            ],
            &proxy,
            ValueSource::Stdin,
            &path,
            &mut no_confirm,
        );
        result.unwrap();
        assert_eq!(out, "linear-key\n");
        assert_eq!(store.value("linear-key").as_deref(), Some(&b"piped"[..]));
        let rules = written_rules(&path);
        assert_eq!(
            rules.get("linear-key"),
            Some(&header_rule(
                "mcp.linear.app",
                "Authorization",
                Some("Bearer ")
            ))
        );
        // The rule reads back through the reader and passes the deny set.
        let mut refusals = Vec::new();
        let accepted = crate::config::refuse_store_rules(rules, &path, &mut refusals);
        assert!(refusals.is_empty());
        assert!(accepted.contains_key("linear-key"));
        assert!(!std::fs::read_to_string(&path).unwrap().contains("piped"));

        // Basic auth, with two authorities, into a file with other settings.
        // The hand-set rule for `claude` and the rest of the file stay.
        std::fs::write(&path, EXISTING).unwrap();
        let (result, _) = set_with_rule(
            &store,
            &[
                "basic",
                "--authority",
                "a.example.com",
                "--authority",
                "b.example.com:8443",
                "--basic-auth",
                "user",
            ],
            &proxy,
            ValueSource::Stdin,
            &path,
            &mut no_confirm,
        );
        result.unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(EXISTING), "{text}");
        let rules = written_rules(&path);
        assert_eq!(
            rules.get("basic"),
            Some(&StoreRuleConfig {
                store: None,
                authorities: vec!["a.example.com".into(), "b.example.com:8443".into()],
                header: None,
                prefix: None,
                basic_auth: Some("user".into()),
                action: None,
            })
        );
        assert_eq!(rules.len(), 3);
        let (config, _) = crate::config::read_config_parts(&path).unwrap();
        assert!(config.secrets.acknowledge_full_breadth_unenrolled);

        // The command writes the user-level file in the config dir.
        let global = GlobalArgs {
            config_dir: Some(dir.path().to_path_buf()),
            ..GlobalArgs::default()
        };
        assert_eq!(
            crate::config::user_config_path(&global),
            dir.path().join("minimal").join("config.toml")
        );
    }

    #[test]
    fn secret_set_writes_no_project_or_org_config() {
        let (_dir, proxy) = proxy();
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("minimal.toml"), "[project]\nname = \"p\"\n").unwrap();
        let global = GlobalArgs {
            config_dir: Some(root.path().join("config")),
            ..GlobalArgs::default()
        };
        let path = crate::config::user_config_path(&global);
        assert_ne!(path, Path::new(crate::config::ORGANIZATION_CONFIG_PATH));
        assert!(!path.starts_with(&project));

        /// Every file under `dir`, with its bytes.
        fn files(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
            let mut all = std::collections::BTreeMap::new();
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    all.extend(files(&path));
                } else {
                    all.insert(path.clone(), std::fs::read(&path).unwrap());
                }
            }
            all
        }
        let org = std::fs::read(crate::config::ORGANIZATION_CONFIG_PATH).ok();
        let before = files(root.path());
        let store = MemorySecretStore::default();
        let (result, _) = set_with_rule(
            &store,
            &["claude-code-oauth-token"],
            &proxy,
            ValueSource::Stdin,
            &path,
            &mut no_confirm,
        );
        result.unwrap();
        let mut after = files(root.path());
        let written = after
            .remove(&path)
            .expect("the user config.toml is written");
        assert!(
            String::from_utf8(written)
                .unwrap()
                .contains("[secret-store-rules.claude-code-oauth-token]")
        );
        assert_eq!(after, before, "only the user config.toml changed");
        assert_eq!(
            std::fs::read(crate::config::ORGANIZATION_CONFIG_PATH).ok(),
            org
        );
    }

    // Each stored-secret service of the library writes a copy of its
    // entry as the rule (gominimal/arch#209).
    #[test]
    fn secret_set_services_resolve_to_their_rules() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemorySecretStore::default();
        let sentry = ["sentry.io", "us.sentry.io", "de.sentry.io"];
        let expected: [(&str, &[&str], &str, Option<&str>); 5] = [
            (
                "anthropic-api-key",
                &["api.anthropic.com"],
                "x-api-key",
                None,
            ),
            (
                "claude-code-oauth-token",
                &["api.anthropic.com"],
                "Authorization",
                Some("Bearer "),
            ),
            (
                "cloudflare-api-token",
                &["api.cloudflare.com"],
                "Authorization",
                Some("Bearer "),
            ),
            ("linear-api-key", &["api.linear.app"], "Authorization", None),
            (
                "sentry-auth-token",
                &sentry,
                "Authorization",
                Some("Bearer "),
            ),
        ];
        for (name, authorities, header, prefix) in expected {
            let id = name.to_owned();
            let (result, _) = set_with_rule(
                &store,
                &[&id],
                &proxy,
                ValueSource::Stdin,
                &path,
                &mut no_confirm,
            );
            result.unwrap();
            let rule = StoreRuleConfig {
                authorities: authorities.iter().map(|a| (*a).to_owned()).collect(),
                ..header_rule("unused", header, prefix)
            };
            assert_eq!(written_rules(&path).get(&id), Some(&rule), "{name}");
        }
        // A library name takes no rule flag of its own: the library sets
        // its rule, and the conflict ends with exit 3.
        for flags in [
            &["--authority", "a.example.com", "--header", "x"][..],
            &[
                "--authority",
                "a.example.com",
                "--header",
                "x",
                "--prefix",
                "y",
            ],
            &["--authority", "a.example.com", "--basic-auth", "user"],
        ] {
            let mut argv = vec!["claude-code-oauth-token"];
            argv.extend_from_slice(flags);
            let err = refuse_set_args(&set_args(&argv)).expect_err("refused");
            assert!(
                err.downcast_ref::<SecretRuleConflict>().is_some(),
                "{flags:?}: {err:#}"
            );
        }
    }

    // A library name whose secret is a sign-in (naming `min auth login`),
    // and one that gives hosts only, are refused before the value is read.
    // A library name with rule flags of its own is refused with exit 3, as
    // its rule is the library's. `--service` and `--preset` are not flags.
    #[test]
    fn secret_set_library_name_refusals() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemorySecretStore::default();
        let cases: [(&[&str], String); 3] = [
            (
                &["github"],
                "min secret set refused github: the secret of github is your sign-in, not a \
                 stored value. Run `min auth login` to sign in."
                    .to_owned(),
            ),
            // A host-only entry has no secret to store.
            (
                &["claude-code"],
                "min secret set refused claude-code: claude-code gives hosts only and has no \
                 secret to store. To let a box reach its hosts, add \"claude-code\" to \
                 network.uses in minimal.toml, or start the box with --allow-service \
                 claude-code."
                    .to_owned(),
            ),
            (
                &[
                    "anthropic-api-key",
                    "--authority",
                    "api.example.com",
                    "--header",
                    "X-Key",
                ],
                "min secret set refused --authority, --header for anthropic-api-key: \
                 anthropic-api-key is a service of the library, which sets its rule. Run \
                 `min secret set anthropic-api-key` without them, or store your own rule \
                 under another name."
                    .to_owned(),
            ),
        ];
        for (argv, message) in &cases {
            for source in [ValueSource::Terminal, ValueSource::Stdin] {
                let mut out = Vec::new();
                let err = run_set_with_rule(
                    &store,
                    &set_args(argv),
                    &proxy,
                    source,
                    &mut no_terminal,
                    &mut PanicRead,
                    &mut out,
                    Some(RuleTarget {
                        path: &path,
                        confirm: &mut no_confirm,
                        notice: &mut std::io::sink(),
                        control: None,
                        organization: Path::new("/nonexistent/org.toml"),
                        ask: &mut no_ask,
                    }),
                )
                .expect_err("refused");
                assert_eq!(&format!("{err:#}"), message);
                assert!(out.is_empty());
            }
            // The args check that `cmd_secret_set` runs first refuses it too.
            assert!(refuse_set_args(&set_args(argv)).is_err(), "{argv:?}");
        }
        // The rule conflict ends with exit 3.
        let conflict = refuse_set_args(&set_args(&[
            "anthropic-api-key",
            "--authority",
            "api.example.com",
            "--header",
            "X-Key",
        ]))
        .expect_err("a library name takes no rule flags");
        assert!(conflict.downcast_ref::<SecretRuleConflict>().is_some());
        assert_eq!(SecretRuleConflict::EXIT_CODE, 3);
        // A rule given with a sign-in name or a hosts-only name is the rule
        // conflict too, whatever the entry's secret.
        for name in ["github", "claude-code"] {
            let err = refuse_set_args(&set_args(&[
                name,
                "--authority",
                "api.example.com",
                "--header",
                "X-Key",
            ]))
            .expect_err("a library name takes no rule");
            assert!(
                err.downcast_ref::<SecretRuleConflict>().is_some(),
                "{name}: {err:#}"
            );
        }
        assert!(store.value("anthropic-api-key").is_none());
        assert!(!path.exists());

        // A name that is not in the library is a secret of its own, with
        // or without rule flags.
        refuse_set_args(&set_args(&["openai"])).expect("a name of your own");
        refuse_set_args(&set_args(&[
            "openai",
            "--authority",
            "api.openai.com",
            "--header",
            "Authorization",
        ]))
        .expect("a name of your own takes rule flags");

        // A rule flag given without the flags it needs is a usage error,
        // exit 2, for a library name as for any other.
        let Err(err) = crate::Cli::try_parse_from([
            "min",
            "secret",
            "set",
            "anthropic-api-key",
            "--authority",
            "api.anthropic.com",
        ]) else {
            panic!("--authority needs --header or --basic-auth");
        };
        assert_eq!(err.exit_code(), 2);

        for flag in ["--service", "--preset"] {
            let Err(err) = crate::Cli::try_parse_from([
                "min",
                "secret",
                "set",
                "claude-code-oauth-token",
                flag,
                "claude-code-oauth-token",
            ]) else {
                panic!("{flag} is not a flag of min secret set");
            };
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{flag}"
            );
        }
    }

    #[test]
    fn secret_set_refuses_deny_set_rule_before_reading_value() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, EXISTING).unwrap();
        let store = MemorySecretStore::default();
        for (argv, named) in [
            (
                &[
                    "k",
                    "--authority",
                    "api.github.com",
                    "--header",
                    "Authorization",
                ][..],
                "api.github.com",
            ),
            (
                &["k", "--authority", "host.min.internal", "--header", "X-Key"],
                "host.min.internal",
            ),
            (
                &["k", "--authority", "api.example.com", "--header", "Cookie"],
                "the header Cookie",
            ),
            (
                &[
                    "k",
                    "--authority",
                    "api.example.com",
                    "--header",
                    "Proxy-Authorization",
                ],
                "the header Proxy-Authorization",
            ),
            (
                &[
                    "k",
                    "--authority",
                    "https://api.example.com/",
                    "--header",
                    "X-Key",
                ],
                "--authority value \"https://api.example.com/\"",
            ),
            (
                &[
                    "k",
                    "--authority",
                    "api.example.com",
                    "--basic-auth",
                    "token",
                ],
                "--basic-auth value \"token\"",
            ),
        ] {
            for source in [ValueSource::Terminal, ValueSource::Stdin] {
                let mut out = Vec::new();
                let err = run_set_with_rule(
                    &store,
                    &set_args(argv),
                    &proxy,
                    source,
                    &mut no_terminal,
                    &mut PanicRead,
                    &mut out,
                    Some(RuleTarget {
                        path: &path,
                        confirm: &mut no_confirm,
                        notice: &mut std::io::sink(),
                        control: None,
                        organization: Path::new("/nonexistent/org.toml"),
                        ask: &mut no_ask,
                    }),
                )
                .expect_err("refused");
                let text = format!("{err:#}");
                assert!(
                    text.starts_with("min secret set refused the rule for k, and stored nothing"),
                    "{text}"
                );
                assert!(text.contains(named), "{named}: {text}");
                assert!(out.is_empty());
            }
        }
        assert!(store.value("k").is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), EXISTING);
    }

    // A secret of your own, declined: the rule stays, and running the
    // command without rule flags keeps it and stores the value.
    #[test]
    fn secret_set_declined_custom_rule_says_how_to_keep_it() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemorySecretStore::default();
        std::fs::write(&path, EXISTING).unwrap();
        let (result, out) = set_with_rule(
            &store,
            &[
                "claude",
                "--authority",
                "api.example.com",
                "--header",
                "X-Other",
            ],
            &proxy,
            ValueSource::Terminal,
            &path,
            &mut |_: &str| Ok(false),
        );
        let text = format!("{:#}", result.expect_err("declined"));
        assert!(
            text.contains(
                "the rule for claude is unchanged. To keep the rule and store the value, run \
                 `min secret set claude` without rule flags."
            ),
            "{text}"
        );
        assert!(out.is_empty());
        assert!(store.value("claude").is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), EXISTING);
    }

    #[test]
    fn secret_set_shows_rule_change_and_asks() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemorySecretStore::default();

        // Declined: neither the item nor the rule is written.
        std::fs::write(&path, existing_service()).unwrap();
        let mut shown = Vec::new();
        let (result, out) = set_with_rule(
            &store,
            &["claude-code-oauth-token"],
            &proxy,
            ValueSource::Terminal,
            &path,
            &mut |change: &str| {
                shown.push(change.to_owned());
                Ok(false)
            },
        );
        let text = format!("{:#}", result.expect_err("declined"));
        assert!(
            text.contains("the rule for claude-code-oauth-token is unchanged"),
            "{text}"
        );
        // A library name's rule is the library's, so the way to keep another
        // rule is another name.
        assert!(
            text.contains(
                "claude-code-oauth-token is a service of the library, so `min secret set \
                 claude-code-oauth-token` always writes the library's rule. To keep your rule, \
                 store the secret under another name."
            ),
            "{text}"
        );
        assert!(out.is_empty());
        assert!(store.value("claude-code-oauth-token").is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), existing_service());
        assert_eq!(
            shown,
            [format!(
                "{} has a different secret-store rule for claude-code-oauth-token.\n\
                 Current rule:\n  authorities: api.anthropic.com\n  injection:   header x-api-key\n  consent:     none\n\
                 New rule:\n  authorities: api.anthropic.com\n  injection:   header Authorization, prefix \"Bearer \"\n  consent:     none",
                path.display()
            )]
        );

        // Confirmed: the rule is replaced and the value from the terminal
        // is stored.
        let mut asked = 0;
        let (result, out) = set_with_rule(
            &store,
            &["claude-code-oauth-token"],
            &proxy,
            ValueSource::Terminal,
            &path,
            &mut |_: &str| {
                asked += 1;
                Ok(true)
            },
        );
        result.unwrap();
        assert_eq!(asked, 1);
        assert_eq!(out, "claude-code-oauth-token\n");
        assert_eq!(
            store.value("claude-code-oauth-token").as_deref(),
            Some(&b"typed"[..])
        );
        let rules = written_rules(&path);
        // The rule carries no consent (BEP-094).
        assert_eq!(
            rules.get("claude-code-oauth-token"),
            Some(&header_rule(
                "api.anthropic.com",
                "Authorization",
                Some("Bearer ")
            ))
        );
        assert!(rules.contains_key("other"));

        // The same rule again is not a change, so nothing is asked.
        let (result, _) = set_with_rule(
            &store,
            &["claude-code-oauth-token"],
            &proxy,
            ValueSource::Terminal,
            &path,
            &mut no_confirm,
        );
        result.unwrap();
    }

    #[test]
    fn secret_set_rule_change_without_tty_needs_yes() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, existing_service()).unwrap();
        let store = MemorySecretStore::default();
        store
            .set("claude-code-oauth-token", b"old", &proxy)
            .expect("the old value is stored");
        for source in [
            ValueSource::Stdin,
            ValueSource::Absent,
            ValueSource::NoInput,
        ] {
            let mut out = Vec::new();
            let err = run_set_with_rule(
                &store,
                &set_args(&["claude-code-oauth-token"]),
                &proxy,
                source,
                &mut no_terminal,
                &mut PanicRead,
                &mut out,
                Some(RuleTarget {
                    path: &path,
                    confirm: &mut no_confirm,
                    notice: &mut std::io::sink(),
                    control: None,
                    organization: Path::new("/nonexistent/org.toml"),
                    ask: &mut no_ask,
                }),
            )
            .expect_err("refused");
            let text = format!("{err:#}");
            assert!(
                text.starts_with("min secret set stored nothing and changed no rule"),
                "{text}"
            );
            assert!(text.contains("cannot ask you to confirm"), "{text}");
            assert!(text.contains("Current rule:"), "{text}");
            assert!(text.contains("New rule:"), "{text}");
            assert!(
                text.ends_with("Run the command again with --yes to replace the rule."),
                "{text}"
            );
            assert!(out.is_empty());
        }
        assert_eq!(
            store.value("claude-code-oauth-token").as_deref(),
            Some(&b"old"[..])
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), existing_service());
    }

    #[test]
    fn secret_set_yes_replaces_rule_without_asking() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = MemorySecretStore::default();
        for (source, flag) in [(ValueSource::Stdin, "--yes"), (ValueSource::Terminal, "-y")] {
            std::fs::write(&path, existing_service()).unwrap();
            let (result, out) = set_with_rule(
                &store,
                &["claude-code-oauth-token", flag],
                &proxy,
                source,
                &path,
                &mut no_confirm,
            );
            result.unwrap();
            assert_eq!(out, "claude-code-oauth-token\n");
            let rules = written_rules(&path);
            // The rule changes from `x-api-key` to a Bearer `Authorization`
            // with no prompt, and the hand-set `ask` stays (review finding
            // 4371881769).
            assert_eq!(
                rules.get("claude-code-oauth-token"),
                Some(&header_rule(
                    "api.anthropic.com",
                    "Authorization",
                    Some("Bearer ")
                ))
            );
            assert!(rules.contains_key("other"));
        }
        assert_eq!(
            store.value("claude-code-oauth-token").as_deref(),
            Some(&b"typed"[..])
        );
    }

    /// Review finding 4371881775: `--yes` with new rule flags keeps the
    /// rule's `store`, and one line names the rule and what changes.
    #[test]
    fn secret_set_yes_replaces_rule_without_asking_keeps_store() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[secret-store-rules.claude]\nstore = \"keychain\"\n\
             authorities = [\"api.anthropic.com\"]\nheader = \"x-api-key\"\n",
        )
        .unwrap();
        let store = MemorySecretStore::default();
        let mut out = Vec::new();
        let mut notice = Vec::new();
        run_set_with_rule(
            &store,
            &set_args(&[
                "claude",
                "--authority",
                "api.example.com",
                "--header",
                "Authorization",
                "--prefix",
                "Bearer ",
                "--yes",
            ]),
            &proxy,
            ValueSource::Stdin,
            &mut no_terminal,
            &mut &b"piped\n"[..],
            &mut out,
            Some(RuleTarget {
                path: &path,
                confirm: &mut no_confirm,
                notice: &mut notice,
                control: None,
                organization: Path::new("/nonexistent/org.toml"),
                ask: &mut no_ask,
            }),
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "claude\n");
        assert_eq!(store.value("claude").as_deref(), Some(&b"piped"[..]));
        let written = written_rules(&path).remove("claude").expect("the rule");
        assert_eq!(written.store.as_deref(), Some("keychain"));
        // The user configuration carries no consent (BEP-094), so the
        // rule `--yes` writes has none.
        assert_eq!(written.action, None);
        assert_eq!(
            StoreRuleConfig {
                store: None,
                action: None,
                ..written
            },
            header_rule("api.example.com", "Authorization", Some("Bearer "))
        );
        assert_eq!(
            String::from_utf8(notice).unwrap(),
            format!(
                "min secret set replaces the rule for claude in {}: \
                 authorities api.anthropic.com becomes api.example.com, \
                 and injection header x-api-key becomes header Authorization, prefix \"Bearer \".\n",
                path.display()
            )
        );
    }

    /// A store whose `set` always fails.
    struct RefusingStore;
    impl SecretStore for RefusingStore {
        fn name(&self) -> &'static str {
            NATIVE_STORE
        }
        fn set(&self, _: &str, _: &[u8], _: &Path) -> Result<(), StoreError> {
            Err(StoreError::Refused {
                store: NATIVE_STORE,
                action: "store the item",
                detail: "the keychain is locked".into(),
            })
        }
        fn list(&self, _: &Path) -> Result<Vec<bep::store::ItemInfo>, StoreError> {
            Ok(Vec::new())
        }
        fn remove(&self, _: &str) -> Result<bool, StoreError> {
            Err(StoreError::Refused {
                store: NATIVE_STORE,
                action: "remove the item",
                detail: "the keychain is locked".into(),
            })
        }
    }

    /// A store that refuses to remove the item after another program
    /// edited the configuration at its path.
    struct EditingStore(PathBuf);
    impl SecretStore for EditingStore {
        fn name(&self) -> &'static str {
            NATIVE_STORE
        }
        fn set(&self, _: &str, _: &[u8], _: &Path) -> Result<(), StoreError> {
            Ok(())
        }
        fn list(&self, _: &Path) -> Result<Vec<bep::store::ItemInfo>, StoreError> {
            Ok(Vec::new())
        }
        fn remove(&self, _: &str) -> Result<bool, StoreError> {
            std::fs::write(&self.0, "# edited\n").unwrap();
            RefusingStore.remove("")
        }
    }

    /// A store that gets no answer to a change.
    struct UnansweredStore;
    impl SecretStore for UnansweredStore {
        fn name(&self) -> &'static str {
            NATIVE_STORE
        }
        fn set(&self, _: &str, _: &[u8], _: &Path) -> Result<(), StoreError> {
            Err(Self::unsettled())
        }
        fn list(&self, _: &Path) -> Result<Vec<bep::store::ItemInfo>, StoreError> {
            Ok(Vec::new())
        }
        fn remove(&self, _: &str) -> Result<bool, StoreError> {
            Err(Self::unsettled())
        }
    }
    impl UnansweredStore {
        fn unsettled() -> StoreError {
            StoreError::ChangeUnsettled {
                detail: "Secret Service did not answer in 60 s. Secret Service can still make the \
                         change, or it made a part of it"
                    .into(),
            }
        }
    }

    /// Merged gominimal/arch#209: the rule `set` writes names its item by
    /// `<id>` as its `id_glob`, so an `<id>` with a character a glob does
    /// not read as itself is refused, with a rule flag of either form,
    /// before the value is read.
    #[test]
    fn secret_set_refuses_a_pattern_character_in_a_rule_id() {
        struct Unread;
        impl Read for Unread {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                panic!("the value is read before the refusal")
            }
        }
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();
        for c in ['*', '?', '[', '{', '\\'] {
            let id = format!("claude-code-oauth-token{c}");
            for flags in [
                vec![],
                vec![
                    "--authority",
                    "api.example.com",
                    "--header",
                    "Authorization",
                ],
            ] {
                let mut argv = vec![id.as_str()];
                argv.extend(flags);
                let err = run_set_with_rule(
                    &store,
                    &set_args(&argv),
                    &proxy,
                    ValueSource::Stdin,
                    &mut no_terminal,
                    &mut Unread,
                    &mut Vec::new(),
                    None,
                )
                .expect_err("refused");
                assert!(
                    format!("{err:#}").starts_with("min secret set refused the name"),
                    "{id}: {err:#}"
                );
            }
        }
        assert_eq!(store.value("claude-code-oauth-token"), None);
    }

    // Review finding 4759543025: when the store cannot say whether the item
    // went, `rm` keeps the rule removed and says the item's state is
    // unknown, so no rule outlives its item.
    #[test]
    fn secret_rm_unsettled_keeps_the_rule_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, RM_RULES).unwrap();
        let (result, out, _, _) = rm_with_rule(
            &UnansweredStore,
            &rm_args("claude", true),
            &path,
            false,
            false,
        );
        assert_eq!(
            format!("{:#}", result.expect_err("unsettled")),
            format!(
                "min secret rm cannot tell whether it removed claude: Secret Service did not \
                 answer in 60 s. Secret Service can still make the change, or it made a part of \
                 it. Run the command again. It removed the rule for claude from {}. Run `min \
                 secret list` to see whether claude is still stored.",
                path.display()
            )
        );
        assert!(out.is_empty());
        let rules = written_rules(&path);
        assert!(!rules.contains_key("claude"));
        assert!(rules.contains_key("other"));
    }

    // A change that got no answer can still be made, so neither command
    // says that it changed nothing.
    #[test]
    fn secret_change_with_no_answer_says_the_outcome_is_unknown() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, existing_service()).unwrap();
        let (result, out) = set_with_rule(
            &UnansweredStore,
            &["claude-code-oauth-token", "--yes"],
            &proxy,
            ValueSource::Stdin,
            &path,
            &mut no_confirm,
        );
        assert_eq!(
            format!("{:#}", result.expect_err("no answer")),
            format!(
                "min secret set cannot tell whether it stored claude-code-oauth-token. The rule for claude-code-oauth-token in {} \
                 is back as it was: Secret Service did not answer in 60 s. Secret Service can \
                 still make the change, or it made a part of it. Run the command again.",
                path.display()
            )
        );
        assert!(out.is_empty());

        let args = SecretRmArgs {
            id: "claude-code-oauth-token".into(),
            store: None,
            yes: false,
        };
        let mut out = Vec::new();
        assert_eq!(
            format!(
                "{:#}",
                run_rm(&UnansweredStore, &args, &mut out).unwrap_err()
            ),
            "min secret rm cannot tell whether it removed claude-code-oauth-token: Secret Service did not answer \
             in 60 s. Secret Service can still make the change, or it made a part of it. Run \
             the command again."
        );
    }

    #[test]
    fn secret_set_partial_failure_restores_both() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        // The item fails after the rule is written: the file is put back,
        // and the error names the item step.
        std::fs::write(&path, existing_service()).unwrap();
        let (result, out) = set_with_rule(
            &RefusingStore,
            &["claude-code-oauth-token", "--yes"],
            &proxy,
            ValueSource::Stdin,
            &path,
            &mut no_confirm,
        );
        let text = format!("{:#}", result.expect_err("store failed"));
        assert!(
            text.starts_with("min secret set did not store claude-code-oauth-token"),
            "{text}"
        );
        assert!(text.contains("is back as it was"), "{text}");
        assert!(text.contains("the keychain is locked"), "{text}");
        assert!(out.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), existing_service());

        // With no file before, no file after.
        std::fs::remove_file(&path).unwrap();
        let (result, _) = set_with_rule(
            &RefusingStore,
            &["claude-code-oauth-token"],
            &proxy,
            ValueSource::Stdin,
            &path,
            &mut no_confirm,
        );
        assert!(result.is_err());
        assert!(!path.exists());

        // The rule fails: the item keeps its old value, and the error names
        // the rule step. An inline table parses but cannot take a section.
        let inline = "secret-store-rules = {}\n";
        std::fs::write(&path, inline).unwrap();
        let store = MemorySecretStore::default();
        store
            .set("claude-code-oauth-token", b"old", &proxy)
            .unwrap();
        let (result, out) = set_with_rule(
            &store,
            &["claude-code-oauth-token"],
            &proxy,
            ValueSource::Stdin,
            &path,
            &mut no_confirm,
        );
        let text = format!("{:#}", result.expect_err("rule failed"));
        assert!(
            text.starts_with(
                "min secret set stored nothing: it did not write the rule for claude-code-oauth-token"
            ),
            "{text}"
        );
        assert!(text.contains("inline table"), "{text}");
        assert!(out.is_empty());
        assert_eq!(
            store.value("claude-code-oauth-token").as_deref(),
            Some(&b"old"[..])
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), inline);
    }

    #[test]
    fn secret_set_without_rule_flags_leaves_rule_unchanged() {
        let (_dir, proxy) = proxy();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, EXISTING).unwrap();
        let store = MemorySecretStore::default();
        for source in [ValueSource::Stdin, ValueSource::Terminal] {
            let (result, out) =
                set_with_rule(&store, &["claude"], &proxy, source, &path, &mut no_confirm);
            result.unwrap();
            assert_eq!(out, "claude\n");
        }
        assert_eq!(store.value("claude").as_deref(), Some(&b"typed"[..]));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), EXISTING);
        // `--yes` alone is not a rule flag.
        let (result, _) = set_with_rule(
            &store,
            &["claude", "--yes"],
            &proxy,
            ValueSource::Stdin,
            &path,
            &mut no_confirm,
        );
        result.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), EXISTING);
        // No file is created either.
        let missing = dir.path().join("none").join("config.toml");
        let (result, _) = set_with_rule(
            &store,
            &["claude"],
            &proxy,
            ValueSource::Stdin,
            &missing,
            &mut no_confirm,
        );
        result.unwrap();
        assert!(!missing.exists());
    }

    /// A control socket at `path` that takes one connection, answers its
    /// one line with `reply`, and gives the line it read.
    fn fake_proxy(path: &Path, reply: &'static str) -> std::thread::JoinHandle<String> {
        use std::io::{BufRead as _, BufReader};
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut read = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            read.read_line(&mut line).unwrap();
            (&stream).write_all(reply.as_bytes()).unwrap();
            line
        })
    }

    /// Run `set` with the rule flags for `openai`, a rule file in `dir` and
    /// the control socket at `control`. Gives the result and the notice.
    fn set_asking(
        store: &dyn SecretStore,
        proxy: &Path,
        dir: &Path,
        control: &Path,
    ) -> (anyhow::Result<()>, String) {
        let path = dir.join("config.toml");
        let mut notice = Vec::new();
        let result = run_set_with_rule(
            store,
            &set_args(&[
                "openai",
                "--authority",
                "api.openai.com",
                "--header",
                "Authorization",
            ]),
            proxy,
            ValueSource::Stdin,
            &mut || Ok(Zeroizing::new("typed".to_owned())),
            &mut &b"piped\n"[..],
            &mut Vec::new(),
            Some(RuleTarget {
                path: &path,
                confirm: &mut no_confirm,
                notice: &mut notice,
                control: Some(control),
                organization: Path::new("/nonexistent/org.toml"),
                ask: &mut no_ask,
            }),
        );
        (result, String::from_utf8(notice).unwrap())
    }

    // BEP-013, #2746: after `set` writes a rule, it asks a running proxy to
    // re-certify its root, so the next box trusts the authority with no
    // restart. A proxy that did not re-issue or publish the root is named
    // with the authority. With no proxy running, `set` prints nothing new.
    #[test]
    fn secret_set_asks_a_running_proxy_to_recertify() {
        let (_dir, proxy) = proxy();
        let store = MemorySecretStore::default();

        // A running proxy that re-certifies: the request goes, and nothing
        // more prints.
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("control.sock");
        let asked = fake_proxy(&control, "{\"ok\":true}\n");
        let (result, notice) = set_asking(&store, &proxy, dir.path(), &control);
        result.unwrap();
        assert_eq!(asked.join().unwrap(), "{\"op\":\"recertify_root\"}\n");
        assert_eq!(notice, "");
        assert_eq!(store.value("openai").as_deref(), Some(&b"piped"[..]));

        // A running proxy that did not publish: the rule stays saved, and
        // the notice names the authority.
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("control.sock");
        let asked = fake_proxy(
            &control,
            "{\"ok\":false,\"error\":\"the root certificate was not written to /id.json: denied\"}\n",
        );
        let (result, notice) = set_asking(&store, &proxy, dir.path(), &control);
        result.unwrap();
        assert_eq!(asked.join().unwrap(), "{\"op\":\"recertify_root\"}\n");
        assert_eq!(
            notice,
            "min secret set saved the rule for openai. \
             The Box Egress Proxy did not update its root certificate for api.openai.com: \
             the root certificate was not written to /id.json: denied. \
             A box created before the proxy updates its root certificate does not reach api.openai.com.\n"
        );
        assert!(written_rules(&dir.path().join("config.toml")).contains_key("openai"));

        // No proxy running: nothing new prints.
        let dir = tempfile::tempdir().unwrap();
        let (result, notice) =
            set_asking(&store, &proxy, dir.path(), &dir.path().join("control.sock"));
        result.unwrap();
        assert_eq!(notice, "");
        assert!(written_rules(&dir.path().join("config.toml")).contains_key("openai"));
    }

    // ---- BEP-079 (a library name), BEP-093 to BEP-098, BEP-053: a rule file that
    // `min` cannot replace, and the failures around it ----

    const SERVICE: &str = "claude-code-oauth-token";
    /// The value the tests store. It must never appear in what is printed
    /// (CFW-005).
    const SECRET: &str = "hunter2-the-secret-value";

    fn root() -> bool {
        nix::unistd::Uid::effective().is_root()
    }

    fn read_only(path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).unwrap();
    }

    /// What one run of `set` against a read-only `config.toml` did.
    struct Ran {
        result: anyhow::Result<()>,
        out: String,
        notice: String,
        questions: Vec<String>,
    }

    /// Run `set` for the service with `extra` flags. `answer` is the reply to
    /// the store-anyway question. The terminal and standard input both give
    /// [`SECRET`].
    fn set_service(
        store: &dyn SecretStore,
        extra: &[&str],
        source: ValueSource,
        path: &Path,
        organization: &Path,
        answer: bool,
    ) -> Ran {
        let (_dir, proxy) = proxy();
        let mut argv = vec![SERVICE];
        argv.extend_from_slice(extra);
        let mut out = Vec::new();
        let mut notice = Vec::new();
        let mut questions = Vec::new();
        let mut ask = |question: &str| {
            questions.push(question.to_owned());
            Ok(answer)
        };
        let result = run_set_with_rule(
            store,
            &set_args(&argv),
            &proxy,
            source,
            &mut || Ok(Zeroizing::new(SECRET.to_owned())),
            &mut format!("{SECRET}\n").as_bytes(),
            &mut out,
            Some(RuleTarget {
                path,
                confirm: &mut no_confirm,
                notice: &mut notice,
                control: None,
                organization,
                ask: &mut ask,
            }),
        );
        Ran {
            result,
            out: String::from_utf8(out).unwrap(),
            notice: String::from_utf8(notice).unwrap(),
            questions,
        }
    }

    /// A read-only `config.toml` holding `text`, and the path of an
    /// organization file that does not exist.
    fn read_only_config(text: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, text).unwrap();
        read_only(&path);
        let organization = dir.path().join("org.toml");
        (dir, path, organization)
    }

    fn store_with_old(proxy_dir: &Path) -> MemorySecretStore {
        let store = MemorySecretStore::default();
        store
            .set(SERVICE, b"old", &proxy_dir.join("bep"))
            .expect("the old value is stored");
        store
    }

    #[test]
    fn secret_set_library_name_refuses_non_native_store() {
        for store in ["gatehouse", "vault"] {
            let err = refuse_set_args(&set_args(&[SERVICE, "--store", store]))
                .expect_err("a service resolves to the native store");
            let text = format!("{err:#}");
            assert!(
                text.contains(&format!("refused --store {store} for {SERVICE}")),
                "{text}"
            );
            assert!(text.contains("an item of the host's own store"), "{text}");
        }
        refuse_set_args(&set_args(&[SERVICE, "--store", NATIVE_STORE]))
            .expect("the native store is the one a service resolves to");
    }

    #[test]
    fn secret_set_asks_before_storing_when_rule_file_cannot_be_written() {
        if root() {
            return;
        }
        let (dir, path, org) = read_only_config("# mine\n");
        let store = MemorySecretStore::default();
        let ran = set_service(&store, &[], ValueSource::Terminal, &path, &org, true);
        ran.result.expect("a yes stores the item and exits 0");
        assert_eq!(ran.questions.len(), 1);
        assert_eq!(store.value(SERVICE).as_deref(), Some(SECRET.as_bytes()));
        assert_eq!(ran.out, format!("{SERVICE}\n"));
        // CFW-004: the path, the reason and the lines, on the notice stream.
        assert!(
            ran.notice.contains(&path.display().to_string()),
            "{}",
            ran.notice
        );
        assert!(ran.notice.contains("was not changed"), "{}", ran.notice);
        assert!(
            ran.notice
                .contains(&format!("[secret-store-rules.{SERVICE}]")),
            "{}",
            ran.notice
        );
        assert!(ran.notice.contains("api.anthropic.com"), "{}", ran.notice);
        // CFW-002: the file is as it was.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "# mine\n");
        drop(dir);
    }

    #[test]
    fn added_lines_hold_no_secret_value() {
        if root() {
            return;
        }
        for source in [ValueSource::Terminal, ValueSource::Stdin] {
            let (_dir, path, org) = read_only_config("");
            let store = MemorySecretStore::default();
            let ran = set_service(&store, &["--yes"], source, &path, &org, true);
            ran.result.expect("stored");
            assert!(!ran.notice.contains(SECRET), "{}", ran.notice);
            assert!(!ran.out.contains(SECRET), "{}", ran.out);
            assert!(ran.questions.iter().all(|q| !q.contains(SECRET)));
        }
    }

    #[test]
    fn secret_set_question_says_item_is_unused_without_rule() {
        if root() {
            return;
        }
        let (_dir, path, org) = read_only_config("");
        let ran = set_service(
            &MemorySecretStore::default(),
            &[],
            ValueSource::Terminal,
            &path,
            &org,
            true,
        );
        ran.result.unwrap();
        assert_eq!(
            ran.questions,
            [format!(
                "min secret set did not write the rule for {SERVICE}. No box uses {SERVICE} \
                 until you add the rule."
            )]
        );
    }

    #[test]
    fn secret_set_declined_store_leaves_item_and_value_unchanged() {
        if root() {
            return;
        }
        let (dir, path, org) = read_only_config("");
        let store = store_with_old(dir.path());
        let ran = set_service(&store, &[], ValueSource::Terminal, &path, &org, false);
        let text = format!("{:#}", ran.result.expect_err("a no fails the command"));
        assert!(text.starts_with("min secret set stored nothing"), "{text}");
        assert!(text.contains("Add the lines above"), "{text}");
        assert!(ran.out.is_empty());
        assert_eq!(store.value(SERVICE).as_deref(), Some(&b"old"[..]));
    }

    #[test]
    fn secret_set_without_terminal_needs_yes_to_store_without_rule() {
        if root() {
            return;
        }
        for source in [
            ValueSource::Stdin,
            ValueSource::NoInput,
            ValueSource::Absent,
        ] {
            let (dir, path, org) = read_only_config("");
            let store = store_with_old(dir.path());
            let ran = set_service(&store, &[], source, &path, &org, true);
            let text = format!("{:#}", ran.result.expect_err("no terminal, no yes"));
            assert!(text.contains("--yes"), "{text}");
            assert!(ran.questions.is_empty());
            assert_eq!(store.value(SERVICE).as_deref(), Some(&b"old"[..]));
            // The lines are still printed, so the person can add them.
            assert!(
                ran.notice.contains("[secret-store-rules."),
                "{}",
                ran.notice
            );
        }
    }

    #[test]
    fn secret_set_yes_stores_item_without_asking_when_rule_file_cannot_be_written() {
        if root() {
            return;
        }
        let (_dir, path, org) = read_only_config("");
        let store = MemorySecretStore::default();
        let ran = set_service(&store, &["--yes"], ValueSource::Stdin, &path, &org, false);
        ran.result.expect("--yes answers the question");
        assert!(ran.questions.is_empty());
        assert_eq!(store.value(SERVICE).as_deref(), Some(SECRET.as_bytes()));
    }

    /// An organization file with a rule for the service.
    fn org_rule(dir: &Path, authority: &str) -> PathBuf {
        let org = dir.join("org.toml");
        std::fs::write(
            &org,
            format!(
                "[secret-store-rules.{SERVICE}]\nauthorities = [\"{authority}\"]\n\
                 header = \"Authorization\"\nprefix = \"Bearer \"\n"
            ),
        )
        .unwrap();
        org
    }

    #[test]
    fn secret_set_says_existing_rule_already_has_the_fields() {
        if root() {
            return;
        }
        let (dir, path, _) = read_only_config("");
        let org = org_rule(dir.path(), "api.anthropic.com");
        let store = MemorySecretStore::default();
        let ran = set_service(&store, &[], ValueSource::Stdin, &path, &org, false);
        ran.result
            .expect("the same fields store without a question");
        assert!(ran.questions.is_empty());
        assert!(
            ran.notice.contains("already has these fields"),
            "{}",
            ran.notice
        );
        assert_eq!(store.value(SERVICE).as_deref(), Some(SECRET.as_bytes()));
    }

    #[test]
    fn secret_set_question_names_old_authorities_for_differing_rule() {
        if root() {
            return;
        }
        let (dir, path, _) = read_only_config("");
        let org = org_rule(dir.path(), "old.example.com");
        let store = MemorySecretStore::default();
        let ran = set_service(&store, &[], ValueSource::Terminal, &path, &org, true);
        ran.result.expect("a yes stores the item");
        assert_eq!(ran.questions.len(), 1);
        assert!(
            ran.questions[0].contains("old.example.com"),
            "{:?}",
            ran.questions
        );
        assert!(
            ran.questions[0].contains("sends the new value"),
            "{:?}",
            ran.questions
        );
        assert_eq!(store.value(SERVICE).as_deref(), Some(SECRET.as_bytes()));
    }

    #[test]
    fn secret_set_declined_differing_rule_store_leaves_item_and_value_unchanged() {
        if root() {
            return;
        }
        let (dir, path, _) = read_only_config("");
        let org = org_rule(dir.path(), "old.example.com");
        let store = store_with_old(dir.path());
        let ran = set_service(&store, &[], ValueSource::Terminal, &path, &org, false);
        let text = format!("{:#}", ran.result.expect_err("a no fails the command"));
        assert!(text.starts_with("min secret set stored nothing"), "{text}");
        assert_eq!(store.value(SERVICE).as_deref(), Some(&b"old"[..]));
    }

    #[test]
    fn secret_set_differing_rule_without_terminal_fails_even_with_yes() {
        if root() {
            return;
        }
        for source in [ValueSource::Stdin, ValueSource::NoInput] {
            let (dir, path, _) = read_only_config("");
            let org = org_rule(dir.path(), "old.example.com");
            let store = store_with_old(dir.path());
            let ran = set_service(&store, &["--yes"], source, &path, &org, true);
            let text = format!("{:#}", ran.result.expect_err("--yes does not answer"));
            assert!(text.contains("--yes does not answer"), "{text}");
            assert!(text.contains("old.example.com"), "{text}");
            assert!(ran.questions.is_empty());
            assert_eq!(store.value(SERVICE).as_deref(), Some(&b"old"[..]));
        }
    }

    /// A store whose `set` edits the configuration at `edit` first, so the
    /// rule cannot be put back, and then refuses. `remove` says whether the
    /// removal that BEP-098 tries works.
    struct FailingAfterEdit {
        edit: PathBuf,
        remove_works: bool,
        /// Whether the other program leaves the replacement rule in the file.
        /// When it does not, the rule that routed the old value is gone.
        keeps_rule: bool,
    }
    impl SecretStore for FailingAfterEdit {
        fn name(&self) -> &'static str {
            NATIVE_STORE
        }
        fn set(&self, id: &str, value: &[u8], proxy: &Path) -> Result<(), StoreError> {
            let refuse = |e: std::io::Error| StoreError::Refused {
                store: NATIVE_STORE,
                action: "store the item",
                detail: e.to_string(),
            };
            let edited = if self.keeps_rule {
                let mut text = std::fs::read_to_string(&self.edit).map_err(refuse)?;
                text.push_str("# edited by another program\n");
                text
            } else {
                "# edited by another program\n".to_owned()
            };
            std::fs::write(&self.edit, edited).map_err(refuse)?;
            RefusingStore.set(id, value, proxy)
        }
        fn list(&self, _: &Path) -> Result<Vec<bep::store::ItemInfo>, StoreError> {
            Ok(Vec::new())
        }
        fn remove(&self, id: &str) -> Result<bool, StoreError> {
            if self.remove_works {
                Ok(true)
            } else {
                RefusingStore.remove(id)
            }
        }
    }

    fn failed_restore(remove_works: bool) -> (String, PathBuf) {
        failed_restore_with(remove_works, true)
    }

    fn failed_restore_with(remove_works: bool, keeps_rule: bool) -> (String, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let store = FailingAfterEdit {
            edit: path.clone(),
            remove_works,
            keeps_rule,
        };
        let ran = set_service(
            &store,
            &[],
            ValueSource::Stdin,
            &path,
            &dir.path().join("org.toml"),
            false,
        );
        let text = format!("{:#}", ran.result.expect_err("the store refuses"));
        assert!(ran.out.is_empty());
        (text, path)
    }

    #[test]
    fn secret_set_failed_store_and_failed_restore_removes_item() {
        let (text, _) = failed_restore(true);
        assert!(text.contains("was not put back"), "{text}");
        assert!(text.contains("min removed"), "{text}");
    }

    #[test]
    fn secret_set_restore_failure_message_names_file_and_next_step() {
        let (text, path) = failed_restore(true);
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(
            text.contains(&format!("Run `min secret set {SERVICE}` again")),
            "{text}"
        );
    }

    // BEP-098: only a replacement rule that is still in force makes the old
    // value risky. When another edit has removed it, the item is kept.
    #[test]
    fn secret_set_failed_restore_with_replacement_rule_gone_keeps_item() {
        // `remove_works = false` would fail a removal, so a kept item is the
        // only way this message says so.
        let (text, path) = failed_restore_with(false, false);
        assert!(text.contains("is no longer in"), "{text}");
        assert!(text.contains("min kept"), "{text}");
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(!text.contains("min removed"), "{text}");
        assert!(!text.contains("min failed to remove"), "{text}");
    }

    // A rule `set` could not write through a dangling link is created at the
    // end of the chain, and a failed store takes it away again, leaving the
    // links.
    #[test]
    fn secret_set_failure_rolls_back_a_rule_created_through_a_dangling_link() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.toml");
        let mid = dir.path().join("mid.toml");
        let path = dir.path().join("config.toml");
        std::os::unix::fs::symlink(&real, &mid).unwrap();
        std::os::unix::fs::symlink(&mid, &path).unwrap();
        let (_proxy_dir, proxy) = proxy();
        let mut out = Vec::new();
        let result = run_set_with_rule(
            &RefusingStore,
            &set_args(&[SERVICE]),
            &proxy,
            ValueSource::Stdin,
            &mut no_terminal,
            &mut &b"value\n"[..],
            &mut out,
            Some(RuleTarget {
                path: &path,
                confirm: &mut no_confirm,
                notice: &mut std::io::sink(),
                control: None,
                organization: Path::new("/nonexistent/org.toml"),
                ask: &mut no_ask,
            }),
        );
        let text = format!("{:#}", result.expect_err("the store refuses"));
        assert!(text.contains("is back as it was"), "{text}");
        // The rule is gone from the end of the chain, and both links stay.
        assert!(!real.exists(), "the file the chain names was removed again");
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::symlink_metadata(&mid)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    // BEP-079: a rule for this name that belongs to another store is not
    // replaced by a native item's rule, and nothing is read or stored.
    #[test]
    fn secret_set_refuses_a_rule_that_belongs_to_another_store() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            format!(
                "[secret-store-rules.{SERVICE}]\nstore = \"vault\"\n\
                 authorities = [\"api.anthropic.com\"]\nheader = \"Authorization\"\n\
                 prefix = \"Bearer \"\n"
            ),
        )
        .unwrap();
        let store = MemorySecretStore::default();
        let (result, out) = set_with_rule(
            &store,
            &[SERVICE],
            &proxy().1,
            ValueSource::Stdin,
            &path,
            &mut no_confirm,
        );
        let text = format!("{:#}", result.expect_err("refused"));
        assert!(text.contains("already has a rule"), "{text}");
        assert!(text.contains("`vault`"), "{text}");
        assert!(out.is_empty());
        assert!(store.value(SERVICE).is_none());
    }

    // BEP-093 to BEP-096: a configuration that cannot be read is not "no
    // rule". Nothing is accepted on a guess.
    #[test]
    fn secret_set_refuses_when_the_effective_rules_cannot_be_read() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let (dir, path, _) = read_only_config("");
        let org = dir.path().join("org.toml");
        std::fs::write(&org, "not toml [").unwrap();
        for extra in [&["--yes"][..], &[][..]] {
            let store = MemorySecretStore::default();
            let ran = set_service(&store, extra, ValueSource::Stdin, &path, &org, true);
            let text = format!("{:#}", ran.result.expect_err("refused"));
            assert!(
                text.contains("did not read the organization rules"),
                "{text}"
            );
            assert!(store.value(SERVICE).is_none(), "{extra:?}");
        }
    }

    #[test]
    fn secret_set_removal_failure_message_names_rm_command() {
        let (text, path) = failed_restore(false);
        assert!(text.contains("min failed to remove"), "{text}");
        assert!(text.contains("can still send its old value"), "{text}");
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(
            text.contains(&format!("Run `min secret rm {SERVICE}`")),
            "{text}"
        );
    }

    #[test]
    fn secret_rm_unwritable_config_prints_lines_and_asks() {
        if root() {
            return;
        }
        let rule = format!(
            "[secret-store-rules.{SERVICE}]\nauthorities = [\"api.anthropic.com\"]\n\
             header = \"Authorization\"\nprefix = \"Bearer \"\n"
        );
        let args = rm_args(SERVICE, false);
        // A yes removes the item only; the file stays.
        let (dir, path, _) = read_only_config(&rule);
        let store = store_with_old(dir.path());
        let (result, out, notice, shown) = rm_with_rule(&store, &args, &path, true, true);
        result.expect("a yes removes the item");
        assert!(store.value(SERVICE).is_none());
        assert!(out.contains(&format!("Removed {SERVICE}")), "{out}");
        assert!(!out.contains("Removed the rule"), "{out}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), rule);
        let shown = shown.expect("the person was asked");
        assert!(shown.contains(&path.display().to_string()), "{shown}");
        assert!(shown.contains("Remove these lines"), "{shown}");
        assert!(
            shown.contains(&format!("[secret-store-rules.{SERVICE}]")),
            "{shown}"
        );
        assert_eq!(notice, "");
        // A no leaves the item.
        let (dir, path, _) = read_only_config(&rule);
        let store = store_with_old(dir.path());
        let (result, _, _, _) = rm_with_rule(&store, &args, &path, true, false);
        result.expect_err("a no removes nothing");
        assert_eq!(store.value(SERVICE).as_deref(), Some(&b"old"[..]));
        // No terminal and no --yes: refused, with the lines.
        let (result, _, _, _) = rm_with_rule(&store, &args, &path, false, true);
        let text = format!("{:#}", result.expect_err("cannot ask"));
        assert!(text.contains("--yes"), "{text}");
        assert!(text.contains("Remove these lines"), "{text}");
        assert_eq!(store.value(SERVICE).as_deref(), Some(&b"old"[..]));
        // --yes answers it, and prints the lines.
        let (result, _, notice, shown) =
            rm_with_rule(&store, &rm_args(SERVICE, true), &path, false, false);
        result.expect("--yes removes the item");
        assert!(shown.is_none());
        assert!(notice.contains("Remove these lines"), "{notice}");
        assert!(store.value(SERVICE).is_none());
    }

    // The question names the injection form when it is the reason the rules
    // differ, so the person knows what they are approving.
    #[test]
    fn secret_set_differing_rule_question_names_the_injection_forms() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let (dir, path, _) = read_only_config("");
        let org = dir.path().join("org.toml");
        // The same authority, another header.
        std::fs::write(
            &org,
            format!(
                "[secret-store-rules.{SERVICE}]\nauthorities = [\"api.anthropic.com\"]\n\
                 header = \"x-api-key\"\n"
            ),
        )
        .unwrap();
        let store = MemorySecretStore::default();
        let ran = set_service(&store, &[], ValueSource::Terminal, &path, &org, false);
        ran.result.expect_err("declined");
        assert_eq!(ran.questions.len(), 1);
        assert!(
            ran.questions[0].contains("header x-api-key"),
            "{:?}",
            ran.questions
        );
        assert!(
            ran.questions[0].contains("header Authorization"),
            "{:?}",
            ran.questions
        );
    }
}
