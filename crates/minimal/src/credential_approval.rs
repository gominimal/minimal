//! Approval of `[secrets]` credentials for a project at box creation. [`approve`] decides each
//! credential against the `[credential-rules]` tables, asks at a terminal, and refuses otherwise.
//! `--yes` never answers the question.

use std::path::{Path, PathBuf};

use boxes::core::bep::{GrantMode, GrantSource, SecretGrants};
use boxes::credential_rules::{
    CheckedRules, Credential, CredentialAction, CredentialRule, Decision, Project, Source, Table,
    decide,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotAsk {
    NoTerminal,
    NoInput,
    /// `min dash` owns the terminal and has no place for this question.
    Dashboard,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Asker {
    pub who: String,
    pub loadout: Option<String>,
    /// The hosts that the service of a loadout would add to the box's egress.
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialRefusal {
    Denied {
        variables: Vec<String>,
        root: PathBuf,
        by: String,
    },
    NeedsApproval {
        variables: Vec<String>,
        root: PathBuf,
        policy: PathBuf,
        why: CannotAsk,
        /// `None` when no rule can name the root, or when a rule asks at every creation.
        lines: Option<Vec<String>>,
        asked_by: Option<String>,
        loadout: Option<String>,
    },
    Declined {
        variables: Vec<String>,
        root: PathBuf,
    },
}

impl CredentialRefusal {
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Denied { .. } | Self::Declined { .. } => 5,
            Self::NeedsApproval { .. } => 2,
        }
    }
}

fn list_of(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

impl std::fmt::Display for CredentialRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied {
                variables,
                root,
                by,
            } => write!(
                f,
                "Cannot create the box: {by} denies the credential {vars} in {root}. \
                 No box was created.",
                vars = list_of(variables),
                root = root.display()
            ),
            Self::NeedsApproval {
                variables,
                root,
                policy,
                why,
                lines,
                asked_by,
                loadout,
            } => {
                let vars = list_of(variables);
                let cause = match why {
                    CannotAsk::NoTerminal => "This command has no terminal, so it cannot ask.",
                    CannotAsk::NoInput => "--no-input is set, so this command cannot ask.",
                    CannotAsk::Dashboard => "min dash cannot ask this question.",
                };
                match asked_by {
                    Some(rule) => write!(
                        f,
                        "Cannot create the box: {rule} asks for the credential {vars} at every \
                         creation in {root}, and no answer is kept. {cause} Create the box where \
                         a terminal can answer, or change that rule.",
                        root = root.display()
                    )?,
                    None => write!(
                        f,
                        "Cannot create the box: no rule approves the credential {vars} in \
                         {root}. {cause}",
                        root = root.display()
                    )?,
                }
                match lines {
                    Some(lines) => {
                        match why {
                            CannotAsk::Dashboard => write!(
                                f,
                                " Add this to {policy}, or run `min box start <entry>` at a \
                                 terminal to answer the question:\n\n",
                                policy = policy.display()
                            )?,
                            _ => write!(
                                f,
                                " Add this to {policy}, and run the command again:\n\n",
                                policy = policy.display()
                            )?,
                        }
                        for line in lines {
                            writeln!(f, "    {line}")?;
                        }
                    }
                    None if asked_by.is_none() => write!(
                        f,
                        " The project path holds one of the characters * ? [ {{ or \\, which a \
                         rule cannot name, so no rule can approve it."
                    )?,
                    None => {}
                }
                if let Some(loadout) = loadout {
                    write!(
                        f,
                        "\nThe loadout {loadout} asked for this credential. To create the box \
                         without it, run the command again with --no-loadouts."
                    )?;
                }
                Ok(())
            }
            Self::Declined { variables, root } => write!(
                f,
                "Cannot create the box: you did not approve the credential {vars} in {root}. \
                 No box was created.",
                vars = list_of(variables),
                root = root.display()
            ),
        }
    }
}

impl std::error::Error for CredentialRefusal {}

/// The credentials a box with `secrets` would hold, by variable: each grant
/// at the breadth the box would hold (BEP-107).
#[must_use]
pub fn credentials(secrets: &SecretGrants) -> Vec<(String, Credential)> {
    secrets
        .iter()
        .map(|(variable, grant)| {
            let credential = match &grant.source {
                GrantSource::Store { store, id } => Credential::Store {
                    store: store.clone(),
                    id: id.clone(),
                },
                GrantSource::ClientEnv => Credential::ClientEnv {
                    name: variable.clone(),
                },
                GrantSource::Broker => Credential::Broker {
                    mode: match grant.mode.unwrap_or_default() {
                        GrantMode::User => "user",
                        GrantMode::Installation => "installation",
                    }
                    .to_owned(),
                    scopes: grant.scopes.clone(),
                },
            };
            (variable.clone(), credential)
        })
        .collect()
}

/// A linked worktree counts only when its repository lists it. What the `.git` of `root` says
/// of itself decides nothing, so a directory cannot claim its way into an approval.
#[must_use]
pub fn project_of(root: &Path) -> Project {
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let main_root = main_worktree_root(&root);
    Project { root, main_root }
}

fn main_worktree_root(root: &Path) -> Option<PathBuf> {
    let top = root.ancestors().find(|dir| dir.join(".git").exists())?;
    let dot_git = top.join(".git");
    if dot_git.is_dir() {
        return None;
    }
    // A linked worktree's `.git` file names its folder `<common>/worktrees/<name>`.
    let text = std::fs::read_to_string(&dot_git).ok()?;
    let named = text.trim().strip_prefix("gitdir:")?.trim();
    let own = std::fs::canonicalize(top.join(named)).ok()?;
    let worktrees = own.parent()?;
    if worktrees.file_name()? != "worktrees" {
        return None;
    }
    let common = worktrees.parent()?;
    // Git writes a backlink relative to its own folder when it keeps
    // worktree paths relative, and absolute otherwise: `join` takes both.
    let back = std::fs::read_to_string(own.join("gitdir")).ok()?;
    let back = std::fs::canonicalize(own.join(back.trim())).ok()?;
    // It must name the `.git` of this very folder. A `.git` that is a link to
    // another worktree's `.git` resolves to that one, which is not this folder's.
    if back != std::fs::canonicalize(top).ok()?.join(".git") {
        return None;
    }
    // A bare repository has no main worktree.
    if common.file_name()? != ".git" {
        return None;
    }
    let main_top = std::fs::canonicalize(common.parent()?).ok()?;
    let below = root.strip_prefix(top).ok()?;
    Some(main_top.join(below))
}

pub type Ask<'a> = &'a mut dyn FnMut(&Question) -> anyhow::Result<Answer>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub approve: bool,
    pub remember: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub text: String,
    pub project_name: String,
    pub remember_text: String,
    pub can_remember: bool,
    /// Set for a box that ends with its run, so a yes is remembered: a yes for this box alone
    /// would be asked again at the next run.
    pub keeps_approval: bool,
}

pub struct Tables<'a> {
    pub user: &'a CheckedRules,
    pub organization: &'a CheckedRules,
    pub policy_path: &'a Path,
    pub organization_path: &'a Path,
    pub keeps_approval: bool,
}

/// The credential in words, for a question and a refusal.
fn describe(credential: &Credential) -> String {
    match credential {
        Credential::Store { store, id } => format!("the item {id} in the {store} store"),
        Credential::ClientEnv { name } => format!("your environment variable {name}"),
        Credential::Broker { mode, scopes }
            if mode == "user" && scopes == &["github:user-token".to_owned()] =>
        {
            "your whole GitHub sign-in (`full`)".to_owned()
        }
        Credential::Broker { mode, scopes } => {
            format!("a {mode} grant with the scopes {}", scopes.join(", "))
        }
    }
}

fn effect(credential: &Credential) -> String {
    match credential {
        Credential::Store { store, id } => format!(
            "use the item {id} from your {store} store: the Box Egress Proxy sends its value to \
             the hosts of the item's rule, and the code in the box can make requests that carry it"
        ),
        Credential::ClientEnv { name } => {
            format!("read the value of {name}, which min copies from your environment into the box")
        }
        Credential::Broker { mode, scopes } => format!(
            "act with a {mode} grant of the scopes {}, and the code in the box can make requests \
             that use it",
            scopes.join(", ")
        ),
    }
}

#[must_use]
pub fn remembered_rule(
    project: &Project,
    credential: &Credential,
    approve: bool,
) -> CredentialRule {
    let root = project.main_root.as_ref().unwrap_or(&project.root);
    CredentialRule {
        project: Some(root.display().to_string()),
        credential: credential.clone(),
        action: if approve {
            CredentialAction::Allow
        } else {
            CredentialAction::Deny
        },
    }
}

#[must_use]
pub fn rule_lines(path: &Path, rule: &CredentialRule) -> Vec<String> {
    let entry = rule_inline(rule);
    let has_array = std::fs::read_to_string(crate::client_file::target_of(path))
        .ok()
        .and_then(|text| text.parse::<toml_edit::DocumentMut>().ok())
        .and_then(|doc| {
            doc.get(boxes::credential_rules::CREDENTIAL_RULES_TABLE)
                .and_then(|table| table.get("rules"))
                .map(toml_edit::Item::is_array)
        })
        .unwrap_or(false);
    if has_array {
        vec![
            "# add this entry to `rules` under [credential-rules]".to_owned(),
            format!("  {entry},"),
        ]
    } else {
        vec![
            "[credential-rules]".to_owned(),
            "rules = [".to_owned(),
            format!("  {entry},"),
            "]".to_owned(),
        ]
    }
}

fn rule_table(rule: &CredentialRule) -> toml_edit::InlineTable {
    let mut credential = toml_edit::InlineTable::new();
    match &rule.credential {
        Credential::Store { store, id } => {
            credential.insert("source", "store".into());
            credential.insert("store", store.as_str().into());
            credential.insert("id", id.as_str().into());
        }
        Credential::ClientEnv { name } => {
            credential.insert("source", "client_env".into());
            credential.insert("name", name.as_str().into());
        }
        Credential::Broker { mode, scopes } => {
            credential.insert("source", "broker".into());
            credential.insert("mode", mode.as_str().into());
            credential.insert(
                "scopes",
                scopes
                    .iter()
                    .map(String::as_str)
                    .collect::<toml_edit::Array>()
                    .into(),
            );
        }
    }
    let mut table = toml_edit::InlineTable::new();
    if let Some(project) = &rule.project {
        table.insert("project", project.as_str().into());
    }
    table.insert("credential", credential.into());
    let action = match rule.action {
        CredentialAction::Allow => "allow",
        CredentialAction::Ask => "ask",
        CredentialAction::Deny => "deny",
    };
    table.insert("action", action.into());
    table
}

fn rule_inline(rule: &CredentialRule) -> String {
    rule_table(rule).to_string().trim().to_owned()
}

pub fn write_rule(path: &Path, rule: &CredentialRule) -> Result<(), anyhow::Error> {
    use crate::client_file::{self, WriteError};
    let failed = |cause: String| {
        anyhow::Error::new(WriteError::Failed {
            path: path.to_path_buf(),
            cause,
        })
    };
    let existing = match std::fs::read_to_string(client_file::target_of(path)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(failed(format!("it cannot be read: {e}"))),
    };
    // Check before the backup is written, so nothing is left beside a file that cannot be replaced.
    client_file::can_replace(path).map_err(anyhow::Error::new)?;
    let mut doc: toml_edit::DocumentMut = existing
        .parse()
        .map_err(|e| failed(format!("it does not parse: {e}")))?;
    let table = doc
        .entry(boxes::credential_rules::CREDENTIAL_RULES_TABLE)
        .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()))
        .as_table_mut()
        .ok_or_else(|| failed("[credential-rules] is not a table".to_owned()))?;
    let rules = table
        .entry("rules")
        .or_insert_with(|| toml_edit::value(toml_edit::Array::new()))
        .as_array_mut()
        .ok_or_else(|| failed("`rules` in [credential-rules] is not an array".to_owned()))?;
    rules.push(rule_table(rule));
    if let Err(why) = client_file::write_backup(path) {
        tracing::warn!(file = %path.display(), %why, "user policy backup not written");
    }
    client_file::replace(path, doc.to_string().as_bytes()).map_err(anyhow::Error::new)
}

pub fn read_tables(
    policy_path: &Path,
    organization_path: &Path,
    home: &Path,
) -> Result<(CheckedRules, CheckedRules), anyhow::Error> {
    let user = match std::fs::read_to_string(policy_path) {
        Ok(text) => boxes::credential_rules::read(&text, &policy_path.display().to_string(), home)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => CheckedRules::default(),
        Err(e) => anyhow::bail!("read `{}`: {e}", policy_path.display()),
    };
    let organization =
        match boxes::client::config::read_organization_config_parts(organization_path) {
            Ok((config, _)) => match config.credential_rules {
                Some(table) => boxes::credential_rules::check(
                    table,
                    &organization_path.display().to_string(),
                    home,
                )?,
                None => CheckedRules::default(),
            },
            // An organization file that exists and cannot be read or parsed refuses, so an
            // organization `deny` is never skipped. A missing file reads as no rules.
            Err(e) => anyhow::bail!("{e}"),
        };
    Ok((user, organization))
}

fn by(source: &Source, tables: &Tables<'_>) -> String {
    match source {
        Source::Rule { place, index } => format!("rule {index} of [credential-rules] in {place}"),
        Source::Default { place } => {
            format!("the action_for_unspecified of [credential-rules] in {place}")
        }
        Source::Nothing => format!("{}", tables.policy_path.display()),
    }
}

#[must_use]
pub fn github_sign_in() -> Credential {
    Credential::Broker {
        mode: "user".to_owned(),
        scopes: vec!["github:user-token".to_owned()],
    }
}

#[must_use]
pub fn decision_for(credential: &Credential, project: &Project, tables: &Tables<'_>) -> Decision {
    let place_user = tables.policy_path.display().to_string();
    let place_org = tables.organization_path.display().to_string();
    let table_list = [
        Table {
            place: &place_user,
            rules: tables.user,
        },
        Table {
            place: &place_org,
            rules: tables.organization,
        },
    ];
    decide(&table_list, credential, project)
}

#[must_use]
pub fn decided_by(source: &Source, tables: &Tables<'_>) -> String {
    by(source, tables)
}

#[must_use]
pub fn rule_can_name(project: &Project) -> bool {
    let root = project.main_root.as_ref().unwrap_or(&project.root);
    boxes::credential_rules::resolve_project(&root.display().to_string(), Path::new("/")).is_some()
}

/// Refuses on any denial, or on any `ask` that cannot be asked, before asking anything, so nobody
/// answers a question for a creation that a later credential refuses.
pub fn approve(
    secrets: &SecretGrants,
    project: &Project,
    tables: &Tables<'_>,
    cannot_ask: Option<CannotAsk>,
    askers: &std::collections::BTreeMap<String, Asker>,
    ask: &mut dyn FnMut(&Question) -> anyhow::Result<Answer>,
    unsaved: &mut dyn FnMut(&CredentialRule, &anyhow::Error),
) -> Result<(), anyhow::Error> {
    let all = credentials(secrets);
    let place_user = tables.policy_path.display().to_string();
    let place_org = tables.organization_path.display().to_string();
    let table_list = [
        Table {
            place: &place_user,
            rules: tables.user,
        },
        Table {
            place: &place_org,
            rules: tables.organization,
        },
    ];
    let mut decided: Vec<(Vec<String>, Credential, Decision)> = Vec::new();
    for (variable, credential) in all {
        if let Some((variables, _, _)) = decided
            .iter_mut()
            .find(|(_, seen, _)| seen.same_as(&credential))
        {
            variables.push(variable);
            continue;
        }
        let decision = decide(&table_list, &credential, project);
        decided.push((vec![variable], credential, decision));
    }
    let shown_root = project.main_root.as_ref().unwrap_or(&project.root);
    let nameable = rule_can_name(project);
    let asker_of = |variables: &[String]| -> Asker {
        let mut found = Asker::default();
        for variable in variables {
            if let Some(asker) = askers.get(variable) {
                if found.who.is_empty() {
                    found.who.clone_from(&asker.who);
                }
                if found.loadout.is_none() {
                    found.loadout.clone_from(&asker.loadout);
                }
                for host in &asker.hosts {
                    if !found.hosts.contains(host) {
                        found.hosts.push(host.clone());
                    }
                }
            }
        }
        found
    };
    for (variables, credential, decision) in &decided {
        let root = project.root.clone();
        match decision.action {
            CredentialAction::Deny => {
                tracing::info!(?variables, "credential denied by a rule or a default");
                return Err(CredentialRefusal::Denied {
                    variables: variables.clone(),
                    root,
                    by: by(&decision.source, tables),
                }
                .into());
            }
            CredentialAction::Ask if cannot_ask.is_some() => {
                let rule_asks = matches!(decision.source, Source::Rule { .. });
                let lines = (nameable && !rule_asks).then(|| {
                    rule_lines(
                        tables.policy_path,
                        &remembered_rule(project, credential, true),
                    )
                });
                return Err(CredentialRefusal::NeedsApproval {
                    variables: variables.clone(),
                    root,
                    policy: tables.policy_path.to_path_buf(),
                    why: cannot_ask.unwrap_or(CannotAsk::NoTerminal),
                    lines,
                    asked_by: rule_asks.then(|| by(&decision.source, tables)),
                    loadout: asker_of(variables).loadout,
                }
                .into());
            }
            _ => {}
        }
    }
    for (variables, credential, decision) in &decided {
        if decision.action != CredentialAction::Ask {
            continue;
        }
        let asker = asker_of(variables);
        let rule_asks = matches!(decision.source, Source::Rule { .. });
        let can_remember = nameable && !rule_asks;
        let keeps_approval = can_remember && tables.keeps_approval;
        let project_name = shown_root.file_name().map_or_else(
            || shown_root.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let github = is_github_sign_in(credential);
        let thing = if github {
            "your GitHub sign-in".to_owned()
        } else {
            describe(credential)
        };
        let mut lines = Vec::new();
        let vars = list_of(variables);
        let asks = if asker.who.is_empty() {
            format!("The box asks for it ({vars})")
        } else {
            format!("{} asks for it ({vars})", capitalised(&asker.who))
        };
        if asker.hosts.is_empty() {
            lines.push(format!("{asks}."));
        } else {
            lines.push(format!("{asks},"));
            lines.push(format!("for {}.", hosts_phrase(&asker.hosts, github)));
        }
        lines.push(if github {
            "Code in the box can then act as you on GitHub.".to_owned()
        } else {
            format!("Code in the box can then {}.", effect(credential))
        });
        lines.extend(token_of_several_repositories(credential));
        if shown_root != &project.root {
            lines.push(format!(
                "A remembered answer names {}, the root of this worktree's repository.",
                shown_root.display()
            ));
        }
        let mut text = format!("Give boxes in {project_name} {thing}?");
        for line in &lines {
            text.push_str("\n  ");
            text.push_str(line);
        }
        let question = Question {
            text,
            project_name,
            remember_text: if rule_asks {
                format!(
                    "{} asks for this credential at every creation, so no answer is kept.",
                    by(&decision.source, tables)
                )
            } else if !nameable {
                "The project path holds one of the characters * ? [ { or \\, which a rule \
                 cannot name, so min cannot remember an answer for it."
                    .to_owned()
            } else if keeps_approval {
                format!(
                    "This box ends with its run, so a yes applies to later runs and creations \
                     in {} for this credential, and min writes it to {}.",
                    shown_root.display(),
                    tables.policy_path.display()
                )
            } else {
                format!(
                    "\"Don't ask again\" keeps your answer for this credential for the later \
                     boxes in {}: min writes it to {}.",
                    shown_root.display(),
                    tables.policy_path.display()
                )
            },
            can_remember,
            keeps_approval,
        };
        let answer = ask(&question)?;
        if can_remember && (answer.remember || (keeps_approval && answer.approve)) {
            let rule = remembered_rule(project, credential, answer.approve);
            if let Err(e) = write_rule(tables.policy_path, &rule) {
                // The answer still holds for this creation.
                unsaved(&rule, &e);
            }
        }
        if !answer.approve {
            return Err(CredentialRefusal::Declined {
                variables: variables.clone(),
                root: project.root.clone(),
            }
            .into());
        }
    }
    Ok(())
}

pub fn ask_at_terminal(question: &Question) -> anyhow::Result<Answer> {
    use anyhow::Context as _;
    // The choices say where a remembered answer goes. The note prints only when they cannot.
    if !question.can_remember || question.keeps_approval {
        eprintln!("{}", question.remember_text);
    }
    let choices = answer_choices(question);
    let picked = inquire::Select::new(
        &question.text,
        choices.iter().map(|c| c.0.clone()).collect(),
    )
    .raw_prompt()
    .context("min did not read the answer from the terminal")?;
    let (_, approve, remember) = choices
        .get(picked.index)
        .cloned()
        .context("the terminal gave an answer that is not a choice")?;
    Ok(Answer { approve, remember })
}

/// "No" comes first, so Enter never approves and never writes a lasting `allow`.
fn answer_choices(question: &Question) -> Vec<(String, bool, bool)> {
    let project = &question.project_name;
    [
        ("No".to_owned(), false, false),
        (
            format!("No, and don't ask again for {project}"),
            false,
            true,
        ),
        ("Yes, for this box only".to_owned(), true, false),
        (format!("Yes, for every box in {project}"), true, true),
    ]
    .into_iter()
    .filter(|(_, _, remember)| question.can_remember || !remember)
    .filter(|(_, approve, remember)| !(question.keeps_approval && *approve && !remember))
    .collect()
}

fn is_github_sign_in(credential: &Credential) -> bool {
    matches!(
        credential,
        Credential::Broker { mode, scopes }
            if mode == "user" && scopes == &["github:user-token".to_owned()]
    )
}

/// The line that says what the token of `credential` carries, for a GitHub
/// grant whose scopes name more than one repository. Its token carries one
/// permission set on all of them, which can be more than a scope names for
/// its own repository, so the line lists each permission and repository.
fn token_of_several_repositories(credential: &Credential) -> Option<String> {
    let Credential::Broker { scopes, .. } = credential else {
        return None;
    };
    let narrowing = boxes::core::bep::github_scope::narrowing(scopes).ok()??;
    if narrowing.repositories.len() < 2 {
        return None;
    }
    let permissions: Vec<String> = narrowing
        .permissions
        .iter()
        .map(|(permission, access)| format!("{permission}:{}", access.as_str()))
        .collect();
    let repositories: Vec<String> = narrowing
        .repositories
        .iter()
        .map(|repository| format!("{}/{repository}", narrowing.owner))
        .collect();
    Some(format!(
        "Its token carries {} on each of {}.",
        list_of(&permissions),
        list_of(&repositories)
    ))
}

fn capitalised(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

fn hosts_phrase(hosts: &[String], github: bool) -> String {
    let kind = if github { "GitHub hosts" } else { "hosts" };
    match hosts {
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, b, rest @ ..] => {
            let more = if rest.len() == 1 {
                kind.trim_end_matches('s').to_owned()
            } else {
                kind.to_owned()
            };
            format!("{a}, {b} and {} more {more}", rest.len())
        }
        [] => String::new(),
    }
}

/// Reports on standard error after the attach ends.
pub fn report_unsaved(policy_path: &Path, rule: &CredentialRule, error: &anyhow::Error) {
    use crate::client_file::{Report, WriteError};
    let write_error = error
        .downcast_ref::<WriteError>()
        .cloned()
        .unwrap_or_else(|| WriteError::Failed {
            path: policy_path.to_path_buf(),
            cause: format!("{error:#}"),
        });
    crate::client_file::defer(&Report::add(write_error, rule_lines(policy_path, rule)));
}

#[cfg(test)]
mod tests {
    use boxes::core::bep::SecretGrant;

    use super::*;

    fn store_grant(id: &str) -> SecretGrant {
        SecretGrant {
            source: GrantSource::Store {
                store: "keychain".into(),
                id: id.into(),
            },
            scopes: vec![],
            mode: None,
        }
    }

    fn secrets() -> SecretGrants {
        SecretGrants::from([("NPM_TOKEN".to_owned(), store_grant("npm"))])
    }

    fn project(root: &str) -> Project {
        Project {
            root: root.into(),
            main_root: None,
        }
    }

    struct Fixture {
        dir: tempfile::TempDir,
        policy: PathBuf,
        org: PathBuf,
        user: CheckedRules,
        organization: CheckedRules,
    }

    impl Fixture {
        fn new(policy_text: &str, org_text: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let policy = dir.path().join("user_policy.toml");
            let org = dir.path().join("org.toml");
            if !policy_text.is_empty() {
                std::fs::write(&policy, policy_text).unwrap();
            }
            if !org_text.is_empty() {
                std::fs::write(&org, org_text).unwrap();
            }
            let (user, organization) = read_tables(&policy, &org, Path::new("/home/me")).unwrap();
            Self {
                dir,
                policy,
                org,
                user,
                organization,
            }
        }

        fn tables(&self) -> Tables<'_> {
            Tables {
                user: &self.user,
                organization: &self.organization,
                policy_path: &self.policy,
                organization_path: &self.org,
                keeps_approval: false,
            }
        }

        fn run(
            &self,
            can_ask: bool,
            answer: Option<Answer>,
        ) -> (Result<(), anyhow::Error>, Vec<Question>, usize) {
            let mut questions = Vec::new();
            let mut unsaved = 0;
            let result = approve(
                &secrets(),
                &project("/work/app"),
                &self.tables(),
                (!can_ask).then_some(CannotAsk::NoTerminal),
                &std::collections::BTreeMap::new(),
                &mut |q| {
                    questions.push(q.clone());
                    answer.ok_or_else(|| anyhow::anyhow!("asked when it must not"))
                },
                &mut |_, _| unsaved += 1,
            );
            (result, questions, unsaved)
        }
    }

    const YES: Answer = Answer {
        approve: true,
        remember: false,
    };

    fn refusal(result: Result<(), anyhow::Error>) -> CredentialRefusal {
        result
            .expect_err("refused")
            .downcast::<CredentialRefusal>()
            .expect("a credential refusal")
    }

    const ALLOW_HERE: &str = "[credential-rules]\nrules = [{ project = \"/work/app\", \
        credential = { source = \"store\", store = \"keychain\", id = \"npm\" }, action = \"allow\" }]\n";

    #[test]
    fn box_holds_credential_only_in_approved_project() {
        let f = Fixture::new(ALLOW_HERE, "");
        let (result, questions, _) = f.run(false, None);
        result.unwrap();
        assert!(questions.is_empty());
        let mut asked = false;
        let err = approve(
            &secrets(),
            &project("/work/other"),
            &f.tables(),
            Some(CannotAsk::NoTerminal),
            &std::collections::BTreeMap::new(),
            &mut |_| {
                asked = true;
                Ok(YES)
            },
            &mut |_, _| {},
        )
        .unwrap_err();
        assert!(!asked);
        assert_eq!(err.downcast::<CredentialRefusal>().unwrap().exit_code(), 2);
    }

    #[test]
    fn undecided_credential_asks_once_and_can_remember() {
        let f = Fixture::new("", "");
        let mut both = secrets();
        both.insert("NPM_ALIAS".to_owned(), store_grant("npm"));
        let mut questions = 0;
        approve(
            &both,
            &project("/work/app"),
            &f.tables(),
            None,
            &std::collections::BTreeMap::new(),
            &mut |_| {
                questions += 1;
                Ok(Answer {
                    approve: true,
                    remember: true,
                })
            },
            &mut |_, _| panic!("the file is writable"),
        )
        .unwrap();
        assert_eq!(questions, 1);
        let written = std::fs::read_to_string(&f.policy).unwrap();
        assert!(written.contains("project = \"/work/app\""), "{written}");
        assert!(written.contains("action = \"allow\""), "{written}");
        let (user, organization) = read_tables(&f.policy, &f.org, Path::new("/home/me")).unwrap();
        let again = Tables {
            user: &user,
            organization: &organization,
            policy_path: &f.policy,
            organization_path: &f.org,
            keeps_approval: false,
        };
        approve(
            &secrets(),
            &project("/work/app"),
            &again,
            Some(CannotAsk::NoTerminal),
            &std::collections::BTreeMap::new(),
            &mut |_| panic!("asked again"),
            &mut |_, _| {},
        )
        .unwrap();
    }

    #[test]
    fn a_run_keeps_its_approval_for_the_next_run() {
        let f = Fixture::new("", "");
        let tables = Tables {
            keeps_approval: true,
            ..f.tables()
        };
        let mut asked = Vec::new();
        approve(
            &secrets(),
            &project("/work/app"),
            &tables,
            None,
            &std::collections::BTreeMap::new(),
            &mut |q| {
                asked.push(q.clone());
                Ok(YES)
            },
            &mut |_, _| panic!("the file is writable"),
        )
        .unwrap();
        let [question] = asked.as_slice() else {
            panic!("one question: {asked:?}");
        };
        assert!(question.keeps_approval);
        assert!(
            question
                .remember_text
                .starts_with("This box ends with its run, so a yes applies to later runs"),
            "{}",
            question.remember_text
        );
        let labels: Vec<String> = answer_choices(question).into_iter().map(|c| c.0).collect();
        assert_eq!(
            labels,
            [
                "No",
                "No, and don't ask again for app",
                "Yes, for every box in app"
            ]
        );
        let written = std::fs::read_to_string(&f.policy).unwrap();
        assert!(written.contains("project = \"/work/app\""), "{written}");
        assert!(written.contains("action = \"allow\""), "{written}");
        let (user, organization) = read_tables(&f.policy, &f.org, Path::new("/home/me")).unwrap();
        approve(
            &secrets(),
            &project("/work/app"),
            &Tables {
                user: &user,
                organization: &organization,
                policy_path: &f.policy,
                organization_path: &f.org,
                keeps_approval: false,
            },
            Some(CannotAsk::NoTerminal),
            &std::collections::BTreeMap::new(),
            &mut |_| panic!("asked again"),
            &mut |_, _| {},
        )
        .unwrap();

        let f = Fixture::new("", "");
        let tables = Tables {
            keeps_approval: true,
            ..f.tables()
        };
        approve(
            &secrets(),
            &project("/work/app"),
            &tables,
            None,
            &std::collections::BTreeMap::new(),
            &mut |_| {
                Ok(Answer {
                    approve: false,
                    remember: false,
                })
            },
            &mut |_, _| {},
        )
        .unwrap_err();
        assert!(!f.policy.exists());
    }

    #[test]
    fn undecided_credential_off_terminal_refuses_exit2() {
        let f = Fixture::new("", "");
        let (result, questions, _) = f.run(false, None);
        assert!(questions.is_empty());
        let refused = refusal(result);
        assert_eq!(refused.exit_code(), 2);
        let text = refused.to_string();
        assert!(text.contains("[credential-rules]"), "{text}");
        assert!(text.contains("project = \"/work/app\""), "{text}");
        assert!(text.contains(&f.policy.display().to_string()), "{text}");
    }

    #[test]
    fn remembered_answer_unsaved_holds_for_this_creation_and_prints_lines() {
        use std::os::unix::fs::PermissionsExt as _;
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let f = Fixture::new("# mine\n", "");
        std::fs::set_permissions(&f.policy, std::fs::Permissions::from_mode(0o444)).unwrap();
        let remember = |approve| Answer {
            approve,
            remember: true,
        };
        let mut unsaved = Vec::new();
        approve(
            &secrets(),
            &project("/work/app"),
            &f.tables(),
            None,
            &std::collections::BTreeMap::new(),
            &mut |_| Ok(remember(true)),
            &mut |rule, error| unsaved.push((rule.clone(), format!("{error:#}"))),
        )
        .unwrap();
        assert_eq!(unsaved.len(), 1);
        assert!(unsaved[0].1.contains("was not changed"), "{}", unsaved[0].1);
        assert_eq!(std::fs::read_to_string(&f.policy).unwrap(), "# mine\n");
        let mut unsaved = 0;
        let err = approve(
            &secrets(),
            &project("/work/app"),
            &f.tables(),
            None,
            &std::collections::BTreeMap::new(),
            &mut |_| Ok(remember(false)),
            &mut |_, _| unsaved += 1,
        )
        .unwrap_err();
        assert_eq!(unsaved, 1);
        assert_eq!(err.downcast::<CredentialRefusal>().unwrap().exit_code(), 5);
        let rule = remembered_rule(&project("/work/app"), &credentials(&secrets())[0].1, true);
        let lines = rule_lines(Path::new("/nonexistent/user_policy.toml"), &rule).join("\n");
        assert!(lines.contains("[credential-rules]"), "{lines}");
        assert!(lines.contains("\"/work/app\""), "{lines}");
    }

    #[test]
    fn approval_question_states_project_credential_and_effect() {
        let f = Fixture::new("", "");
        let (_, questions, _) = f.run(true, Some(YES));
        let text = &questions[0].text;
        assert!(
            text.starts_with("Give boxes in app the item npm in the keychain store?\n"),
            "{text}"
        );
        assert!(text.contains("NPM_TOKEN"), "{text}");
        assert!(
            text.contains("\n  Code in the box can then use the item npm"),
            "{text}"
        );
        let grant = |scopes: &[&str]| SecretGrant {
            source: GrantSource::Broker,
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            mode: Some(GrantMode::Installation),
        };
        let c = |g: SecretGrant| {
            credentials(&SecretGrants::from([("TOKEN".to_owned(), g)]))[0]
                .1
                .clone()
        };
        assert!(!c(grant(&["svc:read"])).same_as(&c(grant(&["svc:read", "svc:write"]))));
        assert!(c(grant(&["svc:a", "svc:b"])).same_as(&c(grant(&["svc:b", "svc:a"]))));
        let narrow = grant(&["github:repo:acme/app:contents:ro"]);
        // A narrowed user grant is minted `narrow`, and the credential
        // names its declared scopes.
        let narrowed_user = SecretGrant {
            mode: None,
            ..narrow
        };
        assert_eq!(
            c(narrowed_user),
            Credential::Broker {
                mode: "user".into(),
                scopes: vec!["github:repo:acme/app:contents:ro".into()],
            }
        );
    }

    #[test]
    fn decision_for_decides_the_github_sign_in_as_approval_does() {
        let f = Fixture::new("", "");
        assert_eq!(
            decision_for(&github_sign_in(), &project("/work/app"), &f.tables()).action,
            CredentialAction::Ask
        );
        let allow = "[credential-rules]\nrules = [{ project = \"/work/app\", credential = \
                     { source = \"broker\", mode = \"user\", scopes = [\"github:user-token\"] }, \
                     action = \"allow\" }]\n";
        let f = Fixture::new(allow, "");
        assert_eq!(
            decision_for(&github_sign_in(), &project("/work/app"), &f.tables()).action,
            CredentialAction::Allow
        );
        assert_eq!(
            decision_for(&github_sign_in(), &project("/work/other"), &f.tables()).action,
            CredentialAction::Ask
        );
        assert!(rule_can_name(&project("/work/app")));
        assert!(!rule_can_name(&project("/work/app[old]")));
    }

    #[test]
    fn approval_question_states_where_remembered_answer_is_kept() {
        let f = Fixture::new("", "");
        let (_, questions, _) = f.run(true, Some(YES));
        let text = &questions[0].remember_text;
        assert!(text.contains("later boxes in /work/app"), "{text}");
        assert!(text.contains("for this credential"), "{text}");
        assert!(text.contains(&f.policy.display().to_string()), "{text}");
    }

    #[test]
    fn yes_flag_does_not_approve_a_credential() {
        // `approve` takes no `--yes`: with no terminal the creation is
        // refused whatever the flag says, and with a terminal the person
        // answers.
        let f = Fixture::new("", "");
        let refused = refusal(f.run(false, None).0);
        assert_eq!(refused.exit_code(), 2);
    }

    #[test]
    fn denied_credential_refuses_exit5_and_names_rule() {
        let org = "[credential-rules]\nrules = [{ credential = { source = \"store\", \
            store = \"keychain\", id = \"npm\" }, action = \"deny\" }]\n";
        let f = Fixture::new(ALLOW_HERE, org);
        let (result, questions, _) = f.run(true, Some(YES));
        assert!(questions.is_empty());
        let refused = refusal(result);
        assert_eq!(refused.exit_code(), 5);
        let text = refused.to_string();
        assert!(text.contains("rule 1 of [credential-rules]"), "{text}");
        assert!(text.contains(&f.org.display().to_string()), "{text}");
        let f = Fixture::new(
            "[credential-rules]\naction_for_unspecified = \"deny\"\n",
            "",
        );
        let text = refusal(f.run(true, Some(YES)).0).to_string();
        assert!(text.contains("action_for_unspecified"), "{text}");
    }

    #[test]
    fn project_credential_rules_are_not_read() {
        let f = Fixture::new("", "");
        assert!(f.dir.path().exists());
        assert_eq!(f.user, CheckedRules::default());
    }

    #[test]
    fn linked_worktree_root_is_confirmed_by_the_repository_list() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("repo");
        let wt = dir.path().join("wt");
        let own = main.join(".git/worktrees/task");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::create_dir_all(wt.join("sub")).unwrap();
        std::fs::create_dir_all(main.join("sub")).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", own.display())).unwrap();
        assert_eq!(project_of(&wt).main_root, None);
        std::fs::write(
            own.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        let p = project_of(&wt.join("sub"));
        let main = std::fs::canonicalize(&main).unwrap();
        assert_eq!(p.main_root, Some(main.join("sub")));
        let claimed = dir.path().join("claimed");
        std::fs::create_dir_all(&claimed).unwrap();
        std::fs::write(claimed.join(".git"), format!("gitdir: {}\n", own.display())).unwrap();
        assert_eq!(project_of(&claimed).main_root, None);
    }

    const ORG_ASKS: &str = "[credential-rules]\nrules = [{ credential = { source = \"store\", \
        store = \"keychain\", id = \"npm\" }, action = \"ask\" }]\n";

    #[test]
    fn a_rule_that_asks_keeps_no_answer() {
        let f = Fixture::new("", ORG_ASKS);
        let mut questions = Vec::new();
        approve(
            &secrets(),
            &project("/work/app"),
            &f.tables(),
            None,
            &std::collections::BTreeMap::new(),
            &mut |q| {
                questions.push(q.clone());
                Ok(Answer {
                    approve: true,
                    remember: true,
                })
            },
            &mut |_, _| panic!("nothing is written under a rule that asks"),
        )
        .unwrap();
        assert!(!questions[0].can_remember);
        assert!(questions[0].remember_text.contains("no answer is kept"));
        assert!(!f.policy.exists());
        // Off a terminal: the refusal names the rule and offers no `allow`
        // that would never take effect.
        let refused = refusal(f.run(false, None).0);
        assert_eq!(refused.exit_code(), 2);
        let text = refused.to_string();
        assert!(text.contains("rule 1 of [credential-rules]"), "{text}");
        assert!(text.contains("no answer is kept"), "{text}");
        assert!(!text.contains("Add this to"), "{text}");
    }

    #[test]
    fn unreadable_organization_policy_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let org = dir.path().join("org.toml");
        std::fs::write(&org, "not toml [").unwrap();
        let err = read_tables(&dir.path().join("none.toml"), &org, Path::new("/home/me"))
            .expect_err("an organization file that does not parse refuses");
        assert!(format!("{err:#}").contains("org.toml"), "{err:#}");
        read_tables(
            &dir.path().join("none.toml"),
            &dir.path().join("absent.toml"),
            Path::new("/home/me"),
        )
        .unwrap();
    }

    #[test]
    fn a_root_no_rule_can_name_is_never_remembered_or_printed() {
        let f = Fixture::new("", "");
        let odd = project("/work/app[old]");
        let mut questions = Vec::new();
        approve(
            &secrets(),
            &odd,
            &f.tables(),
            None,
            &std::collections::BTreeMap::new(),
            &mut |q| {
                questions.push(q.clone());
                Ok(YES)
            },
            &mut |_, _| {},
        )
        .unwrap();
        assert!(!questions[0].can_remember);
        assert!(questions[0].remember_text.contains("cannot name"));
        let err = approve(
            &secrets(),
            &odd,
            &f.tables(),
            Some(CannotAsk::NoTerminal),
            &std::collections::BTreeMap::new(),
            &mut |_| panic!("asked"),
            &mut |_, _| {},
        )
        .unwrap_err();
        let text = format!("{err}");
        assert!(
            !text.contains("[credential-rules]"),
            "no rule is printed: {text}"
        );
        assert!(text.contains("cannot name"), "{text}");
    }

    #[test]
    fn question_names_every_variable_and_who_asked() {
        let f = Fixture::new("", "");
        let mut both = secrets();
        both.insert("NPM_ALIAS".to_owned(), store_grant("npm"));
        let askers = std::collections::BTreeMap::from([(
            "NPM_ALIAS".to_owned(),
            Asker {
                who: "the tool loadout's npm service".into(),
                loadout: Some("tool".into()),
                hosts: vec!["registry.npmjs.org".into()],
            },
        )]);
        let mut text = String::new();
        approve(
            &both,
            &project("/work/app"),
            &f.tables(),
            None,
            &askers,
            &mut |q| {
                text.clone_from(&q.text);
                Ok(YES)
            },
            &mut |_, _| {},
        )
        .unwrap();
        assert!(text.contains("NPM_ALIAS and NPM_TOKEN"), "{text}");
        assert!(
            text.contains("The tool loadout's npm service asks for it (NPM_ALIAS and NPM_TOKEN)"),
            "{text}"
        );
        assert!(text.contains("registry.npmjs.org"), "{text}");
        let err = approve(
            &both,
            &project("/work/app"),
            &f.tables(),
            Some(CannotAsk::NoInput),
            &askers,
            &mut |_| panic!("asked"),
            &mut |_, _| {},
        )
        .unwrap_err();
        let text = format!("{err}");
        assert!(text.contains("--no-loadouts"), "{text}");
        assert!(text.contains("--no-input is set"), "{text}");
    }

    #[test]
    fn dashboard_refusal_names_the_dashboard_and_a_next_step() {
        let f = Fixture::new("", "");
        let err = approve(
            &secrets(),
            &project("/work/app"),
            &f.tables(),
            Some(CannotAsk::Dashboard),
            &std::collections::BTreeMap::new(),
            &mut |_| panic!("asked"),
            &mut |_, _| {},
        )
        .unwrap_err();
        let text = format!("{err}");
        assert!(text.contains("min dash cannot ask this question"), "{text}");
        assert!(text.contains("min box start <entry>"), "{text}");
        assert!(!text.contains("no terminal"), "{text}");
        assert!(!text.contains("--no-input"), "{text}");
    }

    #[test]
    fn a_narrowed_github_grant_is_asked_for_at_its_scopes() {
        let f = Fixture::new("", "");
        let narrowed = SecretGrants::from([(
            "GH_TOKEN".to_owned(),
            SecretGrant {
                source: GrantSource::Broker,
                scopes: vec!["github:repo:acme/app:contents:ro".into()],
                mode: None,
            },
        )]);
        assert_eq!(
            credentials(&narrowed)[0].1,
            Credential::Broker {
                mode: "user".to_owned(),
                scopes: vec!["github:repo:acme/app:contents:ro".to_owned()],
            }
        );
        let mut text = String::new();
        approve(
            &narrowed,
            &project("/work/app"),
            &f.tables(),
            None,
            &std::collections::BTreeMap::new(),
            &mut |q| {
                text.clone_from(&q.text);
                Ok(YES)
            },
            &mut |_, _| {},
        )
        .unwrap();
        assert!(
            text.starts_with(
                "Give boxes in app a user grant with the scopes github:repo:acme/app:contents:ro?\n"
            ),
            "{text}"
        );
        assert!(!text.contains("whole GitHub sign-in"), "{text}");
        assert!(!text.contains("Its token carries"), "{text}");
    }

    // BEP-108: scopes that name two repositories give one token with every
    // named permission on both, and the question lists each permission and
    // each repository.
    #[test]
    fn a_grant_of_several_repositories_is_asked_for_with_what_its_token_carries() {
        let f = Fixture::new("", "");
        let narrowed = SecretGrants::from([(
            "GH_TOKEN".to_owned(),
            SecretGrant {
                source: GrantSource::Broker,
                scopes: vec![
                    "github:repo:acme/app:contents:ro".into(),
                    "github:repo:acme/site:workflows:rw".into(),
                ],
                mode: None,
            },
        )]);
        let mut text = String::new();
        approve(
            &narrowed,
            &project("/work/app"),
            &f.tables(),
            None,
            &std::collections::BTreeMap::new(),
            &mut |q| {
                text.clone_from(&q.text);
                Ok(YES)
            },
            &mut |_, _| {},
        )
        .unwrap();
        assert!(
            text.contains(
                "\n  Its token carries contents:read, metadata:read and workflows:write on \
                 each of acme/app and acme/site."
            ),
            "{text}"
        );
    }

    #[test]
    fn printed_lines_fit_the_file_they_are_added_to() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("user_policy.toml");
        let rule = remembered_rule(&project("/work/app"), &credentials(&secrets())[0].1, true);
        let whole = rule_lines(&path, &rule);
        assert_eq!(whole[0], "[credential-rules]");
        std::fs::write(&path, "[credential-rules]\nrules = []\n").unwrap();
        let entry = rule_lines(&path, &rule);
        assert_eq!(entry.len(), 2, "{entry:?}");
        assert!(
            entry.iter().all(|line| line != "[credential-rules]"),
            "{entry:?}"
        );
    }

    #[test]
    fn worktree_backlinks_are_read_from_the_worktree_folder_and_name_its_git_file() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("repo");
        let wt = dir.path().join("wt");
        let own = main.join(".git/worktrees/task");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", own.display())).unwrap();
        // A relative backlink is read against the worktree's folder in the
        // repository, as Git writes it.
        std::fs::write(own.join("gitdir"), "../../../../wt/.git\n").unwrap();
        let main = std::fs::canonicalize(&main).unwrap();
        assert_eq!(project_of(&wt).main_root, Some(main));
        // A `.git` that only links to the registered worktree's `.git` is not
        // that folder's own.
        let claimed = dir.path().join("claimed");
        std::fs::create_dir_all(&claimed).unwrap();
        std::os::unix::fs::symlink(wt.join(".git"), claimed.join(".git")).unwrap();
        assert_eq!(project_of(&claimed).main_root, None);
    }
}
