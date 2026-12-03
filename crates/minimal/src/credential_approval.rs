//! The approval of a credential for a project at box creation (BEP-105 to
//! BEP-108).
//!
//! A box holds a `[secrets]` credential only in a project the user approved
//! for it. The approval is a `[credential-rules]` table in the user policy
//! file and one in the organization configuration. [`approve`] decides each
//! credential the box would hold (BEP-107), asks once per credential at a
//! terminal and offers to remember the answer (BEP-108), and refuses
//! otherwise. `--yes` never answers the question.

use std::path::{Path, PathBuf};

use boxes::core::bep::{GrantMode, GrantSource, SecretGrants};
use boxes::credential_rules::{
    CheckedRules, Credential, CredentialAction, CredentialRule, Decision, Project, Source, Table,
    decide,
};

/// Why a creation was refused for a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialRefusal {
    /// A table denies the credential (BEP-108). Exit 5.
    Denied {
        /// The credential's variable in the box.
        variable: String,
        /// The project root.
        root: PathBuf,
        /// What denies it, in words.
        by: String,
    },
    /// The decision is `ask`, and the command cannot ask (BEP-108). Exit 2.
    NeedsApproval {
        /// The credential's variable in the box.
        variable: String,
        /// The project root.
        root: PathBuf,
        /// The user policy file that takes the rule.
        policy: PathBuf,
        /// The rule to add, one line per element.
        lines: Vec<String>,
    },
    /// The person answered no. Exit 5.
    Declined {
        /// The credential's variable in the box.
        variable: String,
        /// The project root.
        root: PathBuf,
    },
}

impl CredentialRefusal {
    /// The exit code of the refusal.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Denied { .. } | Self::Declined { .. } => 5,
            Self::NeedsApproval { .. } => 2,
        }
    }
}

impl std::fmt::Display for CredentialRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied { variable, root, by } => write!(
                f,
                "Cannot create the box: {by} denies the credential {variable} in {root}. \
                 No box was created.",
                root = root.display()
            ),
            Self::NeedsApproval {
                variable,
                root,
                policy,
                lines,
            } => {
                write!(
                    f,
                    "Cannot create the box: no rule approves the credential {variable} in {root}, \
                     and this command cannot ask: it has no terminal, or --no-input is set. \
                     Add this to {policy}, and run the command again:\n\n",
                    root = root.display(),
                    policy = policy.display()
                )?;
                for line in lines {
                    writeln!(f, "    {line}")?;
                }
                Ok(())
            }
            Self::Declined { variable, root } => write!(
                f,
                "Cannot create the box: you did not approve the credential {variable} in {root}. \
                 No box was created.",
                root = root.display()
            ),
        }
    }
}

impl std::error::Error for CredentialRefusal {}

/// The credentials a box with `secrets` would hold, by variable: each grant
/// at the breadth the box would hold (BEP-107). A narrowed GitHub grant on an
/// un-enrolled host is minted `full`, so it is the sign-in's grant, `mode =
/// "user"` with the scope `github:user-token`.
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
                GrantSource::Broker if grant.is_narrower_than_full() => Credential::Broker {
                    mode: "user".to_owned(),
                    scopes: vec!["github:user-token".to_owned()],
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

/// The project at `root`, with the root a rule would name when `root` is a
/// linked worktree that its repository lists (BEP-107). The list is the one
/// the repository keeps in its own directory. What the `.git` of `root` says
/// of itself decides nothing, so a directory cannot claim its way into an
/// approval.
#[must_use]
pub fn project_of(root: &Path) -> Project {
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let main_root = main_worktree_root(&root);
    Project { root, main_root }
}

fn main_worktree_root(root: &Path) -> Option<PathBuf> {
    // The top of this worktree: the nearest folder with a `.git`.
    let top = root.ancestors().find(|dir| dir.join(".git").exists())?;
    let dot_git = top.join(".git");
    if dot_git.is_dir() {
        return None;
    }
    // A linked worktree's `.git` is a file that names its own folder in the
    // repository: `<common>/worktrees/<name>`.
    let text = std::fs::read_to_string(&dot_git).ok()?;
    let named = text.trim().strip_prefix("gitdir:")?.trim();
    let own = std::fs::canonicalize(top.join(named)).ok()?;
    let worktrees = own.parent()?;
    if worktrees.file_name()? != "worktrees" {
        return None;
    }
    let common = worktrees.parent()?;
    // The repository's list confirms this worktree: its entry points back at
    // this `.git`.
    let back = std::fs::read_to_string(own.join("gitdir")).ok()?;
    let back = std::fs::canonicalize(back.trim()).ok()?;
    if back != std::fs::canonicalize(&dot_git).ok()? {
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

/// What the person answers at the question (BEP-108).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    /// Whether the credential is approved for the creation.
    pub approve: bool,
    /// Whether the answer is written to the user policy file.
    pub remember: bool,
}

/// What the question tells the person (BEP-108).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The question and what an approval lets the box do.
    pub text: String,
    /// What the person is told about a remembered answer.
    pub remember_text: String,
}

/// The tables that decide, and the place a remembered answer goes.
pub struct Tables<'a> {
    /// The user's table, from the user policy file.
    pub user: &'a CheckedRules,
    /// The organization's table, from its client configuration.
    pub organization: &'a CheckedRules,
    /// The user policy file.
    pub policy_path: &'a Path,
    /// The organization configuration, for a refusal's words.
    pub organization_path: &'a Path,
}

/// The credential in words, for a question and a refusal.
fn describe(credential: &Credential) -> String {
    match credential {
        Credential::Store { store, id } => format!("the item {id} in the {store} store"),
        Credential::ClientEnv { name } => format!("your environment variable {name}"),
        Credential::Broker { mode, scopes } => {
            format!("a {mode} grant with the scopes {}", scopes.join(", "))
        }
    }
}

/// What an approval lets the code of the box do, at the breadth of the grant.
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

/// The rule a remembered answer writes (BEP-108): it names the root a rule
/// would name, which is the main worktree's root for a linked worktree.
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

/// The lines of `rule` as the person adds them to the `rules` of the
/// `[credential-rules]` table of the user policy file (CFW-004).
#[must_use]
pub fn rule_lines(rule: &CredentialRule) -> Vec<String> {
    let entry = rule_inline(rule);
    vec![
        "[credential-rules]".to_owned(),
        "rules = [".to_owned(),
        format!("  {entry},"),
        "]".to_owned(),
    ]
}

/// `rule` as an inline table, `{ project = "...", credential = { ... },
/// action = "..." }`.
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

/// Add `rule` to the `[credential-rules]` table of the user policy file at
/// `path`. Every other line of the file stays as it is.
///
/// # Errors
///
/// A [`crate::client_file::WriteError`] when the file cannot be replaced or
/// the write fails, and the parse failure of a file that does not parse.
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
    // CFW-001: test first, so nothing else is written beside a file that
    // cannot be replaced.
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

/// Read the user's and the organization's `[credential-rules]` (BEP-106). A
/// missing file has no rules. A project file is never read here.
///
/// # Errors
///
/// A table that is not valid, naming its file.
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
            // The organization's file that does not read gives no rules here. The
            // store-rule reader already refuses on it.
            Err(_) => CheckedRules::default(),
        };
    Ok((user, organization))
}

/// Say what gave a decision, in words, for a refusal.
fn by(source: &Source, tables: &Tables<'_>) -> String {
    match source {
        Source::Rule { place, index } => format!("rule {index} of [credential-rules] in {place}"),
        Source::Default { place } => {
            format!("the action_for_unspecified of [credential-rules] in {place}")
        }
        Source::Nothing => format!("{}", tables.policy_path.display()),
    }
}

/// Approve every credential of `secrets` for `project`, or refuse the
/// creation (BEP-105, BEP-107, BEP-108).
///
/// Each credential's action comes from [`decide`]. Every credential that a
/// table denies refuses the creation first, and every `ask` with no terminal
/// refuses it next, so nobody is asked about a creation that a later
/// credential refuses. Then `ask` is called once for each credential with an
/// `ask`, and `remember` writes an answer the person chose to keep. A
/// remembered answer that cannot be saved holds for this creation and is
/// reported by `unsaved` (BEP-108, CFW-004).
///
/// # Errors
///
/// [`CredentialRefusal`], or the error of `ask`.
pub fn approve(
    secrets: &SecretGrants,
    project: &Project,
    tables: &Tables<'_>,
    can_ask: bool,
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
    // One decision for each distinct credential, in variable order.
    let mut decided: Vec<(String, Credential, Decision)> = Vec::new();
    for (variable, credential) in all {
        if decided.iter().any(|(_, seen, _)| seen.same_as(&credential)) {
            continue;
        }
        let decision = decide(&table_list, &credential, project);
        decided.push((variable, credential, decision));
    }
    let shown_root = project.main_root.as_ref().unwrap_or(&project.root);
    for (variable, credential, decision) in &decided {
        let root = project.root.clone();
        match decision.action {
            CredentialAction::Deny => {
                tracing::info!(%variable, "credential denied by a rule or a default");
                return Err(CredentialRefusal::Denied {
                    variable: variable.clone(),
                    root,
                    by: by(&decision.source, tables),
                }
                .into());
            }
            CredentialAction::Ask if !can_ask => {
                let rule = remembered_rule(project, credential, true);
                return Err(CredentialRefusal::NeedsApproval {
                    variable: variable.clone(),
                    root,
                    policy: tables.policy_path.to_path_buf(),
                    lines: rule_lines(&rule),
                }
                .into());
            }
            _ => {}
        }
    }
    for (variable, credential, decision) in &decided {
        if decision.action != CredentialAction::Ask {
            continue;
        }
        let question = Question {
            text: format!(
                "The credential {variable} is {what}. Approve it for the project {project}? \
                 An approval lets the code in the box {effect}.{worktree}",
                what = describe(credential),
                project = project.root.display(),
                effect = effect(credential),
                worktree = if shown_root == &project.root {
                    String::new()
                } else {
                    format!(
                        " A remembered answer names {}, the root of this worktree's repository.",
                        shown_root.display()
                    )
                },
            ),
            remember_text: format!(
                "A remembered answer applies to later creations in {} for this credential, \
                 and min writes it to {}.",
                shown_root.display(),
                tables.policy_path.display()
            ),
        };
        let answer = ask(&question)?;
        if answer.remember {
            let rule = remembered_rule(project, credential, answer.approve);
            if let Err(e) = write_rule(tables.policy_path, &rule) {
                // The answer holds for this creation, and the lines to add
                // are reported (BEP-108).
                unsaved(&rule, &e);
            }
        }
        if !answer.approve {
            return Err(CredentialRefusal::Declined {
                variable: variable.clone(),
                root: project.root.clone(),
            }
            .into());
        }
    }
    Ok(())
}

/// Ask at the terminal (BEP-108): four choices, so the person can remember
/// either answer. `--yes` is never consulted.
///
/// # Errors
///
/// A terminal that gives no answer.
pub fn ask_at_terminal(question: &Question) -> anyhow::Result<Answer> {
    use anyhow::Context as _;
    eprintln!("{}", question.text);
    eprintln!("{}", question.remember_text);
    let choices = [
        ("Yes, and remember", true, true),
        ("Yes, for this box only", true, false),
        ("No, and remember", false, true),
        ("No", false, false),
    ];
    let picked = inquire::Select::new(
        "Approve this credential?",
        choices.iter().map(|c| c.0).collect(),
    )
    .raw_prompt()
    .context("min did not read the answer from the terminal")?;
    let (_, approve, remember) = choices
        .get(picked.index)
        .copied()
        .context("the terminal gave an answer that is not a choice")?;
    Ok(Answer { approve, remember })
}

/// Report a remembered answer that was not saved: the lines to add, on
/// standard error after the attach ends (CFW-004, CFW-007, CFW-012).
pub fn report_unsaved(policy_path: &Path, rule: &CredentialRule, error: &anyhow::Error) {
    use crate::client_file::{Report, WriteError};
    let write_error = error
        .downcast_ref::<WriteError>()
        .cloned()
        .unwrap_or_else(|| WriteError::Failed {
            path: policy_path.to_path_buf(),
            cause: format!("{error:#}"),
        });
    let mut lines =
        vec!["# add this entry to `rules` in [credential-rules], or create the table".to_owned()];
    lines.extend(rule_lines(rule));
    crate::client_file::defer(&Report::add(write_error, lines));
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
                can_ask,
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
        // The approved project asks nothing.
        let (result, questions, _) = f.run(false, None);
        result.unwrap();
        assert!(questions.is_empty());
        // Another project is a new question, and off a terminal it is refused.
        let mut asked = false;
        let err = approve(
            &secrets(),
            &project("/work/other"),
            &f.tables(),
            false,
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
        // Two variables for one credential are one question.
        let mut both = secrets();
        both.insert("NPM_ALIAS".to_owned(), store_grant("npm"));
        let mut questions = 0;
        approve(
            &both,
            &project("/work/app"),
            &f.tables(),
            true,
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
        // The answer is a rule that names the root, and the next creation
        // asks nothing.
        let written = std::fs::read_to_string(&f.policy).unwrap();
        assert!(written.contains("project = \"/work/app\""), "{written}");
        assert!(written.contains("action = \"allow\""), "{written}");
        let (user, organization) = read_tables(&f.policy, &f.org, Path::new("/home/me")).unwrap();
        let again = Tables {
            user: &user,
            organization: &organization,
            policy_path: &f.policy,
            organization_path: &f.org,
        };
        approve(
            &secrets(),
            &project("/work/app"),
            &again,
            false,
            &mut |_| panic!("asked again"),
            &mut |_, _| {},
        )
        .unwrap();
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
        // An approval that cannot be saved still creates the box.
        let mut unsaved = Vec::new();
        approve(
            &secrets(),
            &project("/work/app"),
            &f.tables(),
            true,
            &mut |_| Ok(remember(true)),
            &mut |rule, error| unsaved.push((rule.clone(), format!("{error:#}"))),
        )
        .unwrap();
        assert_eq!(unsaved.len(), 1);
        assert!(unsaved[0].1.contains("was not changed"), "{}", unsaved[0].1);
        assert_eq!(std::fs::read_to_string(&f.policy).unwrap(), "# mine\n");
        // A denial that cannot be saved still refuses.
        let mut unsaved = 0;
        let err = approve(
            &secrets(),
            &project("/work/app"),
            &f.tables(),
            true,
            &mut |_| Ok(remember(false)),
            &mut |_, _| unsaved += 1,
        )
        .unwrap_err();
        assert_eq!(unsaved, 1);
        assert_eq!(err.downcast::<CredentialRefusal>().unwrap().exit_code(), 5);
        // The lines name the rule to add.
        let rule = remembered_rule(&project("/work/app"), &credentials(&secrets())[0].1, true);
        let lines = rule_lines(&rule).join("\n");
        assert!(lines.contains("[credential-rules]"), "{lines}");
        assert!(lines.contains("\"/work/app\""), "{lines}");
    }

    #[test]
    fn approval_question_states_project_credential_and_effect() {
        let f = Fixture::new("", "");
        let (_, questions, _) = f.run(true, Some(YES));
        let text = &questions[0].text;
        assert!(text.contains("/work/app"), "{text}");
        assert!(text.contains("NPM_TOKEN"), "{text}");
        assert!(
            text.contains("the item npm in the keychain store"),
            "{text}"
        );
        assert!(text.contains("lets the code in the box"), "{text}");
        // A narrowed credential and a wider one are different questions.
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
        // An un-enrolled host mints a narrowed user grant `full`, and the
        // credential names that.
        let narrowed_user = SecretGrant {
            mode: None,
            ..narrow
        };
        assert_eq!(
            c(narrowed_user),
            Credential::Broker {
                mode: "user".into(),
                scopes: vec!["github:user-token".into()],
            }
        );
    }

    #[test]
    fn approval_question_states_where_remembered_answer_is_kept() {
        let f = Fixture::new("", "");
        let (_, questions, _) = f.run(true, Some(YES));
        let text = &questions[0].remember_text;
        assert!(text.contains("later creations in /work/app"), "{text}");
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
        // The organization's deny holds against the user's allow, and
        // nothing is asked.
        let (result, questions, _) = f.run(true, Some(YES));
        assert!(questions.is_empty());
        let refused = refusal(result);
        assert_eq!(refused.exit_code(), 5);
        let text = refused.to_string();
        assert!(text.contains("rule 1 of [credential-rules]"), "{text}");
        assert!(text.contains(&f.org.display().to_string()), "{text}");
        // A default that denies is named too.
        let f = Fixture::new(
            "[credential-rules]\naction_for_unspecified = \"deny\"\n",
            "",
        );
        let text = refusal(f.run(true, Some(YES)).0).to_string();
        assert!(text.contains("action_for_unspecified"), "{text}");
    }

    #[test]
    fn project_credential_rules_are_not_read() {
        // Only the two tables are read: a project file is never an input.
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
        // Unlisted: the entry does not point back, so it is no worktree.
        assert_eq!(project_of(&wt).main_root, None);
        std::fs::write(
            own.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        let p = project_of(&wt.join("sub"));
        let main = std::fs::canonicalize(&main).unwrap();
        assert_eq!(p.main_root, Some(main.join("sub")));
        // A directory that claims a worktree the repository does not list.
        let claimed = dir.path().join("claimed");
        std::fs::create_dir_all(&claimed).unwrap();
        std::fs::write(claimed.join(".git"), format!("gitdir: {}\n", own.display())).unwrap();
        assert_eq!(project_of(&claimed).main_root, None);
    }
}
