//! The `[credential-rules]` table: parses and checks a table, and decides the action for a
//! credential in a project from every table that speaks for it.
//!
//! A user's table is in the user policy file and an organization's is in its client configuration.
//! A project file never supplies one. Nothing here reads a file or a repository.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::github_scope::canonical;

/// The table's name in a policy or client configuration file.
pub const CREDENTIAL_RULES_TABLE: &str = "credential-rules";

/// The warning for a project `minimal.toml` with a `[credential-rules]` table.
/// A cloned spec must not approve its own credential.
pub const PROJECT_CREDENTIAL_RULES_IGNORED: &str = "minimal.toml has a [credential-rules] table. \
     A project cannot approve its own credentials, so the table is ignored. Put the rules in \
     your own user policy file instead.";

/// What a rule or a default says about a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialAction {
    /// The box may hold the credential.
    Allow,
    /// The person is asked at a terminal.
    Ask,
    /// No box holds the credential.
    Deny,
}

/// What a grant names, at the breadth the box would hold. A rule
/// matches it exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum Credential {
    /// A broker grant: its mode and its scopes.
    Broker {
        /// The mode, such as `installation` or `user`.
        mode: String,
        /// The scopes, in any order.
        scopes: Vec<String>,
    },
    /// A store reference: the store and the item's identifier.
    Store {
        /// The store, such as `keychain`.
        store: String,
        /// The item's identifier in that store.
        id: String,
    },
    /// A `client_env` entry: its variable.
    ClientEnv {
        /// The variable name.
        name: String,
    },
}

impl Credential {
    /// Whether `self` and `other` name the same credential at the same
    /// breadth. The scopes of a broker grant compare as a set, and GitHub scopes
    /// compare by the token they ask for, however they are spelled.
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Broker { mode, scopes },
                Self::Broker {
                    mode: other_mode,
                    scopes: other_scopes,
                },
            ) => mode == other_mode && canonical(scopes) == canonical(other_scopes),
            (a, b) => a == b,
        }
    }
}

/// One rule: a credential, an action and at most one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRule {
    /// The project root the rule speaks for: one exact absolute path, with
    /// `~` for the home directory. `None` speaks for every project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// The credential the rule names.
    pub credential: Credential,
    /// What the rule says.
    pub action: CredentialAction,
}

/// A `[credential-rules]` table as written.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRules {
    /// What a credential gets when no rule of this table speaks for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_for_unspecified: Option<CredentialAction>,
    /// The rules, in file order.
    #[serde(default)]
    pub rules: Vec<CredentialRule>,
}

/// Why a table is invalid configuration. The caller exits 3.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialRulesError {
    /// The text is not a valid table.
    #[error("{file}: the [credential-rules] table is not valid: {detail}")]
    Parse {
        /// The file the table is in.
        file: String,
        /// What the parser said.
        detail: String,
    },
    /// A rule names its project with a pattern or a relative path.
    #[error(
        "{file}: rule {index} of [credential-rules] names the project {project:?}, which is not \
         one exact absolute path. Write the project as an absolute path, or with ~ for your \
         home directory, and without a pattern."
    )]
    ProjectNotExact {
        /// The file the table is in.
        file: String,
        /// The position of the rule, from 1.
        index: usize,
        /// The project as written.
        project: String,
    },
    /// A rule allows a credential and names no project.
    #[error(
        "{file}: rule {index} of [credential-rules] allows a credential and names no project. \
         A rule with no project speaks for every project and can only ask or deny. Add a \
         project to the rule, or change its action."
    )]
    AllowWithoutProject {
        /// The file the table is in.
        file: String,
        /// The position of the rule, from 1.
        index: usize,
    },
}

/// A table read from `file`, with every rule's project resolved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckedRules {
    /// The table's default.
    pub action_for_unspecified: Option<CredentialAction>,
    /// The rules, in file order, with `project` resolved.
    pub rules: Vec<CheckedRule>,
}

/// A rule whose project is resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedRule {
    /// The resolved root, or `None` for every project.
    pub project: Option<PathBuf>,
    /// The credential the rule names.
    pub credential: Credential,
    /// What the rule says.
    pub action: CredentialAction,
}

/// Characters that make a project a pattern.
const PATTERN_CHARS: [char; 5] = ['*', '?', '[', '{', '\\'];

/// Resolve a project as written: `~` becomes `home`, and symbolic links are
/// followed when the path exists, so a rule is compared with the root after
/// both resolve. `None` when it is not one exact absolute path.
#[must_use]
pub fn resolve_project(written: &str, home: &Path) -> Option<PathBuf> {
    if written.contains(PATTERN_CHARS) {
        return None;
    }
    let expanded = if written == "~" {
        home.to_path_buf()
    } else if let Some(rest) = written.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(written)
    };
    if !expanded.is_absolute() {
        return None;
    }
    Some(std::fs::canonicalize(&expanded).unwrap_or(expanded))
}

/// Check `table`, read from `file`.
///
/// # Errors
///
/// A rule that names a project by a pattern or a relative path, or that
/// allows a credential for no project.
pub fn check(
    table: CredentialRules,
    file: &str,
    home: &Path,
) -> Result<CheckedRules, CredentialRulesError> {
    let mut rules = Vec::with_capacity(table.rules.len());
    for (i, rule) in table.rules.into_iter().enumerate() {
        let index = i + 1;
        let project = match &rule.project {
            None => {
                if rule.action == CredentialAction::Allow {
                    return Err(CredentialRulesError::AllowWithoutProject {
                        file: file.to_owned(),
                        index,
                    });
                }
                None
            }
            Some(written) => Some(resolve_project(written, home).ok_or_else(|| {
                CredentialRulesError::ProjectNotExact {
                    file: file.to_owned(),
                    index,
                    project: written.clone(),
                }
            })?),
        };
        rules.push(CheckedRule {
            project,
            credential: rule.credential,
            action: rule.action,
        });
    }
    Ok(CheckedRules {
        action_for_unspecified: table.action_for_unspecified,
        rules,
    })
}

/// Read the `[credential-rules]` table of the TOML document `text`, which is
/// the content of `file`. A document with no such table gives an empty one.
///
/// # Errors
///
/// A document that does not parse, a table that is not valid, or a rule
/// [`check`] refuses.
pub fn read(text: &str, file: &str, home: &Path) -> Result<CheckedRules, CredentialRulesError> {
    let parse = |detail: String| CredentialRulesError::Parse {
        file: file.to_owned(),
        detail,
    };
    let mut doc: toml::Table = text
        .parse()
        .map_err(|e: toml::de::Error| parse(e.to_string()))?;
    let Some(table) = doc.remove(CREDENTIAL_RULES_TABLE) else {
        return Ok(CheckedRules::default());
    };
    let table: CredentialRules = table
        .try_into()
        .map_err(|e: toml::de::Error| parse(e.to_string()))?;
    check(table, file, home)
}

/// Whether a project file holds a `[credential-rules]` table, which `min`
/// ignores with a warning: a cloned spec must not approve its own
/// credential.
#[must_use]
pub fn project_file_has_table(text: &str) -> bool {
    text.parse::<toml::Table>()
        .is_ok_and(|doc| doc.contains_key(CREDENTIAL_RULES_TABLE))
}

/// The project a creation is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    /// The root, with symbolic links resolved.
    pub root: PathBuf,
    /// The root in the main worktree of the repository that lists this one as
    /// a linked worktree, at the same path below the top. `None` for a root
    /// that is not a confirmed linked worktree.
    pub main_root: Option<PathBuf>,
}

/// One table that speaks in a decision, and how to name it in a message.
#[derive(Debug, Clone, Copy)]
pub struct Table<'a> {
    /// The table's place, such as the file that holds it.
    pub place: &'a str,
    /// The checked table.
    pub rules: &'a CheckedRules,
}

/// What gave an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A rule: the place of its table and its position from 1.
    Rule {
        /// The table's place.
        place: String,
        /// The rule's position in its table.
        index: usize,
    },
    /// The `action_for_unspecified` of a table.
    Default {
        /// The table's place.
        place: String,
    },
    /// No rule and no default spoke.
    Nothing,
}

/// The action for a credential in a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// The action. `Ask` also covers the lack of any rule and default.
    pub action: CredentialAction,
    /// What gave it.
    pub source: Source,
}

/// Decide the action for `credential` in `project` from `tables`.
///
/// 1. In each table, the rules that speak are those for this root, or else
///    those that name its main worktree's root, and any that name no project.
///    A rule that names the root itself sets aside the rules of its table
///    that only cover it.
/// 2. A table none of whose rules spoke adds its `action_for_unspecified`.
/// 3. A `deny` holds against everything. Otherwise a rule's `ask`, then a
///    rule's `allow`. With no rule, the strictest default holds, and with no
///    default `min` asks.
#[must_use]
pub fn decide(tables: &[Table<'_>], credential: &Credential, project: &Project) -> Decision {
    let mut rules: Vec<(CredentialAction, Source)> = Vec::new();
    let mut defaults: Vec<(CredentialAction, Source)> = Vec::new();
    for table in tables {
        let speaking: Vec<(usize, &CheckedRule)> = table
            .rules
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.credential.same_as(credential))
            .filter(|(_, rule)| match &rule.project {
                None => true,
                Some(root) => *root == project.root || project.main_root.as_ref() == Some(root),
            })
            .collect();
        let names_root = speaking
            .iter()
            .any(|(_, rule)| rule.project.as_ref() == Some(&project.root));
        let mut spoke = false;
        for (i, rule) in speaking {
            let covering_only = rule
                .project
                .as_ref()
                .is_some_and(|root| *root != project.root);
            if names_root && covering_only {
                continue;
            }
            spoke = true;
            rules.push((
                rule.action,
                Source::Rule {
                    place: table.place.to_owned(),
                    index: i + 1,
                },
            ));
        }
        if !spoke && let Some(action) = table.rules.action_for_unspecified {
            defaults.push((
                action,
                Source::Default {
                    place: table.place.to_owned(),
                },
            ));
        }
    }
    let first = |list: &[(CredentialAction, Source)], want: CredentialAction| {
        list.iter()
            .find(|(action, _)| *action == want)
            .map(|(action, source)| Decision {
                action: *action,
                source: source.clone(),
            })
    };
    first(&rules, CredentialAction::Deny)
        .or_else(|| first(&defaults, CredentialAction::Deny))
        .or_else(|| first(&rules, CredentialAction::Ask))
        .or_else(|| first(&rules, CredentialAction::Allow))
        .or_else(|| first(&defaults, CredentialAction::Ask))
        .or_else(|| first(&defaults, CredentialAction::Allow))
        .unwrap_or(Decision {
            action: CredentialAction::Ask,
            source: Source::Nothing,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/home/me";

    fn read_ok(text: &str) -> CheckedRules {
        read(text, "policy.toml", Path::new(HOME)).expect("valid")
    }

    fn store(id: &str) -> Credential {
        Credential::Store {
            store: "keychain".into(),
            id: id.into(),
        }
    }

    fn project(root: &str) -> Project {
        Project {
            root: root.into(),
            main_root: None,
        }
    }

    fn rule(
        project: Option<&str>,
        credential: Credential,
        action: CredentialAction,
    ) -> CheckedRule {
        CheckedRule {
            project: project.map(PathBuf::from),
            credential,
            action,
        }
    }

    fn table(default: Option<CredentialAction>, rules: Vec<CheckedRule>) -> CheckedRules {
        CheckedRules {
            action_for_unspecified: default,
            rules,
        }
    }

    use CredentialAction::{Allow, Ask, Deny};

    #[test]
    fn credential_rules_are_read_from_user_policy_and_org_only() {
        let rules = read_ok(
            r#"
            [credential-rules]
            action_for_unspecified = "ask"
            rules = [
              { project = "~/work/app", credential = { source = "broker", mode = "user", scopes = ["github:user-token"] }, action = "allow" },
              { credential = { source = "store", store = "keychain", id = "deploy-key" }, action = "ask" },
              { project = "/srv/x", credential = { source = "client_env", name = "NPM_TOKEN" }, action = "deny" },
            ]
            "#,
        );
        assert_eq!(rules.action_for_unspecified, Some(Ask));
        assert_eq!(rules.rules.len(), 3);
        assert_eq!(
            rules.rules[0].project.as_deref(),
            Some(Path::new("/home/me/work/app"))
        );
        assert_eq!(rules.rules[1].project, None);
        assert_eq!(read_ok("[secrets]\n"), CheckedRules::default());
    }

    #[test]
    fn project_credential_rules_ignored_with_warning() {
        assert!(project_file_has_table("[credential-rules]\nrules = []\n"));
        assert!(!project_file_has_table("[secrets]\n"));
    }

    #[test]
    fn credential_rule_project_is_exact_resolved_path() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let resolved = std::fs::canonicalize(&real).unwrap();
        assert_eq!(
            resolve_project(link.to_str().unwrap(), Path::new(HOME)),
            Some(resolved)
        );
        assert_eq!(
            resolve_project("~", Path::new(HOME)),
            Some(PathBuf::from(HOME))
        );
        assert_eq!(
            resolve_project("~/a", Path::new(HOME)),
            Some(PathBuf::from("/home/me/a"))
        );
    }

    #[test]
    fn credential_rule_pattern_or_relative_project_refused() {
        for bad in [
            "work/app", "./app", "/work/*", "/work/a?", "/w/[ab]", "/w/{a,b}", "~user/x",
        ] {
            let text = format!(
                "[credential-rules]\nrules = [{{ project = {bad:?}, credential = {{ source = \"client_env\", name = \"X\" }}, action = \"ask\" }}]\n"
            );
            let err = read(&text, "policy.toml", Path::new(HOME)).expect_err(bad);
            assert!(
                matches!(err, CredentialRulesError::ProjectNotExact { index: 1, .. }),
                "{bad}: {err}"
            );
            assert!(err.to_string().contains("policy.toml"));
        }
    }

    #[test]
    fn credential_rule_allow_without_project_refused() {
        let text = "[credential-rules]\nrules = [{ credential = { source = \"client_env\", name = \"X\" }, action = \"allow\" }]\n";
        let err = read(text, "policy.toml", Path::new(HOME)).expect_err("refused");
        assert!(matches!(
            err,
            CredentialRulesError::AllowWithoutProject { index: 1, .. }
        ));
        for action in ["ask", "deny"] {
            let text = text.replace("allow", action);
            read(&text, "policy.toml", Path::new(HOME)).expect(action);
        }
    }

    #[test]
    fn credential_decision_deny_then_ask_then_allow() {
        let cred = store("k");
        let p = project("/p");
        let allow = table(None, vec![rule(Some("/p"), cred.clone(), Allow)]);
        let ask = table(None, vec![rule(None, cred.clone(), Ask)]);
        let deny = table(None, vec![rule(None, cred.clone(), Deny)]);
        let t = |a: &'static str, r: &'static CheckedRules| Table { place: a, rules: r };
        let (allow, ask, deny) = (
            Box::leak(Box::new(allow)),
            Box::leak(Box::new(ask)),
            Box::leak(Box::new(deny)),
        );
        assert_eq!(decide(&[t("a", allow)], &cred, &p).action, Allow);
        assert_eq!(decide(&[t("a", allow), t("b", ask)], &cred, &p).action, Ask);
        let d = decide(&[t("a", allow), t("b", ask), t("c", deny)], &cred, &p);
        assert_eq!(d.action, Deny);
        assert_eq!(
            d.source,
            Source::Rule {
                place: "c".into(),
                index: 1
            }
        );
    }

    #[test]
    fn credential_decision_defaults_then_ask() {
        let cred = store("k");
        let p = project("/p");
        let none = table(None, vec![]);
        let default_allow = table(Some(Allow), vec![]);
        let default_ask = table(Some(Ask), vec![]);
        let default_deny = table(Some(Deny), vec![]);
        let t = |r| Table {
            place: "t",
            rules: r,
        };
        let d = decide(&[t(&none)], &cred, &p);
        assert_eq!((d.action, d.source), (Ask, Source::Nothing));
        assert_eq!(decide(&[t(&default_allow)], &cred, &p).action, Allow);
        assert_eq!(
            decide(&[t(&default_allow), t(&default_ask)], &cred, &p).action,
            Ask
        );
        assert_eq!(
            decide(&[t(&default_allow), t(&default_deny)], &cred, &p).action,
            Deny
        );
        let remembered = table(None, vec![rule(Some("/p"), cred.clone(), Allow)]);
        assert_eq!(
            decide(&[t(&default_ask), t(&remembered)], &cred, &p).action,
            Allow
        );
        assert_eq!(
            decide(&[t(&default_deny), t(&remembered)], &cred, &p).action,
            Deny
        );
        let exception = table(Some(Deny), vec![rule(Some("/p"), cred.clone(), Ask)]);
        let d = decide(&[t(&exception)], &cred, &p);
        assert_eq!(d.action, Ask);
        assert!(matches!(d.source, Source::Rule { index: 1, .. }));
        let elsewhere = table(Some(Deny), vec![rule(Some("/q"), cred.clone(), Allow)]);
        assert_eq!(decide(&[t(&elsewhere)], &cred, &p).action, Deny);
    }

    #[test]
    fn credential_rule_matches_exact_breadth() {
        let p = project("/p");
        let narrow = Credential::Broker {
            mode: "installation".into(),
            scopes: vec!["github:repo:acme/app:contents:ro".into()],
        };
        let wide = Credential::Broker {
            mode: "user".into(),
            scopes: vec!["github:user-token".into()],
        };
        let rules = table(None, vec![rule(Some("/p"), narrow.clone(), Allow)]);
        let t = Table {
            place: "t",
            rules: &rules,
        };
        assert_eq!(decide(&[t], &narrow, &p).action, Allow);
        let d = decide(&[t], &wide, &p);
        assert_eq!((d.action, d.source), (Ask, Source::Nothing));
        let two = |a: &str, b: &str| Credential::Broker {
            mode: "user".into(),
            scopes: vec![a.into(), b.into()],
        };
        assert!(two("a", "b").same_as(&two("b", "a")));
        assert!(!store("x").same_as(&Credential::ClientEnv { name: "x".into() }));
    }

    #[test]
    fn credential_deny_holds_for_every_spelling_of_one_github_token() {
        let p = project("/p");
        let grant = |scopes: &[&str]| Credential::Broker {
            mode: "user".into(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        };
        let denied = grant(&["github:repo:acme/app:contents:rw"]);
        let rules = table(Some(Allow), vec![rule(None, denied, Deny)]);
        let t = Table {
            place: "t",
            rules: &rules,
        };
        for spelling in [
            &["github:repo:acme/app:contents:rw"][..],
            &["github:repo:Acme/App:contents:rw"],
            &[
                "github:repo:acme/app:contents:ro",
                "github:repo:acme/app:contents:rw",
            ],
        ] {
            assert_eq!(
                decide(&[t], &grant(spelling), &p).action,
                Deny,
                "{spelling:?}"
            );
        }
        let narrower = grant(&["github:repo:acme/app:contents:ro"]);
        assert_eq!(decide(&[t], &narrower, &p).action, Allow);
    }

    #[test]
    fn credential_rule_covers_linked_worktrees_of_its_repository() {
        let cred = store("k");
        let linked = Project {
            root: "/wt/task".into(),
            main_root: Some("/repo".into()),
        };
        let allow_repo = table(None, vec![rule(Some("/repo"), cred.clone(), Allow)]);
        let t = |r| Table {
            place: "t",
            rules: r,
        };
        assert_eq!(decide(&[t(&allow_repo)], &cred, &linked).action, Allow);
        assert_eq!(
            decide(&[t(&allow_repo)], &cred, &project("/clone")).action,
            Ask
        );
        let deny_one = table(
            None,
            vec![
                rule(Some("/repo"), cred.clone(), Allow),
                rule(Some("/wt/task"), cred.clone(), Deny),
            ],
        );
        assert_eq!(decide(&[t(&deny_one)], &cred, &linked).action, Deny);
        let allow_one = table(
            None,
            vec![
                rule(Some("/repo"), cred.clone(), Deny),
                rule(Some("/wt/task"), cred.clone(), Allow),
            ],
        );
        assert_eq!(decide(&[t(&allow_one)], &cred, &linked).action, Allow);
        let other = table(None, vec![rule(Some("/repo"), cred.clone(), Deny)]);
        assert_eq!(
            decide(&[t(&allow_one), t(&other)], &cred, &linked).action,
            Deny
        );
    }
}
