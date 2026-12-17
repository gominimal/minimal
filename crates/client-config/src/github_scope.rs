//! The GitHub scopes of a `broker` grant, and the narrowing they ask for.
//!
//! A grant's GitHub scopes are one of two shapes. `github:user-token` or
//! `github:repo:full` asks for the whole sign-in. One or more
//! `github:repo:<owner>/<name>:<permission>:<ro|rw>` scopes ask for a token
//! that reaches only those repositories with only those permissions. The
//! proxy gets that token from GitHub when the box uses the grant.
//!
//! A narrowed token is for one owner and carries one set of permissions for
//! all its repositories. So the scopes of one grant must name one owner, and
//! the token carries every permission any of them names, on every repository
//! they name.
//!
//! [`APP_PERMISSIONS`] is the GitHub App's repository permissions. A scope
//! can name only those, at the access the App offers for each.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// The scope that asks for the whole sign-in.
pub const USER_TOKEN: &str = "github:user-token";

/// The repository scope that asks for the whole sign-in.
pub const REPO_FULL: &str = "github:repo:full";

/// The prefix of a repository scope.
pub const REPO_PREFIX: &str = "github:repo:";

/// The GitHub App's repository permissions, each with the access a scope can
/// ask for. GitHub gives `metadata` read only, and `workflows` write only.
pub const APP_PERMISSIONS: &[(&str, &[Access])] = &[
    ("contents", &[Access::Read, Access::Write]),
    ("issues", &[Access::Read, Access::Write]),
    ("metadata", &[Access::Read]),
    ("pull_requests", &[Access::Read, Access::Write]),
    ("workflows", &[Access::Write]),
];

/// The access a scope asks for: `ro` is read, `rw` is write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// Read.
    Read,
    /// Read and write.
    Write,
}

impl Access {
    /// The name GitHub uses for this access: `read` or `write`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    /// The word a scope writes for this access: `ro` or `rw`.
    fn as_scope(self) -> &'static str {
        match self {
            Self::Read => "ro",
            Self::Write => "rw",
        }
    }
}

/// One `github:repo:<owner>/<name>:<permission>:<ro|rw>` scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoScope {
    /// The owner, lowercase.
    pub owner: String,
    /// The repository name, lowercase.
    pub repository: String,
    /// The permission, as GitHub names it.
    pub permission: String,
    /// The access.
    pub access: Access,
}

/// The token a grant asks the proxy for: one owner's repositories, with
/// a set of permissions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Narrowing {
    /// The owner, lowercase.
    pub owner: String,
    /// The repository names, lowercase, sorted, each once.
    pub repositories: Vec<String>,
    /// The permissions. `metadata` is always present at `read`, because
    /// GitHub gives it to every token.
    pub permissions: BTreeMap<String, Access>,
}

impl fmt::Display for Narrowing {
    /// `<owner>/{<name>, ...} <permission>:<access>, ...`, as `min box spec`
    /// prints it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let permissions: Vec<String> = self
            .permissions
            .iter()
            .map(|(permission, access)| format!("{permission}:{}", access.as_str()))
            .collect();
        write!(
            f,
            "{}/{{{}}} {}",
            self.owner,
            self.repositories.join(", "),
            permissions.join(", ")
        )
    }
}

/// Why a grant's GitHub scopes are refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    /// A `github:` scope that is none of the known shapes.
    #[error(
        "{scope} is not a GitHub scope. Write github:user-token, or \
         github:repo:<owner>/<name>:<permission>:<ro|rw>"
    )]
    Malformed {
        /// The scope as written.
        scope: String,
    },
    /// A repository scope names a permission the GitHub App does not have.
    #[error(
        "{scope} names the permission {permission}, which the Minimal GitHub App does not \
         have. Use one of: {known}"
    )]
    UnknownPermission {
        /// The scope as written.
        scope: String,
        /// The permission it names.
        permission: String,
        /// The permissions the App has, comma-separated.
        known: String,
    },
    /// A repository scope asks for an access GitHub does not give for its
    /// permission.
    #[error(
        "{scope} asks for {permission}:{written}, but GitHub gives {permission} as {offered} only"
    )]
    AccessNotOffered {
        /// The scope as written.
        scope: String,
        /// The permission it names.
        permission: String,
        /// The access as written: `ro` or `rw`.
        written: String,
        /// The access GitHub gives: `ro` or `rw`.
        offered: String,
    },
    /// The repository scopes name more than one owner.
    #[error(
        "the scopes name repositories of more than one owner ({owners}), and one token \
         reaches one owner's repositories. Declare one grant for each owner"
    )]
    Owners {
        /// The owners, comma-separated.
        owners: String,
    },
    /// A scope for the whole sign-in is beside repository scopes.
    #[error(
        "{scope} asks for the whole sign-in, and the other scopes ask for some \
         repositories. Remove {scope}, or remove the repository scopes"
    )]
    Mixed {
        /// The scope that asks for the whole sign-in.
        scope: String,
    },
}

fn ascii_word(text: &str, extra: &[u8], max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// Parses one `github:repo:<owner>/<name>:<permission>:<ro|rw>` scope.
///
/// # Errors
///
/// [`ScopeError::Malformed`] when `scope` is not that shape,
/// [`ScopeError::UnknownPermission`] when the permission is not in
/// [`APP_PERMISSIONS`], and [`ScopeError::AccessNotOffered`] when GitHub
/// does not give the permission at that access.
pub fn parse_repo_scope(scope: &str) -> Result<RepoScope, ScopeError> {
    let malformed = || ScopeError::Malformed {
        scope: scope.to_owned(),
    };
    let rest = scope.strip_prefix(REPO_PREFIX).ok_or_else(malformed)?;
    let mut parts = rest.split(':');
    let (Some(repo), Some(permission), Some(written), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(malformed());
    };
    let (owner, repository) = repo.split_once('/').ok_or_else(malformed)?;
    // A GitHub login is letters, digits and hyphens, at most 39 of them. A
    // repository name adds `.` and `_`, at most 100, and is never `.` or `..`.
    if !ascii_word(owner, b"-", 39)
        || !ascii_word(repository, b"-._", 100)
        || repository == "."
        || repository == ".."
    {
        return Err(malformed());
    }
    let access = match written {
        "ro" => Access::Read,
        "rw" => Access::Write,
        _ => return Err(malformed()),
    };
    let Some((_, offered)) = APP_PERMISSIONS.iter().find(|(name, _)| *name == permission) else {
        return Err(ScopeError::UnknownPermission {
            scope: scope.to_owned(),
            permission: permission.to_owned(),
            known: APP_PERMISSIONS
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>()
                .join(", "),
        });
    };
    if !offered.contains(&access) {
        return Err(ScopeError::AccessNotOffered {
            scope: scope.to_owned(),
            permission: permission.to_owned(),
            written: written.to_owned(),
            offered: offered
                .iter()
                .map(|a| a.as_scope())
                .collect::<Vec<_>>()
                .join(", "),
        });
    }
    Ok(RepoScope {
        owner: owner.to_ascii_lowercase(),
        repository: repository.to_ascii_lowercase(),
        permission: permission.to_owned(),
        access,
    })
}

/// The narrowing a grant's `scopes` ask for, or `None` when they ask for
/// the whole sign-in. Scopes that do not start with `github:` are not read.
///
/// # Errors
///
/// A [`ScopeError`] when a `github:` scope is not a known shape, a
/// repository scope does not parse, the repository scopes name more than one
/// owner, or a whole-sign-in scope is beside repository scopes.
pub fn narrowing(scopes: &[String]) -> Result<Option<Narrowing>, ScopeError> {
    let mut whole = None;
    let mut repos = Vec::new();
    for scope in scopes {
        if scope == USER_TOKEN || scope == REPO_FULL {
            whole.get_or_insert(scope.as_str());
        } else if scope.starts_with(REPO_PREFIX) {
            repos.push(parse_repo_scope(scope)?);
        } else if scope.starts_with("github:") {
            return Err(ScopeError::Malformed {
                scope: scope.clone(),
            });
        }
    }
    if repos.is_empty() {
        return Ok(None);
    }
    if let Some(scope) = whole {
        return Err(ScopeError::Mixed {
            scope: scope.to_owned(),
        });
    }
    let mut owners: Vec<&str> = repos.iter().map(|r| r.owner.as_str()).collect();
    owners.sort_unstable();
    owners.dedup();
    let [owner] = owners.as_slice() else {
        return Err(ScopeError::Owners {
            owners: owners.join(", "),
        });
    };
    let mut repositories: Vec<String> = repos.iter().map(|r| r.repository.clone()).collect();
    repositories.sort_unstable();
    repositories.dedup();
    let mut permissions = BTreeMap::from([("metadata".to_owned(), Access::Read)]);
    for repo in &repos {
        let held = permissions
            .entry(repo.permission.clone())
            .or_insert(repo.access);
        *held = (*held).max(repo.access);
    }
    Ok(Some(Narrowing {
        owner: (*owner).to_owned(),
        repositories,
        permissions,
    }))
}

/// `scopes` in the one spelling that every grant of the same token shares, sorted, each once.
///
/// The whole sign-in is [`USER_TOKEN`]. A narrowing is one lowercase repository scope for each
/// permission of the token on each of its repositories. Scopes that [`narrowing`] refuses, and
/// scopes that do not start with `github:`, stay as written.
#[must_use]
pub fn canonical(scopes: &[String]) -> Vec<String> {
    let github = |scope: &&String| scope.starts_with("github:");
    let mut canonical = match narrowing(scopes) {
        Ok(narrowing) if scopes.iter().any(|scope| github(&scope)) => {
            let mut list: Vec<String> = scopes.iter().filter(|s| !github(s)).cloned().collect();
            match narrowing {
                None => list.push(USER_TOKEN.to_owned()),
                Some(Narrowing {
                    owner,
                    repositories,
                    permissions,
                }) => {
                    for repository in &repositories {
                        for (permission, access) in &permissions {
                            let access = access.as_scope();
                            list.push(format!(
                                "{REPO_PREFIX}{owner}/{repository}:{permission}:{access}"
                            ));
                        }
                    }
                }
            }
            list
        }
        _ => scopes.to_vec(),
    };
    canonical.sort_unstable();
    canonical.dedup();
    canonical
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scopes(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn whole_sign_in_scopes_narrow_nothing() {
        assert_eq!(narrowing(&scopes(&[USER_TOKEN])), Ok(None));
        assert_eq!(narrowing(&scopes(&[REPO_FULL])), Ok(None));
        assert_eq!(narrowing(&scopes(&["keychain:npm"])), Ok(None));
    }

    #[test]
    fn repository_scopes_narrow_to_one_owner_with_the_union_of_permissions() {
        let narrowed = narrowing(&scopes(&[
            "github:repo:Acme/App:contents:ro",
            "github:repo:acme/app:contents:rw",
            "github:repo:acme/site:workflows:rw",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(narrowed.owner, "acme");
        assert_eq!(narrowed.repositories, ["app", "site"]);
        assert_eq!(
            narrowed.permissions,
            BTreeMap::from([
                ("contents".to_owned(), Access::Write),
                ("metadata".to_owned(), Access::Read),
                ("workflows".to_owned(), Access::Write),
            ])
        );
        assert_eq!(
            narrowed.to_string(),
            "acme/{app, site} contents:write, metadata:read, workflows:write"
        );
    }

    #[test]
    fn a_scope_outside_the_grammar_is_malformed() {
        for scope in [
            "github:repo:read",
            "github:repo:write",
            "github:repo:contents:read",
            "github:repo:acme/app:contents",
            "github:repo:acme/app:contents:rx",
            "github:repo:acme/app:contents:ro:extra",
            "github:repo:/app:contents:ro",
            "github:repo:acme/..:contents:ro",
            "github:repo:ac_me/app:contents:ro",
            "github:repos:acme/app:contents:ro",
        ] {
            assert_eq!(
                narrowing(&scopes(&[scope])),
                Err(ScopeError::Malformed {
                    scope: scope.to_owned()
                }),
                "{scope}"
            );
        }
    }

    #[test]
    fn a_permission_outside_the_app_is_refused() {
        let error = narrowing(&scopes(&["github:repo:acme/app:administration:rw"])).unwrap_err();
        assert!(matches!(error, ScopeError::UnknownPermission { .. }));
        assert!(
            error
                .to_string()
                .contains("contents, issues, metadata, pull_requests, workflows")
        );
    }

    #[test]
    fn workflows_is_write_only_and_metadata_read_only() {
        assert!(matches!(
            parse_repo_scope("github:repo:acme/app:workflows:ro"),
            Err(ScopeError::AccessNotOffered { .. })
        ));
        assert!(matches!(
            parse_repo_scope("github:repo:acme/app:metadata:rw"),
            Err(ScopeError::AccessNotOffered { .. })
        ));
        assert_eq!(
            parse_repo_scope("github:repo:acme/app:workflows:rw")
                .unwrap()
                .access,
            Access::Write
        );
    }

    #[test]
    fn two_owners_or_a_whole_sign_in_beside_repositories_are_refused() {
        assert_eq!(
            narrowing(&scopes(&[
                "github:repo:acme/app:contents:ro",
                "github:repo:other/app:contents:ro",
            ])),
            Err(ScopeError::Owners {
                owners: "acme, other".into()
            })
        );
        assert_eq!(
            narrowing(&scopes(&[USER_TOKEN, "github:repo:acme/app:contents:ro"])),
            Err(ScopeError::Mixed {
                scope: USER_TOKEN.into()
            })
        );
    }

    #[test]
    fn scopes_of_one_token_have_one_canonical_spelling() {
        let app_write = [
            "github:repo:acme/app:contents:rw",
            "github:repo:acme/app:metadata:ro",
        ];
        for spelling in [
            &["github:repo:acme/app:contents:rw"][..],
            &["github:repo:Acme/App:contents:rw"],
            &[
                "github:repo:acme/app:contents:rw",
                "github:repo:acme/app:contents:ro",
            ],
            &app_write,
        ] {
            assert_eq!(canonical(&scopes(spelling)), app_write, "{spelling:?}");
        }
        // The list names everything the token carries on each repository.
        assert_eq!(
            canonical(&scopes(&[
                "github:repo:acme/site:workflows:rw",
                "github:repo:acme/app:contents:ro",
            ])),
            [
                "github:repo:acme/app:contents:ro",
                "github:repo:acme/app:metadata:ro",
                "github:repo:acme/app:workflows:rw",
                "github:repo:acme/site:contents:ro",
                "github:repo:acme/site:metadata:ro",
                "github:repo:acme/site:workflows:rw",
            ]
        );
        assert_eq!(canonical(&scopes(&[REPO_FULL])), [USER_TOKEN]);
        // Refused scopes and other scopes stay as written.
        assert_eq!(
            canonical(&scopes(&["github:repo:Acme", "svc:read", "svc:read"])),
            ["github:repo:Acme", "svc:read"]
        );
        assert_eq!(canonical(&scopes(&["svc:read"])), ["svc:read"]);
    }

    #[test]
    fn every_app_permission_parses_at_each_access_it_offers() {
        for (permission, offered) in APP_PERMISSIONS {
            for access in *offered {
                let written = access.as_scope();
                let scope = format!("github:repo:acme/app:{permission}:{written}");
                assert_eq!(parse_repo_scope(&scope).unwrap().access, *access);
            }
        }
    }
}
