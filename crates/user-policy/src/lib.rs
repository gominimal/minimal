//! Reads the user policy, `user_policy.cedar`, and checks it against the schema that this crate
//! embeds from `schema/user_policy.cedarschema`.
//!
//! [`load`] parses the file, validates it against [`schema`] in strict mode, and checks that each
//! `@effect` annotation holds a value that `min` knows. Every problem it finds names the line of
//! the file it is on.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::LazyLock;

use cedar_policy::{
    Entity, EntityId, EntityTypeName, EntityUid, PolicySet, RestrictedExpression, Schema,
    ValidationMode, Validator,
};
use miette::Diagnostic;

/// The text of the schema that every user policy is checked against.
pub const SCHEMA_SOURCE: &str = include_str!("../schema/user_policy.cedarschema");

/// The values that an `@effect` annotation can hold.
pub const EFFECTS: [&str; 2] = ["ignore", "ask"];

/// The file name of the user policy in the `minimal` config directory.
pub const FILE_NAME: &str = "user_policy.cedar";

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
    let (schema, _warnings) = Schema::from_cedarschema_str(SCHEMA_SOURCE)
        .unwrap_or_else(|e| panic!("the embedded user policy schema does not parse: {e}"));
    schema
});

/// The schema that every user policy is checked against, parsed from [`SCHEMA_SOURCE`].
///
/// # Panics
///
/// Panics if the embedded schema does not parse. A test in this crate parses it, so a build
/// that passes its tests never panics here.
#[must_use]
pub fn schema() -> &'static Schema {
    &SCHEMA
}

/// A user policy that parsed, validated against [`schema`], and holds only known `@effect`
/// values.
#[derive(Debug, Clone)]
pub struct UserPolicy {
    path: PathBuf,
    policies: PolicySet,
}

impl UserPolicy {
    /// The file the policy was read from.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The rules of the policy. A missing file gives an empty set.
    #[must_use]
    pub fn policies(&self) -> &PolicySet {
        &self.policies
    }
}

/// One problem in a user policy file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The 1-based line the problem is on, when Cedar reports a location for it.
    pub line: Option<usize>,
    /// What is wrong, as Cedar reports it, or the unknown `@effect` value.
    pub text: String,
}

/// A user policy that did not load.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The file exists and could not be read.
    #[error("min could not read the user policy {}: {source}", path.display())]
    Read {
        /// The policy file.
        path: PathBuf,
        /// The read error.
        source: std::io::Error,
    },
    /// The file does not parse, does not match the schema, or holds an unknown `@effect` value.
    #[error("{}", invalid_text(path, problems))]
    Invalid {
        /// The policy file.
        path: PathBuf,
        /// Each problem, in the order of the file where Cedar reports a line.
        problems: Vec<Problem>,
    },
}

impl LoadError {
    /// The policy file that did not load.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Read { path, .. } | Self::Invalid { path, .. } => path,
        }
    }
}

fn invalid_text(path: &Path, problems: &[Problem]) -> String {
    let at = |problem: &Problem| match problem.line {
        Some(line) => format!("line {line}: {}", problem.text),
        None => problem.text.clone(),
    };
    match problems {
        [one] => match one.line {
            Some(line) => format!(
                "the user policy {} has an error on line {line}: {}",
                path.display(),
                one.text
            ),
            None => format!(
                "the user policy {} has an error: {}",
                path.display(),
                one.text
            ),
        },
        _ => {
            let mut text = format!(
                "the user policy {} has {} errors:",
                path.display(),
                problems.len()
            );
            for problem in problems {
                text.push_str("\n  ");
                text.push_str(&at(problem));
            }
            text
        }
    }
}

/// Read and check the user policy at `path`. A missing file is an empty policy.
///
/// Each call logs one line at info level with the path and whether the policy loaded.
///
/// # Errors
///
/// [`LoadError::Read`] when the file exists and cannot be read. [`LoadError::Invalid`] when it
/// does not parse, does not validate against [`schema`], or has an `@effect` value other than
/// `"ignore"` or `"ask"`.
pub fn load(path: &Path) -> Result<UserPolicy, LoadError> {
    let result = match std::fs::read_to_string(path) {
        Ok(text) => parse(path, &text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(UserPolicy {
            path: path.to_path_buf(),
            policies: PolicySet::new(),
        }),
        Err(source) => Err(LoadError::Read {
            path: path.to_path_buf(),
            source,
        }),
    };
    match &result {
        Ok(policy) => tracing::info!(
            path = %path.display(),
            parsed = true,
            rules = policy.policies.policies().count(),
            "loaded the user policy"
        ),
        Err(error) => tracing::info!(
            path = %path.display(),
            parsed = false,
            %error,
            "the user policy did not load"
        ),
    }
    result
}

/// Check `text`, the contents of the user policy at `path`.
///
/// # Errors
///
/// [`LoadError::Invalid`], as [`load`] states.
pub fn parse(path: &Path, text: &str) -> Result<UserPolicy, LoadError> {
    let invalid = |problems: Vec<Problem>| LoadError::Invalid {
        path: path.to_path_buf(),
        problems,
    };
    let policies = PolicySet::from_str(text).map_err(|errors| {
        invalid(
            errors
                .iter()
                .map(|error| problem(text, error, error.to_string()))
                .collect(),
        )
    })?;

    let validation = Validator::new(schema().clone()).validate(&policies, ValidationMode::Strict);
    let mut problems: Vec<Problem> = validation
        .validation_errors()
        .map(|error| problem(text, error, error.to_string()))
        .collect();
    problems.extend(unknown_effects(text, &policies));
    if problems.is_empty() {
        Ok(UserPolicy {
            path: path.to_path_buf(),
            policies,
        })
    } else {
        problems.sort_by_key(|problem| problem.line.unwrap_or(usize::MAX));
        Err(invalid(problems))
    }
}

fn problem(text: &str, diagnostic: &dyn Diagnostic, message: String) -> Problem {
    let offset = diagnostic
        .labels()
        .and_then(|mut labels| labels.next())
        .map(|label| label.offset());
    Problem {
        line: offset.map(|offset| line_of(text, offset)),
        text: message,
    }
}

fn line_of(text: &str, offset: usize) -> usize {
    let end = offset.min(text.len());
    1 + text.as_bytes()[..end]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
}

/// A problem for each rule whose `@effect` value is not in [`EFFECTS`].
fn unknown_effects(text: &str, policies: &PolicySet) -> Vec<Problem> {
    let annotations = effect_annotations(text);
    let ids: HashSet<String> = policies
        .policies()
        .map(|policy| policy.id().to_string())
        .chain(
            policies
                .templates()
                .map(|template| template.id().to_string()),
        )
        .collect();
    let mut problems = Vec::new();
    for id in ids {
        let value = policies
            .policy(&cedar_policy::PolicyId::new(&id))
            .and_then(|policy| policy.annotation("effect"))
            .or_else(|| {
                policies
                    .template(&cedar_policy::PolicyId::new(&id))
                    .and_then(|template| template.annotation("effect"))
            });
        let Some(value) = value else { continue };
        if EFFECTS.contains(&value) {
            continue;
        }
        // `PolicySet::from_str` names the rules `policy0`, `policy1` and so on, in the order of
        // the file.
        let line = id
            .strip_prefix("policy")
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| annotations.get(&index))
            .map(|&offset| line_of(text, offset));
        problems.push(Problem {
            line,
            text: format!(
                "@effect(\"{value}\") is not a known effect. The effects are \"ignore\" and \"ask\"."
            ),
        });
    }
    problems
}

/// The byte offset of the `@effect` annotation of each rule, by the rule's index in the file.
///
/// Cedar ends every rule with `;`, and outside a string or a `//` comment no other `;` occurs,
/// so the count of `;` before an annotation is the index of its rule.
fn effect_annotations(text: &str) -> HashMap<usize, usize> {
    let bytes = text.as_bytes();
    let mut found = HashMap::new();
    let mut rule = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b';' => rule += 1,
            b'@' => {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let start = j;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                if &bytes[start..j] == b"effect" {
                    found.entry(rule).or_insert(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    found
}

/// A resource whose one attribute is a String equal to its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedResource {
    /// `HostFile::"<path>"`, with `path`.
    HostFile,
    /// `BoxFile::"<path>"`, with `path`.
    BoxFile,
    /// `HostVariable::"<name>"`, with `name`.
    HostVariable,
    /// `BoxVariable::"<name>"`, with `name`.
    BoxVariable,
}

impl NamedResource {
    /// The entity type name in the schema.
    #[must_use]
    pub fn type_name(self) -> &'static str {
        match self {
            Self::HostFile => "HostFile",
            Self::BoxFile => "BoxFile",
            Self::HostVariable => "HostVariable",
            Self::BoxVariable => "BoxVariable",
        }
    }

    /// The attribute that holds the id.
    #[must_use]
    pub fn attribute(self) -> &'static str {
        match self {
            Self::HostFile | Self::BoxFile => "path",
            Self::HostVariable | Self::BoxVariable => "name",
        }
    }

    /// The entity for `id`, with [`Self::attribute`] set to `id`.
    ///
    /// # Panics
    ///
    /// Never: the type names are fixed identifiers and the one attribute has a unique name.
    #[must_use]
    pub fn entity(self, id: &str) -> Entity {
        let type_name = EntityTypeName::from_str(self.type_name())
            .unwrap_or_else(|e| panic!("{} is an entity type name: {e}", self.type_name()));
        let uid = EntityUid::from_type_name_and_id(type_name, EntityId::new(id));
        let attrs = HashMap::from([(
            self.attribute().to_string(),
            RestrictedExpression::new_string(id.to_string()),
        )]);
        Entity::new(uid, attrs, HashSet::new())
            .unwrap_or_else(|e| panic!("one String attribute is a valid entity: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invalid(text: &str) -> (PathBuf, Vec<Problem>, String) {
        let path = PathBuf::from("/home/u/.config/minimal/user_policy.cedar");
        let error = parse(&path, text).expect_err("the policy does not load");
        let message = error.to_string();
        match error {
            LoadError::Invalid { path, problems } => (path, problems, message),
            LoadError::Read { .. } => panic!("not a read error"),
        }
    }

    #[test]
    fn upol_policy_validated_against_embedded_schema() {
        assert!(schema().entity_types().count() > 0);
        assert_eq!(
            SCHEMA_SOURCE,
            std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/user_policy.cedarschema")
            )
            .unwrap()
        );

        let good = "permit(principal == Project::\"/a\", action == Action::\"readHostVariable\", \
                    resource == HostVariable::\"AWS_PROFILE\")\n  when { context.box.name == \"dev\" };\n";
        let policy = parse(Path::new("user_policy.cedar"), good).expect("validates");
        assert_eq!(policy.policies().policies().count(), 1);

        // An attribute the schema does not declare.
        let (path, problems, message) = invalid(
            "permit(principal, action, resource);\n\
             forbid(principal, action == Action::\"readHostFile\", resource)\n\
             \x20 when { resource.pth like \"*/.ssh/*\" };\n",
        );
        assert_eq!(path, Path::new("/home/u/.config/minimal/user_policy.cedar"));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert_eq!(problems[0].line, Some(3), "{problems:?}");
        assert!(problems[0].text.contains("pth"), "{problems:?}");
        assert!(
            message.starts_with(
                "the user policy /home/u/.config/minimal/user_policy.cedar has an error on line 3: "
            ),
            "{message}"
        );

        // An action the schema does not declare.
        let (_, problems, _) =
            invalid("\n\npermit(principal, action == Action::\"readHostFiles\", resource);\n");
        assert_eq!(problems[0].line, Some(3), "{problems:?}");
        assert!(problems[0].text.contains("readHostFiles"), "{problems:?}");

        // Text that does not parse.
        let (_, problems, message) =
            invalid("permit(principal, action, resource)\nwhen { true ;\n");
        assert_eq!(problems[0].line, Some(2), "{problems:?}");
        assert!(message.contains("line 2: "), "{message}");
    }

    #[test]
    fn upol_resource_string_attributes() {
        let rules = "forbid(principal, action == Action::\"readHostFile\", resource) \
                     when { resource.path like \"*/.DS_Store\" };\n\
                     forbid(principal, action == Action::\"writeBoxFile\", resource) \
                     when { resource.path == \"/home/user/.bashrc\" };\n\
                     forbid(principal, action == Action::\"readHostVariable\", resource) \
                     when { resource.name like \"AWS_*\" };\n\
                     forbid(principal, action == Action::\"setBoxVariable\", resource) \
                     when { resource.name == \"LD_PRELOAD\" };\n";
        parse(Path::new("user_policy.cedar"), rules).expect("the rules validate");

        for (kind, id) in [
            (NamedResource::HostFile, "/home/u/.DS_Store"),
            (NamedResource::BoxFile, "/home/user/.bashrc"),
            (NamedResource::HostVariable, "AWS_PROFILE"),
            (NamedResource::BoxVariable, "PATH"),
        ] {
            let entity = kind.entity(id);
            assert_eq!(entity.uid().type_name().to_string(), kind.type_name());
            assert_eq!(entity.uid().id().unescaped(), id);
            let attribute = entity
                .attr(kind.attribute())
                .expect("set")
                .expect("a value");
            assert_eq!(
                attribute,
                cedar_policy::EvalResult::String(id.to_string()),
                "{kind:?}"
            );
            cedar_policy::Entities::from_entities([entity], Some(schema()))
                .unwrap_or_else(|e| panic!("{kind:?} matches the schema: {e}"));
        }
    }

    #[test]
    fn upol_unknown_effect_fails_load() {
        for effect in EFFECTS {
            let text = format!(
                "@effect(\"{effect}\")\nforbid(principal, action == Action::\"readHostFile\", resource);\n"
            );
            parse(Path::new("user_policy.cedar"), &text).expect("a known effect loads");
        }

        let (path, problems, message) = invalid(
            "// \"a comment; with a semicolon\" @effect(\"x\")\n\
             permit(principal, action, resource);\n\
             @id(\"no; effect\")\n\
             @effect(\"deny\")\n\
             forbid(principal, action == Action::\"readHostFile\", resource);\n",
        );
        assert_eq!(path, Path::new("/home/u/.config/minimal/user_policy.cedar"));
        assert_eq!(
            problems,
            [Problem {
                line: Some(4),
                text: "@effect(\"deny\") is not a known effect. The effects are \"ignore\" and \"ask\"."
                    .into(),
            }]
        );
        assert_eq!(
            message,
            "the user policy /home/u/.config/minimal/user_policy.cedar has an error on line 4: \
             @effect(\"deny\") is not a known effect. The effects are \"ignore\" and \"ask\"."
        );
    }

    #[test]
    fn missing_file_is_an_empty_policy() {
        let dir = tempfile::tempdir().unwrap();
        let policy = load(&dir.path().join(FILE_NAME)).expect("loads");
        assert_eq!(policy.policies().policies().count(), 0);
    }
}
