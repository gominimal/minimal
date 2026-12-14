//! Typed decoding of the `env_dir_mappings` / `env_file_mappings` package attributes.
//!
//! Every entry is classified or rejected, so the credential filter fails closed. Both consumers,
//! [`SetupForPackages`] and `minimald`'s session-composition extractor, drop a
//! `class = 'Credential` mapping, and an entry whose class cannot be decoded is an error instead of
//! a mapping that flows through unfiltered.
//!
//! [`SetupForPackages`]: crate::SetupForPackages

use crate::BuildSpec;
use decode::AttrValue;

/// Which attribute an entry was declared under, and therefore whether the
/// path names a directory or a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvMappingKind {
    /// From `env_dir_mappings`: `path` is a directory root.
    Dir,
    /// From `env_file_mappings`: `path` is a single file.
    File,
}

impl EnvMappingKind {
    /// The attribute name entries of this kind are read from.
    #[must_use]
    pub fn attr(self) -> &'static str {
        match self {
            Self::Dir => "env_dir_mappings",
            Self::File => "env_file_mappings",
        }
    }

    /// Both kinds, in the order the attributes are read.
    const ALL: [Self; 2] = [Self::Dir, Self::File];
}

/// What a package says a mapping contains, the nickel enum `[| 'Credential, 'State |]`.
///
/// Exhaustive: any other class is a decode error, so the credential filter fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvMappingClass {
    /// A credential. Both consumers drop it until the secrets strategy lands.
    Credential,
    /// Ordinary persistent state, e.g. a tool's config directory.
    State,
}

impl EnvMappingClass {
    /// The nickel tag this class is written as.
    #[must_use]
    pub fn tag(self) -> &'static str {
        match self {
            Self::Credential => "Credential",
            Self::State => "State",
        }
    }
}

/// One decoded `env_dir_mappings` / `env_file_mappings` entry.
///
/// `path` is kept as declared: `~/` is not expanded, because the graph does not know the home
/// directory, and trailing separators are not trimmed, because each consumer normalizes its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvFsMapping {
    /// Directory or file, from the attribute it was declared under.
    pub kind: EnvMappingKind,
    /// The path, verbatim as declared.
    pub path: String,
    /// The package author's declared read-only intent. Honoured by the
    /// task-exec path (as a read-only bind mount) and only warned about on
    /// the composition path, which is copy-based.
    pub read_only: bool,
    /// What the mapping contains.
    pub class: EnvMappingClass,
}

/// Why an `env_dir_mappings` / `env_file_mappings` attribute could not be decoded, naming the
/// package and attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvMappingError {
    /// The package whose attribute failed to decode.
    pub package: String,
    /// The attribute it was declared under.
    pub attr: &'static str,
    /// What was wrong with it.
    pub kind: EnvMappingErrorKind,
}

/// The specific way an entry departed from the schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvMappingErrorKind {
    /// The attribute's value was neither a list of entries nor a single
    /// entry record.
    NotEntries,
    /// An element of the list was not a record.
    EntryNotARecord,
    /// A required field was absent.
    MissingField(&'static str),
    /// A field was present with the wrong type.
    WrongType {
        /// The field name.
        field: &'static str,
        /// The type the schema calls for.
        expected: &'static str,
    },
    /// The `class` field held a tag this build of minimal does not know.
    UnknownClass(String),
}

impl std::fmt::Display for EnvMappingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "package `{}`: `{}`: ", self.package, self.attr)?;
        match &self.kind {
            EnvMappingErrorKind::NotEntries => {
                write!(f, "expected a list of mapping records")
            }
            EnvMappingErrorKind::EntryNotARecord => {
                write!(f, "expected each entry to be a record")
            }
            EnvMappingErrorKind::MissingField(field) => {
                write!(f, "an entry is missing the required `{field}` field")
            }
            EnvMappingErrorKind::WrongType { field, expected } => {
                write!(f, "an entry's `{field}` field is not {expected}")
            }
            EnvMappingErrorKind::UnknownClass(tag) => write!(
                f,
                "an entry's `class` is `{tag}`, which is not one of {}",
                [EnvMappingClass::Credential, EnvMappingClass::State]
                    .map(|c| format!("'{}", c.tag()))
                    .join(", "),
            ),
        }
    }
}

impl std::error::Error for EnvMappingError {}

impl From<EnvMappingError> for std::io::Error {
    fn from(e: EnvMappingError) -> Self {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
    }
}

impl EnvFsMapping {
    /// Decodes every `env_dir_mappings` and `env_file_mappings` entry a build spec declares, dirs
    /// then files.
    pub fn decode_all(spec: &BuildSpec) -> Result<Vec<Self>, EnvMappingError> {
        let mut out = Vec::new();
        for kind in EnvMappingKind::ALL {
            if let Some(v) = spec.attrs.get(kind.attr()) {
                out.extend(Self::decode_attr(&spec.name, kind, v)?);
            }
        }
        Ok(out)
    }

    /// Decodes one attribute's value into its entries.
    ///
    /// Accepts a list of records and a bare record, which a package that declares a single mapping
    /// writes without a list.
    pub fn decode_attr(
        package: &str,
        kind: EnvMappingKind,
        value: &AttrValue,
    ) -> Result<Vec<Self>, EnvMappingError> {
        let err = |k| EnvMappingError {
            package: package.to_string(),
            attr: kind.attr(),
            kind: k,
        };
        let entries: Vec<&AttrValue> = match value {
            AttrValue::List(l) => l.iter().collect(),
            AttrValue::Map(_) => vec![value],
            _ => return Err(err(EnvMappingErrorKind::NotEntries)),
        };
        entries
            .into_iter()
            .map(|entry| Self::decode_entry(kind, entry).map_err(err))
            .collect()
    }

    fn decode_entry(kind: EnvMappingKind, entry: &AttrValue) -> Result<Self, EnvMappingErrorKind> {
        let entry = entry.as_map().ok_or(EnvMappingErrorKind::EntryNotARecord)?;
        let field = |name: &'static str| {
            entry
                .get(name)
                .ok_or(EnvMappingErrorKind::MissingField(name))
        };
        let path = field("path")?
            .as_string()
            .ok_or(EnvMappingErrorKind::WrongType {
                field: "path",
                expected: "a string",
            })?
            .clone();
        let read_only = *field("read_only")?
            .as_bool()
            .ok_or(EnvMappingErrorKind::WrongType {
                field: "read_only",
                expected: "a boolean",
            })?;
        Ok(Self {
            kind,
            path,
            read_only,
            class: EnvMappingClass::decode(field("class")?)?,
        })
    }
}

impl EnvMappingClass {
    /// Accepts a bare enum tag ([`AttrValue::String`]) and a tag with an argument
    /// ([`AttrValue::EnumVariant`]), so the decode does not hinge on which one the `decode`
    /// conversion picks. Anything else is an error.
    fn decode(value: &AttrValue) -> Result<Self, EnvMappingErrorKind> {
        let tag = match value {
            AttrValue::String(s, _) => s.as_str(),
            AttrValue::EnumVariant(tag, _) => tag.as_str(),
            _ => {
                return Err(EnvMappingErrorKind::WrongType {
                    field: "class",
                    expected: "an enum tag",
                });
            }
        };
        match tag {
            t if t == Self::Credential.tag() => Ok(Self::Credential),
            t if t == Self::State.tag() => Ok(Self::State),
            other => Err(EnvMappingErrorKind::UnknownClass(other.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nickel_lang_core::term::IndexMap;

    fn entry(fields: &[(&str, AttrValue)]) -> AttrValue {
        AttrValue::Map(IndexMap::from_iter(
            fields.iter().map(|(k, v)| (k.to_string(), v.clone())),
        ))
    }

    fn tag(t: &str) -> AttrValue {
        AttrValue::String(t.to_string(), None)
    }

    fn well_formed(class: &str) -> AttrValue {
        entry(&[
            ("path", tag("~/.claude.json")),
            ("read_only", AttrValue::Bool(false)),
            ("class", tag(class)),
        ])
    }

    #[test]
    fn decodes_both_classes_keeping_the_path_verbatim() {
        let value = AttrValue::List(vec![well_formed("State"), well_formed("Credential")]);

        let got = EnvFsMapping::decode_attr("claude-code", EnvMappingKind::File, &value).unwrap();

        assert_eq!(
            got,
            vec![
                EnvFsMapping {
                    kind: EnvMappingKind::File,
                    path: "~/.claude.json".to_string(),
                    read_only: false,
                    class: EnvMappingClass::State,
                },
                EnvFsMapping {
                    kind: EnvMappingKind::File,
                    path: "~/.claude.json".to_string(),
                    read_only: false,
                    class: EnvMappingClass::Credential,
                },
            ]
        );
    }

    #[test]
    fn an_unclassifiable_entry_is_an_error_not_a_pass_through() {
        let cases = [
            (
                well_formed("Secret"),
                EnvMappingErrorKind::UnknownClass("Secret".to_string()),
            ),
            (
                entry(&[
                    ("path", tag("~/.claude.json")),
                    ("read_only", AttrValue::Bool(false)),
                ]),
                EnvMappingErrorKind::MissingField("class"),
            ),
            (
                entry(&[
                    ("path", tag("~/.claude.json")),
                    ("read_only", AttrValue::Bool(false)),
                    ("class", AttrValue::Bool(true)),
                ]),
                EnvMappingErrorKind::WrongType {
                    field: "class",
                    expected: "an enum tag",
                },
            ),
        ];

        for (value, want) in cases {
            let err = EnvFsMapping::decode_attr(
                "claude-code",
                EnvMappingKind::File,
                &AttrValue::List(vec![value]),
            )
            .expect_err("an unclassifiable entry must not decode");
            assert_eq!(err.kind, want);
            assert_eq!(err.package, "claude-code");
            assert_eq!(err.attr, "env_file_mappings");
            assert!(
                err.to_string().contains("claude-code"),
                "the error must name the package to go and edit, got {err}"
            );
        }
    }

    #[test]
    fn a_tag_decodes_from_either_attr_value_rendering() {
        let variant = entry(&[
            ("path", tag("~/.claude.json")),
            ("read_only", AttrValue::Bool(true)),
            (
                "class",
                AttrValue::EnumVariant("Credential".to_string(), Box::new(AttrValue::Bool(true))),
            ),
        ]);

        let got = EnvFsMapping::decode_attr(
            "claude-code",
            EnvMappingKind::File,
            &AttrValue::List(vec![variant]),
        )
        .unwrap();

        assert_eq!(got[0].class, EnvMappingClass::Credential);
        assert!(got[0].read_only);
    }

    #[test]
    fn malformed_shapes_are_errors_rather_than_panics() {
        let cases = [
            (AttrValue::Bool(true), EnvMappingErrorKind::NotEntries),
            (
                AttrValue::List(vec![AttrValue::Bool(true)]),
                EnvMappingErrorKind::EntryNotARecord,
            ),
            (
                AttrValue::List(vec![entry(&[
                    ("read_only", AttrValue::Bool(false)),
                    ("class", tag("State")),
                ])]),
                EnvMappingErrorKind::MissingField("path"),
            ),
            (
                AttrValue::List(vec![entry(&[
                    ("path", tag("~/.claude")),
                    ("read_only", tag("yes")),
                    ("class", tag("State")),
                ])]),
                EnvMappingErrorKind::WrongType {
                    field: "read_only",
                    expected: "a boolean",
                },
            ),
        ];

        for (value, want) in cases {
            assert_eq!(
                EnvFsMapping::decode_attr("b1", EnvMappingKind::Dir, &value)
                    .expect_err("malformed input must not decode")
                    .kind,
                want
            );
        }
    }

    #[test]
    fn a_bare_record_decodes_as_a_single_entry() {
        let got =
            EnvFsMapping::decode_attr("b1", EnvMappingKind::Dir, &well_formed("State")).unwrap();

        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, EnvMappingKind::Dir);
    }
}
