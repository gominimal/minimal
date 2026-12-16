//! Error types for the decode crate.

use crate::ObjTy;
use nickel_lang_core::error::Error as NclError;
use nickel_lang_core::eval::cache::CacheImpl;
use nickel_lang_core::eval::value::NickelValue;
use nickel_lang_core::files::Files;
use nickel_lang_core::position::TermPos;
use nickel_lang_core::program::Program;
use std::fmt;
use std::path::PathBuf;

/// Errors that can occur when decoding nickel layers.
#[derive(Debug)]
pub enum Error {
    IO(std::io::Error),
    Nickel(Box<(Files, NclError)>),
    Other(String),

    /// An object had no type hint. The `ty` field is set by applying a type from the minimal-ncl
    /// library.
    MissingTy(Files, TermPos),
    MissingField {
        files: Files,
        obj: ObjTy,
        pos: TermPos,
        field: &'static str,
    },
    UnexpectedObject {
        files: Files,
        got: ObjTy,
        want: ObjTy,
        pos: TermPos,
    },
    /// A value in the Nickel tree had a shape the decoder cannot read there. Nickel's contracts do
    /// not catch every one of these: an `any_of` contract does not fire on its element, and some
    /// fields are read without a contract at all.
    UnexpectedType {
        files: Files,
        pos: TermPos,
        /// What was being read, e.g. ``container `cmd` ``.
        what: String,
        /// The shape(s) accepted there, e.g. "a string or an array of strings".
        want: &'static str,
        /// Nickel's class for the value actually found, absent when the value is not in evaluated
        /// form.
        got: Option<&'static str>,
    },
    /// An object expected to be a build-spec had no unique ID annotation (see
    /// [crate::load::Loader]).
    MissingID(Files, TermPos),
    NoSuchOutput {
        files: Files,
        pos: TermPos,
        output: String,
    },
    InvalidTarget {
        files: Files,
        pos: TermPos,
        got: String,
    },
    PackagesNotFound {
        packages: Vec<String>,
    },
    StdlibOutdated {
        need_version: String,
        needed_by: String,
        current_version: String,
    },
    /// An attribute value was nested deeper than the supported limit. Construction is depth-capped
    /// because unbounded nesting would abort the process with an uncatchable stack overflow during
    /// evaluation.
    AttrTooDeep {
        max_depth: usize,
    },
    /// The `file` of a `Local` input or a file `Source` could not be used. The file must sit in
    /// the package directory, and the message never includes its content.
    LocalInput {
        files: Files,
        pos: TermPos,
        /// What named the file: "local input" or "source file".
        what: &'static str,
        path: PathBuf,
        why: LocalInputWhy,
    },
    /// A Nickel file in a layer imports a file outside the layer. A layer's files may import each
    /// other and the minimal library, and nothing else. The message never includes the imported
    /// file's content.
    ImportOutside {
        /// The importing file, when known. The check before loading knows it. The check after
        /// loading sees only the files Nickel read, so there `import` is the offending file's
        /// path and `file` is `None`.
        file: Option<PathBuf>,
        import: String,
        root: PathBuf,
    },
    /// A file the layer loads by its place in the layer (a package's `build.ncl`, a stack's
    /// `stack.ncl`, ...) resolves outside the layer through a symlink. The message never includes
    /// the content of what it leads to.
    LinkOutside {
        /// The symlink inside the layer that leads out of it: the entry file itself or one of its
        /// directories.
        link: PathBuf,
        root: PathBuf,
    },
}

const IMPORT_OUTSIDE_HINT: &str =
    "move the file into the layer, or remove the import that reads it";

const LINK_OUTSIDE_HINT: &str =
    "replace the link with the directory or file itself, or remove it from the layer";

/// Why a package-relative `file` was refused (see [Error::LocalInput]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalInputWhy {
    /// The path is absolute or climbs out with `..`.
    Outside,
    /// The path is plain, but the file itself or one of its directories is a symlink that leads
    /// out of the package directory.
    LinkOutside,
    /// The string has no source position, so the decoder cannot tell which `.ncl` file names it
    /// or the package directory it is relative to.
    NoPackage,
    NotFound,
    /// The path names a directory or another non-regular file.
    NotAFile,
    Unreadable(std::io::ErrorKind),
}

impl fmt::Display for LocalInputWhy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LocalInputWhy::Outside => write!(f, "it is outside the package directory"),
            LocalInputWhy::LinkOutside => write!(
                f,
                "it is outside the package directory, reached through a symlink"
            ),
            LocalInputWhy::NoPackage => {
                write!(f, "the decoder cannot tell which package names it")
            }
            LocalInputWhy::NotFound => write!(f, "it does not exist"),
            LocalInputWhy::NotAFile => write!(f, "it is not a regular file"),
            LocalInputWhy::Unreadable(kind) => write!(f, "it could not be read ({})", kind),
        }
    }
}

impl LocalInputWhy {
    /// The next step printed under the refusal.
    pub fn note(&self) -> &'static str {
        match self {
            LocalInputWhy::Outside => {
                "move the file into the package directory, and name it from there \
                 without `..` or a leading `/`"
            }
            LocalInputWhy::LinkOutside => "replace the symlink in the path with the file itself",
            LocalInputWhy::NoPackage => {
                "name the file with a string written in the package's own `.ncl` file"
            }
            LocalInputWhy::NotFound => "create the file, or correct its name",
            LocalInputWhy::NotAFile => "name a regular file, not a directory",
            LocalInputWhy::Unreadable(_) => {
                "make the file readable by the user that runs the build"
            }
        }
    }
}

impl Error {
    /// Creates an [Error::Other] with a custom message.
    pub fn other<S: Into<String>>(msg: S) -> Self {
        Error::Other(msg.into())
    }

    /// Creates an [Error::UnexpectedType] for a value read out of a Nickel tree, taking its
    /// position and class from the value itself.
    ///
    /// `val` must already be evaluated (see [crate::eval_if_closure]), because an unevaluated one
    /// has no class to report.
    pub(crate) fn unexpected_type<S: Into<String>>(
        what: S,
        want: &'static str,
        val: &NickelValue,
        program: &Program<CacheImpl>,
    ) -> Self {
        Error::UnexpectedType {
            files: program.files(),
            pos: val.pos(program.pos_table()),
            what: what.into(),
            want,
            got: val.type_of(),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::IO(e)
    }
}
impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::IO(e) => write!(f, "I/O error: {}", e),
            Error::Nickel(boxed) => write!(f, "nickel: {:?}", boxed.1),
            Error::Other(e) => write!(f, "other: {}", e),
            Error::MissingTy(_files, at) => write!(f, "missing ty: object defined at {:?}", at),
            Error::MissingField {
                obj, pos, field, ..
            } => write!(
                f,
                "missing field {} on object {:?} defined at {:?}",
                field, obj, pos
            ),
            Error::UnexpectedType {
                pos,
                what,
                want,
                got,
                ..
            } => write!(
                f,
                "unexpected type for {} at {:?}: expected {}, got {}",
                what,
                pos,
                want,
                got.unwrap_or("an unevaluated term")
            ),
            Error::MissingID(_files, pos) => {
                write!(f, "missing build-spec ID on object defined at {:?}", pos)
            }
            Error::UnexpectedObject { got, want, pos, .. } => write!(
                f,
                "unexpected object at {:?}: saw object of type {:?}, expected {:?}",
                pos, got, want
            ),
            Error::NoSuchOutput { pos, output, .. } => {
                write!(f, "no such output {}: defined at {:?}", output, pos)
            }
            Error::InvalidTarget { pos, got, .. } => {
                write!(f, "invalid target string {}: defined at {:?}", got, pos)
            }
            Error::PackagesNotFound { packages } => {
                write!(f, "packages not found: {}", packages.join(","))
            }
            Error::StdlibOutdated {
                need_version,
                needed_by,
                current_version,
            } => write!(
                f,
                "stdlib out of date: need={},got={},needed_by={}",
                need_version, current_version, needed_by
            ),
            Error::AttrTooDeep { max_depth } => write!(
                f,
                "attribute value nested too deeply: exceeds the maximum depth of {}",
                max_depth
            ),
            Error::LocalInput {
                what, path, why, ..
            } => {
                write!(f, "{} {} refused: {}", what, path.display(), why)
            }
            Error::ImportOutside {
                file: Some(file),
                import,
                root,
            } => write!(
                f,
                "{} imports \"{}\", which is outside the layer at {}; {}",
                file.display(),
                import,
                root.display(),
                IMPORT_OUTSIDE_HINT
            ),
            Error::ImportOutside {
                file: None,
                import,
                root,
            } => write!(
                f,
                "the layer loads {}, which is outside the layer at {}; {}",
                import,
                root.display(),
                IMPORT_OUTSIDE_HINT
            ),
            Error::LinkOutside { link, root } => write!(
                f,
                "{} is a link that leads outside the layer at {}; {}",
                link.display(),
                root.display(),
                LINK_OUTSIDE_HINT
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::IO(e) => Some(e),
            _ => None,
        }
    }
}

impl Error {
    /// Writes a human-friendly error to the given terminal.
    pub fn report_to(&self, writer: &mut dyn codespan_reporting::term::termcolor::WriteColor) {
        use Error::*;
        use nickel_lang_core::error::{Diagnostic, Label, report::report_with};
        use nickel_lang_core::files::FileId;
        use nickel_lang_core::position::RawSpan;

        fn primary(span: &RawSpan) -> Label<FileId> {
            Label::primary(span.src_id, span.start.to_usize()..span.end.to_usize())
        }

        match self {
            IO(e) => writeln!(writer, "IO Error: {}", e).unwrap(),
            Other(msg) => writeln!(writer, "Error: {}", msg).unwrap(),
            PackagesNotFound { packages } => {
                writeln!(writer, "Error: packages not found: {}", packages.join(",")).unwrap()
            }

            Nickel(boxed) => {
                let mut files = boxed.0.clone();
                report_with(
                    writer,
                    &mut files,
                    boxed.1.clone(),
                    nickel_lang_core::error::report::ErrorFormat::Text,
                );
            }

            MissingTy(files, pos) => {
                let mut files = files.clone();
                let diagnostic = Diagnostic::error().with_message("record was not given a type");
                let diagnostic = if let Some(pos) = pos.into_opt() {
                    diagnostic.with_label(primary(&pos))
                } else {
                    diagnostic
                };
                let diagnostic = diagnostic.with_note("Perhaps you meant to apply ('|' operator) a type such as BuildSpec, OutputLib, Source, etc etc");

                report_with(
                    writer,
                    &mut files,
                    diagnostic,
                    nickel_lang_core::error::report::ErrorFormat::Text,
                );
            }
            Error::MissingField {
                files,
                obj,
                pos,
                field,
            } => {
                let mut files = files.clone();
                let diagnostic = Diagnostic::error().with_message(format!(
                    "missing field {} for record of type {:?}",
                    field, obj
                ));
                let diagnostic = if let Some(pos) = pos.into_opt() {
                    diagnostic.with_label(primary(&pos))
                } else {
                    diagnostic
                };

                report_with(
                    writer,
                    &mut files,
                    diagnostic,
                    nickel_lang_core::error::report::ErrorFormat::Text,
                );
            }
            UnexpectedObject {
                files,
                got,
                want,
                pos,
            } => {
                let mut files = files.clone();
                let diagnostic = Diagnostic::error().with_message(format!(
                    "unexpected record: found {:?} when looking for {:?}",
                    got, want
                ));
                let diagnostic = if let Some(pos) = pos.into_opt() {
                    diagnostic.with_label(primary(&pos))
                } else {
                    diagnostic
                };

                report_with(
                    writer,
                    &mut files,
                    diagnostic,
                    nickel_lang_core::error::report::ErrorFormat::Text,
                );
            }
            Error::UnexpectedType {
                files,
                pos,
                what,
                want,
                got,
            } => {
                let mut files = files.clone();
                let diagnostic = Diagnostic::error()
                    .with_message(format!("unexpected type for {}", what))
                    .with_note(format!(
                        "expected {}, got {}",
                        want,
                        got.unwrap_or("an unevaluated term")
                    ));
                let diagnostic = if let Some(pos) = pos.into_opt() {
                    diagnostic.with_label(primary(&pos))
                } else {
                    diagnostic
                };

                report_with(
                    writer,
                    &mut files,
                    diagnostic,
                    nickel_lang_core::error::report::ErrorFormat::Text,
                );
            }
            MissingID(files, pos) => {
                let mut files = files.clone();
                let diagnostic =
                    Diagnostic::error().with_message("record was not declared a build spec");
                let diagnostic = if let Some(pos) = pos.into_opt() {
                    diagnostic.with_label(primary(&pos))
                } else {
                    diagnostic
                };

                report_with(
                    writer,
                    &mut files,
                    diagnostic,
                    nickel_lang_core::error::report::ErrorFormat::Text,
                );
            }
            Error::NoSuchOutput { files, pos, output } => {
                let mut files = files.clone();
                let diagnostic = Diagnostic::error()
                    .with_message(format!("no such output '{}' on parent build spec", output));
                let diagnostic = if let Some(pos) = pos.into_opt() {
                    diagnostic.with_label(primary(&pos))
                } else {
                    diagnostic
                };

                report_with(
                    writer,
                    &mut files,
                    diagnostic,
                    nickel_lang_core::error::report::ErrorFormat::Text,
                );
            }
            Error::InvalidTarget { files, pos, got } => {
                let mut files = files.clone();
                let diagnostic =
                    Diagnostic::error().with_message(format!("'{}' is not a valid target", got));
                let diagnostic = if let Some(pos) = pos.into_opt() {
                    diagnostic.with_label(primary(&pos))
                } else {
                    diagnostic
                };

                report_with(
                    writer,
                    &mut files,
                    diagnostic,
                    nickel_lang_core::error::report::ErrorFormat::Text,
                );
            }
            Error::StdlibOutdated {
                need_version,
                needed_by,
                current_version,
            } => {
                writeln!(
                    writer,
                    "Error: newer version of the standard library needed"
                )
                .unwrap();
                writeln!(writer).unwrap();
                writeln!(writer, "have: \"{}\"", current_version).unwrap();
                writeln!(writer, "needed: \"{}\"", need_version).unwrap();
                writeln!(writer, "needed by: {}", needed_by).unwrap();
                writeln!(writer).unwrap();
                writeln!(writer, "help: try updating your Minimal installation").unwrap();
            }
            Error::AttrTooDeep { max_depth } => writeln!(
                writer,
                "Error: attribute value nested too deeply (maximum depth is {})",
                max_depth
            )
            .unwrap(),
            Error::LocalInput {
                files,
                pos,
                what,
                path,
                why,
            } => {
                let mut files = files.clone();
                let diagnostic = Diagnostic::error().with_message(format!(
                    "{} {} refused: {}",
                    what,
                    path.display(),
                    why
                ));
                let diagnostic = if let Some(pos) = pos.into_opt() {
                    diagnostic.with_label(primary(&pos))
                } else {
                    diagnostic
                };
                let diagnostic = diagnostic.with_note(why.note());

                report_with(
                    writer,
                    &mut files,
                    diagnostic,
                    nickel_lang_core::error::report::ErrorFormat::Text,
                );
            }
            Error::ImportOutside { .. } | Error::LinkOutside { .. } => {
                writeln!(writer, "Error: {}", self).unwrap()
            }
        }
    }

    /// Writes a human-friendly representation of the error to standard error.
    pub fn report_to_stderr(&self) {
        common::report_to_stderr(|w| self.report_to(w));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codespan_reporting::term::termcolor::Buffer;

    fn capture(err: &Error) -> String {
        let mut buf = Buffer::no_color();
        err.report_to(&mut buf);
        String::from_utf8(buf.into_inner()).unwrap()
    }

    #[test]
    fn io_error_contains_prefix() {
        let e = Error::IO(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "file missing",
        ));
        let out = capture(&e);
        assert!(
            out.contains("IO Error:"),
            "expected 'IO Error:' in: {out:?}"
        );
        assert!(out.contains("file missing"), "expected message in: {out:?}");
    }

    #[test]
    fn other_error_contains_message() {
        let e = Error::Other("something went wrong".into());
        let out = capture(&e);
        assert!(out.contains("Error:"), "expected 'Error:' in: {out:?}");
        assert!(
            out.contains("something went wrong"),
            "expected message in: {out:?}"
        );
    }

    #[test]
    fn packages_not_found_lists_package_names() {
        let e = Error::PackagesNotFound {
            packages: vec!["foo".into(), "bar".into()],
        };
        let out = capture(&e);
        assert!(
            out.contains("packages not found"),
            "expected phrase in: {out:?}"
        );
        assert!(out.contains("foo"), "expected 'foo' in: {out:?}");
        assert!(out.contains("bar"), "expected 'bar' in: {out:?}");
    }

    #[test]
    fn stdlib_outdated_contains_versions() {
        let e = Error::StdlibOutdated {
            need_version: "2.0.0".into(),
            needed_by: "some-pkg".into(),
            current_version: "1.0.0".into(),
        };
        let out = capture(&e);
        assert!(
            out.contains("newer version of the standard library needed"),
            "expected headline in: {out:?}"
        );
        assert!(out.contains("2.0.0"), "expected needed version in: {out:?}");
        assert!(
            out.contains("1.0.0"),
            "expected current version in: {out:?}"
        );
        assert!(out.contains("some-pkg"), "expected needed_by in: {out:?}");
    }

    #[test]
    fn missing_ty_contains_error_message() {
        let e = Error::MissingTy(Files::default(), TermPos::None);
        let out = capture(&e);
        assert!(
            out.contains("record was not given a type"),
            "expected message in: {out:?}"
        );
    }

    #[test]
    fn missing_field_contains_field_name() {
        let e = Error::MissingField {
            files: Files::default(),
            obj: ObjTy::Builder,
            pos: TermPos::None,
            field: "my_field",
        };
        let out = capture(&e);
        assert!(out.contains("my_field"), "expected field name in: {out:?}");
    }

    #[test]
    fn missing_id_contains_error_message() {
        let e = Error::MissingID(Files::default(), TermPos::None);
        let out = capture(&e);
        assert!(
            out.contains("record was not declared a build spec"),
            "expected message in: {out:?}"
        );
    }

    #[test]
    fn unexpected_object_contains_type_names() {
        let e = Error::UnexpectedObject {
            files: Files::default(),
            got: ObjTy::Source,
            want: ObjTy::Builder,
            pos: TermPos::None,
        };
        let out = capture(&e);
        assert!(
            out.contains("unexpected record"),
            "expected 'unexpected record' in: {out:?}"
        );
        assert!(out.contains("Source"), "expected 'Source' in: {out:?}");
        assert!(out.contains("Builder"), "expected 'Builder' in: {out:?}");
    }

    #[test]
    fn unexpected_type_contains_what_and_shapes() {
        let e = Error::UnexpectedType {
            files: Files::default(),
            pos: TermPos::None,
            what: "container `cmd`".into(),
            want: "a string or an array of strings",
            got: Some("Record"),
        };
        let out = capture(&e);
        assert!(
            out.contains("unexpected type for container `cmd`"),
            "expected the headline in: {out:?}"
        );
        assert!(
            out.contains("a string or an array of strings"),
            "expected the wanted shape in: {out:?}"
        );
        assert!(
            out.contains("Record"),
            "expected the found class in: {out:?}"
        );
    }

    #[test]
    fn no_such_output_contains_output_name() {
        let e = Error::NoSuchOutput {
            files: Files::default(),
            pos: TermPos::None,
            output: "my_output".into(),
        };
        let out = capture(&e);
        assert!(
            out.contains("my_output"),
            "expected output name in: {out:?}"
        );
        assert!(
            out.contains("no such output"),
            "expected 'no such output' in: {out:?}"
        );
    }

    #[test]
    fn invalid_target_contains_target_string() {
        let e = Error::InvalidTarget {
            files: Files::default(),
            pos: TermPos::None,
            got: "bad-target".into(),
        };
        let out = capture(&e);
        assert!(
            out.contains("bad-target"),
            "expected target string in: {out:?}"
        );
        assert!(
            out.contains("not a valid target"),
            "expected 'not a valid target' in: {out:?}"
        );
    }

    #[test]
    fn attr_too_deep_reports_max_depth() {
        let e = Error::AttrTooDeep { max_depth: 42 };
        let out = capture(&e);
        assert!(
            out.contains("nested too deeply"),
            "expected 'nested too deeply' in: {out:?}"
        );
        assert!(out.contains("42"), "expected max depth in: {out:?}");
    }

    #[test]
    fn local_input_with_no_package_says_so() {
        let why = LocalInputWhy::NoPackage.to_string();
        assert_eq!(why, "the decoder cannot tell which package names it");
        assert!(!why.contains("outside"), "{why}");
    }

    #[test]
    fn local_input_note_follows_the_reason() {
        let all = [
            LocalInputWhy::Outside,
            LocalInputWhy::LinkOutside,
            LocalInputWhy::NoPackage,
            LocalInputWhy::NotFound,
            LocalInputWhy::NotAFile,
            LocalInputWhy::Unreadable(std::io::ErrorKind::PermissionDenied),
        ];
        for why in all {
            let e = Error::LocalInput {
                files: Files::default(),
                pos: TermPos::None,
                what: "local input",
                path: PathBuf::from("files/a.patch"),
                why,
            };
            let out = capture(&e);
            assert!(out.contains("local input files/a.patch refused"), "{out:?}");
            assert!(out.contains(why.note()), "{why:?}: {out:?}");
            for other in all.iter().filter(|o| o.note() != why.note()) {
                assert!(
                    !out.contains(other.note()),
                    "{why:?} printed {other:?}'s note: {out:?}"
                );
            }
        }
    }

    #[test]
    fn import_outside_gives_a_next_step() {
        let e = Error::ImportOutside {
            file: Some(PathBuf::from("/l/packages/p/build.ncl")),
            import: "/etc/x.ncl".into(),
            root: PathBuf::from("/l"),
        };
        let out = capture(&e);
        assert!(out.contains("/l/packages/p/build.ncl imports"), "{out:?}");
        assert!(out.contains(IMPORT_OUTSIDE_HINT), "{out:?}");
    }

    #[test]
    fn link_outside_names_the_link_and_a_next_step() {
        let e = Error::LinkOutside {
            link: PathBuf::from("/l/packages/p"),
            root: PathBuf::from("/l"),
        };
        let out = capture(&e);
        assert!(
            out.contains("/l/packages/p is a link that leads outside the layer at /l"),
            "{out:?}"
        );
        assert!(!out.contains("imports"), "{out:?}");
        assert!(out.contains(LINK_OUTSIDE_HINT), "{out:?}");
    }

    #[test]
    fn nickel_error_renders_diagnostic() {
        let err = crate::Layer::new_for_test(
            "let {Attrs, ..} = import \"minimal.ncl\" in {unknown_attr = \"a\"} | Attrs"
                .to_string(),
        )
        .expect_err("a contract violation should fail to load");
        assert!(
            matches!(err, Error::Nickel(_)),
            "expected Error::Nickel, got {err:?}"
        );

        let out = capture(&err);
        assert!(
            !out.is_empty(),
            "expected a rendered diagnostic, got empty output"
        );
        assert!(
            out.contains("error"),
            "expected an error diagnostic in: {out:?}"
        );
    }

    /// The variant tests above pass `TermPos::None`, so only this one reaches the primary-label
    /// branch of `report_to`.
    #[test]
    fn report_renders_source_span_for_positioned_error() {
        let err = crate::Layer::new_for_test("{ foo = 1 }".to_string())
            .expect_err("a record without a type annotation should fail to decode");
        let Error::MissingTy(_, pos) = &err else {
            panic!("expected Error::MissingTy, got {err:?}");
        };
        assert!(
            pos.into_opt().is_some(),
            "expected a real source position so the primary-label branch runs, got {pos:?}"
        );

        let out = capture(&err);
        assert!(
            out.contains("record was not given a type"),
            "expected the diagnostic message in: {out:?}"
        );
        assert!(
            out.contains("foo"),
            "expected the offending source rendered under the label in: {out:?}"
        );
    }
}
