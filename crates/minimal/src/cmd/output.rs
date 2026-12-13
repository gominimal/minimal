//! Writes what a `min` command renders: the `min/v1/<type>` objects of `-o json` and `-o jsonl`,
//! their text form, and the machine-mode error object. The `schema` stamp is added here, so a
//! command never spells its own schema string. A [`Secret`]'s value reaches no output mode.

use std::io::Write;

use serde::{Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    Text,
    Json,
    Jsonl,
}

impl OutputMode {
    pub const ALL: [Self; 3] = [Self::Text, Self::Json, Self::Jsonl];

    /// A machine mode's failure is one error object on stderr.
    #[must_use]
    pub fn is_machine(self) -> bool {
        !matches!(self, Self::Text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectType {
    Box,
    Event,
    Error,
    Type,
    Host,
    Provider,
    Spec,
    Exec,
}

impl ObjectType {
    pub const ALL: [Self; 8] = [
        Self::Box,
        Self::Event,
        Self::Error,
        Self::Type,
        Self::Host,
        Self::Provider,
        Self::Spec,
        Self::Exec,
    ];

    #[must_use]
    pub fn schema(self) -> &'static str {
        match self {
            Self::Box => "min/v1/box",
            Self::Event => "min/v1/event",
            Self::Error => "min/v1/error",
            Self::Type => "min/v1/type",
            Self::Host => "min/v1/host",
            Self::Provider => "min/v1/provider",
            Self::Spec => "min/v1/spec",
            Self::Exec => "min/v1/exec",
        }
    }
}

/// The serde form must be a struct or a map, because the `schema` stamp is flattened beside its
/// fields.
pub trait Rendered: Serialize {
    const TYPE: ObjectType;

    fn text(&self, out: &mut dyn Write) -> std::io::Result<()>;
}

#[derive(Serialize)]
struct Stamped<'a, T: Serialize> {
    schema: &'static str,
    #[serde(flatten)]
    body: &'a T,
}

fn stamped<T: Rendered>(object: &T) -> Stamped<'_, T> {
    Stamped {
        schema: T::TYPE.schema(),
        body: object,
    }
}

fn encode_error(e: serde_json_lenient::Error) -> std::io::Error {
    std::io::Error::other(e)
}

pub fn write_object<T: Rendered>(
    out: &mut dyn Write,
    mode: OutputMode,
    object: &T,
) -> std::io::Result<()> {
    match mode {
        OutputMode::Text => object.text(out),
        OutputMode::Json => {
            let doc =
                serde_json_lenient::to_string_pretty(&stamped(object)).map_err(encode_error)?;
            writeln!(out, "{doc}")
        }
        OutputMode::Jsonl => {
            let line = serde_json_lenient::to_string(&stamped(object)).map_err(encode_error)?;
            writeln!(out, "{line}")
        }
    }
}

pub fn write_objects<T: Rendered>(
    out: &mut dyn Write,
    mode: OutputMode,
    objects: &[T],
) -> std::io::Result<()> {
    match mode {
        OutputMode::Text | OutputMode::Jsonl => {
            for object in objects {
                write_object(out, mode, object)?;
            }
            Ok(())
        }
        OutputMode::Json => {
            let all: Vec<_> = objects.iter().map(stamped).collect();
            let doc = serde_json_lenient::to_string_pretty(&all).map_err(encode_error)?;
            writeln!(out, "{doc}")
        }
    }
}

/// The serde form is `{"ref": "<reference>"}`, so a reader can tell a reference from a plain
/// string. `Display` writes the reference, and `Debug` redacts the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret {
    reference: String,
    value: Option<String>,
}

impl Secret {
    #[must_use]
    pub fn reference_only(reference: impl Into<String>) -> Self {
        Self {
            reference: reference.into(),
            value: None,
        }
    }

    /// The value stays in memory for the code that needs it and never reaches the output.
    #[must_use]
    pub fn with_value(reference: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            reference: reference.into(),
            value: Some(value.into()),
        }
    }

    #[must_use]
    pub fn of_grant(name: &str, grant: &boxes::core::bep::SecretGrant) -> Self {
        use boxes::core::bep::GrantSource;
        Self::reference_only(match &grant.source {
            GrantSource::Store { store, id } => format!("store:{store}/{id}"),
            GrantSource::Broker => format!("broker:{name}"),
            GrantSource::ClientEnv => format!("env:{name}"),
        })
    }

    #[must_use]
    pub fn reference(&self) -> &str {
        &self.reference
    }

    /// The value, for code that uses the secret. Never pass it to a writer.
    #[must_use]
    pub fn expose(&self) -> Option<&str> {
        self.value.as_deref()
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("ref", &self.reference)?;
        map.end()
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<secret {}>", self.reference)
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret")
            .field("reference", &self.reference)
            .field("value", &self.value.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Serialize)]
struct ErrorObject<'a> {
    code: &'a str,
    message: &'a str,
    hint: &'a str,
}

impl Rendered for ErrorObject<'_> {
    const TYPE: ObjectType = ObjectType::Error;

    fn text(&self, out: &mut dyn Write) -> std::io::Result<()> {
        writeln!(out, "error: {}", self.message)?;
        if !self.hint.is_empty() {
            writeln!(out, "hint: {}", self.hint)?;
        }
        Ok(())
    }
}

pub fn error_line(failure: &crate::MachineModeFailure) -> std::io::Result<String> {
    let mut line = Vec::new();
    write_error(&mut line, failure)?;
    Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
}

pub fn write_error(
    err: &mut dyn Write,
    failure: &crate::MachineModeFailure,
) -> std::io::Result<()> {
    let object = ErrorObject {
        code: failure.code(),
        message: failure.message(),
        hint: failure.hint(),
    };
    write_object(err, OutputMode::Jsonl, &object)
}

/// The root `cmd` span of this run, so a command records its box id there whatever span is
/// current.
static ROOT_SPAN: std::sync::Mutex<Option<tracing::Span>> = std::sync::Mutex::new(None);

pub(crate) fn set_root_span(root: Option<&tracing::Span>) {
    if let Ok(mut slot) = ROOT_SPAN.lock() {
        *slot = root.cloned();
    }
}

pub fn record_box_id(id: &str) {
    if let Ok(slot) = ROOT_SPAN.lock()
        && let Some(root) = slot.as_ref()
    {
        root.record("box_id", id);
    }
}

/// Golden files under `crates/minimal/tests/fixtures/json/` pin the bytes of the machine modes.
/// `MIN_BLESS_JSON_FIXTURES=1` writes a missing file only. A test run never rewrites an existing
/// file, because changing one is a schema change made by hand.
#[doc(hidden)]
pub mod json_fixtures {
    use std::path::PathBuf;

    pub const BLESS_VAR: &str = "MIN_BLESS_JSON_FIXTURES";

    #[must_use]
    pub fn path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/json")
            .join(name)
    }

    pub fn assert_fixture(name: &str, actual: &[u8]) {
        let bless = std::env::var_os(BLESS_VAR).is_some_and(|v| !v.is_empty());
        if let Err(e) = check_fixture(&path(name), actual, bless) {
            panic!("{e}");
        }
    }

    pub fn check_fixture(path: &std::path::Path, actual: &[u8], bless: bool) -> Result<(), String> {
        if bless && !path.exists() {
            std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
            return std::fs::write(path, actual).map_err(|e| e.to_string());
        }
        let expected = std::fs::read(path).map_err(|e| {
            format!(
                "{}: {e}. Run the test with {BLESS_VAR}=1 to write a new fixture.",
                path.display()
            )
        })?;
        if expected == actual {
            return Ok(());
        }
        Err(format!(
            "the machine output changed; {} no longer matches. {BLESS_VAR} never \
             rewrites an existing fixture: a change to it is made by hand.\n\
             --- expected\n{}\n--- actual\n{}",
            path.display(),
            String::from_utf8_lossy(&expected),
            String::from_utf8_lossy(actual),
        ))
    }

    #[cfg(test)]
    #[test]
    fn json_fixture_bless_writes_only_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.json");
        check_fixture(&path, b"{}", true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        assert!(check_fixture(&path, b"{\"x\":1}", true).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        check_fixture(&path, b"{}", false).unwrap();
        assert!(check_fixture(&dir.path().join("absent.json"), b"{}", false).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[derive(Serialize)]
    struct BoxRow {
        id: String,
        name: String,
        token: Secret,
    }

    impl Rendered for BoxRow {
        const TYPE: ObjectType = ObjectType::Box;
        fn text(&self, out: &mut dyn Write) -> std::io::Result<()> {
            writeln!(out, "{}  {}  {}", self.id, self.name, self.token)
        }
    }

    #[derive(Serialize)]
    struct Any {
        #[serde(skip)]
        ty: ObjectType,
        field: u32,
    }

    #[derive(Serialize)]
    struct SpecDoc {
        name: String,
        secrets: std::collections::BTreeMap<String, Secret>,
    }

    impl Rendered for SpecDoc {
        const TYPE: ObjectType = ObjectType::Spec;
        fn text(&self, out: &mut dyn Write) -> std::io::Result<()> {
            writeln!(out, "{}", self.name)?;
            for (var, secret) in &self.secrets {
                writeln!(out, "  {var}  {secret}")?;
            }
            Ok(())
        }
    }

    #[derive(Serialize)]
    struct EventDoc {
        kind: String,
        detail: Vec<Secret>,
    }

    impl Rendered for EventDoc {
        const TYPE: ObjectType = ObjectType::Event;
        fn text(&self, out: &mut dyn Write) -> std::io::Result<()> {
            writeln!(out, "{} {:?}", self.kind, self.detail)
        }
    }

    fn render<T: Rendered>(mode: OutputMode, object: &T) -> String {
        let mut out = Vec::new();
        write_object(&mut out, mode, object).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn json_output_schema_per_object() {
        let names = [
            "box", "event", "error", "type", "host", "provider", "spec", "exec",
        ];
        for (ty, name) in ObjectType::ALL.into_iter().zip(names) {
            assert_eq!(ty.schema(), format!("min/v1/{name}"));
        }

        let rows = [
            BoxRow {
                id: "b1".into(),
                name: "web".into(),
                token: Secret::reference_only("store:vault/web"),
            },
            BoxRow {
                id: "b2".into(),
                name: "db".into(),
                token: Secret::reference_only("env:DB"),
            },
        ];

        let doc = render(OutputMode::Json, &rows[0]);
        let value: serde_json_lenient::Value = serde_json_lenient::from_str(&doc).unwrap();
        assert_eq!(value["schema"], "min/v1/box", "{doc}");
        assert_eq!(value["id"], "b1", "{doc}");
        assert!(
            doc.trim_start().starts_with("{\n  \"schema\""),
            "the stamp is the first field: {doc}"
        );

        let mut out = Vec::new();
        write_objects(&mut out, OutputMode::Json, &rows).unwrap();
        let value: serde_json_lenient::Value = serde_json_lenient::from_slice(&out).unwrap();
        let items = value.as_array().expect("a listing is an array");
        assert_eq!(items.len(), 2);
        for item in items {
            assert_eq!(item["schema"], "min/v1/box", "{item}");
        }

        let mut out = Vec::new();
        write_objects(&mut out, OutputMode::Jsonl, &rows).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        for line in text.lines() {
            let value: serde_json_lenient::Value = serde_json_lenient::from_str(line).unwrap();
            assert_eq!(value["schema"], "min/v1/box", "{line}");
        }

        assert!(!render(OutputMode::Text, &rows[0]).contains("min/v1"));

        for ty in ObjectType::ALL {
            let object = Any { ty, field: 7 };
            let line = serde_json_lenient::to_string(&Stamped {
                schema: object.ty.schema(),
                body: &object,
            })
            .unwrap();
            let value: serde_json_lenient::Value = serde_json_lenient::from_str(&line).unwrap();
            assert_eq!(value["schema"], ty.schema(), "{line}");
            assert_eq!(value["field"], 7, "{line}");
        }
    }

    #[test]
    fn error_object_is_one_stamped_line_with_three_fields() {
        for hint in ["run `min ls`", ""] {
            let failure =
                crate::MachineModeFailure::new("not_found", "no box 'x'".into(), hint.into());
            let mut err = Vec::new();
            write_error(&mut err, &failure).unwrap();
            let text = String::from_utf8(err).unwrap();
            assert_eq!(text.lines().count(), 1, "{text}");
            let value: serde_json_lenient::Value = serde_json_lenient::from_str(&text).unwrap();
            assert_eq!(value["schema"], "min/v1/error");
            assert_eq!(value["code"], "not_found");
            assert_eq!(value["message"], "no box 'x'");
            assert_eq!(value["hint"], hint);
            assert_eq!(error_line(&failure).unwrap(), text.trim_end());
        }
    }

    #[test]
    fn json_output_fixture_error_object() {
        let mut err = Vec::new();
        for hint in ["Run min box list --all to list every box.", ""] {
            let failure = crate::MachineModeFailure::new(
                "not_found",
                "No box named web.".into(),
                hint.into(),
            );
            write_error(&mut err, &failure).unwrap();
        }
        json_fixtures::assert_fixture("error.jsonl", &err);
    }

    #[test]
    fn grant_references_name_the_source() {
        use boxes::core::bep::{GrantSource, SecretGrant};
        let grant = |source| SecretGrant {
            source,
            scopes: Vec::new(),
            mode: None,
        };
        let store = GrantSource::Store {
            store: "keychain".into(),
            id: "claude".into(),
        };
        assert_eq!(
            Secret::of_grant("CLAUDE", &grant(store)).reference(),
            "store:keychain/claude"
        );
        assert_eq!(
            Secret::of_grant("GH", &grant(GrantSource::Broker)).reference(),
            "broker:GH"
        );
        assert_eq!(
            Secret::of_grant("NPM", &grant(GrantSource::ClientEnv)).reference(),
            "env:NPM"
        );
    }

    fn reference() -> impl Strategy<Value = String> {
        "(store|env|broker):[a-z]{1,8}(/[a-z]{1,8})?"
    }

    /// A value no reference or fixed field can contain: references are
    /// lower case, and a value is upper case and digits, at least 12 long.
    fn value() -> impl Strategy<Value = String> {
        "[A-Z0-9]{12,40}"
    }

    proptest! {
        #[test]
        fn secrets_rendered_as_refs_in_every_output_mode(
            secrets in proptest::collection::vec((reference(), value()), 1..5),
            mode_index in 0usize..3,
        ) {
            let mode = OutputMode::ALL[mode_index];
            let held: Vec<Secret> = secrets
                .iter()
                .map(|(r, v)| Secret::with_value(r.clone(), v.clone()))
                .collect();

            let row = BoxRow {
                id: "b1".into(),
                name: "web".into(),
                token: held[0].clone(),
            };
            let spec = SpecDoc {
                name: "web".into(),
                secrets: held
                    .iter()
                    .enumerate()
                    .map(|(i, s)| (format!("VAR{i}"), s.clone()))
                    .collect(),
            };
            let event = EventDoc { kind: "created".into(), detail: held.clone() };

            let outputs = [
                (vec![0], render(mode, &row)),
                ((0..held.len()).collect(), render(mode, &spec)),
                ((0..held.len()).collect(), render(mode, &event)),
            ];
            for (fields, output) in outputs {
                for (_, value) in &secrets {
                    prop_assert!(!output.contains(value.as_str()), "{mode:?} wrote a value: {output}");
                }
                for i in fields {
                    prop_assert!(
                        output.contains(secrets[i].0.as_str()),
                        "{mode:?} lost the reference {}: {output}",
                        secrets[i].0
                    );
                }
            }
            prop_assert_eq!(held[0].expose(), Some(secrets[0].1.as_str()));
        }
    }
}
