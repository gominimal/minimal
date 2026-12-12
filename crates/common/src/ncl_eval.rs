use nickel_lang_core::error::Error;
use nickel_lang_core::eval::value::NickelValue;
use nickel_lang_core::files::Files;
use nickel_lang_core::identifier::Ident;
use nickel_lang_core::{
    error::NullReporter,
    eval::cache::CacheImpl,
    program::{Program, ProgramBuilder},
};

/// Resolves string interpolations to given base values.
pub struct VarCtx {
    vars: Vec<(Ident, NickelValue)>,
}

/// Bounds the text of [`VarCtx::eval_string`] on both sides. A Nickel
/// multiline string drops a blank first or last line and strips the
/// indentation its lines share. With a mark opening the first line and
/// closing the last, neither line is blank and the first has no
/// indentation, so nothing is stripped.
const EDGE: char = '\u{E002}';

impl VarCtx {
    /// `s` as a Nickel multiline string, with its `%{..}` interpolations
    /// evaluated. Every other character comes back as written.
    pub fn eval_string(&self, s: &str) -> Result<String, Box<(Files, Error)>> {
        let mut source = String::with_capacity(s.len() + 12);
        source.push_str("m%\"");
        source.push(EDGE);
        // Only spaces and tabs since the last newline.
        let mut line_start = false;
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                // The lexer refuses a lone carriage return and drops the one
                // that ends a line, so each one goes in as an interpolated
                // literal.
                '\r' => source.push_str("%{\"\\r\"}"),
                // An interpolation that opens a line indents every further
                // line of its value by the line's indentation. An empty one
                // before it takes that place, so the value is inserted as is.
                '%' if line_start && chars.peek() == Some(&'{') => {
                    source.push_str("%{\"\"}%");
                }
                c => source.push(c),
            }
            line_start = c == '\n' || (line_start && matches!(c, ' ' | '\t'));
        }
        source.push(EDGE);
        source.push_str("\"%");

        let mut program: Program<CacheImpl> = ProgramBuilder::new()
            .add_source_string(source, "toplevel")
            .extend_initial_env(self.vars.clone())
            .with_reporter(NullReporter {})
            .with_trace(std::io::stderr())
            .build()
            .unwrap();

        program
            .typecheck(nickel_lang_core::typecheck::TypecheckMode::Walk)
            .map_err(|e| Box::new((program.files(), e)))?;
        program
            .compile()
            .map_err(|e| Box::new((program.files(), e)))?;

        let result = program
            .eval_full()
            .map_err(|e| Box::new((program.files(), e)))?;
        let Some(s) = result.as_string() else {
            return Ok(String::new());
        };
        let s: &str = s;
        let inner = s.strip_prefix(EDGE).unwrap_or(s);
        Ok(inner.strip_suffix(EDGE).unwrap_or(inner).to_string())
    }
}

impl<S: AsRef<str>> FromIterator<(S, args::Arg)> for VarCtx {
    fn from_iter<T: IntoIterator<Item = (S, args::Arg)>>(iter: T) -> Self {
        let vars = iter
            .into_iter()
            .map(|(ident, value)| (Ident::new(ident.as_ref()), value.to_nickel()))
            .collect();
        Self { vars }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_var_ctx() {
        let ctx = VarCtx::from_iter(std::iter::empty::<(&str, args::Arg)>());
        assert!(ctx.vars.is_empty());
    }

    #[test]
    fn passthrough_basic_strings() {
        let ctx = VarCtx::from_iter(std::iter::empty::<(&str, args::Arg)>());
        assert_eq!(ctx.eval_string("hello").unwrap(), "hello");
        assert_eq!(ctx.eval_string("world").unwrap(), "world");
        assert_eq!(ctx.eval_string("hello world").unwrap(), "hello world");
        assert_eq!(ctx.eval_string("").unwrap(), "");
    }

    #[test]
    fn interpolation_with_vars_scalar() {
        use args::{Arg, ScalarArg};
        let ctx = VarCtx::from_iter(vec![
            ("name", Arg::Scalar(ScalarArg::String("world".to_string()))),
            ("count", Arg::Scalar(ScalarArg::Number(42.0))),
            ("flag", Arg::Scalar(ScalarArg::Boolean(true))),
        ]);
        assert_eq!(ctx.eval_string("hello %{name}").unwrap(), "hello world");
        assert_eq!(
            ctx.eval_string("n=%{std.string.from_number count}")
                .unwrap(),
            "n=42"
        );
        assert_eq!(
            ctx.eval_string("flag=%{std.string.from_bool flag}")
                .unwrap(),
            "flag=true"
        );
    }

    #[test]
    fn interpolation_with_vars_array() {
        use args::{Arg, ScalarArg};
        let ctx = VarCtx::from_iter(vec![
            (
                "a",
                Arg::Array(vec![
                    ScalarArg::String("hello".to_string()),
                    ScalarArg::String("world".to_string()),
                ]),
            ),
            (
                "b",
                Arg::Array(vec![ScalarArg::Boolean(true), ScalarArg::Boolean(false)]),
            ),
        ]);
        assert_eq!(
            ctx.eval_string("%{std.string.from_bool (std.array.at 1 b)}")
                .unwrap(),
            "false"
        );
    }

    /// The text around an interpolation comes back as written: no blank
    /// first or last line is dropped, no indentation is stripped, and every
    /// control character stays. So does the value an interpolation inserts.
    #[test]
    fn text_and_values_keep_their_whitespace_and_control_characters() {
        use args::{Arg, ScalarArg};
        let ctx = VarCtx::from_iter(vec![
            ("v", Arg::Scalar(ScalarArg::String("a\nb".to_string()))),
            (
                "w",
                Arg::Scalar(ScalarArg::String(" x  y \r\n".to_string())),
            ),
        ]);
        let cases = [
            ("[%s]\n", "[%s]\n"),
            ("\nx", "\nx"),
            ("\n\n", "\n\n"),
            ("\n", "\n"),
            ("  two  words  ", "  two  words  "),
            ("  a\n  b\n", "  a\n  b\n"),
            ("a\n   \nb", "a\n   \nb"),
            ("\ttab\u{1b}[0m\u{7}", "\ttab\u{1b}[0m\u{7}"),
            ("cr\rlf\r\n", "cr\rlf\r\n"),
            ("\r", "\r"),
            ("%{v}", "a\nb"),
            ("x\n  %{v}\n", "x\n  a\nb\n"),
            ("x\n\t%{v} %{v}", "x\n\ta\nb a\nb"),
            ("-w %{\"%\"}{code}", "-w %{code}"),
            ("  %{w}", "   x  y \r\n"),
            ("\u{E002}%{v}\u{E002}", "\u{E002}a\nb\u{E002}"),
        ];
        for (template, want) in cases {
            assert_eq!(
                ctx.eval_string(template).unwrap(),
                want,
                "template {template:?}"
            );
        }
    }
}
