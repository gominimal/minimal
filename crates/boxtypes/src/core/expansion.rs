//! Attachment source expansion: `~/`, `$VAR`, `${VAR}` and `$$` in an attachment's raw source string,
//! against the session's resolved variables.
//!
//! - Only `~` and `~/...` expand, to `HOME`. Any other tilde form is
//!   [`ExpandError::UnsupportedTildeUser`].
//! - Substituted values are glob-escaped, so a literal `*` in `$HOME` never becomes a wildcard.
//! - An undefined variable is an error. The only fallbacks come through [`Anchors`]: `HOME` for
//!   the tilde prefix, and [`LOADOUT_ROOT`]. Explicit `$HOME` and `${HOME}` stay strict.
//! - Any `..` component is [`ExpandError::PathTraversal`], in the raw pattern or in a
//!   substituted value. Redundant slashes and `.` components are dropped.
//! - A source pattern must be absolute after substitution. A project's relative source is joined
//!   onto [`Anchors::project_root`] first.

use crate::core::primitives::{FileSet, ResolvedVar};

/// Name → value lookup used by [`expand_source`].
pub trait VarLookup {
    fn lookup(&self, name: &str) -> Option<&str>;
}

impl VarLookup for [ResolvedVar] {
    fn lookup(&self, name: &str) -> Option<&str> {
        self.iter()
            .find(|v| v.name() == name)
            .map(ResolvedVar::value)
    }
}

/// The reserved reference naming the declaring loadout's own directory.
pub const LOADOUT_ROOT: &str = "LOADOUT_ROOT";

/// The substitutions that do not come from the session's resolved variables.
///
/// They depend on who declared the pattern rather than on the session, so none can be looked up
/// in the var set.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct Anchors<'a> {
    /// `HOME` for the `~` / `~/…` prefix, when the vars don't carry one.
    pub home: Option<&'a str>,
    /// The declaring loadout's directory, for [`LOADOUT_ROOT`]. `None`
    /// for anything a loadout didn't declare.
    pub loadout_root: Option<&'a str>,
    /// The declaring project's root directory, for resolving
    /// repo-relative attachment sources (e.g. `source = "config/myrc"`).
    /// `None` for anything a project didn't declare.
    pub project_root: Option<&'a str>,
}

impl<'a> Anchors<'a> {
    /// Anchors carrying only a `HOME` fallback.
    #[must_use]
    pub fn home(home: Option<&'a str>) -> Self {
        Self {
            home,
            loadout_root: None,
            project_root: None,
        }
    }

    /// Add the declaring loadout's directory.
    #[must_use]
    pub fn with_loadout_root(mut self, loadout_root: Option<&'a str>) -> Self {
        self.loadout_root = loadout_root;
        self
    }

    /// Add the declaring project's root directory.
    #[must_use]
    pub fn with_project_root(mut self, project_root: Option<&'a str>) -> Self {
        self.project_root = project_root;
        self
    }
}

/// Errors produced when expanding an attachment source.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ExpandError {
    /// Malformed reference syntax (unterminated `${`, invalid name
    /// character, empty `${}`).
    #[error("malformed expansion syntax at byte {at}: {reason}")]
    MalformedSyntax { at: usize, reason: &'static str },

    /// A reference named a variable not present in the session's
    /// resolved set. No fallback to process env.
    #[error("`${name}` is not a resolved session variable")]
    UndefinedVar { name: String },

    /// The fully-expanded string failed to parse as a glob.
    #[error("expanded source is not a valid glob: {0}")]
    PostExpansionInvalid(#[from] crate::core::primitives::AttachmentError),

    /// A `..` path component was found anywhere in the (raw or substituted) pattern. Silent
    /// normalization would let a malicious pattern escape its declared prefix and bypass policy
    /// checks.
    #[error("path component `..` is not allowed in pattern `{pattern}`")]
    PathTraversal { pattern: String },

    /// The fully-substituted pattern is not absolute (doesn't start with `/`). A relative
    /// pattern would depend on the process working directory.
    #[error(
        "pattern `{pattern}` is not absolute; \
         use `~/...` or an explicit `$HOME` reference for home-relative paths"
    )]
    NotAbsolute { pattern: String },

    /// A leading `~name/...` form (per-user tilde) was used. Only bare `~` and `~/…` expand.
    /// Left literal, `~someuser/` would be an inert pattern that never matches an absolute path.
    #[error(
        "pattern `{pattern}` uses `~name/` form; only `~/...` is expanded — \
         use `$HOME/...` or an explicit path"
    )]
    UnsupportedTildeUser { pattern: String },

    /// A pattern referenced [`LOADOUT_ROOT`] with no loadout to anchor it to: a user-policy
    /// rule, or an attachment a project or package declared. Every candidate directory would belong to
    /// some other declarer, so the reference is refused.
    #[error(
        "pattern `{pattern}` references `$LOADOUT_ROOT`, which only resolves in \
         attachment sources declared by a loadout"
    )]
    LoadoutRootUnavailable { pattern: String },
}

/// Expand `raw` against `resolved_vars` and parse the result as a [`FileSet`] for an attachment source
/// pattern, the input to the walker. The result must be absolute.
///
/// [`Anchors::home`] applies only to the `~` / `~/…` prefix when `HOME` isn't in
/// `resolved_vars`. [`Anchors::loadout_root`] backs [`LOADOUT_ROOT`]; pass `None` for a pattern
/// no loadout declared. See [`expand_policy_pattern`] for the variant that need not be absolute.
///
/// # Errors
///
/// See [`ExpandError`].
pub fn expand_source(
    raw: &str,
    resolved_vars: &(impl VarLookup + ?Sized),
    anchors: Anchors<'_>,
) -> Result<FileSet, ExpandError> {
    expand_source_with_plain_dir(raw, resolved_vars, anchors).map(|(fs, _)| fs)
}

/// Like [`expand_source`], but also reports whether the source was a
/// plain directory (no glob metacharacters naming an existing
/// directory) that was rewritten to `dir/**/*`. Callers gate the default-directory excludes and
/// the total-size cap on this flag, so explicit globs and literal files are copied verbatim.
///
/// # Errors
///
/// See [`ExpandError`].
pub fn expand_source_with_plain_dir(
    raw: &str,
    resolved_vars: &(impl VarLookup + ?Sized),
    anchors: Anchors<'_>,
) -> Result<(FileSet, bool), ExpandError> {
    expand_pattern(raw, resolved_vars, anchors, RequireAbsolute::Yes)
}

/// Expand `raw` against `resolved_vars` and parse the result as a [`FileSet`] for a policy
/// pattern, checked against paths that other attachments produce.
///
/// Same substitution and normalization as [`expand_source`], but the result need not be
/// absolute: `**/*.pem` is a legitimate matcher.
///
/// A policy rule belongs to the user, not to any one loadout, so a rule referencing
/// [`LOADOUT_ROOT`] is [`ExpandError::LoadoutRootUnavailable`].
///
/// # Errors
///
/// See [`ExpandError`]. [`ExpandError::NotAbsolute`] cannot be
/// returned from this function.
pub fn expand_policy_pattern(
    raw: &str,
    resolved_vars: &(impl VarLookup + ?Sized),
    home_fallback: Option<&str>,
) -> Result<FileSet, ExpandError> {
    expand_pattern(
        raw,
        resolved_vars,
        Anchors::home(home_fallback),
        RequireAbsolute::No,
    )
    .map(|(fs, _)| fs)
}

/// Whether the expander enforces "result must be absolute."
#[derive(Copy, Clone, PartialEq, Eq)]
enum RequireAbsolute {
    Yes,
    No,
}

fn expand_pattern(
    raw: &str,
    resolved_vars: &(impl VarLookup + ?Sized),
    anchors: Anchors<'_>,
    require_absolute: RequireAbsolute,
) -> Result<(FileSet, bool), ExpandError> {
    let mut out = String::with_capacity(raw.len());
    // The same expansion with substituted values left unescaped. `out` is what `FileSet`
    // receives, with glob metacharacters in substituted values bracket-escaped. `unescaped` is
    // the real filesystem path, used only for plain-directory detection.
    let mut unescaped = String::with_capacity(raw.len());
    // Whether the raw pattern, before any substitution, contains active glob syntax. Substituted
    // values never count, because their metacharacters are escaped in `out` and must not
    // suppress the plain-directory rewrite.
    let mut raw_has_glob_meta = false;
    let bytes = raw.as_bytes();
    let mut i = 0;

    if bytes.first() == Some(&b'~') && bytes.get(1).is_none_or(|&c| c == b'/') {
        let home = resolved_vars
            .lookup("HOME")
            .or(anchors.home)
            .ok_or_else(|| ExpandError::UndefinedVar {
                name: "HOME".into(),
            })?;
        escape_glob_metas(home, &mut out);
        unescaped.push_str(home);
        i = 1;
    } else if bytes.first() == Some(&b'~') {
        // Per-user tilde is unsupported. Left literal it would be an inert pattern that never
        // matches, so both the walker and policy paths reject it.
        return Err(ExpandError::UnsupportedTildeUser {
            pattern: raw.to_owned(),
        });
    }

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'$' {
            if bytes.get(i + 1) == Some(&b'$') {
                out.push('$');
                unescaped.push('$');
                i += 2;
                continue;
            }
            let (name, consumed) = parse_var_ref(bytes, i)?;
            // `LOADOUT_ROOT` is reserved: it resolves from the anchors and never from the var
            // set, so a variable of the same name cannot redirect a loadout's attachment sources.
            let value = if name == LOADOUT_ROOT {
                anchors
                    .loadout_root
                    .ok_or_else(|| ExpandError::LoadoutRootUnavailable {
                        pattern: raw.to_owned(),
                    })?
            } else {
                resolved_vars
                    .lookup(name)
                    .ok_or_else(|| ExpandError::UndefinedVar {
                        name: name.to_owned(),
                    })?
            };
            escape_glob_metas(value, &mut out);
            unescaped.push_str(value);
            i += consumed;
            continue;
        }
        // Copy the whole character: pushing one byte at a time would mangle multi-byte UTF-8.
        // The byte scanning above is safe because every control character is single-byte ASCII.
        //
        // A glob metacharacter here is the user's own glob syntax, unlike the bracket escapes
        // for substituted values, so it marks the pattern as non-plain. The byte test is safe
        // because `*`, `?`, `[` and `{` can never be a UTF-8 continuation byte.
        if matches!(b, b'*' | b'?' | b'[' | b'{') {
            raw_has_glob_meta = true;
        }
        let ch_len = raw[i..]
            .chars()
            .next()
            .expect("non-empty slice has at least one char")
            .len_utf8();
        out.push_str(&raw[i..i + ch_len]);
        unescaped.push_str(&raw[i..i + ch_len]);
        i += ch_len;
    }

    let normalized = normalize_path(&out)?;
    let unescaped_normalized = normalize_path(&unescaped)?;
    if require_absolute == RequireAbsolute::Yes && !normalized.starts_with('/') {
        // A project-declared attachment may use a repo-relative source: join it onto the project
        // root. `..` is already rejected by `normalize_path`.
        if let Some(root) = anchors.project_root {
            // The root is a substituted value, so its glob metacharacters are escaped in the
            // pattern the walker sees: a project directory named `a[b]` would otherwise truncate
            // the walk root at the `[`. The unescaped form is kept for the plain-directory check.
            //
            // The root must itself be absolute. A relative project path (possible on the wire)
            // would make `finish_expand` emit a relative pattern.
            if !root.starts_with('/') {
                return Err(ExpandError::NotAbsolute {
                    pattern: root.to_owned(),
                });
            }
            let mut escaped_root = String::with_capacity(root.len());
            escape_glob_metas(root, &mut escaped_root);
            let joined = if root.ends_with('/') {
                format!("{escaped_root}{normalized}")
            } else {
                format!("{escaped_root}/{normalized}")
            };
            let unescaped_joined = if root.ends_with('/') {
                format!("{root}{unescaped_normalized}")
            } else {
                format!("{root}/{unescaped_normalized}")
            };
            return finish_expand(
                joined,
                &unescaped_joined,
                raw_has_glob_meta,
                require_absolute,
            );
        }
        return Err(ExpandError::NotAbsolute {
            pattern: normalized,
        });
    }
    finish_expand(
        normalized,
        &unescaped_normalized,
        raw_has_glob_meta,
        require_absolute,
    )
}

/// Turn an already-normalized (and, when required, absolute) pattern
/// into a [`FileSet`], applying the plain-directory rewrite.
fn finish_expand(
    normalized: String,
    unescaped_normalized: &str,
    raw_has_glob_meta: bool,
    require_absolute: RequireAbsolute,
) -> Result<(FileSet, bool), ExpandError> {
    // A plain directory path with no glob metacharacters would match only the directory itself,
    // not its contents, so `/**/*` is appended.
    //
    // The directory check uses the unescaped path: a substituted `/tmp/a[b]` is rendered
    // `/tmp/a[[]b[]]` in the pattern, which `Path::is_dir` would not find. Active glob syntax is
    // decided from the raw pattern alone (`raw_has_glob_meta`), so a raw `[X]` suppresses the
    // rewrite while a substituted `[b]` does not.
    let plain_directory = require_absolute == RequireAbsolute::Yes
        && !raw_has_glob_meta
        && std::path::Path::new(unescaped_normalized).is_dir();
    let pattern = if plain_directory {
        let mut with_glob = normalized;
        if with_glob.ends_with('/') {
            with_glob.push_str("**/*");
        } else {
            with_glob.push_str("/**/*");
        }
        with_glob
    } else {
        normalized
    };
    let fs = FileSet::try_new(pattern).map_err(ExpandError::from)?;
    Ok((fs, plain_directory))
}

/// Drop `.` and empty components, reject any `..` component.
///
/// Preserves a leading `/` and a trailing `/`. Glob metacharacters pass through unchanged. Any
/// `$` here is a literal that survived expansion.
fn normalize_path(s: &str) -> Result<String, ExpandError> {
    let is_absolute = s.starts_with('/');
    // A bare `/` has no trailing slash to restore.
    let trailing_slash = s.len() > 1 && s.ends_with('/');

    let mut components: Vec<&str> = Vec::new();
    for component in s.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return Err(ExpandError::PathTraversal {
                pattern: s.to_owned(),
            });
        }
        components.push(component);
    }

    let mut out = String::with_capacity(s.len());
    if is_absolute {
        out.push('/');
    }
    out.push_str(&components.join("/"));
    // Restore the trailing slash only onto a non-empty component list:
    // `./` normalizes to the empty (current-directory) path, and
    // pushing `/` onto it would turn a relative source into the
    // absolute host root.
    if trailing_slash && !components.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// Parse a `$VAR` or `${VAR}` reference starting at `bytes[at]` (which
/// is the `$`). Returns `(name, bytes_consumed_including_dollar)`.
fn parse_var_ref(bytes: &[u8], at: usize) -> Result<(&str, usize), ExpandError> {
    debug_assert_eq!(bytes[at], b'$');
    let braced = bytes.get(at + 1) == Some(&b'{');

    let (name_start, name_end, total) = if braced {
        let name_start = at + 2;
        let close = (name_start..bytes.len())
            .find(|&j| bytes[j] == b'}')
            .ok_or(ExpandError::MalformedSyntax {
                at,
                reason: "unterminated `${`",
            })?;
        (name_start, close, close - at + 1)
    } else {
        let name_start = at + 1;
        let mut end = name_start;
        while end < bytes.len() && is_name_byte(bytes[end]) {
            end += 1;
        }
        (name_start, end, end - at)
    };

    if name_end == name_start {
        return Err(ExpandError::MalformedSyntax {
            at,
            reason: if braced {
                "empty `${}` reference"
            } else {
                "`$` not followed by a valid identifier"
            },
        });
    }

    // An unbraced name is ASCII by construction. A braced name can hold any bytes, so it is
    // checked as UTF-8 here and as a strict name below.
    let name = std::str::from_utf8(&bytes[name_start..name_end]).map_err(|_| {
        ExpandError::MalformedSyntax {
            at,
            reason: "non-UTF8 byte in variable name",
        }
    })?;
    validate_strict_var_name(name).map_err(|reason| ExpandError::MalformedSyntax { at, reason })?;
    Ok((name, total))
}

fn is_name_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Enforce [`crate::core::primitives::StrictVarName`] shape: `[A-Z_][A-Z0-9_]*`.
fn validate_strict_var_name(name: &str) -> Result<(), &'static str> {
    let mut chars = name.chars();
    let first = chars.next().ok_or("empty variable name")?;
    if !(first.is_ascii_uppercase() || first == '_') {
        return Err("variable name must start with uppercase letter or `_`");
    }
    for c in chars {
        if !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
            return Err("variable name contains a non-POSIX character");
        }
    }
    Ok(())
}

/// Turn a literal path into a policy pattern that matches exactly it.
///
/// Policy entries are patterns, so a stored path is reinterpreted unless it is escaped:
/// `/tmp/build*` stored raw matches every sibling `build…` project, and `/home/d/proj[1]`
/// stored raw matches nothing, itself included.
///
/// Escapes both layers: `$` for the expander, glob metacharacters for globset. A leading `~` is
/// not escapable, which is harmless because callers store absolute paths.
#[must_use]
pub fn literal_policy_pattern(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    // Split on `$`, the expander's one mid-path metacharacter: it doubles to `$$` and the runs
    // between are glob-escaped. A leading `~` is positional and cannot appear in a run.
    for (i, run) in path.split('$').enumerate() {
        if i > 0 {
            out.push_str("$$");
        }
        escape_glob_metas(run, &mut out);
    }
    out
}

// Uses globset's bracket form (`*` → `[*]`). `,` is escaped too: a value substituted inside a
// `{...}` group would otherwise split into extra alternatives.
fn escape_glob_metas(value: &str, out: &mut String) {
    for c in value.chars() {
        match c {
            '*' | '?' | '[' | ']' | '{' | '}' | ',' => {
                out.push('[');
                out.push(c);
                out.push(']');
            }
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::primitives::{ResolvedVar, VarValue};

    fn sv(name: &str, value: &str) -> ResolvedVar {
        ResolvedVar::resolve_with(name.into(), VarValue::specified(value), |_| {
            Err(std::env::VarError::NotPresent)
        })
        .unwrap()
    }

    fn expand(raw: &str, vars: &[ResolvedVar]) -> Result<String, ExpandError> {
        expand_source(raw, vars, Anchors::default()).map(|fs| fs.pattern().to_owned())
    }

    fn expand_with_env_home(
        raw: &str,
        vars: &[ResolvedVar],
        home_fallback: &str,
    ) -> Result<String, ExpandError> {
        expand_source(raw, vars, Anchors::home(Some(home_fallback)))
            .map(|fs| fs.pattern().to_owned())
    }

    fn expand_in_loadout(
        raw: &str,
        vars: &[ResolvedVar],
        loadout_root: &str,
    ) -> Result<String, ExpandError> {
        expand_source(
            raw,
            vars,
            Anchors::default().with_loadout_root(Some(loadout_root)),
        )
        .map(|fs| fs.pattern().to_owned())
    }

    fn expand_with_project_root(
        raw: &str,
        vars: &[ResolvedVar],
        project_root: &str,
    ) -> Result<String, ExpandError> {
        expand_source(
            raw,
            vars,
            Anchors::default().with_project_root(Some(project_root)),
        )
        .map(|fs| fs.pattern().to_owned())
    }

    #[test]
    fn passes_through_string_with_no_references() {
        let vars = [];
        assert_eq!(
            expand("/plain/path/*.lua", &vars).unwrap(),
            "/plain/path/*.lua"
        );
    }

    #[test]
    fn passes_through_non_ascii_input() {
        let vars = [sv("HOME", "/h")];
        assert_eq!(expand("$HOME/café/é.txt", &vars).unwrap(), "/h/café/é.txt");
    }

    #[test]
    fn non_ascii_substitution_value_round_trips() {
        let vars = [sv("DIR", "/mü/sîc")];
        assert_eq!(expand("$DIR/x", &vars).unwrap(), "/mü/sîc/x");
    }

    #[test]
    fn substitutes_unbraced_dollar_var() {
        let vars = [sv("HOME", "/home/u")];
        assert_eq!(expand("$HOME/foo", &vars).unwrap(), "/home/u/foo");
    }

    #[test]
    fn substitutes_braced_dollar_var() {
        let vars = [sv("HOME", "/home/u")];
        assert_eq!(expand("${HOME}foo", &vars).unwrap(), "/home/ufoo");
    }

    #[test]
    fn double_dollar_is_literal() {
        let vars = [];
        assert_eq!(expand("/price$$5", &vars).unwrap(), "/price$5");
    }

    #[test]
    fn tilde_prefix_substitutes_home() {
        let vars = [sv("HOME", "/home/u")];
        assert_eq!(
            expand("~/dotfiles/foo", &vars).unwrap(),
            "/home/u/dotfiles/foo"
        );
    }

    #[test]
    fn bare_tilde_substitutes_home() {
        let vars = [sv("HOME", "/home/u")];
        assert_eq!(expand("~", &vars).unwrap(), "/home/u");
    }

    #[test]
    fn tilde_user_form_is_rejected_up_front() {
        let vars = [];
        let err = expand("~root/x", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::UnsupportedTildeUser { ref pattern } if pattern == "~root/x"),
            "got: {err:?}",
        );
    }

    #[test]
    fn dollar_stops_at_non_identifier_byte() {
        let vars = [sv("HOME", "/h")];
        assert_eq!(expand("$HOME/foo", &vars).unwrap(), "/h/foo");
    }

    #[test]
    fn multiple_substitutions_in_one_pattern() {
        let vars = [sv("HOME", "/h"), sv("CFG", "etc")];
        assert_eq!(expand("$HOME/${CFG}/foo", &vars).unwrap(), "/h/etc/foo");
    }

    #[test]
    fn glob_metas_in_substituted_value_are_escaped() {
        let vars = [sv("HOME", "/home/u-with-*-star")];
        let pat = expand("$HOME/foo", &vars).unwrap();
        assert_eq!(pat, "/home/u-with-[*]-star/foo");
    }

    /// A home such as `/home/u[1]` must not have its `[1]` parsed as a glob class. `walk_root()`
    /// would stop at the metacharacter and the attachment would match nothing, with no error.
    #[test]
    fn tilde_form_escapes_glob_metas_in_home() {
        let vars = [sv("HOME", "/home/u[1]")];
        let pat = expand("~/dotfiles/conf", &vars).unwrap();
        assert_eq!(pat, "/home/u[[]1[]]/dotfiles/conf");
    }

    #[test]
    fn all_glob_metas_get_bracket_escaped() {
        let vars = [sv("WEIRD", "*?[]{}\\")];
        let pat = expand("/$WEIRD", &vars).unwrap();
        assert_eq!(pat, "/[*][?][[][]][{][}]\\\\");
    }

    #[test]
    fn glob_metas_outside_substitutions_pass_through() {
        let vars = [sv("HOME", "/h")];
        assert_eq!(expand("$HOME/**/*.lua", &vars).unwrap(), "/h/**/*.lua");
    }

    #[test]
    fn comma_in_value_does_not_break_brace_alternation() {
        let vars = [sv("VAR", "a,b")];
        let pat = expand("/prefix{$VAR,fallback}", &vars).unwrap();
        assert_eq!(pat, "/prefix{a[,]b,fallback}");
    }

    #[test]
    fn unterminated_brace_errors() {
        let vars = [];
        let err = expand("${HOME", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::MalformedSyntax { reason, .. } if reason.contains("unterminated"))
        );
    }

    #[test]
    fn empty_braced_reference_errors() {
        let vars = [];
        let err = expand("${}", &vars).unwrap_err();
        assert!(matches!(err, ExpandError::MalformedSyntax { .. }));
    }

    #[test]
    fn dollar_without_identifier_errors() {
        let vars = [];
        let err = expand("$/foo", &vars).unwrap_err();
        assert!(matches!(err, ExpandError::MalformedSyntax { .. }));
    }

    #[test]
    fn lowercase_name_rejected_as_non_posix() {
        let vars = [];
        let err = expand("$home/foo", &vars).unwrap_err();
        assert!(matches!(err, ExpandError::MalformedSyntax { .. }));
    }

    #[test]
    fn name_starting_with_digit_rejected() {
        let vars = [];
        let err = expand("${1FOO}", &vars).unwrap_err();
        assert!(matches!(err, ExpandError::MalformedSyntax { .. }));
    }

    #[test]
    fn undefined_var_is_hard_error() {
        let vars = [];
        let err = expand("$AWS_KEY/x", &vars).unwrap_err();
        match err {
            ExpandError::UndefinedVar { name } => assert_eq!(name, "AWS_KEY"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn tilde_without_resolved_home_or_fallback_errors() {
        let vars = [];
        let err = expand("~/foo", &vars).unwrap_err();
        match err {
            ExpandError::UndefinedVar { name } => assert_eq!(name, "HOME"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn tilde_uses_home_fallback_when_no_resolved_home() {
        let vars = [];
        let pat = expand_with_env_home("~/foo", &vars, "/ambient/home").unwrap();
        assert_eq!(pat, "/ambient/home/foo");
    }

    #[test]
    fn resolved_home_wins_over_home_fallback() {
        let vars = [sv("HOME", "/explicit")];
        let pat = expand_with_env_home("~/foo", &vars, "/ambient").unwrap();
        assert_eq!(pat, "/explicit/foo");
    }

    #[test]
    fn dollar_home_does_not_use_fallback() {
        let vars = [];
        let err = expand_with_env_home("$HOME/foo", &vars, "/ambient").unwrap_err();
        match err {
            ExpandError::UndefinedVar { name } => assert_eq!(name, "HOME"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn expanded_result_must_parse_as_glob() {
        let vars = [];
        let err = expand("/foo{", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::PostExpansionInvalid(_)),
            "got: {err:?}"
        );
    }

    #[test]
    fn redundant_slashes_are_collapsed() {
        let vars = [];
        assert_eq!(expand("/foo//bar///baz", &vars).unwrap(), "/foo/bar/baz");
    }

    #[test]
    fn dot_components_are_dropped() {
        let vars = [];
        assert_eq!(expand("/foo/./bar/./baz", &vars).unwrap(), "/foo/bar/baz");
    }

    #[test]
    fn dot_files_are_not_dropped() {
        let vars = [sv("HOME", "/h")];
        assert_eq!(expand("~/.config/nvim", &vars).unwrap(), "/h/.config/nvim");
    }

    #[test]
    fn leading_slash_preserved() {
        let vars = [];
        assert_eq!(expand("/etc/foo", &vars).unwrap(), "/etc/foo");
    }

    #[test]
    fn trailing_slash_preserved() {
        let vars = [];
        assert_eq!(expand("/foo/bar/", &vars).unwrap(), "/foo/bar/");
    }

    #[test]
    fn relative_paths_are_normalized_but_still_rejected() {
        let vars = [];
        let err = expand("foo//./bar", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::NotAbsolute { ref pattern } if pattern == "foo/bar"),
            "got: {err:?}",
        );
    }

    #[test]
    fn glob_metacharacters_survive_normalization() {
        let vars = [];
        assert_eq!(
            expand("/etc//**/./*.conf", &vars).unwrap(),
            "/etc/**/*.conf"
        );
    }

    #[test]
    fn parent_dir_in_raw_pattern_errors() {
        let vars = [];
        let err = expand("/etc/../shadow", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::PathTraversal { ref pattern } if pattern.contains("..")),
            "got: {err:?}",
        );
    }

    #[test]
    fn parent_dir_introduced_by_substitution_errors() {
        let vars = [sv("SNEAKY", "/etc/..")];
        let err = expand("$SNEAKY/shadow", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::PathTraversal { .. }),
            "got: {err:?}"
        );
    }

    #[test]
    fn relative_pattern_is_rejected() {
        let vars = [];
        let err = expand("foo/bar/*.lua", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::NotAbsolute { ref pattern } if pattern == "foo/bar/*.lua"),
            "got: {err:?}"
        );
    }

    #[test]
    fn substitution_yielding_relative_pattern_is_rejected() {
        let vars = [sv("REL", "etc")];
        let err = expand("$REL/foo", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::NotAbsolute { .. }),
            "got: {err:?}",
        );
    }

    #[test]
    fn tilde_form_with_absolute_home_passes_absoluteness_check() {
        let vars = [sv("HOME", "/home/u")];
        let pat = expand("~/foo", &vars).unwrap();
        assert_eq!(pat, "/home/u/foo");
    }

    #[test]
    fn tilde_with_relative_home_is_rejected() {
        let vars = [sv("HOME", "relative-home")];
        let err = expand("~/foo", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::NotAbsolute { .. }),
            "got: {err:?}",
        );
    }

    #[test]
    fn policy_pattern_accepts_non_absolute_glob() {
        let vars: [ResolvedVar; 0] = [];
        let fs = expand_policy_pattern("**/*.pem", vars.as_slice(), None).unwrap();
        assert_eq!(fs.pattern(), "**/*.pem");
    }

    #[test]
    fn policy_pattern_expands_tilde() {
        let vars = [sv("HOME", "/home/u")];
        let fs = expand_policy_pattern("~/.ssh/**", vars.as_slice(), None).unwrap();
        assert_eq!(fs.pattern(), "/home/u/.ssh/**");
    }

    #[test]
    fn a_literal_policy_pattern_matches_itself_and_only_itself() {
        let vars: [ResolvedVar; 0] = [];
        let cases: [(&str, &str); 5] = [
            ("/tmp/build*", "/tmp/build-someone-elses-project"),
            ("/tmp/proj?", "/tmp/projX"),
            ("/home/d/proj[1]", "/home/d/proj1"),
            ("/home/d/{a,b}", "/home/d/a"),
            ("/home/d/$HOME/proj", "/home/d//home/u/proj"),
        ];
        for (literal, sibling) in cases {
            let fs = expand_policy_pattern(&literal_policy_pattern(literal), vars.as_slice(), None)
                .unwrap_or_else(|e| panic!("{literal:?} should expand: {e:?}"));
            assert!(
                fs.is_match(literal),
                "{literal:?} should match itself (stored as {:?})",
                fs.pattern(),
            );
            assert!(
                !fs.is_match(sibling),
                "{literal:?} should not match {sibling:?} (stored as {:?})",
                fs.pattern(),
            );
        }
    }

    #[test]
    fn an_unescaped_path_is_read_as_a_pattern_and_over_matches() {
        let vars: [ResolvedVar; 0] = [];
        let fs = expand_policy_pattern("/tmp/build*", vars.as_slice(), None).unwrap();
        assert!(
            fs.is_match("/tmp/build-someone-elses-project"),
            "this is the behaviour `literal_policy_pattern` exists to prevent",
        );
    }

    #[test]
    fn a_literal_policy_pattern_leaves_an_ordinary_path_alone() {
        assert_eq!(
            literal_policy_pattern("/home/dev/my-project"),
            "/home/dev/my-project",
        );
    }

    #[test]
    fn policy_pattern_still_rejects_parent_traversal() {
        let vars: [ResolvedVar; 0] = [];
        let err = expand_policy_pattern("a/../b/*.pem", vars.as_slice(), None).unwrap_err();
        assert!(
            matches!(err, ExpandError::PathTraversal { .. }),
            "got: {err:?}",
        );
    }

    #[test]
    fn loadout_root_substitutes_the_anchor() {
        let vars: [ResolvedVar; 0] = [];
        let root = "/home/u/.config/minimal/loadouts/dev";
        for raw in ["$LOADOUT_ROOT/config.toml", "${LOADOUT_ROOT}/config.toml"] {
            assert_eq!(
                expand_in_loadout(raw, vars.as_slice(), root).unwrap(),
                "/home/u/.config/minimal/loadouts/dev/config.toml",
                "raw: {raw}",
            );
        }
        assert_eq!(
            expand_in_loadout("$LOADOUT_ROOT/nvim/**/*.lua", vars.as_slice(), root).unwrap(),
            "/home/u/.config/minimal/loadouts/dev/nvim/**/*.lua",
        );
    }

    #[test]
    fn loadout_root_substitutes_mid_pattern() {
        let vars = [sv("SUB", "themes")];
        assert_eq!(
            expand_in_loadout("$LOADOUT_ROOT/$SUB/*.toml", vars.as_slice(), "/l/dev").unwrap(),
            "/l/dev/themes/*.toml",
        );
    }

    #[test]
    fn loadout_root_escapes_glob_metas() {
        let vars: [ResolvedVar; 0] = [];
        let pat =
            expand_in_loadout("$LOADOUT_ROOT/conf", vars.as_slice(), "/home/u[1]/l/dev").unwrap();
        assert_eq!(pat, "/home/u[[]1[]]/l/dev/conf");
    }

    #[test]
    fn loadout_root_is_not_shadowed_by_a_var_of_the_same_name() {
        let vars = [sv("LOADOUT_ROOT", "/somewhere/else")];
        assert_eq!(
            expand_in_loadout("$LOADOUT_ROOT/conf", vars.as_slice(), "/l/dev").unwrap(),
            "/l/dev/conf",
        );
    }

    #[test]
    fn loadout_root_without_an_anchor_is_an_error() {
        let vars = [sv("LOADOUT_ROOT", "/somewhere/else")];
        let err = expand("$LOADOUT_ROOT/conf", &vars).unwrap_err();
        assert!(
            matches!(
                err,
                ExpandError::LoadoutRootUnavailable { ref pattern } if pattern == "$LOADOUT_ROOT/conf"
            ),
            "got: {err:?}",
        );

        let err = expand_policy_pattern("$LOADOUT_ROOT/**", vars.as_slice(), None).unwrap_err();
        assert!(
            matches!(err, ExpandError::LoadoutRootUnavailable { .. }),
            "policy rules belong to the user, not a loadout; got: {err:?}",
        );
    }

    #[test]
    fn loadout_root_still_rejects_parent_traversal() {
        let vars: [ResolvedVar; 0] = [];
        let err =
            expand_in_loadout("$LOADOUT_ROOT/../other/x", vars.as_slice(), "/l/dev").unwrap_err();
        assert!(
            matches!(err, ExpandError::PathTraversal { .. }),
            "got: {err:?}",
        );
    }

    #[test]
    fn project_root_anchors_relative_source() {
        let vars: [ResolvedVar; 0] = [];
        assert_eq!(
            expand_with_project_root("config/myrc", vars.as_slice(), "/home/u/proj").unwrap(),
            "/home/u/proj/config/myrc",
        );
    }

    #[test]
    fn project_root_with_trailing_slash() {
        let vars: [ResolvedVar; 0] = [];
        assert_eq!(
            expand_with_project_root("config/myrc", vars.as_slice(), "/home/u/proj/").unwrap(),
            "/home/u/proj/config/myrc",
        );
    }

    #[test]
    fn project_root_does_not_affect_absolute_source() {
        let vars: [ResolvedVar; 0] = [];
        assert_eq!(
            expand_with_project_root("/etc/foo", vars.as_slice(), "/home/u/proj").unwrap(),
            "/etc/foo",
        );
    }

    #[test]
    fn project_root_still_rejects_parent_traversal() {
        let vars: [ResolvedVar; 0] = [];
        let err =
            expand_with_project_root("../escape", vars.as_slice(), "/home/u/proj").unwrap_err();
        assert!(
            matches!(err, ExpandError::PathTraversal { .. }),
            "got: {err:?}",
        );
    }

    #[test]
    fn relative_source_without_project_root_is_not_absolute() {
        let vars: [ResolvedVar; 0] = [];
        let err = expand("config/myrc", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::NotAbsolute { ref pattern } if pattern == "config/myrc"),
            "got: {err:?}",
        );
    }

    #[test]
    fn project_root_plain_directory_appends_recursive_glob() {
        let dir = std::env::temp_dir().join("minimal-expansion-proj-dir");
        let sub = dir.join("config");
        std::fs::create_dir_all(&sub).unwrap();
        let vars: [ResolvedVar; 0] = [];
        let pat =
            expand_with_project_root("config", vars.as_slice(), dir.to_str().unwrap()).unwrap();
        assert_eq!(pat, format!("{}/config/**/*", dir.to_str().unwrap()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn project_root_with_home_substitution() {
        let vars = [sv("HOME", "/home/u")];
        let pat = expand_source(
            "~/foo",
            vars.as_slice(),
            Anchors::home(None).with_project_root(Some("/proj")),
        )
        .map(|fs| fs.pattern().to_owned())
        .unwrap();
        assert_eq!(pat, "/home/u/foo");
    }

    #[test]
    fn project_root_escapes_glob_metas() {
        let vars: [ResolvedVar; 0] = [];
        assert_eq!(
            expand_with_project_root("config/myrc", vars.as_slice(), "/home/u/proj[1]").unwrap(),
            "/home/u/proj[[]1[]]/config/myrc",
        );
    }

    /// Resolving `./` to the host root `/` would let the plain-directory rewrite widen it to the
    /// whole host filesystem.
    #[test]
    fn project_root_dot_slash_resolves_to_project_root() {
        let vars: [ResolvedVar; 0] = [];
        for raw in ["./", ".//", "."] {
            assert_eq!(
                expand_with_project_root(raw, vars.as_slice(), "/home/u/proj").unwrap(),
                "/home/u/proj/",
                "raw: {raw:?}",
            );
        }
    }

    #[test]
    fn dot_slash_without_project_root_is_not_absolute() {
        let vars: [ResolvedVar; 0] = [];
        let err = expand("./", &vars).unwrap_err();
        assert!(
            matches!(err, ExpandError::NotAbsolute { .. }),
            "got: {err:?}",
        );
    }

    #[test]
    fn project_root_relative_is_rejected() {
        let vars: [ResolvedVar; 0] = [];
        let err = expand_with_project_root("config/myrc", vars.as_slice(), "proj").unwrap_err();
        assert!(
            matches!(err, ExpandError::NotAbsolute { ref pattern } if pattern == "proj"),
            "got: {err:?}",
        );
    }

    #[test]
    fn plain_directory_source_appends_recursive_glob() {
        let dir = std::env::temp_dir().join("minimal-expansion-plain-dir");
        std::fs::create_dir_all(&dir).unwrap();
        let vars: [ResolvedVar; 0] = [];
        let pat = expand(dir.to_str().unwrap(), vars.as_slice()).unwrap();
        assert_eq!(pat, format!("{}/**/*", dir.to_str().unwrap()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plain_directory_source_with_trailing_slash_appends_recursive_glob() {
        let dir = std::env::temp_dir().join("minimal-expansion-plain-dir-slash");
        std::fs::create_dir_all(&dir).unwrap();
        let vars: [ResolvedVar; 0] = [];
        let raw = format!("{}/", dir.to_str().unwrap());
        let pat = expand(&raw, vars.as_slice()).unwrap();
        assert_eq!(pat, format!("{}/**/*", dir.to_str().unwrap()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plain_non_directory_source_is_left_alone() {
        let vars: [ResolvedVar; 0] = [];
        let pat = expand("/definitely/not/a/real/dir", vars.as_slice()).unwrap();
        assert_eq!(pat, "/definitely/not/a/real/dir");
    }

    #[test]
    fn globbed_source_is_left_alone() {
        let vars: [ResolvedVar; 0] = [];
        let pat = expand("/tmp/**/*.lua", vars.as_slice()).unwrap();
        assert_eq!(pat, "/tmp/**/*.lua");
    }

    #[test]
    fn substituted_directory_with_bracket_name_appends_recursive_glob() {
        let parent = std::env::temp_dir().join("minimal-expansion-bracket-dir");
        let dir = parent.join("a[b]");
        std::fs::create_dir_all(&dir).unwrap();
        let vars = [sv("DIR", dir.to_str().unwrap())];
        let pat = expand("$DIR", &vars).unwrap();
        assert_eq!(pat, format!("{}/a[[]b[]]/**/*", parent.to_str().unwrap()));
        std::fs::remove_dir_all(&parent).unwrap();
    }

    /// Appending `/**/*` to a raw `[X]` would give `[X]/**/*`, which globset reads as the
    /// `X` directory, not a directory named `[X]`.
    #[test]
    fn raw_bracket_class_is_not_treated_as_plain_directory() {
        let parent = std::env::temp_dir().join("minimal-expansion-raw-bracket");
        let dir = parent.join("[X]");
        std::fs::create_dir_all(&dir).unwrap();
        let vars: [ResolvedVar; 0] = [];
        let pat = expand(dir.to_str().unwrap(), vars.as_slice()).unwrap();
        assert_eq!(pat, dir.to_str().unwrap());
        std::fs::remove_dir_all(&parent).unwrap();
    }
}
