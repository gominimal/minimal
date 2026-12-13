//! Redaction of secret-shaped values: JSON and TOML by key, process environments, argv lists and
//! free text. It is conservative: masking a harmless value is acceptable, leaking a secret is not.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde_json_lenient::Value;

/// Key substrings that mark a value as sensitive, matched case-insensitively.
const SENSITIVE_KEY_PARTS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "credential",
    "auth",
    "bearer",
    "private",
    "api_key",
    "apikey",
    "key",
];

/// Table/object names whose *entire* contents are environment-variable style
/// user data and must be masked regardless of key names.
/// `vars` and `vars_lenient` stay for files that still use them.
const ENV_TABLE_NAMES: &[&str] = &["env_vars", "vars", "vars_lenient", "env", "environment"];

/// Returns true when a key looks like it names secret material.
///
/// `public_key` is exempt so mesh diagnostics keep WireGuard public keys, but only that token: a
/// key that also holds a sensitive marker (`public_key_token`) stays sensitive, because the token
/// is removed before the marker scan.
pub fn is_sensitive_key(key: &str) -> bool {
    let stripped = key.to_ascii_lowercase().replace("public_key", "");
    SENSITIVE_KEY_PARTS
        .iter()
        .any(|part| stripped.contains(part))
}

/// Name prefixes whose values every bundle producer reports by name only. The telemetry exporter
/// settings can carry URL userinfo, a token or an `Authorization` header under names the key rule
/// does not flag.
pub const ENV_VALUE_DENYLIST_PREFIXES: &[&str] = &["MINIMAL_OTEL_EXPORTER_OTLP_"];

/// Name suffixes whose values are reported by name only, whatever the prefix: an OTLP-style
/// `*_HEADERS` value carries credentials.
pub const ENV_VALUE_DENYLIST_SUFFIXES: &[&str] = &["_HEADERS"];

/// Whether `name` is on the shared deny list ([`ENV_VALUE_DENYLIST_PREFIXES`],
/// [`ENV_VALUE_DENYLIST_SUFFIXES`]): its value never travels, whatever a
/// producer's allowlist says.
#[must_use]
pub fn is_env_value_denylisted(name: &str) -> bool {
    ENV_VALUE_DENYLIST_PREFIXES
        .iter()
        .any(|p| name.starts_with(p))
        || ENV_VALUE_DENYLIST_SUFFIXES
            .iter()
            .any(|s| name.ends_with(s))
}

/// Resolves an env-var name against an allowlist of exact names and prefixes, fail-closed: a
/// sensitive-shaped name or a deny-listed one ([`is_env_value_denylisted`]) never matches, even
/// when the allowlist admits it (`MINIMALD_TOKEN` matches a project prefix).
#[must_use]
pub fn is_env_value_allowlisted(name: &str, exact: &[&str], prefixes: &[&str]) -> bool {
    !is_sensitive_key(name)
        && !is_env_value_denylisted(name)
        && (exact.contains(&name) || prefixes.iter().any(|p| name.starts_with(p)))
}

/// Returns true when a table/object with this name holds env-var style values
/// that must be masked wholesale.
pub fn is_env_table_name(name: &str) -> bool {
    ENV_TABLE_NAMES.iter().any(|t| name.eq_ignore_ascii_case(t))
}

/// The placeholder a redacted value is replaced with. Records the original
/// (serialized) length so size-related issues stay diagnosable.
pub fn redaction_placeholder(original: &Value) -> Value {
    let len = match original {
        Value::String(s) => s.len(),
        other => other.to_string().len(),
    };
    Value::String(format!("<redacted:len={len}>"))
}

/// Recursively masks sensitive values in `value` in place.
///
/// Every leaf under a key that is sensitive ([`is_sensitive_key`]) or env-table-named
/// ([`is_env_table_name`]) is masked, so a `tokens` object cannot leak members under harmless inner
/// keys.
pub fn redact_json(value: &mut Value) {
    redact_json_inner(value, false);
}

fn redact_json_inner(value: &mut Value, mask_all: bool) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let child_mask = mask_all || is_env_table_name(key) || is_sensitive_key(key);
                if child.is_object() || child.is_array() {
                    redact_json_inner(child, child_mask);
                } else if child_mask || is_sensitive_key(key) {
                    *child = redaction_placeholder(child);
                }
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| redact_json_inner(item, mask_all)),
        leaf => {
            if mask_all {
                *leaf = redaction_placeholder(leaf);
            }
        }
    }
}

/// Parses `input` as TOML and returns it re-serialized with sensitive values masked, by the same
/// rules as [`redact_json`].
///
/// Comments and key ordering are not preserved.
///
/// # Errors
///
/// Fails on unparseable input and when the masked output does not parse back. Callers must withhold
/// the file rather than pass it through.
pub fn redact_toml(input: &str) -> Result<String, toml::de::Error> {
    let table: toml::Table = input.parse()?;
    let mut value = toml::Value::Table(table);
    redact_toml_value(&mut value, false);
    let rendered = toml::to_string_pretty(&value).expect("re-serializing a just-parsed TOML value");

    // The round trip is not guaranteed: deeply nested inline tables parse, then re-serialize into a
    // form that exceeds the parser's recursion limit, so `to_string_pretty` succeeds on unreadable
    // output. Erroring here keeps callers from bundling TOML no consumer can read.
    rendered.parse::<toml::Table>()?;
    Ok(rendered)
}

fn redact_toml_value(value: &mut toml::Value, mask_all: bool) {
    match value {
        toml::Value::Table(table) => {
            for (key, child) in table.iter_mut() {
                let child_mask = mask_all || is_env_table_name(key) || is_sensitive_key(key);
                match child {
                    toml::Value::Table(_) | toml::Value::Array(_) => {
                        redact_toml_value(child, child_mask);
                    }
                    leaf => {
                        if child_mask || is_sensitive_key(key) {
                            *leaf = toml_placeholder(leaf);
                        }
                    }
                }
            }
        }
        toml::Value::Array(items) => items
            .iter_mut()
            .for_each(|item| redact_toml_value(item, mask_all)),
        leaf => {
            if mask_all {
                *leaf = toml_placeholder(leaf);
            }
        }
    }
}

fn toml_placeholder(original: &toml::Value) -> toml::Value {
    let len = match original {
        toml::Value::String(s) => s.len(),
        other => other.to_string().len(),
    };
    toml::Value::String(format!("<redacted:len={len}>"))
}

/// The process environment with every value the policy does not allow masked to `<redacted:len=N>`,
/// N the byte length of the OS value. Names are always recorded.
///
/// Enumerates via `vars_os` because `vars` panics on a non-UTF-8 name or value, and a panic inside
/// a collector aborts the run with an unfinalized archive.
pub fn masked_process_env(is_value_allowed: impl Fn(&str) -> bool) -> BTreeMap<String, String> {
    std::env::vars_os()
        .map(|(name_os, value_os)| {
            let name = name_os.to_string_lossy().into_owned();
            let shown = if is_value_allowed(&name) {
                value_os.to_string_lossy().into_owned()
            } else {
                format!("<redacted:len={}>", value_os.as_encoded_bytes().len())
            };
            (name, shown)
        })
        .collect()
}

/// Masks credential-shaped tokens in free text, fail-closed per token.
///
/// Returns `Cow::Borrowed` when nothing changed. Masks `Authorization` header values, values of
/// headers under a credential name ([`is_credential_attribute_key`]), URL userinfo, well-known
/// token prefixes, and `key=value` pairs and `--flag value` pairs whose key trips
/// [`is_sensitive_key`]. A value that opens with a quote, or sits inside a quoted string, runs to
/// that closing quote, and any other value is one word. Scrubbing the output again changes nothing.
pub fn scrub_secrets(input: &str) -> Cow<'_, str> {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    let mut changed = false;

    while let Some(pos) = find_next_credential(rest) {
        let matched = &rest[pos.start..pos.end];
        // A placeholder is already redacted; leave it and advance past it so
        // scrubbing twice equals scrubbing once.
        if matched.starts_with("<redacted:len=") {
            output.push_str(&rest[..pos.end]);
            rest = &rest[pos.end..];
            continue;
        }
        changed = true;
        output.push_str(&rest[..pos.start]);
        let len = original_len(matched);
        output.push_str(&format!("<redacted:len={len}>"));
        rest = &rest[pos.end..];
    }

    if changed {
        output.push_str(rest);
        Cow::Owned(output)
    } else {
        Cow::Borrowed(input)
    }
}

struct CredentialMatch {
    start: usize,
    end: usize,
}

/// Finds the leftmost credential-shaped token in `input`, the longest on a tie.
///
/// Every finder is consulted because [`scrub_secrets`] copies the text before the match verbatim,
/// so taking the first finder that matches anywhere could pass an earlier credential of another
/// shape.
fn find_next_credential(input: &str) -> Option<CredentialMatch> {
    [
        find_auth_header(input),
        find_credential_header(input),
        find_url_userinfo(input),
        find_known_token(input),
        find_sensitive_key_value(input),
        find_sensitive_flag_value(input),
    ]
    .into_iter()
    .flatten()
    .min_by_key(|m| (m.start, std::cmp::Reverse(m.end)))
}

/// Length of the token at the start of `s`: it runs to the next whitespace,
/// quote, backslash-escaped quote (the closing `\"` of a JSON-encoded
/// string), or end of input.
fn token_len(s: &str) -> usize {
    s.char_indices()
        .find(|&(i, c)| {
            c.is_whitespace()
                || c == '\''
                || c == '"'
                || (c == '\\' && s[i + 1..].starts_with(['\'', '"']))
        })
        .map_or(s.len(), |(i, _)| i)
}

/// Offset and length of the value at the start of `s`.
///
/// A value opening with a quote, optionally backslash-escaped as in a JSON-encoded argv (`\"x\"`),
/// runs to its matching quote. An unclosed quote runs to the end of input, so a cut-off value is
/// still masked. Any other value is a [`token_len`] token.
fn value_span(s: &str) -> (usize, usize) {
    let escaped = s.starts_with('\\') && s[1..].starts_with(['\'', '"']);
    let open = usize::from(escaped);
    let Some(quote) = s[open..].chars().next().filter(|&c| c == '\'' || c == '"') else {
        return (0, token_len(s));
    };
    let start = open + 1;
    let body = &s[start..];
    // The quote closes on the run of backslashes before it. Unescaped, an
    // even run leaves it a real quote. Escaped, the run must be odd (the
    // escape of the quote itself), and the rest decodes to (run - 1) / 2
    // backslashes that must again be even: `\"` closes, but the `\\\"` of a
    // shell-escaped quote inside a JSON string does not.
    let closes = |run: usize| {
        if escaped {
            !run.is_multiple_of(2) && (run / 2).is_multiple_of(2)
        } else {
            run.is_multiple_of(2)
        }
    };
    let mut run = 0;
    let len = body
        .char_indices()
        .find_map(|(i, c)| {
            let close = c == quote && closes(run);
            run = if c == '\\' { run + 1 } else { 0 };
            close.then(|| if escaped { i - 1 } else { i })
        })
        .unwrap_or(body.len());
    (start, len)
}

/// Matches `Authorization: <type> <credential>` or
/// `Proxy-Authorization: <type> <credential>`, at the first header whose
/// scheme is `Bearer`, `Basic`, or `token`.
fn find_auth_header(input: &str) -> Option<CredentialMatch> {
    // ASCII lowercasing keeps byte offsets aligned with `input`.
    let lower = input.to_ascii_lowercase();
    lower
        .match_indices("authorization:")
        .find_map(|(header_start, header)| {
            let after_header = header_start + header.len();
            let rest = &input[after_header..];
            let rest_lower = &lower[after_header..];

            let scheme_start = rest.len() - rest.trim_start().len();
            let scheme_len = ["bearer", "basic", "token"]
                .into_iter()
                .find(|s| rest_lower[scheme_start..].starts_with(s))?
                .len();

            let after_scheme = scheme_start + scheme_len;
            let after_scheme_str = &rest[after_scheme..];
            let cred = after_scheme_str.trim_start();
            let (cred_offset, cred_len) = value_span(cred);
            if cred_len == 0 {
                return None;
            }
            let cred_skip = after_scheme_str.len() - cred.len() + cred_offset;
            let start = after_header + after_scheme + cred_skip;
            Some(CredentialMatch {
                start,
                end: start + cred_len,
            })
        })
}

/// Matches the value of a header inside free text, such as a shell line, whose name is a credential
/// attribute key ([`is_credential_attribute_key`]).
///
/// The name is the run of ASCII letters, digits, `-` and `_` before a `:`, with spaces or tabs
/// allowed before the `:`. The run must not follow a `:`, `/` or `@`, and the `:` must not open
/// `::` or `//`, so a log target (`minimald::auth: ...`), a URL's host and port and a URL's
/// userinfo are not headers. An `Authorization` scheme word stays readable ([`find_auth_header`]).
/// The value ends as [`value_bounds`] states.
fn find_credential_header(input: &str) -> Option<CredentialMatch> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    input.match_indices(':').find_map(|(colon, _)| {
        let after = &input[colon + 1..];
        if after.starts_with(':') || after.starts_with("//") {
            return None;
        }
        let before = input[..colon].trim_end_matches([' ', '\t']);
        let name_start = before
            .char_indices()
            .rev()
            .find(|&(_, c)| !is_name(c))
            .map_or(0, |(i, c)| i + c.len_utf8());
        let name = &before[name_start..];
        if name.is_empty()
            || before[..name_start].ends_with([':', '/', '@'])
            || !is_credential_attribute_key(name)
        {
            return None;
        }
        let gap = after.len() - after.trim_start_matches([' ', '\t']).len();
        let start = colon + 1 + gap;
        let start = start + scheme_len(&input[start..]);
        let (start, end) = value_bounds(input, name_start, start);
        (end > start).then_some(CredentialMatch { start, end })
    })
}

/// The byte range of the value that starts at `start` in free text, where `word_end` ends the name
/// the value belongs to (a key's `=`, a header's name).
///
/// A value that opens with its own quote runs to that quote's match ([`value_span`]). A value
/// inside a quoted string that is still open at the name ([`quoted_end`]) runs to the closing
/// quote, spaces and all: `-d 'password=two words'`. Any other value is one word, because a shell
/// splits a line at whitespace.
///
/// A JSON string counts as a quoted string, so a shell line that is one element of a JSON-encoded
/// argv loses everything after a sensitive `=` to the element's end.
fn value_bounds(input: &str, word_end: usize, start: usize) -> (usize, usize) {
    let rest = &input[start..];
    let opens_quote = rest.starts_with(['\'', '"'])
        || (rest.starts_with('\\') && rest[1..].starts_with(['\'', '"']));
    if !opens_quote && let Some(end) = quoted_end(input, word_end) {
        return (start, end.max(start));
    }
    let (offset, len) = value_span(rest);
    (start + offset, start + offset + len)
}

/// Length of an `Authorization` scheme word (`Bearer`, `Basic`, `token`, in
/// any case) and the spaces or tabs after it at the start of `s`, or 0 when
/// `s` does not start with one followed by a space or tab.
fn scheme_len(s: &str) -> usize {
    ["bearer", "basic", "token"]
        .into_iter()
        .find_map(|scheme| {
            let word = s.get(..scheme.len())?;
            let rest = &s[scheme.len()..];
            let gap = rest.len() - rest.trim_start_matches([' ', '\t']).len();
            (word.eq_ignore_ascii_case(scheme) && gap > 0).then_some(scheme.len() + gap)
        })
        .unwrap_or(0)
}

/// The end of the quoted string a header at `name_start` sits in, or `None` when no quote before
/// the name is still open at it. The string ends where [`value_span`] closes it, which is at or
/// before the value's start when the quoted header has no value.
fn quoted_end(input: &str, name_start: usize) -> Option<usize> {
    let word_start = input[..name_start]
        .char_indices()
        .rev()
        .find(|&(_, c)| c.is_whitespace())
        .map_or(0, |(i, c)| i + c.len_utf8());
    let quote = word_start + input[word_start..name_start].rfind(['\'', '"'])?;
    let open = if input[..quote].ends_with('\\') {
        quote - 1
    } else {
        quote
    };
    let (offset, len) = value_span(&input[open..]);
    let end = open + offset + len;
    (end > name_start).then_some(end)
}

/// Matches the userinfo of `scheme://user:password@host`.
///
/// Every `://` is tried, so a URL without userinfo does not hide a later one
/// that has it. The userinfo runs to the last `@` before the next whitespace
/// or quote, so a raw `@` or `/` inside the password cannot cut it short.
fn find_url_userinfo(input: &str) -> Option<CredentialMatch> {
    input.match_indices("://").find_map(|(idx, sep)| {
        let start = idx + sep.len();
        let word = &input[start..start + token_len(&input[start..])];
        let at = word.rfind('@')?;
        word[..at].contains(':').then_some(CredentialMatch {
            start,
            end: start + at,
        })
    })
}

/// Matches well-known token shapes: GitHub tokens, OpenAI keys, Slack tokens,
/// AWS access keys.
///
/// A prefix only counts at the start of a word (not preceded by an ASCII
/// alphanumeric), so `task-runner` is not mistaken for an `sk-` key.
fn find_known_token(input: &str) -> Option<CredentialMatch> {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "xoxa-",
        "xoxb-",
        "xoxp-",
    ];
    let at_word_start = |pos: usize| {
        input[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric())
    };

    let prefixed = PREFIXES.iter().filter_map(|prefix| {
        input.match_indices(prefix).find_map(|(pos, _)| {
            let len = token_len(&input[pos + prefix.len()..]);
            (at_word_start(pos) && len > 0).then_some(CredentialMatch {
                start: pos,
                end: pos + prefix.len() + len,
            })
        })
    });

    let aws = input.match_indices("AKIA").find_map(|(pos, _)| {
        let key = input.get(pos + 4..pos + 4 + 16)?;
        (at_word_start(pos)
            && key
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
        .then_some(CredentialMatch {
            start: pos,
            end: pos + 4 + 16,
        })
    });

    prefixed.chain(aws).min_by_key(|m| m.start)
}

/// Matches `key=value` where `key` trips [`is_sensitive_key`]. The value
/// ends as [`value_bounds`] states: inside a quoted string it runs to the
/// closing quote.
fn find_sensitive_key_value(input: &str) -> Option<CredentialMatch> {
    // The key is the run of non-whitespace immediately before `=`, so
    // `--token=value`, `token=value`, and `GITHUB_TOKEN=value` all match.
    input.match_indices('=').find_map(|(eq_idx, _)| {
        // The `=` inside an earlier `<redacted:len=N>` placeholder is not a
        // pair: matching it would re-redact the length and break idempotence.
        if input[..eq_idx].ends_with("<redacted:len") {
            return None;
        }
        // The key starts after the whole whitespace character, which can be
        // more than one byte (U+00A0, U+3000).
        let key_start = input[..eq_idx]
            .char_indices()
            .rev()
            .find(|&(_, c)| c.is_whitespace())
            .map_or(0, |(i, c)| i + c.len_utf8());
        if !is_sensitive_key(&input[key_start..eq_idx]) {
            return None;
        }
        let (start, end) = value_bounds(input, eq_idx, eq_idx + 1);
        (end > start).then_some(CredentialMatch { start, end })
    })
}

/// Matches the value after a long flag whose name trips
/// [`is_sensitive_key`], given as a separate word: `--password hunter2`, or
/// `"--token","ghp_x"` in a JSON-encoded argv.
///
/// Short flags (`-p`) are not matched: a single letter names nothing, and
/// `-p` is as often a port or a package as a password.
fn find_sensitive_flag_value(input: &str) -> Option<CredentialMatch> {
    let is_sep = |c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ',' | '[' | ']');
    let mut words = input
        .match_indices(|c: char| !is_sep(c))
        .map(|(i, _)| i)
        .filter(|&i| i == 0 || input[..i].ends_with(is_sep))
        .map(|i| {
            let len = input[i..].find(is_sep).unwrap_or(input.len() - i);
            (i, &input[i..i + len])
        })
        .peekable();
    while let Some((_, word)) = words.next() {
        if !word.starts_with("--") || word.contains('=') || !is_sensitive_key(word) {
            continue;
        }
        if let Some(&(start, value)) = words.peek()
            && !value.starts_with('-')
        {
            return Some(CredentialMatch {
                start,
                end: start + value.len(),
            });
        }
    }
    None
}

/// Scrubs an argv whose element boundaries are known, one element at a time, so the result has the
/// length of `argv`.
///
/// The element after a sensitive flag is masked whole. An assignment or a header under a sensitive
/// name keeps its name and loses its whole value. Any other element goes through [`scrub_secrets`].
/// Scrubbing twice equals scrubbing once. A bundle masks an argv with [`mask_argv`] instead.
#[must_use]
pub fn scrub_argv<S: AsRef<str>>(argv: &[S]) -> Vec<Cow<'_, str>> {
    let mut after_sensitive_flag = false;
    argv.iter()
        .map(|arg| {
            let arg: &str = arg.as_ref();
            let clean = scrub_argv_element(after_sensitive_flag, arg);
            after_sensitive_flag = is_sensitive_flag(arg);
            clean
        })
        .collect()
}

/// Scrubs one true argv element. `after_sensitive_flag` says the element before it is a [sensitive
/// flag](is_sensitive_flag).
///
/// - After a sensitive flag, the whole element is masked, unless it is a long flag itself.
/// - An assignment under a sensitive name (`-password=two words`, `db.password=x`) keeps its name
///   and has its whole value masked, spaces included. The name before the `=` holds no whitespace,
///   `:`, `/` or `@`, so a URL, a path, a header or a shell line is not an assignment.
/// - A header under a credential name ([`is_credential_attribute_key`]) keeps its name, its `:` and
///   one space, and has the rest masked as one value. The name holds no whitespace, `=`, `/` or
///   `@`, so a URL (`https://...`) or a drive path (`C:\x`) is not a header.
/// - A header given as the value of a flag (`--header=X-Api-Key: v`) keeps the flag, its `=` and
///   the header's name. An assignment under a sensitive flag name (`--token=a:b`) stays an
///   assignment.
/// - Any other element goes to [`scrub_secrets`] whole.
///
/// The name an assignment or header keeps also goes to [`scrub_secrets`]. A value that is already a
/// redaction placeholder is left as it is.
fn scrub_argv_element(after_sensitive_flag: bool, arg: &str) -> Cow<'_, str> {
    if after_sensitive_flag && !is_long_flag(arg) && !is_redaction_placeholder(arg) {
        return Cow::Owned(placeholder(arg));
    }
    match scrub_sensitive_assignment(arg).or_else(|| scrub_sensitive_header(arg)) {
        Some(clean) => Cow::Owned(clean),
        None => scrub_secrets(arg),
    }
}

/// True for an argv element that is a flag with no value of its own whose
/// name is a sensitive key: `--token`, `--api-key`, and the one-dash form Go
/// tools use, `-token`. Not `--token=x`, which is an assignment. A name with
/// whitespace, `:`, `/` or `@` is no flag.
fn is_sensitive_flag(arg: &str) -> bool {
    arg.strip_prefix("--")
        .or_else(|| arg.strip_prefix('-'))
        .is_some_and(|name| {
            !name.is_empty() && !name.contains('=') && is_argv_name(name) && is_sensitive_key(name)
        })
}

fn is_long_flag(arg: &str) -> bool {
    arg.strip_prefix("--")
        .is_some_and(|name| name.starts_with(|c: char| c.is_ascii_alphanumeric()))
}

/// True when `name` holds none of the separators of a URL, a path or a
/// header (whitespace, `:`, `/`, `@`), so it can name a flag or a variable.
fn is_argv_name(name: &str) -> bool {
    !name.contains(|c: char| c.is_whitespace() || matches!(c, ':' | '/' | '@'))
}

/// True when `s` is exactly a placeholder [`redaction_placeholder`] writes
/// for a string: `<redacted:len=N>`.
fn is_redaction_placeholder(s: &str) -> bool {
    s.strip_prefix("<redacted:len=")
        .and_then(|rest| rest.strip_suffix('>'))
        .is_some_and(|len| !len.is_empty() && len.bytes().all(|b| b.is_ascii_digit()))
}

/// `name=<redacted:len=N>` when `arg` is an assignment under a sensitive
/// name, as [`scrub_argv_element`] states the rule, with `name` scrubbed by
/// [`scrub_secrets`]; `None` otherwise.
fn scrub_sensitive_assignment(arg: &str) -> Option<String> {
    for (at, _) in arg.match_indices('=') {
        let (name, rest) = arg.split_at(at);
        if !is_argv_name(name) {
            // Every longer name holds the same separator.
            return None;
        }
        if !is_sensitive_key(name) {
            continue;
        }
        let value = rest.strip_prefix('=').unwrap_or(rest);
        if value.is_empty() || is_redaction_placeholder(value) {
            return None;
        }
        // The name is kept, so it is scrubbed as any other text is: a known
        // token before the sensitive key (`--set=note=<token>,db.password`)
        // is masked. No shorter name ending at an `=` is sensitive, so this
        // finds no key-value pair in it and the value mask stays the only one.
        let name = scrub_secrets(name);
        return Some(format!("{name}=<redacted:len={}>", original_len(value)));
    }
    None
}

/// `Name: <redacted:len=N>` when `arg` is a header under a sensitive name,
/// and `--flag=Name: <redacted:len=N>` when it is such a header given as the
/// value of a flag, as [`scrub_argv_element`] states the rule; `None`
/// otherwise. The flag and its `=` are kept as they are.
fn scrub_sensitive_header(arg: &str) -> Option<String> {
    if arg.starts_with('-')
        && let Some((flag, header)) = arg.split_once('=')
        && is_argv_name(flag)
    {
        return scrub_header(header).map(|clean| format!("{flag}={clean}"));
    }
    scrub_header(arg)
}

/// `Name: <redacted:len=N>` when `header` is a header under a sensitive
/// name, with `Name` scrubbed by [`scrub_secrets`] and the one space after
/// the `:` kept when there is one; `None` otherwise.
fn scrub_header(header: &str) -> Option<String> {
    let (name, rest) = header.split_once(':')?;
    if name.is_empty()
        || name.contains('=')
        || !is_argv_name(name)
        || !is_credential_attribute_key(name)
    {
        return None;
    }
    let (gap, value) = match rest.strip_prefix(' ') {
        Some(value) => (" ", value),
        None => ("", rest),
    };
    if value.is_empty() || is_redaction_placeholder(value) {
        return None;
    }
    let name = scrub_secrets(name);
    Some(format!(
        "{name}:{gap}<redacted:len={}>",
        original_len(value)
    ))
}

/// The length a mask over `text` records: its byte length, with each
/// redaction placeholder inside it counted as the length that placeholder
/// records. A value masked in two steps, part of it first and then the whole
/// (a log line scrubbed as a line and then element by element), records the
/// length it had.
fn original_len(text: &str) -> usize {
    const OPEN: &str = "<redacted:len=";
    let mut len: usize = 0;
    let mut rest = text;
    while let Some(at) = rest.find(OPEN) {
        len = len.saturating_add(at);
        let after = &rest[at + OPEN.len()..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        match (
            after[digits..].starts_with('>'),
            after[..digits].parse::<usize>(),
        ) {
            (true, Ok(recorded)) => {
                len = len.saturating_add(recorded);
                rest = &after[digits + 1..];
            }
            _ => {
                len = len.saturating_add(OPEN.len());
                rest = after;
            }
        }
    }
    len.saturating_add(rest.len())
}

/// `<redacted:len=N>` for `text`, N the length [`original_len`] records.
/// Masking a placeholder gives the same placeholder, so a mask applied twice
/// equals one applied once.
fn placeholder(text: &str) -> String {
    format!("<redacted:len={}>", original_len(text))
}

/// The words [`mask_argv`] keeps as a value, matched exactly and case-sensitively: seven public
/// answers, so one tells under 3 bits.
const KEPT_VALUE_WORDS: &[&str] = &["-", "true", "false", "yes", "no", "on", "off"];

/// The most ASCII digits an integer [`mask_argv`] keeps as a value may have, after an optional
/// leading `-`. Leading zeros count as written (`007`, `-01`), so the kept strings are 2,220 in all
/// and one tells under 12 bits.
const KEPT_INTEGER_DIGITS_MAX: usize = 3;

/// The most bytes a long flag name [`mask_argv`] keeps may have after its `--`:
/// `--[a-z0-9][a-z0-9-]{0,31}`.
const FLAG_NAME_LEN_MAX: usize = 32;

/// The element after which [`mask_argv`] reads every element as a value.
const END_OF_FLAGS: &str = "--";

/// Masks an argv whose element boundaries are known, keeping only provably harmless shapes.
///
/// It is default-deny: the command (after the free-text scrub), a lowercase long flag name, a short
/// flag `-X`, `--`, an integer of up to 3 digits and a few words (`true`, `no`, `-`) are kept, and
/// everything else becomes `<redacted:len=N>`. The result has as many elements as `argv`, and
/// masking it again changes nothing.
///
/// Two kept positions are not small sets and stay residual risk: a secret typed as a lowercase flag
/// name, and a secret typed as the command. A value that opens with `-` and a letter shows that
/// letter, as the short flag it may be.
#[must_use]
pub fn mask_argv<S: AsRef<str>>(argv: &[S]) -> Vec<Cow<'_, str>> {
    let mut after_end_of_flags = false;
    argv.iter()
        .enumerate()
        .map(|(i, arg)| {
            let arg: &str = arg.as_ref();
            if i == 0 {
                scrub_secrets(arg)
            } else if after_end_of_flags {
                mask_value(arg)
            } else if arg == END_OF_FLAGS {
                after_end_of_flags = true;
                Cow::Borrowed(arg)
            } else {
                mask_flag_or_value(arg)
            }
        })
        .collect()
}

fn mask_flag_or_value(arg: &str) -> Cow<'_, str> {
    if is_kept_value(arg) {
        return Cow::Borrowed(arg);
    }
    if let Some(flag) = arg.strip_prefix("--") {
        let (name, value) = match flag.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (flag, None),
        };
        if !is_kept_long_flag(name) {
            return Cow::Owned(placeholder(arg));
        }
        return match value.map(mask_value) {
            None | Some(Cow::Borrowed(_)) => Cow::Borrowed(arg),
            Some(Cow::Owned(masked)) => Cow::Owned(format!("--{name}={masked}")),
        };
    }
    let bytes = arg.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'-' && bytes[1].is_ascii_alphabetic() {
        // Bytes 0 and 1 are ASCII, so 2 is a character boundary.
        let (flag, rest) = arg.split_at(2);
        if rest.is_empty() {
            return Cow::Borrowed(arg);
        }
        return Cow::Owned(format!("{flag}{}", placeholder(rest)));
    }
    mask_value(arg)
}

fn mask_value(value: &str) -> Cow<'_, str> {
    if is_kept_value(value) {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(placeholder(value))
    }
}

/// True for a value [`mask_argv`] keeps: exactly one of [`KEPT_VALUE_WORDS`], or an integer of 1 to
/// [`KEPT_INTEGER_DIGITS_MAX`] ASCII digits with an optional leading `-`. `+7`, `1e3`, full-width
/// digits, `True` and `ON` are not kept.
fn is_kept_value(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    KEPT_VALUE_WORDS.contains(&value)
        || ((1..=KEPT_INTEGER_DIGITS_MAX).contains(&digits.len())
            && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// True for the name of a long flag [`mask_argv`] keeps, the text after its `--`: 1 to
/// [`FLAG_NAME_LEN_MAX`] bytes of ASCII lowercase letters, digits and `-`, opening with a letter or
/// a digit, that the free-text scrub leaves unchanged, so a name that is a known token (`sk-...`,
/// `xoxb-...`) is masked.
fn is_kept_long_flag(name: &str) -> bool {
    let lower_or_digit = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    match name.as_bytes().split_first() {
        Some((&first, rest)) => {
            name.len() <= FLAG_NAME_LEN_MAX
                && lower_or_digit(first)
                && rest.iter().all(|&b| lower_or_digit(b) || b == b'-')
                && matches!(scrub_secrets(name), Cow::Borrowed(_))
        }
        None => false,
    }
}

/// The scheme of the requests the daemon's exec record names
/// ([`mask_exec_command`]).
const EXEC_SCHEME: &str = "min://";

/// The payload marker of a task run that owns its box, kept in a masked
/// exec record.
const TASK_RUN_OWNS_BOX: &str = "--owns-box ";

/// The modes an exec request names, kept in a masked exec record.
const EXEC_MODES: &[&str] = &["attached", "tty", "detached"];

/// The field the daemon's exec record carries its command in: a member of its `exec request` log
/// record (and of every record its `exec` span encloses, span fields being hoisted), and an
/// attribute of the span in the telemetry spool.
const EXEC_COMMAND_FIELD: &str = "command";

/// Masks the command of the daemon's exec record for a bundle by the argv rule.
///
/// The request is parsed back to its argv in the forms the daemon logs, a port of the wire format
/// `minimald-rpc` defines. This crate does not depend on that crate, and a test in `minimald` holds
/// the two together. Any other form, a payload that does not parse and a command outside the
/// `min://` scheme are masked whole. Masking twice equals masking once.
#[must_use]
pub fn mask_exec_command(command: &str) -> Cow<'_, str> {
    let masked = masked_exec_command(command);
    if masked == command {
        Cow::Borrowed(command)
    } else {
        Cow::Owned(masked)
    }
}

/// [`mask_exec_command`]'s result, always allocated.
fn masked_exec_command(command: &str) -> String {
    let Some(rest) = command.strip_prefix(EXEC_SCHEME) else {
        return placeholder(command);
    };
    let (tag, payload) = rest.split_once(' ').unwrap_or((rest, ""));
    let masked = match tag {
        "argv" => mask_json_argv(payload),
        "exec" => mask_exec_spec(payload),
        "task/run" => Some(mask_task_run(payload)),
        "exec/attach" | "exec/output" | "exec/wait" => {
            is_uuid_shaped(payload).then(|| payload.to_owned())
        }
        "shell" | "package/build" | "check" => None,
        _ => return placeholder(command),
    };
    if payload.is_empty() {
        return command.to_owned();
    }
    let masked = masked.unwrap_or_else(|| placeholder(payload));
    format!("{EXEC_SCHEME}{tag} {masked}")
}

/// A JSON list of strings masked by [`mask_argv`] and encoded again; `None`
/// when `payload` is no such list.
fn mask_json_argv(payload: &str) -> Option<String> {
    let words: Vec<String> = serde_json_lenient::from_str(payload).ok()?;
    serde_json_lenient::to_string(&mask_argv(&words)).ok()
}

/// The payload of `min://exec` masked as [`mask_exec_command`] states;
/// `None` when it is not an object of the members it names.
fn mask_exec_spec(payload: &str) -> Option<String> {
    let Value::Object(spec) = serde_json_lenient::from_str::<Value>(payload).ok()? else {
        return None;
    };
    let mut masked = serde_json_lenient::Map::new();
    for (key, value) in spec {
        let value = match (key.as_str(), value) {
            ("argv", Value::Array(items)) => {
                let words = items
                    .into_iter()
                    .map(|item| match item {
                        Value::String(word) => Some(word),
                        _ => None,
                    })
                    .collect::<Option<Vec<String>>>()?;
                Value::Array(
                    mask_argv(&words)
                        .into_iter()
                        .map(|word| Value::String(word.into_owned()))
                        .collect(),
                )
            }
            ("mode", Value::String(mode)) if EXEC_MODES.contains(&mode.as_str()) => {
                Value::String(mode)
            }
            ("timeout_secs", Value::Number(secs)) => {
                let text = secs.to_string();
                if is_kept_value(&text) {
                    Value::Number(secs)
                } else {
                    Value::String(placeholder(&text))
                }
            }
            ("timeout_secs", Value::String(secs)) => Value::String(mask_value(&secs).into_owned()),
            _ => return None,
        };
        masked.insert(key, value);
    }
    serde_json_lenient::to_string(&Value::Object(masked)).ok()
}

/// The payload of `min://task/run` masked as [`mask_exec_command`] states.
fn mask_task_run(payload: &str) -> String {
    let (marker, task) = match payload.strip_prefix(TASK_RUN_OWNS_BOX) {
        Some(task) => (TASK_RUN_OWNS_BOX, task),
        None => ("", payload),
    };
    let masked = if task.starts_with('[') {
        mask_framed_task_run(task).unwrap_or_else(|| placeholder(task))
    } else if task.chars().any(char::is_whitespace) {
        // A bare payload is one task name. One with a space in it is a
        // command line whose boundaries are not known, so none of it is kept.
        placeholder(task)
    } else {
        scrub_secrets(task).into_owned()
    };
    format!("{marker}{masked}")
}

/// A framed task run, `[task, args]` or `[task, args, cwd]`, masked as the
/// argv `[task, args...]` with the cwd judged as a value; `None` when
/// `framed` is neither.
fn mask_framed_task_run(framed: &str) -> Option<String> {
    let Value::Array(items) = serde_json_lenient::from_str::<Value>(framed).ok()? else {
        return None;
    };
    let mut items = items.into_iter();
    let (Some(Value::String(task)), Some(Value::Array(args))) = (items.next(), items.next()) else {
        return None;
    };
    let cwd = match items.next() {
        None => None,
        Some(Value::String(cwd)) => Some(cwd),
        Some(_) => return None,
    };
    if items.next().is_some() {
        return None;
    }
    let mut argv = vec![task];
    for arg in args {
        let Value::String(arg) = arg else {
            return None;
        };
        argv.push(arg);
    }
    let masked: Vec<String> = mask_argv(&argv).into_iter().map(Cow::into_owned).collect();
    let (task, args) = masked.split_first()?;
    match cwd {
        None => serde_json_lenient::to_string(&(task, args)).ok(),
        Some(cwd) => serde_json_lenient::to_string(&(task, args, mask_value(&cwd))).ok(),
    }
}

/// True for the hyphenated spelling of a UUID: 36 ASCII characters, hex
/// digits with `-` at 8, 13, 18 and 23. An exec id has it.
fn is_uuid_shaped(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Masks the daemon's exec record in one daemon log line: a JSON record's string members named
/// `command`, wherever they sit.
///
/// A line that is not JSON, or holds no such member, is returned as it is and stays free text for
/// [`scrub_secrets`].
#[must_use]
pub fn mask_exec_record_line(line: &str) -> Cow<'_, str> {
    if !line.contains(EXEC_COMMAND_FIELD) {
        return Cow::Borrowed(line);
    }
    let Ok(mut json) = serde_json_lenient::from_str::<Value>(line) else {
        return Cow::Borrowed(line);
    };
    if !mask_exec_command_fields(&mut json) {
        return Cow::Borrowed(line);
    }
    match serde_json_lenient::to_string(&json) {
        Ok(masked) => Cow::Owned(masked),
        Err(_) => Cow::Owned(format!(
            "<log line withheld: not re-encodable, len={}>",
            line.len()
        )),
    }
}

/// Masks, anywhere in `value`, the daemon's exec record by
/// [`mask_exec_command`]: a string member named [`EXEC_COMMAND_FIELD`] (a
/// log record) and the string value of an OTLP attribute under that key
/// (`{"key": "command", "value": {"stringValue": ...}}`, a spool line).
/// Returns whether anything changed.
fn mask_exec_command_fields(value: &mut Value) -> bool {
    match value {
        Value::Object(map) => {
            let attribute = map.get("key").and_then(Value::as_str) == Some(EXEC_COMMAND_FIELD);
            let mut changed = false;
            for (key, child) in map.iter_mut() {
                changed |= if key == EXEC_COMMAND_FIELD && child.is_string() {
                    mask_exec_command_string(child)
                } else if attribute && key == "value" {
                    child
                        .get_mut("stringValue")
                        .is_some_and(mask_exec_command_string)
                } else {
                    mask_exec_command_fields(child)
                };
            }
            changed
        }
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |acc, item| mask_exec_command_fields(item) | acc),
        _ => false,
    }
}

/// Masks `value`, when it is a string, by [`mask_exec_command`]. Returns
/// whether it changed.
fn mask_exec_command_string(value: &mut Value) -> bool {
    let Value::String(text) = value else {
        return false;
    };
    match mask_exec_command(text) {
        Cow::Owned(masked) => {
            *text = masked;
            true
        }
        Cow::Borrowed(_) => false,
    }
}

/// The OTLP exporter header variables, plain and `MINIMAL_`-prefixed, base
/// and per signal. Their values are credentials: an ingest
/// key, a bearer token.
pub const EXPORTER_HEADER_VARS: &[&str] = &[
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
    "MINIMAL_OTEL_EXPORTER_OTLP_HEADERS",
    "MINIMAL_OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    "MINIMAL_OTEL_EXPORTER_OTLP_LOGS_HEADERS",
];

/// The shortest header value [`scrub_spool_line`] replaces wherever it
/// appears. A shorter value is no credential, and replacing every `1` or
/// `on` in a spool line would make the line unreadable. A header value
/// shorter than this is not value-matched at all: it relies on the
/// attribute-name rule ([`is_credential_attribute_key`]) and the free-text
/// scrub ([`scrub_secrets`]).
pub const HEADER_VALUE_MIN: usize = 8;

/// Every exporter header value that `var` gives for the names in [`EXPORTER_HEADER_VARS`] (each
/// `name=value[,name=value...]`), as written and percent-decoded, plus each whitespace-separated
/// part of the decoded value, each at least [`HEADER_VALUE_MIN`] bytes long, longest first so a
/// value that contains another is replaced whole.
///
/// The parts cover the bare `<token>` of `Bearer%20<token>`, which a record can hold without its
/// scheme word.
pub fn exporter_header_values(var: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in EXPORTER_HEADER_VARS {
        let Some(raw) = var(name) else { continue };
        for pair in raw.split(',') {
            let Some((_, value)) = pair.split_once('=') else {
                continue;
            };
            let value = value.trim();
            let decoded = percent_decode(value);
            out.extend(decoded.split_whitespace().map(str::to_owned));
            out.push(value.to_owned());
            out.push(decoded);
        }
    }
    order_header_values(out)
}

/// `values` without the ones shorter than [`HEADER_VALUE_MIN`], without
/// duplicates, longest first (ties in byte order).
fn order_header_values(mut values: Vec<String>) -> Vec<String> {
    values.retain(|v| v.len() >= HEADER_VALUE_MIN);
    values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    values.dedup();
    values
}

/// The header values to scrub from one spool file: `base`, plus the exporter header values of the
/// process that wrote the file when it is still running and its environment can be read.
///
/// The writer's pid comes from the file name (`<service>-<pid>-<start_ms>[-<n>].jsonl`). The
/// environment is read from `/proc/<pid>/environ` on Linux and `sysctl(KERN_PROCARGS2)` on macOS,
/// for a process of the same user. A reused pid only adds values to replace. Otherwise the set is
/// `base` and the key-name rule in [`scrub_spool_line`] is what stands.
#[must_use]
pub fn spool_file_header_values(file_name: &str, base: &[String]) -> Vec<String> {
    let mut out = base.to_vec();
    if let Some(pid) = spool_file_pid(file_name) {
        out.extend(process_exporter_header_values(pid));
    }
    order_header_values(out)
}

/// The pid in a spool file name (`<service>-<pid>-<start_ms>[-<n>].jsonl`):
/// the digits after the first `-<digit>`, up to the next `-`.
fn spool_file_pid(name: &str) -> Option<u32> {
    let stem = name.strip_suffix(".jsonl")?;
    let bytes = stem.as_bytes();
    let at = bytes
        .windows(2)
        .position(|w| matches!(w, [b'-', d] if d.is_ascii_digit()))?;
    let rest = stem.get(at + 1..)?;
    let (pid, _) = rest.split_once('-')?;
    pid.parse().ok()
}

/// The exporter header values in the environment process `pid` started with
/// (`/proc/<pid>/environ`), empty when it cannot be read.
#[cfg(target_os = "linux")]
fn process_exporter_header_values(pid: u32) -> Vec<String> {
    let Ok(environ) = std::fs::read(format!("/proc/{pid}/environ")) else {
        return Vec::new();
    };
    environ_exporter_header_values(environ.split(|b| *b == 0))
}

/// The exporter header values in the environment process `pid` started with
/// (`sysctl(KERN_PROCARGS2)`, which the kernel answers for a process of the same user), empty when
/// it cannot be read. The kernel withholds the environment of Apple's platform binaries (`/bin/sh`,
/// `/bin/sleep`; only their arguments come back), which are no telemetry producers. Minimal's own
/// binaries, ad hoc or hardened-runtime signed, show theirs.
#[cfg(target_os = "macos")]
fn process_exporter_header_values(pid: u32) -> Vec<String> {
    let Some(args) = procargs2(pid) else {
        return Vec::new();
    };
    environ_exporter_header_values(procargs2_environ(&args))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_exporter_header_values(_pid: u32) -> Vec<String> {
    Vec::new()
}

/// The exporter header values in a process environment given as its
/// `KEY=value` entries (NUL-separated in `/proc/<pid>/environ` and in
/// `KERN_PROCARGS2`); an entry that is not UTF-8 or has no `=` is skipped.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn environ_exporter_header_values<'a>(entries: impl Iterator<Item = &'a [u8]>) -> Vec<String> {
    let vars: Vec<(String, String)> = entries
        .filter_map(|kv| {
            let kv = std::str::from_utf8(kv).ok()?;
            let (k, v) = kv.split_once('=')?;
            Some((k.to_owned(), v.to_owned()))
        })
        .collect();
    exporter_header_values(|name| {
        vars.iter()
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| v.clone())
    })
}

/// Process `pid`'s `KERN_PROCARGS2` block, `None` when the kernel refuses
/// it (another user's process, one that has exited, a restricted one).
#[cfg(target_os = "macos")]
fn procargs2(pid: u32) -> Option<Vec<u8>> {
    let pid = libc::c_int::try_from(pid).ok()?;
    let mut argmax: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
    // SAFETY: `mib` names the two-level integer sysctl `kern.argmax`, and
    // `argmax`/`size` describe a writable `c_int` the kernel fills in.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            2,
            (&raw mut argmax).cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let mut buf = vec![0u8; usize::try_from(argmax).ok().filter(|n| *n > 0)?];
    let mut size = buf.len();
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    // SAFETY: `buf` is writable for `size` bytes; the kernel writes at most
    // that many and stores the length it wrote back into `size`.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(size);
    Some(buf)
}

/// The environment entries of a `KERN_PROCARGS2` block: a native-endian
/// `int` argc, the executable path, NUL padding, `argc` NUL-terminated
/// arguments, then the `KEY=value` environment strings up to the first
/// empty one (the `apple[]` strings after it are not environment). A short
/// or malformed block yields what it holds before the fault, never a panic.
/// An empty first argument is taken for padding, and the first environment
/// entry is then consumed as an argument: a value missed, never a wrong one.
#[cfg(any(target_os = "macos", test))]
fn procargs2_environ(buf: &[u8]) -> impl Iterator<Item = &[u8]> {
    let argc = buf
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(i32::from_ne_bytes)
        .and_then(|n| usize::try_from(n).ok());
    let rest = argc.and(buf.get(4..)).unwrap_or_default();
    let mut strings = rest.split(|b| *b == 0);
    strings.next();
    let mut strings = strings.skip_while(|s| s.is_empty());
    for _ in 0..argc.unwrap_or(0) {
        strings.next();
    }
    strings.take_while(|s| !s.is_empty())
}

/// `s` with each `%XX` escape decoded; an escape that is not two hex digits
/// stays as written, and bytes that do not decode to UTF-8 are replaced.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b, hex) {
            (b'%', Some(decoded)) => {
                out.push(decoded);
                i += 3;
            }
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Makes one spool line safe to bundle, before the free-text [`scrub_secrets`] runs over it.
///
/// Each of `header_values` is replaced wherever it appears. The line is read as OTLP/JSON, and the
/// value of an attribute whose key trips [`is_credential_attribute_key`] is replaced, because free
/// text cannot see a value that sits apart from its name. The `command` attribute of the daemon's
/// `exec` span is masked by [`mask_exec_command`]. A line that is not JSON, such as a torn write,
/// is withheld whole.
pub fn scrub_spool_line<'a>(line: &'a str, header_values: &[String]) -> Cow<'a, str> {
    if line.trim().is_empty() {
        return Cow::Borrowed(line);
    }
    // Replace header values inside the parsed strings, not in the raw text: raw replacement turns
    // a bare JSON number equal to an all-digit value (`{"intValue":12345678}`) into invalid JSON.
    // Parsed strings are unescaped, so a value with `"` or `\` is found in the one form it has
    // here.
    let Ok(mut json) = serde_json_lenient::from_str::<Value>(line) else {
        return Cow::Owned(format!(
            "<spool line withheld: not JSON, len={}>",
            line.len()
        ));
    };
    let mut changed = replace_in_strings(&mut json, header_values);
    changed |= redact_otlp_attributes(&mut json);
    changed |= mask_exec_command_fields(&mut json);
    if !changed {
        return Cow::Borrowed(line);
    }
    match serde_json_lenient::to_string(&json) {
        Ok(s) => Cow::Owned(s),
        Err(_) => Cow::Owned(format!(
            "<spool line withheld: not re-encodable, len={}>",
            line.len()
        )),
    }
}

/// Replaces every occurrence of each of `values` inside the strings of
/// `value` (keys are names, never values) with `<redacted:len=N>`. Returns
/// whether anything changed.
fn replace_in_strings(value: &mut Value, values: &[String]) -> bool {
    match value {
        Value::String(s) => {
            let mut changed = false;
            for v in values.iter().filter(|v| !v.is_empty()) {
                if s.contains(v.as_str()) {
                    *s = s.replace(v.as_str(), &format!("<redacted:len={}>", v.len()));
                    changed = true;
                }
            }
            changed
        }
        Value::Array(items) => {
            let mut changed = false;
            for x in items {
                changed |= replace_in_strings(x, values);
            }
            changed
        }
        Value::Object(map) => {
            let mut changed = false;
            for x in map.values_mut() {
                changed |= replace_in_strings(x, values);
            }
            changed
        }
        _ => false,
    }
}

/// Key-name parts that mark an attribute as a request header or a header
/// list, matched case-insensitively, beyond [`is_sensitive_key`]'s: any
/// header (OTel's `http.request.header.<name>`, a recorded `headers` list),
/// a cookie, and the ingest-key header names collectors use that carry no
/// sensitive word (`x-honeycomb-team`).
const HEADER_KEY_PARTS: &[&str] = &["header", "cookie", "honeycomb-team"];

/// Whether an OTLP attribute named `key` holds a credential-shaped value:
/// [`is_sensitive_key`], or a header-like name ([`HEADER_KEY_PARTS`]). The
/// spool scrub masks these whatever the bundling process's environment says,
/// so a header a producer was started with is masked by its name even when
/// its value is unknown here.
#[must_use]
pub fn is_credential_attribute_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    is_sensitive_key(key) || HEADER_KEY_PARTS.iter().any(|p| lower.contains(p))
}

/// Replaces, anywhere in `value`, the `value` of an OTLP attribute whose
/// `key` trips [`is_credential_attribute_key`]. Returns whether anything
/// changed.
fn redact_otlp_attributes(value: &mut Value) -> bool {
    match value {
        Value::Object(map) => {
            let sensitive = map
                .get("key")
                .and_then(Value::as_str)
                .is_some_and(is_credential_attribute_key);
            let mut changed = false;
            if sensitive && let Some(v) = map.get_mut("value") {
                let placeholder = redaction_placeholder(v);
                if *v != serde_json_lenient::json!({ "stringValue": placeholder }) {
                    *v = serde_json_lenient::json!({ "stringValue": placeholder });
                    changed = true;
                }
            }
            for (k, v) in map.iter_mut() {
                if !(sensitive && k == "value") {
                    changed |= redact_otlp_attributes(v);
                }
            }
            changed
        }
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |acc, v| redact_otlp_attributes(v) | acc),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json_lenient::json;

    #[test]
    fn an_all_digit_header_value_does_not_corrupt_a_json_number() {
        let values = vec!["12345678".to_owned()];
        let plain = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"s","attributes":[{"key":"n","value":{"intValue":12345678}}]}]}]}]}"#;
        assert_eq!(scrub_spool_line(plain, &values), plain);
        let leaked = r#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"key 12345678 sent"}}]}]}]}"#;
        let out = scrub_spool_line(leaked, &values);
        assert!(!out.contains("12345678"), "{out}");
        assert!(out.contains("<redacted:len=8>"), "{out}");
    }

    #[test]
    fn a_header_value_with_a_quote_or_backslash_is_replaced_in_its_json_form() {
        let value = r#"tok"en\x"#.to_owned();
        let line = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"name":"s","attributes":[{{"key":"note","value":{{"stringValue":{}}}}}]}}]}}]}}]}}"#,
            serde_json_lenient::to_string(&value).unwrap()
        );
        let out = scrub_spool_line(&line, std::slice::from_ref(&value));
        assert!(!out.contains(r#"tok\"en"#), "escaped value survived: {out}");
        assert!(!out.contains("tok"), "value survived: {out}");
        assert!(out.contains("<redacted:len="), "no placeholder: {out}");
    }

    #[test]
    fn a_spool_line_loses_header_values_and_secret_attributes() {
        let headers = exporter_header_values(|name| {
            (name == "MINIMAL_OTEL_EXPORTER_OTLP_HEADERS")
                .then(|| "x-honeycomb-team=hcaik_s3cr3tINGEST,x-short=1".to_owned())
        });
        assert_eq!(headers, vec!["hcaik_s3cr3tINGEST".to_owned()]);
        let bearer = exporter_header_values(|name| {
            (name == "OTEL_EXPORTER_OTLP_HEADERS")
                .then(|| "authorization=Bearer%20bareTOKEN12345".to_owned())
        });
        let line = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"s","attributes":[{"key":"note","value":{"stringValue":"got bareTOKEN12345 back"}}]}]}]}]}"#;
        let out = scrub_spool_line(line, &bearer);
        assert!(
            !out.contains("bareTOKEN12345"),
            "bare token survived: {out}"
        );
        let line = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"s","attributes":[{"key":"http.request.header.x-honeycomb-team","value":{"arrayValue":{"values":[{"stringValue":"unknownKEY777"}]}}},{"key":"otel.headers","value":{"stringValue":"x-team=unknownKEY888"}},{"key":"x-honeycomb-team","value":{"stringValue":"unknownKEY999"}}]}]}]}]}"#;
        let out = scrub_spool_line(line, &[]);
        for v in ["unknownKEY777", "unknownKEY888", "unknownKEY999"] {
            assert!(!out.contains(v), "a header-like attribute kept {v}: {out}");
        }
        let line = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"cmd","attributes":[{"key":"note","value":{"stringValue":"hcaik_s3cr3tINGEST"}},{"key":"db.api_token","value":{"stringValue":"plainwords"}},{"key":"cmd.name","value":{"stringValue":"build"}}]}]}]}]}"#;
        let out = scrub_spool_line(line, &headers);
        assert!(!out.contains("hcaik_s3cr3tINGEST"), "{out}");
        assert!(!out.contains("plainwords"), "{out}");
        assert!(out.contains("\"build\""), "harmless values stay: {out}");
        assert!(out.contains("db.api_token"), "the name stays: {out}");
        let torn = r#"Value":"plainwords"}]}"#;
        assert!(!scrub_spool_line(torn, &headers).contains("plainwords"));
        assert_eq!(scrub_spool_line(r#"{"a":1}"#, &headers), r#"{"a":1}"#);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_live_producers_headers_are_scrubbed_from_its_spool_file() {
        // On macOS the producer must not be an Apple platform binary, whose environment the kernel
        // withholds, so this test binary stands in.
        #[cfg(target_os = "linux")]
        let mut producer = std::process::Command::new("sleep");
        #[cfg(target_os = "linux")]
        producer.arg("30");
        #[cfg(target_os = "macos")]
        let mut producer = std::process::Command::new(std::env::current_exe().unwrap());
        #[cfg(target_os = "macos")]
        producer
            .args(["--exact", "redact::tests::producer_stand_in", "--ignored"])
            .env(STAND_IN_ENV, "1");
        let mut child = producer
            .env_clear()
            .env(
                "MINIMAL_OTEL_EXPORTER_OTLP_HEADERS",
                "x-honeycomb-team=producerONLY4242",
            )
            .spawn()
            .unwrap();
        let name = format!("minvmd-{}-1700000000000-2.jsonl", child.id());
        // Right after the spawn the kernel may not show the child's environment yet, so wait,
        // bounded, until it does.
        let shown_by = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let values = loop {
            let values = spool_file_header_values(&name, &[]);
            if values.iter().any(|value| value == "producerONLY4242") {
                break values;
            }
            if std::time::Instant::now() >= shown_by {
                // End the producer before failing, so no process outlives the test.
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("the producer's environment never showed its header");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(values, vec!["producerONLY4242".to_owned()]);
        let line = r#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"sent producerONLY4242"}}]}]}]}"#;
        let out = scrub_spool_line(line, &values);
        assert!(!out.contains("producerONLY4242"), "{out}");
    }

    /// Set on the macOS stand-in producer, which then sleeps.
    #[cfg(target_os = "macos")]
    const STAND_IN_ENV: &str = "DIAGNOSTICS_PRODUCER_STAND_IN";

    /// Not a test: the stand-in producer the test above spawns on macOS. Run on its own it returns
    /// at once.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "a stand-in process for a_live_producers_headers_are_scrubbed_from_its_spool_file"]
    fn producer_stand_in() {
        if std::env::var_os(STAND_IN_ENV).is_some() {
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
    }

    /// Runs on every OS: the block is built by hand.
    #[test]
    fn a_procargs2_block_yields_only_its_environment() {
        let mut block = 2i32.to_ne_bytes().to_vec();
        block.extend_from_slice(b"/usr/bin/sleep\0\0\0\0");
        block.extend_from_slice(b"sleep\0MINIMAL_OTEL_EXPORTER_OTLP_HEADERS=k=argvVALUE123\0");
        block.extend_from_slice(
            b"HOME=/Users/x\0OTEL_EXPORTER_OTLP_HEADERS=x-honeycomb-team=envVALUE4567\0",
        );
        block.extend_from_slice(b"\0ptr_munge=OTEL_EXPORTER_OTLP_HEADERS=k=appleVALUE89\0\0");
        let env: Vec<&[u8]> = procargs2_environ(&block).collect();
        assert_eq!(
            env,
            [
                &b"HOME=/Users/x"[..],
                b"OTEL_EXPORTER_OTLP_HEADERS=x-honeycomb-team=envVALUE4567"
            ]
        );
        assert_eq!(
            environ_exporter_header_values(procargs2_environ(&block)),
            ["envVALUE4567"]
        );
        for short in [&b""[..], b"\x02\0", b"\xff\xff\xff\xff/x\0A=b\0"] {
            assert_eq!(procargs2_environ(short).count(), 0, "{short:?}");
        }
        let mut cut = 5i32.to_ne_bytes().to_vec();
        cut.extend_from_slice(b"/x\0a\0b");
        assert_eq!(procargs2_environ(&cut).count(), 0, "a truncated block");
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn elsewhere_a_producers_environment_is_not_read() {
        assert!(process_exporter_header_values(std::process::id()).is_empty());
    }

    #[test]
    fn a_spool_file_names_its_producers_pid() {
        assert_eq!(spool_file_pid("minvmd-42-1700000000000.jsonl"), Some(42));
        assert_eq!(
            spool_file_pid("minimal-cli-7-1700000000000-3.jsonl"),
            Some(7)
        );
        assert_eq!(spool_file_pid("report.jsonl"), None);
        assert_eq!(spool_file_pid("minvmd-42.jsonl"), None);
        let base = vec!["shellVALUE123".to_owned()];
        assert_eq!(
            spool_file_header_values("report.jsonl", &base),
            base,
            "an unknown producer keeps the collector's set"
        );
    }

    #[test]
    fn exporter_settings_are_denied_whatever_the_allowlist() {
        for name in [
            "MINIMAL_OTEL_EXPORTER_OTLP_ENDPOINT",
            "MINIMAL_OTEL_EXPORTER_OTLP_LOGS_HEADERS",
            "MINIMALD_SOMETHING_HEADERS",
        ] {
            assert!(is_env_value_denylisted(name), "{name}");
            assert!(
                !is_env_value_allowlisted(name, &[name], &["MINIMAL"]),
                "{name}"
            );
        }
        assert!(is_env_value_allowlisted(
            "MINIMAL_TELEMETRY",
            &[],
            &["MINIMAL_"]
        ));
    }

    #[test]
    fn header_values_are_read_as_written_and_percent_decoded() {
        let got = exporter_header_values(|name| {
            (name == "OTEL_EXPORTER_OTLP_TRACES_HEADERS")
                .then(|| "authorization=Bearer%20abcdefgh".to_owned())
        });
        assert_eq!(
            got,
            vec![
                "Bearer%20abcdefgh".to_owned(),
                "Bearer abcdefgh".to_owned(),
                "abcdefgh".to_owned(),
            ],
            "as written, decoded, and the token without its scheme word"
        );
        // `Bearer` alone is shorter than HEADER_VALUE_MIN and is not kept.
        assert!(!got.iter().any(|v| v == "Bearer"));
    }

    #[test]
    fn sensitive_keys_match_case_insensitively() {
        for key in [
            "token",
            "GITHUB_TOKEN",
            "api_key",
            "ApiKey",
            "ssh_private_key",
            "PASSWORD",
            "authorization",
            "my-secret-thing",
        ] {
            assert!(is_sensitive_key(key), "{key} should be sensitive");
        }
    }

    #[test]
    fn public_keys_are_exempt() {
        assert!(!is_sensitive_key("public_key"));
        assert!(!is_sensitive_key("WG_PUBLIC_KEY"));
        assert!(!is_sensitive_key("name"));
        assert!(!is_sensitive_key("packages"));
    }

    #[test]
    fn public_exemption_is_anchored_to_public_key() {
        assert!(is_sensitive_key("publication_secret"));
        assert!(is_sensitive_key("public_password"));
        assert!(is_sensitive_key("republic_token"));
        // The exempt token must not launder a sensitive marker sitting
        // beside it.
        assert!(is_sensitive_key("public_key_token"));
        assert!(is_sensitive_key("public_key_password"));
        assert!(is_sensitive_key("private_public_key"));
    }

    #[test]
    fn sensitive_keys_mask_container_values_wholesale() {
        let mut v = json!({
            "tokens": { "github": "ghp_xxx", "gitlab": "glpat_yyy" },
            "api_token": ["primary", "secondary"],
            "credentials": { "aws": { "access_key_id": "AKIA" } },
        });
        redact_json(&mut v);
        assert_eq!(v["tokens"]["github"], "<redacted:len=7>");
        assert_eq!(v["tokens"]["gitlab"], "<redacted:len=9>");
        assert_eq!(v["api_token"][0], "<redacted:len=7>");
        assert_eq!(v["api_token"][1], "<redacted:len=9>");
        assert_eq!(v["credentials"]["aws"]["access_key_id"], "<redacted:len=4>");
    }

    #[test]
    fn redacts_sensitive_values_and_env_tables() {
        let mut v = json!({
            "name": "dev",
            "api_token": "abc123",
            "vars": { "EDITOR": "vim", "HOME": "/home/u" },
            "env_vars": { "DATABASE_URL": "postgres://u:p@h/db" },
            "nested": { "list": [ { "password": "hunter2", "port": 80 } ] },
        });
        redact_json(&mut v);
        assert_eq!(v["name"], "dev");
        assert_eq!(v["api_token"], "<redacted:len=6>");
        assert_eq!(v["vars"]["EDITOR"], "<redacted:len=3>");
        assert_eq!(v["vars"]["HOME"], "<redacted:len=7>");
        assert_eq!(v["env_vars"]["DATABASE_URL"], "<redacted:len=19>");
        assert_eq!(v["nested"]["list"][0]["password"], "<redacted:len=7>");
        assert_eq!(v["nested"]["list"][0]["port"], 80);
    }

    #[test]
    fn env_table_masks_nested_structures_wholesale() {
        let mut v = json!({
            "vars": { "TERM": { "inherit": true, "default": "xterm" } },
        });
        redact_json(&mut v);
        assert_eq!(v["vars"]["TERM"]["inherit"], "<redacted:len=4>");
        assert_eq!(v["vars"]["TERM"]["default"], "<redacted:len=5>");
    }

    #[test]
    fn redaction_is_idempotent() {
        let mut v = json!({ "secret": "s3cr3t", "vars": { "A": "b" } });
        redact_json(&mut v);
        let once = v.clone();
        let mut again = once.clone();
        redact_json(&mut again);
        assert_eq!(
            again["vars"]["A"], "<redacted:len=16>",
            "re-redaction only rewrites placeholders, never restores data"
        );
        assert_eq!(once["secret"], "<redacted:len=6>");
    }

    #[test]
    fn non_string_sensitive_values_are_masked() {
        let mut v = json!({ "auth_retries": 3 });
        redact_json(&mut v);
        assert_eq!(v["auth_retries"], "<redacted:len=1>");
    }

    #[test]
    fn toml_redacts_vars_tables_and_sensitive_keys() {
        let input = r#"
            description = "dev loadout"
            packages = ["ripgrep", "fd"]
            api_token = "abc123"

            [vars]
            EDITOR = "vim"
            GITHUB_TOKEN = "ghp_zzz"

            [[lifecycle_hooks]]
            type = "inline"
            value = "echo hi"
        "#;
        let out = redact_toml(input).expect("valid toml");
        assert!(out.contains(r#"description = "dev loadout""#));
        assert!(out.contains("ripgrep"));
        assert!(out.contains(r#"api_token = "<redacted:len=6>""#));
        assert!(out.contains(r#"EDITOR = "<redacted:len=3>""#));
        assert!(out.contains(r#"GITHUB_TOKEN = "<redacted:len=7>""#));
        // Hook bodies are not env values and carry no key-based signal.
        assert!(out.contains("echo hi"));
    }

    #[test]
    fn toml_sensitive_tables_are_masked_wholesale() {
        let input = r#"
            api_token = ["primary", "secondary"]

            [tokens]
            github = "ghp_zzz"

            [credentials.aws]
            access_key_id = "AKIA"
        "#;
        let out = redact_toml(input).expect("valid toml");
        assert!(!out.contains("ghp_zzz"));
        assert!(!out.contains("AKIA"));
        assert!(!out.contains("primary"));
        assert!(!out.contains("secondary"));
    }

    #[test]
    fn toml_redacts_inherit_vars_wholesale() {
        let input = r#"
            [vars]
            TERM = { inherit = true, default = "xterm-256color" }
        "#;
        let out = redact_toml(input).expect("valid toml");
        assert!(!out.contains("xterm-256color"));
        assert!(out.contains("<redacted:len=14>"));
    }

    #[test]
    fn unparseable_toml_is_an_error() {
        assert!(redact_toml("not = [ valid").is_err());
    }

    #[test]
    fn toml_public_key_survives() {
        let out = redact_toml(r#"public_key = "wg-pub-abc""#).expect("valid toml");
        assert!(out.contains("wg-pub-abc"));
    }

    #[test]
    fn masked_process_env_masks_everything_the_policy_rejects() {
        // PATH is always present in a test environment.
        let env = masked_process_env(|name| name == "PATH");
        assert!(!env["PATH"].starts_with("<redacted:"), "allowed verbatim");
        for (name, value) in &env {
            assert!(
                name == "PATH" || value.starts_with("<redacted:len="),
                "{name} must be masked, got: {value}"
            );
        }
    }

    #[test]
    fn scrub_masks_authorization_header() {
        let out = scrub_secrets("curl -H 'Authorization: Bearer abc123' https://x/");
        assert!(!out.contains("abc123"));
        assert!(out.contains("Authorization: Bearer <redacted:len=6>"));
    }

    #[test]
    fn scrub_masks_authorization_token_header() {
        let out = scrub_secrets("-H 'Authorization: token ghp_zzz'");
        assert!(!out.contains("ghp_zzz"));
        assert!(out.contains("Authorization: token <redacted:len=7>"));
    }

    #[test]
    fn scrub_masks_proxy_authorization() {
        let out = scrub_secrets("Proxy-Authorization: Basic dXNlcjpwYXNz");
        assert!(!out.contains("dXNlcjpwYXNz"));
        assert!(out.contains("Proxy-Authorization: Basic <redacted:len=12>"));
    }

    #[test]
    fn scrub_masks_a_credential_header_inside_a_line() {
        for (input, masked) in [
            (
                "curl -H 'X-Api-Key: abc123' https://example.test/",
                "curl -H 'X-Api-Key: <redacted:len=6>' https://example.test/",
            ),
            (
                "curl -H X-Api-Key:abc123 https://example.test/",
                "curl -H X-Api-Key:<redacted:len=6> https://example.test/",
            ),
            (
                "curl --header=X-Api-Key: abc123 x",
                "curl --header=X-Api-Key: <redacted:len=6> x",
            ),
            (
                "curl '--header=X-Api-Key: two words' x",
                "curl '--header=X-Api-Key: <redacted:len=9>' x",
            ),
            (
                "curl -HX-Api-Key: abc123 x",
                "curl -HX-Api-Key: <redacted:len=6> x",
            ),
            (
                "curl -H \"X-Api-Key: two words\" x",
                "curl -H \"X-Api-Key: <redacted:len=9>\" x",
            ),
            (
                "curl -H 'Cookie: a=b; c=d' x",
                "curl -H 'Cookie: <redacted:len=8>' x",
            ),
            (
                "curl -H 'X-Api-Key: a' -H 'PRIVATE-TOKEN: b' x",
                "curl -H 'X-Api-Key: <redacted:len=1>' -H 'PRIVATE-TOKEN: <redacted:len=1>' x",
            ),
            (
                "curl -H 'x-api-key: abc123'",
                "curl -H 'x-api-key: <redacted:len=6>'",
            ),
            (
                "curl -H 'X-Api-Key : abc123'",
                "curl -H 'X-Api-Key : <redacted:len=6>'",
            ),
            (
                r#"min://argv ["sh","-c","curl -H \"X-Api-Key: a b\" x"]"#,
                r#"min://argv ["sh","-c","curl -H \"X-Api-Key: <redacted:len=3>\" x"]"#,
            ),
            (
                r#"["curl","-H","X-Api-Key: a b"]"#,
                r#"["curl","-H","X-Api-Key: <redacted:len=3>"]"#,
            ),
            (
                "curl -H 'Authorization: Bearer two words' x",
                "curl -H 'Authorization: Bearer <redacted:len=9>' x",
            ),
        ] {
            let once = scrub_secrets(input);
            assert_eq!(once, masked, "{input}");
            assert_eq!(scrub_secrets(&once), once, "{input} is not idempotent");
        }
    }

    #[test]
    fn scrub_leaves_a_log_target_a_host_and_a_time() {
        for clean in [
            "INFO minimald::auth: listening on a socket",
            "https://keycloak:8080/realms/x",
            "git@keyserver:repo.git",
            "time:12:30",
        ] {
            assert!(matches!(scrub_secrets(clean), Cow::Borrowed(_)), "{clean}");
        }
    }

    #[test]
    fn scrub_masks_a_pair_inside_a_quoted_string_to_the_closing_quote() {
        assert_eq!(
            scrub_secrets("curl -d 'password=two words' x"),
            "curl -d 'password=<redacted:len=9>' x"
        );
        assert_eq!(
            scrub_secrets("curl -d \"api_key=a b; c\" x"),
            "curl -d \"api_key=<redacted:len=6>\" x"
        );
        assert_eq!(
            scrub_secrets(r#"["sh","-c","GITHUB_TOKEN=abc run"]"#),
            r#"["sh","-c","GITHUB_TOKEN=<redacted:len=7>"]"#
        );
        assert_eq!(
            scrub_secrets("PASSWORD=two words"),
            "PASSWORD=<redacted:len=3> words"
        );
        let once = scrub_secrets("curl -d 'password=two words' x");
        assert_eq!(scrub_secrets(&once), once);
    }

    #[test]
    fn scrub_reads_a_key_after_a_multi_byte_space() {
        assert_eq!(
            scrub_secrets("a\u{a0}token=x"),
            "a\u{a0}token=<redacted:len=1>"
        );
        assert_eq!(
            scrub_secrets("a\u{3000}password=fake0"),
            "a\u{3000}password=<redacted:len=5>"
        );
        let spaces = (0..=u32::from(char::MAX))
            .filter_map(char::from_u32)
            .filter(|c| c.is_whitespace());
        for space in spaces {
            for (input, masked) in [
                (
                    format!("é{space}token=x"),
                    format!("é{space}token=<redacted:len=1>"),
                ),
                (
                    format!("{space}token=x"),
                    format!("{space}token=<redacted:len=1>"),
                ),
                (
                    format!("é{space}Authorization: Bearer abc123"),
                    format!("é{space}Authorization: Bearer <redacted:len=6>"),
                ),
                (
                    format!("ü{space}{space}secret=x"),
                    format!("ü{space}{space}secret=<redacted:len=1>"),
                ),
                (
                    format!("--token{space}x"),
                    format!("--token{space}<redacted:len=1>"),
                ),
            ] {
                let once = scrub_secrets(&input);
                assert_eq!(once, masked, "{input:?}");
                assert_eq!(scrub_secrets(&once), once, "{input:?}");
            }
            let quoted = format!("-d 'é{space}password=x{space}y'");
            let once = scrub_secrets(&quoted);
            assert!(
                once.contains("password=<redacted:len=") && !once.contains("=x"),
                "{quoted:?} gave {once:?}"
            );
            assert_eq!(scrub_secrets(&once), once, "{quoted:?}");
        }
    }

    #[test]
    fn scrub_masks_url_userinfo() {
        let out = scrub_secrets("https://user:sekrit@host/path");
        assert!(!out.contains("sekrit"));
        assert!(out.contains("https://<redacted:len=11>@host/path"));
    }

    #[test]
    fn scrub_masks_bare_github_token() {
        let out = scrub_secrets("ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLE0000");
        assert!(!out.contains("EXAMPLE"));
        assert!(out.contains("<redacted:len=36>"));
    }

    #[test]
    fn scrub_masks_token_flag() {
        let out = scrub_secrets("--token=ghp_zzz");
        assert!(!out.contains("ghp_zzz"));
        assert!(out.contains("--token=<redacted:len=7>"));
    }

    #[test]
    fn scrub_masks_sk_token() {
        let out = scrub_secrets("sk-abcdef1234567890");
        assert!(!out.contains("abcdef"));
        assert!(out.contains("<redacted:len=19>"));
    }

    #[test]
    fn scrub_masks_slack_token() {
        let out = scrub_secrets("xoxb-1234567890-abcdef");
        assert!(!out.contains("1234567890"));
        assert!(out.contains("<redacted:len=22>"));
    }

    #[test]
    fn scrub_masks_aws_access_key() {
        let out = scrub_secrets("AKIAIOSFODNN7EXAMPLE");
        assert!(!out.contains("IOSFODNN7EXAMPLE"));
        assert!(out.contains("<redacted:len=20>"));
    }

    #[test]
    fn scrub_passes_ordinary_argv_through() {
        for argv in ["cargo build --release", "ls -la /tmp"] {
            let out = scrub_secrets(argv);
            assert!(matches!(out, Cow::Borrowed(_)), "{argv} should be borrowed");
            assert_eq!(out, argv);
        }
    }

    #[test]
    fn scrub_masks_every_credential_whatever_their_order() {
        for (input, secrets) in [
            (
                "git clone https://u:pw1@h -H 'Authorization: Bearer abc'",
                &["pw1", "abc"][..],
            ),
            ("sk-AAAA ghp_BBBB", &["AAAA", "BBBB"]),
            (
                "password=hunter2 Authorization: Bearer abc",
                &["hunter2", "abc"],
            ),
            ("TOKEN=t0k https://u:pw2@h", &["t0k", "pw2"]),
            ("https://user@h https://u:pw4@h2", &["pw4"]),
            ("https://u:p/w@d@h/x", &["p/w@d"]),
            ("AKIAnotakey AKIAIOSFODNN7EXAMPLE", &["IOSFODNN7EXAMPLE"]),
        ] {
            let out = scrub_secrets(input);
            for secret in secrets {
                assert!(!out.contains(secret), "{input:?} leaked {secret:?}: {out}");
            }
        }
    }

    #[test]
    fn scrub_masks_env_style_pair() {
        let out = scrub_secrets(r#"min://argv ["sh","-c","GITHUB_TOKEN=abc run"]"#);
        assert_eq!(
            out,
            r#"min://argv ["sh","-c","GITHUB_TOKEN=<redacted:len=7>"]"#
        );
    }

    #[test]
    fn scrub_masks_space_separated_flag_value() {
        assert_eq!(
            scrub_secrets("login --password hunter2 --verbose"),
            "login --password <redacted:len=7> --verbose"
        );
        assert_eq!(
            scrub_secrets(r#"min://argv ["gh","--token","sekrit"]"#),
            r#"min://argv ["gh","--token","<redacted:len=6>"]"#
        );
    }

    #[test]
    fn scrub_masks_quoted_values() {
        for (input, secret) in [
            ("PASSWORD='hunter2' cmd", "hunter2"),
            ("PASSWORD=\"hunter2\" cmd", "hunter2"),
            ("--password='hunter2'", "hunter2"),
            ("--password=\"hunter2\"", "hunter2"),
            ("PASSWORD='two words'", "two words"),
            ("PASSWORD='two words", "two words"),
            ("PASSWORD=\"a\\\"b\" x", "b"),
            (
                r#"min://argv ["sh","-c","export GITHUB_TOKEN='abc123' && x"]"#,
                "abc123",
            ),
            (
                r#"min://argv ["sh","-c","PASSWORD=\"hunter2\" cmd"]"#,
                "hunter2",
            ),
            (
                r#"min://argv ["sh","-c","PASSWORD=\"two words\" cmd"]"#,
                "words",
            ),
            (
                r#"min://argv ["sh","-c","PASSWORD=\"foo\\\"hunter2\" cmd"]"#,
                "hunter2",
            ),
            ("Authorization: Bearer 'abc123'", "abc123"),
        ] {
            let out = scrub_secrets(input);
            assert!(!out.contains(secret), "{input:?} leaked {secret:?}: {out}");
            assert_eq!(scrub_secrets(&out), out, "{input:?} is not idempotent");
        }
        assert_eq!(
            scrub_secrets("PASSWORD='hunter2' cmd"),
            "PASSWORD='<redacted:len=7>' cmd"
        );
        assert_eq!(
            scrub_secrets(r#"["sh","-c","PASSWORD=\"two words\" cmd"]"#),
            r#"["sh","-c","PASSWORD=\"<redacted:len=9>\" cmd"]"#
        );
    }

    #[test]
    fn scrub_stops_before_an_escaped_closing_quote() {
        assert_eq!(
            scrub_secrets(r#"curl -H \"Authorization: Bearer abc123\" x"#),
            r#"curl -H \"Authorization: Bearer <redacted:len=6>\" x"#
        );
    }

    #[test]
    fn scrub_leaves_prefix_inside_a_word() {
        let out = scrub_secrets("cargo test -p task-runner");
        assert!(matches!(out, Cow::Borrowed(_)), "got {out}");
    }

    #[test]
    fn scrub_is_idempotent() {
        let input = "curl -H 'Authorization: Bearer abc123' https://user:pw@host/";
        let once = scrub_secrets(input);
        let twice = scrub_secrets(&once);
        assert_eq!(once, twice);
    }

    #[test]
    fn scrub_argv_element_masks_an_assignment_in_any_name_form() {
        for (arg, masked) in [
            (
                "-password=correct horse battery staple",
                "-password=<redacted:len=28>",
            ),
            (
                "--password=correct horse battery staple",
                "--password=<redacted:len=28>",
            ),
            ("API_TOKEN=a b", "API_TOKEN=<redacted:len=3>"),
            ("-Dpassword=a b", "-Dpassword=<redacted:len=3>"),
            ("db.password=a b", "db.password=<redacted:len=3>"),
            ("--env=API_TOKEN=a b", "--env=API_TOKEN=<redacted:len=3>"),
            ("--db-password=\"a b\"", "--db-password=<redacted:len=5>"),
            (
                "--password=<redacted:len=3> b",
                "--password=<redacted:len=5>",
            ),
        ] {
            assert_eq!(scrub_argv_element(false, arg), masked, "{arg}");
        }
    }

    #[test]
    fn a_value_masked_in_two_steps_records_its_own_length() {
        for arg in ["-password=two words", "X-Api-Key: a b c", "--token=x y"] {
            let one_step = scrub_argv_element(false, arg);
            let line = scrub_secrets(arg);
            assert_eq!(scrub_argv_element(false, &line), one_step, "{arg}");
        }
        assert_eq!(original_len("a<redacted:len=10>b"), 12);
        assert_eq!(original_len("<redacted:len=>"), 15);
        assert_eq!(original_len("<redacted:len=x>"), 16);
    }

    #[test]
    fn scrub_argv_element_scrubs_the_name_an_assignment_keeps() {
        for (arg, masked) in [
            (
                "--set=note=ghp_EXAMPLE,db.password=hunter2",
                "--set=note=<redacted:len=23>=<redacted:len=7>",
            ),
            ("--set=note=ghp_FAKE0123", "--set=note=<redacted:len=12>"),
            ("API_TOKEN=a b", "API_TOKEN=<redacted:len=3>"),
            ("--env=API_TOKEN=a b", "--env=API_TOKEN=<redacted:len=3>"),
            ("db.password=hunter2", "db.password=<redacted:len=7>"),
        ] {
            let once = scrub_argv_element(false, arg);
            assert_eq!(once, masked, "{arg}");
            assert_eq!(scrub_argv_element(false, &once), once, "{arg}");
        }
    }

    #[test]
    fn scrub_argv_element_sends_a_url_or_a_shell_line_to_scrub_secrets() {
        let url = scrub_argv_element(
            false,
            "https://x-access-token:argvUrlPassword0123@example.test/r.git?ref=main",
        );
        assert!(!url.contains("argvUrlPassword0123"), "{url}");
        assert!(url.ends_with("@example.test/r.git?ref=main"), "{url}");

        let shell = scrub_argv_element(false, "FOO=1 make all");
        assert!(matches!(shell, Cow::Borrowed(_)), "{shell}");
        for clean in ["--jobs=4", "--token=", "task-runner"] {
            assert!(
                matches!(scrub_argv_element(false, clean), Cow::Borrowed(_)),
                "{clean}"
            );
        }
    }

    #[test]
    fn scrub_argv_masks_the_value_after_a_sensitive_flag() {
        let argv = [
            "tool",
            "-token",
            "value",
            "--api-key",
            "a b",
            "--token",
            "--verbose",
            "-p",
            "8080",
        ];
        let scrubbed = scrub_argv(&argv);
        assert_eq!(
            scrubbed,
            [
                "tool",
                "-token",
                "<redacted:len=5>",
                "--api-key",
                "<redacted:len=3>",
                "--token",
                "--verbose",
                "-p",
                "8080",
            ]
        );
        for flag in ["--token", "-token", "--api-key", "-password"] {
            assert!(is_sensitive_flag(flag), "{flag}");
        }
        for arg in ["--token=x", "-p", "-", "--", "-token:x", "-a/token"] {
            assert!(!is_sensitive_flag(arg), "{arg}");
        }
    }

    #[test]
    fn scrub_argv_is_idempotent() {
        let argv = [
            "-password=correct horse battery staple",
            "--token",
            "value",
            "https://x-access-token:pw@example.test/?ref=main",
            "--password=<redacted:len=3> b",
        ];
        let once: Vec<String> = scrub_argv(&argv).into_iter().map(Cow::into_owned).collect();
        let twice: Vec<String> = scrub_argv(&once).into_iter().map(Cow::into_owned).collect();
        assert_eq!(once, twice);
    }

    #[test]
    fn scrub_argv_element_masks_a_header_under_a_sensitive_name() {
        for (arg, masked) in [
            ("X-Api-Key: abc123", "X-Api-Key: <redacted:len=6>"),
            ("X-Auth-Token: v", "X-Auth-Token: <redacted:len=1>"),
            ("PRIVATE-TOKEN: v", "PRIVATE-TOKEN: <redacted:len=1>"),
            ("Cookie: session=v", "Cookie: <redacted:len=9>"),
            (
                "Proxy-Authorization: Basic dXNlcjpwYXNz",
                "Proxy-Authorization: <redacted:len=18>",
            ),
            (
                "Authorization: Bearer ghp_headerExample0123",
                "Authorization: <redacted:len=28>",
            ),
            ("x-api-key:abc123", "x-api-key:<redacted:len=6>"),
            ("X-Api-Key:  a b", "X-Api-Key: <redacted:len=4>"),
        ] {
            let once = scrub_argv_element(false, arg);
            assert_eq!(once, masked, "{arg}");
            assert_eq!(scrub_argv_element(false, &once), once, "{arg}");
        }
    }

    #[test]
    fn scrub_argv_masks_a_header_after_its_flag_and_on_its_own() {
        let argv = ["curl", "-H", "X-Api-Key: abc123", "PRIVATE-TOKEN: v"];
        let scrubbed = scrub_argv(&argv);
        assert_eq!(scrubbed[2], "X-Api-Key: <redacted:len=6>");
        assert_eq!(scrubbed[3], "PRIVATE-TOKEN: <redacted:len=1>");
        assert_eq!(scrubbed[0], "curl");
        assert_eq!(scrubbed[1], "-H");
    }

    #[test]
    fn scrub_argv_masks_a_header_inside_a_shell_line() {
        let argv = [
            "sh",
            "-c",
            "curl -H 'X-Api-Key: abc123' https://example.test/",
            "curl -H \"Cookie: a=b; c=d\" https://example.test/",
        ];
        let scrubbed = scrub_argv(&argv);
        assert_eq!(
            scrubbed[2],
            "curl -H 'X-Api-Key: <redacted:len=6>' https://example.test/"
        );
        assert_eq!(
            scrubbed[3],
            "curl -H \"Cookie: <redacted:len=8>\" https://example.test/"
        );
    }

    #[test]
    fn scrub_argv_element_leaves_a_url_a_path_and_a_plain_pair() {
        for clean in [
            "https://example.test/r.git?ref=main",
            "C:\\path\\to\\file",
            "time:12:30",
            "host:8080",
        ] {
            assert!(
                matches!(scrub_argv_element(false, clean), Cow::Borrowed(_)),
                "{clean}"
            );
        }
        let url = scrub_argv_element(false, "https://user:urlHeaderPw0123@example.test/");
        assert!(!url.contains("urlHeaderPw0123"), "{url}");
        assert!(url.starts_with("https://"), "{url}");
    }

    #[test]
    fn scrub_argv_element_masks_a_header_given_as_a_flag_value() {
        for (arg, masked) in [
            (
                "--header=X-Api-Key: abc123",
                "--header=X-Api-Key: <redacted:len=6>",
            ),
            ("-H=Cookie: a=b", "-H=Cookie: <redacted:len=3>"),
            (
                "--header=Authorization: Bearer x",
                "--header=Authorization: <redacted:len=8>",
            ),
            ("--token=a:b", "--token=<redacted:len=3>"),
        ] {
            let once = scrub_argv_element(false, arg);
            assert_eq!(once, masked, "{arg}");
            assert_eq!(scrub_argv_element(false, &once), once, "{arg}");
        }
        for clean in ["--url=https://example.test/x", "--time=12:30"] {
            assert!(
                matches!(scrub_argv_element(false, clean), Cow::Borrowed(_)),
                "{clean}"
            );
        }
    }

    #[test]
    fn scrub_argv_carries_the_flag_one_element() {
        assert_eq!(
            scrub_argv(&["tool", "-token", "value", "value"]),
            ["tool", "-token", "<redacted:len=5>", "value"]
        );
    }

    const SECRET: &str = "hunter2Secret";

    fn masked(v: &str) -> String {
        format!("<redacted:len={}>", v.len())
    }

    #[test]
    fn mask_argv_keeps_the_kept_shapes() {
        let argv = [
            "cargo",
            "--release",
            "--jobs=4",
            "-j",
            "8",
            "-12",
            "--color=off",
            "-",
            "true",
            "--a-b-c9",
            "--",
            "no",
            "999",
            "-999",
            "007",
            "-01",
        ];
        assert_eq!(mask_argv(&argv), argv);
        assert!(
            mask_argv(&argv)
                .iter()
                .all(|e| matches!(e, Cow::Borrowed(_)))
        );
    }

    #[test]
    fn mask_argv_masks_a_secret_shaped_like_each_kept_shape() {
        let flag33 = format!("--{}", "a".repeat(33));
        let flag32 = format!("--{}", "a".repeat(32));
        for (element, expected) in [
            ("1234", masked("1234")),
            ("123456", masked("123456")),
            ("-1234", masked("-1234")),
            ("-1x", masked("-1x")),
            ("+7", masked("+7")),
            ("1e3", masked("1e3")),
            (
                "\u{ff11}\u{ff12}\u{ff13}",
                masked("\u{ff11}\u{ff12}\u{ff13}"),
            ),
            ("True", masked("True")),
            ("ON", masked("ON")),
            ("truehunter2", masked("truehunter2")),
            ("--Password", masked("--Password")),
            ("--api_key", masked("--api_key")),
            (flag33.as_str(), masked(&flag33)),
            ("--sk-hunter2secret", masked("--sk-hunter2secret")),
            ("--xoxb-hunter2secret", masked("--xoxb-hunter2secret")),
            ("--Token=x", masked("--Token=x")),
            ("--=hunter2Secret", masked("--=hunter2Secret")),
            (
                "--password=hunter2Secret",
                "--password=<redacted:len=13>".to_owned(),
            ),
            ("--password=", "--password=<redacted:len=0>".to_owned()),
            ("-pSECRET", "-p<redacted:len=6>".to_owned()),
            ("-p=SECRET", "-p<redacted:len=7>".to_owned()),
            ("-token", "-t<redacted:len=4>".to_owned()),
            ("<redacted:len=3>hunter2", masked("123hunter2")),
            (
                "--x=<redacted:len=3>hunter2",
                "--x=<redacted:len=10>".to_owned(),
            ),
            ("-\u{e9}t\u{e9}", masked("-\u{e9}t\u{e9}")),
            ("--\u{e9}", masked("--\u{e9}")),
            ("\u{2014}p", masked("\u{2014}p")),
            ("curl https://x/?q=1", masked("curl https://x/?q=1")),
            (SECRET, masked(SECRET)),
        ] {
            let args = ["tool", element];
            let out = mask_argv(&args);
            assert_eq!(out[1], expected, "{element:?}");
        }
        assert_eq!(mask_argv(&["tool", flag32.as_str()])[1], flag32);
    }

    #[test]
    fn mask_argv_reads_every_element_after_the_end_of_flags_as_a_value() {
        assert_eq!(
            mask_argv(&["tool", "--", "--hunter2secret", "-p", "--", "-", "12"]),
            [
                "tool",
                "--",
                "<redacted:len=15>",
                "<redacted:len=2>",
                "<redacted:len=2>",
                "-",
                "12",
            ]
        );
    }

    #[test]
    fn mask_argv_masks_an_unknown_shaped_secret() {
        let short = format!("-p{SECRET}");
        let after = format!("--{}", SECRET.to_ascii_lowercase());
        let argv = ["deploy", SECRET, short.as_str(), "--", after.as_str()];
        for element in &argv[1..] {
            assert_eq!(scrub_secrets(element), *element, "the list passes it");
        }
        let out = mask_argv(&argv);
        assert_eq!(out.len(), argv.len());
        let line = out.join(" ");
        assert!(!line.to_ascii_lowercase().contains("hunter2"), "{line}");
        assert_eq!(out[2], "-p<redacted:len=13>");
    }

    /// Pins the residual risk: a secret typed as a lowercase flag name is kept, and so is one typed
    /// as the command.
    #[test]
    fn mask_argv_residual_a_secret_typed_as_a_lowercase_flag_name_is_kept() {
        assert_eq!(
            mask_argv(&["tool", "--hunter2secret"]),
            ["tool", "--hunter2secret"]
        );
    }

    #[test]
    fn mask_argv_residual_a_secret_typed_as_the_command_is_kept() {
        assert_eq!(mask_argv(&[SECRET, "x"])[0], SECRET);
        assert_eq!(
            mask_argv(&["ghp_commandTokenExample0123"])[0],
            "<redacted:len=27>"
        );
    }

    const ARGV_CORPUS: &[&str] = &[
        "tool",
        "--",
        "-",
        "--jobs",
        "--jobs=4",
        "--jobs=1234",
        "-j",
        "-j4",
        "-1234",
        "4",
        "1234",
        "true",
        "True",
        "hunter2Secret",
        "--Hunter2",
        "-phunter2",
        "a b",
        "<redacted:len=3>",
        "<redacted:len=3>x",
        "--x=<redacted:len=3>",
        "\u{e9}",
        "-\u{e9}",
        "--\u{e9}=1",
        "",
        "ghp_tokenExample0123",
    ];

    #[test]
    fn original_len_saturates_at_usize_max() {
        let near = format!("-1<redacted:len={}>", usize::MAX - 1);
        let full = format!("min://task/run deploy <redacted:len={}>", usize::MAX);
        assert_eq!(original_len(&near), usize::MAX);
        assert_eq!(original_len(&full), usize::MAX);
        for element in [near.as_str(), full.as_str()] {
            let first = ["tool", element];
            let once = mask_argv(&first);
            let again = ["tool", once[1].as_ref()];
            let twice = mask_argv(&again);
            assert_eq!(once[1], twice[1], "{element}");
        }
    }

    /// `hunter2` is absent from every output: the corpus holds no lowercase flag with it, and the
    /// command position is tested on its own.
    #[test]
    fn mask_argv_keeps_the_length_and_is_idempotent() {
        let n = ARGV_CORPUS.len();
        let mut argvs: Vec<Vec<&str>> = vec![vec![]];
        for len in 1..=3u32 {
            for mut code in 0..n.pow(len) {
                let mut argv = Vec::new();
                for _ in 0..len {
                    argv.push(ARGV_CORPUS[code % n]);
                    code /= n;
                }
                argvs.push(argv);
            }
        }
        for argv in argvs {
            let once: Vec<String> = mask_argv(&argv).into_iter().map(Cow::into_owned).collect();
            assert_eq!(once.len(), argv.len(), "{argv:?}");
            let twice: Vec<String> = mask_argv(&once).into_iter().map(Cow::into_owned).collect();
            assert_eq!(once, twice, "{argv:?}");
            for (i, element) in once.iter().enumerate().skip(1) {
                assert!(
                    !element.to_ascii_lowercase().contains("hunter2"),
                    "{argv:?} keeps element {i}: {once:?}"
                );
            }
        }
    }

    #[test]
    fn mask_exec_command_masks_every_form_by_the_argv_rule() {
        let id = "01890a5d-ac96-774b-bcce-b302099a8057";
        let wait = format!("min://exec/wait {id}");
        for (command, expected) in [
            (
                r#"min://argv ["deploy","hunter2Secret","-phunter2Secret","--","--hunter2"]"#,
                r#"min://argv ["deploy","<redacted:len=13>","-p<redacted:len=13>","--","<redacted:len=9>"]"#.to_owned(),
            ),
            (
                r#"min://exec {"argv":["make","-j","4","target"],"mode":"detached","timeout_secs":30}"#,
                r#"min://exec {"argv":["make","-j","4","<redacted:len=6>"],"mode":"detached","timeout_secs":30}"#.to_owned(),
            ),
            (
                r#"min://exec {"argv":["make"],"timeout_secs":3600}"#,
                r#"min://exec {"argv":["make"],"timeout_secs":"<redacted:len=4>"}"#.to_owned(),
            ),
            (
                r#"min://exec {"argv":["make"],"mode":"hunter2Secret"}"#,
                format!("min://exec {}", masked(r#"{"argv":["make"],"mode":"hunter2Secret"}"#)),
            ),
            (
                r#"min://task/run --owns-box ["deploy",["--env","prod"],"sub/dir"]"#,
                r#"min://task/run --owns-box ["deploy",["--env","<redacted:len=4>"],"<redacted:len=7>"]"#.to_owned(),
            ),
            (
                r#"min://task/run ["deploy",["hunter2Secret"]]"#,
                r#"min://task/run ["deploy",["<redacted:len=13>"]]"#.to_owned(),
            ),
            ("min://task/run deploy", "min://task/run deploy".to_owned()),
            (
                "min://task/run deploy hunter2Secret",
                format!("min://task/run {}", masked("deploy hunter2Secret")),
            ),
            (
                "min://task/run --owns-box deploy hunter2Secret",
                format!("min://task/run --owns-box {}", masked("deploy hunter2Secret")),
            ),
            (
                "min://task/run [not json hunter2Secret",
                format!("min://task/run {}", masked("[not json hunter2Secret")),
            ),
            (
                "min://shell curl -d hunter2Secret x",
                format!("min://shell {}", masked("curl -d hunter2Secret x")),
            ),
            (
                "min://package/build hunter2Secret",
                format!("min://package/build {}", masked("hunter2Secret")),
            ),
            ("curl hunter2Secret", masked("curl hunter2Secret")),
            ("min://hunter2Secret", masked("min://hunter2Secret")),
            (
                "min://argv not-json hunter2Secret",
                format!("min://argv {}", masked("not-json hunter2Secret")),
            ),
            ("min://check", "min://check".to_owned()),
            (wait.as_str(), wait.clone()),
            (
                "min://exec/output hunter2Secret",
                format!("min://exec/output {}", masked("hunter2Secret")),
            ),
        ] {
            let once = mask_exec_command(command);
            assert_eq!(once, expected, "{command}");
            assert_eq!(mask_exec_command(&once), once, "{command}");
        }
    }

    #[test]
    fn a_log_record_loses_the_unknown_shaped_secret_of_its_exec_record() {
        let command = r#"min://argv ["deploy","hunter2Secret","-phunter2Secret","--","--hunter2"]"#;
        let line = serde_json_lenient::json!({
            "level": "INFO",
            "fields": {"message": "exec request", "command": command},
            "command": command,
        })
        .to_string();
        let out = mask_exec_record_line(&line);
        assert!(!out.contains("hunter2"), "{out}");
        let json: Value = serde_json_lenient::from_str(&out).unwrap();
        assert_eq!(json["fields"]["message"], "exec request");
        assert_eq!(
            json["fields"]["command"],
            mask_exec_command(command).as_ref()
        );
        assert_eq!(json["command"], mask_exec_command(command).as_ref());
        assert_eq!(mask_exec_record_line(&out), out, "idempotent");

        let text = "INFO exec request command=min://argv [\"deploy\",\"hunter2Secret\"]";
        assert!(matches!(mask_exec_record_line(text), Cow::Borrowed(_)));
        let clean = r#"{"level":"INFO","fields":{"message":"x"}}"#;
        assert!(matches!(mask_exec_record_line(clean), Cow::Borrowed(_)));
    }

    #[test]
    fn a_spool_line_loses_the_unknown_shaped_secret_of_its_exec_record() {
        let command = r#"min://exec {"argv":["deploy","-phunter2Secret","--","hunter2Secret"]}"#;
        let line = serde_json_lenient::json!({"resourceSpans": [{"scopeSpans": [{"spans": [{
            "name": "exec",
            "attributes": [
                {"key": "command", "value": {"stringValue": command}},
                {"key": "exec_mode", "value": {"stringValue": "attached"}},
            ],
        }]}]}]})
        .to_string();
        let out = scrub_spool_line(&line, &[]);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains("-p<redacted:len=13>"), "{out}");
        assert!(out.contains("attached"), "{out}");
    }
}
