#![no_main]

//! Fuzzes `diagnostics::redact`. After redaction, no leaf under a sensitive key or an env table
//! may still hold its original value. It also exercises the `.expect()` in `redact_toml`.

use libfuzzer_sys::fuzz_target;

use diagnostics::redact::{
    is_env_table_name, is_env_value_allowlisted, is_sensitive_key, redact_json, redact_toml,
};

/// What a masked leaf must look like afterwards.
fn is_placeholder(v: &toml::Value) -> bool {
    matches!(v, toml::Value::String(s) if s.starts_with("<redacted:len="))
}

fn json_is_placeholder(v: &serde_json::Value) -> bool {
    matches!(v, serde_json::Value::String(s) if s.starts_with("<redacted:len="))
}

/// `masked` is true when an ancestor key marked this subtree as secret-bearing.
fn assert_toml_masked(value: &toml::Value, masked: bool) {
    match value {
        toml::Value::Table(t) => {
            for (key, child) in t {
                let child_masked = masked || is_env_table_name(key) || is_sensitive_key(key);
                match child {
                    toml::Value::Table(_) | toml::Value::Array(_) => {
                        assert_toml_masked(child, child_masked);
                    }
                    leaf => assert!(
                        !child_masked || is_placeholder(leaf),
                        "leaked TOML value under sensitive key {key:?}: {leaf:?}",
                    ),
                }
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                match item {
                    toml::Value::Table(_) | toml::Value::Array(_) => {
                        assert_toml_masked(item, masked)
                    }
                    leaf => assert!(
                        !masked || is_placeholder(leaf),
                        "leaked TOML array element: {leaf:?}",
                    ),
                }
            }
        }
        leaf => assert!(!masked || is_placeholder(leaf), "leaked TOML leaf: {leaf:?}"),
    }
}

fn assert_json_masked(value: &serde_json::Value, masked: bool) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let child_masked = masked || is_env_table_name(key) || is_sensitive_key(key);
                if child.is_object() || child.is_array() {
                    assert_json_masked(child, child_masked);
                } else {
                    assert!(
                        !child_masked || json_is_placeholder(child),
                        "leaked JSON value under sensitive key {key:?}: {child:?}",
                    );
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_json_masked(item, masked);
            }
        }
        leaf => assert!(
            !masked || json_is_placeholder(leaf),
            "leaked JSON leaf: {leaf:?}",
        ),
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    // The caller withholds files that do not parse, so only parseable input matters.
    if s.parse::<toml::Table>().is_ok() {
        // An `Err` is allowed: a document whose re-serialized form trips the parser's recursion
        // limit is reported rather than emitted.
        let Ok(redacted) = redact_toml(s) else {
            return;
        };

        let reparsed: toml::Table = redacted
            .parse()
            .expect("redacted output must still parse as TOML");

        assert_toml_masked(&toml::Value::Table(reparsed.clone()), false);

        // Redaction is not idempotent: a second pass masks the placeholder itself and records its
        // length (`<redacted:len=1>` becomes `<redacted:len=16>`). Skipping placeholder-shaped
        // values would leak a secret shaped like one. A second pass must never unmask.
        let twice = redact_toml(&redacted).expect("redacting twice must not error");
        let twice_parsed: toml::Table = twice
            .parse()
            .expect("twice-redacted output must still parse as TOML");
        assert_toml_masked(&toml::Value::Table(twice_parsed), false);
    }

    if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s) {
        redact_json(&mut v);
        assert_json_masked(&v, false);

        let mut again = v.clone();
        redact_json(&mut again);
        assert_json_masked(&again, false);
    }

    // A sensitive name is refused whatever the caller allows, even `MINIMALD_TOKEN`, which matches
    // a project prefix.
    let name = s.lines().next().unwrap_or("");
    if is_sensitive_key(name) {
        assert!(
            !is_env_value_allowlisted(name, &[name], &[""]),
            "allowlist admitted a sensitive name: {name:?}",
        );
    }
});
