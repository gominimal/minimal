//! The `[network]` section of a box spec: its modes, their legacy spellings, and the flat egress
//! keys.
//!
//! [`canonicalize`] runs on an expanded spec. It rewrites a legacy `mode` spelling to the current
//! value and moves each flat egress key to its nested `egress.*` key, returning one hint for each
//! rewrite, so the spec never holds a legacy spelling. It refuses `mode = "none"` with any egress
//! key, and checks that `egress` and `bep` are tables and `ingress` is a list. Their contents pass
//! to the daemon unchanged.
//!
//! The `--network` flag of `min` takes its hint from [`legacy_mode_hint`],
//! so the flag and the table print the same line for the same spelling.
//!
//! From [`crate::legacy::REFUSING_RELEASE`] on, [`canonicalize_at`] refuses each legacy mode
//! spelling and each flat egress key with an error that names the spelling to use.

use std::fmt;

/// The `[network] mode` values, in their current spelling.
pub const MODES: [&str; 3] = ["none", "host_ip", "own_ip"];

/// The legacy `mode` spellings and the current value of each.
pub const LEGACY_MODES: [(&str, &str); 3] = [
    ("no-net", "none"),
    ("host-net", "host_ip"),
    ("own-ip", "own_ip"),
];

/// The flat `[network]` egress keys and the nested `egress.*` key that
/// each one is written as.
pub const FLAT_EGRESS_KEYS: [(&str, &str); 3] = [
    ("egress_allow_dns", "allow_dns_hosts"),
    ("egress_allow_subnets", "allow_subnets"),
    ("egress_deny_subnets", "deny_subnets"),
];

/// The current spelling of a mode value, for a current or a legacy
/// spelling. `None` when `raw` is not a mode.
#[must_use]
pub fn canonical_mode(raw: &str) -> Option<&'static str> {
    if let Some(mode) = MODES.iter().find(|m| **m == raw) {
        return Some(mode);
    }
    LEGACY_MODES
        .iter()
        .find(|(legacy, _)| *legacy == raw)
        .map(|(_, current)| *current)
}

/// The hint for a legacy mode spelling, the same line for the `--network`
/// flag and for `[network] mode`. `None` for a current spelling.
#[must_use]
pub fn legacy_mode_hint(raw: &str) -> Option<String> {
    let (legacy, current) = LEGACY_MODES.iter().find(|(legacy, _)| *legacy == raw)?;
    Some(format!(
        "note: --network {legacy} and mode = \"{legacy}\" still work for one release. \
         The current spelling is --network {current}, \
         or mode = \"{current}\" under [network] in minimal.toml."
    ))
}

/// The hint for a flat egress key. `None` when `flat` is not one.
#[must_use]
pub fn flat_egress_hint(flat: &str) -> Option<String> {
    let (flat, nested) = FLAT_EGRESS_KEYS.iter().find(|(key, _)| *key == flat)?;
    Some(format!(
        "note: {flat} under [network] still works for one release. \
         The current key is {nested} under [network.egress] in minimal.toml."
    ))
}

/// The refusal of a legacy `--network` spelling from
/// [`crate::legacy::REFUSING_RELEASE`] on. `None` for a current spelling.
#[must_use]
pub fn legacy_mode_refusal(raw: &str) -> Option<String> {
    let (legacy, current) = LEGACY_MODES.iter().find(|(legacy, _)| *legacy == raw)?;
    Some(format!(
        "{legacy} is now called {current}. Use --network {current}."
    ))
}

/// A `[network]` section that the spec cannot carry. Each one exits 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkError {
    /// `mode` is not a mode in any spelling. Carries the value as written.
    UnknownMode(String),
    /// `mode` is not a string.
    ModeNotString,
    /// A key that takes a table or a list has some other value. Carries
    /// the key, as `network.<key>`, and what it takes.
    WrongShape { key: String, expected: &'static str },
    /// `mode = "none"` with an egress key. Carries the first egress key,
    /// as `network.egress.<key>`.
    ModeNoneWithEgress { key: String },
    /// `uses` names a service the Service Library does not hold.
    /// Carries the name as written.
    UnknownService(String),
    /// `mode` has a legacy spelling, and the release refuses it. Carries
    /// the spelling as written and the current one.
    LegacyMode {
        legacy: String,
        current: &'static str,
    },
    /// A flat egress key, and the release refuses it. Carries the flat key
    /// and the nested key under `[network.egress]`.
    FlatEgressKey {
        flat: &'static str,
        nested: &'static str,
    },
}

impl NetworkError {
    /// The exit code: a configuration error, exit 3.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        3
    }
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetworkError::UnknownMode(raw) => write!(
                f,
                "[network] sets mode = {raw:?}, which is not a network mode. \
                 Set mode to none, host_ip or own_ip."
            ),
            NetworkError::ModeNotString => write!(
                f,
                "[network] sets mode to a value that is not a string. \
                 Set mode to \"none\", \"host_ip\" or \"own_ip\"."
            ),
            NetworkError::WrongShape { key, expected } => {
                write!(f, "`{key}` takes {expected}. Fix the value.")
            }
            NetworkError::ModeNoneWithEgress { key } => write!(
                f,
                "[network] sets mode = \"none\" and `{key}`. \
                 A box with no network has no egress rules. \
                 Remove the egress settings, or set mode to host_ip or own_ip."
            ),
            NetworkError::UnknownService(name) => write!(
                f,
                "[network] uses the service {name:?}, which Minimal does not know. \
                 Its services are {}. Fix the name, or remove it from uses.",
                boxes::core::services::service_names().join(", ")
            ),
            NetworkError::LegacyMode { legacy, current } => write!(
                f,
                "[network] sets mode = \"{legacy}\", which this release no longer reads. \
                 Set mode = \"{current}\" in minimal.toml."
            ),
            NetworkError::FlatEgressKey { flat, nested } => write!(
                f,
                "[network] sets {flat}, which this release no longer reads. \
                 Move its list to {nested} under [network.egress] in minimal.toml."
            ),
        }
    }
}

impl std::error::Error for NetworkError {}

/// [`canonicalize_at`] for the release this build reports.
///
/// # Errors
///
/// The errors of [`canonicalize_at`].
pub fn canonicalize(spec: &mut toml::Table) -> Result<Vec<String>, NetworkError> {
    canonicalize_at(spec, crate::legacy::this_release())
}

/// Rewrites the `network` table of an expanded `spec` to its canonical
/// form, and checks it. Returns one hint for each legacy spelling that it
/// rewrote, in the order it found them: the mode first, then the flat
/// egress keys in the order of [`FLAT_EGRESS_KEYS`]. A spec with no
/// `network` table is left as it is. From
/// [`crate::legacy::REFUSING_RELEASE`] on, `release` refuses each legacy
/// spelling instead.
///
/// # Errors
///
/// A [`NetworkError`] for a mode that is not a mode, a value of the wrong
/// shape, `mode = "none"` with an egress key, or a legacy spelling when
/// `release` is past the grace window.
pub fn canonicalize_at(spec: &mut toml::Table, release: &str) -> Result<Vec<String>, NetworkError> {
    let refuse = crate::legacy::past_grace(release);
    let mut hints = Vec::new();
    let Some(toml::Value::Table(network)) = spec.get_mut("network") else {
        return Ok(hints);
    };

    let mut mode = None;
    if let Some(value) = network.get_mut("mode") {
        let raw = value.as_str().ok_or(NetworkError::ModeNotString)?;
        let current =
            canonical_mode(raw).ok_or_else(|| NetworkError::UnknownMode(raw.to_owned()))?;
        if let Some(hint) = legacy_mode_hint(raw) {
            if refuse {
                return Err(NetworkError::LegacyMode {
                    legacy: raw.to_owned(),
                    current,
                });
            }
            hints.push(hint);
            *value = toml::Value::String(current.to_owned());
        }
        mode = Some(current);
    }

    for (flat, nested) in FLAT_EGRESS_KEYS {
        if refuse && network.contains_key(flat) {
            return Err(NetworkError::FlatEgressKey { flat, nested });
        }
        let Some(value) = network.remove(flat) else {
            continue;
        };
        let toml::Value::Array(items) = value else {
            return Err(NetworkError::WrongShape {
                key: format!("network.{flat}"),
                expected: "a list",
            });
        };
        let egress = network
            .entry("egress")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        let toml::Value::Table(egress) = egress else {
            return Err(NetworkError::WrongShape {
                key: "network.egress".to_owned(),
                expected: "a table",
            });
        };
        let target = egress
            .entry(nested)
            .or_insert_with(|| toml::Value::Array(Vec::new()));
        let toml::Value::Array(have) = target else {
            return Err(NetworkError::WrongShape {
                key: format!("network.egress.{nested}"),
                expected: "a list",
            });
        };
        for item in items {
            if !have.contains(&item) {
                have.push(item);
            }
        }
        hints.extend(flat_egress_hint(flat));
    }

    // `box.toml` writes `ingress = [{ proto = "tcp", port = 8080 }]`, a
    // list of tables. `egress` and `bep` are tables.
    for (section, is_shape, expected) in [
        (
            "egress",
            toml::Value::is_table as fn(&toml::Value) -> bool,
            "a table",
        ),
        ("ingress", toml::Value::is_array, "a list"),
        ("bep", toml::Value::is_table, "a table"),
    ] {
        if network.get(section).is_some_and(|v| !is_shape(v)) {
            return Err(NetworkError::WrongShape {
                key: format!("network.{section}"),
                expected,
            });
        }
    }

    if let Some(uses) = network.get("uses") {
        let toml::Value::Array(names) = uses else {
            return Err(NetworkError::WrongShape {
                key: "network.uses".to_owned(),
                expected: "a list of service names",
            });
        };
        for name in names {
            let Some(name) = name.as_str() else {
                return Err(NetworkError::WrongShape {
                    key: "network.uses".to_owned(),
                    expected: "a list of service names",
                });
            };
            if boxes::core::services::service(name).is_none() {
                return Err(NetworkError::UnknownService(name.to_owned()));
            }
        }
    }

    if mode == Some("none")
        && let Some(toml::Value::Table(egress)) = network.get("egress")
        && let Some(key) = egress.keys().next()
    {
        return Err(NetworkError::ModeNoneWithEgress {
            key: format!("network.egress.{key}"),
        });
    }

    Ok(hints)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::entry::read_entries;
    use crate::expand::{Expansion, Layers, expand};
    use crate::legacy::releases::{IN_GRACE, READING, REFUSING};

    #[test]
    fn legacy_network_spellings_are_refused_after_grace_release() {
        for release in REFUSING {
            for (legacy, current) in LEGACY_MODES {
                let file = format!("[sessions.dev]\nnetwork = {{ mode = \"{legacy}\" }}\n");
                let (_, err) = expand_network_at(&file, "dev", release);
                let err = err.expect_err("a legacy mode is refused");
                assert_eq!(
                    err,
                    NetworkError::LegacyMode {
                        legacy: legacy.to_owned(),
                        current
                    }
                );
                assert_eq!(err.exit_code(), 3);
                assert_eq!(
                    err.to_string(),
                    format!(
                        "[network] sets mode = \"{legacy}\", which this release no longer \
                         reads. Set mode = \"{current}\" in minimal.toml."
                    )
                );
                assert_eq!(
                    legacy_mode_refusal(legacy).expect("a legacy spelling is refused"),
                    format!("{legacy} is now called {current}. Use --network {current}.")
                );
            }
            for (flat, nested) in FLAT_EGRESS_KEYS {
                let file = format!(
                    "[sessions.dev.network]\nmode = \"own_ip\"\n{flat} = [\"10.0.0.0/8\"]\n"
                );
                let (_, err) = expand_network_at(&file, "dev", release);
                let err = err.expect_err("a flat egress key is refused");
                assert_eq!(err, NetworkError::FlatEgressKey { flat, nested });
                assert_eq!(err.exit_code(), 3);
                let text = err.to_string();
                assert!(
                    text.contains(flat)
                        && text.contains(nested)
                        && text.contains("[network.egress]"),
                    "{text}"
                );
            }
            let (_, ok) = expand_network_at(
                "[sessions.dev.network]\nmode = \"own_ip\"\n\
                 [sessions.dev.network.egress]\nallow_subnets = [\"10.0.0.0/8\"]\n",
                "dev",
                release,
            );
            assert_eq!(
                ok,
                Ok(Vec::new()),
                "the current spellings read at {release}"
            );
        }
        for release in READING {
            let (_, hints) = expand_network_at(
                "[sessions.dev.network]\nmode = \"own-ip\"\negress_allow_dns = [\"a.example\"]\n",
                "dev",
                release,
            );
            assert_eq!(hints.expect("read with hints").len(), 2, "{release}");
        }
        for current in MODES {
            assert_eq!(legacy_mode_refusal(current), None);
        }
    }

    /// Expands the entry `name` of `file` with no other layers, then
    /// canonicalizes its network table.
    fn expand_network(file: &str, name: &str) -> (Expansion, Result<Vec<String>, NetworkError>) {
        expand_network_at(file, name, IN_GRACE)
    }

    /// [`expand_network`] at `release`.
    fn expand_network_at(
        file: &str,
        name: &str,
        release: &str,
    ) -> (Expansion, Result<Vec<String>, NetworkError>) {
        let entries = read_entries(file.as_bytes()).expect("entries read");
        let entry = entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("entry {name} read"));
        let layers = Layers::default().with_file_defaults(
            &toml::Table::new(),
            entry.box_type.as_deref(),
            &BTreeSet::new(),
        );
        let mut expansion = expand(entry, &layers).expect("the entry expands");
        let result = canonicalize_at(&mut expansion.spec, release);
        (expansion, result)
    }

    #[test]
    fn network_uses_names_library_services() {
        let file = |uses: &str| {
            format!("[sessions.default]\nnetwork = {{ mode = \"own_ip\", uses = {uses} }}\n")
        };
        let (e, r) = expand_network(&file(r#"["github", "claude-code"]"#), "default");
        assert_eq!(r, Ok(vec![]));
        assert_eq!(
            e.spec["network"]["uses"],
            toml::Value::Array(vec!["github".into(), "claude-code".into()])
        );

        let (_, r) = expand_network(&file(r#"["openai"]"#), "default");
        let err = r.expect_err("an unknown service");
        assert_eq!(err, NetworkError::UnknownService("openai".to_owned()));
        assert_eq!(err.exit_code(), 3);
        let text = err.to_string();
        assert!(text.contains("\"openai\""), "{text}");
        assert!(text.contains("anthropic-api-key, "), "{text}");
        assert!(text.contains("github"), "{text}");
    }

    #[test]
    fn network_mode_legacy_spelling_hint_and_canonical_value() {
        for (legacy, current) in LEGACY_MODES {
            let file = format!("[sessions.dev]\nnetwork = {{ mode = \"{legacy}\" }}\n");
            let (expansion, hints) = expand_network(&file, "dev");
            let hints = hints.expect("a legacy spelling is accepted");
            assert_eq!(hints.len(), 1, "one hint for {legacy}: {hints:?}");
            assert!(hints[0].contains(legacy), "{}", hints[0]);
            assert!(
                hints[0].contains(&format!("mode = \"{current}\"")),
                "the hint names the new value: {}",
                hints[0]
            );
            assert_eq!(
                expansion.spec["network"]["mode"].as_str(),
                Some(current),
                "{legacy} is stored as {current}"
            );
            let bytes = expansion.spec_bytes().expect("spec writes");
            assert!(
                bytes.contains(&format!("mode = \"{current}\"")) && !bytes.contains(legacy),
                "the spec bytes carry {current}, never {legacy}: {bytes}"
            );
        }

        for current in MODES {
            let file = format!("[sessions.dev]\nnetwork = {{ mode = \"{current}\" }}\n");
            let (expansion, hints) = expand_network(&file, "dev");
            assert_eq!(hints, Ok(Vec::new()), "{current} prints no hint");
            assert_eq!(expansion.spec["network"]["mode"].as_str(), Some(current));
        }

        let (_, err) = expand_network("[sessions.dev]\nnetwork = { mode = \"wifi\" }\n", "dev");
        let err = err.expect_err("an unknown mode is refused");
        assert_eq!(err, NetworkError::UnknownMode("wifi".to_owned()));
        assert_eq!(err.exit_code(), 3);
    }

    #[test]
    fn mode_none_with_egress_exit3() {
        let cases = [
            (
                "[sessions.dev.network]\nmode = \"none\"\n\
                 [sessions.dev.network.egress]\nallow_subnets = [\"10.0.0.0/8\"]\n",
                "network.egress.allow_subnets",
            ),
            (
                "[sessions.dev.network]\nmode = \"no-net\"\n\
                 egress_allow_dns = [\"example.com\"]\n",
                "network.egress.allow_dns_hosts",
            ),
        ];
        for (file, key) in cases {
            let (_, err) = expand_network(file, "dev");
            let err = err.expect_err("mode none with egress is refused");
            assert_eq!(
                err,
                NetworkError::ModeNoneWithEgress {
                    key: key.to_owned()
                }
            );
            assert_eq!(err.exit_code(), 3);
            let text = err.to_string();
            assert!(text.contains(key) && text.contains("none"), "{text}");
        }

        let (_, ok) = expand_network("[sessions.dev]\nnetwork = { mode = \"none\" }\n", "dev");
        assert_eq!(ok, Ok(Vec::new()));
        let (_, ok) = expand_network(
            "[sessions.dev.network]\nmode = \"own_ip\"\n\
             [sessions.dev.network.egress]\nallow_subnets = [\"10.0.0.0/8\"]\n",
            "dev",
        );
        assert_eq!(ok, Ok(Vec::new()));
    }

    #[test]
    fn flat_egress_keys_hint_and_canonical_nested_keys() {
        let file = "[sessions.dev.network]\n\
                    mode = \"own_ip\"\n\
                    egress_allow_dns = [\"a.example\"]\n\
                    egress_allow_subnets = [\"10.0.0.0/8\"]\n\
                    egress_deny_subnets = [\"10.1.0.0/16\"]\n\
                    ingress = [{ proto = \"tcp\", port = 8080 }]\n\
                    [sessions.dev.network.egress]\n\
                    allow_dns_hosts = [\"b.example\", \"a.example\"]\n\
                    [sessions.dev.network.bep]\n\
                    steering = \"dns\"\n";
        let (expansion, hints) = expand_network(file, "dev");
        let hints = hints.expect("flat keys are accepted");
        assert_eq!(hints.len(), 3, "one hint per flat key: {hints:?}");
        for ((flat, nested), hint) in FLAT_EGRESS_KEYS.iter().zip(&hints) {
            assert!(
                hint.contains(flat) && hint.contains(nested) && hint.contains("[network.egress]"),
                "{hint}"
            );
        }

        let network = expansion.spec["network"].as_table().expect("a table");
        for (flat, _) in FLAT_EGRESS_KEYS {
            assert!(!network.contains_key(flat), "{flat} is not stored");
        }
        let egress = network["egress"].as_table().expect("a table");
        let strings = |key: &str| -> Vec<&str> {
            egress[key]
                .as_array()
                .expect("a list")
                .iter()
                .map(|v| v.as_str().expect("a string"))
                .collect()
        };
        assert_eq!(strings("allow_dns_hosts"), ["b.example", "a.example"]);
        assert_eq!(strings("allow_subnets"), ["10.0.0.0/8"]);
        assert_eq!(strings("deny_subnets"), ["10.1.0.0/16"]);
        assert_eq!(
            network["ingress"],
            toml::from_str::<toml::Table>("ingress = [{ proto = \"tcp\", port = 8080 }]").unwrap()
                ["ingress"]
        );
        assert_eq!(
            network["bep"],
            toml::Value::Table(toml::from_str("steering = \"dns\"").unwrap())
        );

        let bytes = expansion.spec_bytes().expect("spec writes");
        assert!(
            !bytes.contains("egress_"),
            "no flat key in the bytes: {bytes}"
        );

        let (_, err) = expand_network(
            "[sessions.dev.network]\negress_allow_subnets = \"10.0.0.0/8\"\n",
            "dev",
        );
        assert_eq!(
            err,
            Err(NetworkError::WrongShape {
                key: "network.egress_allow_subnets".to_owned(),
                expected: "a list",
            })
        );

        let (_, err) = expand_network(
            "[sessions.dev.network.ingress]\nports = [\"8080:80\"]\n",
            "dev",
        );
        let err = err.expect_err("a table ingress is refused");
        assert_eq!(
            err,
            NetworkError::WrongShape {
                key: "network.ingress".to_owned(),
                expected: "a list",
            }
        );
        assert_eq!(err.exit_code(), 3);
        assert!(err.to_string().contains("network.ingress"), "{err}");
    }
}
