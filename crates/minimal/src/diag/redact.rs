//! The allowlist of env var names whose values may leave the machine. The redaction mechanics
//! live in [`diagnostics::redact`].

/// Env vars whose values are included verbatim. Everything else is reported by name only.
///
/// The terminal names are here because Terminal.app, iTerm2, and Ghostty disagree about wide
/// glyphs and truecolor while all reporting `xterm-256color`. Each names a program, never the
/// user or their work.
const ENV_VALUE_ALLOWLIST_EXACT: &[&str] = &[
    "RUST_LOG",
    "HOME",
    "SHELL",
    "TERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "COLORTERM",
    "PATH",
];
const ENV_VALUE_ALLOWLIST_PREFIXES: &[&str] = &["XDG_", "MINIMAL_", "MINVMD_", "MINIMALD_"];

/// Returns true when the named env var's value may be captured verbatim.
/// A sensitive-shaped name is never allowed, even under an allowed prefix
/// (`MINIMAL_AUTH_TOKEN`), and neither is a telemetry exporter setting
/// ([`diagnostics::redact::is_env_value_denylisted`]).
pub fn is_env_value_allowlisted(name: &str) -> bool {
    diagnostics::redact::is_env_value_allowlisted(
        name,
        ENV_VALUE_ALLOWLIST_EXACT,
        ENV_VALUE_ALLOWLIST_PREFIXES,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_allowlist_covers_expected_names() {
        for name in [
            "RUST_LOG",
            "XDG_STATE_HOME",
            "MINIMAL_BIN",
            "MINVMD_KERNEL_PATH",
            "MINIMALD_DETACHED",
            "HOME",
            "PATH",
            "TERM",
            "TERM_PROGRAM",
            "TERM_PROGRAM_VERSION",
            "COLORTERM",
        ] {
            assert!(is_env_value_allowlisted(name), "{name} should be allowed");
        }
        for name in [
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "LANG",
            "USER",
            "MINIMAL_AUTH_TOKEN",
            "MINIMALD_API_KEY",
            "MINVMD_PASSWORD",
            "MINIMALIST_THING",
        ] {
            assert!(!is_env_value_allowlisted(name), "{name} must not be");
        }
    }

    #[test]
    fn terminal_identity_is_allowlisted_by_name_not_by_prefix() {
        for name in ["TERMINAL_EMULATOR", "TERM_SESSION_ID", "TERM_TOKEN"] {
            assert!(!is_env_value_allowlisted(name), "{name} must not be");
        }
    }

    /// Exporter endpoints and headers can carry a collector's credentials.
    #[test]
    fn telemetry_exporter_settings_are_reported_by_name_only() {
        for name in [
            "MINIMAL_OTEL_EXPORTER_OTLP_ENDPOINT",
            "MINIMAL_OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "MINIMAL_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
            "MINIMAL_OTEL_EXPORTER_OTLP_HEADERS",
            "MINIMAL_OTEL_EXPORTER_OTLP_TRACES_HEADERS",
            "OTEL_EXPORTER_OTLP_HEADERS",
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "MINIMALD_SOMETHING_HEADERS",
        ] {
            assert!(!is_env_value_allowlisted(name), "{name} must not be");
        }
        for name in [
            "MINIMAL_TELEMETRY",
            "MINIMAL_OTEL_SPOOL",
            "MINIMAL_OTEL_FILTER",
        ] {
            assert!(is_env_value_allowlisted(name), "{name} should be allowed");
        }
    }
}
