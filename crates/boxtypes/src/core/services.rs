//! The Service Library: the named external services a box may use, built into `min`.
//!
//! Each entry has the hosts the service needs and at most one secret form: a stored secret's
//! authorities and injection form, or the deep module whose sign-in the service uses.
//! `min secret set <name>` copies a stored-secret entry into the user's `[secret-store-rules]`.
//!
//! The library has the trust of the `min` binary. Nothing reads it from a project, a loadout or a
//! spec, and a change to an entry's hosts, authorities or injection form is a security-review and
//! changelog event.

/// How a service's secret reaches a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceSecret {
    /// A value the user stores by the service's name, sent to `authorities`
    /// in the header `header`, after `prefix` when there is one.
    Store {
        /// The authorities the value may be sent to, each `host` or
        /// `host:port`.
        authorities: &'static [&'static str],
        /// The header that carries the value.
        header: &'static str,
        /// The text before the value in the header.
        prefix: Option<&'static str>,
    },
    /// The sign-in of the deep module `module`, which `min auth login`
    /// supplies.
    Module {
        /// The module's identifier.
        module: &'static str,
        /// The token mode of the grant the service derives, whatever the box's type. A `mode` on a
        /// declared grant of the same variable wins, since a declared grant replaces the derived
        /// one.
        mode: &'static str,
    },
    /// No secret: the entry gives hosts only.
    None,
}

/// One entry of the Service Library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service {
    /// The name that `min secret set` and `uses` take.
    pub name: &'static str,
    /// The service's un-credentialed hosts. A deep-module entry never restates the module's own
    /// hosts (`bep::module`). It can list a host the module does not hold, which no credential is
    /// sent to.
    pub hosts: &'static [&'static str],
    /// The service's secret form.
    pub secret: ServiceSecret,
    /// The variable the secret is delivered under in a box, a `[secrets]` entry's name. `None` for
    /// an entry with hosts only.
    pub env: Option<&'static str>,
    /// The other entries whose stored secret goes to an authority this entry's goes to: alternate
    /// forms of one provider's credential. An authority that two entries share is marked in both,
    /// and the library test checks it.
    pub alternates: &'static [&'static str],
}

/// The library, in name order. Each stored-secret entry is named for its provider and the form of
/// its credential, and gives the API hosts that the clients of its environment variable call.
pub const SERVICE_LIBRARY: &[Service] = &[
    Service {
        name: "anthropic-api-key",
        env: Some("ANTHROPIC_API_KEY"),
        hosts: &["api.anthropic.com"],
        secret: ServiceSecret::Store {
            authorities: &["api.anthropic.com"],
            header: "x-api-key",
            prefix: None,
        },
        alternates: &["claude-code-oauth-token"],
    },
    // The claude.ai connectors' MCP proxy, with no secret. Its own opt-in entry, since a connector
    // reaches the user's data in other services.
    Service {
        name: "claude-ai-connectors",
        env: None,
        hosts: &["mcp-proxy.anthropic.com"],
        secret: ServiceSecret::None,
        alternates: &[],
    },
    // Claude Code's own hosts, with no secret: the token exchange and refresh of a `/login` inside
    // the box go to platform.claude.com, and inference, account information and Remote Control to
    // api.anthropic.com. The secret comes from `claude-code-oauth-token` or `anthropic-api-key`.
    Service {
        name: "claude-code",
        env: None,
        hosts: &["api.anthropic.com", "platform.claude.com"],
        secret: ServiceSecret::None,
        alternates: &[],
    },
    // The OAuth token of a Claude subscription, which Claude Code reads from
    // `CLAUDE_CODE_OAUTH_TOKEN` and sends as a bearer token.
    Service {
        name: "claude-code-oauth-token",
        env: Some("CLAUDE_CODE_OAUTH_TOKEN"),
        hosts: &["api.anthropic.com"],
        secret: ServiceSecret::Store {
            authorities: &["api.anthropic.com"],
            header: "Authorization",
            prefix: Some("Bearer "),
        },
        alternates: &["anthropic-api-key"],
    },
    Service {
        name: "cloudflare-api-token",
        env: Some("CLOUDFLARE_API_TOKEN"),
        hosts: &["api.cloudflare.com"],
        secret: ServiceSecret::Store {
            authorities: &["api.cloudflare.com"],
            header: "Authorization",
            prefix: Some("Bearer "),
        },
        alternates: &[],
    },
    Service {
        name: "github",
        env: Some("GH_TOKEN"),
        // `release-assets.githubusercontent.com` is not a module host: a release download on
        // github.com redirects there with a pre-signed URL that needs no token, so the proxy never
        // sends the GitHub token to it.
        hosts: &["release-assets.githubusercontent.com"],
        secret: ServiceSecret::Module {
            module: "github",
            mode: "user",
        },
        alternates: &[],
    },
    Service {
        name: "linear-api-key",
        env: Some("LINEAR_API_KEY"),
        hosts: &["api.linear.app"],
        // A Linear personal API key goes in `Authorization` as it is,
        // with no scheme.
        secret: ServiceSecret::Store {
            authorities: &["api.linear.app"],
            header: "Authorization",
            prefix: None,
        },
        alternates: &[],
    },
    Service {
        name: "sentry-auth-token",
        env: Some("SENTRY_AUTH_TOKEN"),
        // `sentry.io`, and the API domain of each data storage location.
        hosts: SENTRY_HOSTS,
        secret: ServiceSecret::Store {
            authorities: SENTRY_HOSTS,
            header: "Authorization",
            prefix: Some("Bearer "),
        },
        alternates: &[],
    },
];

/// Sentry's API hosts: `sentry.io`, and the region domains `us.sentry.io`
/// and `de.sentry.io` that an organization's data storage location uses.
const SENTRY_HOSTS: &[&str] = &["sentry.io", "us.sentry.io", "de.sentry.io"];

/// The entry named `name`, if the library holds one.
#[must_use]
pub fn service(name: &str) -> Option<&'static Service> {
    SERVICE_LIBRARY.iter().find(|service| service.name == name)
}

/// The host set of `service`: its hosts, the host of each authority its stored secret is sent to, and
/// for a deep module's secret the module's hosts, which `module_hosts` gives for the module's
/// identifier. In the entry's order, each name once.
#[must_use]
pub fn service_host_set(
    service: &Service,
    module_hosts: impl FnOnce(&str) -> Vec<String>,
) -> Vec<String> {
    let mut hosts: Vec<String> = service.hosts.iter().map(|h| (*h).to_owned()).collect();
    let secret_hosts: Vec<String> = match service.secret {
        ServiceSecret::Store { authorities, .. } => authorities
            .iter()
            .map(|authority| authority.split(':').next().unwrap_or(authority).to_owned())
            .collect(),
        ServiceSecret::Module { module, .. } => module_hosts(module),
        ServiceSecret::None => Vec::new(),
    };
    for host in secret_hosts {
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

/// The names the library holds, in order, for a message that lists them.
#[must_use]
pub fn service_names() -> Vec<&'static str> {
    SERVICE_LIBRARY.iter().map(|service| service.name).collect()
}

/// [`service_names`] as one slice for the life of the process, for an
/// error that carries the accepted names.
#[must_use]
pub fn service_names_slice() -> &'static [&'static str] {
    static NAMES: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(service_names);
    &NAMES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_library_is_ordered_and_consistent() {
        let names = service_names();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted);
        for entry in SERVICE_LIBRARY {
            // The minimal crate checks that no un-credentialed host of a deep module's entry is
            // one of the module's.
            let module = matches!(entry.secret, ServiceSecret::Module { .. });
            assert!(module || !entry.hosts.is_empty(), "{}", entry.name);
            if let ServiceSecret::Store { authorities, .. } = entry.secret {
                assert!(!authorities.is_empty(), "{}", entry.name);
                for authority in authorities {
                    let host = authority.split(':').next().unwrap_or(authority);
                    assert!(entry.hosts.contains(&host), "{}: {authority}", entry.name);
                }
            }
        }
        assert_eq!(
            service("github").map(|s| s.secret),
            Some(ServiceSecret::Module {
                module: "github",
                mode: "user"
            })
        );
        assert!(service("openai").is_none());
    }

    #[test]
    fn service_library_marks_entries_that_share_an_authority() {
        let authorities = |entry: &Service| match entry.secret {
            ServiceSecret::Store { authorities, .. } => authorities.to_vec(),
            _ => Vec::new(),
        };
        for a in SERVICE_LIBRARY {
            for b in SERVICE_LIBRARY {
                if a.name == b.name {
                    continue;
                }
                let shares = authorities(a).iter().any(|x| authorities(b).contains(x));
                assert_eq!(
                    a.alternates.contains(&b.name),
                    shares,
                    "{} and {}: shares an authority = {shares}",
                    a.name,
                    b.name
                );
            }
        }
    }

    #[test]
    fn service_library_env_names_are_valid_unique_and_not_runtime() {
        let runtime = |env: &str| {
            let upper = env.to_ascii_uppercase();
            upper == "PATH"
                || upper.starts_with("LD_")
                || upper.starts_with("GIT_")
                || [
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "NO_PROXY",
                    "SSL_CERT_FILE",
                    "SSL_CERT_DIR",
                    "CURL_CA_BUNDLE",
                    "REQUESTS_CA_BUNDLE",
                    "NODE_EXTRA_CA_CERTS",
                    "GIT_SSL_CAINFO",
                ]
                .contains(&upper.as_str())
        };
        let identifier = |env: &str| {
            let mut chars = env.chars();
            chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        };
        let mut seen = Vec::new();
        for entry in SERVICE_LIBRARY {
            let holds_secret = !matches!(entry.secret, ServiceSecret::None);
            assert_eq!(entry.env.is_some(), holds_secret, "{}", entry.name);
            let Some(env) = entry.env else { continue };
            assert!(identifier(env), "{}: `{env}`", entry.name);
            assert!(
                !runtime(env),
                "{}: `{env}` is a runtime variable",
                entry.name
            );
            assert!(
                !seen.contains(&env),
                "{}: `{env}` is used twice",
                entry.name
            );
            seen.push(env);
        }
        assert!(runtime("LD_PRELOAD") && runtime("https_proxy") && runtime("GIT_DIR"));
        assert!(!identifier("1BAD") && !identifier("A-B"));
    }

    // A change to an entry must show in review as a change to this list.
    #[test]
    fn service_library_matches_the_reviewed_list() {
        type Reviewed = (
            &'static str,
            Option<&'static str>,
            &'static [&'static str],
            Option<(&'static str, Option<&'static str>)>,
            &'static [&'static str],
        );
        let reviewed: &[Reviewed] = &[
            (
                "anthropic-api-key",
                Some("ANTHROPIC_API_KEY"),
                &["api.anthropic.com"],
                Some(("x-api-key", None)),
                &["claude-code-oauth-token"],
            ),
            (
                "claude-ai-connectors",
                None,
                &["mcp-proxy.anthropic.com"],
                None,
                &[],
            ),
            (
                "claude-code",
                None,
                &["api.anthropic.com", "platform.claude.com"],
                None,
                &[],
            ),
            (
                "claude-code-oauth-token",
                Some("CLAUDE_CODE_OAUTH_TOKEN"),
                &["api.anthropic.com"],
                Some(("Authorization", Some("Bearer "))),
                &["anthropic-api-key"],
            ),
            (
                "cloudflare-api-token",
                Some("CLOUDFLARE_API_TOKEN"),
                &["api.cloudflare.com"],
                Some(("Authorization", Some("Bearer "))),
                &[],
            ),
            (
                "github",
                Some("GH_TOKEN"),
                &["release-assets.githubusercontent.com"],
                None,
                &[],
            ),
            (
                "linear-api-key",
                Some("LINEAR_API_KEY"),
                &["api.linear.app"],
                Some(("Authorization", None)),
                &[],
            ),
            (
                "sentry-auth-token",
                Some("SENTRY_AUTH_TOKEN"),
                &["sentry.io", "us.sentry.io", "de.sentry.io"],
                Some(("Authorization", Some("Bearer "))),
                &[],
            ),
        ];
        let actual: Vec<Reviewed> = SERVICE_LIBRARY
            .iter()
            .map(|entry| {
                let injection = match entry.secret {
                    ServiceSecret::Store { header, prefix, .. } => Some((header, prefix)),
                    _ => None,
                };
                (
                    entry.name,
                    entry.env,
                    entry.hosts,
                    injection,
                    entry.alternates,
                )
            })
            .collect();
        assert_eq!(actual, reviewed);
    }
}
