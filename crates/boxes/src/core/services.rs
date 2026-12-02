//! The Service Library: the named external services a box may use, built
//! into `min` (gominimal/arch#209, architecture D6, "Named services").
//!
//! Each entry has the hosts the service needs and at most one secret form:
//! a stored secret's authorities and injection form, or the deep module
//! whose sign-in the service uses. `min secret set <name> --service <name>`
//! copies a stored-secret entry into the user's `[secret-store-rules]`.
//!
//! The library has the trust of the `min` binary. Nothing reads it from a
//! project, a loadout or a spec, and a change to an entry's hosts,
//! authorities or injection form is a security-review and changelog event.
//! Spec 24 lists the entries.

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
    },
    /// No secret: the entry gives hosts only.
    None,
}

/// One entry of the Service Library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service {
    /// The name `--service` and `uses` take.
    pub name: &'static str,
    /// The hosts the service needs. A deep-module entry lists none here:
    /// its hosts are the module's (`bep::module`), and the entry never
    /// restates them (gominimal/arch#209).
    pub hosts: &'static [&'static str],
    /// The service's secret form.
    pub secret: ServiceSecret,
}

/// The library, in name order. Each stored-secret entry is named for its
/// provider and the form of its credential, and gives the API hosts that
/// the clients of the credential's environment variable call. GitHub's
/// entry is the GitHub module, with the module's hosts. Karl's owner ruling of 2026-12-01 set
/// this roster, after gominimal/arch#209 started it from the five presets
/// of the 0.8 development line.
pub const SERVICE_LIBRARY: &[Service] = &[
    Service {
        name: "anthropic-api-key",
        hosts: &["api.anthropic.com"],
        secret: ServiceSecret::Store {
            authorities: &["api.anthropic.com"],
            header: "x-api-key",
            prefix: None,
        },
    },
    Service {
        name: "anthropic-auth-token",
        hosts: &["api.anthropic.com"],
        secret: ServiceSecret::Store {
            authorities: &["api.anthropic.com"],
            header: "Authorization",
            prefix: Some("Bearer "),
        },
    },
    Service {
        name: "cloudflare-api-token",
        hosts: &["api.cloudflare.com"],
        secret: ServiceSecret::Store {
            authorities: &["api.cloudflare.com"],
            header: "Authorization",
            prefix: Some("Bearer "),
        },
    },
    Service {
        name: "github",
        // The GitHub module's hosts.
        hosts: &[],
        secret: ServiceSecret::Module { module: "github" },
    },
    Service {
        name: "linear-api-key",
        hosts: &["api.linear.app"],
        // A Linear personal API key goes in `Authorization` as it is,
        // with no scheme.
        secret: ServiceSecret::Store {
            authorities: &["api.linear.app"],
            header: "Authorization",
            prefix: None,
        },
    },
    Service {
        name: "sentry-auth-token",
        // `sentry.io`, and the API domain of each data storage location.
        hosts: SENTRY_HOSTS,
        secret: ServiceSecret::Store {
            authorities: SENTRY_HOSTS,
            header: "Authorization",
            prefix: Some("Bearer "),
        },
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

/// The names the library holds, in order, for a message that lists them.
#[must_use]
pub fn service_names() -> Vec<&'static str> {
    SERVICE_LIBRARY.iter().map(|service| service.name).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The library is in name order, with unique names, and a stored
    // secret is sent only to hosts its entry admits. A deep-module entry
    // takes its hosts from the module, and every other entry lists its own.
    #[test]
    fn service_library_is_ordered_and_consistent() {
        let names = service_names();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted);
        for entry in SERVICE_LIBRARY {
            let module = matches!(entry.secret, ServiceSecret::Module { .. });
            assert_eq!(entry.hosts.is_empty(), module, "{}", entry.name);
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
            Some(ServiceSecret::Module { module: "github" })
        );
        assert!(service("openai").is_none());
    }
}
