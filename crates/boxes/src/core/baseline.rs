//! The built-in entries of the node-plane baseline set: the registry and cache categories that the
//! in-VM daemon's own traffic may reach, and how a deployment re-points them through the
//! environment.
//!
//! An endpoint is a host name or a subnet spelled `a.b.c.d/n`. The VM host decides what a host
//! name admits. This module only names the entries, so the policy display and the VM host read one
//! set.

use crate::core::egress::Ipv4Cidr;

/// The set never covers the switch fabric itself: a frame the node plane sends to a box is the
/// target box's ingress rules to decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaselineCategory {
    Registry,
    Cache,
}

impl BaselineCategory {
    /// The category's name as `min box policy` prints it and the logs record it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::Cache => "cache",
        }
    }
}

/// One category and its endpoints. An endpoint is a host name, or a subnet (`a.b.c.d/n`) admitted
/// as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineEntry {
    category: BaselineCategory,
    endpoints: Vec<String>,
}

impl BaselineEntry {
    /// The category this entry admits for.
    #[must_use]
    pub fn category(&self) -> BaselineCategory {
        self.category
    }

    /// The endpoints as configured, host names and subnets in their written order.
    #[must_use]
    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }

    /// The endpoints that parse as subnets. Any other endpoint is a host name, carried by
    /// [`Self::names`].
    #[must_use]
    pub fn cidrs(&self) -> Vec<Ipv4Cidr> {
        self.endpoints
            .iter()
            .filter_map(|cidr| Ipv4Cidr::parse(cidr))
            .collect()
    }

    /// The host-name endpoints, normalized to the form DNS names are matched in:
    /// ASCII-lowercased, root dot stripped.
    pub fn names(&self) -> impl Iterator<Item = String> + '_ {
        self.endpoints
            .iter()
            .filter(|endpoint| Ipv4Cidr::parse(endpoint).is_none())
            .map(|name| {
                let lowered = name.trim().to_ascii_lowercase();
                lowered.strip_suffix('.').unwrap_or(&lowered).to_string()
            })
            .filter(|name| !name.is_empty())
    }
}

/// Whether the gate decides a frame from the in-VM daemon's address by the enumeration, or leaves
/// it to the run path's interim node row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeBaselinePhase {
    /// Only tests construct it, but the gate's decision reads the arm by path, so the variant is
    /// live.
    Announced,
    InForce,
}

impl NodeBaselinePhase {
    /// The phase as `min box policy` prints it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Announced => "announced (node row's allow-all interim)",
            Self::InForce => "in force",
        }
    }
}

/// The phase the VM host runs the set in.
pub const NODE_BASELINE_PHASE: NodeBaselinePhase = NodeBaselinePhase::InForce;

/// The host of the package source repository that `[upstream]` names by default, which the in-VM
/// daemon git-fetches before a box launches. A deployment re-points the category with
/// [`BASELINE_REGISTRY_ENV`].
pub const DAEMON_REGISTRY_ENDPOINT: &str = "github.com";

/// The host of the daemon's default remote cache read location (`mctx`'s
/// `DEFAULT_REMOTE_CACHE_READ_URL`). A deployment re-points the category with
/// [`BASELINE_CACHE_ENV`].
pub const DAEMON_CACHE_ENDPOINT: &str = "cache.minimal.dev";

/// A comma-separated list of host names (`pkgs.example.com`) and subnets (`a.b.c.d/n`). Absent,
/// the category keeps [`DAEMON_REGISTRY_ENDPOINT`]. Set and empty, the category admits nothing.
pub const BASELINE_REGISTRY_ENV: &str = "MINVMD_BASELINE_REGISTRY";

/// Spelled like [`BASELINE_REGISTRY_ENV`]. Absent, the category keeps [`DAEMON_CACHE_ENDPOINT`].
pub const BASELINE_CACHE_ENV: &str = "MINVMD_BASELINE_CACHE";

/// The entries of the node-plane baseline set. Every category is always carried, so an emptied
/// category admits nothing and is never absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineEntries {
    entries: Vec<BaselineEntry>,
}

impl BaselineEntries {
    /// The built-in entries: the registry at [`DAEMON_REGISTRY_ENDPOINT`] and the cache at
    /// [`DAEMON_CACHE_ENDPOINT`], each replaced by [`BASELINE_REGISTRY_ENV`] or
    /// [`BASELINE_CACHE_ENV`] when set. The VM host reads them at VM start and the policy display
    /// reads them from its own environment, so the two show one set only when both run with the
    /// same environment.
    #[must_use]
    pub fn built_in() -> Self {
        let mut entries = Self {
            entries: vec![
                BaselineEntry {
                    category: BaselineCategory::Registry,
                    endpoints: vec![DAEMON_REGISTRY_ENDPOINT.to_string()],
                },
                BaselineEntry {
                    category: BaselineCategory::Cache,
                    endpoints: vec![DAEMON_CACHE_ENDPOINT.to_string()],
                },
            ],
        };
        if let Some(endpoints) = endpoints_from_env(BASELINE_REGISTRY_ENV) {
            entries.replace(BaselineCategory::Registry, endpoints);
        }
        if let Some(endpoints) = endpoints_from_env(BASELINE_CACHE_ENV) {
            entries.replace(BaselineCategory::Cache, endpoints);
        }
        entries
    }

    /// The entries in category order.
    #[must_use]
    pub fn entries(&self) -> &[BaselineEntry] {
        &self.entries
    }

    /// Replaces the endpoints of `category` and logs the change. A category the set does not carry
    /// is added rather than skipped, so configuring a category can never make it absent. An empty
    /// list is a category that admits nothing.
    pub fn replace(&mut self, category: BaselineCategory, endpoints: Vec<String>) {
        let existing = self
            .entries
            .iter_mut()
            .find(|entry| entry.category == category);
        let previous = existing
            .as_ref()
            .map(|entry| entry.endpoints.join(","))
            .unwrap_or_default();
        tracing::info!(
            entry = category.as_str(),
            previous = %previous,
            endpoints = %endpoints.join(","),
            "re-pointed a node-plane baseline entry",
        );
        match existing {
            Some(entry) => entry.endpoints = endpoints,
            None => self.entries.push(BaselineEntry {
                category,
                endpoints,
            }),
        }
    }

    /// One `category=endpoints` term per entry, for log lines. An empty category reads `(none)`.
    #[must_use]
    pub fn render(&self) -> String {
        self.entries
            .iter()
            .map(|entry| {
                let endpoints = if entry.endpoints.is_empty() {
                    "(none)".to_string()
                } else {
                    entry.endpoints.join(",")
                };
                format!("{}={endpoints}", entry.category.as_str())
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// A value that is not Unicode keeps the built-in endpoints and logs a warning that names the
/// variable.
fn endpoints_from_env(var: &str) -> Option<Vec<String>> {
    match std::env::var(var) {
        Ok(raw) => Some(endpoints_from_raw(var, &raw)),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            tracing::warn!(
                variable = var,
                "the node-plane baseline entry's variable is not valid Unicode; the built-in \
                 endpoints stay in force",
            );
            None
        }
    }
}

/// A term with a `/` must be an IPv4 subnet, and any other term must be a host name of letters,
/// digits, `-` and `.`. A term that is neither is skipped with a warning that names it, so a typo
/// narrows the set and never widens it. A bare IPv4 address is skipped with a warning that names
/// its `/32` subnet form.
fn endpoints_from_raw(var: &str, raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|term| !term.is_empty())
        .filter(|term| {
            if term.parse::<std::net::Ipv4Addr>().is_ok() {
                tracing::warn!(
                    variable = var,
                    term = %term,
                    "skipped a node-plane baseline endpoint that is a bare IPv4 address; \
                     write it as the subnet {term}/32",
                );
                return false;
            }
            let valid = if term.contains('/') {
                Ipv4Cidr::parse(term).is_some()
            } else {
                term.trim_end_matches('.').split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            };
            if !valid {
                tracing::warn!(
                    variable = var,
                    term = %term,
                    "skipped a node-plane baseline endpoint that is neither a host name nor an \
                     IPv4 subnet",
                );
            }
            valid
        })
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        BASELINE_CACHE_ENV, BASELINE_REGISTRY_ENV, BaselineCategory, BaselineEntries,
        BaselineEntry, DAEMON_CACHE_ENDPOINT, DAEMON_REGISTRY_ENDPOINT, NODE_BASELINE_PHASE,
        endpoints_from_env, endpoints_from_raw,
    };

    fn entry(entries: &BaselineEntries, category: BaselineCategory) -> &BaselineEntry {
        entries
            .entries()
            .iter()
            .find(|entry| entry.category() == category)
            .expect("the set carries every category")
    }

    #[test]
    fn built_in_entries_parse() {
        let built_in = BaselineEntries::built_in();
        assert_eq!(built_in.entries().len(), 2);
        assert_eq!(
            entry(&built_in, BaselineCategory::Registry).endpoints(),
            &[DAEMON_REGISTRY_ENDPOINT.to_string()]
        );
        assert_eq!(
            entry(&built_in, BaselineCategory::Cache).endpoints(),
            &[DAEMON_CACHE_ENDPOINT.to_string()]
        );
        assert_eq!(
            built_in.render(),
            "registry=github.com, cache=cache.minimal.dev"
        );
        assert_eq!(NODE_BASELINE_PHASE.as_str(), "in force");
        // This run sets neither variable, so the built-in endpoints stand.
        assert_eq!(endpoints_from_env(BASELINE_REGISTRY_ENV), None);
        assert_eq!(endpoints_from_env(BASELINE_CACHE_ENV), None);

        assert_eq!(
            endpoints_from_raw(
                BASELINE_REGISTRY_ENV,
                " pkgs.example.com , 203.0.113.0/24,,bad name,10.0.0.0/99,a..b,203.0.113.9 "
            ),
            vec!["pkgs.example.com".to_string(), "203.0.113.0/24".to_string()]
        );
        assert!(endpoints_from_raw(BASELINE_CACHE_ENV, "").is_empty());

        let mut emptied = built_in.clone();
        emptied.replace(
            BaselineCategory::Cache,
            endpoints_from_raw(BASELINE_CACHE_ENV, " "),
        );
        assert!(
            entry(&emptied, BaselineCategory::Cache)
                .endpoints()
                .is_empty(),
            "an emptied cache is carried and admits nothing, never absent"
        );
        assert_eq!(emptied.render(), "registry=github.com, cache=(none)");

        let mixed = BaselineEntry {
            category: BaselineCategory::Registry,
            endpoints: vec![
                "Pkgs.Example.COM.".to_string(),
                "203.0.113.0/24".to_string(),
            ],
        };
        assert_eq!(mixed.names().collect::<Vec<_>>(), vec!["pkgs.example.com"]);
        assert_eq!(mixed.cidrs().len(), 1);
    }
}
