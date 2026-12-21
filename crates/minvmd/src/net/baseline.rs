//! The node-plane baseline set: the built-in registry and cache categories that the in-VM daemon's
//! own traffic may reach on a host that is un-enrolled.
//!
//! The registry and cache entries are named endpoints, so the set admits a name's addresses only
//! as the node plane's own lookups resolve them, pinned by [`crate::net::dns_pins`]. An endpoint
//! spelled as a subnet (`a.b.c.d/n`) is admitted as it stands.
//!
//! A frame from the node address that wears the box mark is not decided by this set
//! ([`crate::net::egress_gate`]).

use crate::net::host_exposures::{Holder, HostExposure, HostExposures, PortRange};
#[cfg(test)]
use boxes::core::egress::EgressRules;
use boxes::core::egress::Ipv4Cidr;
use std::sync::Arc;
use switch::SwitchSubnet;

/// The set never covers the switch fabric itself: a frame the node plane sends to a box is the
/// target box's ingress rules to decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaselineCategory {
    Registry,
    Cache,
}

impl BaselineCategory {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::Cache => "cache",
        }
    }
}

/// An endpoint is a host name, whose addresses the node plane's own lookups pin, or a subnet
/// (`a.b.c.d/n`) admitted as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineEntry {
    category: BaselineCategory,
    endpoints: Vec<String>,
}

impl BaselineEntry {
    #[must_use]
    pub fn category(&self) -> BaselineCategory {
        self.category
    }

    #[must_use]
    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }

    /// An endpoint that does not parse as a subnet is a host name, carried by [`Self::names`].
    fn cidrs(&self) -> Vec<Ipv4Cidr> {
        self.endpoints
            .iter()
            .filter_map(|cidr| Ipv4Cidr::parse(cidr))
            .collect()
    }

    /// Normalized to the form DNS names are matched in: ASCII-lowercased, root dot stripped.
    pub(crate) fn names(&self) -> impl Iterator<Item = String> + '_ {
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
    /// Only tests construct it ([`NodePlaneBaseline::announced`]), but the gate's decision reads
    /// the arm by path, so the variant is live.
    Announced,
    InForce,
}

impl NodeBaselinePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Announced => "announced (node row's allow-all interim)",
            Self::InForce => "in force",
        }
    }
}

pub(crate) const NODE_BASELINE_PHASE: NodeBaselinePhase = NodeBaselinePhase::InForce;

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
pub(crate) const BASELINE_REGISTRY_ENV: &str = "MINVMD_BASELINE_REGISTRY";

/// Spelled like [`BASELINE_REGISTRY_ENV`]. Absent, the category keeps [`DAEMON_CACHE_ENDPOINT`].
pub(crate) const BASELINE_CACHE_ENV: &str = "MINVMD_BASELINE_CACHE";

/// A value that is not Unicode keeps the built-in endpoints and logs a warning that names the
/// variable.
fn baseline_endpoints_from_env(var: &str) -> Option<Vec<String>> {
    match std::env::var(var) {
        Ok(raw) => Some(baseline_endpoints_from_raw(var, &raw)),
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
fn baseline_endpoints_from_raw(var: &str, raw: &str) -> Vec<String> {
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

pub(crate) const HOST_ALIAS_NAME: &str = "host.min.internal";

pub(crate) const ALIAS_FETCH_PROTOCOL: u8 = boxes::core::egress::IPPROTO_TCP;

/// The gate pins these to its own fetch ports, so the two cannot drift.
pub(crate) const ALIAS_FETCH_PORTS: [u16; 1] = [443];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodePlaneBaseline {
    node_addr: [u8; 4],
    #[cfg(test)]
    resolver: [u8; 4],
    entries: Vec<BaselineEntry>,
    /// A named endpoint is not in it: its addresses are the node plane's own pins.
    #[cfg(test)]
    rules: EgressRules,
    phase: NodeBaselinePhase,
    alias: [u8; 4],
    alias_ports: Vec<PortRange>,
    /// The gate opens the alias at these ports for every row, and the row's own rules decide the
    /// flow from there.
    host_exposure: HostExposures,
}

impl NodePlaneBaseline {
    /// The built-in enumeration for one switch fabric: the registry at
    /// [`DAEMON_REGISTRY_ENDPOINT`] and the cache at [`DAEMON_CACHE_ENDPOINT`], each replaced by
    /// [`BASELINE_REGISTRY_ENV`] or [`BASELINE_CACHE_ENV`] when set. The VM host daemon reads them
    /// at VM start and the policy display reads them from its own environment, so the two show
    /// one set only when both run with the same environment.
    ///
    /// The set carries no row for the switch fabric itself. A node-plane frame aimed at a box's
    /// lease is the target box's ingress to decide, and the gate's in-force arm passes it on to
    /// the switch.
    ///
    /// The compiled set is keyed to the in-VM daemon's own address as its lease, so the verdict
    /// rejects any frame wearing another source. The resolver's carve-out keeps the node
    /// resolving, which is how its named endpoints get pinned.
    #[must_use]
    pub fn built_in(subnet: SwitchSubnet) -> Self {
        let mut baseline = Self::from_entries(
            subnet,
            vec![
                BaselineEntry {
                    category: BaselineCategory::Registry,
                    endpoints: vec![DAEMON_REGISTRY_ENDPOINT.to_string()],
                },
                BaselineEntry {
                    category: BaselineCategory::Cache,
                    endpoints: vec![DAEMON_CACHE_ENDPOINT.to_string()],
                },
            ],
        );
        if let Some(endpoints) = baseline_endpoints_from_env(BASELINE_REGISTRY_ENV) {
            baseline = baseline.with_registry(endpoints);
        }
        if let Some(endpoints) = baseline_endpoints_from_env(BASELINE_CACHE_ENV) {
            baseline = baseline.with_cache(endpoints);
        }
        baseline
    }

    #[must_use]
    pub(crate) fn node_addr(&self) -> [u8; 4] {
        self.node_addr
    }

    #[must_use]
    pub fn entries(&self) -> &[BaselineEntry] {
        &self.entries
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn rules(&self) -> &EgressRules {
        &self.rules
    }

    #[must_use]
    pub fn phase(&self) -> NodeBaselinePhase {
        self.phase
    }

    /// One name can serve two categories, the built-in registry and cache among them.
    #[must_use]
    pub(crate) fn named_endpoints(&self) -> Vec<(String, Vec<BaselineCategory>)> {
        let mut named: Vec<(String, Vec<BaselineCategory>)> = Vec::new();
        for entry in &self.entries {
            for name in entry.names() {
                match named.iter_mut().find(|(known, _)| *known == name) {
                    Some((_, categories)) if !categories.contains(&entry.category) => {
                        categories.push(entry.category);
                    }
                    Some(_) => {}
                    None => named.push((name, vec![entry.category])),
                }
            }
        }
        named
    }

    #[must_use]
    pub(crate) fn host_exposure_ports(&self, held: &[Holder]) -> Arc<[HostExposure]> {
        self.host_exposure.current(held)
    }

    /// The gate reads this for the node-plane identity alone. A box row and the host-address
    /// cohort never get it.
    #[must_use]
    pub(crate) fn alias_ports(&self) -> &[PortRange] {
        &self.alias_ports
    }

    /// The compiled set is untouched: the list scopes the alias alone.
    #[cfg(test)]
    #[must_use]
    pub fn with_host_exposure(self, ports: Vec<HostExposure>) -> Self {
        self.with_host_exposures(HostExposures::fixed(ports))
    }

    #[must_use]
    pub fn with_host_exposures(mut self, exposures: HostExposures) -> Self {
        self.host_exposure = exposures;
        self
    }

    #[must_use]
    pub(crate) fn render_host_exposure(&self) -> String {
        self.host_exposure.render()
    }

    #[must_use]
    pub fn display_endpoints(&self, entry: &BaselineEntry) -> Vec<String> {
        entry.endpoints.clone()
    }

    #[must_use]
    pub(crate) fn render(&self) -> String {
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

    /// An empty list is a registry that admits nothing, not an absent one, so the category stays
    /// carried.
    #[must_use]
    pub fn with_registry(mut self, endpoints: Vec<String>) -> Self {
        self.replace(BaselineCategory::Registry, endpoints);
        self
    }

    #[must_use]
    pub fn with_cache(mut self, endpoints: Vec<String>) -> Self {
        self.replace(BaselineCategory::Cache, endpoints);
        self
    }

    #[cfg(test)]
    pub(crate) fn announced(mut self) -> Self {
        self.phase = NodeBaselinePhase::Announced;
        self
    }

    /// A category the enumeration does not carry is added rather than skipped, so configuring a
    /// category can never make it absent.
    fn replace(&mut self, category: BaselineCategory, endpoints: Vec<String>) {
        let previous = match self
            .entries
            .iter_mut()
            .find(|entry| entry.category == category)
        {
            Some(entry) => std::mem::replace(&mut entry.endpoints, endpoints.clone()),
            None => {
                self.entries.push(BaselineEntry {
                    category,
                    endpoints: endpoints.clone(),
                });
                Vec::new()
            }
        };
        tracing::info!(
            entry = category.as_str(),
            previous = %previous.join(","),
            endpoints = %endpoints.join(","),
            "re-pointed a node-plane baseline entry",
        );
        #[cfg(test)]
        {
            self.rules = Self::compile_rules(&self.entries, self.resolver, self.node_addr);
        }
        self.alias_ports = Self::compile_alias_ports(&self.entries, self.alias);
    }

    /// The host exposures start empty, the alias closed. The run path hands the live table in.
    fn from_entries(subnet: SwitchSubnet, entries: Vec<BaselineEntry>) -> Self {
        let node_addr = subnet.daemon_ip().octets();
        let alias = subnet.host_alias().octets();
        Self {
            node_addr,
            #[cfg(test)]
            resolver: subnet.dns_server().octets(),
            #[cfg(test)]
            rules: Self::compile_rules(&entries, subnet.dns_server().octets(), node_addr),
            alias,
            alias_ports: Self::compile_alias_ports(&entries, alias),
            entries,
            phase: NODE_BASELINE_PHASE,
            host_exposure: HostExposures::fixed(Vec::new()),
        }
    }

    fn compile_alias_ports(entries: &[BaselineEntry], alias: [u8; 4]) -> Vec<PortRange> {
        let names_alias = entries.iter().any(|entry| {
            entry.cidrs().iter().any(|cidr| cidr.contains(alias))
                || entry.names().any(|name| name == HOST_ALIAS_NAME)
        });
        if names_alias {
            ALIAS_FETCH_PORTS.iter().map(|&port| (port, port)).collect()
        } else {
            Vec::new()
        }
    }

    #[cfg(test)]
    fn compile_rules(
        entries: &[BaselineEntry],
        resolver: [u8; 4],
        node_addr: [u8; 4],
    ) -> EgressRules {
        let admitted = entries
            .iter()
            .flat_map(BaselineEntry::cidrs)
            .collect::<Vec<_>>();
        EgressRules::new(None, Some(admitted), None, resolver, node_addr)
    }
}

#[cfg(test)]
mod tests {
    use super::HostExposure;
    use super::{
        BASELINE_CACHE_ENV, BASELINE_REGISTRY_ENV, BaselineCategory, BaselineEntry,
        DAEMON_CACHE_ENDPOINT, DAEMON_REGISTRY_ENDPOINT, NodeBaselinePhase, NodePlaneBaseline,
        baseline_endpoints_from_env, baseline_endpoints_from_raw,
    };
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use switch::SwitchSubnet;

    const SUBNET: SwitchSubnet = switch::DEFAULT_SUBNET;

    fn entry(baseline: &NodePlaneBaseline, category: BaselineCategory) -> &BaselineEntry {
        baseline
            .entries()
            .iter()
            .find(|entry| entry.category() == category)
            .expect("the enumeration carries every category")
    }

    fn first_endpoint(baseline: &NodePlaneBaseline, category: BaselineCategory) -> [u8; 4] {
        let cidr = entry(baseline, category)
            .endpoints()
            .first()
            .expect("the category carries an endpoint");
        let addr = cidr
            .split_once('/')
            .expect("an endpoint is spelled `a.b.c.d/n`")
            .0;
        Ipv4Addr::from_str(addr)
            .expect("an endpoint's address parses")
            .octets()
    }

    #[test]
    fn baseline_enumeration_always_carries_registry_and_cache() {
        let (log, _guard) = crate::net::egress_gate::test_support::capture_log();
        let baseline = NodePlaneBaseline::built_in(SUBNET);

        assert_eq!(baseline.entries().len(), 2);
        assert_eq!(
            entry(&baseline, BaselineCategory::Registry).endpoints(),
            &[DAEMON_REGISTRY_ENDPOINT.to_string()]
        );
        assert_eq!(
            entry(&baseline, BaselineCategory::Cache).endpoints(),
            &[DAEMON_CACHE_ENDPOINT.to_string()]
        );
        assert_eq!(
            baseline.named_endpoints(),
            vec![
                ("github.com".to_string(), vec![BaselineCategory::Registry]),
                (
                    "cache.minimal.dev".to_string(),
                    vec![BaselineCategory::Cache]
                ),
            ]
        );
        assert_eq!(baseline.node_addr(), SUBNET.daemon_ip().octets());
        assert_eq!(baseline.phase(), NodeBaselinePhase::InForce);
        assert_eq!(baseline.phase().as_str(), "in force");

        assert_eq!(
            baseline_endpoints_from_raw(
                BASELINE_REGISTRY_ENV,
                " pkgs.example.com , 203.0.113.0/24,,bad name,10.0.0.0/99,a..b,203.0.113.9 "
            ),
            vec!["pkgs.example.com".to_string(), "203.0.113.0/24".to_string()]
        );
        assert!(baseline_endpoints_from_raw(BASELINE_CACHE_ENV, "").is_empty());
        let emptied = baseline
            .clone()
            .with_cache(baseline_endpoints_from_raw(BASELINE_CACHE_ENV, " "));
        assert!(
            entry(&emptied, BaselineCategory::Cache)
                .endpoints()
                .is_empty(),
            "an emptied cache is carried and admits nothing, never absent"
        );
        // This run sets neither variable, so the built-in endpoints stand.
        assert_eq!(baseline_endpoints_from_env(BASELINE_REGISTRY_ENV), None);
        assert_eq!(baseline_endpoints_from_env(BASELINE_CACHE_ENV), None);

        let cache_endpoints = entry(&baseline, BaselineCategory::Cache)
            .endpoints()
            .to_vec();
        let re_registered = baseline.with_registry(vec!["10.9.0.0/16".to_string()]);
        assert_eq!(
            entry(&re_registered, BaselineCategory::Registry).endpoints(),
            &["10.9.0.0/16".to_string()]
        );
        assert_eq!(
            entry(&re_registered, BaselineCategory::Cache).endpoints(),
            cache_endpoints,
        );

        let registry_endpoints = entry(&re_registered, BaselineCategory::Registry)
            .endpoints()
            .to_vec();
        let re_cached = re_registered.with_cache(vec!["10.8.0.0/16".to_string()]);
        assert_eq!(
            entry(&re_cached, BaselineCategory::Cache).endpoints(),
            &["10.8.0.0/16".to_string()]
        );
        assert_eq!(
            entry(&re_cached, BaselineCategory::Registry).endpoints(),
            registry_endpoints,
        );

        let logged = log.contents();
        for line in [
            "entry=\"registry\" previous=github.com endpoints=10.9.0.0/16",
            "entry=\"cache\" previous=cache.minimal.dev endpoints=10.8.0.0/16",
        ] {
            assert!(
                logged.contains(line) && logged.contains("re-pointed a node-plane baseline entry"),
                "each re-pointing is logged ({line}), got: {logged}"
            );
        }

        let emptied = re_cached.clone().with_registry(Vec::new());
        assert_eq!(emptied.entries().len(), 2);
        assert!(
            entry(&emptied, BaselineCategory::Registry)
                .endpoints()
                .is_empty()
        );
        assert_eq!(emptied.render(), "registry=(none), cache=10.8.0.0/16");
    }

    #[test]
    fn baseline_rules_admit_the_enumerated_categories_alone() {
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let alias = SUBNET.host_alias().octets();
        assert!(
            baseline.alias_ports().is_empty(),
            "the built-in categories name no endpoint at the host alias"
        );
        let at_alias = baseline
            .clone()
            .with_cache(vec![format!("{}/32", Ipv4Addr::from(alias))]);
        assert_eq!(
            at_alias.alias_ports(),
            &[(443, 443)],
            "a cache at the host alias opens the fetch port alone"
        );
        let by_name = baseline
            .clone()
            .with_registry(vec!["Host.Min.Internal.".to_string()]);
        assert_eq!(by_name.alias_ports(), &[(443, 443)]);
        let elsewhere = baseline
            .clone()
            .with_cache(vec!["203.0.113.0/24".to_string()]);
        assert!(
            elsewhere.alias_ports().is_empty(),
            "a subnet that does not cover the alias opens nothing there"
        );
    }

    /// What the gate outside the VM does with one frame the node address sends under `baseline`:
    /// `Ok(())` when the frame reaches the switch, or the rule the gate logged for its refusal.
    /// A DNS query from the node, which the gate always passes, marks the end of the decision.
    async fn gate_answer(baseline: NodePlaneBaseline, frame: Vec<u8>) -> Result<(), String> {
        use crate::box_registry::BoxRegistry;
        use crate::net::egress_gate::UNREGISTERED_SOURCE_PHASE;
        use crate::net::egress_gate::test_support::{
            expect_frame, gate_over_with_node_baseline, send_frame,
        };

        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let node = Ipv4Addr::from(baseline.node_addr());
        let mut h =
            gate_over_with_node_baseline(registry, UNREGISTERED_SOURCE_PHASE, baseline).await;
        let marker = crate::net::dns_pins::tests::udp_payload_frame(
            node,
            40001,
            SUBNET.dns_server(),
            53,
            &crate::net::dns_pins::tests::dns_query_of(&[(
                crate::net::dns_pins::tests::qname("cache.minimal.dev."),
                hickory_proto::rr::RecordType::A,
            )]),
        );
        send_frame(&mut h.guest, &frame).await;
        send_frame(&mut h.guest, &marker).await;
        let first = expect_frame(&mut h.switch).await;
        if first == frame {
            assert_eq!(
                expect_frame(&mut h.switch).await,
                marker,
                "the marker follows the admitted frame"
            );
            return Ok(());
        }
        assert_eq!(first, marker, "the gate passed a frame that was never sent");
        let logged = h.log.contents();
        let rule = logged
            .split("rule_matched=")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .map(|rule| rule.trim_matches('"').to_string());
        Err(rule.unwrap_or_else(|| format!("no rule logged: {logged}")))
    }

    /// The baseline's entries, built in and re-pointed, are decided by the gate outside the VM
    /// through the shared decision: the node reaches each category's endpoint, and nothing else.
    #[tokio::test]
    async fn baseline_entries_hold_under_the_shared_decision() {
        use crate::net::egress_gate::test_support::ipv4_frame;
        const TCP: u8 = 6;

        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let node = baseline.node_addr();
        let re_cached = baseline
            .clone()
            .with_registry(vec!["10.9.0.0/16".to_string()])
            .with_cache(vec!["10.8.0.0/16".to_string()]);
        for category in [BaselineCategory::Registry, BaselineCategory::Cache] {
            let endpoint = first_endpoint(&re_cached, category);
            assert_eq!(
                gate_answer(re_cached.clone(), ipv4_frame(node, TCP, endpoint, 443)).await,
                Ok(()),
                "the re-pointed {} endpoint is admitted",
                category.as_str()
            );
        }
        let cases = [
            (
                "a destination no category names",
                re_cached.clone(),
                ipv4_frame(node, TCP, [8, 8, 8, 8], 443),
                "egress-node-plane-unpinned",
            ),
            (
                "the host alias, which no built-in category names",
                baseline.clone(),
                ipv4_frame(node, TCP, SUBNET.host_alias().octets(), 443),
                "host-alias",
            ),
            (
                "a public address under the built-in set",
                baseline.clone(),
                ipv4_frame(node, TCP, [8, 8, 8, 8], 443),
                "egress-node-plane-unpinned",
            ),
            (
                "a source that is not the node address",
                baseline.clone(),
                ipv4_frame([100, 64, 0, 9], TCP, [8, 8, 8, 8], 443),
                "egress-unregistered-source",
            ),
        ];
        let mut failures = Vec::new();
        for (what, baseline, frame, rule) in cases {
            let answer = gate_answer(baseline, frame).await;
            if answer != Err(rule.to_string()) {
                failures.push(format!(
                    "{what}: expected refusal as {rule}, got {answer:?}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn baseline_carries_the_configured_host_exposures() {
        let built_in = NodePlaneBaseline::built_in(SUBNET);
        assert!(
            built_in.host_exposure_ports(&[]).is_empty(),
            "the built-in enumeration carries no host exposure"
        );
        let re_exposed = built_in.with_host_exposure(vec![HostExposure::tcp(8080)]);
        assert_eq!(
            &*re_exposed.host_exposure_ports(&[]),
            &[HostExposure::tcp(8080)],
            "the builder sets the list"
        );
        let cleared = re_exposed.with_host_exposure(vec![]);
        assert!(
            cleared.host_exposure_ports(&[]).is_empty(),
            "a cleared list is carried empty"
        );
    }

    #[test]
    fn display_endpoints_spell_the_entries() {
        let baseline =
            NodePlaneBaseline::built_in(SUBNET).with_cache(vec!["198.51.100.0/24".to_owned()]);
        assert_eq!(
            baseline.display_endpoints(entry(&baseline, BaselineCategory::Registry)),
            vec!["github.com".to_owned()]
        );
        assert_eq!(
            baseline.display_endpoints(entry(&baseline, BaselineCategory::Cache)),
            vec!["198.51.100.0/24".to_owned()]
        );
    }
}
