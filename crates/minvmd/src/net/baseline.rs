//! The VM host's node-plane baseline set: the built-in entries that
//! [`boxes::core::baseline::BaselineEntries`] names, keyed to one switch fabric's node address,
//! with the host alias's fetch ports and the host exposures.
//!
//! The registry and cache entries are named endpoints, so the set admits a name's addresses only
//! as the node plane's own lookups resolve them, pinned by [`crate::net::dns_pins`]. An endpoint
//! spelled as a subnet (`a.b.c.d/n`) is admitted as it stands.
//!
//! A frame from the node address that wears the box mark is not decided by this set
//! ([`crate::net::egress_gate`]).

use crate::net::host_exposures::{Holder, HostExposure, HostExposures, PortRange};
pub(crate) use boxes::core::baseline::{BaselineCategory, BaselineEntry, NodeBaselinePhase};
use boxes::core::baseline::{BaselineEntries, NODE_BASELINE_PHASE};
#[cfg(test)]
pub(crate) use boxes::core::baseline::{DAEMON_CACHE_ENDPOINT, DAEMON_REGISTRY_ENDPOINT};
#[cfg(test)]
use boxes::core::egress::EgressRules;
use std::sync::Arc;
use switch::SwitchSubnet;

pub(crate) const HOST_ALIAS_NAME: &str = "host.min.internal";

pub(crate) const ALIAS_FETCH_PROTOCOL: u8 = boxes::core::egress::IPPROTO_TCP;

/// The gate pins these to its own fetch ports, so the two cannot drift.
pub(crate) const ALIAS_FETCH_PORTS: [u16; 1] = [443];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodePlaneBaseline {
    node_addr: [u8; 4],
    #[cfg(test)]
    resolver: [u8; 4],
    entries: BaselineEntries,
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
    /// The built-in entries ([`BaselineEntries::built_in`]) applied to one switch fabric.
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
        Self::from_entries(subnet, BaselineEntries::built_in())
    }

    #[must_use]
    pub(crate) fn node_addr(&self) -> [u8; 4] {
        self.node_addr
    }

    #[must_use]
    pub fn entries(&self) -> &[BaselineEntry] {
        self.entries.entries()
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
        for entry in self.entries() {
            for name in entry.names() {
                match named.iter_mut().find(|(known, _)| *known == name) {
                    Some((_, categories)) if !categories.contains(&entry.category()) => {
                        categories.push(entry.category());
                    }
                    Some(_) => {}
                    None => named.push((name, vec![entry.category()])),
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
    pub(crate) fn render(&self) -> String {
        self.entries.render()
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

    fn replace(&mut self, category: BaselineCategory, endpoints: Vec<String>) {
        self.entries.replace(category, endpoints);
        #[cfg(test)]
        {
            self.rules = Self::compile_rules(self.entries.entries(), self.resolver, self.node_addr);
        }
        self.alias_ports = Self::compile_alias_ports(self.entries.entries(), self.alias);
    }

    /// The host exposures start empty, the alias closed. The run path hands the live table in.
    fn from_entries(subnet: SwitchSubnet, entries: BaselineEntries) -> Self {
        let node_addr = subnet.daemon_ip().octets();
        let alias = subnet.host_alias().octets();
        Self {
            node_addr,
            #[cfg(test)]
            resolver: subnet.dns_server().octets(),
            #[cfg(test)]
            rules: Self::compile_rules(entries.entries(), subnet.dns_server().octets(), node_addr),
            alias,
            alias_ports: Self::compile_alias_ports(entries.entries(), alias),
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
        BaselineCategory, BaselineEntry, DAEMON_CACHE_ENDPOINT, DAEMON_REGISTRY_ENDPOINT,
        NodeBaselinePhase, NodePlaneBaseline,
    };
    use boxes::core::baseline::BaselineEntries;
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
    fn vm_host_applies_the_built_in_entries() {
        let (log, _guard) = crate::net::egress_gate::test_support::capture_log();
        let baseline = NodePlaneBaseline::built_in(SUBNET);

        assert_eq!(baseline.entries(), BaselineEntries::built_in().entries());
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
        assert!(
            re_registered
                .rules()
                .allow_subnets()
                .unwrap_or_default()
                .iter()
                .any(|cidr| cidr.contains([10, 9, 0, 1])),
            "a re-pointed subnet is compiled into the rules"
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
}
