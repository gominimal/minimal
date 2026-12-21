//! `min session policy`: rendering the effective box policy as text or JSON.

use super::*;

/// The note a create prints for an own-address box that declares no egress while
/// the deny-all default is in force. `None` under `Announced`, where an absent section still
/// allows all. The caller checks the daemon's opt-out, which only the create reply carries.
pub fn deny_all_default_notice(
    phase: boxes::EgressDefaultPhase,
    mode_layer: Option<&str>,
) -> Option<String> {
    if phase == boxes::EgressDefaultPhase::Announced {
        return None;
    }
    let (why, file_remedy) = match mode_layer {
        Some(layer) => (
            format!(
                "{layer} in {file} sets network.mode = \"own_ip\" and no egress rules, so the \
                 box gets the deny-all default",
                file = mfile::MFILE_NAME
            ),
            format!(", or set network.egress in {layer}"),
        ),
        None => (
            "a --network own_ip box with no egress rules gets the deny-all default".to_owned(),
            String::new(),
        ),
    };
    Some(format!(
        "This box can reach no external address: {why}. To allow outbound traffic, start a \
         new box with --allow-subnets or --allow-dns-hosts, for example --allow-dns-hosts \
         github.com{file_remedy}."
    ))
}

/// Writes the classifier advisory from a create reply verbatim, or nothing when the reply carries
/// none. The advisory is never a prompt: activation prints it and does not wait for an answer.
pub fn write_classifier_advisory(
    out: &mut impl std::io::Write,
    created: &minimald_rpc::CreateSessionResponse,
) -> std::io::Result<()> {
    if let Some(advisory) = created.classifier_advisory.as_deref() {
        writeln!(out, "{advisory}")?;
    }
    Ok(())
}

/// The words `min session policy` and `min ls` both print for a box's egress posture. A default
/// is marked as one, a declared deny-all is not.
#[must_use]
pub fn egress_posture_words(posture: minimald_rpc::EgressPosture) -> &'static str {
    match posture {
        minimald_rpc::EgressPosture::DenyAllDefault => "deny-all (default)",
        minimald_rpc::EgressPosture::AllowAllDefault => "allow-all (default)",
        minimald_rpc::EgressPosture::DenyAll => "deny-all",
        minimald_rpc::EgressPosture::DeclaredRules => "declared rules",
        minimald_rpc::EgressPosture::NoNetwork => "no network",
    }
}

/// The EGRESS cell `min ls` prints: the posture words, with `; per-box enforcement none` appended
/// for a host-address box this host cannot decide per box. `-` when no posture was reported.
#[must_use]
pub fn egress_posture_cell(
    posture: Option<minimald_rpc::EgressPosture>,
    host_ip_enforcement: Option<boxes::HostIpEnforcement>,
) -> String {
    let Some(posture) = posture else {
        return "-".to_string();
    };
    let words = egress_posture_words(posture);
    match host_ip_enforcement {
        Some(boxes::HostIpEnforcement::None) => format!("{words}; per-box enforcement none"),
        _ => words.to_string(),
    }
}

/// Renders a session's effective policy as text: egress, the node-plane baseline set, and
/// ingress. A box that declared no egress prints the default its daemon resolved to, marked
/// `(default)`, so it never reads like a declared deny-all.
///
/// `host_ip_enforcement` adds the `per-box enforcement` row and is `None` when the daemon
/// reported none. `fabric` is the switch plan of the VM host whose gate applies the baseline set,
/// and `None` where no host-side helper gates the switch (the native daemon). A none box prints one line in place of
/// both blocks. A host-address box omits ingress and the baseline set, because it shares its
/// host's namespace.
pub fn format_policy(
    out: &mut impl std::io::Write,
    effective: &boxes::EffectiveBoxPolicy,
    network: boxes::NetworkMode,
    host_ip_enforcement: Option<boxes::HostIpEnforcement>,
    shared_port_collisions: &[minimald_rpc::SharedPortCollision],
    fabric: Option<switch::SwitchSubnet>,
) -> Result<(), anyhow::Error> {
    format_policy_on_host(
        out,
        effective,
        network,
        host_ip_enforcement,
        shared_port_collisions,
        fabric,
        false,
    )
}

/// [`format_policy`], told whether the box runs on a native host. `native_host` is not derived
/// from `fabric`, which names a switch plan and says nothing about the host. On a native host a
/// host-address box prints a row saying the host exposures do not apply.
pub fn format_policy_on_host(
    out: &mut impl std::io::Write,
    effective: &boxes::EffectiveBoxPolicy,
    network: boxes::NetworkMode,
    host_ip_enforcement: Option<boxes::HostIpEnforcement>,
    shared_port_collisions: &[minimald_rpc::SharedPortCollision],
    fabric: Option<switch::SwitchSubnet>,
    native_host: bool,
) -> Result<(), anyhow::Error> {
    // A host-address box's credentialed-upstream lane is in effect on a VM host only.
    let host_kind = if native_host {
        paths::HostKind::Minimald
    } else {
        paths::HostKind::Minvmd
    };
    if network == boxes::NetworkMode::NoNet {
        writeln!(out, "This box has no network (--network none)")?;
        // A declared lane is still shown, marked as not in effect.
        if effective.credentialed_upstream.is_some() {
            writeln!(
                out,
                "  {}",
                boxes::CredentialedUpstream::policy_row(network, host_kind)
            )?;
        }
        return Ok(());
    }
    writeln!(out, "egress")?;
    let posture = minimald_rpc::EgressPosture::of(&effective.egress, network);
    if posture != minimald_rpc::EgressPosture::DeclaredRules {
        // Printed by name because a declared deny-all has every list empty, which would render as
        // blank rows. Only the defaults carry the `(default)` mark.
        writeln!(out, "  {}", egress_posture_words(posture))?;
    } else if let boxes::EffectiveEgress::Declared(egress) = &effective.egress {
        write_rules(out, "subnets", egress.allow_subnets.as_ref(), "allow-all")?;
        write_rules(
            out,
            "dns hosts",
            egress.allow_dns_hosts.as_ref(),
            "allow-all",
        )?;
        match &egress.allow_protocols {
            None => writeln!(out, "  protocols  allow-all")?,
            Some(protos) => writeln!(
                out,
                "  protocols  {}",
                protos
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )?,
        }
        write_rules(out, "deny subnets", egress.deny_subnets.as_ref(), "(none)")?;
    }
    // A host-address box's verdict is decided on the host's cgroup tree, so this row says whether
    // the rules above are decided per box. A `deny-all` beside `none` is the declared posture
    // beside the state the box runs in. Printed only when the daemon reported a state.
    if let Some(enforcement) = host_ip_enforcement {
        writeln!(out, "  per-box enforcement  {}", enforcement.machine_str())?;
    }
    // The lane admits frames to the egress proxy's listener, a destination the rules above never
    // decide. Printed only when the policy declares one. Other modes still show a declared lane,
    // marked `(not in effect: <mode> box)`. The text is shared with the `min dash` detail pane.
    if effective.credentialed_upstream.is_some() {
        writeln!(
            out,
            "  {}",
            boxes::CredentialedUpstream::policy_row(network, host_kind)
        )?;
    }
    // A host-address box on a native host runs in the host's own network namespace, so no gate
    // applies the host exposures table to it. On a VM-backed host the row is not printed.
    if network == boxes::NetworkMode::HostNet && native_host {
        writeln!(
            out,
            "  host exposures  not applied: this box shares the host's network"
        )?;
    }
    // The node-plane baseline set: the categories Minimal's own in-VM downloads may reach, one row
    // each. Own-address modes only, and only with a named fabric, because only a VM host's gate
    // applies the set. The phase says whether the set already bounds those downloads.
    if network == boxes::NetworkMode::OwnIp && fabric.is_some() {
        writeln!(
            out,
            "destinations for Minimal's own downloads in this VM (not this box's rules): {}",
            boxes::core::baseline::NODE_BASELINE_PHASE.as_str()
        )?;
        for entry in boxes::core::baseline::BaselineEntries::built_in().entries() {
            writeln!(
                out,
                "  {}  {}",
                entry.category().as_str(),
                entry.endpoints().join(", ")
            )?;
        }
    }
    // A host-address box shares its host's namespace and has no per-session ingress policy, and
    // `deny-all` there would claim a deny rule exists.
    if network != boxes::NetworkMode::HostNet {
        writeln!(out, "ingress")?;
        // The dynamic row is the resolved stance, printed whether or not anything was declared.
        // An absent setting evaluates as deny and carries the `(default)` mark. The static half
        // keeps its own deny-all line for the declared mappings.
        let dynamic_ingress = match effective
            .ingress
            .as_ref()
            .and_then(|ingress| ingress.dynamic_ingress)
        {
            Some(mode) => mode.to_string(),
            None => format!("{} (default)", boxes::DynamicIngress::Deny),
        };
        let dynamic_range = effective
            .ingress
            .as_ref()
            .and_then(|ingress| ingress.dynamic_allowed_range);
        match &effective.ingress {
            None => writeln!(out, "  deny-all")?,
            Some(ingress) => {
                if ingress.port_mappings.is_empty()
                    && ingress.dynamic_allowed_range.is_none()
                    && ingress.dynamic_ingress.is_none()
                {
                    writeln!(out, "  deny-all")?;
                }
                for mapping in &ingress.port_mappings {
                    // A port that another box at the same shared loopback address holds is served
                    // by that box, so the row says whose it is.
                    let held_by = shared_port_collisions
                        .iter()
                        .find(|c| c.port == mapping.external_port)
                        .map(|c| format!(" (held by {})", c.held_by));
                    match held_by {
                        Some(mark) => writeln!(
                            out,
                            "  {}  :{} → :{}{}",
                            mapping.proto, mapping.external_port, mapping.internal_port, mark
                        )?,
                        None => writeln!(
                            out,
                            "  {}  :{} → :{}",
                            mapping.proto, mapping.external_port, mapping.internal_port
                        )?,
                    }
                }
            }
        }
        if let Some((lo, hi)) = dynamic_range {
            writeln!(out, "  dynamic ports  {lo}–{hi}")?;
        }
        writeln!(out, "  dynamic ingress  {dynamic_ingress}")?;
    }
    Ok(())
}

/// Writes one row per port the box published at runtime, shaped like the declared mapping rows.
/// A pending row comes from an older daemon whose relay gate did not admit the publish. A row
/// from a daemon that does not report `pending` says reachability is unknown. Writes nothing when
/// the box published nothing, so no empty header appears.
pub fn write_live_ingress(
    out: &mut impl std::io::Write,
    live: &[minimald_rpc::LiveMapping],
) -> Result<(), anyhow::Error> {
    if live.is_empty() {
        return Ok(());
    }
    writeln!(out, "live ingress (published at runtime)")?;
    for mapping in live {
        let reachability = match mapping.pending {
            Some(true) => "  (pending; not yet reachable)",
            Some(false) => "",
            // A daemon that predates the field: unknown, not reachable.
            None => "  (reachability unknown: the running daemon is older than this min)",
        };
        writeln!(
            out,
            "  {}  {} → :{}{}",
            mapping.proto, mapping.local, mapping.internal_port, reachability
        )?;
    }
    Ok(())
}

/// Warns, one line per port, about permitted listening ports left unpublished because their
/// audit record could not be written. A listen-publish has no caller to answer, so this is where
/// the failure reaches the user. Writes nothing for an empty list.
pub fn write_unaudited_listen_ports(
    out: &mut impl std::io::Write,
    ports: &[u16],
    audit_log: Option<&str>,
) -> Result<(), anyhow::Error> {
    let audit_log = audit_log.map_or_else(
        || "the audit log".to_string(),
        |path| format!("the audit log {path}"),
    );
    for port in ports {
        writeln!(
            out,
            "warning: port {port} is allowed but not reachable yet: Minimal could not write \
             {audit_log}. The port is published once that log can be written."
        )?;
    }
    Ok(())
}

fn refused_at(unix_secs: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(unix_secs, 0).map_or_else(
        || unix_secs.to_string(),
        |at| at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    )
}

/// Writes the names the box looked up that its egress refused, most recent first: one row a name
/// with its refusal count and last time, then a row counting names the daemon no longer keeps.
/// Writes nothing when none were refused.
pub fn write_refused_names(
    out: &mut impl std::io::Write,
    names: &[minimald_rpc::RefusedName],
    not_kept: u64,
) -> Result<(), anyhow::Error> {
    if names.is_empty() && not_kept == 0 {
        return Ok(());
    }
    writeln!(out, "refused names (looked up, not in allow_dns_hosts)")?;
    for refused in names {
        let times = if refused.count == 1 { "time" } else { "times" };
        writeln!(
            out,
            "  {}  refused {} {times}, last at {}",
            refused.name,
            refused.count,
            refused_at(refused.last_refused)
        )?;
    }
    match not_kept {
        0 => {}
        1 => writeln!(out, "  1 older refused name is not kept")?,
        n => writeln!(out, "  {n} older refused names are not kept")?,
    }
    Ok(())
}

/// The wire's row with its times in RFC 3339, UTC.
#[derive(serde::Serialize)]
struct RefusedNameJson<'a> {
    name: &'a str,
    query_type: &'a str,
    count: u64,
    first_refused: String,
    last_refused: String,
}

impl<'a> RefusedNameJson<'a> {
    fn from_wire(refused: &'a minimald_rpc::RefusedName) -> Self {
        Self {
            name: &refused.name,
            query_type: &refused.query_type,
            count: refused.count,
            first_refused: refused_at(refused.first_refused),
            last_refused: refused_at(refused.last_refused),
        }
    }
}

/// The schema string of the document `min session policy -o json` writes.
pub const POLICY_JSON_SCHEMA: &str = "min/v1/session-policy";

/// The ingress block of the document: `deny_all` where the text rendering prints `deny-all`,
/// otherwise the declared policy. `dynamic_ingress` is the resolved stance in both variants, deny
/// for an absent setting, and is never null.
#[derive(serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum PolicyIngressJson<'a> {
    /// Nothing is declared, or the declaration is empty. A claim about the switch's default deny,
    /// not about declared rules.
    DenyAll {
        dynamic_ingress: boxes::DynamicIngress,
        /// Always `default` here: a box that declared a stance is
        /// `declared`, whatever the stance.
        dynamic_ingress_source: &'static str,
    },
    Declared(PolicyDeclaredIngressJson<'a>),
}

impl<'a> PolicyIngressJson<'a> {
    /// An empty declaration reads as `DenyAll`, as [`format_policy`] prints it.
    fn from_effective(policy: Option<&'a boxes::IngressPolicy>) -> Self {
        match policy {
            None => Self::DenyAll {
                dynamic_ingress: boxes::DynamicIngress::Deny,
                dynamic_ingress_source: "default",
            },
            Some(ingress)
                if ingress.port_mappings.is_empty()
                    && ingress.dynamic_allowed_range.is_none()
                    && ingress.dynamic_ingress.is_none() =>
            {
                Self::DenyAll {
                    dynamic_ingress: boxes::DynamicIngress::Deny,
                    dynamic_ingress_source: "default",
                }
            }
            Some(ingress) => Self::Declared(PolicyDeclaredIngressJson {
                port_mappings: &ingress.port_mappings,
                dynamic_allowed_range: ingress.dynamic_allowed_range,
                dynamic_ingress: ingress
                    .dynamic_ingress
                    .unwrap_or(boxes::DynamicIngress::Deny),
                dynamic_ingress_source: if ingress.dynamic_ingress.is_some() {
                    "declared"
                } else {
                    "default"
                },
            }),
        }
    }
}

/// The declared policy as the document carries it: the wire's own keys,
/// with `dynamic_ingress` resolved to the stance the box runs under rather
/// than the raw `None` the record stores.
#[derive(serde::Serialize)]
struct PolicyDeclaredIngressJson<'a> {
    port_mappings: &'a [boxes::PortMapping],
    dynamic_allowed_range: Option<(u16, u16)>,
    dynamic_ingress: boxes::DynamicIngress,
    /// `declared` when the box set a stance, `default` when the deny is the absent setting's.
    dynamic_ingress_source: &'static str,
}

/// The egress block of the document: the posture's name and its `source`, `default` for an absent
/// section the daemon resolved or `declared`, so a consumer never recomputes the default rule to
/// tell a declared deny-all from the default's. A declaration that admits something has no single
/// name, so `effective` is `rules` and `rules` carries the lists.
#[derive(serde::Serialize)]
struct PolicyEgressJson<'a> {
    /// The posture's name: `deny-all` or `allow-all` when the verdict has
    /// one, `rules` when the declaration's own rows say it.
    effective: &'static str,
    /// `default` for the rollout's resolution of an absent section,
    /// `declared` for the box's own.
    source: &'static str,
    /// The declared section, carried exactly when the box declared one —
    /// the shape the strict record holds, empty lists and all, so a
    /// declared deny-all is reconstructable from the document alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    rules: Option<&'a boxes::EgressPolicy>,
}

impl<'a> PolicyEgressJson<'a> {
    fn from_effective(egress: &'a boxes::EffectiveEgress) -> Self {
        match egress {
            boxes::EffectiveEgress::DenyAll => Self {
                effective: "deny-all",
                source: "default",
                rules: None,
            },
            boxes::EffectiveEgress::AllowAll => Self {
                effective: "allow-all",
                source: "default",
                rules: None,
            },
            // A declared section that admits nothing is named `deny-all`, with its `rules` beside
            // it.
            boxes::EffectiveEgress::Declared(section) => Self {
                effective: if section.admits_nothing() {
                    "deny-all"
                } else {
                    "rules"
                },
                source: "declared",
                rules: Some(section),
            },
        }
    }
}

/// The node-plane baseline set as owned rows, because the enumeration is built in the render and
/// the wire has no shape for it.
#[derive(serde::Serialize)]
struct PolicyBaselineJson {
    phase: &'static str,
    entries: Vec<PolicyBaselineEntryJson>,
}

#[derive(serde::Serialize)]
struct PolicyBaselineEntryJson {
    category: &'static str,
    endpoints: Vec<String>,
}

/// One `min/v1/session-policy` document. Blocks the text rendering suppresses are left out rather
/// than nulled, so a key's absence is itself the claim (a host-address box has no per-session
/// ingress, a none box has no policy). The live mappings carry `pending`, so a port the relay gate
/// has not admitted never reads as reachable.
#[derive(serde::Serialize)]
struct PolicyJson<'a> {
    schema: &'static str,
    network: boxes::NetworkMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    egress: Option<PolicyEgressJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ingress: Option<PolicyIngressJson<'a>>,
    /// The credentialed-upstream lane, carried only when the policy declares one, so an absent lane
    /// is an absent key and not a null.
    #[serde(skip_serializing_if = "Option::is_none")]
    credentialed_upstream: Option<PolicyCredentialedUpstreamJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_plane_baseline: Option<PolicyBaselineJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    live_ingress: Option<LiveIngressJson>,
    /// Permitted listening ports left unpublished because their audit record could not be
    /// written. Absent when none.
    #[serde(skip_serializing_if = "<[u16]>::is_empty")]
    unaudited_listen_ports: &'a [u16],
    /// Declared ports this box yields because another box at the same shared loopback address
    /// holds them. Absent when empty, which is also what a daemon that predates the fact or a
    /// failed facts fetch leaves.
    #[serde(skip_serializing_if = "no_shared_port_collisions")]
    shared_port_collisions: &'a [minimald_rpc::SharedPortCollision],
    /// The VPN networks the box's stored spec keeps, in its order. Absent when none.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    vpn_network_names: &'a [String],
    /// The names the box looked up that its egress refused, most recent first. Absent when none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    refused_names: Vec<RefusedNameJson<'a>>,
    /// How many refused names the daemon no longer keeps. Absent when zero.
    #[serde(skip_serializing_if = "is_zero")]
    refused_names_not_kept: u64,
}

const fn is_zero(count: &u64) -> bool {
    *count == 0
}

fn no_shared_port_collisions(rows: &&[minimald_rpc::SharedPortCollision]) -> bool {
    rows.is_empty()
}

/// A declared credentialed-upstream lane, plus `effective`: whether the box's network mode admits
/// the lane on its host, the machine form of the text row's `(not in effect: …)` mark.
#[derive(serde::Serialize)]
struct PolicyCredentialedUpstreamJson<'a> {
    #[serde(flatten)]
    lane: &'a boxes::CredentialedUpstream,
    effective: bool,
}

impl<'a> PolicyCredentialedUpstreamJson<'a> {
    fn from_effective(
        effective: &'a boxes::EffectiveBoxPolicy,
        network: boxes::NetworkMode,
        host_kind: paths::HostKind,
    ) -> Option<Self> {
        effective.credentialed_upstream.as_ref().map(|lane| Self {
            lane,
            effective: boxes::CredentialedUpstream::in_effect(network, host_kind),
        })
    }
}

/// The live rows, or `null` when the daemon could not serve them. An empty list means the box
/// published nothing and `null` means unknown, so an unavailable view never reads as zero. The key
/// is absent for a box with no network.
#[derive(serde::Serialize)]
#[serde(untagged)]
enum LiveIngressJson {
    /// The daemon could not serve the view (an older build, a session mid-teardown): unknown,
    /// never empty.
    Unavailable,
    Rows(Vec<minimald_rpc::LiveMapping>),
}

/// The JSON counterpart of [`format_policy`], rendering for a VM host. `live` is the fetch's own
/// result because whether it was served is part of what the document says.
pub fn write_policy_json(
    out: &mut impl std::io::Write,
    effective: &boxes::EffectiveBoxPolicy,
    network: boxes::NetworkMode,
    fabric: Option<switch::SwitchSubnet>,
    live: Result<Vec<minimald_rpc::LiveMapping>, String>,
    shared_port_collisions: &[minimald_rpc::SharedPortCollision],
) -> Result<(), anyhow::Error> {
    write_policy_json_noting(
        out,
        effective,
        network,
        paths::HostKind::Minvmd,
        fabric,
        live,
        shared_port_collisions,
        &[],
        &[],
        &[],
        0,
    )
}

/// [`write_policy_json`] with the unaudited listen ports, VPN networks and refused names.
/// `host_kind` is the kind of the daemon the caller talks to, which decides the lane's
/// `effective`.
#[allow(clippy::too_many_arguments)]
pub fn write_policy_json_noting(
    out: &mut impl std::io::Write,
    effective: &boxes::EffectiveBoxPolicy,
    network: boxes::NetworkMode,
    host_kind: paths::HostKind,
    fabric: Option<switch::SwitchSubnet>,
    live: Result<Vec<minimald_rpc::LiveMapping>, String>,
    shared_port_collisions: &[minimald_rpc::SharedPortCollision],
    unaudited_listen_ports: &[u16],
    vpn_network_names: &[String],
    refused_names: &[minimald_rpc::RefusedName],
    refused_names_not_kept: u64,
) -> Result<(), anyhow::Error> {
    // A none box has no policy to describe, so the document carries the schema, the mode and a
    // declared lane alone.
    let document = if network == boxes::NetworkMode::NoNet {
        PolicyJson {
            schema: POLICY_JSON_SCHEMA,
            network,
            egress: None,
            ingress: None,
            credentialed_upstream: PolicyCredentialedUpstreamJson::from_effective(
                effective, network, host_kind,
            ),
            node_plane_baseline: None,
            live_ingress: None,
            unaudited_listen_ports: &[],
            shared_port_collisions: &[],
            vpn_network_names,
            refused_names: Vec::new(),
            refused_names_not_kept: 0,
        }
    } else {
        // The baseline set has the text rendering's gate: own-address modes with a named fabric.
        let node_plane_baseline = if network == boxes::NetworkMode::OwnIp && fabric.is_some() {
            Some(PolicyBaselineJson {
                phase: boxes::core::baseline::NODE_BASELINE_PHASE.as_str(),
                entries: boxes::core::baseline::BaselineEntries::built_in()
                    .entries()
                    .iter()
                    .map(|entry| PolicyBaselineEntryJson {
                        category: entry.category().as_str(),
                        endpoints: entry.endpoints().to_vec(),
                    })
                    .collect(),
            })
        } else {
            None
        };
        PolicyJson {
            schema: POLICY_JSON_SCHEMA,
            network,
            egress: Some(PolicyEgressJson::from_effective(&effective.egress)),
            // Same gate as the text rendering: a host-address box has no per-session ingress, so
            // a key would claim a policy that does not exist.
            ingress: (network != boxes::NetworkMode::HostNet)
                .then(|| PolicyIngressJson::from_effective(effective.ingress.as_ref())),
            // Carried in every mode, only when declared. `effective` says whether this mode
            // admits it on this host.
            credentialed_upstream: PolicyCredentialedUpstreamJson::from_effective(
                effective, network, host_kind,
            ),
            node_plane_baseline,
            // An empty list means the box published nothing. A failed fetch must not collapse
            // into that, so it is `null`. The reason is dropped because a `-o json` run's stderr
            // carries only the error object.
            live_ingress: Some(match live {
                Ok(rows) => LiveIngressJson::Rows(rows),
                Err(_) => LiveIngressJson::Unavailable,
            }),
            unaudited_listen_ports,
            // Same gate as ingress: a host-address box yields nothing a key could claim.
            shared_port_collisions: if network == boxes::NetworkMode::HostNet {
                &[]
            } else {
                shared_port_collisions
            },
            vpn_network_names,
            refused_names: refused_names
                .iter()
                .map(RefusedNameJson::from_wire)
                .collect(),
            refused_names_not_kept,
        }
    };
    let encoded =
        serde_json_lenient::to_string(&document).context("encoding the session-policy document")?;
    writeln!(out, "{encoded}").context("writing the session-policy document")?;
    Ok(())
}

/// Why a `-o json` walk failed, tagged with the `code` and hint its error object carries.
enum PolicyJsonFailure {
    /// The session resolved, but its effective policy could not be read.
    PolicyUnavailable(String),
}

impl PolicyJsonFailure {
    fn machine_failure(&self) -> MachineModeFailure {
        match self {
            Self::PolicyUnavailable(message) => MachineModeFailure::new(
                "policy_unavailable",
                message.clone(),
                "the session resolved but its effective policy could not be \
                 read — the daemon may be mid-restart; try again"
                    .to_string(),
            ),
        }
    }
}

/// Fetches the ports the box published at runtime, or the failure as its message. The failure is
/// returned and not printed because the renderings degrade differently: the text walk warns on
/// stderr ([`fetch_live_ingress_degrading`]), while a `-o json` run's stderr carries only the
/// error object, so its document says the view is unknown (see [`write_policy_json`]).
async fn fetch_live_ingress(
    client: &mut client::Client,
    box_name: &str,
) -> Result<Vec<minimald_rpc::LiveMapping>, String> {
    let live_lookup = match SessionLookup::parse(box_name) {
        SessionLookup::Id(id) => minimald_rpc::GetLiveIngressRequest::Id(id),
        SessionLookup::Name(n) => minimald_rpc::GetLiveIngressRequest::Name(n),
    };
    match client
        .oneshot_rpc::<minimald_rpc::GetLiveIngress>(live_lookup)
        .await
    {
        Ok(minimald_rpc::Errorable::Ok(live)) => Ok(live),
        Ok(minimald_rpc::Errorable::Err { error }) => Err(format!(
            "could not read the ports this box published while running: {error}"
        )),
        Err(error) => Err(format!(
            "could not read the ports this box published while running: {error:#}"
        )),
    }
}

/// The text walk's degrade of [`fetch_live_ingress`]: when the daemon cannot serve the rows, the
/// declaration still renders, with a warning on stderr and not a claim that nothing is published.
pub(crate) async fn fetch_live_ingress_degrading(
    client: &mut client::Client,
    box_name: &str,
) -> Vec<minimald_rpc::LiveMapping> {
    fetch_live_ingress(client, box_name)
        .await
        .unwrap_or_else(|warning| {
            eprintln!("warning: {warning}");
            Vec::new()
        })
}

/// Reads the effective policy, live mappings and runtime facts for the JSON rendering. The live
/// fetch stays its own result and is not degraded here (see [`fetch_live_ingress`]).
async fn box_policy_json_inputs(
    client: &mut client::Client,
    record: &boxes::Record,
) -> Result<
    (
        boxes::EffectiveBoxPolicy,
        Result<Vec<minimald_rpc::LiveMapping>, String>,
        Vec<u16>,
        Vec<minimald_rpc::SharedPortCollision>,
        (Vec<minimald_rpc::RefusedName>, u64),
    ),
    PolicyJsonFailure,
> {
    // By the resolved id, as the text walk does.
    let box_id = &record.id.to_string();

    use minimald_rpc::{GetEffectiveSessionPolicy, GetEffectiveSessionPolicyRequest};
    let lookup = match SessionLookup::parse(box_id) {
        SessionLookup::Id(id) => GetEffectiveSessionPolicyRequest::Id(id),
        SessionLookup::Name(n) => GetEffectiveSessionPolicyRequest::Name(n),
    };
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(lookup)
        .await
        .map_err(|error| PolicyJsonFailure::PolicyUnavailable(format!("{error:#}")))?;

    let live = fetch_live_ingress(client, box_id).await;
    // The unaudited listen ports, yielded shared-address ports and refused names come from the
    // runtime facts. A daemon that cannot answer leaves all of them empty.
    let facts_lookup = match SessionLookup::parse(box_id) {
        SessionLookup::Id(id) => minimald_rpc::GetSessionRuntimeFactsRequest::Id(id),
        SessionLookup::Name(n) => minimald_rpc::GetSessionRuntimeFactsRequest::Name(n),
    };
    let (unaudited_listen_ports, shared_port_collisions, refused) = match client
        .oneshot_rpc::<minimald_rpc::GetSessionRuntimeFacts>(facts_lookup)
        .await
    {
        Ok(minimald_rpc::Errorable::Ok(facts)) => (
            facts.unaudited_listen_ports,
            facts.shared_port_collisions,
            (facts.refused_names, facts.refused_names_not_kept),
        ),
        Ok(minimald_rpc::Errorable::Err { .. }) | Err(_) => {
            (Vec::new(), Vec::new(), (Vec::new(), 0))
        }
    };

    match resp {
        minimald_rpc::Errorable::Ok(policy) => Ok((
            policy,
            live,
            unaudited_listen_ports,
            shared_port_collisions,
            refused,
        )),
        minimald_rpc::Errorable::Err { error } => {
            Err(PolicyJsonFailure::PolicyUnavailable(error.to_string()))
        }
    }
}

/// Writes the `-o json` rendering of the box `record` names as one `min/v1/session-policy`
/// document. A failure is a [`MachineModeFailure`], which `main`'s machine-mode emitter writes as
/// the `min/v1/error` object, so a client never sees a document beside a plain-text error line.
pub(crate) async fn write_box_policy_json(
    out: &mut impl std::io::Write,
    client: &mut client::Client,
    record: &boxes::Record,
    host_kind: paths::HostKind,
    vpn_network_names: &[String],
) -> Result<(), anyhow::Error> {
    let (policy, live, unaudited_listen_ports, shared_port_collisions, refused) =
        box_policy_json_inputs(client, record)
            .await
            .map_err(|failure| failure.machine_failure())?;
    // The baseline set builds from the fabric of the backend this command talks to. The native
    // daemon's per-daemon switch has none.
    let fabric = (host_kind == paths::HostKind::Minvmd).then_some(switch::SwitchSubnet::default());
    write_policy_json_noting(
        out,
        &policy,
        record.network,
        host_kind,
        fabric,
        live,
        &shared_port_collisions,
        &unaudited_listen_ports,
        vpn_network_names,
        &refused.0,
        refused.1,
    )
    .context(OutputWriteError)?;
    out.flush().context(OutputWriteError)?;
    Ok(())
}

/// Writes one egress rule row: the list, `default` when unset, or `(none)` when empty.
fn write_rules(
    out: &mut impl std::io::Write,
    label: &str,
    rules: Option<&Vec<String>>,
    default: &str,
) -> Result<(), anyhow::Error> {
    match rules {
        None => writeln!(out, "  {label}  {default}")?,
        // Present and empty grants nothing in its dimension, so it is spelled out and not printed
        // blank.
        Some(rules) if rules.is_empty() => writeln!(out, "  {label}  (none)")?,
        Some(rules) => writeln!(out, "  {label}  {}", rules.join(", "))?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxes::{
        CredentialedUpstream, DynamicIngress, EffectiveBoxPolicy, EffectiveEgress, IngressPolicy,
        IpProto, NetworkMode, PortMapping,
    };

    #[test]
    fn format_policy_dynamic_ingress_allow_prints_row_not_deny_all() {
        let policy = EffectiveBoxPolicy {
            egress: EffectiveEgress::AllowAll,
            ingress: Some(IngressPolicy {
                port_mappings: vec![],
                dynamic_allowed_range: None,
                dynamic_ingress: Some(DynamicIngress::Allow),
            }),
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &policy, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("  dynamic ingress  allow"),
            "dynamic ingress row must be printed: {rendered}"
        );
        assert!(
            !rendered.contains("  deny-all"),
            "a policy with an explicit dynamic ingress setting must not print 'deny-all': {rendered}"
        );
    }

    #[test]
    fn format_policy_dynamic_ingress_prints_beside_static_mapping() {
        let policy = EffectiveBoxPolicy {
            egress: EffectiveEgress::AllowAll,
            ingress: Some(IngressPolicy {
                port_mappings: vec![PortMapping {
                    external_port: 8080,
                    internal_port: 80,
                    proto: IpProto::Tcp,
                }],
                dynamic_allowed_range: None,
                dynamic_ingress: Some(DynamicIngress::Ask),
            }),
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &policy, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("  tcp  :8080 → :80"),
            "static mapping must still render: {rendered}"
        );
        assert!(
            rendered.contains("  dynamic ingress  ask"),
            "dynamic ingress row must render alongside mapping: {rendered}"
        );
    }

    #[test]
    fn format_policy_egress_rows_default_when_unset() {
        // A declared-but-empty section still arrives as `Declared` when the session or box opted
        // out of the default, so it prints per-dimension defaults and not `deny-all`.
        let policy = EffectiveBoxPolicy {
            egress: EffectiveEgress::Declared(boxes::EgressPolicy::default()),
            ingress: None,
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &policy, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("egress\n"), "{rendered}");
        assert!(rendered.contains("  allow-all\n"), "{rendered}");
        assert!(rendered.contains("ingress\n"), "{rendered}");
        assert!(rendered.contains("  deny-all\n"), "{rendered}");
    }

    #[test]
    fn policy_shows_declared_deny_all() {
        let declared = EffectiveBoxPolicy {
            egress: EffectiveEgress::Declared(boxes::EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
        };

        let mut out = Vec::new();
        format_policy(&mut out, &declared, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("egress\n  deny-all\n"),
            "a declared deny-all box must show the deny-all name: {rendered}"
        );
        for row in ["  subnets", "  dns hosts", "  protocols", "  deny subnets"] {
            assert!(
                !rendered.contains(row),
                "the deny-all verdict must not render as dimension rows: {rendered}"
            );
        }
        assert!(
            !rendered.contains("deny-all (default)"),
            "a declared deny-all is a declaration, never a default, so its \
             row carries no mark: {rendered}"
        );

        let defaulted = EffectiveBoxPolicy {
            egress: EffectiveEgress::DenyAll,
            ingress: None,
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &defaulted, NetworkMode::OwnIp, None, &[], None).unwrap();
        let default_rendered = String::from_utf8(out).unwrap();
        assert!(
            default_rendered.contains("egress\n  deny-all (default)\n"),
            "a box the rollout resolved to deny-all shows the name, marked \
             as the default: {default_rendered}"
        );
        assert_ne!(
            rendered, default_rendered,
            "the declared and the default renders must differ — the mark is \
             the difference between them"
        );

        let egress_of = |policy: &EffectiveBoxPolicy| {
            let mut out = Vec::new();
            write_policy_json(
                &mut out,
                policy,
                NetworkMode::OwnIp,
                None,
                Ok(Vec::new()),
                &[],
            )
            .unwrap();
            serde_json_lenient::from_slice::<serde_json_lenient::Value>(&out).unwrap()["egress"]
                .clone()
        };
        let declared_json = egress_of(&declared);
        assert_eq!(
            declared_json["effective"], "deny-all",
            "the document names the declared verdict by the same token: {declared_json}"
        );
        assert_eq!(
            declared_json["source"], "declared",
            "a declared verdict says where it came from: {declared_json}"
        );
        assert_eq!(
            declared_json["rules"]["allow_subnets"],
            serde_json_lenient::Value::Array(Vec::new()),
            "the declared section rides with its name, present-and-empty \
             lists and all: {declared_json}"
        );
        let default_json = egress_of(&defaulted);
        assert_eq!(
            default_json["effective"], "deny-all",
            "the default's verdict is the same name: {default_json}"
        );
        assert_eq!(
            default_json["source"], "default",
            "the rollout's resolution says so, so no consumer recomputes it: {default_json}"
        );
        assert!(
            default_json.get("rules").is_none(),
            "a box that declared nothing carries no section to carry: {default_json}"
        );
        assert_ne!(
            declared_json, default_json,
            "a declared deny-all and the default's never read the same in \
             the document"
        );

        let mut out = Vec::new();
        format_policy(
            &mut out,
            &declared,
            NetworkMode::HostNet,
            Some(boxes::HostIpEnforcement::PerBox),
            &[],
            None,
        )
        .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("egress\n  deny-all\n  per-box enforcement  per_box\n"),
            "the deny-all row sits beside the per-box enforcement value: {rendered}"
        );

        let not_deny_all = EffectiveBoxPolicy {
            egress: EffectiveEgress::Declared(boxes::EgressPolicy {
                allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                allow_dns_hosts: Some(vec![]),
                allow_protocols: Some(vec![]),
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &not_deny_all, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("  subnets  10.0.0.0/8"),
            "a section that allows a subnet keeps its rows: {rendered}"
        );
        assert!(
            !rendered.contains("egress\n  deny-all\n"),
            "an allow-listed section is not deny-all and must not read as it: {rendered}"
        );
        let not_deny_all_json = egress_of(&not_deny_all);
        assert_eq!(
            not_deny_all_json["effective"], "rules",
            "a declaration that admits something has no name; its rows are \
             the verdict: {not_deny_all_json}"
        );
        assert_eq!(
            not_deny_all_json["rules"]["allow_subnets"][0], "10.0.0.0/8",
            "the named subnet rides the declared section: {not_deny_all_json}"
        );

        let names_only = EffectiveBoxPolicy {
            egress: EffectiveEgress::Declared(boxes::EgressPolicy {
                allow_subnets: Some(vec![]),
                allow_dns_hosts: Some(vec!["github.com".to_string()]),
                allow_protocols: None,
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &names_only, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("  subnets  (none)\n")
                && rendered.contains("  dns hosts  github.com\n"),
            "a resolved-empty list is spelled out beside the names: {rendered}"
        );
        assert!(
            !rendered.contains("egress\n  deny-all\n"),
            "a names-only section grants reach and is not deny-all: {rendered}"
        );
    }

    #[test]
    fn format_policy_prints_the_effective_default_for_a_bare_own_ip_box() {
        let deny_all = EffectiveBoxPolicy {
            egress: EffectiveEgress::DenyAll,
            ingress: None,
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &deny_all, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("egress\n  deny-all (default)\n"),
            "a bare own-address box must show deny-all, marked as the \
             default: {rendered}"
        );
        assert!(
            !rendered.contains("allow-all"),
            "deny-all must not also print the allow-all default row: {rendered}"
        );
        let allow_all = EffectiveBoxPolicy {
            egress: EffectiveEgress::AllowAll,
            ingress: None,
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &allow_all, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("egress\n  allow-all (default)\n"),
            "an opted-out bare box must show allow-all: {rendered}"
        );
    }

    #[test]
    fn policy_render_carries_the_enforcement_row_when_the_host_reported_it() {
        let unenforced = EffectiveBoxPolicy {
            egress: EffectiveEgress::Declared(boxes::EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(
            &mut out,
            &unenforced,
            NetworkMode::HostNet,
            Some(boxes::HostIpEnforcement::None),
            &[],
            None,
        )
        .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("egress\n  deny-all\n  per-box enforcement  none\n"),
            "a deny-all declaration beside an enforcement of none is the \
             state the box runs in, got: {rendered}"
        );

        let enforced = EffectiveBoxPolicy {
            egress: EffectiveEgress::AllowAll,
            ingress: None,
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(
            &mut out,
            &enforced,
            NetworkMode::HostNet,
            Some(boxes::HostIpEnforcement::PerBox),
            &[],
            None,
        )
        .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("  per-box enforcement  per_box\n"),
            "a host that decides per box says so in the machine spelling, \
             got: {rendered}"
        );

        let silent = EffectiveBoxPolicy {
            egress: EffectiveEgress::DenyAll,
            ingress: None,
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &silent, NetworkMode::HostNet, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            !rendered.contains("per-box enforcement"),
            "no state reported means no row, got: {rendered}"
        );
    }

    #[test]
    fn policy_listing_names_the_built_in_entries() {
        for var in [
            boxes::core::baseline::BASELINE_REGISTRY_ENV,
            boxes::core::baseline::BASELINE_CACHE_ENV,
        ] {
            assert!(
                std::env::var_os(var).is_none(),
                "{var} is set, and it replaces the built-in entries this test checks; unset it"
            );
        }
        let policy = EffectiveBoxPolicy {
            egress: EffectiveEgress::AllowAll,
            ingress: None,
            credentialed_upstream: None,
        };
        let fabric = Some(switch::SwitchSubnet::default());
        let mut out = Vec::new();
        format_policy(&mut out, &policy, NetworkMode::OwnIp, None, &[], fabric).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        for row in [
            "destinations for Minimal's own downloads in this VM (not this box's rules): in force\n",
            "  registry  github.com\n",
            "  cache  cache.minimal.dev\n",
        ] {
            assert!(rendered.contains(row), "missing {row:?}, got: {rendered}");
        }

        let mut unnamed = Vec::new();
        format_policy(&mut unnamed, &policy, NetworkMode::OwnIp, None, &[], None).unwrap();
        let unnamed = String::from_utf8(unnamed).unwrap();
        assert!(
            !unnamed.contains("registry"),
            "no fabric means no baseline rows, got: {unnamed}"
        );

        let mut json = Vec::new();
        write_policy_json(
            &mut json,
            &policy,
            NetworkMode::OwnIp,
            fabric,
            Ok(Vec::new()),
            &[],
        )
        .unwrap();
        let json: serde_json_lenient::Value = serde_json_lenient::from_slice(&json).unwrap();
        let baseline = &json["node_plane_baseline"];
        assert_eq!(baseline["phase"], "in force", "got: {json}");
        assert_eq!(
            baseline["entries"],
            serde_json_lenient::json!([
                {"category": "registry", "endpoints": ["github.com"]},
                {"category": "cache", "endpoints": ["cache.minimal.dev"]},
            ]),
            "got: {json}"
        );
    }

    #[test]
    fn native_host_ip_network_view_says_host_exposures_do_not_apply() {
        const ROW: &str = "  host exposures  not applied: this box shares the host's network\n";
        let policy = EffectiveBoxPolicy {
            egress: EffectiveEgress::AllowAll,
            ingress: None,
            credentialed_upstream: None,
        };
        let render = |network, fabric, native_host| {
            let mut out = Vec::new();
            format_policy_on_host(&mut out, &policy, network, None, &[], fabric, native_host)
                .unwrap();
            String::from_utf8(out).unwrap()
        };

        let native = render(NetworkMode::HostNet, None, true);
        assert!(
            native.contains(ROW),
            "a native host-address box must say exposures do not apply, got: {native}"
        );

        let vm = render(
            NetworkMode::HostNet,
            Some(switch::SwitchSubnet::default()),
            false,
        );
        assert!(
            !vm.contains("host exposures"),
            "a VM-backed host-address box prints no such row, got: {vm}"
        );

        let unnamed = render(NetworkMode::HostNet, None, false);
        assert!(
            !unnamed.contains("host exposures"),
            "a box not on a native host prints no such row, got: {unnamed}"
        );

        let own = render(NetworkMode::OwnIp, None, true);
        assert!(
            !own.contains("host exposures"),
            "an own-address box prints no such row, got: {own}"
        );
    }

    #[test]
    fn policy_render_carries_the_credentialed_upstream_row_when_declared() {
        let laned = EffectiveBoxPolicy {
            egress: EffectiveEgress::Declared(boxes::EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: Some(CredentialedUpstream::default()),
        };
        let mut out = Vec::new();
        format_policy(&mut out, &laned, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains(
                "egress\n  deny-all\n  credentialed upstream  allowed to reach the Box Egress Proxy\n"
            ),
            "a laned box must print the lane beside its rules, got: {rendered}"
        );

        let unlaned = EffectiveBoxPolicy {
            egress: EffectiveEgress::Declared(boxes::EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &unlaned, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            !rendered.contains("credentialed upstream"),
            "a box that declared no lane must print no lane row, got: {rendered}"
        );

        let json_of = |policy: &EffectiveBoxPolicy| {
            let mut out = Vec::new();
            write_policy_json(
                &mut out,
                policy,
                NetworkMode::OwnIp,
                None,
                Ok(Vec::new()),
                &[],
            )
            .unwrap();
            serde_json_lenient::from_slice::<serde_json_lenient::Value>(&out).unwrap()
        };
        let laned_json = json_of(&laned);
        assert_eq!(
            laned_json["credentialed_upstream"],
            serde_json_lenient::json!({ "effective": true }),
            "the document carries the lane as a key when it is declared: {laned_json}"
        );
        let unlaned_json = json_of(&unlaned);
        assert!(
            unlaned_json.get("credentialed_upstream").is_none(),
            "a box without a lane carries no key, got: {unlaned_json}"
        );

        let host_ip_render = |native_host| {
            let mut out = Vec::new();
            format_policy_on_host(
                &mut out,
                &laned,
                NetworkMode::HostNet,
                None,
                &[],
                None,
                native_host,
            )
            .unwrap();
            String::from_utf8(out).unwrap()
        };
        let rendered = host_ip_render(true);
        assert!(
            rendered.contains(
                "  credentialed upstream  allowed to reach the Box Egress Proxy \
                 (not in effect: host_ip box)\n"
            ),
            "a native host-address box must show its declared lane, marked, got: {rendered}"
        );
        let rendered = host_ip_render(false);
        assert!(
            rendered.contains("  credentialed upstream  allowed to reach the Box Egress Proxy\n"),
            "a host-address box on a VM host must show its lane unmarked, got: {rendered}"
        );
        let host_ip_json = |host_kind| {
            let mut out = Vec::new();
            write_policy_json_noting(
                &mut out,
                &laned,
                NetworkMode::HostNet,
                host_kind,
                None,
                Ok(Vec::new()),
                &[],
                &[],
                &[],
                &[],
                0,
            )
            .unwrap();
            serde_json_lenient::from_slice::<serde_json_lenient::Value>(&out).unwrap()
        };
        let host_json = host_ip_json(paths::HostKind::Minimald);
        assert_eq!(
            host_json["credentialed_upstream"],
            serde_json_lenient::json!({ "effective": false }),
            "a native host-address box carries its declared lane as not in effect, got: {host_json}"
        );
        let host_json = host_ip_json(paths::HostKind::Minvmd);
        assert_eq!(
            host_json["credentialed_upstream"],
            serde_json_lenient::json!({ "effective": true }),
            "a host-address box on a VM host carries its lane as in effect, got: {host_json}"
        );

        let mut out = Vec::new();
        format_policy(&mut out, &laned, NetworkMode::NoNet, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("(not in effect: none box)"),
            "a none box must show its declared lane, marked, got: {rendered}"
        );
        let mut out = Vec::new();
        write_policy_json(
            &mut out,
            &laned,
            NetworkMode::NoNet,
            None,
            Ok(Vec::new()),
            &[],
        )
        .unwrap();
        let none_json: serde_json_lenient::Value = serde_json_lenient::from_slice(&out).unwrap();
        assert_eq!(
            none_json["credentialed_upstream"],
            serde_json_lenient::json!({ "effective": false }),
            "a none box carries its declared lane as not in effect, got: {none_json}"
        );
    }

    fn create_reply(
        advisory: Option<&str>,
        host_ip_enforcement: Option<&str>,
    ) -> minimald_rpc::CreateSessionResponse {
        minimald_rpc::CreateSessionResponse {
            id: boxes::SessionId::nil(),
            daemon_version: Some("0.7.0".to_string()),
            hostname_routing_unavailable: None,
            hostname_proxy_port: None,
            zone_answerer_port: None,
            answerer_bound: false,
            interim_loopback: false,
            deny_all_opt_out: None,
            classifier_advisory: advisory.map(str::to_string),
            host_ip_enforcement: host_ip_enforcement.map(str::to_string),
            name: None,
            name_not_taken: None,
        }
    }

    #[test]
    fn activate_prints_classifier_advisory() {
        let step_missing = create_reply(
            Some(
                "note: you asked this box for no network access, but this machine \
                 can't enforce it yet, so the box can still reach the network.\n  \
                 Enforce it: min finalize-install   (or start the box with --network \
                 own_ip, which enforces it now)",
            ),
            Some("none"),
        );
        let mut out = Vec::new();
        write_classifier_advisory(&mut out, &step_missing).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.starts_with(
                "note: you asked this box for no network access, but this machine \
                 can't enforce it yet, so the box can still reach the network.\n"
            ),
            "the start prints the daemon's spelling verbatim, so the log, the \
             reply, and the terminal cannot disagree, got: {rendered}"
        );
        assert!(
            rendered.ends_with(
                "  Enforce it: min finalize-install   (or start the box with --network \
                 own_ip, which enforces it now)\n"
            ),
            "the missing privileged step is the cause, so the render carries \
             the remedy that installs it, on the last line with nothing after \
             it: {rendered}"
        );
        assert!(
            !rendered.contains('?'),
            "the advisory names what a person may run; it never asks: {rendered}"
        );

        let cannot_confine = create_reply(
            Some(
                "note: you asked this box for no network access, but this machine \
                 can't enforce it yet, so the box can still reach the network.\n  \
                 Enforce it: start the box with --network own_ip, which enforces it \
                 now   (min finalize-install can't fix this: no cgroup2 mount with \
                 nsdelegate covers the classifier tree, so a box could migrate out \
                 of its leaf)",
            ),
            Some("none"),
        );
        let mut out = Vec::new();
        write_classifier_advisory(&mut out, &cannot_confine).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("no cgroup2 mount with nsdelegate covers the classifier tree"),
            "the advisory must name this cause in words too: {rendered}"
        );
        assert!(
            rendered.ends_with("out of its leaf)\n"),
            "the render ends where the daemon's text ends, with the newline \
             that closes the last line: {rendered}"
        );
        assert!(
            !rendered.contains("Enforce it: min finalize-install"),
            "no install ends this cause, so the advisory must not hand it out: {rendered}"
        );
        assert!(
            !rendered.contains('?'),
            "the advisory names what a person may run; it never asks: {rendered}"
        );

        let decided = create_reply(None, Some("per_box"));
        let mut out = Vec::new();
        write_classifier_advisory(&mut out, &decided).unwrap();
        assert!(
            out.is_empty(),
            "a decided host's create carries no advisory, so its start prints \
             none, got: {:?}",
            String::from_utf8_lossy(&out)
        );
        let pre_field = create_reply(None, None);
        let mut out = Vec::new();
        write_classifier_advisory(&mut out, &pre_field).unwrap();
        assert!(
            out.is_empty(),
            "a daemon that predates the field carries no advisory, so its \
             start prints none, got: {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    /// The ports a box published at runtime are listed beside the
    /// declaration — one row a publish, naming the bound address and the
    /// in-box port — and a box that published nothing prints no live section
    /// at all, so the declaration stands alone rather than beside an empty
    /// header.
    #[test]
    fn policy_shows_live_mappings() {
        let live = vec![minimald_rpc::LiveMapping {
            local: "127.0.64.21:3000".to_string(),
            internal_port: 3000,
            proto: IpProto::Tcp,
            pending: Some(false),
        }];

        let policy = EffectiveBoxPolicy {
            egress: EffectiveEgress::AllowAll,
            ingress: Some(IngressPolicy {
                port_mappings: vec![],
                dynamic_allowed_range: Some((3000, 3999)),
                dynamic_ingress: Some(DynamicIngress::Allow),
            }),
            credentialed_upstream: None,
        };
        let mut out = Vec::new();
        format_policy(&mut out, &policy, NetworkMode::OwnIp, None, &[], None).unwrap();
        write_live_ingress(&mut out, &live).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        let (declared, live_rows) = rendered
            .split_once("live ingress (published at runtime)\n")
            .expect("the live section follows the declaration");
        assert!(
            declared.contains("  dynamic ports  3000–3999"),
            "the declared dynamic surface still renders: {rendered}"
        );
        assert!(
            live_rows.contains("  tcp  127.0.64.21:3000 → :3000\n"),
            "the live mapping names its bound address and in-box port: {rendered}"
        );

        let mut out = Vec::new();
        write_live_ingress(
            &mut out,
            &[
                minimald_rpc::LiveMapping {
                    local: "127.0.64.21:3000".to_string(),
                    internal_port: 3000,
                    proto: IpProto::Tcp,
                    pending: Some(false),
                },
                minimald_rpc::LiveMapping {
                    local: "127.0.64.21:5353".to_string(),
                    internal_port: 5353,
                    proto: IpProto::Udp,
                    pending: Some(false),
                },
            ],
        )
        .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("  tcp  127.0.64.21:3000 → :3000\n")
                && rendered.contains("  udp  127.0.64.21:5353 → :5353\n"),
            "one row a publish: {rendered}"
        );

        let mut out = Vec::new();
        write_live_ingress(&mut out, &[]).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "",
            "a box that published nothing prints no live section"
        );
    }

    #[test]
    fn box_show_network_lists_refused_names() {
        let names = [
            minimald_rpc::RefusedName {
                name: "telemetry.example.com".to_string(),
                query_type: "AAAA".to_string(),
                count: 12,
                first_refused: 1_796_292_000,
                last_refused: 1_796_292_900,
            },
            minimald_rpc::RefusedName {
                name: "api.example.com".to_string(),
                query_type: "A".to_string(),
                count: 1,
                first_refused: 1_796_292_060,
                last_refused: 1_796_292_060,
            },
        ];
        let mut out = Vec::new();
        write_refused_names(&mut out, &names, 3).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "refused names (looked up, not in allow_dns_hosts)\n\
             \x20 telemetry.example.com  refused 12 times, last at 2026-12-03T10:15:00Z\n\
             \x20 api.example.com  refused 1 time, last at 2026-12-03T10:01:00Z\n\
             \x20 3 older refused names are not kept\n",
        );
        let mut out = Vec::new();
        write_refused_names(&mut out, &names[1..], 1).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .ends_with("  1 older refused name is not kept\n")
        );
        let mut out = Vec::new();
        write_refused_names(&mut out, &[], 0).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "",
            "nothing refused, nothing said"
        );

        let policy = EffectiveBoxPolicy {
            egress: EffectiveEgress::DenyAll,
            ingress: None,
            credentialed_upstream: None,
        };
        let document = |names: &[minimald_rpc::RefusedName], not_kept: u64| {
            let mut out = Vec::new();
            write_policy_json_noting(
                &mut out,
                &policy,
                NetworkMode::OwnIp,
                paths::HostKind::Minvmd,
                None,
                Ok(Vec::new()),
                &[],
                &[],
                &[],
                names,
                not_kept,
            )
            .unwrap();
            serde_json_lenient::from_slice::<serde_json_lenient::Value>(&out).unwrap()
        };
        let doc = document(&names, 3);
        assert_eq!(
            doc["refused_names"][0],
            serde_json_lenient::json!({
                "name": "telemetry.example.com",
                "query_type": "AAAA",
                "count": 12,
                "first_refused": "2026-12-03T10:00:00Z",
                "last_refused": "2026-12-03T10:15:00Z",
            })
        );
        assert_eq!(doc["refused_names"][1]["name"], "api.example.com");
        assert_eq!(doc["refused_names_not_kept"], 3);
        let doc = document(&[], 0);
        assert!(doc.get("refused_names").is_none(), "{doc}");
        assert!(doc.get("refused_names_not_kept").is_none(), "{doc}");
    }

    #[test]
    fn unaudited_listen_ports_print_one_warning_per_port() {
        let mut out = Vec::new();
        write_unaudited_listen_ports(&mut out, &[3000, 3001], Some("/state/audit/decisions.log"))
            .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "warning: port 3000 is allowed but not reachable yet: Minimal could not write \
             the audit log /state/audit/decisions.log. The port is published once that log \
             can be written.\n\
             warning: port 3001 is allowed but not reachable yet: Minimal could not write \
             the audit log /state/audit/decisions.log. The port is published once that log \
             can be written.\n",
        );

        let mut out = Vec::new();
        write_unaudited_listen_ports(&mut out, &[], None).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "",
            "nothing refused, nothing said"
        );

        let policy = EffectiveBoxPolicy {
            egress: EffectiveEgress::AllowAll,
            ingress: None,
            credentialed_upstream: None,
        };
        let document = |ports: &[u16]| {
            let mut out = Vec::new();
            write_policy_json_noting(
                &mut out,
                &policy,
                NetworkMode::OwnIp,
                paths::HostKind::Minvmd,
                None,
                Ok(Vec::new()),
                &[],
                ports,
                &[],
                &[],
                0,
            )
            .unwrap();
            serde_json_lenient::from_slice::<serde_json_lenient::Value>(&out).unwrap()
        };
        assert_eq!(
            document(&[3000])["unaudited_listen_ports"],
            serde_json_lenient::json!([3000])
        );
        assert!(
            document(&[]).get("unaudited_listen_ports").is_none(),
            "no refused listen, no key"
        );
    }

    #[test]
    fn policy_marks_a_yielded_shared_address_port() {
        let policy = EffectiveBoxPolicy {
            egress: EffectiveEgress::AllowAll,
            ingress: Some(IngressPolicy {
                port_mappings: vec![
                    PortMapping {
                        proto: IpProto::Tcp,
                        external_port: 8080,
                        internal_port: 8080,
                    },
                    PortMapping {
                        proto: IpProto::Udp,
                        external_port: 5353,
                        internal_port: 5353,
                    },
                ],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            credentialed_upstream: None,
        };
        let collisions = vec![minimald_rpc::SharedPortCollision {
            port: 8080,
            held_by: "first.min.internal".to_string(),
        }];

        let mut out = Vec::new();
        format_policy(
            &mut out,
            &policy,
            NetworkMode::OwnIp,
            None,
            &collisions,
            None,
        )
        .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("  tcp  :8080 → :8080 (held by first.min.internal)\n"),
            "the yielded port's row names the box that holds it: {rendered}"
        );
        assert!(
            rendered.contains("  udp  :5353 → :5353\n"),
            "a port no other box holds prints unmarked: {rendered}"
        );

        let mut out = Vec::new();
        write_policy_json(
            &mut out,
            &policy,
            NetworkMode::OwnIp,
            None,
            Ok(Vec::new()),
            &collisions,
        )
        .unwrap();
        let document = String::from_utf8(out).unwrap();
        assert!(
            document.contains(
                r#""shared_port_collisions":[{"port":8080,"held_by":"first.min.internal"}]"#
            ),
            "the document names the yielded port and its holder: {document}"
        );
        let mut out = Vec::new();
        write_policy_json(
            &mut out,
            &policy,
            NetworkMode::OwnIp,
            None,
            Ok(Vec::new()),
            &[],
        )
        .unwrap();
        let document = String::from_utf8(out).unwrap();
        assert!(
            !document.contains("shared_port_collisions"),
            "no yields, no key: {document}"
        );

        let mut out = Vec::new();
        format_policy(&mut out, &policy, NetworkMode::OwnIp, None, &[], None).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("  tcp  :8080 → :8080\n"),
            "an empty collision list marks nothing: {rendered}"
        );
    }

    #[test]
    fn policy_shows_pending_live_mapping() {
        let pending = minimald_rpc::LiveMapping {
            local: "127.0.64.21:3000".to_string(),
            internal_port: 3000,
            proto: IpProto::Tcp,
            pending: Some(true),
        };
        let admitted = minimald_rpc::LiveMapping {
            local: "127.0.64.21:5353".to_string(),
            internal_port: 5353,
            proto: IpProto::Udp,
            pending: Some(false),
        };

        let mut out = Vec::new();
        write_live_ingress(&mut out, &[pending.clone(), admitted.clone()]).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("  tcp  127.0.64.21:3000 → :3000  (pending; not yet reachable)\n"),
            "a mapping the gate has not admitted reads as pending: {rendered}"
        );
        assert!(
            rendered.contains("  udp  127.0.64.21:5353 → :5353\n"),
            "a mapping the gate admitted reads as reachable, with no caveat: {rendered}"
        );

        let pending_json = serde_json_lenient::to_string(&pending).unwrap();
        assert!(
            pending_json.contains("\"pending\":true"),
            "the pending mapping's JSON says so: {pending_json}"
        );
        let admitted_json = serde_json_lenient::to_string(&admitted).unwrap();
        assert!(
            admitted_json.contains("\"pending\":false"),
            "the admitted mapping's JSON says so: {admitted_json}"
        );
    }

    #[test]
    fn policy_marks_a_pre_field_pending_reply_unknown() {
        let encoded = serde_json_lenient::to_string(&minimald_rpc::LiveMapping {
            local: "127.0.64.21:3000".to_string(),
            internal_port: 3000,
            proto: IpProto::Tcp,
            pending: Some(false),
        })
        .unwrap();
        let mut object: serde_json_lenient::Value = serde_json_lenient::from_str(&encoded).unwrap();
        object
            .as_object_mut()
            .expect("a mapping encodes as an object")
            .remove("pending");
        let pre_field = serde_json_lenient::to_string(&object).unwrap();
        let decoded: minimald_rpc::LiveMapping = serde_json_lenient::from_str(&pre_field).unwrap();
        assert_eq!(
            decoded.pending, None,
            "a reply from a pre-field daemon decodes as unknown: {pre_field}"
        );

        let mut out = Vec::new();
        write_live_ingress(&mut out, std::slice::from_ref(&decoded)).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains(
                "  tcp  127.0.64.21:3000 → :3000  (reachability unknown: the running daemon \
                 is older than this min)\n"
            ),
            "a mapping the daemon could not classify reads as unknown, not as reachable: {rendered}"
        );

        let json = serde_json_lenient::to_string(&decoded).unwrap();
        assert!(
            json.contains("\"pending\":null"),
            "the document carries the unknown state as null, not as a bool: {json}"
        );
    }

    #[test]
    fn policy_json_failures_map_to_the_machine_mode_payload() {
        assert_eq!(
            PolicyJsonFailure::PolicyUnavailable(String::new())
                .machine_failure()
                .code(),
            "policy_unavailable",
        );
    }
}
