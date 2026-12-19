//! The check of an in-box task run (`min task run <task>` typed inside a
//! box).
//!
//! The task runs as a process of the calling box, so it gets exactly what the
//! box has: its filesystem, its network and its secrets. The task is read from
//! the box's copy of `minimal.toml`, which any process in the box can edit.
//! That is safe, because a run that passes [`refusal`] is given nothing the
//! box does not already have. A task that declares something the box does not
//! provide is refused, with the host command that runs it in a box of its
//! own.

use std::collections::BTreeSet;

use client_config::store_rules::normalize_host;

/// What the calling box provides, from the daemon's own state: the network
/// its record enforces, and its stored spec.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Provided<'a> {
    pub(crate) mode: boxes::NetworkMode,
    pub(crate) policy: &'a boxes::BoxPolicy,
    /// `None` for a box created with no spec. Such a box holds no secret and
    /// names no `state_key`.
    pub(crate) spec: Option<&'a mfile::spec::BoxSpec>,
}

/// What a `minimal.toml` declares for one task entry ([`declared`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Declared {
    /// The entry's own table over its type chain, `[defaults]` and
    /// `[defaults.<type>]`, with `network` in its canonical form.
    pub(crate) settings: toml::Table,
    /// The entry's `timeout`, written flat or as `execution.timeout`, as a
    /// stored spec resolves the two forms.
    pub(crate) timeout: Option<std::time::Duration>,
}

/// The task's packages that the calling box does not hold, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Packages {
    /// Packages the box can install with `min add`: it knows the build the
    /// project defines and has not installed it.
    pub(crate) missing: Vec<String>,
    /// Packages the project now defines as a build the box does not know.
    /// `min add` in the box installs the build the box knows, or none.
    pub(crate) changed: Vec<String>,
}

/// What `file`, the bytes of a `minimal.toml`, declares for the task entry
/// `name`. `Ok(None)` when the file declares no such entry, as for a task
/// that a stack provides.
///
/// # Errors
///
/// The reason the file or the entry does not expand, as `min` words it.
pub(crate) fn declared(file: &[u8], name: &str) -> Result<Option<Declared>, String> {
    let entries = mfile::entry::read_entries(file).map_err(|e| e.to_string())?;
    let is_task = |entry: &&mfile::entry::BoxEntry| {
        entry.name == name
            && (entry.table == mfile::entry::EntryTable::Tasks
                || entry.table == mfile::entry::EntryTable::Boxes)
    };
    let Some(entry) = entries.iter().find(is_task) else {
        return Ok(None);
    };
    let layers = mfile::expand::entry_layers(Some(file), entry, &[]).map_err(|e| e.to_string())?;
    let type_chain: Vec<String> = layers
        .type_defaults
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    let expansion = mfile::expand::expand(entry, &layers).map_err(|e| e.to_string())?;
    let timeout = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource {
            entry: name,
            settings: mfile::spec::EntrySettings::Expanded {
                spec: &expansion.spec,
                report: &expansion.report,
                type_chain: &type_chain,
            },
            run: Some(Vec::new()),
            ..mfile::spec::EntrySource::default()
        },
        mfile::spec::SpecFlags::default(),
    )
    .timeout
    .map(std::time::Duration::from_secs);
    let mut settings = expansion.spec;
    mfile::network::canonicalize(&mut settings).map_err(|e| e.to_string())?;
    Ok(Some(Declared { settings, timeout }))
}

/// Why the calling box cannot run task `task` as one of its own processes, or
/// `None` when it can.
///
/// `declared` is the task's settings ([`Declared::settings`]), `attachment` and
/// `state_key` are the task's own, and `packages` names each package the task
/// lists that the box does not hold. `attachment` and `state_key` are read
/// only with no `declared`, which holds what the task's type gives it as
/// well. The rules, in the order checked:
///
/// - Packages: the box has every package the task and its type list and their
///   runtime dependencies, as the builds the project now defines.
/// - Network: the task sets no `network` key, or every key it sets has the
///   value the box runs with. `mode` and `egress` are compared with the box's
///   record, and an unset `egress` is equal only to a box with no egress
///   rules. Any `ingress` is refused. `uses` adds its services' hosts to the
///   task's `egress` and their grants to its secrets. Any other key must
///   equal the same key of the box's stored spec.
/// - Secrets: the box's stored spec holds each secret the task declares, with
///   the same value.
/// - Attachments: the task declares no `attachments.dir` or
///   `attachments.file` entry. The box mounts no host path for a task.
/// - State: the task names no `state_key`, or the one the box's spec names.
///   An empty `state_key` asks for a temporary `/state`, which a box that
///   keeps its `/state` under a key does not give.
pub(crate) fn refusal(
    task: &str,
    declared: Option<&toml::Table>,
    attachment: &mfile::EnvAttachments,
    state_key: Option<&str>,
    packages: &Packages,
    provided: Provided<'_>,
) -> Option<String> {
    if !packages.changed.is_empty() {
        let names = packages.changed.join(", ");
        let why = if packages.changed.len() == 1 {
            format!(
                "it lists a package that this box cannot install as the project now defines \
                 it: {names}"
            )
        } else {
            format!(
                "it lists packages that this box cannot install as the project now defines \
                 them: {names}"
            )
        };
        return Some(refused(task, &why, ""));
    }
    let missing_packages = &packages.missing;
    if !missing_packages.is_empty() {
        let names = missing_packages.join(", ");
        let noun = if missing_packages.len() == 1 {
            "a package"
        } else {
            "packages"
        };
        return Some(refused(
            task,
            &format!("it lists {noun} that this box does not have: {names}"),
            &format!(
                "Run `min add {}` in this box, then run the task again. ",
                missing_packages.join(" ")
            ),
        ));
    }
    let network = declared
        .and_then(|spec| spec.get("network"))
        .and_then(toml::Value::as_table);
    if let Some(why) = network.and_then(|network| network_difference(network, provided)) {
        return Some(refused(task, &why, ""));
    }
    let secrets = declared
        .and_then(|spec| spec.get("secrets"))
        .and_then(toml::Value::as_table);
    let held = provided
        .spec
        .and_then(|spec| spec.kept_keys.get("secrets"))
        .and_then(|held| held.0.as_table());
    for (name, grant) in secrets.into_iter().flatten() {
        if !held.is_some_and(|held| same_stored(held.get(name), grant)) {
            return Some(refused(
                task,
                &format!("it declares the secret {name}, which this box does not hold"),
                "",
            ));
        }
    }
    let attached = match declared {
        Some(spec) => declared_attachment(spec),
        None => attachment
            .dir
            .keys()
            .map(|entry| ("attachments.dir", entry.as_str()))
            .chain(
                attachment
                    .file
                    .keys()
                    .map(|entry| ("attachments.file", entry.as_str())),
            )
            .next(),
    };
    if let Some((kind, entry)) = attached {
        return Some(refused(
            task,
            &format!(
                "it declares the `{kind}` entry `{}`, and this box mounts no host path for a task",
                entry.escape_debug()
            ),
            "",
        ));
    }
    let box_state_key = provided
        .spec
        .and_then(|spec| spec.state_key.as_deref())
        .filter(|key| !key.is_empty());
    let state_key = match declared {
        Some(spec) => spec.get("state_key").and_then(toml::Value::as_str),
        None => state_key,
    };
    match state_key {
        Some("") if box_state_key.is_some() => Some(refused(
            task,
            "its `state_key` is empty, which asks for a temporary `/state`, and this box keeps \
             its `/state` under a key",
            "",
        )),
        Some(key) if !key.is_empty() && Some(key) != box_state_key => Some(refused(
            task,
            &format!(
                "its `state_key` is `{}`, and this box keeps its `/state` under another key",
                key.escape_debug()
            ),
            "",
        )),
        _ => None,
    }
}

/// The first `attachments.dir` or `attachments.file` entry of the task's
/// settings, with its kind. A list under `attachments` gives files to packages
/// and mounts nothing.
fn declared_attachment(spec: &toml::Table) -> Option<(&'static str, &str)> {
    let table = spec
        .get(mfile::expand::ATTACHMENTS_KEY)
        .and_then(toml::Value::as_table)?;
    [
        ("attachments.dir", ["dir", "dirs"]),
        ("attachments.file", ["file", "files"]),
    ]
    .into_iter()
    .flat_map(|(kind, keys)| {
        keys.into_iter()
            .filter_map(|key| table.get(key).and_then(toml::Value::as_table))
            .flat_map(move |entries| entries.keys().map(move |entry| (kind, entry.as_str())))
    })
    .next()
}

/// The refusal line: what was refused, why, what to do in the box when there
/// is something to do, and the host command that runs the task in a box of
/// its own.
fn refused(task: &str, why: &str, in_box_remedy: &str) -> String {
    format!(
        "Cannot run {task} in this box: {why}. {in_box_remedy}To run it in a box of its own, \
         run `min task run {task}` on the host."
    )
}

/// The first key of the task's `network` table that differs from what the
/// box runs with, as the reason of a refusal.
fn network_difference(network: &toml::Table, provided: Provided<'_>) -> Option<String> {
    if network.is_empty() {
        return None;
    }
    if let Some(mode) = network.get("mode") {
        let ours = provided.mode.word();
        if mode.as_str() != Some(ours) {
            let theirs = mode.as_str().unwrap_or("not a mode");
            return Some(format!(
                "its `network.mode` is `{theirs}`, and this box runs with `{ours}`"
            ));
        }
    }
    let ingress_set = match network.get("ingress") {
        None => false,
        Some(toml::Value::Array(items)) => !items.is_empty(),
        Some(_) => true,
    };
    if ingress_set {
        return Some(
            "it sets `network.ingress`, and a task that runs in this box gets no ingress of \
             its own"
                .to_owned(),
        );
    }
    let egress = egress_with_services(network, provided.mode);
    if !same_egress(egress.as_ref(), provided.policy.egress.as_ref()) {
        return Some("its `network.egress` rules are not the rules this box runs with".to_owned());
    }
    for (key, value) in network {
        // `uses` is compared by what it gives: its hosts are part of the egress above, and its
        // grants are among the task's secrets.
        if matches!(key.as_str(), "mode" | "egress" | "ingress" | "uses") {
            continue;
        }
        // The box's policy holds these two as typed fields, and its stored
        // spec keeps no copy of them.
        let same = match key.as_str() {
            "quic443" => value
                .clone()
                .try_into::<boxes::core::bep::Quic443>()
                .is_ok_and(|stance| stance == provided.policy.quic443.unwrap_or_default()),
            "credentialed_upstream" => value
                .clone()
                .try_into::<boxes::CredentialedUpstream>()
                .is_ok_and(|ours| provided.policy.credentialed_upstream.as_ref() == Some(&ours)),
            _ => {
                let stored = provided.spec.and_then(|spec| {
                    if key == "vpn_network_names" && !spec.network.vpn_network_names.is_empty() {
                        return Some(toml::Value::from(spec.network.vpn_network_names.clone()));
                    }
                    spec.kept_keys
                        .get(&format!("network.{key}"))
                        .map(|kept| kept.0.clone())
                });
                same_stored(stored.as_ref(), value)
            }
        };
        if !same {
            return Some(format!(
                "it sets `network.{key}`, and this box does not run with the same setting"
            ));
        }
    }
    None
}

/// The task's `egress` table with the hosts of each service in `uses` added
/// to `allow_dns_hosts`, as a box of `mode` gets them at its create.
fn egress_with_services(network: &toml::Table, mode: boxes::NetworkMode) -> Option<toml::Value> {
    let mut egress = network.get("egress").cloned();
    let services = network
        .get("uses")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
        .filter_map(boxes::core::services::service);
    let admits_every_name = mode == boxes::NetworkMode::HostNet && egress.is_none();
    if admits_every_name || mode == boxes::NetworkMode::NoNet {
        return egress;
    }
    for host in services.flat_map(|service| {
        boxes::core::services::service_host_set(service, bep::module::host_names)
    }) {
        let hosts = egress
            .get_or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()?
            .entry("allow_dns_hosts")
            .or_insert_with(|| toml::Value::Array(Vec::new()))
            .as_array_mut()?;
        if !hosts
            .iter()
            .filter_map(toml::Value::as_str)
            .any(|have| normalize_host(have) == normalize_host(&host))
        {
            hosts.push(host.into());
        }
    }
    egress
}

/// Whether the task's `egress` table gives the rules `ours`. Each list is
/// compared as a set, a subnet without its host bits, and a DNS host name in
/// lower case with no trailing dot, as the box's DNS gate reads it. A table
/// with a key that is not an egress list is equal to nothing.
fn same_egress(declared: Option<&toml::Value>, ours: Option<&boxes::EgressPolicy>) -> bool {
    const LISTS: [&str; 4] = [
        "allow_subnets",
        "allow_dns_hosts",
        "allow_protocols",
        "deny_subnets",
    ];
    let Some(declared) = declared else {
        return ours.is_none();
    };
    let (Some(table), Some(ours)) = (declared.as_table(), ours) else {
        return false;
    };
    if table.keys().any(|key| !LISTS.contains(&key.as_str())) {
        return false;
    }
    let Ok(theirs) = declared.clone().try_into::<boxes::EgressPolicy>() else {
        return false;
    };
    fn set<T: ToString>(list: Option<&Vec<T>>) -> Option<BTreeSet<String>> {
        list.map(|items| items.iter().map(ToString::to_string).collect())
    }
    let subnets = |list: Option<&Vec<String>>| -> Option<BTreeSet<String>> {
        list.map(|items| {
            items
                .iter()
                .map(|item| boxes::normalized_cidr(item).unwrap_or_else(|| item.clone()))
                .collect()
        })
    };
    let hosts = |list: Option<&Vec<String>>| -> Option<BTreeSet<String>> {
        list.map(|items| items.iter().map(|host| normalize_host(host)).collect())
    };
    subnets(theirs.allow_subnets.as_ref()) == subnets(ours.allow_subnets.as_ref())
        && hosts(theirs.allow_dns_hosts.as_ref()) == hosts(ours.allow_dns_hosts.as_ref())
        && set(theirs.allow_protocols.as_ref()) == set(ours.allow_protocols.as_ref())
        && subnets(theirs.deny_subnets.as_ref()) == subnets(ours.deny_subnets.as_ref())
}

/// Whether the box's stored spec holds `declared` under the same key.
fn same_stored(stored: Option<&toml::Value>, declared: &toml::Value) -> bool {
    stored.is_some_and(|stored| {
        mfile::spec::StoredExport(stored.clone()) == mfile::spec::StoredExport(declared.clone())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "To run it in a box of its own, run `min task run check` on the host.";

    fn spec_of(network: mfile::spec::SpecNetwork, extra: &str) -> mfile::spec::BoxSpec {
        let mut spec = mfile::spec::BoxSpec::from_entry(
            mfile::spec::EntrySource::default(),
            mfile::spec::SpecFlags {
                network: network.mode,
                policy: network.policy,
                hooks_enabled: true,
            },
        );
        let extra: toml::Table = toml::from_str(extra).expect("the test TOML parses");
        for (key, value) in extra {
            spec.kept_keys.insert(key, mfile::spec::StoredExport(value));
        }
        spec
    }

    fn own_ip(hosts: Option<&[&str]>) -> mfile::spec::SpecNetwork {
        mfile::spec::SpecNetwork {
            mode: boxes::NetworkMode::OwnIp,
            policy: boxes::BoxPolicy::new(
                hosts.map(|hosts| boxes::EgressPolicy {
                    allow_dns_hosts: Some(hosts.iter().map(ToString::to_string).collect()),
                    ..boxes::EgressPolicy::default()
                }),
                None,
            ),
            vpn_network_names: Vec::new(),
        }
    }

    /// The refusal of task `check` of `file` in a box of `network` whose
    /// stored spec also holds `extra`.
    fn check(file: &str, network: &mfile::spec::SpecNetwork, extra: &str) -> Option<String> {
        let spec = spec_of(network.clone(), extra);
        let declared = declared(file.as_bytes(), "check")
            .expect("the entry expands")
            .map(|declared| declared.settings);
        let task = mfile::File::from_toml_bytes(file.as_bytes())
            .expect("the file reads")
            .task("check")
            .expect("the task is declared");
        refusal(
            "check",
            declared.as_ref(),
            &task.attachment,
            task.state_key.as_deref(),
            &Packages::default(),
            Provided {
                mode: network.mode,
                policy: &network.policy,
                spec: Some(&spec),
            },
        )
    }

    #[test]
    fn a_task_with_no_network_of_its_own_runs_in_the_box() {
        let file = "[tasks.check]\nexec = \"true\"\n";
        assert_eq!(check(file, &own_ip(Some(&["example.com"])), ""), None);
        assert_eq!(declared(file.as_bytes(), "nope"), Ok(None));
    }

    #[test]
    fn a_task_with_the_boxs_network_runs_in_the_box() {
        let file = r#"
            [defaults]
            network = { mode = "own_ip", egress = { allow_dns_hosts = ["b.example", "a.example"] } }
            [tasks.check]
            exec = "true"
        "#;
        let network = own_ip(Some(&["a.example", "b.example"]));
        assert_eq!(check(file, &network, ""), None);
    }

    // A stored spec never carries `uses`: the box has the hosts and the grants its services gave.
    #[test]
    fn a_task_with_the_boxs_services_runs_in_the_box() {
        let file = "[defaults]\nnetwork = { uses = [\"anthropic-api-key\"] }\n\
                    [tasks.check]\nexec = \"true\"\n";
        let mut secrets = toml::Table::new();
        secrets.insert(
            "secrets".to_owned(),
            declared(file.as_bytes(), "check")
                .expect("the entry expands")
                .expect("the task is declared")
                .settings["secrets"]
                .clone(),
        );
        let grant = toml::to_string(&secrets).expect("the grant prints");
        assert!(grant.contains("ANTHROPIC_API_KEY"), "{grant}");

        let served = own_ip(Some(&["api.anthropic.com"]));
        assert_eq!(check(file, &served, &grant), None);
        let why = check(file, &served, "").expect("the box holds no grant");
        assert!(
            why.contains("declares the secret ANTHROPIC_API_KEY"),
            "{why}"
        );
        for hosts in [None, Some(&["example.com"][..])] {
            let why = check(file, &own_ip(hosts), &grant).expect("the box lacks the host");
            assert!(why.contains("its `network.egress` rules"), "{why}");
        }
        // A `host_ip` box with no egress rules reaches every host.
        let open = mfile::spec::SpecNetwork {
            mode: boxes::NetworkMode::HostNet,
            ..own_ip(None)
        };
        assert_eq!(check(file, &open, &grant), None);
    }

    // The box's DNS gate reads a host name in any case and with or without
    // its trailing dot, so the check does too, also for a service's hosts.
    #[test]
    fn a_task_whose_host_names_differ_in_case_or_a_trailing_dot_runs_in_the_box() {
        let file = r#"
            [tasks.check]
            exec = "true"
            network = { egress = { allow_dns_hosts = ["Example.COM.", "b.example"] } }
        "#;
        let network = own_ip(Some(&["example.com", "B.Example."]));
        assert_eq!(check(file, &network, ""), None);
        let other = own_ip(Some(&["example.org", "b.example"]));
        assert!(check(file, &other, "").is_some_and(|text| text.contains("`network.egress`")));

        let uses = r#"
            [tasks.check]
            exec = "true"
            network = { uses = ["anthropic-api-key"], egress = { allow_dns_hosts = ["API.ANTHROPIC.COM."] } }
        "#;
        let mut secrets = toml::Table::new();
        secrets.insert(
            "secrets".to_owned(),
            declared(uses.as_bytes(), "check")
                .expect("the entry expands")
                .expect("the task is declared")
                .settings["secrets"]
                .clone(),
        );
        let grant = toml::to_string(&secrets).expect("the grant prints");
        assert_eq!(
            check(uses, &own_ip(Some(&["api.anthropic.com"])), &grant),
            None
        );
    }

    // The box's create masks the host bits of a subnet, and the task's file
    // keeps them.
    #[test]
    fn a_task_whose_subnets_have_host_bits_runs_in_the_box() {
        let file = r#"
            [tasks.check]
            exec = "true"
            network = { egress = { allow_subnets = ["10.1.2.3/8"], deny_subnets = ["10.9.9.9/16"] } }
        "#;
        let mut network = own_ip(None);
        let mut rules = boxes::EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".to_owned()]),
            deny_subnets: Some(vec!["10.9.0.0/16".to_owned()]),
            ..boxes::EgressPolicy::default()
        };
        network.policy = boxes::BoxPolicy::new(Some(rules.clone()), None);
        assert_eq!(check(file, &network, ""), None);
        rules.deny_subnets = Some(vec!["10.8.0.0/16".to_owned()]);
        network.policy = boxes::BoxPolicy::new(Some(rules), None);
        assert!(check(file, &network, "").is_some_and(|text| text.contains("`network.egress`")));
    }

    #[test]
    fn a_task_with_a_stricter_network_is_refused() {
        let network = own_ip(Some(&["a.example", "b.example"]));
        let none = "[tasks.check]\nexec = \"true\"\nnetwork = { mode = \"none\" }\n";
        assert_eq!(
            check(none, &network, ""),
            Some(format!(
                "Cannot run check in this box: its `network.mode` is `none`, and this box runs \
                 with `own_ip`. {HOST}"
            ))
        );
        let shorter = r#"
            [tasks.check]
            exec = "true"
            network = { mode = "own_ip", egress = { allow_dns_hosts = ["a.example"] } }
        "#;
        assert_eq!(
            check(shorter, &network, ""),
            Some(format!(
                "Cannot run check in this box: its `network.egress` rules are not the rules \
                 this box runs with. {HOST}"
            ))
        );
        let no_rules = "[tasks.check]\nexec = \"true\"\nnetwork = { mode = \"own_ip\" }\n";
        assert!(check(no_rules, &network, "").is_some());
    }

    #[test]
    fn a_task_with_a_wider_network_or_an_ingress_is_refused() {
        let wider = r#"
            [tasks.check]
            exec = "true"
            network = { egress = { allow_dns_hosts = ["a.example", "b.example"] } }
        "#;
        assert!(
            check(wider, &own_ip(Some(&["a.example"])), "")
                .is_some_and(|text| text.contains("`network.egress`"))
        );
        assert!(
            check(wider, &own_ip(None), "").is_some_and(|text| text.contains("`network.egress`"))
        );
        let ingress = r#"
            [tasks.check]
            exec = "true"
            network = { ingress = [{ proto = "tcp", port = 8080 }] }
        "#;
        assert_eq!(
            check(ingress, &own_ip(None), ""),
            Some(format!(
                "Cannot run check in this box: it sets `network.ingress`, and a task that runs \
                 in this box gets no ingress of its own. {HOST}"
            ))
        );
    }

    #[test]
    fn a_task_with_a_missing_package_is_refused_with_min_add() {
        let network = own_ip(None);
        let provided = Provided {
            mode: network.mode,
            policy: &network.policy,
            spec: None,
        };
        let attachment = mfile::EnvAttachments::default();
        assert_eq!(
            refusal(
                "check",
                None,
                &attachment,
                None,
                &missing(&["ripgrep", "jq"]),
                provided
            ),
            Some(format!(
                "Cannot run check in this box: it lists packages that this box does not have: \
                 ripgrep, jq. Run `min add ripgrep jq` in this box, then run the task again. \
                 {HOST}"
            ))
        );
        assert_eq!(
            refusal(
                "check",
                None,
                &attachment,
                None,
                &missing(&["jq"]),
                provided
            ),
            Some(format!(
                "Cannot run check in this box: it lists a package that this box does not have: \
                 jq. Run `min add jq` in this box, then run the task again. {HOST}"
            ))
        );
    }

    fn missing(names: &[&str]) -> Packages {
        Packages {
            missing: names.iter().map(ToString::to_string).collect(),
            changed: Vec::new(),
        }
    }

    // A package that the project now defines as another build is not one
    // `min add` in the box installs, so the refusal names the host run alone.
    #[test]
    fn a_task_with_a_package_the_project_redefined_is_refused_without_min_add() {
        let network = own_ip(None);
        let provided = Provided {
            mode: network.mode,
            policy: &network.policy,
            spec: None,
        };
        let attachment = mfile::EnvAttachments::default();
        let changed = |names: &[&str]| Packages {
            missing: vec!["curl".to_owned()],
            changed: names.iter().map(ToString::to_string).collect(),
        };
        assert_eq!(
            refusal(
                "check",
                None,
                &attachment,
                None,
                &changed(&["jq"]),
                provided
            ),
            Some(format!(
                "Cannot run check in this box: it lists a package that this box cannot install \
                 as the project now defines it: jq. {HOST}"
            ))
        );
        assert_eq!(
            refusal(
                "check",
                None,
                &attachment,
                None,
                &changed(&["jq", "rg"]),
                provided
            ),
            Some(format!(
                "Cannot run check in this box: it lists packages that this box cannot install \
                 as the project now defines them: jq, rg. {HOST}"
            ))
        );
    }

    // `quic443` is a typed field of the box's policy. A task that sets the
    // box's own stance runs, and `auto` is the stance of a box that set none.
    #[test]
    fn a_task_with_the_boxs_quic443_stance_runs_in_the_box() {
        let task = |stance: &str| {
            format!("[tasks.check]\nexec = \"true\"\nnetwork = {{ quic443 = \"{stance}\" }}\n")
        };
        let mut blocking = own_ip(None);
        blocking.policy.quic443 = Some(boxes::core::bep::Quic443::Block);
        assert_eq!(check(&task("block"), &blocking, ""), None);
        assert_eq!(check(&task("auto"), &own_ip(None), ""), None);
        assert_eq!(
            check(&task("allow"), &blocking, ""),
            Some(format!(
                "Cannot run check in this box: it sets `network.quic443`, and this box does \
                 not run with the same setting. {HOST}"
            ))
        );
        assert!(check(&task("block"), &own_ip(None), "").is_some());
    }

    // The flat `timeout` and `execution.timeout` are one setting.
    #[test]
    fn a_task_timeout_is_read_flat_or_under_execution() {
        let timeout = |file: &str| {
            declared(file.as_bytes(), "check")
                .expect("the entry expands")
                .expect("the entry is declared")
                .timeout
        };
        let secs = std::time::Duration::from_secs;
        assert_eq!(
            timeout("[tasks.check]\nexec = \"true\"\ntimeout = \"2m\"\n"),
            Some(secs(120))
        );
        assert_eq!(
            timeout("[tasks.check]\nexec = \"true\"\nexecution = { timeout = 1 }\n"),
            Some(secs(1))
        );
        // The task's own nested value is over a flat default.
        assert_eq!(
            timeout(
                "[defaults.task]\ntimeout = 60\n[tasks.check]\nexec = \"true\"\n\
                 execution = { timeout = 5 }\n"
            ),
            Some(secs(5))
        );
        assert_eq!(timeout("[tasks.check]\nexec = \"true\"\n"), None);
    }

    #[test]
    fn a_task_with_an_attachment_or_a_secret_is_refused() {
        let network = own_ip(None);
        let attached = r#"
            [tasks.check]
            exec = "true"
            attachments.file."~/.netrc" = "read-only"
        "#;
        assert_eq!(
            check(attached, &network, ""),
            Some(format!(
                "Cannot run check in this box: it declares the `attachments.file` entry `~/.netrc`, \
                 and this box mounts no host path for a task. {HOST}"
            ))
        );
        let secret = r#"
            [tasks.check]
            exec = "true"
            secrets = { API_KEY = { source = "env", name = "API_KEY" } }
        "#;
        assert_eq!(
            check(secret, &network, ""),
            Some(format!(
                "Cannot run check in this box: it declares the secret API_KEY, which this box \
                 does not hold. {HOST}"
            ))
        );
        let held = r#"secrets = { API_KEY = { source = "env", name = "API_KEY" } }"#;
        assert_eq!(check(secret, &network, held), None);
        let other = r#"secrets = { API_KEY = { source = "env", name = "OTHER" } }"#;
        assert!(check(secret, &network, other).is_some());
    }

    // A task takes the attachments that the defaults of its type set, under
    // any name of the key.
    #[test]
    fn a_task_whose_type_sets_an_attachment_is_refused() {
        let typed = |attachment: &str| {
            format!(
                "[box_types.ci]\nextends = \"task\"\n[defaults.ci]\n{attachment}\n\
                 [boxes.check]\ntype = \"ci\"\nexec = \"true\"\n"
            )
        };
        let network = own_ip(None);
        assert_eq!(
            check(
                &typed(r#"attachments.file."~/.netrc" = "read-only""#),
                &network,
                ""
            ),
            Some(format!(
                "Cannot run check in this box: it declares the `attachments.file` entry `~/.netrc`, \
                 and this box mounts no host path for a task. {HOST}"
            ))
        );
        assert_eq!(
            check(
                &typed(r#"attachment.dir."/data" = "read-write""#),
                &network,
                ""
            ),
            Some(format!(
                "Cannot run check in this box: it declares the `attachments.dir` entry `/data`, \
                 and this box mounts no host path for a task. {HOST}"
            ))
        );
    }

    #[test]
    fn a_task_with_another_state_key_is_refused() {
        let file = "[tasks.check]\nexec = \"true\"\nstate_key = \"cache\"\n";
        assert_eq!(
            check(file, &own_ip(None), ""),
            Some(format!(
                "Cannot run check in this box: its `state_key` is `cache`, and this box keeps \
                 its `/state` under another key. {HOST}"
            ))
        );
    }

    // A task takes the `state_key` that the defaults of its type set.
    #[test]
    fn a_task_whose_type_sets_another_state_key_is_refused() {
        let file = r#"
            [box_types.ci]
            extends = "task"
            [defaults.ci]
            state_key = "cache"
            [boxes.check]
            type = "ci"
            exec = "true"
        "#;
        assert_eq!(
            check(file, &own_ip(None), ""),
            Some(format!(
                "Cannot run check in this box: its `state_key` is `cache`, and this box keeps \
                 its `/state` under another key. {HOST}"
            ))
        );
    }

    // An empty `state_key` opts the task out of a kept `/state`. A box that
    // keeps its `/state` under a key does not give a temporary one.
    #[test]
    fn a_task_that_opts_out_of_kept_state_is_refused_in_a_box_that_keeps_it() {
        let file = "[tasks.check]\nexec = \"true\"\nstate_key = \"\"\n";
        let task = mfile::File::from_toml_bytes(file.as_bytes())
            .expect("the file reads")
            .task("check")
            .expect("the task is declared");
        assert_eq!(task.state_key.as_deref(), Some(""));
        let settings = declared(file.as_bytes(), "check")
            .expect("the entry expands")
            .expect("the task is declared")
            .settings;
        let network = own_ip(None);
        let refusal_of = |declared: Option<&toml::Table>, spec: &mfile::spec::BoxSpec| {
            refusal(
                "check",
                declared,
                &task.attachment,
                task.state_key.as_deref(),
                &Packages::default(),
                Provided {
                    mode: network.mode,
                    policy: &network.policy,
                    spec: Some(spec),
                },
            )
        };
        for declared in [None, Some(&settings)] {
            let mut spec = spec_of(network.clone(), "");
            assert_eq!(refusal_of(declared, &spec), None);
            spec.state_key = Some("shared".to_owned());
            assert_eq!(
                refusal_of(declared, &spec),
                Some(format!(
                    "Cannot run check in this box: its `state_key` is empty, which asks for a \
                     temporary `/state`, and this box keeps its `/state` under a key. {HOST}"
                ))
            );
        }
    }
}
