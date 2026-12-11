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

/// The settings that `file`, the bytes of a `minimal.toml`, gives the task
/// entry `name`: its own table over its type chain, `[defaults]` and
/// `[defaults.<type>]`, with `network` in its canonical form. `Ok(None)` when
/// the file declares no such entry, as for a task that a stack provides.
///
/// # Errors
///
/// The reason the file or the entry does not expand, as `min` words it.
pub(crate) fn declared(file: &[u8], name: &str) -> Result<Option<toml::Table>, String> {
    let entries = mfile::entry::read_entries(file).map_err(|e| e.to_string())?;
    let is_task = |entry: &&mfile::entry::BoxEntry| {
        entry.name == name
            && (entry.table == mfile::entry::EntryTable::Tasks
                || entry.table == mfile::entry::EntryTable::Boxes)
    };
    let Some(entry) = entries.iter().find(is_task) else {
        return Ok(None);
    };
    let text = std::str::from_utf8(file).map_err(|e| e.to_string())?;
    let doc: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let types = mfile::box_types::BoxTypes::from_file(&doc).map_err(|e| e.to_string())?;
    let resolved = types.resolve_entry(entry).map_err(|e| e.to_string())?;
    let defaults = doc
        .get("defaults")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let project_types = types.project().keys().cloned().collect();
    let layers = mfile::expand::Layers {
        type_defaults: resolved.defaults,
        type_constraints: resolved.constraints,
        ..mfile::expand::Layers::default()
    }
    .with_file_defaults(&defaults, entry.box_type.as_deref(), &project_types);
    let mut spec = mfile::expand::expand(entry, &layers)
        .map_err(|e| e.to_string())?
        .spec;
    mfile::network::canonicalize(&mut spec).map_err(|e| e.to_string())?;
    Ok(Some(spec))
}

/// Why the calling box cannot run task `task` as one of its own processes, or
/// `None` when it can.
///
/// `declared` is the task's settings ([`declared`]), `patch` and `state_key`
/// are the task's own, and `missing_packages` names each package the task
/// lists that the box does not have. The rules, in the order checked:
///
/// - Packages: the box has every package the task lists.
/// - Network: the task sets no `network` key, or every key it sets has the
///   value the box runs with. `mode` and `egress` are compared with the box's
///   record, and an unset `egress` is equal only to a box with no egress
///   rules. Any `ingress` is refused. Any other key must equal the same key
///   of the box's stored spec.
/// - Secrets: the box's stored spec holds each secret the task declares, with
///   the same value.
/// - Patches: the task declares no `patch.dir` or `patch.file` entry. The box
///   mounts no host path for a task.
/// - State: the task names no `state_key`, or the one the box's spec names.
pub(crate) fn refusal(
    task: &str,
    declared: Option<&toml::Table>,
    patch: &mfile::EnvPatches,
    state_key: Option<&str>,
    missing_packages: &[String],
    provided: Provided<'_>,
) -> Option<String> {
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
    let dirs = patch.dir.keys().map(|entry| ("patch.dir", entry));
    let files = patch.file.keys().map(|entry| ("patch.file", entry));
    if let Some((kind, entry)) = dirs.chain(files).next() {
        return Some(refused(
            task,
            &format!(
                "it declares the `{kind}` entry `{}`, and this box mounts no host path for a task",
                entry.escape_debug()
            ),
            "",
        ));
    }
    let box_state_key = provided.spec.and_then(|spec| spec.state_key.as_deref());
    if let Some(key) = state_key.filter(|key| !key.is_empty() && Some(*key) != box_state_key) {
        return Some(refused(
            task,
            &format!(
                "its `state_key` is `{}`, and this box keeps its `/state` under another key",
                key.escape_debug()
            ),
            "",
        ));
    }
    None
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
    if !same_egress(network.get("egress"), provided.policy.egress.as_ref()) {
        return Some("its `network.egress` rules are not the rules this box runs with".to_owned());
    }
    for (key, value) in network {
        if matches!(key.as_str(), "mode" | "egress" | "ingress") {
            continue;
        }
        let stored = provided.spec.and_then(|spec| {
            if key == "vpn_network_names" && !spec.network.vpn_network_names.is_empty() {
                return Some(toml::Value::from(spec.network.vpn_network_names.clone()));
            }
            spec.kept_keys
                .get(&format!("network.{key}"))
                .map(|kept| kept.0.clone())
        });
        if !same_stored(stored.as_ref(), value) {
            return Some(format!(
                "it sets `network.{key}`, and this box does not run with the same setting"
            ));
        }
    }
    None
}

/// Whether the task's `egress` table gives the rules `ours`. Each list is
/// compared as a set. A table with a key that is not an egress list is equal
/// to nothing.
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
    set(theirs.allow_subnets.as_ref()) == set(ours.allow_subnets.as_ref())
        && set(theirs.allow_dns_hosts.as_ref()) == set(ours.allow_dns_hosts.as_ref())
        && set(theirs.allow_protocols.as_ref()) == set(ours.allow_protocols.as_ref())
        && set(theirs.deny_subnets.as_ref()) == set(ours.deny_subnets.as_ref())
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
        let declared = declared(file.as_bytes(), "check").expect("the entry expands");
        let task = mfile::File::from_toml_bytes(file.as_bytes())
            .expect("the file reads")
            .task("check")
            .expect("the task is declared");
        refusal(
            "check",
            declared.as_ref(),
            &task.patch,
            task.state_key.as_deref(),
            &[],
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
        let patch = mfile::EnvPatches::default();
        assert_eq!(
            refusal(
                "check",
                None,
                &patch,
                None,
                &["ripgrep".to_owned(), "jq".to_owned()],
                provided
            ),
            Some(format!(
                "Cannot run check in this box: it lists packages that this box does not have: \
                 ripgrep, jq. Run `min add ripgrep jq` in this box, then run the task again. \
                 {HOST}"
            ))
        );
        assert_eq!(
            refusal("check", None, &patch, None, &["jq".to_owned()], provided),
            Some(format!(
                "Cannot run check in this box: it lists a package that this box does not have: \
                 jq. Run `min add jq` in this box, then run the task again. {HOST}"
            ))
        );
    }

    #[test]
    fn a_task_with_a_patch_or_a_secret_is_refused() {
        let network = own_ip(None);
        let patched = r#"
            [tasks.check]
            exec = "true"
            patch.file."~/.netrc" = "read-only"
        "#;
        assert_eq!(
            check(patched, &network, ""),
            Some(format!(
                "Cannot run check in this box: it declares the `patch.file` entry `~/.netrc`, \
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
}
