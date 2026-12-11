//! `min box spec`: what a box is created from.
//!
//! With no argument it shows what a project's box gets from the local Box
//! Egress Proxy (BEP-038). It prints the proxy's root CA fingerprint, each
//! broker grant with its upstream hosts and the `full` marker, each store
//! reference, the resolved steering mode, and the `quic443` stance when it
//! lets HTTP/3 past the proxy. The rows come from [`render`], which is pure.
//!
//! With an argument that names an entry of the project, it shows the
//! entry's expanded spec, with the layer that set each value (BCLI-021).
//! Else the argument is a box address, and it shows the spec stored for
//! that box (BCLI-022). Every section of the spec shows, whether or not
//! the host enforces it (BCLI-023).

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use boxes::core::bep::{
    ActivationSpec, BepSettings, BepTables, BepWarning, HostFacts, Quic443, SecretGrant,
    SecretGrants, Steering, StoreAction, StoreRules, check_activation, check_store_references,
    store_references,
};

use crate::output::ObjectType;
use crate::{BoxSpecArgs, BoxSpecOutputFormat, GlobalArgs};

/// What [`render`] reads.
pub(crate) struct SpecInputs<'a> {
    /// The SHA-256 fingerprint of the proxy's root certificate, as colon
    /// separated hex pairs, or `None` when the proxy has not published it.
    pub root_fingerprint: Option<&'a str>,
    /// The `network.bep` table of the expanded box entry, with
    /// `[defaults.network.bep]` and the entry's own table merged in.
    pub bep: &'a BepSettings,
    /// The `network.quic443` of the expanded box entry, `None` when not
    /// declared.
    pub quic443: Option<Quic443>,
    /// The `secrets` table of the expanded box entry.
    pub secrets: &'a SecretGrants,
    /// Whether the client configuration sets the full-breadth
    /// acknowledgement.
    pub acknowledged: bool,
    /// The box's network mode, from `min box spec --network`, the same
    /// mode `min session activate --network` gives the box it creates.
    pub network: boxes::NetworkMode,
    /// The box's effective egress, as `min box start` sends it in the
    /// create request: the project's egress with the egress flags applied.
    /// `None` when neither declares egress.
    pub egress: Option<&'a boxes::EgressPolicy>,
    /// Whether this host resolves the box's steered names, the same host
    /// fact the box's creation reads (BEP-017, BEP-081):
    /// `host_resolves_box_names` for this host and [`Self::network`]. On a
    /// VM host it is true for `own_ip` and for `host_ip`.
    pub box_zone_resolver: bool,
    /// The GitHub module's upstream hosts.
    pub github_hosts: &'a [&'a str],
    /// The client's `[secret-store-rules]`, merged and with refused rules
    /// left out.
    pub store_rules: &'a StoreRules,
    /// The minimal.toml tables that set [`Self::secrets`] and
    /// [`Self::bep`], which a refusal names.
    pub tables: BepTables<'a>,
}

/// Writes the `min box spec` rows for `inputs`.
///
/// # Errors
///
/// [`boxes::core::bep::ActivationRefused`] (exit 3) with every refusal that `min box start`
/// gives for the same spec, network, egress and host, then the store
/// reference refusals of the start (BEP-034, BEP-036), and the writer's
/// error.
pub(crate) fn render(inputs: &SpecInputs<'_>, out: &mut dyn std::io::Write) -> anyhow::Result<()> {
    // BEP-057: every host is un-enrolled today.
    // #2445: the preview runs the whole check that the start runs, with the
    // same network, egress and host facts, so every refusal of the start
    // is a refusal here, with exit 3.
    // BEP-017: the resolver fact is the one creation reads, so the two
    // agree.
    let host = HostFacts {
        full_breadth_acknowledged: inputs.acknowledged,
        box_zone_resolver: inputs.box_zone_resolver,
        ..HostFacts::LOCAL
    };
    let spec = ActivationSpec {
        network: inputs.network,
        egress: inputs.egress,
        bep: inputs.bep,
        secrets: inputs.secrets,
        tables: inputs.tables,
    };
    check_activation(&spec, host, inputs.github_hosts)?;
    // BEP-034, BEP-036: the start then checks each store reference against
    // the deny set and the egress, so the preview does the same, in the
    // same order.
    let module_hosts = crate::config::store_module_hosts();
    check_store_references(
        inputs.secrets,
        inputs.network,
        inputs.egress,
        inputs.store_rules,
        crate::config::store_deny_set(&module_hosts),
    )?;

    let credentialed = inputs.secrets.values().any(SecretGrant::is_credentialed);
    if !credentialed {
        writeln!(
            out,
            "This project declares no broker secret, so its box does not use the proxy."
        )?;
        return Ok(());
    }

    match inputs.root_fingerprint {
        // #2446: the fingerprint of the published root certificate, in the
        // form `openssl x509 -noout -fingerprint -sha256` prints for it.
        Some(fingerprint) => writeln!(out, "root CA  certificate SHA256:{fingerprint}")?,
        None => writeln!(
            out,
            "root CA  not published yet. The proxy publishes it when it starts."
        )?,
    }

    for (name, grant) in inputs.secrets {
        if !grant.is_credentialed() {
            continue;
        }
        if grant.is_github() {
            let scopes: Vec<&str> = grant
                .scopes
                .iter()
                .map(String::as_str)
                .filter(|scope| scope.starts_with("github:"))
                .collect();
            // An un-enrolled host mints every GitHub member `full` (BEP-005).
            writeln!(
                out,
                "grant  {}  full  {name}  hosts {}",
                scopes.join(", "),
                inputs.github_hosts.join(", ")
            )?;
            if grant.is_narrower_than_full() {
                writeln!(
                    out,
                    "  acknowledge_full_breadth_unenrolled is set in config.toml: \
                     for the life of this box, {name} reaches every repository your \
                     GitHub sign-in reaches, through the hosts above only."
                )?;
            }
        }
    }
    for reference in store_references(inputs.secrets) {
        // BEP-038, BEP-063: the authorities the matching rule registers
        // are the authorities the store handle carries.
        // A deny rule never redeems the reference, whatever authorities it
        // keeps, so the row says it is denied and lists no authorities.
        let item = reference.item();
        let name = reference.grant;
        match reference.rule(inputs.store_rules) {
            Some(rule) if rule.action == Some(StoreAction::Deny) => writeln!(
                out,
                "store  {item}  {name}  denied by its rule in [secret-store-rules] in config.toml"
            )?,
            Some(rule) if !rule.authorities.is_empty() => writeln!(
                out,
                "store  {item}  {name}  authorities {}",
                rule.authorities.join(", ")
            )?,
            Some(_) => writeln!(out, "store  {item}  {name}  no authorities registered")?,
            None => writeln!(
                out,
                "store  {item}  {name}  no rule in [secret-store-rules] in config.toml"
            )?,
        }
    }

    let steering = inputs.bep.resolved_steering();
    writeln!(out, "steering  {}", steering.word())?;
    // Networking §5.4: steering `off` with a GitHub grant is a warning, not
    // a refusal, so the exit stays 0.
    if steering == Steering::Off {
        let grants: Vec<String> = inputs
            .secrets
            .iter()
            .filter(|(_, grant)| grant.is_github())
            .map(|(name, _)| name.clone())
            .collect();
        if !grants.is_empty() {
            writeln!(
                out,
                "warning  {}",
                BepWarning::SteeringOffWithGrant { grants }
            )?;
        }
    }
    if !inputs.quic443.unwrap_or_default().blocks(true, steering) {
        writeln!(out, "quic443  allowed (HTTP/3 bypasses the proxy)")?;
    }
    Ok(())
}

/// `~/.minimal/bep/identity.json`, where the proxy publishes its keys.
fn identity_path() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".minimal/bep/identity.json"))
}

/// The published root certificate's fingerprint, or `None` with a debug
/// line saying why.
pub(crate) fn root_fingerprint(path: Option<&Path>) -> Option<String> {
    let path = path?;
    match bep::publish::Identity::read(path)
        .and_then(|identity| identity.root_certificate_fingerprint())
    {
        Ok(fingerprint) => Some(fingerprint),
        Err(error) => {
            tracing::debug!(path = %path.display(), %error, "no published root CA");
            None
        }
    }
}

/// `min box spec [<entry>|<box>]`: with no argument, the Box Egress Proxy
/// rows of the project that `--repo-dir` names, else the current one
/// (BEP-038). With an argument, the expanded spec of that entry of the
/// project (BCLI-021), else the spec stored for the box it addresses
/// (BCLI-022). The argument is never read as a directory.
pub(crate) async fn cmd_box_spec(global: &GlobalArgs, args: BoxSpecArgs) -> anyhow::Result<()> {
    let mut out = Vec::new();
    box_spec_to(global, args, true, &mut out).await?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&out)
        .context("failed to write to stdout")?;
    stdout.flush().context("failed to write to stdout")
}

/// [`cmd_box_spec`], written to `out`. `spawn` says whether the box form
/// starts the local daemon when it does not run. Nothing is written when
/// the command fails.
pub(crate) async fn box_spec_to(
    global: &GlobalArgs,
    args: BoxSpecArgs,
    spawn: bool,
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    // `min box spec` starts no box, so a project file that does not load
    // says the spec cannot show, never that the box cannot start.
    box_spec_render(global, args, spawn, out)
        .await
        .map_err(
            |error| match error.downcast::<crate::ProjectFileInvalid>() {
                Ok(invalid) => SpecFileInvalid {
                    error: invalid.error,
                }
                .into(),
                Err(error) => error,
            },
        )
}

/// The refusal of `min box spec` when the project's `minimal.toml` does
/// not load. The command exits 3, the exit code of an invalid project file.
#[derive(Debug)]
pub struct SpecFileInvalid {
    /// Why the file did not load.
    pub error: mfile::Error,
}

impl SpecFileInvalid {
    /// The exit code of the refusal.
    pub const EXIT_CODE: u8 = 3;
}

impl std::fmt::Display for SpecFileInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The cause is in this text and `source()` returns none, so the
        // printer's `{:#}` shows it once. A refusal that a loadout causes
        // names the loadout, so it does not say that the project's file
        // does not load.
        if !self.error.is_in_project_file() || self.error.refuses_one_entry() {
            return write!(f, "Cannot show the spec: {}", self.error);
        }
        write!(
            f,
            "Cannot show the spec: the project's {name} does not load: {error}",
            name = mfile::MFILE_NAME,
            error = self.error,
        )
    }
}

impl std::error::Error for SpecFileInvalid {}

/// [`spec_name_reaches_no_box`] on a blocking thread, so reading the
/// project file does not block the async executor. A lookup that does not
/// finish counts as yes, so the command names the box by its id.
pub(crate) async fn spec_name_reaches_no_box_off_executor(global: &GlobalArgs, name: &str) -> bool {
    let global = global.clone();
    let name = name.to_owned();
    tokio::task::spawn_blocking(move || spec_name_reaches_no_box(&global, &name))
        .await
        .unwrap_or(true)
}

/// Whether `min box spec <name>`, run here, would not read the stored spec
/// of the box named `name`: an entry of the project here has that name, so
/// the command shows the entry (BCLI-022), or the project file here does not
/// load, so a name refuses. A box id reaches the box in either case.
pub(crate) fn spec_name_reaches_no_box(global: &GlobalArgs, name: &str) -> bool {
    let project = global
        .repo_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));
    let entries = project_file_bytes(&project).and_then(|bytes| match bytes {
        Some((_, bytes)) => mfile::entry::read_entries(&bytes)
            .map_err(|error| crate::ProjectFileInvalid { error }.into()),
        None => Ok(Vec::new()),
    });
    match entries {
        Ok(entries) => {
            entries.iter().any(|entry| entry.name == name)
                || (name == mfile::entry::DEFAULT_ENTRY_NAME
                    && super::box_verbs::pick_box_start_entry(&entries, Some(name)).is_ok())
        }
        Err(_) => true,
    }
}

/// [`box_spec_to`] before its project file error says the spec.
async fn box_spec_render(
    global: &GlobalArgs,
    args: BoxSpecArgs,
    spawn: bool,
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    let Some(target) = args.target.clone() else {
        // BCLI-021: the project form keeps only `--network`.
        if let Some(flag) = given_override_flags(&args, false).first() {
            return Err(spec_flag_refusal(flag, "the project's proxy rows", "min box spec").into());
        }
        return project_rows(global, &args, out);
    };
    let project = global
        .repo_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));
    let entries = project_file_bytes(&project).and_then(|bytes| match bytes {
        Some((_, bytes)) => mfile::entry::read_entries(&bytes)
            .map_err(|error| crate::ProjectFileInvalid { error }.into()),
        None => Ok(Vec::new()),
    });
    let entries = match entries {
        Ok(entries) => entries,
        // A project file that does not load blocks the entry form. Only a
        // target that cannot name an entry reads as a box address: a
        // qualified address, a full box id, or `self`. When no box answers
        // to it, the project file error is the useful one.
        Err(project_error) => {
            if !given_override_flags(&args, true).is_empty() {
                return Err(project_error);
            }
            let only_a_box = matches!(
                super::box_verbs::parse_box_address(&target),
                super::box_verbs::BoxAddress::Qualified { .. }
            ) || boxes::SessionId::parse_str(&target).is_ok()
                || target == "self";
            if !only_a_box {
                tracing::info!(verb = "box spec", target = %target, outcome = "project file invalid");
                return Err(project_error);
            }
            let format = args.output.unwrap_or_default();
            if spawn && crate::cmd::ensure_daemon(global).is_err() {
                return Err(project_error);
            }
            return match box_spec(global, &target, format, out).await {
                Err(error)
                    if !matches!(
                        error.downcast_ref::<super::box_verbs::BoxAddressRefusal>(),
                        Some(
                            super::box_verbs::BoxAddressRefusal::Ambiguous { .. }
                                | super::box_verbs::BoxAddressRefusal::AmbiguousIdStart { .. }
                        )
                    ) =>
                {
                    tracing::info!(verb = "box spec", target = %target, outcome = "project file invalid");
                    Err(project_error)
                }
                result => result,
            };
        }
    };
    // BCLI-022: an entry of the project first, else a box address.
    let is_entry = entries.iter().any(|entry| entry.name == target)
        || (target == mfile::entry::DEFAULT_ENTRY_NAME
            && super::box_verbs::pick_box_start_entry(&entries, Some(&target)).is_ok());
    if is_entry {
        let entry = super::box_verbs::pick_box_start_entry(&entries, Some(&target))?;
        tracing::info!(verb = "box spec", entry = %entry.name, "rendering an entry's spec");
        return entry_spec(global, &project, &entry, &args, out);
    }
    if let Some(flag) = given_override_flags(&args, true).first() {
        tracing::info!(verb = "box spec", target = %target, outcome = "refused", flag = %flag);
        return Err(spec_flag_refusal(
            flag,
            "a box's stored spec",
            &format!("min box spec {target}"),
        )
        .into());
    }
    if spawn {
        crate::cmd::ensure_daemon(global)?;
    }
    box_spec(global, &target, args.output.unwrap_or_default(), out).await
}

/// The override flags `args` gives, as the person typed them. `--network`
/// is left out unless `network` is set.
fn given_override_flags(args: &BoxSpecArgs, network: bool) -> Vec<&'static str> {
    let overrides = &args.overrides;
    let egress = &overrides.egress;
    [
        (network && overrides.network.is_some(), "--network"),
        (!overrides.ingress.is_empty(), "--ingress"),
        (!egress.allow_subnets.is_empty(), "--allow-subnets"),
        (!egress.deny_subnets.is_empty(), "--deny-subnets"),
        (!egress.allow_dns_hosts.is_empty(), "--allow-dns-hosts"),
        (!egress.allow_service.is_empty(), "--allow-service"),
        (!egress.allow_protocols.is_empty(), "--allow-protocols"),
        (egress.deny_all_egress, "--deny-all-egress"),
        (!overrides.loadout.is_empty(), "--loadout"),
    ]
    .into_iter()
    .filter_map(|(given, flag)| given.then_some(flag))
    .collect()
}

/// The exit-2 refusal of `flag` for a form of `min box spec` that takes
/// no override flag. `form` is what that form shows, and `remedy` the
/// command to run without the flag.
fn spec_flag_refusal(flag: &str, form: &str, remedy: &str) -> crate::InitRefusal {
    crate::InitRefusal {
        code: 2,
        message: format!(
            "min box spec does not take {flag} when it shows {form}. \
             Run {remedy} without {flag}."
        ),
    }
}

/// The project directory that holds the `minimal.toml` for `project`, and
/// the file's bytes. `None` when the project has no `minimal.toml`.
fn project_file_bytes(project: &Path) -> anyhow::Result<Option<(PathBuf, Vec<u8>)>> {
    let file = match mfile::File::from_dir_recursive(project) {
        Ok(file) => file,
        Err(mfile::Error::NotFound) => return Ok(None),
        Err(error) => return Err(crate::ProjectFileInvalid { error }.into()),
    };
    file.print_diagnostics();
    let Some(root) = file.repo_path() else {
        return Ok(None);
    };
    let Some(path) = [
        root.join(mfile::MFILE_NAME),
        root.join(".minimal").join(mfile::MFILE_NAME),
    ]
    .into_iter()
    .find(|path| path.is_file()) else {
        return Ok(None);
    };
    let bytes = std::fs::read(&path).map_err(|e| crate::ProjectFileInvalid {
        error: mfile::Error::IO("minimal file", path.clone(), e),
    })?;
    Ok(Some((root.to_path_buf(), bytes)))
}

/// `min box spec` with no argument: the Box Egress Proxy rows of the
/// project (BEP-038).
fn project_rows(global: &GlobalArgs, args: &BoxSpecArgs, out: &mut Vec<u8>) -> anyhow::Result<()> {
    let project = global
        .repo_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));
    // This parse only maps a missing or invalid project file to its
    // message. The expansion below loads the file again.
    match mfile::File::from_dir_recursive(&project) {
        Ok(file) => file.print_diagnostics(),
        Err(mfile::Error::NotFound) => {
            return Err(crate::human_errors::NoProjectFile {
                message: format!(
                    "No {} found in {} or its parent directories.",
                    mfile::MFILE_NAME,
                    project.display()
                ),
                dir: project,
            }
            .into());
        }
        Err(error) => {
            return Err(crate::ProjectFileInvalid { error }.into());
        }
    };
    // The rows read the expanded session entry, the same expansion that
    // `min box start` grants from, so `[defaults.network.bep]` and the
    // entry's own tables both reach them.
    // The expansion records the project root, which must be absolute, so
    // the default `.` resolves against the working directory first.
    let absolute = std::path::absolute(&project)
        .with_context(|| format!("Cannot resolve the project path {}.", project.display()))?;
    let utf8_project = camino::Utf8Path::from_path(&absolute)
        .ok_or_else(|| anyhow::anyhow!("The project path {} is not UTF-8.", project.display()))?;
    let (bep, secrets, quic443) = match crate::project_bep_and_grants(
        utf8_project,
        None,
        &crate::SelectedLoadouts::default(),
    ) {
        Ok((bep, secrets, _, quic443)) => (bep, secrets, quic443),
        // A project with several session entries and none named `default`
        // still gets its preview: the bare form never refuses for that
        // pick. The rows then read an entry with an empty body, so
        // `[defaults]` and `[defaults.session]` merge as for any entry.
        // An entry of a project Box Type, or a `default` entry that is not
        // a session, keeps the start's refusal: no implicit session entry
        // applies there.
        Err(error)
            if matches!(
                error.downcast_ref::<crate::SessionEntryUndecided>(),
                Some(crate::SessionEntryUndecided::NoDefault { .. })
            ) =>
        {
            tracing::debug!(
                project = %project.display(),
                error = %error,
                "min box spec: no single session entry, rendering the merged [defaults] and [defaults.session] tables"
            );
            session_defaults_rows(utf8_project)?
        }
        Err(error) => return Err(error),
    };
    tracing::debug!(project = %project.display(), "rendering min box spec");
    let (network, egress) = project_network(&project, args)?;
    proxy_rows(
        global,
        &bep,
        quic443,
        &secrets,
        network,
        egress.as_ref(),
        BepTables::SESSION,
        None,
        out,
    )
}

/// The `network.bep`, `secrets` and `network.quic443` of an entry with an
/// empty body of the `session` Box Type. The entry expands as `min box
/// start` expands a picked entry: over `[defaults]`, `[defaults.session]`
/// and the layers of the `session` type chain (BOX-048, BOX-064). Bare
/// `min box spec` reads these when the project has no single session entry
/// to expand.
fn session_defaults_rows(
    project: &camino::Utf8Path,
) -> anyhow::Result<(BepSettings, SecretGrants, Option<Quic443>)> {
    let format_error = |error| crate::ProjectFileInvalid {
        error: mfile::Error::Format(error),
    };
    let Some((_, bytes)) = project_file_bytes(project.as_std_path())? else {
        return Ok(Default::default());
    };
    let entry = mfile::entry::BoxEntry {
        name: mfile::entry::DEFAULT_ENTRY_NAME.to_owned(),
        table: mfile::entry::EntryTable::Sessions,
        box_type: Some(boxes::SESSION_BOX_TYPE.to_owned()),
        body: toml::Table::new(),
        implicit: true,
        root: Some(boxes::SESSION_BOX_TYPE),
        type_error: None,
    };
    let expanded = crate::box_entry(
        project,
        &bytes,
        entry,
        true,
        &crate::SelectedLoadouts::default(),
        None,
    )?;
    let spec = &expanded.spec;
    let secrets = spec
        .get("secrets")
        .cloned()
        .map(boxes::core::bep::deserialize_project_secrets)
        .transpose()
        .map_err(format_error)?
        .unwrap_or_default();
    let network = spec.get("network").and_then(toml::Value::as_table);
    let bep = network
        .and_then(|network| network.get("bep"))
        .cloned()
        .map(toml::Value::try_into)
        .transpose()
        .map_err(format_error)?
        .unwrap_or_default();
    let quic443 = network
        .and_then(|network| network.get("quic443"))
        .cloned()
        .map(toml::Value::try_into)
        .transpose()
        .map_err(format_error)?;
    Ok((bep, secrets, quic443))
}

/// The egress of an entry with an empty body of the `session` Box Type:
/// the same entry that [`session_defaults_rows`] expands, read over
/// `[defaults]` and `[defaults.session]`.
fn session_defaults_egress(project: &Path) -> anyhow::Result<crate::ProjectEgress> {
    let Some((_, bytes)) = project_file_bytes(project)? else {
        return Ok(Default::default());
    };
    let file: toml::Table =
        toml::from_slice(&bytes).map_err(|error| crate::ProjectFileInvalid {
            error: mfile::Error::Format(error),
        })?;
    let entry = mfile::entry::BoxEntry {
        name: mfile::entry::DEFAULT_ENTRY_NAME.to_owned(),
        table: mfile::entry::EntryTable::Sessions,
        box_type: Some(boxes::SESSION_BOX_TYPE.to_owned()),
        body: toml::Table::new(),
        implicit: true,
        root: Some(boxes::SESSION_BOX_TYPE),
        type_error: None,
    };
    super::box_verbs::entry_egress(&file, entry)
}

/// The network mode and the effective egress that `min box start` gives
/// the session box of `project`, with `--network` from `args`. The same
/// helpers as the start resolve them, so the start and the preview check
/// the grants against the same facts (#2445).
///
/// # Errors
///
/// The refusals of the start: ingress off an `own_ip` box, and egress on a
/// `none` box.
fn project_network(
    project: &Path,
    args: &BoxSpecArgs,
) -> anyhow::Result<(boxes::NetworkMode, Option<boxes::EgressPolicy>)> {
    let project = camino::Utf8Path::from_path(project)
        .ok_or_else(|| anyhow::anyhow!("Project path is not valid UTF-8"))?;
    let mut activate = crate::ActivateArgs::unflagged();
    activate.network = args.overrides.network;
    let (port_mappings, flags) = super::box_verbs::flag_network_overrides(&activate)?;
    let mut project_egress = match super::box_verbs::project_egress(project, None) {
        Ok(project_egress) => project_egress,
        // The bare form is read-only and never refuses for the session
        // entry pick (D3598). With several session entries and no
        // `default`, it previews the egress of the empty-body session entry
        // that `session_defaults_rows` reads the grants from, so the check
        // sees the `[defaults.network]` and `[defaults.session.network]`
        // egress of those grants.
        Err(error)
            if matches!(
                error.downcast_ref::<crate::SessionEntryUndecided>(),
                Some(crate::SessionEntryUndecided::NoDefault { .. })
            ) =>
        {
            tracing::debug!(
                error = %error,
                "min box spec: no single session entry, previewing the egress of the merged [defaults] and [defaults.session] tables"
            );
            session_defaults_egress(project.as_std_path())?
        }
        Err(error) => return Err(error),
    };
    let (network, port_mappings) =
        super::box_verbs::session_box_network(&activate, &mut project_egress, port_mappings)?;
    let egress = super::box_verbs::session_effective_egress(
        project_egress,
        flags,
        network.into(),
        &activate.egress,
        true,
    )?;
    let policy = super::box_verbs::network_override_policy(&activate, port_mappings, egress.policy);
    tracing::debug!(
        network = boxes::NetworkMode::from(network).word(),
        egress = ?policy.egress,
        "the preview's network and effective egress, as the start sends them"
    );
    Ok((network.into(), policy.egress))
}

/// Writes the Box Egress Proxy rows for `secrets` (BEP-038) to `out`, for
/// a box of `network` with `egress` on this host. `read_rules` holds the client's
/// `[secret-store-rules]` when the caller already read them, and the rows
/// then do not read them again. `tables` holds the minimal.toml tables
/// that a refusal names.
#[allow(clippy::too_many_arguments)]
fn proxy_rows(
    global: &GlobalArgs,
    bep: &BepSettings,
    quic443: Option<Quic443>,
    secrets: &SecretGrants,
    network: boxes::NetworkMode,
    egress: Option<&boxes::EgressPolicy>,
    tables: BepTables<'_>,
    read_rules: Option<&StoreRules>,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    // BEP-057: the client configuration is read only when a grant needs the
    // acknowledgement, as the start reads it, so an entry with no narrow
    // grant never depends on config.toml.
    let acknowledged = secrets.values().any(SecretGrant::is_narrower_than_full)
        && crate::config::full_breadth_acknowledged(global)?;
    let store_rules = match read_rules {
        Some(rules) => rules.clone(),
        None if boxes::core::bep::store_references(secrets).next().is_some() => {
            crate::config::read_client_config_and_store_rules(global)?.1
        }
        None => StoreRules::new(),
    };
    let root = root_fingerprint(identity_path().as_deref());
    tracing::debug!(root_found = root.is_some(), "rendering the proxy rows");
    let github_hosts: Vec<&str> = bep::module::GITHUB
        .hosts
        .iter()
        .map(|authority| authority.host)
        .collect();
    let box_zone_resolver =
        super::box_verbs::host_resolves_box_names(crate::daemon_host_kind(global), network);
    render(
        &SpecInputs {
            root_fingerprint: root.as_deref(),
            bep,
            quic443,
            secrets,
            acknowledged,
            network,
            egress,
            box_zone_resolver,
            github_hosts: &github_hosts,
            store_rules: &store_rules,
            tables,
        },
        out,
    )
}

/// The network and the host fact the preview reads, for a host of `kind`:
/// the box's `--network` mode, and whether the host resolves that box's
/// steered names: the switch's DNS gate for `own_ip`, and the box's own
/// steering answerer for `host_ip` (BEP-081). Creation reads the same fact
/// for the same mode, so `min box spec --network <mode>` refuses what `min
/// session activate --network <mode>` refuses. The preview itself reads
/// the network through [`project_network`], which also applies the
/// project's `network.mode`. The tests keep this form to check the flag.
#[cfg(test)]
pub(crate) fn preview_host(
    kind: paths::HostKind,
    args: &BoxSpecArgs,
) -> (boxes::NetworkMode, bool) {
    let network: boxes::NetworkMode = args
        .overrides
        .network
        .unwrap_or_else(crate::cli::default_network_mode)
        .into();
    (
        network,
        super::box_verbs::host_resolves_box_names(kind, network),
    )
}

/// The label of the layer that `origin` names, in the words of
/// `minimal.toml`, for `entry`'s expansion.
fn origin_label(origin: &mfile::expand::Origin, entry: &mfile::entry::BoxEntry) -> String {
    use mfile::expand::Layer;
    match origin.layer {
        Layer::Upstream => "[upstream]".to_owned(),
        Layer::TypeDefaults => format!(
            "type {} defaults",
            origin.box_type.as_deref().unwrap_or("-")
        ),
        Layer::Defaults => "[defaults]".to_owned(),
        Layer::DefaultsType => format!("[defaults.{}]", entry.box_type.as_deref().unwrap_or("-")),
        Layer::Entry if entry.implicit => "the implicit default entry".to_owned(),
        Layer::Entry => format!("[{}.{}]", entry.table.key(), entry.name),
        Layer::Loadouts => match origin.loadout.as_deref() {
            Some(name) => format!("loadout {name}"),
            None => "loadouts".to_owned(),
        },
        Layer::Overrides => COMMAND_LINE.to_owned(),
        Layer::ClientConfig => "client configuration".to_owned(),
    }
}

/// Where a refusal tells the person to edit `key` of `entry`'s expansion,
/// with its minimal.toml table at `path` (BCLI-021). A value from
/// `[defaults]` or `[defaults.<type>]` names that table. A value from a
/// selected loadout names that loadout, or "a selected loadout" when the
/// report does not record which one. A value from a flag names the
/// command line. An edit to the entry's own table does not change either
/// of those two, because they sit above the entry. Every other value
/// names the entry's own table, or `[defaults.<type>]` for the implicit
/// default entry: a value from the upstream or the type's defaults sits
/// below the entry, so an edit there replaces it.
pub(crate) fn setting_table(
    report: &mfile::expand::ExpansionReport,
    entry: &mfile::entry::BoxEntry,
    key: &str,
    path: &str,
) -> String {
    use mfile::expand::{Layer, ValueOrigin};
    let box_type = entry.box_type.as_deref().unwrap_or(boxes::SESSION_BOX_TYPE);
    // A key below `network` has its own layer (gominimal/arch#188).
    let origin = match key.strip_prefix("network.") {
        Some(sub) => report.network.get(sub),
        None => match report.values.get(key) {
            Some(ValueOrigin::Value(origin)) => Some(origin),
            _ => None,
        },
    };
    match origin.map(|origin| (origin.layer, origin.loadout.as_deref())) {
        Some((Layer::Defaults, _)) => format!("[defaults.{path}]"),
        Some((Layer::DefaultsType, _)) => format!("[defaults.{box_type}.{path}]"),
        Some((Layer::Loadouts, Some(name))) => format!("the loadout `{name}`"),
        Some((Layer::Loadouts, None)) => "a selected loadout".to_owned(),
        Some((Layer::Overrides, _)) => COMMAND_LINE.to_owned(),
        _ if entry.implicit => format!("[defaults.{box_type}.{path}]"),
        _ => format!("[{}.{}.{path}]", entry.table.key(), entry.name),
    }
}

/// The source labels of each key below `network`, by the key's name, from
/// the layer that set it. A flat `egress_*` key counts as `egress`, the key
/// it is written as, so its labels join those of `egress`.
fn network_sources(
    report: &mfile::expand::ExpansionReport,
    entry: &mfile::entry::BoxEntry,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut origins: std::collections::BTreeMap<String, Vec<mfile::expand::Origin>> =
        std::collections::BTreeMap::new();
    for (key, origin) in &report.network {
        let key = mfile::network::FLAT_EGRESS_KEYS
            .iter()
            .find(|(flat, _)| flat == key)
            .map_or(key.as_str(), |_| "egress");
        origins
            .entry(key.to_owned())
            .or_default()
            .push(origin.clone());
    }
    origins
        .into_iter()
        .map(|(key, mut items)| {
            items.sort_by_key(|origin| origin.layer);
            let labels = origin_labels(&mfile::expand::ValueOrigin::List(items), entry);
            (key, labels)
        })
        .collect()
}

/// The source of a value that an override flag sets.
const COMMAND_LINE: &str = "the command line";
/// The source of a value that no layer sets: the creating command's
/// default.
const DEFAULT_SOURCE: &str = "the default";

/// The labels of the layers in `origin`, each once, in layer order.
fn origin_labels(
    origin: &mfile::expand::ValueOrigin,
    entry: &mfile::entry::BoxEntry,
) -> Vec<String> {
    let origins: Vec<&mfile::expand::Origin> = match origin {
        mfile::expand::ValueOrigin::Value(origin) => vec![origin],
        mfile::expand::ValueOrigin::List(items) => items.iter().collect(),
    };
    let mut labels: Vec<String> = Vec::new();
    for origin in origins {
        let label = origin_label(origin, entry);
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels
}

/// The keys of a `[secrets.<VAR>]` grant that name where its value comes
/// from, and where a store reference's value goes: its `authorities`
/// and `inject`. Every other key is left out of a render, so a secret shows as
/// its reference only.
const SECRET_REFERENCE_KEYS: [&str; 7] = [
    "source",
    "store",
    "id",
    "scopes",
    "mode",
    "authorities",
    "inject",
];

/// The source of a store reference's `authorities` and `inject`: the client's
/// `[secret-store-rules]`, never `minimal.toml`.
const STORE_RULES_SOURCE: &str = "[secret-store-rules]";

/// Each `[secrets.<VAR>]` store reference of `spec`, as its variable name
/// and the item identifier its `id` names.
fn store_reference_ids(spec: &toml::Table) -> Vec<(String, String)> {
    let Some(secrets) = spec.get("secrets").and_then(toml::Value::as_table) else {
        return Vec::new();
    };
    secrets
        .iter()
        .filter_map(|(var, grant)| {
            let grant = grant.as_table()?;
            if grant.get("source").and_then(toml::Value::as_str) != Some("store") {
                return None;
            }
            let id = grant.get("id").and_then(toml::Value::as_str)?.trim();
            Some((var.clone(), id.to_owned()))
        })
        .collect()
}

/// The client's `[secret-store-rules]` as expansion writes them into a
/// store reference (BOX-071): each rule's `authorities`, and its `header`,
/// `prefix` and `basic_auth` as `inject`, as the rule sets them.
pub(crate) fn expansion_store_rules(
    rules: &StoreRules,
) -> std::collections::BTreeMap<String, mfile::expand::StoreRule> {
    rules
        .iter()
        .map(|(id, rule)| {
            let mut inject = toml::Table::new();
            for (key, value) in [
                ("header", &rule.header),
                ("prefix", &rule.prefix),
                ("basic_auth", &rule.basic_auth),
            ] {
                if let Some(value) = value {
                    inject.insert(key.to_owned(), toml::Value::String(value.clone()));
                }
            }
            let rule = mfile::expand::StoreRule {
                authorities: rule.authorities.clone(),
                inject,
            };
            (id.clone(), rule)
        })
        .collect()
}

/// Expands `entry` over `layers` as a create sends it (BOX-071). When the
/// expanded spec has a `source = "store"` reference and `global` is given,
/// the client's `[secret-store-rules]` are read once, set as
/// [`mfile::expand::Layers::store_rules`], and the entry expands again, so
/// each store reference carries its rule's `authorities` and `inject`.
///
/// Returns the expansion and the rules read. The rules are `None` when the
/// spec has no store reference, or with no `global`.
///
/// # Errors
///
/// Fails with exit 3 on an entry that does not expand, and on a client
/// configuration whose store rules do not read.
pub(crate) fn expand_with_store_rules(
    global: Option<&GlobalArgs>,
    entry: &mfile::entry::BoxEntry,
    layers: &mut mfile::expand::Layers,
) -> anyhow::Result<(mfile::expand::Expansion, Option<StoreRules>)> {
    let invalid = |error| crate::ProjectFileInvalid { error };
    let expansion = mfile::expand::expand(entry, layers).map_err(invalid)?;
    let Some(global) = global else {
        return Ok((expansion, None));
    };
    let store_ids = store_reference_ids(&expansion.spec);
    if store_ids.is_empty() {
        return Ok((expansion, None));
    }
    let (_, rules) = crate::config::read_client_config_and_store_rules(global)?;
    layers.store_rules = expansion_store_rules(&rules);
    tracing::debug!(
        entry = %entry.name,
        store_references = store_ids.len(),
        store_rules = layers.store_rules.len(),
        "expanded the entry with the client's secret-store rules"
    );
    let expansion = mfile::expand::expand(entry, layers).map_err(invalid)?;
    Ok((expansion, Some(rules)))
}

/// Something a selected loadout brought that the box left out, with the
/// reason (BCLI-088).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct LeftOut {
    /// The loadout that brought it.
    loadout: String,
    /// What was left out: a service, or the loadout's egress lists.
    what: String,
    /// Why the box left it out.
    reason: String,
}

/// An entry's expanded spec, the source of each value, and the proxy rows
/// of an entry with a credentialed upstream.
struct EntrySpec {
    entry: String,
    box_type: String,
    spec: toml::Table,
    sources: std::collections::BTreeMap<String, Vec<String>>,
    /// The principal beside each value (BOX-238, BCLI-085), by the key
    /// `sources` uses: the project by its root, or the loadout by its name.
    /// A value from `[upstream]`, a built-in type's defaults or a flag has
    /// none.
    principals: std::collections::BTreeMap<String, Vec<mfile::expand::Principal>>,
    /// What a selected loadout brought that the box left out, and why
    /// (BOX-241, BCLI-088). The spec holds none of it.
    left_out: Vec<LeftOut>,
    proxy_rows: Vec<String>,
    /// The names of the loadouts `min box start` selects for the entry, in
    /// the order it applies them, for a task entry too. Empty for a sealed
    /// box, which selects no loadout.
    loadouts: Option<Vec<String>>,
    /// The expander's warnings about `env_vars` names that look like a
    /// secret's (BOX-231). Only `min box spec` prints them (BCLI-084).
    secret_name_warnings: Vec<mfile::expand::SecretNameWarning>,
    /// The hints for a selected loadout's 0.7 keys (#3971) that a machine
    /// `-o` format holds until the spec renders. Empty in the TOML format,
    /// which prints them as it reads the loadouts.
    held_hints: Vec<String>,
    /// One row for each CA of the spec's `trusted_cas`, in list order,
    /// with the layer that named it.
    trusted_ca_rows: Vec<crate::trusted_cas::CaRow>,
    /// A warning for each intermediate CA whose issuer the list does not
    /// hold. Printed on stderr.
    ca_warnings: Vec<String>,
}

/// `min box spec <entry>` (BCLI-021): the entry's expanded spec in the
/// `-o` format, with the layer that set each value.
fn entry_spec(
    global: &GlobalArgs,
    project: &Path,
    entry: &mfile::entry::BoxEntry,
    args: &BoxSpecArgs,
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    let rendered = expand_entry(global, project, entry, args)?;
    let mut text = Vec::new();
    match args.output.unwrap_or_default() {
        BoxSpecOutputFormat::Toml => {
            writeln!(
                text,
                "# The spec of entry {} (type {}). The comment before each \
                 value names the layer that set it.",
                rendered.entry, rendered.box_type
            )?;
            if let Some(loadouts) = &rendered.loadouts {
                if loadouts.is_empty() {
                    writeln!(text, "# Loadouts: none.")?;
                } else {
                    writeln!(text, "# Loadouts: {}.", loadouts.join(", "))?;
                }
            }
            for left in &rendered.left_out {
                writeln!(
                    text,
                    "# Left out: {} of the loadout {}: {}.",
                    left.what, left.loadout, left.reason
                )?;
            }
            write_toml(&rendered.spec, &rendered.sources, &mut text)?;
            if !rendered.proxy_rows.is_empty() {
                writeln!(text, "\n# Box Egress Proxy:")?;
                for row in &rendered.proxy_rows {
                    writeln!(text, "# {row}")?;
                }
            }
            if !rendered.trusted_ca_rows.is_empty() {
                writeln!(text)?;
                crate::trusted_cas::write_ca_comments(
                    "Trusted CAs",
                    &rendered.trusted_ca_rows,
                    &mut text,
                )?;
            }
        }
        format => {
            let mut doc = serde_json_lenient::Map::new();
            doc.insert("schema".to_owned(), ObjectType::Spec.schema().into());
            doc.insert("entry".to_owned(), rendered.entry.clone().into());
            doc.insert("type".to_owned(), rendered.box_type.clone().into());
            if let Some(loadouts) = &rendered.loadouts {
                doc.insert(
                    "loadouts".to_owned(),
                    serde_json_lenient::to_value(loadouts).context("Cannot encode the loadouts")?,
                );
            }
            doc.insert(
                "spec".to_owned(),
                serde_json_lenient::to_value(&rendered.spec).context("Cannot encode the spec")?,
            );
            doc.insert(
                "sources".to_owned(),
                serde_json_lenient::to_value(&rendered.sources)
                    .context("Cannot encode the sources")?,
            );
            // BCLI-085: the principal beside each value, by the key of
            // `sources`.
            let principals: std::collections::BTreeMap<_, Vec<serde_json_lenient::Value>> =
                rendered
                    .principals
                    .iter()
                    .map(|(key, list)| {
                        let list = list
                            .iter()
                            .map(|principal| match principal {
                                mfile::expand::Principal::Project(root) => {
                                    serde_json_lenient::json!({
                                        "kind": "project",
                                        "path": root.display().to_string()
                                    })
                                }
                                mfile::expand::Principal::Loadout(name) => {
                                    serde_json_lenient::json!({ "kind": "loadout", "name": name })
                                }
                            })
                            .collect();
                        (key.clone(), list)
                    })
                    .collect();
            // BCLI-088: what a loadout brought that the box left out, and why.
            doc.insert(
                "left_out".to_owned(),
                serde_json_lenient::to_value(&rendered.left_out)
                    .context("Cannot encode what the box left out")?,
            );
            doc.insert(
                "principals".to_owned(),
                serde_json_lenient::to_value(&principals)
                    .context("Cannot encode the principals")?,
            );
            if !rendered.proxy_rows.is_empty() {
                doc.insert(
                    "egress_proxy".to_owned(),
                    serde_json_lenient::to_value(&rendered.proxy_rows)
                        .context("Cannot encode the proxy rows")?,
                );
            }
            if !rendered.trusted_ca_rows.is_empty() {
                doc.insert(
                    "trusted_cas".to_owned(),
                    serde_json_lenient::to_value(&rendered.trusted_ca_rows)
                        .context("Cannot encode the trusted CA rows")?,
                );
            }
            write_document(&serde_json_lenient::Value::Object(doc), format, &mut text)?;
        }
    }
    mfile::print_diagnostics(None, None, &rendered.held_hints);
    // BCLI-084, BOX-231: each warning goes to stderr, so stdout stays the
    // spec in every `-o` format. No other command prints them.
    for warning in &rendered.secret_name_warnings {
        eprintln!("warning: {warning}");
    }
    for warning in &rendered.ca_warnings {
        eprintln!("warning: {warning}");
    }
    tracing::info!(
        verb = "box spec",
        entry = %rendered.entry,
        secret_name_warnings = rendered.secret_name_warnings.len(),
        outcome = "ok"
    );
    out.extend_from_slice(&text);
    Ok(())
}

/// The loadout hints (#3971) that `min box spec` prints as it reads the
/// loadouts, and the ones it holds until the spec renders. The TOML format
/// prints them at once, as the start does. A machine `-o` format holds
/// them, so a failure puts no plain line on stderr.
fn split_hints(
    output: Option<BoxSpecOutputFormat>,
    hints: &[String],
) -> (Vec<String>, Vec<String>) {
    match output.unwrap_or_default() {
        BoxSpecOutputFormat::Toml => (hints.to_vec(), Vec::new()),
        _ => (Vec::new(), hints.to_vec()),
    }
}

/// Expands `entry` of the project at `project` as `min box start` does,
/// with the override flags of `args` applied to its `[network]` table.
fn expand_entry(
    global: &GlobalArgs,
    project: &Path,
    entry: &mfile::entry::BoxEntry,
    args: &BoxSpecArgs,
) -> anyhow::Result<EntrySpec> {
    let invalid = |error| crate::ProjectFileInvalid { error };
    let Some((root, bytes)) = project_file_bytes(project)? else {
        return Err(crate::human_errors::NoProjectFile {
            message: format!(
                "No {} found in {} or its parent directories.",
                mfile::MFILE_NAME,
                project.display()
            ),
            dir: project.to_path_buf(),
        }
        .into());
    };
    let root = camino::Utf8PathBuf::from_path_buf(root)
        .map_err(|_| anyhow::anyhow!("Project path is not valid UTF-8"))?;
    let mut doc: toml::Table =
        toml::from_slice(&bytes).map_err(|e| invalid(mfile::Error::Format(e)))?;
    mfile::legacy::canonicalize(&mut doc, mfile::legacy::this_release()).map_err(invalid)?;
    let defaults = doc
        .get("defaults")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let project_types: std::collections::BTreeSet<String> = doc
        .get("box_types")
        .and_then(toml::Value::as_table)
        .map(|types| types.keys().cloned().collect())
        .unwrap_or_default();
    let mut layers = mfile::expand::Layers::default().with_file_defaults(
        &defaults,
        entry.box_type.as_deref(),
        &project_types,
    );
    let box_type = entry
        .box_type
        .clone()
        .unwrap_or_else(|| boxes::SESSION_BOX_TYPE.to_owned());
    // The entry's run command picks the run path, never its type's name
    // (BOX-160, BCLI-090): the spec is the one the verb its run command
    // selects creates. A spec shows that spec whether or not the verb would
    // admit the entry (#4175): it is how a person sees why a start or a run
    // refuses, so it never refuses with the verb's admission itself. An
    // entry of a type this release creates no box of is still refused, by
    // the expansion, with the text `min box start` gives it (BOX-063). An
    // entry that runs its command on a terminal is a start's (BOX-160), so
    // it takes the start's flags and shows the start's spec.
    let task_rooted = super::box_verbs::runs_command_on_pipes(&bytes, entry);
    let overrides = &args.overrides;
    if task_rooted {
        // The run path takes neither flag, so the spec refuses them.
        let unsupported = [
            (!overrides.ingress.is_empty(), "--ingress"),
            (!overrides.loadout.is_empty(), "--loadout"),
        ];
        if let Some((_, flag)) = unsupported.into_iter().find(|(given, _)| *given) {
            tracing::info!(verb = "box spec", entry = %entry.name, outcome = "refused", flag = %flag);
            return Err(crate::InitRefusal {
                code: 2,
                message: format!(
                    "min box spec does not take {flag} for {name}. min box run does not \
                     take {flag}. Run min box spec {name} without {flag}.",
                    name = entry.name
                ),
            }
            .into());
        }
    }
    // The box's loadout mode, read before any loadout as the start reads
    // it, for a task entry too. A sealed box selects no loadout (BOX-171,
    // BOX-173). Then the loadouts `min box start` or `min task run`
    // selects, read from the same client config, before the expansion as
    // the start reads them. A missing or malformed loadout fails here as
    // it fails the start. `--no-loadouts` selects none (BCLI-075).
    let loadout_mode = crate::loadouts::entry_loadout_gate(Some(&bytes), entry, &overrides.loadout)
        .map_err(invalid)?;
    let cfg = crate::config::read_client_config(global)?;
    let active = crate::loadouts::resolve_active_loadouts(
        crate::loadouts::gate_selection(
            crate::loadouts::LoadoutSelection::from_flags(
                &overrides.loadout,
                overrides.other.no_loadouts,
            ),
            loadout_mode,
        ),
        &cfg,
        global,
    )
    .map_err(|error| match error.downcast::<crate::FileRefusal>() {
        // A loadout refused after others were read with a hint: the TOML
        // format prints their hints before the error, as the start does.
        Ok(refusal) => {
            let (now, _) = split_hints(args.output, refusal.diagnostics.lines());
            mfile::print_diagnostics(None, None, &now);
            refusal.error
        }
        Err(error) => error,
    })?;
    // #3971: the hints for a loadout's 0.7 keys print as the start prints
    // them, on stderr, beside minimal.toml's legacy-table hints. A machine
    // `-o` format keeps stderr free of plain lines on a failure, so it holds
    // them until the spec renders, and a failure drops them.
    let (now, held_hints) = split_hints(args.output, &active.legacy_hints);
    mfile::print_diagnostics(None, None, &now);
    // BOX-172: a loadout that sets `loadout_mode` fails the start, so it
    // fails the spec the same way.
    if let Some(loadout) = active.loadouts.iter().find(|l| l.sets_loadout_mode()) {
        return Err(invalid(mfile::Error::LoadoutSetsLoadoutMode {
            loadout: Some(loadout.name().as_ref().to_owned()),
        })
        .into());
    }
    // BCLI-077, BOX-064, BOX-183: each selected loadout is a layer of the
    // expansion, with the user policy's var `ignore` list applied, as
    // `min box start` builds its selected-loadouts layer. BOX-207: a
    // variable name that is not POSIX-shaped, a 0.7 key's included, fails
    // the start, so it fails the spec the same way.
    // BOX-244, BCLI-088: the facts that decide whether a loadout's service
    // fits the box are the creation's, so the render shows what a creation
    // does. The network mode is the one a creation would settle on.
    let entry_egress =
        super::box_verbs::project_egress_for(&root, Some(&entry.name), overrides.network)?;
    let early_mode: boxes::NetworkMode = match overrides.network {
        Some(flag) => flag.into(),
        None => entry_egress
            .mode
            .unwrap_or_else(|| crate::cli::default_network_mode().into()),
    };
    let selected = crate::SelectedLoadouts {
        loadouts: active.loadouts,
        ignore: Some(
            crate::config::read_user_policy(global)?
                .vars()
                .ignore()
                .clone(),
        ),
        service_facts: mfile::expand::ServiceFacts::default(),
        left_out_grants: std::collections::BTreeSet::new(),
    };
    // The store is probed only when a selected loadout names a stored secret.
    let service_facts = super::box_verbs::service_facts_for(
        global,
        overrides.egress.deny_all_egress,
        &bep::store::HostStore,
        early_mode,
        None,
        super::box_verbs::selected_need_native_store(&selected),
        &super::box_verbs::ProxyHost::this_host(),
    );
    // BEP-104: the GitHub service of the box's own `uses` or a loadout's
    // gives a grant only where the creation would, so the render shows what
    // a creation does.
    let uses: Vec<String> = entry_egress
        .uses
        .iter()
        .cloned()
        .chain(super::box_verbs::selected_loadout_uses(&selected))
        .collect();
    let service_facts = own_uses_facts(
        service_facts,
        Some(uses.as_slice()),
        &bep::signin::HostKeychain,
    );
    // BEP-108: a rule that decides the sign-in for the project decides a
    // loadout's GitHub grant in the render too. An undecided sign-in renders
    // as approved, because a start at a terminal asks for it.
    let mut approve = |_: &crate::credential_approval::Question| -> anyhow::Result<_> {
        Ok(crate::credential_approval::Answer {
            approve: true,
            remember: false,
        })
    };
    let service_facts = super::box_verbs::loadout_github_grant(
        service_facts,
        global,
        &root,
        Some(&entry.name),
        &entry_egress.uses,
        &selected,
        Some(&mut approve),
    )?
    .0;
    let selected = crate::SelectedLoadouts {
        service_facts,
        ..selected
    };
    let loadout_layers = selected.layers()?;
    for layer in &loadout_layers {
        mfile::expand::check_loadout_vars(layer).map_err(invalid)?;
    }
    let loadouts = Some(
        selected
            .loadouts
            .iter()
            .map(|loadout| loadout.name().as_ref().to_owned())
            .collect(),
    );
    // BOX-064, BOX-179: as `min box start` expands the whole spec, with
    // the type chain's layers, so the loadout gate opens as the start's
    // gate did, and with this process's value of each `inherit` name
    // (BOX-183, BOX-184).
    layers.loadouts = loadout_layers;
    layers.service_facts = selected.service_facts;
    (layers.type_defaults, layers.type_constraints) = crate::entry_type_layers(&doc, entry);
    layers.host_vars = mfile::expand::inherited_var_names(entry, &layers)
        .into_iter()
        .filter_map(|name| std::env::var(&name).ok().map(|value| (name, value)))
        .collect();
    // BOX-071: the client's `[secret-store-rules]` write each store
    // reference's `authorities` and `inject` into the expanded spec, as the
    // create writes them into the spec it sends. They are read once, only
    // for a spec with a store reference, and the proxy rows below use the
    // same read.
    // The `file` and `keychain` items of `trusted_cas` read from this host,
    // and the client configuration's items join, as the create reads them.
    crate::trusted_cas::set_layers(&mut layers, Some(root.as_std_path()), Some(global))?;
    let (expansion, read_rules) = expand_with_store_rules(Some(global), entry, &mut layers)?;
    let store_ids = store_reference_ids(&expansion.spec);
    // One row for each trusted CA, with the layer that named it, beside the
    // spec and never in it.
    let ca_pems = crate::trusted_cas::spec_pems(&expansion.spec);
    let ca_origins = match expansion.report.values.get(mfile::expand::TRUSTED_CAS_KEY) {
        Some(mfile::expand::ValueOrigin::List(origins)) => origins.clone(),
        Some(mfile::expand::ValueOrigin::Value(origin)) => vec![origin.clone(); ca_pems.len()],
        None => Vec::new(),
    };
    let trusted_ca_rows: Vec<crate::trusted_cas::CaRow> = ca_pems
        .iter()
        .enumerate()
        .map(|(i, pem)| {
            let source = ca_origins
                .get(i)
                .map_or_else(|| "-".to_owned(), |origin| origin_label(origin, entry));
            crate::trusted_cas::CaRow::of(pem, &source)
        })
        .collect();
    let ca_warnings = crate::trusted_cas::unanchored_warnings(&ca_pems);
    let secret_name_warnings = expansion.report.secret_name_warnings.clone();
    let loadout_network = expansion.loadout_network.clone();
    let loadout_services = expansion.loadout_services.clone();
    let derived_grants = expansion.derived_grants.clone();
    let mut principals = expansion.report.principals(root.as_std_path());
    let mut spec = expansion.spec;
    let mut sources = std::collections::BTreeMap::new();
    for (key, origin) in &expansion.report.values {
        sources.insert(key.clone(), origin_labels(origin, entry));
    }
    // BCLI-077, BOX-180: each variable of `env_vars` names the one layer
    // whose value the merge kept, a selected loadout included.
    for (name, origin) in &expansion.report.env_vars {
        sources.insert(
            format!("{}.{name}", mfile::expand::ENV_VARS_KEY),
            vec![origin_label(origin, entry)],
        );
    }
    // BCLI-076: with `--no-hooks` the spec carries no lifecycle hook, from
    // the project or from a loadout, as the start's stored spec does.
    if overrides.other.no_hooks {
        spec.remove("lifecycle_hooks");
        sources.retain(|key, _| key != "lifecycle_hooks" && !key.starts_with("lifecycle_hooks."));
        principals
            .retain(|key, _| key != "lifecycle_hooks" && !key.starts_with("lifecycle_hooks."));
    }
    // gominimal/arch#188: `network` merges by key, so each key below it
    // names its own layer, and `network` names every layer that set one of
    // them, in layer order.
    let network_origins = network_sources(&expansion.report, entry);
    if !network_origins.is_empty() {
        let mut all: Vec<mfile::expand::Origin> =
            expansion.report.network.values().cloned().collect();
        all.sort_by_key(|origin| origin.layer);
        let all = mfile::expand::ValueOrigin::List(all);
        sources.insert("network".to_owned(), origin_labels(&all, entry));
    }
    for (key, labels) in &network_origins {
        sources.insert(format!("network.{key}"), labels.clone());
    }
    // The tables a refusal names: the layer that set `secrets`, and the
    // layer that set `network.bep`, the table the proxy reads.
    let secrets_table = setting_table(&expansion.report, entry, "secrets", "secrets");
    let bep_table = super::box_verbs::applies_network_bep(&bytes, entry)
        .then(|| setting_table(&expansion.report, entry, "network.bep", "network.bep"));
    for (var, id) in &store_ids {
        if layers.store_rules.contains_key(id) {
            for key in ["authorities", "inject"] {
                sources.insert(
                    format!("secrets.{var}.{key}"),
                    vec![STORE_RULES_SOURCE.to_owned()],
                );
            }
        }
    }
    // BCLI-021: the network that `min box start` sends with the same
    // flags, from the functions it calls.
    let network_label = sources.get("network").cloned();
    let network_source = |key: &str| network_origins.get(key).cloned().unwrap_or_default();
    let ingress_sources: Vec<String>;
    let none_flag_cleared: bool;
    let (mode, mode_source, egress, ingress, service_hosts, loadout_items, uses_layer) = {
        let mut activate = crate::ActivateArgs::unflagged();
        activate.network = overrides.network;
        activate.ingress.clone_from(&overrides.ingress);
        activate.egress.clone_from(&overrides.egress);
        let (port_mappings, flags) = super::box_verbs::flag_network_overrides(&activate)?;
        let mut project_egress =
            super::box_verbs::project_egress_for(&root, Some(&entry.name), overrides.network)?;
        // gominimal/arch#200: as the start does, `--network none` drops the
        // entry's `network.egress` and `network.ingress`.
        none_flag_cleared = super::box_verbs::clear_file_network_on_none_flag(
            &mut project_egress,
            overrides.network,
        );
        // #3238: as `min box start` sends them, the entry's `network.mode`
        // applies when no `--network` replaces it, and each `--ingress` adds
        // a mapping after the entry's `network.ingress`.
        let file_ingress = project_egress.ingress.take();
        let (mode, source) = match (overrides.network, project_egress.mode) {
            (Some(flag), _) => (flag.into(), vec![COMMAND_LINE.to_owned()]),
            (None, Some(mode)) => (mode, network_source("mode")),
            (None, None) => (
                activate.network_mode().into(),
                vec![DEFAULT_SOURCE.to_owned()],
            ),
        };
        let mut ingress_source = Vec::new();
        if file_ingress.is_some() {
            ingress_source.extend(network_source("ingress"));
        }
        if file_ingress.is_none() || !overrides.ingress.is_empty() {
            ingress_source.push(COMMAND_LINE.to_owned());
        }
        let port_mappings = match file_ingress {
            Some(file_mappings) => super::box_verbs::union_ingress(file_mappings, port_mappings),
            None => port_mappings,
        };
        let mut egress = super::box_verbs::effective_egress(
            project_egress.policy,
            flags,
            activate.egress.deny_all_egress,
        );
        // gominimal/arch#209: as `min box start` resolves them.
        super::box_verbs::resolve_services(
            &project_egress.uses,
            mode,
            activate.egress.deny_all_egress,
            &mut egress,
        );
        // BOX-240, BOX-241: what the selected loadouts bring, as the start
        // joins it after the box's own `uses`.
        super::box_verbs::resolve_loadout_network(
            &loadout_network,
            &loadout_services,
            mode,
            activate.egress.deny_all_egress,
            &mut egress,
        );
        let service_hosts = std::mem::take(&mut egress.service_hosts);
        let loadout_items = std::mem::take(&mut egress.loadout_items);
        let policy =
            super::box_verbs::network_override_policy(&activate, port_mappings, egress.policy);
        ingress_sources = ingress_source;
        (
            mode,
            source,
            policy.egress,
            policy.ingress,
            service_hosts,
            loadout_items,
            project_egress.uses_layer,
        )
    };
    // BCLI-088: what a loadout brought and the box left out, with the reason.
    let mut left_out: Vec<LeftOut> = loadout_services
        .iter()
        .filter_map(|service| {
            service.left_out.as_ref().map(|reason| LeftOut {
                loadout: service.loadout.clone(),
                what: format!("the service {}", service.service),
                reason: reason.clone(),
            })
        })
        .collect();
    let no_network = overrides.egress.deny_all_egress || mode == boxes::NetworkMode::NoNet;
    for listed in &loadout_network {
        let (hosts, subnets) = (
            !listed.allow_dns_hosts.is_empty(),
            !listed.allow_subnets.is_empty(),
        );
        if no_network && (hosts || subnets) {
            left_out.push(LeftOut {
                loadout: listed.loadout.clone(),
                what: "its egress lists".to_owned(),
                reason: "the box has no network, or the command carries --deny-all-egress"
                    .to_owned(),
            });
        } else if mode == boxes::NetworkMode::HostNet && hosts {
            left_out.push(LeftOut {
                loadout: listed.loadout.clone(),
                what: "its egress hostnames".to_owned(),
                reason: "a host_ip box can declare no name rule, so only the subnets join"
                    .to_owned(),
            });
        }
    }
    let mut network = spec
        .get("network")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    // gominimal/arch#209: a service's name is never in the spec. What it
    // resolved to is in `network.egress`, with its source.
    network.remove("uses");
    sources.remove("network.uses");
    network.insert("mode".to_owned(), mode.word().into());
    sources.insert("network.mode".to_owned(), mode_source);
    let egress_flagged = overrides.egress != crate::EgressArgs::default();
    match &egress {
        Some(egress) => {
            let had = network_origins.contains_key("egress");
            network.insert(
                "egress".to_owned(),
                toml::Value::try_from(egress).context("Cannot encode the egress")?,
            );
            let mut source = if had {
                network_source("egress")
            } else {
                Vec::new()
            };
            if egress_flagged {
                source.push(COMMAND_LINE.to_owned());
            }
            // gominimal/arch#209: each name a service added, with the
            // service and the table that named it in `uses`.
            let named_in = uses_layer.as_deref().unwrap_or(mfile::MFILE_NAME);
            let uses_principals = principals.get("network.uses").cloned().unwrap_or_default();
            for added in &service_hosts {
                principals.insert(
                    format!("network.egress.allow_dns_hosts[{}]", added.host),
                    match &added.loadout {
                        Some(loadout) => vec![mfile::expand::Principal::Loadout(loadout.clone())],
                        None => uses_principals.clone(),
                    },
                );
                // BCLI-088: a host a loadout's service added names the loadout.
                let label = match &added.loadout {
                    Some(loadout) => format!(
                        "the service {}, which the loadout {loadout} names",
                        added.service
                    ),
                    None => format!("the service {}, which {named_in} uses", added.service),
                };
                if !source.contains(&label) {
                    source.push(label.clone());
                }
                sources.insert(
                    format!("network.egress.allow_dns_hosts[{}]", added.host),
                    vec![label],
                );
            }
            // BCLI-088: each host and subnet a loadout's own lists added.
            for item in &loadout_items {
                principals.insert(
                    format!("network.egress.{}[{}]", item.list, item.value),
                    vec![mfile::expand::Principal::Loadout(item.loadout.clone())],
                );
                let label = format!("the loadout {}", item.loadout);
                if !source.contains(&label) {
                    source.push(label.clone());
                }
                sources.insert(
                    format!("network.egress.{}[{}]", item.list, item.value),
                    vec![label],
                );
            }
            sources.insert("network.egress".to_owned(), source);
        }
        None => {
            network.remove("egress");
            sources.remove("network.egress");
        }
    }
    if none_flag_cleared && ingress.is_none() {
        network.remove("ingress");
        sources.remove("network.ingress");
    }
    if let Some(ingress) = ingress {
        network.insert(
            "ingress".to_owned(),
            toml::Value::try_from(&ingress).context("Cannot encode the ingress")?,
        );
        sources.insert("network.ingress".to_owned(), ingress_sources);
    }
    spec.insert("network".to_owned(), toml::Value::Table(network.clone()));
    if network_label.is_none() {
        sources.insert("network".to_owned(), sources["network.mode"].clone());
    }

    // A secret shows as its reference only, never a value.
    // The grants parse first, so a grant that `min box start` refuses is
    // refused here too.
    let mut grants = SecretGrants::new();
    if let Some(toml::Value::Table(secrets)) = spec.get_mut("secrets") {
        // The `authorities` and `inject` that the client's store rules wrote
        // into a store reference are not grant keys, so the grants parse
        // without them. Expansion refuses a layer that sets either.
        let mut declared = secrets.clone();
        for (_, grant) in declared.iter_mut() {
            if let toml::Value::Table(fields) = grant
                && fields.get("source").and_then(toml::Value::as_str) == Some("store")
            {
                fields.remove("authorities");
                fields.remove("inject");
            }
        }
        grants = toml::Value::Table(declared)
            .try_into()
            .map_err(|e| invalid(mfile::Error::Format(e)))?;
        for (_, grant) in secrets.iter_mut() {
            if let toml::Value::Table(fields) = grant {
                fields.retain(|key, _| SECRET_REFERENCE_KEYS.contains(&key));
            }
        }
    }
    // #2445: every session entry runs the start's whole check, with or
    // without a grant, so a refusal of the start (BEP-010 needs no grant) is
    // a refusal here. `min task run` makes no such check, so a task entry is
    // checked only for a credentialed grant, as before. Only a credentialed
    // grant prints rows.
    // BCLI-088: each grant names the layer, the loadout or the service that
    // asked for it, and whether the project is approved, undecided or denied
    // for its credential, by the tables that decide a creation (BEP-107).
    {
        use boxes::credential_rules::{CredentialAction, Table, decide};
        let uses_label = uses_layer.as_deref().unwrap_or(mfile::MFILE_NAME);
        let policy_path = crate::config::user_policy_path(global);
        let organization = Path::new(crate::config::ORGANIZATION_CONFIG_PATH);
        let (user, org) = crate::credential_approval::read_tables(
            &policy_path,
            organization,
            &::dirs::home_dir().unwrap_or_default(),
        )?;
        let project = crate::credential_approval::project_of(root.as_std_path());
        let (place_user, place_org) = (
            policy_path.display().to_string(),
            organization.display().to_string(),
        );
        let tables = [
            Table {
                place: &place_user,
                rules: &user,
            },
            Table {
                place: &place_org,
                rules: &org,
            },
        ];
        for (var, credential) in crate::credential_approval::credentials(&grants) {
            let derived = derived_grants
                .iter()
                .find(|g| g.variable == var && !g.declared_instead);
            let by_loadout = loadout_services
                .iter()
                .find(|l| l.grant.as_deref() == Some(var.as_str()));
            let asker = if let Some(derived) = derived {
                vec![format!(
                    "the service {}, which {uses_label} uses",
                    derived.service
                )]
            } else if let Some(l) = by_loadout {
                principals.insert(
                    format!("secrets.{var}"),
                    vec![mfile::expand::Principal::Loadout(l.loadout.clone())],
                );
                vec![format!(
                    "the service {}, which the loadout {} names",
                    l.service, l.loadout
                )]
            } else {
                sources.get("secrets").cloned().unwrap_or_default()
            };
            if derived.is_some() {
                principals.insert(
                    format!("secrets.{var}"),
                    principals.get("network.uses").cloned().unwrap_or_default(),
                );
            }
            sources.insert(format!("secrets.{var}"), asker);
            let state = match decide(&tables, &credential, &project).action {
                CredentialAction::Allow => "approved",
                CredentialAction::Ask => "undecided",
                CredentialAction::Deny => "denied",
            };
            sources.insert(format!("secrets.{var}.approval"), vec![state.to_owned()]);
        }
    }
    let credentialed = grants.values().any(SecretGrant::is_credentialed);
    if task_rooted && !credentialed {
        return Ok(EntrySpec {
            entry: entry.name.clone(),
            box_type,
            spec,
            sources,
            principals,
            left_out,
            proxy_rows: Vec::new(),
            loadouts,
            secret_name_warnings,
            held_hints,
            trusted_ca_rows,
            ca_warnings,
        });
    }
    let bep: BepSettings = network
        .get("bep")
        .cloned()
        .map(toml::Value::try_into)
        .transpose()
        .map_err(|e| invalid(mfile::Error::Format(e)))?
        .unwrap_or_default();
    let quic443: Option<Quic443> = network
        .get("quic443")
        .cloned()
        .map(toml::Value::try_into)
        .transpose()
        .map_err(|e| invalid(mfile::Error::Format(e)))?;
    let mut rows = Vec::new();
    let tables = BepTables {
        secrets: &secrets_table,
        network_bep: bep_table.as_deref(),
    };
    proxy_rows(
        global,
        &bep,
        quic443,
        &grants,
        mode,
        egress.as_ref(),
        tables,
        read_rules.as_ref(),
        &mut rows,
    )?;
    let rows_text = if credentialed {
        String::from_utf8_lossy(&rows)
            .lines()
            .map(str::to_owned)
            .collect()
    } else {
        Vec::new()
    };
    Ok(EntrySpec {
        entry: entry.name.clone(),
        box_type,
        spec,
        sources,
        principals,
        left_out,
        proxy_rows: rows_text,
        loadouts,
        secret_name_warnings,
        held_hints,
        trusted_ca_rows,
        ca_warnings,
    })
}

/// The refusal of `min box spec <box>` for a box created before Minimal
/// 0.8, which has no stored spec. It names the box by its name, else its
/// id, and gives the entry form of `min box spec` in the box's project:
/// that form reads the entry from the project's `minimal.toml`, wherever
/// the command runs, because `-C` names the project. Only a box whose
/// entry is the session entry `default` is told that recreating it stores
/// its spec: a box `min task run` creates for an interactive task stores
/// none.
fn no_spec_before_0_8(record: &boxes::Record) -> String {
    let name = record.name.clone().unwrap_or_else(|| record.id.to_string());
    let entry = record
        .entry
        .as_deref()
        .map_or_else(|| "<entry>".to_string(), super::box_verbs::shell_word);
    let root = record.project_root.as_ref().unwrap_or(&record.project_path);
    let root = super::box_verbs::shell_word(root.as_str());
    let recreate = if record.entry.as_deref() == Some(mfile::spec::DEFAULT_SESSION_ENTRY) {
        " Recreating the box stores its spec."
    } else {
        ""
    };
    format!(
        "Box {name} has no stored spec, because it was created before Minimal 0.8. \
         Run `min box spec {entry} -C {root}` to see what the project's minimal.toml \
         gives a new box from that entry.{recreate}"
    )
}

/// `min box spec <box>` (BCLI-022): the spec stored for the box that
/// `target` addresses, in `format`.
async fn box_spec(
    global: &GlobalArgs,
    target: &str,
    format: BoxSpecOutputFormat,
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    use minimald_rpc::{Errorable, GetBoxSpec, GetBoxSpecRequest};
    let super::box_verbs::ResolvedBox {
        host, box_id: id, ..
    } = super::box_verbs::resolve_box_on_local_hosts(global, target, "box spec").await?;
    let mut client = super::box_verbs::box_host_client(&host).await?;
    let stored = match client
        .oneshot_rpc::<GetBoxSpec>(GetBoxSpecRequest { id })
        .await
        .context("GetBoxSpec RPC failed")?
    {
        Errorable::Ok(reply) => reply.spec,
        Errorable::Err { error } if error.starts_with(minimald_rpc::UNKNOWN_SESSION_ID_LEAD) => {
            // The box was removed after the address resolved.
            tracing::info!(verb = "box spec", box_id = %id, outcome = "not found");
            return Err(super::box_verbs::BoxAddressRefusal::NotFound {
                address: target.to_owned(),
            }
            .into());
        }
        Errorable::Err { error } => {
            tracing::info!(verb = "box spec", box_id = %id, outcome = "error", "{error}");
            anyhow::bail!("{error}")
        }
    };
    let Some(mut stored) = stored else {
        tracing::info!(verb = "box spec", box_id = %id, outcome = "no stored spec");
        // #3936: a box that a release before 0.8 created has no stored
        // spec. Its refusal names the box and the entry form.
        if let Some(record) = super::box_verbs::stored_box_record(&mut client, id).await?
            && record.created_before_0_8
        {
            anyhow::bail!(no_spec_before_0_8(&record));
        }
        anyhow::bail!(
            "Box {id} has no stored spec. Its host stores none for a box created \
             before boxes stored their spec."
        );
    };
    // A secret shows as its reference only, whatever the stored copy holds.
    if let Some(serde_json_lenient::Value::Object(secrets)) = stored.get_mut("secrets") {
        for grant in secrets.values_mut() {
            if let serde_json_lenient::Value::Object(fields) = grant {
                fields.retain(|key, _| SECRET_REFERENCE_KEYS.contains(&key.as_str()));
            }
        }
    }
    let mut text = Vec::new();
    match format {
        BoxSpecOutputFormat::Toml => {
            // BCLI-022, BOX-227, BOX-228: the box's name comes from its
            // record, never from its spec, so a renamed box shows its new
            // name. `[box] name` is only the name the entry asked for.
            let Some(record) = super::box_verbs::stored_box_record(&mut client, id).await? else {
                tracing::info!(verb = "box spec", box_id = %id, outcome = "not found");
                return Err(super::box_verbs::BoxAddressRefusal::NotFound {
                    address: target.to_owned(),
                }
                .into());
            };
            writeln!(text, "# The spec box {id} was created with.")?;
            write_record_name(&record, &mut text)?;
            let spec = match json_to_toml(&stored) {
                Some(toml::Value::Table(table)) => table,
                _ => anyhow::bail!("The stored spec of box {id} is not a table."),
            };
            if let Some(requested) = spec
                .get("box")
                .and_then(|b| b.get("name"))
                .and_then(toml::Value::as_str)
            {
                writeln!(
                    text,
                    "# [box] name {}: the name the entry asks for when a box is created from it. \
                     It is not the name of this box.",
                    one_line_string(requested)
                )?;
            }
            // BCLI-022, BOX-179: each stored hook, with who declared it.
            if let Some(toml::Value::Array(hooks)) = spec.get("lifecycle_hooks") {
                write_hook_list(hooks, &mut text)?;
            }
            write_stored_ca_lists(&spec, &mut text)?;
            write_toml(&spec, &std::collections::BTreeMap::new(), &mut text)?;
        }
        format => {
            let mut doc = serde_json_lenient::Map::new();
            doc.insert("schema".to_owned(), ObjectType::Spec.schema().into());
            doc.insert("box".to_owned(), id.to_string().into());
            doc.insert("spec".to_owned(), stored);
            write_document(&serde_json_lenient::Value::Object(doc), format, &mut text)?;
        }
    }
    tracing::info!(verb = "box spec", box_id = %id, outcome = "ok", host = %host.host);
    out.extend_from_slice(&text);
    Ok(())
}

/// Writes the name `record` holds as a comment line, with whether a person
/// wrote it or the host derived it.
fn write_record_name(record: &boxes::Record, out: &mut Vec<u8>) -> anyhow::Result<()> {
    let Some(name) = record.name.as_deref() else {
        writeln!(out, "# Box name: none.")?;
        return Ok(());
    };
    let origin = match record.name_origin {
        boxes::NameOrigin::Written => "a person wrote this name",
        boxes::NameOrigin::Derived => {
            "the host derived this name from the project name and the entry"
        }
    };
    writeln!(out, "# Box name: {} ({origin}).", one_line_string(name))?;
    Ok(())
}

/// Writes the CAs of the stored `spec` as comment lines: its
/// `trusted_cas`, and the `infrastructure_cas` the box's provider added,
/// one line for each certificate. A spec with neither list writes nothing.
fn write_stored_ca_lists(spec: &toml::Table, out: &mut Vec<u8>) -> anyhow::Result<()> {
    let pems = |key: &str| crate::trusted_cas::pems_at(spec, key);
    let trusted = pems(mfile::expand::TRUSTED_CAS_KEY);
    let infrastructure = pems(mfile::expand::INFRASTRUCTURE_CAS_KEY);
    if trusted.is_none() && infrastructure.is_none() {
        return Ok(());
    }
    let rows = |pems: Option<Vec<String>>, source: &str| -> Vec<crate::trusted_cas::CaRow> {
        pems.unwrap_or_default()
            .iter()
            .map(|pem| crate::trusted_cas::CaRow::of(pem, source))
            .collect()
    };
    crate::trusted_cas::write_ca_comments("Trusted CAs", &rows(trusted, "the box's spec"), out)?;
    crate::trusted_cas::write_ca_comments(
        "Infrastructure CAs",
        &rows(infrastructure, "the box's provider"),
        out,
    )?;
    Ok(())
}

/// Writes the stored lifecycle `hooks` as comment lines: one line for each
/// event of each hook, with its command, its description and its declarer.
fn write_hook_list(hooks: &[toml::Value], out: &mut Vec<u8>) -> anyhow::Result<()> {
    use boxes::core::lifecyclehook::{HookScript, HookScriptBody, LifecycleHook};
    use mfile::spec::HookDeclarer;
    if hooks.is_empty() {
        writeln!(out, "# Lifecycle hooks: none.")?;
        return Ok(());
    }
    writeln!(out, "# Lifecycle hooks:")?;
    for value in hooks {
        let declarer = match HookDeclarer::of(value) {
            Some(HookDeclarer::Project) => "from minimal.toml".to_owned(),
            Some(HookDeclarer::Loadout { name }) => format!("from loadout {name}"),
            None => "declarer not recorded".to_owned(),
        };
        let hook: LifecycleHook = match mfile::spec::hook_without_declarer(value).try_into() {
            Ok(hook) => hook,
            Err(e) => {
                tracing::debug!("a stored lifecycle hook does not read: {e}");
                writeln!(out, "#   a hook that cannot be read ({declarer})")?;
                continue;
            }
        };
        let events: [(&str, Option<&HookScript>); 4] = [
            ("on_activate", hook.on_activate()),
            ("on_destroy", hook.on_destroy()),
            ("on_attach", hook.on_attach()),
            ("on_detach", hook.on_detach()),
        ];
        for (event, script) in events {
            let Some(script) = script else { continue };
            let command = match script.body() {
                HookScriptBody::Inline(body) => {
                    let mut lines = body.trim().lines();
                    // `lines` splits only on `\n`, so a lone `\r` or another
                    // control character stays. Escape it, as for the path.
                    let first = one_line_string(lines.next().unwrap_or_default());
                    if lines.next().is_some() {
                        format!("inline {first} ...")
                    } else {
                        format!("inline {first}")
                    }
                }
                HookScriptBody::External(path) => {
                    format!("external {}", one_line_string(path.as_str()))
                }
            };
            let description = hook
                .description()
                .map(|d| format!(" {}", one_line_string(d)))
                .unwrap_or_default();
            writeln!(out, "#   {event}{description}: {command} ({declarer})")?;
        }
    }
    Ok(())
}

/// `s` as a TOML basic string on one line: a line break or another control
/// character is escaped, so the text cannot end the comment that holds it.
pub(crate) fn one_line_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `value` as TOML, with each `null` left out. `None` for a `null`.
fn json_to_toml(value: &serde_json_lenient::Value) -> Option<toml::Value> {
    use serde_json_lenient::Value;
    Some(match value {
        Value::Null => return None,
        Value::Bool(b) => toml::Value::Boolean(*b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => toml::Value::Integer(i),
            None => toml::Value::Float(n.as_f64().unwrap_or_default()),
        },
        Value::String(s) => toml::Value::String(s.clone()),
        Value::Array(items) => toml::Value::Array(items.iter().filter_map(json_to_toml).collect()),
        Value::Object(map) => toml::Value::Table(
            map.iter()
                .filter_map(|(k, v)| json_to_toml(v).map(|v| (k.clone(), v)))
                .collect(),
        ),
    })
}

/// Whether `value` writes as a TOML table or an array of tables, which
/// must follow every plain key of its parent.
fn is_table_like(value: &toml::Value) -> bool {
    match value {
        toml::Value::Table(_) => true,
        toml::Value::Array(items) => !items.is_empty() && items.iter().all(toml::Value::is_table),
        _ => false,
    }
}

/// Writes `spec` as TOML, each top-level key with a comment line before it
/// that names its sources from `sources`: the key itself, then each dotted
/// key below it.
fn write_toml(
    spec: &toml::Table,
    sources: &std::collections::BTreeMap<String, Vec<String>>,
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    let (plain, tables): (Vec<_>, Vec<_>) = spec.iter().partition(|(_, v)| !is_table_like(v));
    for (key, value) in plain.into_iter().chain(tables) {
        let prefix = format!("{key}.");
        for (path, labels) in sources
            .iter()
            .filter(|(path, _)| *path == key || path.starts_with(&prefix))
        {
            // BCLI-088: an approval state is not a source, so it reads as
            // the state and not as "from" it.
            if path.ends_with(".approval") {
                writeln!(out, "# {path}: {}", labels.join(", "))?;
            } else {
                writeln!(out, "# {path}: from {}", labels.join(", "))?;
            }
        }
        let one = toml::Table::from_iter([(key.clone(), value.clone())]);
        let text = toml::to_string(&one).context("Cannot write the spec as TOML")?;
        out.extend_from_slice(text.as_bytes());
        if is_table_like(value) {
            writeln!(out)?;
        }
    }
    Ok(())
}

/// Writes `doc` as JSON or YAML.
fn write_document(
    doc: &serde_json_lenient::Value,
    format: BoxSpecOutputFormat,
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    match format {
        BoxSpecOutputFormat::Json | BoxSpecOutputFormat::Toml => {
            serde_json_lenient::to_writer_pretty(&mut *out, doc)
                .context("Cannot write the spec as JSON")?;
            writeln!(out)?;
        }
        BoxSpecOutputFormat::Yaml => {
            let mut text = String::new();
            write_yaml(doc, 0, &mut text);
            out.extend_from_slice(text.as_bytes());
        }
    }
    Ok(())
}

/// A YAML scalar or key for `text`: plain when it is safe, else quoted.
fn yaml_string(text: &str) -> String {
    // Plain only in a narrow safe set: a letter, `_` or `/` first, so no
    // number, date, `-` or `.inf` reads as another type, and no word that
    // YAML 1.1 or 1.2 reads as a bool or null in any case.
    const TYPED_WORDS: [&str; 12] = [
        "true", "false", "null", "yes", "no", "on", "off", "y", "n", "nan", "inf", "infinity",
    ];
    let plain = text
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '/'))
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
        && !TYPED_WORDS
            .iter()
            .any(|word| text.eq_ignore_ascii_case(word));
    if plain {
        text.to_owned()
    } else {
        serde_json_lenient::to_string(text).unwrap_or_else(|_| format!("{text:?}"))
    }
}

/// Writes `value` as block YAML at `indent` spaces into `out`.
fn write_yaml(value: &serde_json_lenient::Value, indent: usize, out: &mut String) {
    use serde_json_lenient::Value;
    let pad = " ".repeat(indent);
    let inline = |value: &Value| -> Option<String> {
        match value {
            Value::Null => Some("null".to_owned()),
            Value::Bool(b) => Some(b.to_string()),
            Value::Number(n) => Some(n.to_string()),
            Value::String(s) => Some(yaml_string(s)),
            Value::Array(items) if items.is_empty() => Some("[]".to_owned()),
            Value::Object(map) if map.is_empty() => Some("{}".to_owned()),
            _ => None,
        }
    };
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                match inline(value) {
                    Some(text) => out.push_str(&format!("{pad}{}: {text}\n", yaml_string(key))),
                    None => {
                        out.push_str(&format!("{pad}{}:\n", yaml_string(key)));
                        write_yaml(value, indent + 2, out);
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                match inline(item) {
                    Some(text) => out.push_str(&format!("{pad}- {text}\n")),
                    None => {
                        out.push_str(&format!("{pad}-\n"));
                        write_yaml(item, indent + 2, out);
                    }
                }
            }
        }
        scalar => {
            if let Some(text) = inline(scalar) {
                out.push_str(&format!("{pad}{text}\n"));
            }
        }
    }
}

/// `facts` with the GitHub grant of `uses`, the box's own and its loadouts',
/// decided as the creation decides it (BEP-104). An entry whose `uses` was
/// not read takes no GitHub grant, and `keychain` is then not read.
fn own_uses_facts(
    facts: mfile::expand::ServiceFacts,
    uses: Option<&[String]>,
    keychain: &dyn bep::signin::Keychain,
) -> mfile::expand::ServiceFacts {
    match uses {
        Some(uses) => super::box_verbs::with_github_sign_in(facts, uses, keychain),
        _ => mfile::expand::ServiceFacts {
            github_grant: false,
            ..facts
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxes::core::bep::{ActivationRefused, BepRefusal, GrantSource};

    // BEP-104: the render takes the GitHub grant of the box's own `uses` as
    // the creation does. With a sign-in held, any entry takes it.
    #[test]
    fn own_uses_facts_give_the_github_grant_of_the_uses() {
        use bep::signin::{Completed, Flow, Material, MemoryKeychain, store_sign_in};
        let keychain = MemoryKeychain::default();
        store_sign_in(
            &keychain,
            &Completed {
                account: "octocat".into(),
                flow: Flow::Device,
                material: Material {
                    instance: String::new(),
                    access_token: "ghu_test_token".into(),
                    refresh_token: "ghr_test_refresh".into(),
                },
                token_expires_at: 1_800_003_600,
                refresh_expires_at: 1_800_086_400,
            },
        )
        .unwrap();
        let facts = mfile::expand::ServiceFacts::default();
        let uses = vec!["github".to_string()];
        assert!(own_uses_facts(facts, Some(&uses), &keychain).github_grant);
        assert!(!own_uses_facts(facts, None, &keychain).github_grant);
    }

    // #3971: `-o toml` prints a loadout's 0.7-key hints as it reads the
    // loadouts, as the start does. `-o json` and `-o yaml` hold them until
    // the spec renders, so a failure puts only its error on stderr.
    #[test]
    fn machine_formats_hold_the_loadout_hints() {
        let hints = vec!["hint: one".to_owned()];
        for output in [None, Some(BoxSpecOutputFormat::Toml)] {
            assert_eq!(split_hints(output, &hints), (hints.clone(), Vec::new()));
        }
        for output in [BoxSpecOutputFormat::Json, BoxSpecOutputFormat::Yaml] {
            assert_eq!(
                split_hints(Some(output), &hints),
                (Vec::new(), hints.clone()),
                "{output:?}"
            );
        }
    }

    const HOSTS: &[&str] = &[
        "github.com",
        "api.github.com",
        "uploads.github.com",
        "codeload.github.com",
    ];

    // BCLI-021: a value that a layer above the entry sets names that
    // layer, because an edit to the entry's own table does not change it.
    #[test]
    fn setting_table_names_the_layer_above_the_entry() {
        use mfile::expand::{ExpansionReport, Layer, Origin, ValueOrigin};
        let entries = mfile::entry::read_entries(b"[tasks.ci]\necho = 'x'\n").unwrap();
        let entry = &entries[0];
        let table_for = |origin: Origin| {
            let mut report = ExpansionReport::default();
            report
                .values
                .insert("secrets".into(), ValueOrigin::Value(origin));
            setting_table(&report, entry, "secrets", "secrets")
        };
        assert_eq!(table_for(Origin::loadout("gh")), "the loadout `gh`");
        assert_eq!(table_for(Origin::of(Layer::Loadouts)), "a selected loadout");
        assert_eq!(table_for(Origin::of(Layer::Overrides)), COMMAND_LINE);
        // A layer below the entry names the entry's own table.
        assert_eq!(table_for(Origin::of(Layer::Entry)), "[tasks.ci.secrets]");
        assert_eq!(table_for(Origin::of(Layer::Upstream)), "[tasks.ci.secrets]");
        assert_eq!(table_for(Origin::of(Layer::Defaults)), "[defaults.secrets]");
    }

    #[test]
    fn yaml_string_quotes_text_that_reads_as_another_type() {
        for text in [
            "True",
            "NO",
            "Yes",
            "Null",
            "y",
            "-",
            "0x1F",
            "1_000",
            ".inf",
            "2026-11-11",
            "",
        ] {
            assert!(yaml_string(text).starts_with('"'), "{text}");
        }
        for text in ["client_env", "min/v1/spec", "own_ip", "api.github.com"] {
            assert_eq!(yaml_string(text), text);
        }
    }

    fn grant(scopes: &[&str]) -> SecretGrant {
        SecretGrant {
            source: GrantSource::Broker,
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            mode: None,
        }
    }

    /// A store reference as a box spec writes it: `source = "store"` with
    /// `store` and `id`.
    fn store_grant(store: &str, id: &str) -> SecretGrant {
        toml::from_str(&format!(
            "source = \"store\"\nstore = \"{store}\"\nid = \"{id}\""
        ))
        .expect("a store reference parses")
    }

    /// An egress that admits every host of the GitHub set, so a GitHub
    /// grant passes BEP-008.
    fn github_egress() -> boxes::EgressPolicy {
        boxes::EgressPolicy {
            allow_dns_hosts: Some(HOSTS.iter().map(|host| (*host).to_owned()).collect()),
            ..boxes::EgressPolicy::default()
        }
    }

    fn proxy_env() -> BepSettings {
        BepSettings {
            steering: Some(Steering::ProxyEnv),
            ..BepSettings::default()
        }
    }

    fn rendered(
        secrets: &SecretGrants,
        bep: &BepSettings,
        quic443: Option<Quic443>,
        acknowledged: bool,
    ) -> anyhow::Result<String> {
        let mut out = Vec::new();
        render(
            &SpecInputs {
                root_fingerprint: Some("abc123"),
                bep,
                quic443,
                secrets,
                acknowledged,
                // An own-address box on the VM host, whose switch resolves
                // box names (BEP-017).
                network: boxes::NetworkMode::OwnIp,
                egress: Some(&github_egress()),
                box_zone_resolver: true,
                github_hosts: HOSTS,
                store_rules: &StoreRules::new(),
                tables: BepTables::SESSION,
            },
            &mut out,
        )?;
        Ok(String::from_utf8(out).expect("utf-8"))
    }

    /// BEP-038, BEP-063: a store reference prints the authorities its
    /// matching rule registers, and only a rule for the same store matches.
    #[test]
    fn box_spec_lists_store_references_with_their_authorities() {
        let secrets =
            SecretGrants::from([("CLAUDE".to_string(), store_grant("keychain", "claude"))]);
        let rule = |store: &str| boxes::core::bep::StoreRuleConfig {
            store: Some(store.to_string()),
            authorities: vec![
                "api.anthropic.com".into(),
                "console.anthropic.com:8443".into(),
            ],
            header: Some("x-api-key".into()),
            prefix: None,
            basic_auth: None,
            action: None,
        };
        // The egress admits the rule's authorities, so the start's store
        // check (BEP-036) accepts the reference.
        let egress = boxes::EgressPolicy {
            allow_dns_hosts: Some(vec![
                "api.anthropic.com".into(),
                "console.anthropic.com".into(),
            ]),
            ..boxes::EgressPolicy::default()
        };
        let render_with = |rules: &StoreRules| {
            let mut out = Vec::new();
            render(
                &SpecInputs {
                    root_fingerprint: Some("abc123"),
                    bep: &proxy_env(),
                    quic443: None,
                    secrets: &secrets,
                    acknowledged: false,
                    network: boxes::NetworkMode::OwnIp,
                    egress: Some(&egress),
                    box_zone_resolver: false,
                    github_hosts: HOSTS,
                    store_rules: rules,
                    tables: BepTables::SESSION,
                },
                &mut out,
            )
            .expect("renders");
            String::from_utf8(out).expect("utf-8")
        };

        let rules = StoreRules::from([("claude".to_string(), rule("keychain"))]);
        let text = render_with(&rules);
        assert!(
            text.contains(
                "store  claude  CLAUDE  authorities api.anthropic.com, \
                 console.anthropic.com:8443\n"
            ),
            "{text}"
        );

        // A rule for another store does not match the reference.
        let other = StoreRules::from([("claude".to_string(), rule("vault"))]);
        let text = render_with(&other);
        assert!(
            text.contains(
                "store  claude  CLAUDE  no rule in [secret-store-rules] in config.toml\n"
            ),
            "{text}"
        );

        // A deny rule lists no authorities, even when it keeps some.
        let mut denied = rule("keychain");
        denied.action = Some(StoreAction::Deny);
        let text = render_with(&StoreRules::from([("claude".to_string(), denied)]));
        assert!(
            text.contains(
                "store  claude  CLAUDE  denied by its rule in [secret-store-rules] in \
                 config.toml\n"
            ),
            "{text}"
        );
        assert!(!text.contains("api.anthropic.com"), "{text}");

        // A rule with no store is a rule for the keychain.
        let mut native = rule("keychain");
        native.store = None;
        let text = render_with(&StoreRules::from([("claude".to_string(), native)]));
        assert!(
            text.contains("store  claude  CLAUDE  authorities api.anthropic.com"),
            "{text}"
        );

        // A reference in another store names the store.
        let secrets = SecretGrants::from([("CLAUDE".to_string(), store_grant("vault", "claude"))]);
        let mut out = Vec::new();
        render(
            &SpecInputs {
                root_fingerprint: Some("abc123"),
                bep: &proxy_env(),
                quic443: None,
                secrets: &secrets,
                acknowledged: false,
                network: boxes::NetworkMode::OwnIp,
                egress: Some(&egress),
                box_zone_resolver: false,
                github_hosts: HOSTS,
                store_rules: &other,
                tables: BepTables::SESSION,
            },
            &mut out,
        )
        .expect("renders");
        let text = String::from_utf8(out).expect("utf-8");
        assert!(
            text.contains("store  vault:claude  CLAUDE  authorities api.anthropic.com"),
            "{text}"
        );

        // A broker scope is not a store reference. The preview refuses it,
        // as box creation does.
        let secrets = SecretGrants::from([
            ("CLAUDE".to_string(), store_grant("vault", "claude")),
            ("OLD".to_string(), grant(&["claude"])),
        ]);
        let mut out = Vec::new();
        let error = render(
            &SpecInputs {
                root_fingerprint: Some("abc123"),
                bep: &proxy_env(),
                quic443: None,
                secrets: &secrets,
                acknowledged: false,
                network: boxes::NetworkMode::OwnIp,
                egress: Some(&egress),
                box_zone_resolver: false,
                github_hosts: HOSTS,
                store_rules: &other,
                tables: BepTables::SESSION,
            },
            &mut out,
        )
        .expect_err("the old spelling is refused");
        let refused = error
            .downcast_ref::<ActivationRefused>()
            .expect("an activation refusal");
        assert_eq!(
            refused.refusals,
            vec![BepRefusal::BrokerScopeNotGithub {
                grant: "OLD".into(),
                scope: "claude".into(),
                table: "[defaults.session.secrets]".into(),
            }]
        );
        assert!(out.is_empty(), "no rows before the refusal");
    }

    /// BEP-038: the root fingerprint, the upstream hosts per grant, the
    /// steering mode and each store reference.
    #[test]
    fn box_spec_renders_ca_upstreams_steering_and_references() {
        let secrets = SecretGrants::from([
            ("GH_TOKEN".to_string(), grant(&["github:user-token"])),
            ("NPM_TOKEN".to_string(), store_grant("keychain", "npm")),
        ]);
        let text = rendered(&secrets, &proxy_env(), None, false).expect("renders");
        assert_eq!(
            text,
            "root CA  certificate SHA256:abc123\n\
             grant  github:user-token  full  GH_TOKEN  hosts github.com, api.github.com, \
             uploads.github.com, codeload.github.com\n\
             store  npm  NPM_TOKEN  no rule in [secret-store-rules] in config.toml\n\
             steering  proxy_env\n\
             quic443  allowed (HTTP/3 bypasses the proxy)\n"
        );

        // No published root says so, and a project with no broker secret
        // prints one line.
        let mut out = Vec::new();
        let bep = proxy_env();
        render(
            &SpecInputs {
                root_fingerprint: None,
                bep: &bep,
                quic443: None,
                secrets: &secrets,
                acknowledged: false,
                network: boxes::NetworkMode::OwnIp,
                egress: Some(&github_egress()),
                box_zone_resolver: false,
                github_hosts: HOSTS,
                store_rules: &StoreRules::new(),
                tables: BepTables::SESSION,
            },
            &mut out,
        )
        .expect("renders");
        assert!(
            String::from_utf8(out)
                .unwrap()
                .starts_with("root CA  not published yet.")
        );
        let none = rendered(&SecretGrants::new(), &proxy_env(), None, false).unwrap();
        assert_eq!(
            none,
            "This project declares no broker secret, so its box does not use the proxy.\n"
        );

        // Networking §5.4: steering `off` with a GitHub grant writes one
        // warning row after the `steering` row, and still renders.
        let off = BepSettings {
            steering: Some(Steering::Off),
            ..BepSettings::default()
        };
        let text = rendered(&secrets, &off, None, false).expect("renders with a warning");
        let warning = BepWarning::SteeringOffWithGrant {
            grants: vec!["GH_TOKEN".into()],
        };
        assert!(
            text.contains(&format!("steering  off\nwarning  {warning}\n")),
            "{text}"
        );
        assert_eq!(text.matches("warning  ").count(), 1, "{text}");
        // `proxy_env` writes no warning.
        let text = rendered(&secrets, &proxy_env(), None, false).expect("renders");
        assert!(!text.contains("warning  "), "{text}");
    }

    /// #2446, BEP-072: the root row is the fingerprint of the root
    /// certificate the proxy published, read from its identity file. An
    /// identity with no certificate reads as not published.
    #[test]
    fn box_spec_shows_the_root_certificate_fingerprint() {
        let der = b"0\x82\x01\x0a a root certificate's DER".to_vec();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity.json");
        let identity = bep::publish::Identity::default();
        identity
            .clone()
            .with_root_certificate(&der)
            .publish(&path)
            .expect("publishes");

        let fingerprint = root_fingerprint(Some(&path)).expect("a published root");
        assert_eq!(fingerprint, bep::publish::certificate_fingerprint(&der));
        let secrets = SecretGrants::from([("GH_TOKEN".to_string(), grant(&["github:user-token"]))]);
        let bep = proxy_env();
        let mut out = Vec::new();
        render(
            &SpecInputs {
                root_fingerprint: Some(&fingerprint),
                bep: &bep,
                quic443: None,
                secrets: &secrets,
                acknowledged: false,
                network: boxes::NetworkMode::OwnIp,
                egress: Some(&github_egress()),
                box_zone_resolver: false,
                github_hosts: HOSTS,
                store_rules: &StoreRules::new(),
                tables: BepTables::SESSION,
            },
            &mut out,
        )
        .expect("renders");
        let text = String::from_utf8(out).unwrap();
        let first = text.lines().next().unwrap();
        assert_eq!(first, format!("root CA  certificate SHA256:{fingerprint}"));
        assert!(!text.contains("thumbprint"), "{text}");
        // 32 bytes as uppercase hex pairs joined by colons.
        let hex = first.trim_start_matches("root CA  certificate SHA256:");
        assert_eq!(hex.split(':').count(), 32, "{hex}");
        assert!(
            hex.split(':').all(|pair| pair.len() == 2
                && pair
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())),
            "{hex}"
        );

        // An identity with no certificate gives no fingerprint.
        identity.publish(&path).expect("publishes");
        assert_eq!(root_fingerprint(Some(&path)), None);
        assert_eq!(root_fingerprint(None), None);
    }

    /// BEP-038: a `full` member is marked `full` beside its declared scope.
    #[test]
    fn box_spec_marks_full_breadth_member() {
        for scope in ["github:user-token", "github:repo:full"] {
            let secrets = SecretGrants::from([("GH_TOKEN".to_string(), grant(&[scope]))]);
            let text = rendered(&secrets, &proxy_env(), None, false).expect("renders");
            assert!(
                text.contains(&format!("grant  {scope}  full  GH_TOKEN")),
                "{text}"
            );
            assert!(
                !text.contains("acknowledge_full_breadth_unenrolled"),
                "{text}"
            );
        }
    }

    /// BEP-038: the allowed stance is flagged whether `allow` was declared
    /// or `auto` resolved to it, and a blocked stance prints no row.
    #[test]
    fn box_spec_flags_allowed_quic_stance_on_grant_box() {
        let secrets = SecretGrants::from([("GH_TOKEN".to_string(), grant(&["github:user-token"]))]);
        let flag = "quic443  allowed (HTTP/3 bypasses the proxy)";
        let both = BepSettings {
            steering: Some(Steering::Both),
            ..BepSettings::default()
        };
        let cases = [
            (proxy_env(), None, true),
            (proxy_env(), Some(Quic443::Auto), true),
            (both.clone(), Some(Quic443::Allow), true),
            (both.clone(), None, false),
            (both, Some(Quic443::Auto), false),
            (proxy_env(), Some(Quic443::Block), false),
        ];
        for (bep, quic443, flagged) in cases {
            let text = rendered(&secrets, &bep, quic443, false).expect("renders");
            assert_eq!(text.contains(flag), flagged, "{bep:?} {quic443:?}\n{text}");
        }
    }

    /// BEP-057: with the acknowledgement in the client configuration, a
    /// narrower grant renders `full` with the acknowledgement beside it.
    /// Without it, `min box spec` refuses with exit 3.
    #[test]
    fn acknowledged_narrow_grant_renders_full() {
        let dir = tempfile::tempdir().expect("tempdir");
        let user = dir.path().join("config.toml");
        std::fs::write(
            &user,
            "[loadouts]\ndefault_loadouts = []\n\n[secrets]\nacknowledge_full_breadth_unenrolled = true\n",
        )
        .unwrap();
        let organization = dir.path().join("missing.toml");
        let acknowledged =
            crate::config::acknowledged_in(&[user, organization.clone()]).expect("reads");
        assert!(acknowledged);
        assert!(!crate::config::acknowledged_in(&[organization]).expect("reads"));

        let secrets = SecretGrants::from([("GH_TOKEN".to_string(), grant(&["github:repo:read"]))]);
        let text = rendered(&secrets, &proxy_env(), None, acknowledged).expect("renders");
        assert!(
            text.contains("grant  github:repo:read  full  GH_TOKEN  hosts github.com"),
            "{text}"
        );
        assert!(
            text.contains(
                "  acknowledge_full_breadth_unenrolled is set in config.toml: for the life \
                 of this box, GH_TOKEN reaches every repository your GitHub sign-in reaches"
            ),
            "{text}"
        );

        let err = rendered(&secrets, &proxy_env(), None, false).expect_err("refused");
        let refused = err
            .downcast_ref::<ActivationRefused>()
            .expect("an activation refusal");
        assert_eq!(refused.exit_code(), 3);
        assert!(refused.to_string().contains("GH_TOKEN"), "{refused}");
        assert!(
            refused
                .to_string()
                .contains("acknowledge_full_breadth_unenrolled"),
            "{refused}"
        );
    }

    /// #3936: `min box spec <box>` for a box created before Minimal 0.8
    /// names the box and gives the entry form in the box's project.
    #[test]
    fn no_spec_before_0_8_names_the_box_and_the_entry_form() {
        let mut record: boxes::Record = serde_json_lenient::from_value(serde_json_lenient::json!({
            "id": "01a18ed9-3a2c-73ca-956a-29a447fa438b",
            "name": "webapp",
            "username": "dev",
            "project_path": "/home/dev/webapp",
            "attrs": {},
        }))
        .unwrap();
        record.project_root = Some(paths::HostAbsPath::try_new("/home/dev/webapp").unwrap());
        record.entry = Some("default".to_string());
        record.created_before_0_8 = true;
        assert_eq!(
            no_spec_before_0_8(&record),
            "Box webapp has no stored spec, because it was created before Minimal 0.8. \
             Run `min box spec default -C /home/dev/webapp` to see what the project's \
             minimal.toml gives a new box from that entry. Recreating the box stores its spec."
        );

        // No entry: a placeholder and no recreate sentence. No name: the
        // id. A root with a space is quoted, so the command runs as written.
        record.entry = None;
        record.name = None;
        record.project_root = Some(paths::HostAbsPath::try_new("/home/dev/my app").unwrap());
        assert_eq!(
            no_spec_before_0_8(&record),
            "Box 01a18ed9-3a2c-73ca-956a-29a447fa438b has no stored spec, because it was \
             created before Minimal 0.8. Run `min box spec <entry> -C '/home/dev/my app'` \
             to see what the project's minimal.toml gives a new box from that entry."
        );

        // A task's entry: no claim that recreating stores a spec, since an
        // interactive task's box stores none.
        record.name = Some("task-check-all-9c1e".to_string());
        record.entry = Some("check_all".to_string());
        record.project_root = Some(paths::HostAbsPath::try_new("/home/dev/webapp").unwrap());
        assert_eq!(
            no_spec_before_0_8(&record),
            "Box task-check-all-9c1e has no stored spec, because it was created before \
             Minimal 0.8. Run `min box spec check_all -C /home/dev/webapp` to see what the \
             project's minimal.toml gives a new box from that entry."
        );
    }

    // BCLI-022: the box form lists the stored spec's `trusted_cas` and the
    // `infrastructure_cas` its provider added, one comment line each, and
    // a spec with neither list writes nothing.
    #[test]
    fn box_form_lists_trusted_and_infrastructure_cas() {
        use crate::trusted_cas::test_certs::root;
        let mut out = Vec::new();
        write_stored_ca_lists(&toml::Table::new(), &mut out).unwrap();
        assert!(out.is_empty());

        let corp = root("Corp Root");
        let forged = root("Proxy\n# on_attach = \"x\"");
        let item = |der: &[u8]| {
            toml::Value::Table(toml::Table::from_iter([(
                "pem".to_owned(),
                toml::Value::String(mfile::trusted_ca::canonical_pem(der)),
            )]))
        };
        let spec = toml::Table::from_iter([
            (
                "trusted_cas".to_owned(),
                toml::Value::Array(vec![item(&corp.der)]),
            ),
            (
                "infrastructure_cas".to_owned(),
                toml::Value::Array(vec![item(&forged.der)]),
            ),
        ]);
        write_stored_ca_lists(&spec, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert!(lines.iter().all(|line| line.starts_with('#')), "{text}");
        assert_eq!(lines[0], "# Trusted CAs:");
        assert!(
            lines[1].starts_with("#   subject \"CN=Corp Root\" issuer \"CN=Corp Root\""),
            "{text}"
        );
        assert!(lines[1].ends_with("(from the box's spec)"), "{text}");
        assert_eq!(lines[2], "# Infrastructure CAs:");
        assert!(lines[3].ends_with("(from the box's provider)"), "{text}");
        assert!(lines[3].contains("on_attach"), "{text}");

        let only_trusted = toml::Table::from_iter([(
            "trusted_cas".to_owned(),
            toml::Value::Array(vec![item(&corp.der)]),
        )]);
        let mut out = Vec::new();
        write_stored_ca_lists(&only_trusted, &mut out).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .ends_with("# Infrastructure CAs: none.\n")
        );
    }

    /// gominimal/minimal#4006: the lookup runs off the async executor. An
    /// entry of the project with the box's name, or a project file that
    /// does not load, sends `min box show` to the id. Any other name
    /// reaches the box.
    #[tokio::test]
    async fn spec_name_lookup_runs_off_the_executor() {
        let project = tempfile::tempdir().expect("tempdir");
        std::fs::write(project.path().join(mfile::MFILE_NAME), b"[sessions.web]\n")
            .expect("writes");
        let global = GlobalArgs {
            repo_dir: Some(project.path().to_path_buf()),
            ..Default::default()
        };
        assert!(spec_name_reaches_no_box_off_executor(&global, "web").await);
        assert!(!spec_name_reaches_no_box_off_executor(&global, "api").await);
        std::fs::write(project.path().join(mfile::MFILE_NAME), b"[sessions.web\n").expect("writes");
        assert!(spec_name_reaches_no_box_off_executor(&global, "api").await);
    }
}
