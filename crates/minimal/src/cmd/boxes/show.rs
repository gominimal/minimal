//! `min box show`: one box record with its state, how it ended and the
//! identity it runs under, and the provider and host it runs on (BOX-159,
//! rendered as BCLI-003 pulls it forward into the first slice). The box is
//! found by its address on any local host (BCLI-002, BCLI-064).

use super::*;

/// The refusal of `min box show --network -o yaml`: the policy has a text
/// form and a JSON document, and no YAML one.
pub const BOX_SHOW_NETWORK_YAML: &str = "`min box show --network` does not write YAML. \
     Run it with `-o json`, or with no `-o` for text.";

/// The `-o json` hint of [`BOX_SHOW_NETWORK_YAML`]: the formats
/// `--network` takes (N4, #4006).
pub const BOX_SHOW_NETWORK_YAML_HINT: &str =
    "min box show --network writes text, or JSON with -o json";

/// Shows one box: its record, its state with how it ended, and its
/// identity, and the provider and host it runs on. `target` is a box
/// address: the box's id, a unique start of its id, its name, or
/// `provider/host/name`, looked up on every local host.
pub async fn cmd_box_show(global: &GlobalArgs, args: BoxShowArgs) -> Result<(), anyhow::Error> {
    use minimald_rpc::{Errorable, ShowBox, ShowBoxRequest};

    // The policy has a text form and a JSON document, and no YAML one: the
    // usage error comes before any box is looked up.
    if args.network && args.output == Some(BoxShowOutputFormat::Yaml) {
        return Err(NetworkFlagRefusal {
            message: BOX_SHOW_NETWORK_YAML.to_owned(),
        }
        .into());
    }
    ensure_daemon(global)?;
    let ResolvedBox {
        host, box_id: id, ..
    } = resolve_box_on_local_hosts(global, &args.target, "box show").await?;
    let mut client = box_host_client(&host).await?;
    if args.network {
        // BCLI-025: the box's effective network policy, with the ports it
        // published while running.
        let record = stored_box_record(&mut client, id)
            .await
            .inspect_err(|error| {
                tracing::info!(verb = "box show", box_id = %id, network = true, outcome = "error", "{error}");
            })?
            .ok_or_else(|| {
                // The box was removed after the address resolved.
                tracing::info!(verb = "box show", box_id = %id, network = true, outcome = "not found");
                BoxAddressRefusal::NotFound {
                    address: args.target.clone(),
                }
            })?;
        let mut out = std::io::stdout();
        write_box_network(
            &mut out,
            &mut client,
            &record,
            local_host_kind(&host),
            args.output == Some(BoxShowOutputFormat::Json),
        )
        .await?;
        tracing::info!(verb = "box show", box_id = %id, network = true, outcome = "ok", host = %host.host);
        return Ok(());
    }
    let shown = match client
        .oneshot_rpc::<ShowBox>(ShowBoxRequest { id })
        .await
        .context("ShowBox RPC failed")?
    {
        Errorable::Ok(shown) => shown,
        Errorable::Err { error } if error.starts_with(minimald_rpc::UNKNOWN_SESSION_ID_LEAD) => {
            // The box was removed after the address resolved.
            tracing::info!(verb = "box show", box_id = %id, outcome = "not found");
            return Err(BoxAddressRefusal::NotFound {
                address: args.target,
            }
            .into());
        }
        Errorable::Err { error } => {
            tracing::info!(verb = "box show", box_id = %id, outcome = "error", "{error}");
            bail!("{error}")
        }
    };
    let mut details = show_details(&mut client, id).await;
    if args.output.is_none()
        && let Some(name) = shown.record.name.as_deref()
    {
        // A name that another box on any local host holds, or that a host
        // that does not answer could hold, refuses as ambiguous, so the
        // commands name the box by its id. Unknown counts as shared.
        details.name_shared = name_reaches_another_box_on_local_hosts(global, id, name).await;
        details.entry_named_alike =
            crate::cmd::box_spec::spec_name_reaches_no_box_off_executor(global, name).await;
    }
    tracing::info!(verb = "box show", box_id = %id, outcome = "ok", host = %host.host);
    let home = super::list::home();
    let mut out = std::io::stdout().lock();
    match args.output {
        None => render_box_show_in(
            &mut out,
            &shown,
            &details,
            host.provider,
            &host.host,
            home.as_deref(),
            crate::human_output::Style::for_stdout(),
        )?,
        Some(format) => render_box_show_doc_as(
            &mut out,
            format,
            &shown_box_doc_with(&shown, &details, host.provider, &host.host),
        )?,
    }
    Ok(())
}

/// When box `id` was created: the time a UUIDv7 id holds (Karl's ruling E
/// on gominimal/minimal#3937). `None` for an id of another version.
pub(crate) fn box_created(id: boxes::SessionId) -> Option<chrono::DateTime<chrono::Utc>> {
    let uuid: &uuid::Uuid = id.as_ref();
    if uuid.get_version_num() != 7 {
        return None;
    }
    let (secs, nanos) = uuid.get_timestamp()?.to_unix();
    chrono::DateTime::from_timestamp(i64::try_from(secs).ok()?, nanos)
}

/// What `min box show` reads beside the record (gominimal/minimal#3937):
/// the box's ports and whether the host stores its spec. A read that fails
/// leaves its part `None`, and the text shows `-` for it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ShowDetails {
    /// The ports the box declared, then the ports it published at runtime,
    /// each from the read that worked. `None` when neither read worked.
    pub(crate) ports: Option<Vec<ShownPort>>,
    /// The box's policy could not be read, so `ports` holds no declared
    /// port.
    pub(crate) declared_unread: bool,
    /// The runtime ports could not be read, so `ports` holds no runtime
    /// port.
    pub(crate) runtime_unread: bool,
    /// Whether the host stores the spec the box was created with. `None`
    /// when the host did not answer.
    pub(crate) spec_stored: Option<bool>,
    /// Another box on a local host has this box's name, or a host did not
    /// answer, so the next-step commands name the box by its id, which
    /// reaches only this box.
    pub(crate) name_shared: bool,
    /// An entry of the project here has the box's name, so `min box spec`
    /// names the box by its id: given the name, it shows the entry.
    pub(crate) entry_named_alike: bool,
}

/// One port of a box as `min box show` shows it: the host side, the port
/// in the box, and whether the box published it at runtime (NET-044) or
/// declared it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ShownPort {
    pub(crate) proto: String,
    /// `:<port>` for a declared mapping, the bound address for a runtime one.
    pub(crate) host: String,
    pub(crate) box_port: u16,
    pub(crate) runtime: bool,
}

impl std::fmt::Display for ShownPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {} → :{}", self.proto, self.host, self.box_port)?;
        if self.runtime {
            write!(f, " (runtime)")?;
        }
        Ok(())
    }
}

/// Reads [`ShowDetails`] for box `id`. Each read that fails goes to the log
/// and leaves its part unknown; the record still shows.
async fn show_details(client: &mut client::Client, id: boxes::SessionId) -> ShowDetails {
    use minimald_rpc::{
        Errorable, GetBoxSpec, GetBoxSpecRequest, GetEffectiveSessionPolicy,
        GetEffectiveSessionPolicyRequest, GetLiveIngress, GetLiveIngressRequest,
    };
    let declared = match client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(GetEffectiveSessionPolicyRequest::Id(id))
        .await
    {
        Ok(Errorable::Ok(policy)) => Some(
            policy
                .ingress
                .map(|ingress| ingress.port_mappings)
                .unwrap_or_default(),
        ),
        Ok(Errorable::Err { error }) => {
            tracing::info!(verb = "box show", box_id = %id, "policy not read: {error}");
            None
        }
        Err(error) => {
            tracing::info!(verb = "box show", box_id = %id, "policy not read: {error:#}");
            None
        }
    };
    let live = match client
        .oneshot_rpc::<GetLiveIngress>(GetLiveIngressRequest::Id(id))
        .await
    {
        Ok(Errorable::Ok(live)) => Some(live),
        Ok(Errorable::Err { error }) => {
            tracing::info!(verb = "box show", box_id = %id, "runtime ports not read: {error}");
            None
        }
        Err(error) => {
            tracing::info!(verb = "box show", box_id = %id, "runtime ports not read: {error:#}");
            None
        }
    };
    let spec_stored = match client
        .oneshot_rpc::<GetBoxSpec>(GetBoxSpecRequest { id })
        .await
    {
        Ok(Errorable::Ok(reply)) => Some(reply.spec.is_some()),
        Ok(Errorable::Err { error }) => {
            tracing::info!(verb = "box show", box_id = %id, "spec not read: {error}");
            None
        }
        Err(error) => {
            tracing::info!(verb = "box show", box_id = %id, "spec not read: {error:#}");
            None
        }
    };
    let (declared_unread, runtime_unread) = (declared.is_none(), live.is_none());
    // Each read that worked gives its ports, so a failed policy read keeps
    // the runtime ports and the reverse (each flag says which one failed).
    let ports = (!declared_unread || !runtime_unread).then(|| {
        let declared = declared
            .unwrap_or_default()
            .into_iter()
            .map(|mapping| ShownPort {
                proto: mapping.proto.to_string(),
                host: format!(":{}", mapping.external_port),
                box_port: mapping.internal_port,
                runtime: false,
            });
        let live = live
            .unwrap_or_default()
            .into_iter()
            .map(|mapping| ShownPort {
                proto: mapping.proto.to_string(),
                host: mapping.local,
                box_port: mapping.internal_port,
                runtime: true,
            });
        declared.chain(live).collect()
    });
    ShowDetails {
        ports,
        declared_unread,
        runtime_unread,
        spec_stored,
        ..ShowDetails::default()
    }
}

/// One box as `min box show -o` writes it (BCLI-033): the `min/v1/box`
/// object with the fields the text form shows, and the box's live execs
/// as `min/v1/exec` objects in `execs`. A value the record does not carry
/// is `null` in JSON, and is left out of YAML.
#[derive(Debug, serde::Serialize)]
pub(crate) struct ShownBoxDoc {
    schema: &'static str,
    id: String,
    name: Option<String>,
    #[serde(rename = "type")]
    box_type: Option<String>,
    parent: Option<String>,
    project: Option<String>,
    project_name: Option<String>,
    entry: Option<String>,
    name_origin: &'static str,
    state: String,
    reason: Option<String>,
    exit_code: Option<i32>,
    signal: Option<i32>,
    disk_bytes: Option<u64>,
    identity: &'static str,
    provider: String,
    host: String,
    /// gominimal/minimal#3937: the box's address, egress posture and
    /// enforcement, as `min box list -o json` names them.
    loopback_address: Option<String>,
    egress_posture: Option<serde_json_lenient::Value>,
    host_ip_enforcement: Option<serde_json_lenient::Value>,
    /// The declared and runtime ports, `null` when the host gave neither.
    /// A read that failed leaves the other's ports and sets its flag,
    /// `declared_ports_unread` or `runtime_ports_unread`.
    ports: Option<Vec<ShownPort>>,
    declared_ports_unread: bool,
    runtime_ports_unread: bool,
    /// Whether the host stores the box's spec, which `min box spec <BOX>`
    /// prints. `null` when the host did not answer.
    spec_stored: Option<bool>,
    /// When the box was created, from its id, and its last terminal
    /// activity, both RFC 3339 UTC, and its terminal's title (ruling E).
    created: Option<String>,
    last_activity: Option<String>,
    title: Option<String>,
    execs: Vec<ShownExecDoc>,
}

/// One live exec of a box, as a `min/v1/exec` object (BCLI-033, BCLI-053).
/// `mode` is `tty`, `detached` or `attached`, as the text form says.
#[derive(Debug, serde::Serialize)]
pub(crate) struct ShownExecDoc {
    schema: &'static str,
    id: String,
    mode: &'static str,
    argv: Vec<String>,
}

/// How an exec meets its client, in the words `min box show` prints. A
/// terminal exec is `tty`, the word its `exec_started` event stores and
/// `min box exec --tty` takes (BCLI-067).
fn exec_mode_word(mode: &minimald_rpc::exec::ExecMode) -> &'static str {
    match mode {
        minimald_rpc::exec::ExecMode::Tty => "tty",
        minimald_rpc::exec::ExecMode::Detached => "detached",
        minimald_rpc::exec::ExecMode::Attached => "attached",
    }
}

/// The identity a box runs under, in the words `min box show` prints.
fn identity_word(identity: &minimald_rpc::BoxIdentity) -> &'static str {
    match identity {
        minimald_rpc::BoxIdentity::None => "none",
        minimald_rpc::BoxIdentity::Unknown => "unknown",
    }
}

/// The document `min box show -o` writes for `shown`, on `host` of
/// `provider`, with nothing read beside the record.
#[cfg(test)]
pub(crate) fn shown_box_doc(
    shown: &minimald_rpc::ShowBoxResponse,
    provider: &str,
    host: &str,
) -> ShownBoxDoc {
    shown_box_doc_with(shown, &ShowDetails::default(), provider, host)
}

/// [`shown_box_doc`] with the `details` read beside the record.
pub(crate) fn shown_box_doc_with(
    shown: &minimald_rpc::ShowBoxResponse,
    details: &ShowDetails,
    provider: &str,
    host: &str,
) -> ShownBoxDoc {
    use crate::output::ObjectType;
    let record = &shown.record;
    let network = record.network.as_ref();
    ShownBoxDoc {
        loopback_address: network
            .and_then(|network| network.loopback_address)
            .map(|address| address.to_string()),
        egress_posture: network
            .and_then(|network| network.egress_posture)
            .and_then(|posture| serde_json_lenient::to_value(posture).ok()),
        host_ip_enforcement: record
            .host_ip_enforcement
            .and_then(|enforcement| serde_json_lenient::to_value(enforcement).ok()),
        ports: details.ports.clone(),
        declared_ports_unread: details.declared_unread,
        runtime_ports_unread: details.runtime_unread,
        spec_stored: details.spec_stored,
        created: box_created(record.box_id)
            .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        last_activity: record
            .last_activity
            .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        title: record.title.clone(),
        schema: ObjectType::Box.schema(),
        id: record.box_id.to_string(),
        name: record.name.clone(),
        box_type: record.box_type.clone(),
        parent: record.parent.map(|parent| parent.to_string()),
        project: record.project_root.as_ref().map(|root| root.to_string()),
        project_name: record.project_name.clone(),
        entry: record.entry.clone(),
        name_origin: record.name_origin.as_str(),
        state: record.state.clone(),
        reason: record.reason.clone(),
        exit_code: record.exit_code,
        signal: record.signal,
        disk_bytes: shown.disk_bytes,
        identity: identity_word(&shown.identity),
        provider: provider.to_owned(),
        host: host.to_owned(),
        execs: shown
            .live_execs
            .iter()
            .map(|exec| ShownExecDoc {
                schema: ObjectType::Exec.schema(),
                id: exec.id.clone(),
                mode: exec_mode_word(&exec.mode),
                argv: exec.argv.clone(),
            })
            .collect(),
    }
}

/// Writes one box in `format`: one pretty JSON object or one YAML
/// mapping. Both carry the same document.
///
/// # Errors
///
/// Fails when the document does not encode or `out` fails.
#[cfg(test)]
pub(crate) fn render_box_show_as(
    out: &mut impl std::io::Write,
    format: BoxShowOutputFormat,
    shown: &minimald_rpc::ShowBoxResponse,
    provider: &str,
    host: &str,
) -> std::io::Result<()> {
    render_box_show_doc_as(out, format, &shown_box_doc(shown, provider, host))
}

/// Writes `doc` in `format`, as [`render_box_show_as`] describes.
///
/// # Errors
///
/// Fails when the document does not encode or `out` fails.
pub(crate) fn render_box_show_doc_as(
    out: &mut impl std::io::Write,
    format: BoxShowOutputFormat,
    doc: &ShownBoxDoc,
) -> std::io::Result<()> {
    match format {
        BoxShowOutputFormat::Json => {
            serde_json_lenient::to_writer_pretty(&mut *out, &doc)?;
            writeln!(out)
        }
        BoxShowOutputFormat::Yaml => {
            let text = toml::to_string(&doc).map_err(std::io::Error::other)?;
            let table: toml_edit::DocumentMut = text.parse().map_err(std::io::Error::other)?;
            let mut yaml = String::new();
            yaml_table(&mut yaml, table.as_table(), 0);
            out.write_all(yaml.as_bytes())
        }
    }
}

/// Writes `table` as a YAML block mapping at `indent`, in the order of
/// its keys. The keys of a box document are plain words, so they need no
/// quotes.
fn yaml_table(out: &mut String, table: &toml_edit::Table, indent: usize) {
    let pad = " ".repeat(indent);
    for (key, item) in table.iter() {
        match item {
            toml_edit::Item::Value(value) => {
                out.push_str(&format!("{pad}{key}:"));
                yaml_value(out, value, indent + 2);
            }
            toml_edit::Item::Table(inner) => {
                out.push_str(&format!("{pad}{key}:\n"));
                yaml_table(out, inner, indent + 2);
            }
            toml_edit::Item::ArrayOfTables(tables) => {
                out.push_str(&format!("{pad}{key}:\n"));
                for inner in tables.iter() {
                    let mut nested = String::new();
                    yaml_table(&mut nested, inner, indent + 2);
                    // The first key goes on the line of its dash.
                    out.push_str(&format!("{pad}- "));
                    out.push_str(nested.get(indent + 2..).unwrap_or_default());
                }
            }
            toml_edit::Item::None => {}
        }
    }
}

/// Writes the rest of the line for `value`: ` <scalar>` and a newline, or
/// a newline and a block sequence at `indent` for a non-empty array.
fn yaml_value(out: &mut String, value: &toml_edit::Value, indent: usize) {
    match value {
        toml_edit::Value::Array(items) if !items.is_empty() => {
            out.push('\n');
            for item in items.iter() {
                out.push_str(&format!("{}-", " ".repeat(indent)));
                yaml_value(out, item, indent + 2);
            }
        }
        toml_edit::Value::Array(_) => out.push_str(" []\n"),
        toml_edit::Value::InlineTable(inner) => {
            out.push('\n');
            yaml_table(out, &inner.clone().into_table(), indent);
        }
        toml_edit::Value::String(text) => out.push_str(&format!(" {}\n", yaml_quote(text.value()))),
        toml_edit::Value::Integer(number) => out.push_str(&format!(" {}\n", number.value())),
        toml_edit::Value::Boolean(flag) => out.push_str(&format!(" {}\n", flag.value())),
        toml_edit::Value::Float(number) => out.push_str(&format!(" {}\n", number.value())),
        toml_edit::Value::Datetime(time) => {
            out.push_str(&format!(" {}\n", yaml_quote(&time.value().to_string())));
        }
    }
}

/// `text` as a double-quoted YAML scalar. A control character is escaped,
/// so a command line in the document cannot reach a terminal raw.
fn yaml_quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for c in text.chars() {
        match c {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\t' => quoted.push_str("\\t"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}') => {
                quoted.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

/// The kind of daemon `host` is: a VM host for the `local-minvmd`
/// provider, else the native daemon.
pub(crate) fn local_host_kind(host: &crate::cmd::list::LocalHost) -> paths::HostKind {
    if host.provider == crate::cmd::list::LOCAL_MINVMD_PROVIDER {
        paths::HostKind::Minvmd
    } else {
        paths::HostKind::Minimald
    }
}

/// Writes the effective network policy of the box `record` names, on the
/// host `client` talks to, a host of `host_kind` (BCLI-025): the rules the
/// gate enforces, the ports the box published while running, and the
/// listen ports the audit log held back. With `json`, it writes the one
/// `min/v1/session-policy` document in their place.
///
/// `min box show <box> --network` and `min session policy` both render
/// through this.
///
/// # Errors
///
/// Fails when the daemon cannot give the effective policy, or `out` fails.
pub(crate) async fn write_box_network(
    out: &mut impl std::io::Write,
    client: &mut client::Client,
    record: &boxes::Record,
    host_kind: paths::HostKind,
    json: bool,
) -> Result<(), anyhow::Error> {
    // BCLI-024: the VPN networks the box's stored spec keeps, from the
    // entry and from `--vpn-network-names`.
    let vpn_network_names = stored_vpn_network_names(client, record.id).await;
    if json {
        return write_box_policy_json(out, client, record, host_kind, &vpn_network_names).await;
    }
    // The follow-up lookups go by the resolved id, so a box named by an id
    // prefix reaches the same box they do.
    let box_id = record.id.to_string();

    // The daemon resolves the effective egress (NET-074/NET-077), because
    // the rollout phase and its opt-out are the daemon's own facts.
    use minimald_rpc::{GetEffectiveSessionPolicy, GetEffectiveSessionPolicyRequest};
    let lookup = match SessionLookup::parse(&box_id) {
        SessionLookup::Id(id) => GetEffectiveSessionPolicyRequest::Id(id),
        SessionLookup::Name(n) => GetEffectiveSessionPolicyRequest::Name(n),
    };
    let resp = client
        .oneshot_rpc::<GetEffectiveSessionPolicy>(lookup)
        .await
        .context("GetEffectiveSessionPolicy RPC failed")?;

    // NET-079's per-box enforcement answers beside the rules, over its own
    // runtime-facts reply — never as a field on the policy, because the
    // policy struct is `deny_unknown_fields`. A client that cannot get it
    // — an older daemon, a box mid-teardown — renders the rules with no
    // enforcement row, silently.
    let facts_lookup = match SessionLookup::parse(&box_id) {
        SessionLookup::Id(id) => minimald_rpc::GetSessionRuntimeFactsRequest::Id(id),
        SessionLookup::Name(n) => minimald_rpc::GetSessionRuntimeFactsRequest::Name(n),
    };
    let facts = match client
        .oneshot_rpc::<minimald_rpc::GetSessionRuntimeFacts>(facts_lookup)
        .await
    {
        Ok(minimald_rpc::Errorable::Ok(facts)) => Some(facts),
        Ok(minimald_rpc::Errorable::Err { .. }) | Err(_) => None,
    };
    // (NET-044) — the rows that make a `min net expose` visible rather than
    // only permitted. The text walk warns on stderr and prints no section
    // when the daemon cannot list them.
    let live = fetch_live_ingress_degrading(client, &box_id).await;

    // NET-171: a read that fails shows no build box. The box's own policy
    // stands either way.
    let build_boxes = match client
        .oneshot_rpc::<minimald_rpc::ShowBox>(minimald_rpc::ShowBoxRequest { id: record.id })
        .await
    {
        Ok(minimald_rpc::Errorable::Ok(shown)) => shown.record.build_boxes,
        Ok(minimald_rpc::Errorable::Err { .. }) | Err(_) => Vec::new(),
    };

    let policy = match resp {
        minimald_rpc::Errorable::Ok(policy) => policy,
        minimald_rpc::Errorable::Err { error } => bail!("{error}"),
    };
    render_box_network(
        out,
        &policy,
        record.network,
        facts.as_ref(),
        &live,
        &build_boxes,
        host_kind,
    )?;
    write_vpn_network_names(out, &vpn_network_names)
}

/// The `network.vpn_network_names` of the spec box `id` stores, in its
/// order (BCLI-024). Empty when the box stores no spec, its spec lists no
/// names, or the host cannot give the spec. A failure goes to the log, and
/// the policy still shows.
pub(crate) async fn stored_vpn_network_names(
    client: &mut client::Client,
    id: boxes::SessionId,
) -> Vec<String> {
    use minimald_rpc::{Errorable, GetBoxSpec, GetBoxSpecRequest};
    let spec = match client
        .oneshot_rpc::<GetBoxSpec>(GetBoxSpecRequest { id })
        .await
    {
        Ok(Errorable::Ok(reply)) => reply.spec,
        Ok(Errorable::Err { error }) => {
            tracing::debug!(box_id = %id, "vpn networks: the box's spec is not readable: {error}");
            None
        }
        Err(e) => {
            tracing::debug!(box_id = %id, "vpn networks: could not read the box's spec: {e:#}");
            None
        }
    };
    spec.as_ref()
        .and_then(|spec| {
            spec.get("network")?
                .get("vpn_network_names")?
                .as_array()
                .cloned()
        })
        .unwrap_or_default()
        .iter()
        .filter_map(|name| name.as_str().map(str::to_owned))
        .collect()
}

/// Writes the text rows of the box's VPN networks, one name to a row,
/// under the policy (BCLI-024). Writes nothing when `names` is empty.
///
/// # Errors
///
/// Fails when `out` fails.
pub(crate) fn write_vpn_network_names(
    out: &mut impl std::io::Write,
    names: &[String],
) -> Result<(), anyhow::Error> {
    if names.is_empty() {
        return Ok(());
    }
    // `minimald` keeps the names and does not connect the box to a VPN.
    writeln!(out, "vpn networks (not connected yet)").context(OutputWriteError)?;
    for name in names {
        writeln!(out, "  {name}").context(OutputWriteError)?;
    }
    out.flush().context(OutputWriteError)?;
    Ok(())
}

/// Writes the text form of a box's effective network policy: `policy` for a
/// box of `network` mode on a host of `host_kind`, with the runtime `facts`
/// the host gave, if any, the `live` ports the box published, and the
/// `build_boxes` running for it.
///
/// # Errors
///
/// Fails when `out` fails.
pub(crate) fn render_box_network(
    out: &mut impl std::io::Write,
    policy: &boxes::EffectiveBoxPolicy,
    network: boxes::NetworkMode,
    facts: Option<&minimald_rpc::BoxRuntimeFacts>,
    live: &[minimald_rpc::LiveMapping],
    build_boxes: &[minimald_rpc::RunningBuildBox],
    host_kind: paths::HostKind,
) -> Result<(), anyhow::Error> {
    let host_ip_enforcement = facts.and_then(|facts| facts.host_ip_enforcement);
    let shared_port_collisions = facts
        .map(|facts| facts.shared_port_collisions.as_slice())
        .unwrap_or_default();
    // The fabric the display builds the baseline set from: the microVM
    // backend's run path builds its registry and the helper's enumeration
    // from the default plan, so that is the plan the display can name for
    // it. The native daemon's own per-daemon switch is a plan the reply
    // does not carry, so that arm passes `None` and the block is left out.
    let fabric = (host_kind == paths::HostKind::Minvmd).then_some(switch::SwitchSubnet::default());
    // NET-160: the host exposures row turns on the host kind itself, not on
    // `fabric`.
    let native_host = host_kind == paths::HostKind::Minimald;
    format_policy_on_host(
        out,
        policy,
        network,
        host_ip_enforcement,
        shared_port_collisions,
        fabric,
        native_host,
    )?;
    write_live_ingress(out, live)?;
    write_build_boxes(out, build_boxes)?;
    if let Some(facts) = facts {
        write_unaudited_listen_ports(
            out,
            &facts.unaudited_listen_ports,
            facts.audit_log.as_deref(),
        )?;
        write_refused_names(out, &facts.refused_names, facts.refused_names_not_kept)?;
    }
    out.flush().context("Failed to write policy")?;
    Ok(())
}

/// The record box `id` has on the host `client` talks to, with the network
/// mode and the policy it was created with. `None` when the host has no box
/// with that id.
pub(crate) async fn stored_box_record(
    client: &mut client::Client,
    id: boxes::SessionId,
) -> Result<Option<boxes::Record>, anyhow::Error> {
    use minimald_rpc::{GetSessionRecord, GetSessionRecordRequest};
    let response = client
        .oneshot_rpc::<GetSessionRecord>(GetSessionRecordRequest::Id(id))
        .await
        .context("GetSessionRecord RPC failed")?;
    Ok(response.record)
}

/// The id of the box `target` names in one host's `listing`, as
/// [`match_on_host`] finds it, except that a full id that is not listed is
/// still given back. When no box matches, the refusal names `host` and ends
/// with `remedy`.
#[cfg(test)]
pub(crate) fn find_listed_box(
    listing: &[minimald_rpc::BoxListingEntry],
    target: &str,
    host: &str,
    remedy: &str,
) -> Result<boxes::SessionId, anyhow::Error> {
    if let Ok(id) = boxes::SessionId::parse_str(target) {
        return Ok(id);
    }
    match match_on_host(listing, target) {
        HostMatch::One(id) => Ok(id),
        HostMatch::SeveralIdStarts => bail!(
            "More than one box has an id that starts with `{target}`. \
             Run `min box show` with more of the id."
        ),
        HostMatch::None => bail!("No box has the name or id `{target}` on host {host}. {remedy}"),
    }
}

/// The next step the single-host not-found refusal of
/// [`find_listed_box`] gives on `host`. With several hosts, the box can be
/// on another VM, so the refusal names `--vm`. A named VM's host is
/// `<name>.<base>`, as `ssh_host_alias` names it.
#[cfg(test)]
pub(crate) fn not_found_remedy(host: &str, several_hosts: bool) -> String {
    if !several_hosts {
        return "Run `min box list --all` to see the boxes on this host.".to_owned();
    }
    let base = host.rsplit('.').next().unwrap_or(host);
    format!(
        "Run `min box list --all` to see the boxes on every host. \
         For a box on host <name>.{base}, run `min box show` again with `--vm <name>`."
    )
}

/// The `Spec:` value `min box show` prints for a box created before
/// Minimal 0.8, which has no stored spec.
pub(crate) const SPEC_NOT_STORED: &str = "not stored (created before Minimal 0.8)";

/// Writes one box record as [`render_box_show_in`] describes, in plain
/// words, with nothing read beside the record.
#[cfg(test)]
pub(crate) fn render_box_show(
    out: &mut impl std::io::Write,
    shown: &minimald_rpc::ShowBoxResponse,
    provider: &str,
    host: &str,
) -> std::io::Result<()> {
    render_box_show_with(out, shown, &ShowDetails::default(), provider, host, None)
}

#[cfg(test)]
/// [`render_box_show`] with the `details` read beside the record, and the
/// project root under `home` written from `~` (gominimal/minimal#3937), in
/// plain words.
pub(crate) fn render_box_show_with(
    out: &mut impl std::io::Write,
    shown: &minimald_rpc::ShowBoxResponse,
    details: &ShowDetails,
    provider: &str,
    host: &str,
    home: Option<&camino::Utf8Path>,
) -> std::io::Result<()> {
    render_box_show_in(
        out,
        shown,
        details,
        provider,
        host,
        home,
        crate::human_output::Style::plain(),
    )
}

/// The state line of `min box show` (gominimal/minimal#4006): `running`,
/// `exited with code 3`, `exited with code 129 (hangup)`, `stopped
/// (terminated)`, `timed out` or `ran out of memory`, with the colour
/// [`super::list::box_state_words`] gives the same state.
pub(crate) fn box_state_sentence(record: &minimald_rpc::BoxListingEntry) -> String {
    let short = super::list::box_state_words(record).words;
    match (record.state.as_str(), record.reason.as_deref()) {
        ("exited", Some("timeout")) => "timed out".to_owned(),
        ("exited", Some("oom")) => "ran out of memory".to_owned(),
        ("exited", _) => match short.strip_prefix("exited ") {
            Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => {
                format!("exited with code {rest}")
            }
            _ => short,
        },
        _ => short,
    }
}

/// When a box was created, as `min box show` prints it: `Dec 9 10:11` in
/// local time, with the year when it is not this year's.
pub(crate) fn created_words(at: chrono::DateTime<chrono::Utc>) -> String {
    let local = at.with_timezone(&chrono::Local);
    if chrono::Datelike::year(&local) == chrono::Datelike::year(&chrono::Local::now()) {
        local.format("%b %-d %H:%M").to_string()
    } else {
        local.format("%b %-d %Y %H:%M").to_string()
    }
}

/// [`render_box_show_with`] in `style` (gominimal/minimal#4006): the box's
/// name in bold with its type and state, the state green running, red for
/// a failure and dim otherwise, then aligned `Project`, `Created`, `Disk`,
/// `Network` and `ID` lines, and the commands that read the box next. A
/// line the record has no value for is left out. A parent, ports, a
/// terminal title, live execs and build boxes print when the box has them.
pub(crate) fn render_box_show_in(
    out: &mut impl std::io::Write,
    shown: &minimald_rpc::ShowBoxResponse,
    details: &ShowDetails,
    _provider: &str,
    _host: &str,
    home: Option<&camino::Utf8Path>,
    style: crate::human_output::Style,
) -> std::io::Result<()> {
    let record = &shown.record;
    let printable = |value: &str| crate::cmd::box_audit::printable(value).into_owned();
    let address = record
        .name
        .as_deref()
        .map_or_else(|| record.box_id.to_string(), printable);
    let state = super::list::box_state_words(record);
    let mut first = style.bold(&address);
    let sentence = style.tone(state.tone, &box_state_sentence(record));
    match record.box_type.as_deref() {
        Some(box_type) => first.push_str(&format!("  {} · {sentence}", printable(box_type))),
        None => first.push_str(&format!("  {sentence}")),
    }
    writeln!(out, "{first}")?;

    // `ux-proj  ~/ux-proj  (entry fail)`, the root dim.
    let project = {
        let name = record.project_name.as_deref().map(printable);
        let root = record.project_root.as_ref().map(|root| {
            printable(&crate::cmd::list::display_with_home_tilde(
                camino::Utf8Path::new(&root.to_string()),
                home,
            ))
        });
        let mut words: Vec<String> = name.into_iter().collect();
        words.extend(root.map(|root| style.dim(&root)));
        if let Some(entry) = record.entry.as_deref() {
            words.push(format!("(entry {})", printable(entry)));
        }
        (!words.is_empty()).then(|| words.join("  "))
    };
    let ended = matches!(record.state.as_str(), "stopped" | "exited");
    let network = super::list::network_words(record);
    let ports = ports_line(details);
    let lines = [
        ("Project", project),
        ("Created", box_created(record.box_id).map(created_words)),
        // BCLI-006: the disk a reap of the box frees. The daemon gives it
        // only for a stopped or exited box.
        (
            "Disk",
            ended.then_some(shown.disk_bytes).flatten().map(format_disk),
        ),
        ("Network", (!network.is_empty()).then_some(network)),
        (
            "Ports",
            (ports != NO_VALUE && ports != "none").then_some(ports),
        ),
        ("Parent", record.parent.map(|parent| parent.to_string())),
        // A program in the box sets the title, so its control characters
        // are escaped before they reach this terminal.
        ("Title", record.title.as_deref().map(printable)),
        // #3936: a box that a release before 0.8 created has no stored
        // spec, and the line says why.
        (
            "Spec",
            shown.created_before_0_8.then(|| SPEC_NOT_STORED.to_owned()),
        ),
        // BCLI-003: whether a person wrote the name or Minimal derived it,
        // and the identity the box runs under (BOX-140).
        (
            "Name",
            record
                .name
                .is_some()
                .then(|| record.name_origin.to_string()),
        ),
        ("Identity", Some(identity_word(&shown.identity).to_owned())),
        ("ID", Some(record.box_id.to_string())),
    ];
    let width = lines
        .iter()
        .filter(|(_, value)| value.is_some())
        .map(|(label, _)| label.len())
        .max()
        .unwrap_or(0);
    writeln!(out)?;
    for (label, value) in lines {
        if let Some(value) = value {
            writeln!(out, "  {label:<width$}  {value}")?;
        }
    }
    // BCLI-067: one row for each live exec, with its id, whether it holds a
    // terminal, and its command.
    if !shown.live_execs.is_empty() {
        writeln!(out)?;
        writeln!(out, "  Live execs")?;
        for exec in &shown.live_execs {
            let mode = exec_mode_word(&exec.mode);
            let command: Vec<String> = exec.argv.iter().map(|word| shell_word(word)).collect();
            writeln!(out, "    {}  {mode:<8}  {}", exec.id, command.join(" "))?;
        }
    }
    if !record.build_boxes.is_empty() {
        writeln!(out)?;
        write_build_boxes(out, &record.build_boxes)?;
    }
    // What to read next: a terminal for a running box that has one, its
    // output otherwise, and the spec it runs with when the host stores it.
    // Each names the box by its id where the name could reach another box,
    // or an entry for `min box spec`.
    let id = record.box_id.to_string();
    let named = if details.name_shared { &id } else { &address };
    let mut next: Vec<(String, &str)> = Vec::new();
    if record.state == "running" && record.pty_enabled {
        next.push((format!("min box attach {named}"), "open a terminal in it"));
    } else {
        next.push((format!("min box logs {named}"), "what it printed"));
    }
    if !shown.created_before_0_8 && details.spec_stored != Some(false) {
        let spec = if details.entry_named_alike {
            &id
        } else {
            named
        };
        next.push((
            format!("min box spec {spec}"),
            if ended {
                "the settings it ran with"
            } else {
                "the settings it runs with"
            },
        ));
    }
    let command_width = next
        .iter()
        .map(|(command, _)| command.chars().count())
        .max()
        .unwrap_or(0);
    writeln!(out)?;
    for (command, does) in next {
        writeln!(out, "  → {command:<command_width$}    {}", style.dim(does))?;
    }
    Ok(())
}

/// What the signal numbered `signal` means, in a word, for the signals
/// that end a box most often. These numbers are the same on Linux and
/// macOS.
pub(crate) fn signal_word(signal: u8) -> Option<&'static str> {
    Some(match signal {
        1 => "hangup",
        2 => "interrupted",
        3 => "quit",
        6 => "aborted",
        9 => "killed",
        13 => "broken pipe",
        15 => "terminated",
        _ => return None,
    })
}

/// The `Ports` line of `min box show`: each declared port, then each port
/// published at runtime, or `none`. `-` when the host gave neither. When
/// one read failed, the line says which after the ports the other gave.
fn ports_line(details: &ShowDetails) -> String {
    let mut line = match &details.ports {
        // No port is known, and a read that failed may hold some, so the
        // line cannot say the box has none. The notes below say which read
        // failed: both, when neither worked.
        None => NO_VALUE.to_string(),
        Some(ports) if ports.is_empty() && details.declared_unread => NO_VALUE.to_string(),
        Some(ports) if ports.is_empty() => "none".to_string(),
        Some(ports) => ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    };
    if details.declared_unread {
        line.push_str(" (the declared ports could not be read)");
    }
    if details.runtime_unread {
        line.push_str(" (the ports published at runtime could not be read)");
    }
    line
}

/// What one build box may reach, in a person's words (NET-171).
fn build_box_reach(build: &minimald_rpc::RunningBuildBox) -> String {
    if build.no_network {
        return "no network".to_string();
    }
    // A build with no grant yet, or none to get, is on this box's rules.
    if !build.granted {
        return "no grant, this box's rules".to_string();
    }
    let Some(egress) = &build.egress else {
        return "any destination".to_string();
    };
    let internet = egress
        .allow_subnets
        .as_ref()
        .is_some_and(|subnets| subnets.iter().any(|subnet| subnet == "0.0.0.0/0"));
    // A literal address the grant holds is one of its hosts too.
    let mut hosts = egress.allow_dns_hosts.clone().unwrap_or_default();
    hosts.extend(egress.allow_subnets.iter().flatten().filter_map(|subnet| {
        subnet
            .strip_suffix("/32")
            .or_else(|| subnet.strip_suffix("/128"))
            .map(ToString::to_string)
    }));
    if internet {
        "the public internet".to_string()
    } else if hosts.is_empty() {
        "no destination".to_string()
    } else {
        hosts.join(", ")
    }
}

/// Writes the block of the build boxes running for a box, and nothing when
/// none runs (NET-171). Their reach is theirs: the box's own rules do not
/// change.
pub(crate) fn write_build_boxes(
    out: &mut impl std::io::Write,
    builds: &[minimald_rpc::RunningBuildBox],
) -> std::io::Result<()> {
    if builds.is_empty() {
        return Ok(());
    }
    writeln!(out, "build boxes (their own reach, not this box's)")?;
    for build in builds {
        writeln!(out, "  {}: {}", build.package, build_box_reach(build))?;
    }
    Ok(())
}

/// `word` as a shell reads it back as one word: as it is when it holds only
/// safe characters, in single quotes when its other characters print, and
/// in `$'...'` with escapes when it holds a control character. So a newline
/// or a terminal escape in an exec's argv never breaks the row or reaches
/// the terminal raw.
pub(crate) fn shell_word(word: &str) -> String {
    let safe = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%".contains(c));
    if safe {
        return word.to_owned();
    }
    if !word.chars().any(char::is_control) {
        return format!("'{}'", word.replace('\'', r"'\''"));
    }
    let mut quoted = String::from("$'");
    for c in word.chars() {
        match c {
            '\\' => quoted.push_str(r"\\"),
            '\'' => quoted.push_str(r"\'"),
            '\n' => quoted.push_str(r"\n"),
            '\t' => quoted.push_str(r"\t"),
            '\r' => quoted.push_str(r"\r"),
            c if c.is_control() => {
                let code = u32::from(c);
                if code <= 0xff {
                    quoted.push_str(&format!(r"\x{code:02x}"));
                } else {
                    quoted.push_str(&format!(r"\u{code:04x}"));
                }
            }
            c => quoted.push(c),
        }
    }
    quoted.push('\'');
    quoted
}

/// Formats a disk figure in bytes in the largest binary unit that keeps it
/// at 1 or more, with one decimal above bytes: `512 B`, `4.0 KiB`,
/// `1.5 GiB`.
pub(crate) fn format_disk(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = UNITS[0];
    for next in &UNITS[1..] {
        // Pick the unit from the value as it prints, rounded to one
        // decimal, so 1048575 bytes prints `1.0 MiB`, not `1024.0 KiB`.
        if (value * 10.0).round() / 10.0 < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    format!("{value:.1} {unit}")
}

#[cfg(test)]
mod build_box_tests {
    use super::*;

    /// NET-171: the block says what each build box may reach, and that it
    /// is the build box's reach. No build box, no block.
    #[test]
    fn policy_shows_build_box_egress() {
        let declared = boxes::EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(vec!["storage.googleapis.com".to_string()]),
            allow_protocols: None,
            deny_subnets: None,
        };
        let internet = boxes::EgressPolicy {
            allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            allow_dns_hosts: Some(Vec::new()),
            allow_protocols: None,
            deny_subnets: None,
        };
        let nothing = boxes::EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(Vec::new()),
            allow_protocols: None,
            deny_subnets: None,
        };
        let running = |package: &str, egress, granted| minimald_rpc::RunningBuildBox {
            package: package.to_string(),
            egress,
            granted,
            no_network: false,
        };
        let ended = minimald_rpc::RunningBuildBox {
            no_network: true,
            ..running("fetched", Some(nothing.clone()), true)
        };
        let mut out = Vec::new();
        write_build_boxes(
            &mut out,
            &[
                running("bucket", Some(declared), true),
                running("tooling", Some(internet), true),
                running("mine", None, false),
                running("unlisted", Some(nothing), true),
                ended,
            ],
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "build boxes (their own reach, not this box's)\n  \
             bucket: storage.googleapis.com\n  \
             tooling: the public internet\n  \
             mine: no grant, this box's rules\n  \
             unlisted: no destination\n  \
             fetched: no network\n"
        );

        let mut none = Vec::new();
        write_build_boxes(&mut none, &[]).unwrap();
        assert!(none.is_empty());
    }

    /// gominimal/minimal#3937: `min box show` names the box's address,
    /// egress and ports, and whether its spec is stored, and its Project line
    /// reads as the listing's.
    /// Whether a line of `text` holds the words of `line`, whatever the
    /// spaces between them.
    fn has_words(text: &str, line: &str) -> bool {
        let words: Vec<&str> = line.split_whitespace().collect();
        text.lines()
            .any(|candidate| candidate.split_whitespace().collect::<Vec<_>>() == words)
    }

    #[test]
    fn box_show_names_address_egress_ports_and_spec() {
        let mut record: minimald_rpc::BoxListingEntry =
            serde_json_lenient::from_value(serde_json_lenient::json!({
                "box_id": "0199e0a0-0000-7000-8000-000000000001",
                "name": "web",
                "box_type": "session",
                "state": "running",
                "project_root": "/home/dev/src/webapp",
                "project_name": "webapp",
            }))
            .expect("a listing entry");
        record.network = Some(minimald_rpc::BoxNetworkFacts {
            loopback_address: Some(std::net::Ipv4Addr::new(127, 0, 64, 2)),
            egress_posture: Some(minimald_rpc::EgressPosture::DeclaredRules),
            at_fallback: Some(false),
        });
        let active = chrono::DateTime::parse_from_rfc3339("2026-12-02T21:30:05Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        record.last_activity = Some(active);
        record.title = Some("vim notes.md".to_string());
        let created = box_created(record.box_id).expect("a UUIDv7 id");
        let shown: minimald_rpc::ShowBoxResponse = serde_json_lenient::from_value(
            serde_json_lenient::json!({ "record": record, "identity": { "kind": "none" } }),
        )
        .expect("a show reply");
        let port = |host: &str, box_port, runtime| ShownPort {
            proto: "tcp".to_string(),
            host: host.to_string(),
            box_port,
            runtime,
        };
        let details = ShowDetails {
            ports: Some(vec![
                port(":3000", 3000, false),
                port("127.0.64.2:8080", 8080, true),
            ]),
            declared_unread: false,
            runtime_unread: false,
            spec_stored: Some(true),
            ..ShowDetails::default()
        };
        let render = |details: &ShowDetails| {
            let mut out = Vec::new();
            render_box_show_with(
                &mut out,
                &shown,
                details,
                "local",
                "local0",
                Some(camino::Utf8Path::new("/home/dev")),
            )
            .unwrap();
            String::from_utf8(out).unwrap()
        };
        let text = render(&details);
        // gominimal/minimal#4006: the aligned lines of the proposal. The
        // address and the last activity are `min box list -o wide`'s.
        let _ = active;
        for line in [
            "Project webapp ~/src/webapp".to_string(),
            format!("Created {}", created_words(created)),
            "Title vim notes.md".to_string(),
            // An address of its own with no enforcement reported: own IP,
            // even though the address is no fallback.
            "Network own IP · allow list".to_string(),
            "Ports tcp :3000 → :3000, tcp 127.0.64.2:8080 → :8080 (runtime)".to_string(),
            "→ min box spec web the settings it runs with".to_string(),
        ] {
            assert!(has_words(&text, &line), "{line:?} in:\n{text}");
        }
        // A name that could reach another box, or an entry for
        // `min box spec`, gives way to the id in the commands.
        let id = shown.record.box_id.to_string();
        let text = render(&ShowDetails {
            entry_named_alike: true,
            ..details.clone()
        });
        let commands = |text: &str| -> Vec<String> {
            text.lines()
                .filter_map(|line| line.trim_start().strip_prefix("→ "))
                .map(|line| {
                    line.split_whitespace()
                        .take(4)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect()
        };
        assert!(
            commands(&text).contains(&format!("min box spec {id}")),
            "{text}"
        );
        assert!(
            !commands(&text).contains(&"min box spec web".to_owned()),
            "{text}"
        );
        let text = render(&ShowDetails {
            name_shared: true,
            ..details.clone()
        });
        let named = commands(&text);
        assert!(!named.is_empty(), "{text}");
        for command in named {
            assert!(command.ends_with(&id), "{command} in:\n{text}");
        }
        // A box with no ports has no Ports line, and one whose spec the
        // host does not store names no `min box spec`.
        let text = render(&ShowDetails {
            ports: Some(Vec::new()),
            declared_unread: false,
            runtime_unread: false,
            spec_stored: Some(false),
            ..ShowDetails::default()
        });
        assert!(!text.contains("Ports"), "{text}");
        assert!(!text.contains("min box spec"), "{text}");
        // One whose runtime ports could not be read says so after the
        // declared ones.
        let text = render(&ShowDetails {
            ports: Some(vec![port(":3000", 3000, false)]),
            declared_unread: false,
            runtime_unread: true,
            spec_stored: None,
            ..ShowDetails::default()
        });
        assert!(
            has_words(
                &text,
                "Ports tcp :3000 → :3000 (the ports published at runtime could not be read)"
            ),
            "{text}"
        );
        // A failed policy read keeps the runtime ports and says which read
        // failed, in the text and in the document.
        let declared_failed = ShowDetails {
            ports: Some(vec![port("127.0.64.2:8080", 8080, true)]),
            declared_unread: true,
            runtime_unread: false,
            spec_stored: Some(true),
            ..ShowDetails::default()
        };
        let text = render(&declared_failed);
        assert!(
            has_words(
                &text,
                "Ports tcp 127.0.64.2:8080 → :8080 (runtime) (the declared ports could not be read)"
            ),
            "{text}"
        );
        let doc = serde_json_lenient::to_value(shown_box_doc_with(
            &shown,
            &declared_failed,
            "local",
            "local0",
        ))
        .unwrap();
        assert_eq!(doc["ports"][0]["host"], "127.0.64.2:8080");
        assert_eq!(doc["declared_ports_unread"], true);
        assert_eq!(doc["runtime_ports_unread"], false);
        // gominimal/minimal#4006: with neither read, nothing is known, so
        // the line is left out.
        assert!(!render(&ShowDetails::default()).contains("Ports"));
        // Both reads failed: the line keeps both notes after `-`.
        let both_failed = ShowDetails {
            ports: None,
            declared_unread: true,
            runtime_unread: true,
            spec_stored: Some(true),
            ..ShowDetails::default()
        };
        assert!(
            has_words(
                &render(&both_failed),
                "Ports - (the declared ports could not be read) (the ports published at \
                 runtime could not be read)"
            ),
            "{}",
            render(&both_failed)
        );
        // With the declared read failed and no runtime port, the box may
        // still declare ports, so the line does not say `none`.
        let nothing_known = ShowDetails {
            ports: Some(Vec::new()),
            declared_unread: true,
            runtime_unread: false,
            spec_stored: Some(true),
            ..ShowDetails::default()
        };
        assert!(
            has_words(
                &render(&nothing_known),
                "Ports - (the declared ports could not be read)"
            ),
            "{}",
            render(&nothing_known)
        );

        // The document carries the same facts.
        let doc =
            serde_json_lenient::to_value(shown_box_doc_with(&shown, &details, "local", "local0"))
                .unwrap();
        assert_eq!(doc["loopback_address"], "127.0.64.2");
        assert_eq!(doc["spec_stored"], true);
        assert_eq!(doc["ports"][1]["host"], "127.0.64.2:8080");
        assert_eq!(doc["ports"][1]["runtime"], true);
        assert_eq!(
            doc["created"],
            created.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        );
        assert_eq!(doc["last_activity"], "2026-12-02T21:30:05Z");
        assert_eq!(doc["title"], "vim notes.md");
        // A UUIDv7 id holds its creation time: 0x0199e0a00000 ms.
        assert_eq!(created.timestamp_millis(), 0x0199_e0a0_0000);

        // A program in the box sets the title, so the text escapes its
        // control characters: no escape sequence reaches the terminal.
        let mut hostile = shown.clone();
        hostile.record.title = Some("vim\u{1b}[2J\u{1b}]0;owned\u{7}".to_string());
        let mut out = Vec::new();
        render_box_show_with(&mut out, &hostile, &details, "local", "local0", None).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(
            text.contains("Title") && text.contains("vim\\u{1b}[2J"),
            "{text}"
        );
        // N187: a tab in the title prints as its escape, not as a tab.
        let mut tabbed = shown.clone();
        tabbed.record.title = Some("make\tbuild".to_string());
        let mut out = Vec::new();
        render_box_show_with(&mut out, &tabbed, &details, "local", "local0", None).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("make\\tbuild"), "{text:?}");
    }
}

#[cfg(test)]
mod shell_word_tests {
    use super::shell_word;

    #[test]
    fn box_show_exec_command_escapes_control_characters() {
        assert_eq!(shell_word("ls"), "ls");
        assert_eq!(shell_word("a b"), "'a b'");
        assert_eq!(shell_word("it's"), r"'it'\''s'");
        assert_eq!(shell_word("a\nb"), r"$'a\nb'");
        assert_eq!(shell_word("\u{1b}[2J"), r"$'\x1b[2J'");
        assert_eq!(shell_word("x\\'\u{7f}"), r"$'x\\\'\x7f'");
    }
}

#[cfg(test)]
mod ending_tests {
    use super::super::list::box_state_words;
    use super::box_state_sentence;
    use crate::human_output::Tone;

    fn record(
        state: &str,
        reason: Option<&str>,
        exit_code: Option<i32>,
        signal: Option<i32>,
    ) -> minimald_rpc::BoxListingEntry {
        minimald_rpc::BoxListingEntry {
            box_id: boxes::SessionId::parse_str("0199e0a0-0000-7000-8000-000000000001").unwrap(),
            name: None,
            box_type: None,
            type_root: None,
            parent: None,
            project_root: None,
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::default(),
            state: state.to_owned(),
            reason: reason.map(str::to_owned),
            exit_code,
            signal,
            pty_enabled: false,
            lifetime: None,
            build_boxes: Vec::new(),
            network: None,
            host_ip_enforcement: None,
            title: None,
            last_activity: None,
        }
    }

    /// N140 (gominimal/minimal#4006): an exit code above 128 names the
    /// signal it stands for, so 129 is a hangup, 137 killed and 143
    /// terminated, and a plain exit says only its code. The list's STATE
    /// cell and `min box show`'s state line say the same ending.
    #[test]
    fn box_state_names_the_signal_behind_an_exit_code() {
        let cases = [
            (
                record("running", None, None, None),
                "running",
                "running",
                Tone::Good,
            ),
            (
                record("exited", Some("exit"), Some(0), None),
                "exited 0",
                "exited with code 0",
                Tone::Dim,
            ),
            (
                record("exited", Some("exit"), Some(3), None),
                "exited 3",
                "exited with code 3",
                Tone::Bad,
            ),
            (
                record("exited", Some("exit"), Some(129), None),
                "exited 129 (hangup)",
                "exited with code 129 (hangup)",
                Tone::Bad,
            ),
            (
                record("exited", Some("exit"), Some(143), None),
                "exited 143 (terminated)",
                "exited with code 143 (terminated)",
                Tone::Bad,
            ),
            (
                record("stopped", Some("stopped"), None, Some(9)),
                "stopped (killed)",
                "stopped (killed)",
                Tone::Dim,
            ),
            (
                record("stopped", Some("stopped"), Some(129), None),
                "stopped (hangup)",
                "stopped (hangup)",
                Tone::Dim,
            ),
            (
                record("exited", Some("oom"), Some(137), None),
                "exited (out of memory)",
                "ran out of memory",
                Tone::Bad,
            ),
            (
                record("exited", Some("timeout"), Some(124), None),
                "exited (timeout)",
                "timed out",
                Tone::Bad,
            ),
            (
                record("stopped", None, None, None),
                "stopped",
                "stopped",
                Tone::Dim,
            ),
        ];
        for (record, cell, sentence, tone) in cases {
            let words = box_state_words(&record);
            assert_eq!(words.words, cell);
            assert_eq!(words.tone, tone, "{cell}");
            assert_eq!(words.running, record.state == "running", "{cell}");
            assert_eq!(box_state_sentence(&record), sentence);
        }
    }
}
