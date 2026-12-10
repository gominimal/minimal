//! `min box list`: the box records the daemon of each local host keeps for
//! the current project, or for every project with `--all`, in any state
//! (BOX-158, rendered as BCLI-001 and BCLI-051 pull it forward into the
//! first slice). `--type` and `--parent` keep only the matching boxes
//! (BCLI-026).

use super::*;

/// The `schema` every `min box list -o json` object carries (BCLI-001).
pub(crate) const BOX_SCHEMA: &str = "min/v1/box";

/// One box record with the provider and host it came from. The daemon
/// knows only its own boxes, so the client attributes each record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListedBox {
    /// The provider that serves the box's host.
    pub provider: String,
    /// The host the box runs on.
    pub host: String,
    /// The record that host's daemon returned.
    pub record: minimald_rpc::BoxListingEntry,
}

/// Lists the boxes of the current project with their state, one row for
/// each box on each local host. With `--all`, lists every box.
pub async fn cmd_box_list(global: &GlobalArgs, args: BoxListArgs) -> Result<(), anyhow::Error> {
    let scope = if args.all {
        None
    } else {
        let cwd = crate::attach::cwd_host_path(global)?;
        Some(box_list_scope(cwd.as_ref())?)
    };
    ensure_daemon(global)?;
    let scoped = scope.is_some();
    let hosts = crate::cmd::list::local_hosts(global)?;
    // BCLI-026: `--parent` names a box as every box verb does, so it
    // resolves over the same hosts before the listing reads them.
    let parent = resolve_list_parent(hosts.clone(), args.parent.as_deref(), "box list").await?;
    let listed = listed_boxes_on_hosts(hosts, scope, &mut std::io::stderr()).await?;
    let filter = BoxListFilter {
        box_type: args.box_type.as_deref(),
        parent,
    };
    // The filter keeps rows, so a running build box matches as a row of
    // its own (BCLI-026, NET-171).
    let rows = filter.rows(&listed);
    tracing::info!(verb = "box list", outcome = "ok", boxes = rows.len());
    let mut out = std::io::stdout().lock();
    match args.output() {
        Some(BoxListOutputFormat::Json) => render_box_rows_json(&mut out, &rows)?,
        _ if rows.is_empty() && filter.is_set() => {
            writeln!(out, "{}", filtered_empty_line(&args, scoped))?;
        }
        _ => render_box_rows(
            &mut out,
            &rows,
            scoped,
            BoxListView::of(args.output()),
            home().as_deref(),
        )?,
    }
    Ok(())
}

/// The boxes `hosts` hold in `scope`, every project's when it is `None`,
/// each with its provider and host. A stopped host gives its persisted
/// boxes to a listing of every project (NET-152). A host other than the
/// selected one that does not answer is left out, with a line on `err`
/// saying so. A failure of the selected host fails the listing.
pub(crate) async fn listed_boxes_on_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    scope: Option<paths::HostAbsPath>,
    err: &mut impl std::io::Write,
) -> Result<Vec<ListedBox>, anyhow::Error> {
    let mut listed = Vec::new();
    for host in hosts {
        match list_host_boxes(&host, scope.clone()).await {
            Ok(records) => listed.extend(records.into_iter().map(|record| ListedBox {
                provider: host.provider.to_string(),
                host: host.host.clone(),
                record,
            })),
            Err(HostRead::Selected(error)) => {
                tracing::info!(verb = "box list", outcome = "error", host = %host.host, "{error:#}");
                return Err(error);
            }
            Err(HostRead::Unreachable(error)) => {
                tracing::info!(
                    verb = "box list",
                    outcome = "host unreachable",
                    host = %host.host,
                    "{error:#}"
                );
                // The note is advisory, so a closed stderr does not fail
                // the listing.
                let _ = writeln!(err, "{}", unreachable_host_line(&host.host));
            }
        }
    }
    Ok(listed)
}

/// One row of a listing: a box record, or a running build box that the
/// record of its requesting box carries (NET-171).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoxRow<'a> {
    /// The box the record describes.
    Record(&'a ListedBox),
    /// A running build box of the record's box.
    Build(&'a ListedBox, &'a minimald_rpc::RunningBuildBox),
}

impl BoxRow<'_> {
    /// The Box Type the row prints.
    pub(crate) fn box_type(&self) -> Option<&str> {
        match self {
            Self::Record(listed) => listed.record.box_type.as_deref(),
            Self::Build(..) => Some(boxes::BUILD_BOX_TYPE),
        }
    }

    /// The parent the row prints: a build box's parent is its requesting box.
    pub(crate) fn parent(&self) -> Option<boxes::SessionId> {
        match self {
            Self::Record(listed) => listed.record.parent,
            Self::Build(listed, _) => Some(listed.record.box_id),
        }
    }
}

/// Every row of `listed`, in order: each record, then its build boxes.
pub(crate) fn box_rows(listed: &[ListedBox]) -> Vec<BoxRow<'_>> {
    listed
        .iter()
        .flat_map(|listed| {
            std::iter::once(BoxRow::Record(listed)).chain(
                listed
                    .record
                    .build_boxes
                    .iter()
                    .map(move |build| BoxRow::Build(listed, build)),
            )
        })
        .collect()
}

/// What `--type` and `--parent` keep of a listing (BCLI-026).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BoxListFilter<'a> {
    /// Keep only the boxes of this type.
    pub box_type: Option<&'a str>,
    /// Keep only the children of this box.
    pub parent: Option<boxes::SessionId>,
}

impl BoxListFilter<'_> {
    /// Whether either flag is set.
    pub(crate) fn is_set(&self) -> bool {
        self.box_type.is_some() || self.parent.is_some()
    }

    /// Whether `row` matches every set flag.
    pub(crate) fn keeps(&self, row: &BoxRow<'_>) -> bool {
        self.box_type
            .is_none_or(|box_type| row.box_type() == Some(box_type))
            && self
                .parent
                .is_none_or(|parent| row.parent() == Some(parent))
    }

    /// The rows of `listed` that match every set flag, in order. A build
    /// box matches on its own type and its requesting box.
    pub(crate) fn rows<'a>(&self, listed: &'a [ListedBox]) -> Vec<BoxRow<'a>> {
        box_rows(listed)
            .into_iter()
            .filter(|row| self.keeps(row))
            .collect()
    }

    /// The records of `listed` whose own row matches every set flag, in
    /// order. A kept record keeps its build boxes, as `min task list`
    /// prints them.
    pub(crate) fn apply(&self, listed: Vec<ListedBox>) -> Vec<ListedBox> {
        listed
            .into_iter()
            .filter(|listed| self.keeps(&BoxRow::Record(listed)))
            .collect()
    }
}

/// Resolves the `--parent` of a listing over `hosts` to the box id, as
/// every box verb resolves a box. `min box list`, `min session list` and
/// `min task list` share it (BCLI-026, BCLI-030).
pub(crate) async fn resolve_list_parent(
    hosts: Vec<crate::cmd::list::LocalHost>,
    parent: Option<&str>,
    verb: &'static str,
) -> Result<Option<boxes::SessionId>, anyhow::Error> {
    match parent {
        Some(address) => Ok(Some(
            resolve_box_on_hosts(hosts, address, verb).await?.box_id,
        )),
        None => Ok(None),
    }
}

/// The line the table form prints when `--type` or `--parent` keeps no box.
fn filtered_empty_line(args: &BoxListArgs, scoped: bool) -> String {
    no_match_line(
        "box",
        args.box_type.as_deref(),
        args.parent.as_deref(),
        scoped,
    )
}

/// The line a table listing prints when its `--type` or `--parent` keeps
/// no `noun`: `box` for `min box list`, `session box` or `task box` for
/// the type nouns.
pub(crate) fn no_match_line(
    noun: &str,
    box_type: Option<&str>,
    parent: Option<&str>,
    scoped: bool,
) -> String {
    let flags: Vec<String> = box_type
        .iter()
        .map(|box_type| format!("--type {box_type}"))
        .chain(parent.iter().map(|parent| format!("--parent {parent}")))
        .collect();
    let flags = flags.join(" ");
    if scoped {
        format!("No {noun} of this project matches {flags}.")
    } else {
        format!("No {noun} on this machine matches {flags}.")
    }
}

/// The stderr line for a host whose boxes the listing could not read.
pub(crate) fn unreachable_host_line(host: &str) -> String {
    format!("Could not reach host {host}; its boxes are not listed.")
}

/// Why one host gave no records.
enum HostRead {
    /// The selected host failed. [`ensure_daemon`] started it, so the
    /// command fails as it does with one host.
    Selected(anyhow::Error),
    /// Another host did not answer. The listing goes on without it.
    Unreachable(anyhow::Error),
}

/// The records of one host. A host that is not running holds no live
/// daemon to ask, so it gives none.
async fn list_host_boxes(
    host: &crate::cmd::list::LocalHost,
    scope: Option<paths::HostAbsPath>,
) -> Result<Vec<minimald_rpc::BoxListingEntry>, HostRead> {
    if host.selected {
        list_selected_host(&host.sock, scope)
            .await
            .map_err(HostRead::Selected)
    } else {
        list_other_host(&host.sock, scope)
            .await
            .map_err(HostRead::Unreachable)
    }
}

/// The records of the selected host, gated as `min ls` gates its selected
/// VM: connect with the retry window, then assert the daemon's build.
async fn list_selected_host(
    sock: &std::path::Path,
    scope: Option<paths::HostAbsPath>,
) -> Result<Vec<minimald_rpc::BoxListingEntry>, anyhow::Error> {
    let mut client = client::Client::connect(sock)
        .await
        .with_context(|| format!("Failed to connect to the daemon at {}", sock.display()))?;
    client::ensure_version_match(&mut client).await?;
    list_box_records(&mut client, scope).await
}

/// The records of a host this process did not start, probed ungated as
/// `min ls` probes its other VMs. A host that is not running gives the
/// boxes its persisted records hold, each `stopped`, to a listing of every
/// project (NET-152, Karl's ruling B on gominimal/minimal#3937). A listing
/// scoped to one project gets none of them: the persisted records hold no
/// project root to match.
async fn list_other_host(
    sock: &std::path::Path,
    scope: Option<paths::HostAbsPath>,
) -> Result<Vec<minimald_rpc::BoxListingEntry>, anyhow::Error> {
    #[expect(
        clippy::map_err_ignore,
        reason = "the elapsed marker carries nothing the message lacks"
    )]
    let read = tokio::time::timeout(client::PROBE_TIMEOUT, async {
        let mut client = match client::Client::probe(sock).await {
            Ok(client) => client,
            Err(client::ProbeRefusal::NotRunning) => {
                return Ok(match scope {
                    None => stopped_host_boxes(sock),
                    Some(_) => Vec::new(),
                });
            }
            Err(client::ProbeRefusal::Unreachable(e)) => return Err(e),
        };
        list_box_records(&mut client, scope).await
    })
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "daemon at {} did not answer within {:?}",
            sock.display(),
            client::PROBE_TIMEOUT
        )
    });
    read.and_then(|records| records)
}

/// The boxes a stopped host's persisted records hold (NET-152), read from
/// the state dir beside its socket: one `stopped` entry per box, with its
/// name and id and nothing a daemon would have reported. A native host
/// keeps no such records, so it gives none.
pub(crate) fn stopped_host_boxes(sock: &std::path::Path) -> Vec<minimald_rpc::BoxListingEntry> {
    let held = sock
        .parent()
        .map(minvmd::box_registry::persisted_box_names)
        .unwrap_or_default();
    tracing::debug!(
        sock = %sock.display(),
        boxes = held.len(),
        "read a stopped host's persisted box records"
    );
    held.into_iter()
        .map(|held| minimald_rpc::BoxListingEntry {
            box_id: held.id,
            name: held.name,
            box_type: None,
            type_root: None,
            parent: None,
            project_root: None,
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::default(),
            state: "stopped".to_string(),
            reason: None,
            exit_code: None,
            signal: None,
            pty_enabled: false,
            lifetime: None,
            build_boxes: Vec::new(),
            network: None,
            host_ip_enforcement: None,
            title: None,
            last_activity: None,
        })
        .collect()
}

/// The project root that a scoped listing sends for `dir`: the root a
/// create from `dir` stamps on its box, as `activation_project_root` resolves
/// it, so the listing finds the boxes this project created.
pub(crate) fn box_list_scope(dir: &camino::Utf8Path) -> Result<paths::HostAbsPath, anyhow::Error> {
    let root = resolve_upload_root(dir)?;
    paths::HostAbsPath::try_new(root).context("Invalid project root")
}

/// [`box_list_scope`], for a command that names its box and reads the
/// project here only to compare it with the box's (BOX-199). It prints
/// nothing: the file here is not the box's file, so its hints are not for
/// this command (#3939).
pub(crate) fn box_list_scope_quiet(
    dir: &camino::Utf8Path,
) -> Result<paths::HostAbsPath, anyhow::Error> {
    let root = crate::resolve_upload_root_quiet(dir)?;
    paths::HostAbsPath::try_new(root).context("Invalid project root")
}

/// The `ListBoxes` request for a listing scoped to `project_root`, or for
/// every box on the host when it is `None`.
pub(crate) fn list_boxes_request(
    project_root: Option<paths::HostAbsPath>,
) -> minimald_rpc::ListBoxesRequest {
    minimald_rpc::ListBoxesRequest { project_root }
}

/// The box records the daemon keeps, through `ListBoxes`: those of
/// `project_root`, or every box on the host when it is `None`.
pub(crate) async fn list_box_records(
    client: &mut client::Client,
    project_root: Option<paths::HostAbsPath>,
) -> Result<Vec<minimald_rpc::BoxListingEntry>, anyhow::Error> {
    use minimald_rpc::{Errorable, ListBoxes};

    match client
        .oneshot_rpc::<ListBoxes>(list_boxes_request(project_root))
        .await
        .context("ListBoxes RPC failed")?
    {
        Errorable::Ok(listing) => Ok(listing.boxes),
        Errorable::Err { error } => bail!("{error}"),
    }
}

/// The line a scoped listing prints when the current project has no box.
pub(crate) const EMPTY_PROJECT_LIST: &str = "This project has no boxes. \
     Run `min box list --all` to list the boxes of every project.";

/// The line `min box list --all` prints when no local host has a box.
pub(crate) const EMPTY_HOST_LIST: &str = "No boxes on this machine.";

/// A value the record does not carry prints as this.
pub(crate) const NO_VALUE: &str = "-";

/// The state as BOX-011 names it, with how a `stopped` or `exited` box
/// ended: `exited (exit 0)`, `exited (timeout)`, `exited (oom, exit 137)`,
/// `stopped (signal 15)`, `stopped (exit 3)`, or `stopped` alone when no
/// exit code and no signal ended it.
pub(crate) fn box_state_label(entry: &minimald_rpc::BoxListingEntry) -> String {
    let mut ending = Vec::new();
    // The reason `stopped` repeats the state, so only the other reasons
    // print.
    if let Some(reason) = entry.reason.as_deref()
        && reason != "exit"
        && reason != entry.state
    {
        ending.push(reason.to_string());
    }
    if let Some(code) = entry.exit_code {
        ending.push(format!("exit {code}"));
    }
    if let Some(signal) = entry.signal {
        ending.push(format!("signal {signal}"));
    }
    if ending.is_empty() {
        entry.state.clone()
    } else {
        format!("{} ({})", entry.state, ending.join(", "))
    }
}

/// Writes the listing as a table: a header row, then one row for each
/// box in the order the hosts returned them. With no box, one line says
/// so: for the current project when `scoped`, else for the host.
pub(crate) fn render_box_list(
    out: &mut impl std::io::Write,
    boxes: &[ListedBox],
    scoped: bool,
    view: BoxListView,
    home: Option<&camino::Utf8Path>,
) -> std::io::Result<()> {
    render_box_rows(out, &box_rows(boxes), scoped, view, home)
}

/// The columns a table shows (gominimal/minimal#3937): the default view, or
/// the wide view that `-o wide` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoxListView {
    /// `ID TYPE NAME ENTRY STATE ADDRESS EGRESS PROJECT`.
    Default,
    /// The default columns, with `PARENT`, `PROVIDER`, `HOST` and
    /// `LAST ACTIVITY` before `PROJECT`, which stays last.
    Wide,
}

impl BoxListView {
    /// The view an `-o` value asks for. `-o json` writes no table.
    pub(crate) fn of(output: Option<BoxListOutputFormat>) -> Self {
        match output {
            Some(BoxListOutputFormat::Wide) => Self::Wide,
            _ => Self::Default,
        }
    }
}

/// The home directory a PROJECT cell abbreviates to `~`.
pub(crate) fn home() -> Option<camino::Utf8PathBuf> {
    std::env::home_dir().and_then(|home| camino::Utf8PathBuf::from_path_buf(home).ok())
}

/// The cells of one row, in the order [`BoxListView::Wide`] prints them.
struct RowCells {
    id: String,
    box_type: String,
    name: String,
    entry: String,
    state: String,
    address: String,
    egress: String,
    parent: String,
    provider: String,
    host: String,
    last_activity: String,
    project: String,
}

impl RowCells {
    fn of(row: &BoxRow<'_>, home: Option<&camino::Utf8Path>) -> Self {
        let none = || NO_VALUE.to_string();
        match *row {
            BoxRow::Record(listed) => {
                let entry = &listed.record;
                let network = entry.network.as_ref();
                Self {
                    id: entry.box_id.to_string(),
                    box_type: entry.box_type.clone().unwrap_or_else(none),
                    name: entry.name.clone().unwrap_or_else(none),
                    entry: entry.entry.clone().unwrap_or_else(none),
                    state: box_state_label(entry),
                    address: network
                        .and_then(|network| network.loopback_address)
                        .map_or_else(none, |address| address.to_string()),
                    egress: super::policy::egress_posture_cell(
                        network.and_then(|network| network.egress_posture),
                        entry.host_ip_enforcement,
                    ),
                    parent: entry.parent.map_or_else(none, |parent| parent.to_string()),
                    provider: listed.provider.clone(),
                    host: listed.host.clone(),
                    last_activity: entry.last_activity.map_or_else(none, last_activity_cell),
                    project: project_cell(entry, home),
                }
            }
            // NET-171: a build box has no record, so its row names its
            // package and its requesting box. It has no address of its own
            // to show, and its reach follows its requesting box.
            BoxRow::Build(listed, build) => Self {
                id: none(),
                box_type: boxes::BUILD_BOX_TYPE.to_string(),
                name: build.package.clone(),
                entry: none(),
                state: "running".to_string(),
                address: none(),
                egress: none(),
                parent: listed.record.box_id.to_string(),
                provider: listed.provider.clone(),
                host: listed.host.clone(),
                last_activity: none(),
                project: project_cell(&listed.record, home),
            },
        }
    }

    fn cells(&self, view: BoxListView) -> Vec<&str> {
        let mut cells = vec![
            self.id.as_str(),
            &self.box_type,
            &self.name,
            &self.entry,
            &self.state,
            &self.address,
            &self.egress,
        ];
        if view == BoxListView::Wide {
            cells.extend([
                self.parent.as_str(),
                &self.provider,
                &self.host,
                &self.last_activity,
            ]);
        }
        cells.push(&self.project);
        cells
    }
}

/// The header of a table in `view`.
fn box_list_header(view: BoxListView) -> Vec<&'static str> {
    let mut header = vec!["ID", "TYPE", "NAME", "ENTRY", "STATE", "ADDRESS", "EGRESS"];
    if view == BoxListView::Wide {
        header.extend(["PARENT", "PROVIDER", "HOST", "LAST ACTIVITY"]);
    }
    header.push("PROJECT");
    header
}

/// Writes `rows` as the table [`render_box_list`] describes, in `view`,
/// with each project root under `home` written from `~`.
pub(crate) fn render_box_rows(
    out: &mut impl std::io::Write,
    rows: &[BoxRow<'_>],
    scoped: bool,
    view: BoxListView,
    home: Option<&camino::Utf8Path>,
) -> std::io::Result<()> {
    if rows.is_empty() {
        if scoped {
            return writeln!(out, "{EMPTY_PROJECT_LIST}");
        }
        return writeln!(out, "{EMPTY_HOST_LIST}");
    }
    let header = box_list_header(view);
    let cells: Vec<RowCells> = rows.iter().map(|row| RowCells::of(row, home)).collect();
    let rows: Vec<Vec<&str>> = cells.iter().map(|row| row.cells(view)).collect();
    let mut widths: Vec<usize> = header.iter().map(|cell| cell.len()).collect();
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: &[&str]| {
        let mut text = String::new();
        for (index, (cell, width)) in cells.iter().zip(&widths).enumerate() {
            if index + 1 == cells.len() {
                text.push_str(cell);
            } else {
                text.push_str(&format!("{cell:<width$}  "));
            }
        }
        text
    };
    writeln!(out, "{}", line(&header))?;
    for row in &rows {
        writeln!(out, "{}", line(row))?;
    }
    Ok(())
}

/// The LAST ACTIVITY cell: when the box's terminal last wrote output, else
/// last read input, in local time, as `min ls` printed it.
pub(crate) fn last_activity_cell(at: chrono::DateTime<chrono::Utc>) -> String {
    at.with_timezone(&chrono::Local)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

/// The PROJECT cell of a record and of its build boxes
/// (gominimal/minimal#3937): `<project name> (<project root>)`, the root
/// written from `~` when it is under `home`. A record that keeps only one
/// of them shows that one, and a record with neither shows `-`.
pub(crate) fn project_cell(
    entry: &minimald_rpc::BoxListingEntry,
    home: Option<&camino::Utf8Path>,
) -> String {
    let root = entry.project_root.as_ref().map(|root| {
        crate::cmd::list::display_with_home_tilde(camino::Utf8Path::new(&root.to_string()), home)
    });
    match (&entry.project_name, root) {
        (Some(name), Some(root)) => format!("{name} ({root})"),
        (Some(name), None) => name.clone(),
        (None, Some(root)) => root,
        (None, None) => NO_VALUE.to_string(),
    }
}

/// One box as its `"schema": "min/v1/box"` object. A value the record
/// does not carry is `null`.
pub(crate) fn box_json(listed: &ListedBox) -> serde_json_lenient::Value {
    let entry = &listed.record;
    serde_json_lenient::json!({
        "schema": BOX_SCHEMA,
        "id": entry.box_id.to_string(),
        "name": entry.name,
        "type": entry.box_type,
        "state": entry.state,
        "provider": listed.provider,
        "host": listed.host,
        "parent": entry.parent.map(|parent| parent.to_string()),
        "project": entry.project_root.as_ref().map(|root| root.to_string()),
        "project_name": entry.project_name,
        "entry": entry.entry,
        "name_origin": entry.name_origin.as_str(),
        "reason": entry.reason,
        "exit_code": entry.exit_code,
        "signal": entry.signal,
        // gominimal/minimal#3937: the ADDRESS and EGRESS columns, under the
        // names `min ls --json` gave them. `null` where the daemon reported
        // none.
        "loopback_address": entry
            .network
            .as_ref()
            .and_then(|network| network.loopback_address)
            .map(|address| address.to_string()),
        "egress_posture": entry
            .network
            .as_ref()
            .and_then(|network| network.egress_posture)
            .and_then(|posture| serde_json_lenient::to_value(posture).ok()),
        "host_ip_enforcement": entry
            .host_ip_enforcement
            .and_then(|enforcement| serde_json_lenient::to_value(enforcement).ok()),
        // The title the box's terminal set, and its last activity in RFC
        // 3339 UTC, `null` where the host reported none.
        "title": entry.title,
        "last_activity": entry
            .last_activity
            .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
    })
}

/// Writes the listing under `-o json`: one JSON array of the box objects,
/// and nothing else, also when the listing is empty.
pub(crate) fn render_box_list_json(
    out: &mut impl std::io::Write,
    boxes: &[ListedBox],
) -> std::io::Result<()> {
    render_box_rows_json(out, &box_rows(boxes))
}

/// Writes `rows` as the JSON array [`render_box_list_json`] describes.
pub(crate) fn render_box_rows_json(
    out: &mut impl std::io::Write,
    rows: &[BoxRow<'_>],
) -> std::io::Result<()> {
    let objects: Vec<serde_json_lenient::Value> = rows
        .iter()
        .map(|row| match *row {
            BoxRow::Record(listed) => box_json(listed),
            BoxRow::Build(listed, build) => serde_json_lenient::json!({
                "schema": BOX_SCHEMA,
                "id": null,
                "name": build.package,
                "type": boxes::BUILD_BOX_TYPE,
                "state": "running",
                "provider": listed.provider,
                "host": listed.host,
                "parent": listed.record.box_id.to_string(),
                "project": listed.record.project_root.as_ref().map(|r| r.to_string()),
                "project_name": listed.record.project_name,
                // A build box is named by its package, and has no entry.
                "entry": null,
                "name_origin": null,
                "reason": null,
                "exit_code": null,
                "signal": null,
            }),
        })
        .collect();
    serde_json_lenient::to_writer_pretty(&mut *out, &objects)?;
    writeln!(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use minimald_rpc::{BoxIdentity, BoxListingEntry, ShowBoxResponse};

    /// `entry` as the native host `local0` lists it.
    /// The Created line's value `min box show` prints for the box `id`.
    fn created_cell(id: &str) -> String {
        let id = boxes::SessionId::parse_str(id).unwrap();
        last_activity_cell(super::super::show::box_created(id).expect("a UUIDv7 id"))
    }

    fn local(entry: BoxListingEntry) -> ListedBox {
        ListedBox {
            provider: "local".to_string(),
            host: "local0".to_string(),
            record: entry,
        }
    }

    /// `entry` with one running build box of `package`.
    fn building(mut entry: BoxListingEntry, package: &str) -> BoxListingEntry {
        entry.build_boxes = vec![minimald_rpc::RunningBuildBox {
            package: package.to_string(),
            egress: None,
            granted: true,
            no_network: false,
        }];
        entry
    }

    /// The table and the `-o json` array that `filter` gives for `listed`.
    fn filtered(
        filter: BoxListFilter<'_>,
        listed: &[ListedBox],
    ) -> (String, serde_json_lenient::Value) {
        let rows = filter.rows(listed);
        let mut table = Vec::new();
        render_box_rows(&mut table, &rows, false, BoxListView::Default, None).unwrap();
        let mut json = Vec::new();
        render_box_rows_json(&mut json, &rows).unwrap();
        (
            String::from_utf8(table).unwrap(),
            serde_json_lenient::from_slice(&json).unwrap(),
        )
    }

    /// The `type` and `name` of each object of a `-o json` array.
    fn types_and_names(json: &serde_json_lenient::Value) -> Vec<(String, String)> {
        json.as_array()
            .unwrap()
            .iter()
            .map(|object| {
                (
                    object["type"].as_str().unwrap_or("").to_string(),
                    object["name"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect()
    }

    fn entry(id: &str, name: Option<&str>, box_type: &str, state: &str) -> BoxListingEntry {
        BoxListingEntry {
            type_root: None,
            title: None,
            last_activity: None,
            network: None,
            host_ip_enforcement: None,
            box_id: boxes::SessionId::parse_str(id).unwrap(),
            name: name.map(str::to_string),
            box_type: Some(box_type.to_string()),
            parent: None,
            project_root: Some(paths::HostAbsPath::try_new("/home/dev/proj").unwrap()),
            state: state.to_string(),
            reason: None,
            exit_code: None,
            signal: None,
            pty_enabled: true,
            lifetime: None,
            build_boxes: Vec::new(),
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::Written,
        }
    }

    // BCLI-026: `min box list --type task` keeps the task boxes and drops
    // the boxes of every other type, and a record with no type.
    #[test]
    fn box_list_type_keeps_that_box_type() {
        let task = entry(
            "0199e0a0-0000-7000-8000-000000000001",
            None,
            "task",
            "running",
        );
        let session = entry(
            "0199e0a0-0000-7000-8000-000000000002",
            Some("web"),
            "session",
            "running",
        );
        let mut untyped = entry(
            "0199e0a0-0000-7000-8000-000000000003",
            None,
            "task",
            "stopped",
        );
        untyped.box_type = None;
        let listed = vec![local(task.clone()), local(session.clone()), local(untyped)];

        let filter = BoxListFilter {
            box_type: Some("task"),
            parent: None,
        };
        assert!(filter.is_set());
        assert_eq!(filter.apply(listed.clone()), vec![local(task.clone())]);

        let filter = BoxListFilter {
            box_type: Some("session"),
            parent: None,
        };
        assert_eq!(filter.apply(listed.clone()), vec![local(session.clone())]);

        // No flag keeps every record.
        let filter = BoxListFilter::default();
        assert!(!filter.is_set());
        assert_eq!(filter.apply(listed.clone()), listed);

        // A running build box is a row of its own: `--type task` drops it,
        // and `--type build` keeps only it, in the table and in JSON.
        let listed = vec![local(task), local(building(session.clone(), "claude-code"))];
        let (table, json) = filtered(
            BoxListFilter {
                box_type: Some("task"),
                parent: None,
            },
            &listed,
        );
        assert!(!table.contains("claude-code"), "{table}");
        assert!(!table.contains(" build "), "{table}");
        assert_eq!(
            types_and_names(&json),
            vec![("task".to_string(), String::new())]
        );

        let (table, json) = filtered(
            BoxListFilter {
                box_type: Some("build"),
                parent: None,
            },
            &listed,
        );
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 2, "a header and the build row: {table}");
        assert!(lines[1].contains("claude-code"), "{table}");
        assert!(lines[1].contains(" build "), "{table}");
        assert_eq!(
            types_and_names(&json),
            vec![("build".to_string(), "claude-code".to_string())]
        );

        // `--type session` keeps the session box and not its build box.
        let (table, json) = filtered(
            BoxListFilter {
                box_type: Some("session"),
                parent: None,
            },
            &listed,
        );
        assert!(!table.contains("claude-code"), "{table}");
        assert_eq!(
            types_and_names(&json),
            vec![("session".to_string(), "web".to_string())]
        );

        // With no build box running, `--type build` keeps no row, so the
        // table prints the no-match line.
        let idle = vec![local(session)];
        assert!(
            BoxListFilter {
                box_type: Some("build"),
                parent: None,
            }
            .rows(&idle)
            .is_empty()
        );
    }

    // BCLI-026: `min box list --parent <box>` keeps the children of that box
    // only: not the box itself, not a box with no parent, and not the
    // children of another box. With `--type` too, both must match.
    #[test]
    fn box_list_parent_keeps_its_children() {
        let parent_id = "0199e0a0-0000-7000-8000-000000000001";
        let other_id = "0199e0a0-0000-7000-8000-000000000002";
        let parent = entry(parent_id, Some("web"), "session", "running");
        let other = entry(other_id, Some("api"), "session", "running");
        let child = |id: &str, box_type: &str, of: &str| {
            let mut child = entry(id, None, box_type, "running");
            child.parent = Some(boxes::SessionId::parse_str(of).unwrap());
            child
        };
        let task_child = child("0199e0a0-0000-7000-8000-000000000003", "task", parent_id);
        let session_child = child("0199e0a0-0000-7000-8000-000000000004", "session", parent_id);
        let other_child = child("0199e0a0-0000-7000-8000-000000000005", "task", other_id);
        let listed: Vec<ListedBox> = [
            parent,
            other,
            task_child.clone(),
            session_child.clone(),
            other_child,
        ]
        .into_iter()
        .map(local)
        .collect();

        let filter = BoxListFilter {
            box_type: None,
            parent: Some(boxes::SessionId::parse_str(parent_id).unwrap()),
        };
        assert_eq!(
            filter.apply(listed.clone()),
            vec![local(task_child.clone()), local(session_child)]
        );

        let filter = BoxListFilter {
            box_type: Some("task"),
            parent: Some(boxes::SessionId::parse_str(parent_id).unwrap()),
        };
        assert_eq!(filter.apply(listed), vec![local(task_child.clone())]);

        // `--parent <box>` keeps the build boxes of that box, and not those
        // of its children or of another box, in the table and in JSON.
        let listed: Vec<ListedBox> = [
            building(
                entry(parent_id, Some("web"), "session", "running"),
                "claude-code",
            ),
            building(
                entry(other_id, Some("api"), "session", "running"),
                "ripgrep",
            ),
            building(task_child.clone(), "jq"),
        ]
        .into_iter()
        .map(local)
        .collect();
        let (table, json) = filtered(
            BoxListFilter {
                box_type: None,
                parent: Some(boxes::SessionId::parse_str(parent_id).unwrap()),
            },
            &listed,
        );
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "a header, the build box, the child: {table}"
        );
        assert!(lines[1].contains("claude-code"), "{table}");
        assert!(
            lines[2].starts_with("0199e0a0-0000-7000-8000-000000000003"),
            "{table}"
        );
        assert!(!table.contains("ripgrep"), "{table}");
        assert!(!table.contains("jq"), "{table}");
        assert_eq!(
            types_and_names(&json),
            vec![
                ("build".to_string(), "claude-code".to_string()),
                ("task".to_string(), String::new()),
            ]
        );
        assert_eq!(json[0]["parent"], parent_id);

        // `--parent` with `--type build` keeps only that box's build boxes.
        let (_, json) = filtered(
            BoxListFilter {
                box_type: Some("build"),
                parent: Some(boxes::SessionId::parse_str(parent_id).unwrap()),
            },
            &listed,
        );
        assert_eq!(
            types_and_names(&json),
            vec![("build".to_string(), "claude-code".to_string())]
        );

        // The table form names the flags when they keep no box.
        let args = BoxListArgs {
            all: false,
            box_type: Some("task".to_string()),
            parent: Some("web".to_string()),
            json: false,
            output: None,
        };
        assert_eq!(
            filtered_empty_line(&args, true),
            "No box of this project matches --type task --parent web."
        );
        let args = BoxListArgs {
            all: true,
            box_type: None,
            parent: Some("web".to_string()),
            json: false,
            output: None,
        };
        assert_eq!(
            filtered_empty_line(&args, false),
            "No box on this machine matches --parent web."
        );
    }

    /// NET-171, BOX-210: a running build box lists under its requesting box
    /// with its type, its parent and its package, as a row and as JSON.
    #[test]
    fn build_box_listed_while_it_runs() {
        let mut parent = entry(
            "0199e0a0-0000-7000-8000-000000000001",
            Some("sealed"),
            "session",
            "materializing",
        );
        parent.build_boxes = vec![minimald_rpc::RunningBuildBox {
            package: "claude-code".to_string(),
            egress: None,
            granted: true,
            no_network: false,
        }];
        let listed = [local(parent)];
        // The wide view names the requesting box in PARENT.
        let mut table = Vec::new();
        render_box_list(&mut table, &listed, false, BoxListView::Wide, None).unwrap();
        let table = String::from_utf8(table).unwrap();
        let row = table
            .lines()
            .find(|line| line.contains("claude-code"))
            .expect("the build box has a row");
        assert!(row.starts_with("- "), "a build box has no id: {row}");
        assert!(row.contains(" build "), "{row}");
        assert!(
            row.contains("0199e0a0-0000-7000-8000-000000000001"),
            "{row}"
        );

        let mut json = Vec::new();
        render_box_list_json(&mut json, &listed).unwrap();
        let json: serde_json_lenient::Value = serde_json_lenient::from_slice(&json).unwrap();
        assert_eq!(json[1]["type"], "build");
        assert_eq!(json[1]["name"], "claude-code");
        assert_eq!(json[1]["parent"], "0199e0a0-0000-7000-8000-000000000001");
    }

    /// BOX-209: a build box has no record, so no box verb can name it, by its
    /// package or otherwise.
    #[test]
    fn build_box_is_no_target_of_a_box_verb() {
        let mut parent = entry(
            "0199e0a0-0000-7000-8000-000000000001",
            Some("sealed"),
            "session",
            "materializing",
        );
        parent.build_boxes = vec![minimald_rpc::RunningBuildBox {
            package: "claude-code".to_string(),
            egress: None,
            granted: true,
            no_network: false,
        }];
        assert!(
            find_listed_box(&[parent], "claude-code", "local0", "").is_err(),
            "only a record resolves"
        );
    }

    /// BOX-158, BOX-159 (BCLI-001, BCLI-003): the listing renders every
    /// retained record with its type, parent, project and state with its
    /// ending, and a read of one renders the same record with its
    /// identity. A name, an id and a unique start of an id each find the
    /// box the listing prints.
    #[test]
    fn box_list_and_show_render_retained_records() {
        let mut stopped = entry(
            "0199e0a0-0000-7000-8000-000000000001",
            Some("kept-session"),
            "session",
            "stopped",
        );
        stopped.reason = Some("stopped".to_string());
        stopped.signal = Some(15);
        let mut task = entry(
            "0199e0a0-0000-7000-8000-000000000002",
            None,
            "task",
            "exited",
        );
        task.reason = Some("exit".to_string());
        task.exit_code = Some(0);
        task.parent = Some(stopped.box_id);
        let mut oom = entry(
            "0199e0a0-0000-7000-8000-000000000003",
            Some("big-build"),
            "task",
            "exited",
        );
        oom.reason = Some("oom".to_string());
        oom.exit_code = Some(137);
        let mut restarted = entry(
            "0199e0b0-0000-7000-8000-000000000004",
            Some("left-task"),
            "task",
            "stopped",
        );
        restarted.reason = Some("stopped".to_string());
        let mut running = entry(
            "0199e0c0-0000-7000-8000-000000000005",
            Some("live"),
            "session",
            "running",
        );
        running.project_root = None;
        let listing = vec![
            stopped.clone(),
            task.clone(),
            oom,
            restarted.clone(),
            running,
        ];

        let rows: Vec<ListedBox> = listing.iter().cloned().map(local).collect();
        let mut out = Vec::new();
        render_box_list(&mut out, &rows, true, BoxListView::Wide, None).unwrap();
        let text = String::from_utf8(out).unwrap();
        let expected = "\
ID                                    TYPE     NAME          ENTRY  STATE                   ADDRESS  EGRESS  PARENT                                PROVIDER  HOST    LAST ACTIVITY  PROJECT
0199e0a0-0000-7000-8000-000000000001  session  kept-session  -      stopped (signal 15)     -        -       -                                     local     local0  -              /home/dev/proj
0199e0a0-0000-7000-8000-000000000002  task     -             -      exited (exit 0)         -        -       0199e0a0-0000-7000-8000-000000000001  local     local0  -              /home/dev/proj
0199e0a0-0000-7000-8000-000000000003  task     big-build     -      exited (oom, exit 137)  -        -       -                                     local     local0  -              /home/dev/proj
0199e0b0-0000-7000-8000-000000000004  task     left-task     -      stopped                 -        -       -                                     local     local0  -              /home/dev/proj
0199e0c0-0000-7000-8000-000000000005  session  live          -      running                 -        -       -                                     local     local0  -              -
";
        assert_eq!(text, expected);

        // An empty listing says so: for the project when scoped, and for
        // the host with `--all`.
        let mut out = Vec::new();
        render_box_list(&mut out, &[], true, BoxListView::Default, None).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "This project has no boxes. \
             Run `min box list --all` to list the boxes of every project.\n"
        );
        let mut out = Vec::new();
        render_box_list(&mut out, &[], false, BoxListView::Default, None).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "No boxes on this machine.\n"
        );

        // A scoped listing sends the root a create from the same directory
        // stamps. `--all` sends none.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[upstream]\nrepo = \"https://github.com/gominimal/pkgs\"\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let mut create = minimald_rpc::CreateSessionRequest::new(
            "rooted",
            paths::HostAbsPath::try_new(sub.clone()).unwrap(),
            boxes::NetworkMode::HostNet,
            boxes::BoxPolicy::default(),
        );
        set_project_root(&mut create, activation_project_root(None, &sub).unwrap()).unwrap();
        let scope = box_list_scope(&sub).unwrap();
        assert_eq!(
            Some(scope.clone()),
            Some(paths::HostAbsPath::try_new(root.to_path_buf()).unwrap())
        );
        assert_eq!(Some(scope.clone()), create.config.project_root);
        assert_eq!(
            list_boxes_request(Some(scope.clone())).project_root,
            Some(scope)
        );
        assert_eq!(list_boxes_request(None).project_root, None);

        // #3939: a command that names its box reads the project here with
        // the quiet form, which finds the same root.
        assert_eq!(
            box_list_scope_quiet(&sub).unwrap(),
            box_list_scope(&sub).unwrap()
        );

        // A read of the stopped session box.
        let shown = ShowBoxResponse {
            record: stopped.clone(),
            identity: BoxIdentity::None,
            live_execs: Vec::new(),
            disk_bytes: None,
            missing_build_row: false,
            created_before_0_8: false,
        };
        let mut out = Vec::new();
        render_box_show(&mut out, &shown, "local", "local0").unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "\
ID:            0199e0a0-0000-7000-8000-000000000001
Name:          kept-session
Name origin:   written
Entry:         -
Type:          session
Parent:        -
Project:       /home/dev/proj
State:         stopped
Reason:        stopped
Exit code:     -
Signal:        15
Disk:          -
Created:       {created}
Last activity: -
Title:         -
Address:       -
Egress:        -
Ports:         -
Spec:          -
Identity:      none
Provider:      local
Host:          local0
",
                created = created_cell("0199e0a0-0000-7000-8000-000000000001")
            )
        );

        // A read of a child task box that exited, with a live exec.
        let shown = ShowBoxResponse {
            record: task.clone(),
            identity: BoxIdentity::Unknown,
            live_execs: vec![minimald_rpc::LiveExec {
                id: "exec-1".to_string(),
                argv: vec!["sleep".to_string(), "60".to_string()],
                mode: minimald_rpc::exec::ExecMode::Detached,
            }],
            disk_bytes: None,
            missing_build_row: false,
            created_before_0_8: false,
        };
        let mut out = Vec::new();
        render_box_show(&mut out, &shown, "local", "local0").unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "\
ID:            0199e0a0-0000-7000-8000-000000000002
Name:          -
Name origin:   written
Entry:         -
Type:          task
Parent:        0199e0a0-0000-7000-8000-000000000001
Project:       /home/dev/proj
State:         exited
Reason:        exit
Exit code:     0
Signal:        -
Disk:          -
Created:       {created}
Last activity: -
Title:         -
Address:       -
Egress:        -
Ports:         -
Spec:          -
Identity:      unknown
Provider:      local
Host:          local0
Live execs:
  exec-1  detached  sleep 60
",
                created = created_cell("0199e0a0-0000-7000-8000-000000000002")
            )
        );

        // The argument to `min box show` finds the box the listing prints.
        let remedy = not_found_remedy("local0", false);
        let find = |arg: &str| find_listed_box(&listing, arg, "local0", &remedy);
        assert_eq!(find("kept-session").unwrap(), stopped.box_id);
        assert_eq!(find(&task.box_id.to_string()).unwrap(), task.box_id);
        assert_eq!(find("0199e0b0").unwrap(), restarted.box_id);
        // A start that several ids share finds none.
        let shared = find("0199e0a0").unwrap_err().to_string();
        assert_eq!(
            shared,
            "More than one box has an id that starts with `0199e0a0`. \
             Run `min box show` with more of the id."
        );
        let missing = find("no-such-box").unwrap_err().to_string();
        assert_eq!(
            missing,
            "No box has the name or id `no-such-box` on host local0. \
             Run `min box list --all` to see the boxes on this host."
        );
        // With several hosts, the box can be on another VM, so the
        // refusal names `--vm`.
        let several = not_found_remedy("dev.local-minvmd0", true);
        let elsewhere = find_listed_box(&listing, "no-such-box", "dev.local-minvmd0", &several)
            .unwrap_err()
            .to_string();
        assert_eq!(
            elsewhere,
            "No box has the name or id `no-such-box` on host dev.local-minvmd0. \
             Run `min box list --all` to see the boxes on every host. \
             For a box on host <name>.local-minvmd0, run `min box show` again with `--vm <name>`."
        );
        // A start that runs past the first dash matches without the dash,
        // and a name matches ignoring case.
        assert_eq!(find("0199e0b00000").unwrap(), restarted.box_id);
        assert_eq!(find("KEPT-session").unwrap(), stopped.box_id);
        // A name that several boxes held resolves to the running box that
        // holds it, else to the most recent creation.
        let reused = |id: &str, state: &str| entry(id, Some("reused"), "session", state);
        let older = reused("0199e0d0-0000-7000-8000-000000000006", "stopped");
        let newer = reused("0199e0d0-0000-7000-8000-000000000007", "exited");
        let live = reused("0199e0d0-0000-7000-8000-000000000008", "running");
        let latest = reused("0199e0d0-0000-7000-8000-000000000009", "stopped");
        let ended = [older.clone(), newer.clone()];
        assert_eq!(
            find_listed_box(&ended, "reused", "local0", &remedy).unwrap(),
            newer.box_id
        );
        let with_live = [older, live.clone(), latest];
        assert_eq!(
            find_listed_box(&with_live, "reused", "local0", &remedy).unwrap(),
            live.box_id
        );
        // The daemon treats names that differ only in case as one name, so
        // a running `Dev` holds the name `dev` over a stopped `dev`.
        let stopped_dev = entry(
            "0199e0e0-0000-7000-8000-00000000000a",
            Some("dev"),
            "session",
            "stopped",
        );
        let running_dev = entry(
            "0199e0e0-0000-7000-8000-00000000000b",
            Some("Dev"),
            "session",
            "running",
        );
        let cased = [running_dev.clone(), stopped_dev];
        assert_eq!(
            find_listed_box(&cased, "dev", "local0", &remedy).unwrap(),
            running_dev.box_id
        );
        // An id that is not listed still goes to the daemon, which answers
        // for it.
        let unlisted = "0199e0ff-0000-7000-8000-000000000009";
        assert_eq!(
            find(unlisted).unwrap(),
            boxes::SessionId::parse_str(unlisted).unwrap()
        );
    }

    /// gominimal/minimal#3937: PROJECT reads `<name> (<root>)`, the root
    /// written from `~` under the home directory, and either part alone
    /// when the record keeps only one. ADDRESS and EGRESS come from the
    /// facts the daemon put on the entry, in `min ls`'s words, and in the
    /// JSON under the names `min ls --json` gave them.
    #[test]
    fn box_list_shows_project_address_and_egress() {
        let home = camino::Utf8Path::new("/home/dev");
        let mut named = entry(
            "0199e0a0-0000-7000-8000-000000000001",
            Some("web"),
            "session",
            "running",
        );
        named.project_name = Some("webapp".to_string());
        named.project_root = Some(paths::HostAbsPath::try_new("/home/dev/src/webapp").unwrap());
        assert_eq!(project_cell(&named, Some(home)), "webapp (~/src/webapp)");
        assert_eq!(project_cell(&named, None), "webapp (/home/dev/src/webapp)");
        // Only at a path boundary: `/home/devops` is not under `/home/dev`.
        named.project_root = Some(paths::HostAbsPath::try_new("/home/devops/app").unwrap());
        assert_eq!(
            project_cell(&named, Some(home)),
            "webapp (/home/devops/app)"
        );
        named.project_root = None;
        assert_eq!(project_cell(&named, Some(home)), "webapp");
        named.project_name = None;
        assert_eq!(project_cell(&named, Some(home)), NO_VALUE);
        let mut rooted = entry(
            "0199e0a0-0000-7000-8000-000000000002",
            None,
            "task",
            "running",
        );
        rooted.project_root = Some(paths::HostAbsPath::try_new("/home/dev").unwrap());
        assert_eq!(project_cell(&rooted, Some(home)), "~");

        let mut host_address = entry(
            "0199e0a0-0000-7000-8000-000000000003",
            Some("api"),
            "session",
            "running",
        );
        host_address.network = Some(minimald_rpc::BoxNetworkFacts {
            loopback_address: Some(std::net::Ipv4Addr::new(127, 0, 64, 7)),
            egress_posture: Some(minimald_rpc::EgressPosture::DenyAllDefault),
            at_fallback: Some(false),
        });
        host_address.host_ip_enforcement = Some(boxes::HostIpEnforcement::None);
        let active = chrono::DateTime::parse_from_rfc3339("2026-12-02T21:30:05Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        host_address.last_activity = Some(active);
        host_address.title = Some("vim notes.md".to_string());
        let mut none = entry(
            "0199e0a0-0000-7000-8000-000000000004",
            Some("off"),
            "task",
            "running",
        );
        none.network = Some(minimald_rpc::BoxNetworkFacts {
            loopback_address: None,
            egress_posture: Some(minimald_rpc::EgressPosture::NoNetwork),
            at_fallback: None,
        });
        let listed = [local(host_address), local(none)];
        let mut out = Vec::new();
        render_box_list(&mut out, &listed, false, BoxListView::Default, Some(home)).unwrap();
        let text = String::from_utf8(out).unwrap();
        let rows: Vec<&str> = text.lines().collect();
        assert!(
            rows[1].contains("  127.0.64.7  deny-all (default); per-box enforcement none  ~/proj"),
            "{text}"
        );
        assert!(rows[2].contains("  -           no network  "), "{text}");

        let mut out = Vec::new();
        render_box_list_json(&mut out, &listed).unwrap();
        let json: serde_json_lenient::Value = serde_json_lenient::from_slice(&out).unwrap();
        assert_eq!(json[0]["loopback_address"], "127.0.64.7");
        assert_eq!(
            json[0]["egress_posture"],
            serde_json_lenient::to_value(minimald_rpc::EgressPosture::DenyAllDefault).unwrap()
        );
        assert_eq!(
            json[0]["host_ip_enforcement"],
            serde_json_lenient::to_value(boxes::HostIpEnforcement::None).unwrap()
        );
        assert_eq!(json[1]["loopback_address"], serde_json_lenient::Value::Null);
        // gominimal/minimal#3937 (ruling E): the title and the last activity,
        // in RFC 3339 UTC, and LAST ACTIVITY in `-o wide` in local time.
        assert_eq!(json[0]["title"], "vim notes.md");
        assert_eq!(json[0]["last_activity"], "2026-12-02T21:30:05Z");
        assert_eq!(json[1]["last_activity"], serde_json_lenient::Value::Null);
        let mut out = Vec::new();
        render_box_list(&mut out, &listed, false, BoxListView::Wide, Some(home)).unwrap();
        let text = String::from_utf8(out).unwrap();
        let row = text.lines().nth(1).unwrap();
        assert!(
            row.contains(&format!("  {}  ", last_activity_cell(active))),
            "{text}"
        );
        assert_eq!(
            last_activity_cell(active),
            active
                .with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        );
    }

    /// gominimal/minimal#4006: `min box list -o json`, byte for byte, for a
    /// running session box with its network facts, an exited task box, a
    /// build box, and an empty listing. A text change must leave these
    /// bytes as they are.
    #[test]
    fn json_output_fixture_box_list() {
        let mut web = entry(
            "0199e0a0-0000-7000-8000-000000000001",
            Some("web"),
            "session",
            "running",
        );
        web.project_name = Some("proj".to_string());
        web.entry = Some("dev".to_string());
        web.network = Some(minimald_rpc::BoxNetworkFacts {
            loopback_address: Some(std::net::Ipv4Addr::new(127, 0, 64, 7)),
            egress_posture: Some(minimald_rpc::EgressPosture::DenyAllDefault),
            at_fallback: Some(false),
        });
        web.host_ip_enforcement = Some(boxes::HostIpEnforcement::None);
        web.last_activity = Some(
            chrono::DateTime::parse_from_rfc3339("2026-12-02T21:30:05Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
        );
        web.title = Some("vim notes.md".to_string());
        let web = building(web, "hello");
        let mut task = entry(
            "0199e0a0-0000-7000-8000-000000000002",
            Some("build"),
            "task",
            "exited",
        );
        task.reason = Some("exit".to_string());
        task.exit_code = Some(3);
        let listed = vec![
            local(web),
            ListedBox {
                provider: "local-minvmd".to_string(),
                host: "local-minvmd0".to_string(),
                record: task,
            },
        ];
        let mut out = Vec::new();
        render_box_list_json(&mut out, &listed).unwrap();
        crate::cmd::output::json_fixtures::assert_fixture("box-list.json", &out);

        let mut out = Vec::new();
        render_box_list_json(&mut out, &[]).unwrap();
        crate::cmd::output::json_fixtures::assert_fixture("box-list-empty.json", &out);
    }

    /// BCLI-001, BCLI-051: the listing prints the id, type, name, entry,
    /// state, address, egress and project of each box, from every host, and
    /// `-o wide` adds the parent, provider, host and last activity. `-o json`
    /// writes only the `min/v1/box` objects. A host that does not answer
    /// gets one stderr line, and the other hosts still list.
    #[test]
    fn box_list_prints_columns_and_schema() {
        let mut task = entry(
            "0199e0a0-0000-7000-8000-000000000002",
            Some("build"),
            "task",
            "exited",
        );
        task.reason = Some("exit".to_string());
        task.exit_code = Some(0);
        let listed = vec![
            ListedBox {
                provider: "local-minvmd".to_string(),
                host: "local-minvmd0".to_string(),
                record: entry(
                    "0199e0a0-0000-7000-8000-000000000001",
                    Some("dev"),
                    "session",
                    "running",
                ),
            },
            ListedBox {
                provider: "local-minvmd".to_string(),
                host: "alpha.local-minvmd0".to_string(),
                record: task,
            },
        ];

        let mut out = Vec::new();
        render_box_list(&mut out, &listed, true, BoxListView::Default, None).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\
ID                                    TYPE     NAME   ENTRY  STATE            ADDRESS  EGRESS  PROJECT
0199e0a0-0000-7000-8000-000000000001  session  dev    -      running          -        -       /home/dev/proj
0199e0a0-0000-7000-8000-000000000002  task     build  -      exited (exit 0)  -        -       /home/dev/proj
"
        );
        // `-o wide` adds PARENT, PROVIDER, HOST and LAST ACTIVITY before
        // PROJECT, which stays last (gominimal/minimal#3937).
        let mut out = Vec::new();
        render_box_list(&mut out, &listed, true, BoxListView::Wide, None).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\
ID                                    TYPE     NAME   ENTRY  STATE            ADDRESS  EGRESS  PARENT  PROVIDER      HOST                 LAST ACTIVITY  PROJECT
0199e0a0-0000-7000-8000-000000000001  session  dev    -      running          -        -       -       local-minvmd  local-minvmd0        -              /home/dev/proj
0199e0a0-0000-7000-8000-000000000002  task     build  -      exited (exit 0)  -        -       -       local-minvmd  alpha.local-minvmd0  -              /home/dev/proj
"
        );

        let mut out = Vec::new();
        render_box_list_json(&mut out, &listed).unwrap();
        let text = String::from_utf8(out).unwrap();
        let parsed: serde_json_lenient::Value = serde_json_lenient::from_str(&text).unwrap();
        let objects = parsed.as_array().expect("an array of box objects");
        assert_eq!(objects.len(), 2);
        for object in objects {
            assert_eq!(object["schema"], "min/v1/box");
        }
        assert_eq!(
            objects[1],
            serde_json_lenient::json!({
                "schema": "min/v1/box",
                "id": "0199e0a0-0000-7000-8000-000000000002",
                "name": "build",
                "type": "task",
                "state": "exited",
                "provider": "local-minvmd",
                "host": "alpha.local-minvmd0",
                "parent": null,
                "project": "/home/dev/proj",
                "project_name": null,
                "entry": null,
                "name_origin": "written",
                "reason": "exit",
                "exit_code": 0,
                "signal": null,
                "loopback_address": null,
                "egress_posture": null,
                "host_ip_enforcement": null,
                "title": null,
                "last_activity": null,
            })
        );

        // An empty listing under `-o json` is an empty array, and no line
        // for a person.
        let mut out = Vec::new();
        render_box_list_json(&mut out, &[]).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "[]\n");

        // The stderr line for a host the listing could not read.
        assert_eq!(
            unreachable_host_line("alpha.local-minvmd0"),
            "Could not reach host alpha.local-minvmd0; its boxes are not listed."
        );
    }

    /// BCLI-003: `min box show` renders the state as BOX-011 names it, how
    /// a stopped box ended, the identity the box runs under, and its
    /// provider and host.
    #[test]
    fn box_show_renders_state_and_identity() {
        let running = entry(
            "0199e0a0-0000-7000-8000-000000000001",
            Some("dev"),
            "session",
            "running",
        );
        let shown = ShowBoxResponse {
            record: running,
            identity: BoxIdentity::Unknown,
            live_execs: Vec::new(),
            disk_bytes: None,
            missing_build_row: false,
            created_before_0_8: false,
        };
        let mut out = Vec::new();
        render_box_show(&mut out, &shown, "local-minvmd", "local-minvmd0").unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "\
ID:            0199e0a0-0000-7000-8000-000000000001
Name:          dev
Name origin:   written
Entry:         -
Type:          session
Parent:        -
Project:       /home/dev/proj
State:         running
Created:       {created}
Last activity: -
Title:         -
Address:       -
Egress:        -
Ports:         -
Spec:          -
Identity:      unknown
Provider:      local-minvmd
Host:          local-minvmd0
",
                created = created_cell("0199e0a0-0000-7000-8000-000000000001")
            )
        );

        let mut stopped = entry(
            "0199e0a0-0000-7000-8000-000000000002",
            None,
            "task",
            "stopped",
        );
        stopped.reason = Some("stopped".to_string());
        stopped.signal = Some(9);
        let shown = ShowBoxResponse {
            record: stopped,
            identity: BoxIdentity::None,
            live_execs: Vec::new(),
            disk_bytes: None,
            missing_build_row: false,
            created_before_0_8: false,
        };
        let mut out = Vec::new();
        render_box_show(&mut out, &shown, "local", "local0").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("State:         stopped\n"), "{text}");
        assert!(text.contains("Signal:        9\n"), "{text}");
        assert!(text.contains("Identity:      none\n"), "{text}");
        assert!(
            text.contains("Provider:      local\nHost:          local0\n"),
            "{text}"
        );
    }

    /// The listed boxes the name-field tests read: a derived name, a
    /// renamed box, and a record that keeps no name fields.
    fn named_boxes() -> Vec<ListedBox> {
        let mut derived = entry(
            "0199e0a0-0000-7000-8000-000000000001",
            Some("proj-lint"),
            "task",
            "running",
        );
        derived.project_name = Some("proj".to_string());
        derived.entry = Some("lint".to_string());
        derived.name_origin = boxes::NameOrigin::Derived;
        let mut renamed = entry(
            "0199e0a0-0000-7000-8000-000000000002",
            Some("mine"),
            "session",
            "running",
        );
        renamed.project_name = Some("web".to_string());
        renamed.entry = Some("default".to_string());
        let legacy = entry(
            "0199e0a0-0000-7000-8000-000000000003",
            Some("old"),
            "session",
            "stopped",
        );
        [derived, renamed, legacy].into_iter().map(local).collect()
    }

    /// BCLI-001: the table has an ENTRY column after NAME, and PROJECT
    /// shows the project name, else the project root. Under `-o json` each
    /// box object carries `entry`, `project_name` and `name_origin`, a
    /// renamed box reads as written, and `project` stays the root.
    #[test]
    fn box_json_carries_project_name_entry_and_name_origin() {
        let listed = named_boxes();
        let mut out = Vec::new();
        render_box_list(&mut out, &listed, true, BoxListView::Default, None).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\
ID                                    TYPE     NAME       ENTRY    STATE    ADDRESS  EGRESS  PROJECT
0199e0a0-0000-7000-8000-000000000001  task     proj-lint  lint     running  -        -       proj (/home/dev/proj)
0199e0a0-0000-7000-8000-000000000002  session  mine       default  running  -        -       web (/home/dev/proj)
0199e0a0-0000-7000-8000-000000000003  session  old        -        stopped  -        -       /home/dev/proj
"
        );

        let mut out = Vec::new();
        render_box_list_json(&mut out, &listed).unwrap();
        let parsed: serde_json_lenient::Value = serde_json_lenient::from_slice(&out).unwrap();
        let objects = parsed.as_array().expect("an array of box objects");
        let fields = |object: &serde_json_lenient::Value| {
            (
                object["project"].clone(),
                object["project_name"].clone(),
                object["entry"].clone(),
                object["name_origin"].clone(),
            )
        };
        use serde_json_lenient::json;
        assert_eq!(
            objects.iter().map(fields).collect::<Vec<_>>(),
            vec![
                (
                    json!("/home/dev/proj"),
                    json!("proj"),
                    json!("lint"),
                    json!("derived")
                ),
                (
                    json!("/home/dev/proj"),
                    json!("web"),
                    json!("default"),
                    json!("written")
                ),
                (
                    json!("/home/dev/proj"),
                    json!(null),
                    json!(null),
                    json!("written")
                ),
            ]
        );
    }

    /// BCLI-003: `min box show` renders the project name, the entry and
    /// the name origin, and its `-o json` object carries the three fields.
    #[test]
    fn box_show_renders_project_entry_and_name_origin() {
        let listed = named_boxes();
        let shown = ShowBoxResponse {
            record: listed[0].record.clone(),
            identity: BoxIdentity::None,
            live_execs: Vec::new(),
            disk_bytes: None,
            missing_build_row: false,
            created_before_0_8: false,
        };
        let mut out = Vec::new();
        render_box_show(&mut out, &shown, "local", "local0").unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "\
ID:            0199e0a0-0000-7000-8000-000000000001
Name:          proj-lint
Name origin:   derived
Entry:         lint
Type:          task
Parent:        -
Project:       proj (/home/dev/proj)
State:         running
Created:       {created}
Last activity: -
Title:         -
Address:       -
Egress:        -
Ports:         -
Spec:          -
Identity:      none
Provider:      local
Host:          local0
",
                created = created_cell("0199e0a0-0000-7000-8000-000000000001")
            )
        );

        let mut out = Vec::new();
        render_box_show_as(
            &mut out,
            crate::cli::BoxShowOutputFormat::Json,
            &shown,
            "local",
            "local0",
        )
        .unwrap();
        let object: serde_json_lenient::Value = serde_json_lenient::from_slice(&out).unwrap();
        assert_eq!(object["schema"], "min/v1/box");
        assert_eq!(object["project"], "/home/dev/proj");
        assert_eq!(object["project_name"], "proj");
        assert_eq!(object["entry"], "lint");
        assert_eq!(object["name_origin"], "derived");

        // A record that keeps no name fields shows `-` and reads as written.
        let legacy = ShowBoxResponse {
            record: listed[2].record.clone(),
            ..shown
        };
        let mut out = Vec::new();
        render_box_show(&mut out, &legacy, "local", "local0").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Name origin:   written\n"), "{text}");
        assert!(text.contains("Entry:         -\n"), "{text}");
        // With no project name, Project shows the root alone.
        assert!(text.contains("Project:       /home/dev/proj\n"), "{text}");
    }

    /// #3936: a box that Minimal 0.7 created has no stored spec. Once the
    /// daemon start has completed its record, `min box show` shows its
    /// entry and project, and a `Spec:` line says the spec is not stored.
    /// Any other box gets no such line.
    #[test]
    fn box_show_says_a_box_from_before_0_8_has_no_stored_spec() {
        let listed = named_boxes();
        let mut record = listed[0].record.clone();
        record.box_type = Some("session".to_string());
        record.name = Some("webapp".to_string());
        record.name_origin = boxes::NameOrigin::Written;
        record.entry = Some("default".to_string());
        record.project_name = Some("webapp".to_string());
        record.project_root = Some(paths::HostAbsPath::try_new("/home/dev/webapp").unwrap());
        let shown = ShowBoxResponse {
            record,
            identity: BoxIdentity::None,
            live_execs: Vec::new(),
            disk_bytes: None,
            missing_build_row: false,
            created_before_0_8: true,
        };
        let mut out = Vec::new();
        render_box_show(&mut out, &shown, "local", "local0").unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "\
ID:            0199e0a0-0000-7000-8000-000000000001
Name:          webapp
Name origin:   written
Entry:         default
Type:          session
Parent:        -
Project:       webapp (/home/dev/webapp)
State:         running
Created:       {created}
Last activity: -
Title:         -
Address:       -
Egress:        -
Ports:         -
Spec:          not stored (created before Minimal 0.8)
Identity:      none
Provider:      local
Host:          local0
",
                created = created_cell("0199e0a0-0000-7000-8000-000000000001")
            )
        );

        let typed = ShowBoxResponse {
            created_before_0_8: false,
            ..shown
        };
        let mut out = Vec::new();
        render_box_show(&mut out, &typed, "local", "local0").unwrap();
        let text = String::from_utf8(out).unwrap();
        // A box from 0.8 on has a `Spec:` line about its stored spec, never
        // the pre-0.8 one.
        assert!(!text.contains(SPEC_NOT_STORED), "{text}");
        assert!(text.contains("\nSpec:          -\n"), "{text}");
    }
}
