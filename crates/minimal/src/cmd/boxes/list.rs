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

/// `min box list`, and the same under a type noun: lists the boxes of the
/// current project that `filter` admits with their state, one row for each
/// box on each local host. With `--all`, lists every project's. `verb` is
/// the command as the person typed it, for the log.
pub async fn cmd_box_list(
    global: &GlobalArgs,
    args: BoxListArgs,
    filter: TypeFilter,
    verb: &'static str,
) -> Result<(), anyhow::Error> {
    let scope = if args.all {
        None
    } else {
        let cwd = crate::attach::cwd_host_path(global)?;
        Some(box_list_scope(cwd.as_ref())?)
    };
    ensure_daemon(global)?;
    let hosts = crate::cmd::list::local_hosts(global)?;
    // BCLI-026: `--parent` names a box as every box verb does, so it
    // resolves over the same hosts before the listing reads them.
    let parent = resolve_list_parent(hosts.clone(), args.parent.as_deref(), verb)
        .await?
        .zip(args.parent.clone());
    let listing = BoxListing {
        filter,
        verb,
        current: scope.clone().or_else(|| current_project(global)),
        scope,
        box_type: args.box_type.as_deref(),
        parent,
        output: args.output(),
    };
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    box_list_on_hosts(hosts, listing, &mut out, &mut err).await
}

/// What one listing asks for.
pub(crate) struct BoxListing<'a> {
    /// The noun the listing was typed under.
    pub(crate) filter: TypeFilter,
    /// The command as typed, for the log.
    pub(crate) verb: &'static str,
    /// The project whose boxes are listed, every project when `None`.
    pub(crate) scope: Option<paths::HostAbsPath>,
    /// The root of the project the command runs in, whose boxes the table
    /// lists first.
    pub(crate) current: Option<paths::HostAbsPath>,
    /// `--type`.
    pub(crate) box_type: Option<&'a str>,
    /// The box id `--parent` resolved to, and the address as the person
    /// typed it.
    pub(crate) parent: Option<(boxes::SessionId, String)>,
    pub(crate) output: Option<BoxListOutputFormat>,
}

/// The listing over the local `hosts`: the table, or its JSON array. A
/// host other than the selected one that does not answer is named on
/// `err`, and the list goes on without it.
pub(crate) async fn box_list_on_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    listing: BoxListing<'_>,
    out: &mut dyn std::io::Write,
    mut err: &mut dyn std::io::Write,
) -> Result<(), anyhow::Error> {
    let BoxListing {
        filter,
        verb,
        scope,
        current,
        box_type,
        parent,
        output,
    } = listing;
    let scoped = scope.is_some();
    let listed = listed_boxes_on_hosts(hosts, scope.clone(), &mut err).await?;
    let keep = BoxListFilter {
        noun: filter,
        box_type,
        parent: parent.as_ref().map(|(box_id, _)| *box_id),
    };
    // The filter keeps rows, so a running build box matches as a row of
    // its own (BCLI-026, NET-171).
    let rows = keep.rows(&listed);
    tracing::info!(verb, outcome = "ok", boxes = rows.len());
    let mut out = out;
    let noun = filter.noun();
    match output {
        Some(BoxListOutputFormat::Json) => render_box_rows_json(&mut out, &rows)?,
        _ if rows.is_empty() && keep.is_set() => {
            let address = parent.as_ref().map(|(_, address)| address.as_str());
            let line = no_match_line(&filter.named("box"), box_type, address, scoped);
            writeln!(out, "{line}")?;
        }
        // gominimal/minimal#4006: outside a project the listing is of the
        // boxes started in this folder, so it does not say "this project".
        _ if rows.is_empty() && scope.as_ref().is_some_and(|root| !is_project_root(root)) => {
            let all = format!("min {noun} list --all");
            writeln!(out, "{}", empty_folder_list(&filter.named("box"), &all))?;
        }
        _ if rows.is_empty() => writeln!(out, "{}", empty_list_line(filter, scoped))?,
        _ => render_box_rows_in(
            &mut out,
            &rows,
            scoped,
            BoxListView::of(output),
            home().as_deref(),
            &stdout_look(&box_list_wide_command(scoped, &keep), current),
        )?,
    }
    Ok(())
}

/// The command the footer of a listing's table names for the wide view. It
/// keeps the noun, `--type` and the resolved `--parent`, so it lists the
/// same boxes as the table it follows.
pub(crate) fn box_list_wide_command(scoped: bool, filter: &BoxListFilter<'_>) -> String {
    let noun = filter.noun.noun();
    let all = if scoped { "" } else { " --all" };
    let box_type = filter
        .box_type
        .map(|box_type| format!(" --type {box_type}"))
        .unwrap_or_default();
    let parent = filter
        .parent
        .map(|box_id| format!(" --parent {box_id}"))
        .unwrap_or_default();
    format!("min {noun} list{all}{box_type}{parent} -o wide")
}

/// The line a listing prints when the noun of `filter` has no box: for the
/// current project when `scoped`, else for the local hosts. Under a type
/// noun it names the type, so a project with boxes of another type does
/// not read as empty.
pub(crate) fn empty_list_line(filter: TypeFilter, scoped: bool) -> String {
    let boxes = filter.named("boxes");
    if scoped {
        format!(
            "This project has no {boxes}. \
             Run `min {noun} list --all` to list the {boxes} of every project.",
            noun = filter.noun()
        )
    } else {
        format!("No {boxes} on this machine.")
    }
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

    /// Whether the noun of `filter` covers the row. A build box is a box
    /// of its own type, so no type noun covers it (BOX-210).
    fn is_admitted_by(&self, filter: TypeFilter) -> bool {
        match self {
            Self::Record(listed) => filter.admits_box(&listed.record),
            Self::Build(..) => filter.type_noun().is_none(),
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

/// What the noun, `--type` and `--parent` keep of a listing (BCLI-026,
/// BCLI-030).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BoxListFilter<'a> {
    /// Keep only the boxes the command's noun covers.
    pub noun: TypeFilter,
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

    /// Whether the noun covers `row`, and `row` matches every set flag.
    pub(crate) fn keeps(&self, row: &BoxRow<'_>) -> bool {
        row.is_admitted_by(self.noun)
            && self
                .box_type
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

/// The lines a scoped listing prints when the folder it runs in is not in
/// a project and no `noun` was started there: `box` for `min box list`,
/// `session box` or `task box` for the type nouns. `all` is the command
/// that lists every project's.
pub(crate) fn empty_folder_list(noun: &str, all: &str) -> String {
    format!(
        "This folder is not in a project. No {noun} was started in it. \
         Run `{all}` to list the {noun}es of every project."
    )
}

/// Whether `root`, the root a scoped listing sends, holds a project's
/// `minimal.toml`. Outside a project [`box_list_scope`] sends the folder
/// itself, which holds none.
pub(crate) fn is_project_root(root: &paths::HostAbsPath) -> bool {
    let root = std::path::PathBuf::from(root.to_string());
    root.join(mfile::MFILE_NAME).is_file()
        || root.join(".minimal").join(mfile::MFILE_NAME).is_file()
}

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

#[cfg(test)]
/// Writes the listing as one table (gominimal/minimal#4006), in
/// plain words: see [`render_box_rows_in`].
pub(crate) fn render_box_list(
    out: &mut impl std::io::Write,
    boxes: &[ListedBox],
    scoped: bool,
    view: BoxListView,
    home: Option<&camino::Utf8Path>,
) -> std::io::Result<()> {
    render_box_rows_in(
        out,
        &box_rows(boxes),
        scoped,
        view,
        home,
        &ListLook::plain(),
    )
}

/// [`render_box_list`] in `look`.
pub(crate) fn render_box_list_in(
    out: &mut impl std::io::Write,
    boxes: &[ListedBox],
    scoped: bool,
    view: BoxListView,
    home: Option<&camino::Utf8Path>,
    look: &ListLook<'_>,
) -> std::io::Result<()> {
    render_box_rows_in(out, &box_rows(boxes), scoped, view, home, look)
}

/// How a box table looks (gominimal/minimal#4006): the style of stdout,
/// the command the footer names for the wide view, and the resource pools
/// the footer names.
#[derive(Debug, Clone)]
pub(crate) struct ListLook<'a> {
    /// The symbols and colour of the stream the table goes to.
    pub(crate) style: crate::human_output::Style,
    /// The command that prints the wide view, such as `min ls -o wide`,
    /// which the default view's footer names.
    pub(crate) wide: Option<&'a str>,
    /// The resource pool of each host that reported one, which `min ls`'s
    /// footer names (Karl's ruling on gominimal/minimal#4211).
    pub(crate) pools: Vec<PoolFigures>,
    /// The `Box names:` lines `min ls -o wide`'s footer ends with: how a
    /// `<box>.min.internal` name opens on each host (Karl's ruling on
    /// gominimal/minimal#4258). The default view prints none.
    pub(crate) names: Vec<String>,
    /// The root of the project the command runs in, whose boxes the table
    /// lists first.
    pub(crate) current: Option<paths::HostAbsPath>,
}

/// One host's resource pool as the footer of `min ls` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PoolFigures {
    /// `VM`, `VM <name>` when several VMs report a pool, or `host` for the
    /// native daemon.
    pub(crate) label: String,
    /// The CPU cores the pool holds.
    pub(crate) cpus: u32,
    /// The pool's memory, as `format_memory` writes it.
    pub(crate) memory: String,
    /// The boxes the host's listing holds.
    pub(crate) boxes: usize,
}

impl PoolFigures {
    /// `VM: 2 CPUs, 32 GiB shared`.
    fn shared(&self) -> String {
        let cpus = if self.cpus == 1 { "CPU" } else { "CPUs" };
        format!(
            "{}: {} {cpus}, {} shared",
            self.label, self.cpus, self.memory
        )
    }

    /// `VM: 2 CPUs, 32 GiB shared by 8 boxes`.
    fn shared_by(&self) -> String {
        let boxes = if self.boxes == 1 { "box" } else { "boxes" };
        format!("{} by {} {boxes}", self.shared(), self.boxes)
    }
}

/// The width the footer's one line keeps within: past it, the pools move
/// to lines of their own.
const FOOTER_WIDTH: usize = 80;

impl ListLook<'_> {
    #[cfg(test)]
    /// Words only, with no wide command and no pool in the footer.
    pub(crate) const fn plain() -> Self {
        Self {
            style: crate::human_output::Style::plain(),
            wide: None,
            pools: Vec::new(),
            names: Vec::new(),
            current: None,
        }
    }
}

/// The look of a table on this process's stdout, whose footer names
/// `wide`, with the boxes of the project at `current` first.
pub(crate) fn stdout_look(wide: &str, current: Option<paths::HostAbsPath>) -> ListLook<'_> {
    ListLook {
        style: crate::human_output::Style::for_stdout(),
        wide: Some(wide),
        pools: Vec::new(),
        names: Vec::new(),
        current,
    }
}

/// The root of the project the command runs in, as a scoped listing sends
/// it, or `None` when the folder here cannot be read. It prints nothing.
pub(crate) fn current_project(global: &GlobalArgs) -> Option<paths::HostAbsPath> {
    let cwd = crate::attach::cwd_host_path(global).ok()?;
    box_list_scope_quiet(cwd.as_ref()).ok()
}

/// The lines of a default table's footer, without colour: the counts, the
/// one pool when it fits, and the wide view's command on one line, within
/// [`FOOTER_WIDTH`]. When it does not fit, or several hosts report a pool,
/// each pool takes a line of its own, with the boxes it is shared by.
pub(crate) fn footer_lines(
    total: usize,
    running: usize,
    wide: Option<&str>,
    pools: &[PoolFigures],
) -> Vec<String> {
    let counts = format!(
        "{} · {running} running",
        if total == 1 {
            "1 box".to_owned()
        } else {
            format!("{total} boxes")
        }
    );
    let pointer = wide.map(|wide| format!("{wide} for ids and addresses"));
    let join = |parts: Vec<&str>| parts.join(" · ");
    if let [pool] = pools {
        let shared = pool.shared();
        let mut parts = vec![counts.as_str(), shared.as_str()];
        parts.extend(pointer.as_deref());
        let one = join(parts);
        if one.chars().count() <= FOOTER_WIDTH {
            return vec![one];
        }
    }
    let mut parts = vec![counts.as_str()];
    parts.extend(pointer.as_deref());
    let mut lines = vec![join(parts)];
    lines.extend(pools.iter().map(PoolFigures::shared_by));
    lines
}

/// The lines of a wide table's footer, without colour (Karl's ruling on
/// gominimal/minimal#4258): the counts, with no pointer to the view it is,
/// then each pool on a line of its own, as the default view's own `VM:`
/// line reads, then the `names` lines.
pub(crate) fn wide_footer_lines(
    total: usize,
    running: usize,
    pools: &[PoolFigures],
    names: &[String],
) -> Vec<String> {
    let mut lines = footer_lines(total, running, None, &[]);
    lines.extend(pools.iter().map(PoolFigures::shared_by));
    lines.extend(names.iter().cloned());
    lines
}

/// The columns a table shows (gominimal/minimal#3937, #4006): the default
/// view, which aims to fit 80 columns, or the wide view that `-o wide` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoxListView {
    /// `NAME STATE TYPE ENTRY PROJECT`.
    Default,
    /// `ID NAME STATE TYPE ENTRY PROJECT NETWORK ADDRESS PROVIDER HOST
    /// PARENT LAST ACTIVITY`, with every box's egress posture under NETWORK
    /// in `min box show --network`'s words.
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

/// The home directory a project line abbreviates to `~`.
pub(crate) fn home() -> Option<camino::Utf8PathBuf> {
    std::env::home_dir().and_then(|home| camino::Utf8PathBuf::from_path_buf(home).ok())
}

/// A box's state as a table cell and as `min box show`'s first line
/// (gominimal/minimal#4006): the words, whether the box runs, and the
/// colour the words take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoxStateWords {
    /// The words, such as `exited 3` or `stopped (hangup)`.
    pub(crate) words: String,
    /// Whether the box runs, which picks the `●` mark over `○`.
    pub(crate) running: bool,
    /// The colour: green running, red for a failure, dim at rest.
    pub(crate) tone: crate::human_output::Tone,
}

/// The name of how a box ended, when its record says it: the signal that
/// ended it, or the signal an exit code above 128 stands for, as
/// `hangup`, `killed` or `terminated`. A signal with no name is
/// `signal <n>`. `None` for a plain exit.
fn ending_signal(entry: &minimald_rpc::BoxListingEntry) -> Option<String> {
    if let Some(signal) = entry.signal {
        return Some(
            u8::try_from(signal)
                .ok()
                .and_then(super::show::signal_word)
                .map_or_else(|| format!("signal {signal}"), str::to_owned),
        );
    }
    entry
        .exit_code
        .and_then(|code| u8::try_from(code).ok())
        .and_then(|code| code.checked_sub(128))
        .and_then(super::show::signal_word)
        .map(str::to_owned)
}

/// The STATE cell of a box (gominimal/minimal#4006): `running`, `stopped`,
/// `stopped (hangup)`, `exited 0`, `exited 3`, `exited 137 (killed)`,
/// `exited (timeout)` or `exited (out of memory)`. A running box is green,
/// a box that failed red, and any other box at rest dim.
pub(crate) fn box_state_words(entry: &minimald_rpc::BoxListingEntry) -> BoxStateWords {
    use crate::human_output::Tone;
    let reason = entry.reason.as_deref();
    let (words, tone) = match entry.state.as_str() {
        "running" => ("running".to_owned(), Tone::Good),
        "exited" => match (reason, entry.exit_code) {
            (Some("timeout"), _) => ("exited (timeout)".to_owned(), Tone::Bad),
            (Some("oom"), _) => ("exited (out of memory)".to_owned(), Tone::Bad),
            (_, Some(0)) => ("exited 0".to_owned(), Tone::Dim),
            (_, Some(code)) => match ending_signal(entry) {
                Some(name) => (format!("exited {code} ({name})"), Tone::Bad),
                None => (format!("exited {code}"), Tone::Bad),
            },
            (_, None) => match ending_signal(entry) {
                Some(name) => (format!("exited ({name})"), Tone::Bad),
                None => ("exited".to_owned(), Tone::Dim),
            },
        },
        "stopped" => {
            let why = match (reason, ending_signal(entry), entry.exit_code) {
                (Some(reason), _, _) if !matches!(reason, "exit" | "stopped") => {
                    Some(reason.replace('_', " "))
                }
                (_, Some(name), _) => Some(name),
                (_, None, Some(code)) => Some(format!("exit {code}")),
                (_, None, None) => None,
            };
            (
                why.map_or_else(|| "stopped".to_owned(), |why| format!("stopped ({why})")),
                Tone::Dim,
            )
        }
        // `pending` and `materializing`: the box is on its way.
        other => (other.to_owned(), Tone::Plain),
    };
    BoxStateWords {
        words,
        running: entry.state == "running",
        tone,
    }
}

/// The cells of one row, in the order [`BoxListView::Wide`] prints them.
struct RowCells {
    name: String,
    entry: String,
    box_type: String,
    state: BoxStateWords,
    /// The egress posture in `min box show --network`'s words, which the
    /// wide view's NETWORK column shows for every box.
    egress: String,
    id: String,
    address: String,
    parent: String,
    provider: String,
    host: String,
    last_activity: String,
    project: ProjectCell,
}

/// The PROJECT cell (gominimal/minimal#4006): the project's name, then
/// its root in parentheses, the root written from `~` when it is under the
/// home directory. A record that keeps only one of them shows that one, and
/// a record with neither shows `-`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProjectCell {
    name: Option<String>,
    root: Option<String>,
}

impl ProjectCell {
    fn of(entry: &minimald_rpc::BoxListingEntry, home: Option<&camino::Utf8Path>) -> Self {
        // A project file controls these values, so a control character in
        // them prints as its escape.
        let shown = |value: &str| crate::human_output::escape_controls(value);
        Self {
            name: entry.project_name.as_deref().map(shown),
            root: entry.project_root.as_ref().map(|root| {
                shown(&crate::cmd::list::display_with_home_tilde(
                    camino::Utf8Path::new(&root.to_string()),
                    home,
                ))
            }),
        }
    }

    /// `<name> (<root>)`, the part in parentheses dim in `style`.
    fn render(&self, style: crate::human_output::Style) -> String {
        match (&self.name, &self.root) {
            (Some(name), Some(root)) => format!("{name} {}", style.dim(&format!("({root})"))),
            (Some(name), None) => name.clone(),
            (None, Some(root)) => root.clone(),
            (None, None) => NO_VALUE.to_string(),
        }
    }
}

impl RowCells {
    fn of(row: &BoxRow<'_>, home: Option<&camino::Utf8Path>) -> Self {
        let none = || NO_VALUE.to_string();
        // A box or a project file controls these values, so a control
        // character in them prints as its escape.
        let shown = |value: &str| crate::human_output::escape_controls(value);
        match *row {
            BoxRow::Record(listed) => {
                let entry = &listed.record;
                let network = entry.network.as_ref();
                Self {
                    name: entry.name.as_deref().map_or_else(none, shown),
                    entry: entry.entry.as_deref().map_or_else(none, shown),
                    box_type: entry.box_type.as_deref().map_or_else(none, shown),
                    state: box_state_words(entry),
                    egress: super::policy::egress_posture_cell(
                        network.and_then(|network| network.egress_posture),
                        entry.host_ip_enforcement,
                    ),
                    id: entry.box_id.to_string(),
                    address: network
                        .and_then(|network| network.loopback_address)
                        .map_or_else(none, |address| address.to_string()),
                    parent: entry.parent.map_or_else(none, |parent| parent.to_string()),
                    provider: listed.provider.clone(),
                    host: listed.host.clone(),
                    last_activity: entry.last_activity.map_or_else(none, last_activity_cell),
                    project: ProjectCell::of(entry, home),
                }
            }
            // NET-171: a build box has no record, so its row names its
            // package and its requesting box. It has no address of its own
            // to show, and its reach follows its requesting box.
            BoxRow::Build(listed, build) => Self {
                name: shown(&build.package),
                entry: none(),
                box_type: boxes::BUILD_BOX_TYPE.to_string(),
                state: BoxStateWords {
                    words: "running".to_owned(),
                    running: true,
                    tone: crate::human_output::Tone::Good,
                },
                egress: none(),
                id: none(),
                address: none(),
                parent: listed.record.box_id.to_string(),
                provider: listed.provider.clone(),
                host: listed.host.clone(),
                last_activity: none(),
                project: ProjectCell::of(&listed.record, home),
            },
        }
    }

    /// The cells in `view`, in [`box_list_header`]'s order, with the STATE
    /// cell's mark in `style`, and the PROJECT cell plain:
    /// [`ProjectCell::render`] styles it as the line prints.
    fn cells(&self, view: BoxListView, style: crate::human_output::Style) -> Vec<String> {
        let state = style.marked(self.state.running, &self.state.words);
        let project = self.project.render(crate::human_output::Style::plain());
        match view {
            BoxListView::Default => vec![
                self.name.clone(),
                state,
                self.box_type.clone(),
                self.entry.clone(),
                project,
            ],
            BoxListView::Wide => vec![
                self.id.clone(),
                self.name.clone(),
                state,
                self.box_type.clone(),
                self.entry.clone(),
                project,
                self.egress.clone(),
                self.address.clone(),
                self.provider.clone(),
                self.host.clone(),
                self.parent.clone(),
                self.last_activity.clone(),
            ],
        }
    }
}

/// The network of a box in the words `min box show` prints
/// (gominimal/minimal#4006): `none` for a box with no network, for a box
/// with an address of its own `own IP` and what it may reach, and for a
/// host-address box what it may reach, `all hosts (the default)` when it
/// declared nothing, with `per-box enforcement none` where this host cannot
/// enforce its rules per box (NET-079, NET-146). Empty when the daemon did
/// not report the box's network.
pub(crate) fn network_words(entry: &minimald_rpc::BoxListingEntry) -> String {
    use minimald_rpc::EgressPosture;
    let network = entry.network.as_ref();
    let Some(posture) = network.and_then(|network| network.egress_posture) else {
        return String::new();
    };
    // A host-address box reports its enforcement. Every other box with a
    // network has an address of its own, a published one included, whose
    // address is no fallback either, so `at_fallback` cannot tell them apart.
    let host_address = entry.host_ip_enforcement.is_some();
    let reach = match posture {
        EgressPosture::NoNetwork => return "none".to_owned(),
        EgressPosture::AllowAllDefault if host_address => {
            return "all hosts (the default)".to_owned();
        }
        EgressPosture::AllowAllDefault => "all hosts",
        EgressPosture::DenyAllDefault | EgressPosture::DenyAll => "no hosts",
        EgressPosture::DeclaredRules => "allow list",
    };
    let mut words = if host_address {
        reach.to_owned()
    } else {
        format!("own IP · {reach}")
    };
    if entry.host_ip_enforcement == Some(boxes::HostIpEnforcement::None) {
        words.push_str(" · per-box enforcement none");
    }
    words
}

/// The header of a table in `view` (Karl's rulings on
/// gominimal/minimal#4211, #4258). The default view is `NAME STATE TYPE
/// ENTRY PROJECT`: STATE beside the name, the column people scan. The wide
/// view puts the id first, then the default view's columns in the same
/// order, then every box's egress posture as NETWORK, its address,
/// provider, host, parent and last activity.
fn box_list_header(view: BoxListView) -> &'static [&'static str] {
    // arch.md: "Every row shows the box's project and entry beside its
    // name". In the default view PROJECT is the last column, so a narrow
    // terminal cuts the root first.
    match view {
        BoxListView::Default => &["NAME", "STATE", "TYPE", "ENTRY", "PROJECT"],
        BoxListView::Wide => &[
            "ID",
            "NAME",
            "STATE",
            "TYPE",
            "ENTRY",
            "PROJECT",
            "NETWORK",
            "ADDRESS",
            "PROVIDER",
            "HOST",
            "PARENT",
            "LAST ACTIVITY",
        ],
    }
}

/// A project as a record names it: its root and its name.
type ProjectKey<'a> = (Option<&'a paths::HostAbsPath>, Option<&'a str>);

/// `rows` in the order a table prints them: the current project's boxes
/// first, then each other project's, the project whose first box is the
/// oldest first, then the boxes whose record names no project. Within a
/// project the boxes go by creation, each box's build boxes after it. A box
/// id is a UUIDv7, so its order is the order of creation.
fn ordered_rows<'a>(rows: &[BoxRow<'a>], current: Option<&paths::HostAbsPath>) -> Vec<BoxRow<'a>> {
    let record = |row: &BoxRow<'a>| match *row {
        BoxRow::Record(listed) | BoxRow::Build(listed, _) => &listed.record,
    };
    let project = |entry: &'a minimald_rpc::BoxListingEntry| {
        (entry.project_root.as_ref(), entry.project_name.as_deref())
    };
    // Each project's oldest box, which orders the projects.
    let mut first: Vec<(ProjectKey<'a>, boxes::SessionId)> = Vec::new();
    for row in rows {
        let entry = record(row);
        let key = project(entry);
        match first.iter_mut().find(|(project, _)| *project == key) {
            Some((_, oldest)) => *oldest = (*oldest).min(entry.box_id),
            None => first.push((key, entry.box_id)),
        }
    }
    let rank = |entry: &'a minimald_rpc::BoxListingEntry| {
        let key = project(entry);
        let place = match key {
            (Some(root), _) if Some(root) == current => 0,
            (None, None) => 2,
            _ => 1,
        };
        let oldest = first
            .iter()
            .find(|(project, _)| *project == key)
            .map(|(_, oldest)| *oldest);
        (place, oldest, entry.box_id)
    };
    let mut ordered = rows.to_vec();
    // A stable sort keeps each record before its build boxes.
    ordered.sort_by_key(|row| rank(record(row)));
    ordered
}

/// Writes `rows` as one table (gominimal/minimal#4006): one header row,
/// then one row for each box, ordered by [`ordered_rows`], so a project's
/// boxes stay together. A dim footer counts the boxes and the running ones,
/// and names the wide view's command when `look` has one. With no box, one
/// line says so: for the current project when `scoped`, else for the host.
pub(crate) fn render_box_rows_in(
    out: &mut impl std::io::Write,
    rows: &[BoxRow<'_>],
    scoped: bool,
    view: BoxListView,
    home: Option<&camino::Utf8Path>,
    look: &ListLook<'_>,
) -> std::io::Result<()> {
    let style = look.style;
    if rows.is_empty() {
        if scoped {
            writeln!(out, "{EMPTY_PROJECT_LIST}")?;
        } else {
            writeln!(out, "{EMPTY_HOST_LIST}")?;
        }
        // The wide view says how box names open with no box listed too.
        if view == BoxListView::Wide && !look.names.is_empty() {
            writeln!(out)?;
            for line in &look.names {
                writeln!(out, "{}", style.dim(line))?;
            }
        }
        return Ok(());
    }
    let cells: Vec<RowCells> = ordered_rows(rows, look.current.as_ref())
        .iter()
        .map(|row| RowCells::of(row, home))
        .collect();
    let header: Vec<String> = box_list_header(view)
        .iter()
        .map(|cell| (*cell).to_owned())
        .collect();
    let texts: Vec<Vec<String>> = cells.iter().map(|row| row.cells(view, style)).collect();
    let mut widths: Vec<usize> = header.iter().map(|cell| cell.chars().count()).collect();
    for row in &texts {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    // The STATE cell is the one a row colours, and PROJECT has its root dim.
    let state_column = header.iter().position(|cell| cell == "STATE");
    let project_column = header.iter().position(|cell| cell == "PROJECT");
    // The last non-empty cell ends the line, so no line ends in spaces.
    let line = |cells: &[String], row: Option<&RowCells>| {
        let last = cells.iter().rposition(|cell| !cell.is_empty()).unwrap_or(0);
        let mut text = String::new();
        for (index, (cell, width)) in cells.iter().zip(&widths).enumerate().take(last + 1) {
            match row {
                Some(row) if Some(index) == state_column => {
                    text.push_str(&style.tone(row.state.tone, cell));
                }
                Some(row) if Some(index) == project_column => {
                    text.push_str(&row.project.render(style));
                }
                _ => text.push_str(cell),
            }
            if index < last {
                let pad = width.saturating_sub(cell.chars().count());
                text.push_str(&" ".repeat(pad + 2));
            }
        }
        text
    };
    writeln!(out, "{}", line(&header, None))?;
    for (row, text) in cells.iter().zip(&texts) {
        writeln!(out, "{}", line(text, Some(row)))?;
    }
    let running = cells.iter().filter(|row| row.state.running).count();
    // The wide view shows the ids, so its footer names no command for them.
    // It ends with how box names open (Karl's ruling on
    // gominimal/minimal#4258).
    let lines = match view {
        BoxListView::Default => footer_lines(cells.len(), running, look.wide, &look.pools),
        BoxListView::Wide => wide_footer_lines(cells.len(), running, &look.pools, &look.names),
    };
    writeln!(out)?;
    for line in &lines {
        writeln!(out, "{}", style.dim(line))?;
    }
    Ok(())
}

#[cfg(test)]
/// [`render_box_rows_in`] in plain words.
pub(crate) fn render_box_rows(
    out: &mut impl std::io::Write,
    rows: &[BoxRow<'_>],
    scoped: bool,
    view: BoxListView,
    home: Option<&camino::Utf8Path>,
) -> std::io::Result<()> {
    render_box_rows_in(out, rows, scoped, view, home, &ListLook::plain())
}

/// The LAST ACTIVITY cell: when the box's terminal last wrote output, else
/// last read input, in local time, as `min ls` printed it.
pub(crate) fn last_activity_cell(at: chrono::DateTime<chrono::Utc>) -> String {
    at.with_timezone(&chrono::Local)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

#[cfg(test)]
/// The PROJECT cell of a record and of its build boxes
/// (gominimal/minimal#3937): `<project name> (<project root>)`, the root
/// written from `~` when it is under `home`. A record that keeps only one
/// of them shows that one, and a record with neither shows `-`.
pub(crate) fn project_cell(
    entry: &minimald_rpc::BoxListingEntry,
    home: Option<&camino::Utf8Path>,
) -> String {
    ProjectCell::of(entry, home).render(crate::human_output::Style::plain())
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

#[cfg(test)]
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
        super::super::show::created_words(super::super::show::box_created(id).expect("a UUIDv7 id"))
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

    /// Whether a line of `text` holds exactly `words`, whatever the spaces
    /// between them.
    fn has_line(text: &str, words: &[&str]) -> bool {
        text.lines()
            .any(|line| line.split_whitespace().collect::<Vec<_>>() == words)
    }

    /// The box rows of a table: every line but the project lines and the
    /// header rows.
    /// The rows of a table: the lines after its header, up to the blank
    /// line above the footer.
    fn body_lines(table: &str) -> Vec<&str> {
        table
            .lines()
            .skip(1)
            .take_while(|line| !line.is_empty())
            .collect()
    }

    /// The wide table and the `-o json` array that `filter` gives for
    /// `listed`.
    fn filtered(
        filter: BoxListFilter<'_>,
        listed: &[ListedBox],
    ) -> (String, serde_json_lenient::Value) {
        let rows = filter.rows(listed);
        let mut table = Vec::new();
        render_box_rows(&mut table, &rows, false, BoxListView::Wide, None).unwrap();
        let mut json = Vec::new();
        render_box_rows_json(&mut json, &rows).unwrap();
        (
            String::from_utf8(table).unwrap(),
            serde_json_lenient::from_slice(&json).unwrap(),
        )
    }

    /// The wide command a typed listing's footer names keeps the noun and
    /// `--parent` with the resolved id, so it lists the same boxes.
    #[test]
    fn task_list_footer_keeps_the_parent() {
        let id = boxes::SessionId::parse_str("0199e0a0-0000-7000-8000-000000000001").unwrap();
        let under = |noun, parent| BoxListFilter {
            noun,
            box_type: None,
            parent,
        };
        assert_eq!(
            super::box_list_wide_command(false, &under(TypeFilter::TASK, Some(id))),
            format!("min task list --all --parent {id} -o wide")
        );
        assert_eq!(
            super::box_list_wide_command(true, &under(TypeFilter::TASK, None)),
            "min task list -o wide"
        );
        assert_eq!(
            super::box_list_wide_command(false, &under(TypeFilter::SESSION, None)),
            "min session list --all -o wide"
        );
    }

    /// The types of the rows a listing under `noun` keeps of `records`.
    fn kept_types(
        noun: TypeFilter,
        records: &[minimald_rpc::BoxListingEntry],
    ) -> Vec<Option<String>> {
        let listed: Vec<ListedBox> = records.iter().cloned().map(local).collect();
        BoxListFilter {
            noun,
            ..BoxListFilter::default()
        }
        .rows(&listed)
        .iter()
        .map(|row| row.box_type().map(str::to_owned))
        .collect()
    }

    /// BOX-210: `min session list` and `min task list` show boxes of their
    /// type only, so a session's running build boxes are not rows there.
    #[test]
    fn a_typed_listing_leaves_out_build_boxes() {
        let id = "0199e0a0-0000-7000-8000-000000000001";
        let records = [
            building(entry(id, None, "session", "running"), "claude-code"),
            entry(id, None, "task", "running"),
        ];
        assert_eq!(
            kept_types(TypeFilter::SESSION, &records),
            [Some("session".to_owned())]
        );
        assert_eq!(kept_types(TypeFilter::ANY, &records).len(), 3);
    }

    /// BCLI-030 (owner ruling 2026-12-03, gominimal/minimal#3997): a type
    /// noun lists the boxes of its own type and of the types built on it.
    /// A record of the built-in type with no root, as an older daemon
    /// sends it, is still listed. A box of another root, and a record with
    /// no type, is not.
    #[test]
    fn typed_records_cover_types_built_on_the_noun() {
        let id = "0199e0a0-0000-7000-8000-000000000001";
        let typed = |box_type: Option<&str>, root: Option<&str>| {
            let mut record = entry(id, None, box_type.unwrap_or_default(), "running");
            record.box_type = box_type.map(str::to_owned);
            record.type_root = root.map(str::to_owned);
            record
        };
        let records = [
            typed(Some("netsess"), Some("session")),
            typed(Some("session"), None),
            typed(Some("session"), Some("session")),
            typed(Some("ci"), Some("task")),
            typed(Some("task"), None),
            typed(Some("helper"), Some("agent")),
            typed(Some("orphan"), None),
            typed(None, None),
        ];
        let named = |names: &[&str]| -> Vec<Option<String>> {
            names.iter().map(|n| Some((*n).to_string())).collect()
        };
        assert_eq!(
            kept_types(TypeFilter::SESSION, &records),
            named(&["netsess", "session", "session"])
        );
        assert_eq!(
            kept_types(TypeFilter::TASK, &records),
            named(&["ci", "task"])
        );
        assert_eq!(kept_types(TypeFilter::ANY, &records).len(), records.len());
    }

    /// The records of `listed` whose own row `filter` keeps, in order.
    fn kept(filter: &BoxListFilter<'_>, listed: &[ListedBox]) -> Vec<ListedBox> {
        filter
            .rows(listed)
            .into_iter()
            .filter_map(|row| match row {
                BoxRow::Record(listed) => Some(listed.clone()),
                BoxRow::Build(..) => None,
            })
            .collect()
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
    /// gominimal/minimal#4006: the wide command the `min box list` footer
    /// names keeps `--type` and the resolved `--parent`, so it lists the
    /// same boxes as the table. With neither flag it is unchanged.
    #[test]
    fn box_list_footer_keeps_the_type_and_the_parent() {
        let id = boxes::SessionId::parse_str("0199e0a0-0000-7000-8000-000000000001").unwrap();
        let filtered = BoxListFilter {
            noun: TypeFilter::ANY,
            box_type: Some("task"),
            parent: Some(id),
        };
        assert_eq!(
            super::box_list_wide_command(false, &filtered),
            format!("min box list --all --type task --parent {id} -o wide")
        );
        let typed = BoxListFilter {
            noun: TypeFilter::ANY,
            box_type: Some("task"),
            parent: None,
        };
        assert_eq!(
            super::box_list_wide_command(true, &typed),
            "min box list --type task -o wide"
        );
        assert_eq!(
            super::box_list_wide_command(true, &BoxListFilter::default()),
            "min box list -o wide"
        );
        assert_eq!(
            super::box_list_wide_command(false, &BoxListFilter::default()),
            "min box list --all -o wide"
        );
    }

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
            noun: TypeFilter::ANY,
            box_type: Some("task"),
            parent: None,
        };
        assert!(filter.is_set());
        assert_eq!(kept(&filter, &listed), vec![local(task.clone())]);

        let filter = BoxListFilter {
            noun: TypeFilter::ANY,
            box_type: Some("session"),
            parent: None,
        };
        assert_eq!(kept(&filter, &listed), vec![local(session.clone())]);

        // No flag keeps every record.
        let filter = BoxListFilter::default();
        assert!(!filter.is_set());
        assert_eq!(kept(&filter, &listed), listed);

        // A running build box is a row of its own: `--type task` drops it,
        // and `--type build` keeps only it, in the table and in JSON.
        let listed = vec![local(task), local(building(session.clone(), "claude-code"))];
        let (table, json) = filtered(
            BoxListFilter {
                noun: TypeFilter::ANY,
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
                noun: TypeFilter::ANY,
                box_type: Some("build"),
                parent: None,
            },
            &listed,
        );
        let lines = body_lines(&table);
        assert_eq!(lines.len(), 1, "the build row: {table}");
        assert!(lines[0].contains("claude-code"), "{table}");
        assert!(lines[0].contains(" build "), "{table}");
        assert_eq!(
            types_and_names(&json),
            vec![("build".to_string(), "claude-code".to_string())]
        );

        // `--type session` keeps the session box and not its build box.
        let (table, json) = filtered(
            BoxListFilter {
                noun: TypeFilter::ANY,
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
                noun: TypeFilter::ANY,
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
            noun: TypeFilter::ANY,
            box_type: None,
            parent: Some(boxes::SessionId::parse_str(parent_id).unwrap()),
        };
        assert_eq!(
            kept(&filter, &listed),
            vec![local(task_child.clone()), local(session_child)]
        );

        let filter = BoxListFilter {
            noun: TypeFilter::ANY,
            box_type: Some("task"),
            parent: Some(boxes::SessionId::parse_str(parent_id).unwrap()),
        };
        assert_eq!(kept(&filter, &listed), vec![local(task_child.clone())]);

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
                noun: TypeFilter::ANY,
                box_type: None,
                parent: Some(boxes::SessionId::parse_str(parent_id).unwrap()),
            },
            &listed,
        );
        let lines = body_lines(&table);
        assert_eq!(lines.len(), 2, "the build box, the child: {table}");
        assert!(lines[0].contains("claude-code"), "{table}");
        assert!(
            lines[1].contains("0199e0a0-0000-7000-8000-000000000003"),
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
                noun: TypeFilter::ANY,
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
        assert_eq!(
            no_match_line("box", Some("task"), Some("web"), true),
            "No box of this project matches --type task --parent web."
        );
        assert_eq!(
            no_match_line("box", None, Some("web"), false),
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
        let cells: Vec<&str> = row.split_whitespace().collect();
        assert_eq!(cells[0], "-", "a build box has no id: {row}");
        assert_eq!(cells[1], "claude-code", "{row}");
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
ID                                    NAME          STATE                   TYPE     ENTRY  PROJECT         NETWORK  ADDRESS  PROVIDER  HOST    PARENT                                LAST ACTIVITY
0199e0a0-0000-7000-8000-000000000001  kept-session  stopped (terminated)    session  -      /home/dev/proj  -        -        local     local0  -                                     -
0199e0a0-0000-7000-8000-000000000002  -             exited 0                task     -      /home/dev/proj  -        -        local     local0  0199e0a0-0000-7000-8000-000000000001  -
0199e0a0-0000-7000-8000-000000000003  big-build     exited (out of memory)  task     -      /home/dev/proj  -        -        local     local0  -                                     -
0199e0b0-0000-7000-8000-000000000004  left-task     stopped                 task     -      /home/dev/proj  -        -        local     local0  -                                     -
0199e0c0-0000-7000-8000-000000000005  live          running                 session  -      -               -        -        local     local0  -                                     -

5 boxes · 1 running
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
kept-session  session · stopped (terminated)

  Project   /home/dev/proj
  Created   {created}
  Name      written
  Identity  none
  ID        0199e0a0-0000-7000-8000-000000000001

  → min box logs kept-session    what it printed
  → min box spec kept-session    the settings it ran with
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
0199e0a0-0000-7000-8000-000000000002  task · exited with code 0

  Project   /home/dev/proj
  Created   {created}
  Parent    0199e0a0-0000-7000-8000-000000000001
  Identity  unknown
  ID        0199e0a0-0000-7000-8000-000000000002

  Live execs
    exec-1  detached  sleep 60

  → min box logs 0199e0a0-0000-7000-8000-000000000002    what it printed
  → min box spec 0199e0a0-0000-7000-8000-000000000002    the settings it ran with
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
        // gominimal/minimal#4211: the default table ends each row with the
        // project. The network and the address are in `-o wide`.
        assert_eq!(
            text,
            "\
NAME  STATE    TYPE     ENTRY  PROJECT
api   running  session  -      ~/proj
off   running  task     -      ~/proj

2 boxes · 2 running
"
        );
        // gominimal/minimal#4006: the network in `min box show`'s words.
        let with = |posture, at_fallback, enforcement| {
            let mut record = entry(
                "0199e0a0-0000-7000-8000-000000000005",
                Some("n"),
                "session",
                "running",
            );
            record.network = Some(minimald_rpc::BoxNetworkFacts {
                loopback_address: None,
                egress_posture: Some(posture),
                at_fallback,
            });
            record.host_ip_enforcement = enforcement;
            network_words(&record)
        };
        use minimald_rpc::EgressPosture as P;
        let host = Some(boxes::HostIpEnforcement::PerBox);
        assert_eq!(
            with(P::AllowAllDefault, Some(false), host),
            "all hosts (the default)"
        );
        assert_eq!(with(P::NoNetwork, None, None), "none");
        assert_eq!(with(P::DeclaredRules, None, None), "own IP · allow list");
        assert_eq!(with(P::DenyAllDefault, None, None), "own IP · no hosts");
        assert_eq!(with(P::DeclaredRules, Some(false), host), "allow list");
        // A published own-IP box's address is no fallback either, and it
        // reports no enforcement, so it keeps "own IP".
        assert_eq!(
            with(P::AllowAllDefault, Some(false), None),
            "own IP · all hosts"
        );
        assert_eq!(
            with(P::DeclaredRules, Some(false), None),
            "own IP · allow list"
        );
        // Declared rules that this host cannot enforce per box say so.
        assert_eq!(
            with(
                P::DeclaredRules,
                Some(false),
                Some(boxes::HostIpEnforcement::None)
            ),
            "allow list · per-box enforcement none"
        );
        let mut out = Vec::new();
        render_box_list(&mut out, &listed, false, BoxListView::Wide, Some(home)).unwrap();
        let wide = String::from_utf8(out).unwrap();
        let rows = body_lines(&wide);
        assert!(
            rows[0].starts_with("0199e0a0-0000-7000-8000-000000000003  ")
                && rows[0].contains("  deny-all (default); per-box enforcement none  127.0.64.7  "),
            "{wide}"
        );
        assert!(rows[1].contains("  no network  "), "{wide}");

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
        let row = body_lines(&text)[0];
        // LAST ACTIVITY is the last column (gominimal/minimal#4258).
        assert!(
            row.ends_with(&format!("  {}", last_activity_cell(active))),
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

    /// gominimal/minimal#4006: `min box show -o json`, byte for byte, for
    /// an exited task box with a derived name and one live exec. A text
    /// change must leave these bytes as they are.
    #[test]
    fn json_output_fixture_box_show() {
        let mut record = named_boxes()[0].record.clone();
        record.state = "exited".to_string();
        record.reason = Some("exit".to_string());
        record.exit_code = Some(129);
        let shown = ShowBoxResponse {
            record,
            identity: BoxIdentity::None,
            live_execs: vec![minimald_rpc::LiveExec {
                id: "exec-1".to_string(),
                mode: minimald_rpc::exec::ExecMode::Detached,
                argv: vec!["sleep".to_string(), "60".to_string()],
            }],
            disk_bytes: Some(4096),
            missing_build_row: false,
            created_before_0_8: false,
        };
        let mut out = Vec::new();
        super::super::show::render_box_show_as(
            &mut out,
            BoxShowOutputFormat::Json,
            &shown,
            "local",
            "local0",
        )
        .unwrap();
        crate::cmd::output::json_fixtures::assert_fixture("box-show.json", &out);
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

    /// BCLI-001, BCLI-051: the listing prints the name, state, type, entry
    /// and project of each box, from every host, and `-o wide` puts the id
    /// first and adds the egress, address, provider, host, parent and last
    /// activity. `-o json`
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
NAME   STATE     TYPE     ENTRY  PROJECT
dev    running   session  -      /home/dev/proj
build  exited 0  task     -      /home/dev/proj

2 boxes · 1 running
"
        );
        // `-o wide` puts ID first, and adds every box's egress posture,
        // ADDRESS, PARENT, PROVIDER, HOST and LAST ACTIVITY
        // (gominimal/minimal#3937, gominimal/minimal#4211).
        let mut out = Vec::new();
        render_box_list(&mut out, &listed, true, BoxListView::Wide, None).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\
ID                                    NAME   STATE     TYPE     ENTRY  PROJECT         NETWORK  ADDRESS  PROVIDER      HOST                 PARENT  LAST ACTIVITY
0199e0a0-0000-7000-8000-000000000001  dev    running   session  -      /home/dev/proj  -        -        local-minvmd  local-minvmd0        -       -
0199e0a0-0000-7000-8000-000000000002  build  exited 0  task     -      /home/dev/proj  -        -        local-minvmd  alpha.local-minvmd0  -       -

2 boxes · 1 running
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
dev  session · running

  Project   /home/dev/proj
  Created   {created}
  Name      written
  Identity  unknown
  ID        0199e0a0-0000-7000-8000-000000000001

  → min box attach dev    open a terminal in it
  → min box spec dev      the settings it runs with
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
        // gominimal/minimal#4006: the signal is named, and the box has no
        // name, so its id heads the record.
        assert!(
            text.starts_with("0199e0a0-0000-7000-8000-000000000002  task · stopped (killed)\n"),
            "{text}"
        );
        assert!(
            has_line(
                &text,
                &[
                    "→",
                    "min",
                    "box",
                    "logs",
                    "0199e0a0-0000-7000-8000-000000000002",
                    "what",
                    "it",
                    "printed"
                ]
            ),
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

    /// BCLI-001: the table has TYPE and ENTRY after NAME, and PROJECT, the
    /// last column, shows the project name and its root, else the root. Under `-o json` each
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
NAME       STATE    TYPE     ENTRY    PROJECT
proj-lint  running  task     lint     proj (/home/dev/proj)
mine       running  session  default  web (/home/dev/proj)
old        stopped  session  -        /home/dev/proj

3 boxes · 2 running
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
proj-lint  task · running

  Project   proj  /home/dev/proj  (entry lint)
  Created   {created}
  Name      derived
  Identity  none
  ID        0199e0a0-0000-7000-8000-000000000001

  → min box attach proj-lint    open a terminal in it
  → min box spec proj-lint      the settings it runs with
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
        assert!(has_line(&text, &["Name", "written"]), "{text}");
        // gominimal/minimal#4006: a value the record does not carry is
        // left out, so no entry shows. With no project name, Project shows
        // the root alone.
        assert!(has_line(&text, &["Project", "/home/dev/proj"]), "{text}");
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
webapp  session · running

  Project   webapp  /home/dev/webapp  (entry default)
  Created   {created}
  Spec      not stored (created before Minimal 0.8)
  Name      written
  Identity  none
  ID        0199e0a0-0000-7000-8000-000000000001

  → min box attach webapp    open a terminal in it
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
        // gominimal/minimal#4006: an unknown spec is left out.
        assert!(!text.contains("Spec:"), "{text}");
    }
}

/// gominimal/minimal#4006: `min ls` and `min box show` as Karl's proposal
/// draws them, on a terminal with colour, on a terminal with `NO_COLOR`,
/// and piped.
#[cfg(test)]
pub(crate) mod look_tests {
    use super::*;
    use crate::human_output::Style;
    use minimald_rpc::BoxListingEntry;

    /// A terminal with colour, a terminal with `NO_COLOR`, and a pipe.
    pub(crate) const TERMINAL: Style = Style::forced(true, true);
    pub(crate) const NO_COLOR: Style = Style::forced(true, false);
    pub(crate) const PIPED: Style = Style::plain();

    pub(crate) use crate::human_output::marked;

    fn record(
        n: u8,
        name: &str,
        project: (&str, &str),
        box_type: &str,
        state: &str,
    ) -> BoxListingEntry {
        BoxListingEntry {
            box_id: boxes::SessionId::parse_str(&format!(
                "01a25c01-3d8d-7dd0-bf5a-bc13a802cc{n:02x}"
            ))
            .unwrap(),
            name: Some(name.to_owned()),
            box_type: Some(box_type.to_owned()),
            type_root: Some(box_type.to_owned()),
            parent: None,
            project_root: Some(paths::HostAbsPath::try_new(project.1).unwrap()),
            project_name: Some(project.0.to_owned()),
            entry: Some("default".to_owned()),
            name_origin: boxes::NameOrigin::Derived,
            state: state.to_owned(),
            reason: None,
            exit_code: None,
            signal: None,
            pty_enabled: box_type == "session",
            lifetime: None,
            build_boxes: Vec::new(),
            network: Some(minimald_rpc::BoxNetworkFacts {
                loopback_address: Some(std::net::Ipv4Addr::new(127, 0, 64, n)),
                egress_posture: Some(minimald_rpc::EgressPosture::AllowAllDefault),
                at_fallback: Some(false),
            }),
            host_ip_enforcement: Some(boxes::HostIpEnforcement::PerBox),
            title: None,
            last_activity: None,
        }
    }

    /// The boxes of the proposal's `min ls`.
    fn proposal_boxes() -> Vec<ListedBox> {
        let ux = ("ux-proj", "/home/dev/ux-proj");
        let mut own = record(2, "ux-proj-5", ux, "session", "running");
        own.network = Some(minimald_rpc::BoxNetworkFacts {
            loopback_address: Some(std::net::Ipv4Addr::new(127, 0, 64, 2)),
            egress_posture: Some(minimald_rpc::EgressPosture::DeclaredRules),
            at_fallback: Some(true),
        });
        own.host_ip_enforcement = None;
        let mut none = record(3, "netold", ux, "session", "running");
        none.network = Some(minimald_rpc::BoxNetworkFacts {
            loopback_address: None,
            egress_posture: Some(minimald_rpc::EgressPosture::NoNetwork),
            at_fallback: None,
        });
        none.host_ip_enforcement = None;
        let mut greet = record(5, "ux-proj-greet", ux, "task", "exited");
        greet.entry = Some("greet".to_owned());
        greet.reason = Some("exit".to_owned());
        greet.exit_code = Some(0);
        let mut fail = record(6, "ux-proj-fail", ux, "task", "exited");
        fail.entry = Some("fail".to_owned());
        fail.reason = Some("exit".to_owned());
        fail.exit_code = Some(3);
        let mut web = record(4, "web", ux, "session", "stopped");
        web.entry = Some("web".to_owned());
        web.reason = Some("stopped".to_owned());
        let mut keep = record(
            8,
            "keep",
            ("keep", "/home/dev/j3876-mac/keep"),
            "session",
            "stopped",
        );
        keep.reason = Some("stopped".to_owned());
        keep.exit_code = Some(129);
        [
            record(1, "ux-proj", ux, "session", "running"),
            own,
            none,
            web,
            greet,
            fail,
            record(
                7,
                "bench",
                ("box-bench", "/home/dev/box-bench"),
                "session",
                "running",
            ),
            keep,
        ]
        .into_iter()
        .map(|record| ListedBox {
            provider: "local-minvmd".to_owned(),
            host: "local-minvmd0".to_owned(),
            record,
        })
        .collect()
    }

    fn ls(style: Style, pools: Vec<PoolFigures>) -> String {
        let mut out = Vec::new();
        render_box_list_in(
            &mut out,
            &proposal_boxes(),
            false,
            BoxListView::Default,
            Some(camino::Utf8Path::new("/home/dev")),
            &ListLook {
                style,
                wide: Some("min ls -o wide"),
                pools,
                names: Vec::new(),
                current: None,
            },
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    /// Karl's rulings on gominimal/minimal#4211 and #4258: `min ls` is one
    /// table, with one header row, STATE beside the name and coloured,
    /// PROJECT last with its root dim, and a dim footer.
    #[test]
    fn ls_on_a_terminal_matches_the_proposal() {
        let text = ls(TERMINAL, Vec::new());
        assert_eq!(text.matches("NAME").count(), 1, "{text}");
        for code in ["\x1b[32m", "\x1b[31m", "\x1b[2m"] {
            assert!(text.contains(code), "{code:?} in {text:?}");
        }
        assert_eq!(
            marked(&text),
            "\
NAME           STATE               TYPE     ENTRY    PROJECT
ux-proj        {green}● running{/green}           session  default  ux-proj {dim}(~/ux-proj){/dim}
ux-proj-5      {green}● running{/green}           session  default  ux-proj {dim}(~/ux-proj){/dim}
netold         {green}● running{/green}           session  default  ux-proj {dim}(~/ux-proj){/dim}
web            {dim}○ stopped{/dim}           session  web      ux-proj {dim}(~/ux-proj){/dim}
ux-proj-greet  {dim}○ exited 0{/dim}          task     greet    ux-proj {dim}(~/ux-proj){/dim}
ux-proj-fail   {red}○ exited 3{/red}          task     fail     ux-proj {dim}(~/ux-proj){/dim}
bench          {green}● running{/green}           session  default  box-bench {dim}(~/box-bench){/dim}
keep           {dim}○ stopped (hangup){/dim}  session  default  keep {dim}(~/j3876-mac/keep){/dim}

{dim}8 boxes · 4 running · min ls -o wide for ids and addresses{/dim}
"
        );
        // Every line fits 80 columns. PROJECT is last, so only a long
        // project name or root could pass it.
        for line in text.lines() {
            let plain = marked(line);
            let visible = plain
                .split('{')
                .map(|part| part.split_once('}').map_or(part, |(_, rest)| rest))
                .collect::<String>();
            assert!(visible.chars().count() <= 80, "{visible}");
        }
    }

    /// Karl's ruling on gominimal/minimal#4211: the rows go by project,
    /// the current project first, then each other project in the order of
    /// its oldest box, then the boxes whose record names no project. Within
    /// a project the boxes go by creation, whatever order the hosts gave.
    #[test]
    fn ls_orders_rows_by_project_then_creation() {
        let mut listed = proposal_boxes();
        listed.reverse();
        let mut orphan = record(9, "orphan", ("x", "/x"), "session", "stopped");
        orphan.project_name = None;
        orphan.project_root = None;
        listed.insert(
            0,
            ListedBox {
                provider: "local-minvmd".to_owned(),
                host: "local-minvmd0".to_owned(),
                record: orphan,
            },
        );
        let names = |current: Option<&str>| {
            let mut out = Vec::new();
            render_box_list_in(
                &mut out,
                &listed,
                false,
                BoxListView::Default,
                None,
                &ListLook {
                    current: current.map(|root| paths::HostAbsPath::try_new(root).unwrap()),
                    ..ListLook::plain()
                },
            )
            .unwrap();
            String::from_utf8(out)
                .unwrap()
                .lines()
                .skip(1)
                .take_while(|line| !line.is_empty())
                .map(|line| line.split_whitespace().next().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let oldest_first = [
            "ux-proj",
            "ux-proj-5",
            "netold",
            "web",
            "ux-proj-greet",
            "ux-proj-fail",
            "bench",
            "keep",
            "orphan",
        ];
        assert_eq!(names(None), oldest_first);
        assert_eq!(
            names(Some("/home/dev/box-bench")),
            [
                "bench",
                "ux-proj",
                "ux-proj-5",
                "netold",
                "web",
                "ux-proj-greet",
                "ux-proj-fail",
                "keep",
                "orphan",
            ]
        );
    }

    /// `NO_COLOR` keeps the marks and drops the colour. Piped, the words
    /// stay, with no mark and no colour.
    #[test]
    fn ls_with_no_color_and_piped() {
        let no_color = ls(NO_COLOR, Vec::new());
        assert!(!no_color.contains('\x1b'), "{no_color:?}");
        assert!(
            no_color.contains(
                "\nux-proj-fail   ○ exited 3          task     fail     ux-proj (~/ux-proj)\n"
            ),
            "{no_color}"
        );
        assert!(no_color.contains("● running"), "{no_color}");
        let piped = ls(PIPED, Vec::new());
        assert!(!piped.contains('\x1b'), "{piped:?}");
        assert!(!piped.contains('●') && !piped.contains('○'), "{piped}");
        assert!(
            piped.contains(
                "\nux-proj-fail   exited 3          task     fail     ux-proj (~/ux-proj)\n"
            ),
            "{piped}"
        );
        assert!(
            piped.contains(
                "\nkeep           stopped (hangup)  session  default  keep (~/j3876-mac/keep)\n"
            ),
            "{piped}"
        );
    }

    /// The `Box names:` line of a host whose DNS service and HTTP proxy
    /// both serve, as `min ls -o wide` names it.
    const NAMES: &str = "Box names: <box>.min.internal through the DNS service on \
                         127.0.0.1:7656 and the HTTP proxy on 127.0.0.1:7654";

    fn wide(style: Style, pools: Vec<PoolFigures>, names: &[&str]) -> String {
        let mut out = Vec::new();
        render_box_list_in(
            &mut out,
            &proposal_boxes(),
            false,
            BoxListView::Wide,
            Some(camino::Utf8Path::new("/home/dev")),
            &ListLook {
                style,
                wide: Some("min ls -o wide"),
                pools,
                names: names.iter().map(|line| (*line).to_owned()).collect(),
                current: None,
            },
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    /// Karl's ruling on gominimal/minimal#4258: the wide view puts the id
    /// first, then the default view's columns in the same order, then the
    /// wide-only ones, and its footer names no command.
    #[test]
    fn ls_wide_puts_the_id_first_and_counts_only() {
        let text = wide(PIPED, vec![pool("VM", 8)], &[]);
        let header: Vec<&str> = text
            .lines()
            .next()
            .unwrap()
            .split("  ")
            .filter(|cell| !cell.is_empty())
            .map(str::trim)
            .collect();
        assert_eq!(
            header,
            [
                "ID",
                "NAME",
                "STATE",
                "TYPE",
                "ENTRY",
                "PROJECT",
                "NETWORK",
                "ADDRESS",
                "PROVIDER",
                "HOST",
                "PARENT",
                "LAST ACTIVITY",
            ],
            "{text}"
        );
        assert!(
            text.lines().nth(1).unwrap().starts_with("01a25c01-"),
            "{text}"
        );
        assert!(!text.contains("for ids and addresses"), "{text}");
        assert!(
            text.ends_with("\n\n8 boxes · 4 running\nVM: 2 CPUs, 32 GiB shared by 8 boxes\n"),
            "{text}"
        );
    }

    /// Karl's ruling on gominimal/minimal#4258: the footer of `min ls -o
    /// wide` is the counts line, the `VM:` line the default view prints when
    /// the pool takes a line of its own, and one `Box names:` line, each dim
    /// on a terminal, with no pointer to the wide view.
    #[test]
    fn ls_wide_footer_counts_only() {
        let footer = |text: &str| text.rsplit("\n\n").next().unwrap().to_owned();
        let one = wide(TERMINAL, vec![pool("VM", 8)], &[NAMES]);
        assert_eq!(
            marked(&footer(&one)),
            format!(
                "{{dim}}8 boxes · 4 running{{/dim}}\n\
                 {{dim}}VM: 2 CPUs, 32 GiB shared by 8 boxes{{/dim}}\n\
                 {{dim}}{NAMES}{{/dim}}\n"
            ),
            "{one:?}"
        );
        // A pool that would fit beside the counts still takes the default
        // view's own `VM:` line.
        assert_eq!(
            footer(&wide(PIPED, vec![pool("VM", 2)], &[])),
            "8 boxes · 4 running\nVM: 2 CPUs, 32 GiB shared by 2 boxes\n"
        );
        // Several VMs each take a line, named.
        let mut dev = pool("VM", 3);
        dev.label = "VM dev".to_owned();
        let mut default = pool("VM", 5);
        default.label = "VM default".to_owned();
        assert_eq!(
            footer(&wide(PIPED, vec![default, dev], &[])),
            "8 boxes · 4 running\nVM default: 2 CPUs, 32 GiB shared by 5 boxes\nVM dev: 2 \
             CPUs, 32 GiB shared by 3 boxes\n"
        );
        // No box listed: the wide view still says how box names open.
        let mut out = Vec::new();
        render_box_rows_in(
            &mut out,
            &[],
            false,
            BoxListView::Wide,
            None,
            &ListLook {
                names: vec![NAMES.to_owned()],
                ..ListLook::plain()
            },
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{EMPTY_HOST_LIST}\n\n{NAMES}\n")
        );
        // The default view prints no `Box names:` line.
        let mut out = Vec::new();
        render_box_rows_in(
            &mut out,
            &[],
            false,
            BoxListView::Default,
            None,
            &ListLook {
                names: vec![NAMES.to_owned()],
                ..ListLook::plain()
            },
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{EMPTY_HOST_LIST}\n")
        );
    }

    /// Karl's ruling on gominimal/minimal#4258, as its example draws `min
    /// ls -o wide` on a terminal with colour.
    #[test]
    fn ls_wide_on_a_terminal_matches_the_ruling() {
        let text = wide(TERMINAL, vec![pool("VM", 8)], &[NAMES]);
        assert_eq!(
            marked(&text),
            "\
ID                                    NAME           STATE               TYPE     ENTRY    PROJECT                  NETWORK              ADDRESS     PROVIDER      HOST           PARENT  LAST ACTIVITY
01a25c01-3d8d-7dd0-bf5a-bc13a802cc01  ux-proj        {green}● running{/green}           session  default  ux-proj {dim}(~/ux-proj){/dim}      allow-all (default)  127.0.64.1  local-minvmd  local-minvmd0  -       -
01a25c01-3d8d-7dd0-bf5a-bc13a802cc02  ux-proj-5      {green}● running{/green}           session  default  ux-proj {dim}(~/ux-proj){/dim}      declared rules       127.0.64.2  local-minvmd  local-minvmd0  -       -
01a25c01-3d8d-7dd0-bf5a-bc13a802cc03  netold         {green}● running{/green}           session  default  ux-proj {dim}(~/ux-proj){/dim}      no network           -           local-minvmd  local-minvmd0  -       -
01a25c01-3d8d-7dd0-bf5a-bc13a802cc04  web            {dim}○ stopped{/dim}           session  web      ux-proj {dim}(~/ux-proj){/dim}      allow-all (default)  127.0.64.4  local-minvmd  local-minvmd0  -       -
01a25c01-3d8d-7dd0-bf5a-bc13a802cc05  ux-proj-greet  {dim}○ exited 0{/dim}          task     greet    ux-proj {dim}(~/ux-proj){/dim}      allow-all (default)  127.0.64.5  local-minvmd  local-minvmd0  -       -
01a25c01-3d8d-7dd0-bf5a-bc13a802cc06  ux-proj-fail   {red}○ exited 3{/red}          task     fail     ux-proj {dim}(~/ux-proj){/dim}      allow-all (default)  127.0.64.6  local-minvmd  local-minvmd0  -       -
01a25c01-3d8d-7dd0-bf5a-bc13a802cc07  bench          {green}● running{/green}           session  default  box-bench {dim}(~/box-bench){/dim}  allow-all (default)  127.0.64.7  local-minvmd  local-minvmd0  -       -
01a25c01-3d8d-7dd0-bf5a-bc13a802cc08  keep           {dim}○ stopped (hangup){/dim}  session  default  keep {dim}(~/j3876-mac/keep){/dim}  allow-all (default)  127.0.64.8  local-minvmd  local-minvmd0  -       -

{dim}8 boxes · 4 running{/dim}
{dim}VM: 2 CPUs, 32 GiB shared by 8 boxes{/dim}
{dim}Box names: <box>.min.internal through the DNS service on 127.0.0.1:7656 and the HTTP proxy on 127.0.0.1:7654{/dim}
",
            "{text}"
        );
    }

    fn pool(label: &str, boxes: usize) -> PoolFigures {
        PoolFigures {
            label: label.to_owned(),
            cpus: 2,
            memory: crate::cmd::list::format_memory(32 * 1024 * 1024 * 1024),
            boxes,
        }
    }

    /// Karl's ruling on gominimal/minimal#4211: the footer names the
    /// resource pool, `VM:` on a VM host and `host:` on the native one,
    /// and moves it to a line of its own when the one line passes 80
    /// columns.
    #[test]
    fn ls_footer_names_the_pool() {
        // The proposal's footer with the pool passes 80 columns, so the
        // pool takes its own line, with the boxes it is shared by.
        assert_eq!(
            footer_lines(8, 6, Some("min ls -o wide"), &[pool("VM", 8)]),
            [
                "8 boxes · 6 running · min ls -o wide for ids and addresses",
                "VM: 2 CPUs, 32 GiB shared by 8 boxes",
            ]
        );
        assert_eq!(
            footer_lines(3, 0, Some("min ls -o wide"), &[pool("host", 3)]),
            [
                "3 boxes · 0 running · min ls -o wide for ids and addresses",
                "host: 2 CPUs, 32 GiB shared by 3 boxes",
            ]
        );
        // A footer that fits keeps the pool on its one line.
        assert_eq!(
            footer_lines(1, 1, None, &[pool("host", 1)]),
            ["1 box · 1 running · host: 2 CPUs, 32 GiB shared"]
        );
        assert_eq!(
            footer_lines(2, 1, None, &[pool("VM", 2)]),
            ["2 boxes · 1 running · VM: 2 CPUs, 32 GiB shared"]
        );
        // Several VMs each take a line, named.
        assert_eq!(
            footer_lines(
                4,
                2,
                Some("min ls -o wide"),
                &[pool("VM default", 3), pool("VM dev", 1)]
            ),
            [
                "4 boxes · 2 running · min ls -o wide for ids and addresses",
                "VM default: 2 CPUs, 32 GiB shared by 3 boxes",
                "VM dev: 2 CPUs, 32 GiB shared by 1 box",
            ]
        );
        // On a terminal every footer line is dim.
        let text = ls(TERMINAL, vec![pool("VM", 8)]);
        let tail: Vec<String> = text
            .lines()
            .rev()
            .take_while(|line| !line.is_empty())
            .map(marked)
            .collect();
        assert!(!tail.is_empty());
        for line in tail {
            assert!(
                line.starts_with("{dim}") && line.ends_with("{/dim}"),
                "{line}"
            );
        }
    }

    fn shown(record: BoxListingEntry) -> minimald_rpc::ShowBoxResponse {
        minimald_rpc::ShowBoxResponse {
            record,
            identity: minimald_rpc::BoxIdentity::None,
            disk_bytes: Some(176 * 1024),
            live_execs: Vec::new(),
            missing_build_row: false,
            created_before_0_8: false,
        }
    }

    /// The proposal's `min box show` for a task that failed: the name bold,
    /// the failure red, aligned lines, and two next steps.
    #[test]
    fn box_show_matches_the_proposal() {
        let mut fail = proposal_boxes().remove(5).record;
        fail.entry = Some("fail".to_owned());
        let details = super::super::show::ShowDetails {
            spec_stored: Some(true),
            ports: Some(Vec::new()),
            ..Default::default()
        };
        let render = |style| {
            let mut out = Vec::new();
            super::super::show::render_box_show_in(
                &mut out,
                &shown(fail.clone()),
                &details,
                "local-minvmd",
                "local-minvmd0",
                Some(camino::Utf8Path::new("/home/dev")),
                style,
            )
            .unwrap();
            String::from_utf8(out).unwrap()
        };
        let created = super::super::show::box_created(fail.box_id).unwrap();
        let created = {
            let local = created.with_timezone(&chrono::Local);
            if chrono::Datelike::year(&local) == chrono::Datelike::year(&chrono::Local::now()) {
                local.format("%b %-d %H:%M").to_string()
            } else {
                local.format("%b %-d %Y %H:%M").to_string()
            }
        };
        let text = render(TERMINAL);
        assert_eq!(
            marked(&text),
            format!(
                "\
{{bold}}ux-proj-fail{{/bold}}  task · {{red}}exited with code 3{{/red}}

  Project   ux-proj  {{dim}}~/ux-proj{{/dim}}  (entry fail)
  Created   {created}
  Disk      176.0 KiB
  Network   all hosts (the default)
  Name      derived
  Identity  none
  ID        {id}

  → min box logs ux-proj-fail    {{dim}}what it printed{{/dim}}
  → min box spec ux-proj-fail    {{dim}}the settings it ran with{{/dim}}
",
                id = fail.box_id
            )
        );
        let piped = render(PIPED);
        assert!(!piped.contains('\x1b'), "{piped:?}");
        assert!(
            piped.starts_with("ux-proj-fail  task · exited with code 3\n"),
            "{piped}"
        );
        let no_color = render(NO_COLOR);
        assert_eq!(no_color, piped, "box show has no state mark to keep");
    }
}
