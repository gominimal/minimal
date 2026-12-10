use super::*;

/// The default action for a bare `min` (no subcommand).
///
/// In a terminal (stdin and stdout are both TTYs, the same predicate the
/// attach picker uses) it routes into a session: the smart resolution rules
/// of `min session attach` with no argument (cwd match → attach, only
/// session → attach, ambiguity → picker), and when no sessions exist at all
/// it creates one from the current directory and attaches — equivalent to
/// `min session activate --attach .`, except the `minimal.toml` scaffold
/// offer is never made on this path.
///
/// Without a terminal it prints a read-only state report on stderr and exits
/// 0 — see [`cmd_bare_non_tty`]. `min --help` is unaffected: clap handles the
/// flag before dispatch ever reaches here.
pub(crate) async fn cmd_bare(global: &GlobalArgs) -> Result<(), anyhow::Error> {
    if !attach::can_pick_interactively() {
        return cmd_bare_non_tty(global).await;
    }

    ensure_daemon(global)?;
    let sock = client::resolve_socket_path(global.minimal_dir.as_deref(), global.use_minvmd())
        .context("Failed to resolve daemon socket path")?;
    let mut client = client::Client::connect(&sock)
        .await
        .context("Failed to connect to minimald")?;
    // Connects directly rather than through `connect_daemon` (it needs `sock`
    // for the attach hand-off), so the gate is applied by hand — this path can
    // end in an activation just as `min session activate` does. It rides on the
    // `ListSessions` this path had to send anyway; nothing here spends a round
    // trip on the version alone.
    let listed = list_sessions_version_gated(&mut client).await?;

    match resolve_smart_attach(&listed.sessions, global)? {
        SmartAttach::Attach(entry) => {
            tracing::info!(
                session_id = %entry.id,
                session_name = ?entry.name,
                "found session"
            );
            let host_asks = super::session::host_asks_box(global, entry.name.as_deref());
            box_via_ssh(
                daemon_host_kind(global),
                &sock,
                entry.id,
                None,
                global.config_dir.as_deref(),
                host_asks.as_deref(),
            )
            .await
        }
        // Two ways to land on create-and-attach: no sessions exist at all
        // (first run), or the ambiguity picker's `+ Create a new session`
        // row was chosen. Both activate for the cwd exactly as
        // `min session start` would (default sync, autogen
        // name) — but with the scaffold offer suppressed, unlike the same
        // picker row reached through `min session attach`: the one
        // keystroke into a session must not detour into config authoring.
        SmartAttach::CreateForCwd | SmartAttach::NoSessions => {
            drop(client);
            refuse_bare_start(&command_project_dir(global)?)?;
            let active =
                activate_box(global, BoxCreate::session(bare_activate_args(), false)).await?;
            enter_active_box(global, active).await
        }
    }
}

/// The `ActivateArgs` a bare `min` activates with when no sessions exist:
/// the flags a session start takes by default — default sync, autogen name,
/// default network — leaving the path to the `-C`/cwd resolution
/// `activate_box` already performs for a missing path argument.
pub(crate) fn bare_activate_args() -> ActivateArgs {
    ActivateArgs {
        name: None,
        path: None,
        skip_upload: false,
        network: None,
        ingress: Vec::new(),
        dynamic_ingress: None,
        dynamic_range: None,
        egress: crate::EgressArgs::default(),
        credentialed_upstream: false,
        loadout: Vec::new(),
        no_loadouts: false,
        no_hooks: false,
        no_prompt: false,
        attach: true,
    }
}

/// The non-TTY twin of the bare-`min` router: a read-only state report on
/// stderr, then exit 0. Nothing is created and nothing is mutated; stdout
/// stays empty so a pipeline capturing it sees nothing. Listing sessions
/// requires the daemon, so this takes the same client path `min ls` does
/// (which may autospawn) — when that fails, the header plus the error reach
/// stderr and the command exits nonzero, as `min ls` would.
pub(crate) async fn cmd_bare_non_tty(global: &GlobalArgs) -> Result<(), anyhow::Error> {
    let cwd = attach::cwd_host_path(global)?;
    let home = std::env::home_dir().and_then(|h| camino::Utf8PathBuf::from_path_buf(h).ok());
    let cwd_display = display_with_home_tilde(cwd.as_utf8_path(), home.as_deref());

    let listed = async {
        ensure_daemon(global)?;
        let mut client = connect_daemon(global).await?;
        use minimald_rpc::ListSessions;
        client
            .oneshot_rpc::<ListSessions>(())
            .await
            .context("ListSessions RPC failed")
    }
    .await;

    match listed {
        Ok(resp) => {
            let has_mfile = project_has_mfile(cwd.as_utf8_path());
            eprint!(
                "{}",
                render_bare_status(&cwd_display, &resp.sessions, &cwd, has_mfile)
            );
            Ok(())
        }
        Err(e) => {
            // The header still identifies what this output is; `main` prints
            // the error itself after the bubble-up.
            eprintln!("{}", bare_status_header(&cwd_display));
            Err(e)
        }
    }
}

/// The first line of the non-TTY state report.
pub(crate) fn bare_status_header(cwd_display: &str) -> String {
    format!("No terminal: not attaching. State for {cwd_display}:")
}

/// Render the bare-`min` non-TTY state report: header, the cwd's session and
/// blueprint state, and the exact next commands. Pure, so the unit tests can
/// assert the lines verbatim.
pub(crate) fn render_bare_status(
    cwd_display: &str,
    entries: &[minimald_rpc::ListSessionsEntry],
    cwd: &paths::HostAbsPath,
    has_mfile: bool,
) -> String {
    let cwd_matches: Vec<&minimald_rpc::ListSessionsEntry> = entries
        .iter()
        .filter(|e| e.project_path.as_ref() == Some(cwd))
        .collect();

    let sessions = if entries.is_empty() {
        "none".to_string()
    } else if cwd_matches.is_empty() {
        format!("0 here ({} elsewhere)", entries.len())
    } else {
        /// Cap on the cwd sessions listed by name; the rest are counted.
        const LISTED: usize = 2;
        let listed: Vec<String> = cwd_matches
            .iter()
            .take(LISTED)
            .map(|e| format!("({}, {})", entry_handle(e), status_label(e.status)))
            .collect();
        let mut line = format!("{} {}", cwd_matches.len(), listed.join(", "));
        if cwd_matches.len() > LISTED {
            line.push_str(&format!(" and {} more", cwd_matches.len() - LISTED));
        }
        let elsewhere = entries.len() - cwd_matches.len();
        if elsewhere > 0 {
            line.push_str(&format!(" ({elsewhere} elsewhere)"));
        }
        line
    };

    let blueprint = if has_mfile {
        format!("{} present", mfile::MFILE_NAME)
    } else {
        "none (min init to create one)".to_string()
    };

    let mut out = String::new();
    out.push_str(&bare_status_header(cwd_display));
    out.push('\n');
    out.push_str(&format!("  sessions: {sessions}\n"));
    out.push_str(&format!("  blueprint: {blueprint}\n"));
    out.push_str("Next:\n");
    match cwd_matches.first() {
        Some(_) => out.push_str("  min task run <task>\n"),
        None => out.push_str("  min session start\n"),
    }
    out.push_str("  min ls --json\n");
    out
}

/// A session's typable handle for the state report: its name, or the leading
/// UUID block when unnamed — the same short-id form the attach announcements
/// use.
pub(crate) fn entry_handle(entry: &minimald_rpc::ListSessionsEntry) -> String {
    match &entry.name {
        Some(name) => name.clone(),
        None => {
            let id = entry.id.to_string();
            id.split('-').next().unwrap_or(&id).to_string()
        }
    }
}

/// Abbreviate a home-prefixed path to `~`/`~/...` for display; any other
/// path renders absolute, unchanged.
pub(crate) fn display_with_home_tilde(
    path: &camino::Utf8Path,
    home: Option<&camino::Utf8Path>,
) -> String {
    match home.and_then(|h| path.strip_prefix(h).ok()) {
        Some(rest) if rest.as_str().is_empty() => "~".to_string(),
        Some(rest) => format!("~/{rest}"),
        None => path.to_string(),
    }
}

/// Open the session manager TUI.
///
/// The TUI probes both host sockets itself; if neither daemon is
/// running, autospawn the default backend first so the dashboard has
/// something to show (mirroring what the flat subcommands do).
pub async fn cmd_dash(global: &GlobalArgs) -> Result<(), anyhow::Error> {
    let dir = global.minimal_dir.as_deref();
    let host_up = autospawn::is_daemon_running(false, dir).unwrap_or(false);
    let vm_up = autospawn::is_daemon_running(true, dir).unwrap_or(false);
    if !host_up && !vm_up {
        ensure_daemon(global)?;
    }
    // When dash creates a session, it resolves the activation inputs through
    // the same helper `min session activate` uses, against that session's own
    // project path — so a loadout with an external hook, or one whose scripts
    // sit beside the project, works from the dashboard too. The default
    // selection is passed here; composition happens per create.
    crate::dash::run(crate::dash::DashOptions {
        minimal_dir: global.minimal_dir.clone(),
        config_dir: global.config_dir.clone(),
        loadouts: loadouts::LoadoutSelection::Defaults,
    })
    .await
}

/// One VM's `ListSessions` reply with the VM it came from: the pairing
/// [`ls_listings`] produces and [`format_ls_across_vms`] renders. The
/// attribution is the client's — a daemon knows only its own boxes, so the
/// wire reply carries no VM of its own.
pub struct VmListing {
    /// The VM the reply came from, as `--vm` accepts it.
    pub vm: String,
    /// That VM's daemon reply.
    pub resp: minimald_rpc::ListSessionsResponse,
    /// That VM's VM-host control socket, beside the ssh socket the listing
    /// reached it on (NET-138): the socket `cmd_ls` reads this VM's own
    /// zone-answerer state from. `None` on the native backend for the VMs'
    /// own listings — no VM host daemon to read — but never for the
    /// fallback listing, which pairs the daemon it reached with the
    /// answerer control socket beside it, native and VM-backed alike.
    pub control_sock: Option<std::path::PathBuf>,
    /// Whether that VM's daemon answered. `false` for a stopped VM, whose
    /// listing is read from its persisted box records with no daemon
    /// (NET-152): each box is then `stopped`, and the reply carries nothing
    /// else.
    pub running: bool,
}

/// The listing of a stopped VM's boxes, from the box records its state dir
/// persists (NET-152): one `stopped` entry per box, with its name and id and
/// nothing a daemon would have reported. `None` when the records hold no
/// box, so a stopped VM with nothing on it adds no listing.
fn stopped_vm_listing(vm: &client::VmSocket) -> Option<VmListing> {
    let held = crate::attach::stopped_vm_boxes(vm);
    if held.is_empty() {
        return None;
    }
    let sessions = held
        .into_iter()
        .map(|held| minimald_rpc::ListSessionsEntry {
            id: held.id,
            name: held.name,
            project_path: None,
            status: boxes::BoxState::Stopped,
            git: None,
            attrs: None,
            host_ip_enforcement: None,
            shared_port_collisions: Vec::new(),
        })
        .collect();
    Some(VmListing {
        vm: vm.vm.clone(),
        resp: minimald_rpc::ListSessionsResponse {
            resource_pool: None,
            sessions,
            daemon_version: None,
            daemon_epoch: None,
            hostname_routing_unavailable: None,
            hostname_proxy_port: None,
            zone_answerer_port: None,
            answerer_bound: false,
            box_networks: Default::default(),
        },
        // No daemon to read an answerer state from.
        control_sock: None,
        running: false,
    })
}

/// List sessions across every VM the CLI can see (NET-057): each running VM
/// contributes its own boxes, and the listing carries the VM per box.
///
/// [`minimal_client::enumerate_vm_sockets`] is the set: the default VM plus
/// every named one. An explicit `--vm` narrows the listing to that VM alone —
/// the operator named where to look. A VM that is not running contributes
/// the boxes its persisted records hold, each one `stopped` (NET-152), and
/// only to `min ls` (`strict`): a reader of the daemons' own facts has no
/// daemon to read there. A VM that answers
/// badly is skipped with a warning, unless it is the VM this process selected
/// — that one was just ensured, so a failure there is the failure to report
/// (and a skewed one is refused there, as `min ls` always has). Nothing
/// enumerable — the native backend, which hosts no VMs — falls back to the
/// selected host's daemon, exactly the listing `min ls` has always
/// printed.
pub(crate) async fn ls_listings(global: &GlobalArgs) -> Result<Vec<VmListing>, anyhow::Error> {
    listings_across_vms(global, true).await
}

/// [`ls_listings`] for a reader that needs any one listing, not the
/// selected VM's: `min finalize-install` looks for a VM that reports an answerer
/// port, so a selected VM that fails is skipped with a debug line instead
/// of discarding the listings already read and the VMs not yet reached.
pub(crate) async fn ls_listings_best_effort(global: &GlobalArgs) -> Vec<VmListing> {
    listings_across_vms(global, false)
        .await
        .unwrap_or_else(|err| {
            tracing::debug!("no daemon listing: {err:#}");
            Vec::new()
        })
}

/// The listing behind [`ls_listings`] and [`ls_listings_best_effort`].
/// `strict` keeps `min ls`'s rule that a failure on the selected VM is the
/// failure to report; without it that VM is skipped like any other. A strict
/// caller logs a skipped VM instead of warning: `min ls` names a host that
/// does not answer once, in its box table.
async fn listings_across_vms(
    global: &GlobalArgs,
    strict: bool,
) -> Result<Vec<VmListing>, anyhow::Error> {
    let vms = vm_sockets_in_scope(global)?;
    let selected = client::vm_name();
    let mut listings = Vec::new();
    for vm in vms {
        // The selected VM gets the gate `min ls` has always applied
        // (`connect_daemon`'s); the others are listable ungated — a listing is
        // read-only, and a skewed VM is precisely one whose boxes an
        // operator still needs to see.
        let gate = vm.vm == selected;
        // A VM that is not running hosts no boxes: an absent socket is "no
        // boxes here", not a fault. The selected VM is exempt even so — it is
        // up ([`ensure_daemon`] saw to it), but on the VM backend its bridge
        // UDS can appear a beat after the `vm-up` line, which is exactly the
        // race [`Client::connect`]'s retry window absorbs, so it is connected
        // through rather than skipped. Skipping it would silently drop the
        // operator's own boxes from the listing and print another VM's as the
        // whole picture.
        if !vm.sock.exists() && !gate {
            if strict {
                listings.extend(stopped_vm_listing(&vm));
            }
            continue;
        }
        // The control socket this VM's own answerer state is read from
        // (NET-138), beside the ssh socket this listing reached it on — the
        // same dir the registration and the withdrawal find it in.
        let control_sock = crate::cmd::session::control_sock_beside(&vm.sock);
        if gate {
            match list_selected_vm(&vm.sock).await {
                Ok(resp) => listings.push(VmListing {
                    vm: vm.vm,
                    resp,
                    control_sock,
                    running: true,
                }),
                Err(e) if strict => return Err(e),
                Err(e) => tracing::debug!("skipping the selected VM {}: {e:#}", vm.vm),
            }
        } else {
            match list_other_vm(&vm.sock).await {
                Ok(Some(resp)) => listings.push(VmListing {
                    vm: vm.vm,
                    resp,
                    control_sock,
                    running: true,
                }),
                Ok(None) if strict => listings.extend(stopped_vm_listing(&vm)),
                Ok(None) => {}
                // `min ls` reads these listings for its host rows only. Its
                // box table reads every host again and names one that does
                // not answer, so a second line here would name the same VM
                // twice. The log keeps the reason.
                Err(e) if strict => tracing::info!(
                    vm = %vm.vm,
                    "skipped a VM in the host rows: {e:#}"
                ),
                Err(e) => eprintln!("warning: skipping VM {}: {e:#}", vm.vm),
            }
        }
    }
    if listings.is_empty() {
        let sock = client::resolve_socket_path(global.minimal_dir.as_deref(), global.use_minvmd())
            .context("Failed to resolve daemon socket path")?;
        listings.push(VmListing {
            vm: selected.to_string(),
            resp: list_selected_vm(&sock).await?,
            // The control socket the daemon this listing reached serves
            // its answerer state on: beside the ssh socket, native and
            // VM-backed alike — a VM host daemon and a native minimald
            // answer the same status verb over it.
            control_sock: super::session::control_sock_beside(&sock),
            running: true,
        });
    }
    Ok(listings)
}

/// Every VM's socket the CLI can see, narrowed to the VM an explicit `--vm`
/// names: the set of hosts `min ls` and `min box list` both walk. The
/// native backend enumerates nothing, and its callers fall back to the one
/// socket it serves.
fn vm_sockets_in_scope(global: &GlobalArgs) -> Result<Vec<client::VmSocket>, anyhow::Error> {
    let mut vms = client::enumerate_vm_sockets(global.minimal_dir.as_deref(), global.use_minvmd())?;
    if let Some(pinned) = global.vm.as_deref() {
        vms.retain(|vm| vm.vm == pinned);
    }
    Ok(vms)
}

/// The provider that serves the native daemons on this machine.
pub(crate) const LOCAL_PROVIDER: &str = "local";

/// The provider that serves the VMs on this machine.
pub(crate) const LOCAL_MINVMD_PROVIDER: &str = "local-minvmd";

/// One local host a box listing reads: the provider that serves it, its
/// name, and the socket its daemon serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalHost {
    /// `local` for a native daemon, `local-minvmd` for a VM.
    pub provider: &'static str,
    /// The host's name: `local0` for the native daemon, `local-minvmd0`
    /// for the default VM and `<vm>.local-minvmd0` for a named VM, as its
    /// ssh host alias names it.
    pub host: String,
    /// The socket the host's daemon serves.
    pub sock: std::path::PathBuf,
    /// Whether this is the host this process selected, which
    /// [`ensure_daemon`] starts.
    pub selected: bool,
}

/// The local hosts `min box list` reads, in the order `min ls` walks them:
/// every VM in scope, else the one socket the native backend serves.
pub(crate) fn local_hosts(global: &GlobalArgs) -> Result<Vec<LocalHost>, anyhow::Error> {
    let vms = vm_sockets_in_scope(global)?;
    let fallback = client::resolve_socket_path(global.minimal_dir.as_deref(), global.use_minvmd())
        .context("Failed to resolve daemon socket path")?;
    Ok(local_hosts_from(
        client::client_host_kind(global.use_minvmd()),
        vms,
        fallback,
        client::vm_name(),
    ))
}

/// [`local_hosts`] over what it read: the host kind, the VMs in scope, the
/// socket the selected daemon serves, and the selected VM's name.
pub(crate) fn local_hosts_from(
    kind: paths::HostKind,
    vms: Vec<client::VmSocket>,
    fallback: std::path::PathBuf,
    selected: &str,
) -> Vec<LocalHost> {
    if vms.is_empty() {
        return vec![LocalHost {
            provider: provider_for(kind),
            host: host_name_for(kind, &fallback),
            sock: fallback,
            selected: true,
        }];
    }
    vms.into_iter()
        .map(|vm| LocalHost {
            provider: provider_for(kind),
            host: host_name_for(kind, &vm.sock),
            selected: vm.vm == selected,
            sock: vm.sock,
        })
        .collect()
}

/// The well-known local provider that serves a host of `kind`.
fn provider_for(kind: paths::HostKind) -> &'static str {
    match kind {
        paths::HostKind::Minimald => LOCAL_PROVIDER,
        paths::HostKind::Minvmd => LOCAL_MINVMD_PROVIDER,
    }
}

/// The name of the host whose daemon serves `sock`. The native daemon is
/// `local0`. A VM is named by the ssh host alias of its host dir.
///
/// A named VM prints as `<vm>.local-minvmd0`, its ssh host alias.
/// `min host list|show` names the same host the same way
/// (`cmd/hosts.rs::named_vms`), so one host has one name on both.
fn host_name_for(kind: paths::HostKind, sock: &std::path::Path) -> String {
    let alias = sock.parent().and_then(paths::ssh_host_alias);
    match kind {
        paths::HostKind::Minimald => {
            // The state dir names the native instance `local-minimald<N>`.
            // The provider names that host `local<N>`.
            let prefix = paths::host_name(kind, 0);
            let prefix = prefix.trim_end_matches('0');
            alias
                .and_then(|name| {
                    name.strip_prefix(prefix)
                        .map(|n| format!("{LOCAL_PROVIDER}{n}"))
                })
                .unwrap_or_else(|| format!("{LOCAL_PROVIDER}0"))
        }
        paths::HostKind::Minvmd => alias.unwrap_or_else(|| paths::host_name(kind, 0)),
    }
}

/// The selected daemon's `ListSessions` reply, from its socket, gated as `min
/// ls` has always been: connect with [`Client::connect`]'s retry window — the
/// VM is this process's own, and that window is what absorbs its bridge UDS
/// appearing late — then assert the daemon's build, then ask.
async fn list_selected_vm(
    sock: &std::path::Path,
) -> Result<minimald_rpc::ListSessionsResponse, anyhow::Error> {
    let mut client = client::Client::connect(sock)
        .await
        .with_context(|| format!("Failed to connect to the daemon at {}", sock.display()))?;
    client::ensure_version_match(&mut client).await?;
    let mut resp = list_sessions_from(&mut client).await?;
    minimal_client::fill_git_info(&mut resp.sessions).await;
    Ok(resp)
}

/// One unselected VM's `ListSessions` reply, or `None` when that VM is not
/// running.
///
/// This VM is nobody's selection, so it gets no retry window and no full-dead
/// line stack: a stopped VM leaves its `ssh.sock` on disk, and a listing
/// spanning every VM on the host cannot spend [`Client::connect`]'s ~2 s
/// retry plus the handshake and RPC deadlines on each one it passes. One
/// probe attempt ([`Client::probe`]), and the RPC that follows it, both under
/// the short [`client::PROBE_TIMEOUT`] leash — a wedged VM holds the listing
/// for 4 s, not ~72 s. "Not running" — the stale socket of a VM that is down,
/// or a path that vanished since the caller looked — is the answer, not a
/// fault: `Ok(None)`, no warning. [`fill_git_info`] stays outside the leash:
/// it walks git on the host, one repo probe per box, and a VM with many boxes
/// has nothing to do with the daemon's reachability.
async fn list_other_vm(
    sock: &std::path::Path,
) -> Result<Option<minimald_rpc::ListSessionsResponse>, anyhow::Error> {
    #[expect(
        clippy::map_err_ignore,
        reason = "the elapsed marker carries nothing the message lacks"
    )]
    let reply = tokio::time::timeout(client::PROBE_TIMEOUT, async {
        let mut client = match client::Client::probe(sock).await {
            Ok(client) => client,
            Err(client::ProbeRefusal::NotRunning) => return Ok(None),
            Err(client::ProbeRefusal::Unreachable(e)) => {
                return Err(e.context(format!(
                    "Failed to connect to the daemon at {}",
                    sock.display()
                )));
            }
        };
        let resp = list_sessions_from(&mut client)
            .await
            .context("ListSessions RPC failed")?;
        Ok(Some(resp))
    })
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "daemon at {} did not answer within {:?}",
            sock.display(),
            client::PROBE_TIMEOUT
        )
    })??;
    let Some(mut resp) = reply else {
        return Ok(None);
    };
    minimal_client::fill_git_info(&mut resp.sessions).await;
    Ok(Some(resp))
}

/// The `ListSessions` RPC itself, shared by the selected and the probed
/// callers. The daemon cannot probe git (on macOS it runs in the minvmd
/// guest), so the caller fills each session's git context host-side.
async fn list_sessions_from(
    client: &mut client::Client,
) -> Result<minimald_rpc::ListSessionsResponse, anyhow::Error> {
    use minimald_rpc::ListSessions;
    client.oneshot_rpc::<ListSessions>(()).await
}

/// `min ls`: the shortcut for `min box list --all` (Karl's ruling on
/// gominimal/minimal#3937). It prints this machine's host rows as a header,
/// one set per VM, then the boxes of every project in `min box list`'s
/// table. Under `--json` or `-o json` it writes the `min/v1/box` array that
/// `min box list --all -o json` writes, and nothing else.
pub async fn cmd_ls(global: &GlobalArgs, args: LsArgs) -> Result<(), anyhow::Error> {
    ensure_daemon(global)?;
    ls_on(
        global,
        &args,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr(),
    )
    .await
}

/// [`cmd_ls`] once the daemon is up, writing to `out` and `err`, so tests
/// read what it prints.
pub async fn ls_on(
    global: &GlobalArgs,
    args: &LsArgs,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> Result<(), anyhow::Error> {
    let output = args.output();
    if output == Some(BoxListOutputFormat::Json) {
        let listed = crate::cmd::listed_boxes_on_hosts(local_hosts(global)?, None, err).await?;
        crate::cmd::render_box_rows_json(out, &crate::cmd::box_rows(&listed))?;
        return Ok(());
    }

    // gominimal/minimal#4006: host state (the resource pool, the hostname
    // proxy and the DNS service) is not box state, so the default table
    // leaves it out. `-o wide` prints it above the table, as before.
    if crate::cmd::BoxListView::of(output) == crate::cmd::BoxListView::Default {
        // The listings carry the ports a box yields (NET-129), which print
        // after the table.
        let listings = ls_listings(global).await?;
        // Karl's ruling on gominimal/minimal#4211: a host whose own status
        // says box names will not resolve or open gets one line above the
        // list. The rows themselves are `-o wide`'s.
        let answerers = host_answerers(&listings).await;
        let service = crate::resolver::dns_service_state_on_this_host(
            answerers.iter().flatten().map(|reply| &reply.answerer),
        )
        .await;
        let warnings = host_warnings(&listings, &answerers, service);
        let style = crate::human_output::Style::for_stderr();
        for warning in &warnings {
            if let Err(error) = write!(err, "{}", warning.render(style)) {
                tracing::debug!("stderr closed: {error}");
                break;
            }
        }
        let listed = crate::cmd::listed_boxes_on_hosts(local_hosts(global)?, None, err).await?;
        crate::cmd::render_box_list_in(
            out,
            &listed,
            false,
            crate::cmd::BoxListView::Default,
            crate::cmd::home().as_deref(),
            &crate::cmd::ListLook {
                pools: pool_figures(
                    &listings,
                    matches!(
                        client::client_host_kind(global.use_minvmd()),
                        paths::HostKind::Minvmd
                    ),
                ),
                ..crate::cmd::stdout_look("min ls -o wide", crate::cmd::current_project(global))
            },
        )?;
        // NET-129: a port a box yields is about the boxes, so it prints in
        // either view. The note is advisory, so a closed stderr does not
        // fail the listing.
        for line in shared_port_collision_lines(&listings) {
            if let Err(error) = writeln!(err, "{line}") {
                tracing::debug!("stderr closed: {error}");
                break;
            }
        }
        return Ok(());
    }

    let listings = ls_listings(global).await?;

    // NET-018's verdict — which surface a box name resolves through on
    // this host — from the one function both verbs share (`resolver`), one
    // verdict per VM. The verdict is the VM's, not the host's alone: each
    // VM's daemon publishes its answerer on a host port of its own
    // (NET-059), and the host's resolver hook routes the zone to one
    // answerer, so the VM it routes to answers natively while a sibling
    // VM's names answer through its proxy. The three facts each verdict
    // reads are this host's resolver hook (with the stub-bypass blocker
    // that says whether host lookups consult what the hook configures),
    // that VM's answerer-bound report, and the reserved range on this
    // host's own loopback; native DNS is live only when all three hold.
    // Nothing prints when a VM's daemon reports its answerer not bound —
    // the port lines below already tell that story. The detection runs
    // only for the table: `--json` and `-o json` return before it, so they
    // pay no resolver read. The answerer is bound on every current daemon, so
    // every human-mode list does read the host — the line is this verb's
    // status, so it stays where the user looks for it — but at the list's
    // own deadline, not the session start's: the read runs under the same
    // one-second deadline this list's own host-side subprocess probes
    // carry (the git probes above), paid once for every VM's verdict
    // together, so a wedged systemd-resolved costs `min ls` that one
    // second — never the ten its queries could add, and never one per
    // VM — and the verdict a slow read loses is the proxy's, the arm
    // that cannot strand the user (NET-019 keeps the proxy serving). The
    // daemon's own view of this host's resolver is not a thing that
    // exists, so the host's half is the host's to read.
    // NET-138: on a VM-backed host the answerer whose surface this is is
    // the VM host daemon's — every VM's in-VM daemon starts none, so each
    // reply reports no answerer and the facts come from the host. Each
    // listed VM's status is read over its own minvmd control socket, beside
    // the ssh socket the listing reached it on; a native minimald answers
    // the same status verb on its own control socket beside its ssh socket,
    // so the native fallback listing reads it the same way. Never through
    // the in-VM daemon (a guest relaying a host fact is forgeable from
    // inside the escape boundary), and the liveness proof is this CLI's own
    // A query at the port that read named. The status decides that VM's own verdict
    // and its own `DNS SERVICE` row — a VM whose minvmd holds the port
    // is named there, and a sibling registered with another daemon says
    // who holds it, so no row speaks with another VM's state. Read for the
    // table only, like the detection below it: `--json` and `-o json` pay
    // no host read, socket or query.
    let vm_answerers: Vec<Option<minimald_rpc::AnswererStatusReply>> = {
        let mut read = Vec::with_capacity(listings.len());
        for listing in &listings {
            read.push(
                crate::cmd::session::vm_host_answerer_status_at(listing.control_sock.clone()).await,
            );
        }
        read
    };
    let mut surfaces = {
        crate::resolver::live_name_surfaces(
            listings
                .iter()
                .map(|listing| (listing.resp.zone_answerer_port, listing.resp.answerer_bound)),
        )
        .await
    };
    // One verdict per VM from that VM's own status, over the verdict its
    // daemon's report would have decided: the read that cannot be made —
    // no control socket, the deadline, a daemon that predates the verb —
    // keeps the silence a daemon-report verdict is, for that VM alone. A
    // listing whose own daemon reports an answerer port — a native
    // minimald, whose control socket the fallback listing reads too —
    // keeps the daemon-report verdict above, the precedence its
    // `DNS SERVICE` row prints with: its answerer is that daemon's own
    // report, and the status read would only pay the list's detection a
    // second time and swap the daemon's bound report for a liveness query
    // keyed on the VM host's row.
    for (index, reply) in vm_answerers.iter().enumerate() {
        if let Some(reply) = reply
            && listings
                .get(index)
                .is_some_and(|listing| listing.resp.zone_answerer_port.is_none())
            && let Some(slot) = surfaces.get_mut(index)
        {
            *slot = crate::resolver::vm_host_name_surface(reply.clone()).await;
        }
    }
    // NET-018/NET-122: the install clause on each `BOX NAMES` row reads
    // the same host facts the session start's host line does, so the two
    // verbs print the same pointer. Machine modes print no row, so they pay
    // no probe.
    // D3472: the `DNS SERVICE` row names Minimal's failing DNS service
    // from one read of its state for the whole listing, not one per row.
    let host_install = {
        crate::resolver::HostInstall {
            dns_service: crate::resolver::dns_service_state_on_this_host(
                vm_answerers.iter().flatten().map(|reply| &reply.answerer),
            )
            .await,
            ..crate::cmd::finalize_install::host_install_for_this_host(global)
        }
    };
    // T126 (NET-138): each VM host daemon's collided mirror ports, read
    // over that VM's own control socket, all VMs at once so a VM that does
    // not answer costs one read timeout in total. `None` is a VM that gave
    // no answer: no socket, a timeout, or a daemon without the read.
    // A native host has
    // no VM host daemon, so it mirrors no port and pays no read either: the
    // fallback listing's control socket there is minimald's, which does not
    // serve this read. The count is a field on the `ListSessions` span.
    let mirror_collisions: Vec<Option<Vec<u16>>> = if !global.use_minvmd() {
        Vec::new()
    } else {
        use tracing::Instrument as _;
        let span = tracing::info_span!("ListSessions", mirror_collisions = tracing::field::Empty);
        let read = futures::future::join_all(listings.iter().map(|listing| async move {
            match listing.control_sock.as_deref() {
                Some(sock) => minvmd::control::read_mirror_collisions(sock).await,
                None => None,
            }
        }))
        .instrument(span.clone())
        .await;
        span.record(
            "mirror_collisions",
            read.iter().flatten().map(Vec::len).sum::<usize>(),
        );
        read
    };
    // NET-154: every host port each VM's hostname proxy serves on, read
    // from that VM's own control socket. Two once a proxy that started on a
    // substitute port took its preferred port back.
    let mut vm_proxy_ports = Vec::with_capacity(listings.len());
    for listing in &listings {
        vm_proxy_ports
            .push(crate::cmd::session::vm_host_proxy_ports_at(listing.control_sock.clone()).await);
    }
    format_ls_across_vms_with_mirrors_on(
        out,
        &listings,
        &surfaces,
        &vm_answerers,
        &vm_proxy_ports,
        &mirror_collisions,
        host_install,
    )?;
    // The boxes of every project, in `min box list`'s table (NET-146,
    // NET-147, NET-152). A host that does not answer is named once, on
    // stderr, by the box listing; the host rows above only log it.
    let listed = crate::cmd::listed_boxes_on_hosts(local_hosts(global)?, None, err).await?;
    // Karl's ruling on gominimal/minimal#4211: the wide footer adds where
    // each host answers box names and serves its proxy, beside the pools.
    let vm_host = matches!(
        client::client_host_kind(global.use_minvmd()),
        paths::HostKind::Minvmd
    );
    crate::cmd::render_box_list_in(
        out,
        &listed,
        false,
        crate::cmd::BoxListView::of(output),
        crate::cmd::home().as_deref(),
        &crate::cmd::ListLook {
            pools: pool_figures(&listings, vm_host),
            hosts: host_footer_lines(&listings, &vm_answerers, vm_host),
            ..crate::cmd::stdout_look("min ls -o wide", crate::cmd::current_project(global))
        },
    )?;
    // NET-129: after the table, one stderr line per port a box yields at a
    // shared address. The note is advisory, so a closed stderr does not fail
    // the listing.
    for line in shared_port_collision_lines(&listings) {
        let _ = writeln!(err, "{line}");
    }
    Ok(())
}

/// The `MIRROR PORTS` row `min ls` prints for one VM whose VM host daemon
/// reports collided mirror ports (T126): the VM, then one
/// [`crate::resolver::mirror_collision_sentence`] per port. `None` when the
/// VM reports none. Pure, so tests pin the wording.
#[must_use]
pub fn mirror_collision_row(vm: &str, ports: &[u16]) -> Option<String> {
    if ports.is_empty() {
        return None;
    }
    Some(format!(
        "MIRROR PORTS:  {vm}  {}",
        crate::resolver::mirror_collision_lines(ports).join(" ")
    ))
}

/// [`format_ls_across_vms_with_proxy_ports_on`] with each VM's collided
/// mirror ports (T126),
/// in listing order. The header ends with one `MIRROR PORTS` row per VM
/// that reports any ([`mirror_collision_row`]), or per running VM host that
/// gave no answer ([`mirror_collision_unread_row`]).
pub fn format_ls_across_vms_with_mirrors_on(
    out: &mut impl std::io::Write,
    listings: &[VmListing],
    surfaces: &[Option<crate::resolver::LiveSurface>],
    vm_answerers: &[Option<minimald_rpc::AnswererStatusReply>],
    vm_proxy_ports: &[Vec<u16>],
    mirror_collisions: &[Option<Vec<u16>>],
    host: crate::resolver::HostInstall,
) -> Result<(), anyhow::Error> {
    format_ls_across_vms_with_proxy_ports_on(
        out,
        listings,
        surfaces,
        vm_answerers,
        vm_proxy_ports,
        host,
    )?;
    for (listing, ports) in listings.iter().zip(mirror_collisions) {
        let row = match ports {
            Some(ports) => mirror_collision_row(&listing.vm, ports),
            // NET-138, §7.1: a running VM host that gave no answer is never
            // shown as one with no collisions. A stopped VM or a listing
            // with no VM host daemon has nothing to read, so it gets no row.
            None if listing.running && listing.control_sock.is_some() => {
                Some(mirror_collision_unread_row(&listing.vm))
            }
            None => None,
        };
        if let Some(row) = row {
            writeln!(out, "{row}")?;
        }
    }
    Ok(())
}

/// The `MIRROR PORTS` row `min ls` prints for a running VM whose VM host
/// daemon did not answer the collided-port read: no socket file, a timeout,
/// or a daemon without the read. Pure, so tests pin the wording.
#[must_use]
pub fn mirror_collision_unread_row(vm: &str) -> String {
    format!(
        "MIRROR PORTS:  {vm}  {}",
        crate::resolver::mirror_collision_unread_sentence()
    )
}

/// The lines `min ls` prints on stderr after the table for each declared
/// port a box yields because another box at the same shared loopback
/// address holds it (NET-129, first-come): the box, by name or by id when it
/// has none, the port, and the box that holds it. Pure, so tests can assert
/// the wording without capturing stderr.
#[must_use]
pub fn shared_port_collision_lines(listings: &[VmListing]) -> Vec<String> {
    listings
        .iter()
        .flat_map(|listing| &listing.resp.sessions)
        .flat_map(|entry| {
            let session = entry.name.clone().unwrap_or_else(|| entry.id.to_string());
            entry.shared_port_collisions.iter().map(move |collision| {
                format!(
                    "warning: {session}: port {} is held by {}; not forwarded",
                    collision.port, collision.held_by
                )
            })
        })
        .collect()
}

/// The `HOSTNAME PROXY` row's text when the daemon reports hostname routing
/// down and no proxy-down sibling names a cause of its own (NET-020): the
/// daemon's reason and remedy for the failed bind or publish, and what
/// recovery looks like from here. The daemon retries with backoff and clears
/// its report once the listener recovers (NET-022), so the row tells the
/// user to re-run `min ls`. Pure, so tests can assert the wording.
#[must_use]
pub fn hostname_routing_cause_row(reason: &str) -> String {
    format!(
        "the hostname proxy is not serving: {reason}. Minimal retries on its \
         own. Run `min ls -o wide` again to check."
    )
}

/// The VM a session-start line names, as a fact about the backend kind: the
/// selected VM on the VM backend, where the session that just started landed
/// on one VM of several, and nothing on the native backend, whose one daemon
/// hosts no VMs to name. Keyed on the host kind the daemon connection
/// resolves through — the same rule [`super::session::daemon_host_kind`]
/// states — and never on `use_minvmd()`: the flag is how Linux asks for the
/// VM host, while macOS reaches it with no flag at all, and a line that
/// keyed on the flag would name no VM for exactly the host whose every
/// invocation is VM-backed.
#[must_use]
pub fn hostname_proxy_vm(kind: paths::HostKind) -> Option<&'static str> {
    (kind == paths::HostKind::Minvmd).then(client::vm_name)
}

/// Format one daemon's host rows, the header `min ls` prints above the
/// `min box list --all` table. Split from [`cmd_ls`] so tests can capture
/// output into a buffer instead of stdout.
///
/// `surface` is NET-018's verdict — which surface a box name resolves
/// through on this host, as [`cmd_ls`] computed it from the one function
/// both verbs share — printed on the `BOX NAMES` line when the daemon's
/// answerer is bound at all.
///
/// `vm_answerer` is the machine's zone-answerer state on a VM-backed host
/// (NET-138), as [`cmd_ls`] read it from the VM host daemon's control
/// socket: when the daemon behind this list reports no answerer of its own
/// — a VM-backed host's daemon starts none — the `DNS SERVICE` line
/// prints from it instead, saying the zone is answered by the VM host
/// daemon and naming the holder. `None`, the native shape, prints the
/// daemon's own line exactly as before.
///
/// The host's other install facts read as finished: the install clause on
/// the `BOX NAMES` row then rides on the surface alone. [`cmd_ls`]
/// renders through [`format_ls_on`] with this host's own facts.
pub fn format_ls(
    out: &mut impl std::io::Write,
    resp: &minimald_rpc::ListSessionsResponse,
    surface: Option<crate::resolver::LiveSurface>,
    vm_answerer: Option<minimald_rpc::AnswererStatusReply>,
) -> Result<(), anyhow::Error> {
    format_ls_on(
        out,
        resp,
        surface,
        vm_answerer,
        crate::resolver::HostInstall::default(),
    )
}

/// [`format_ls`] over this host's install facts (NET-018): `host` is what
/// `min finalize-install` would find open on this host beyond the names
/// item, and the `BOX NAMES` row ends with the same install clause the
/// session start's host line carries while anything is open.
pub fn format_ls_on(
    out: &mut impl std::io::Write,
    resp: &minimald_rpc::ListSessionsResponse,
    surface: Option<crate::resolver::LiveSurface>,
    vm_answerer: Option<minimald_rpc::AnswererStatusReply>,
    host: crate::resolver::HostInstall,
) -> Result<(), anyhow::Error> {
    format_ls_with_proxy_ports_on(out, resp, surface, vm_answerer, &[], host)
}

/// [`format_ls_on`] with the host ports the VM's hostname proxy serves on
/// (NET-154), as [`cmd_ls`] read them from the VM host daemon's control
/// socket ([`crate::cmd::session::vm_host_proxy_ports_at`]). The
/// `HOSTNAME PROXY` row names every one of them. An empty `proxy_ports` — no read, or a daemon
/// that predates it — prints exactly what [`format_ls_on`] prints.
pub(crate) fn format_ls_with_proxy_ports_on(
    out: &mut impl std::io::Write,
    resp: &minimald_rpc::ListSessionsResponse,
    surface: Option<crate::resolver::LiveSurface>,
    vm_answerer: Option<minimald_rpc::AnswererStatusReply>,
    proxy_ports: &[u16],
    host: crate::resolver::HostInstall,
) -> Result<(), anyhow::Error> {
    if let Some(pool) = &resp.resource_pool {
        let session_count = resp.sessions.len();
        let core_label = if pool.cpu_cores == 1 { "core" } else { "cores" };
        let session_label = if session_count == 1 {
            "session"
        } else {
            "sessions"
        };
        writeln!(
            out,
            "RESOURCE POOL:  {} CPU {} · {} memory · shared by {} {}",
            pool.cpu_cores,
            core_label,
            format_memory(pool.memory_bytes),
            session_count,
            session_label,
        )?;
        writeln!(out)?;
    }

    // NET-026: say where this daemon's names route from — the TCP proxy an
    // `HTTP(S)_PROXY` export points at, and beside it the UDP answerer the
    // host's resolver would be pointed at for the same zone. Both ports
    // travel on the reply because a daemon that auto-selected is on
    // OS-chosen ones, and the addresses are what the exports need —
    // especially on a machine running two daemons. Absent while the daemon
    // is still bringing a listener up, or from a daemon too old to carry the
    // field: nothing to print for it then.
    {
        // A proxy-down sibling (T93) is the host-side verdict on the proxy:
        // the reported port is not named as serving beside it, and the
        // cause row below is this VM's one HOSTNAME PROXY row.
        let proxy_down = vm_answerer
            .as_ref()
            .and_then(|reply| reply.proxy_down.as_ref());
        let serving_proxy_port = crate::resolver::serving_proxy_port(
            reported_proxy_port(resp.hostname_proxy_port, proxy_ports),
            proxy_down,
        );
        let row_ports = hostname_proxy_row_ports(serving_proxy_port, proxy_ports);
        if !row_ports.is_empty() {
            writeln!(
                out,
                "HOSTNAME PROXY:  {}",
                proxy_listening_clause(&row_ports)
            )?;
        }
        // The VM host daemon's two facts are computed here, because the
        // blank line below rides on what printed, not on what was read:
        // the pre-acquisition state prints no answerer line and forces no
        // blank one, and a proxy cause rides beside whatever the answerer's
        // own state decided — displacing nothing, displaced by nothing.
        let vm_answerer_line = vm_answerer.as_ref().and_then(|reply| {
            crate::resolver::vm_host_answerer_line_beside(reply.answerer.clone(), host.dns_service)
        });
        // NET-020: the cause prints on the HOSTNAME PROXY row, once. The
        // surface folds the cause out, so the BOX NAMES row beside it does
        // not repeat it (#3046).
        let surface =
            surface.map(|surface| crate::resolver::surface_beside_proxy_down(surface, proxy_down));
        let proxy_down_line = crate::resolver::proxy_down_line_beside(surface.as_ref(), proxy_down);
        if let Some(answerer) = resp.zone_answerer_port {
            writeln!(
                out,
                "DNS SERVICE:     listening on 127.0.0.1:{answerer} (UDP) for *.min.internal"
            )?;
        } else if let Some(line) = &vm_answerer_line {
            writeln!(out, "DNS SERVICE:     {line}")?;
        }
        // T93's sibling, in the list's own voice: when the reply carries
        // the proxy's publish outcome as well as the answerer's state —
        // the daemon naming both services in one reply — the failure is
        // said beside the answerer's line, in the row the serving proxy
        // names itself in. A daemon with no proxy cause, serving or
        // merely silent, prints nothing here.
        if let Some(line) = &proxy_down_line {
            writeln!(out, "HOSTNAME PROXY:  {line}")?;
        } else if proxy_down.is_none()
            && let Some(reason) = resp.hostname_routing_unavailable.as_deref()
        {
            // NET-020: the daemon's own cause takes the row that names the
            // listener, on stdout, once. A proxy-down sibling names its own
            // cause on this row above, so it wins.
            tracing::debug!(
                surface = "min ls HOSTNAME PROXY row",
                "printed the hostname-routing cause"
            );
            writeln!(
                out,
                "HOSTNAME PROXY:  {}",
                hostname_routing_cause_row(reason)
            )?;
        }
        // NET-018: say which of the two surfaces is live — the one verdict
        // both verbs share ([`resolver::live_name_surfaces`]) — and end the
        // row with the install clause the session start's host line
        // carries while this host's install is unfinished (NET-122), so the
        // two verbs print the same pointer. `None` — the daemon's answerer
        // not bound — prints nothing: the two port lines above already tell
        // that story.
        if let Some(surface) = surface {
            writeln!(
                out,
                "BOX NAMES:       {}",
                crate::resolver::with_install_pointer(
                    crate::resolver::name_surface_line_beside(
                        surface.clone(),
                        serving_proxy_port,
                        boxes_at_own_address(resp),
                        proxy_down,
                    ),
                    crate::resolver::install_unfinished(&surface, host),
                ),
            )?;
        }
        if serving_proxy_port.is_some()
            || resp.hostname_proxy_port.is_some()
            || resp.zone_answerer_port.is_some()
            || vm_answerer_line.is_some()
            || proxy_down.is_some()
        {
            writeln!(out)?;
        }
    }

    Ok(())
}

/// Whether the BOX NAMES row reads the own-address form (T110): `true`
/// only when the daemon reports at least one box off the `127.0.0.1`
/// fallback and none on it. The row speaks for every box, and a box on the
/// fallback does not open at its name. A listing that reports no box's
/// fallback fact (an older daemon, or no box with an address yet) cannot
/// prove the stronger claim, so it reads the fallback form.
fn boxes_at_own_address(resp: &minimald_rpc::ListSessionsResponse) -> bool {
    let fallbacks: Vec<Option<bool>> = resp
        .box_networks
        .values()
        .map(|facts| facts.at_fallback)
        .collect();
    fallbacks.contains(&Some(false)) && !fallbacks.contains(&Some(true))
}

/// The proxy port the guest reported, or else the first port the VM host
/// daemon says it serves on. A held port that frees after the start
/// (NET-022) publishes on the VM host daemon only: the guest recorded no
/// port for it, so without this fallback the BOX NAMES row says the proxy
/// is not serving while it serves.
#[must_use]
pub(crate) fn reported_proxy_port(reported: Option<u16>, served: &[u16]) -> Option<u16> {
    reported.or_else(|| served.first().copied())
}

/// The ports the `HOSTNAME PROXY` row names (NET-154). `serving` is the port
/// the listing names as serving today, and `served` is every port the VM host
/// daemon says the proxy serves on, the preferred first. The row names every
/// served port when the serving one is among them, and the serving port alone
/// otherwise. No serving port names none.
#[must_use]
pub(crate) fn hostname_proxy_row_ports(serving: Option<u16>, served: &[u16]) -> Vec<u16> {
    match serving {
        None => Vec::new(),
        Some(port) if served.contains(&port) => served.to_vec(),
        Some(port) => vec![port],
    }
}

/// The `HOSTNAME PROXY` row's text for `ports`: each loopback address the
/// proxy listens on, joined with `and`.
#[must_use]
pub(crate) fn proxy_listening_clause(ports: &[u16]) -> String {
    let addresses: Vec<String> = ports
        .iter()
        .map(|port| format!("127.0.0.1:{port}"))
        .collect();
    format!(
        "listening on {} as the HTTP proxy for <box>.min.internal names",
        addresses.join(" and ")
    )
}

/// The width of the VM column in the multi-VM table: enough for the default
/// VM's name plus a space, so the common host reads evenly.
const VM_COLUMN_WIDTH: usize = 8;

/// Format the host rows of every VM [`ls_listings`] gathered.
///
/// This is the header `min ls` prints above the `min box list --all`
/// table. One VM listed is [`format_ls`] verbatim, with NET-018's
/// name-surface verdict on the line `format_ls` prints when that VM's
/// daemon reports its answerer bound (`surfaces` carries one verdict per
/// listing, as [`cmd_ls`] computed them). More than one prints each VM's
/// routing facts (NET-026's discovery lines) prefixed with the
/// VM they belong to, because on a two-VM host each VM's proxy publishes
/// on a host port of its own (NET-059) — NET-018's verdict included, per
/// VM: the host's resolver hook routes the zone to one VM's answerer, so
/// each VM's line says which of the two surfaces its own names answer
/// through.
///
/// `vm_answerers` is one zone-answerer state (NET-138) per listing, as
/// [`cmd_ls`] read each listed VM's own from that VM's control socket: that
/// VM's `DNS SERVICE` line prints from it when the VM's own daemon reports
/// no answerer, as [`format_ls`] does for a single VM. A shorter slice than
/// the listings — a caller that computed nothing — leaves the VMs it does
/// not cover with no line.
///
/// The host's other install facts read as finished, as in [`format_ls`];
/// [`cmd_ls`] renders through [`format_ls_across_vms_on`] with this host's
/// own.
pub fn format_ls_across_vms(
    out: &mut impl std::io::Write,
    listings: &[VmListing],
    surfaces: &[Option<crate::resolver::LiveSurface>],
    vm_answerers: &[Option<minimald_rpc::AnswererStatusReply>],
) -> Result<(), anyhow::Error> {
    format_ls_across_vms_on(
        out,
        listings,
        surfaces,
        vm_answerers,
        crate::resolver::HostInstall::default(),
    )
}

/// [`format_ls_across_vms`] over this host's install facts (NET-018), the
/// way [`format_ls_on`] is [`format_ls`]'s: every VM's `BOX NAMES` row
/// ends with the install clause while anything is open on this host.
pub fn format_ls_across_vms_on(
    out: &mut impl std::io::Write,
    listings: &[VmListing],
    surfaces: &[Option<crate::resolver::LiveSurface>],
    vm_answerers: &[Option<minimald_rpc::AnswererStatusReply>],
    host: crate::resolver::HostInstall,
) -> Result<(), anyhow::Error> {
    format_ls_across_vms_with_proxy_ports_on(out, listings, surfaces, vm_answerers, &[], host)
}

/// [`format_ls_across_vms_on`] with each listed VM's served proxy ports
/// (NET-154), one entry per listing, as [`cmd_ls`] read them. A shorter
/// slice leaves the VMs it does not cover with the one port their daemon
/// reports, as [`format_ls_with_proxy_ports_on`] does for one VM.
pub(crate) fn format_ls_across_vms_with_proxy_ports_on(
    out: &mut impl std::io::Write,
    listings: &[VmListing],
    surfaces: &[Option<crate::resolver::LiveSurface>],
    vm_answerers: &[Option<minimald_rpc::AnswererStatusReply>],
    vm_proxy_ports: &[Vec<u16>],
    host: crate::resolver::HostInstall,
) -> Result<(), anyhow::Error> {
    let ports_at = |index: usize| vm_proxy_ports.get(index).map_or(&[][..], Vec::as_slice);
    // The verdict of the listing at `index`, `None` when the caller passed
    // none for it: a direct caller may have computed nothing.
    let surface_at = |index: usize| surfaces.get(index).cloned().flatten();
    // The host answerer's state for the listing at `index`, `None` when no
    // read was made for that VM: a socket or daemon that did not answer
    // keeps the same silence.
    let answerer_at = |index: usize| vm_answerers.get(index).cloned().flatten();
    if let [only] = listings {
        return format_ls_with_proxy_ports_on(
            out,
            &only.resp,
            surface_at(0),
            answerer_at(0),
            ports_at(0),
            host,
        );
    }
    if listings.is_empty() {
        // `cmd_ls` always lists the selected VM, so this is only reachable
        // from a direct caller; render it as the empty listing it is.
        return format_ls_on(
            out,
            &minimald_rpc::ListSessionsResponse {
                resource_pool: None,
                sessions: Vec::new(),
                daemon_version: None,
                daemon_epoch: None,
                hostname_routing_unavailable: None,
                hostname_proxy_port: None,
                zone_answerer_port: None,
                answerer_bound: false,
                box_networks: Default::default(),
            },
            None,
            None,
            host,
        );
    }

    {
        // Each VM's own facts, one line each, named by the VM they belong
        // to — the same words the single-VM listing prints for them.
        let mut facts = 0;
        for (index, listing) in listings.iter().enumerate() {
            if let Some(pool) = &listing.resp.resource_pool {
                let session_count = listing.resp.sessions.len();
                let core_label = if pool.cpu_cores == 1 { "core" } else { "cores" };
                let session_label = if session_count == 1 {
                    "session"
                } else {
                    "sessions"
                };
                writeln!(
                    out,
                    "RESOURCE POOL:  {vm:<width$} {cores} CPU {core_label} · {memory} · shared by {count} {session_label}",
                    vm = listing.vm,
                    width = VM_COLUMN_WIDTH,
                    cores = pool.cpu_cores,
                    memory = format_memory(pool.memory_bytes),
                    count = session_count,
                )?;
                facts += 1;
            }
            // A proxy-down sibling (T93) is this VM's host-side verdict on
            // its proxy: the reported port is not named as serving beside
            // it, and the cause row below is the VM's one HOSTNAME PROXY row.
            let answerer = answerer_at(index);
            let proxy_down = answerer
                .as_ref()
                .and_then(|reply| reply.proxy_down.as_ref());
            let serving_proxy_port = crate::resolver::serving_proxy_port(
                reported_proxy_port(listing.resp.hostname_proxy_port, ports_at(index)),
                proxy_down,
            );
            let row_ports = hostname_proxy_row_ports(serving_proxy_port, ports_at(index));
            if !row_ports.is_empty() {
                writeln!(
                    out,
                    "HOSTNAME PROXY:  {vm:<width$} {clause}",
                    vm = listing.vm,
                    width = VM_COLUMN_WIDTH,
                    clause = proxy_listening_clause(&row_ports),
                )?;
                facts += 1;
            }
            if let Some(answerer) = listing.resp.zone_answerer_port {
                writeln!(
                    out,
                    "DNS SERVICE:     {vm:<width$} listening on 127.0.0.1:{answerer} (UDP) for *.min.internal",
                    vm = listing.vm,
                    width = VM_COLUMN_WIDTH,
                )?;
                facts += 1;
            } else if let Some(line) = answerer_at(index).as_ref().and_then(|reply| {
                crate::resolver::vm_host_answerer_line_beside(
                    reply.answerer.clone(),
                    host.dns_service,
                )
            }) {
                writeln!(
                    out,
                    "DNS SERVICE:     {vm:<width$} {line}",
                    vm = listing.vm,
                    width = VM_COLUMN_WIDTH,
                )?;
                facts += 1;
            }
            // T93's sibling, in the multi-VM list's own voice: the proxy's
            // publish outcome, named with the VM it belongs to beside that
            // VM's answerer line — the same words the single-VM listing
            // prints — because each VM's proxy publishes on a host port of
            // its own and fails on its own.
            // NET-020: the cause prints on this VM's HOSTNAME PROXY row,
            // once. The surface folds the cause out, so the BOX NAMES row
            // beside it does not repeat it (#3046).
            let surface = surface_at(index)
                .map(|surface| crate::resolver::surface_beside_proxy_down(surface, proxy_down));
            if let Some(line) =
                crate::resolver::proxy_down_line_beside(surface.as_ref(), proxy_down)
            {
                writeln!(
                    out,
                    "HOSTNAME PROXY:  {vm:<width$} {line}",
                    vm = listing.vm,
                    width = VM_COLUMN_WIDTH,
                )?;
                facts += 1;
            } else if proxy_down.is_none()
                && let Some(reason) = listing.resp.hostname_routing_unavailable.as_deref()
            {
                // NET-020: this VM's daemon names its own cause on its row.
                tracing::debug!(
                    surface = "min ls HOSTNAME PROXY row",
                    vm = %listing.vm,
                    "printed the hostname-routing cause"
                );
                writeln!(
                    out,
                    "HOSTNAME PROXY:  {vm:<width$} {row}",
                    vm = listing.vm,
                    width = VM_COLUMN_WIDTH,
                    row = hostname_routing_cause_row(reason),
                )?;
                facts += 1;
            }
            // NET-018: say which of the two surfaces is live for this VM —
            // the one verdict both verbs share, this VM's own, as `cmd_ls`
            // computed it. `None` — this VM's daemon reporting its answerer
            // not bound, or a caller that computed nothing — prints
            // nothing: the port lines above already tell that story, and
            // the advisory the activation path prints (NET-122) says how to
            // get from one surface to the other.
            if let Some(surface) = surface {
                writeln!(
                    out,
                    "BOX NAMES:       {vm:<width$} {}",
                    crate::resolver::with_install_pointer(
                        crate::resolver::name_surface_line_beside(
                            surface.clone(),
                            serving_proxy_port,
                            boxes_at_own_address(&listing.resp),
                            proxy_down,
                        ),
                        crate::resolver::install_unfinished(&surface, host),
                    ),
                    vm = listing.vm,
                    width = VM_COLUMN_WIDTH,
                )?;
                facts += 1;
            }
        }
        if facts > 0 {
            writeln!(out)?;
        }
    }

    Ok(())
}

/// Human-readable lifecycle status for the `ls` table: the state names
/// BOX-011 gives, which the `--json` surface also emits, except that it
/// still spells `running` as `active`.
pub(crate) fn status_label(status: boxes::BoxState) -> &'static str {
    match status {
        boxes::BoxState::Pending => "pending",
        boxes::BoxState::Materializing => "materializing",
        // BOX-011 names the state `running`. The record still stores it as
        // `active`, so `--json` prints that word.
        boxes::BoxState::Active => "running",
        boxes::BoxState::Stopped => "stopped",
        boxes::BoxState::Exited => "exited",
    }
}

/// The answerer status each listing's control socket gives, in the order
/// of `listings`, as the wide view reads it (NET-138). `None` for a listing
/// with no control socket, or one that did not answer.
pub(crate) async fn host_answerers(
    listings: &[VmListing],
) -> Vec<Option<minimald_rpc::AnswererStatusReply>> {
    let mut read = Vec::with_capacity(listings.len());
    for listing in listings {
        read.push(if listing.running {
            crate::cmd::session::vm_host_answerer_status_at(listing.control_sock.clone()).await
        } else {
            None
        });
    }
    read
}

/// A host fact that keeps box names from resolving or opening, which
/// `min ls` says above its list (Karl's ruling on gominimal/minimal#4211).
/// Each comes from the host's own status, the one the wide view's rows and
/// the session start print from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostWarning {
    /// Minimal's DNS service holds the answerer's port and is not
    /// running. `reinstall` is whether `min finalize-install` offers to
    /// reinstall it.
    DnsServiceNotRunning { reinstall: bool },
    /// Another program holds the answerer's port.
    AnswererPortHeld { port: u16 },
    /// The VM host daemon's cause for a hostname proxy that is not serving,
    /// in its own words.
    ProxyDown(String),
    /// The native daemon's cause for a hostname proxy that is not serving.
    ProxyNotServing(String),
}

impl HostWarning {
    /// The line, `! ` first on a terminal, with the step that fixes it on
    /// the next line when there is one.
    pub(crate) fn render(&self, style: crate::human_output::Style) -> String {
        let (line, step) = match self {
            Self::DnsServiceNotRunning { reinstall } => (
                "Box names don't resolve on this machine: Minimal's DNS service isn't answering."
                    .to_owned(),
                reinstall.then_some(("min finalize-install", "fix it")),
            ),
            Self::AnswererPortHeld { port } => (
                format!(
                    "Box names don't resolve on this machine: another program holds \
                     127.0.0.1:{port} (UDP)."
                ),
                None,
            ),
            Self::ProxyDown(cause) => (
                format!("Box names may not open through the hostname proxy: {cause}."),
                None,
            ),
            Self::ProxyNotServing(reason) => (
                format!(
                    "Box names may not open through the hostname proxy: it isn't serving: \
                     {reason}. Minimal retries on its own."
                ),
                None,
            ),
        };
        let mut text = format!("{}\n", style.warning(&line));
        if let Some((command, does)) = step {
            text.push_str(&format!("  → {command}    {}\n", style.dim(does)));
        }
        text
    }
}

/// The [`HostWarning`]s of `listings`, from each one's `answerers` status
/// and the DNS `service` state read beside them. A listing whose daemon is
/// not running gives none: the list shows its boxes stopped. A healthy
/// host gives none. Each warning prints once.
pub(crate) fn host_warnings(
    listings: &[VmListing],
    answerers: &[Option<minimald_rpc::AnswererStatusReply>],
    service: crate::resolver::DnsServiceState,
) -> Vec<HostWarning> {
    use minimald_rpc::ZoneAnswererStatus;
    let mut warnings = Vec::new();
    let mut push = |warning: HostWarning| {
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    };
    for (index, listing) in listings.iter().enumerate() {
        if !listing.running {
            continue;
        }
        let reply = answerers.get(index).and_then(Option::as_ref);
        if let Some(reply) = reply {
            if let ZoneAnswererStatus::PortHeldNoChannel { port } = reply.answerer {
                if crate::resolver::port_held_by_service_job(&reply.answerer)
                    && service.job == crate::resolver::AnswererJob::NotRunning
                {
                    push(HostWarning::DnsServiceNotRunning {
                        reinstall: service.reinstall_offered,
                    });
                } else {
                    push(HostWarning::AnswererPortHeld { port });
                }
            }
            if let Some(down) = &reply.proxy_down {
                push(HostWarning::ProxyDown(crate::resolver::proxy_down_line(
                    down,
                )));
            } else if let ZoneAnswererStatus::ProxyNotServing { port, cause } = &reply.answerer {
                push(HostWarning::ProxyDown(crate::resolver::proxy_down_line(
                    &minimald_rpc::ProxyDown {
                        port: *port,
                        cause: cause.clone(),
                    },
                )));
            }
        }
        if reply.is_none_or(|reply| reply.proxy_down.is_none())
            && let Some(reason) = listing.resp.hostname_routing_unavailable.as_deref()
        {
            push(HostWarning::ProxyNotServing(reason.to_owned()));
        }
    }
    warnings
}

/// The resource pool of each listing that reports one, as `min ls`'s
/// footer names it (Karl's ruling on gominimal/minimal#4211): `VM` on a VM
/// host, `VM <name>` when several VMs report a pool, and `host` for the
/// native daemon. The memory goes through [`format_memory`], as the
/// `RESOURCE POOL` row's does.
pub(crate) fn pool_figures(listings: &[VmListing], vm_host: bool) -> Vec<crate::cmd::PoolFigures> {
    let reporting: Vec<&VmListing> = listings
        .iter()
        .filter(|listing| listing.resp.resource_pool.is_some())
        .collect();
    let several = reporting.len() > 1;
    reporting
        .into_iter()
        .filter_map(|listing| {
            let pool = listing.resp.resource_pool.as_ref()?;
            let label = match (vm_host, several) {
                (false, _) => "host".to_owned(),
                (true, false) => "VM".to_owned(),
                (true, true) => format!("VM {}", listing.vm),
            };
            Some(crate::cmd::PoolFigures {
                label,
                cpus: pool.cpu_cores,
                memory: format_memory(pool.memory_bytes),
                boxes: listing.resp.sessions.len(),
            })
        })
        .collect()
}

/// The lines the footer of `min ls -o wide` adds for each host that gave
/// the fact: where it answers box names, and where its hostname proxy
/// serves or why it does not, in `min host show`'s words. A host is
/// labelled as [`pool_figures`] labels it.
pub(crate) fn host_footer_lines(
    listings: &[VmListing],
    answerers: &[Option<minimald_rpc::AnswererStatusReply>],
    vm_host: bool,
) -> Vec<String> {
    let several = listings.len() > 1;
    let mut lines = Vec::new();
    for (index, listing) in listings.iter().enumerate() {
        let label = match (vm_host, several) {
            (false, _) => "host".to_owned(),
            (true, false) => "VM".to_owned(),
            (true, true) => format!("VM {}", listing.vm),
        };
        let answerer = answerers.get(index).and_then(Option::as_ref);
        let (box_names, proxy) = crate::cmd::hosts::host_name_facts(Some(&listing.resp), answerer);
        lines.extend(box_names.map(|names| format!("Box names on {label}: {names}")));
        lines.extend(proxy.map(|proxy| format!("Proxy on {label}: {proxy}")));
    }
    lines
}

pub(crate) fn format_memory(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    if bytes >= GIB {
        let gib = bytes as f64 / GIB as f64;
        if bytes.is_multiple_of(GIB) {
            format!("{gib:.0} GiB")
        } else {
            format!("{gib:.1} GiB")
        }
    } else {
        format!("{} MiB", bytes / MIB)
    }
}

#[cfg(test)]
mod tests {
    use super::status_label;

    // A VM booted with 32768 MiB reports exactly that, and the pool line
    // shows it as a whole number of GiB.
    #[test]
    fn a_32768_mib_vm_pool_shows_32_gib() {
        assert_eq!(super::format_memory(32768 * 1024 * 1024), "32 GiB");
    }

    // BCLI-051: the walk over the local hosts names the provider and the
    // host of each one, so `min box list` prints the host of every box.
    #[test]
    fn list_shows_host_per_box() {
        use std::path::PathBuf;
        let providers = PathBuf::from("/state/minimal/providers");
        let vm = |name: &str, dir: PathBuf| super::client::VmSocket {
            vm: name.to_string(),
            sock: dir.join(paths::SSH_SOCK_FILE),
        };
        let default_dir = providers.join("local-minvmd0");
        let alpha_dir = default_dir.join("alpha");
        let hosts = super::local_hosts_from(
            paths::HostKind::Minvmd,
            vec![
                vm(paths::DEFAULT_VM_NAME, default_dir.clone()),
                vm("alpha", alpha_dir.clone()),
            ],
            default_dir.join(paths::SSH_SOCK_FILE),
            "alpha",
        );
        let named: Vec<(&str, &str, bool)> = hosts
            .iter()
            .map(|host| (host.provider, host.host.as_str(), host.selected))
            .collect();
        assert_eq!(
            named,
            [
                ("local-minvmd", "local-minvmd0", false),
                ("local-minvmd", "alpha.local-minvmd0", true),
            ]
        );
        assert_eq!(hosts[1].sock, alpha_dir.join(paths::SSH_SOCK_FILE));

        // The native backend enumerates no VM, so its one daemon is the
        // host, named by its instance.
        for (instance, expected) in [(0, "local0"), (3, "local3")] {
            let sock = providers
                .join(paths::host_name(paths::HostKind::Minimald, instance))
                .join(paths::SSH_SOCK_FILE);
            let hosts = super::local_hosts_from(
                paths::HostKind::Minimald,
                Vec::new(),
                sock.clone(),
                paths::DEFAULT_VM_NAME,
            );
            assert_eq!(
                hosts,
                [super::LocalHost {
                    provider: "local",
                    host: expected.to_string(),
                    sock,
                    selected: true,
                }]
            );
        }
    }

    // BOX-011: `min ls` labels each state with its BOX-011 name.
    #[test]
    fn list_labels_a_running_box_running() {
        assert_eq!(status_label(boxes::BoxState::Active), "running");
        assert_eq!(status_label(boxes::BoxState::Pending), "pending");
        assert_eq!(
            status_label(boxes::BoxState::Materializing),
            "materializing"
        );
        assert_eq!(status_label(boxes::BoxState::Stopped), "stopped");
        assert_eq!(status_label(boxes::BoxState::Exited), "exited");
    }

    fn listing(vm: &str) -> super::VmListing {
        super::VmListing {
            vm: vm.to_string(),
            resp: minimald_rpc::ListSessionsResponse {
                resource_pool: None,
                sessions: Vec::new(),
                daemon_version: None,
                daemon_epoch: None,
                hostname_routing_unavailable: None,
                hostname_proxy_port: None,
                zone_answerer_port: None,
                answerer_bound: false,
                box_networks: Default::default(),
            },
            control_sock: None,
            running: true,
        }
    }

    fn render(listings: &[super::VmListing], ports: &[Option<Vec<u16>>]) -> String {
        let mut out = Vec::new();
        super::format_ls_across_vms_with_mirrors_on(
            &mut out,
            listings,
            &[],
            &[],
            &[],
            ports,
            crate::resolver::HostInstall::default(),
        )
        .expect("the listing renders");
        String::from_utf8(out).expect("the listing is UTF-8")
    }

    // T126 (NET-138): `min ls` prints one `MIRROR PORTS` row per VM that
    // reports collided mirror ports, one sentence per port.
    #[test]
    fn ls_shows_mirror_collisions() {
        let one = [listing("default")];
        let table = render(&one, &[Some(vec![8080, 9090])]);
        assert!(
            table.lines().any(|line| line
                == "MIRROR PORTS:  default  port 8080 is held by another program on this \
                    machine, so a host_ip box cannot open it here. port 9090 is held by \
                    another program on this machine, so a host_ip box cannot open it here."),
            "the row names each port: {table}"
        );
        assert!(!render(&one, &[Some(Vec::new())]).contains("MIRROR PORTS"));
        assert!(!render(&one, &[None]).contains("MIRROR PORTS"));

        // A running VM host that gave no answer says so, and never looks
        // like a VM with no collisions. A stopped VM prints no row.
        let mut vm_host = listing("default");
        vm_host.control_sock = Some(std::path::PathBuf::from("/nonexistent/control.sock"));
        let table = render(std::slice::from_ref(&vm_host), &[None]);
        assert!(
            table.lines().any(|line| line
                == "MIRROR PORTS:  default  the VM did not report which ports are held by \
                    another program on this machine."),
            "an unread VM host is named: {table}"
        );
        vm_host.running = false;
        assert!(!render(&[vm_host], &[None]).contains("MIRROR PORTS"));

        let two = [listing("default"), listing("work")];
        let table = render(&two, &[None, Some(vec![3000])]);
        let rows: Vec<&str> = table
            .lines()
            .filter(|line| line.starts_with("MIRROR PORTS:"))
            .collect();
        assert_eq!(
            rows,
            vec![
                "MIRROR PORTS:  work  port 3000 is held by another program on this machine, \
                 so a host_ip box cannot open it here."
            ]
        );
    }
}

/// Karl's ruling on gominimal/minimal#4211: `min ls` says above its list
/// when the host's own status says box names will not resolve or open,
/// with the step that fixes it where one does, and says nothing on a
/// healthy host.
#[cfg(test)]
mod host_warning_tests {
    use super::{HostWarning, VmListing, host_warnings};
    use crate::human_output::{Style, marked};
    use crate::resolver::{AnswererJob, DnsServiceState};
    use minimald_rpc::{AnswererStatusReply, ProxyDown, ProxyDownCause, ZoneAnswererStatus};

    fn listing(running: bool) -> VmListing {
        VmListing {
            vm: "default".to_owned(),
            resp: minimald_rpc::ListSessionsResponse {
                resource_pool: None,
                sessions: Vec::new(),
                daemon_version: None,
                daemon_epoch: None,
                hostname_routing_unavailable: None,
                hostname_proxy_port: Some(7654),
                zone_answerer_port: None,
                answerer_bound: false,
                box_networks: Default::default(),
            },
            control_sock: None,
            running,
        }
    }

    fn reply(answerer: ZoneAnswererStatus, proxy_down: Option<ProxyDown>) -> AnswererStatusReply {
        AnswererStatusReply {
            answerer,
            proxy_down,
        }
    }

    const PORT: u16 = minvmd::net::answerer::DEFAULT_ANSWERER_PORT;

    #[test]
    fn healthy_host_warns_of_nothing() {
        let healthy = reply(ZoneAnswererStatus::Holder { port: PORT }, None);
        assert_eq!(
            host_warnings(
                &[listing(true)],
                &[Some(healthy)],
                DnsServiceState::default()
            ),
            []
        );
        // No status read at all claims nothing either.
        assert_eq!(
            host_warnings(&[listing(true)], &[None], DnsServiceState::default()),
            []
        );
    }

    #[test]
    fn a_stopped_daemon_gets_no_line() {
        let mut stopped = listing(false);
        stopped.resp.hostname_routing_unavailable = Some("port held".to_owned());
        let held = reply(ZoneAnswererStatus::PortHeldNoChannel { port: PORT }, None);
        assert_eq!(
            host_warnings(&[stopped], &[Some(held)], DnsServiceState::default()),
            []
        );
    }

    #[test]
    fn a_dns_service_that_is_not_running_names_finalize_install() {
        let held = reply(ZoneAnswererStatus::PortHeldNoChannel { port: PORT }, None);
        let service = DnsServiceState {
            job: AnswererJob::NotRunning,
            reinstall_offered: true,
        };
        let warnings = host_warnings(&[listing(true)], &[Some(held.clone())], service);
        assert_eq!(
            warnings,
            [HostWarning::DnsServiceNotRunning { reinstall: true }]
        );
        assert_eq!(
            marked(&warnings[0].render(Style::forced(true, true))),
            "{yellow}!{/yellow} Box names don't resolve on this machine: Minimal's DNS service \
             isn't answering.\n  → min finalize-install    {dim}fix it{/dim}\n"
        );
        // Piped: the same words, without the mark.
        assert_eq!(
            warnings[0].render(Style::plain()),
            "Box names don't resolve on this machine: Minimal's DNS service isn't answering.\n  \
             → min finalize-install    fix it\n"
        );
        // When `min finalize-install` offers no reinstall, the line names no
        // step.
        let service = DnsServiceState {
            job: AnswererJob::NotRunning,
            reinstall_offered: false,
        };
        let warnings = host_warnings(&[listing(true)], &[Some(held)], service);
        assert!(!warnings[0].render(Style::plain()).contains('→'));
    }

    #[test]
    fn another_program_on_the_answer_port_names_no_step() {
        let held = reply(ZoneAnswererStatus::PortHeldNoChannel { port: 5353 }, None);
        let warnings = host_warnings(&[listing(true)], &[Some(held)], DnsServiceState::default());
        assert_eq!(warnings, [HostWarning::AnswererPortHeld { port: 5353 }]);
        assert_eq!(
            warnings[0].render(Style::plain()),
            "Box names don't resolve on this machine: another program holds 127.0.0.1:5353 \
             (UDP).\n"
        );
    }

    #[test]
    fn a_proxy_that_is_down_says_its_cause() {
        let down = reply(
            ZoneAnswererStatus::Holder { port: PORT },
            Some(ProxyDown {
                port: 7654,
                cause: ProxyDownCause::RedrawsRanOut,
            }),
        );
        let warnings = host_warnings(&[listing(true)], &[Some(down)], DnsServiceState::default());
        assert_eq!(
            warnings[0].render(Style::plain()),
            "Box names may not open through the hostname proxy: the hostname proxy is not \
             serving: every port Minimal tried for it was already taken; the last was \
             127.0.0.1:7654.\n"
        );
        let mut native = listing(true);
        native.resp.hostname_routing_unavailable = Some("address in use".to_owned());
        let warnings = host_warnings(&[native], &[None], DnsServiceState::default());
        assert_eq!(
            warnings[0].render(Style::plain()),
            "Box names may not open through the hostname proxy: it isn't serving: address in \
             use. Minimal retries on its own.\n"
        );
        assert_eq!(
            marked(&warnings[0].render(Style::forced(true, true))),
            format!(
                "{{yellow}}!{{/yellow}} {}",
                warnings[0].render(Style::plain())
            )
        );
    }
}

/// Karl's ruling on gominimal/minimal#4211: `min host show`'s new look.
#[cfg(test)]
mod host_show_tests {
    use crate::cmd::hosts::{HostDetail, HostFacts, HostState, host_show_text};
    use crate::human_output::{Style, marked};

    fn detail(state: HostState, version: Option<&str>) -> HostDetail {
        HostDetail {
            name: "local-minvmd0".to_owned(),
            provider: "local-minvmd",
            state,
            socket: std::path::PathBuf::from("/state/local-minvmd0/ssh.sock"),
            daemon_version: version.map(str::to_owned),
            hostname_proxy_port: None,
        }
    }

    fn facts() -> HostFacts {
        HostFacts {
            listing: Some(minimald_rpc::ListSessionsResponse {
                resource_pool: Some(minimald_rpc::ResourcePool {
                    cpu_cores: 2,
                    memory_bytes: 32 * 1024 * 1024 * 1024,
                }),
                sessions: Vec::new(),
                daemon_version: Some("0.8.0-rc2".to_owned()),
                daemon_epoch: None,
                hostname_routing_unavailable: None,
                hostname_proxy_port: Some(7654),
                zone_answerer_port: None,
                answerer_bound: false,
                box_networks: Default::default(),
            }),
            answerer: Some(minimald_rpc::AnswererStatusReply {
                answerer: minimald_rpc::ZoneAnswererStatus::Holder { port: 7656 },
                proxy_down: None,
            }),
        }
    }

    #[test]
    fn host_show_matches_the_ruling() {
        let running = detail(HostState::Running, Some("0.8.0-rc2"));
        assert_eq!(
            marked(&host_show_text(
                &running,
                &facts(),
                Style::forced(true, true)
            )),
            "{bold}local-minvmd0{/bold}  local-minvmd · {green}● running{/green} · daemon 0.8.0-rc2
  Box names   <box>.min.internal, answered on 127.0.0.1:7656
  Proxy       127.0.0.1:7654 opens <box>.min.internal in a browser
  Resources   2 CPUs, 32 GiB shared by 0 boxes
  Socket      /state/local-minvmd0/ssh.sock
"
        );
        let piped = host_show_text(&running, &facts(), Style::plain());
        assert!(!piped.contains('\x1b') && !piped.contains('●'), "{piped}");
        assert!(piped.starts_with("local-minvmd0  local-minvmd · running · daemon 0.8.0-rc2\n"));
        let no_color = host_show_text(&running, &facts(), Style::forced(true, false));
        assert!(
            !no_color.contains('\x1b') && no_color.contains("● running"),
            "{no_color}"
        );
        let stopped = detail(HostState::Stopped, None);
        assert_eq!(
            marked(&host_show_text(
                &stopped,
                &HostFacts::default(),
                Style::forced(true, true)
            )),
            "{bold}local-minvmd0{/bold}  local-minvmd · {dim}○ stopped{/dim} · daemon not running
  Socket      /state/local-minvmd0/ssh.sock
"
        );
    }

    /// An answerer that says it is starting claims no port, even when the
    /// listing still records one. An older daemon's proxy failure, carried
    /// in the answerer state with no sibling, still prints its Proxy line.
    #[test]
    fn host_show_trusts_the_answerer_reply() {
        use crate::cmd::hosts::host_name_facts;
        use minimald_rpc::{AnswererStatusReply, ProxyDown, ProxyDownCause, ZoneAnswererStatus};
        let mut listing = facts().listing.unwrap();
        listing.zone_answerer_port = Some(7656);
        listing.answerer_bound = true;
        listing.hostname_proxy_port = None;
        let reply = |answerer, proxy_down| AnswererStatusReply {
            answerer,
            proxy_down,
        };
        // No reply: the listing's bound port.
        assert_eq!(
            host_name_facts(Some(&listing), None).0.as_deref(),
            Some("<box>.min.internal, answered on 127.0.0.1:7656")
        );
        // A reply that says Starting: no line.
        let starting = reply(ZoneAnswererStatus::Starting, None);
        assert_eq!(host_name_facts(Some(&listing), Some(&starting)).0, None);
        // The legacy shape keeps its proxy failure.
        let legacy = reply(
            ZoneAnswererStatus::ProxyNotServing {
                port: 7654,
                cause: ProxyDownCause::RedrawsRanOut,
            },
            None,
        );
        let down = ProxyDown {
            port: 7654,
            cause: ProxyDownCause::RedrawsRanOut,
        };
        assert_eq!(
            host_name_facts(Some(&listing), Some(&legacy)).1,
            Some(crate::resolver::proxy_down_line(&down))
        );
        // The sibling comes first when both are there.
        let sibling = ProxyDown {
            port: 7655,
            cause: ProxyDownCause::RedrawsRanOut,
        };
        let both = reply(
            ZoneAnswererStatus::ProxyNotServing {
                port: 7654,
                cause: ProxyDownCause::RedrawsRanOut,
            },
            Some(sibling.clone()),
        );
        assert_eq!(
            host_name_facts(Some(&listing), Some(&both)).1,
            Some(crate::resolver::proxy_down_line(&sibling))
        );
    }

    /// The footer of `min ls -o wide` names where each host answers box
    /// names and serves its proxy, labelled as the pools are.
    #[test]
    fn ls_wide_footer_names_each_hosts_names_and_proxy() {
        let listing = |vm: &str| crate::cmd::list::VmListing {
            vm: vm.to_owned(),
            resp: facts().listing.unwrap(),
            control_sock: None,
            running: true,
        };
        let answerer = facts().answerer;
        assert_eq!(
            crate::cmd::list::host_footer_lines(
                &[listing("default")],
                std::slice::from_ref(&answerer),
                true
            ),
            [
                "Box names on VM: <box>.min.internal, answered on 127.0.0.1:7656",
                "Proxy on VM: 127.0.0.1:7654 opens <box>.min.internal in a browser",
            ]
        );
        assert_eq!(
            crate::cmd::list::host_footer_lines(&[listing("default")], &[None], false),
            ["Proxy on host: 127.0.0.1:7654 opens <box>.min.internal in a browser"]
        );
        let two = crate::cmd::list::host_footer_lines(
            &[listing("default"), listing("dev")],
            &[answerer, None],
            true,
        );
        assert_eq!(
            two,
            [
                "Box names on VM default: <box>.min.internal, answered on 127.0.0.1:7656",
                "Proxy on VM default: 127.0.0.1:7654 opens <box>.min.internal in a browser",
                "Proxy on VM dev: 127.0.0.1:7654 opens <box>.min.internal in a browser",
            ]
        );
    }

    /// `min host show -o json`, byte for byte: the text's new look leaves
    /// the `min/v1/host` object as it was.
    #[test]
    fn json_output_fixture_host_show() {
        let mut running = detail(HostState::Running, Some("0.8.0-rc2"));
        running.hostname_proxy_port = Some(7654);
        let mut out = Vec::new();
        crate::cmd::output::write_object(&mut out, crate::cmd::output::OutputMode::Json, &running)
            .unwrap();
        crate::cmd::output::json_fixtures::assert_fixture("host-show.json", &out);
    }
}
