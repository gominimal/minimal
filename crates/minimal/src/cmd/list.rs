use super::*;

/// The default action for a bare `min` (no subcommand).
///
/// In a terminal (stdin and stdout are both TTYs) it attaches by the resolution rules of `min
/// session attach` with no argument. When no sessions exist it creates one from the current
/// directory and attaches, without the `minimal.toml` scaffold offer. Without a terminal it prints
/// a read-only state report on stderr, see [`cmd_bare_non_tty`].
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
    // Connects directly rather than through `connect_daemon` (it needs `sock` for the attach
    // hand-off), so the version gate is applied by hand: this path can end in an activation.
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
        // Both the first run and the picker's `+ Create a new session` row activate for the cwd
        // like `min session start`, but without the scaffold offer: one keystroke into a session
        // must not detour into config authoring.
        SmartAttach::CreateForCwd | SmartAttach::NoSessions => {
            drop(client);
            refuse_bare_start(&command_project_dir(global)?)?;
            let active =
                activate_box(global, BoxCreate::session(bare_activate_args(), false)).await?;
            enter_active_box(global, active).await
        }
    }
}

/// The `ActivateArgs` a bare `min` activates with when no sessions exist: the defaults of a
/// session start. The path is left to the `-C`/cwd resolution `activate_box` performs.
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

/// The non-TTY twin of the bare-`min` router: a read-only state report on stderr, with stdout left
/// empty. It takes the same client path as `min ls`, which may autospawn. When that fails the
/// header plus the error reach stderr and the command exits nonzero.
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

pub(crate) fn bare_status_header(_cwd_display: &str) -> String {
    "min needs a terminal to attach.".to_owned()
}

/// Renders the bare-`min` non-TTY state report: that `min` needs a terminal, what the folder has,
/// then the commands that go on without a terminal.
pub(crate) fn render_bare_status(
    cwd_display: &str,
    entries: &[minimald_rpc::ListSessionsEntry],
    cwd: &paths::HostAbsPath,
    has_mfile: bool,
) -> String {
    let style = crate::human_output::Style::for_stderr();
    let cwd_matches: Vec<&minimald_rpc::ListSessionsEntry> = entries
        .iter()
        .filter(|e| e.project_path.as_ref() == Some(cwd))
        .collect();
    let elsewhere = entries.len() - cwd_matches.len();
    let file = if has_mfile {
        format!("has {}", mfile::MFILE_NAME)
    } else {
        format!("has no {}", mfile::MFILE_NAME)
    };
    let boxes = if cwd_matches.is_empty() {
        "no boxes".to_owned()
    } else {
        /// Cap on the folder's boxes listed by name; the rest are counted.
        const LISTED: usize = 2;
        let listed: Vec<String> = cwd_matches
            .iter()
            .take(LISTED)
            .map(|e| format!("{} ({})", entry_handle(e), status_label(e.status)))
            .collect();
        let mut line = format!(
            "{} {}: {}",
            cwd_matches.len(),
            if cwd_matches.len() == 1 {
                "box"
            } else {
                "boxes"
            },
            listed.join(", ")
        );
        if cwd_matches.len() > LISTED {
            line.push_str(&format!(" and {} more", cwd_matches.len() - LISTED));
        }
        line
    };
    let others = if elsewhere > 0 {
        format!(" ({elsewhere} in other projects)")
    } else {
        String::new()
    };
    let mut out = format!(
        "{} {} {file} and {boxes}{others}.\n",
        bare_status_header(cwd_display),
        crate::human_errors::printable(cwd_display),
    );
    let mut steps: Vec<(String, String)> = Vec::new();
    let mut step = |command: &str, does: &str| steps.push((command.to_owned(), does.to_owned()));
    if !has_mfile {
        step("min init", "create one here");
    } else if cwd_matches.is_empty() {
        step("min session start --detach", "start one without attaching");
    }
    step("min ls", "list every box");
    out.push_str(&style.next_steps(&steps));
    out
}

/// A session's typable handle for the state report: its name, or the leading UUID block when
/// unnamed.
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
/// The TUI probes both host sockets itself. When neither daemon is running, the default backend is
/// autospawned first so the dashboard has something to show.
pub async fn cmd_dash(global: &GlobalArgs) -> Result<(), anyhow::Error> {
    let dir = global.minimal_dir.as_deref();
    let host_up = autospawn::is_daemon_running(false, dir).unwrap_or(false);
    let vm_up = autospawn::is_daemon_running(true, dir).unwrap_or(false);
    if !host_up && !vm_up {
        ensure_daemon(global)?;
    }
    // The dashboard resolves activation inputs per created session, against that session's own
    // project path, as `min session activate` does. The default selection is passed here.
    crate::dash::run(crate::dash::DashOptions {
        minimal_dir: global.minimal_dir.clone(),
        config_dir: global.config_dir.clone(),
        loadouts: loadouts::LoadoutSelection::Defaults,
    })
    .await
}

/// One VM's `ListSessions` reply with the VM it came from. A daemon knows only its own boxes, so
/// the wire reply carries no VM.
pub struct VmListing {
    /// The VM the reply came from, as `--vm` accepts it.
    pub vm: String,
    pub resp: minimald_rpc::ListSessionsResponse,
    /// The control socket beside the ssh socket the listing reached this VM on, where `cmd_ls`
    /// reads the zone-answerer state. The fallback listing has one too, native or VM-backed.
    /// `None` for a stopped VM.
    pub control_sock: Option<std::path::PathBuf>,
    /// Whether that VM's daemon answered. `false` for a stopped VM, whose listing is read from its
    /// persisted box records: each box is `stopped` and the reply carries nothing else.
    pub running: bool,
}

/// The listing of a stopped VM's boxes, from the box records its state dir persists: one
/// `stopped` entry per box with its name and id. `None` when the records hold no box.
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
        control_sock: None,
        running: false,
    })
}

/// Lists sessions across every VM the CLI can see, with the VM per box.
///
/// An explicit `--vm` narrows the listing to that VM. A VM that is not running contributes its
/// persisted boxes, each `stopped`, and only to `min ls` (`strict`). A VM that answers badly is
/// skipped with a warning, unless it is the selected VM, whose failure is returned. When no VM is
/// enumerable (the native backend) it falls back to the selected host's daemon.
pub(crate) async fn ls_listings(global: &GlobalArgs) -> Result<Vec<VmListing>, anyhow::Error> {
    listings_across_vms(global, true).await
}

/// [`ls_listings`] for a reader that needs any one listing, not the selected VM's: `min
/// finalize-install` looks for a VM that reports an answerer port, so a selected VM that fails is
/// skipped with a debug line instead of discarding the listings already read.
pub(crate) async fn ls_listings_best_effort(global: &GlobalArgs) -> Vec<VmListing> {
    listings_across_vms(global, false)
        .await
        .unwrap_or_else(|err| {
            tracing::debug!("no daemon listing: {err:#}");
            Vec::new()
        })
}

/// `strict` returns a failure on the selected VM. Without it that VM is skipped like any other. A
/// strict caller logs a skipped VM instead of warning, because `min ls` names a host that does not
/// answer once, in its box table.
async fn listings_across_vms(
    global: &GlobalArgs,
    strict: bool,
) -> Result<Vec<VmListing>, anyhow::Error> {
    let vms = vm_sockets_in_scope(global)?;
    let selected = client::vm_name();
    let mut listings = Vec::new();
    for vm in vms {
        // The selected VM gets the gate `min ls` applies (`connect_daemon`'s). The others are
        // listed ungated: a listing is read-only, and a skewed VM is one whose boxes an operator
        // still needs to see.
        let gate = vm.vm == selected;
        // A VM that is not running hosts no boxes: an absent socket is not a fault. The selected
        // VM is exempt: on the VM backend its bridge UDS can appear a beat after the `vm-up` line,
        // which [`Client::connect`]'s retry window absorbs, so it is connected through rather
        // than skipped.
        if !vm.sock.exists() && !gate {
            if strict {
                listings.extend(stopped_vm_listing(&vm));
            }
            continue;
        }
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
                // `min ls` reads these listings for its host rows only, and its box table names
                // a host that does not answer, so a warning here would name the VM twice.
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
            control_sock: super::session::control_sock_beside(&sock),
            running: true,
        });
    }
    Ok(listings)
}

/// Every VM's socket the CLI can see, narrowed to the VM an explicit `--vm` names. The native
/// backend enumerates nothing, and its callers fall back to the one socket it serves.
fn vm_sockets_in_scope(global: &GlobalArgs) -> Result<Vec<client::VmSocket>, anyhow::Error> {
    let mut vms = client::enumerate_vm_sockets(global.minimal_dir.as_deref(), global.use_minvmd())?;
    if let Some(pinned) = global.vm.as_deref() {
        vms.retain(|vm| vm.vm == pinned);
    }
    Ok(vms)
}

pub(crate) const LOCAL_PROVIDER: &str = "local";

pub(crate) const LOCAL_MINVMD_PROVIDER: &str = "local-minvmd";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalHost {
    /// `local` for a native daemon, `local-minvmd` for a VM.
    pub provider: &'static str,
    /// The host's name: `local0` for the native daemon, `local-minvmd0`
    /// for the default VM and `<vm>.local-minvmd0` for a named VM, as its
    /// ssh host alias names it.
    pub host: String,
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

fn provider_for(kind: paths::HostKind) -> &'static str {
    match kind {
        paths::HostKind::Minimald => LOCAL_PROVIDER,
        paths::HostKind::Minvmd => LOCAL_MINVMD_PROVIDER,
    }
}

/// The name of the host whose daemon serves `sock`. The native daemon is `local0`. A VM is named
/// by the ssh host alias of its host dir, `<vm>.local-minvmd0` for a named VM. `min host
/// list|show` names a host the same way (`cmd/hosts.rs::named_vms`).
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

/// The selected daemon's `ListSessions` reply, gated as `min ls` is: connect with
/// [`Client::connect`]'s retry window, which absorbs the VM's bridge UDS appearing late, then
/// assert the daemon's build, then ask.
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

/// One unselected VM's `ListSessions` reply, or `None` when that VM is not running.
///
/// It gets one probe attempt ([`Client::probe`]) and the RPC, both under the short
/// [`client::PROBE_TIMEOUT`], not [`Client::connect`]'s retry window: a stopped VM leaves its
/// `ssh.sock` on disk, and a listing spanning every VM cannot afford retries and deadlines on
/// each one. A stale or vanished socket is `Ok(None)`, with no warning. [`fill_git_info`] runs
/// outside the timeout because it walks git on the host and says nothing about the daemon's
/// reachability.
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

/// `min ls`: the shortcut for `min box list --all`. It prints this machine's host rows as a
/// header, one set per VM, then the boxes of every project in `min box list`'s table. Under
/// `--json` or `-o json` it writes the `min/v1/box` array that `min box list --all -o json`
/// writes, and nothing else.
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

    // Host state (the resource pool, the hostname proxy and the DNS service) is not box state, so
    // the default table leaves it out. `-o wide` prints it above the table.
    if crate::cmd::BoxListView::of(output) == crate::cmd::BoxListView::Default {
        // The listings carry the ports a box yields, which print after the table.
        let listings = ls_listings(global).await?;
        // A host whose own status says box names will not resolve or open gets one line above
        // the list. The rows themselves are `-o wide`'s.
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
        // A port a box yields is about the boxes, so it prints in either view. The note is
        // advisory, so a closed stderr does not fail the listing.
        for line in shared_port_collision_lines(&listings) {
            if let Err(error) = writeln!(err, "{line}") {
                tracing::debug!("stderr closed: {error}");
                break;
            }
        }
        return Ok(());
    }

    let listings = ls_listings(global).await?;

    // One verdict per VM on which surface a box name resolves through, because each VM's daemon
    // publishes its answerer on a host port of its own and the host's resolver hook routes the
    // zone to only one of them. Nothing prints for a VM whose daemon reports its answerer not
    // bound. `--json` and `-o json` return before this, so they pay no resolver read. Each host
    // resolver read runs under the list's one-second deadline, not the session start's.
    // On a VM-backed host the answerer is the VM host daemon's: each in-VM daemon starts none, so
    // each reply reports no answerer and the facts come from the host. Each VM's status is read
    // over its own control socket, never through the in-VM daemon, because a guest relaying a host
    // fact is forgeable from inside the escape boundary. The status decides that VM's own verdict
    // and `DNS SERVICE` row, so no row speaks with another VM's state.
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
    // A VM whose own daemon reports no answerer port takes its verdict from the host status read
    // above. A read that cannot be made (no control socket, the deadline, a daemon without the
    // verb) keeps the silent daemon-report verdict. A daemon that reports a port, such as a
    // native minimald, keeps the daemon-report verdict its `DNS SERVICE` row also uses. The status
    // path would run the host detection a second time.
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
    // The install clause on each `BOX NAMES` row reads the same host facts as the session start's
    // host line, so both print the same pointer. One read of the DNS service state serves the
    // whole listing, not one per row.
    let host_install = {
        crate::resolver::HostInstall {
            dns_service: crate::resolver::dns_service_state_on_this_host(
                vm_answerers.iter().flatten().map(|reply| &reply.answerer),
            )
            .await,
            ..crate::cmd::finalize_install::host_install_for_this_host(global)
        }
    };
    // Each VM host daemon's collided mirror ports, read over that VM's own control socket, all VMs
    // at once so a VM that does not answer costs one read timeout in total. `None` is a VM that
    // gave no answer: no socket, a timeout, or a daemon without the read. A native host has no VM
    // host daemon and mirrors no port, and the fallback listing's control socket there is
    // minimald's, which does not serve this read.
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
    // Every host port each VM's hostname proxy serves on, read from that VM's own control
    // socket. Two once a proxy that started on a substitute port took its preferred port back.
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
    // A host that does not answer is named once, on stderr, by the box listing. The host rows
    // above only log it.
    let listed = crate::cmd::listed_boxes_on_hosts(local_hosts(global)?, None, err).await?;
    // The default footer names each host's pool. The wide footer counts the boxes only, because
    // the host rows above already state the pool and the names.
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
            ..crate::cmd::stdout_look("min ls -o wide", crate::cmd::current_project(global))
        },
    )?;
    // After the table, one stderr line per port a box yields at a shared address. The note is
    // advisory, so a closed stderr does not fail the listing.
    for line in shared_port_collision_lines(&listings) {
        let _ = writeln!(err, "{line}");
    }
    Ok(())
}

/// The `MIRROR PORTS` row `min ls` prints for one VM whose VM host daemon reports collided mirror
/// ports, or `None` when it reports none.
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

/// [`format_ls_across_vms_with_proxy_ports_on`] with each VM's collided mirror ports, in listing
/// order. The header ends with one `MIRROR PORTS` row per VM that reports any
/// ([`mirror_collision_row`]), or per running VM host that gave no answer
/// ([`mirror_collision_unread_row`]).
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
            // A running VM host that gave no answer is never shown as one with no collisions. A
            // stopped VM or a listing with no VM host daemon has nothing to read, so it gets no
            // row.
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

/// The `MIRROR PORTS` row `min ls` prints for a running VM whose VM host daemon did not answer the
/// collided-port read: no socket file, a timeout, or a daemon without the read.
#[must_use]
pub fn mirror_collision_unread_row(vm: &str) -> String {
    format!(
        "MIRROR PORTS:  {vm}  {}",
        crate::resolver::mirror_collision_unread_sentence()
    )
}

/// The lines `min ls` prints on stderr after the table for each declared port a box yields because
/// another box at the same shared loopback address holds it (first-come): the box, by name or by
/// id when it has none, the port, and the box that holds it.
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

/// The `HOSTNAME PROXY` row's text when the daemon reports hostname routing down and no proxy-down
/// sibling names a cause of its own. The daemon retries with backoff and clears its report once
/// the listener recovers, so the row tells the user to re-run `min ls`.
#[must_use]
pub fn hostname_routing_cause_row(reason: &str) -> String {
    format!(
        "the hostname proxy is not serving: {reason}. Minimal retries on its \
         own. Run `min ls -o wide` again to check."
    )
}

/// The VM a session-start line names: the selected VM on the VM backend, and nothing on the
/// native backend, whose one daemon hosts no VMs. Keyed on the host kind, as
/// [`super::session::daemon_host_kind`] is, and never on `use_minvmd()`: macOS reaches the VM host
/// with no flag, so a line keyed on the flag would name no VM for a host whose every invocation is
/// VM-backed.
#[must_use]
pub fn hostname_proxy_vm(kind: paths::HostKind) -> Option<&'static str> {
    (kind == paths::HostKind::Minvmd).then(client::vm_name)
}

/// Formats one daemon's host rows, the header `min ls` prints above the `min box list --all`
/// table. Split from [`cmd_ls`] so tests can capture output in a buffer.
///
/// `surface` is the verdict on which surface a box name resolves through, printed on the `BOX
/// NAMES` line when the daemon's answerer is bound at all.
///
/// `vm_answerer` is the zone-answerer state read from the VM host daemon's control socket. When
/// the daemon behind this list reports no answerer of its own, the `DNS SERVICE` line prints from
/// it, saying the VM host daemon answers the zone and naming the holder. `None` prints the
/// daemon's own line.
///
/// The host's other install facts read as finished, so the install clause on the `BOX NAMES` row
/// rides on the surface alone.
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

/// [`format_ls`] over this host's install facts: `host` is what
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

/// [`format_ls_on`] with the host ports the VM's hostname proxy serves on, as read from the VM
/// host daemon's control socket ([`crate::cmd::session::vm_host_proxy_ports_at`]). The `HOSTNAME
/// PROXY` row names every one of them. An empty `proxy_ports` prints what [`format_ls_on`]
/// prints.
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

    // Where this daemon's names route from: the TCP proxy an `HTTP(S)_PROXY` export points at, and
    // the UDP answerer the host's resolver would be pointed at. Both ports travel on the reply
    // because a daemon that auto-selected is on OS-chosen ports. Nothing prints while the daemon
    // is still bringing a listener up, or when it is too old to carry the field.
    {
        // A proxy-down sibling is the host-side verdict on the proxy:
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
        // Computed here because the blank line below depends on what printed, not on what was
        // read.
        let vm_answerer_line = vm_answerer.as_ref().and_then(|reply| {
            crate::resolver::vm_host_answerer_line_beside(reply.answerer.clone(), host.dns_service)
        });
        // The cause prints on the HOSTNAME PROXY row, once. The surface folds the cause out, so
        // the BOX NAMES row beside it does not repeat it.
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
        // When the reply carries the proxy's publish outcome as well as the answerer's state, the
        // failure is said beside the answerer's line, in the HOSTNAME PROXY row. A daemon with no
        // proxy cause prints nothing here.
        if let Some(line) = &proxy_down_line {
            writeln!(out, "HOSTNAME PROXY:  {line}")?;
        } else if proxy_down.is_none()
            && let Some(reason) = resp.hostname_routing_unavailable.as_deref()
        {
            // The daemon's own cause takes the row that names the listener, once. A proxy-down
            // sibling names its own cause on the row above, so it wins.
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
        // Say which of the two surfaces is live ([`resolver::live_name_surfaces`]) and end the row
        // with the install clause the session start's host line carries while this host's install
        // is unfinished. `None`, the daemon's answerer not bound, prints nothing: the port lines
        // above already say so.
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

/// Whether the BOX NAMES row reads the own-address form: `true`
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
/// publishes on the VM host daemon only: the guest recorded no
/// port for it, so without this fallback the BOX NAMES row says the proxy
/// is not serving while it serves.
#[must_use]
pub(crate) fn reported_proxy_port(reported: Option<u16>, served: &[u16]) -> Option<u16> {
    reported.or_else(|| served.first().copied())
}

/// The ports the `HOSTNAME PROXY` row names. `serving` is the port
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

/// Formats the host rows of every VM [`ls_listings`] gathered, the header `min ls` prints above
/// the `min box list --all` table.
///
/// One VM listed is [`format_ls`] verbatim. More than one prints each VM's routing facts and
/// name-surface verdict prefixed with the VM they belong to, because each VM's proxy publishes on
/// a host port of its own and the host's resolver hook routes the zone to one VM's answerer.
/// `surfaces` carries one verdict per listing.
///
/// `vm_answerers` is one zone-answerer state per listing. A VM's `DNS SERVICE` line prints from it
/// when the VM's own daemon reports no answerer, as [`format_ls`] does for a single VM. A shorter
/// slice than the listings leaves the VMs it does not cover with no line.
///
/// The host's other install facts read as finished, as in [`format_ls`].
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

/// [`format_ls_across_vms`] over this host's install facts, the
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

/// [`format_ls_across_vms_on`] with each listed VM's served proxy ports,
/// one entry per listing, as [`cmd_ls`] read them. A shorter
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
        // Each VM's facts, one line each, named by their VM.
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
            // A proxy-down sibling is this VM's host-side verdict on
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
            // The proxy's publish outcome, named with its VM beside that VM's answerer line,
            // because each VM's proxy publishes on a host port of its own and fails on its own.
            // The cause prints on this VM's HOSTNAME PROXY row, once. The surface folds the cause
            // out, so the BOX NAMES row beside it does not repeat it.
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
                // This VM's daemon names its own cause on its row.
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
            // Say which of the two surfaces is live for this VM, the verdict `cmd_ls` computed.
            // `None`, this VM's daemon reporting its answerer not bound or a caller that computed
            // nothing, prints nothing: the port lines above already say so.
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

/// Human-readable lifecycle status for the `ls` table. `--json` emits the same names, except that
/// it spells `running` as `active`.
pub(crate) fn status_label(status: boxes::BoxState) -> &'static str {
    match status {
        boxes::BoxState::Pending => "pending",
        boxes::BoxState::Materializing => "materializing",
        // The record stores `running` as `active`, so `--json` prints that word.
        boxes::BoxState::Active => "running",
        boxes::BoxState::Stopped => "stopped",
        boxes::BoxState::Exited => "exited",
    }
}

/// The answerer status each listing's control socket gives, in the order of `listings`, as the
/// wide view reads it. `None` for a listing with no control socket, or one that did not answer.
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

/// A host fact that keeps box names from resolving or opening, which `min ls` says above its
/// list. Each comes from the host's own status, the one the wide view's rows and the session
/// start print from.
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

/// The resource pool of each listing that reports one, as `min ls`'s footer names it: `VM` on a
/// VM host, `VM <name>` when several VMs report a pool, and `host` for the native daemon. The
/// memory goes through [`format_memory`], as the `RESOURCE POOL` row's does.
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

    #[test]
    fn a_32768_mib_vm_pool_shows_32_gib() {
        assert_eq!(super::format_memory(32768 * 1024 * 1024), "32 GiB");
    }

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
        assert_eq!(
            warnings[0].render(Style::plain()),
            "Box names don't resolve on this machine: Minimal's DNS service isn't answering.\n  \
             → min finalize-install    fix it\n"
        );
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
        assert_eq!(
            host_name_facts(Some(&listing), None).0.as_deref(),
            Some("<box>.min.internal, answered on 127.0.0.1:7656")
        );
        let starting = reply(ZoneAnswererStatus::Starting, None);
        assert_eq!(host_name_facts(Some(&listing), Some(&starting)).0, None);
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
