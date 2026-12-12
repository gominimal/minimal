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
            let kind = daemon_host_kind(global);
            let attached = box_via_ssh(
                kind,
                &sock,
                entry.id,
                None,
                global.config_dir.as_deref(),
                host_asks.as_deref(),
            )
            .await;
            // The box's shell that ends the box ends the attach as
            // `min box attach` does (#4278).
            let host = LocalHost {
                provider: provider_for(kind),
                host: host_name_for(kind, &sock),
                sock: sock.clone(),
                selected: true,
            };
            let every_host = || bare_exit_line_hosts(global);
            bare_attach_ended(
                &host,
                every_host,
                entry.id,
                entry.name.as_deref(),
                attached,
                ENTRYPOINT_RECORD_SETTLE,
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

/// The first sentence of the non-TTY state report.
pub(crate) fn bare_status_header(_cwd_display: &str) -> String {
    "min needs a terminal to attach.".to_owned()
}

/// Render the bare-`min` non-TTY state report: that `min` needs a
/// terminal, what the folder has (a `minimal.toml`, its boxes, and how many
/// boxes other projects have), then the commands that go on without a
/// terminal. Pure, so the unit tests can assert the lines verbatim.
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
/// [`ls_listings`] produces and `min ls` renders. The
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

/// Every local host, whatever `--vm` names: the hosts a command printed
/// without `--vm` resolves a box name against.
pub(crate) fn every_local_host(global: &GlobalArgs) -> Result<Vec<LocalHost>, anyhow::Error> {
    local_hosts(&GlobalArgs {
        vm: None,
        ..global.clone()
    })
}

/// The hosts bare `min` checks its exit line's box name against (#4278).
/// The line's command runs without `--vm`, so they are every VM's, not only
/// the one `--vm` names. `None` when they cannot be listed: the line then
/// keeps the box's id.
pub(crate) fn bare_exit_line_hosts(global: &GlobalArgs) -> Option<Vec<LocalHost>> {
    every_local_host(global).ok()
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

    let view = crate::cmd::BoxListView::of(output);
    // The listings carry the ports a box yields (NET-129), which print
    // after the table.
    let listings = ls_listings(global).await?;
    // Karl's rulings on gominimal/minimal#4211 and #4258: a host whose own
    // status says box names will not resolve or open gets one line above
    // the list, in either view, and nothing prints when all is well.
    let answerers = host_answerers(&listings).await;
    let service = crate::resolver::dns_service_state_on_this_host(
        answerers.iter().flatten().map(|reply| &reply.answerer),
    )
    .await;
    let mut warnings = host_warnings(&listings, &answerers, service);
    // The wide footer ends with how box names open on each host (Karl's
    // ruling on gominimal/minimal#4258). The default view reads none of it.
    let names = if view == crate::cmd::BoxListView::Wide {
        let wide = wide_host_facts(global, &listings, &answerers, service).await;
        warnings.extend(wide.warnings);
        wide.names
    } else {
        Vec::new()
    };
    let style = crate::human_output::Style::for_stderr();
    for warning in &warnings {
        if let Err(error) = write!(err, "{}", warning.render(style)) {
            tracing::debug!("stderr closed: {error}");
            break;
        }
    }
    // The boxes of every project, in `min box list`'s table (NET-146,
    // NET-147, NET-152). A host that does not answer is named once, on
    // stderr, by the box listing.
    let listed = crate::cmd::listed_boxes_on_hosts(local_hosts(global)?, None, err).await?;
    // Karl's ruling on gominimal/minimal#4211: the footer names each
    // host's pool.
    let vm_host = matches!(
        client::client_host_kind(global.use_minvmd()),
        paths::HostKind::Minvmd
    );
    crate::cmd::render_box_list_in(
        out,
        &listed,
        false,
        view,
        crate::cmd::home().as_deref(),
        &crate::cmd::ListLook {
            pools: pool_figures(&listings, vm_host),
            names,
            ..crate::cmd::stdout_look("min ls -o wide", crate::cmd::current_project(global))
        },
    )?;
    // NET-129: after the table, one stderr line per port a box yields at a
    // shared address. The note is advisory, so a closed stderr does not fail
    // the listing.
    for line in shared_port_collision_lines(&listings) {
        if let Err(error) = writeln!(err, "{line}") {
            tracing::debug!("stderr closed: {error}");
            break;
        }
    }
    Ok(())
}

/// What `min ls -o wide` adds to the default view's host facts (Karl's
/// ruling on gominimal/minimal#4258): the footer's `Box names:` lines, and
/// a warning for each port a `host_ip` box cannot open on a VM host.
struct WideHostFacts {
    names: Vec<String>,
    warnings: Vec<HostWarning>,
}

/// Reads [`WideHostFacts`] for `listings`, whose `answerers` and DNS
/// `service` state the caller read.
///
/// NET-018's verdict — which surface a box name resolves through on this
/// host — comes from the one function both verbs share (`resolver`), one
/// verdict per VM. The verdict is the VM's, not the host's alone: each VM's
/// daemon publishes its answerer on a host port of its own (NET-059), and
/// the host's resolver hook routes the zone to one answerer. The facts it
/// reads are this host's resolver hook, that VM's answerer-bound report,
/// and the reserved range on this host's own loopback, under the list's
/// own one-second deadline (see [`crate::resolver::live_name_surfaces`]).
/// On a VM-backed host the answerer is the VM host daemon's (NET-138), read
/// over its own control socket, never through the in-VM daemon.
async fn wide_host_facts(
    global: &GlobalArgs,
    listings: &[VmListing],
    answerers: &[Option<minimald_rpc::AnswererStatusReply>],
    service: crate::resolver::DnsServiceState,
) -> WideHostFacts {
    let mut surfaces = crate::resolver::live_name_surfaces(
        listings
            .iter()
            .map(|listing| (listing.resp.zone_answerer_port, listing.resp.answerer_bound)),
    )
    .await;
    // A listing whose own daemon reports an answerer port, a native
    // minimald, keeps the daemon-report verdict: its answerer is that
    // daemon's own report.
    for (index, reply) in answerers.iter().enumerate() {
        if let Some(reply) = reply
            && listings
                .get(index)
                .is_some_and(|listing| listing.resp.zone_answerer_port.is_none())
            && let Some(slot) = surfaces.get_mut(index)
        {
            *slot = crate::resolver::vm_host_name_surface(reply.clone()).await;
        }
    }
    // NET-018/NET-122: the install clause reads the same host facts the
    // session start's host line does, so the two verbs print the same
    // pointer.
    let host = crate::resolver::HostInstall {
        dns_service: service,
        ..crate::cmd::finalize_install::host_install_for_this_host(global)
    };
    // NET-154: every host port each VM's hostname proxy serves on, read
    // from that VM's own control socket.
    let mut proxy_ports = Vec::with_capacity(listings.len());
    for listing in listings {
        proxy_ports
            .push(crate::cmd::session::vm_host_proxy_ports_at(listing.control_sock.clone()).await);
    }
    let names = box_names_lines(listings, &surfaces, answerers, &proxy_ports, host);
    // T126 (NET-138): each VM host daemon's collided mirror ports, read
    // over that VM's own control socket, all VMs at once so a VM that does
    // not answer costs one read timeout in total. A native host has no VM
    // host daemon, so it mirrors no port and pays no read. The count is a
    // field on the `ListSessions` span.
    let mut warnings = Vec::new();
    if global.use_minvmd() {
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
        warnings = mirror_warnings(listings, &read);
    }
    WideHostFacts { names, warnings }
}

/// The [`HostWarning`]s for each VM's collided mirror ports (T126), in
/// listing order: one per port a VM reports, or one for a running VM host
/// that gave no answer, because a read that did not happen is never shown
/// as a VM with no collisions (NET-138, §7.1). A stopped VM, or a listing
/// with no VM host daemon, has nothing to read and gives none. The VM is
/// named when several are listed. Pure, so tests pin the wording.
pub(crate) fn mirror_warnings(
    listings: &[VmListing],
    collisions: &[Option<Vec<u16>>],
) -> Vec<HostWarning> {
    let several = listings.len() > 1;
    let mut warnings = Vec::new();
    for (listing, ports) in listings.iter().zip(collisions) {
        let vm = several.then(|| listing.vm.clone());
        match ports {
            Some(ports) => warnings.extend(ports.iter().map(|&port| HostWarning::MirrorPortHeld {
                vm: vm.clone(),
                port,
            })),
            None if listing.running && listing.control_sock.is_some() => {
                warnings.push(HostWarning::MirrorPortsUnread { vm });
            }
            None => {}
        }
    }
    warnings
}

/// The `Box names:` lines of `min ls -o wide`'s footer (Karl's ruling on
/// gominimal/minimal#4258), one for each listing that names a way in: the
/// label, then [`box_names_line`]. The VM is named when several are
/// listed. Pure, so tests pin the wording.
pub fn box_names_lines(
    listings: &[VmListing],
    surfaces: &[Option<crate::resolver::LiveSurface>],
    answerers: &[Option<minimald_rpc::AnswererStatusReply>],
    proxy_ports: &[Vec<u16>],
    host: crate::resolver::HostInstall,
) -> Vec<String> {
    let several = listings.len() > 1;
    listings
        .iter()
        .enumerate()
        .filter_map(|(index, listing)| {
            box_names_line(
                &listing.resp,
                surfaces.get(index).cloned().flatten(),
                answerers.get(index).and_then(Option::as_ref),
                proxy_ports.get(index).map_or(&[][..], Vec::as_slice),
                host,
            )
            .map(|line| {
                if several {
                    format!("Box names on VM {}: {line}", listing.vm)
                } else {
                    format!("Box names: {line}")
                }
            })
        })
        .collect()
}

/// How a `<box>.min.internal` name opens on one host, as the wide footer
/// says it: through the DNS service when native DNS is the live surface
/// (NET-018), and through every port the hostname proxy serves on
/// (NET-019, NET-151), with the install clause while this host's install
/// is unfinished (NET-122). A proxy that is not serving is not named: the
/// warning above the table says why (NET-020), and the DNS service is then
/// said to resolve the name, not to open it, since a box at the shared
/// `127.0.0.1` address opens only through the proxy. `None` when nothing
/// opens a name. Pure, so tests pin the wording.
#[must_use]
pub fn box_names_line(
    resp: &minimald_rpc::ListSessionsResponse,
    surface: Option<crate::resolver::LiveSurface>,
    answerer: Option<&minimald_rpc::AnswererStatusReply>,
    proxy_ports: &[u16],
    host: crate::resolver::HostInstall,
) -> Option<String> {
    use crate::resolver::LiveSurface;
    use minimald_rpc::ZoneAnswererStatus;
    let proxy_down = answerer.and_then(|reply| reply.proxy_down.as_ref());
    let surface =
        surface.map(|surface| crate::resolver::surface_beside_proxy_down(surface, proxy_down));
    // A proxy that is not serving, by the VM host daemon's word or the
    // native daemon's, is not named as a way in.
    let not_serving = matches!(surface, Some(LiveSurface::ProxyNotServing { .. }))
        || (proxy_down.is_none() && resp.hostname_routing_unavailable.is_some());
    let serving = match not_serving {
        true => None,
        false => crate::resolver::serving_proxy_port(
            reported_proxy_port(resp.hostname_proxy_port, proxy_ports),
            proxy_down,
        ),
    };
    let proxy = hostname_proxy_row_ports(serving, proxy_ports);
    let dns = match surface {
        Some(LiveSurface::Native) => {
            resp.zone_answerer_port
                .or(match answerer.map(|reply| &reply.answerer) {
                    Some(
                        ZoneAnswererStatus::Holder { port }
                        | ZoneAnswererStatus::Registered { port }
                        | ZoneAnswererStatus::ManagerHeld { port },
                    ) => Some(*port),
                    _ => None,
                })
        }
        _ => None,
    };
    let proxy_clause = (!proxy.is_empty()).then(|| {
        let addresses: Vec<String> = proxy
            .iter()
            .map(|port| format!("127.0.0.1:{port}"))
            .collect();
        format!("the HTTP proxy on {}", addresses.join(" and "))
    });
    let dns_clause = dns.map(|port| format!("the DNS service on 127.0.0.1:{port}"));
    let line = match (dns_clause, proxy_clause) {
        (Some(dns), Some(proxy)) => {
            format!("<box>.{} through {dns} and {proxy}", crate::resolver::ZONE)
        }
        // The DNS service resolves the name, but a box at the shared
        // 127.0.0.1 address opens only through the proxy, which is down, so
        // the line does not call the DNS service a way in.
        (Some(dns), None) if not_serving || proxy_down.is_some() => format!(
            "<box>.{} resolves through {dns}; the HTTP proxy is not serving",
            crate::resolver::ZONE
        ),
        (Some(one), None) | (None, Some(one)) => {
            format!("<box>.{} through {one}", crate::resolver::ZONE)
        }
        (None, None) => return None,
    };
    // With no verdict on names yet, such as an answerer still starting,
    // the line keeps the pointer for any other item left to do.
    let unfinished = surface
        .as_ref()
        .map_or(host.other_items_unfinished, |surface| {
            crate::resolver::install_unfinished(surface, host)
        });
    Some(crate::resolver::with_install_pointer(line, unfinished))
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

/// The proxy port the guest reported, or else the first port the VM host
/// daemon says it serves on. A held port that frees after the start
/// (NET-022) publishes on the VM host daemon only: the guest recorded no
/// port for it, so without this fallback the `Box names:` line says the proxy
/// is not serving while it serves.
#[must_use]
pub(crate) fn reported_proxy_port(reported: Option<u16>, served: &[u16]) -> Option<u16> {
    reported.or_else(|| served.first().copied())
}

/// The proxy ports the `Box names:` line names (NET-154). `serving` is the port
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
    /// in its own words, with the VM named when several are listed.
    ProxyDown { vm: Option<String>, cause: String },
    /// The native daemon's cause for a hostname proxy that is not serving,
    /// with the VM named when several are listed.
    ProxyNotServing { vm: Option<String>, reason: String },
    /// A port a `host_ip` box listens on that another program on this
    /// machine holds, as a VM host daemon reports it (T126), with the VM
    /// named when several are listed. `min ls -o wide` only.
    MirrorPortHeld { vm: Option<String>, port: u16 },
    /// A running VM host daemon that did not answer the collided-port read
    /// (T126). `min ls -o wide` only.
    MirrorPortsUnread { vm: Option<String> },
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
            Self::ProxyDown { vm, cause } => (
                vm_sentence(
                    vm.as_deref(),
                    &format!("Box names may not open through the hostname proxy: {cause}."),
                ),
                None,
            ),
            Self::ProxyNotServing { vm, reason } => (
                vm_sentence(
                    vm.as_deref(),
                    &format!(
                        "Box names may not open through the hostname proxy: it isn't serving: \
                         {reason}. Minimal retries on its own."
                    ),
                ),
                None,
            ),
            // The sentences `min session activate` prints for a `host_ip`
            // box, as a line of their own.
            Self::MirrorPortHeld { vm, port } => (
                vm_sentence(
                    vm.as_deref(),
                    &crate::resolver::mirror_collision_sentence(*port),
                ),
                None,
            ),
            Self::MirrorPortsUnread { vm } => (
                vm_sentence(
                    vm.as_deref(),
                    crate::resolver::mirror_collision_unread_sentence(),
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

/// `sentence` as a line of its own: after `VM <name>: ` when it names its
/// VM, else with its first letter in upper case.
fn vm_sentence(vm: Option<&str>, sentence: &str) -> String {
    if let Some(vm) = vm {
        return format!("VM {vm}: {sentence}");
    }
    let mut chars = sentence.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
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
        // The VM is named when several are listed, so two proxy causes
        // say whose port each is.
        let vm = (listings.len() > 1).then(|| listing.vm.to_string());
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
                push(HostWarning::ProxyDown {
                    vm: vm.clone(),
                    cause: crate::resolver::proxy_down_line(down),
                });
            } else if let ZoneAnswererStatus::ProxyNotServing { port, cause } = &reply.answerer {
                push(HostWarning::ProxyDown {
                    vm: vm.clone(),
                    cause: crate::resolver::proxy_down_line(&minimald_rpc::ProxyDown {
                        port: *port,
                        cause: cause.clone(),
                    }),
                });
            }
        }
        if reply.is_none_or(|reply| reply.proxy_down.is_none())
            && let Some(reason) = listing.resp.hostname_routing_unavailable.as_deref()
        {
            push(HostWarning::ProxyNotServing {
                vm: vm.clone(),
                reason: reason.to_owned(),
            });
        }
    }
    warnings
}

/// The resource pool of each listing that reports one, as `min ls`'s
/// footer names it (Karl's ruling on gominimal/minimal#4211): `VM` on a VM
/// host, `VM <name>` when several VMs report a pool, and `host` for the
/// native daemon. The memory goes through [`format_memory`], as the
/// `min host show` does.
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

    fn render(listings: &[super::VmListing], ports: &[Option<Vec<u16>>]) -> Vec<String> {
        super::mirror_warnings(listings, ports)
            .iter()
            .map(|warning| warning.render(crate::human_output::Style::plain()))
            .collect()
    }

    // T126 (NET-138): `min ls -o wide` prints one warning above the table
    // per port a VM reports collided (Karl's ruling on
    // gominimal/minimal#4258).
    #[test]
    fn ls_shows_mirror_collisions() {
        let one = [listing("default")];
        assert_eq!(
            render(&one, &[Some(vec![8080, 9090])]),
            [
                "Port 8080 is held by another program on this machine, so a host_ip box \
                 cannot open it here.\n",
                "Port 9090 is held by another program on this machine, so a host_ip box \
                 cannot open it here.\n",
            ]
        );
        assert!(render(&one, &[Some(Vec::new())]).is_empty());
        assert!(render(&one, &[None]).is_empty());

        // A running VM host that gave no answer says so, and never looks
        // like a VM with no collisions. A stopped VM prints nothing.
        let mut vm_host = listing("default");
        vm_host.control_sock = Some(std::path::PathBuf::from("/nonexistent/control.sock"));
        assert_eq!(
            render(std::slice::from_ref(&vm_host), &[None]),
            ["The VM did not report which ports are held by another program on this machine.\n"]
        );
        vm_host.running = false;
        assert!(render(&[vm_host], &[None]).is_empty());

        // With several VMs, each line names its VM.
        let two = [listing("default"), listing("work")];
        assert_eq!(
            render(&two, &[None, Some(vec![3000])]),
            [
                "VM work: port 3000 is held by another program on this machine, so a host_ip \
                 box cannot open it here.\n"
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
