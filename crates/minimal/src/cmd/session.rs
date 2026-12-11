use super::*;

// The other command families reach these helpers through `session::`.
pub(crate) use super::box_verbs::{
    advisory_host_reads, control_sock_beside, host_asks_box, vm_host_answerer_status_at,
};

/// Every host port the VM's hostname proxy serves on, the preferred first
/// (NET-154), read from the VM host daemon's control socket at `sock_path`
/// beside [`vm_host_answerer_status_at`]'s read and under the same bound.
/// Empty — nothing to add to what the daemon's own listing reports — when
/// there is no socket, the deadline passes, or the daemon predates the read
/// and refuses it: `min ls` then prints the one port it always printed.
pub(crate) async fn vm_host_proxy_ports_at(sock_path: Option<std::path::PathBuf>) -> Vec<u16> {
    use minimal_client::box_registration::{BOX_CONTROL_TIMEOUT, control_request_with_vm_host};
    let Some(sock_path) = sock_path else {
        return Vec::new();
    };
    let read = tokio::time::timeout(
        BOX_CONTROL_TIMEOUT,
        control_request_with_vm_host(&sock_path, minimald_rpc::BoxControlRequest::ProxyPorts),
    )
    .await;
    match read {
        Ok(Ok(minimald_rpc::BoxControlReply::ProxyPorts { proxy_ports })) => proxy_ports,
        Ok(Ok(_)) | Ok(Err(_)) | Err(_) => Vec::new(),
    }
}

/// The error `min session activate` ends with (NET-144). When the daemon
/// refused the activation because a declared host port is already in use,
/// the refusal's own text replaces the whole chain: it names the port, its
/// holder and the next step, and the stage and RPC context around it add
/// nothing a person can act on. The activate cleanup has already destroyed
/// the box by then. Any other error passes through as it is.
pub(crate) fn activate_refusal(error: anyhow::Error) -> anyhow::Error {
    let refusal = error
        .chain()
        .find_map(|cause| minimald_rpc::PortInUseRefusal::find_in(&cause.to_string()));
    match refusal {
        Some(refusal) => anyhow::anyhow!("{refusal}"),
        None => error,
    }
}

/// Register a session as an SSH remote in Zed's `settings.json`.
///
/// Zed drives its own `ssh` for remote projects, so the entry has to carry the
/// whole transport in `args`: the `ProxyCommand` onto the daemon socket, the
/// session selector, and the host-key options. See [`zed`] for why each is
/// there and how the upsert identifies an existing entry.
pub async fn cmd_session_setup_zed(
    global: &GlobalArgs,
    args: SetupZedArgs,
) -> Result<(), anyhow::Error> {
    ensure_daemon(global)?;

    let sock = client::resolve_socket_path(global.minimal_dir.as_deref(), global.use_minvmd())
        .context("Failed to resolve daemon socket path")?;

    let mut daemon_client = client::Client::connect(&sock)
        .await
        .context("Failed to connect to minimald")?;
    // Gated: the record read here is baked into Zed's settings.json and
    // outlives the command, so it must not be sourced from a daemon the
    // operator is about to restart onto another build. The daemon names its
    // build on the lookup's own reply.
    let record = resolve_session_version_gated(&mut daemon_client, &args.session).await?;

    // Pin the socket explicitly rather than leaning on `min proxy`'s own
    // resolution: Zed launches the ProxyCommand from its own environment, which
    // carries none of this invocation's `--minimal-dir` / provider selection.
    let exe = std::env::current_exe().context("cannot determine current exe")?;
    let proxy_command = format!(
        "{} proxy --socket {}",
        minimal_client::attach::shell_quote(&exe.display().to_string()),
        minimal_client::attach::shell_quote(&sock.display().to_string()),
    );

    // Same host identity as attach: the alias the daemon keyed its
    // known_hosts entry on, derived from the socket path so the two
    // cannot disagree.
    let host = sock
        .parent()
        .and_then(paths::ssh_host_alias)
        .context("daemon socket path has no provider-dir parent")?;

    let username = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .context("cannot determine the local username (neither USER nor LOGNAME is set)")?;

    let conn = zed::Connection {
        host,
        username,
        session_id: record.id.to_string(),
        proxy_command,
        host_key_opts: minimal_client::attach::host_key_opts(
            &sock.with_file_name(paths::KNOWN_HOSTS_FILE),
        ),
    };

    if args.print {
        println!(
            "{}",
            serde_json_lenient::to_string_pretty(&conn.entry())
                .context("Failed to serialize the Zed connection entry")?
        );
        return Ok(());
    }

    let path = match &args.settings {
        Some(p) => p.clone(),
        None => zed::default_settings_path()?,
    };

    let mut settings = zed::read_settings(&path)?;
    let outcome = zed::upsert(&mut settings, &conn)?;

    let name = record.name.as_deref().unwrap_or("-");
    if outcome == zed::Outcome::Unchanged {
        println!(
            "Zed already has session {} ({}) at {}",
            record.id,
            name,
            path.display()
        );
        return Ok(());
    }

    let backup = zed::write_settings(&path, &settings)?;
    let verb = if outcome == zed::Outcome::Inserted {
        "Added"
    } else {
        "Updated"
    };
    println!(
        "{} session {} ({}) in {}",
        verb,
        record.id,
        name,
        path.display()
    );
    if let Some(backup) = backup {
        println!(
            "Previous settings saved to {} (comments and key order are not preserved on rewrite)",
            backup.display()
        );
    }
    println!(
        "Open it from Zed's remote-project picker, under host {}",
        conn.host
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::activate_refusal;

    /// NET-144: the daemon's refusal reaches the person as its own text,
    /// with the port and the holder named, whatever context the
    /// activation wrapped around it on the way up.
    #[test]
    fn activate_refusal_names_port_and_holder() {
        for (holder, first_line) in [
            (
                minimald_rpc::PortHolder::Box("web".to_string()),
                "Port 8080 is already in use on this machine by box web.",
            ),
            (
                minimald_rpc::PortHolder::Host,
                "Port 8080 is already in use on this machine by another program on this machine.",
            ),
        ] {
            let refusal = minimald_rpc::PortInUseRefusal {
                port: 8080,
                box_port: 80,
                holder,
            };
            let from_daemon = anyhow::anyhow!("could not finish activating the session: {refusal}")
                .context("Finalize failed");
            let printed = format!("{:#}", activate_refusal(from_daemon));
            assert_eq!(
                printed,
                format!(
                    "{first_line}\nChoose another host port in --ingress (for example \
                     --ingress 8081:80) or in [network] ingress in minimal.toml."
                )
            );
            assert_eq!(
                minimald_rpc::PortInUseRefusal::find_in(&printed),
                Some(refusal),
                "the text reads back as the same refusal"
            );
        }
        let other = activate_refusal(anyhow::anyhow!("something else failed"));
        assert_eq!(
            format!("{other:#}"),
            "something else failed",
            "any other error passes through"
        );
    }
}
