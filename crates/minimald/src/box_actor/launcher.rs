use super::*;

/// Why this host refuses the unprivileged user namespace every box sandbox needs, with the
/// fix to run. `None` when nothing is visible.
///
/// Probed at failure time because the sysctls take effect live, so a startup verdict could be
/// stale.
#[cfg(target_os = "linux")]
pub(super) fn userns_spawn_hint() -> Option<String> {
    sandbox::user_namespaces_restriction()
        .map(|r| format!("{r} — fix: {}", crate::userns_restriction_fix(r)))
}

#[cfg(not(target_os = "linux"))]
pub(super) fn userns_spawn_hint() -> Option<String> {
    None
}

/// The error a failed host attach surfaces: the bare symptom, plus the userns diagnosis and fix
/// when there is one (see [`userns_spawn_hint`]).
pub(super) fn spawn_failed_error(userns_spawn_hint: Option<&str>) -> std::io::Error {
    with_userns_hint(
        std::io::Error::other(
            "the session's sandbox process exited before the attach could connect to it",
        ),
        userns_spawn_hint,
    )
}

/// `err` with the userns diagnosis and fix appended when there is one, keeping its kind.
/// The probe sees the host, not this error, so the hint is labelled the likely cause.
pub(super) fn with_userns_hint(
    err: std::io::Error,
    userns_spawn_hint: Option<&str>,
) -> std::io::Error {
    match userns_spawn_hint {
        Some(hint) => std::io::Error::new(err.kind(), format!("{err} — likely cause: {hint}")),
        None => err,
    }
}

impl BoxActor {
    /// Builds the launcher that mints a session host: the real sandboxed shell.
    #[cfg(not(test))]
    pub(super) async fn box_launcher(
        &mut self,
        box_handle: BoxHandle,
        record: &Record,
        spec: box_runtime::LaunchSpec,
        attach_env: box_runtime::AttachEnv,
        phase: LaunchPhase,
        for_hooks: bool,
    ) -> Result<box_runtime::SandboxLauncher, AttachError> {
        record
            .validate_policy()
            .map_err(AttachError::InvalidPolicy)?;
        let network_mode = record.network;
        // The gate enforces the effective egress, while the record keeps the declaration
        // untouched for the strict `GetSessionPolicy` reply.
        let policy = effective_box_policy(
            &record.policy,
            record.network,
            boxes::EGRESS_DEFAULT_PHASE,
            self.deny_all_opt_out,
        );
        // One publication set per launch, shared by the runtime expose path and the listen plan's
        // watcher so the two never bind one port twice. A respawn starts from an empty set.
        self.publications = Default::default();
        // With no minimal.toml the context build fetches over the network, so the VM's own
        // store needs the box's host CAs first. The activation launch added them already.
        if matches!(phase, LaunchPhase::Attached) {
            self.add_trusted_cas_to_vm_store().await;
        }
        Ok(box_runtime::SandboxLauncher {
            ctx: match phase {
                LaunchPhase::Attached => self.context(true).await,
                // The activation launch runs before the record is promoted, so the status gate
                // in `context` would reject it. See [`LaunchPhase::Activating`].
                LaunchPhase::Activating => self.build_context(true).await,
            }
            .map_err(AttachError::ContextCreationFailed)?,
            attach_env,
            network_mode,
            net_switch: Arc::clone(&self.net_switch),
            policy,
            own_address: Some(
                crate::net::provider::OwnAddressReporter::new(
                    Arc::clone(&self.hostnames),
                    record.id,
                )
                .with_runtime_ingress(self.live_ingress.clone()),
            ),
            // The `OwnIp` attach reuses this switch address instead of drawing one the host-side
            // row would not match. After a restart the record is the only place it survives.
            box_addresses: record.box_addresses,
            composition: self.composition(),
            // Weak, so in-sandbox `min build` does not keep the actor alive past teardown.
            box_handle: box_handle.downgrade(),
            for_hooks,
            classifier_root: std::path::PathBuf::from(sandbox::classifier::TREE_ROOT),
            classifier_mountinfo: None,
            publications: self.publications.clone(),
            state_dir: self
                .minimal_state_dir
                .as_utf8_path()
                .as_std_path()
                .to_path_buf(),
            host_task_attachments: record.host_task_attachments.clone(),
            trust_cas: box_runtime::launch_trust_cas(record, spec.spec.as_deref()),
            system_cas: box_runtime::launch_system_cas(record),
            spec,
            // The launcher the daemon chose at its start.
            box_launcher: sandbox::config::chosen_box_launcher(),
        })
    }

    /// Test stand-in for the production launcher. It returns a different launcher type, and
    /// `BoxLauncher` is not object-safe, so the two cannot share one function.
    #[cfg(test)]
    pub(super) async fn box_launcher(
        &mut self,
        _box_handle: BoxHandle,
        record: &Record,
        spec: box_runtime::LaunchSpec,
        attach_env: box_runtime::AttachEnv,
        _phase: LaunchPhase,
        _for_hooks: bool,
    ) -> Result<box_runtime::MockLauncher, AttachError> {
        record
            .validate_policy()
            .map_err(AttachError::InvalidPolicy)?;
        self.publications = Default::default();
        // The mock has no sandbox, so it records only the placement's outcome: `per_box` when
        // the injected fact says this host can place a leaf, `none` otherwise. Sessions that are
        // not host-address have no per-box outcome, because their verdict rests on address leases.
        let launcher = if record.network == boxes::NetworkMode::HostNet {
            let fact = crate::box_runtime::host_ip_enforcement_fact();
            let placement = if crate::box_runtime::fact_places_a_leaf(fact.cause) {
                minimald_rpc::HostIpEnforcement::PerBox
            } else {
                minimald_rpc::HostIpEnforcement::None
            };
            box_runtime::MockLauncher::with_host_ip_enforcement(placement)
        } else {
            box_runtime::MockLauncher::default()
        };
        launch_spec_seam::observe(record.id, spec.clone());
        let mut launcher = launcher
            .and_spec(spec)
            .and_entrypoint_env(attach_env.entrypoint);
        // A launch with no seeded plan starts no watcher, like a launch that could gather none.
        if let Some(seeded) = listen_plan_seam::take(record.id) {
            launcher = launcher.and_listen_plan(crate::net::listeners::ListenPlan::new(
                record.name.clone().unwrap_or_else(|| record.id.to_string()),
                seeded.lease,
                seeded.published,
                seeded.control,
                seeded.gate,
                self.publications.clone(),
                self.minimal_state_dir
                    .as_utf8_path()
                    .as_std_path()
                    .to_path_buf(),
                Some(Arc::clone(&self.hostnames)),
                record.id,
            ));
            // Handed back so a test can contend over the real port with a reservation held in
            // the same set.
            listen_plan_seam::hand_back(record.id, self.publications.clone());
        }
        // The mock attaches nothing, so this is how a test sees whether a launch found the box's
        // publish already standing.
        #[cfg(target_os = "linux")]
        if record.network == boxes::NetworkMode::OwnIp {
            launch_publish_seam::observe(
                record.id,
                crate::net::provider::OwnAddressReporter::new(
                    Arc::clone(&self.hostnames),
                    record.id,
                )
                .published_address(),
            );
        }
        // Lets a test observe the box's teardown after the launch kills it.
        Ok(match launch_record_seam::teardown_guard(record.id) {
            Some(guard) => launcher.and_net_guard(guard),
            None => launcher,
        })
    }
}
