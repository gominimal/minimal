use super::*;

/// Writes `content` to `toml_path` only if no file is there yet, under the lock `min
/// init`/`add`/`update` take. The write stays inside `wsp`, and a link there that leads out is
/// refused, because the box controls it.
pub(super) fn write_default_mfile(
    wsp: &std::path::Path,
    toml_path: &std::path::Path,
    content: String,
) -> Result<(), String> {
    mfile::File::edit_exclusively_within::<mfile::Error>(wsp, toml_path, |existing| {
        Ok(existing.is_none().then_some(content))
    })
    .map_err(|e| e.to_string())
}

#[cfg(target_os = "linux")]
fn warn_port_refusal(
    record: &Record,
    address: Option<std::net::Ipv4Addr>,
    refusal: &minimald_rpc::PortInUseRefusal,
) {
    tracing::warn!(
        session = %record.id,
        port = refusal.port,
        address = %address.map_or_else(|| "none".to_string(), |address| address.to_string()),
        holder = %refusal.holder.log_label(),
        action = "host-port-in-use",
        "declared ingress port is already in use; activation refused"
    );
}

/// The egress section the gate compiles for a box, materialized from
/// [`boxes::effective_egress`]: `None` for allow-all.
///
/// Shared by the session launcher and the task path ([`crate::exec::task_network`]), so a task
/// runs under the same egress its session does.
pub(crate) fn effective_egress_section(
    policy: &boxes::BoxPolicy,
    network: boxes::NetworkMode,
    phase: boxes::EgressDefaultPhase,
    opt_out: bool,
) -> Option<boxes::EgressPolicy> {
    match boxes::effective_egress(policy.egress.as_ref(), network, phase, opt_out) {
        boxes::EffectiveEgress::DenyAll => Some(boxes::EgressPolicy::deny_all()),
        boxes::EffectiveEgress::AllowAll => None,
        boxes::EffectiveEgress::Declared(section) => Some(section),
    }
}

/// The context with its task state keyed on the record's host project, not on the workspace tree
/// the mfile was parsed from. That tree is laid out afresh under a new box id each time, so
/// a key taken from it would start every run empty and leave an orphan behind.
pub(super) fn keyed_on_project(ctx: mctx::Context, record: &boxes::Record) -> mctx::Context {
    ctx.with_state_root(
        record
            .project_path
            .as_utf8_path()
            .as_std_path()
            .to_path_buf(),
    )
}

/// The policy the gate enforces for a box: its declared ingress and its egress resolved by
/// [`effective_egress_section`]. The declaration on the record is left untouched, so a client
/// reads back what the box was launched with.
pub(crate) fn effective_box_policy(
    policy: &boxes::BoxPolicy,
    network: boxes::NetworkMode,
    phase: boxes::EgressDefaultPhase,
    opt_out: bool,
) -> boxes::BoxPolicy {
    boxes::BoxPolicy {
        egress: effective_egress_section(policy, network, phase, opt_out),
        ingress: policy.ingress.clone(),
        // Carried verbatim: the lane it opens is decided host-side.
        credentialed_upstream: policy.credentialed_upstream.clone(),
        // Carried verbatim: the gate resolves it.
        quic443: policy.quic443,
    }
}

/// How long [`BoxActor::check_composed_packages`] waits for the box graph to resolve.
///
/// Evaluating the graph can clone the upstream repo with no bound of its own, and the check runs
/// inside the `FinalizeSession` round-trip. A client whose deadline expires does not cancel the
/// daemon-side finalize, which may still promote the record while the client believes nothing
/// was activated. So the daemon bounds the check itself. Expiry cancels the wait, not the
/// evaluation: the detached blocking task runs on and warms the cache the launch reads.
///
/// Half the client's 60 s base leaves the other half for attachment materialization and the host
/// mint an activate hook needs.
pub(crate) const PACKAGE_CHECK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// The workspace baseline for the shell-exit prompt's change detection. It is armed once, at
/// finalize or before the first host launch of an actor that did not finalize the box, and
/// reused across host rebuilds. Re-arming at each launch would re-snapshot an already-modified
/// workspace after a "keep filesystem" exit and a reattach, and the next exit would detect no
/// changes.
pub(super) enum WorkspaceBaseline {
    Unarmed,
    /// Holds the arm result verbatim, including the `None` of a walk that timed out.
    Armed(Option<Arc<DeltaSource>>),
}

impl fmt::Debug for WorkspaceBaseline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unarmed => f.write_str("Unarmed"),
            Self::Armed(delta) => write!(f, "Armed(present: {})", delta.is_some()),
        }
    }
}

/// The baseline persisted for `record`, bound to the tree at `root`, or `None` when there is none
/// or it cannot be read. It never arms a fresh one, so a check of a box that is not running
/// cannot call its changes clean.
pub(super) async fn persisted_baseline(
    record: &BoxRecordHandle,
    root: &std::path::Path,
) -> Option<Arc<DeltaSource>> {
    let read = match record.load_delta_baseline().await {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!(session_id = %record.id(), error = %e, "failed to read delta-baseline sidecar");
            return None;
        }
    };
    match workspace_delta::from_sidecar_bytes(&read?, root.to_path_buf()) {
        Ok(delta) => delta,
        Err(e) => {
            tracing::warn!(session_id = %record.id(), error = %e, "unreadable delta-baseline sidecar");
            None
        }
    }
}

impl BoxActor {
    /// Watches for the range verdict, for a box finalized at the shared `127.0.0.1` fallback under
    /// a pending verdict while another box held one of its declared ports. The box yields the
    /// port, because a present verdict moves it to its own address. If the verdict lands absent,
    /// the box stays at the fallback with the port unbound. The box is `Active` by then, so this
    /// logs one warn line and does not destroy it. A box that moved off the fallback is not
    /// reported.
    #[cfg(target_os = "linux")]
    fn watch_fallback_landing(&self, record: &Record, ingress: &boxes::IngressPolicy) {
        let book = Arc::clone(&self.loopback);
        let hostnames = Arc::clone(&self.hostnames);
        let box_id = record.id;
        let mappings = ingress.port_mappings.clone();
        crate::traced::spawn_detached(
            tracing::info_span!(parent: None, "session.fallback_port_watch", session = %box_id),
            async move {
                if book.await_landing().await != crate::net::dns::RangeVerdict::Absent {
                    return;
                }
                let held = hostnames
                    .read()
                    .expect("hostname registry lock poisoned")
                    .fallback_port_refusal(box_id);
                let Some((port, holder)) = held else {
                    return;
                };
                let box_port = mappings
                    .iter()
                    .find(|mapping| mapping.external_port == port)
                    .map_or(port, |mapping| mapping.internal_port);
                let refusal = minimald_rpc::PortInUseRefusal {
                    port,
                    box_port,
                    holder: minimald_rpc::PortHolder::Box(holder),
                };
                tracing::warn!(
                    session = %box_id,
                    port = refusal.port,
                    address = %std::net::Ipv4Addr::LOCALHOST,
                    holder = %refusal.holder.log_label(),
                    action = "host-port-in-use",
                    "the range verdict landed absent, so this active box stays at the \
                     127.0.0.1 fallback, where another box holds its declared ingress \
                     port; the port is not bound for this box"
                );
            },
        );
    }

    /// Composes the session's loadout from its project config and the client's contribution, then
    /// either finalizes it (`Ok(None)`) or parks it in `Draft` with the resume state until the
    /// client gates the returned items (`Ok(Some(response))`).
    ///
    /// Every failure leaves the actor alive and `Draft`. A call while `Draft{pending: Some(_)}`
    /// is refused with `WouldBlock`, because overwriting the stashed [`PendingComposeState`]
    /// would restart `PendingId` numbering and invalidate the ids already handed out.
    /// `hooks_enabled` is a parameter because the `ConfigureLoadout` RPC honours the user's
    /// choice while the attach shortcut always composes with hooks off.
    pub(super) async fn configure_loadout(
        &mut self,
        contribution: WireContribution,
        hooks_enabled: bool,
    ) -> Result<Option<ContributionResponse>, std::io::Error> {
        match &self.inner {
            BoxInner::Active { .. } => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "session loadout is already configured",
                ));
            }
            BoxInner::Draft { pending: Some(_) } => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "session already has a pending contribution awaiting its verdict; \
                     abort it and create a new session to retry",
                ));
            }
            BoxInner::Draft { pending: None } => {}
        }
        // Composing mid-upload would scaffold and resolve against a half-populated tree.
        if self.workspace_uploads_in_flight > 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                "session is still receiving its workspace upload; retry once \
                 the upload completes",
            ));
        }
        let object = self.record.object().await?;
        let workspace_path = object.workspace_path();

        // Scaffold before composing: the launcher's package set unions its baseline with the
        // composition's packages, so a default written later never reaches the sandbox. The
        // error propagates because a box with no blueprint can't run anything.
        //
        // Fenced in `block_in_place`: the scaffold fetches over the network and the compose
        // takes the checkouts cache lock, and neither may park a tokio worker. The flavor guard
        // is there because `block_in_place` panics on a current-thread runtime.
        let declared_path = self.record.record().await?.project_path;
        // The scaffold and the compose fetch for the box, so on a microVM
        // the box's `trusted_cas` join the VM's own store first.
        self.add_trusted_cas_to_vm_store().await;
        let scaffold_and_compose = || {
            self.scaffold_mfile_if_missing(&workspace_path)
                .map_err(|e| std::io::Error::other(format!("scaffolding a default mfile: {e}")))?;
            // Synchronous because its non-`Send` intermediaries must not cross an `.await`.
            // `--no-hooks` drops the project's hooks here, as the client already dropped its
            // loadouts', so the persisted composition holds no hooks at all.
            composables::run_compose(
                &self.daemon_ctx,
                &workspace_path,
                &declared_path,
                contribution,
                hooks_enabled,
            )
        };
        let (outcome, composed) = match tokio::runtime::Handle::current().runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(scaffold_and_compose)
            }
            _ => scaffold_and_compose(),
        }?;
        // Set before the match so the finalize check judges the graph this compose evaluated,
        // whether the box is promoted here or through `handle_verdict`.
        (self.composed_graph_names, self.composed_upstream_pin) = match composed {
            Some(composed) => (Some(composed.names), composed.pin),
            None => (None, None),
        };

        match outcome {
            ComposeOutcome::Ready(composition) => {
                // The record becomes `Materializing`. `Active` waits for `FinalizeSession`
                // after the attachments upload, and so does hostname registration, because the
                // route must not publish before the attachments materialize.
                //
                // The snapshot is persisted before the record write. Pending and
                // Materializing records are reaped at startup, so a crash never leaves a
                // record without its sidecar.
                self.record.store_composition(&composition).await?;
                let mut record = object.record().clone();
                record.status = BoxState::Materializing;
                self.record.write(record.clone()).await?;
                self.inner = BoxInner::Active {
                    composition: Some(Arc::new(composition)),
                    host: None,
                    sops: vec![],
                };
                Ok(None)
            }
            // The record is already `Pending` on disk, so there is nothing to write.
            ComposeOutcome::Pending {
                mut response,
                state,
            } => {
                // The composer ran before the allocated id was known to it.
                response.session_id = *self.record.id();
                self.inner = BoxInner::Draft {
                    pending: Some(Box::new(state)),
                };
                Ok(Some(response))
            }
        }
    }

    /// Resumes a `Draft` session with the client's verdict and moves the record to
    /// `Materializing`.
    ///
    /// A box that is already `Active` or was never configured, and a verdict the composer
    /// can't apply, come back as a [`BoxStep::Fault`] and leave the session `Draft` and
    /// resumable.
    pub(super) async fn handle_verdict(
        &mut self,
        verdict: ContributionVerdict,
    ) -> Result<BoxStep, std::io::Error> {
        let wrong_state = |what: &str| {
            Ok(BoxStep::Fault {
                error: boxes::wire::errors::WireError::WrongState {
                    what: what.to_string(),
                },
            })
        };
        let pending = match &self.inner {
            BoxInner::Active { .. } => return wrong_state("expected Pending, found Active"),
            BoxInner::Draft { pending: None } => {
                return wrong_state(
                    "expected Pending, found a session with no composition to resume",
                );
            }
            BoxInner::Draft {
                pending: Some(state),
            } => state,
        };

        // Clone rather than take: `resume_from_verdict` consumes the state,
        // and a rejected verdict has to leave the box resumable.
        let composition = match resume_from_verdict((**pending).clone(), verdict) {
            Ok(c) => c,
            Err(e) => return Ok(BoxStep::Fault { error: e.into() }),
        };

        // A write failure leaves both the record and the actor `Draft`, so the client can
        // re-submit the same verdict. `Active` waits for [`Self::finalize`].
        //
        // The snapshot is persisted before the record write, as in `configure_loadout`.
        self.record.store_composition(&composition).await?;
        let mut record = self.record.record().await?;
        record.status = BoxState::Materializing;
        self.record.write(record.clone()).await?;
        self.inner = BoxInner::Active {
            composition: Some(Arc::new(composition)),
            host: None,
            sops: vec![],
        };
        Ok(BoxStep::Materialized { id: record.id })
    }

    /// Finalizes a `Materializing` box: checks the upload markers and package names,
    /// materializes the attachments, runs the activate hooks and promotes the record to `Active`.
    ///
    /// Idempotent: a retry on an `Active` box returns success without side effects.
    pub(super) async fn finalize(
        &mut self,
    ) -> Result<minimald_rpc::FinalizeSessionResponse, std::io::Error> {
        let record = self.record.record().await?;
        match record.status {
            BoxState::Active => {
                // Hooks and a skipped package check are reported only by the finalize that did
                // the work.
                Ok(minimald_rpc::FinalizeSessionResponse::default())
            }
            BoxState::Materializing => {
                // An actor spawned from an on-disk `Materializing` record after a restart
                // (the reap in `BoxManager::init` failed) has no composition. `has_attachments`
                // below would be false and skip the marker check, and the box would be
                // promoted with an empty home. Fault instead.
                if !matches!(
                    &self.inner,
                    BoxInner::Active {
                        composition: Some(_),
                        ..
                    }
                ) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "session is Materializing but has no in-memory composition \
                         (restart-orphaned actor); destroy the session and re-activate",
                    ));
                }

                // The attachments marker is the last thing the unpacker writes, so its presence
                // proves every attachment is staged. A composition with no attachments has nothing to
                // upload, so it needs no marker.
                let paths_obj = self.record.object().await?;
                let attachments_dir = paths_obj.attachments_path();
                let has_attachments = matches!(
                    &self.inner,
                    BoxInner::Active {
                        composition: Some(c),
                        ..
                    } if !c.attachments().is_empty()
                );
                if has_attachments {
                    let marker = attachments_dir
                        .as_utf8_path()
                        .join(crate::rpc::ATTACHMENTS_READY_MARKER);
                    // An absent marker is told apart from an I/O failure, so the operator does
                    // not chase an upload that succeeded when the workspace dir is broken.
                    let marker_present = tokio::fs::try_exists(&marker).await.map_err(|e| {
                        std::io::Error::new(
                            e.kind(),
                            format!(
                                "checking attachments-ready marker at {}: {e}",
                                marker.as_str()
                            ),
                        )
                    })?;
                    if !marker_present {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "attachments upload never completed; cannot finalize \
                             (upload attachments, then retry the activation)",
                        ));
                    }
                }

                // The same precondition for hook scripts that arrive by upload. Which hooks
                // those are is narrower than any external script: see
                // [`composition_needs_staged_scripts`].
                let needs_staged_scripts = matches!(
                    &self.inner,
                    BoxInner::Active {
                        composition: Some(c),
                        ..
                    } if composition_needs_staged_scripts(c)
                );
                if needs_staged_scripts {
                    let marker = paths_obj
                        .hooks_path()
                        .as_utf8_path()
                        .join(crate::rpc::HOOKS_READY_MARKER);
                    let marker_present = tokio::fs::try_exists(&marker).await.map_err(|e| {
                        std::io::Error::new(
                            e.kind(),
                            format!("checking hooks-ready marker at {}: {e}", marker.as_str()),
                        )
                    })?;
                    if !marker_present {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "hook-script upload never completed; cannot finalize \
                             (upload hook scripts, then retry the activation)",
                        ));
                    }
                }

                // Every composed package name must resolve before promotion, or activate
                // returns an id for a box whose first spawn fails with `no such package`.
                let mut package_check_skipped = false;
                if self.check_packages_at_finalize
                    && let BoxInner::Active {
                        composition: Some(comp),
                        ..
                    } = &self.inner
                {
                    package_check_skipped = self.check_composed_packages(comp).await?;
                }

                // Done once here, not on every attach, because re-copying would clobber
                // in-sandbox changes made in earlier attaches.
                if let BoxInner::Active {
                    composition: Some(comp),
                    ..
                } = &self.inner
                {
                    let home = paths_obj.home_path();
                    materialize_attachments_into_home(&attachments_dir, &home, comp).await?;
                }

                // The workspace baseline is armed here, once the upload and
                // the scaffold have filled the tree and before any hook or
                // `min box exec` can change it. A later launch reuses it.
                if matches!(self.workspace_baseline, WorkspaceBaseline::Unarmed) {
                    let workspace_root = paths_obj
                        .workspace_path()
                        .as_utf8_path()
                        .as_std_path()
                        .to_path_buf();
                    let delta = self.load_or_arm_baseline(workspace_root).await;
                    self.workspace_baseline = WorkspaceBaseline::Armed(delta);
                }

                // Activate hooks run after the attachments are in the home and before the session
                // is attachable, so their failures land at `min session activate`.
                //
                // A hook runs inside the session, so a shell must exist for its namespaces to
                // be joined. This launches one and keeps it: the next attach reuses it and
                // whatever the hooks put in `/tmp` survives. Only done when activate hooks
                // exist.
                //
                // The box's name and publish come first. The hook launch is the box's first
                // attach, and an own-address box with declared ingress binds its forwards at
                // the address this registration publishes. An attach that finds none fails, so
                // launching hooks first would make such a box impossible to activate. The
                // registration reads only identity, network mode and policy, which the
                // `Active` write below does not change. If finalize fails after this point,
                // the client's activate cleanup destroys the box and the destroy withdraws
                // the publish ([`Self::deregister_hostname`]). A retried finalize registers
                // again, which is idempotent per box id.
                #[cfg(target_os = "linux")]
                let yielded_ports = self.register_hostname(&record, true).await;
                #[cfg(target_os = "linux")]
                let shared_port_collisions: Vec<minimald_rpc::SharedPortCollision> = yielded_ports
                    .iter()
                    .map(|c| minimald_rpc::SharedPortCollision {
                        port: c.port,
                        held_by: c.other.clone(),
                    })
                    .collect();
                #[cfg(not(target_os = "linux"))]
                let shared_port_collisions: Vec<minimald_rpc::SharedPortCollision> = Vec::new();

                // A declared host port that something else holds fails the finalize before the
                // `Active` write, and the client's activate cleanup destroys the box. The checks
                // need the address the registration above publishes.
                //
                // Another box holding the port at the shared `127.0.0.1` fallback refuses the
                // box. Under a pending range verdict the fallback is a waypoint: the port is
                // yielded, and if the verdict lands absent a watcher reports the held port
                // ([`Self::watch_fallback_landing`]). At a node's shared address the port is
                // yielded too. The daemon then binds the forwards at publish, so a host program
                // reaches the declared ports before any attach, and a port held outside the
                // registry fails that bind with the same refusal. On a VM-backed host the bind
                // goes toward the switch address the host handed the box. On a native host the
                // daemon draws the box's lease and binds toward it, and the first attach adopts
                // the forwards. If the native switch cannot start, a probe of the ports replaces
                // the bind. The check is skipped when activate hooks run, because their launch
                // binds the forwards and a taken port fails that with the same refusal.
                #[cfg(target_os = "linux")]
                if let (boxes::NetworkMode::OwnIp, Some(ingress)) =
                    (&record.network, record.policy.ingress.as_ref())
                {
                    let (published, fallback_refusal) = {
                        let hostnames = self
                            .hostnames
                            .read()
                            .expect("hostname registry lock poisoned");
                        (
                            hostnames.published_own_address(record.id),
                            hostnames.fallback_port_refusal(record.id),
                        )
                    };
                    let fallback_refusal = if fallback_refusal.is_some()
                        && self.loopback.range_verdict() == crate::net::dns::RangeVerdict::Pending
                    {
                        self.watch_fallback_landing(&record, ingress);
                        None
                    } else {
                        fallback_refusal
                    };
                    let box_port = |port: u16| {
                        ingress
                            .port_mappings
                            .iter()
                            .find(|mapping| mapping.external_port == port)
                            .map_or(port, |mapping| mapping.internal_port)
                    };
                    let mut refusal =
                        fallback_refusal.map(|(port, holder)| minimald_rpc::PortInUseRefusal {
                            port,
                            box_port: box_port(port),
                            holder: minimald_rpc::PortHolder::Box(holder),
                        });
                    if refusal.is_none()
                        && !self.has_hooks_for(crate::hooks::HookEvent::Activate)
                        && let Some(published) = published
                    {
                        let control = self.switch_control().await;
                        let own_name = super::helpers::registry_name(&record);
                        let holder_of = |port: u16| {
                            crate::net::policy::port_holder(
                                &self.hostnames,
                                &own_name,
                                published,
                                port,
                            )
                        };
                        let switch_address = record
                            .box_addresses
                            .map(|addresses| addresses.switch_address);
                        match (control.host_unbinds_declared_forwards(), switch_address) {
                            (true, Some(switch_address)) => {
                                if let Err(e) = crate::net::policy::bind_declared_at_publish(
                                    &control,
                                    published,
                                    switch_address,
                                    ingress,
                                    &yielded_ports,
                                    &holder_of,
                                )
                                .await
                                {
                                    match crate::net::policy::port_in_use_refusal(&e) {
                                        Some(held) => refusal = Some(held),
                                        None => return Err(e),
                                    }
                                }
                            }
                            // A VM-backed box the host handed no switch
                            // address has no forward to bind yet. Its
                            // first attach binds the forwards.
                            (true, None) => {}
                            // The first attach takes the lease and adopts the forwards
                            // ([`crate::net::SwitchClient::attach_drawn`]).
                            (false, _) => {
                                let drawn = {
                                    let mut switch = self.net_switch.lock().await;
                                    // A retried finalize finds its lease and
                                    // its forwards standing.
                                    if switch.activation_lease(record.id).is_some() {
                                        None
                                    } else {
                                        Some(
                                            switch
                                                .draw_for_activation(record.id, switch_address)
                                                .await,
                                        )
                                    }
                                };
                                match drawn {
                                    None => {}
                                    Some(Ok(lease)) => {
                                        match crate::net::policy::bind_declared_at_publish(
                                            &control,
                                            published,
                                            lease.ip,
                                            ingress,
                                            &yielded_ports,
                                            &holder_of,
                                        )
                                        .await
                                        {
                                            Ok(forwards) => {
                                                for forwarder in &forwards {
                                                    let (host, port) =
                                                        forwarder.host_port().unwrap_or(("", 0));
                                                    tracing::info!(
                                                        host,
                                                        port,
                                                        session_id = %record.id,
                                                        switch_address = %lease.ip,
                                                        "bound declared ingress port at the box's activation"
                                                    );
                                                }
                                                self.net_switch
                                                    .lock()
                                                    .await
                                                    .record_activation_forwards(
                                                        record.id, forwards,
                                                    );
                                            }
                                            Err(e) => {
                                                // The bind rolled its forwards
                                                // back. The lease goes too.
                                                self.release_activation_forwards().await;
                                                match crate::net::policy::port_in_use_refusal(&e) {
                                                    Some(held) => refusal = Some(held),
                                                    None => return Err(e),
                                                }
                                            }
                                        }
                                    }
                                    // A switch that cannot start binds nothing here. The probe
                                    // still refuses a held port, and the first attach binds
                                    // the forwards or says why it cannot.
                                    Some(Err(e)) => {
                                        tracing::warn!(
                                            session_id = %record.id,
                                            error = %e,
                                            "the switch did not start at the box's activation; \
                                             the box's first attach binds its declared ports"
                                        );
                                        let yielded: Vec<u16> =
                                            yielded_ports.iter().map(|c| c.port).collect();
                                        // The probe binds each port and pauses
                                        // between binds of a held one, so on
                                        // the blocking pool.
                                        let in_use = {
                                            let control = control.clone();
                                            let ingress = ingress.clone();
                                            crate::traced::spawn_blocking(move || {
                                                crate::net::policy::host_ports_in_use(
                                                    &control, published, &ingress, &yielded,
                                                )
                                            })
                                            .await
                                            .map_err(std::io::Error::other)?
                                        };
                                        if let Some(&port) = in_use.first() {
                                            refusal = Some(minimald_rpc::PortInUseRefusal {
                                                port,
                                                box_port: box_port(port),
                                                holder: holder_of(port),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(refusal) = refusal {
                        warn_port_refusal(&record, published, &refusal);
                        return Err(crate::net::policy::address_in_use_error(refusal));
                    }
                }

                let mut ran: Vec<minimald_rpc::RanHook> = Vec::new();
                if self.has_hooks_for(crate::hooks::HookEvent::Activate) {
                    self.launch_host_for_hooks(LaunchPhase::Activating)
                        .await
                        .inspect_err(|e| {
                            // The launch's attach binds the declared forwards.
                            // A taken port fails it with the typed refusal,
                            // which this finalize logs like its own.
                            #[cfg(target_os = "linux")]
                            if let Some(refusal) = crate::net::policy::port_in_use_refusal(e) {
                                let published = self
                                    .hostnames
                                    .read()
                                    .expect("hostname registry lock poisoned")
                                    .published_own_address(record.id);
                                warn_port_refusal(&record, published, &refusal);
                            }
                        })?;
                    let outcomes =
                        run_box_hooks(&self.inner, &self.record, crate::hooks::HookEvent::Activate)
                            .await;
                    // Unlike other transitions, an activate failure aborts: a box whose setup
                    // script failed is not the environment the user asked for.
                    if let Some(failed) = outcomes.iter().find(|o| o.failed()) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "activation hook from {} {}; the session was not \
                                 activated{}",
                                failed.declared_by,
                                failed.status,
                                if failed.output.is_empty() {
                                    String::new()
                                } else {
                                    format!(":\n{}", failed.output)
                                },
                            ),
                        ));
                    }
                    // Reported back because an activate hook is headless, and otherwise the only
                    // trace is the daemon log.
                    ran.extend(outcomes.iter().map(|o| minimald_rpc::RanHook {
                        declared_by: o.declared_by.clone(),
                        description: o.description.clone(),
                        output: o.output.clone(),
                    }));
                }

                // Re-read rather than reuse the record read above: the
                // activate-hook launch wrote its own facts to it (the
                // placement outcome, the host-row binding), and promoting a
                // stale copy would erase them.
                let mut record = self.record.record().await?;
                record.status = BoxState::Active;
                self.record.write(record.clone()).await?;
                Ok(minimald_rpc::FinalizeSessionResponse {
                    activate_hooks: ran,
                    package_check_skipped,
                    shared_port_collisions,
                })
            }
            BoxState::Pending => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "session is Pending; configure the loadout first",
            )),
            BoxState::Stopped | BoxState::Exited => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "session has ended; it cannot be finalized",
            )),
        }
    }

    async fn box_name(&self) -> Result<String, std::io::Error> {
        let record = self.record.record().await?;
        Ok(record.name.clone().unwrap_or_else(|| record.id.to_string()))
    }

    /// Starts a background package build as a side-op on this box and returns its event
    /// receiver, which closes when the build ends. The context is rebuilt per call so the build
    /// sees `minimal.toml` edits.
    pub(super) async fn start_build(
        &mut self,
        rebuild: bool,
        pkgs: Vec<String>,
    ) -> Result<mpsc::Receiver<BuildUpdate>, std::io::Error> {
        let ctx = self.context(false).await.map_err(std::io::Error::other)?;
        let box_name = self.box_name().await?;
        let (sop, rx) =
            SideOp::spawn_build(self.weak_self.clone(), box_name, rebuild, pkgs, ctx, 64).await?;
        match &mut self.inner {
            BoxInner::Active { sops, .. } => sops.push(sop),
            BoxInner::Draft { .. } => {
                sop.shutdown().await;
                unreachable!("`context()` already rejected a `Draft`");
            }
        }
        Ok(rx)
    }

    /// Starts a background check run as a side-op on this box and returns its result
    /// receiver, which closes when the run ends. Like [`start_build`](Self::start_build) it uses
    /// a fresh context.
    pub(super) async fn start_check(
        &mut self,
        opts: CheckOpts,
    ) -> Result<mpsc::Receiver<CheckUpdate>, std::io::Error> {
        let ctx = self.context(false).await.map_err(std::io::Error::other)?;
        let (sop, rx) = SideOp::spawn_check(self.weak_self.clone(), opts, ctx, 64).await?;
        match &mut self.inner {
            BoxInner::Active { sops, .. } => sops.push(sop),
            BoxInner::Draft { .. } => {
                sop.shutdown().await;
                unreachable!("`context()` already rejected a `Draft`");
            }
        }
        Ok(rx)
    }

    /// Starts a background materialize run as a side-op on this box and returns its
    /// receiver, which closes when the run ends. Like [`start_build`](Self::start_build) it uses
    /// a fresh context.
    pub(super) async fn start_materialize(
        &mut self,
        opts: MaterializeOpts,
    ) -> Result<mpsc::Receiver<MaterializeUpdate>, std::io::Error> {
        let ctx = self.context(false).await.map_err(std::io::Error::other)?;
        let box_name = self.box_name().await?;
        let (sop, rx) =
            SideOp::spawn_materialize(self.weak_self.clone(), box_name, opts, ctx, 64).await?;
        match &mut self.inner {
            BoxInner::Active { sops, .. } => sops.push(sop),
            BoxInner::Draft { .. } => {
                sop.shutdown().await;
                unreachable!("`context()` already rejected a `Draft`");
            }
        }
        Ok(rx)
    }

    /// Produces the arm result for [`WorkspaceBaseline`]: the persisted sidecar when readable,
    /// and a fresh walk otherwise, persisted best-effort. Every failure degrades with a warning,
    /// because change detection never blocks a launch.
    pub(super) async fn load_or_arm_baseline(
        &self,
        workspace_root: std::path::PathBuf,
    ) -> Option<Arc<DeltaSource>> {
        match self.record.load_delta_baseline().await {
            Ok(Some(bytes)) => {
                match workspace_delta::from_sidecar_bytes(&bytes, workspace_root.clone()) {
                    Ok(delta) => return delta,
                    Err(e) => {
                        tracing::warn!(
                            session_id = %self.record.id(),
                            error = %e,
                            "unreadable delta-baseline sidecar; arming afresh",
                        );
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    session_id = %self.record.id(),
                    error = %e,
                    "failed to read delta-baseline sidecar; arming afresh",
                );
            }
        }
        let delta = DeltaSource::arm(workspace_root).await;
        // A failed arm is persisted too, so a restart does not re-snapshot a tree the box
        // may already have modified.
        match workspace_delta::to_sidecar_bytes(delta.as_ref()) {
            Ok(bytes) => {
                if let Err(e) = self.record.store_delta_baseline(bytes).await {
                    tracing::warn!(
                        session_id = %self.record.id(),
                        error = %e,
                        "failed to persist the delta baseline; a daemon restart will re-arm",
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    session_id = %self.record.id(),
                    error = %e,
                    "unserializable delta baseline; a daemon restart will re-arm",
                );
            }
        }
        delta
    }

    /// The held [`Composition`]. `None` in `Draft` or for an actor spawned from disk after a
    /// restart.
    #[cfg_attr(test, allow(dead_code))]
    pub(super) fn composition(&self) -> Option<Arc<Composition>> {
        match &self.inner {
            BoxInner::Active { composition, .. } => composition.clone(),
            BoxInner::Draft { .. } => None,
        }
    }

    /// Returns this box's workspace-rooted [`mctx::Context`]. It is not cached, so execution
    /// follows `minimal.toml` edits.
    ///
    /// The on-disk record must be `Active`, as in [`BoxActor::attach`]. `BoxInner::Active` alone
    /// also covers `Materializing`, whose home dir is not populated yet.
    ///
    /// [`BoxActor::finalize`]'s activation-hook launch runs before the promotion, so it reaches
    /// [`Self::build_context`] directly via [`LaunchPhase::Activating`], after materializing the
    /// home dir.
    pub(super) async fn context(
        &mut self,
        scaffold_if_missing: bool,
    ) -> Result<mctx::Context, String> {
        if matches!(&self.inner, BoxInner::Draft { .. }) {
            return Err("session is pending composition".to_string());
        }
        let record = self
            .record
            .record()
            .await
            .map_err(|e| format!("reading session record: {e}"))?;
        if record.status != BoxState::Active {
            return Err(format!(
                "session isn't attachable yet (status is {:?}, need Active — \
             finish the activation first)",
                record.status,
            ));
        }

        let ctx = self.build_context(scaffold_if_missing).await?;
        // A task env runs in the box's leaf while the box has one, so it follows the box's
        // egress verdict. Package builds take their build box from `build_boxes`. The lookup
        // does not refuse, because a relaunch asks for this context before its launch recreates
        // the leaf.
        Ok(
            match box_task_leaf(
                std::path::Path::new(sandbox::classifier::TREE_ROOT),
                &record.id.to_string(),
            ) {
                Some(leaf) => ctx.with_classifier_leaf(leaf),
                None => ctx,
            },
        )
    }

    /// The mctx [`Config`] rooted at this box's workspace.
    ///
    /// [`Config`]: mctx::Config
    pub(super) fn workspace_config(&self, wsp: &DaemonAbsPath) -> Result<mctx::Config, String> {
        // A nested `run <task>` from a task's sandbox is gated.
        crate::task_attachments::config_builder()
            .with_repo_dir(wsp.as_utf8_path())
            .with_cache_dir(self.minimal_cache_dir.as_utf8_path())
            .with_state_dir(self.minimal_state_dir.as_utf8_path())
            // Every context reports into the session's operation tree, which the host-mint
            // path renders onto the SSH channel.
            .with_operation_tracker(self.tracker.clone())
            .with_daemon_id(self.daemon_ctx.daemon_id().unwrap()) // always set under minimald
            // The box's links are judged as the daemon judges every box's.
            .with_box_local_links(self.daemon_ctx.config().box_local_links())
            .build()
            .map_err(|e| mctx::Error::from(e).to_string())
    }

    /// Writes a default shell-stack `minimal.toml` into the workspace if it has none, so
    /// [`mctx::Context::new`] can succeed.
    ///
    /// Runs from [`Self::configure_loadout`], ahead of the composition. [`Self::build_context`]
    /// repeats it as a backstop for boxes brought up from disk.
    pub(super) fn scaffold_mfile_if_missing(&self, wsp: &DaemonAbsPath) -> Result<(), String> {
        // Looked up beneath the workspace only: the box controls it, so a
        // look-up by plain path would follow a link there out of it
        // (inbox#1258).
        match mfile::File::from_dir_within(wsp.as_utf8_path()) {
            Ok(_) => Ok(()),
            Err(mfile::Error::NotFound) => {
                let (toml_path, content) = self.default_mfile_plan(wsp)?;
                write_default_mfile(wsp.as_utf8_path().as_std_path(), &toml_path, content)
            }
            // A file is there and the read refused it: no scaffold. The
            // compose reads it again and reports the refusal.
            Err(_) => Ok(()),
        }
    }

    /// The default `minimal.toml` [`Self::scaffold_mfile_if_missing`] writes. `op::InitProject`
    /// detects the workspace's stack against the default package repo, resolved over the
    /// network. Under `test`/`test-support` a fixed
    /// package set stands in, because tests run offline.
    pub(super) fn default_mfile_plan(
        &self,
        wsp: &DaemonAbsPath,
    ) -> Result<(std::path::PathBuf, String), String> {
        #[cfg(any(test, feature = "test-support"))]
        {
            Ok((
                wsp.as_utf8_path()
                    .join(mfile::MFILE_NAME)
                    .into_std_path_buf(),
                "[defaults.session]\npackages = [\"base\", \"vim\"]\n".to_string(),
            ))
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            let config = self.workspace_config(wsp)?;

            use op::ProjectOp as _;
            let root = wsp.as_utf8_path().as_std_path().to_path_buf();
            let mut env =
                mctx::ProjectSetup::for_init_within(config, root).map_err(|e| e.to_string())?;
            let plan = op::InitProject.run(&mut env).map_err(|e| e.to_string())?;

            Ok((plan.toml_path, plan.content))
        }
    }

    /// Builds a context against a session-rooted [`Config`], with task state keyed on the
    /// record's host project ([`keyed_on_project`]). The scaffold is repeated as a backstop for
    /// a session whose compose predates it.
    ///
    /// [`Config`]: mctx::Config
    pub(super) async fn build_context(
        &self,
        scaffold_if_missing: bool,
    ) -> Result<mctx::Context, String> {
        let wsp = self.record.object().await.unwrap().workspace_path();
        if scaffold_if_missing {
            // Fenced because the checkouts cache lock may block for up to the lock timeout,
            // and that wait must not park a tokio worker. The flavor guard is there because
            // `block_in_place` panics on a current-thread runtime.
            let scaffold = || self.scaffold_mfile_if_missing(&wsp);
            match tokio::runtime::Handle::current().runtime_flavor() {
                tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(scaffold),
                _ => scaffold(),
            }?;
        }
        // The box controls everything under its workspace, so a read of its
        // minimal.toml, here and on every reload, and an edit of it (`min
        // add` in the box) must not follow a link there to a file outside the
        // workspace.
        let root = wsp.as_utf8_path().as_std_path().to_path_buf();
        let mut ctx = mctx::Context::new_with_strategy(
            self.workspace_config(&wsp)?,
            mctx::MFileSearchStrategy::Within(root.clone()),
        )
        .map_err(|e| e.to_string())?;
        ctx.confine_mfile_edits_to(root);
        // Every package build this context starts runs in a build box, which asks the host
        // side by spec hash.
        let record = self
            .record
            .record()
            .await
            .map_err(|e| format!("reading session record: {e}"))?;
        let ctx = keyed_on_project(ctx, &record);
        Ok(
            ctx.with_build_boxes(Arc::new(crate::build_boxes::BoxBuildBoxes::new(
                record,
                Arc::clone(&self.net_switch),
                self.deny_all_opt_out,
                self.minimal_state_dir
                    .as_utf8_path()
                    .as_std_path()
                    .to_path_buf(),
            ))),
        )
    }

    /// Takes what `min` prepared for this box's builds. A table
    /// comes here only on a host with no VM: on a VM-backed host the table
    /// goes to the VM host daemon, and a guest's copy would decide nothing.
    pub(super) async fn prepare_build_boxes(
        &self,
        request: minimald_rpc::PrepareBuildBoxesRequest,
    ) -> Result<minimald_rpc::PrepareBuildBoxesResponse, String> {
        let mut record = self.record.record().await.map_err(|e| e.to_string())?;
        if !request.task_addresses.is_empty() {
            record.task_addresses = request.task_addresses;
            self.record
                .write(record.clone())
                .await
                .map_err(|e| e.to_string())?;
        }
        if let Some(table) = &request.table {
            let control = switch_control_of(&self.net_switch).await;
            if matches!(control, crate::net::policy::ControlChannel::Unix(_)) {
                crate::build_boxes::file_table(
                    self.minimal_state_dir.as_utf8_path().as_std_path(),
                    record.id,
                    table,
                )
                .map_err(|e| e.to_string())?;
            }
        }
        Ok(minimald_rpc::PrepareBuildBoxesResponse {})
    }

    /// Refuses a composition that names a package the box's graph does not declare, naming
    /// each package and who declared it.
    ///
    /// Resolves names only. When [`Self::configure_loadout`] captured the compose-time graph's
    /// names, membership in them answers the lookup the launch uses
    /// ([`crate::env::session_package`]). Otherwise the check evaluates the graph once. A context
    /// or graph that cannot be evaluated is not judged here, and neither is one that does not
    /// resolve within [`PACKAGE_CHECK_DEADLINE`]. The launch reports those at first exec. The
    /// check measures its own budget first, because tokio polls the check before its timer and
    /// a lapsed deadline would otherwise never fire.
    ///
    /// Returns `Ok(true)` when the check stepped aside so the client can warn the operator, and
    /// `Ok(false)` when it ran to a verdict.
    pub(super) async fn check_composed_packages(
        &self,
        comp: &Composition,
    ) -> Result<bool, std::io::Error> {
        fn warn_check_expired(deadline: std::time::Duration) {
            tracing::warn!(
                ?deadline,
                "package check skipped at finalize: the session graph did not \
                 resolve within its deadline; unknown package names will surface \
                 at first exec, as before this check existed",
            );
        }
        if comp.packages().is_empty() {
            return Ok(false);
        }
        let started = std::time::Instant::now();
        let checked: Result<Result<bool, std::io::Error>, _> =
            tokio::time::timeout(self.package_check_deadline, async {
                // Judging the captured names completes within the first poll, so an
                // already-lapsed deadline such as `Duration::ZERO` would never fire the timer.
                if started.elapsed() >= self.package_check_deadline {
                    warn_check_expired(self.package_check_deadline);
                    return Ok(true);
                }
                let (unknown, pin): (Vec<String>, Option<crate::env::UpstreamPin>) =
                    match self.composed_graph_names.as_ref() {
                        // A handful of set lookups: judged inline, no
                        // blocking-pool round-trip.
                        Some(known) => (
                            comp.packages()
                                .iter()
                                .filter(|p| !known.contains(p.package()))
                                .map(|p| {
                                    format!(
                                        "{} (declared by {})",
                                        crate::env::unknown_package(p.package()),
                                        boxes::core::source::Provenanced::source(p)
                                    )
                                })
                                .collect(),
                            self.composed_upstream_pin.clone(),
                        ),
                        None => {
                            let ctx = match self.build_context(true).await {
                                Ok(ctx) => ctx,
                                Err(error) => {
                                    tracing::warn!(
                                        %error,
                                        "package check skipped at finalize: no session context"
                                    );
                                    return Ok(true);
                                }
                            };
                            let pin = crate::env::UpstreamPin::of(ctx.minimal_file());
                            // CPU-heavy (nickel evaluation), so on the blocking pool, as
                            // the launch runs it.
                            let graph = crate::traced::spawn_blocking(move || {
                                let mut ctx = ctx;
                                ctx.graph_from_all_packages().map_err(|e| e.to_string())
                            })
                            .await
                            .map_err(std::io::Error::other)?;
                            let graph = match graph {
                                Ok(graph) => graph,
                                Err(error) => {
                                    tracing::warn!(
                                        %error,
                                        "package check skipped at finalize: no package graph"
                                    );
                                    return Ok(true);
                                }
                            };
                            let unknown = comp
                                .packages()
                                .iter()
                                .filter_map(|p| {
                                    crate::env::session_package(&graph, p.package()).err().map(
                                        |e| {
                                            format!(
                                                "{e} (declared by {})",
                                                boxes::core::source::Provenanced::source(p)
                                            )
                                        },
                                    )
                                })
                                .collect();
                            (unknown, pin)
                        }
                    };
                if unknown.is_empty() {
                    return Ok(false);
                }
                // The pin note is added once, because one commit judged every name.
                Err(crate::env::with_upstream_pin(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("{}; the session was not activated", unknown.join("; ")),
                    ),
                    pin.as_ref(),
                ))
            })
            .await;
        match checked {
            Ok(result) => result,
            Err(_expired) => {
                // The launch evaluates its own graph unbounded at first exec, so a slow graph
                // steps aside instead of failing. The detached evaluation keeps running and
                // warms the cache the launch reads.
                warn_check_expired(self.package_check_deadline);
                Ok(true)
            }
        }
    }
}

/// The classifier leaf a task of the box `box_id` runs in under `root`, or `None`. The launch
/// places a box in exactly one subtree, so the leaf is whichever of the two exists.
pub(crate) fn box_task_leaf(
    root: &std::path::Path,
    box_id: &str,
) -> Option<sandbox::config::ClassifierLeaf> {
    [
        sandbox::config::Verdict::Deny,
        sandbox::config::Verdict::Allow,
    ]
    .into_iter()
    .map(|verdict| sandbox::config::ClassifierLeaf::under(root, box_id, verdict))
    .find(|leaf| leaf.dir().is_dir())
}
