use super::*;

/// The hand to publish instead of `127.0.0.1` when the verdict now vouches for it, or `None` to
/// keep `published`. Called under the registry's write lock, so the verdict and the name are read
/// together with the publish that follows. Only a publish standing at the interim with a hand
/// behind it moves, and never over a name another session holds.
pub(super) fn promote_interim_to_hand(
    reg: &crate::net::dns::HostnameRegistry,
    book: &crate::net::dns::LoopbackLeaseBook,
    session_id: boxes::SessionId,
    name: &str,
    published: Option<std::net::Ipv4Addr>,
    handed: Option<std::net::Ipv4Addr>,
) -> Option<std::net::Ipv4Addr> {
    match (published, handed) {
        (Some(std::net::Ipv4Addr::LOCALHOST), Some(hand))
            if book.vouches_for(hand) && !reg.name_held_by_another(session_id, name) =>
        {
            Some(hand)
        }
        _ => None,
    }
}

/// How long a name change waits for the installed answerer to acknowledge it.
#[cfg(target_os = "linux")]
const NAME_CHANGE_BOUND: std::time::Duration = std::time::Duration::from_secs(2);

/// Waits up to [`NAME_CHANGE_BOUND`] for the installed answerer to acknowledge a box name's
/// `change`. A wait past the bound logs one warn line naming the box and returns.
#[cfg(target_os = "linux")]
async fn await_name_change(
    waiter: crate::net::dns::ZoneChangeWaiter,
    session_id: boxes::SessionId,
    name: &str,
    change: &str,
) {
    let generation = waiter.generation();
    if !waiter.wait(NAME_CHANGE_BOUND).await {
        tracing::warn!(
            component = crate::net::answerer::COMPONENT,
            session_id = %session_id,
            session_name = name,
            generation,
            change,
            bound_ms = NAME_CHANGE_BOUND.as_millis(),
            "the installed answerer did not acknowledge this box name change in time; \
             returning without it"
        );
    }
}

impl BoxActor {
    /// Registers this session's PTask hostname. A `HostNet` PTask's listeners are on host loopback.
    /// An `OwnIp` PTask routes once the attach path has reported its lease, so at spawn this
    /// registers nothing. A rename or re-finalize re-registers against the reported lease, carrying
    /// the ports the ingress declaration publishes: an empty set, and so deny-all, when the box
    /// declares no ingress, which matches its own relay gate. A `NoNet` PTask and a `Draft` session
    /// register nothing.
    ///
    /// An `OwnIp` PTask is also recorded as the caller a proxied request from it is checked
    /// against, using its egress declaration compiled over the switch's subnet and the box's lease
    /// ([`crate::net::switch::compiled_egress`]), so a request through the hostname proxy meets the
    /// rules a direct connection meets.
    ///
    /// `wait_for_verdict` is whether a hand the range verdict has not vouched for may wait for it
    /// ([`Self::hand_or_interim`]). Only the box's first finalize does, inside its own actor. Every
    /// other registration publishes such a hand at the `127.0.0.1` interim at once, and the present
    /// landing moves it.
    #[cfg(target_os = "linux")]
    pub(super) async fn register_hostname(
        &self,
        record: &Record,
        wait_for_verdict: bool,
    ) -> Vec<crate::net::dns::SharedPortCollision> {
        if !self.owns_hostname_route(record) {
            return Vec::new();
        }
        let name = registry_name(record);
        // The hostname proxy's port for the box's own-address set, resolved through the serving
        // transition (see [`crate::net::hostname_proxy_serving_port`]) so a registration racing the
        // proxy's detached startup cannot compile a stale seeded port into the node's opening. Only
        // a registration that may wait (`wait_for_verdict`) waits for it, because the others run
        // inside the manager's own message handling, where a wait would park every other session.
        // They read the port only if it is already settled and fail closed otherwise. The switch
        // lock is dropped before the registry is taken, so no path holds both.
        let (subnet, settled_port, unsettled) = {
            let switch = self.net_switch.lock().await;
            (
                switch.subnet(),
                switch.serving_hostname_proxy_port(),
                switch.hostname_proxy_unsettled(),
            )
        };
        // Only an `OwnIp` box carries the opening. The wait does not count the box as stranded,
        // because this is the caller check's copy and the attach path resolves and counts the box's
        // relay opening itself.
        let hostname_proxy_port = match record.network {
            boxes::NetworkMode::OwnIp if wait_for_verdict => {
                crate::net::hostname_proxy_serving_port(&self.net_switch, None).await
            }
            boxes::NetworkMode::OwnIp if unsettled => {
                // Logged so the missing opening is visible: the caller check has no node-address
                // opening until the session re-registers (a rename, a re-finalize, a restart).
                tracing::info!(
                    session = %record.id,
                    "the hostname proxy is not serving yet; this session's \
                     caller check is registered with no node-address opening \
                     (design §7.1)"
                );
                settled_port
            }
            _ => settled_port,
        };
        let mut shared_port_collisions = Vec::new();
        // The registry generation this registration left the zone at, taken under the same write
        // lock as the change.
        let mut name_change = None;
        match record.network {
            boxes::NetworkMode::OwnIp => {
                // Finalize publishes the box's declaration at a host loopback address of its own:
                // the one the VM host daemon handed the box's registration, one an earlier finalize
                // published (the registry keeps it by the stable session id), or else a lease from
                // the answerer. A grant withheld for a fault (a spent pool, an unreadable record)
                // publishes nothing and registers no name. A grant withheld for the host's surface
                // (an absent range, a verdict still walking) publishes at the `127.0.0.1` interim.
                //
                // The lease is asked for before the registry's write lock and never under it. The
                // ask is a synchronous read-modify-write of the answerer's record under its lock
                // file, and every DNS answer this daemon serves reads the registry, so holding the
                // registry across the ask would stall the answers. The registry is never held
                // across the record either, so the two orders cannot cycle. A box that already
                // published is answered from the registry without asking, unless what it published
                // is the interim or a reserved-range address a landed verdict has since overruled.
                // Those ask again (the two filters below). Two paths that both ask are safe,
                // because the ask is idempotent by namespace.
                //
                // A handed address is never drawn from the pool, so neither the grant's info line
                // nor the release at destroy runs for it. The VM host daemon hands slice addresses
                // without measuring the loopback they bind on, so on a host whose surface cannot
                // bind the range a hand names an address no bind will hold. The hand therefore goes
                // through the verdict the host's publish surface holds, and `vouches_for` passes
                // only a landed present verdict, because a pending one has measured nothing. An
                // unvouched hand is neither published nor refused: the box's first finalize waits
                // for the verdict, bounded by the daemon's one verdict deadline
                // ([`Self::hand_or_interim`]), so the name publishes once at its final address.
                // Every other registration publishes the hand at the interim without waiting, and
                // the present landing's sweep moves an interim-standing handed box back to its
                // hand. The recorded publish reads through the same gate (the first filter below).
                let (already_published, stood_on_interim) = {
                    let reg = self
                        .hostnames
                        .read()
                        .expect("hostname registry lock poisoned");
                    let standing = reg.published_own_address(record.id);
                    let kept = standing
                        // The verdict gates the recorded publish as it gates a fresh hand: a
                        // publish that outlived the verdict that vouched for it names an address
                        // the surface cannot bind, so it must not keep the box standing there. The
                        // ask below answers with the interim instead.
                        .filter(|address| self.loopback.vouches_for(*address))
                        // The `127.0.0.1` interim is the surface's answer, never an address the box
                        // owns, so a publish standing on it asks again. A granted address is the
                        // box's own and keeps. The walk's landing upgrades the interim to a grant,
                        // and a box the landing missed because it was stopped across it upgrades at
                        // this ask.
                        .filter(|address| *address != std::net::Ipv4Addr::LOCALHOST);
                    (kept, standing == Some(std::net::Ipv4Addr::LOCALHOST))
                };
                let handed = record
                    .box_addresses
                    .map(|addresses| addresses.loopback_address);
                let published = if already_published.is_some() {
                    already_published
                } else {
                    match handed {
                        // The hand goes through the verdict: at the hand under a verdict that has
                        // vouched for it, else at the interim after the bounded wait a first
                        // finalize takes. Never a grant, because a hand is only ever replaced by
                        // `127.0.0.1`.
                        Some(hand) => Some(
                            self.hand_or_interim(
                                record,
                                &name,
                                hand,
                                wait_for_verdict,
                                stood_on_interim,
                            )
                            .await,
                        ),
                        None => self.lease_loopback_address(record, &name),
                    }
                };
                let mut reg = self
                    .hostnames
                    .write()
                    .expect("hostname registry lock poisoned");
                // The verdict re-read under the write lock. A present landing that stored its
                // verdict after the answer above but before this lock may have run its sweep
                // without this publish, so a handed box headed for the interim takes its hand here.
                // The landing stores the verdict before its sweep takes the registry, so either the
                // sweep sees this publish and moves it, or this re-read sees the verdict. The box
                // cannot have been destroyed meanwhile, because a destroy runs through this
                // session's own mailbox.
                let published = match promote_interim_to_hand(
                    &reg,
                    &self.loopback,
                    record.id,
                    &name,
                    published,
                    handed,
                ) {
                    Some(hand) => {
                        tracing::warn!(
                            session_id = %record.id,
                            session_name = &name,
                            from = %std::net::Ipv4Addr::LOCALHOST,
                            to = %hand,
                            action = "loopback-range-present-box",
                            "the verdict landed present while the box was \
                             registering; it publishes at its own hand, not \
                             the 127.0.0.1 interim"
                        );
                        Some(hand)
                    }
                    None => published,
                };
                reg.register_caller(
                    record.id,
                    &name,
                    &record.policy,
                    subnet,
                    hostname_proxy_port,
                );
                let declared = crate::net::switch::declared_request_ports(Some(&record.policy));
                if let Some(hand) = handed {
                    // The hand is the box's own address whether this publish lands at it or at the
                    // interim, so the present landing's sweep can move the box back to its hand and
                    // never to a grant from the pool.
                    reg.record_own_hand(record.id, hand);
                }
                if let Some(address) = published {
                    // One warn line per port another box at the same address already holds. The
                    // registry records the collisions on this box, the one that yields, so its
                    // attach skips those forwards instead of failing on a bind the forwarder
                    // refuses. The list rides the finalize reply so the activating client can warn,
                    // because a user reading exit 0 never sees the log line.
                    reg.restore_bound_ports(record.id, &record.bound_ports);
                    shared_port_collisions =
                        reg.publish_own_address(record.id, &name, address, declared.clone());
                }
                // A box whose grant was withheld has no published address, so `register_own_ip`
                // leaves the name absent and the attach path fails the box with the same fact.
                reg.register_own_ip(record.id, &name, declared);
                name_change = Some(reg.zone_change_waiter());
            }
            boxes::NetworkMode::HostNet => {
                let mut reg = self
                    .hostnames
                    .write()
                    .expect("hostname registry lock poisoned");
                reg.register_host_net(record.id, &name);
                // The hostname proxy decides a host-address box's request by its own egress rules.
                // The box holds no switch lease, so the proxy finds these facts by the box that
                // owns the connecting socket (`caller_owning`).
                reg.register_caller(
                    record.id,
                    &name,
                    &record.policy,
                    subnet,
                    hostname_proxy_port,
                );
                name_change = Some(reg.zone_change_waiter());
            }
            _ => {}
        }
        // The activating finalize returns once the installed answerer serves the name. Only a
        // registration that may wait does, because the others run inside the manager's message
        // handling, where a wait parks every other session.
        if wait_for_verdict && let Some(waiter) = name_change {
            await_name_change(waiter, record.id, &name, "registration").await;
        }
        // The cross-record collision report, at session start like the port collision report above.
        // The daemon's own start report cannot cover a grant that another state root's daemon makes
        // after this one booted. Outside the registry's lock, because it reads the answerer's
        // record under its lock file and the kernel's socket table, and no DNS answer should wait
        // behind that.
        if matches!(record.network, boxes::NetworkMode::OwnIp) {
            self.report_unrecorded_publishes();
        }
        shared_port_collisions
    }

    /// Resolves a hand to the address the box publishes at: the hand when the verdict vouches for
    /// it, else the `127.0.0.1` interim, and never anything else. No grant is asked for a handed
    /// box, because the hand is the host-side table's row and the attach path's forwards name it as
    /// their `local`.
    ///
    /// With `wait_for_verdict` (the box's first finalize) a pending verdict is waited for, bounded
    /// by the daemon's one verdict deadline
    /// ([`crate::net::dns::LoopbackLeaseBook::await_vouch_for`]), so the name publishes once at its
    /// final address instead of moving under clients a live session already has. A verdict that
    /// lands absent, or a deadline that passes first, answers "not vouched". Without it the verdict
    /// is read as it stands. An unvouched hand logs one warn line naming the box and both
    /// addresses, and not again for a box already standing at the interim (`stood_on_interim`). The
    /// present landing's sweep moves a handed box off the interim back to its hand
    /// ([`crate::box_manager::land_range_verdict`]'s present arm).
    ///
    /// Called outside every registry lock, since the wait is async.
    #[cfg(target_os = "linux")]
    pub(super) async fn hand_or_interim(
        &self,
        record: &Record,
        name: &str,
        hand: std::net::Ipv4Addr,
        wait_for_verdict: bool,
        stood_on_interim: bool,
    ) -> std::net::Ipv4Addr {
        let vouched = if wait_for_verdict {
            self.loopback.await_vouch_for(hand).await
        } else {
            self.loopback.vouches_for(hand)
        };
        if vouched {
            return hand;
        }
        if !stood_on_interim {
            tracing::warn!(
                session_id = %record.id,
                session_name = name,
                from = %hand,
                to = %std::net::Ipv4Addr::LOCALHOST,
                action = "loopback-hand-to-interim",
                "the hand's range is not vouched for by a landed present \
                 verdict; the box's publish — name and route with it — \
                 moves to the 127.0.0.1 interim, and the present landing \
                 upgrades it to the hand once the verdict vouches"
            );
        }
        std::net::Ipv4Addr::LOCALHOST
    }

    /// One warn line per reserved-range address a live publish holds on this host that the
    /// answerer's record for this daemon's state root does not name. It goes through the emitter
    /// the daemon's own start report shares
    /// ([`warn_publish_collision`](crate::net::dns::warn_publish_collision)), so the two read as
    /// one report in a diagnostics bundle's log tail.
    ///
    /// A box on the shared-address interim also gets the report, because the addresses it names are
    /// other roots' grants, not the box's.
    #[cfg(target_os = "linux")]
    pub(super) fn report_unrecorded_publishes(&self) {
        for address in self.loopback.unrecorded_publishes() {
            crate::net::dns::warn_publish_collision(address);
        }
    }

    /// Asks the answerer for this box's host loopback address, a grant of the reserved local range
    /// arbitrated through the host's one lease record, and logs one info line naming the box and
    /// the address. A box nobody handed an address takes this ask: a native launch, or a VM lane
    /// whose client spelled no provider to register with.
    ///
    /// `None`, with a warn line saying why, for the two answers that are faults: a spent pool and
    /// an unreadable record. The box then publishes nothing and registers no name, and the attach
    /// of a box that declared ingress fails with "no published address handed" rather than binding
    /// forwards at an address nobody granted.
    ///
    /// The two answers that are facts about the surface, an absent range and a verdict still
    /// walking, publish the box on the `127.0.0.1` interim, which the host can listen on whatever
    /// its `lo0` carries. The interim is recorded as the box's publish but is never an address the
    /// box owns, so a finalize that finds it asks again rather than answering from the record, and
    /// the walk's landing re-points boxes standing on it. A grant the box already holds answers
    /// with the recorded address once a present verdict has landed, which keeps a box's address
    /// stable across a daemon restart. Inside a restarted daemon's pending window it answers the
    /// interim, and the present landing restores the recorded address. No reserved-range address
    /// publishes under anything but a landed present verdict.
    #[cfg(target_os = "linux")]
    pub(super) fn lease_loopback_address(
        &self,
        record: &Record,
        name: &str,
    ) -> Option<std::net::Ipv4Addr> {
        let namespace = crate::net::dns::LeaseNamespace::Box { session: record.id };
        let granted = self.loopback.grant(namespace);
        match granted {
            crate::net::dns::LoopbackGrant::Granted(address) => {
                tracing::info!(
                    session_id = %record.id,
                    session_name = name,
                    ip = %address,
                    action = "loopback-lease",
                    "leased a host loopback address for the box's published ports"
                );
            }
            crate::net::dns::LoopbackGrant::PoolSpent => {
                tracing::warn!(
                    session_id = %record.id,
                    session_name = name,
                    action = "loopback-pool-spent",
                    "the host's reserved local range is spent; the box's \
                     declared ingress has no address to publish at"
                );
            }
            crate::net::dns::LoopbackGrant::RangePending => {
                tracing::warn!(
                    session_id = %record.id,
                    session_name = name,
                    action = "loopback-range-pending",
                    "the verdict over the reserved local range is still pending; \
                     the box's declared ingress publishes on the 127.0.0.1 interim \
                     until the publish-surface walk lands"
                );
            }
            crate::net::dns::LoopbackGrant::RangeAbsent => {
                tracing::warn!(
                    session_id = %record.id,
                    session_name = name,
                    action = "loopback-range-absent",
                    "the reserved local range is absent on this host's publish \
                     surface; the box's declared ingress publishes on the \
                     127.0.0.1 interim"
                );
            }
            crate::net::dns::LoopbackGrant::RecordUnavailable => {
                tracing::warn!(
                    session_id = %record.id,
                    session_name = name,
                    action = "loopback-record-unavailable",
                    "the answerer's lease record could not be read or written; \
                     the box's declared ingress has no address to publish at"
                );
            }
        }
        granted.publishable_address()
    }

    /// Returns a destroyed box's host loopback address to the pool, with one info line naming the
    /// box and the address. The answer is the record's, not the registry's, so a box whose publish
    /// was lost to a restart still releases its grant. A namespace the record does not name gets no
    /// line and no change, which is the case for a handed box, because it never drew from this
    /// pool.
    #[cfg(target_os = "linux")]
    pub(super) fn release_loopback_address(&self, record: &Record, name: &str) {
        let namespace = crate::net::dns::LeaseNamespace::Box { session: record.id };
        if let Some(address) = self.loopback.release(namespace) {
            tracing::info!(
                session_id = %record.id,
                session_name = name,
                ip = %address,
                action = "loopback-release",
                "released a destroyed box's host loopback address back into the pool"
            );
        }
    }

    /// `Active` with a routable network mode, the condition under which [`Self::register_hostname`]
    /// registers a route.
    #[cfg(target_os = "linux")]
    pub(super) fn owns_hostname_route(&self, record: &Record) -> bool {
        matches!(self.inner, BoxInner::Active { .. })
            && matches!(
                record.network,
                boxes::NetworkMode::HostNet | boxes::NetworkMode::OwnIp
            )
    }

    /// Withdraws this session's PTask hostname and, when the session is ending for good, drops its
    /// publish and grant, so neither the registry nor the answerer's record outlives the box.
    ///
    /// `for_good` is for the destroy paths alone. The rename path passes `false` and re-registers
    /// against the same lease. A stop does not come here: a stopped box keeps the name's route and
    /// both halves of the publish, so a resume finds the same address waiting and the name keeps
    /// answering NODATA for a stopped shared-address box. Shutdown stops sessions the same way, so
    /// a restarted daemon re-derives the grant the box held.
    ///
    /// Gated on [`Self::owns_hostname_route`] because the registry is keyed by name alone. An
    /// ungated deregister from a session that never registered (`Draft`, or a non-routable mode)
    /// could withdraw an unrelated session's route that shares the derived name.
    ///
    /// The registry's lock is never held across the answerer's record, the same rule as
    /// [`Self::lease_loopback_address`]. The registry's rows go first under the write lock alone,
    /// and the release runs after it is dropped. That is also the safe order: while the record
    /// still names the grant no other box can be handed the address, so the registry never answers
    /// an address the pool holds free.
    #[cfg(target_os = "linux")]
    pub(super) async fn deregister_hostname(&self, for_good: bool) {
        let record = self.record.record().await.unwrap();
        let name = registry_name(&record);
        // A destroy returns once the installed answerer has dropped the name. The waiter is taken
        // under the write lock of the last change and waited for with no lock held.
        let mut name_change = None;
        if for_good {
            // The destroyed box's publish is withdrawn first and its grant returns to the host's
            // pool. The name goes with the publish, so every later lookup answers NXDOMAIN rather
            // than a stale address.
            {
                let mut reg = self
                    .hostnames
                    .write()
                    .expect("hostname registry lock poisoned");
                let (_, hand_overs) = reg.unpublish_own_address(record.id);
                reg.forget_own_address(record.id);
                // Each shared-address port this box held has a new holder of record, a running box
                // before a stopped one. The registry sends each hand-over to the sessions manager,
                // which has the new holder bind its forward if its box is running. Otherwise it
                // binds at its next attach.
                for hand_over in hand_overs {
                    tracing::info!(
                        session_id = %hand_over.holder,
                        address = %hand_over.address,
                        port = hand_over.port,
                        from = %record.id,
                        action = "shared-address-port-hand-over",
                        "a shared-address port passes to the earliest-created box still publishing it"
                    );
                }
                name_change = Some(reg.zone_change_waiter());
            }
            self.release_loopback_address(&record, &name);
        }
        if self.owns_hostname_route(&record) {
            let mut reg = self
                .hostnames
                .write()
                .expect("hostname registry lock poisoned");
            // The registry keys its rows by name alone, so withdraw only a row
            // registered to this box. Another box can hold the same name: one
            // whose name is derived from the same project basename, or one a
            // restart resumed while this box came up only to be destroyed.
            if reg.name_held_by(record.id, &name) {
                reg.deregister(&name);
            }
            if for_good {
                name_change = Some(reg.zone_change_waiter());
            }
        }
        if let Some(waiter) = name_change {
            await_name_change(waiter, record.id, &name, "withdrawal").await;
        }
    }

    /// Persists the new name through the record handle, relinks the PTask hostname so
    /// `<new>.min.internal` routes and the old name stops, and records a `renamed` event with both
    /// names. A name that breaks a naming rule, or that another box on this host holds in any
    /// state, is refused and changes nothing. The naming rules are checked first. The error carries
    /// the [`boxes::box_name::RenameRefusal`], whose `exit_code()` is 3 for a naming rule and 2 for
    /// a taken name, and the RPC reply's text carries the same code to `min box rename`.
    pub(super) async fn rename(&mut self, new_name: String) -> Result<(), std::io::Error> {
        let record = self.record.record().await?;

        // The naming rules are checked with no other box in view, before the route is touched or
        // any record is read.
        if let Err(refusal) = boxes::box_name::check_rename(&[], record.id, &new_name) {
            tracing::info!(
                box_id = %record.id,
                new_name = %new_name,
                exit_code = refusal.exit_code(),
                %refusal,
                "rename refused",
            );
            return Err(refusal.into());
        }

        // Renaming to the current name is an error, not a no-op. `save` treats same-id same-name as
        // a no-op (a status promotion re-saves an unchanged name), so without this guard a
        // rename-to-self would report a rename that did not happen.
        if record.name.as_deref() == Some(new_name.as_str()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("session is already named `{new_name}`"),
            ));
        }

        // Withdraw the route under the pre-rename name before the record mutates, and re-register
        // under the new name afterwards. The lease fact stays, so the re-register routes at the
        // same box.
        #[cfg(target_os = "linux")]
        self.deregister_hostname(false).await;
        let mut new_record = record.clone();
        new_record.name = Some(new_name.clone());
        // A renamed box's name is one a person wrote.
        new_record.name_origin = boxes::NameOrigin::Written;
        let written = self.record.write(new_record.clone()).await;

        // Re-register whichever name stuck (the new one on success, the old
        // one if the write was refused) so a failed rename never strands the
        // session without a route.
        #[cfg(target_os = "linux")]
        self.register_hostname(
            match &written {
                Ok(_) => &new_record,
                Err(_) => &record,
            },
            false,
        )
        .await;

        match &written {
            Ok(()) => self.record_renamed(&record, &new_name).await,
            Err(error) => {
                // The store logged the holder and the candidates it read.
                // Any other error (record write, index flush) is a failure,
                // not a refusal.
                match error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<boxes::box_name::RenameRefusal>())
                {
                    Some(refusal) => tracing::info!(
                        box_id = %record.id,
                        new_name = %new_name,
                        exit_code = refusal.exit_code(),
                        %error,
                        "rename refused",
                    ),
                    None => tracing::warn!(
                        box_id = %record.id,
                        new_name = %new_name,
                        %error,
                        "rename failed",
                    ),
                }
            }
        }

        // Forward the new name to the running host so the shell's
        // `$MINIMAL_SESSION_NAME` is republished through the per-attach
        // environment channel. Best-effort: the record-side rename has
        // already succeeded, and a dead host drops the message silently.
        if written.is_ok()
            && let BoxInner::Active {
                host: Some((host, _)),
                ..
            } = &self.inner
        {
            host.rename(new_name).await;
        }

        written
    }

    /// Writes the `renamed` event of a rename the store accepted. The record already carries the
    /// new name, so a missing event is logged and does not undo the rename.
    async fn record_renamed(&self, before: &Record, new_name: &str) {
        let object = match self.record.object().await {
            Ok(object) => object,
            Err(error) => {
                tracing::warn!(
                    box_id = %before.id,
                    %error,
                    "rename: could not open the box to write the renamed event",
                );
                return;
            }
        };
        let data = boxes::box_name::renamed_event_data(before.name.as_deref(), new_name);
        match crate::box_manager::write_box_event(
            &object,
            boxes::events::BoxEventType::Renamed,
            data,
        ) {
            Ok(_) => tracing::info!(
                box_id = %before.id,
                old_name = ?before.name,
                new_name,
                "renamed a box",
            ),
            Err(error) => tracing::warn!(
                box_id = %before.id,
                %error,
                "rename: could not write the renamed event",
            ),
        }
    }
}
